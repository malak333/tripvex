//! Active Directory over LDAPS: set or clear ACCOUNTDISABLE in the user's
//! `userAccountControl`.
//!
//! The bind account needs "Write userAccountControl" (or "Disable account")
//! on the OUs holding the users; a delegated service account is enough, no
//! Domain Admin. Logins containing `@` are matched on userPrincipalName,
//! others on sAMAccountName. Disabling stops new sign-ins everywhere the
//! domain is used; Kerberos tickets already issued stay valid until they
//! expire, so the agent's host-level lockout and session kill still matter.

use super::Fail;
use crate::config::DirectoryCfg;
use ldap3::{ldap_escape, LdapConnAsync, LdapConnSettings, Mod, Scope, SearchEntry};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

pub const ACCOUNTDISABLE: u32 = 0x0002;

pub fn user_filter(login: &str) -> String {
    let attr = if login.contains('@') {
        "userPrincipalName"
    } else {
        "sAMAccountName"
    };
    format!(
        "(&(objectCategory=person)(objectClass=user)({}={}))",
        attr,
        ldap_escape(login)
    )
}

pub fn next_uac(uac: u32, disable: bool) -> u32 {
    if disable {
        uac | ACCOUNTDISABLE
    } else {
        uac & !ACCOUNTDISABLE
    }
}

fn tls_config(d: &DirectoryCfg) -> Result<Option<Arc<rustls::ClientConfig>>, Fail> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    let Some(path) = &d.ca_file else {
        return Ok(None);
    };
    let pem = std::fs::read(path)
        .map_err(|e| Fail::Permanent(format!("ca_file {}: {}", path.display(), e)))?;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|e| Fail::Permanent(format!("ca_file: {}", e)))?;
        roots
            .add(cert)
            .map_err(|e| Fail::Permanent(format!("ca_file: {}", e)))?;
    }
    Ok(Some(Arc::new(
        tripvex_common::tls::client_config_builder()
            .map_err(|e| Fail::Permanent(format!("tls: {}", e)))?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )))
}

fn transient(what: &str) -> impl Fn(ldap3::LdapError) -> Fail + '_ {
    move |e| classify(what, &e.to_string())
}

/// Certificate problems are configuration errors: retrying cannot help.
pub fn classify(what: &str, err: &str) -> Fail {
    let e = err.to_ascii_lowercase();
    if [
        "certificate",
        "unknownissuer",
        "notvalidforname",
        "invalidcertificate",
        "unknown ca",
        "bad certificate",
    ]
    .iter()
    .any(|k| e.contains(k))
    {
        Fail::Permanent(format!(
            "active directory {}: the domain controller's TLS certificate was not accepted ({}); check that `url` uses the name on the certificate and that ca_file holds the CA that issued it",
            what, err
        ))
    } else {
        Fail::Transient(format!("active directory {}: {}", what, err))
    }
}

pub async fn set_disabled(d: &DirectoryCfg, login: &str, disable: bool) -> Result<String, Fail> {
    let url = d.url.as_deref().unwrap_or_default();
    let mut settings = LdapConnSettings::new()
        .set_conn_timeout(Duration::from_secs(10))
        .set_starttls(d.starttls);
    if let Some(cfg) = tls_config(d)? {
        settings = settings.set_config(cfg);
    }
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, url)
        .await
        .map_err(transient("connect"))?;
    ldap3::drive!(conn);
    ldap.with_timeout(Duration::from_secs(15));
    let bind = ldap
        .simple_bind(
            d.bind_dn.as_deref().unwrap_or_default(),
            d.bind_password.as_deref().unwrap_or_default(),
        )
        .await
        .map_err(transient("bind"))?;
    if bind.rc != 0 {
        return Err(Fail::Permanent(format!(
            "active directory bind refused (rc {}): check bind_dn / bind_password",
            bind.rc
        )));
    }
    ldap.with_timeout(Duration::from_secs(15));
    let (entries, _) = ldap
        .search(
            d.base_dn.as_deref().unwrap_or_default(),
            Scope::Subtree,
            &user_filter(login),
            vec!["userAccountControl"],
        )
        .await
        .map_err(transient("search"))?
        .success()
        .map_err(transient("search"))?;
    let entry = match entries.len() {
        0 => return Err(Fail::NoUser(format!("active directory: no user {}", login))),
        1 => SearchEntry::construct(entries.into_iter().next().unwrap_or_else(|| unreachable!())),
        n => {
            return Err(Fail::Permanent(format!(
                "active directory: {} users match {}; refusing to guess",
                n, login
            )))
        }
    };
    let uac: u32 = entry
        .attrs
        .get("userAccountControl")
        .and_then(|v| v.first())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| {
            Fail::Permanent("active directory: user has no userAccountControl".into())
        })?;
    let new = next_uac(uac, disable);
    let note = if new == uac {
        format!(
            "already {} in Active Directory",
            if disable { "disabled" } else { "enabled" }
        )
    } else {
        ldap.with_timeout(Duration::from_secs(15));
        let r = ldap
            .modify(
                &entry.dn,
                vec![Mod::Replace(
                    "userAccountControl",
                    HashSet::from([new.to_string().as_str()]),
                )],
            )
            .await
            .map_err(|e| {
                let f = transient("modify")(e);
                if disable {
                    f.while_locking()
                } else {
                    f
                }
            })?;
        if r.rc != 0 {
            return Err(Fail::Permanent(format!(
                "active directory refused the change (rc {}): {}",
                r.rc, r.text
            )));
        }
        if disable {
            "disabled in Active Directory (Kerberos tickets already issued stay valid until they expire)".to_string()
        } else {
            "re-enabled in Active Directory".to_string()
        }
    };
    let _ = ldap.unbind().await;
    Ok(note)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_and_flags() {
        assert_eq!(
            user_filter("alice"),
            "(&(objectCategory=person)(objectClass=user)(sAMAccountName=alice))"
        );
        assert_eq!(
            user_filter("a*)(cn=*@example.com"),
            "(&(objectCategory=person)(objectClass=user)(userPrincipalName=a\\2a\\29\\28cn=\\2a@example.com))"
        );
        assert_eq!(next_uac(512, true), 514);
        assert_eq!(next_uac(514, false), 512);
        assert_eq!(next_uac(514, true), 514);
    }

    #[test]
    fn certificate_errors_are_permanent() {
        let f = classify(
            "connect",
            "rustls error: invalid peer certificate: UnknownIssuer",
        );
        assert!(
            matches!(&f, Fail::Permanent(m) if m.contains("ca_file")),
            "{:?}",
            f
        );
        assert!(matches!(
            classify("connect", "Connection refused (os error 61)"),
            Fail::Transient(_)
        ));
    }

    #[tokio::test]
    async fn unreachable_directory_is_transient() {
        let d = DirectoryCfg {
            kind: "active_directory".into(),
            url: Some("ldaps://127.0.0.1:1".into()),
            bind_dn: Some("CN=x".into()),
            bind_password: Some("p".into()),
            base_dn: Some("DC=x".into()),
            ..Default::default()
        };
        assert!(matches!(
            set_disabled(&d, "alice", true).await,
            Err(Fail::Transient(_))
        ));
    }
}
