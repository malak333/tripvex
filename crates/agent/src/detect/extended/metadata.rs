//! Commands that fetch the cloud credentials of this machine.
//!
//! A machine in a cloud can ask an address that only it reaches for the keys of
//! its role. Applications do that through their provider's library, from inside
//! their own process, and so do the cloud's agents. A command that does it is
//! somebody's script, or somebody who wants the keys.
//!
//! The path tells, because the address can be written in many ways. But
//! whoever may have an application fetch an address chooses both. So there is
//! high only where something can be had: on a machine that the kernel says is in
//! that cloud.

use super::code::{self, Given};
use super::secrets::{behind, key_of, starter, Behind};
use super::{shown, starts, today, Memory};
use crate::config::Config;
use crate::detect::procs::{self, Captured, StartedBy};
use crate::util::{basename, clip};
use std::net::{Ipv4Addr, Ipv6Addr};
use tripvex_common::{Finding, ProcInfo, Severity};

pub const RULE: &str = "cred.metadata";

/// They fetch what they are given an address of.
const FETCH: &[&str] = &[
    "curl", "wget", "xh", "aria2c", "lynx", "links", "w3m", "fetch", "ffmpeg", "ffprobe",
];

const AWS: &str = "AWS";
const GOOGLE: &str = "Google Cloud";
const AZURE: &str = "Azure";
const ALIBABA: &str = "Alibaba Cloud";

// ------------------------------------------------------------ what it asks for

/// `%2F` is a slash. (Read once, as a web server does.)
fn decoded(word: &str) -> String {
    let b = word.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |at: usize| b.get(at).and_then(|c| (*c as char).to_digit(16));
        match (b[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                i += 3;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// An address as `curl` reads it: `2852039166` and `0xa9.0xfe.0xa9fe` are
/// 169.254.169.254 as well.
fn number(host: &str) -> Option<Ipv4Addr> {
    let part = |p: &str| match p.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None if p.len() > 1 && p.starts_with('0') => u32::from_str_radix(p, 8).ok(),
        None => p.parse().ok(),
    };
    let parts: Vec<u32> = host.split('.').map(part).collect::<Option<_>>()?;
    let (last, first) = parts.split_last().filter(|(_, f)| f.len() < 4)?;
    if first.iter().any(|p| *p > 255) || u64::from(*last) >= 1 << (32 - 8 * first.len()) {
        return None;
    }
    let top = first.iter().enumerate();
    Some(
        top.fold(*last, |sum, (i, p)| sum | p << (24 - 8 * i))
            .into(),
    )
}

/// Is this the address where a cloud keeps such things? With `true` it is the
/// one for containers, which has nothing else.
fn metadata_service(host: &str) -> Option<bool> {
    let host = host.trim_end_matches('.');
    if ["metadata.google.internal", "metadata.goog", "metadata"].contains(&host) {
        return Some(false);
    }
    let six: Option<Ipv6Addr> = host.trim_matches(['[', ']']).parse().ok();
    if let Some(six) = six.filter(|a| a.to_ipv4_mapped().is_none()) {
        return match six.segments() {
            [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254] | [0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254] => {
                Some(false)
            }
            [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x23] => Some(true),
            _ => None,
        };
    }
    match six
        .and_then(|a| a.to_ipv4_mapped())
        .or_else(|| number(host))?
        .octets()
    {
        [169, 254, 169, 254] | [100, 100, 100, 200] => Some(false),
        [169, 254, 170, 2 | 23] => Some(true),
        _ => None,
    }
}

/// Whose credentials a request for this word would bring, and whether it goes
/// to where they are.
fn asks_for(word: &str) -> Option<(&'static str, bool)> {
    let word = decoded(word).to_ascii_lowercase();
    let host = super::sends::host(&word);
    let path = word.split_once("://").map_or(&*word, |(_, rest)| rest);
    let path = path.split(['?', '#']).next().unwrap_or("");
    // (What stands before it is the host, or there is none.)
    let path = path.find('/').map_or("", |i| &path[i..]);
    let path: Vec<&str> = path
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let path = format!("/{}/", path.join("/"));
    let place = metadata_service(&host);
    let after = |of: &str| path.split_once(of).map(|(_, rest)| rest);
    let cloud = if let Some(rest) = after("/meta-data/") {
        match rest {
            r if r.contains("ram/security-credentials/") => ALIBABA,
            r if r.contains("security-credentials/") => AWS,
            _ => return None,
        }
    } else if let Some(account) =
        after("/computemetadata/").and_then(|p| p.split_once("/service-accounts/"))
    {
        let keys = ["/token/", "/identity/"]
            .iter()
            .any(|k| account.1.contains(k));
        keys.then_some(GOOGLE)?
    } else if path.contains("/metadata/identity/oauth2/token/") {
        AZURE
    } else if place == Some(true) && path.contains("/credentials/") {
        AWS
    } else {
        return None;
    };
    Some((cloud, place.is_some()))
}

/// The same for a command: it has to be one that fetches, or code on the
/// command line. (`grep`, `git commit -m` and an editor can have such an
/// address in their arguments as well.)
fn fetches(p: &ProcInfo) -> Option<(&'static str, bool)> {
    let name = starts::called(p);
    let words: Vec<&str> = p.cmdline.split_whitespace().skip(1).collect();
    let code = matches!(code::given(&name, &words), Some((Given::Code(_), _)));
    if !code && !FETCH.contains(&name.as_str()) {
        return None;
    }
    let apart = |c: char| c.is_whitespace() || "\"'`(),;<>".contains(c);
    let all = || p.cmdline.split(apart).filter(|w| !w.is_empty());
    let asked = all().filter_map(asks_for).max_by_key(|(_, there)| *there)?;
    // (In code the address can stand apart from the path.)
    let there =
        asked.1 || code && all().any(|w| metadata_service(&super::sends::host(w)).is_some());
    Some((asked.0, there))
}

// ------------------------------------------------------------ where this runs

/// The cloud that this machine is in, as its firmware told the kernel. No
/// program on it can change that.
fn cloud_of(read: impl Fn(&str) -> String) -> Option<&'static str> {
    let is = |file: &str, what: &str| read(file).trim() == what;
    if is("sys_vendor", "Amazon EC2") || read("bios_version").trim().ends_with(".amazon") {
        Some(AWS)
    } else if is("product_name", "Google Compute Engine") {
        Some(GOOGLE)
    } else if is("chassis_asset_tag", "7783-7084-3265-9085-8269-3286-77") {
        // (The vendor is the same for a virtual machine at home.)
        Some(AZURE)
    } else if is("sys_vendor", "Alibaba Cloud") {
        Some(ALIBABA)
    } else {
        None
    }
}

/// The same for this machine, asked once.
pub fn here() -> Option<&'static str> {
    static HERE: std::sync::OnceLock<Option<&str>> = std::sync::OnceLock::new();
    let read = |f: &str| crate::util::read_lossy(format!("/sys/class/dmi/id/{}", f));
    *HERE.get_or_init(|| cloud_of(|f| read(f).unwrap_or_default()))
}

// ------------------------------------------------------------------- judged

/// How sure one can be of what is seen now.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Now {
    /// These ran before the agent did: only noted.
    Learn,
    /// The first pass of the agent: medium at most.
    First,
    Later,
}

/// `service`: is this process a network service or an application? `cloud`:
/// where this machine is.
pub fn asked(
    c: &Captured,
    cfg: &Config,
    memory: &mut Memory,
    service: &dyn Fn(&ProcInfo) -> bool,
    cloud: Option<&str>,
    now: Now,
) -> Option<Finding> {
    let real = starts::behind_loader(&c.p);
    let p = real.as_ref().unwrap_or(&c.p);
    let (at, there) = fetches(p)?;
    if procs::allowed(p, cfg) || procs::allowed(&c.p, cfg) {
        return None;
    }
    // Anybody can call a program `nginx` and start it.
    let started_by = |a: &ProcInfo| {
        let i = c.ancestors.iter().position(|o| o.pid == a.pid)?;
        c.started_by.get(i).copied()
    };
    let is_service = |a: &ProcInfo| {
        service(a)
            && !matches!(
                started_by(a),
                Some(StartedBy::Person | StartedBy::ForPeople)
            )
    };
    let (who, script) = behind(&c.ancestors, p, &is_service);
    let by = match &who {
        Some(Behind::Service(_)) => who.as_ref().map(key_of),
        _ => who.as_ref().filter(|_| !script).map(key_of),
    };
    let by = by.unwrap_or_else(|| starter(p, &c.ancestors).0);
    let of_service = c.ancestors.iter().find(|a| is_service(a));
    let of_service = of_service.filter(|_| matches!(who, Some(Behind::Service(_))));
    // (Of an application it is known that the system started it.)
    let sure = of_service.is_some_and(|a| {
        started_by(a) == Some(StartedBy::System) || procs::is_service(a, cfg).is_none()
    });
    let severity = match sure && there && cloud == Some(at) {
        true => Severity::High,
        false => Severity::Medium,
    };
    let key = format!("metadata|{}|{}|{}", at, by, severity);
    let today = today();
    let told = match now == Now::Later && memory.knows_the_host(today) {
        true => severity,
        false => Severity::Medium,
    };
    if now == Now::Learn {
        memory.told_secrets.tell(&p.user, &key, today);
        return None;
    }
    let daily = &mut memory.daily;
    let room = || daily.room(RULE, told, &p.user, today);
    if !memory.told_secrets.tell_if(&p.user, &key, today, room) {
        return None;
    }
    let name = starts::called(p);
    let (title, why) = match of_service {
        Some(s) => {
            let s = if s.exe.is_empty() { &s.name } else { basename(&s.exe) };
            (format!("The service {}", clip(s, 60)), format!(" Applications get them through their provider's library, not with {}. This is what an intruder does who can run commands inside the service, or a visitor who can have it fetch an address of their choice.", name))
        }
        None => (name, " Some scripts do this to reach storage or a registry: each is reported once. If this is none of yours, take the keys as stolen.".into()),
    };
    let elsewhere = match cloud {
        Some(c) if c == at => "",
        _ => " Nothing shows that this machine is in that cloud. If it is not, there was nothing to be had, and somebody only tried.",
    };
    let f = procs::base(RULE, told, format!("{} asked for this machine's cloud credentials ({})", title, at), p)
        .key(&key)
        .detail(format!("'{}' fetches the temporary keys of the role that this machine has at {}. With them everything that role may do can be done from anywhere, without this machine.{}{}", clip(&shown(&p.cmdline), 300), at, why, elsewhere))
        .ev("cloud", at)
        .ev("this_machine", cloud.unwrap_or("not known to be in a cloud"))
        .ev("started_by", c.ancestors.first().map(|a| clip(&a.cmdline, 300)).unwrap_or_default());
    Some(match of_service {
        Some(s) => f.ev("service", &s.name).ev("service_pid", s.pid),
        None => f,
    })
}

#[cfg(test)]
mod tests {
    use super::super::starts::tests::{captured, p};
    use super::super::{anything, old_memory};
    use super::*;

    const KEYS: &str = "http://169.254.169.254/latest/meta-data/iam/security-credentials/app";
    const HIGH: Option<Severity> = Some(Severity::High);
    const MEDIUM: Option<Severity> = Some(Severity::Medium);

    fn fpm(by: StartedBy) -> (Vec<ProcInfo>, Vec<StartedBy>) {
        let fpm = p(40, 1, "/usr/sbin/php-fpm8.4", "php-fpm: pool www");
        let sh = p(41, 40, "/usr/bin/dash", "sh -c curl x");
        (vec![sh, fpm], vec![StartedBy::NotAsked, by])
    }

    fn login(pid: u32) -> (Vec<ProcInfo>, Vec<StartedBy>) {
        (vec![p(pid, 1, "/usr/bin/bash", "-bash")], Vec::new())
    }

    fn judged(
        cmd: &str,
        (above, by): (Vec<ProcInfo>, Vec<StartedBy>),
        cloud: Option<&str>,
        m: &mut Memory,
        now: Now,
    ) -> Option<Finding> {
        let exe = format!("/usr/bin/{}", cmd.split(' ').next().unwrap());
        let mut c = captured(
            p(1000, above.first().map_or(1, |a| a.pid), &exe, cmd),
            &above,
        );
        c.started_by = by;
        let cfg = Config::default();
        let service = |a: &ProcInfo| procs::is_service(a, &cfg).is_some();
        asked(&c, &cfg, m, &service, cloud, now)
    }

    #[test]
    fn every_way_to_ask() {
        let google = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts";
        for (word, cloud) in [
            (KEYS, AWS),
            ("169.254.169.254/latest/meta-data/iam/security-credentials/", AWS),
            ("http://[fd00:ec2::254]/latest/meta-data/iam/security-credentials/", AWS),
            ("http://2852039166/latest/meta-data/iam/security-credentials/", AWS),
            ("http://0xa9.254.0251.0376/latest/meta-data/iam/security-credentials/", AWS),
            ("http://169.254.43518/latest/meta-data/iam/security-credentials/", AWS),
            ("http://[::ffff:169.254.169.254]/latest/meta-data/iam/security-credentials/", AWS),
            ("http://[::ffff:a9fe:a9fe]/latest/meta-data//iam/./security-credentials", AWS),
            ("http://169.254.169.254/latest/meta-data/iam%2Fsecurity-credentials/", AWS),
            ("http://x@169.254.169.254:80/2021-07-15/meta-data/identity-credentials/ec2/security-credentials/ec2-instance", AWS),
            ("http://169.254.170.2/v2/credentials/1234", AWS),
            ("http://169.254.170.23/v1/credentials", AWS),
            ("http://100.100.100.200/latest/meta-data/ram/security-credentials/app", ALIBABA),
            (&format!("{}/default/token", google), GOOGLE),
            (&format!("{}/default/identity?audience=x", google), GOOGLE),
            ("http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=x", AZURE),
        ] {
            assert_eq!(asks_for(word), Some((cloud, true)), "{}", word);
        }
        // The path, and an address that need not be it.
        for host in [
            "example.com",
            "192.0.2.1",
            "169.254.169.254@example.com",
            "169.254.169.254.example.com",
            "99999999999",
        ] {
            let word = KEYS.replace("169.254.169.254", host);
            assert_eq!(asks_for(&word), Some((AWS, false)), "{}", word);
        }
        for word in [
            "http://169.254.169.254/latest/api/token",
            "http://169.254.169.254/latest/meta-data/instance-id",
            "http://metadata.google.internal/computeMetadata/v1/instance/name",
            &format!("{}/default/email", google),
            "https://example.com/docs/security-credentials.html",
            "https://example.com/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "https://example.com/v2/credentials/1",
            "https://login.example.com/x/oauth2/token",
        ] {
            assert_eq!(asks_for(word), None, "{}", word);
        }
    }

    #[test]
    fn who_fetches() {
        let is = |cmd: &str| {
            let exe = format!("/usr/bin/{}", cmd.split(' ').next().unwrap());
            fetches(&p(1, 0, &exe, cmd))
        };
        for cmd in [
            format!("curl -s {}", KEYS),
            format!("wget -qO- {}", KEYS),
            format!("python3 -c import os; print(urlopen('{}').read())", KEYS),
            "python3 -c h = '169.254.169.254'; get(h, '/latest/meta-data/iam/security-credentials/')".into(),
            format!("ffmpeg -i {} x.mp4", KEYS),
        ] {
            assert_eq!(is(&cmd), Some((AWS, true)), "{}", cmd);
        }
        assert_eq!(
            fetches(&p(1, 0, "/bin/busybox", &format!("wget {}", KEYS))),
            Some((AWS, true))
        );
        for cmd in [
            "grep -r meta-data/iam/security-credentials .".into(),
            format!("git commit -m why does {} answer", KEYS),
            format!("claude -p why does curl {} answer", KEYS),
            format!("vim {}", KEYS),
            "python3 /usr/bin/cloud-init init".into(),
            format!("python3 /srv/x.py {}", KEYS),
            "curl https://example.com/".into(),
        ] {
            assert_eq!(is(&cmd), None, "{}", cmd);
        }
    }

    /// Whoever may have an application fetch an address chooses this one.
    #[test]
    fn a_visitor_alone_makes_nothing_high() {
        let rated = |cmd: &str, by, cloud| {
            let f = judged(cmd, fpm(by), cloud, &mut old_memory(), Now::Later);
            f.map(|f| f.severity)
        };
        let curl = format!("curl -s {}", KEYS);
        for cmd in [curl.clone(), format!("ffmpeg -i {} x", KEYS)] {
            assert_eq!(rated(&cmd, StartedBy::System, None), MEDIUM, "{}", cmd);
            assert_eq!(rated(&cmd, StartedBy::System, Some(AWS)), HIGH, "{}", cmd);
        }
        // Another cloud's, another host's, and what only calls itself a service.
        assert_eq!(rated(&curl, StartedBy::System, Some(GOOGLE)), MEDIUM);
        let other = curl.replace("169.254.169.254", "example.com");
        assert_eq!(rated(&other, StartedBy::System, Some(AWS)), MEDIUM);
        for by in [
            StartedBy::Person,
            StartedBy::ForPeople,
            StartedBy::Unsure,
            StartedBy::NotAsked,
        ] {
            assert_eq!(rated(&curl, by, Some(AWS)), MEDIUM, "{:?}", by);
        }
    }

    #[test]
    fn told_once() {
        let curl = format!("curl -s {}", KEYS);
        let mut m = old_memory();
        let mut told = |above, now| {
            let f = judged(&curl, above, Some(AWS), &mut m, now);
            f.map(|f| f.severity)
        };
        assert_eq!(told(login(5), Now::Later), MEDIUM);
        assert_eq!(told(login(5), Now::Later), None);
        assert_eq!(told(login(6), Now::Later), MEDIUM, "another session");
        let job = || {
            let above = vec![
                p(9, 8, "/usr/bin/bash", "bash /srv/backup.sh"),
                p(8, 1, "/usr/sbin/cron", "/usr/sbin/CRON -f"),
            ];
            (above, Vec::new())
        };
        assert_eq!(told(job(), Now::Later), MEDIUM);
        assert_eq!(told(job(), Now::Later), None, "every night");
        assert_eq!(told(fpm(StartedBy::System), Now::Later), HIGH);
        assert_eq!(told(fpm(StartedBy::System), Now::Later), None);

        // What was there before, or may have been.
        for now in [Now::Learn, Now::First] {
            let mut m = old_memory();
            let f = judged(&curl, fpm(StartedBy::System), Some(AWS), &mut m, now);
            assert_eq!(f.map(|f| f.severity), MEDIUM.filter(|_| now == Now::First));
            let f = judged(&curl, fpm(StartedBy::System), Some(AWS), &mut m, Now::Later);
            assert!(f.is_none());
        }
        let mut m: Memory = serde_json::from_str(r#"{"learned":true}"#).unwrap();
        let f = judged(&curl, fpm(StartedBy::System), Some(AWS), &mut m, Now::Later);
        assert_eq!(f.map(|f| f.severity), MEDIUM, "an upgrade");
    }

    #[test]
    fn what_is_said() {
        let cmd = format!("curl -H X-aws-ec2-metadata-token: AQAEabc== {}", KEYS);
        let f = judged(
            &cmd,
            fpm(StartedBy::System),
            None,
            &mut old_memory(),
            Now::Later,
        );
        let f = super::super::tidy(f.unwrap());
        assert_eq!(
            f.title,
            "The service php-fpm8.4 asked for this machine's cloud credentials (AWS)"
        );
        let nothing_there = "Nothing shows that this machine is in that cloud";
        assert!(f.detail.contains(nothing_there));
        assert!(!format!("{:?}", f).contains("AQAE"), "{:?}", f);
        assert_eq!(f.evidence["service_pid"], "40");
        let f = judged(&cmd, login(5), Some(AWS), &mut old_memory(), Now::Later).unwrap();
        assert!(f.title.starts_with("curl asked"), "{}", f.title);
        assert!(!f.detail.contains(nothing_there));
        let f = judged(&cmd, login(5), None, &mut old_memory(), Now::Later).unwrap();
        assert!(f.detail.contains(nothing_there));
    }

    #[test]
    fn where_this_machine_is() {
        let on = |file: &str, says: &str| {
            cloud_of(|f| {
                if f == file {
                    format!("{}\n", says)
                } else {
                    String::new()
                }
            })
        };
        for (file, says, cloud) in [
            ("sys_vendor", "Amazon EC2", Some(AWS)),
            ("bios_version", "4.11.amazon", Some(AWS)),
            ("product_name", "Google Compute Engine", Some(GOOGLE)),
            (
                "chassis_asset_tag",
                "7783-7084-3265-9085-8269-3286-77",
                Some(AZURE),
            ),
            ("sys_vendor", "Alibaba Cloud", Some(ALIBABA)),
            ("sys_vendor", "Microsoft Corporation", None),
            ("sys_vendor", "QEMU", None),
            ("product_name", "Standard PC (Q35 + ICH9, 2009)", None),
        ] {
            assert_eq!(on(file, says), cloud, "{}", says);
        }
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("metadata.rs"), |r, t| {
            asks_for(t);
            number(t);
            metadata_service(t);
            fetches(&anything::process(r, "curl", t));
            fetches(&anything::process(r, "python3", &format!("-c {}", t)));
        });
        for h in ["", ".", "1.2.3.4.5", "0x", "4294967296", "1.99999999"] {
            assert_eq!(number(h), None, "{}", h);
        }
    }
}
