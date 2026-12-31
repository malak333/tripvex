//! What Proxmox VE logs about its web interface and API.
//!
//! The address of a request is only in the access.log of its web server. That
//! belongs to www-data, and until October 2026 a visitor without an account
//! could get made-up lines into it. That somebody signed in is in the journal,
//! from a daemon that runs as root, but there it has no address.

use std::net::IpAddr;

/// The web server's log.
pub const ACCESS_LOG: &str = "/var/log/pveproxy/access.log";

/// One request of somebody who is signed in.
#[derive(Debug, PartialEq)]
pub struct Request<'a> {
    pub ip: IpAddr,
    /// "root@pam", or "mon@pve!grafana" for an API token.
    pub user: &'a str,
    /// "31/12/2026:10:00:00 +0100"
    pub time: &'a str,
    pub method: &'a str,
    /// Without what follows a "?": that can hold secrets.
    pub path: &'a str,
    pub status: u16,
}

/// `::ffff:192.0.2.10 - root@pam [31/12/2026:10:00:00 +0100] "GET /x HTTP/1.1"
/// 200 1023`. None where nobody is signed in ("-"). What the client chose, the
/// request, comes after everything that says who it was.
pub fn request(line: &str) -> Option<Request<'_>> {
    let (ip, rest) = line.split_once(" - ")?;
    let (user, rest) = rest.split_once(" [")?;
    let (time, rest) = rest.split_once("] \"")?;
    let is_time = (20..=30).contains(&time.len())
        && time
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/:+- ".contains(&b));
    if !is_time || !is_user(user) {
        return None;
    }
    let (asked, answer) = rest.rsplit_once('"').unwrap_or((rest, ""));
    let mut asked = asked.split(' ');
    let method = asked.next().unwrap_or("");
    let path = asked.next().unwrap_or("");
    let status = answer.split_whitespace().next();
    Some(Request {
        ip: ip.parse::<IpAddr>().ok()?.to_canonical(),
        user,
        time,
        method,
        path: path.split('?').next().unwrap_or(""),
        status: status.and_then(|s| s.parse().ok()).unwrap_or(0),
    })
}

/// "name@realm", or "name@realm!token".
fn is_user(user: &str) -> bool {
    let Some((name, realm)) = user.rsplit_once('@') else {
        return false;
    };
    let word = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    let odd = |c: char| c.is_whitespace() || c.is_control() || ":/\"[]!".contains(c);
    let (realm, token) = match realm.split_once('!') {
        Some((realm, token)) => (realm, Some(token)),
        None => (realm, None),
    };
    user.len() <= 120
        && !name.is_empty()
        && !name.contains(odd)
        && word(realm)
        && token.is_none_or(word)
}

/// Why the journal does not name this user when they sign in, if so.
pub fn unnamed(user: &str) -> Option<&'static str> {
    if is_token(user) {
        return Some("not confirmed, because API tokens are logged nowhere else");
    }
    // (An "ö" is "\u00f6" there, and one odd byte in the web server's log.)
    let odd = !user.is_ascii();
    odd.then_some("not confirmed, because the system's journal writes this name in another way")
}

/// An API token: whoever uses one never signs in.
fn is_token(user: &str) -> bool {
    user.contains('!')
}

const SIGNED_IN: [&str; 2] = [
    "<root@pam> successful auth for user '",
    "<root@pam> successful openid auth for user '",
];

/// What the journal says when this user signs in, and again every quarter of
/// an hour while the web interface is open. ("root@pam" at the start is
/// always the same.)
pub fn says_signed_in(user: &str) -> impl Iterator<Item = String> + '_ {
    SIGNED_IN.iter().map(move |s| format!("{}{}'", s, user))
}

/// Who signed in, by such a message.
pub fn signed_in(message: &str) -> Option<&str> {
    let user = SIGNED_IN.iter().find_map(|s| message.strip_prefix(s))?;
    let user = user.trim_end().strip_suffix('\'')?;
    (is_user(user) && !is_token(user)).then_some(user)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIME: &str = "[31/12/2026:10:00:00 +0100]";

    #[test]
    fn requests() {
        let get = "\"GET /api2/json/nodes?x=secret HTTP/1.1\" 200 1023";
        let who = |s: &str| {
            let line = format!("{} {} {}", s, TIME, get);
            request(&line).map(|r| (r.user.to_string(), r.ip.to_string()))
        };
        for (s, user, ip) in [
            ("::ffff:192.0.2.10 - root@pam", "root@pam", "192.0.2.10"),
            (
                "2001:db8::7 - mon@pve!grafana",
                "mon@pve!grafana",
                "2001:db8::7",
            ),
            ("192.0.2.1 - a.b@corp@ad-1", "a.b@corp@ad-1", "192.0.2.1"),
        ] {
            assert_eq!(who(s), Some((user.into(), ip.into())));
        }
        for s in [
            "192.0.2.1 - -",
            "192.0.2.1 - root",
            "host.example.com - root@pam",
            "192.0.2.1 - x y@pam",
            "192.0.2.1 - @pam",
            "192.0.2.1 - a@pam!t!u",
            "192.0.2.1 - a@pam!",
            "192.0.2.1 - a!b@pam",
            "192.0.2.1 - a\"@pam",
            " - root@pam",
            "",
        ] {
            assert_eq!(who(s), None, "{:?}", s);
        }
        assert_eq!(who(&format!("192.0.2.1 - {}@pam", "x".repeat(200))), None);
        let line = format!("192.0.2.1 - root@pam {} {}", TIME, get);
        let r = request(&line).unwrap();
        assert_eq!((r.method, r.status), ("GET", 200));
        assert_eq!(r.time, "31/12/2026:10:00:00 +0100");
        assert_eq!(r.path, "/api2/json/nodes", "without the secret");
    }

    /// Whatever a client asks for, it does not say who it is.
    #[test]
    fn a_request_does_not_name_another() {
        let forged = format!("203.0.113.9 - root@pam {} \"GET / HTTP/1.1\" 200 1", TIME);
        for line in [
            format!("192.0.2.1 - - {} \"GET /{}", TIME, forged),
            format!("192.0.2.1 - - {} \"{}", TIME, forged),
            "192.0.2.1 - root@pam [GET /x] \"GET".into(),
        ] {
            assert_eq!(request(&line), None, "{}", line);
        }
        let line = format!("192.0.2.1 - mon@pve {} \"GET /\" 500 {}", TIME, forged);
        let r = request(&line).unwrap();
        assert_eq!((r.user, r.ip.to_string()), ("mon@pve", "192.0.2.1".into()));
        // Cut off, or no request at all.
        for asked in ["\"-\" 400 0", "\"GET", "\"\""] {
            let line = format!("192.0.2.1 - mon@pve {} {}", TIME, asked);
            assert_eq!(request(&line).unwrap().path, "", "{}", line);
        }
    }

    #[test]
    fn sign_ins() {
        for user in ["root@pam", "x@sso"] {
            for m in says_signed_in(user) {
                assert_eq!(signed_in(&m), Some(user));
                assert_eq!(signed_in(&format!("{}\n", m)), Some(user));
            }
        }
        for no in [
            "successful auth for user 'root@pam'",
            "<root@pam> end task UPID: successful auth for user 'root@pam'",
            "<root@pam> successful auth for user 'a' b@pam'",
            "<root@pam> successful auth for user 'root@pam!x'",
            "authentication failure; rhost=192.0.2.1 user=root@pam msg=x",
        ] {
            assert_eq!(signed_in(no), None, "{}", no);
        }
    }
}
