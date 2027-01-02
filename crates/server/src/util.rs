//! Small helpers: logging, time formatting, constant-time comparison.

use tripvex_common::sha256_hex;

/// RFC 3339 UTC timestamp for a Unix time in seconds.
pub fn rfc3339(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let rem = ts % 86_400;
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

static JSON_LOGS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Switch log output to one JSON object per line (`server.log_format`).
pub fn set_json_logs(on: bool) {
    JSON_LOGS.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn log_line(level: &str, msg: &str) {
    let ts = rfc3339(crate::clock::own());
    // Logs go to stderr (journald and container runtimes collect it), so a
    // command's real output on stdout stays clean for scripts.
    if JSON_LOGS.load(std::sync::atomic::Ordering::Relaxed) {
        eprintln!(
            "{}",
            serde_json::json!({ "ts": ts, "level": level.to_ascii_lowercase(), "msg": msg })
        );
        return;
    }
    // Keep log lines single-line even when they embed untrusted text.
    let clean: String = msg
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    eprintln!("{} {:5} {}", ts, level, clean);
}

/// Tell systemd about the service state (`Type=notify`, `WatchdogSec=`).
/// A no-op when not started by systemd.
pub fn sd_notify(state: &str) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::net::UnixDatagram;
        let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
            return;
        };
        let Ok(sock) = UnixDatagram::unbound() else {
            return;
        };
        let bytes = path.as_encoded_bytes();
        let _ = if let Some(abstract_name) = bytes.strip_prefix(b"@") {
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(abstract_name)
                .and_then(|a| sock.send_to_addr(state.as_bytes(), &a))
        } else {
            sock.send_to(state.as_bytes(), std::path::Path::new(&path))
        };
    }
    #[cfg(not(target_os = "linux"))]
    let _ = state;
}

/// Watchdog interval requested by systemd, if any.
pub fn watchdog_interval() -> Option<std::time::Duration> {
    let usec: u64 = std::env::var("WATCHDOG_USEC").ok()?.parse().ok()?;
    if let Ok(pid) = std::env::var("WATCHDOG_PID") {
        if pid.parse::<u32>().ok()? != std::process::id() {
            return None;
        }
    }
    Some(std::time::Duration::from_micros(usec / 2))
}

#[macro_export]
macro_rules! info {
    ($($a:tt)*) => { $crate::util::log_line("INFO", &format!($($a)*)) };
}
#[macro_export]
macro_rules! warn {
    ($($a:tt)*) => { $crate::util::log_line("WARN", &format!($($a)*)) };
}
#[macro_export]
macro_rules! error {
    ($($a:tt)*) => { $crate::util::log_line("ERROR", &format!($($a)*)) };
}

/// Constant-time string equality (compares SHA-256 digests so that neither
/// length nor content leaks through timing).
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (ha, hb) = (sha256_hex(a.as_bytes()), sha256_hex(b.as_bytes()));
    ha.bytes()
        .zip(hb.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Who an address stands for when connections or requests are counted: an
/// IPv6 host usually has a whole /64 to choose from.
pub fn network(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip.to_canonical() {
        std::net::IpAddr::V6(v6) => {
            std::net::Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64)).into()
        }
        v4 => v4,
    }
}

/// Text from a host, safe to show on a terminal: control characters, and
/// those that reorder or hide text, are written as escapes.
pub fn printable(s: &str) -> String {
    let hides = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
    };
    s.chars()
        .flat_map(|c| {
            let (plain, escaped) = if hides(c) {
                (None, Some(c.escape_unicode()))
            } else {
                (Some(c), None)
            };
            plain.into_iter().chain(escaped.into_iter().flatten())
        })
        .collect()
}

/// `s` as one word of a shell command an operator may copy: agents choose
/// their own ids.
pub fn shell_word(s: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "._:@%+=/-".contains(c);
    if !s.is_empty() && s.chars().all(plain) {
        return s.to_string();
    }
    format!("'{}'", printable(s).replace('\'', "'\\''"))
}

/// Truncate to at most `max` characters, marking the cut.
pub fn trunc(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub fn random_token() -> Result<String, String> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| format!("os random source: {}", e))?;
    Ok(tripvex_common::hex(&b))
}

/// For a number that must not come twice, also if the database is restored
/// from a backup in between: it is the last one or `from`, whichever is
/// greater, plus `step`. (`step` also differs each time: if the clock was once
/// ahead, `from` stays below the last one for a while.)
pub struct Fresh {
    pub from: u64,
    pub step: u64,
}

pub fn fresh(now: u64) -> Result<Fresh, String> {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).map_err(|e| format!("os random source: {}", e))?;
    Ok(Fresh {
        from: now * 1_000_000,
        // (At least so many: a server of an older version may be counting on
        // from the last one at the same time.)
        step: 1000 + u64::from_le_bytes(b) % 1_000_000,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_format() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn text_from_hosts_is_harmless_on_a_terminal() {
        assert_eq!(printable("web-01 (käse)"), "web-01 (käse)");
        assert_eq!(printable("a\u{1b}[2Jb\nc"), "a\\u{1b}[2Jb\\u{a}c");
        assert_eq!(printable("x\u{202e}y"), "x\\u{202e}y");
        assert_eq!(shell_word("web-01.example.com"), "web-01.example.com");
        assert_eq!(shell_word("a; reboot"), "'a; reboot'");
        assert_eq!(shell_word("a'$(id)"), "'a'\\''$(id)'");
    }

    #[test]
    fn compare_and_truncate() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "abcd"));
        assert_eq!(trunc("hello", 10), "hello");
        assert_eq!(trunc("hello world", 6).chars().count(), 6);
    }
}
