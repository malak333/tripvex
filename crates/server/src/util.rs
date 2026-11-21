//! Small helpers: logging, time formatting, constant-time comparison.

use excubitor_common::sha256_hex;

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

pub fn log_line(level: &str, msg: &str) {
    // Keep log lines single-line even when they embed untrusted text.
    let clean: String = msg
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    println!("{} {:5} {}", rfc3339(excubitor_common::now()), level, clean);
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
    Ok(excubitor_common::hex(&b))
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
    fn compare_and_truncate() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "abcd"));
        assert_eq!(trunc("hello", 10), "hello");
        assert_eq!(trunc("hello world", 6).chars().count(), 6);
    }
}
