//! Lengths of time, as people write and read them.

const UNITS: [(u64, char, &str); 4] = [
    (86_400, 'd', "day"),
    (3600, 'h', "hour"),
    (60, 'm', "minute"),
    (1, 's', "second"),
];

/// "90m", "2h", "1d" or "1h30m" in seconds. `None` for anything else, a bare
/// number included: nobody should have to guess its unit.
pub fn parse(s: &str) -> Option<u64> {
    let mut rest = s.trim();
    let mut total: u64 = 0;
    let mut above = u64::MAX;
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit())?;
        let n: u64 = rest[..digits].parse().ok()?;
        rest = rest[digits..].trim_start();
        let letter = rest.chars().next()?;
        let (unit, ..) = UNITS.into_iter().find(|(_, l, _)| *l == letter)?;
        // Each unit once, the largest first.
        if unit >= above {
            return None;
        }
        above = unit;
        total = total.checked_add(n.checked_mul(unit)?)?;
        rest = rest[1..].trim_start();
    }
    (above != u64::MAX).then_some(total)
}

/// "2 hours", "1 hour 30 minutes": the two largest units, rounded down.
/// Seconds only for less than two minutes.
pub fn words(secs: u64) -> String {
    if secs < 120 {
        return count(secs, "second");
    }
    let mut out = Vec::new();
    let mut left = secs;
    for (unit, _, name) in &UNITS[..3] {
        let n = left / unit;
        left %= unit;
        if n > 0 {
            out.push(count(n, name));
        }
        if out.len() == 2 || (n == 0 && !out.is_empty()) {
            break;
        }
    }
    out.join(" ")
}

fn count(n: u64, what: &str) -> String {
    format!("{} {}{}", n, what, if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_of_time_are_read() {
        for (s, secs) in [
            ("45s", 45),
            ("90m", 5400),
            (" 2h ", 7200),
            ("1h30m", 5400),
            ("1d 12h", 129_600),
            ("0h", 0),
        ] {
            assert_eq!(parse(s), Some(secs), "{}", s);
        }
        for s in [
            "",
            " ",
            "2",
            "h",
            "2 hours",
            "-2h",
            "1.5h",
            "30m1h",
            "1h1h",
            "2w",
            "ü",
            "2é",
            "99999999999999999999d",
            "999999999999999999d",
        ] {
            assert_eq!(parse(s), None, "{}", s);
        }
    }

    #[test]
    fn lengths_of_time_are_told() {
        for (secs, s) in [
            (0, "0 seconds"),
            (1, "1 second"),
            (119, "119 seconds"),
            (120, "2 minutes"),
            (959, "15 minutes"),
            (3600, "1 hour"),
            (5400, "1 hour 30 minutes"),
            (90_000, "1 day 1 hour"),
            (86_460, "1 day"),
            (604_800, "7 days"),
        ] {
            assert_eq!(words(secs), s);
        }
    }
}
