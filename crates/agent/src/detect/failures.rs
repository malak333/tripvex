//! Failed logins per source, in a fixed amount of memory.
//!
//! What is counted comes from the auth log, and on hosts with a syslog
//! daemon any local user can write there. So nothing here may grow with it,
//! and a flood of made-up sources must not push out a real one.

use std::collections::HashMap;

/// Failures older than this no longer count.
pub const WINDOW_SECS: u64 = 600;
const SLOT_SECS: u64 = 10;
const SLOTS: usize = (WINDOW_SECS / SLOT_SECS) as usize;

/// Sources kept. With the longest names, about 10 MB.
pub const MAX_SOURCES: usize = 20_000;

/// The source of a failure whose log line names no valid one: counted all
/// the same, together with every other such failure.
pub const UNREADABLE: &str = "(unreadable source)";

/// One source's failures, in slots of ten seconds.
struct Source {
    slots: [u16; SLOTS],
    /// The slot (time / SLOT_SECS) of the latest failure.
    latest: u64,
    /// Order of arrival, for sources as good as each other.
    seq: u64,
    /// When this source was last reported, 0 = never.
    reported: u64,
}

impl Source {
    fn count(&self, now: u64) -> usize {
        let slot = now / SLOT_SECS;
        (0..SLOTS as u64)
            .filter_map(|back| self.latest.checked_sub(back))
            .filter(|s| s + SLOTS as u64 > slot)
            .map(|s| usize::from(self.slots[(s % SLOTS as u64) as usize]))
            .sum()
    }

    fn add(&mut self, now: u64) {
        // A clock set back does not move the slots back.
        let slot = (now / SLOT_SECS).max(self.latest);
        for s in (self.latest + 1..=slot).rev().take(SLOTS) {
            self.slots[(s % SLOTS as u64) as usize] = 0;
        }
        self.latest = slot;
        let n = &mut self.slots[(slot % SLOTS as u64) as usize];
        *n = n.saturating_add(1);
    }
}

#[derive(Default)]
pub struct Failures {
    sources: HashMap<String, Source>,
    seq: u64,
    /// When sources that still counted last had to go.
    crowded: u64,
}

/// The source as it is counted: an address or a host name, as sshd logs
/// them. Anything else can only be made up, and might be of any length.
pub fn source_id(raw: &str) -> String {
    // "fe80::1%eth0": the interface is not part of who it is.
    let addr = raw.split_once('%').map_or(raw, |(a, _)| a);
    if let Ok(ip) = addr.parse::<std::net::IpAddr>() {
        return ip.to_string();
    }
    let name = raw.len() <= 253
        && !raw.is_empty()
        && raw.split('.').all(|l| l.len() <= 63)
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    if name {
        raw.to_ascii_lowercase()
    } else {
        UNREADABLE.to_string()
    }
}

impl Failures {
    /// Failures from this source within the window.
    pub fn count(&self, source: &str, now: u64) -> usize {
        self.sources
            .get(&source_id(source))
            .map_or(0, |s| s.count(now))
    }

    /// One more failure; returns how many there are now.
    pub fn add(&mut self, source: &str, now: u64) -> usize {
        let id = source_id(source);
        if !self.sources.contains_key(&id) && self.sources.len() >= MAX_SOURCES {
            self.make_room(now);
        }
        self.seq += 1;
        let s = self.sources.entry(id).or_insert_with(|| Source {
            slots: [0; SLOTS],
            latest: now / SLOT_SECS,
            seq: 0,
            reported: 0,
        });
        s.seq = self.seq;
        s.add(now);
        s.count(now)
    }

    /// Forget sources with nothing in the window; if that is not enough, the
    /// tenth with the fewest failures, those heard from longest ago first. A
    /// flood of made-up sources mostly pushes out its own, and one that is
    /// really guessing passwords stays: it has more failures than they do.
    fn make_room(&mut self, now: u64) {
        self.sources.retain(|_, s| s.count(now) > 0);
        if self.sources.len() < MAX_SOURCES {
            return;
        }
        self.crowded = now;
        let mut rank: Vec<(usize, u64)> = self
            .sources
            .values()
            .map(|s| (s.count(now), s.seq))
            .collect();
        let (_, last, _) = rank.select_nth_unstable(MAX_SOURCES / 10);
        let last = *last;
        self.sources.retain(|_, s| (s.count(now), s.seq) > last);
    }

    /// True once per window: this source should be reported now.
    pub fn report(&mut self, source: &str, now: u64) -> bool {
        match self.sources.get_mut(&source_id(source)) {
            Some(s) if s.reported == 0 || now.saturating_sub(s.reported) > WINDOW_SECS => {
                s.reported = now;
                true
            }
            _ => false,
        }
    }

    /// Sources had to be forgotten within the last window: so many at once
    /// is an attack from many machines, or someone filling the log.
    pub fn crowded(&self, now: u64) -> bool {
        self.crowded != 0 && now.saturating_sub(self.crowded) <= WINDOW_SECS
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.sources.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_800_000_000;

    #[test]
    fn failures_count_for_ten_minutes() {
        let mut f = Failures::default();
        for i in 0..5 {
            f.add("192.0.2.1", T + i * 100);
        }
        assert_eq!(f.count("192.0.2.1", T + 400), 5);
        assert_eq!(f.count("192.0.2.1", T + 580), 5);
        assert_eq!(f.count("192.0.2.1", T + 601), 4);
        assert_eq!(f.count("192.0.2.1", T + 1001), 0);
        // Slots used again after a long pause start at nothing.
        assert_eq!(f.add("192.0.2.1", T + 5000), 1);
        assert_eq!(f.add("192.0.2.1", T + 4000), 2, "the clock was set back");
        assert_eq!(f.count("192.0.2.2", T), 0);
    }

    #[test]
    fn a_source_is_reported_once_a_window() {
        let mut f = Failures::default();
        f.add("192.0.2.1", T);
        assert!(f.report("192.0.2.1", T));
        assert!(!f.report("192.0.2.1", T + 600));
        assert!(f.report("192.0.2.1", T + 601));
        assert!(!f.report("192.0.2.9", T), "never failed");
    }

    #[test]
    fn sources_that_are_no_address_or_name_count_together() {
        assert_eq!(source_id("198.51.100.7"), "198.51.100.7");
        assert_eq!(source_id("2001:DB8:0::7"), "2001:db8::7");
        assert_eq!(source_id("fe80::1%eth0"), "fe80::1");
        assert_eq!(source_id("Host-1.example.com"), "host-1.example.com");
        assert_eq!(source_id("UNKNOWN"), "unknown", "what sshd writes");
        let long = "a".repeat(300);
        for bad in ["", "a b", "x;y", "h\u{f6}st", "<script>", long.as_str()] {
            assert_eq!(source_id(bad), UNREADABLE, "{:?}", bad);
        }
        let mut f = Failures::default();
        for i in 0..50 {
            f.add(&format!("{}{}", long, i), T);
        }
        assert_eq!((f.len(), f.count("x;y", T)), (1, 50));
    }

    /// The flood starts first, fills the table over and over, and the real
    /// attacker fails only once in every 5,000 lines of it.
    #[test]
    fn a_flood_of_sources_is_bounded_and_hides_nobody() {
        let mut f = Failures::default();
        let real = "203.0.113.66";
        let mut seen = 0;
        for i in 0..100_000u32 {
            let ip = std::net::Ipv4Addr::from(0x0a00_0000 + i);
            f.add(&ip.to_string(), T + u64::from(i) / 1000);
            if i % 5_000 == 4_999 {
                seen = f.add(real, T + u64::from(i) / 1000);
            }
            assert!(f.len() <= MAX_SOURCES);
        }
        assert_eq!(seen, 20);
        assert!(f.crowded(T + 100));
        assert!(!f.crowded(T + 1000));
        assert!(!Failures::default().crowded(T));
    }

    /// Made-up sources that each fail a few times do not outrank it either.
    #[test]
    fn a_flood_that_repeats_itself_does_not_hide_more_failures() {
        let mut f = Failures::default();
        let real = "203.0.113.66";
        for _ in 0..10 {
            f.add(real, T);
        }
        for i in 0..40_000u32 {
            let ip = std::net::Ipv4Addr::from(0x0a00_0000 + i).to_string();
            for _ in 0..4 {
                f.add(&ip, T + 60);
            }
        }
        assert_eq!(f.count(real, T + 60), 10);
    }
}
