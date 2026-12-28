//! Failed logins per source, in a fixed amount of memory.
//!
//! What is counted comes from the auth log, and on hosts with a syslog
//! daemon any local user can write there. So nothing here may grow with it,
//! and a flood of made-up sources must not push out a real one.

use std::collections::HashMap;
use std::net::IpAddr;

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
    if let Ok(ip) = addr.parse::<IpAddr>() {
        // "::ffff:192.0.2.1" is 192.0.2.1.
        return ip.to_canonical().to_string();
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

/// How long the account names a source failed with are remembered.
const NAMES_SLOT_SECS: u64 = 3 * 3600;
const NAMES_SLOTS: usize = 8;
/// Account names kept for one source; for more, only their failures count.
const MAX_NAMES: usize = 32;
/// Sources whose account names are kept. With the most names, about 10 MB.
pub const MAX_NAMED_SOURCES: usize = 10_000;

/// Failures over the last day, in slots of three hours.
#[derive(Clone, Copy, Default)]
struct Day {
    slots: [u16; NAMES_SLOTS],
    latest: u32,
}

impl Day {
    /// Counted while the clock was far ahead: that would not end for as long.
    fn ahead(&self, now: u64) -> bool {
        self.latest > (now / NAMES_SLOT_SECS) as u32 + 2 * NAMES_SLOTS as u32
    }

    fn count(&self, now: u64) -> usize {
        if self.ahead(now) {
            return 0;
        }
        let slot = (now / NAMES_SLOT_SECS) as u32;
        (0..NAMES_SLOTS as u32)
            .filter_map(|back| self.latest.checked_sub(back))
            .filter(|s| s + NAMES_SLOTS as u32 > slot)
            .map(|s| usize::from(self.slots[s as usize % NAMES_SLOTS]))
            .sum()
    }

    fn add(&mut self, now: u64) {
        if self.ahead(now) {
            *self = Day::default();
        }
        let slot = ((now / NAMES_SLOT_SECS) as u32).max(self.latest);
        for s in (self.latest.saturating_add(1)..=slot)
            .rev()
            .take(NAMES_SLOTS)
        {
            self.slots[s as usize % NAMES_SLOTS] = 0;
        }
        self.latest = slot;
        let n = &mut self.slots[slot as usize % NAMES_SLOTS];
        *n = n.saturating_add(1);
    }

    /// Take over another's failures.
    fn merge(&mut self, other: &Day) {
        if other.latest > self.latest {
            let mine = std::mem::replace(self, *other);
            return self.merge(&mine);
        }
        for s in (0..NAMES_SLOTS as u32).filter_map(|back| other.latest.checked_sub(back)) {
            if s + NAMES_SLOTS as u32 > self.latest {
                let n = &mut self.slots[s as usize % NAMES_SLOTS];
                *n = n.saturating_add(other.slots[s as usize % NAMES_SLOTS]);
            }
        }
    }
}

/// The accounts one source failed to log in as.
#[derive(Default)]
struct Tried {
    /// Hashes of the names, the one tried last at the end.
    names: Vec<(u64, Day)>,
    /// Failures of names that are no longer kept.
    others: Day,
    seq: u64,
}

impl Tried {
    fn count(&self, now: u64) -> usize {
        self.others.count(now) + self.names.iter().map(|(_, d)| d.count(now)).sum::<usize>()
    }
}

/// What a source has failed at over the last day, as of one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Record {
    /// Different accounts it failed to log in as (at most `MAX_NAMES`).
    pub accounts: usize,
    pub attempts: usize,
    /// The account asked about is one of them.
    pub this_one: bool,
    /// Failures as that account alone.
    pub own: usize,
}

/// Which accounts each source failed to log in as. Someone guessing tries
/// several; a person who mistypes tries their own.
#[derive(Default)]
pub struct Accounts {
    sources: HashMap<IpAddr, Tried>,
    seq: u64,
}

fn name_id(user: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    user.hash(&mut h);
    h.finish()
}

impl Accounts {
    pub fn add(&mut self, ip: IpAddr, user: &str, now: u64) {
        if !self.sources.contains_key(&ip) && self.sources.len() >= MAX_NAMED_SOURCES {
            self.make_room(now);
        }
        self.seq += 1;
        let t = self.sources.entry(ip).or_default();
        t.seq = self.seq;
        let id = name_id(user);
        let mut day = match t.names.iter().position(|(n, _)| *n == id) {
            Some(i) => t.names.remove(i).1,
            None => Day::default(),
        };
        day.add(now);
        if t.names.len() >= MAX_NAMES {
            let (_, gone) = t.names.remove(0);
            t.others.merge(&gone);
        }
        t.names.push((id, day));
    }

    pub fn record(&self, ip: IpAddr, user: &str, now: u64) -> Record {
        let Some(t) = self.sources.get(&ip) else {
            return Record::default();
        };
        let id = name_id(user);
        let recent = t.names.iter().filter(|(_, d)| d.count(now) > 0);
        let own = recent.clone().find(|(n, _)| *n == id);
        let own = own.map_or(0, |(_, d)| d.count(now));
        Record {
            accounts: recent.count(),
            attempts: t.count(now),
            this_one: own > 0,
            own,
        }
    }

    /// This account got in: it had mistyped. Colleagues behind one address
    /// who each do that must not add up to someone guessing.
    pub fn forgive(&mut self, ip: IpAddr, user: &str) {
        if let Some(t) = self.sources.get_mut(&ip) {
            let id = name_id(user);
            t.names.retain(|(n, _)| *n != id);
        }
    }

    /// As for `Failures`: those with the fewest failures go first.
    fn make_room(&mut self, now: u64) {
        self.sources.retain(|_, t| t.count(now) > 0);
        if self.sources.len() < MAX_NAMED_SOURCES {
            return;
        }
        let mut rank: Vec<(usize, u64)> = self
            .sources
            .values()
            .map(|t| (t.count(now), t.seq))
            .collect();
        let (_, last, _) = rank.select_nth_unstable(MAX_NAMED_SOURCES / 10);
        let last = *last;
        self.sources.retain(|_, t| (t.count(now), t.seq) > last);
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
        assert_eq!(source_id("::ffff:198.51.100.7"), "198.51.100.7");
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

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn account_names_are_counted_for_a_day() {
        let mut a = Accounts::default();
        let src = ip("192.0.2.1");
        for (i, u) in ["alice", "bob", "alice", "root"].iter().enumerate() {
            a.add(src, u, T + i as u64);
        }
        let r = a.record(src, "bob", T + 10);
        assert_eq!((r.accounts, r.attempts, r.this_one), (3, 4, true));
        assert_eq!((r.own, a.record(src, "alice", T + 10).own), (1, 2));
        assert!(!a.record(src, "carol", T + 10).this_one);
        assert_eq!(a.record(ip("192.0.2.2"), "bob", T), Record::default());
        assert_eq!(a.record(src, "bob", T + 20 * 3600).attempts, 4);
        assert_eq!(a.record(src, "bob", T + 25 * 3600), Record::default());
        // Whoever gets in takes only their own failures away.
        a.forgive(src, "alice");
        let r = a.record(src, "alice", T + 10);
        assert_eq!((r.accounts, r.attempts, r.this_one), (2, 2, false));
        a.add(src, "bob", T - 90_000);
        assert_eq!(
            a.record(src, "bob", T).attempts,
            3,
            "the clock was set back"
        );
        // Counted while the clock was a year ahead: they would stay for one.
        a.add(src, "dave", T + 365 * 86_400);
        assert!(!a.record(src, "dave", T).this_one);
        a.add(src, "dave", T);
        assert!(a.record(src, "dave", T).this_one);
        assert!(!a.record(src, "dave", T + 90_000).this_one);
    }

    #[test]
    fn many_names_from_one_source_are_bounded_and_still_counted() {
        let mut a = Accounts::default();
        let src = ip("192.0.2.1");
        for i in 0..5_000u64 {
            a.add(src, &format!("u{}", i), T + i);
        }
        assert_eq!(a.sources[&src].names.len(), MAX_NAMES);
        let r = a.record(src, "u4999", T + 5_000);
        assert_eq!((r.accounts, r.attempts, r.this_one), (32, 5_000, true));
        assert_eq!(a.record(src, "x", T + 100_000).attempts, 0);
    }

    #[test]
    fn a_flood_of_made_up_sources_does_not_push_out_a_real_one() {
        let mut a = Accounts::default();
        let real = ip("203.0.113.66");
        for u in ["alice", "bob", "carol"] {
            a.add(real, u, T);
        }
        for i in 0..50_000u32 {
            let src = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            a.add(src, "root", T + 60);
            assert!(a.len() <= MAX_NAMED_SOURCES);
        }
        assert_eq!(a.record(real, "bob", T + 60).accounts, 3);
    }
}
