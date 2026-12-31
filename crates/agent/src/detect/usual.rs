//! Where each account signs in from, and when it last did: enough to tell
//! that one turns up from somewhere else, or after a long time.
//!
//! Only successful sign-ins get here. Where they are read from a syslog file
//! any local user can write some, so nothing here grows with them, and what
//! was made up in a day does not push out what is true for longer.
//!
//! The address of a sign-in to Proxmox VE is only in the log of its web server,
//! which is not root's and which a visitor could once write to. Such accounts
//! are `heard` of: however many places they are said to come from, that makes
//! the rule about them rare but never silent, and they have limits of their
//! own.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Before an account is judged: days since it first came, and on how many of
/// them it did.
const LEARN_DAYS: u32 = 14;
const SETTLED_DAYS: u32 = 5;
/// ... and it came back to each of its networks this often, on average.
const RETURNS: u32 = 3;
/// An account that had this many new networks in as many days changes all the
/// time.
const CHANGES: usize = 3;
const CHANGES_DAYS: u32 = 45;
/// One that is only heard of is then still reported this often.
const HEARD_DAYS: u32 = 30;
/// A network is forgotten after this long.
const KEEP_DAYS: u32 = 180;
/// So is an account that is not one of this host's.
const KEEP_ACCOUNT_DAYS: u32 = 400;
/// Not used for this long: an account nobody thinks of.
const UNUSED_DAYS: u32 = 60;
/// Days without the agent after which nothing is known of the time before...
const LOST_DAYS: u32 = 30;
/// ... and after which it cannot say that an account was not used.
const GAP_DAYS: u32 = 2;
/// Findings in seven days, on one host; and how many of them about accounts
/// that were only heard of.
const A_WEEK: usize = 5;
const A_WEEK_HEARD: usize = 3;

const MAX_ACCOUNTS: usize = 500;
/// Of which these at most are local ones that never came.
const MAX_LOCAL: usize = 300;
/// And these at most only heard of.
const MAX_HEARD: usize = 100;
const MAX_NETS: usize = 12;

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
struct Net {
    /// "192.0.2.0/24"
    net: String,
    last: u32,
    days: u32,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
struct Account {
    /// The day it was first heard of, and the last day it signed in (0:
    /// never).
    first: u32,
    last: u32,
    /// On how many days it did.
    days: u32,
    nets: Vec<Net>,
    /// The days of the last few times that a network was new, once it had
    /// been known for a while.
    moved: Vec<u32>,
    /// It is in this host's /etc/passwd.
    local: bool,
    /// Where it comes from is known only from a log that is not root's.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    heard: bool,
    /// The day of the last finding about it.
    told: u32,
}

/// All of them, as part of the agent's state. Days are days since 1970.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Usual {
    /// Since when sign-ins are watched (0: not yet), and since when without
    /// a pause.
    since: u32,
    steady: u32,
    /// The last day the agent was there.
    seen: u32,
    accounts: BTreeMap<String, Account>,
    /// The days of the last findings.
    told: Vec<u32>,
    #[serde(skip)]
    changed: bool,
}

/// What is unusual about a sign-in.
#[derive(Default, Debug, Clone, PartialEq)]
pub struct Odd {
    /// The network it never came from.
    pub network: Option<String>,
    /// Those it does come from, the latest first.
    pub usual: Vec<String>,
    pub days: u32,
    /// Not used for this many days.
    pub unused: Option<u32>,
}

impl Odd {
    pub fn evidence(&self) -> Vec<(&'static str, String)> {
        let mut ev = Vec::new();
        if let Some(n) = &self.network {
            let none = self.usual.is_empty().then(|| "none".to_string());
            ev.push(("new_network", n.clone()));
            ev.push((
                "usual_networks",
                none.unwrap_or_else(|| self.usual.join(", ")),
            ));
            ev.push(("days_seen", self.days.to_string()));
        }
        if let Some(d) = self.unused {
            ev.push(("unused_days", d.to_string()));
        }
        ev
    }

    /// What a finding about it says.
    pub fn detail(&self) -> String {
        if let Some(d) = self.unused {
            return format!("In the {} days before, the agent saw no login with it. Intruders look for accounts that nobody misses: those of people who left, old test and service accounts. A job that runs a few times a year looks the same.", d);
        }
        let from = if self.usual.is_empty() {
            "only at the machine itself, or from places the log does not name".to_string()
        } else {
            format!("from {}", self.usual.join(", "))
        };
        let new = self.network.as_deref().unwrap_or("This one");
        format!("On the {} days that this account logged in while the agent watched, it came {}. {} is new. Most often that is travel, a new internet provider or a VPN. It is also what a stolen password or key looks like, so ask the owner.", self.days, from, new)
    }
}

/// The day, unless the clock has not been set.
pub fn day(now: u64) -> Option<u32> {
    (now >= super::CLOCK_SANE).then_some((now / 86_400) as u32)
}

/// Tailscale gives each device any address of these, and one of
/// fd7a:115c:a1e0::/48 as well.
const TAILSCALE: &str = "100.64.0.0/10";

/// Where an address belongs: about as much as one site or one home has.
pub fn network(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let [x, y, z, _] = a.octets();
            if x == 100 && y & 0xc0 == 64 {
                return TAILSCALE.into();
            }
            format!("{}.{}.{}.0/24", x, y, z)
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            if s[0] & 0xffc0 == 0xfe80 {
                return "fe80::/10".into();
            }
            if s[..3] == [0xfd7a, 0x115c, 0xa1e0] {
                return TAILSCALE.into();
            }
            let n = std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3] & 0xff00, 0, 0, 0, 0);
            format!("{}/56", n)
        }
    }
}

/// The part of the provider's that a changing home address stays in, half of
/// the time. None for networks inside an organisation: there the next one is
/// somewhere else.
fn wider(net: &str) -> Option<String> {
    let (ip, bits) = net.split_once('/')?;
    match (ip.parse().ok()?, bits) {
        (IpAddr::V4(a), "24") if !a.is_private() && !a.is_link_local() => {
            let [x, y, ..] = a.octets();
            Some(format!("{}.{}.0.0/16", x, y))
        }
        (IpAddr::V6(a), "56") if a.segments()[0] & 0xfe00 != 0xfc00 => {
            let s = a.segments();
            let n = std::net::Ipv6Addr::new(s[0], s[1], 0, 0, 0, 0, 0, 0);
            Some(format!("{}/32", n))
        }
        _ => None,
    }
}

/// May this make room for a new one? Not what came on more than a few days: a
/// flood would push out what is true. And not today's, or each one made up in a
/// day would be worth a write.
fn passing(days: u32, last: u32, today: u32) -> bool {
    days <= SETTLED_DAYS && last < today
}

impl Net {
    /// (`net` as `network` gives it.)
    fn has(&self, net: &str) -> bool {
        self.net == net || wider(net).is_some_and(|w| w == self.net)
    }
}

impl Account {
    fn knows(&self, net: &str, today: u32) -> bool {
        self.nets
            .iter()
            .any(|n| n.has(net) && n.last + KEEP_DAYS >= today)
    }

    /// Does it mean anything that it comes from a new network?
    fn settled(&self, today: u32) -> bool {
        let nets = self.nets.iter().filter(|n| n.last + KEEP_DAYS >= today);
        let moved = self.moved.iter().filter(|d| **d + CHANGES_DAYS > today);
        let moves = moved.count() >= CHANGES;
        let judged = if self.heard {
            !moves || self.told + HEARD_DAYS <= today
        } else {
            !moves && self.days >= RETURNS * nets.count() as u32
        };
        today >= self.first + LEARN_DAYS && self.days >= SETTLED_DAYS && judged
    }

    fn note(&mut self, net: Option<&str>, today: u32) -> bool {
        let mut changed = self.last != today;
        if changed {
            self.last = today;
            self.days += 1;
        }
        let Some(net) = net else {
            return changed;
        };
        self.nets.retain(|n| n.last + KEEP_DAYS >= today);
        if let Some(n) = self.nets.iter_mut().find(|n| n.has(net)) {
            if n.last != today {
                n.last = today;
                n.days += 1;
                changed = true;
            }
            return changed;
        }
        // Kept apart from the networks: making room must not make an account
        // that changes all the time look settled.
        self.moved.retain(|d| *d + CHANGES_DAYS > today);
        let full = self.moved.len() >= CHANGES;
        let known = today >= self.first + LEARN_DAYS;
        // (Hearsay: what is made up in a day is one change.)
        let again = self.heard && self.moved.last() == Some(&today);
        if known && !again && !(full && self.moved[0] == today) {
            // The latest few. (All of them today's: another adds nothing.)
            if full {
                self.moved.remove(0);
            }
            self.moved.push(today);
            changed = true;
        }
        // A second one of the same provider's: it is a line whose address
        // changes.
        let wide = wider(net);
        let same = |n: &&mut Net| wide.is_some() && wider(&n.net) == wide;
        if let (Some(n), Some(w)) = (self.nets.iter_mut().find(same), &wide) {
            *n = Net {
                net: w.clone(),
                last: today,
                days: n.days + u32::from(n.last != today),
            };
            return true;
        }
        if self.nets.len() >= MAX_NETS {
            let old = self.nets.iter().enumerate();
            let old = old.filter(|(_, n)| passing(n.days, n.last, today));
            let Some((i, _)) = old.min_by_key(|(_, n)| (n.days, n.last)) else {
                return changed;
            };
            self.nets.remove(i);
        }
        self.nets.push(Net {
            net: net.into(),
            last: today,
            days: 1,
        });
        true
    }
}

impl Usual {
    /// Call once a pass. True when a new day has begun: then tell `locals`.
    pub fn wake(&mut self, today: u32) -> bool {
        if self.seen == today {
            return false;
        }
        // (A clock that was wrong: what was learned by it is as well.)
        let gap = today.saturating_sub(self.seen);
        if self.since == 0 || gap > LOST_DAYS || self.since > today {
            *self = Usual {
                accounts: std::mem::take(&mut self.accounts),
                since: today,
                steady: today,
                ..Default::default()
            };
            for a in self.accounts.values_mut() {
                a.first = today;
                a.last = a.last.min(today);
                a.days = a.days.min(SETTLED_DAYS);
                a.moved.clear();
                a.told = 0;
                a.nets.iter_mut().for_each(|n| n.last = n.last.min(today));
            }
        } else if gap > GAP_DAYS || self.steady > today {
            self.steady = today;
        }
        self.seen = today;
        self.changed = true;
        true
    }

    /// The accounts of this host that somebody can log in to: one that never
    /// did is to be known when it does.
    pub fn locals(&mut self, names: impl Iterator<Item = String>, today: u32) {
        for a in self.accounts.values_mut() {
            a.local = false;
        }
        for n in names.take(MAX_LOCAL) {
            let a = self.accounts.entry(n).or_insert_with(|| Account {
                first: today,
                ..Default::default()
            });
            a.local = true;
        }
        self.accounts
            .retain(|_, a| a.local || (a.days > 0 && a.last + KEEP_ACCOUNT_DAYS >= today));
        self.changed = true;
    }

    /// Has this account come from there before?
    pub fn knows(&self, account: &str, net: &str, today: u32) -> bool {
        let a = self.accounts.get(account);
        a.is_some_and(|a| a.knows(net, today))
    }

    /// `net`: None where the address is not known.
    pub fn odd(&self, account: &str, net: Option<&str>, today: u32) -> Option<Odd> {
        let a = self.accounts.get(account).filter(|_| self.since != 0)?;
        let idle = today.saturating_sub(a.last.max(a.first).max(self.steady));
        let unused = Some(idle).filter(|d| *d >= UNUSED_DAYS);
        let network = net.filter(|n| !a.knows(n, today) && a.settled(today));
        if unused.is_none() && network.is_none() {
            return None;
        }
        let mut nets: Vec<&Net> = a
            .nets
            .iter()
            .filter(|n| n.last + KEEP_DAYS >= today)
            .collect();
        nets.sort_by_key(|n| std::cmp::Reverse((n.last, n.days)));
        Some(Odd {
            network: network.map(str::to_string),
            usual: nets.iter().take(5).map(|n| n.net.clone()).collect(),
            days: a.days,
            unused,
        })
    }

    /// It signed in. `heard`: a log that is not root's says from where.
    pub fn note(&mut self, account: &str, net: Option<&str>, today: u32, heard: bool) {
        if self.since == 0 || account.is_empty() || account.len() > 160 {
            return;
        }
        if !self.accounts.contains_key(account) {
            let others = self.accounts.values().filter(|a| a.heard);
            if self.accounts.len() >= MAX_ACCOUNTS || heard && others.count() >= MAX_HEARD {
                // This host's own accounts stay, and what is certain does.
                let gone = self
                    .accounts
                    .iter()
                    .filter(|(_, a)| !a.local && (a.heard || !heard))
                    .filter(|(_, a)| passing(a.days, a.last, today))
                    .min_by_key(|(_, a)| (a.days, a.last))
                    .map(|(n, _)| n.clone());
                let Some(gone) = gone else {
                    return;
                };
                self.accounts.remove(&gone);
            }
            let new = Account {
                first: today,
                heard,
                ..Default::default()
            };
            self.accounts.insert(account.into(), new);
        }
        if let Some(a) = self.accounts.get_mut(account) {
            self.changed |= a.note(net, today);
        }
    }

    /// One more finding, about this account: is it the last one for now? None
    /// if there were enough of them in seven days.
    pub fn tell(&mut self, account: &str, today: u32) -> Option<bool> {
        self.told.retain(|d| *d <= today && *d + 7 > today);
        let a = self.accounts.get_mut(account)?;
        let most = if a.heard { A_WEEK_HEARD } else { A_WEEK };
        if self.told.len() >= most {
            return None;
        }
        a.told = today;
        self.told.push(today);
        self.changed = true;
        Some(self.told.len() == most)
    }

    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: u32 = 20_800;

    fn n(ip: &str) -> String {
        network(ip.parse().unwrap())
    }

    fn watching() -> Usual {
        let mut u = Usual::default();
        assert!(u.wake(D));
        u
    }

    impl Usual {
        fn came(&mut self, account: &str, net: &str, day: u32) {
            self.note(account, Some(net), day, false);
        }

        /// Would it be reported that alice comes from there?
        fn new_to_alice(&self, net: &str, day: u32) -> bool {
            self.odd("alice", Some(net), day)
                .is_some_and(|o| o.network.is_some())
        }
    }

    /// alice, every day from the office.
    fn settled(days: u32) -> Usual {
        let mut u = watching();
        for d in D..D + days {
            u.wake(d);
            u.came("alice", "192.0.2.0/24", d);
        }
        u
    }

    #[test]
    fn networks() {
        for (ip, net) in [
            ("192.0.2.9", "192.0.2.0/24"),
            ("::ffff:192.0.2.9", "192.0.2.0/24"),
            ("10.1.2.3", "10.1.2.0/24"),
            ("2001:db8:1:2ff::1", "2001:db8:1:200::/56"),
            ("fe80::1", "fe80::/10"),
            ("100.101.102.103", "100.64.0.0/10"),
            ("100.128.0.1", "100.128.0.0/24"),
            ("fd7a:115c:a1e0:ab12::1", "100.64.0.0/10"),
            ("fd7a:115c:a1e0::2:3", "100.64.0.0/10"),
            ("fd7a:115c:a1e1::1", "fd7a:115c:a1e1::/56"),
        ] {
            assert_eq!(n(ip), net);
        }
        assert_eq!(wider("203.0.113.0/24").unwrap(), "203.0.0.0/16");
        assert_eq!(wider("2001:db8:1:200::/56").unwrap(), "2001:db8::/32");
        for w in [
            "10.1.2.0/24",
            "192.168.1.0/24",
            "fd00:1::/56",
            "fe80::/10",
            "100.64.0.0/10",
            "203.0.0.0/16",
        ] {
            assert_eq!(wider(w), None, "{}", w);
        }
    }

    #[test]
    fn learns_then_reports_once() {
        let other = n("203.0.113.9");
        assert!(!settled(14).new_to_alice(&other, D + 13));
        let mut u = settled(15);
        let o = u.odd("alice", Some(&other), D + 14).unwrap();
        assert_eq!(o.network.as_deref(), Some("203.0.113.0/24"));
        assert_eq!((o.usual, o.days), (vec!["192.0.2.0/24".to_string()], 15));
        u.came("alice", &other, D + 14);
        assert!(!u.new_to_alice(&n("203.0.113.77"), D + 14));
        assert!(!u.new_to_alice(&other, D + 14 + KEEP_DAYS));
        assert!(u.new_to_alice(&other, D + 15 + KEEP_DAYS), "forgotten");
        assert_eq!(u.odd("bob", Some(&other), D + 14), None, "not known at all");
        assert_eq!(Usual::default().odd("alice", Some(&other), D), None);
    }

    /// Few days, or hardly twice from the same place: that says nothing.
    #[test]
    fn an_account_without_habits() {
        let mut u = watching();
        for d in D..D + 60 {
            u.wake(d);
            if d % 20 == 0 {
                u.came("alice", "192.0.2.0/24", d);
            }
            // (All of them in the time in which everything is learned.)
            u.came("ci", &format!("10.1.{}.0/24", d.min(D + 13) % 7), d);
        }
        assert!(!u.new_to_alice("203.0.113.0/24", D + 60));
        let ci = |u: &Usual, d| u.odd("ci", Some("203.0.113.0/24"), d).is_some();
        assert!(ci(&u, D + 60), "long enough in the same places");
        u.accounts.get_mut("ci").unwrap().days = 20;
        assert!(!ci(&u, D + 60), "seven networks in twenty days");
    }

    #[test]
    fn a_flood_changes_nothing() {
        let mut u = settled(30);
        let today = D + 30;
        u.wake(today);
        u.locals(["alice", "old"].map(String::from).into_iter(), today);
        for d in 0..60 {
            let t = today + d;
            u.wake(t);
            for i in 0..2000 {
                u.came(&format!("made-up-{}-{}", d, i), "203.0.113.0/24", t);
            }
            // (Other networks every day: the same ones for a month would be hers.)
            for i in 0..200 {
                u.came("alice", &format!("10.{}.{}.0/24", d, i), t);
            }
            assert!(u.accounts.len() <= MAX_ACCOUNTS && u.accounts["alice"].nets.len() <= MAX_NETS);
        }
        assert!(u.accounts.contains_key("old"));
        assert!(u.knows("alice", "192.0.2.0/24", today + 59));
        assert!(serde_json::to_vec(&u).unwrap().len() < 700_000);
    }

    /// Those of a directory service are in no file of this host.
    #[test]
    fn users_from_elsewhere_survive_a_flood_of_names() {
        let mut u = watching();
        for d in D..D + 20 {
            u.wake(d);
            for i in 0..50 {
                u.came(&format!("staff{}", i), "192.0.2.0/24", d);
            }
        }
        for d in D + 20..D + 40 {
            u.wake(d);
            for i in 0..3000 {
                u.came(&format!("x{}-{}", d, i), "203.0.113.0/24", d);
            }
        }
        let staff = u.accounts.keys().filter(|k| k.starts_with("staff"));
        assert_eq!(staff.count(), 50);
        u.wake(D + 40);
        u.note("newcomer", None, D + 40, false);
        assert!(u.accounts.contains_key("newcomer"));
        // Those who left do not take up the places for ever.
        u.locals(std::iter::empty(), D + 20 + KEEP_ACCOUNT_DAYS);
        assert!(!u.accounts.contains_key("staff1"));
        assert!(u.accounts.contains_key("newcomer"));
    }

    #[test]
    fn an_intruder_who_changes_is_told_of() {
        let mut u = settled(60);
        let mut told = 0;
        for d in D + 60..D + 100 {
            u.wake(d);
            for i in 0..3u32 {
                let x = format!("10.{}.{}.0/24", d - D, i);
                told += usize::from(u.new_to_alice(&x, d));
                u.came("alice", &x, d);
            }
        }
        assert_eq!(told, CHANGES);
        assert!(u.knows("alice", "192.0.2.0/24", D + 100));
    }

    /// In a log that is not root's anybody can say that she came from twenty
    /// places. That must not hide where she comes from next.
    #[test]
    fn hearsay_does_not_silence() {
        for heard in [true, false] {
            let mut u = watching();
            for d in D..D + 30 {
                u.wake(d);
                u.note("alice", Some("192.0.2.0/24"), d, heard);
            }
            for i in 0..20 {
                u.note("alice", Some(&format!("10.1.{}.0/24", i)), D + 29, true);
            }
            assert_eq!(u.new_to_alice("203.0.113.0/24", D + 29), heard);
            // Nor do made-up users take the places of others.
            for i in 0..1000 {
                u.note(&format!("x{}", i), None, D + 29, true);
            }
            assert!(u.accounts.len() <= MAX_HEARD + 1);
            u.note("bob", None, D + 29, false);
            assert!(u.accounts.contains_key("bob") && u.accounts.contains_key("alice"));
            // Not on the next day either, when bob is one of the newest.
            for i in 0..1000 {
                u.note(&format!("y{}", i), None, D + 30, true);
            }
            assert!(u.accounts.contains_key("bob") && u.accounts.contains_key("y1"));
        }
    }

    #[test]
    fn a_changing_line_becomes_one_network() {
        let mut u = watching();
        for i in 0..20u32 {
            u.wake(D + i);
            u.came("alice", &format!("198.51.{}.0/24", i), D + i);
        }
        assert_eq!(u.accounts["alice"].nets.len(), 1);
        assert_eq!(u.accounts["alice"].nets[0].net, "198.51.0.0/16");
        assert!(!u.new_to_alice("198.51.200.0/24", D + 20));
        assert!(u.new_to_alice("203.0.113.0/24", D + 20));
        // Inside an organisation the next network is another place.
        let mut u = watching();
        for i in 0..20u32 {
            u.wake(D + i);
            u.came("alice", &format!("10.1.{}.0/24", i % 3), D + i);
        }
        assert!(u.new_to_alice("10.1.9.0/24", D + 20));
    }

    #[test]
    fn unused_accounts() {
        let mut u = watching();
        u.locals(["old".to_string()].into_iter(), D);
        u.note("bob", None, D, false);
        for d in D + 1..=D + 60 {
            u.wake(d);
        }
        assert_eq!(u.odd("bob", None, D + 59), None);
        let o = u.odd("bob", None, D + 60).unwrap();
        assert_eq!((o.unused, &o.network), (Some(60), &None));
        assert!(o.detail().starts_with("In the 60 days before"));
        let o = u.odd("old", Some("203.0.113.0/24"), D + 60).unwrap();
        assert_eq!((o.unused, &o.network), (Some(60), &None));
        u.note("bob", None, D + 60, false);
        assert_eq!(u.odd("bob", None, D + 60), None);
        // The agent was away for three days: it cannot say.
        let mut u = watching();
        u.note("bob", None, D, false);
        for d in (D + 1..=D + 70).filter(|d| !(D + 30..D + 33).contains(d)) {
            u.wake(d);
        }
        assert_eq!(u.odd("bob", None, D + 70), None);
        // (And later only since when: it was not used for longer than that.)
        for d in D + 71..=D + 93 {
            u.wake(d);
        }
        assert_eq!(u.odd("bob", None, D + 93).unwrap().unused, Some(60));
    }

    #[test]
    fn a_long_absence_and_a_wrong_clock() {
        let mut u = settled(40);
        u.wake(D + 39 + 31);
        assert!(!u.new_to_alice("203.0.113.0/24", D + 71), "learns again");
        assert!(u.knows("alice", "192.0.2.0/24", D + 71));
        let mut u = settled(40);
        u.wake(D + 5000);
        u.wake(D + 40);
        assert_eq!((u.since, u.steady), (D + 40, D + 40));
        assert!(u.accounts["alice"].nets.iter().all(|n| n.last <= D + 40));
        assert_eq!(day(90), None);
        assert_eq!(day(1_800_000_000), Some(20_833));
    }

    /// A line that has another address every day, or a build job on machines
    /// of a cloud: known only from the log of a web server, that is told of
    /// about once a month, and leaves room for what is told about others.
    #[test]
    fn hearsay_about_a_changing_line_is_rare() {
        let mut u = watching();
        let mut told = Vec::new();
        for d in D..D + 365 {
            u.wake(d);
            let net = format!("{}.{}.7.0/24", 11 + d % 7, d % 251);
            if u.new_to_alice(&net, d) {
                told.push(d);
                assert!(u.tell("alice", d).is_some());
            }
            u.note("alice", Some(&net), d, true);
        }
        assert!((12..=15).contains(&told.len()), "{:?}", told);
        assert!(told.windows(2).all(|t| t[1] - t[0] <= HEARD_DAYS));
    }

    /// Also when all places for networks are taken.
    #[test]
    fn never_more_than_three_while_it_goes_on() {
        let mut u = settled(60);
        let usual: Vec<String> = (0..MAX_NETS - 1)
            .map(|i| format!("172.16.{}.0/24", i))
            .collect();
        let mut told = Vec::new();
        for d in D + 60..D + 700 {
            u.wake(d);
            u.came("alice", "192.0.2.0/24", d);
            if d < D + 400 {
                usual.iter().for_each(|n| u.came("alice", n, d));
                continue;
            }
            let x = format!("10.{}.{}.0/24", d % 250, d % 7);
            if u.new_to_alice(&x, d) {
                told.push(d);
            }
            u.came("alice", &x, d);
        }
        assert_eq!(told.len(), CHANGES, "{:?}", told);
        assert!(u.accounts["alice"].nets.len() <= MAX_NETS);
    }

    #[test]
    fn after_a_quiet_time_it_counts_again() {
        let mut u = settled(60);
        for d in D + 60..D + 63 {
            u.wake(d);
            u.came("alice", &format!("10.1.{}.0/24", d - D), d);
        }
        for d in D + 63..D + 110 {
            u.wake(d);
            u.came("alice", "192.0.2.0/24", d);
            let told = u.new_to_alice("203.0.113.0/24", d);
            assert_eq!(told, d >= D + 60 + CHANGES_DAYS, "{}", d - D);
        }
    }

    #[test]
    fn weekly_limit() {
        let mut u = watching();
        u.note("heard", None, D, true);
        u.note("alice", None, D, false);
        let more = |u: &mut Usual, who| (0..7).map(|_| u.tell(who, D)).collect::<Vec<_>>();
        let some = |n, all| {
            let mut v = vec![Some(false); n];
            v[n - 1] = Some(true);
            v.resize(all, None);
            v
        };
        assert_eq!(more(&mut u, "heard"), some(3, 7));
        assert_eq!(
            more(&mut u, "alice"),
            some(2, 7),
            "what is certain has more"
        );
        assert_eq!(u.tell("alice", D + 7), Some(false));
    }

    #[test]
    fn repeated_sign_ins_write_nothing() {
        let mut u = watching();
        u.came("a", "192.0.2.0/24", D);
        assert!(u.take_changed());
        for _ in 0..9 {
            u.came("a", "192.0.2.0/24", D);
            assert!(!u.wake(D));
        }
        assert!(!u.take_changed());
        for (second, changes) in [(1, true), (2, false)] {
            for i in 0..100 {
                u.came("a", &format!("10.{}.{}.0/24", second, i), D);
            }
            assert_eq!(u.take_changed(), changes, "none for each once it is full");
        }
    }

    #[test]
    fn it_takes_little_room() {
        let mut u = watching();
        for i in 0..MAX_ACCOUNTS {
            for k in 0..MAX_NETS {
                let net = format!("2001:{:x}:{:x}:ff00::/56", 0xa000 + k, i);
                u.came(&format!("{:0>100}", i), &net, D);
            }
        }
        assert!(serde_json::to_vec(&u).unwrap().len() < 700_000);
        let old: Usual = serde_json::from_str("{}").unwrap();
        assert_eq!(old.since, 0);
    }
}
