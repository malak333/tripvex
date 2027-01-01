//! What was told already, how much of it in a day, and what is one report.
//!
//! Whoever is on a host can start a thousand programs with a thousand names.
//! That must not make the agent forget what it knows of others, nor bury what
//! somebody else does. So everything here is kept by user.

use super::{Book, MAX_BOOK};
use crate::util::clip;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use tripvex_common::{Finding, Severity};

/// So much of a book belongs to one user at most.
const MOST_OF_ONE: usize = 100;
/// What was not seen for so many days is told again: five weeks, for what runs
/// on the first of a month, or on its first Sunday.
pub(super) const AGAIN_DAYS: u64 = 35;
/// So many findings of one rule about one user are reported in a day.
const A_DAY: u32 = 10;
/// Before this day (in 2023) the clock has not been set.
pub(super) const SANE_DAY: u64 = 19_675;

/// Days since 1970.
pub fn today() -> u64 {
    tripvex_common::now() / 86_400
}

/// Whose share something counts in. Of numbers without an account whoever has
/// a container has thousands: those are one user here, and so are all that are
/// not known.
pub(super) fn share(user: &str) -> &str {
    const CONTAINERS: &str = "container-uid:";
    if user.starts_with(CONTAINERS) {
        return CONTAINERS;
    }
    let number = !user.is_empty() && user.bytes().all(|b| b.is_ascii_digit());
    if number {
        "0"
    } else {
        user
    }
}

/// How something is noted for a user. What does not fit is not just cut off:
/// two long texts can begin alike.
fn entry(user: &str, what: &str) -> String {
    use sha2::{Digest, Sha256};
    const LONG: usize = 400;
    let user = clip(&user.replace('|', "/"), 64);
    if what.chars().count() <= LONG {
        return format!("{}|{}", user, what);
    }
    let rest = tripvex_common::hex(&Sha256::digest(what.as_bytes())[..16]);
    format!("{}|{}#{}", user, clip(what, LONG), rest)
}

fn share_of(entry: &str) -> &str {
    share(entry.split('|').next().unwrap_or(""))
}

/// Room for one more of this user. Past their share their own oldest goes, and
/// when all is full the oldest of whoever has the most.
fn make_room<T>(all: &mut VecDeque<T>, user: &str, text: impl Fn(&T) -> &str) {
    let user = clip(&user.replace('|', "/"), 64);
    let of = |e: &T, who: &str| share_of(text(e)) == who;
    loop {
        let own = all.iter().filter(|e| of(e, share(&user))).count();
        let whose = if own >= MOST_OF_ONE {
            share(&user).to_string()
        } else if all.len() >= MAX_BOOK {
            let mut have: HashMap<&str, usize> = HashMap::new();
            for e in all.iter() {
                *have.entry(share_of(text(e))).or_default() += 1;
            }
            let most = have.into_iter().max_by_key(|(who, n)| (*n, *who));
            most.map_or_else(String::new, |(who, _)| who.to_string())
        } else {
            return;
        };
        let oldest = all.iter().position(|e| of(e, &whose));
        if oldest.and_then(|i| all.remove(i)).is_none() {
            return;
        }
    }
}

impl Book {
    /// `learn` for something that a user does: of one user a book keeps at
    /// most `MOST_OF_ONE`. (Not for a book that `learn` is used with.)
    #[allow(dead_code)] // proc.tunnel, proc.app_shell, cred.metadata, vm.mass_removed
    pub(super) fn learn_of(&mut self, user: &str, what: &str) -> bool {
        let what = entry(user, what);
        if let Some(at) = self.seen.iter().position(|s| *s == what) {
            if let Some(s) = self.seen.remove(at) {
                self.seen.push_back(s);
            }
            return false;
        }
        make_room(&mut self.seen, user, |s| s.as_str());
        self.changed = true;
        self.seen.push_back(what);
        true
    }

    /// Was this noted with `learn_of` before? (It is not noted now.)
    #[allow(dead_code)] // (as above)
    pub(super) fn knows_of(&self, user: &str, what: &str) -> bool {
        self.seen.contains(&entry(user, what))
    }
}

// -------------------------------------------------------------- told once

/// What was told, and the day it was last seen. The same is not told again
/// before it was gone for `AGAIN_DAYS`.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(transparent)]
pub struct Told {
    seen: VecDeque<(String, u64)>,
    #[serde(skip)]
    pub(super) changed: bool,
}

impl Told {
    /// Is this to be told? It is noted that it was seen today, so whoever only
    /// learns calls this too, and tells nothing.
    #[allow(dead_code)] // proc.tunnel, backup.destroyed ...
    pub(in crate::detect) fn tell(&mut self, user: &str, key: &str, today: u64) -> bool {
        self.tell_if(user, key, today, || true)
    }

    /// The same where only so many are told: `room` is asked for what would be
    /// told now. Without room it is not noted, so it is told another day.
    pub(in crate::detect) fn tell_if(
        &mut self,
        user: &str,
        key: &str,
        today: u64,
        room: impl FnOnce() -> bool,
    ) -> bool {
        // (0: the clock did not say.)
        let today = if today < SANE_DAY { 0 } else { today };
        let what = entry(user, key);
        let at = self.seen.iter().position(|(w, _)| *w == what);
        let last = at.and_then(|i| self.seen.get(i)).map(|(_, day)| *day);
        // (A clock that was ahead for a while is no reason to tell all again.)
        let tell = last.is_none_or(|day| day != 0 && today.saturating_sub(day) > AGAIN_DAYS);
        if tell && !room() {
            return false;
        }
        if let Some(i) = at {
            self.seen.remove(i);
        } else {
            make_room(&mut self.seen, user, |(w, _)| w.as_str());
        }
        let day = if today == 0 { last.unwrap_or(0) } else { today };
        self.changed |= last != Some(day);
        self.seen.push_back((what, day));
        tell
    }

    /// As if all of it had been seen so many days later.
    pub(super) fn shift(&mut self, days: i64) {
        // (0: that day is not known.)
        for (_, day) in self.seen.iter_mut().filter(|(_, day)| *day != 0) {
            *day = day.saturating_add_signed(days).max(1);
        }
        self.changed = true;
    }

    /// How many of this user begin like this?
    pub(super) fn known(&self, user: &str, start: &str) -> usize {
        let start = entry(user, start);
        self.seen
            .iter()
            .filter(|(w, _)| w.starts_with(&start))
            .count()
    }

    /// Under which user this is noted, if that is not known now, or was not
    /// then: on Windows the list of processes does not say who runs them, and
    /// the log of program starts does.
    pub(super) fn whose(&self, user: &str, key: &str) -> String {
        let nobody = entry("", key);
        let noted = |what: &str| self.seen.iter().any(|(w, _)| w == what);
        if user.is_empty() {
            let mut all = self.seen.iter().filter_map(|(w, _)| w.split_once('|'));
            let same = all.find(|(_, k)| *k == &nobody[1..]);
            return same.map_or("", |(who, _)| who).to_string();
        }
        let other = !noted(&entry(user, key)) && noted(&nobody);
        if other { "" } else { user }.to_string()
    }
}

// -------------------------------------------------------- so many in a day

/// How many findings there were today, by rule, severity and user.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Daily {
    day: u64,
    counts: BTreeMap<String, Count>,
    #[serde(skip)]
    pub(super) changed: bool,
}

#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
struct Count {
    rule: String,
    user: String,
    severity: Option<Severity>,
    told: u32,
    /// Those there was no room for.
    more: u32,
    /// That there are more was told.
    summed: bool,
}

impl Daily {
    /// May one more be reported today? If not, `summaries` says so once.
    ///
    /// Each severity has its own number: what somebody can do as often as they
    /// like must not take the room of what is worse.
    pub(in crate::detect) fn room(
        &mut self,
        rule: &str,
        severity: Severity,
        user: &str,
        today: u64,
    ) -> bool {
        self.room_of(A_DAY, rule, severity, user, today)
    }

    /// The same with another number than ten.
    pub(in crate::detect) fn room_of(
        &mut self,
        most: u32,
        rule: &str,
        severity: Severity,
        user: &str,
        today: u64,
    ) -> bool {
        if self.day != today {
            for c in self.counts.values().filter(|c| c.more > 0) {
                crate::info!(
                    "{}: {} more findings about {} were not reported that day",
                    c.rule,
                    c.more,
                    who(&c.user)
                );
            }
            self.counts.clear();
            self.day = today;
        }
        let user = clip(share(user), 64);
        let key = |user: &str| format!("{}|{}|{}", rule, severity.as_str(), user);
        // (So many names nobody has for a good reason: the rest is one.)
        let full = self.counts.len() >= MAX_BOOK && !self.counts.contains_key(&key(&user));
        let user = if full { "*".to_string() } else { user };
        let c = self.counts.entry(key(&user)).or_insert_with(|| Count {
            rule: rule.into(),
            user,
            severity: Some(severity),
            ..Count::default()
        });
        if c.told < most {
            c.told += 1;
            self.changed = true;
            return true;
        }
        c.more = c.more.saturating_add(1);
        false
    }

    /// One finding for each user and rule there was no more room for, as soon
    /// as there is one, and once a day.
    pub(super) fn summaries(&mut self) -> Vec<Finding> {
        let mut out = Vec::new();
        for c in self.counts.values_mut() {
            if c.more == 0 || std::mem::replace(&mut c.summed, true) {
                continue;
            }
            self.changed = true;
            let who = who(&c.user);
            let severity = c.severity.unwrap_or(Severity::Medium);
            out.push(
                Finding::new(&c.rule, severity, format!("More of the same from {}: no longer reported one by one today", who))
                    .key(format!("more|{}|{}|{}", severity.as_str(), c.user, self.day))
                    .detail(format!("This rule reported {} different things about {} today, and now there are more. Until tomorrow the agent only counts them, so that they don't bury everything else; its log has the number the day after. Somebody can do this on purpose to hide one thing among many: look at what runs there now, and go through all of it.", c.told, who))
                    .ev("user", &c.user)
                    .ev("reported_today", c.told)
                    .ev("not_reported_so_far", c.more),
            );
        }
        out
    }
}

/// A user as `share` names them, in words.
fn who(share: &str) -> String {
    match share {
        "" => "users that are not known".into(),
        "*" => "other users".into(),
        "0" => "users without an account on this host".into(),
        "container-uid:" => "containers".into(),
        name => format!("'{}'", name),
    }
}

// ---------------------------------------------------------- one for a start

/// One start, one finding: where several rules report the same process, the
/// most severe finding stays, with what the others know (`also`: their ids,
/// `also_found`: their titles). Two of one rule are about two things.
///
/// `new`: the rules this is for. `with`: older ones that such a finding is
/// joined with. Between two of those nothing changes. `seen`: the processes
/// this pass was about, with their start times: a number that two of them had
/// says nothing.
pub(super) fn one_per_start(
    mut found: Vec<Finding>,
    new: &[&str],
    with: &[&str],
    seen: impl Iterator<Item = (u32, u64)>,
) -> Vec<Finding> {
    let is = |list: &[&str], f: &Finding| list.contains(&f.rule.as_str());
    let pid = |f: &Finding| f.evidence.get("pid")?.parse::<u32>().ok();
    if !found.iter().any(|f| is(new, f)) {
        return found;
    }
    let mut starts: HashMap<u32, HashSet<u64>> = HashMap::new();
    for (pid, start) in seen {
        starts.entry(pid).or_default().insert(start);
    }
    let mut groups: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (i, f) in found.iter().enumerate() {
        let of = pid(f).filter(|_| is(new, f) || is(with, f));
        if let Some(pid) = of.filter(|p| starts.get(p).is_none_or(|s| s.len() < 2)) {
            groups.entry(pid).or_default().push(i);
        }
    }
    let mut gone = HashSet::new();
    for group in groups.into_values() {
        // The first of the most severe; an older rule's before others. (Nobody
        // has a use for a decoy: that says more than what was started.)
        let best = |i: &usize| {
            let f = &found[*i];
            let decoy = f.rule == super::decoys::RULE;
            (f.severity, decoy, is(with, f), usize::MAX - *i)
        };
        let Some(stays) = group.iter().copied().max_by_key(best) else {
            continue;
        };
        let old = is(with, &found[stays]);
        for i in group {
            let same = found[i].rule == found[stays].rule;
            if i == stays || same || old && is(with, &found[i]) {
                continue;
            }
            let other = found[i].clone();
            let f = &mut found[stays];
            let mut also: Vec<String> = Vec::new();
            for ids in [
                f.evidence.get("also"),
                Some(&other.rule),
                other.evidence.get("also"),
            ] {
                also.extend(
                    ids.into_iter()
                        .flat_map(|a| a.split(", "))
                        .map(String::from),
                );
            }
            let mut once = HashSet::new();
            also.retain(|a| *a != f.rule && once.insert(a.clone()));
            let titles = [f.evidence.get("also_found"), Some(&other.title)];
            let titles: Vec<&str> = titles.into_iter().flatten().map(String::as_str).collect();
            let titles = titles.join("; ");
            f.evidence.insert("also_found".into(), titles);
            for (k, v) in other.evidence {
                f.evidence.entry(k).or_insert(v);
            }
            if !also.is_empty() {
                f.evidence.insert("also".into(), also.join(", "));
            }
            gone.insert(i);
        }
    }
    let mut i = 0;
    found.retain(|_| {
        i += 1;
        !gone.contains(&(i - 1))
    });
    found
}

#[cfg(test)]
mod tests {
    use super::super::Memory;
    use super::*;

    const DAY: u64 = 20_800;

    /// On the first of each month, and on its first Sunday.
    #[test]
    fn a_job_that_runs_once_a_month_is_told_once() {
        let mut t = Told::default();
        let mut day = 20_819; // 2027-01-01
        let mut told = |job: &str, day: u64| usize::from(t.tell("root", job, day));
        let mut n = 0;
        for month in [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31] {
            n += told("first", day);
            // (1970-01-04 was one.)
            n += told("sunday", day + (10 - day % 7) % 7);
            day += month;
        }
        assert_eq!(n, 2);
    }

    #[test]
    fn how_many_begin_like_this() {
        let mut t = Told::default();
        for what in ["curl a", "curl b", "curlx c", "wget a"] {
            t.tell("app", what, DAY);
            t.tell("other", what, DAY);
        }
        assert_eq!((t.known("app", "curl "), t.known("app", "nc ")), (2, 0));
        assert_eq!(t.known("ap", "curl "), 0);
    }

    #[test]
    fn nobody_pushes_out_what_is_known_of_others() {
        let mut b = Book::default();
        assert!(b.learn_of("root", "x") && !b.learn_of("root", "x"));
        assert!(b.learn_of("ann", "x"), "of somebody else");
        assert!(b.learn_of("", "x") && !b.learn_of("", "x"), "not known who");
        for i in 0..MAX_BOOK {
            b.learn_of("ann", &format!("n{}", i));
            // Of a container's numbers there is no end.
            b.learn_of(&format!("container-uid:{}", i), "n");
            b.learn_of(&format!("{}", 100_000 + i), "n");
        }
        assert!(b.knows_of("root", "x") && b.knows_of("", "x"));
        assert!(!b.knows_of("ann", "x"), "their own oldest goes");
        assert_eq!(b.seen.len(), 3 * MOST_OF_ONE + 2);
        // What is seen again stays.
        let mut b = Book::default();
        for i in 0..5 * MOST_OF_ONE {
            b.learn_of("ann", &format!("n{}", i));
            assert_eq!(b.learn_of("ann", "daily"), i == 0);
        }
        // Many users: those with the most make room.
        for u in 0..40 {
            for i in 0..MOST_OF_ONE {
                b.learn_of(&format!("u{}", u), &format!("n{}", i));
            }
        }
        assert_eq!(b.seen.len(), MAX_BOOK);
        let mut b = Book::default();
        b.learn_of("root", "x");
        for u in 0..40 {
            for i in 0..MOST_OF_ONE {
                b.learn_of(&format!("u{}", u), &format!("n{}", i));
            }
        }
        assert!(b.knows_of("root", "x"));
    }

    #[test]
    fn names_with_a_bar_and_long_texts() {
        let mut b = Book::default();
        assert!(b.learn_of("a", "b|c") && b.learn_of("a|b", "c"));
        let long = "x".repeat(2000);
        assert!(b.learn_of("a", &format!("{}1", long)));
        assert!(b.learn_of("a", &format!("{}2", long)), "begins alike");
        assert!(!b.learn_of("a", &format!("{}2", long)));
        assert!(b.seen.iter().all(|s| s.chars().count() <= 500));
    }

    #[test]
    fn told_once_whether_or_not_it_is_known_who_it_was() {
        let mut t = Told::default();
        let mut tell = |user: &str, key: &str| {
            let user = t.whose(user, key);
            t.tell(&user, key, DAY)
        };
        assert!(tell("", "x") && !tell("ann", "x") && !tell("bob", "x"));
        assert!(tell("ann", "y|z") && !tell("", "y|z") && !tell("ann", "y|z"));
        assert!(tell("bob", "y|z") && tell("", "z"));
    }

    #[test]
    fn told_once_and_again_after_it_was_gone() {
        let mut t = Told::default();
        let told = (0..40)
            .filter(|d| t.tell("root", "chisel", DAY + d))
            .count();
        assert_eq!(told, 1, "every day");
        let day = DAY + 39 + AGAIN_DAYS;
        assert!(!t.tell("root", "chisel", day));
        let day = day + AGAIN_DAYS + 1;
        assert!(t.tell("root", "chisel", day), "it is back");
        assert!(!t.tell("root", "chisel", day));
        // Only a new day is worth a new state file.
        t.changed = false;
        t.tell("root", "chisel", day);
        assert!(!t.changed);
        t.tell("root", "chisel", DAY + 101);
        assert!(t.changed);
        // It outlives a restart.
        let text = serde_json::to_string(&t).unwrap();
        let mut t: Told = serde_json::from_str(&text).unwrap();
        assert!(!t.tell("root", "chisel", DAY + 102));
        for i in 0..MAX_BOOK {
            t.tell("ann", &format!("{}", i), DAY + 102);
        }
        assert!(!t.tell("root", "chisel", DAY + 103));
        assert_eq!(t.seen.len(), MOST_OF_ONE + 1);
    }

    #[test]
    fn a_clock_that_is_wrong_for_a_while() {
        let mut t = Told::default();
        assert!(t.tell("root", "a", 3), "1970");
        assert!(!t.tell("root", "a", DAY));
        assert!(!t.tell("root", "a", 3) && !t.tell("root", "a", DAY + 1));
        assert!(t.tell("root", "a", DAY + 9000), "far ahead");
        assert!(!t.tell("root", "a", DAY + 2));
        assert!(!t.tell("root", "a", DAY + 3));
        assert!(t.tell("root", "a", DAY + 3 + AGAIN_DAYS + 1));
    }

    #[test]
    fn so_many_in_a_day() {
        let (rule, m, h) = ("proc.tunnel", Severity::Medium, Severity::High);
        let mut d = Daily::default();
        let mut t = Told::default();
        let mut tell = |d: &mut Daily, user: &str, i: u32, day: u64| {
            t.tell_if(user, &format!("n{}", i), day, || d.room(rule, m, user, day))
        };
        assert_eq!((0..50).filter(|i| tell(&mut d, "ann", *i, DAY)).count(), 10);
        let s = d.summaries();
        assert_eq!((s.len(), s[0].severity), (1, m));
        assert_eq!(s[0].evidence["not_reported_so_far"], "40");
        assert!(s[0].title.contains("'ann'"));
        assert!(!tell(&mut d, "ann", 60, DAY));
        assert!(d.summaries().is_empty(), "once");
        // Others, other rules and what is worse have their own room.
        assert!(tell(&mut d, "bob", 1, DAY));
        assert!(d.room(rule, h, "ann", DAY) && d.room("net.drop_site", m, "ann", DAY));
        // What was not told is told another day, and what was is not.
        assert!(!tell(&mut d, "ann", 1, DAY + 1));
        assert!(tell(&mut d, "ann", 40, DAY + 1));
        assert!(d.room_of(1, "x", m, "", DAY + 1) && !d.room_of(1, "x", m, "", DAY + 1));

        // Numbers of containers are one.
        let mut d = Daily::default();
        let n = (0..99).filter(|i| d.room(rule, m, &format!("container-uid:{}", i), DAY));
        assert_eq!(n.count(), 10);
        for i in 0..2 * MAX_BOOK {
            d.room(rule, m, &format!("u{}", i), DAY);
        }
        assert_eq!(d.counts.len(), MAX_BOOK + 1);
        assert_eq!(
            d.summaries().len(),
            2,
            "containers and all that did not fit"
        );
    }

    #[test]
    fn memory_of_an_older_agent_and_a_new_baseline() {
        let mut m: Memory = serde_json::from_str("{\"learned\": true}").unwrap();
        assert!(!m.take_changed());
        for _ in 0..11 {
            m.daily.room("x", Severity::High, "", DAY);
        }
        assert!(m.take_changed() && !m.take_changed());
        assert_eq!(m.daily.summaries().len(), 1);
        assert!(m.take_changed());
        let text = serde_json::to_string(&m).unwrap();
        let mut m: Memory = serde_json::from_str(&text).unwrap();
        assert!(!m.daily.room("x", Severity::High, "", DAY));
        m.start_over();
        assert!(m.daily.counts.is_empty());
    }

    fn f(rule: &str, severity: Severity, pid: u32) -> Finding {
        Finding::new(rule, severity, rule)
            .ev("pid", pid)
            .ev(rule, "x")
    }

    #[test]
    fn one_start_is_one_finding() {
        let (m, h) = (Severity::Medium, Severity::High);
        let (new, with) = (&["n.one", "n.two"], &["o.one"]);
        let join = |found: Vec<Finding>, seen: &[(u32, u64)]| -> Vec<(String, String)> {
            one_per_start(found, new, with, seen.iter().copied())
                .into_iter()
                .map(|f| {
                    let also = f.evidence.get("also").cloned();
                    (f.rule, also.unwrap_or_default())
                })
                .collect()
        };
        let is = |got: &[(String, String)], want: &[(&str, &str)]| {
            let got: Vec<_> = got.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
            assert_eq!(got, want);
        };
        let one = &[(7, 1)];
        // The most severe stays, whichever came first, and an older one before
        // a new one that is no worse.
        is(
            &join(vec![f("n.one", m, 7), f("n.two", h, 7)], one),
            &[("n.two", "n.one")],
        );
        is(
            &join(vec![f("n.one", m, 7), f("o.one", h, 7)], one),
            &[("o.one", "n.one")],
        );
        is(
            &join(vec![f("n.one", m, 7), f("o.one", m, 7)], one),
            &[("o.one", "n.one")],
        );
        is(
            &join(vec![f("o.one", m, 7), f("n.one", h, 7)], one),
            &[("n.one", "o.one")],
        );
        let three = vec![f("n.one", h, 7), f("o.one", m, 7), f("n.two", m, 7)];
        is(&join(three.clone(), one), &[("n.one", "o.one, n.two")]);
        let all = one_per_start(three, new, with, one.iter().copied());
        assert!(all[0].evidence.contains_key("n.two") && all[0].evidence["pid"] == "7");
        // Those there were before are reported as before.
        let old = vec![f("o.one", m, 7), f("o.one", h, 7), f("o.two", m, 7)];
        is(
            &join(old.clone(), one),
            &[("o.one", ""), ("o.one", ""), ("o.two", "")],
        );
        let more = [old, vec![f("n.one", m, 7)]].concat();
        is(
            &join(more, one),
            &[("o.one", ""), ("o.one", "n.one"), ("o.two", "")],
        );
        // Another process, no process, or a number that two processes had.
        let two = || vec![f("n.one", m, 7), f("n.two", h, 8)];
        assert_eq!(join(two(), &[(7, 1), (8, 1)]).len(), 2);
        let none = |r: &str| Finding::new(r, m, r);
        assert_eq!(join(vec![none("n.one"), none("n.two")], &[]).len(), 2);
        let again = vec![f("n.one", m, 7), f("n.two", h, 7)];
        assert_eq!(join(again, &[(7, 1), (7, 2)]).len(), 2);
    }

    #[test]
    fn a_decoy_is_named() {
        let (m, h) = (Severity::Medium, Severity::High);
        // Two findings of one rule are about two things: two decoys.
        let decoy = super::super::decoys::RULE;
        let (new, with) = (&[decoy, "n.one"], &["o.one"]);
        let join = |found: Vec<Finding>| one_per_start(found, new, with, [(7, 1)].into_iter());
        let two = ["a", "b"].map(|p| f(decoy, h, 7).ev("path", p));
        let got = join(two.to_vec());
        assert_eq!(
            got.iter().map(|f| &f.evidence["path"]).collect::<Vec<_>>(),
            ["a", "b"]
        );
        // Nobody has a use for a decoy: that says more than what was started.
        let got = join(vec![f("o.one", h, 7), f("n.one", m, 7), f(decoy, h, 7)]);
        assert_eq!((got.len(), got[0].rule.as_str()), (1, decoy));
        assert_eq!(got[0].evidence["also"], "o.one, n.one");
        assert_eq!(got[0].evidence["also_found"], "o.one; n.one");
    }
}
