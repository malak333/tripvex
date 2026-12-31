//! What Microsoft Defender wrote into its own log: what it found, what became
//! of it, and that somebody switched it off.

use super::events::Event;
use crate::detect::extended::Told;
use crate::util::clip;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tripvex_common::{Finding, Severity};

pub const FOUND_RULE: &str = "malware.found";
// integration: defenses (id, wording and playbook of `off` are that rule's)
pub const OFF_RULE: &str = "defense.tool_off";

pub const LOG: &str = "Microsoft-Windows-Windows Defender/Operational";
pub const PROVIDER: &str = "Microsoft-Windows-Windows Defender";
/// (In ranges: Windows refuses a query with more than about 22 conditions.)
pub const IDS: &str = "(EventID>=1006 and EventID<=1008) or EventID=1015 or (EventID>=1116 and EventID<=1119) or (EventID>=5000 and EventID<=5013)";

/// Whose share in `Daily` this is: names of files are for others to choose.
const USER: &str = "(Microsoft Defender)";

/// So many detections wait for their outcome at most.
const MOST: usize = 200;
/// So many places are kept of one.
const MOST_PATHS: usize = 10;

/// What Defender did with something.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    /// It put it away, or it was gone already.
    Gone,
    #[default]
    Unknown,
    Allowed,
    Failed,
}

/// Something that Defender found, until it is clear what became of it.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Detection {
    /// Its number for this one detection, or the threat's.
    id: String,
    threat_id: String,
    threat: String,
    severity: u32,
    category: u32,
    paths: Vec<String>,
    process: String,
    user: String,
    outcome: Outcome,
    did: String,
    /// It was at work, and not only lying there.
    ran: bool,
    /// It lies in an archive, and nowhere else.
    packed: bool,
    event_id: u32,
    record: u64,
    /// It was there at an earlier look too.
    waited: bool,
    told: bool,
}

/// 0x80508023: the threat is no longer there. 0x8007000[23]: nor is the file.
const NOT_THERE: &[&str] = &["0x80508023", "0x80070002", "0x80070003"];

impl Detection {
    fn of(e: &Event) -> Detection {
        let number = |n: &str| e.get(n).trim().parse().unwrap_or(0);
        let error = e.get("Error Code").trim().to_ascii_lowercase();
        let failed =
            !error.is_empty() && !error.trim_start_matches("0x").trim_matches('0').is_empty();
        let paths = || e.get("Path").split(';').map(str::trim);
        let paths = || paths().filter(|p| !p.is_empty());
        let packed = paths().next().is_some() && paths().all(in_archive);
        let not_removed = if packed { STUCK } else { FAILED };
        let (outcome, did) = match (e.id, number("Action ID")) {
            (1008 | 1118 | 1119, _) | (1007 | 1117, _) if NOT_THERE.contains(&error.as_str()) => (
                Outcome::Gone,
                "It was gone before Defender could remove it.",
            ),
            (1008 | 1118 | 1119, _) => (Outcome::Failed, not_removed),
            (1007 | 1117, _) if failed => (Outcome::Failed, not_removed),
            (_, 6) => (Outcome::Allowed, "Somebody allowed it to stay."),
            (1007 | 1117, 1) => (Outcome::Gone, "Defender cleaned the file."),
            (1007 | 1117, 2) => (Outcome::Gone, "Defender put it in quarantine."),
            (1007 | 1117, 3) => (Outcome::Gone, "Defender removed it."),
            (1007 | 1117, 10) => (Outcome::Gone, "Defender blocked it."),
            _ => (
                Outcome::Unknown,
                "What Defender did with it is not in its log yet: look whether it was removed.",
            ),
        };
        let first = |names: &[&str]| {
            let found = names
                .iter()
                .map(|n| e.get(n).trim())
                .find(|v| !v.is_empty());
            clip(found.unwrap_or_default(), 300)
        };
        Detection {
            id: first(&["Detection ID", "Threat ID", "Threat Name"]),
            threat_id: first(&["Threat ID"]),
            threat: first(&["Threat Name", "Threat ID"]),
            severity: number("Severity ID"),
            category: number("Category ID"),
            ran: ran(paths()),
            packed,
            paths: paths().take(MOST_PATHS).map(|p| clip(p, 300)).collect(),
            process: first(&["Process Name"]),
            user: first(&["Detection User"]),
            outcome,
            did: did.into(),
            event_id: e.id,
            record: e.record,
            ..Default::default()
        }
    }

    /// Unwanted software, nothing much, or the file everybody tests with.
    fn minor(&self) -> bool {
        matches!(self.severity, 1 | 2)
            || matches!(self.category, 1 | 27)
            || self.test_file()
            || self.event_id == 1015
    }

    fn test_file(&self) -> bool {
        self.threat.ends_with("EICAR_Test_File")
    }

    /// Medium is what was only lying there, and is gone, or may be. Nobody can
    /// start what is still in an archive, and whoever uploads one chooses
    /// whether Defender can take something out of it.
    fn rated(&self) -> Severity {
        let stayed = match self.outcome {
            Outcome::Failed => !self.packed,
            outcome => outcome == Outcome::Allowed,
        };
        if (self.ran || stayed) && !self.minor() {
            Severity::High
        } else {
            Severity::Medium
        }
    }
}

/// `file:_C:\a.zip->b.exe`
fn in_archive(path: &str) -> bool {
    path.contains("->") || kind(path) == "containerfile"
}

/// The word in front of a place: `file:_C:\a.exe`.
fn kind(path: &str) -> String {
    path.split_once(':')
        .map_or("", |(k, _)| k)
        .to_ascii_lowercase()
}

/// Something at work, and not only lying there.
fn at_work(path: &str) -> bool {
    const AT_WORK: &[&str] = &[
        "process",
        "behavior",
        "internalbehavior",
        "runkey",
        "startup",
        "service",
        "driver",
        "taskscheduler",
        "wmi",
    ];
    AT_WORK.contains(&&*kind(path))
}

/// Is one of these surely at work? Names of files have no colon. Those in an
/// archive may have one, and so may an address or a command: whoever sent it
/// could write "; process:" there, so what follows proves nothing.
fn ran<'a>(paths: impl Iterator<Item = &'a str>) -> bool {
    let anything =
        |p: &str| p.contains("->") || matches!(&*kind(p), "webfile" | "amsi" | "cmdline");
    paths.take_while(|p| !anything(p)).any(at_work)
}

const FAILED: &str = "Defender could not remove it: it may still be running.";
const STUCK: &str = "Defender could not take it out of the archive it lies in: delete the archive.";

/// What is remembered of Defender's log.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Seen {
    /// It was read up to this record.
    pub last: Option<u64>,
    waiting: Vec<Detection>,
    /// Parts that were switched off: the day it was told, and whether they
    /// are on again.
    off: BTreeMap<String, (u64, bool)>,
}

/// Findings, with what decides whether they were told before.
pub struct Tell<'a> {
    pub told: &'a mut Told,
    pub room: &'a mut dyn FnMut(&str, Severity, &str) -> bool,
    pub today: u64,
}

impl Tell<'_> {
    fn any<'k>(
        &mut self,
        rule: &str,
        severity: Severity,
        keys: impl Iterator<Item = &'k str>,
    ) -> bool {
        let mut room = None;
        let mut new = false;
        for k in keys {
            let ask = || *room.get_or_insert_with(|| (self.room)(rule, severity, USER));
            // (A share for each: somebody who uploads files all night must not
            // have it forget what is worse.)
            let share = format!("{} {}", rule, severity.as_str());
            new |= self
                .told
                .tell_if(&share, &k.to_lowercase(), self.today, ask);
        }
        new
    }
}

impl Seen {
    /// Judge what was read, and what still waited for its outcome. Is called
    /// at each look, also if there was nothing new.
    pub fn judge(&mut self, events: &[Event], mut tell: Tell) -> Vec<Finding> {
        // Anybody can write events under a provider's name. Windows itself
        // puts down who did.
        let own = |e: &&Event| e.provider == PROVIDER && e.writer == "S-1-5-18";
        let events: Vec<&Event> = events.iter().filter(own).collect();
        for e in events.iter().filter(|e| (1000..2000).contains(&e.id)) {
            self.note(Detection::of(e));
        }
        let mut out = self.found(&mut tell);
        out.extend(self.switched_off(&events, &mut tell));
        out.extend(changed(&events, &mut tell));
        out
    }

    /// Is the outcome of something still to come, and nothing told of it?
    pub fn waits(&self) -> bool {
        self.waiting.iter().any(|d| !d.told)
    }

    /// The rule is off.
    pub fn forget(&mut self) {
        self.waiting.clear();
    }

    fn note(&mut self, d: Detection) {
        let known = self
            .waiting
            .iter_mut()
            .find(|w| w.id == d.id && !d.id.is_empty());
        let Some(w) = known else {
            self.waiting.push(d);
            return;
        };
        let more = d.paths.into_iter().filter(|p| !w.paths.contains(p));
        let more: Vec<String> = more.collect();
        w.paths.extend(more);
        w.paths.truncate(MOST_PATHS);
        w.ran |= d.ran;
        w.packed &= d.packed;
        // (Tried again, it may have worked.)
        if d.outcome != Outcome::Unknown {
            // The first failure gets one more look, however long it took.
            w.waited &= d.outcome != Outcome::Failed || w.outcome == Outcome::Failed;
            // Worse than what was told: told again.
            w.told &= d.outcome < Outcome::Allowed;
            (w.outcome, w.did, w.event_id, w.record) = (d.outcome, d.did, d.event_id, d.record);
        }
    }

    /// Those that are settled, or have waited for one more look. The outcome
    /// comes a moment later than the detection, and decides how bad it is; what
    /// Defender could not remove it often can a moment later. If more wait than
    /// are kept, the oldest are told as they are.
    fn found(&mut self, tell: &mut Tell) -> Vec<Finding> {
        let mut groups: BTreeMap<(String, Severity, bool), Vec<Detection>> = BTreeMap::new();
        let over = self.waiting.len().saturating_sub(MOST);
        for (i, d) in self.waiting.iter_mut().enumerate() {
            let settled = matches!(d.outcome, Outcome::Gone | Outcome::Allowed);
            if (settled || d.waited || i < over) && !d.told {
                d.told = true;
                let id = if d.threat_id.is_empty() {
                    &d.threat
                } else {
                    &d.threat_id
                };
                let failed = d.outcome == Outcome::Failed;
                groups
                    .entry((id.clone(), d.rated(), failed))
                    .or_default()
                    .push(d.clone());
            }
        }
        self.waiting.drain(..over);
        // One without an outcome may still get a bad one.
        self.waiting
            .retain(|d| !d.told || d.outcome == Outcome::Unknown);
        self.waiting.iter_mut().for_each(|d| d.waited = true);
        groups
            .into_iter()
            .filter_map(|((id, severity, failed), all)| {
                let paths: Vec<&str> = all
                    .iter()
                    .flat_map(|d| d.paths.iter().map(String::as_str))
                    .collect();
                let keys: Vec<String> = match paths.is_empty() {
                    true => vec![format!("{}|{}", id, failed)],
                    false => paths
                        .iter()
                        .map(|p| format!("{}|{}|{}", id, failed, p))
                        .collect(),
                };
                tell.any(FOUND_RULE, severity, keys.iter().map(String::as_str))
                    .then(|| {
                        finding(
                            &all,
                            &paths,
                            severity,
                            &format!("{}|{}|{}", severity, failed, id),
                        )
                    })
            })
            .collect()
    }

    fn switched_off(&mut self, events: &[&Event], tell: &mut Tell) -> Option<Finding> {
        const PARTS: &[(u32, u32, &str, &str)] = &[
            (
                5001,
                5000,
                "real-time",
                "real-time protection was switched off",
            ),
            (
                5010,
                5009,
                "antispyware",
                "scanning for spyware was switched off",
            ),
            (
                5012,
                5011,
                "antivirus",
                "scanning for viruses was switched off",
            ),
        ];
        let mut now: Vec<(&str, &str, &Event, Option<u64>)> = Vec::new();
        for e in events {
            for (off, on, part, how) in PARTS {
                if e.id == *off && self.goes_off(part, tell.today) {
                    now.push((part, how, e, None));
                } else if e.id == *on {
                    self.is_on(part);
                    if let Some(n) = now.iter_mut().find(|n| n.0 == *part) {
                        n.3 = Some(e.time.saturating_sub(n.2.time) / 1000);
                    }
                }
            }
        }
        let first = now.first()?;
        let parts: Vec<&str> = now.iter().map(|n| n.0).collect();
        let how: Vec<&str> = now.iter().map(|n| n.1).collect();
        let mut f = off(
            "Microsoft Defender",
            &parts.join(","),
            &how.join("; "),
            first.2.time / 1000,
        )
        .ev("event_id", first.2.id);
        if let Some(secs) = first.3 {
            f.detail.push_str(&format!(
                " It was switched on again {} seconds later.",
                secs
            ));
            f = f.ev("back_on", "yes");
        }
        Some(f)
    }

    /// Is it news that this is off? Not until it was on again, and at most
    /// once a day.
    pub fn goes_off(&mut self, part: &str, today: u64) -> bool {
        let told = self.off.get(part);
        let new = told.is_none_or(|(day, on)| *on && *day != today);
        let day = if new {
            today
        } else {
            told.map_or(today, |t| t.0)
        };
        self.off.insert(part.into(), (day, false));
        new
    }

    pub fn is_off(&self, part: &str) -> bool {
        self.off.get(part).is_some_and(|(_, on)| !on)
    }

    pub fn is_on(&mut self, part: &str) {
        if let Some((_, on)) = self.off.get_mut(part) {
            *on = true;
        }
    }
}

fn finding(all: &[Detection], paths: &[&str], severity: Severity, key: &str) -> Finding {
    let d = all.iter().max_by_key(|d| d.outcome).unwrap_or(&all[0]);
    let title = if d.test_file() {
        "Microsoft Defender found the harmless antivirus test file (EICAR)".to_string()
    } else {
        let what = match (d.outcome, d.category) {
            (Outcome::Failed, _) => "could not remove malware",
            (_, 1 | 27) => "found unwanted software",
            _ if d.event_id == 1015 => "saw suspicious behaviour",
            _ => "found malware",
        };
        format!("Microsoft Defender {}: {}", what, d.threat)
    };
    let clean = |p: &str| {
        p.split_once(":_")
            .filter(|(k, _)| k.len() < 20)
            .map_or(p, |(_, p)| p)
            .to_string()
    };
    let place = match paths {
        [] => String::new(),
        [one] => format!("It was in {}. ", clean(one)),
        [one, more @ ..] => format!("It was in {} and {} more places. ", clean(one), more.len()),
    };
    let ran = if all.iter().any(|d| d.ran) {
        " It was running, or set to start by itself, when it was found."
    } else if paths.iter().any(|p| at_work(p)) {
        " It may have been running: `path` in the evidence says so, but whoever sent the file could have written that."
    } else {
        ""
    };
    let known = |s: &str| {
        if matches!(s, "Unknown" | "-") {
            String::new()
        } else {
            s.to_string()
        }
    };
    Finding::new(FOUND_RULE, severity, title)
        .key(key)
        .detail(format!(
            "{}{}{} That it was found does not say how it got here, or what ran before.",
            place, d.did, ran
        ))
        .ev("threat", &d.threat)
        .ev("threat_id", &d.threat_id)
        .ev(
            "path",
            paths
                .iter()
                .take(10)
                .copied()
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .ev("count", paths.len())
        .ev("process", known(&d.process))
        .ev("user", known(&d.user))
        .ev("action", &d.did)
        .ev("defender_severity", d.severity)
        .ev("event_id", d.event_id)
        .ev("record", d.record)
}

// integration: defenses
/// Something that protects this host is off. `since`: seconds since 1970.
pub fn off(tool: &str, part: &str, how: &str, since: u64) -> Finding {
    Finding::new(OFF_RULE, Severity::Medium, format!("{} was switched off: {}", tool, part.replace(',', ", ")))
        .key(format!("{}|{}", tool, part))
        .detail(format!("{}. Intruders do this before they bring their tools. Harmless reasons: another antivirus program was installed (Windows then switches Defender off by itself, but some programs only pretend to be one), or an administrator did it.", how))
        .ev("tool", tool)
        .ev("part", part)
        .ev("how", how)
        .ev("since", crate::util::timestamp(since))
}

/// Something was excluded from the checks, or a part switched off by a
/// setting.
fn changed(events: &[&Event], tell: &mut Tell) -> Vec<Finding> {
    const PARTS: &[&str] = &[
        "DisableAntiSpyware",
        "DisableAntiVirus",
        "DisableRealtimeMonitoring",
        "DisableBehaviorMonitoring",
        "DisableIOAVProtection",
        "DisableOnAccessProtection",
        "DisableScriptScanning",
        "DisableScanOnRealtimeEnable",
        "DisableBlockAtFirstSeen",
    ];
    let (mut excluded, mut set, mut refused) = (Vec::new(), Vec::new(), Vec::new());
    for e in events.iter().filter(|e| matches!(e.id, 5007 | 5013)) {
        let value = match e.get("New Value") {
            "" if e.id == 5013 => e.get("Value"),
            v => v,
        };
        // `HKLM\...\DisableRealtimeMonitoring = 0x1()`
        let (name, number) = value.rsplit_once(" = ").unwrap_or((value, ""));
        let last = name.rsplit('\\').next().unwrap_or(name);
        let number = number.trim_start_matches("0x");
        let on = number.starts_with(|c: char| c.is_ascii_hexdigit() && c != '0');
        if e.id == 5007
            && name
                .to_ascii_lowercase()
                .contains("\\windows defender\\exclusions\\")
        {
            excluded.push((clip(name, 300), *e));
        } else if on && PARTS.iter().any(|p| last.eq_ignore_ascii_case(p)) {
            let list = if e.id == 5007 { &mut set } else { &mut refused };
            list.push((clip(name, 300), *e));
        }
    }
    let kinds = [
        (
            excluded,
            "exclusion",
            "Something was excluded from Microsoft Defender's checks",
            "what lies there is no longer checked",
        ),
        (
            set,
            "setting",
            "A part of Microsoft Defender was switched off by a setting",
            "a setting switched a part of it off",
        ),
        (
            refused,
            "refused",
            "Somebody tried to switch off a part of Microsoft Defender, and it was refused",
            "tamper protection refused the change",
        ),
    ];
    let mut out = Vec::new();
    for (all, part, title, how) in kinds {
        let Some((_, e)) = all.first() else { continue };
        let names: Vec<&str> = all.iter().map(|(n, _)| n.as_str()).collect();
        if !tell.any(OFF_RULE, Severity::Medium, names.iter().copied()) {
            continue;
        }
        let mut f = off("Microsoft Defender", part, how, e.time / 1000);
        f.title = title.into();
        f.detail = format!("In Defender's log: {}. Intruders do this before they bring their tools; so do administrators, and installers of other products. Each is reported once.", how);
        out.push(
            f.ev(
                "changed",
                names
                    .iter()
                    .take(10)
                    .copied()
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
            .ev("event_id", e.id),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::events::{event, tests::xml};
    use super::*;
    use crate::detect::extended::Daily;

    /// `more`: what differs from an ordinary detection.
    fn e(id: u32, record: u64, more: &[(&str, &str)]) -> Event {
        let mut data = vec![
            ("Product Name", "Microsoft Defender Antivirus"),
            ("Detection ID", "{1}"),
            ("Threat ID", "2147742967"),
            ("Threat Name", "Trojan:Win32/CryptInject!MSR"),
            ("Severity ID", "5"),
            ("Severity Name", "Grave"),
            ("Category ID", "8"),
            ("Process Name", "Unknown"),
            ("Detection User", r"SHOP\bob"),
            ("Path", r"file:_C:\inetpub\up\a.aspx"),
            ("Action ID", if id == 1117 { "2" } else { "9" }),
            ("Error Code", "0x00000000"),
        ];
        if id >= 5000 {
            data.clear();
        }
        for (n, v) in more {
            data.retain(|(o, _)| o != n);
            data.push((n, v));
        }
        let time = format!("2026-12-31T12:00:{:02}.0Z", record % 60);
        event(&xml(PROVIDER, id, record, &time, &data)).unwrap()
    }

    #[derive(Default)]
    struct Log {
        seen: Seen,
        told: Told,
        daily: Daily,
        day: u64,
    }

    impl Log {
        fn reads(&mut self, events: &[Event]) -> Vec<(Severity, String)> {
            self.full(events)
                .into_iter()
                .map(|f| (f.severity, f.title))
                .collect()
        }
        fn full(&mut self, events: &[Event]) -> Vec<Finding> {
            let (today, daily) = (20_000 + self.day, &mut self.daily);
            let tell = Tell {
                told: &mut self.told,
                room: &mut |rule, severity, user| daily.room(rule, severity, user, today),
                today,
            };
            self.seen.judge(events, tell)
        }
    }

    fn severities(found: Vec<(Severity, String)>) -> Vec<Severity> {
        found.into_iter().map(|f| f.0).collect()
    }

    /// What is told of these alone, after one more look.
    fn alone(events: &[Event]) -> Vec<Severity> {
        let mut log = Log::default();
        let mut all = log.reads(events);
        all.extend(log.reads(&[]));
        severities(all)
    }

    const PATH: &str = "Path";
    const DID: &str = "Action ID";

    /// Anybody can upload a file: Defender takes it away, and the host stays
    /// where it is.
    #[test]
    fn an_upload_that_was_removed_is_medium() {
        for action in ["1", "2", "3", "10"] {
            let mut log = Log::default();
            let f = log.full(&[e(1116, 1, &[]), e(1117, 2, &[(DID, action)])]);
            assert_eq!((f.len(), f[0].severity), (1, Severity::Medium));
            assert_eq!(
                f[0].title,
                "Microsoft Defender found malware: Trojan:Win32/CryptInject!MSR"
            );
            assert!(f[0]
                .detail
                .starts_with(r"It was in C:\inetpub\up\a.aspx. Defender "));
            assert!(!f[0].evidence.contains_key("process"));
        }
        for path in [
            r"webfile:_C:\a|https://example.com/a",
            r"containerfile:_C:\a.zip; file:_C:\a.zip->b",
            "amsi:_w3wp.exe",
            r"CmdLine:_C:\x",
        ] {
            assert_eq!(
                alone(&[e(1117, 2, &[(PATH, path)])]),
                [Severity::Medium],
                "{}",
                path
            );
        }
        // PHP deletes an upload before Defender can.
        let gone = e(1118, 2, &[("Error Code", "0x80508023")]);
        assert_eq!(alone(&[e(1116, 1, &[]), gone]), [Severity::Medium]);
        // Out of some archives Defender can take nothing.
        let stuck = [
            (
                PATH,
                r"containerfile:_C:\up\a.iso; file:_C:\up\a.iso->b.exe",
            ),
            ("Error Code", "0x80508026"),
        ];
        assert_eq!(alone(&[e(1118, 2, &stuck)]), [Severity::Medium]);
        let mut unpacked = stuck;
        unpacked[0].1 = r"file:_C:\up\a.iso->b.exe; file:_C:\up\b.exe";
        assert_eq!(alone(&[e(1118, 2, &unpacked)]), [Severity::High]);
    }

    /// Whoever sends a file or an address chooses what is written there.
    #[test]
    fn a_name_does_not_say_that_it_ran() {
        for path in [
            r"containerfile:_C:\up\a.zip; file:_C:\up\a.zip->x;process:_1.txt",
            r"webfile:_C:\d\a.zip|https://example.com/a?x;process:_1|pid:1",
            r"CmdLine:_convert x; service:_y",
        ] {
            let f = Log::default().full(&[e(1117, 2, &[(PATH, path)])]);
            assert_eq!(f[0].severity, Severity::Medium, "{}", path);
            assert!(f[0].detail.contains("may have been running"));
        }
        // Many copies do not hide it.
        let mut path: String = (0..12).map(|i| format!(r"file:_C:\x\{}; ", i)).collect();
        path.push_str("process:_pid:4711,ProcessStart:1");
        assert_eq!(alone(&[e(1117, 2, &[(PATH, &path)])]), [Severity::High]);
    }

    #[test]
    fn what_stayed_or_ran_is_high() {
        for bad in [
            e(1118, 2, &[]),
            e(1119, 2, &[]),
            e(1117, 2, &[("Error Code", "0x80070005")]),
            e(1117, 2, &[(DID, "6")]),
            e(
                1117,
                2,
                &[(PATH, r"file:_C:\a.exe; process:_pid:4711,ProcessStart:1")],
            ),
            e(1117, 2, &[(PATH, r"behavior:_process: C:\a.exe, pid:4711")]),
            e(1117, 2, &[(PATH, r"runkey:_HKLM\Software\a")]),
        ] {
            assert_eq!(
                alone(&[e(1116, 1, &[]), bad.clone()]),
                [Severity::High],
                "{:?}",
                bad
            );
        }
        // Unwanted software, nothing much, and the test file never are.
        for more in [
            ("Category ID", "27"),
            ("Severity ID", "2"),
            ("Threat Name", "Virus:DOS/EICAR_Test_File"),
        ] {
            assert_eq!(
                alone(&[e(1118, 2, &[more])]),
                [Severity::Medium],
                "{:?}",
                more
            );
        }
    }

    #[test]
    fn a_detection_waits_for_its_outcome() {
        let mut log = Log::default();
        assert!(log.reads(&[e(1116, 1, &[])]).is_empty() && log.seen.waits());
        // (Also over a restart.)
        log.seen = serde_json::from_str(&serde_json::to_string(&log.seen).unwrap()).unwrap();
        assert_eq!(
            severities(log.reads(&[e(1117, 2, &[])])),
            [Severity::Medium]
        );
        assert!(!log.seen.waits() && log.reads(&[]).is_empty());
        // None comes: it is not known to be bad.
        let mut log = Log::default();
        log.reads(&[e(1116, 1, &[])]);
        let f = log.full(&[]);
        assert_eq!((f.len(), f[0].severity), (1, Severity::Medium));
        assert!(f[0].detail.contains("not in its log yet"));
        assert!(log.reads(&[]).is_empty());
        // It comes later: only if it is bad.
        let mut other = Log {
            seen: log.seen.clone(),
            told: log.told.clone(),
            ..Log::default()
        };
        assert!(other.reads(&[e(1117, 3, &[])]).is_empty());
        assert!(log.reads(&[e(1118, 3, &[])]).is_empty(), "it tries again");
        let again = e(1118, 4, &[]);
        assert_eq!(severities(log.reads(&[again])), [Severity::High]);
        assert!(log.reads(&[]).is_empty());
        // A file that was in use for a moment.
        let mut log = Log::default();
        assert!(log.reads(&[e(1116, 1, &[]), e(1118, 2, &[])]).is_empty());
        assert_eq!(
            severities(log.reads(&[e(1117, 3, &[])])),
            [Severity::Medium]
        );
    }

    #[test]
    fn uploads_do_not_hide_what_is_worse() {
        let mut log = Log::default();
        let copies: Vec<Event> = (2..250)
            .map(|i| {
                let (id, path) = (format!("{{{}}}", i), format!(r"file:_C:\up\{}", i));
                e(1117, i, &[("Detection ID", &id), (PATH, &path)])
            })
            .collect();
        let allowed = e(
            1117,
            1,
            &[("Detection ID", "{x}"), ("Threat ID", "7"), (DID, "6")],
        );
        // More at once than are kept: the first is told all the same.
        let mut events = vec![allowed.clone()];
        events.extend(copies);
        let mut f = severities(log.reads(&events));
        f.sort();
        assert_eq!(f, [Severity::Medium, Severity::High]);
        assert!(log.reads(&[allowed]).is_empty(), "it was not forgotten");
        // Nor are those that still wait.
        let waiting: Vec<Event> = (0..250)
            .map(|i| {
                e(
                    1116,
                    i,
                    &[
                        ("Detection ID", &format!("{{{}}}", i)),
                        (PATH, &i.to_string()),
                    ],
                )
            })
            .collect();
        let mut log = Log::default();
        assert_eq!(log.full(&waiting)[0].evidence["count"], "50");
        assert_eq!(log.full(&[])[0].evidence["count"], "200");
        assert!(log.seen.waiting.len() <= MOST);
    }

    #[test]
    fn many_copies_are_one_finding() {
        let copies: Vec<Event> = (0..50)
            .map(|i| {
                let (id, path) = (format!("{{{}}}", i), format!(r"file:_C:\x\{}", i));
                e(1117, i, &[("Detection ID", &id), (PATH, &path)])
            })
            .collect();
        let mut log = Log::default();
        let f = log.full(&copies);
        assert_eq!((f.len(), f[0].evidence["count"].as_str()), (1, "50"));
        assert_eq!(f[0].evidence["path"].lines().count(), 10);
        assert!(log.reads(&copies).is_empty(), "told");
        // A visitor with a new file every time does not bury the rest.
        let mut n = 0;
        for c in 100..200u64 {
            let (id, path) = (format!("{{{}}}", c), format!(r"file:_C:\x\{}", c));
            n += log
                .reads(&[e(1117, c, &[("Detection ID", &id), (PATH, &path)])])
                .len();
        }
        assert_eq!(n, 9, "ten a day, then a summary");
        log.reads(&[e(1118, 300, &[])]);
        assert_eq!(severities(log.reads(&[])), [Severity::High]);
    }

    #[test]
    fn only_defender_itself_is_believed() {
        let mut forged = e(1118, 1, &[]);
        forged.writer = "S-1-5-21-1-2-3-1001".into();
        let mut other = e(5001, 1, &[]);
        other.provider = "Else".into();
        assert!(Log::default().reads(&[forged, other]).is_empty());
    }

    #[test]
    fn switched_off_is_told_once_until_it_is_on_again() {
        let mut log = Log::default();
        let f = log.full(&[e(5001, 1, &[]), e(5012, 1, &[]), e(5000, 6, &[])]);
        assert_eq!(f.len(), 1);
        assert_eq!(
            f[0].title,
            "Microsoft Defender was switched off: real-time, antivirus"
        );
        assert_eq!(f[0].severity, Severity::Medium);
        for (k, v) in [
            ("tool", "Microsoft Defender"),
            ("since", "2026-12-31T12:00:01Z"),
            ("back_on", "yes"),
        ] {
            assert_eq!(f[0].evidence[k], v);
        }
        assert!(f[0]
            .detail
            .ends_with("It was switched on again 5 seconds later."));
        assert!(log.reads(&[e(5001, 7, &[])]).is_empty(), "once a day");
        log.day = 1;
        assert!(log.reads(&[e(5001, 8, &[])]).is_empty(), "still off");
        assert_eq!(log.reads(&[e(5000, 9, &[]), e(5001, 10, &[])]).len(), 1);
    }

    #[test]
    fn settings_that_switch_something_off() {
        let key = r"HKLM\SOFTWARE\Microsoft\Windows Defender\";
        let to = |id: u32, v: &str| {
            e(
                id,
                1,
                &[("Old Value", ""), ("New Value", &format!("{}{}", key, v))],
            )
        };
        let mut log = Log::default();
        let f = log.full(&[
            to(5007, r"Exclusions\Paths\C:\Example = 0x0"),
            to(5007, r"Exclusions\Paths\C:\Other = 0x0"),
        ]);
        assert_eq!(
            (f.len(), f[0].title.as_str()),
            (1, "Something was excluded from Microsoft Defender's checks")
        );
        assert!(
            f[0].evidence["changed"].contains(r"C:\Example")
                && f[0].evidence["changed"].contains(r"C:\Other")
        );
        for quiet in [
            to(5007, r"Exclusions\Paths\C:\Example = 0x0"),
            to(5007, r"Signature Updates\EngineVersion = 1.1.2"),
            to(
                5007,
                r"Real-Time Protection\DisableRealtimeMonitoring = 0x0",
            ),
            // Twenty of these come with each group policy update.
            to(
                5013,
                r"real-time protection\DisableOnAccessProtection = 0x0()",
            ),
            e(
                5007,
                1,
                &[
                    (
                        "Old Value",
                        r"HKLM\x\Windows Defender\Exclusions\Paths\C:\Old = 0x0",
                    ),
                    ("New Value", ""),
                ],
            ),
        ] {
            assert!(
                log.reads(std::slice::from_ref(&quiet)).is_empty(),
                "{:?}",
                quiet
            );
        }
        let set = to(
            5007,
            r"Real-Time Protection\DisableRealtimeMonitoring = 0x1",
        );
        assert_eq!(log.reads(std::slice::from_ref(&set)).len(), 1);
        assert!(log.reads(&[set]).is_empty());
        let refused = to(5013, r"real-time protection\DisableScriptScanning = 0x1()");
        assert!(log.reads(&[refused])[0].1.contains("refused"));
    }
}
