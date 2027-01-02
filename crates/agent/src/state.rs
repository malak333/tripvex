//! Persistent agent state: the learned baseline and response bookkeeping.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// What an account looked like before Tripvex locked it.
#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq, Eq)]
#[serde(default)]
pub struct LockPrior {
    /// Its password was already locked.
    pub password_locked: bool,
    /// Its expiry field in /etc/shadow (days, or empty).
    pub expire: String,
    /// The incident it was locked for.
    pub incident: String,
    /// Other incidents that want it locked as well.
    pub also: BTreeSet<String>,
}

/// What an administrator decided about containment on this host.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Arming {
    /// Nobody armed it yet (`response.arming = "auto"` and
    /// `alert_only_days = 0` can still make it act).
    Waiting,
    /// `tripvex-agent arm`, or armed before that command existed.
    Armed,
    /// `tripvex-agent disarm`: wins over every setting until the next `arm`.
    Disarmed,
}

/// A finding that would have isolated or shut down this host, had it been
/// armed. For the review that `tripvex-agent arm` asks for.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct WouldHave {
    pub rule: String,
    pub key: String,
    pub title: String,
    pub count: u64,
    pub first_ts: u64,
    pub last_ts: u64,
    /// Seen during the planned work that is under way (or was the last).
    pub in_work: bool,
}

/// An incident for which this host contained itself.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct Containment {
    /// Empty for an isolation by a version that did not keep this list.
    pub incident: String,
    pub ts: u64,
    pub title: String,
    pub isolated: bool,
    pub accounts: Vec<String>,
}

/// An `arm` or `disarm` that the server has not been told about yet.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct ArmingReport {
    pub armed: bool,
    pub by: String,
    pub ts: u64,
    /// When the planned work ends that it was disarmed for (0: no end).
    pub until: u64,
    /// That work is over.
    pub over: bool,
    /// What would have contained the host during it.
    pub found: Vec<String>,
}

/// The keys in an `authorized_keys` file, to tell a rewrite that only removes
/// repeated ones from a change (see `detect::fim`).
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct KeyList {
    /// SHA-256 of the file this was read from.
    pub of: String,
    /// SHA-256 of its lines, without those that repeat a key.
    pub keys: String,
    /// How many lines it has, repeated ones included.
    pub lines: u64,
}

#[derive(Serialize, Deserialize, Default, Debug)]
#[serde(default)]
pub struct State {
    /// When the agent first ran on this host; starts the alert-only period.
    pub first_seen_ts: u64,
    /// When the baseline was first learned (0 = never).
    pub baseline_ts: u64,
    /// path -> fingerprint for every integrity-checked file.
    pub files: BTreeMap<String, String>,
    /// path -> its keys, for every watched `authorized_keys`.
    pub key_lists: BTreeMap<String, KeyList>,
    /// path -> the file it led to when it was last judged, for every watched
    /// program (/bin/sh -> /usr/bin/dash).
    pub leads_to: BTreeMap<String, String>,
    /// Changed programs that the package manager is still being asked about.
    pub held: Vec<crate::detect::updates::Held>,
    /// What the rules of the extended profile remember.
    pub extended: crate::detect::extended::Memory,
    /// Directories whose listing has been learned.
    pub dirs: BTreeSet<String>,
    /// Local accounts: name -> uid.
    pub users: BTreeMap<String, u32>,
    pub users_learned: bool,
    /// Known TCP listeners ("tcp:22").
    pub listeners: BTreeSet<String>,
    pub listeners_learned: bool,
    /// Those of `listeners` that opened after the baseline -> since when they
    /// have been closed (0: open). See `detect::net::forget_closed`.
    pub later_listeners: BTreeMap<String, u64>,
    /// The ports that a version up to 0.6.3 learned have been sorted into
    /// `later_listeners`, if they were closed.
    pub listeners_sorted: bool,
    /// When a containment response last fired (boot-loop guard).
    pub last_response_ts: u64,
    /// How the host was isolated, if it currently is (for `release`).
    pub isolation: Vec<String>,
    /// This agent applied the isolation itself and keeps it in force. False
    /// in state written by versions that never did (it may be stale).
    pub isolation_managed: bool,
    /// The start of the host (its boot id) in which that was last known to be
    /// in force: firewall rules do not outlast a restart.
    pub isolation_boot: Option<String>,
    /// What isolated this host or locked accounts on it and has not been
    /// released, the oldest first (shown before `release` undoes it).
    pub containments: Vec<Containment>,
    /// Older ones that no longer fit in `containments`.
    pub containments_dropped: u64,
    /// Accounts the agent locked (for `release`).
    pub locked_accounts: Vec<String>,
    /// How each locked account was before (restored on unlock).
    pub lock_prior: BTreeMap<String, LockPrior>,
    /// When each of them was last locked (`respond::LOCKING`: that was not
    /// finished). Not there if a version up to 0.6.0 did it.
    pub locked_at: BTreeMap<String, u64>,
    /// Commands already carried out, and the answer given (no replays).
    pub done_commands: Vec<(String, String)>,
    /// Releases that were carried out and did not (all) work, likewise: done
    /// once more, one would find nothing left to undo and call that a success.
    pub failed_releases: Vec<(String, String)>,
    /// Findings seen but not yet handled (the agent may be killed meanwhile).
    pub pending: Vec<tripvex_common::Finding>,
    /// `pending` came from a start-up scan (which never contains the host).
    pub pending_startup: bool,
    /// Watch patterns that had a complete first pass.
    pub globs: BTreeSet<String>,
    /// Primary-group members are part of `admins` (since 0.2).
    pub admins_primary: bool,
    /// Members of groups that amount to root ("docker:bob").
    pub root_groups: BTreeSet<String>,
    pub root_groups_learned: bool,
    /// Server addresses as last resolved, for isolating when DNS is down.
    pub server_ips: Vec<String>,
    /// Members of administrative groups ("sudo:alice").
    pub admins: BTreeSet<String>,
    pub admins_learned: bool,
    /// Planted honeytokens: path -> (mtime, atime, size) as last set.
    pub honeytokens: BTreeMap<String, (u64, u64, u64)>,
    /// The same for those of `[[honeytokens.extra]]`. (An older agent would
    /// take a backup for an intruder if they stood above.)
    pub extra_decoys: BTreeMap<String, (u64, u64, u64)>,
    /// Canary decoys planted on this host (also watched as honeytokens).
    pub decoys: Vec<tripvex_common::Decoy>,
    /// The server has acknowledged `decoys`.
    pub decoys_registered: bool,
    /// Whether this host may act (since 0.5). `None`: written by an earlier
    /// version, and not judged yet (see `respond::settle_arming`).
    pub arming: Option<Arming>,
    /// `arming` is `Disarmed` only until this is over (see `work.rs`).
    pub work: Option<crate::work::Work>,
    /// Changes of `arming` still to be reported.
    pub arming_reports: Vec<ArmingReport>,
    /// What would have contained this host while it only alerted.
    pub would_have: Vec<WouldHave>,
    /// Since when `would_have` has been kept (0: the agent has not run).
    pub would_have_since: u64,
    /// Distinct findings that no longer fit in `would_have`.
    pub would_have_more: u64,
    /// When this machine was last seen to run the Tripvex server.
    pub server_seen_ts: u64,
    /// When each server (by the host in its URL) last answered from another
    /// machine: see `serverhost`.
    pub server_elsewhere: BTreeMap<String, u64>,
    /// An earlier state file could not be read, or was gone: what it said,
    /// including whether the host was armed, is lost. Kept until that has
    /// been reported.
    pub lost: bool,
    /// See `work.rs`.
    #[serde(skip)]
    pub work_run: crate::work::Run,
    /// The host is meant to be isolated, and is not: its firewall rules are
    /// gone and could not be put back.
    #[serde(skip)]
    pub isolation_lapsed: bool,
    /// Since when the firewall tool has not said whether they are there.
    #[serde(skip)]
    pub isolation_unsure: Option<std::time::Instant>,
    /// Its interfaces were taken down: not before this is the firewall tried
    /// again, so that they can come up.
    #[serde(skip)]
    pub isolation_retry: Option<std::time::Instant>,
    /// Since when, in this run, the clock has been behind `first_seen_ts`.
    #[serde(skip)]
    pub behind_since: Option<std::time::Instant>,
    /// Since when this run has seen the closed `later_listeners` closed.
    #[serde(skip)]
    pub watched_closed: BTreeMap<String, std::time::Instant>,
    #[serde(skip)]
    path: PathBuf,
    #[serde(skip)]
    dirty: bool,
    /// When a state without `extended` was last written, and said so.
    #[serde(skip)]
    partly_saved: Option<std::time::Instant>,
}

/// Says that there has been a state file: without one, the host is new only if
/// this is missing too.
fn had_state(state_file: &Path) -> PathBuf {
    state_file.with_file_name("state.known")
}

/// What the rules of the extended profile remember is of no use to anyone
/// else, and must not be a reason to lose how this host was contained.
fn read_state(bytes: &[u8]) -> serde_json::Result<State> {
    let e = match serde_json::from_slice(bytes) {
        Ok(s) => return Ok(s),
        Err(e) => e,
    };
    let Ok(serde_json::Value::Object(mut all)) = serde_json::from_slice(bytes) else {
        return Err(e);
    };
    if all.remove("extended").is_none() {
        return Err(e);
    }
    let Ok(s) = serde_json::from_value(serde_json::Value::Object(all)) else {
        return Err(e);
    };
    crate::warn!(
        "state file: what the rules of the extended profile remember could not be read ({}); \
         they learn it again. Everything else is as it was",
        e
    );
    Ok(s)
}

/// How many different findings `would_have` holds.
const WOULD_HAVE_MAX: usize = 50;

/// One line of at most `max` characters that is safe to print: names in
/// findings are chosen by whoever caused them, and a terminal obeys control
/// characters and text-direction marks.
pub fn plain(s: &str, max: usize) -> String {
    let shown = |c: char| {
        !c.is_control()
            && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{61c}' | '\u{feff}')
    };
    let clean: String = s.chars().map(|c| if shown(c) { c } else { '?' }).collect();
    crate::util::clip(&clean, max)
}

impl State {
    pub fn load(state_dir: &Path) -> State {
        let path = state_dir.join("state.json");
        // A host without a readable state is a new one: not armed.
        let fresh = |lost: bool| State {
            arming: Some(Arming::Waiting),
            lost,
            ..State::default()
        };
        let mut s: State = match std::fs::read(&path) {
            Ok(bytes) => match read_state(&bytes) {
                Ok(s) => s,
                Err(e) => {
                    crate::warn!(
                        "state file {} is corrupt ({}); re-learning the baseline",
                        path.display(),
                        e
                    );
                    fresh(true)
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let had_one = had_state(&path).exists();
                if had_one {
                    crate::warn!(
                        "state file {} is gone; re-learning the baseline",
                        path.display()
                    );
                }
                fresh(had_one)
            }
            Err(e) => {
                crate::warn!(
                    "state file {} cannot be read ({}); re-learning the baseline",
                    path.display(),
                    e
                );
                fresh(true)
            }
        };
        s.path = path;
        s
    }

    /// `load`, for looking only: `save` does nothing.
    pub fn load_read_only(state_dir: &Path) -> State {
        let mut s = State::load(state_dir);
        s.path = PathBuf::new();
        s
    }

    pub fn touch(&mut self) {
        self.dirty = true;
    }

    pub fn save(&mut self) {
        if !self.dirty || self.path.as_os_str().is_empty() {
            return;
        }
        match self.written(serde_json::to_vec) {
            Ok(bytes) => match crate::util::write_private(&self.path, &bytes) {
                Ok(()) => {
                    self.dirty = false;
                    let mark = had_state(&self.path);
                    if !mark.exists() {
                        let _ = crate::util::write_private(&mark, b"");
                    }
                }
                Err(e) => crate::error!("cannot save state to {}: {}", self.path.display(), e),
            },
            Err(e) => crate::error!("cannot serialise state: {}", e),
        }
    }

    /// All of it, or if that cannot be written all but `extended` (which has
    /// names in it that others choose).
    fn written(
        &mut self,
        write: impl Fn(&State) -> serde_json::Result<Vec<u8>>,
    ) -> serde_json::Result<Vec<u8>> {
        let e = match write(self) {
            Ok(bytes) => return Ok(bytes),
            Err(e) => e,
        };
        let extended = std::mem::take(&mut self.extended);
        let rest = write(self);
        self.extended = extended;
        let hour = std::time::Duration::from_secs(3600);
        if rest.is_ok() && self.partly_saved.is_none_or(|t| t.elapsed() > hour) {
            self.partly_saved = Some(std::time::Instant::now());
            crate::error!(
                "cannot save what the rules of the extended profile remember ({}): they learn \
                 it again after a restart. Everything else is saved",
                e
            );
        }
        rest
    }

    /// Is it the one kept in this state directory? (Not a throwaway one.)
    pub fn is_kept_in(&self, state_dir: &Path) -> bool {
        self.path.parent() == Some(state_dir)
    }

    /// Did the last `save` fail? Then a restart forgets what changed.
    pub fn unsaved(&self) -> bool {
        self.dirty && !self.path.as_os_str().is_empty()
    }

    /// Note findings that would have contained this host had it been armed:
    /// at most 50 different ones, the rest are counted. When full, the rule
    /// with the most entries gives up its oldest, so that one noisy rule
    /// cannot push the others off the list.
    pub fn note_would_have<'a>(
        &mut self,
        findings: impl Iterator<Item = &'a tripvex_common::Finding>,
        now: u64,
    ) {
        let in_work = self.work.is_some();
        for f in findings {
            self.dirty = true;
            let (rule, key) = (plain(&f.rule, 80), plain(&f.key, 300));
            if let Some(w) = self
                .would_have
                .iter_mut()
                .find(|w| w.rule == rule && w.key == key)
            {
                w.count = w.count.saturating_add(1);
                w.last_ts = now;
                w.in_work |= in_work;
                continue;
            }
            self.would_have.push(WouldHave {
                rule,
                key,
                title: plain(&f.title, 200),
                count: 1,
                first_ts: now,
                last_ts: now,
                in_work,
            });
            if self.would_have.len() <= WOULD_HAVE_MAX {
                continue;
            }
            let of = |rule: &str| self.would_have.iter().filter(|w| w.rule == rule).count();
            let oldest = self
                .would_have
                .iter()
                .enumerate()
                .max_by_key(|(_, w)| (of(&w.rule), std::cmp::Reverse(w.last_ts)))
                .map(|(i, _)| i);
            if let Some(i) = oldest {
                self.would_have.remove(i);
                self.would_have_more = self.would_have_more.saturating_add(1);
            }
        }
    }

    /// Forget the learned baseline (keeps response bookkeeping).
    pub fn reset_baseline(&mut self) {
        self.baseline_ts = 0;
        self.files.clear();
        self.leads_to.clear();
        self.held.clear();
        self.dirs.clear();
        self.users.clear();
        self.users_learned = false;
        self.listeners.clear();
        self.listeners_learned = false;
        self.later_listeners.clear();
        self.watched_closed.clear();
        self.listeners_sorted = false;
        self.admins.clear();
        self.admins_learned = false;
        self.admins_primary = false;
        self.root_groups.clear();
        self.root_groups_learned = false;
        self.globs.clear();
        self.pending.clear();
        self.extended.start_over();
        if !self.path.as_os_str().is_empty() {
            // The system's programs as they were, which the rules of the
            // extended profile keep next to the state.
            let programs = self.path.with_file_name("programs.json");
            match std::fs::remove_file(&programs) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    crate::error!("cannot remove {}: {}", programs.display(), e)
                }
                _ => {}
            }
        }
        self.dirty = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tripvex_common::{Finding, Severity};

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tripvex-state-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn only_a_state_from_an_earlier_version_leaves_arming_open() {
        let d = dir("arming");
        let s = State::load(&d);
        assert_eq!((s.arming, s.lost), (Some(Arming::Waiting), false), "new");
        for bad in ["", "{", "{\"arming\":\"later\"}"] {
            std::fs::write(d.join("state.json"), bad).unwrap();
            let s = State::load(&d);
            assert_eq!(
                (s.arming, s.lost),
                (Some(Arming::Waiting), true),
                "corrupt: {:?}",
                bad
            );
        }
        std::fs::write(d.join("state.json"), "{\"first_seen_ts\":1790000000}").unwrap();
        let mut s = State::load(&d);
        assert_eq!((s.arming, s.lost), (None, false), "0.4");
        s.arming = Some(Arming::Disarmed);
        s.touch();
        s.save();
        assert_eq!(State::load(&d).arming, Some(Arming::Disarmed));
        // Learning the baseline again does not arm or disarm.
        let mut s = State::load(&d);
        s.reset_baseline();
        s.save();
        assert_eq!(State::load(&d).arming, Some(Arming::Disarmed));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Killed between saving the new state and telling the server.
    #[test]
    fn a_lost_state_is_remembered_until_it_was_reported() {
        let d = dir("lost");
        std::fs::write(d.join("state.json"), "{").unwrap();
        let mut s = State::load(&d);
        assert!(s.lost);
        s.touch();
        s.save();
        assert!(State::load(&d).lost, "forgotten before anyone was told");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_deleted_state_file_is_not_a_new_host() {
        let d = dir("deleted");
        let mut s = State::load(&d);
        assert!(!s.lost, "a new host");
        s.arming = Some(Arming::Armed);
        s.touch();
        s.save();
        assert!(!s.unsaved());
        assert!(!State::load(&d).lost);
        std::fs::remove_file(d.join("state.json")).unwrap();
        let s = State::load(&d);
        assert_eq!((s.arming, s.lost), (Some(Arming::Waiting), true));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Whatever becomes of `extended`, a restart must still know how to undo
    /// a containment.
    #[test]
    fn what_the_extended_rules_remember_cannot_cost_the_rest() {
        let mut s: State =
            serde_json::from_str(r#"{"isolation":["nft"],"extended":{"learned":true}}"#).unwrap();
        let learned = |s: &State| {
            let m = serde_json::to_string(&s.extended).unwrap();
            m.contains(r#""learned":true"#)
        };
        assert!(learned(&s));
        let refuse = |s: &State| {
            if learned(s) {
                return Err(serde::ser::Error::custom("a name that is not text"));
            }
            serde_json::to_vec(s)
        };
        let saved = read_state(&s.written(refuse).unwrap()).unwrap();
        assert_eq!(saved.isolation, ["nft"]);
        assert!(!learned(&saved) && learned(&s), "only the copy lacks it");

        let d = dir("extended");
        let f = d.join("state.json");
        let mut s = State::load(&d);
        s.arming = Some(Arming::Armed);
        s.isolation = vec!["nft".into()];
        s.touch();
        s.save();
        let text = std::fs::read_to_string(&f).unwrap();
        // As a later version might write it.
        let (odd, n) = (r#""extended":{"held":7,"#, r#""extended":{"#);
        assert!(text.contains(n), "{}", text);
        std::fs::write(&f, text.replacen(n, odd, 1)).unwrap();
        let s = State::load(&d);
        assert_eq!((s.arming, s.lost), (Some(Arming::Armed), false));
        assert_eq!(s.isolation, ["nft"]);
        // What is wrong elsewhere is as bad as it was.
        std::fs::write(&f, text.replacen("\"armed\"", "\"later\"", 1)).unwrap();
        assert!(State::load(&d).lost);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_new_baseline_forgets_what_the_extended_rules_know() {
        let d = dir("baseline");
        std::fs::write(
            d.join("state.json"),
            r#"{"arming":"armed","extended":{"learned":true,"config":{"path":"kept"},"windows":{"learned":true}}}"#,
        )
        .unwrap();
        std::fs::write(d.join("programs.json"), "{}").unwrap();
        let mut s = State::load(&d);
        assert!(serde_json::to_string(&s.extended).unwrap().contains("true"));
        // One that is only looked at leaves the files alone.
        State::load_read_only(&d).reset_baseline();
        assert!(d.join("programs.json").exists());
        s.reset_baseline();
        s.save();
        assert!(!d.join("programs.json").exists());
        let s = State::load(&d);
        assert_eq!(s.arming, Some(Arming::Armed));
        let left = serde_json::to_string(&s.extended).unwrap();
        assert!(!left.contains("true") && left.contains("kept"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn repeated_findings_are_counted_once() {
        let mut s = State::default();
        let f = Finding::new("fim.sudoers", Severity::Critical, "sudoers changed").key("a");
        s.note_would_have([&f, &f].into_iter(), 100);
        s.note_would_have([&f].into_iter(), 200);
        assert_eq!(s.would_have.len(), 1);
        let w = &s.would_have[0];
        assert_eq!((w.count, w.first_ts, w.last_ts), (3, 100, 200));
    }

    #[test]
    fn a_noisy_rule_does_not_push_the_others_out() {
        let mut s = State::default();
        let quiet = Finding::new("fim.sudoers", Severity::Critical, "s").key("quiet");
        s.note_would_have([&quiet].into_iter(), 1);
        for i in 0..200u64 {
            let f = Finding::new("proc.service_shell", Severity::Critical, "x").key(i.to_string());
            s.note_would_have([&f].into_iter(), 10 + i);
        }
        assert_eq!(s.would_have.len(), WOULD_HAVE_MAX);
        assert_eq!(s.would_have_more, 151);
        assert!(s.would_have.iter().any(|w| w.key.ends_with("|quiet")));
        assert!(
            s.would_have.iter().any(|w| w.key.ends_with("|199")),
            "the newest"
        );
    }

    #[test]
    fn names_from_findings_cannot_steer_the_terminal() {
        let mut s = State::default();
        let f = Finding::new(
            "r",
            Severity::Critical,
            "a\u{1b}[2Jb\nc\u{202e}d\u{9b}e\u{7f}",
        )
        .key("k\r\u{1b}]0;x\u{7}");
        s.note_would_have([&f].into_iter(), 1);
        assert_eq!(s.would_have[0].title, "a?[2Jb?c?d?e?");
        assert_eq!(s.would_have[0].key, "r|k??]0;x?");
        assert!(plain(&"x".repeat(5000), 200).len() < 210);
        assert_eq!(plain("Zoë: /etc/sudoers", 200), "Zoë: /etc/sudoers");
    }
}
