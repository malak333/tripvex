//! Package updates of the programs that `fim.system_binary` watches.
//!
//! An update replaces `sudo` or `sshd` as an intruder would. So a finding about
//! such a program waits here until the package manager's records have been
//! looked at: content that a package has on record is rated medium, anything
//! else stays high. The records are read on a thread of their own, because that
//! can take a while and an update is recorded only after the files are in place.
//!
//! Only findings are held back. The integrity check has already noted the new
//! content, and sees the next change as usual.

use super::fim::{self, Fim, PROGRAM_RULE};
use super::kevents;
use crate::config::Config;
use crate::packages::{Known, Packages};
use crate::state::State;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tripvex_common::{Finding, Severity};

/// A package manager puts a package's files in place first and records them
/// right after. While one is at work, content that is not on record is looked
/// up again for this long.
const RECORDING: Duration = Duration::from_secs(30);
/// Without any answer for this long, a finding goes out as it is.
const PATIENCE: Duration = Duration::from_secs(40);

/// A finding that waits for an answer. Part of the state: an agent that is
/// restarted asks again.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Held {
    pub finding: Finding,
    /// The changed file, without links.
    place: PathBuf,
    /// Reported unchecked when the agent stopped.
    #[serde(default)]
    pub told: bool,
}

struct Question {
    key: String,
    place: PathBuf,
    sha256: String,
    asked: Instant,
}

/// Does it make a difference whether a package update changed a program?
pub fn matter(cfg: &Config) -> bool {
    let severity = cfg.rules.get(PROGRAM_RULE).and_then(|r| r.severity);
    super::rule_active(cfg, PROGRAM_RULE) && severity.is_none()
}

/// What is known about the watched programs.
pub fn fingerprints(fim: &Fim, state: &State) -> BTreeMap<String, String> {
    fim.programs()
        .filter_map(|p| Some((p.to_string(), state.files.get(p)?.clone())))
        .collect()
}

/// The file a path leads to, free of links.
fn leads_to(path: &str) -> Option<PathBuf> {
    std::fs::canonicalize(path).ok()
}

/// Is `now` the file that `before` was? Its directory may have become a link
/// since then (/bin -> /usr/bin), but not the file.
fn same_place(before: &str, now: &Path) -> bool {
    let before = Path::new(before);
    before.file_name() == now.file_name()
        && before
            .parent()
            .and_then(|d| std::fs::canonicalize(d).ok())
            .as_deref()
            == now.parent()
}

/// Both are the content of a regular file, with the same mode and owner.
fn only_content_changed(old: &str, new: &str) -> bool {
    let ((oc, om), (nc, nm)) = (fim::split_fp(old), fim::split_fp(new));
    oc.len() == 64 && nc.len() == 64 && oc != nc && !om.is_empty() && om == nm
}

/// Take out of `found` what a package update could have done, if `ask`.
/// `before` has the programs' fingerprints from before the scan.
pub fn hold<'a>(
    state: &mut State,
    programs: impl Iterator<Item = &'a str>,
    before: &BTreeMap<String, String>,
    found: Vec<Finding>,
    ask: bool,
) -> Vec<Finding> {
    let now: BTreeMap<&str, Option<PathBuf>> = programs.map(|p| (p, leads_to(p))).collect();
    let mut out = Vec::new();
    for f in found {
        let path = f.evidence.get("path").cloned().unwrap_or_default();
        let Some(place) = now
            .get(path.as_str())
            .filter(|_| f.rule == PROGRAM_RULE)
            .cloned()
        else {
            out.push(f);
            continue;
        };
        // A link that leads to another program now is no update of the one
        // it led to, whichever package that other one is from.
        let place = place.filter(|p| {
            let known = state.leads_to.get(&path);
            known.is_some_and(|k| same_place(k, p))
        });
        let updated = match (before.get(&path), state.files.get(&path)) {
            (Some(old), Some(new)) => only_content_changed(old, new),
            _ => false,
        };
        match place {
            // (One that administrators allowed is explained already.)
            Some(place) if ask && updated && !f.expected => {
                if !state.held.iter().any(|h| h.finding.key == f.key) {
                    crate::info!(
                        "{} changed: checking whether a package update did that",
                        path
                    );
                    state.held.push(Held {
                        finding: f,
                        place,
                        told: false,
                    });
                }
            }
            _ => out.push(f),
        }
        state.leads_to.remove(&path);
        state.touch();
    }
    // Where a link leads is learned with the first content and after a finding.
    // One that leads elsewhere without one stays noted as it was: its next
    // change is not taken for an update.
    for (path, place) in now {
        if let Some(place) = place.filter(|_| !state.leads_to.contains_key(path)) {
            let place = place.to_string_lossy().into_owned();
            state.leads_to.insert(path.to_string(), place);
            state.touch();
        }
    }
    out
}

pub struct Updates {
    packages: Arc<Packages>,
    desk: Arc<Mutex<Desk>>,
    answer: Sender<(String, Known)>,
    answers: Receiver<(String, Known)>,
    /// Key of every finding asked about -> since when.
    asked: BTreeMap<String, Instant>,
}

/// Where questions wait for the thread that asks package managers. It only
/// runs while there are any: on kernels before 2.6.25 (CentOS 5) a thread that
/// waits for a message keeps a processor busy, because std waits with
/// FUTEX_WAIT_BITSET, which they don't have.
#[derive(Default)]
struct Desk {
    questions: Vec<Question>,
    staffed: bool,
}

impl Updates {
    pub fn new(packages: Packages) -> Updates {
        let (answer, answers) = channel();
        Updates {
            packages: Arc::new(packages),
            desk: Arc::default(),
            answer,
            answers,
            asked: BTreeMap::new(),
        }
    }

    fn ask(&self, q: Question) {
        let mut desk = lock(&self.desk);
        desk.questions.push(q);
        if desk.staffed {
            return;
        }
        let (packages, answer) = (self.packages.clone(), self.answer.clone());
        let at = self.desk.clone();
        // (Without a thread there is no answer, and the finding goes out as it
        // is after a while.)
        let started = std::thread::Builder::new().spawn(move || work(&packages, &at, &answer));
        desk.staffed = started.is_ok();
    }

    /// Has a finding waited long enough?
    pub fn waited_enough(&self) -> bool {
        self.asked.values().any(|t| t.elapsed() >= PATIENCE)
    }

    /// Nobody waits for an answer any more.
    pub fn forget(&mut self) {
        self.asked.clear();
    }

    /// The findings that need not wait any longer. Asks about new ones.
    pub fn judged(&mut self, state: &mut State) -> Vec<Finding> {
        let mut answers: BTreeMap<String, Known> = self.answers.try_iter().collect();
        let mut out = Vec::new();
        for h in std::mem::take(&mut state.held) {
            let key = &h.finding.key;
            let answer = match self.asked.get(key) {
                None => {
                    let asked = Instant::now();
                    self.asked.insert(key.clone(), asked);
                    self.ask(Question {
                        key: key.clone(),
                        place: h.place.clone(),
                        sha256: h
                            .finding
                            .evidence
                            .get("new_sha256")
                            .cloned()
                            .unwrap_or_default(),
                        asked,
                    });
                    None
                }
                Some(t) => answers
                    .remove(key)
                    .or((t.elapsed() >= PATIENCE).then_some(Known::NoAnswer)),
            };
            match answer {
                None => state.held.push(h),
                Some(a) => {
                    self.asked.remove(key);
                    state.touch();
                    out.push(rate(h.finding, a));
                }
            }
        }
        out
    }
}

/// These, unanswered, as they are.
pub fn unchecked(held: &[Held]) -> Vec<Finding> {
    held.iter()
        .map(|h| rate(h.finding.clone(), Known::NoAnswer))
        .collect()
}

fn rate(mut f: Finding, known: Known) -> Finding {
    let more = match known {
        Known::Ships(package) => {
            f.severity = f.severity.min(Severity::Medium);
            f.title = format!("{} (package update: {})", f.title, package);
            let path = f.evidence.get("path").cloned().unwrap_or_default();
            f.detail = format!(
                "{} was replaced by exactly what the package {} has on record for it, with the same owner and permissions: this is what a package update looks like. Root could also have changed that record or installed a package of their own. If no update was due, look at the package manager's log.",
                path, package
            );
            return f.ev("package", package);
        }
        Known::NotOnRecord => "The new content is not on record with dpkg, rpm or pacman, so this does not look like a package update.",
        Known::ChangedAgain => "The file was changed again before this content could be looked up in the package manager's records.",
        Known::NoAnswer => "Whether a package update did this is not known: the package manager's records could not be read in time.",
    };
    f.detail = format!("{} {}", f.detail, more);
    f
}

fn lock(desk: &Mutex<Desk>) -> MutexGuard<'_, Desk> {
    desk.lock().unwrap_or_else(|e| e.into_inner())
}

/// The thread that asks package managers, one question at a time, until there
/// is none left.
fn work(packages: &Packages, desk: &Mutex<Desk>, answer: &Sender<(String, Known)>) {
    let mut open = Vec::new();
    loop {
        {
            let mut desk = lock(desk);
            open.append(&mut desk.questions);
            if open.is_empty() {
                desk.staffed = false;
                return;
            }
        }
        // Each answer is sent at once: the next question can take a while.
        look_up(packages, &mut open, &mut |key, known| {
            if answer.send((key, known)).is_ok() {
                kevents::wake();
            }
        });
        if !open.is_empty() {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

/// Look every open question up once. Those that may still be recorded stay
/// open.
fn look_up(packages: &Packages, open: &mut Vec<Question>, tell: &mut dyn FnMut(String, Known)) {
    // One program often has several paths (/bin/sudo, /usr/bin/sudo).
    let mut seen: BTreeMap<(PathBuf, String), (bool, Known)> = BTreeMap::new();
    open.retain(|q| {
        // An earlier question took so long that nobody waits for this one.
        if q.asked.elapsed() >= PATIENCE {
            return false;
        }
        let (busy, known) = seen
            .entry((q.place.clone(), q.sha256.clone()))
            .or_insert_with(|| {
                // (In this order: what is recorded in between is found.)
                let busy = (packages.busy)();
                (busy, packages.look_up(&q.place, &q.sha256))
            });
        let later = matches!(known, Known::NotOnRecord | Known::NoAnswer);
        if later && *busy && q.asked.elapsed() < RECORDING {
            return true;
        }
        tell(q.key.clone(), known.clone());
        false
    });
}

/// On a host with a dpkg database of its own.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::config::{Profile, RuleCfg};
    use crate::detect::Engine;
    use md5::{Digest, Md5};
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Host {
        root: PathBuf,
        state: State,
        fim: Fim,
        updates: Updates,
        /// Is a package manager running?
        busy: Arc<AtomicBool>,
    }

    fn packages(root: &Path, busy: &Arc<AtomicBool>) -> Packages {
        let busy = busy.clone();
        Packages {
            root: root.into(),
            busy: Box::new(move || busy.load(Ordering::SeqCst)),
            wait: Duration::from_secs(10),
        }
    }

    impl Host {
        /// sudo and dash are installed, sh is a link, /bin leads to /usr/bin.
        fn new(name: &str) -> Host {
            let d = std::env::temp_dir().join(format!("tw-upd-{}-{}", name, std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(d.join("usr/bin")).unwrap();
            std::fs::create_dir_all(d.join("var/lib/dpkg/info")).unwrap();
            std::fs::create_dir_all(d.join("state")).unwrap();
            symlink("usr/bin", d.join("bin")).unwrap();
            symlink("dash", d.join("usr/bin/sh")).unwrap();
            let root = std::fs::canonicalize(&d).unwrap();
            let busy = Arc::new(AtomicBool::new(false));
            let mut h = Host {
                state: State::load(&root.join("state")),
                fim: Fim::for_programs(vec![]),
                updates: Updates::new(packages(&root, &busy)),
                busy,
                root,
            };
            h.watch(&["bin/sudo", "bin/sh"]);
            h.update("sudo", "sudo 1", 0o4755);
            h.update("dash", "dash 1", 0o755);
            assert!(h.pass().is_empty(), "the first pass only learns");
            h
        }

        fn watch(&mut self, programs: &[&str]) {
            self.fim = Fim::for_programs(programs.iter().map(|p| self.path(p)).collect());
        }

        fn path(&self, p: &str) -> String {
            self.root.join(p).to_string_lossy().into_owned()
        }

        /// As package managers and intruders do it: a new file, renamed.
        fn put(&self, name: &str, content: &str, mode: u32) {
            let new = self.root.join("usr/bin/.new");
            std::fs::write(&new, content).unwrap();
            std::fs::set_permissions(&new, std::fs::Permissions::from_mode(mode)).unwrap();
            std::fs::rename(new, self.root.join("usr/bin").join(name)).unwrap();
        }

        fn link(&self, name: &str, to: &str) {
            let _ = std::fs::remove_file(self.root.join("usr/bin").join(name));
            symlink(to, self.root.join("usr/bin").join(name)).unwrap();
        }

        fn record(&self, name: &str, content: &str) {
            let sum = tripvex_common::hex(&Md5::digest(content.as_bytes()));
            let list = self.root.join("var/lib/dpkg/info").join(name);
            let line = format!("{}  usr/bin/{}\n", sum, name);
            std::fs::write(list.with_extension("md5sums"), line).unwrap();
        }

        fn update(&self, name: &str, content: &str, mode: u32) {
            self.put(name, content, mode);
            self.record(name, content);
        }

        /// What `Engine::tick` does with these programs.
        fn pass(&mut self) -> Vec<Finding> {
            let before = fingerprints(&self.fim, &self.state);
            let found = self.fim.scan(&mut self.state);
            let mut out = hold(&mut self.state, self.fim.programs(), &before, found, true);
            out.extend(self.updates.judged(&mut self.state));
            out
        }

        /// Passes until nothing is held back any more.
        fn settle(&mut self) -> Vec<Finding> {
            let mut out = self.pass();
            let since = Instant::now();
            while !self.state.held.is_empty() {
                assert!(since.elapsed() < Duration::from_secs(20), "no answer");
                std::thread::sleep(Duration::from_millis(10));
                out.extend(self.pass());
            }
            assert!(self.pass().is_empty(), "reported once");
            assert!(self.updates.asked.is_empty());
            out
        }

        fn one(&mut self) -> Finding {
            let mut f = self.settle();
            assert_eq!(f.len(), 1, "{:?}", f);
            f.remove(0)
        }

        /// The agent on this host, which has run before.
        fn engine(&mut self, cfg: Config) -> Engine {
            self.state.baseline_ts = 1;
            self.state.touch();
            self.state.save();
            let mut e = Engine::new(cfg, State::load(&self.root.join("state")));
            e.fim = Fim::for_programs(self.fim.programs().map(String::from).collect());
            e.updates = Updates::new(packages(&self.root, &self.busy));
            e
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// What one pass of the engine finds about the watched programs.
    fn tick(e: &mut Engine) -> Vec<Finding> {
        e.last_slow = None;
        let mut f = e.tick();
        e.handled();
        f.retain(|f| f.rule == PROGRAM_RULE);
        f
    }

    fn until_found(e: &mut Engine) -> Finding {
        for _ in 0..200 {
            if let Some(f) = tick(e).pop() {
                return f;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("nothing found");
    }

    fn all() -> Config {
        let mut cfg = Config::default();
        cfg.detect.profile = Profile::Extended;
        cfg
    }

    /// Ubuntu's automatic sudo update isolated two hosts that contain from
    /// high.
    #[test]
    fn a_package_update_is_not_rated_like_tampering() {
        let mut h = Host::new("update");
        h.watch(&["bin/sudo", "usr/bin/sudo", "bin/sh"]);
        assert!(h.settle().is_empty());
        h.update("sudo", "sudo 2", 0o4755);
        let found = h.settle();
        assert_eq!(found.len(), 2);
        for f in found {
            assert_eq!(f.severity, Severity::Medium, "{}", f.title);
            assert_eq!(f.evidence["package"], "sudo (dpkg)");
            assert_eq!(f.evidence["change"], "modified");
            assert!(f.title.ends_with("(package update: sudo (dpkg))"));
        }
        // /bin/sh is dash on Debian.
        h.update("dash", "dash 2", 0o755);
        assert_eq!(h.one().severity, Severity::Medium);
    }

    #[test]
    fn anything_but_the_package_s_own_file_stays_high() {
        type Change = fn(&Host);
        let cases: [(&str, Change); 11] = [
            ("trojan", |h| h.put("sudo", "evil", 0o4755)),
            ("trojan after an update", |h| {
                h.update("sudo", "sudo 2", 0o4755);
                h.put("sudo", "evil", 0o4755);
            }),
            ("another package's program", |h| {
                h.put("sudo", "dash 1", 0o4755)
            }),
            ("made setuid, same content", |h| {
                h.put("dash", "dash 1", 0o4755)
            }),
            ("updated and made setuid", |h| {
                h.update("dash", "dash 2", 0o4755)
            }),
            ("a link to another package's program", |h| {
                h.update("other", "other 1", 0o755);
                h.link("sh", "other");
            }),
            ("a link in place of the program", |h| {
                h.update("other", "other 1", 0o4755);
                h.link("sudo", "other");
            }),
            ("a program of the same name elsewhere", |h| {
                std::fs::create_dir(h.root.join("opt")).unwrap();
                h.put("sudo", "other sudo", 0o4755);
                let other = h.root.join("opt/sudo");
                std::fs::rename(h.root.join("usr/bin/sudo"), &other).unwrap();
                h.link("sudo", "../../opt/sudo");
                let sum = tripvex_common::hex(&Md5::digest(b"other sudo"));
                let list = h.root.join("var/lib/dpkg/info/other.md5sums");
                std::fs::write(list, format!("{}  opt/sudo\n", sum)).unwrap();
            }),
            ("deleted", |h| {
                std::fs::remove_file(h.root.join("usr/bin/sudo")).unwrap()
            }),
            ("not a file any more", |h| h.link("sudo", "sudo")),
            ("new", |h| h.update("login", "login 1", 0o4755)),
        ];
        for (n, (what, change)) in cases.into_iter().enumerate() {
            let mut h = Host::new(&format!("high{}", n));
            h.watch(&["bin/sudo", "bin/sh", "bin/login"]);
            assert!(h.settle().is_empty());
            change(&h);
            let f = h.settle();
            assert_eq!(f.len(), 1, "{}: {:?}", what, f);
            let f = &f[0];
            assert_eq!(f.severity, Severity::High, "{}: {}", what, f.title);
            assert!(!f.evidence.contains_key("package"), "{}", what);
        }
    }

    /// First the link, with the same content, then "an update" of what it now
    /// leads to.
    #[test]
    fn a_link_that_was_moved_is_no_update_later() {
        let mut h = Host::new("moved");
        h.update("other", "dash 1", 0o755);
        h.link("sh", "other");
        assert!(h.settle().is_empty(), "the same content");
        h.update("other", "other 2", 0o755);
        assert_eq!(h.one().severity, Severity::High);
        // Reported, so from here on that is where it leads.
        h.update("other", "other 3", 0o755);
        assert_eq!(h.one().severity, Severity::Medium);
    }

    /// The state of an agent from before this was told apart.
    #[test]
    fn where_a_program_leads_is_learned_from_an_unchanged_one() {
        let mut h = Host::new("learn");
        h.state.leads_to.clear();
        assert!(h.settle().is_empty());
        h.update("dash", "dash 2", 0o755);
        assert_eq!(h.one().severity, Severity::Medium);
        // Not known, and changed already: no way to tell.
        h.state.leads_to.clear();
        h.update("dash", "dash 3", 0o755);
        assert_eq!(h.one().severity, Severity::High);
    }

    /// An upgrade of the distribution makes /bin a link to /usr/bin.
    #[test]
    fn a_directory_that_became_a_link_is_no_move() {
        let mut h = Host::new("merged");
        std::fs::remove_file(h.root.join("bin")).unwrap();
        std::fs::create_dir(h.root.join("bin")).unwrap();
        let old = h.root.join("bin/sudo");
        std::fs::copy(h.root.join("usr/bin/sudo"), &old).unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o4755)).unwrap();
        h.watch(&["bin/sudo"]);
        h.state.leads_to.clear();
        assert!(h.settle().is_empty());
        assert_eq!(h.state.leads_to[&h.path("bin/sudo")], h.path("bin/sudo"));
        std::fs::remove_dir_all(h.root.join("bin")).unwrap();
        symlink("usr/bin", h.root.join("bin")).unwrap();
        assert!(h.settle().is_empty());
        h.update("sudo", "sudo 2", 0o4755);
        assert_eq!(h.one().severity, Severity::Medium);
    }

    /// dpkg renames the program into place, then writes its list.
    #[test]
    fn an_update_is_judged_once_it_is_recorded() {
        let mut h = Host::new("recorded");
        h.busy.store(true, Ordering::SeqCst);
        h.put("sudo", "sudo 2", 0o4755);
        assert!(h.pass().is_empty());
        std::thread::sleep(Duration::from_millis(200));
        assert!(h.pass().is_empty(), "looked up, and not there yet");
        h.record("sudo", "sudo 2");
        assert_eq!(h.one().severity, Severity::Medium);
    }

    /// Whoever locks the package database gains a few seconds, and no more.
    #[test]
    fn a_running_package_manager_does_not_hide_a_trojan() {
        let mut h = Host::new("trojan");
        h.busy.store(true, Ordering::SeqCst);
        h.put("sudo", "evil", 0o4755);
        assert!(h.pass().is_empty());
        std::thread::sleep(Duration::from_millis(200));
        assert!(h.pass().is_empty());
        // Put back meanwhile: both changes are reported, with the lock still
        // held.
        h.put("sudo", "sudo 1", 0o4755);
        let found = h.settle();
        let of = |sev| found.iter().filter(|f| f.severity == sev).count();
        assert_eq!((of(Severity::High), of(Severity::Medium)), (1, 1));
        let evil = found.iter().find(|f| f.severity == Severity::High).unwrap();
        let sha = tripvex_common::hex(&sha2::Sha256::digest(b"evil"));
        assert_eq!(evil.evidence["new_sha256"], sha);
        assert!(evil.detail.contains("changed again"), "{}", evil.detail);

        h.put("sudo", "evil 2", 0o4755);
        assert!(h.pass().is_empty());
        std::thread::sleep(Duration::from_millis(200));
        assert!(h.pass().is_empty());
        h.busy.store(false, Ordering::SeqCst);
        let f = h.one();
        assert_eq!(f.severity, Severity::High);
        assert!(f.detail.contains("not on record"), "{}", f.detail);
    }

    #[test]
    fn a_question_does_not_stay_open_for_long() {
        let h = Host::new("open");
        h.put("sudo", "evil", 0o4755);
        let ago = |secs| {
            vec![Question {
                key: "k".into(),
                place: h.root.join("usr/bin/sudo"),
                sha256: tripvex_common::hex(&sha2::Sha256::digest(b"evil")),
                asked: Instant::now()
                    .checked_sub(Duration::from_secs(secs))
                    .unwrap(),
            }]
        };
        let not_on_record = [("k".to_string(), Known::NotOnRecord)];
        let p = packages(&h.root, &h.busy);
        let look_up = |open: &mut Vec<Question>| {
            let mut told = Vec::new();
            super::look_up(&p, open, &mut |key, known| told.push((key, known)));
            told
        };
        assert_eq!(look_up(&mut ago(0)), not_on_record, "nothing runs");
        h.busy.store(true, Ordering::SeqCst);
        let mut open = ago(29);
        assert!(look_up(&mut open).is_empty());
        assert_eq!(open.len(), 1);
        let mut open = ago(30);
        assert_eq!(look_up(&mut open), not_on_record);
        assert!(open.is_empty());
        // Recorded just after it was seen that a package manager runs.
        let (list, busy) = (h.root.join("var/lib/dpkg/info/sudo.md5sums"), &h.busy);
        let line = format!("{}  bin/sudo\n", tripvex_common::hex(&Md5::digest(b"evil")));
        busy.store(false, Ordering::SeqCst);
        let finishing = Packages {
            root: h.root.clone(),
            busy: Box::new(move || {
                std::fs::write(&list, &line).unwrap();
                false
            }),
            wait: Duration::from_secs(10),
        };
        let mut told = Vec::new();
        super::look_up(&finishing, &mut ago(0), &mut |_, known| told.push(known));
        assert_eq!(told, [Known::Ships("sudo (dpkg)".into())]);
        h.record("sudo", "sudo 1");
        busy.store(true, Ordering::SeqCst);
        // By now it has gone out unanswered.
        let mut open = ago(40);
        assert!(look_up(&mut open).is_empty());
        assert!(open.is_empty());
    }

    /// However long the package manager takes, or never answers.
    #[test]
    fn a_slow_package_manager_holds_nothing_else_up() {
        let mut h = Host::new("slow");
        crate::util::write_script(&h.root.join("usr/bin/rpm"), "exec sleep 8");
        // (Watched, and so asked about, after the one that is on record.)
        h.watch(&["bin/sudo", "usr/bin/sudo", "bin/sh"]);
        assert!(h.settle().is_empty());
        h.update("sudo", "sudo 2", 0o4755);
        // (dpkg has nothing to say about this one.)
        std::fs::remove_file(h.root.join("var/lib/dpkg/info/dash.md5sums")).unwrap();
        h.put("dash", "evil", 0o755);
        let since = Instant::now();
        let mut found = h.pass();
        while found.len() < 2 {
            std::thread::sleep(Duration::from_millis(20));
            found.extend(h.pass());
            assert!(since.elapsed() < Duration::from_secs(6), "waited for rpm");
        }
        assert!(found.iter().all(|f| f.severity == Severity::Medium));
        assert!(h.pass().is_empty());
        assert!(!h.updates.waited_enough());
        for t in h.updates.asked.values_mut() {
            *t = t.checked_sub(PATIENCE).unwrap();
        }
        assert!(h.updates.waited_enough(), "so the next pass comes now");
        let f = h.pass().remove(0);
        assert_eq!(f.severity, Severity::High);
        assert!(f.detail.contains("could not be read"), "{}", f.detail);
        assert!(h.state.held.is_empty() && !h.updates.waited_enough());
    }

    /// A thread that waits for the next question would keep a processor busy
    /// on CentOS 5.
    #[test]
    fn the_thread_ends_when_nothing_is_left_to_ask() {
        fn ended(h: &Host) {
            let since = Instant::now();
            while Arc::strong_count(&h.updates.packages) > 1 {
                assert!(since.elapsed() < Duration::from_secs(10), "still there");
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(!lock(&h.updates.desk).staffed);
        }
        let mut h = Host::new("thread");
        ended(&h);
        for content in ["sudo 2", "sudo 3"] {
            h.update("sudo", content, 0o4755);
            assert_eq!(h.one().severity, Severity::Medium);
            ended(&h);
        }
        // A question that comes just when it leaves is not lost.
        for i in 0..500 {
            h.updates.ask(Question {
                key: i.to_string(),
                place: h.root.join("usr/bin/sudo"),
                sha256: String::new(),
                asked: Instant::now(),
            });
            let got = h.updates.answers.recv_timeout(Duration::from_secs(10));
            assert_eq!(got.unwrap().0, i.to_string());
        }
        ended(&h);
    }

    #[test]
    fn what_configuration_management_did_is_not_asked_about() {
        let mut h = Host::new("expected");
        h.put("sudo", "sudo 2", 0o4755);
        let before = fingerprints(&h.fim, &h.state);
        let mut found = h.fim.scan(&mut h.state);
        found[0].expected = true;
        let out = hold(&mut h.state, h.fim.programs(), &before, found, true);
        assert_eq!((out.len(), h.state.held.len()), (1, 0));
    }

    #[test]
    fn the_engine_reports_an_update_as_soon_as_it_is_judged() {
        let mut h = Host::new("engine");
        let mut e = h.engine(all());
        assert!(tick(&mut e).is_empty());
        h.update("sudo", "sudo 2", 0o4755);
        kevents::take_wake();
        assert!(tick(&mut e).is_empty(), "held back");
        let since = Instant::now();
        while !kevents::take_wake() {
            assert!(since.elapsed() < Duration::from_secs(10), "no wake-up");
            std::thread::sleep(Duration::from_millis(10));
        }
        // (Another test may have asked for that pass.)
        assert_eq!(until_found(&mut e).severity, Severity::Medium);
        assert!(tick(&mut e).is_empty());
    }

    /// What the start-up scan finds never contains the host. Held back, it
    /// would come out later as something new.
    #[test]
    fn what_changed_while_the_agent_was_off_is_not_held_back() {
        let mut h = Host::new("off");
        let mut e = h.engine(all());
        h.put("sudo", "evil", 0o4755);
        let f = tick(&mut e);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
        assert!(e.state.held.is_empty());
    }

    #[test]
    fn an_agent_that_is_killed_asks_again() {
        let mut h = Host::new("killed");
        h.busy.store(true, Ordering::SeqCst);
        let mut e = h.engine(all());
        assert!(tick(&mut e).is_empty());
        h.put("sudo", "sudo 2", 0o4755);
        assert!(tick(&mut e).is_empty());
        h.state = State::load(&h.root.join("state"));
        assert_eq!(h.state.held.len(), 1);
        h.record("sudo", "sudo 2");
        let mut e = h.engine(all());
        let now = tripvex_common::now();
        let (act, report) = e.take_pending(now);
        assert_eq!((act.len(), report.len()), (0, 0));
        assert!(tick(&mut e).is_empty(), "not part of the start-up scan");
        assert_eq!(until_found(&mut e).severity, Severity::Medium);

        // Days later someone has dealt with it: told, not acted on.
        let mut e = h.engine(all());
        let (act, report) = e.take_pending(now + 86_400);
        assert_eq!((act.len(), report.len()), (0, 1));
        assert!(!report[0].next_steps.is_empty());
        assert!(State::load(&h.root.join("state")).held.is_empty());

        // Told when the agent stopped: told again only if it is looked up.
        let mut e = h.engine(all());
        assert_eq!(e.unchecked_at_stop().len(), 1);
        e.state.save();
        h.state = State::load(&h.root.join("state"));
        let mut e = h.engine(all());
        assert_eq!(e.take_pending(now).1.len(), 0);
        assert_eq!(e.state.held.len(), 1);
        assert_eq!(e.take_pending(now + 86_400).1.len(), 0);
        assert!(State::load(&h.root.join("state")).held.is_empty());

        // What nobody wants to be told about is not told either.
        let mut cfg = all();
        cfg.alert.min_severity = Severity::Critical;
        let mut e = h.engine(cfg);
        assert_eq!(e.state.held.len(), 1);
        assert!(e.unchecked().is_empty());
        let (act, report) = e.take_pending(now + 86_400);
        assert_eq!((act.len(), report.len()), (0, 0));
    }

    #[test]
    fn a_new_baseline_forgets_what_waits() {
        let mut h = Host::new("forget");
        h.busy.store(true, Ordering::SeqCst);
        h.put("sudo", "evil", 0o4755);
        assert!(h.pass().is_empty());
        h.state.touch();
        h.state.save();
        let mut state = State::load(&h.root.join("state"));
        assert_eq!(state.held.len(), 1);
        assert_eq!(state.leads_to[&h.path("bin/sh")], h.path("usr/bin/dash"));
        state.reset_baseline();
        assert!(state.held.is_empty() && state.leads_to.is_empty());
    }

    /// Within one wait the same content can come and go more than once.
    #[test]
    fn the_same_change_waits_only_once() {
        let mut h = Host::new("twice");
        h.busy.store(true, Ordering::SeqCst);
        for content in ["sudo 2", "sudo 1", "sudo 2"] {
            h.put("sudo", content, 0o4755);
            let before = fingerprints(&h.fim, &h.state);
            let found = h.fim.scan(&mut h.state);
            let out = hold(&mut h.state, h.fim.programs(), &before, found, true);
            assert!(out.is_empty());
        }
        assert_eq!(h.state.held.len(), 2);
    }

    /// Before the host is powered off, and when the agent stops.
    #[test]
    fn what_still_waits_can_be_had_as_it_is() {
        let mut h = Host::new("waits");
        h.busy.store(true, Ordering::SeqCst);
        let mut e = h.engine(all());
        assert!(tick(&mut e).is_empty());
        h.put("sudo", "evil", 0o4755);
        assert!(tick(&mut e).is_empty());
        let f = e.unchecked();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].detail.contains("not known") && !f[0].next_steps.is_empty());
        assert_eq!(e.state.held.len(), 1, "asked about again after a restart");

        for t in e.updates.asked.values_mut() {
            *t = t.checked_sub(PATIENCE).unwrap();
        }
        assert!(e.waited_enough());
        e.stop_waiting();
        assert!(State::load(&h.root.join("state")).held.is_empty());
        assert!(!e.waited_enough());
        h.busy.store(false, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(1200));
        assert!(tick(&mut e).is_empty(), "reported once");
    }

    /// The default profile does not report this rule, and a severity from the
    /// configuration counts for updates as well.
    #[test]
    fn nobody_is_asked_when_it_makes_no_difference() {
        let mut h = Host::new("moot");
        let mut e = h.engine(Config::default());
        assert!(tick(&mut e).is_empty());
        h.put("sudo", "evil", 0o4755);
        assert!(tick(&mut e).is_empty());
        assert!(e.state.held.is_empty());

        let mut cfg = all();
        let rule = RuleCfg {
            enabled: None,
            severity: Some(Severity::Critical),
        };
        cfg.rules.insert(PROGRAM_RULE.into(), rule);
        let mut e = h.engine(cfg);
        tick(&mut e);
        h.update("sudo", "sudo 3", 0o4755);
        let f = tick(&mut e);
        assert_eq!(f.len(), 1, "at once");
        assert_eq!(f[0].severity, Severity::Critical);
    }
}
