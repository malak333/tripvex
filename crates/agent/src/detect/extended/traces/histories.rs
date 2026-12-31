//! Shell histories: removed, blanked, or with commands taken out.

use super::super::places::{self, Places};
use super::HISTORY_RULE;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashSet};
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tripvex_common::{Finding, Severity};

/// So much of one is read, and so much of all in one pass: a user can make
/// theirs as large as they like.
const MAX_READ: u64 = 256 << 10;
const MAX_ALL: u64 = 8 << 20;
const MAX_LINES: usize = 10_000;
/// Smaller than this, a history says little when it gets shorter.
const WORTH: u64 = 300;
/// A shell that ends writes its history anew. That is over by then.
const SETTLED: Duration = Duration::from_secs(2);

const HISTORIES: &[&str] = &[
    ".bash_history",
    ".zsh_history",
    ".histfile",
    ".ash_history",
    ".sh_history",
    ".history",
    ".local/share/fish/fish_history",
    ".mysql_history",
    ".psql_history",
    ".python_history",
];

#[derive(Clone, Debug, PartialEq)]
enum History {
    None,
    /// Nothing in it, or only blank lines.
    Empty,
    Some(Text),
    /// A link to a device: nothing is kept.
    Nowhere,
    Unknown,
}

#[derive(Clone, Debug, PartialEq)]
struct Text {
    size: u64,
    /// When it was last changed: read again only then.
    mtime: (i64, i64),
    id: (u64, u64),
    /// One number for each command, if all of it was read.
    lines: Option<Vec<u64>>,
}

#[derive(Default)]
pub struct Histories {
    seen: BTreeMap<PathBuf, History>,
    learned: bool,
    /// Not as before a moment ago, and how that was.
    suspects: BTreeMap<PathBuf, (Instant, History)>,
    keys: RandomState,
    places: Places,
}

/// A command, without what a shell writes along with it.
fn command(l: &str) -> Option<&str> {
    // bash, with HISTTIMEFORMAT: "#1735600000"
    let time = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if l.strip_prefix('#').is_some_and(time) {
        return None;
    }
    // zsh: ": 1735600000:0;ls"
    let l = l
        .strip_prefix(": ")
        .and_then(|r| r.split_once(';'))
        .filter(|(t, _)| t.split(':').all(time))
        .map_or(l, |(_, c)| c)
        .trim();
    (!l.is_empty()).then_some(l)
}

/// What became of a history: how it is said, and how bad it is.
fn change(p: &Path, old: &History, new: &History) -> Option<(&'static str, Severity)> {
    let medium = |how| Some((how, Severity::Medium));
    let (old, new) = match (old, new) {
        // (A home that was not there before has none to lose.)
        (History::Unknown | History::Nowhere, _) | (_, History::Unknown) => return None,
        (_, History::Nowhere) => return medium("now leads to nowhere"),
        (History::Some(_), History::Empty) => return medium("emptied"),
        (History::Some(_), History::None) => return medium("deleted"),
        (History::Some(o), History::Some(n)) => (o, n),
        _ => return None,
    };
    // A shell that keeps fewer lines than there were leaves hundreds of them.
    if old.size > WORTH && new.size < old.size / 10 {
        let few = new.lines.as_ref().is_some_and(|l| l.len() < 50);
        return if few {
            medium("cut to almost nothing")
        } else {
            None
        };
    }
    let name = p.file_name().unwrap_or_default().to_string_lossy();
    let shell = matches!(
        &*name,
        ".bash_history" | ".zsh_history" | ".histfile" | ".ash_history" | ".sh_history"
    );
    let (Some(o), Some(n)) = (&old.lines, &new.lines) else {
        return None;
    };
    (shell && old.size > WORTH && taken_out(o, n))
        .then_some(("without some commands", Severity::Low))
}

/// Are commands missing in the middle, or the last ones? A shell only drops
/// the oldest and adds new ones at the end. (One that is set to keep each
/// command once moves it to the end.)
fn taken_out(old: &[u64], new: &[u64]) -> bool {
    if new.is_empty() {
        return false;
    }
    if new.len() < old.len() && old.starts_with(new) {
        return true;
    }
    let left: HashSet<&u64> = new.iter().collect();
    // Those that are left are in the same order, and what was typed since
    // comes after them.
    let mut at = new.iter().peekable();
    let (mut missing, mut before, mut after) = (0, 0, 0);
    for l in old {
        if at.peek() == Some(&l) {
            at.next();
            if missing > 0 {
                after += 1;
            } else {
                before += 1;
            }
        } else if before > 0 {
            if left.contains(l) {
                return false;
            }
            missing += 1;
        }
        // (Before the first that is left, they were just the oldest.)
    }
    missing > 0 && after >= 3
}

impl Histories {
    pub fn scan(&mut self, homes: &[PathBuf], places: &Places) -> Vec<Finding> {
        self.places = places.clone();
        let mut now = BTreeMap::new();
        let mut budget = MAX_ALL;
        for h in homes {
            // (A home that is a link leads there. One that is not there now
            // may only not be mounted.)
            let there = places.real(h, h).filter(|h| places::is_dir(h));
            for f in HISTORIES {
                let p = h.join(f);
                let old = self.seen.get(&p);
                let is = match &there {
                    Some(d) => self.look(d, &d.join(f), old, &mut budget),
                    None => History::Unknown,
                };
                match (is, old) {
                    (History::Unknown, None) => {}
                    (History::Unknown, Some(o)) => {
                        now.insert(p, o.clone());
                    }
                    (is, _) => {
                        now.insert(p, is);
                    }
                }
            }
        }
        let mut out = Vec::new();
        for (p, is) in &now {
            let Some(was) = self.seen.get(p) else {
                continue;
            };
            let Some((how, severity)) = change(p, was, is) else {
                continue;
            };
            if *is == History::Nowhere {
                self.suspects.remove(p);
                out.push(cleared(p, how, severity));
            } else {
                self.suspects
                    .entry(p.clone())
                    .or_insert((Instant::now(), was.clone()));
            }
        }
        self.seen = now;
        if !std::mem::replace(&mut self.learned, true) {
            self.suspects.clear();
            return Vec::new();
        }
        out
    }

    /// It leads nowhere: is it gone, or on a file server that may not answer?
    fn missing(&self, home: &Path, p: &Path) -> History {
        let mut at = home.to_path_buf();
        for c in p.strip_prefix(home).unwrap_or(p).components() {
            at.push(c);
            if !self.places.near(home, &at) {
                return History::Unknown;
            }
            match places::stat(&at) {
                Err(e) if crate::detect::fim::gone(&e) => return History::None,
                Ok(m) if m.is_symlink() => match self.places.real(home, &at) {
                    Some(to) => at = to,
                    None => {
                        let to = places::leads_to(&at).unwrap_or_default();
                        let dir = at.parent().unwrap_or(home);
                        return if self.places.near(home, &dir.join(to)) {
                            History::None
                        } else {
                            History::Unknown
                        };
                    }
                },
                Ok(_) => {}
                Err(_) => return History::Unknown,
            }
        }
        History::Unknown
    }

    fn look(&self, home: &Path, p: &Path, old: Option<&History>, budget: &mut u64) -> History {
        // (Most are plain files, directly in it: that takes one question.)
        let plain = p.parent() == Some(home) && places::stat(p).is_ok_and(|m| !m.is_symlink());
        let real = if plain {
            Some(p.to_path_buf())
        } else {
            self.places.real(home, p)
        };
        let Some(real) = real else {
            return self.missing(home, p);
        };
        let m = match places::stat(&real) {
            Ok(m) => m,
            Err(_) => return self.missing(home, p),
        };
        if !m.is_file() {
            // A device, or a directory in its place: nothing is kept either.
            return History::Nowhere;
        }
        if m.len() == 0 {
            return History::Empty;
        }
        #[cfg(unix)]
        let (mtime, id) = {
            use std::os::unix::fs::MetadataExt;
            ((m.mtime(), m.mtime_nsec()), (m.dev(), m.ino()))
        };
        #[cfg(not(unix))]
        let (mtime, id) = ((0, 0), (0, 0));
        let mut text = Text {
            size: m.len(),
            mtime,
            id,
            lines: None,
        };
        if let Some(History::Some(o)) = old {
            if (o.size, o.mtime, o.id) == (text.size, text.mtime, text.id) {
                return History::Some(o.clone());
            }
        }
        if text.size > MAX_READ || text.size > *budget {
            return History::Some(text);
        }
        *budget -= text.size;
        let Some(b) = places::read(&real, MAX_READ) else {
            return History::Some(text);
        };
        let b = String::from_utf8_lossy(&b);
        if b.trim().is_empty() {
            return History::Empty;
        }
        let lines: Vec<u64> = b
            .lines()
            .filter_map(command)
            .take(MAX_LINES + 1)
            .map(|l| self.keys.hash_one(l))
            .collect();
        text.lines = (lines.len() <= MAX_LINES).then_some(lines);
        History::Some(text)
    }

    /// Still so after two seconds?
    pub fn settled(&mut self) -> Vec<Finding> {
        let mut out = Vec::new();
        for (p, (at, was)) in std::mem::take(&mut self.suspects) {
            if at.elapsed() < SETTLED {
                self.suspects.insert(p, (at, was));
                continue;
            }
            let home = HISTORIES.iter().find_map(|f| {
                let n = Path::new(f).components().count();
                p.ends_with(f).then(|| p.ancestors().nth(n))?
            });
            // (Without its home, it went with that.)
            let there = home.and_then(|h| {
                let d = self.places.real(h, h).filter(|d| places::is_dir(d))?;
                Some((d.join(p.strip_prefix(h).ok()?), d))
            });
            let Some((at, home)) = there else {
                continue;
            };
            let mut budget = MAX_ALL;
            let is = self.look(&home, &at, None, &mut budget);
            if let Some((how, severity)) = change(&p, &was, &is) {
                out.push(cleared(&p, how, severity));
            }
        }
        out
    }
}

fn cleared(p: &Path, how: &str, severity: Severity) -> Finding {
    let detail = if severity == Severity::Low {
        "Some of the commands that were typed in a shell are missing, while older and newer ones are still there. A shell does not do that by itself: somebody took them out. Intruders hide like this what they typed. Some people do it too, after typing a password by accident for example."
    } else {
        "The list of commands typed in a shell was removed. Intruders do this before they leave. Some administrators do it too, after typing a password by accident for example."
    };
    Finding::new(
        HISTORY_RULE,
        severity,
        format!("Command history {}: {}", how, p.display()),
    )
    .key(format!("{}|{}", p.display(), how))
    .detail(detail)
    .ev("path", p.display())
    .ev("change", how)
}

#[cfg(all(test, unix))]
mod tests {
    use super::super::tests::{append, dir};
    use super::*;

    struct Home {
        dir: PathBuf,
        s: Histories,
    }

    impl Home {
        fn new(name: &str) -> Home {
            Home {
                dir: dir(name),
                s: Default::default(),
            }
        }
        fn scan(&mut self) -> Vec<Finding> {
            let places = Places::default();
            self.s.scan(std::slice::from_ref(&self.dir), &places)
        }
        /// What is reported once it has settled.
        fn after(&mut self) -> Vec<(String, Severity)> {
            let mut out = self.scan();
            for (at, _) in self.s.suspects.values_mut() {
                *at = at.checked_sub(Duration::from_secs(3)).unwrap();
            }
            out.extend(self.s.settled());
            out.iter()
                .map(|f| (f.evidence["change"].clone(), f.severity))
                .collect()
        }
    }

    fn commands(r: std::ops::Range<usize>) -> String {
        r.map(|i| format!("command number {}\n", i)).collect()
    }

    #[test]
    fn removed_or_leads_nowhere() {
        let mut t = Home::new("history");
        let h = t.dir.join(".bash_history");
        append(&h, "ls\n");
        assert!(t.scan().is_empty());
        // A shell that ends writes it anew.
        std::fs::remove_file(&h).unwrap();
        assert!(t.scan().is_empty() && t.s.settled().is_empty());
        append(&h, "ls\nexit\n");
        assert_eq!(t.after(), []);
        std::fs::remove_file(&h).unwrap();
        assert_eq!(t.after(), [("deleted".to_string(), Severity::Medium)]);
        std::os::unix::fs::symlink("/dev/null", &h).unwrap();
        assert_eq!(t.after().len(), 1);
        assert_eq!(t.after(), []);
        // The home itself goes away, with all that is in it.
        std::fs::remove_file(&h).unwrap();
        append(&h, "ls\n");
        t.scan();
        std::fs::remove_dir_all(&t.dir).unwrap();
        assert_eq!(t.after(), []);
    }

    #[test]
    fn blanked_or_cut_to_almost_nothing() {
        let mut t = Home::new("history-blank");
        let h = t.dir.join(".bash_history");
        for (left, how) in [
            ("\n".to_string(), Some("emptied")),
            (String::new(), Some("emptied")),
            (commands(0..3), Some("cut to almost nothing")),
            ("exit\n".into(), Some("cut to almost nothing")),
            // HISTFILESIZE is smaller now: the latest are left.
            (commands(600..700), None),
            (commands(620..700) + "exit\n", None),
        ] {
            std::fs::write(&h, commands(0..700)).unwrap();
            assert_eq!(t.after(), [], "it only grew");
            std::fs::write(&h, &left).unwrap();
            let got = t.after();
            let want: Vec<_> = how
                .map(|h| (h.to_string(), Severity::Medium))
                .into_iter()
                .collect();
            assert_eq!(got, want, "{:?}", clip(&left));
        }
        // Little in it, and less now.
        std::fs::write(&h, "ls\ncd /tmp\nid\n").unwrap();
        t.after();
        std::fs::write(&h, "ls\n").unwrap();
        assert_eq!(t.after(), []);
        std::fs::remove_dir_all(&t.dir).unwrap();
    }

    fn clip(s: &str) -> String {
        s.chars().take(20).collect()
    }

    #[test]
    fn commands_taken_out() {
        let mut t = Home::new("history-lines");
        let h = t.dir.join(".bash_history");
        let all = commands(0..60);
        let without = |r: std::ops::Range<usize>| commands(0..r.start) + &commands(r.end..60);
        let stamped =
            |s: &str| -> String { s.lines().map(|l| format!("#1735600000\n{}\n", l)).collect() };
        for (left, found) in [
            (without(10..11), true),
            (without(10..40), true),
            (commands(0..55), true),
            (stamped(&without(20..22)), true),
            (without(10..11) + "ls\nexit\n", true),
            // The oldest go, and new ones come.
            (commands(10..60), false),
            (commands(10..64), false),
            (commands(10..50) + "ls\n", false),
            // Each command only once: it is at the end now.
            (without(10..11) + "command number 10\n", false),
            (commands(0..60) + "ls\n", false),
        ] {
            std::fs::write(&h, &all).unwrap();
            t.after();
            std::fs::write(&h, &left).unwrap();
            let got = t.after();
            assert_eq!(got.len(), usize::from(found), "{:?} {:?}", clip(&left), got);
            assert!(got.iter().all(|g| g.1 == Severity::Low));
        }
        assert_eq!(command(": 1735600000:0;ls -l"), Some("ls -l"));
        assert_eq!(command(": something; else"), Some(": something; else"));
        assert_eq!(command("#1735600000"), None);
        assert_eq!(command("# a remark"), Some("# a remark"));
        std::fs::remove_dir_all(&t.dir).unwrap();
    }

    /// What cannot be looked at has not been deleted.
    #[test]
    fn a_file_server_that_does_not_answer() {
        let mut t = Home::new("history-far");
        let fish = t.dir.join(".local/share/fish/fish_history");
        std::fs::create_dir_all(fish.parent().unwrap()).unwrap();
        append(&fish, "- cmd: ls\n");
        t.scan();
        let far = Places::of(&format!(
            "nas:/x {} nfs rw 0 0\n",
            t.dir.join(".local").display()
        ));
        std::fs::remove_file(&fish).unwrap();
        let homes = [t.dir.clone()];
        assert!(t.s.scan(&homes, &far).is_empty() && t.s.suspects.is_empty());
        assert!(matches!(t.s.seen[&fish], History::Some(_)));
        // With the directory it is in, it is gone.
        std::fs::remove_dir_all(t.dir.join(".local")).unwrap();
        assert_eq!(t.after(), [("deleted".to_string(), Severity::Medium)]);
        let h = t.dir.join(".bash_history");
        std::os::unix::fs::symlink("not/there", &h).unwrap();
        assert_eq!(t.after(), []);
        std::fs::remove_dir_all(&t.dir).unwrap();
    }

    #[test]
    fn a_large_one_or_a_strange_one_holds_nothing_up() {
        let mut t = Home::new("history-large");
        let h = t.dir.join(".bash_history");
        std::fs::write(&h, vec![b'x'; 300 << 10]).unwrap();
        t.scan();
        assert!(matches!(&t.s.seen[&h], History::Some(x) if x.lines.is_none()));
        std::fs::write(&h, "").unwrap();
        assert_eq!(t.after().len(), 1);
        std::fs::remove_file(&h).unwrap();
        let c = std::ffi::CString::new(h.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert_eq!(t.after().len(), 1, "a FIFO keeps nothing either");
        std::fs::remove_dir_all(&t.dir).unwrap();
    }
}
