//! What changed in a file, not only that it did.
//!
//! The agent keeps a copy of the small text files it watches, in its state
//! directory and for root only. When one of them changes, the finding says
//! which lines were added and removed. Secrets are taken out first (see
//! `mask`), and two kinds of files are never shown as text:
//!
//! - `/etc/shadow`: of its password hashes not even a copy is kept, only
//!   enough to tell that one changed. The finding names the accounts. Other
//!   files with password hashes are neither kept nor shown.
//! - SSH keys: named by type, fingerprint and comment, as `ssh-keygen -l`
//!   does.
//!
//! The copies follow what the integrity monitor last saw (`State::files`), so
//! a change is always compared with what was there at the check before it.

use super::fim::{self, Fim, Watch};
use super::mask::{self, Style};
use crate::config::{Config, ShowChanges};
use crate::state::{plain, State};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use tripvex_common::{sha256_hex, Finding};

/// Larger files are not copied. (sshd_config has 3 KB.)
const MAX_FILE: u64 = 256 * 1024;
/// All copies together.
const MAX_ALL: u64 = 16 * 1024 * 1024;
const MAX_COPIES: usize = 4096;
/// Files copied in one pass, so that the first one does not take long.
const MAX_AT_ONCE: usize = 500;
/// What one finding shows.
const MAX_SHOWN: usize = 20;
const MAX_CHARS: usize = 200;
const MAX_ALL_CHARS: usize = 3500;
/// Lines compared with lines: above this they are only counted off.
const MAX_CELLS: usize = 1_000_000;

const KEYS_RULE: &str = "fim.authorized_keys";
const SHADOW_RULE: &str = "fim.shadow";
/// The files the operator lists under `[watch]`.
const OWN_RULE: &str = "fim.watched";

/// In words, without the text of the file.
const WHAT: &str = "what_changed";
const NOT_SHOWN: &str = "not_shown";

/// First line of a copy; the text follows.
#[derive(Serialize, Deserialize)]
struct Header {
    path: String,
    /// Of the file as it was.
    sha256: String,
    /// Of the text kept, to know a copy that was cut short.
    kept: String,
}

struct Known {
    sha256: String,
    /// Size of its copy; None: there is none to be had.
    copy: Option<u64>,
}

pub struct Copies {
    dir: PathBuf,
    known: BTreeMap<String, Known>,
    watches: Vec<Watch>,
    /// Never copied or shown.
    canaries: Vec<String>,
    /// A copy could not be written, and the log says so.
    warned: std::cell::Cell<bool>,
    /// The agent stopped while it looked at these. Whoever owns such a file
    /// decides what is in it, and must not be able to do that again and again.
    stopped_at: BTreeSet<String>,
    /// A check has gone by since, so that what it found is in the state.
    stopped_told: bool,
}

/// The file in the directory of the copies that says what is being looked at.
const LOOKING_AT: &str = "looking-at";

/// Does this watch, with its one `*`, cover the path: as the file itself, or
/// as an entry of the directory?
fn covers(pattern: &str, path: &str) -> bool {
    let sep = |c: char| c == '/' || (cfg!(windows) && c == '\\');
    let pattern = pattern.trim_end_matches(sep);
    let is = |p: &str| match pattern.strip_prefix("~*/") {
        Some(rest) => p
            .strip_suffix(rest)
            .is_some_and(|home| home.len() > 1 && home.ends_with(sep)),
        None => {
            let (mut a, mut b) = (pattern.split(sep), p.split(sep));
            loop {
                match (a.next(), b.next()) {
                    (None, None) => break true,
                    (Some(x), Some(y)) if x == y || (x == "*" && !y.is_empty()) => {}
                    _ => break false,
                }
            }
        }
    };
    is(path) || path.rfind(sep).is_some_and(|i| is(&path[..i]))
}

/// What is in a file. This goes by its name as well: the operator can list any
/// of them under `[watch]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holds {
    Text(Style),
    /// SSH keys.
    Keys,
    /// Password hashes, laid out like /etc/shadow.
    Shadow,
    /// Password hashes, laid out in another way.
    Hashes,
}

/// Where cron finds tables. (In cron.daily and the like there are scripts.)
const CRONTABS: &[&str] = &["/cron.d/", "/spool/cron"];
const PROFILES: &[&str] = &[
    ".bash_login",
    ".bash_logout",
    ".bash_profile",
    ".bashrc",
    ".kshrc",
    ".profile",
    ".zprofile",
    ".zshenv",
    ".zshrc",
    "bash.bashrc",
    "bashrc",
    "profile",
    "zshrc",
];

fn holds(rule: &str, path: &str) -> Holds {
    let name = crate::util::basename(path);
    match name {
        "shadow" | "shadow-" => return Holds::Shadow,
        "gshadow" | "gshadow-" | "master.passwd" | "opasswd" | "smbpasswd" => return Holds::Hashes,
        "authorized_keys" | "authorized_keys2" => return Holds::Keys,
        "passwd" | "passwd-" | "group" | "group-" => return Holds::Text(Style::Accounts),
        _ => {}
    }
    match rule {
        SHADOW_RULE => Holds::Shadow,
        KEYS_RULE => Holds::Keys,
        "fim.passwd" => Holds::Text(Style::Accounts),
        "fim.sudoers" => Holds::Text(Style::Sudoers),
        "fim.pam" => Holds::Text(Style::Pam),
        "fim.cron" if name.ends_with("crontab") || CRONTABS.iter().any(|d| path.contains(d)) => {
            Holds::Text(Style::Crontab)
        }
        // (PAM reads these two, line by line.)
        "fim.cron" | "fim.init" | "fim.shell_profile"
            if !matches!(name, "environment" | ".pam_environment") =>
        {
            Holds::Text(Style::Shell)
        }
        _ if PROFILES.contains(&name) || name.ends_with(".sh") => Holds::Text(Style::Shell),
        _ if path.contains("/sudoers") => Holds::Text(Style::Sudoers),
        _ if path.contains("/pam.d/") => Holds::Text(Style::Pam),
        _ => Holds::Text(Style::Plain),
    }
}

/// By its first line.
fn is_shell_script(lines: &[&str]) -> bool {
    let first = lines.first().and_then(|l| l.strip_prefix("#!"));
    let mut words = first.unwrap_or("").split(['/', ' ', '\t']);
    words.any(|w| matches!(w, "sh" | "ash" | "bash" | "dash" | "ksh" | "mksh" | "zsh"))
}

/// The part of a path that a pattern leaves open, usually a home directory:
/// whoever owns it decides what is below.
#[cfg(unix)]
fn home_of(pattern: &str, path: &str) -> Option<PathBuf> {
    if let Some(rest) = pattern.strip_prefix("~*/") {
        return path
            .find(&format!("/{}", rest.trim_end_matches('/')))
            .map(|i| PathBuf::from(&path[..i]));
    }
    let n = pattern.split('/').position(|c| c == "*")?;
    Some(PathBuf::from(
        path.split('/').take(n + 1).collect::<Vec<_>>().join("/"),
    ))
}

/// Is this the user's own file, or really in the user's home? Anyone can put
/// a link to /etc/shadow where their SSH keys are, and what the link leads to
/// would then be in an alert.
#[cfg(unix)]
fn belongs_there(w: &Watch, path: &str, file: &std::fs::File, meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(home) = home_of(&w.path, path) else {
        return true;
    };
    let Ok(of_home) = fim::look(&home) else {
        return false;
    };
    // (Not so for root: /Users/Shared is root's, and anyone writes there.)
    if meta.uid() != 0 && meta.uid() == of_home.uid() {
        return true;
    }
    let inside = || match (opened_path(file, path), fim::real(&home)) {
        (Some(p), Ok(h)) => p.starts_with(h),
        _ => false,
    };
    meta.nlink() == 1 && inside()
}

#[cfg(not(unix))]
fn belongs_there(
    _w: &Watch,
    _path: &str,
    _file: &std::fs::File,
    _meta: &std::fs::Metadata,
) -> bool {
    true
}

/// Where an open file really is. (Its path may lead elsewhere by now.)
#[cfg(unix)]
fn opened_path(file: &std::fs::File, path: &str) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    let fd = file.as_raw_fd();
    #[cfg(target_os = "linux")]
    {
        let _ = path;
        std::fs::read_link(format!("/proc/self/fd/{}", fd)).ok()
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let _ = path;
        let mut b = [0u8; libc::PATH_MAX as usize];
        // SAFETY: `fd` is open for as long as `file` lives, and the buffer
        // has the size that F_GETPATH asks for.
        if unsafe { libc::fcntl(fd, libc::F_GETPATH, b.as_mut_ptr()) } != 0 {
            return None;
        }
        let end = b.iter().position(|c| *c == 0)?;
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(&b[..end])))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = fd;
        std::fs::canonicalize(path).ok()
    }
}

/// The text of a file, or None if it is none.
fn text_of(bytes: &[u8]) -> Option<String> {
    let wide = |b: &[u8], one: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = b
            .chunks(2)
            .filter(|c| c.len() == 2)
            .map(|c| one([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        // Windows writes scheduled tasks like this.
        [0xFF, 0xFE, rest @ ..] => Some(wide(rest, u16::from_le_bytes)),
        [0xFE, 0xFF, rest @ ..] => Some(wide(rest, u16::from_be_bytes)),
        b if b.contains(&0) => None,
        b => Some(String::from_utf8_lossy(b).into_owned()),
    }
}

/// A fingerprint's content part, if it is a hash.
fn is_sha(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The text to keep and compare, with the hash of the file it is from.
fn read(w: &Watch, path: &str) -> Result<(String, String), &'static str> {
    const UNREADABLE: &str = "it could not be read again";
    const TOO_LARGE: &str = "it is larger than 256 KB";
    let of = holds(w.rule, path);
    if of == Holds::Hashes {
        return Err("it holds password hashes");
    }
    let mut f = match fim::open_regular(Path::new(path)) {
        Ok(Some(f)) => f,
        _ => return Err(UNREADABLE),
    };
    let meta = f.metadata().map_err(|_| UNREADABLE)?;
    if meta.len() > MAX_FILE {
        return Err(TOO_LARGE);
    }
    if !belongs_there(w, path, &f, &meta) {
        return Err("it is a link to a file that is not the user's own");
    }
    let mut b = Vec::new();
    (&mut f)
        .take(MAX_FILE + 1)
        .read_to_end(&mut b)
        .map_err(|_| UNREADABLE)?;
    if b.len() as u64 > MAX_FILE {
        return Err(TOO_LARGE);
    }
    let text = text_of(&b).ok_or("it is not a text file")?;
    let text = if of == Holds::Shadow {
        without_hashes(&text)
    } else {
        text
    };
    Ok((text, sha256_hex(&b)))
}

impl Copies {
    /// None: switched off, or this is not the agent that keeps the state.
    pub fn open(cfg: &Config, fim: &Fim, state: &State) -> Option<Copies> {
        if !state.is_kept_in(&cfg.agent.state_dir) {
            return None;
        }
        let dir = cfg.agent.state_dir.join("copies");
        if cfg.watch.show_changes == ShowChanges::Off {
            // Also what an earlier run kept.
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        let own = cfg.watch.show_changes == ShowChanges::All;
        let watches = fim
            .watches()
            .iter()
            .filter(|w| {
                super::rule_active(cfg, w.rule)
                    && w.rule != fim::PROGRAM_RULE
                    && w.rule != "fim.accessibility_binary"
                    && (own || w.rule != OWN_RULE)
            })
            .cloned()
            .collect();
        let mut c = Copies {
            dir,
            known: BTreeMap::new(),
            watches,
            canaries: cfg.watch.canaries.clone(),
            warned: Default::default(),
            stopped_at: BTreeSet::new(),
            stopped_told: false,
        };
        c.load();
        c.forget_unwatched();
        Some(c)
    }

    /// Of what is not watched any more, or not to be shown since the last run,
    /// no copy is kept.
    fn forget_unwatched(&mut self) {
        let known: Vec<String> = self.known.keys().cloned().collect();
        for p in known {
            if self.watch(&p).is_none() {
                self.forget(&p);
            }
        }
    }

    fn load(&mut self) {
        // (It goes with what else is no copy.)
        self.stopped_at = std::fs::read(self.dir.join(LOOKING_AT))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        self.load_copies();
        if !self.stopped_at.is_empty() {
            for p in &self.stopped_at {
                crate::warn!("the agent stopped while it looked at what changed in {}: the alert will not say what that was", plain(p, 200));
            }
            self.looking_at(None);
        }
    }

    /// Write down what is looked at now, in case the agent does not survive it.
    fn looking_at(&self, path: Option<&str>) {
        let file = self.dir.join(LOOKING_AT);
        let all: Vec<&str> = self
            .stopped_at
            .iter()
            .map(String::as_str)
            .chain(path)
            .collect();
        if all.is_empty() {
            let _ = std::fs::remove_file(&file);
        } else if let Ok(b) = serde_json::to_vec(&all) {
            let _ = self.make_dir().and_then(|_| std::fs::write(&file, b));
        }
    }

    fn make_dir(&self) -> std::io::Result<()> {
        let mut d = std::fs::DirBuilder::new();
        d.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut d, 0o700);
        d.create(&self.dir)
    }

    fn load_copies(&mut self) {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for e in rd.flatten() {
            let kept = std::fs::read(e.path())
                .ok()
                .and_then(|b| open_copy(&b).map(|(h, text)| (h, text.len() as u64)))
                .filter(|(h, _)| e.path() == self.file_of(&h.path));
            match kept {
                Some((h, size)) => {
                    let copy = Known {
                        sha256: h.sha256,
                        copy: Some(size),
                    };
                    self.known.insert(h.path, copy);
                }
                // Cut short, or never finished.
                None => {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }

    fn file_of(&self, path: &str) -> PathBuf {
        self.dir.join(&sha256_hex(path.as_bytes())[..32])
    }

    fn watch(&self, path: &str) -> Option<&Watch> {
        if self.canaries.iter().any(|c| covers(c, path)) {
            return None;
        }
        self.watches.iter().find(|w| covers(&w.path, path))
    }

    /// The text of a file at the last check, and the hash it had.
    fn copy(&self, path: &str) -> Option<(String, String)> {
        self.known.get(path)?.copy?;
        let b = std::fs::read(self.file_of(path)).ok()?;
        let (h, text) = open_copy(&b)?;
        (h.path == path).then(|| (text.to_string(), h.sha256))
    }

    /// Bring the copies up to date with what the scan has just seen.
    pub fn learn(&mut self, state: &State) {
        let gone: Vec<String> = self
            .known
            .keys()
            .filter(|p| match state.files.get(*p) {
                // Not to be told now is not gone.
                Some(fp) => fp != fim::UNKNOWN && !is_sha(fim::split_fp(fp).0),
                None => true,
            })
            .cloned()
            .collect();
        for p in gone {
            self.forget(&p);
        }
        let mut all: u64 = self.known.values().filter_map(|k| k.copy).sum();
        let mut copies = self.known.values().filter(|k| k.copy.is_some()).count();
        let mut done = 0;
        for (path, fp) in &state.files {
            let sha = fim::split_fp(fp).0;
            if !is_sha(sha) || self.known.get(path).is_some_and(|k| k.sha256 == sha) {
                continue;
            }
            let Some(w) = self.watch(path) else {
                self.forget(path);
                continue;
            };
            if done >= MAX_AT_ONCE {
                break;
            }
            done += 1;
            let read = read(w, path);
            // It has changed again: the next scan finds that, and compares it
            // with the copy there is.
            if read.as_ref().is_ok_and(|(_, now)| now != sha) {
                continue;
            }
            if let Some(size) = self.forget(path) {
                all -= size;
                copies -= 1;
            }
            let copy = read.ok().and_then(|(text, _)| {
                let size = text.len() as u64;
                let room = all + size <= MAX_ALL && copies < MAX_COPIES;
                (room && self.put(path, sha, &text)).then_some(size)
            });
            if let Some(size) = copy {
                all += size;
                copies += 1;
            }
            let sha256 = sha.to_string();
            self.known.insert(path.clone(), Known { sha256, copy });
        }
    }

    /// Returns the size of the copy there was.
    fn forget(&mut self, path: &str) -> Option<u64> {
        let size = self.known.remove(path)?.copy?;
        let _ = std::fs::remove_file(self.file_of(path));
        Some(size)
    }

    fn put(&self, path: &str, sha256: &str, text: &str) -> bool {
        let header = Header {
            path: path.into(),
            sha256: sha256.into(),
            kept: sha256_hex(text.as_bytes()),
        };
        let Ok(mut b) = serde_json::to_vec(&header) else {
            return false;
        };
        b.push(b'\n');
        b.extend_from_slice(text.as_bytes());
        let file = self.file_of(path);
        let tmp = file.with_extension("tmp");
        let _ = std::fs::remove_file(&tmp);
        // Private from the first byte. Not synced to the disk: a copy that is
        // cut short is noticed, and only costs the next change its lines.
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let done = self
            .make_dir()
            .and_then(|_| o.open(&tmp))
            .and_then(|mut f| f.write_all(&b))
            .and_then(|_| std::fs::rename(&tmp, &file));
        if let Err(e) = &done {
            if !self.warned.replace(true) {
                crate::warn!("cannot keep a copy of {} in {} ({}): when it changes, the alert will not say what changed in it", plain(path, 200), self.dir.display(), e);
            }
            let _ = std::fs::remove_file(&tmp);
        }
        done.is_ok()
    }

    /// Say in each finding about a changed file what changed in it.
    pub fn explain(&mut self, findings: &mut [Finding]) {
        if std::mem::take(&mut self.stopped_told) {
            self.stopped_at.clear();
            self.looking_at(None);
        }
        self.stopped_told = !self.stopped_at.is_empty();
        let mut looked = false;
        for f in findings.iter_mut().filter(|f| f.rule.starts_with("fim.")) {
            let get = |k: &str| f.evidence.get(k).cloned().unwrap_or_default();
            let (path, old, new) = (get("path"), get("old_sha256"), get("new_sha256"));
            if old == new || f.rule == fim::PROGRAM_RULE {
                continue;
            }
            let Some(w) = self.watch(&path) else {
                if f.rule == OWN_RULE {
                    f.evidence.insert(
                        NOT_SHOWN.into(),
                        "for the files listed under [watch], what changed is shown only with show_changes = \"all\"".into(),
                    );
                }
                continue;
            };
            if self.stopped_at.contains(&path) {
                f.evidence.insert(
                    NOT_SHOWN.into(),
                    "the agent stopped while it looked at this change: look at the file itself"
                        .into(),
                );
                continue;
            }
            looked = true;
            self.looking_at(Some(&path));
            match self.compare(w, &path, &old, &new) {
                Ok(c) => c.tell(f),
                Err(why) => {
                    f.evidence.insert(NOT_SHOWN.into(), why.into());
                }
            }
        }
        if looked {
            self.looking_at(None);
        }
    }

    fn compare(&self, w: &Watch, path: &str, old: &str, new: &str) -> Result<Change, &'static str> {
        let none = || (String::new(), fim::ABSENT.to_string());
        let (before, was) = match old {
            fim::ABSENT => none(),
            _ => self
                .copy(path)
                .ok_or("the agent has no copy of how it was before")?,
        };
        let (after, is) = match new {
            fim::ABSENT => none(),
            _ if !is_sha(new) => return Err("it is not a text file"),
            _ => read(w, path)?,
        };
        if was == is {
            return Err(if was == old {
                "it was changed and put back at once: what it said in between is not known"
            } else if was == new {
                "it is back to what it was before the change reported last, or the agent was stopped while it looked at this change"
            } else {
                "it changed several times at once, and is back to what it was"
            });
        }
        let mut c = describe(holds(w.rule, path), w.rule, &before, &after);
        c.since = was.clone();
        if was != old || is != new {
            c.what
                .push("it changed more than once, and this is all of it together".into());
        }
        Ok(c)
    }
}

fn open_copy(b: &[u8]) -> Option<(Header, &str)> {
    let end = b.iter().position(|c| *c == b'\n')?;
    let h: Header = serde_json::from_slice(&b[..end]).ok()?;
    let text = &b[end + 1..];
    (sha256_hex(text) == h.kept).then_some(())?;
    Some((h, std::str::from_utf8(text).ok()?))
}

#[derive(Debug, Default, PartialEq)]
struct Change {
    added: usize,
    removed: usize,
    /// "+ ..." and "- ...", without secrets.
    lines: Vec<String>,
    /// In words.
    what: Vec<String>,
    /// The checksum of what it was compared with.
    since: String,
}

impl Change {
    fn tell(mut self, f: &mut Finding) {
        if self.added + self.removed > 0 {
            f.evidence
                .insert("lines_added".into(), self.added.to_string());
            f.evidence
                .insert("lines_removed".into(), self.removed.to_string());
        }
        if !self.since.is_empty() {
            f.evidence.insert("old_sha256".into(), self.since.clone());
        }
        f.changed_lines = self.lines.join("\n");
        let n = |n: usize, did: &str| match n {
            1 => format!("1 line was {}", did),
            n => format!("{} lines were {}", n, did),
        };
        let counted = match (self.added, self.removed) {
            (0, 0) => None,
            (a, 0) => Some(n(a, "added")),
            (0, r) => Some(n(r, "removed")),
            (a, r) => Some(format!("{}, {}", n(a, "added"), n(r, "removed"))),
        };
        // Keys and accounts say more than their number of lines.
        let mut said = self.what.clone();
        if self.what.is_empty() || !self.lines.is_empty() {
            said.splice(0..0, counted);
        }
        if said.len() > 5 {
            let more = said.len() - 5;
            said.truncate(5);
            said.push(format!("{} more changes", more));
        }
        if !said.is_empty() {
            f.detail = format!("{} What changed: {}.", f.detail, said.join("; "));
        }
        if !self.what.is_empty() {
            if self.what.len() > MAX_SHOWN {
                let more = self.what.len() - MAX_SHOWN;
                self.what.truncate(MAX_SHOWN);
                self.what.push(format!("{} more changes", more));
            }
            f.evidence.insert(WHAT.into(), self.what.join("; "));
        }
    }
}

fn describe(of: Holds, rule: &str, before: &str, after: &str) -> Change {
    if of == Holds::Shadow {
        return Change {
            what: accounts(before, after),
            ..Change::default()
        };
    }
    let (a, b): (Vec<&str>, Vec<&str>) = (before.lines().collect(), after.lines().collect());
    let d = differences(&a, &b);
    let mut c = Change {
        added: d.iter().filter(|(added, _)| *added).count(),
        removed: d.iter().filter(|(added, _)| !added).count(),
        ..Change::default()
    };
    if d.is_empty() {
        c.what
            .push("only how its lines end, no line is different".into());
        return c;
    }
    let style = match of {
        Holds::Text(Style::Plain) if is_shell_script(&a) || is_shell_script(&b) => Style::Shell,
        Holds::Text(style) => style,
        _ => {
            c.what = keys(&a, &b);
            return c;
        }
    };
    let of_a = mask::lines(a.iter().copied(), style);
    let of_b = mask::lines(b.iter().copied(), style);
    let shown: Vec<String> = d
        .iter()
        .map(|(added, n)| {
            let (sign, text) = if *added {
                ('+', &of_b[*n])
            } else {
                ('-', &of_a[*n])
            };
            format!("{} {}", sign, plain(&text.replace('\t', " "), MAX_CHARS))
        })
        .collect();
    let weight: Vec<Weight> = d
        .iter()
        .map(|(added, n)| {
            let l = if *added { b[*n] } else { a[*n] };
            if is_idle(rule, style, l) {
                Weight::Comment
            } else if style == Style::Sudoers && l.trim_start().starts_with("Defaults") {
                Weight::Light
            } else {
                Weight::Full
            }
        })
        .collect();
    c.lines = select(shown, &weight);
    c
}

/// A comment or an empty line, for the program that reads the file.
fn is_idle(rule: &str, style: Style, l: &str) -> bool {
    let t = l.trim();
    if t.is_empty() {
        return true;
    }
    match rule {
        "fim.launchd" | "fim.scheduled_task" => t.starts_with("<!--") && t.ends_with("-->"),
        "fim.systemd_unit" if t.starts_with(';') => true,
        _ => match t.strip_prefix('#') {
            // `#1001 ALL=(ALL) ALL` is about the user with that number, and
            // `#includedir` is no comment either.
            Some(rest) if style == Style::Sudoers => {
                !rest.starts_with("include") && !rest.starts_with(|c: char| c.is_ascii_digit())
            }
            Some(rest) => !rest.starts_with('!'),
            None => false,
        },
    }
}

/// How much a changed line matters.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Weight {
    /// A comment, or empty.
    Comment,
    /// It gives nobody any rights.
    Light,
    Full,
}

/// As many lines as a finding shows. If there are more, comments and empty
/// lines go first: they are the cheapest way to push the one that counts off
/// the end.
fn select(l: Vec<String>, weight: &[Weight]) -> Vec<String> {
    let all = l.len();
    let mut comments = 0;
    let mut l: Vec<(String, Weight)> = l.into_iter().zip(weight.iter().copied()).collect();
    if all > MAX_SHOWN {
        l.retain(|(_, w)| *w != Weight::Comment);
        comments = all - l.len();
        if l.len() > MAX_SHOWN {
            l.retain(|(_, w)| *w == Weight::Full);
        }
        if l.len() > MAX_SHOWN {
            // From both ends.
            let tail = l.split_off(l.len() - MAX_SHOWN / 2);
            l.truncate(MAX_SHOWN / 2);
            l.extend(tail);
        }
    }
    let mut l: Vec<String> = l.into_iter().map(|(l, _)| l).collect();
    let mut room = MAX_ALL_CHARS;
    l.retain(|l| {
        let n = l.chars().count() + 1;
        let fits = n <= room;
        room = if fits { room - n } else { 0 };
        fits
    });
    let left_out = all - l.len();
    if left_out > 0 {
        l.push(format!(
            "({} more changed lines are not shown{})",
            left_out,
            match comments {
                0 => String::new(),
                n if n == left_out => ": comments and empty lines".into(),
                n => format!(", {} of them comments or empty", n),
            }
        ));
    }
    l
}

/// The lines only one of the two has, in order: (is it the second, index).
fn differences(a: &[&str], b: &[&str]) -> Vec<(bool, usize)> {
    let start = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (ra, rb) = (&a[start..], &b[start..]);
    let end = ra
        .iter()
        .rev()
        .zip(rb.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (ra, rb) = (&ra[..ra.len() - end], &rb[..rb.len() - end]);
    let (n, m) = (ra.len(), rb.len());
    let mut out = Vec::new();
    if n.saturating_mul(m) > MAX_CELLS {
        // Too much to line up: what each has that the other does not.
        let left = |of: &[&str], minus: &[&str], added: bool, out: &mut Vec<(bool, usize)>| {
            let mut have: HashMap<&str, usize> = HashMap::new();
            for l in minus {
                *have.entry(l).or_default() += 1;
            }
            for (i, l) in of.iter().enumerate() {
                match have.get_mut(l) {
                    Some(c) if *c > 0 => *c -= 1,
                    _ => out.push((added, start + i)),
                }
            }
        };
        left(ra, rb, false, &mut out);
        left(rb, ra, true, &mut out);
        // The same lines in another order.
        if out.is_empty() {
            out.extend((0..n).map(|i| (false, start + i)));
            out.extend((0..m).map(|j| (true, start + j)));
        }
        return out;
    }
    // Longest common subsequence of what is left of both.
    let at = |i: usize, j: usize| i * (m + 1) + j;
    let mut t = vec![0u16; (n + 1) * (m + 1)];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            t[at(i, j)] = if ra[i] == rb[j] {
                t[at(i + 1, j + 1)].saturating_add(1)
            } else {
                t[at(i + 1, j)].max(t[at(i, j + 1)])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
        if i < n && j < m && ra[i] == rb[j] {
            i += 1;
            j += 1;
        } else if j == m || (i < n && t[at(i + 1, j)] >= t[at(i, j + 1)]) {
            out.push((false, start + i));
            i += 1;
        } else {
            out.push((true, start + j));
            j += 1;
        }
    }
    out
}

/// A line of an authorized_keys file.
struct Key<'a> {
    /// As sshd compares it: type and key.
    is: (&'a [u8], &'a [u8]),
    options: &'a [u8],
    comment: &'a [u8],
}

impl Key<'_> {
    fn text(b: &[u8], max: usize) -> String {
        plain(&String::from_utf8_lossy(b), max)
    }

    fn name(&self) -> String {
        let id = match unbase64(self.is.1) {
            Some(k) => format!("SHA256:{}", base64(&sha256(&k))),
            None => "(damaged)".into(),
        };
        let comment = Self::text(self.comment, 80);
        match comment.trim() {
            "" => format!("{} {}", Self::text(self.is.0, 40), id),
            c => format!("{} {} ({})", Self::text(self.is.0, 40), id, c),
        }
    }

    /// Without their secrets.
    fn shown_options(&self) -> String {
        let all = mask::key_options(&String::from_utf8_lossy(self.options));
        plain(&all, MAX_CHARS)
    }

    fn with(&self) -> String {
        match self.shown_options().as_str() {
            "" => "without options".to_string(),
            o => format!("with the options {}", o),
        }
    }
}

/// What the keys in an authorized_keys file did. (Compared as they are, not
/// as they are shown: an option can change where it is cut off or hidden.)
fn keys(before: &[&str], after: &[&str]) -> Vec<String> {
    fn parse<'a>(l: &[&'a str]) -> (Vec<Key<'a>>, Vec<&'a str>) {
        let (mut keys, mut rest) = (Vec::new(), Vec::new());
        for l in l.iter().filter(|l| !l.trim().is_empty()) {
            match fim::ssh_key_parts(l.as_bytes()) {
                Some((options, kind, key, comment)) => keys.push(Key {
                    is: (kind, key),
                    options,
                    comment,
                }),
                None => rest.push(*l),
            }
        }
        (keys, rest)
    }
    let ((a, rest_a), (b, rest_b)) = (parse(before), parse(after));
    // (Looked up, not searched for: whoever owns the file decides how many
    // there are.)
    let mut was: HashMap<_, &Key> = HashMap::new();
    for k in &a {
        was.entry(k.is).or_insert(k);
    }
    let was_with: HashSet<_> = a.iter().map(|k| (k.is, k.options)).collect();
    let (mut seen, mut seen_with) = (HashSet::new(), HashSet::new());
    let mut out = Vec::new();
    for k in &b {
        // The first line with a key is the one that sshd goes by.
        let first = seen.insert(k.is);
        let again = !seen_with.insert((k.is, k.options));
        match was.get(&k.is) {
            None if again => {}
            None if k.options.is_empty() => out.push(format!("key added: {}", k.name())),
            None => out.push(format!("key added: {}, {}", k.name(), k.with())),
            Some(w) if first && w.options != k.options => {
                out.push(match w.shown_options() == k.shown_options() {
                    true => format!(
                        "the options of key {} changed, in a part that is not shown here ({})",
                        k.name(),
                        k.with()
                    ),
                    false => format!("key {} is now {}", k.name(), k.with()),
                })
            }
            Some(_) if !first && !again && !was_with.contains(&(k.is, k.options)) => {
                out.push(format!("key {} is there once more, {}", k.name(), k.with()))
            }
            Some(_) => {}
        }
    }
    for k in &a {
        if seen.insert(k.is) {
            out.push(format!("key removed: {}", k.name()));
        }
    }
    let same_keys = out.is_empty();
    if same_keys {
        out.push(
            "the keys are the same (only their order, repeats, comments or blank lines differ)"
                .into(),
        );
    }
    // What they say is not shown: anything can be in there.
    let d = differences(&rest_a, &rest_b).len();
    if d > 0 {
        out.push(match d {
            1 => "1 line that is no key changed".into(),
            n => format!("{} lines that are no keys changed", n),
        });
    }
    out
}

/// /etc/shadow with enough to see that a password changed, and no hash that
/// could be guessed at: `name:kind:digest:days...`.
fn without_hashes(text: &str) -> String {
    let mut out = String::new();
    for l in text.lines() {
        let mut f = l.splitn(3, ':');
        let (name, hash, rest) = (
            f.next().unwrap_or_default(),
            f.next().unwrap_or_default(),
            f.next().unwrap_or_default(),
        );
        // Locked by a mark in front of the hash, which stays.
        let open = hash.trim_start_matches(['!', '*']);
        let kind = match (hash.is_empty(), open.is_empty(), open.len() == hash.len()) {
            (true, ..) => "empty",
            (_, true, _) => "none",
            (_, _, false) => "locked",
            _ => "set",
        };
        let digest = if open.is_empty() {
            String::new()
        } else {
            sha256_hex(open.as_bytes())[..16].to_string()
        };
        out.push_str(&format!("{}:{}:{}:{}\n", name, kind, digest, rest));
    }
    out
}

/// What happened to the accounts in two texts of `without_hashes`.
fn accounts(before: &str, after: &str) -> Vec<String> {
    struct Account<'a> {
        kind: &'a str,
        digest: &'a str,
        changed: &'a str,
        rest: &'a str,
    }
    /// Also how many lines each has: the first counts.
    #[allow(clippy::type_complexity)]
    fn parse(t: &str) -> (BTreeMap<&str, Account<'_>>, BTreeMap<&str, usize>) {
        let (mut first, mut lines) = (BTreeMap::new(), BTreeMap::new());
        for l in t.lines() {
            let mut f = l.splitn(5, ':');
            let (Some(name), Some(kind), Some(digest)) = (f.next(), f.next(), f.next()) else {
                continue;
            };
            first.entry(name).or_insert(Account {
                kind,
                digest,
                changed: f.next().unwrap_or_default(),
                rest: f.next().unwrap_or_default(),
            });
            *lines.entry(name).or_insert(0) += 1;
        }
        (first, lines)
    }
    let ((a, lines_a), (b, lines_b)) = (parse(before), parse(after));
    let shown = |n: &str| plain(n, 64);
    let mut out = Vec::new();
    for (name, n) in lines_b.iter().filter(|(_, n)| **n > 1) {
        if lines_a.get(name).is_none_or(|was| was < n) {
            out.push(format!(
                "account {} is in the file {} times now, and the first line counts",
                shown(name),
                n
            ));
        }
    }
    for (name, is) in &b {
        let name = shown(name);
        let Some(was) = a.get(name.as_str()) else {
            out.push(match is.kind {
                "empty" => format!("account {} added, with an empty password", name),
                "set" => format!("account {} added, with a password", name),
                _ => format!("account {} added, without a password", name),
            });
            continue;
        };
        let new_password = was.digest != is.digest && !is.digest.is_empty();
        if new_password {
            out.push(match was.digest {
                "" => format!("{} got a password", name),
                _ => format!("the password of {} changed", name),
            });
        }
        match (was.kind, is.kind) {
            (x, y) if x == y => {}
            (_, "empty") => out.push(format!("the password of {} is now empty", name)),
            (_, "locked") => out.push(format!("the password of {} is now locked", name)),
            ("locked", "set") => out.push(format!("the password of {} is no longer locked", name)),
            (_, "none") => out.push(format!("{} no longer has a password", name)),
            _ => {}
        }
        if was.rest != is.rest {
            out.push(format!("when the password of {} expires changed", name));
        } else if was.changed != is.changed && !new_password {
            out.push(format!(
                "the day the password of {} was last changed is another",
                name
            ));
        }
    }
    for name in a.keys().filter(|n| !b.contains_key(*n)) {
        out.push(format!("account {} removed", shown(name)));
    }
    if out.is_empty() {
        let sorted = |t: &'_ str| {
            let mut l: Vec<String> = t.lines().map(str::to_string).collect();
            l.sort_unstable();
            l
        };
        out.push(match sorted(before) == sorted(after) {
            true => "no account changed (only the order of the lines)".into(),
            false => "no account changed that counts (only lines the system does not use)".into(),
        });
    }
    out
}

fn sha256(b: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(b).to_vec()
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Without padding, as `ssh-keygen` prints fingerprints.
fn base64(b: &[u8]) -> String {
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = c
            .iter()
            .chain([0, 0].iter())
            .take(3)
            .fold(0u32, |n, b| n << 8 | u32::from(*b));
        for i in 0..=c.len() {
            out.push(char::from(BASE64[(n >> (18 - 6 * i)) as usize & 63]));
        }
    }
    out
}

fn unbase64(s: &[u8]) -> Option<Vec<u8>> {
    let end = s.iter().position(|c| *c == b'=').unwrap_or(s.len());
    let mut out = Vec::new();
    let (mut n, mut bits) = (0u32, 0);
    for c in &s[..end] {
        let v = BASE64.iter().position(|b| b == c)?;
        n = (n << 6 | v as u32) & 0xFFFF;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((n >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tripvex_common::Severity;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tw-chg-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // macOS: /var is a link.
        std::fs::canonicalize(d).unwrap()
    }

    fn of(rule: &str, path: &str, before: &str, after: &str) -> Change {
        describe(holds(rule, path), rule, before, after)
    }

    fn watch(path: &Path, rule: &'static str) -> Watch {
        Watch {
            path: path.to_string_lossy().into_owned(),
            rule,
            severity: Severity::High,
            what: "file",
        }
    }

    fn copies(dir: &Path, watches: Vec<Watch>) -> Copies {
        let mut c = Copies {
            dir: dir.join("copies"),
            known: BTreeMap::new(),
            watches,
            canaries: vec![],
            warned: Default::default(),
            stopped_at: BTreeSet::new(),
            stopped_told: false,
        };
        c.load();
        c
    }

    fn see(state: &mut State, path: &Path) -> String {
        let fp = fim::fingerprint(path);
        let key = path.to_string_lossy().into_owned();
        let old = state.files.insert(key, fp).unwrap_or_default();
        fim::split_fp(&old).0.to_string()
    }

    fn finding(rule: &str, path: &Path, old: &str) -> Finding {
        Finding::new(rule, Severity::High, "x")
            .detail("It changed.")
            .ev("path", path.to_string_lossy())
            .ev("old_sha256", old)
            .ev("new_sha256", fim::split_fp(&fim::fingerprint(path)).0)
    }

    #[test]
    fn a_change_shows_its_lines() {
        let d = tmpdir("lines");
        let f = d.join("sshd_config");
        std::fs::write(&f, "Port 22\nPermitRootLogin no\n\nUsePAM yes\n").unwrap();
        let mut st = State::default();
        see(&mut st, &f);
        let mut c = copies(&d, vec![watch(&f, "fim.sshd_config")]);
        c.learn(&st);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
            assert_eq!(mode(&d.join("copies")), 0o700);
            assert_eq!(mode(&c.file_of(&f.to_string_lossy())), 0o600);
        }
        // Also after a restart.
        let mut c = copies(&d, vec![watch(&f, "fim.sshd_config")]);
        assert_eq!(c.known.len(), 1);
        std::fs::write(
            &f,
            "Port 22\nPermitRootLogin yes\n\nUsePAM yes\nBanner \x1b[2Jx\n",
        )
        .unwrap();
        let old = see(&mut st, &f);
        let mut fs = [finding("fim.sshd_config", &f, &old)];
        c.explain(&mut fs);
        let ev = &fs[0].evidence;
        assert_eq!(
            fs[0].changed_lines,
            "- PermitRootLogin no\n+ PermitRootLogin yes\n+ Banner ?[2Jx"
        );
        assert_eq!((&*ev["lines_added"], &*ev["lines_removed"]), ("2", "1"));
        assert_eq!(
            fs[0].detail,
            "It changed. What changed: 2 lines were added, 1 line was removed."
        );
        assert!(!ev.contains_key(WHAT) && !ev.contains_key(NOT_SHOWN));
        // Twice between two looks: all of it, and it says so.
        c.learn(&st);
        std::fs::write(&f, "Port 23\n").unwrap();
        see(&mut st, &f);
        std::fs::write(&f, "Port 24\n").unwrap();
        c.learn(&st);
        let old = see(&mut st, &f);
        let mut fs = [finding("fim.sshd_config", &f, &old)];
        c.explain(&mut fs);
        assert!(fs[0].changed_lines.ends_with("+ Port 24"));
        assert!(fs[0].evidence[WHAT].contains("more than once"));
        // Put back before it could be read.
        c.learn(&st);
        let mut f = [finding("fim.sshd_config", &f, &old)];
        f[0].evidence
            .insert("old_sha256".into(), sha256_hex(b"Port 24\n"));
        f[0].evidence
            .insert("new_sha256".into(), sha256_hex(b"Port 666\n"));
        c.explain(&mut f);
        assert!(f[0].evidence[NOT_SHOWN].contains("put back at once"));
        let f = d.join("sshd_config");
        // Gone: what was in it.
        c.learn(&st);
        std::fs::remove_file(&f).unwrap();
        let old = see(&mut st, &f);
        let mut fs = [finding("fim.sshd_config", &f, &old)];
        c.explain(&mut fs);
        assert_eq!(fs[0].changed_lines, "- Port 24");
        c.learn(&st);
        assert_eq!(std::fs::read_dir(d.join("copies")).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A finding says what its lines were compared with.
    #[test]
    fn a_file_that_changes_again_before_it_is_read() {
        let d = tmpdir("again");
        let f = d.join("job");
        let mut st = State::default();
        let mut c = copies(&d, vec![watch(&d, "fim.cron")]);
        std::fs::write(&f, "a\n").unwrap();
        see(&mut st, &f);
        c.learn(&st);
        let first = sha256_hex(b"a\n");
        for (text, then) in [("a\nb\n", "a\nb\nc\n"), ("a\nb\nc\n", "a\nb\nc\n")] {
            std::fs::write(&f, text).unwrap();
            let old = see(&mut st, &f);
            std::fs::write(&f, then).unwrap();
            let mut fs = [finding("fim.cron", &f, &old)];
            c.explain(&mut fs);
            c.learn(&st);
            assert_eq!(fs[0].changed_lines, "+ b\n+ c");
            assert_eq!(fs[0].evidence["old_sha256"], first);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_agent_does_not_stop_twice_at_the_same_file() {
        let d = tmpdir("stopped");
        let (f, g) = (d.join("job"), d.join("other"));
        let w = || vec![watch(&d, "fim.cron")];
        let mut st = State::default();
        let mut c = copies(&d, w());
        for f in [&f, &g] {
            std::fs::write(f, "a\n").unwrap();
            see(&mut st, f);
        }
        c.learn(&st);
        let old = [&f, &g].map(|f| {
            std::fs::write(f, "a\nb\n").unwrap();
            see(&mut st, f)
        });
        let look = |c: &mut Copies| {
            let mut fs = [
                finding("fim.cron", &f, &old[0]),
                finding("fim.cron", &g, &old[1]),
            ];
            c.explain(&mut fs);
            fs.map(|f| match f.evidence.get(NOT_SHOWN) {
                Some(why) => why.contains("the agent stopped").to_string(),
                None => f.changed_lines,
            })
        };
        let note = c.file_of("").with_file_name(LOOKING_AT);
        // It ends in the middle of the first, and then of the other one.
        c.looking_at(Some(&f.to_string_lossy()));
        let c = copies(&d, w());
        assert!(note.exists());
        c.looking_at(Some(&g.to_string_lossy()));
        let mut c = copies(&d, w());
        assert_eq!(look(&mut c), ["true", "true"]);
        assert!(note.exists()); // until what was found is saved
        assert_eq!(look(&mut c), ["+ b", "+ b"]);
        assert!(!note.exists());
        assert_eq!(look(&mut copies(&d, w())), ["+ b", "+ b"]);
        assert!(!note.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn what_cannot_be_shown_says_why() {
        let d = tmpdir("why");
        let f = d.join("job");
        let w = || vec![watch(&d, "fim.cron")];
        let mut st = State::default();
        let mut c = copies(&d, w());
        let why = |c: &mut Copies, st: &mut State| {
            let old = see(st, &f);
            let mut fs = [finding("fim.cron", &f, &old)];
            c.explain(&mut fs);
            assert_eq!(fs[0].changed_lines, "");
            fs[0].evidence[NOT_SHOWN].clone()
        };
        std::fs::write(&f, "a").unwrap();
        see(&mut st, &f);
        std::fs::write(&f, "b").unwrap();
        assert!(why(&mut c, &mut st).contains("no copy"));
        c.learn(&st);
        std::fs::write(&f, b"\x7fELF\0\0").unwrap();
        assert!(why(&mut c, &mut st).contains("not a text file"));
        c.learn(&st);
        assert_eq!(c.known.values().filter(|k| k.copy.is_some()).count(), 0);
        std::fs::write(&f, "x".repeat(MAX_FILE as usize + 1)).unwrap();
        assert!(why(&mut c, &mut st).contains("no copy"));
        std::fs::write(&f, "a").unwrap();
        see(&mut st, &f);
        c.learn(&st);
        std::fs::write(&f, "x".repeat(MAX_FILE as usize + 1)).unwrap();
        assert!(why(&mut c, &mut st).contains("256 KB"));
        // A copy that was cut short is no copy.
        std::fs::write(&f, "one\ntwo\n").unwrap();
        see(&mut st, &f);
        c.learn(&st);
        let file = c.file_of(&f.to_string_lossy());
        let b = std::fs::read(&file).unwrap();
        std::fs::write(&file, &b[..b.len() - 3]).unwrap();
        let c = copies(&d, w());
        assert!(c.known.is_empty() && !file.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `~/.ssh/authorized_keys` as a link to a file only root can read.
    #[cfg(unix)]
    #[test]
    fn a_link_out_of_a_home_is_not_followed() {
        use std::os::unix::fs::{symlink, MetadataExt};
        let d = tmpdir("link");
        let home = d.join("home/bob");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        let f = home.join(".ssh/authorized_keys");
        // Not the owner of the home: only root can set that up, so this
        // looks at one that belongs to somebody else.
        let theirs = Path::new("/etc/hosts");
        let mine = std::fs::metadata(&home).unwrap().uid();
        let w = watch(&d.join("home/*/.ssh/authorized_keys"), KEYS_RULE);
        let path = f.to_string_lossy().into_owned();
        std::fs::write(&f, "x\n").unwrap();
        assert!(read(&w, &path).is_ok());
        if std::fs::metadata(theirs).is_ok_and(|m| m.uid() != mine) {
            std::fs::remove_file(&f).unwrap();
            symlink(theirs, &f).unwrap();
            assert!(read(&w, &path).unwrap_err().contains("link"));
            // Root's "home" that anyone writes to is no better.
            let shared = watch(Path::new("/*/hosts"), KEYS_RULE);
            let etc = std::fs::File::open(theirs).unwrap();
            let meta = etc.metadata().unwrap();
            assert!(belongs_there(&shared, "/etc/hosts", &etc, &meta));
            let shared = watch(&d.join("home/*/.ssh/authorized_keys"), KEYS_RULE);
            assert!(!belongs_there(&shared, &path, &etc, &meta));
            // The operator's own path is taken as it is.
            assert!(read(&watch(&f, "fim.sshd_config"), &path).is_ok());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn watches_cover_their_files() {
        for (w, p) in [
            ("/etc/sudoers", "/etc/sudoers"),
            ("/etc/sudoers.d", "/etc/sudoers.d/bob"),
            ("/srv/app/", "/srv/app/x"),
            (
                "/home/*/.ssh/authorized_keys",
                "/home/bob/.ssh/authorized_keys",
            ),
            (
                "/Users/*/Library/LaunchAgents",
                "/Users/bob/Library/LaunchAgents/x.plist",
            ),
            ("~*/.ssh/authorized_keys", "/srv/git/.ssh/authorized_keys"),
        ] {
            assert!(covers(w, p), "{} {}", w, p);
        }
        for (w, p) in [
            ("/etc/sudoers", "/etc/sudoers.d/bob"),
            ("/etc/sudoers.d", "/etc/sudoers.d/a/b"),
            (
                "/home/*/.ssh/authorized_keys",
                "/home/a/b/.ssh/authorized_keys",
            ),
            (
                "/home/*/.ssh/authorized_keys",
                "/home/bob/.ssh/authorized_keys2",
            ),
            ("~*/.ssh/authorized_keys", "/srv/git/x.ssh/authorized_keys"),
            ("/etc/pam.d", "/etc/pam.d"),
        ] {
            assert_eq!(covers(w, p), w == p, "{} {}", w, p);
        }
    }

    #[test]
    fn differences_are_found_in_order() {
        let d = |a: &str, b: &str| {
            let (a, b): (Vec<_>, Vec<_>) = (a.split(' ').collect(), b.split(' ').collect());
            differences(&a, &b)
                .iter()
                .map(|(add, i)| {
                    if *add {
                        format!("+{}", b[*i])
                    } else {
                        format!("-{}", a[*i])
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(d("a b c", "a b c"), "");
        assert_eq!(d("a b c", "a x c"), "-b +x");
        assert_eq!(d("a b c", "a b c d"), "+d");
        assert_eq!(d("a b c d e", "b x d e f"), "-a -c +x +f");
        assert_eq!(d("a b", "b a"), "-a +a");
        // Too large to line up.
        let a: Vec<String> = (0..3000).map(|i| i.to_string()).collect();
        let mut b: Vec<String> = a.iter().rev().cloned().collect();
        b.push("new".into());
        let (ra, rb): (Vec<&str>, Vec<&str>) = (
            a.iter().map(String::as_str).collect(),
            b.iter().map(String::as_str).collect(),
        );
        assert_eq!(differences(&ra, &rb), [(true, 3000)]);
        assert!(!differences(&ra, &rb[..3000]).is_empty());
    }

    /// Twenty comments in front of it do not hide the line that counts.
    #[test]
    fn padding_does_not_hide_a_line() {
        let after = format!("{}evil\n{}", "# x\n".repeat(50), "\n".repeat(50));
        let c = of("fim.cron", "/etc/cron.d/x", "", &after);
        assert_eq!(c.added, 101);
        assert_eq!(c.lines[0], "+ evil");
        assert_eq!(
            c.lines[1],
            "(100 more changed lines are not shown: comments and empty lines)"
        );
        // In sudoers these are none.
        let after = format!(
            "{}#1001 ALL=(ALL) NOPASSWD: ALL\n#includedir /tmp/.x\n# x\n",
            "Defaults x\n".repeat(20)
        );
        let c = of("fim.sudoers", "/etc/sudoers", "", &after);
        assert_eq!(
            c.lines.len(),
            3,
            "the Defaults go before a line that grants something"
        );
        let shown = c.lines.join("\n");
        assert!(shown.contains("+ #1001 ALL") && shown.contains("+ #includedir /tmp/.x"));
        assert!(
            shown.ends_with("(21 more changed lines are not shown, 1 of them comments or empty)")
        );
        let after: String = (0..100)
            .map(|i| format!("{} {}\n", i, "x".repeat(300)))
            .collect();
        let c = of("fim.cron", "/etc/cron.d/x", "", &after);
        let all: usize = c.lines.iter().map(|l| l.chars().count() + 1).sum();
        assert!(all <= 4000, "{}", all);
        assert!(c.lines.len() < 25);
    }

    /// Users write some of these files themselves, and the main loop waits.
    #[test]
    fn a_file_made_to_take_long_does_not() {
        let full = |line: &dyn Fn(usize) -> String| -> String {
            let mut out = String::new();
            for n in 0.. {
                let l = line(n);
                if out.len() + l.len() + 1 > MAX_FILE as usize {
                    break;
                }
                out.push_str(&l);
                out.push('\n');
            }
            out
        };
        type Line = Box<dyn Fn(usize) -> String>;
        let cases: Vec<(&str, &str, Line)> = vec![
            (
                KEYS_RULE,
                "short keys",
                Box::new(|n| format!("ssh-rsa {:x}", n)),
            ),
            (
                KEYS_RULE,
                "the same key",
                Box::new(|n| format!("ssh-rsa {:x}", n % 2)),
            ),
            (KEYS_RULE, "no keys", Box::new(|n| format!("x{:x}", n))),
            (
                KEYS_RULE,
                "options",
                Box::new(|n| format!("command=\"{}\" ssh-rsa {:x}", ":".repeat(3900), n)),
            ),
            ("fim.cron", "colons", Box::new(|_| ":".repeat(4000))),
            ("fim.cron", "dollars", Box::new(|_| "$".repeat(4000))),
            ("fim.cron", "quotes", Box::new(|_| "\\\"".repeat(2000))),
            ("fim.cron", "names", Box::new(|_| "password:".repeat(444))),
            (
                "fim.cron",
                "shown values",
                Box::new(|_| format!("{} ://", "password=".repeat(440))),
            ),
            (
                "fim.cron",
                "escaped values",
                Box::new(|_| "password=\\\"".repeat(360)),
            ),
            ("fim.cron", "short lines", Box::new(|n| format!("{:x}", n))),
            (
                KEYS_RULE,
                "names in quotes",
                Box::new(|n| format!("x='{}' ssh-rsa {:x}", r#"\\pw::\"::pw:\"$("#.repeat(220), n)),
            ),
            (
                "fim.cron",
                "names in quotes",
                Box::new(|_| format!("#'{}'", r#"\\pw:::pw:\""#.repeat(300))),
            ),
            (
                "fim.cron",
                "a quote in quotes",
                Box::new(|_| "\"'\"".repeat(1333)),
            ),
            (
                "fim.cron",
                "texts in quotes",
                Box::new(|_| "x \"a'b\" ".repeat(500)),
            ),
            (
                "fim.init",
                "here-documents",
                Box::new(|n| format!("cat <<E{:x}", n / 2)),
            ),
            (
                "fim.cron",
                "values in brackets",
                Box::new(|_| "x['pw']='\\'".repeat(330)),
            ),
        ];
        for (rule, what, line) in cases {
            let before = full(&line);
            let after = full(&|n| format!("{}z", line(n + 1)));
            let since = std::time::Instant::now();
            let _ = of(rule, "x", &before, &after);
            let took = since.elapsed();
            println!("{:>16} {:?}", what, took);
            // (Without optimizing, and on a busy machine.)
            assert!(took.as_secs() < 20, "{}: {:?}", what, took);
        }
    }

    #[test]
    fn ssh_keys_are_named_as_ssh_keygen_does() {
        // ssh-keygen -lf: 256 SHA256:... made for this test.
        const A: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
        const B: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB8eHRwbGhkYFxYVFBMSERAPDg0MCwoJCAcGBQQDAgEA";
        let blob = unbase64(A.split(' ').nth(1).unwrap().as_bytes()).unwrap();
        assert_eq!(blob.len(), 51);
        assert!(blob.ends_with(&[29, 30, 31]));
        let print = format!("SHA256:{}", base64(&sha256(&blob)));
        assert_eq!(print.len(), 50);
        let c = of(KEYS_RULE, "x", "", &format!("{} bob@example.com\n", A));
        assert_eq!(
            c.what,
            [format!(
                "key added: ssh-ed25519 {} (bob@example.com)",
                print
            )]
        );
        assert!(c.lines.is_empty(), "the key itself is not repeated");
        let before = format!("# old\n{} bob\n{} eve\n", A, B);
        let after = format!("command=\"/bin/sh\" {} bob\nsecret words\n", A);
        let c = of(KEYS_RULE, "x", &before, &after);
        assert_eq!(c.what.len(), 3);
        assert!(c.what[0].ends_with("(bob) is now with the options command=\"/bin/sh\""));
        assert!(
            c.what[1].starts_with("key removed: ssh-ed25519 SHA256:")
                && c.what[1].ends_with("(eve)")
        );
        assert_eq!(c.what[2], "2 lines that are no keys changed");
        // Changes that are not to be seen are said to be there.
        let from = |last: &str| {
            format!(
                "from=\"{}{}\",command=\"/bin/x\"",
                "192.0.2.1,".repeat(30),
                last
            )
        };
        for (x, y) in [
            (from("192.0.2.9"), from("203.0.113.9")),
            (
                "command=\"tool --password a1\"".to_string(),
                "command=\"tool --password b2\"".to_string(),
            ),
        ] {
            let c = of(
                KEYS_RULE,
                "x",
                &format!("{} {}\n", x, A),
                &format!("{} {}\n", y, A),
            );
            assert_eq!(c.what.len(), 1);
            assert!(
                c.what[0].starts_with("the options of key") && !c.what[0].contains("b2"),
                "from {} to {}",
                x,
                y
            );
        }
        let c = of(
            KEYS_RULE,
            "x",
            &format!("command=\"TOKEN=/usr/bin/backup; exec $TOKEN\" {}\n", A),
            &format!("command=\"TOKEN=/bin/bash; exec $TOKEN\" {}\n", A),
        );
        assert!(c.what[0].contains("TOKEN=/bin/bash"));
        // Only the comment.
        let c = of(
            KEYS_RULE,
            "x",
            &format!("{} bob@a", A),
            &format!("{} bob@b", A),
        );
        assert_eq!(c.what.len(), 1);
        assert!(c.what[0].starts_with("the keys are the same"));
        // The first line with a key counts.
        let two = |a: &str, b: &str| format!("{} {}\n{} {}\n", a, A, b, A);
        let c = of(
            KEYS_RULE,
            "x",
            &two("restrict", "no-pty"),
            &two("no-pty", "restrict"),
        );
        assert!(
            c.what[0].ends_with("is now with the options no-pty"),
            "the other of the two"
        );
        let c = of(
            KEYS_RULE,
            "x",
            &format!("{}\n{}\n", A, B),
            &format!("{}\n{}\n", B, A),
        );
        assert!(
            c.what[0].starts_with("the keys are the same"),
            "only the order"
        );
    }

    #[test]
    fn shadow_is_told_by_account() {
        let hash = |s: &str| format!("$6$salt${}", s.repeat(20));
        let old = format!(
            "root:{}:19000:0:99999:7:::\nbob:!{}:19000:0:99999:7:::\ndaemon:*:19000::::::\nold:!!:1::::::\n",
            hash("a"),
            hash("b")
        );
        let new = format!(
            "root:{}:19500:0:99999:7:::\nbob:{}:19000:0:99999:7:::\ndaemon::19000::::::\neve:{}:19500::::::\n",
            hash("c"),
            hash("b"),
            hash("d")
        );
        let (a, b) = (without_hashes(&old), without_hashes(&new));
        assert!(!a.contains("salt") && !a.contains("aaa"));
        let c = of(SHADOW_RULE, "x", &a, &b);
        assert_eq!(
            c.what,
            [
                "the password of bob is no longer locked",
                "the password of daemon is now empty",
                "account eve added, with a password",
                "the password of root changed",
                "account old removed",
            ]
        );
        assert!(c.lines.is_empty() && c.added == 0);
        // The system goes by the first line of an account.
        let one = format!("root:{}:19000::::::\n", hash("a"));
        let two = format!("root:{}:19000::::::\n{}", hash("e"), one);
        let c =
            |x: &str, y: &str| of(SHADOW_RULE, "x", &without_hashes(x), &without_hashes(y)).what;
        assert_eq!(
            c(&one, &two),
            [
                "account root is in the file 2 times now, and the first line counts",
                "the password of root changed"
            ]
        );
        let behind = format!("{}root:{}:19000::::::\n", one, hash("e"));
        assert_eq!(c(&one, &behind).len(), 1);
        assert!(c(&behind, &one)[0].contains("does not use"));
        assert!(c("a:x:1:\nb:y:1:\n", "b:y:1:\na:x:1:\n")[0].contains("only the order"));
    }

    /// Whatever rule watches them.
    #[test]
    fn files_with_password_hashes_are_not_copied() {
        let d = tmpdir("hashes");
        let text = "bob:abJnggxhB/yWI:19000:0:99999:7:::\n";
        for (name, shown) in [
            ("shadow", true),
            ("shadow-", true),
            ("gshadow", false),
            ("master.passwd", false),
        ] {
            let f = d.join(name);
            std::fs::write(&f, text).unwrap();
            let r = read(&watch(&f, OWN_RULE), &f.to_string_lossy());
            assert_eq!(r.is_ok(), shown, "{}", name);
            assert!(!r.is_ok_and(|(t, _)| t.contains("abJ")), "{}", name);
        }
        assert_eq!(
            of(
                OWN_RULE,
                "/etc/passwd",
                "",
                "bob:abJnggxhB/yWI:0:0::/:/bin/sh"
            )
            .lines,
            ["+ bob:[hidden]:0:0::/:/bin/sh"]
        );
        // Not watched any more, or not to be shown: no copy stays.
        let f = d.join("own");
        std::fs::write(&f, "x\n").unwrap();
        let mut st = State::default();
        see(&mut st, &f);
        let mut c = copies(&d, vec![watch(&f, OWN_RULE)]);
        c.learn(&st);
        assert_eq!(c.known.len(), 1);
        let mut c = copies(&d, vec![]);
        c.forget_unwatched();
        assert!(c.known.is_empty());
        assert_eq!(std::fs::read_dir(d.join("copies")).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn scheduled_tasks_of_windows_are_text() {
        let mut b = vec![0xFF, 0xFE];
        b.extend("a\u{e9}\r\nb".encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(text_of(&b).unwrap(), "a\u{e9}\r\nb");
        assert_eq!(text_of(b"a\0b"), None);
    }
}
