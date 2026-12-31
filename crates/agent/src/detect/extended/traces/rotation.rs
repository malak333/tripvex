//! Who rotates logs on this host, and which: logrotate and the like, and the
//! package managers, which remove the logs of what they remove.

use super::super::places::{self, Places};
use super::super::starts;
use crate::util::basename;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tripvex_common::ProcInfo;

/// Of logrotate's configuration: files, bytes and patterns.
const MAX_FILES: usize = 500;
const MAX_BYTES: usize = 2 << 20;
const MAX_NAMES: usize = 5000;
const READING: Duration = Duration::from_millis(500);

/// Where root's programs are. (Anyone can put one with that name elsewhere.)
const SYSTEM: &[&str] = &[
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
    "/usr/local/sbin",
    "/usr/local/bin",
];

/// A program that rotates logs, for as long as it runs and a little longer.
pub struct Rotation {
    pub pid: u32,
    pub start: u64,
    pub ended: Option<Instant>,
    what: What,
}

#[derive(Clone, Debug, PartialEq)]
enum What {
    /// logrotate, with these configuration files.
    Configured(Vec<String>),
    /// Only these files.
    Files(Vec<String>),
}

/// The words after the program, if that is one of the system's, run by root.
/// (A script is run by its interpreter, which has its path as an argument.)
fn run_by_root(p: &ProcInfo) -> Option<(String, Vec<&str>)> {
    let system = |path: &str| {
        Path::new(path)
            .parent()
            .is_some_and(|d| SYSTEM.iter().any(|s| d == Path::new(s)))
    };
    if p.user != "root" {
        return None;
    }
    let words: Vec<&str> = p.cmdline.split_whitespace().collect();
    let name = starts::name_of(p);
    let shell = matches!(name.as_str(), "sh" | "bash" | "dash" | "ksh" | "busybox")
        || name.starts_with("python")
        || name.starts_with("platform-python")
        || name.starts_with("perl");
    if !shell {
        return system(&p.exe).then(|| (name, words.get(1..).unwrap_or_default().to_vec()));
    }
    let at = words
        .iter()
        .skip(1)
        .take(3)
        .position(|w| !w.starts_with('-'))?
        + 1;
    let script = words[at];
    system(script).then(|| (basename(script).to_string(), words[at + 1..].to_vec()))
}

/// Its arguments decide, and it is gone before the next pass.
#[cfg(target_os = "linux")]
pub fn worth_a_wait(program: &str) -> bool {
    matches!(
        basename(program),
        "logrotate"
            | "savelog"
            | "dpkg"
            | "apt-get"
            | "apt"
            | "rpm"
            | "yum"
            | "dnf"
            | "dnf-3"
            | "dnf5"
            | "zypper"
            | "pacman"
            | "apk"
    )
}

/// Does this program rotate logs, and does it do it now?
pub fn of(p: &ProcInfo) -> Option<Rotation> {
    let (name, words) = run_by_root(p)?;
    let what = asked(&name, &words)?;
    Some(Rotation {
        pid: p.pid,
        start: p.start,
        ended: None,
        what,
    })
}

fn asked(name: &str, words: &[&str]) -> Option<What> {
    let values: &[&str] = match name {
        "logrotate" => {
            // These only tell something, or try it.
            let only = |w: &&&str| {
                matches!(**w, "--version" | "--help" | "--usage" | "--debug" | "-?")
                    || w.starts_with('-') && !w.starts_with("--") && w.contains(['d', '?'])
            };
            if words.iter().any(|w| only(&w)) {
                return None;
            }
            &["-s", "--state", "-m", "--mail", "-l", "--log"]
        }
        "savelog" => &["-m", "-u", "-g", "-c", "-r", "-C"],
        "newsyslog" => &["-f", "-a", "-d", "-S"],
        "rotatelogs" | "cronolog" => &["-n", "-L", "-p", "-S", "-H", "-P"],
        _ => return None,
    };
    let mut files = Vec::new();
    let mut skip = false;
    for w in words {
        if std::mem::take(&mut skip) {
            continue;
        }
        if w.starts_with('-') {
            skip = values.contains(w);
        } else {
            files.push(w.trim_start_matches('|').to_string());
        }
    }
    match name {
        _ if files.is_empty() => None,
        "logrotate" => Some(What::Configured(files)),
        // Its files start over only where it is told to reuse them.
        "rotatelogs" if !words.iter().any(|w| matches!(*w, "-t" | "-n")) => None,
        _ => Some(What::Files(files)),
    }
}

/// Does this program install or remove packages?
pub fn changes_packages(p: &ProcInfo) -> bool {
    let Some((name, words)) = run_by_root(p) else {
        return false;
    };
    let any = |list: &[&str]| words.iter().any(|w| list.contains(w));
    let short = |c: &[char]| {
        words
            .iter()
            .any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains(c))
    };
    match name.as_str() {
        "dpkg" => {
            any(&[
                "--install",
                "--unpack",
                "--configure",
                "--remove",
                "--purge",
            ]) || short(&['i', 'r', 'P'])
        }
        "rpm" => {
            (any(&["--install", "--upgrade", "--freshen", "--erase"])
                || short(&['i', 'U', 'F', 'e']))
                && !(any(&["--query", "--verify"]) || short(&['q', 'V']))
        }
        "pacman" => short(&['R', 'U']) || short(&['S']) && !short(&['s', 'i', 'l', 'p']),
        "apt" | "apt-get" | "aptitude" | "yum" | "dnf" | "dnf-3" | "dnf5" | "microdnf" | "tdnf"
        | "zypper" | "apk" | "unattended-upgrade" => {
            name == "unattended-upgrade"
                || any(&[
                    "install",
                    "in",
                    "remove",
                    "rm",
                    "purge",
                    "erase",
                    "autoremove",
                    "upgrade",
                    "update",
                    "up",
                    "dup",
                    "dist-upgrade",
                    "full-upgrade",
                    "distro-sync",
                    "reinstall",
                    "add",
                    "del",
                    "fix",
                ])
        }
        _ => false,
    }
}

/// The logs that what runs now rotates.
#[derive(Default, Debug)]
pub struct Named {
    names: Vec<Name>,
    /// The log directory as it is, and as others call it.
    called: Option<(PathBuf, PathBuf)>,
}

#[derive(Debug, PartialEq)]
struct Name {
    pattern: String,
    /// Their old content is not left next to them.
    gone: bool,
}

impl Named {
    fn find(&self, p: &Path) -> impl Iterator<Item = &Name> {
        let other = self
            .called
            .as_ref()
            .and_then(|(is, called)| Some(called.join(p.strip_prefix(is).ok()?)));
        let paths: Vec<String> = [Some(p.to_path_buf()), other]
            .into_iter()
            .flatten()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        self.names
            .iter()
            .filter(move |n| paths.iter().any(|p| fits(&n.pattern, p)))
    }

    /// Is it one of them?
    pub fn knows(&self, p: &Path) -> bool {
        self.find(p).next().is_some()
    }

    /// And does its old content go somewhere else, or away?
    pub fn takes(&self, p: &Path) -> bool {
        self.find(p).any(|n| n.gone)
    }
}

/// Reads logrotate's configuration.
pub fn named(rotations: &[Rotation], places: &Places, root: (&Path, &Path)) -> Named {
    let started = Instant::now();
    let mut names = Vec::new();
    let mut files: Vec<(String, Opts)> = Vec::new();
    for r in rotations {
        match &r.what {
            What::Files(f) => names.extend(f.iter().map(|f| Name {
                pattern: f.clone(),
                gone: true,
            })),
            What::Configured(f) => {
                files.extend(f.iter().map(|f| (f.clone(), Opts::default())));
            }
        }
    }
    files.reverse();
    let base = Path::new("/");
    let (mut read, mut bytes) = (Vec::<PathBuf>::new(), 0);
    while let Some((f, defaults)) = files.pop() {
        if read.len() >= MAX_FILES || bytes > MAX_BYTES || started.elapsed() > READING {
            break;
        }
        // (Where it was started is not known: it has them in one of these.)
        let tried = ["/etc/logrotate.d", "/etc"].map(|d| Path::new(d).join(&f));
        let Some(p) = tried.iter().find_map(|p| places.real(base, p)) else {
            continue;
        };
        if ["/tmp", "/var/tmp", "/dev/shm", "/home"]
            .iter()
            .any(|d| p.starts_with(d))
            || read.contains(&p)
        {
            continue;
        }
        if let Ok(dir) = std::fs::read_dir(&p) {
            let mut inside: Vec<String> = dir
                .take(MAX_FILES)
                .flatten()
                .map(|e| e.path().to_string_lossy().into_owned())
                .collect();
            inside.sort();
            files.extend(inside.into_iter().rev().map(|f| (f, defaults.clone())));
            continue;
        }
        let text = places::read_system(&p, 64 << 10).unwrap_or_default();
        bytes += text.len();
        read.push(p);
        let (n, include, defaults) = configured(&String::from_utf8_lossy(&text), defaults);
        names.extend(n);
        names.truncate(MAX_NAMES);
        files.extend(include.into_iter().rev().map(|f| (f, defaults.clone())));
    }
    Named {
        names,
        called: Some((root.0.to_path_buf(), root.1.to_path_buf())),
    }
}

/// What logrotate does with the old content. (By default it keeps none.)
#[derive(Clone, Default)]
struct Opts {
    rotate: i64,
    olddir: bool,
    moved: bool,
}

/// What one file of logrotate's says: which logs, what else to read, and with
/// which defaults.
fn configured(text: &str, mut global: Opts) -> (Vec<Name>, Vec<String>, Opts) {
    let (mut names, mut include) = (Vec::new(), Vec::new());
    let mut block: Option<(Vec<String>, Opts)> = None;
    let mut before: Vec<String> = Vec::new();
    let mut script = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let words = split(line);
        let first = words.first().map(String::as_str).unwrap_or_default();
        let end = first == "}";
        if script {
            if first == "endscript" {
                script = false;
            } else if let Some((_, o)) = &mut block {
                // It is taken elsewhere, or deleted.
                o.moved |= line
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                    .any(|w| {
                        matches!(
                            w,
                            "mv" | "rm" | "shred" | "find" | "aws" | "gsutil" | "rclone" | "rsync"
                        )
                    });
            }
            continue;
        }
        if end {
            if let Some((patterns, o)) = block.take() {
                let gone = o.rotate == 0 || o.olddir || o.moved;
                names.extend(patterns.into_iter().map(|pattern| Name { pattern, gone }));
            }
            continue;
        }
        if block.is_none() && (first.starts_with('/') || line.contains('{')) {
            before.extend(words.iter().take_while(|w| *w != "{").cloned());
            if words.iter().any(|w| w == "{") {
                block = Some((std::mem::take(&mut before), global.clone()));
            }
            continue;
        }
        let o = match &mut block {
            Some((_, o)) => o,
            None => &mut global,
        };
        let value = words.get(1).filter(|v| *v != "=").or(words.get(2));
        match first {
            "rotate" => o.rotate = value.and_then(|v| v.parse().ok()).unwrap_or(0),
            "olddir" => o.olddir = true,
            "noolddir" => o.olddir = false,
            "include" => include.extend(value.cloned()),
            "prerotate" | "postrotate" | "firstaction" | "lastaction" | "preremove" => {
                script = true
            }
            _ => {}
        }
    }
    (names, include, global)
}

/// The words of a line; quotes keep one together.
fn split(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quote = None;
    for c in line.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => out.last_mut().unwrap_or(&mut String::new()).push(c),
            (None, '"' | '\'') => quote = Some(c),
            (None, '{') => out.extend(["{".to_string(), String::new()]),
            (None, c) if c.is_whitespace() || c == ',' => out.push(String::new()),
            (None, c) => out.last_mut().unwrap_or(&mut String::new()).push(c),
        }
    }
    out.retain(|w| !w.is_empty());
    out
}

/// A pattern as the shell knows it: `*` and `?` stop at a slash.
fn fits(pattern: &str, path: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (pattern.chars().collect(), path.chars().collect());
    // One character of the pattern: how long is it, and does it fit?
    let one = |i: usize, c: char| -> (usize, bool) {
        match p[i] {
            '?' => (1, c != '/'),
            '[' => {
                let Some(end) = p[i + 1..].iter().skip(1).position(|c| *c == ']') else {
                    return (1, c == '[');
                };
                let set = &p[i + 1..i + 2 + end];
                let not = matches!(set[0], '!' | '^');
                let set = &set[usize::from(not)..];
                let mut hit = false;
                let mut j = 0;
                while j < set.len() {
                    if j + 2 < set.len() && set[j + 1] == '-' {
                        hit |= (set[j]..=set[j + 2]).contains(&c);
                        j += 3;
                    } else {
                        hit |= set[j] == c;
                        j += 1;
                    }
                }
                (end + 3, c != '/' && hit != not)
            }
            x => (1, x == c),
        }
    };
    let (mut i, mut j) = (0, 0);
    let mut back: Option<(usize, usize)> = None;
    while j < s.len() {
        if i < p.len() && p[i] == '*' {
            back = Some((i + 1, j));
            i += 1;
            continue;
        }
        if i < p.len() {
            let (n, ok) = one(i, s[j]);
            if ok {
                i += n;
                j += 1;
                continue;
            }
        }
        match back {
            Some((bi, bj)) if s[bj] != '/' => {
                back = Some((bi, bj + 1));
                (i, j) = (bi, bj + 1);
            }
            _ => return false,
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::extended::anything;

    fn p(user: &str, exe: &str, cmdline: &str) -> ProcInfo {
        ProcInfo {
            pid: 7,
            user: user.into(),
            exe: exe.into(),
            cmdline: cmdline.into(),
            name: basename(exe).into(),
            ..Default::default()
        }
    }

    #[test]
    fn who_rotates_logs() {
        let own = "/usr/sbin/logrotate";
        for (user, exe, cmd) in [
            ("root", own, "/usr/sbin/logrotate /etc/logrotate.conf"),
            ("root", own, "logrotate -f -s /var/lib/s /etc/logrotate.d/x"),
            ("root", own, "logrotate --verbose --state /x nginx"),
            (
                "root",
                "/usr/bin/dash",
                "/bin/sh /usr/bin/savelog -c 7 /var/log/a",
            ),
            (
                "root",
                "/usr/bin/rotatelogs",
                "rotatelogs -n 3 /var/log/x 5M",
            ),
        ] {
            assert!(of(&p(user, exe, cmd)).is_some(), "{}", cmd);
        }
        for (user, exe, cmd) in [
            ("root", own, "logrotate --version"),
            ("root", own, "logrotate"),
            ("root", own, "logrotate -d /etc/logrotate.conf"),
            ("root", own, "logrotate -vd /etc/logrotate.conf"),
            ("root", own, "logrotate -s /var/lib/s"),
            ("alice", own, "logrotate /etc/logrotate.conf"),
            ("container-uid:0", own, "logrotate /etc/logrotate.conf"),
            ("root", "/tmp/logrotate", "logrotate /etc/logrotate.conf"),
            (
                "root",
                "/home/alice/bin/logrotate",
                "logrotate /etc/logrotate.conf",
            ),
            ("root", "/usr/bin/dash", "sh /tmp/savelog /var/log/a"),
            ("root", "/usr/bin/true", "logrotate /etc/logrotate.conf"),
            (
                "root",
                "/usr/bin/rotatelogs",
                "rotatelogs /var/log/x.%Y 86400",
            ),
        ] {
            assert!(of(&p(user, exe, cmd)).is_none(), "{} {} {}", user, exe, cmd);
        }
    }

    #[test]
    fn who_removes_packages() {
        for (exe, cmd) in [
            (
                "/usr/bin/dpkg",
                "/usr/bin/dpkg --status-fd 20 --no-triggers --force-depends --remove fail2ban:all",
            ),
            ("/usr/bin/dpkg", "dpkg -P x"),
            ("/usr/bin/apt-get", "apt-get -y purge x"),
            (
                "/usr/bin/python3.9",
                "/usr/bin/python3 /usr/bin/dnf -y remove x",
            ),
            ("/usr/bin/rpm", "rpm -e x"),
            ("/sbin/apk", "apk del x"),
            ("/usr/bin/pacman", "pacman -Rns x"),
        ] {
            assert!(changes_packages(&p("root", exe, cmd)), "{}", cmd);
        }
        for (user, exe, cmd) in [
            ("root", "/usr/bin/dpkg", "dpkg -l"),
            ("root", "/usr/bin/rpm", "rpm -qi x"),
            ("root", "/usr/bin/apt-get", "apt-get --version"),
            ("alice", "/usr/bin/apt-get", "apt-get remove x"),
            ("root", "/usr/bin/pacman", "pacman -Ss x"),
            ("root", "/usr/bin/vim", "vim remove"),
        ] {
            assert!(!changes_packages(&p(user, exe, cmd)), "{}", cmd);
        }
    }

    #[test]
    fn patterns() {
        for (p, s) in [
            ("/var/log/nginx/*.log", "/var/log/nginx/a.b.log"),
            ("/var/log/*/*.log", "/var/log/a/b.log"),
            ("/var/log/syslog", "/var/log/syslog"),
            ("/var/log/a?[0-9][!x].log*", "/var/log/ab7y.log"),
        ] {
            assert!(fits(p, s), "{} {}", p, s);
        }
        for (p, s) in [
            ("/var/log/*.log", "/var/log/a/b.log"),
            ("/var/log/syslog", "/var/log/syslog2"),
            ("/var/log/a[0-9]", "/var/log/ax"),
            ("/var/log/?", "/var/log/"),
            ("/var/log/[", "/var/log/x"),
        ] {
            assert!(!fits(p, s), "{} {}", p, s);
        }
        // Many stars must not take for ever.
        assert!(!fits(&"*a".repeat(200), &"a".repeat(150)));
    }

    #[cfg(unix)] // ("/var/log" is not an absolute path on Windows.)
    #[test]
    fn what_logrotate_is_told() {
        let text = "weekly\nrotate 4\ninclude /etc/logrotate.d\n# /var/log/not {\n\
            /var/log/a/*.log\n\"/var/log/with space.log\" {\n  daily\n  postrotate\n    invoke-rc.d a rotate\n  endscript\n}\n\
            /var/log/b.log { \n rotate 0\n}\n\
            /var/log/c.log {\n olddir /srv/old\n}\n\
            /var/log/d.log {\n  lastaction\n   mv /var/log/d.log.1 /srv/\n }\n endscript\n}\n";
        let (names, include, inherited) = configured(text, Opts::default());
        assert_eq!(include, ["/etc/logrotate.d"]);
        let n = Named {
            names,
            called: Some(("/data/log".into(), "/var/log".into())),
        };
        let is = |p: &str| (n.knows(Path::new(p)), n.takes(Path::new(p)));
        assert_eq!(is("/var/log/a/x.log"), (true, false));
        assert_eq!(is("/data/log/a/x.log"), (true, false));
        assert_eq!(is("/var/log/with space.log"), (true, false));
        for gone in ["/var/log/b.log", "/var/log/c.log", "/data/log/d.log"] {
            assert_eq!(is(gone), (true, true), "{}", gone);
        }
        assert_eq!(is("/var/log/not"), (false, false));
        assert_eq!(is("/var/log/e.log"), (false, false));
        let with = |t: &str, o: &Opts| configured(t, o.clone()).0;
        assert!(!with("/x {\n}\n", &inherited)[0].gone);
        assert!(with("/x\n{\n}\n", &Opts::default())[0].gone);
        for broken in ["rotate 0\n/x\n{\n", "}\n}\n/var/log/x {"] {
            assert_eq!(with(broken, &inherited), [], "{}", broken);
        }
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("rotation.rs"), |r, t| {
            configured(t, Opts::default());
            split(t);
            let name = r.of(&["logrotate", "savelog", "newsyslog"]);
            let p = anything::process(r, name, t);
            of(&p);
            changes_packages(&p);
        });
    }
}
