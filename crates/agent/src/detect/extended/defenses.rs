//! Is what protects this host still at work?
//!
//! There are many ways to stop auditd, the system log or fail2ban, and
//! administrators use all of them, to start it again a second later. So what
//! counts is no command: it is that something which was at work here has been
//! gone for a while.

use super::commands::in_temp;
#[cfg(unix)]
use super::places;
use super::{ask, code, starts, Memory, NOTICED};
use crate::config::Config;
use crate::detect::procs::{self, norm_name, Captured};
use crate::util::{self, basename, clip};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::time::{Duration, Instant};
use tripvex_common::{span, Finding, ProcInfo, Severity};

pub const RULE: &str = "defense.tool_off";

/// Between two looks.
const EVERY: Duration = Duration::from_secs(30);
/// Off for so long before it counts. (CrowdSec's own unit waits for 60 seconds
/// before it starts it again after a crash.)
const CONFIRM: Duration = Duration::from_secs(90);
/// At work for so long before it is something to miss.
const LEARN: Duration = Duration::from_secs(600);
/// After a boot it may come up later than the agent.
const AT_START: Duration = Duration::from_secs(180);
/// More that goes off meanwhile is told in the same finding.
const TOGETHER: Duration = Duration::from_secs(60);
/// The longest wait for a package manager, or for the host to go down.
const PATIENCE: Duration = Duration::from_secs(1800);
/// The wait for what went off at this time of day before, a job that comes
/// every night: so much longer than when that was told.
const ROUTINE: Duration = Duration::from_secs(2 * 3600);
/// So often in `MONTH` something is told that goes off again and again.
const MOST: usize = 3;
const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
const MONTH: u64 = 30 * DAY;
/// So many commands are remembered at one time, for so long.
const MAX_HINTS: usize = 20;
const KEEP_HINTS: Duration = Duration::from_secs(150);

// --------------------------------------------------------- what is watched

/// Something that protects the host, or a part of it.
struct Part {
    /// In the state file: never rename one.
    key: &'static str,
    /// Parts of one tool are one name in the finding.
    tool: &'static str,
    is: Kind,
    /// Accounts that it may run under, other than root.
    accounts: &'static [&'static str],
    /// What else it is called in commands: units, packages, its own programs.
    also: &'static [&'static str],
    /// What is missing without it.
    without: &'static str,
}

enum Kind {
    /// Any of these programs.
    Program(&'static [&'static str]),
    /// Whatever runs from this directory: the names there change.
    Below(&'static str),
    /// (Those of the kernel have no process.)
    Selinux,
    Apparmor,
    Audit,
    AuditRules,
}
use Kind::{Below, Program};

const REPORTS: &str = "It no longer reports or stops anything on this host.";
const BANS: &str = "Nothing here bans addresses that guess passwords any more.";
const CONFINES: &str =
    "A service that somebody breaks into can now do whatever its account is allowed to do.";

const fn part(key: &'static str, tool: &'static str, is: Kind, without: &'static str) -> Part {
    Part {
        key,
        tool,
        is,
        accounts: &[],
        also: &[],
        without,
    }
}

const fn wazuh(key: &'static str, names: &'static [&'static str]) -> Part {
    Part {
        key,
        tool: "Wazuh",
        is: Program(names),
        accounts: &["wazuh", "ossec"],
        also: &[
            "wazuh-agent",
            "wazuh-control",
            "ossec",
            "ossec-hids",
            "ossec-control",
        ],
        without: REPORTS,
    }
}

/// (A name that is wrong here only means that this tool is not watched.)
const PARTS: &[Part] = &[
    Part {
        also: &["audit"],
        ..part(
            "auditd",
            "auditd",
            Program(&["auditd"]),
            "The kernel's audit records are no longer written down.",
        )
    },
    Part {
        also: &["auditctl"],
        ..part(
            "audit",
            "kernel audit",
            Kind::Audit,
            "Without kernel audit this agent does not see who opens ports, loads kernel modules or changes files.",
        )
    },
    Part {
        also: &["auditctl", "augenrules"],
        ..part(
            "audit-rules",
            "kernel audit rules",
            Kind::AuditRules,
            "What auditd and other tools asked the kernel to record is no longer recorded.",
        )
    },
    // (One of them is as good as another.)
    Part {
        accounts: &["syslog"],
        also: &[
            "rsyslog",
            "syslog",
            "sysklogd",
            "inetutils-syslogd",
            "busybox-syslogd",
        ],
        ..part(
            "syslog",
            "the system log",
            Program(&["rsyslogd", "syslog-ng", "syslogd", "metalog", "socklog"]),
            "Messages of programs no longer reach /var/log or your log server.",
        )
    },
    part(
        "journald",
        "systemd-journald",
        Program(&["systemd-journald"]),
        "The journal is no longer written.",
    ),
    Part {
        also: &["fail2ban", "fail2ban-client"],
        ..part("fail2ban", "fail2ban", Program(&["fail2ban-server"]), BANS)
    },
    part("crowdsec", "CrowdSec", Program(&["crowdsec"]), BANS),
    part(
        "crowdsec-bouncer",
        "CrowdSec's firewall bouncer",
        Program(&["crowdsec-firewall-bouncer", "cs-firewall-bouncer"]),
        BANS,
    ),
    part(
        "sshguard",
        "sshguard",
        Program(&["sshg-blocker", "sshguard"]),
        BANS,
    ),
    Part {
        also: &["falco-modern-bpf", "falco-bpf", "falco-kmod", "falco-custom"],
        ..part("falco", "Falco", Program(&["falco"]), REPORTS)
    },
    // (Without one of them it is blind as well.)
    wazuh("wazuh-agentd", &["wazuh-agentd", "ossec-agentd"]),
    wazuh("wazuh-execd", &["wazuh-execd", "ossec-execd"]),
    wazuh(
        "wazuh-logcollector",
        &["wazuh-logcollector", "ossec-logcollector"],
    ),
    wazuh("wazuh-syscheckd", &["wazuh-syscheckd", "ossec-syscheckd"]),
    wazuh("wazuh-modulesd", &["wazuh-modulesd"]),
    part("osquery", "osquery", Program(&["osqueryd"]), REPORTS),
    Part {
        accounts: &["suricata"],
        ..part("suricata", "Suricata", Program(&["suricata"]), REPORTS)
    },
    Part {
        accounts: &["clamav", "clamscan"],
        also: &["clamav-daemon", "clamd@scan"],
        ..part("clamav", "ClamAV", Program(&["clamd"]), REPORTS)
    },
    part("auditbeat", "Auditbeat", Program(&["auditbeat"]), REPORTS),
    part(
        "elastic-agent",
        "Elastic Agent",
        Program(&["elastic-agent"]),
        REPORTS,
    ),
    Part {
        also: &["elasticendpoint", "elastic-endpoint"],
        ..part(
            "elastic-endpoint",
            "Elastic Defend",
            Below("/opt/Elastic/Endpoint/"),
            REPORTS,
        )
    },
    part("sysmon", "Sysmon", Below("/opt/sysmon/"), REPORTS),
    Part {
        also: &["falcon-sensor"],
        ..part(
            "crowdstrike",
            "CrowdStrike Falcon",
            Below("/opt/CrowdStrike/"),
            REPORTS,
        )
    },
    Part {
        also: &["mdatp"],
        ..part(
            "defender",
            "Microsoft Defender",
            Below("/opt/microsoft/mdatp/"),
            REPORTS,
        )
    },
    Part {
        also: &["sentineld", "sentinelctl", "sentinelagent"],
        ..part(
            "sentinelone",
            "SentinelOne",
            Below("/opt/sentinelone/"),
            REPORTS,
        )
    },
    Part {
        also: &["sophos-spl"],
        ..part("sophos", "Sophos", Below("/opt/sophos-spl/"), REPORTS)
    },
    part(
        "trendmicro",
        "Trend Micro Deep Security",
        Program(&["ds_agent"]),
        REPORTS,
    ),
    part(
        "carbonblack",
        "Carbon Black",
        Program(&["cbagentd", "cbdaemon"]),
        REPORTS,
    ),
    Part {
        also: &["traps_pmd", "cyserver", "cortex-xdr"],
        ..part("cortex", "Cortex XDR", Below("/opt/traps/"), REPORTS)
    },
    Part {
        also: &["efs"],
        ..part("eset", "ESET", Below("/opt/eset/efs/"), REPORTS)
    },
    Part {
        also: &["setenforce"],
        ..part("selinux", "SELinux", Kind::Selinux, CONFINES)
    },
    Part {
        also: &["aa-teardown"],
        ..part("apparmor", "AppArmor", Kind::Apparmor, CONFINES)
    },
];

impl Part {
    /// Is it called this in a command?
    fn called(&self, word: &str) -> bool {
        let of = |names: &[&str]| names.contains(&word);
        self.key == word || of(self.also) || matches!(self.is, Program(names) if of(names))
    }

    fn title(&self) -> String {
        match (&self.is, self.key) {
            (Kind::Selinux, _) => "SELinux no longer enforces anything on this host".into(),
            (Kind::Apparmor, _) => "AppArmor no longer confines the programs of this host".into(),
            (Kind::Audit, _) => "Kernel audit was switched off on this host".into(),
            (Kind::AuditRules, _) => "All rules for kernel audit were removed on this host".into(),
            (_, "syslog") => "The system log is no longer written on this host".into(),
            _ => format!("{} no longer runs on this host", self.tool),
        }
    }

    fn how(&self, halted: bool) -> &'static str {
        match self.is {
            Program(_) | Below(_) if halted => "its process was halted",
            Program(_) | Below(_) => "its process is gone",
            Kind::Selinux | Kind::Apparmor => "it no longer enforces anything",
            Kind::Audit => "it was switched off",
            Kind::AuditRules => "its rules were removed",
        }
    }
}

// ------------------------------------------------------------ how it is now

/// (The later of two counts, if a tool has several processes.)
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Is {
    Off,
    /// The process is there and was told to stand still.
    Halted,
    /// At work, with the program's file.
    On(String),
    Unknown,
    /// The configuration says that it is none of the agent's business.
    Allowed,
}

/// Is this the process of something that protects the host? With the program's
/// file. `root`: what the account with number 0 is called here.
fn counts(p: &ProcInfo, root: &str) -> Option<(&'static Part, String)> {
    let exe = p.exe.trim_end_matches(" (deleted)");
    // (Any process can call itself anything. What it runs is a fact.)
    if !exe.starts_with('/') || in_temp(exe) {
        return None;
    }
    let (mut name, mut file) = (starts::name_of(p), exe);
    if code::interpreter(&name) {
        // `/usr/bin/python3 /usr/bin/fail2ban-server -xf start`
        let args: Vec<&str> = p.cmdline.split_whitespace().skip(1).collect();
        let (code::Given::Script(script), _) = code::given(&name, &args)? else {
            return None;
        };
        (name, file) = (norm_name(basename(script)), script);
    }
    // (NixOS: `.syslog-ng-wrapped`)
    let bare = name
        .strip_prefix('.')
        .and_then(|n| n.strip_suffix("-wrapped"));
    let name = bare.unwrap_or(&name);
    let (part, file) = PARTS.iter().find_map(|part| match part.is {
        Program(names) => names.contains(&name).then_some((part, file)),
        Below(dir) => exe.starts_with(dir).then_some((part, dir)),
        _ => None,
    })?;
    // Nobody else can make it look as if one ran, or was switched off.
    let may = p.user == root || part.accounts.contains(&p.user.as_str());
    may.then(|| (part, clip(file, 300)))
}

/// `/proc/<pid>/status`: does it run, or was it told to stand still? `None`:
/// this is a program that anybody can start and that has root's rights then.
fn runs(status: &str) -> Option<bool> {
    let line = |name: &str| status.lines().find_map(|l| l.strip_prefix(name));
    let mut ids = line("Uid:")?.split_whitespace();
    (ids.next()? == ids.next()?).then_some(())?;
    Some(!line("State:")?.trim_start().starts_with(['T', 't']))
}

/// Was its control group frozen (`systemctl freeze`)? The process itself looks
/// as if it slept then. `read`: a file of the kernel.
fn frozen(groups: &str, read: &dyn Fn(String) -> Option<String>) -> bool {
    let says = |file: String, what: &str| {
        let text = read(format!("/sys/fs/cgroup{}", file));
        text.is_some_and(|t| t.lines().any(|l| l == what))
    };
    groups.lines().any(|l| {
        // `0::/system.slice/auditd.service`
        let l = l.split_once(':').unwrap_or_default().1;
        match l.split_once(':').unwrap_or_default() {
            ("", dir) => ["", "/unified"]
                .iter()
                .any(|at| says(format!("{}{}/cgroup.events", at, dir), "frozen 1")),
            ("freezer", dir) => says(format!("/freezer{}/freezer.state", dir), "FROZEN"),
            _ => false,
        }
    })
}

/// Does it belong to this host, and not to a container that shares its process
/// numbers? Those come and go.
fn of_this_host(p: &ProcInfo) -> bool {
    #[cfg(unix)]
    return places::same_root(p.pid);
    #[cfg(not(unix))]
    return p.pid != 0;
}

/// Was this program excluded in the configuration? For one that does not run
/// now.
fn allowed(program: &str, cfg: &Config) -> bool {
    let name = basename(program);
    // (The kernel keeps 15 characters of a name.)
    let short: String = name.chars().take(15).collect();
    [name, &short].iter().any(|n| {
        let p = ProcInfo {
            name: n.to_string(),
            exe: program.into(),
            ..Default::default()
        };
        procs::allowed(&p, cfg)
    })
}

fn all_now(cfg: &Config, all: &[ProcInfo]) -> HashMap<&'static str, Is> {
    let mut is: HashMap<&'static str, Is> = HashMap::new();
    // (Asked once: anybody can start a thousand programs with such a name.)
    let root = crate::detect::accounts::uid_names().remove(&0);
    let root = root.as_deref().unwrap_or("root");
    for p in all {
        let Some((part, file)) = counts(p, root).filter(|_| of_this_host(p)) else {
            continue;
        };
        let read = |f: &str| util::read_lossy(format!("/proc/{}/{}", p.pid, f));
        let one = match read("status").and_then(|s| runs(&s)) {
            None => continue,
            _ if procs::allowed(p, cfg) => Is::Allowed,
            Some(true) if !frozen(&read("cgroup").unwrap_or_default(), &util::read_lossy) => {
                Is::On(file)
            }
            _ => Is::Halted,
        };
        let best = is.entry(part.key).or_insert(Is::Off);
        *best = one.max(best.clone());
    }
    let (audit, rules) = match crate::detect::audit::look() {
        Some((on, rules)) => (switch(on), switch(rules)),
        None => (Is::Unknown, Is::Unknown),
    };
    is.extend([
        ("audit", audit),
        ("audit-rules", rules),
        (
            "selinux",
            kernel(&["/sys/fs/selinux/enforce", "/selinux/enforce"], |t| {
                t.starts_with('1')
            }),
        ),
        (
            "apparmor",
            kernel(&["/sys/kernel/security/apparmor/profiles"], confines),
        ),
    ]);
    is
}

fn switch(on: bool) -> Is {
    if on {
        Is::On(String::new())
    } else {
        Is::Off
    }
}

/// What a file of the kernel says. Without such a file it is off.
fn kernel(files: &[&str], on: fn(&str) -> bool) -> Is {
    for f in files {
        use std::io::Read;
        let mut text = Vec::new();
        let read = std::fs::File::open(f).and_then(|f| f.take(1 << 20).read_to_end(&mut text));
        match read {
            Ok(_) => return switch(on(&String::from_utf8_lossy(&text))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Is::Unknown,
        }
    }
    Is::Off
}

/// AppArmor's list of profiles: is one of them enforced that came with the
/// system? (Containers and snaps bring their own as they start, also after
/// everything else was taken away.)
fn confines(profiles: &str) -> bool {
    const PASSING: &[&str] = &[
        ":",
        "docker-",
        "containers-default",
        "nerdctl-default",
        "cri-containerd",
        "lxc-",
        "lxd-",
        "incus-",
        "libvirt-",
        "snap.",
        "snap-update-ns.",
    ];
    profiles.lines().any(|l| {
        let (name, mode) = l.rsplit_once(" (").unwrap_or((l, ""));
        matches!(mode, "enforce)" | "kill)") && !PASSING.iter().any(|p| name.starts_with(p))
    })
}

/// Does the host go down? systemd stops all at once. Older systems stop one
/// service after the other, and the agent is not the first.
fn goes_down(all: &[ProcInfo]) -> bool {
    all.iter().any(|p| {
        let words: Vec<&str> = p.cmdline.split_whitespace().take(4).collect();
        let runs = words.windows(2).any(|w| match basename(w[0]) {
            "rc" => matches!(w[1], "0" | "6"),
            "openrc" => matches!(w[1], "shutdown" | "reboot"),
            _ => false,
        });
        runs && starts::is_root(p)
    })
}

// -------------------------------------------------------------- the memory

/// What is remembered of a part.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Known {
    /// It was at work for long enough, and was not told as off since.
    on: bool,
    program: String,
    /// When it last went off (Unix time).
    last_off: u64,
    /// For how many seconds, when that was last told. (Not every time: it
    /// could become a little longer each day.)
    lasted: u64,
    /// It may be off until then (Unix time), also if the agent is started
    /// again meanwhile.
    until: u64,
    /// When that was told, in the last month.
    told: Vec<u64>,
}

struct Down {
    /// It counts from here. (In the future, if the host may have just started.)
    since: Instant,
    /// When it was first missing (Unix time).
    began: u64,
    halted: bool,
    /// How long it may be off.
    wait: Option<Duration>,
    /// The commands that did it, as far as they were seen.
    by: Vec<Finding>,
}

/// A command that switches something off. That alone is no finding.
struct Hint {
    at: Instant,
    finding: Finding,
    parts: Vec<&'static str>,
}

#[derive(Default)]
pub struct Defenses {
    looked: Option<Instant>,
    started: Option<Instant>,
    up_since: HashMap<&'static str, Instant>,
    /// At work at some time since the agent was started.
    ran: HashSet<&'static str>,
    down: HashMap<&'static str, Down>,
    hints: VecDeque<Hint>,
}

/// Something that is to be told now.
struct Gone {
    part: &'static Part,
    program: String,
    down: Down,
    seconds: u64,
    /// It was at work after the agent was started.
    ran: bool,
    /// It is not told again this month.
    last: bool,
}

/// Yesterday, or on another day of the last month, at the same time? (More or
/// less an hour, as clocks are put forward and back, and the minutes by which
/// a job varies.)
fn same_time(last: u64, now: u64) -> bool {
    let Some(ago) = now.checked_sub(last).filter(|_| last > 0) else {
        return false;
    };
    let off = (ago % DAY).min(DAY - ago % DAY);
    (DAY / 2..=MONTH).contains(&ago) && off <= HOUR + HOUR / 4
}

/// The name and the arguments of a command, whatever file it is in: `pkill` is
/// `pgrep` on Debian, and `aa-teardown` a script.
fn command(p: &ProcInfo) -> (String, Vec<&str>) {
    let (name, args) = starts::firewall_command(p);
    let mut words = p.cmdline.split_whitespace().take(2).map(basename);
    let named = words.find(|w| matches!(*w, "pkill" | "aa-teardown"));
    (named.map(String::from).unwrap_or(name), args)
}

/// Does this command switch something off?
fn switches_off(name: &str, args: &[&str]) -> bool {
    const OFF: &[&str] = &[
        "stop",
        "freeze",
        "disable",
        "mask",
        "kill",
        "off",
        "remove",
        "purge",
        "erase",
        "uninstall",
        "autoremove",
        "del",
        "delete",
    ];
    let has = |any: &[&str]| args.iter().take(12).any(|a| any.contains(a));
    // (Log rotation: that is how many are told to open their files again.)
    let harmless = |a: &&str| {
        ["-1", "-10", "-12"].contains(a) || ["HUP", "USR1", "USR2"].iter().any(|s| a.ends_with(s))
    };
    if (matches!(name, "pkill" | "killall") || has(&["kill"])) && args.iter().any(harmless) {
        return false;
    }
    let first = || args.first().map(|a| a.to_ascii_lowercase());
    match name {
        "pkill" | "killall" | "aa-teardown" => true,
        "setenforce" => first().is_some_and(|a| a == "0" || a == "permissive"),
        "auditctl" => has(&["-D", "-e", "-R", "-d", "-W"]),
        "rpm" | "dpkg" | "pacman" => args.iter().any(|a| {
            ["-e", "-r", "-R", "-P", "--erase", "--remove", "--purge"]
                .iter()
                .any(|o| a.starts_with(o))
        }),
        _ => has(OFF),
    }
}

/// The parts that a command names.
fn named(name: &str, args: &[&str]) -> Vec<&'static str> {
    let words: BTreeSet<String> = std::iter::once(name)
        .chain(args.iter().copied().take(50))
        .map(|w| {
            let w = norm_name(basename(w));
            let unit = [".service", ".socket"].iter();
            let bare = unit.filter_map(|e| w.strip_suffix(e)).next();
            bare.map(str::to_string).unwrap_or(w)
        })
        .collect();
    let is = |p: &&Part| words.iter().any(|w| p.called(w));
    PARTS.iter().filter(is).map(|p| p.key).collect()
}

/// The commands that may have done it, the latest first. (Those of the service
/// manager itself last: it runs them because somebody else told it to stop
/// something.)
fn hinted(hints: &VecDeque<Hint>, key: &str) -> Vec<Finding> {
    let of = hints.iter().rev().filter(|h| h.parts.contains(&key));
    let mut by: Vec<&Finding> = of.map(|h| &h.finding).collect();
    by.sort_by_key(|f| f.evidence.get("ppid").is_some_and(|p| p == "1"));
    by.into_iter().take(3).cloned().collect()
}

impl Defenses {
    /// Is it still to be seen whether something comes back?
    pub fn waits(&self, now: Instant) -> bool {
        let short = |d: &Down| now.saturating_duration_since(d.since) < CONFIRM + TOGETHER;
        self.down
            .iter()
            .any(|(k, d)| self.ran.contains(k) && short(d))
    }

    /// Programs that started: who may have switched something off.
    pub fn heard<'a>(&mut self, started: impl Iterator<Item = &'a Captured>, now: Instant) {
        self.hints
            .retain(|h| now.saturating_duration_since(h.at) < KEEP_HINTS);
        for c in started {
            let (name, args) = command(&c.p);
            if !switches_off(&name, &args) {
                continue;
            }
            let parts = named(&name, &args);
            if parts.is_empty() || !starts::is_root(&c.p) {
                continue;
            }
            let above = &c.ancestors;
            let by = above.iter().find(|a| !starts::launches(a));
            let by = by.or(above.first()).map(|a| {
                let who = Some(&a.user).filter(|u| !u.is_empty() && *u != "root");
                let who = who.map(|u| format!(" ({})", u)).unwrap_or_default();
                format!("{}{}", clip(&a.cmdline, 300), who)
            });
            if self.hints.len() >= MAX_HINTS {
                self.hints.pop_front();
            }
            self.hints.push_back(Hint {
                at: now,
                finding: procs::base(RULE, Severity::Medium, String::new(), &c.p)
                    .ev("started_by", by.unwrap_or_default()),
                parts,
            });
        }
    }

    pub fn look(
        &mut self,
        cfg: &Config,
        now: Instant,
        memory: &mut Memory,
        all: &[ProcInfo],
    ) -> Option<Finding> {
        let rested = |t: Instant| now.saturating_duration_since(t) >= EVERY;
        // (A list without this process itself is not the whole list, and only
        // root sees what the others run.)
        let own = std::process::id();
        if !self.looked.is_none_or(rested) || !util::is_admin() || !all.iter().any(|p| p.pid == own)
        {
            return None;
        }
        self.looked = Some(now);
        let mut is = all_now(cfg, all);
        for (key, k) in &memory.defenses {
            let Some(part) = PARTS.iter().find(|p| p.key == key) else {
                continue;
            };
            if !is.contains_key(part.key) && allowed(&k.program, cfg) {
                is.insert(part.key, Is::Allowed);
            }
        }
        let busy = || goes_down(all) || super::hooks::packages_changing();
        self.judge(is, now, tripvex_common::now(), &busy, memory)
    }

    /// `is`: how each part is now; one that is not in it is off. `busy`: is
    /// there a good reason to wait longer?
    fn judge(
        &mut self,
        mut is: HashMap<&'static str, Is>,
        now: Instant,
        unix: u64,
        busy: &dyn Fn() -> bool,
        memory: &mut Memory,
    ) -> Option<Finding> {
        let first = self.started.is_none();
        let started = *self.started.get_or_insert(now);
        let known = &mut memory.defenses;
        if first {
            let before = known.len();
            known.retain(|k, _| PARTS.iter().any(|p| p.key == k));
            memory.changed |= known.len() != before;
        }
        // What is due, and for how long it has been.
        let mut due: Vec<(&'static Part, Duration)> = Vec::new();
        let mut young = false;
        for part in PARTS {
            let key = part.key;
            let halted = match is.remove(key).unwrap_or(Is::Off) {
                Is::Unknown => {
                    self.down.remove(key);
                    self.up_since.remove(key);
                    continue;
                }
                Is::Allowed => {
                    self.down.remove(key);
                    self.up_since.remove(key);
                    memory.changed |= known.remove(key).is_some();
                    continue;
                }
                Is::On(program) => {
                    self.down.remove(key);
                    self.ran.insert(key);
                    let since = *self.up_since.entry(key).or_insert(now);
                    let on = known.get(key).is_some_and(|k| k.on);
                    if on || now.saturating_duration_since(since) >= LEARN {
                        let k = known.entry(key.into()).or_default();
                        if !k.on && k.last_off > 0 {
                            k.lasted = unix.saturating_sub(k.last_off).min(MONTH);
                        }
                        memory.changed |= !k.on || k.program != program || k.until > 0;
                        (k.on, k.program, k.until) = (true, program, 0);
                    }
                    continue;
                }
                Is::Halted => true,
                Is::Off => false,
            };
            self.up_since.remove(key);
            let Some(k) = known.get_mut(key).filter(|k| k.on) else {
                continue;
            };
            let ran = self.ran.contains(key);
            let d = self.down.entry(key).or_insert_with(|| Down {
                since: if ran {
                    now
                } else {
                    now.max(started + AT_START)
                },
                began: unix,
                halted,
                wait: None,
                by: Vec::new(),
            });
            d.halted = halted;
            let off = now.saturating_duration_since(d.since);
            if off < CONFIRM {
                // (A command can be heard of a moment after what it did.)
                let by = hinted(&self.hints, key);
                if !by.is_empty() {
                    d.by = by;
                }
                young |= ran;
                continue;
            }
            let wait = *d.wait.get_or_insert_with(|| {
                memory.changed = true;
                if k.until <= unix {
                    let last = std::mem::replace(&mut k.last_off, unix);
                    if !same_time(last, unix) {
                        return CONFIRM;
                    }
                    k.until = unix + ROUTINE.as_secs() + k.lasted.min(MONTH);
                }
                Duration::from_secs((k.until - unix).min(2 * MONTH))
            });
            if off >= wait && (off >= wait + PATIENCE || !busy()) {
                due.push((part, off - wait));
            }
        }
        // (Whoever stops one of them often stops the next one a moment later.)
        if young && due.iter().all(|(_, late)| *late < TOGETHER) {
            return None;
        }
        let mut gone = Vec::new();
        for (part, _) in due {
            let (Some(k), Some(down)) = (known.get_mut(part.key), self.down.remove(part.key))
            else {
                continue;
            };
            memory.changed = true;
            k.on = false;
            k.told.retain(|t| t.abs_diff(unix) < MONTH);
            if k.told.len() >= MOST {
                crate::info!(
                    "{}: {} is off again. That was reported {} times in the last 30 days, so it is only logged",
                    RULE, part.tool, MOST
                );
                continue;
            }
            k.told.push(unix);
            gone.push(Gone {
                part,
                program: k.program.clone(),
                seconds: unix.saturating_sub(down.began),
                ran: self.ran.contains(part.key),
                last: k.told.len() == MOST,
                down,
            });
        }
        let still = |p: &Part| self.up_since.contains_key(p.key);
        told(gone, &still, now.saturating_duration_since(started))
    }
}

// ------------------------------------------------------------- the finding

/// How the finding looks on every system. `tool`: what is off, as people call
/// it. `part`: which part of it, always the same for the same thing. `since`:
/// Unix time.
pub fn switched_off(title: String, tool: &str, part: &str, how: &str, since: u64) -> Finding {
    Finding::new(RULE, Severity::Medium, title)
        .key(format!("{}|{}", tool, part))
        .ev("tool", tool)
        .ev("how", how)
        .ev("since", util::timestamp(since))
}

/// Has the program's file been removed?
fn no_file(program: &str) -> bool {
    let p = Path::new(program);
    let missing = |e: std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    p.is_absolute()
        && super::places::Places::now().near(Path::new("/"), p)
        && std::fs::metadata(p).err().is_some_and(missing)
}

/// One finding for all that went off. `still`: does this part run? `up_for`:
/// how long the agent has been running.
fn told(mut gone: Vec<Gone>, still: &dyn Fn(&Part) -> bool, up_for: Duration) -> Option<Finding> {
    // (They go with it.)
    let of = |g: &Gone, keys: &[&str]| keys.contains(&g.part.key);
    if gone.iter().any(|g| of(g, &["audit", "auditd"])) {
        gone.retain(|g| !of(g, &["audit-rules"]));
    }
    let one = gone.first()?;
    let distinct = |of: &dyn Fn(&Gone) -> String| {
        let mut out: Vec<String> = Vec::new();
        for s in gone.iter().map(of) {
            if !s.is_empty() && !out.contains(&s) {
                out.push(s);
            }
        }
        out
    };
    let tools = distinct(&|g| g.part.tool.into());
    let keys = distinct(&|g| g.part.key.into()).join(",");
    let left = PARTS.iter().any(|p| p.tool == one.part.tool && still(p));
    let title = match tools.len() {
        1 if left => format!(
            "Part of {} no longer runs on this host: {}",
            one.part.tool,
            keys.replace(',', ", ")
        ),
        1 if one.down.halted => format!("{} was halted on this host", upper(one.part.tool)),
        1 => one.part.title(),
        n => {
            let more = if n > 5 { " and more" } else { "" };
            let names = tools[..n.min(5)].join(", ");
            format!("{} protections of this host are off: {}{}", n, names, more)
        }
    };
    let before = gone.iter().all(|g| !g.ran);
    let since = gone.iter().map(|g| g.down.began).min().unwrap_or_default();
    let many = tools.len() > 1;
    let (it, was, has) = if many {
        ("They", "were", "have")
    } else {
        ("It", "was", "has")
    };
    let mut detail = vec![if before {
        format!("{} {} at work before this agent was started, and {} not come back in the {} since then. Somebody may have switched this off while the agent was stopped, or it failed to start.", it, was, has, span::words(up_for.as_secs()))
    } else {
        let long = gone.iter().map(|g| g.seconds).max().unwrap_or_default();
        format!(
            "{} {} at work here until {} ago, and {} not come back.",
            it,
            was,
            span::words(long),
            has
        )
    }];
    detail.extend(
        distinct(&|g| g.part.without.into())
            .into_iter()
            .take(if many { 3 } else { 1 }),
    );
    let removed: Vec<&str> = gone
        .iter()
        .map(|g| g.program.as_str())
        .filter(|p| no_file(p))
        .collect();
    if !removed.is_empty() {
        detail.push(format!(
            "No longer on this host's disk, so it was uninstalled or moved away: {}.",
            removed.join(", ")
        ));
    }
    if gone.iter().any(|g| g.down.halted) {
        detail.push("The process is still there, but somebody made it stand still, so it does nothing. `systemctl thaw` with the name of its service wakes it up if it was frozen, `kill -CONT` with its number if it was stopped.".into());
    }
    detail.push("Intruders switch off what could see or stop them before they go on. Administrators do it for maintenance, and then it should be started again.".into());
    if gone.iter().any(|g| g.last) {
        detail.push(format!("This is report number {} about this in 30 days. If it goes off again in that time, that is only written to the agent's log.", MOST));
    }
    let mut f = switched_off(
        title,
        &tools.join(", "),
        &keys,
        &distinct(&|g| g.part.how(g.down.halted).into()).join("; "),
        since,
    )
    .detail(detail.join(" "))
    .ev("program", distinct(&|g| g.program.clone()).join(", "));
    // Who did it.
    let mut commands: Vec<String> = Vec::new();
    for by in gone.iter_mut().flat_map(|g| std::mem::take(&mut g.down.by)) {
        let line = by.evidence.get("cmdline").map(|c| clip(c, 200));
        commands.extend(line.filter(|l| !commands.contains(l)));
        // (One of them in full, not parts of several.)
        if !f.evidence.contains_key("pid") {
            f.evidence.extend(by.evidence);
        }
    }
    if commands.len() > 1 {
        f = f.ev("commands", commands.join("\n"));
    }
    if before {
        // (Never acted on, however the agent is set.)
        f.expected = true;
        f = f.ev(NOTICED, ask::AT_START);
    }
    Some(f)
}

fn upper(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        // (Names stay as they are: auditd, fail2ban.)
        Some(_) if !s.contains(' ') => s.into(),
        Some(first) => first.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::starts::tests::p;
    use super::*;
    use crate::detect::extended::anything;

    const NOON: u64 = 1_800_000_000 / DAY * DAY + 12 * HOUR;
    const MINUTE: u64 = 60;

    /// A host whose tools are looked at every 30 seconds, as on a real one.
    struct Host {
        d: Defenses,
        m: Memory,
        start: Instant,
        /// Seconds since `NOON`.
        at: u64,
        is: HashMap<&'static str, Is>,
        busy: bool,
    }

    impl Host {
        /// The agent starts for the first time.
        fn new(on: &[&'static str]) -> Host {
            let mut h = Host {
                d: Defenses::default(),
                m: Memory::default(),
                start: Instant::now(),
                at: 0,
                is: HashMap::new(),
                busy: false,
            };
            on.iter().for_each(|k| h.on(k));
            h
        }
        /// The same after it has learned.
        fn learned(on: &[&'static str]) -> Host {
            let mut h = Host::new(on);
            assert!(h.run(10 * MINUTE).is_empty());
            assert!(on.iter().all(|k| h.m.defenses[*k].on));
            h
        }
        fn on(&mut self, key: &'static str) {
            self.is.insert(key, Is::On(format!("/usr/sbin/{}", key)));
        }
        fn off(&mut self, keys: &[&'static str]) {
            keys.iter().for_each(|k| drop(self.is.remove(k)));
        }
        fn now(&self) -> Instant {
            self.start + Duration::from_secs(self.at)
        }
        fn look(&mut self) -> Option<Finding> {
            let now = self.now();
            let busy = self.busy;
            let is = self.is.clone();
            let unix = NOON + self.at;
            self.d.judge(is, now, unix, &|| busy, &mut self.m)
        }
        /// So many seconds go by.
        fn run(&mut self, secs: u64) -> Vec<Finding> {
            let end = self.at + secs;
            let mut out = Vec::new();
            loop {
                out.extend(self.look());
                if self.at >= end {
                    return out;
                }
                self.at += 30;
            }
        }
        /// So many hours without the agent looking at anything new.
        fn later(&mut self, hours: u64) {
            self.at += hours * HOUR;
        }
        /// The agent is started again, with what it wrote down.
        fn restart(&mut self) {
            let state = serde_json::to_string(&self.m).unwrap();
            self.m = serde_json::from_str(&state).unwrap();
            self.d = Defenses::default();
        }
        fn started(&mut self, exe: &str, cmd: &str) {
            self.heard(p(900, 899, exe, cmd))
        }
        fn heard(&mut self, by: ProcInfo) {
            let c = Captured {
                opened: false,
                ancestors: vec![
                    p(899, 898, "/usr/bin/sudo", &format!("sudo {}", by.cmdline)),
                    ProcInfo {
                        user: "ann".into(),
                        ..p(898, 1, "/usr/bin/bash", "-bash")
                    },
                ],
                p: by,
                started_by: Vec::new(),
                program: None,
                socket: None,
                pipe: None,
                memory: Default::default(),
            };
            self.d.heard(std::iter::once(&c), self.now());
        }
    }

    fn one(found: Vec<Finding>) -> Finding {
        assert_eq!(found.len(), 1, "{:?}", found);
        found.into_iter().next().unwrap()
    }

    #[test]
    fn what_was_at_work_and_is_gone() {
        let mut h = Host::learned(&["auditd", "syslog"]);
        h.off(&["auditd"]);
        assert!(h.run(60).is_empty() && h.d.waits(h.now()));
        h.at += 30;
        let f = one(h.run(3 * HOUR));
        assert_eq!((f.rule.as_str(), f.severity), (RULE, Severity::Medium));
        assert_eq!(f.title, "auditd no longer runs on this host");
        assert_eq!(f.key, "defense.tool_off|auditd|auditd");
        assert_eq!(f.evidence["tool"], "auditd");
        assert_eq!(f.evidence["how"], "its process is gone");
        assert!(f.evidence["since"].ends_with("Z") && !f.expected);
        assert!(f.detail.contains("until 90 seconds ago"), "{}", f.detail);
        assert!(!f.evidence.contains_key("cmdline"));
        // Switched on again, and off again.
        h.on("auditd");
        h.run(5 * MINUTE);
        h.off(&["auditd"]);
        assert!(h.run(HOUR).is_empty(), "somebody tries something out");
        h.on("auditd");
        h.run(10 * MINUTE);
        h.off(&["auditd"]);
        assert_eq!(h.run(HOUR).len(), 1);
    }

    #[test]
    fn what_never_was_at_work_is_not_missed() {
        let mut h = Host::new(&["fail2ban"]);
        h.run(5 * MINUTE);
        h.off(&["fail2ban"]);
        assert!(h.run(DAY).is_empty() && h.m.defenses.is_empty());
        // `rsyslogd -N1`, every hour.
        for _ in 0..5 {
            h.on("syslog");
            h.look();
            h.off(&["syslog"]);
            assert!(h.run(HOUR).is_empty());
        }
        // From a version that did not know of this.
        let old: Memory = serde_json::from_str("{\"learned\": true}").unwrap();
        assert!(old.defenses.is_empty());
    }

    #[test]
    fn a_restart_an_update_and_a_crash_are_no_news() {
        let mut h = Host::learned(&["crowdsec"]);
        for gone in [0, 30, 60] {
            h.off(&["crowdsec"]);
            assert!(h.run(gone).is_empty());
            assert!(gone == 0 || h.d.down.len() == 1);
            h.at += 25;
            h.on("crowdsec");
            assert!(h.run(MINUTE).is_empty() && h.d.down.is_empty());
        }
        // Another program of the same kind, or in another place.
        h.is.insert("crowdsec", Is::On("/nix/store/x/bin/crowdsec".into()));
        assert!(h.run(MINUTE).is_empty());
        assert!(h.m.defenses["crowdsec"].program.starts_with("/nix"));
        // A package manager at work: longer, but not for ever.
        h.busy = true;
        h.off(&["crowdsec"]);
        assert!(h.run(20 * MINUTE).is_empty());
        h.on("crowdsec");
        assert!(h.run(MINUTE).is_empty());
        h.off(&["crowdsec"]);
        assert!(h.run(31 * MINUTE).is_empty());
        assert_eq!(h.run(MINUTE).len(), 1);
    }

    #[test]
    fn several_at_once_are_one_finding() {
        let all = ["auditd", "audit", "audit-rules", "fail2ban", "crowdsec"];
        let mut h = Host::learned(&all);
        h.off(&["auditd"]);
        h.run(30);
        // (One after the other.)
        h.off(&["audit", "audit-rules", "fail2ban"]);
        h.run(30);
        h.off(&["crowdsec"]);
        let f = one(h.run(10 * MINUTE));
        let tools = "auditd, kernel audit, fail2ban, CrowdSec";
        assert_eq!(f.evidence["tool"], tools);
        assert_eq!(
            f.title,
            format!("4 protections of this host are off: {}", tools)
        );
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.key.ends_with("CrowdSec|auditd,audit,fail2ban,crowdsec"));
        // Something that comes and goes does not put it off for long.
        let mut h = Host::learned(&["auditd", "fail2ban"]);
        h.off(&["auditd"]);
        let mut found = Vec::new();
        for i in 0..6 {
            match i % 2 {
                0 => h.off(&["fail2ban"]),
                _ => h.on("fail2ban"),
            }
            found.extend(h.run(30));
        }
        assert_eq!(found.len(), 1);
        // Nor do two that take turns.
        let mut h = Host::learned(&["auditd", "fail2ban", "crowdsec"]);
        h.off(&["auditd"]);
        for (off, on) in [("fail2ban", "crowdsec"), ("crowdsec", "fail2ban")].repeat(2) {
            h.off(&[off]);
            h.on(on);
            assert!(h.look().is_none());
            h.at += 30;
        }
        h.off(&["fail2ban"]);
        h.on("crowdsec");
        h.look();
        h.at += 30;
        assert_eq!(h.look().unwrap().evidence["tool"], "auditd");
    }

    #[test]
    fn a_part_of_a_tool() {
        let all = [
            "wazuh-agentd",
            "wazuh-execd",
            "wazuh-logcollector",
            "wazuh-syscheckd",
            "wazuh-modulesd",
        ];
        let mut h = Host::learned(&all);
        h.off(&["wazuh-logcollector"]);
        let f = one(h.run(HOUR));
        assert_eq!(
            f.title,
            "Part of Wazuh no longer runs on this host: wazuh-logcollector"
        );
        let mut h = Host::learned(&all);
        h.off(&all);
        let f = one(h.run(HOUR));
        assert_eq!(f.title, "Wazuh no longer runs on this host");
        assert!(f.detail.starts_with("It was at work"), "{}", f.detail);
        assert_eq!(f.evidence["tool"], "Wazuh");
    }

    #[test]
    fn halted_is_off_as_well() {
        let mut h = Host::learned(&["syslog"]);
        h.is.insert("syslog", Is::Halted);
        let f = one(h.run(HOUR));
        assert_eq!(f.title, "The system log was halted on this host");
        assert_eq!(f.evidence["how"], "its process was halted");
        assert!(f.detail.contains("kill -CONT"));

        // (With the older control groups, with both, with the new ones.)
        for (groups, file, text) in [
            (
                "9:name=systemd:/system.slice/a.service\n6:freezer:/x\n0::/\n",
                "/sys/fs/cgroup/freezer/x/freezer.state",
                "FROZEN\n",
            ),
            (
                "6:freezer:/\n0::/system.slice/a:b.service\n",
                "/sys/fs/cgroup/unified/system.slice/a:b.service/cgroup.events",
                "populated 1\nfrozen 1\n",
            ),
            (
                "0::/system.slice/a.service\n",
                "/sys/fs/cgroup/system.slice/a.service/cgroup.events",
                "populated 1\nfrozen 1\n",
            ),
        ] {
            let read = |text: &str| {
                let text = text.to_string();
                frozen(groups, &|f: String| (f == file).then(|| text.clone()))
            };
            assert!(read(text), "{}", file);
            assert!(!read("populated 1\nfrozen 0\n") && !read("THAWED\n"));
        }
        assert!(!frozen("", &|_| Some("frozen 1".into())));
    }

    #[test]
    fn what_the_kernel_enforces() {
        let mut h = Host::learned(&["selinux", "apparmor", "audit", "audit-rules"]);
        h.is.insert("audit", Is::Unknown);
        assert!(h.run(DAY).is_empty(), "not known is not off");
        h.off(&["audit"]);
        h.run(MINUTE);
        h.is.insert("audit", Is::Unknown);
        h.run(HOUR);
        h.off(&["audit"]);
        assert!(h.run(MINUTE).is_empty());
        h.on("audit");
        h.off(&["selinux"]);
        let f = one(h.run(HOUR));
        assert_eq!(f.title, "SELinux no longer enforces anything on this host");
        h.off(&["audit-rules"]);
        let f = one(h.run(HOUR));
        assert_eq!(f.evidence["how"], "its rules were removed");

        assert!(confines(
            "/usr/sbin/cupsd (enforce)\ndocker-default (enforce)"
        ));
        assert!(confines("/usr/sbin/sshd (kill)\n"));
        for none in [
            "",
            "docker-default (enforce)\n",
            "/usr/sbin/cupsd (complain)\nunprivileged_userns (unconfined)\n",
            "lxc-101_</var/lib/lxc> (enforce)\n:lxd-c1:///usr/bin/man (enforce)\nsnap.lxd.daemon (enforce)",
        ] {
            assert!(!confines(none), "{}", none);
        }
        let dir = std::env::temp_dir().join(format!("tvx-defenses-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a"), dir.join("b"));
        let files = [a.to_str().unwrap(), b.to_str().unwrap()];
        let one = |t: &str| t.starts_with('1');
        assert_eq!(kernel(&files, one), Is::Off);
        std::fs::write(&b, "1").unwrap();
        assert_eq!(kernel(&files, one), Is::On(String::new()));
        std::fs::write(&a, "0").unwrap();
        assert_eq!(kernel(&files, one), Is::Off);
        std::fs::remove_file(&a).unwrap();
        std::fs::create_dir(&a).unwrap();
        assert_eq!(kernel(&files, one), Is::Unknown);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The agent can be up long before the others, and whatever happened
    /// before that is not acted on.
    #[test]
    fn after_a_boot() {
        let mut h = Host::learned(&["syslog", "fail2ban"]);
        h.at += HOUR;
        h.restart();
        h.off(&["syslog", "fail2ban"]);
        assert!(h.run(2 * MINUTE).is_empty() && !h.d.waits(h.now()));
        h.on("syslog");
        assert!(h.run(2 * MINUTE).is_empty());
        let f = one(h.run(HOUR));
        assert_eq!(f.evidence["tool"], "fail2ban");
        assert!(f.expected && f.evidence.contains_key(NOTICED));
        assert!(f.detail.contains("in the 4 minutes"), "{}", f.detail);
        h.restart();
        assert!(h.run(DAY).is_empty(), "once");
    }

    #[test]
    fn what_happens_every_night_is_told_once() {
        let mut h = Host::learned(&["clamav"]);
        let mut told = Vec::new();
        for night in 0..100 {
            h.off(&["clamav"]);
            told.extend(h.run(20 * MINUTE).into_iter().map(|_| night));
            h.on("clamav");
            h.run(20 * MINUTE);
            // (The first night in summer time.)
            let dst = if night == 50 { HOUR } else { 0 };
            h.at = (night + 1) * DAY + 10 * MINUTE - dst + night % 5 * MINUTE;
            if night > 50 {
                h.at -= HOUR;
            }
        }
        assert_eq!(told, [0]);
        // Twice in one night, at another time, or for longer: that is
        // something else.
        for again in [0, 1] {
            h.off(&["clamav"]);
            assert_eq!(h.run(20 * MINUTE).len(), again);
            h.on("clamav");
            h.run(20 * MINUTE);
        }
        h.later(6);
        h.off(&["clamav"]);
        assert_eq!(h.run(20 * MINUTE).len(), 1);
        h.on("clamav");
        h.run(20 * MINUTE);
        h.later(24);
        h.off(&["clamav"]);
        assert!(h.run(2 * HOUR - MINUTE).is_empty() && !h.d.waits(h.now()));
        assert_eq!(h.run(35 * MINUTE).len(), 1);
        // Or if that was long ago.
        h.on("clamav");
        h.run(20 * MINUTE);
        h.later(31 * 24 - 3);
        h.off(&["clamav"]);
        assert_eq!(h.run(20 * MINUTE).len(), 1);

        // Two hours longer each night.
        let mut h = Host::learned(&["clamav"]);
        let mut told = Vec::new();
        for night in 0..6 {
            h.off(&["clamav"]);
            let found = h.run(2 * night * HOUR + 20 * MINUTE);
            told.extend(found.into_iter().map(|_| night));
            h.on("clamav");
            h.run(20 * MINUTE);
            h.at = (night + 1) * DAY;
        }
        assert_eq!(told, [0, 2, 4]);

        // Only started for the scan of the night.
        let mut h = Host::new(&[]);
        let mut told = Vec::new();
        for night in 0..35 {
            h.at = night * DAY + night % 5 * MINUTE;
            h.on("clamav");
            h.run(HOUR);
            h.off(&["clamav"]);
            let mut found = h.run(8 * HOUR);
            h.restart();
            found.extend(h.run(14 * HOUR));
            told.extend(found.into_iter().map(|_| night));
        }
        assert_eq!(told, [0]);
        // It is not started any more.
        assert_eq!(h.run(4 * HOUR).len(), 1);
    }

    #[test]
    fn what_happens_all_the_time_is_told_three_times_a_month() {
        let mut h = Host::learned(&["suricata"]);
        let mut told = Vec::new();
        for day in 0..90 {
            h.at = day * DAY + (day * 7 % 24) * HOUR;
            h.on("suricata");
            h.run(15 * MINUTE);
            h.off(&["suricata"]);
            told.extend(h.run(5 * HOUR));
        }
        assert_eq!(told.len(), 9);
        let last = |f: &Finding| f.detail.contains("only written to the agent's log");
        assert!(!last(&told[0]) && !last(&told[1]) && last(&told[2]));
    }

    #[test]
    fn who_did_it() {
        for (key, exe, cmd) in [
            ("auditd", "/usr/bin/systemctl", "systemctl stop auditd"),
            (
                "auditd",
                "/usr/bin/systemctl",
                "systemctl disable --now auditd.service",
            ),
            (
                "syslog",
                "/usr/bin/systemctl",
                "systemctl mask --now syslog.socket rsyslog",
            ),
            (
                "fail2ban",
                "/usr/bin/systemctl",
                "systemctl kill -s STOP fail2ban",
            ),
            ("auditd", "/usr/bin/systemctl", "systemctl freeze auditd"),
            (
                "syslog",
                "/usr/bin/dash",
                "/bin/sh /etc/init.d/rsyslog stop",
            ),
            ("auditd", "/usr/bin/pgrep", "pkill -STOP auditd"),
            ("syslog", "/usr/bin/killall", "killall -9 rsyslogd"),
            ("apparmor", "/usr/bin/dash", "/bin/sh /usr/sbin/aa-teardown"),
            ("fail2ban", "/usr/bin/apt-get", "apt-get remove fail2ban"),
            ("auditd", "/usr/bin/rpm", "rpm -e audit"),
            ("selinux", "/usr/sbin/setenforce", "setenforce 0"),
            ("audit", "/usr/sbin/auditctl", "auditctl -e 0"),
            ("audit-rules", "/usr/sbin/auditctl", "auditctl -D"),
        ] {
            let mut h = Host::learned(&[key]);
            h.at += 1;
            h.started(exe, cmd);
            h.off(&[key]);
            let e = one(h.run(HOUR)).evidence;
            assert_eq!(e.get("cmdline").map(String::as_str), Some(cmd));
            assert_eq!((&*e["user"], &*e["started_by"]), ("root", "-bash (ann)"));
        }
        // Heard of late, and one after the other.
        let mut h = Host::learned(&["audit"]);
        h.started("/usr/sbin/auditctl", "auditctl -D");
        h.off(&["audit"]);
        h.look();
        h.started("/usr/sbin/auditctl", "auditctl -e 0");
        let e = one(h.run(HOUR)).evidence;
        assert_eq!(e["cmdline"], "auditctl -e 0");
        assert_eq!(e["commands"], "auditctl -e 0\nauditctl -D");
        // Not what somebody did to something else, or for another reason, or
        // long ago.
        for (exe, cmd) in [
            ("/usr/bin/systemctl", "systemctl stop nginx"),
            ("/usr/bin/systemctl", "systemctl restart auditd"),
            ("/usr/bin/systemctl", "systemctl status auditd"),
            (
                "/usr/bin/systemctl",
                "systemctl kill -s HUP rsyslog.service",
            ),
            ("/usr/bin/pgrep", "pkill -HUP rsyslogd"),
            ("/usr/bin/pgrep", "pgrep auditd"),
            ("/usr/sbin/setenforce", "setenforce 1"),
            ("/usr/sbin/auditctl", "auditctl -s"),
            ("/usr/bin/vi", "vi /etc/audit/auditd.conf"),
        ] {
            let mut h = Host::learned(&["auditd"]);
            h.started(exe, cmd);
            assert!(h.d.hints.is_empty(), "{}", cmd);
        }
        // Nor what somebody without root's rights tried.
        let mut h = Host::learned(&["auditd"]);
        h.heard(ProcInfo {
            user: "ann".into(),
            ..p(900, 899, "/usr/bin/systemctl", "systemctl stop auditd")
        });
        assert!(h.d.hints.is_empty());
        // What systemd does to stop it says nothing about who wanted that.
        let mut h = Host::learned(&["fail2ban"]);
        h.started("/usr/bin/systemctl", "systemctl stop fail2ban");
        let stop = "/usr/bin/python3 /usr/bin/fail2ban-client stop";
        h.heard(p(900, 1, "/usr/bin/python3.12", stop));
        h.off(&["fail2ban"]);
        let e = one(h.run(HOUR)).evidence;
        assert_eq!(e["cmdline"], "systemctl stop fail2ban");
        assert_eq!(e["commands"], format!("systemctl stop fail2ban\n{}", stop));
        let mut h = Host::learned(&["auditd"]);
        h.started("/usr/bin/systemctl", "systemctl stop auditd");
        assert!(h.run(HOUR).is_empty(), "a command alone");
        for _ in 0..100 {
            h.started("/usr/bin/systemctl", "systemctl stop auditd");
        }
        assert_eq!(h.d.hints.len(), MAX_HINTS);
        h.at += 200;
        h.started("/usr/bin/systemctl", "systemctl stop fail2ban");
        h.off(&["auditd"]);
        assert!(!one(h.run(HOUR)).evidence.contains_key("cmdline"));
    }

    #[test]
    fn nobody_without_roots_rights_has_a_say() {
        let key = |p: &ProcInfo| counts(p, "root").map(|(part, _)| part.key);
        let by = |user: &str, exe: &str, cmd: &str| ProcInfo {
            user: user.into(),
            ..p(5, 1, exe, cmd)
        };
        for (part, exe, cmd) in [
            ("syslog", "/usr/sbin/rsyslogd", "/usr/sbin/rsyslogd -n"),
            ("syslog", "/usr/sbin/rsyslogd (deleted)", "rsyslogd -n"),
            ("syslog", "/usr/bin/busybox", "/sbin/syslogd -n"),
            (
                "syslog",
                "/nix/store/x-syslog-ng-4/bin/.syslog-ng-wrapped",
                "syslog-ng -F",
            ),
            (
                "fail2ban",
                "/usr/bin/python3.12",
                "/usr/bin/python3 /usr/bin/fail2ban-server -xf start",
            ),
            (
                "fail2ban",
                "/usr/bin/python2.7",
                "/usr/bin/python -s /usr/bin/fail2ban-server -s /run/x.sock -b",
            ),
            (
                "crowdstrike",
                "/opt/CrowdStrike/falcon-sensor3000",
                "falcon-sensor",
            ),
            ("auditd", "/sbin/auditd", "/sbin/auditd"),
        ] {
            assert_eq!(key(&by("root", exe, cmd)), Some(part), "{}", cmd);
            for user in ["ann", "container-uid:0", "100000", ""] {
                assert_eq!(key(&by(user, exe, cmd)), None, "{} {}", user, cmd);
            }
        }
        let syslog = by("syslog", "/usr/sbin/rsyslogd", "rsyslogd -n");
        assert_eq!(key(&syslog), Some("syslog"));
        assert_eq!(key(&by("syslog", "/usr/sbin/auditd", "auditd")), None);
        // What only calls itself so, or lies where anybody can put it.
        let mut named = by("root", "/usr/bin/sleep", "auditd 1000");
        named.name = "auditd".into();
        assert_eq!(key(&named), None);
        named.exe = String::new();
        assert_eq!(key(&named), None);
        for (exe, cmd) in [
            ("/tmp/auditd", "/tmp/auditd"),
            ("/usr/bin/vi", "vi /usr/bin/fail2ban-server"),
            ("/usr/bin/python3", "python3 /x.py /usr/bin/fail2ban-server"),
            ("/usr/bin/python3", "python3 -c x fail2ban-server"),
        ] {
            assert_eq!(key(&by("root", exe, cmd)), None, "{}", cmd);
        }
        // (A setuid program, by whoever started it.)
        let status = |state: &str, ids: &str| {
            runs(&format!(
                "Name:\tx\nState:\t{}\nPid:\t5\nUid:\t{}\n",
                state, ids
            ))
        };
        assert_eq!(status("S (sleeping)", "0\t0\t0\t0"), Some(true));
        assert_eq!(status("R (running)", "104\t104\t104\t104"), Some(true));
        assert_eq!(status("T (stopped)", "0\t0\t0\t0"), Some(false));
        assert_eq!(status("t (tracing stop)", "0\t0\t0\t0"), Some(false));
        assert_eq!(status("S (sleeping)", "1000\t0\t0\t0"), None);
        assert_eq!(runs(""), None);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn how_this_host_is_now() {
        let own = ProcInfo {
            pid: std::process::id(),
            ..p(5, 1, "/usr/sbin/auditd", "auditd")
        };
        let auditd = |p: &ProcInfo, allow: &str| {
            let cfg = Config::parse(&format!("[allow]\n{}", allow)).unwrap();
            all_now(&cfg, std::slice::from_ref(p)).remove("auditd")
        };
        assert_eq!(auditd(&own, ""), Some(Is::On(own.exe.clone())));
        let allow = "process_names = [\"auditd\"]";
        assert_eq!(auditd(&own, allow), Some(Is::Allowed));
        let gone = ProcInfo {
            pid: u32::MAX,
            ..own
        };
        assert_eq!(auditd(&gone, allow), None);

        let here = std::env::current_exe().unwrap();
        assert!(!no_file(here.to_str().unwrap()) && !no_file("") && !no_file("x"));
        let mut h = Host::learned(&["auditd"]);
        h.is.insert("auditd", Is::On("/usr/sbin/tvx-none".into()));
        h.look();
        h.off(&["auditd"]);
        let f = one(h.run(HOUR));
        assert!(f.detail.contains("moved away: /usr/sbin/tvx-none."));
    }

    #[test]
    fn excluded_in_the_configuration() {
        let cfg = |t: &str| Config::parse(&format!("[allow]\n{}", t)).unwrap();
        let bouncer = "/usr/bin/crowdsec-firewall-bouncer";
        assert!(allowed(
            bouncer,
            &cfg("process_names = [\"crowdsec-firewa\"]")
        ));
        assert!(allowed(
            bouncer,
            &cfg("process_paths = [\"/usr/bin/crowd\"]")
        ));
        assert!(!allowed(bouncer, &cfg("process_names = [\"clamd\"]")));
        assert!(!allowed("", &cfg("process_names = [\"clamd\"]")));
        let mut h = Host::learned(&["clamav"]);
        h.is.insert("clamav", Is::Allowed);
        assert!(h.run(HOUR).is_empty() && h.m.defenses.is_empty());
        h.off(&["clamav"]);
        assert!(h.run(HOUR).is_empty());
    }

    #[test]
    fn the_host_goes_down() {
        let is = |user: &str, cmd: &str| {
            let exe = "/bin/bash";
            goes_down(&[ProcInfo {
                user: user.into(),
                ..p(9, 1, exe, cmd)
            }])
        };
        assert!(is("root", "/bin/bash /etc/rc.d/rc 0"));
        assert!(is("root", "/bin/sh /etc/init.d/rc 6"));
        assert!(is("root", "/sbin/openrc shutdown"));
        assert!(!is("ann", "/bin/sh /etc/init.d/rc 6"));
        for up in [
            "/bin/bash /etc/rc.d/rc 3",
            "/bin/sh /etc/rc.local",
            "rc",
            "",
        ] {
            assert!(!is("root", up), "{}", up);
        }
    }

    #[test]
    fn every_part_is_complete() {
        let mut keys = HashSet::new();
        let mut programs = HashSet::new();
        for p in PARTS {
            assert!(keys.insert(p.key), "{}", p.key);
            assert!(p.without.ends_with('.') && p.called(p.key));
            assert!(!p.title().is_empty() && !p.how(false).is_empty());
            match p.is {
                // (As `norm_name` leaves them.)
                Program(names) => names
                    .iter()
                    .for_each(|n| assert!(*n == norm_name(n) && programs.insert(n), "{}", n)),
                Below(dir) => assert!(dir.starts_with("/opt/") && dir.ends_with('/')),
                _ => {}
            }
            assert!(p.also.iter().all(|n| *n == norm_name(n)));
        }
        // A part that this version does not know, from another one.
        let mut h = Host::learned(&["auditd"]);
        h.m.defenses.insert("x".into(), Known::default());
        h.restart();
        h.look();
        assert!(h.m.defenses.len() == 1 && h.m.changed);
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("defenses.rs"), |_, t| {
            confines(t);
            runs(t);
            frozen(t, &|f: String| Some(f));
            counts(&p(1, 0, t, t), "root");
            let words: Vec<&str> = t.split_whitespace().collect();
            named(t, &words);
            switches_off(words.first().unwrap_or(&""), &words);
            goes_down(&[p(1, 0, t, t)]);
        });
    }
}
