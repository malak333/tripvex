//! Program starts from Windows' Security log (event 4688), and what a web or
//! database service starts without a shell.

use super::commands;
use super::events::Event;
use crate::config::Config;
use crate::detect::extended::{same_program, without_numbers};
use crate::detect::procs::{self, norm_name, program_name};
use crate::detect::same_key;
use crate::util::{basename, clip};
use tripvex_common::{Finding, ProcInfo, Severity};

pub const SERVICE_RULE: &str = "proc.service_program";
pub const DUMP_RULE: &str = "cred.dump";

/// A start that Windows wrote down.
#[derive(Clone, Debug)]
pub struct Start {
    /// `start`: when Windows wrote it down, a moment after the process began.
    pub p: ProcInfo,
    /// The program that started it (from Windows 10 on).
    pub parent: String,
    /// Does it run with the rights of an administrator?
    pub admin: Option<bool>,
}

pub fn start(e: &Event) -> Option<Start> {
    let pid = |name: &str| u32::from_str_radix(e.get(name).strip_prefix("0x")?, 16).ok();
    let exe = e.get("NewProcessName");
    // It can be started for another account than that of whoever asks.
    let target = !matches!(e.get("TargetUserName"), "" | "-");
    let account = |what: &str| {
        e.get(&format!(
            "{}{}",
            if target { "Target" } else { "Subject" },
            what
        ))
    };
    let sid = account("UserSid");
    let system = sid == "S-1-5-18";
    // LOCAL SERVICE, NETWORK SERVICE and the sites of IIS run at the level of
    // an administrator, without the rights of one.
    let service = matches!(sid, "S-1-5-19" | "S-1-5-20") || sid.starts_with("S-1-5-82-");
    // The last number of S-1-16-<level>: 8192 is an ordinary user.
    let level = e
        .get("MandatoryLabel")
        .rsplit('-')
        .next()
        .and_then(|l| l.parse::<u32>().ok());
    let name = clip(basename(exe), 256);
    // (Java would become a web server by its arguments, which it was not so
    // far: name it in detect.service_names.)
    let cmdline = match procs::is_java(&norm_name(&name)) {
        true => String::new(),
        false => clip(e.get("CommandLine").trim(), procs::LONGEST_COMMAND),
    };
    Some(Start {
        p: ProcInfo {
            pid: pid("NewProcessId")?,
            ppid: pid("ProcessId")?,
            name,
            exe: clip(exe, 1024),
            cmdline,
            user: match (system, account("DomainName")) {
                (true, _) => "SYSTEM".into(),
                (_, "" | "-") => clip(account("UserName"), 256),
                (_, domain) => clip(&format!("{}\\{}", domain, account("UserName")), 256),
            },
            start: e.time,
            shell: None,
        },
        parent: clip(e.get("ParentProcessName"), 1024),
        admin: match level {
            Some(l) => Some(l >= 0x3000 && !service),
            None => system.then_some(true),
        },
    })
}

/// Is this running process the one that Windows wrote down?
pub fn same(p: &ProcInfo, s: &ProcInfo) -> bool {
    let near = p.start <= s.start + 5 && s.start.saturating_sub(p.start) <= 1000;
    let exe = p.exe.is_empty() || s.exe.is_empty() || p.exe.eq_ignore_ascii_case(&s.exe);
    p.pid == s.pid && near && exe
}

/// Can `a` have started something at `time`? Windows keeps the number of a
/// parent that is gone, and gives it to somebody else.
pub fn before(a: &ProcInfo, time: u64) -> bool {
    a.start == 0 || time == 0 || a.start <= time + 5
}

// ------------------------------------------- what a service has no use for

/// What somebody new on a machine runs first, and what gets them further.
const REMARKABLE: &[&str] = &[
    "whoami",
    "hostname",
    "systeminfo",
    "nltest",
    "quser",
    "query",
    "qwinsta",
    "tasklist",
    "netstat",
    "ipconfig",
    "arp",
    "route",
    "klist",
    "cmdkey",
    "dsquery",
    "csvde",
    "ldifde",
    "certutil",
    "bitsadmin",
    "mshta",
    "regsvr32",
    "rundll32",
    "msbuild",
    "installutil",
    "schtasks",
    "at",
    "ntdsutil",
    "esentutl",
    "aspnet_regiis",
];

/// Why this command of a service is remarkable by itself.
fn remarkable(name: &str, p: &ProcInfo) -> Option<String> {
    let c = p.cmdline.to_ascii_lowercase();
    let words: Vec<&str> = c
        .split_whitespace()
        .skip(1)
        .map(|w| w.trim_matches('"'))
        .collect();
    let any = |all: &[&str]| words.iter().any(|w| all.contains(w));
    let holds = |all: &[&str]| all.iter().any(|s| c.contains(s));
    let secrets = &[
        "machinekey",
        "validationkey",
        "decryptionkey",
        "autogenkeys",
        "winlogon",
        "password",
    ];
    if REMARKABLE.contains(&name) {
        return Some(format!(
            "'{}' tells an intruder where they are, or gets them further",
            name
        ));
    }
    let further = match name {
        "net" | "net1" => any(&[
            "user",
            "group",
            "localgroup",
            "accounts",
            "view",
            "share",
            "start",
        ]),
        "sc" => any(&["create", "config", "delete", "stop"]),
        _ => false,
    };
    if further {
        return Some(format!(
            "'{}' tells an intruder where they are, or gets them further",
            name
        ));
    }
    let looks = match name {
        "reg" => any(&["save", "export"]) || holds(secrets) || holds(&["\\sam", "\\security"]),
        "find" | "findstr" => holds(secrets) || holds(&["connectionstring", "secret", "aws_"]),
        "appcmd" => holds(&["machinekey", "/text:*", "processmodel", "add module"]),
        _ => false,
    };
    if looks {
        return Some(format!(
            "'{}' was told to look for keys or passwords, or to change the web server",
            name
        ));
    }
    let e = p.exe.to_ascii_lowercase();
    let own = ["\\temporary asp.net files\\", "\\appdata\\local\\temp\\"];
    if procs::open_place(&p.exe) || own.iter().any(|d| e.contains(d)) {
        let folder = p.exe.rsplit_once('\\').map_or("", |(d, _)| d);
        return Some(format!(
            "The program lies in a folder where the service can put files ({})",
            clip(folder, 200)
        ));
    }
    None
}

/// Compilers of ASP.NET and Windows' own helpers, which it starts for a
/// service. Only administrators can write there. `root`: the system's folder.
fn of_windows(exe: &str, root: &str) -> bool {
    let (e, root) = (exe.to_ascii_lowercase(), root.to_ascii_lowercase());
    let Some(e) = e
        .strip_prefix(root.trim_end_matches('\\'))
        .filter(|_| !root.is_empty())
    else {
        return false;
    };
    match e.split('\\').skip(1).collect::<Vec<_>>()[..] {
        ["system32", "conhost.exe"] => true,
        ["system32" | "syswow64", "werfault.exe" | "wermgr.exe"] => true,
        ["microsoft.net", "framework" | "framework64", version, file] => {
            version.starts_with('v')
                && matches!(
                    file,
                    "csc.exe" | "vbc.exe" | "jsc.exe" | "cvtres.exe" | "al.exe"
                )
        }
        _ => false,
    }
}

/// A web or database service starts a program itself. `of_system`: did the
/// system start this service, and not somebody with an account here?
pub fn service_program(
    p: &ProcInfo,
    service: &ProcInfo,
    cfg: &Config,
    root: &str,
    of_system: &dyn Fn(&ProcInfo) -> bool,
) -> Option<Finding> {
    let web = procs::is_service(service, cfg)?;
    let name = norm_name(program_name(if p.exe.is_empty() {
        &p.name
    } else {
        &p.exe
    }));
    if procs::allowed(p, cfg)
        // (That is `proc.service_shell`.)
        || procs::is_shell(&name)
        || procs::is_shell(&norm_name(&p.name))
        || !p.exe.is_empty() && p.exe.eq_ignore_ascii_case(&service.exe)
        || of_windows(&p.exe, root)
    {
        return None;
    }
    let why = remarkable(&name, p);
    if why.is_none() && !web {
        return None;
    }
    let known_as = norm_name(program_name(if service.exe.is_empty() {
        &service.name
    } else {
        &service.exe
    }));
    let exe = same_program(&p.exe.to_ascii_lowercase());
    let unsure = why.is_some() && !of_system(service);
    let (severity, detail, key) = match why {
        Some(why) => (
            if unsure { Severity::Medium } else { Severity::High },
            format!("{}. An intruder who can run code inside the service does this without ever starting a shell.", why),
            // (Anybody can start a program with this name and be told as
            // medium: that must not stand for the service itself.)
            same_key(&[&known_as, &exe, &without_numbers(&p.cmdline.to_ascii_lowercase()), if unsure { "unsure" } else { "sure" }]),
        ),
        None => (
            Severity::Medium,
            "It has not been seen to do that before. Some applications call other programs for their work (to resize pictures, to write a PDF); each of them is reported once. An intruder who can run code inside the service does the same.".to_string(),
            same_key(&[&known_as, &exe]),
        ),
    };
    let unread = match p.cmdline.is_empty() {
        true => " Its arguments could not be read: it had ended by then.",
        false => "",
    };
    let doubt = match unsure {
        true => " Nothing shows that the system started this service, and not somebody with an account on this host, so this is rated medium.",
        false => "",
    };
    let command = if p.cmdline.is_empty() {
        &p.exe
    } else {
        &p.cmdline
    };
    Some(
        procs::base(
            SERVICE_RULE,
            severity,
            format!("{} started {} (pid {})", service.name, p.name, p.pid),
            p,
        )
        .key(key)
        .detail(format!(
            "The service '{}' (pid {}) started '{}' itself. {}{}{}",
            service.name,
            service.pid,
            clip(command, 300),
            detail,
            unread,
            doubt
        ))
        .ev("service", &service.name)
        .ev("service_pid", service.pid)
        .ev("service_cmdline", clip(&service.cmdline, 300)),
    )
}

// ---------------------------------------------------- copies of passwords

/// `admin`: does it run with the rights this takes?
pub fn dump(
    p: &ProcInfo,
    parent: Option<&ProcInfo>,
    lsass: Option<u32>,
    admin: &dyn Fn() -> Option<bool>,
) -> Option<Finding> {
    let (what, how) = commands::dumps(&norm_name(&p.name), &p.cmdline, lsass)?;
    // A shell has the command on its own line as well: one report.
    let told = |a: &ProcInfo| {
        let name = norm_name(&a.name);
        procs::is_shell(&name) && commands::dumps(&name, &a.cmdline, lsass).is_some()
    };
    if parent.is_some_and(told) {
        return None;
    }
    let (severity, rights) = match admin() {
        Some(true) => (Severity::High, ""),
        Some(false) => (Severity::Medium, " It ran without the rights of an administrator, so it has most likely failed: this is rated medium."),
        None => (Severity::Medium, " Whether it had the rights to do so could not be checked any more, so this is rated medium. If it had, treat it as urgent."),
    };
    let by = parent.map_or("", |a| a.exe.as_str());
    let command = without_numbers(&p.cmdline.to_ascii_lowercase());
    Some(
        procs::base(DUMP_RULE, severity, format!("Passwords being copied: {} (pid {})", what.what(), p.pid), p)
            .key(same_key(&[&same_program(by), &command, severity.as_str()]))
            .detail(format!(
                "'{}' was started with a command that {}. {} Backup and support tools can do the same, and are then reported once.{}",
                p.name, how, what.meaning(), rights
            ))
            .ev("what", what.what())
            .ev("how", how)
            .ev("started_by", parent.map_or("", |a| a.name.as_str())),
    )
}

/// curl or PowerShell was told to save a script.
pub fn saved(p: &ProcInfo) -> Option<Finding> {
    let name = norm_name(&p.name);
    let (file, host) = commands::fetched(&name, &p.cmdline)?;
    let folder = file.rsplit_once(['\\', '/']).map_or("", |(d, _)| d);
    let key = same_key(&[
        "saved",
        &name,
        &without_numbers(&folder.to_ascii_lowercase()),
        &host,
    ]);
    Some(
        procs::base("proc.lolbin", Severity::Medium, format!("{} saved a script from the network (pid {})", p.name, p.pid), p)
            .key(key)
            .detail(format!("It was told to save '{}'. Attackers fetch their tools this way. So do installers and management tools: the same program, folder and address are reported once.", clip(&file, 300)))
            .ev("saved_as", clip(&file, 500))
            .ev("from", clip(&host, 255)),
    )
}
