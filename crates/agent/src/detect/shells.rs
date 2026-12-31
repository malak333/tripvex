//! Shells a service is known to start (`[[allow.service_shells]]`), and PHP's
//! `mail()`. A shell under a web server is what an intrusion looks like, so
//! everything here errs towards "not allowed": what cannot be read in full,
//! or could mean something else to the shell, stays critical.
//!
//! Judged on what the shell was given after `-c`, argument by argument from
//! the kernel, never on the joined command line.

use super::procs::{is_shell, matches_any, norm_name, program_name};
use crate::config::{Config, ServiceShell, ShellMatch};
use tripvex_common::{ProcInfo, ShellStart};

/// Rule id of an allowed shell. Not `proc.service_shell` at a lower severity:
/// a `[rules]` override meant for that one must not make these contain.
pub const ALLOWED_RULE: &str = "proc.service_shell_allowed";

/// Longest command that can be allowed, and the longest read.
pub const MAX_COMMAND: usize = 4096;

/// What PHP runs for `mail()` unless told otherwise.
pub const SENDMAIL: &str = "/usr/sbin/sendmail";

/// Programs that run whatever they are told to: naming only the program
/// would allow everything.
const INTERPRETERS: &[&str] = &[
    "python", "perl", "php", "ruby", "node", "nodejs", "lua", "tclsh", "awk", "gawk", "mawk",
    "java", "busybox",
];
/// Programs that start the program named after them.
const LAUNCHERS: &[&str] = &[
    "env",
    "sudo",
    "doas",
    "su",
    "runuser",
    "nohup",
    "nice",
    "ionice",
    "timeout",
    "xargs",
    "setsid",
    "stdbuf",
    "time",
    "exec",
    "eval",
    "command",
    "builtin",
    "source",
    ".",
    "ssh",
    "flock",
    "chroot",
    "watch",
    "script",
    "taskset",
    "chrt",
    "prlimit",
    "setpriv",
    "unshare",
    "nsenter",
    "systemd-run",
    "start-stop-daemon",
    "strace",
    "pkexec",
    "sg",
    "gosu",
    "su-exec",
    "parallel",
];

/// Is this entry safe to use? Checked when the configuration is read.
pub fn validate(e: &ServiceShell) -> Result<(), String> {
    let svc = e.service.trim();
    if svc.is_empty() || svc != e.service || svc.contains(['/', '\\']) {
        return Err("`service` must be the service's process name, such as \"php-fpm\"".into());
    }
    if svc.chars().count() > 15 {
        return Err(format!(
            "`service` is longer than 15 characters; Linux cuts process names there, so write \"{}\"",
            svc.chars().take(15).collect::<String>()
        ));
    }
    let cmd = e.command.as_str();
    if cmd.trim().is_empty() {
        return Err("`command` is empty".into());
    }
    if cmd.len() > MAX_COMMAND {
        return Err(format!("`command` is longer than {} bytes", MAX_COMMAND));
    }
    if cmd.contains('\0') || cmd.starts_with(['-', '+']) {
        return Err("`command` must start with the program to run".into());
    }
    let prefix = e.how == ShellMatch::Prefix;
    if prefix && (cmd.starts_with(char::is_whitespace) || !cmd.chars().all(literal)) {
        return Err("with match = \"prefix\", `command` may hold only a program and plain arguments: no quotes or shell characters (use an exact entry, or put the command in a script)".into());
    }
    let words: Vec<&str> = cmd.split_whitespace().collect();
    let bare = |w: &str| {
        let w = w.trim_matches(['\'', '"', ';', '&', '|']);
        norm_name(crate::util::basename(w))
    };
    let program = bare(words[0]);
    if prefix && words[0].contains('=') {
        return Err("with match = \"prefix\", `command` must start with the program, not with a variable for it".into());
    }
    let fixed = words.get(1).is_some_and(|w| !w.starts_with(['-', '+']));
    let runs_anything = is_shell(&program) || INTERPRETERS.iter().any(|i| versioned(&program, i));
    if prefix && LAUNCHERS.contains(&program.as_str()) {
        return Err(format!(
            "\"{}\" runs any program given to it, so a prefix would allow everything; use an exact entry",
            program
        ));
    }
    if prefix && runs_anything && !fixed {
        return Err(format!(
            "\"{}\" runs any code given to it, so this prefix would allow everything; name the script it runs, or use an exact entry",
            program
        ));
    }
    // `bash`, `bash -i`, `env sh`: a shell and nothing for it to run.
    let only_shell = words.iter().all(|w| {
        let w = bare(w);
        w.is_empty() || w.starts_with(['-', '+']) || is_shell(&w) || LAUNCHERS.contains(&w.as_str())
    });
    if only_shell || (words.len() == 1 && runs_anything) {
        return Err("this only starts a shell or an interpreter: it would allow an intruder's as well. Name the command the application runs".into());
    }
    Ok(())
}

/// "python3.11" is python; "phpunit" is not php.
pub(super) fn versioned(name: &str, program: &str) -> bool {
    name.strip_prefix(program).is_some_and(|v| {
        v.chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == '-')
    })
}

/// Characters no shell gives a meaning to, plus the space. A list of what is
/// harmless: a character nobody thought of is not on it.
fn literal(c: char) -> bool {
    c == ' ' || plain(c)
}

fn plain(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || "_-./:=@%+,".contains(c)
        || (!c.is_ascii() && !c.is_control() && !c.is_whitespace())
}

/// Are these only arguments? Nothing in them may start, join or redirect
/// another command, or expand to something else. Inside single quotes a
/// shell takes everything as it is, which is how PHP's `escapeshellarg`
/// passes on a file name such as 'photo (1).jpg'; a quote in the name
/// becomes '\''. Control characters are refused even there.
fn only_arguments(s: &str) -> bool {
    if s.chars().any(char::is_control) {
        return false;
    }
    let mut it = s.chars();
    while let Some(c) = it.next() {
        match c {
            '\'' => {
                if !it.any(|c| c == '\'') {
                    return false;
                }
            }
            '"' => loop {
                match it.next() {
                    Some('"') => break,
                    Some(c) if literal(c) || "'()&;|<>*?[]{}#~".contains(c) => {}
                    _ => return false,
                }
            },
            '\\' if it.next() == Some('\'') => {}
            c if literal(c) => {}
            _ => return false,
        }
    }
    true
}

fn matches(e: &ServiceShell, command: &str) -> bool {
    match e.how {
        ShellMatch::Exact => command == e.command,
        ShellMatch::Prefix => command
            .strip_prefix(e.command.as_str())
            .is_some_and(|rest| {
                // "/usr/bin/convert" is not "/usr/bin/convert-evil".
                (rest.is_empty() || rest.starts_with(' ') || e.command.ends_with(' '))
                    && only_arguments(rest)
            }),
    }
}

/// PHP's `mail()` with its default `sendmail_path`. Its fifth argument is
/// added to the command and often holds what a visitor typed, and sendmail
/// has options that write files, so only a plain sender address is taken.
fn php_mail(command: &str) -> bool {
    let Some(rest) = command
        .strip_prefix(SENDMAIL)
        .and_then(|r| r.strip_prefix(" -t"))
    else {
        return false;
    };
    let rest = rest.strip_prefix(" -i").unwrap_or(rest);
    if rest.is_empty() {
        return true;
    }
    let Some(addr) = rest.strip_prefix(" -f") else {
        return false;
    };
    addr.len() <= 254
        && addr.starts_with(|c: char| c.is_ascii_alphanumeric())
        && addr.matches('@').count() <= 1
        && addr
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+=@-".contains(c))
}

/// Services PHP runs in: its own, and web servers with it built in.
fn runs_php(service: &str) -> bool {
    matches_any(service, &["php-fpm", "php-cgi", "apache2", "httpd"]) || service == "lsphp"
}

/// The command without what PHP's thread-safe builds (the official Docker
/// images with Apache) put before each: `cd '<the script's directory>' ; `.
/// Changing directory runs nothing, and the page could have done it itself.
fn without_php_cd(command: &str) -> &str {
    let after = |s: &str| -> Option<usize> {
        let mut rest = s.strip_prefix("cd ")?;
        if let Some(r) = rest.strip_prefix('/') {
            rest = r;
        } else {
            // One word: '...', with '\'' for a quote in it.
            rest = rest.strip_prefix('\'')?;
            loop {
                let (dir, r) = rest.split_once('\'')?;
                if dir.chars().any(char::is_control) {
                    return None;
                }
                match r.strip_prefix("\\''") {
                    Some(more) => rest = more,
                    None => {
                        rest = r;
                        break;
                    }
                }
            }
        }
        rest = rest.strip_prefix(" ; ")?;
        Some(s.len() - rest.len())
    };
    &command[after(command).unwrap_or(0)..]
}

/// Why this command of this service is allowed, if it is. `direct`: the
/// service itself started the shell.
pub fn allowed(command: &str, service: &str, direct: bool, cfg: &Config) -> Option<String> {
    let bare = if runs_php(service) {
        without_php_cd(command)
    } else {
        command
    };
    if direct && runs_php(service) && php_mail(bare) {
        return Some("PHP's mail() with its default command".into());
    }
    cfg.allow
        .service_shells
        .iter()
        .find(|e| {
            let svc = norm_name(&e.service);
            matches_any(service, &[svc.as_str()]) && (matches(e, command) || matches(e, bare))
        })
        .map(|e| {
            let how = match e.how {
                ShellMatch::Exact => "",
                ShellMatch::Prefix => " (prefix)",
            };
            format!("allow.service_shells{}: {}", how, e.command)
        })
}

/// Is this service expected to run commands at all?
pub fn expected(service: &str, cfg: &Config) -> bool {
    cfg.allow
        .service_shells
        .iter()
        .any(|e| matches_any(service, &[norm_name(&e.service).as_str()]))
}

/// The command in a joined command line, if it is `<shell> -c <command>` and
/// all of it is there. A command seen like this was not read argument by
/// argument, but nothing else can look the same: what follows `-c` is what
/// the shell runs, and further arguments only make it longer.
pub(super) fn given(cmdline: &str) -> Option<&str> {
    let (shell, rest) = cmdline.split_once(' ')?;
    let shell = norm_name(crate::util::basename(shell));
    let c = rest.strip_prefix("-c ")?;
    let c = c.strip_prefix("-- ").unwrap_or(c);
    // Command lines are cut at 4,096 characters.
    (is_shell(&shell) && cmdline.len() < MAX_COMMAND && !c.trim().is_empty()).then_some(c)
}

/// Its command was not read, and it may well have been one this service is
/// known to run. Narrow on purpose: this keeps the host connected. What is
/// known of the shell must fit such a command; where nothing at all is known,
/// the service must have commands listed.
pub fn unread_but_likely_known(p: &ProcInfo, service: &str, direct: bool, cfg: &Config) -> bool {
    let known = |c: &str| allowed(c, service, direct, cfg).is_some();
    match p.shell.as_deref() {
        // Read, and it is what it is.
        Some(s) if s.ended_after.is_empty() => {
            !is_shell(&norm_name(&s.name))
                && s.env.is_empty()
                && given(&p.cmdline).is_none()
                && turned_into(s).is_some_and(|c| known(&c))
        }
        _ if !p.cmdline.is_empty() => given(&p.cmdline).is_some_and(known),
        // Nothing to go by on this host, ever. PHP's mail() is by far the
        // most likely then.
        Some(s) if s.ended_after == NOT_TOLD => {
            expected(service, cfg) || (direct && runs_php(service))
        }
        Some(s) => s.ended_after.lines().all(|program| {
            ((program == SENDMAIL || program == NO_MAILER) && direct && runs_php(service))
                || cfg.allow.service_shells.iter().any(|e| {
                    matches_any(service, &[norm_name(&e.service).as_str()])
                        && words(&e.command)
                            .any(|w| w == program || (w == SENDMAIL && program == NO_MAILER))
                })
        }),
        None => expected(service, cfg),
    }
}

/// The words of a command that can name a program.
pub(super) fn words(command: &str) -> impl Iterator<Item = &str> {
    command
        .split(|c: char| c.is_whitespace() || "'\"`;&|()<>=".contains(c))
        .filter(|w| !w.is_empty())
}

/// What `ended_after` says of a shell that started no program.
pub const NO_PROGRAM: &str = "no program";

/// The same on a host that has no mail program.
pub const NO_MAILER: &str = "no program, like mail() where no mail program is installed";

/// What it says where the kernel does not report which programs are run
/// (before Linux 5.0).
pub const NOT_TOLD: &str = "not reported by this kernel";

/// A program opened to be run, as fanotify reported it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Debug, Default)]
pub struct Opened {
    pub pid: u32,
    /// When it was started, which tells it from another with the same id: 0
    /// if gone when the report was read.
    pub start: u64,
    /// Its parent, and those above it, the nearest first: 0 and none if gone
    /// when the report was read.
    pub ppid: u32,
    pub above: Vec<u32>,
    pub path: String,
    /// It begins with "#!": the process opens its interpreter next.
    pub script: bool,
    /// The process's command line before: a child a shell has only just
    /// forked still has that of the shell.
    pub from: String,
    /// The command line of its parent, which mostly waits for it: it is
    /// still there when a late look finds the program's own in `from`.
    pub parent: String,
    /// What a shell just before it changed in the environment, as in
    /// `ShellStart`: the program inherits that, and is there for longer.
    pub env: Vec<String>,
}

/// What the reports say about one shell. `opened` is oldest first.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Default, PartialEq)]
pub struct Trace {
    /// The programs it ran, itself or in a child, up to the one it turned
    /// into.
    pub programs: Vec<String>,
    /// Variables those had that can make them run other code.
    pub env: Vec<String>,
    /// Programs whose process was gone before its parent was known. On a
    /// busy host they are mostly someone else's.
    pub lost: Vec<String>,
    /// Its command line, as one of its children still had it.
    pub cmdline: Option<String>,
    /// What those programs started themselves, each with the command line
    /// of the one that did.
    pub later: Vec<(String, String)>,
}

/// `None` if the shell itself was not reported.
///
/// A process whose parent ended (it belongs to init now) counts if a shell
/// started it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn trace<'a>(opened: impl Iterator<Item = &'a Opened>, pid: u32, start: u64) -> Option<Trace> {
    let shell = |path: &str| is_shell(&norm_name(crate::util::basename(path)));
    let mut opened = opened.skip_while(|o| o.pid != pid || (o.start != start && o.start != 0));
    let first = opened
        .next()
        .filter(|o| shell(&o.path) || o.path.ends_with("/busybox"))?;
    let mut t = Trace::default();
    let mut interpreter_of = None;
    // Processes that have become a program, the shell perhaps among them.
    let mut became: Vec<u32> = Vec::new();
    for o in opened {
        let lost = o.ppid == 0 && o.pid != pid;
        let left_behind = o.ppid == 1 && first.ppid != 1 && given(&o.from).is_some();
        let child = o.ppid == pid || o.above.contains(&pid);
        if o.pid != pid && !child && !lost && !left_behind {
            continue;
        }
        // A shell of its own may already show its own command line.
        if t.cmdline.is_none() && (child || left_behind) && !shell(&o.path) {
            t.cmdline = given(&o.from).map(|_| o.from.clone());
        }
        let interpreter = interpreter_of.take() == Some(o.pid);
        if o.script {
            interpreter_of = Some(o.pid);
        }
        if lost {
            if !interpreter {
                t.lost.push(o.path.clone());
            }
        } else if !interpreter {
            let by = |p: &u32| *p != o.pid && (*p == o.ppid || o.above.contains(p));
            if child && became.iter().any(by) {
                let by = [&o.parent, &o.from].into_iter().find(|c| !c.is_empty());
                t.later
                    .push((o.path.clone(), by.cloned().unwrap_or_default()));
            } else {
                t.programs.push(o.path.clone());
                t.env.extend(o.env.iter().cloned());
            }
            became.push(o.pid);
        }
    }
    Some(t)
}

/// The interpreter a script names after "#!", from the start of its file.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn interpreter(head: &[u8]) -> Option<String> {
    let line = head.strip_prefix(b"#!")?.split(|b| *b == b'\n').next()?;
    let line = String::from_utf8_lossy(line).into_owned();
    Some(line.split_whitespace().next().unwrap_or_default().into())
}

/// Is it a shell whose command is not known, though it may still be found out?
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn unclear(p: &ProcInfo) -> bool {
    given(&p.cmdline).is_none()
        && p.shell
            .as_deref()
            .is_none_or(|s| turned_into(s).is_some() && !is_shell(&norm_name(&s.name)))
}

/// What programs are called in the configuration, by the file each leads to:
/// that is the path the kernel reports.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct Names {
    mailer: Option<String>,
    programs: Vec<(String, String)>,
    entries: Vec<ServiceShell>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl Names {
    pub fn new(
        mailer: Option<String>,
        cfg: &Config,
        leads_to: impl Fn(&str) -> Option<String>,
    ) -> Names {
        let programs = cfg
            .allow
            .service_shells
            .iter()
            .flat_map(|e| words(&e.command))
            .filter_map(|w| Some((leads_to(w)?, w.to_string())))
            .collect();
        Names {
            mailer,
            programs,
            entries: cfg.allow.service_shells.clone(),
        }
    }

    fn knows(&self, name: &str) -> bool {
        name == SENDMAIL || self.programs.iter().any(|(_, n)| n == name)
    }

    /// Is this the command line of a program started with a known command? A
    /// script has its interpreter in front.
    fn started(&self, cmdline: &str) -> bool {
        let known = |c: &str| php_mail(c) || self.entries.iter().any(|e| matches(e, c));
        known(cmdline) || cmdline.split_once(' ').is_some_and(|(_, c)| known(c))
    }

    fn of(&self, path: &str) -> String {
        if path == SENDMAIL || self.mailer.as_deref() == Some(path) {
            return SENDMAIL.to_string();
        }
        let known = self.programs.iter().find(|(file, _)| file == path);
        known.map_or(path, |(_, name)| name).to_string()
    }
}

/// Add to a shell with no known command what was seen of it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn explain(p: &mut ProcInfo, t: &Trace, names: &Names) {
    if let Some(c) = &t.cmdline {
        p.cmdline.clone_from(c);
        return;
    }
    let mut programs: Vec<String> = t.programs.iter().map(|o| names.of(o)).collect();
    if let Some(s) = p.shell.as_deref() {
        // It turned into a program while it was read. If that is the only
        // one, and what came later was started by that program, the
        // program's own command line is what the shell was given.
        let Some(command) = turned_into(s) else {
            return;
        };
        let word = command.split(' ').next().unwrap_or_default();
        let its_own = |(_, from): &(String, String)| *from == s.argv.join(" ");
        if programs == [word] && t.later.iter().all(its_own) {
            p.cmdline = format!("sh -c {}", command);
        }
        return;
    }
    // A program started with a known command may start others: sendmail does.
    // With any other arguments it may have been told to.
    let told = t.later.iter().filter(|(_, from)| !names.started(from));
    programs.extend(told.map(|(o, _)| names.of(o)));
    // Unless a listed command sets it, the service did.
    let listed = |k: &str| {
        let set = format!("{}=", k);
        names.entries.iter().any(|e| e.command.contains(&set))
    };
    let changed = t.env.iter().filter(|k| !listed(k));
    programs.extend(changed.map(|k| format!("something with {} changed", k)));
    if programs.is_empty() {
        // A guess, and good enough to alert without containing: nobody can
        // count on it, as nearly always more is known.
        let lost = || t.lost.iter().map(|o| names.of(o));
        let known = lost().find(|o| names.knows(o));
        programs.extend(known.or_else(|| lost().next()));
    }
    p.shell = Some(Box::new(ShellStart {
        ended_after: match programs.is_empty() {
            // Nothing to run: without a mail program, mail() does that.
            true if names.mailer.is_none() => NO_MAILER.into(),
            true => NO_PROGRAM.into(),
            false => programs.join("\n"),
        },
        ..Default::default()
    }));
}

/// Directories only the system's administrator writes to.
fn system_path(path: &str) -> bool {
    [
        "/bin/",
        "/sbin/",
        "/lib/",
        "/lib64/",
        "/usr/",
        "/opt/",
        "/snap/",
        "/nix/store/",
    ]
    .iter()
    .any(|d| path.starts_with(d) || path == &d[..d.len() - 1])
        && !path.split('/').any(|c| c == "..")
}

/// The command line of a program a shell turned into, if it tells what the
/// shell was given: nothing in it needed quoting, and it names the program. A
/// script has its interpreter in front, and that can have an argument: named
/// twice, it is not certain which is the script.
pub(super) fn turned_into(s: &ShellStart) -> Option<String> {
    let named = |a: &String| {
        crate::util::basename(a)
            .chars()
            .take(15)
            .eq(s.name.chars().take(15))
    };
    let mut at = (0..s.argv.len().min(3)).filter(|i| named(&s.argv[*i]));
    let (from, None) = (at.next()?, at.next()) else {
        return None;
    };
    s.argv
        .iter()
        .all(|a| !a.is_empty() && a.chars().all(plain))
        .then(|| s.argv[from..].join(" "))
}

/// The command a shell was given, or why it is not known for certain.
pub fn command_of(p: &ProcInfo) -> Result<String, String> {
    let Some(s) = p.shell.as_deref().filter(|s| s.ended_after.is_empty()) else {
        return Err("it had already ended when its command was read".into());
    };
    if s.argv.is_empty() {
        return Err(format!(
            "its command is longer than {} bytes, not valid text, or was changed by the program",
            MAX_COMMAND
        ));
    }
    if !s.env.is_empty() {
        return Err(format!(
            "it was started with {} that the service does not have, which can make any command run other code",
            s.env.join(", ")
        ));
    }
    if is_shell(&norm_name(&s.name)) {
        if !system_path(&s.exe) {
            return Err("the program is not in a system directory".into());
        }
        let program = norm_name(program_name(&s.exe));
        // glibc's system() and popen() put "--" before the command.
        let args: Vec<&str> = s.argv[1..].iter().map(String::as_str).collect();
        return match args[..] {
            ["-c", c] | ["-c", "--", c]
                if !c.trim().is_empty() && (is_shell(&program) || program == "busybox") =>
            {
                Ok(c.to_string())
            }
            _ => Err("it was not started with `-c` and one command; interactive shells and scripts run by a shell are never allowed".into()),
        };
    }
    // `sh -c "program args"` turns into the program within a millisecond,
    // here between reading the shell's command line and the rest.
    match given(&p.cmdline) {
        Some(c) => Ok(c.to_string()),
        None => Err("it had already turned into another program when its command was read".into()),
    }
}

/// The `[[allow.service_shells]]` entry for this command, ready to paste.
pub fn entry_for(service: &str, command: &str) -> Option<String> {
    let command = if runs_php(service) {
        without_php_cd(command)
    } else {
        command
    };
    let e = ServiceShell {
        service: service.chars().take(15).collect(),
        command: command.to_string(),
        how: ShellMatch::Exact,
    };
    validate(&e).ok()?;
    Some(format!(
        "[[allow.service_shells]]\nservice = {}\ncommand = {}",
        toml::Value::String(e.service),
        toml_line(command)
    ))
}

/// A TOML string on one line, whatever is in it.
fn toml_line(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            // Controls, and characters that change how the text is shown.
            c if c.is_control()
                || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}') =>
            {
                out.push_str(&format!("\\u{:04X}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ------------------------------------------------------------ reading them

/// Variables holding paths to code: libraries, start-up files, modules.
const CODE_PATHS: &[&str] = &[
    "BUNDLE_GEMFILE",
    "CLASSPATH",
    "GEM_HOME",
    "GEM_PATH",
    "GIO_EXTRA_MODULES",
    "GIO_MODULE_DIR",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_EXEC_PATH",
    "GS_LIB",
    "GTK_PATH",
    "LUA_CPATH",
    "LUA_PATH",
    "MAGICK_CODER_MODULE_PATH",
    "MAGICK_CONFIGURE_PATH",
    "MAGICK_FILTER_MODULE_PATH",
    "MAGICK_HOME",
    "OPENSSL_CONF",
    "OPENSSL_ENGINES",
    "OPENSSL_MODULES",
    "PHPRC",
    "PHP_INI_SCAN_DIR",
    "PYTHONUSERBASE",
    "QT_PLUGIN_PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "GCONV_PATH",
    "BASH_ENV",
    "ENV",
    "PYTHONPATH",
    "PYTHONHOME",
    "PERL5LIB",
    "PERLLIB",
    "RUBYLIB",
    "NODE_PATH",
];
/// Variables holding options or commands.
const CODE_OPTIONS: &[&str] = &[
    "SHELLOPTS",
    "BASHOPTS",
    "PERL5OPT",
    "PERL5DB",
    "RUBYOPT",
    "NODE_OPTIONS",
    "JAVA_TOOL_OPTIONS",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_ASKPASS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_PROXY_COMMAND",
    "GS_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "LUA_INIT",
    "_JAVA_OPTIONS",
];

fn environment(raw: &[u8]) -> Vec<(String, String)> {
    raw.split(|b| *b == 0)
        .filter_map(|v| {
            let v = String::from_utf8_lossy(v);
            let (k, v) = v.split_once('=')?;
            Some((k.to_string(), v.to_string()))
        })
        .collect()
}

/// Files and directories asked about for one shell.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MAX_LOOKUPS: usize = 1000;
/// How often the file system is asked for that: once for each directory on the
/// way to one of them.
#[cfg(target_os = "linux")]
const MAX_LOOKS: usize = 4000;

/// Variables that can turn a harmless command into any other: web shells set
/// LD_PRELOAD and call `mail()`. One the service itself has is its
/// administrator's doing (a preloaded allocator), and so is one that names
/// only system files. `writable`: could the service have put this file there?
/// A site under /usr/share or /opt has its uploads there as well.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn changed_environment(
    shell: &[u8],
    parent: &[u8],
    writable: impl Fn(&str) -> bool,
) -> Vec<String> {
    // Any user can start a shell with a hundred thousand variables, or as
    // many directories in one: more than anyone needs is not looked at.
    let parent: std::collections::HashSet<_> = environment(parent).into_iter().collect();
    let left = std::cell::Cell::new(MAX_LOOKUPS);
    let writable = |path: &str| {
        left.set(left.get().saturating_sub(1));
        left.get() == 0 || writable(path)
    };
    let mut out: Vec<String> = Vec::new();
    for (k, v) in environment(shell) {
        if v.is_empty() || out.len() >= 8 || parent.contains(&(k.clone(), v.clone())) {
            continue;
        }
        // An unpatched bash runs what follows a function in any variable.
        let bad = if v.starts_with("() {") {
            true
        } else if k == "PATH" {
            v.split(':').any(|d| {
                !d.starts_with('/')
                    || d.split('/').any(|c| c == "..")
                    || ["/tmp", "/var", "/dev", "/home", "/run", "/proc"]
                        .iter()
                        .any(|w| d == *w || d.starts_with(&format!("{}/", w)))
                    // (Last: any user can make that take long.)
                    || writable(d)
            })
        } else if CODE_PATHS.contains(&k.as_str()) {
            // A bare library name is looked for in the system's directories.
            let bare = |p: &str| k == "LD_PRELOAD" && !p.is_empty() && !p.contains('/');
            let system = |p: &str| system_path(p) || p.starts_with("/etc/") && !p.contains("..");
            let file = |p: &str| p == "/dev/null" || system(p) && !writable(p);
            // Read by interactive shells only, and an application's "ENV" is
            // mostly a word such as "production".
            let word = k == "ENV" && !v.contains(['/', '$', '`']);
            !word && v.split([':', ' ']).any(|p| !file(p) && !bare(p))
        } else {
            CODE_OPTIONS.contains(&k.as_str())
                || k.starts_with("LD_")
                || k.starts_with("BASH_FUNC_")
        };
        let k = crate::util::clip(&k, 64);
        if bad && !out.contains(&k) {
            out.push(k);
        }
    }
    out
}

/// The arguments in `/proc/<pid>/cmdline`, if all of them are there.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn arguments(raw: &[u8]) -> Option<Vec<String>> {
    let raw = raw.strip_suffix(&[0])?;
    if raw.len() > MAX_COMMAND {
        return None;
    }
    raw.split(|b| *b == 0)
        .map(|a| String::from_utf8(a.to_vec()).ok())
        .collect()
}

/// What tells one program run by a process from the next: start time, and
/// where the program and its stack are in memory. `None` while exec is still
/// setting the process up (then arguments or environment may be missing).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn image(stat: &str) -> Option<(u64, u64, u64)> {
    let f: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let n = |i: usize| f.get(i)?.parse::<u64>().ok();
    let (start, code, stack) = (n(19)?, n(23)?, n(25)?);
    (code > 1).then_some((start, code, stack))
}

/// Where the files of a process are looked up.
#[cfg(target_os = "linux")]
enum Files {
    /// Below its "/".
    Below(std::fs::File),
    /// In a user namespace of its own any user can have a file system that
    /// never answers: nothing is looked up. The user who is root in there.
    Foreign(Option<u32>),
}

#[cfg(target_os = "linux")]
impl Files {
    fn of(dir: &str) -> Files {
        let ns = |p: &str| std::fs::read_link(format!("{}/ns/user", p)).ok();
        let root = super::fim::hold(libc::AT_FDCWD, format!("{}/root/", dir).as_ref(), 0);
        // (Asked for afterwards: no process gets back into this one.)
        match root {
            Ok(root) if ns(dir) == ns("/proc/self") => Files::Below(root),
            _ => {
                let map = crate::util::read_lossy(format!("{}/uid_map", dir)).unwrap_or_default();
                Files::Foreign(map.lines().find_map(|l| {
                    let mut n = l.split_whitespace();
                    n.next().filter(|inside| *inside == "0")?;
                    n.next()?.parse().ok()
                }))
            }
        }
    }

    /// A file there; `link`: a link itself, not what it leads to.
    fn look(root: &std::fs::File, path: &str, link: bool) -> Option<std::fs::Metadata> {
        use std::os::fd::AsRawFd;
        let below = path.trim_start_matches('/');
        let below = if below.is_empty() { "." } else { below };
        let more = if link { libc::O_NOFOLLOW } else { 0 };
        if let Some(at) = super::fim::hold_outside(root.as_raw_fd(), below.as_ref(), more) {
            return at.ok()?.metadata().ok();
        }
        let p = format!("/proc/self/fd/{}/{}", root.as_raw_fd(), below);
        if link {
            std::fs::symlink_metadata(p).ok()
        } else {
            std::fs::metadata(p).ok()
        }
    }
}

/// May this user change the file, or put another in its place? True if any
/// part of the path is theirs to write, or after more than `left` looks.
#[cfg(target_os = "linux")]
fn writable_by(
    files: &Files,
    (uid, groups): &(u32, Vec<u32>),
    path: &str,
    left: &std::cell::Cell<usize>,
) -> bool {
    use std::os::unix::fs::MetadataExt;
    let root = match files {
        Files::Below(root) => root,
        Files::Foreign(root) => {
            return *uid != 0 && (root == &Some(*uid) || !of_the_system(path));
        }
    };
    *uid != 0
        && path.starts_with('/')
        && std::path::Path::new(path).ancestors().any(|a| {
            left.set(left.get().saturating_sub(1));
            left.get() == 0
                || Files::look(root, &a.to_string_lossy(), true).is_some_and(|m| {
                    let mode = |bit| !m.file_type().is_symlink() && m.mode() & bit != 0;
                    m.uid() == *uid || mode(0o002) || (mode(0o020) && groups.contains(&m.gid()))
                })
        })
}

/// Where every system has its programs, libraries and settings.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn of_the_system(path: &str) -> bool {
    let p = path.strip_prefix("/usr").unwrap_or(path);
    let p = p.strip_prefix("/local").unwrap_or(p);
    let first = p.trim_start_matches('/').split('/').next().unwrap_or("");
    ["bin", "sbin", "lib", "lib32", "lib64", "libexec", "etc"].contains(&first)
        && !path.split('/').any(|c| c == "..")
}

/// The user and groups a process has, from /proc/<pid>/status.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn owner(status: &str) -> Option<(u32, Vec<u32>)> {
    let ids = |key: &str| -> Option<Vec<u32>> {
        let l = status.lines().find_map(|l| l.strip_prefix(key))?;
        Some(
            l.split_whitespace()
                .filter_map(|n| n.parse().ok())
                .collect(),
        )
    };
    let uid = *ids("Uid:")?.get(1)?;
    let mut groups = ids("Gid:")?;
    groups.extend(ids("Groups:").unwrap_or_default());
    Some((uid, groups))
}

/// The program code from outside the system's directories that is loaded in
/// a process, by its /proc/<pid>/maps. A library loaded through a variable
/// can wipe the variable, but not itself.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn foreign_code(maps: &str, writable: impl Fn(&str) -> bool) -> Option<&str> {
    maps.lines()
        .filter(|l| l.split(' ').nth(1).is_some_and(|perm| perm.contains('x')))
        .filter_map(|l| l.find('/').map(|i| &l[i..]))
        .enumerate()
        .find(|(i, p)| {
            *i >= MAX_LOOKUPS || !system_path(p) || writable(p.trim_end_matches(" (deleted)"))
        })
        .map(|(_, p)| p)
}

/// Is `argv0` the program this process runs? A program is told its own name
/// by whoever starts it, and that can be any.
#[cfg(target_os = "linux")]
fn runs_named(files: &Files, dir: &str, argv0: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let exe = format!("{}/exe", dir);
    let link = |p: String| Some(std::fs::read_link(p).ok()?.to_string_lossy().into_owned());
    let root = match files {
        Files::Below(root) => root,
        Files::Foreign(_) => {
            return link(exe).is_some_and(|exe| {
                use crate::util::basename;
                exe == argv0 || of_the_system(&exe) && basename(&exe) == basename(argv0)
            })
        }
    };
    let Some(exe) = super::extended::places::at_once(exe.as_ref()).map(|f| f.id) else {
        return false;
    };
    let same = |p: String| Files::look(root, &p, false).is_some_and(|m| (m.dev(), m.ino()) == exe);
    if argv0.starts_with('/') {
        same(argv0.into())
    } else if argv0.contains('/') {
        // (By its name: any process can have been given a directory from
        // somewhere else.)
        link(format!("{}/cwd", dir)).is_some_and(|d| same(format!("{}/{}", d, argv0)))
    } else {
        SYSTEM_BIN.iter().any(|d| same(format!("{}/{}", d, argv0)))
    }
}

/// Where a program named without a path is.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) const SYSTEM_BIN: &[&str] = &[
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];

/// What is changed in the environment of `pid` from that of `service`, if
/// both can be read.
#[cfg(target_os = "linux")]
pub fn environment_changed(pid: u32, service: u32) -> Vec<String> {
    use crate::util::{read_capped, read_lossy};
    let read = |p: u32| read_capped(format!("/proc/{}/environ", p), 4 << 20);
    let who = || owner(&read_lossy(format!("/proc/{}/status", pid))?);
    let (Some(env), Some(theirs), Some(who)) = (read(pid), read(service), who()) else {
        return Vec::new();
    };
    let files = Files::of(&format!("/proc/{}", pid));
    let left = std::cell::Cell::new(MAX_LOOKS);
    changed_environment(&env, &theirs, |path| writable_by(&files, &who, path, &left))
}

/// Read how process `pid`, a child of `ppid`, was started. `None` if it has
/// ended, or has not got that far yet. No arguments: they are there, but too
/// long or not valid text.
#[cfg(target_os = "linux")]
pub fn read_start(pid: u32, ppid: u32, start: u64) -> Option<ShellStart> {
    use crate::util::{read_capped, read_lossy};
    // As long as the kernel lets all of it be.
    const MAX_ENV: u64 = 4 << 20;
    let dir = format!("/proc/{}", pid);
    // (Only if they are asked for: a shell can be gone in no time.)
    let files = std::cell::OnceCell::new();
    let files = || files.get_or_init(|| Files::of(&dir));
    // Again if it turned into another program meanwhile: the arguments of
    // one must not be judged with the environment of the other.
    for _ in 0..3 {
        let before = image(&read_lossy(format!("{}/stat", dir))?).filter(|i| i.0 == start)?;
        let env = read_capped(format!("{}/environ", dir), MAX_ENV)?;
        let raw = read_capped(format!("{}/cmdline", dir), MAX_COMMAND as u64 + 64)?;
        let exe = std::fs::read_link(format!("{}/exe", dir)).ok()?;
        let stat = read_lossy(format!("{}/stat", dir))?;
        let exe = exe.to_string_lossy().into_owned();
        let name = super::procs::parse_stat(&stat)?.0;
        let turned = !is_shell(&norm_name(&name));
        // After the environment: a library that wiped it is there by now.
        let maps = if turned && !system_path(&exe) {
            String::new()
        } else {
            read_lossy(format!("{}/maps", dir))?
        };
        // Nothing there, and yet running: it took its arguments away.
        let mut argv = arguments(&raw).unwrap_or_default();
        if turned && !argv.first().is_some_and(|a| runs_named(files(), &dir, a)) {
            argv.clear();
        }
        if image(&read_lossy(format!("{}/stat", dir))?)? != before {
            continue;
        }
        let parent = read_capped(format!("/proc/{}/environ", ppid), MAX_ENV).unwrap_or_default();
        let who = owner(&read_lossy(format!("{}/status", dir))?)?;
        let asked = std::cell::Cell::new(false);
        let left = std::cell::Cell::new(MAX_LOOKS);
        let writable = |path: &str| {
            asked.set(true);
            writable_by(files(), &who, path, &left)
        };
        let mut changed = changed_environment(&env, &parent, writable);
        // (A program can have many libraries.)
        left.set(MAX_LOOKS);
        if env.len() as u64 >= MAX_ENV {
            changed.push("an environment too large to read".into());
        }
        if let Some(lib) = foreign_code(&maps, writable) {
            // The service may have it too: a preloaded allocator.
            let theirs = read_lossy(format!("/proc/{}/maps", ppid)).unwrap_or_default();
            if !theirs.lines().any(|l| l.ends_with(lib)) {
                changed.push(format!("the library {}", crate::util::clip(lib, 200)));
            }
        }
        // Its files are looked up through the process. Gone meanwhile, every
        // directory would have seemed to be out of its reach.
        if asked.get() {
            image(&read_lossy(format!("{}/stat", dir))?).filter(|i| i.0 == start)?;
        }
        return Some(ShellStart {
            argv,
            name,
            exe,
            env: changed,
            ended_after: String::new(),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tripvex_common::ShellStart;

    fn entry(command: &str, how: ShellMatch) -> ServiceShell {
        ServiceShell {
            service: "php-fpm".into(),
            command: command.into(),
            how,
        }
    }

    fn cfg(entries: &[(&str, ShellMatch)]) -> Config {
        let mut c = Config::default();
        c.allow.service_shells = entries.iter().map(|(e, h)| entry(e, *h)).collect();
        c
    }

    fn sh(argv: &[&str]) -> ProcInfo {
        ProcInfo {
            name: "sh".into(),
            exe: "/usr/bin/dash".into(),
            cmdline: argv.join(" "),
            shell: Some(Box::new(ShellStart {
                argv: argv.iter().map(|a| a.to_string()).collect(),
                name: "sh".into(),
                exe: "/usr/bin/dash".into(),
                env: vec![],
                ended_after: String::new(),
            })),
            ..Default::default()
        }
    }

    #[test]
    fn an_exact_entry_matches_that_command_only() {
        let c = cfg(&[("/usr/bin/id -u", ShellMatch::Exact)]);
        assert!(allowed("/usr/bin/id -u", "php-fpm8.2", true, &c).is_some());
        for other in [
            "/usr/bin/id",
            "/usr/bin/id -u ",
            " /usr/bin/id -u",
            "/usr/bin/id -u; x",
            "/usr/bin/id  -u",
            "/usr/bin/id -u\n",
        ] {
            assert_eq!(allowed(other, "php-fpm8.2", true, &c), None, "{:?}", other);
        }
        // Another service did not get the permission.
        assert_eq!(allowed("/usr/bin/id -u", "nginx", true, &c), None);
        assert_eq!(allowed("/usr/bin/id -u", "php", true, &c), None);
    }

    #[test]
    fn a_prefix_takes_plain_arguments_and_nothing_else() {
        let c = cfg(&[("/usr/bin/convert ", ShellMatch::Prefix)]);
        let ok = |cmd: &str| allowed(cmd, "php-fpm", true, &c).is_some();
        for good in [
            "/usr/bin/convert a.jpg -resize 100x100 b.png",
            "/usr/bin/convert ",
            // As PHP's escapeshellarg writes file names people really have.
            "/usr/bin/convert '/srv/up/photo (1).jpg' '/srv/out/a&b.png'",
            "/usr/bin/convert 'it'\\''s; fine.jpg' out.png",
            "/usr/bin/convert \"my holiday (2).jpg\" out.png",
            "/usr/bin/convert \u{e9}t\u{e9}.jpg out.png",
        ] {
            assert!(ok(good), "{:?}", good);
        }
        for bad in [
            "/usr/bin/convert a.jpg b.png; id",
            "/usr/bin/convert a.jpg $(id)",
            "/usr/bin/convert `id`",
            "/usr/bin/convert a | id",
            "/usr/bin/convert a & id",
            "/usr/bin/convert a > /srv/x",
            "/usr/bin/convert < /etc/passwd",
            "/usr/bin/convert a\nid",
            "/usr/bin/convert 'a\nid'",
            "/usr/bin/convert a\tb",
            "/usr/bin/convert a\rb",
            "/usr/bin/convert $HOME",
            "/usr/bin/convert \"$(id)\"",
            "/usr/bin/convert \"`id`\"",
            "/usr/bin/convert \"a\\\"; id\"",
            "/usr/bin/convert 'a'; id 'b'",
            "/usr/bin/convert 'a",
            "/usr/bin/convert \"a",
            "/usr/bin/convert \\",
            "/usr/bin/convert a\\ b",
            "/usr/bin/convert *",
            "/usr/bin/convert ~root",
            "/usr/bin/convert {a,b}",
            "/usr/bin/convert a #b",
            "/usr/bin/convert a\u{a0}b",
            "/usr/bin/convert-evil a",
            "/usr/bin/converta",
            "/usr/bin/convert",
            "x /usr/bin/convert a",
        ] {
            assert!(!ok(bad), "{:?}", bad);
        }
        // Without a space at its end, the program's name must still end.
        let c = cfg(&[("/usr/bin/convert", ShellMatch::Prefix)]);
        let ok = |cmd: &str| allowed(cmd, "php-fpm", true, &c).is_some();
        assert!(ok("/usr/bin/convert") && ok("/usr/bin/convert a b"));
        assert!(!ok("/usr/bin/convert-evil") && !ok("/usr/bin/convert.sh a"));
        assert!(!ok("/usr/bin/convert\ta") && !ok("/usr/bin/convert;id"));
    }

    const EXIM: &str = "/usr/sbin/exim4";
    const SH: &str = "/usr/bin/dash";

    /// (pid, parent, grandparent, file opened, command line it came from)
    type Row<'a> = (u32, u32, u32, &'a str, &'a str);

    fn opened(l: &[Row]) -> Vec<Opened> {
        l.iter()
            .map(|(pid, ppid, grandparent, path, from)| Opened {
                pid: *pid,
                start: if *ppid == 0 { 0 } else { u64::from(*pid) * 10 },
                ppid: *ppid,
                above: vec![*grandparent],
                path: path.to_string(),
                script: path.ends_with(".sh"),
                from: from.to_string(),
                ..Default::default()
            })
            .collect()
    }

    #[test]
    fn the_programs_a_shell_ran() {
        let ran = |l: &[Row]| trace(opened(l).iter(), 7, 70).map(|t| t.programs);
        let later = |l: &[Row]| -> Vec<String> {
            let t = trace(opened(l).iter(), 7, 70).unwrap();
            t.later.into_iter().map(|(path, _)| path).collect()
        };
        let none: [&str; 0] = [];
        let web = "/usr/sbin/apache2 -k start";
        let sh: Row = (7, 5, 1, SH, web);
        assert_eq!(ran(&[]), None);
        assert_eq!(ran(&[(7, 5, 1, EXIM, web), sh]), None, "no shell at first");
        assert_eq!(ran(&[sh]).unwrap(), none);
        assert_eq!(ran(&[sh, (7, 5, 1, EXIM, "")]).unwrap(), [EXIM]);
        assert_eq!(ran(&[sh, (8, 7, 5, EXIM, "")]).unwrap(), [EXIM]);
        // Others at the same time, and before.
        let id = "/usr/bin/id";
        let other: Row = (9, 5, 1, id, web);
        assert_eq!(ran(&[other, sh, other]).unwrap(), none);
        // An earlier process with the same id.
        let mut l = opened(&[(7, 5, 1, SH, ""), (8, 7, 5, id, ""), sh]);
        l[0].start = 1;
        assert_eq!(trace(l.iter(), 7, 70).unwrap().programs, none);
        // A script and what runs it are one.
        let script = [sh, (8, 7, 5, "/opt/x.sh", ""), (8, 7, 5, SH, "")];
        assert_eq!(ran(&script).unwrap(), ["/opt/x.sh"]);
        // Once it has become the mail program, that starts what it needs.
        let postfix = [
            sh,
            (7, 5, 1, EXIM, ""),
            (8, 7, 5, "/usr/sbin/postdrop", EXIM),
        ];
        assert_eq!(ran(&postfix).unwrap(), [EXIM]);
        assert_eq!(later(&postfix), ["/usr/sbin/postdrop"]);
        // The same in a child, as Debian 12's dash has it.
        let postfix = [
            sh,
            (8, 7, 5, EXIM, ""),
            (9, 8, 7, "/usr/sbin/postdrop", EXIM),
        ];
        assert_eq!(ran(&postfix).unwrap(), [EXIM]);
        assert_eq!(later(&postfix), ["/usr/sbin/postdrop"]);
        // Looked at late, the program has its own command line already.
        let mut l = opened(&[sh, (8, 7, 5, EXIM, ""), (9, 8, 7, id, "/usr/bin/id")]);
        l[2].parent = EXIM.into();
        let t = trace(l.iter(), 7, 70).unwrap();
        assert_eq!(t.later, [(id.to_string(), EXIM.to_string())]);
        // Before that, it is the shell's doing.
        let l = [sh, (8, 7, 5, id, ""), (7, 5, 1, EXIM, "")];
        assert_eq!(ran(&l).unwrap(), [id, EXIM]);
        // However deep the subshells are.
        let mut l = opened(&[sh, (8, 7, 5, EXIM, ""), (12, 11, 10, id, "")]);
        l[2].above = vec![10, 9, 7, 5];
        assert_eq!(trace(l.iter(), 7, 70).unwrap().programs, [EXIM, id]);
        // Started in a subshell, which runs no program of its own; and left
        // behind when the shell had ended.
        let l = [sh, (8, 7, 5, EXIM, ""), (9, 6, 7, id, "")];
        assert_eq!(ran(&l).unwrap(), [EXIM, id]);
        let l = [sh, (8, 7, 5, EXIM, ""), (9, 1, 0, id, "sh -c x")];
        assert_eq!(ran(&l).unwrap(), [EXIM, id]);
        let l = [sh, (8, 7, 5, EXIM, ""), (9, 1, 0, id, "/usr/sbin/cron")];
        assert_eq!(ran(&l).unwrap(), [EXIM], "someone else's");
        // Gone before its parent was known: could be anybody's.
        let l = [sh, (8, 0, 0, id, ""), (7, 0, 0, EXIM, "")];
        assert_eq!(ran(&l).unwrap(), [EXIM]);
        assert_eq!(trace(opened(&l).iter(), 7, 70).unwrap().lost, [id]);
    }

    /// A child shows the command line of the shell until it runs a program.
    #[test]
    fn a_child_tells_what_the_shell_was_given() {
        let told = |l: &[Row]| trace(opened(l).iter(), 7, 70).unwrap().cmdline;
        let sh: Row = (7, 5, 1, SH, "/usr/sbin/apache2 -k start");
        let id = "/usr/bin/id";
        let line = "sh -c id & x";
        assert_eq!(told(&[sh, (8, 7, 5, id, line)]).unwrap(), line);
        assert_eq!(told(&[sh, (9, 8, 7, id, line)]).unwrap(), line);
        assert_eq!(told(&[sh, (9, 1, 0, id, line)]).unwrap(), line);
        assert_eq!(told(&[sh, (9, 5, 1, id, line)]), None, "another's child");
        assert_eq!(told(&[sh, (8, 7, 5, id, "/usr/bin/id")]), None);
        // A shell may show its own already, and that can be an allowed one.
        assert_eq!(told(&[sh, (8, 7, 5, SH, "sh -c /usr/bin/ok")]), None);
    }

    /// What is learnt of a shell that was gone too soon, and what follows.
    #[test]
    fn an_unread_shell_on_an_old_kernel() {
        let mut p = sh(&[]);
        p.cmdline.clear();
        p.shell = Some(Box::new(ShellStart {
            ended_after: NOT_TOLD.into(),
            ..Default::default()
        }));
        let none = Config::default();
        // mail(), most likely.
        assert!(unread_but_likely_known(&p, "php-fpm", true, &none));
        assert!(unread_but_likely_known(&p, "apache2", true, &none));
        // Not what mail() does, or not a service that has it.
        assert!(!unread_but_likely_known(&p, "php-fpm", false, &none));
        assert!(!unread_but_likely_known(&p, "nginx", true, &none));
        assert!(!unread_but_likely_known(&p, "java", true, &none));
        // A command line that was read counts as before.
        p.cmdline = "sh -c id".into();
        assert!(!unread_but_likely_known(&p, "php-fpm", true, &none));
    }

    #[test]
    fn an_unread_shell_is_judged_by_what_it_ran() {
        let c = cfg(&[
            ("/usr/bin/convert ", ShellMatch::Prefix),
            ("cd /srv/app && '/usr/bin/git' status", ShellMatch::Exact),
        ]);
        let leads_to = |p: &str| match p {
            "/usr/bin/convert" => Some("/usr/bin/convert-im6".to_string()),
            "/usr/bin/git" | "/usr/bin/id" => Some(p.to_string()),
            _ => None,
        };
        let names = Names::new(Some(EXIM.into()), &c, leads_to);
        let likely = |programs: &[&str], c: &Config, names: &Names| {
            let mut p = sh(&[]);
            p.cmdline.clear();
            p.shell = None;
            let t = Trace {
                programs: programs.iter().map(|p| p.to_string()).collect(),
                ..Default::default()
            };
            assert!(unclear(&p));
            explain(&mut p, &t, names);
            assert!(command_of(&p).is_err(), "never allowed for it");
            unread_but_likely_known(&p, "php-fpm", true, c)
        };
        assert!(likely(&["/usr/bin/convert-im6"], &c, &names));
        assert!(likely(&["/usr/bin/git"], &c, &names));
        assert!(likely(&[EXIM], &c, &names), "mail()");
        // Listed commands do not cover the others.
        assert!(!likely(&["/usr/bin/id"], &c, &names));
        assert!(!likely(
            &["/usr/bin/convert-im6", "/usr/bin/id"],
            &c,
            &names
        ));
        assert!(!likely(&[EXIM, "/usr/bin/id"], &c, &names));
        assert!(!likely(&[], &c, &names));
        assert!(!likely(&["/tmp/convert"], &c, &names));
        // Going by processes that were gone before anything was known.
        let lost = |lost: &[&str]| {
            let mut p = sh(&[]);
            p.cmdline.clear();
            p.shell = None;
            let t = Trace {
                lost: lost.iter().map(|p| p.to_string()).collect(),
                ..Default::default()
            };
            explain(&mut p, &t, &names);
            unread_but_likely_known(&p, "php-fpm", true, &c)
        };
        assert!(lost(&["/usr/bin/cat", EXIM]));
        // What a listed program starts is its own business, unless it was
        // started in another way than listed.
        let then = |program: &str, from: &str| {
            let mut p = sh(&[]);
            p.cmdline.clear();
            p.shell = None;
            let t = Trace {
                programs: vec![program.into()],
                later: vec![("/usr/bin/id".into(), from.into())],
                ..Default::default()
            };
            explain(&mut p, &t, &names);
            unread_but_likely_known(&p, "php-fpm", true, &c)
        };
        assert!(then(EXIM, "/usr/sbin/sendmail -t -i"));
        assert!(!then(EXIM, "/usr/sbin/sendmail -t -i -X/srv/x"));
        assert!(!then(EXIM, ""));
        let convert = "/usr/bin/convert-im6";
        assert!(then(convert, "/usr/bin/convert a.jpg"));
        assert!(then(convert, "/bin/sh /usr/bin/convert a.jpg"), "a script");
        assert!(!then(convert, "/bin/sh -c id"));
        assert!(!lost(&["/usr/bin/cat"]) && !lost(&[]));
        // mail() where there is no mail program starts nothing.
        let none = Config::default();
        let bare = Names::new(None, &none, |_| None);
        assert!(likely(&[], &none, &bare));
        assert!(!likely(&["/usr/bin/id"], &none, &bare));
        // The program had what the shell was started with.
        let with = |k: &str, c: &Config| {
            let mut l = opened(&[(7, 5, 1, SH, ""), (8, 7, 5, EXIM, "")]);
            l[1].env = vec![k.into()];
            let mut p = sh(&[]);
            p.cmdline.clear();
            p.shell = None;
            let names = Names::new(Some(EXIM.into()), c, |_| None);
            explain(&mut p, &trace(l.iter(), 7, 70).unwrap(), &names);
            unread_but_likely_known(&p, "php-fpm", true, c)
        };
        assert!(!with("LD_PRELOAD", &c));
        let sets = cfg(&[("LANG=C PATH=/srv/bin x", ShellMatch::Exact)]);
        assert!(with("PATH", &sets) && !with("LD_PRELOAD", &sets));
        // Its command line turned up after all.
        let mut p = sh(&[]);
        p.cmdline.clear();
        p.shell = None;
        let t = Trace {
            programs: vec![EXIM.into()],
            cmdline: Some("sh -c id & exec /usr/sbin/sendmail -t -i".into()),
            ..Default::default()
        };
        explain(&mut p, &t, &names);
        assert!(!unread_but_likely_known(&p, "php-fpm", true, &c));
    }

    #[test]
    fn php_mail_is_known_and_nothing_near_it() {
        let c = Config::default();
        let ok = |cmd: &str, svc: &str| allowed(cmd, svc, true, &c).is_some();
        for good in [
            "/usr/sbin/sendmail -t -i",
            "/usr/sbin/sendmail -t",
            "/usr/sbin/sendmail -t -i -fbounce+42=user@example.com",
            "/usr/sbin/sendmail -t -fwww-data",
        ] {
            for svc in ["php-fpm8.2", "apache2", "httpd", "php-cgi"] {
                assert!(ok(good, svc), "{} {:?}", svc, good);
            }
        }
        for bad in [
            "/usr/sbin/sendmail",
            "/usr/sbin/sendmail -bs",
            "/usr/sbin/sendmail -t -i ",
            "/usr/sbin/sendmail -t -i -X/var/www/html/x.php",
            "/usr/sbin/sendmail -t -i -OQueueDirectory=/tmp",
            "/usr/sbin/sendmail -t -i -C/tmp/cf",
            "/usr/sbin/sendmail -t -i -fa@example.com -X/var/www/html/x.php",
            "/usr/sbin/sendmail -t -i -fa@example.com -fb@example.com",
            "/usr/sbin/sendmail -t -i -f",
            "/usr/sbin/sendmail -t -i -f a@example.com",
            "/usr/sbin/sendmail -t -i -f-X/tmp/x",
            "/usr/sbin/sendmail -t -i -fa@b@c",
            "/usr/sbin/sendmail -t -i -fa@example.com;id",
            "/usr/sbin/sendmail -t -i -f$(id)",
            "/usr/sbin/sendmail -t -i\nid",
            "/usr/sbin/sendmail -t -i; id",
            "/tmp/usr/sbin/sendmail -t -i",
            "sendmail -t -i",
        ] {
            assert!(!ok(bad, "apache2"), "{:?}", bad);
        }
        // Nothing but PHP sends mail that way, and only its own shell does.
        for svc in ["nginx", "java", "w3wp", "haproxy"] {
            assert!(!ok("/usr/sbin/sendmail -t -i", svc), "{}", svc);
        }
        assert_eq!(
            allowed("/usr/sbin/sendmail -t -i", "apache2", false, &c),
            None
        );
    }

    #[test]
    fn what_thread_safe_php_puts_first_does_not_matter() {
        let cut = without_php_cd;
        for cd in [
            "cd '/var/www/html' ; ",
            "cd / ; ",
            "cd '/srv/it'\\''s; x' ; ",
        ] {
            assert_eq!(cut(&format!("{}/usr/bin/id", cd)), "/usr/bin/id");
        }
        for whole in [
            "cd /tmp ; /usr/bin/id",
            "cd '/var/www' && /usr/bin/id",
            "cd '/var/www'; /usr/bin/id",
            "cd '/var/www'$(id) ; /usr/bin/id",
            "cd '/var/www' x ; /usr/bin/id",
            "cd '/var/www",
            "cd 'a\nb' ; /usr/bin/id",
            "cd ",
            "/usr/bin/id",
        ] {
            assert_eq!(cut(whole), whole);
        }
        let c = cfg(&[("/usr/bin/convert ", ShellMatch::Prefix)]);
        let ok = |cmd: &str, svc: &str| allowed(cmd, svc, true, &c).is_some();
        assert!(ok(
            "cd '/var/www/html' ; /usr/sbin/sendmail -t -i",
            "apache2"
        ));
        assert!(ok("cd '/srv/www' ; /usr/bin/convert a b", "php-fpm"));
        assert!(!ok("cd '/srv/www' ; /usr/bin/convert a; id", "php-fpm"));
        assert!(!ok("cd '/x' ; cd '/y' ; /usr/bin/convert a", "php-fpm"));
        assert_eq!(
            entry_for("php-fpm", "cd '/srv/www' ; /usr/bin/id").unwrap(),
            "[[allow.service_shells]]\nservice = \"php-fpm\"\ncommand = \"/usr/bin/id\""
        );
    }

    #[test]
    fn only_a_shell_given_one_command_has_a_command() {
        let is = |argv: &[&str]| command_of(&sh(argv));
        assert_eq!(is(&["sh", "-c", "/usr/bin/id"]).unwrap(), "/usr/bin/id");
        assert_eq!(
            is(&["sh", "-c", "--", "/usr/bin/id"]).unwrap(),
            "/usr/bin/id"
        );
        for not in [
            &["sh"][..],
            &["sh", "-i"],
            &["-sh"],
            &["sh", "-c"],
            &["sh", "-c", " "],
            &["sh", "-ic", "/usr/bin/id"],
            &["sh", "-i", "-c", "/usr/bin/id"],
            &["sh", "/opt/app/x.sh"],
            // What follows the command becomes $0, $1: it may use them.
            &["sh", "-c", "/usr/bin/id", "x"],
        ] {
            assert!(is(not).is_err(), "{:?}", not);
        }
        // Nothing read, nothing allowed.
        let mut p = sh(&["sh", "-c", "/usr/bin/id"]);
        p.shell = None;
        assert!(command_of(&p).unwrap_err().contains("already ended"));
        p.shell = Some(Default::default());
        assert!(command_of(&p).unwrap_err().contains("4096"));
        // The joined line looks like the entry; the arguments do not.
        let mut p = sh(&["sh", "-c", "evil", "-c", "/usr/bin/id"]);
        p.cmdline = "sh -c /usr/bin/id".into();
        assert!(command_of(&p).is_err());
        // Someone's own program that calls itself sh.
        for exe in ["/tmp/sh", "/srv/www/sh", "/usr/bin/../../tmp/sh", ""] {
            let mut p = sh(&["sh", "-c", "/usr/bin/id"]);
            p.shell.as_mut().unwrap().exe = exe.into();
            assert!(command_of(&p).is_err(), "{:?}", exe);
        }
        let mut p = sh(&["sh", "-c", "/usr/bin/id"]);
        p.shell.as_mut().unwrap().exe = "/usr/bin/python3.11".into();
        assert!(command_of(&p).is_err());
        // dash was upgraded while the shell ran; Alpine's shell is busybox.
        for exe in ["/usr/bin/dash (deleted)", "/bin/busybox"] {
            let mut p = sh(&["sh", "-c", "/usr/bin/id"]);
            p.shell.as_mut().unwrap().exe = exe.into();
            assert!(command_of(&p).is_ok(), "{}", exe);
        }
        let mut p = sh(&["sh", "-c", "/usr/sbin/sendmail -t -i"]);
        p.shell.as_mut().unwrap().env = vec!["LD_PRELOAD".into()];
        assert!(command_of(&p).unwrap_err().contains("LD_PRELOAD"));
    }

    /// `sh -c "sendmail -t -i"` is sendmail a moment later, which can be
    /// between the two looks at it.
    #[test]
    fn a_shell_that_turned_into_its_command() {
        let turned = |seen: &str, name: &str, exe: &str, argv: &[&str]| {
            let mut p = sh(argv);
            p.cmdline = seen.into();
            let s = p.shell.as_mut().unwrap();
            s.name = name.into();
            s.exe = exe.into();
            command_of(&p)
        };
        let mail = ["/usr/sbin/sendmail", "-t", "-i"];
        for seen in [
            "sh -c /usr/sbin/sendmail -t -i",
            "sh -c -- /usr/sbin/sendmail -t -i",
        ] {
            assert_eq!(
                turned(seen, "sendmail", EXIM, &mail).unwrap(),
                "/usr/sbin/sendmail -t -i"
            );
        }
        // The shell's command line is what counts, also if the program lives
        // elsewhere or its arguments were quoted.
        let quoted = "/srv/app/bin/thumb 'a (1).jpg'";
        let seen = format!("sh -c {}", quoted);
        let argv = ["/srv/app/bin/thumb", "a (1).jpg"];
        assert_eq!(
            turned(&seen, "thumb", "/srv/app/bin/thumb", &argv).unwrap(),
            quoted
        );
        let seen = "sh -c id; exec /usr/sbin/sendmail -t -i";
        assert_eq!(
            turned(seen, "sendmail", EXIM, &mail).unwrap(),
            &seen["sh -c ".len()..]
        );
        // Not seen with it, it may have done something else first; and these
        // are not what a shell was given after -c.
        for seen in [
            "",
            "/usr/sbin/sendmail -t -i",
            "sh /tmp/x -c /usr/sbin/sendmail -t -i",
            "sh -i -c /usr/sbin/sendmail -t -i",
            "perl -c /usr/sbin/sendmail -t -i",
            &format!("sh -c /usr/bin/convert {}", "a".repeat(5000)),
        ] {
            assert!(turned(seen, "sendmail", EXIM, &mail).is_err(), "{}", seen);
        }
    }

    /// Seen only as the program it turned into: allowed if the kernel's
    /// reports show that it ran nothing else.
    #[test]
    fn a_shell_only_seen_as_what_it_turned_into() {
        let c = Config::default();
        let names = Names::new(Some(EXIM.into()), &c, |_| None);
        let line = "/usr/sbin/sendmail -t -i";
        let judge = |programs: &[&str], later: &[&str]| {
            let mut p = sh(&["/usr/sbin/sendmail", "-t", "-i"]);
            p.cmdline.clear();
            let s = p.shell.as_mut().unwrap();
            (s.name, s.exe) = ("sendmail".into(), EXIM.into());
            assert!(unclear(&p));
            let own = |l: &[&str]| l.iter().map(|p| p.to_string()).collect();
            let t = Trace {
                programs: own(programs),
                later: own(later).into_iter().map(|l| ("/x".into(), l)).collect(),
                ..Default::default()
            };
            explain(&mut p, &t, &names);
            let known = unread_but_likely_known(&p, "apache2", true, &c);
            (command_of(&p).ok(), known)
        };
        assert_eq!(judge(&[EXIM], &[]).0.unwrap(), line);
        assert_eq!(judge(&[EXIM], &[line]).0.unwrap(), line);
        // Alerts, and does not contain.
        assert_eq!(judge(&[EXIM], &["sh -c id & x"]), (None, true));
        assert_eq!(judge(&["/usr/bin/id", EXIM], &[]), (None, true));
    }

    #[test]
    fn a_program_that_is_not_what_it_is_called() {
        let s = |name: &str, argv: &[&str]| {
            turned_into(&ShellStart {
                name: name.into(),
                argv: argv.iter().map(|a| a.to_string()).collect(),
                ..Default::default()
            })
        };
        assert_eq!(s("id", &["/usr/bin/id", "-u"]).unwrap(), "/usr/bin/id -u");
        let script = ["/bin/sh", "/opt/app/daily-report.sh", "now"];
        assert_eq!(
            s("daily-report.sh", &script).unwrap(),
            "/opt/app/daily-report.sh now"
        );
        assert_eq!(s("python3", &["/usr/sbin/sendmail", "-t", "-i"]), None);
        assert_eq!(s("convert", &["/usr/bin/convert", "a b"]), None);
        // The interpreter's own argument has the name of the script.
        let odd = ["/usr/bin/x", "/usr/bin/convert", "/tmp/convert", "a"];
        assert_eq!(s("convert", &odd), None);
        assert_eq!(interpreter(b"#! /bin/sh -e\nid").unwrap(), "/bin/sh");
        assert_eq!(interpreter(b"\x7fELF"), None);
    }

    #[test]
    fn entries_that_would_allow_anything_are_refused() {
        let check = |s: &str, c: &str, how| {
            validate(&ServiceShell {
                service: s.into(),
                command: c.into(),
                how,
            })
        };
        use ShellMatch::{Exact, Prefix};
        for (c, how) in [
            ("/usr/bin/convert ", Prefix),
            ("/usr/bin/convert", Prefix),
            ("/usr/bin/python3 /opt/app/x.py ", Prefix),
            ("convert ", Prefix),
            ("cd /srv/app && git rev-parse HEAD", Exact),
            ("php -v", Exact),
            ("php artisan schedule:run", Exact),
            ("sh /opt/app/x.sh", Exact),
            ("/opt/app/x.sh", Exact),
        ] {
            assert_eq!(check("php-fpm", c, how), Ok(()), "{:?}", c);
        }
        for (c, how) in [
            ("", Exact),
            ("  ", Prefix),
            ("sh", Exact),
            ("/bin/bash", Exact),
            ("bash -i", Exact),
            ("bash;", Exact),
            ("exec /bin/sh", Exact),
            ("env bash -i", Exact),
            ("python3", Exact),
            ("sh ", Prefix),
            ("/bin/sh -c ", Prefix),
            ("bash", Prefix),
            ("python3 ", Prefix),
            ("/usr/bin/python3.11 -c ", Prefix),
            ("perl -e ", Prefix),
            ("env ", Prefix),
            ("sudo /usr/bin/", Prefix),
            ("/usr/bin/taskset -c 1 ", Prefix),
            ("LANG=C env ", Prefix),
            (" /usr/bin/convert ", Prefix),
            ("/usr/bin/convert '", Prefix),
            ("/usr/bin/convert; ", Prefix),
            ("echo $(", Prefix),
            ("-i", Exact),
            ("a\0b", Exact),
        ] {
            assert!(check("php-fpm", c, how).is_err(), "{:?} {:?}", c, how);
        }
        assert!(check("php-fpm", &"x".repeat(5000), Exact).is_err());
        for s in [
            "",
            " ",
            "php-fpm ",
            "/usr/sbin/php-fpm",
            "a-service-name-too-long",
        ] {
            assert!(check(s, "/usr/bin/id", Exact).is_err(), "{:?}", s);
        }
    }

    /// What the alert offers to paste is accepted, and matches.
    #[test]
    fn the_offered_entry_works() {
        for cmd in [
            "/usr/bin/convert 'a b.jpg' \"c\" \\; \t x",
            "cd /srv && ls\nid",
            "/usr/bin/x \u{202e}\u{1b}[31m \u{e9}",
        ] {
            let e = entry_for("php-fpm8.2", cmd).unwrap();
            assert_eq!(e.lines().count(), 3, "{}", e);
            assert!(e.chars().all(|c| c == '\n' || !c.is_control()));
            let c = Config::parse(&e).unwrap();
            assert!(allowed(cmd, "php-fpm8.2", true, &c).is_some(), "{}", e);
        }
        assert_eq!(entry_for("php-fpm", "bash -i"), None);
    }

    #[test]
    fn variables_that_change_what_runs() {
        let bad = |shell: &str, parent: &str| {
            changed_environment(
                shell.replace(' ', "\0").as_bytes(),
                parent.replace(' ', "\0").as_bytes(),
                |path| path.contains("/uploads"),
            )
        };
        let none: Vec<String> = vec![];
        assert_eq!(bad("LD_PRELOAD=/srv/up/x.so A=b", "A=b"), ["LD_PRELOAD"]);
        assert_eq!(
            bad("LD_PRELOAD=/usr/lib/../../tmp/x.so", ""),
            ["LD_PRELOAD"]
        );
        assert_eq!(bad("LD_LIBRARY_PATH=/usr/lib:", ""), ["LD_LIBRARY_PATH"]);
        assert_eq!(bad("GCONV_PATH=/tmp", ""), ["GCONV_PATH"]);
        assert_eq!(bad("BASH_ENV=/tmp/x ENV=/x", ""), ["BASH_ENV", "ENV"]);
        assert_eq!(bad("PERL5OPT=-Mx", ""), ["PERL5OPT"]);
        assert_eq!(bad("BASH_FUNC_id%%=()", ""), ["BASH_FUNC_id%%"]);
        assert_eq!(bad("PATH=/tmp:/usr/bin", "PATH=/usr/bin"), ["PATH"]);
        assert_eq!(bad("PATH=.:/usr/bin", ""), ["PATH"]);
        // The site can write there, though it is under /usr or /opt.
        for v in [
            "LD_PRELOAD=/usr/share/site/uploads/x.so",
            "PATH=/opt/app/uploads:/usr/bin",
            "PHPRC=/opt/app/uploads",
        ] {
            assert_eq!(bad(v, ""), [v.split_once('=').unwrap().0]);
        }
        // Where programs look for their settings and modules.
        for v in [
            "PHPRC=/srv/up",
            "PHP_INI_SCAN_DIR=:/srv/up",
            "MAGICK_CONFIGURE_PATH=/srv/up",
            "OPENSSL_CONF=/srv/up/x.cnf",
            "GIT_CONFIG_COUNT=1",
        ] {
            assert_eq!(bad(v, ""), [v.split_once('=').unwrap().0]);
        }
        let function = b"X=() { :;}; id\0";
        assert_eq!(changed_environment(function, b"", |_| false), ["X"]);
        // A preloaded allocator, a virtual environment, an ordinary request.
        for (shell, parent) in [
            ("LD_PRELOAD=/srv/lib/j.so", "LD_PRELOAD=/srv/lib/j.so"),
            ("LD_PRELOAD=/usr/lib/libjemalloc.so.2", ""),
            ("LD_PRELOAD=libjemalloc.so.2", ""),
            ("PATH=/home/app/bin:/bin", "PATH=/home/app/bin:/bin"),
            ("PATH=/srv/app/venv/bin:/usr/bin:/bin", ""),
            ("HTTP_X=LD_PRELOAD=/tmp/x HOME=/var/www", ""),
            ("ENV=production OPENSSL_CONF=/dev/null", ""),
            ("OPENSSL_CONF=/etc/ssl/openssl.cnf", ""),
            ("", ""),
        ] {
            assert_eq!(bad(shell, parent), none, "{}", shell);
        }
    }

    /// Any user can start a shell with as many variables as the kernel lets
    /// them, from a program with as many. That must not keep the agent busy.
    #[test]
    fn a_huge_environment_is_checked_in_no_time() {
        let many = |c: char| -> Vec<u8> {
            (0..100_000)
                .flat_map(|i| format!("{}{}=1\0", c, i).into_bytes())
                .collect()
        };
        let began = std::time::Instant::now();
        assert!(changed_environment(&many('a'), &many('b'), |_| false).is_empty());
        let asked = std::cell::Cell::new(0);
        let path = format!("PATH={}\0", "/usr/bin:".repeat(10_000) + "/bin");
        let count = |_: &str| {
            asked.set(asked.get() + 1);
            false
        };
        let found = changed_environment(path.repeat(20).as_bytes(), b"", count);
        assert_eq!(found, ["PATH"], "too much to check is not fine");
        assert!(asked.get() <= 1000, "{}", asked.get());
        assert!(began.elapsed() < std::time::Duration::from_secs(5));
        // What its text tells already is not looked up.
        let up = format!("PATH=/usr{}\0", "/../usr".repeat(10_000));
        let found = changed_environment(up.as_bytes(), b"", |_| unreachable!());
        assert_eq!(found, ["PATH"]);
    }

    #[test]
    fn a_library_is_seen_where_it_is_loaded() {
        let maps = |lib: &str| {
            format!(
                "aaaa0000-aaab0000 r-xp 00000000 fe:01 12 /usr/bin/dash\n\
                 ffff0000-ffff1000 r--p 00000000 fe:01 13 /srv/up/data\n\
                 ffff2000-ffff3000 r-xp 00000000 fe:01 14 {}\n\
                 ffff4000-ffff5000 r-xp 00000000 00:00 0  [vdso]\n",
                lib
            )
        };
        let found =
            |lib: &str| foreign_code(&maps(lib), |p| p.contains("/uploads/")).map(String::from);
        assert_eq!(found("/usr/lib/libc.so.6"), None);
        assert_eq!(found("/usr/lib/libc.so.6 (deleted)"), None);
        for lib in ["/srv/up/x.so", "/opt/app/uploads/x.so", "/tmp/x (deleted)"] {
            assert_eq!(found(lib).unwrap(), lib);
        }
        let status = "Name:\tsh\nUid:\t0\t33\t33\t33\nGid:\t33\t33\t33\t33\nGroups:\t33 50 \n";
        let (uid, groups) = owner(status).unwrap();
        assert_eq!(uid, 33);
        assert!(groups.contains(&50));
        assert_eq!(owner("Name:\tsh"), None);
    }

    #[test]
    fn arguments_are_read_whole_or_not_at_all() {
        assert_eq!(arguments(b"sh\0-c\0a b\0").unwrap(), ["sh", "-c", "a b"]);
        assert_eq!(arguments(b"sh\0\0").unwrap(), ["sh", ""]);
        assert_eq!(arguments(b""), None);
        assert_eq!(arguments(b"sh\0-c\0cut"), None);
        assert_eq!(arguments(b"sh\0-c\0\xff\0"), None);
        let mut long = vec![b'x'; MAX_COMMAND + 1];
        long.push(0);
        assert_eq!(arguments(&long), None);
    }

    #[test]
    fn a_program_is_known_by_where_it_is_in_memory() {
        let stat = |code: u64| {
            format!(
                "7 (sh) S 1 7 7 0 -1 4194304 1 2 3 4 5 6 7 8 20 0 1 0 9000 100 200 300 {} 401 500 0",
                code
            )
        };
        assert_eq!(image(&stat(400)), Some((9000, 400, 500)));
        assert_eq!(image(&stat(0)), None, "still being set up, or ended");
        assert_eq!(image("7 (sh) S 1"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_real_shell_is_read_from_proc() {
        let mut c = std::process::Command::new("/bin/sh")
            .args(["-c", "read x; echo $x"])
            .env("LD_LIBRARY_PATH", "/tmp")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let p = crate::detect::procs::read_proc(c.id(), &Default::default()).unwrap();
        // Until the kernel has set it up, there is nothing to read.
        let s = (0..500)
            .find_map(|_| {
                std::thread::sleep(std::time::Duration::from_millis(10));
                read_start(p.pid, p.ppid, p.start)
            })
            .unwrap();
        assert_eq!(s.argv, ["/bin/sh", "-c", "read x; echo $x"]);
        assert_eq!(s.env, ["LD_LIBRARY_PATH"]);
        assert_eq!(read_start(p.pid, p.ppid, p.start + 1), None);
        drop(c.stdin.take());
        c.wait().unwrap();
        assert_eq!(read_start(p.pid, p.ppid, p.start), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn whose_file_is_it() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("tvx-writable-{}", std::process::id()));
        std::fs::create_dir_all(d.join("bin")).unwrap();
        let bin = d.join("bin").to_string_lossy().into_owned();
        let www = (33, vec![33]);
        let here = Files::of("/proc/self");
        assert!(matches!(here, Files::Below(_)));
        let writable_by = |files: &Files, who: &(u32, Vec<u32>), path: &str| {
            super::writable_by(files, who, path, &std::cell::Cell::new(MAX_LOOKS))
        };
        // Everybody may write to the temporary directory.
        assert!(writable_by(&here, &www, &bin));
        assert!(writable_by(&here, &www, "/tmp/not-there"));
        assert!(!writable_by(&here, &www, "/usr/bin/id"));
        assert!(!writable_by(&here, &www, "/usr/not-there/x"));
        // However long the path is, and what is not looked at is not fine.
        let left = std::cell::Cell::new(100);
        let long = "/usr".to_string() + &"/x".repeat(90);
        assert!(!super::writable_by(&here, &www, &long, &left));
        assert_eq!(left.get(), 100 - 92);
        assert!(super::writable_by(&here, &www, &long, &left));
        assert!(
            !writable_by(&here, &(0, vec![0]), "/tmp"),
            "root can anyway"
        );
        // As its owner, or through a group.
        let there = Files::Below(std::fs::File::open(&d).unwrap());
        std::fs::set_permissions(&d, PermissionsExt::from_mode(0o755)).unwrap();
        std::fs::set_permissions(d.join("bin"), PermissionsExt::from_mode(0o775)).unwrap();
        let m = std::fs::metadata(&d).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert!(!writable_by(&there, &(77_777, vec![77_777]), "/bin"));
        assert!(writable_by(&there, &(77_777, vec![m.gid()]), "/bin/x"));
        assert!(writable_by(&there, &(m.uid().max(1), vec![]), "/bin") || m.uid() == 0);
        std::fs::remove_dir_all(&d).unwrap();
        // Nothing is looked up for a process in a user namespace of its own.
        let foreign = Files::Foreign(Some(100_000));
        let id = |uid: u32| (uid, vec![uid]);
        assert!(!writable_by(&foreign, &id(100_033), "/usr/lib/x.so"));
        assert!(writable_by(&foreign, &id(100_033), "/usr/share/site/x.so"));
        assert!(writable_by(
            &foreign,
            &id(100_033),
            "/usr/lib/../../tmp/x.so"
        ));
        assert!(writable_by(&foreign, &id(100_000), "/usr/lib/x.so"));
        // (A service that systemd gave one: its root is the host's.)
        let private = Files::Foreign(Some(0));
        assert!(!writable_by(&private, &id(0), "/srv/x"));
        assert!(!writable_by(&private, &id(33), "/usr/lib/x.so"));
    }
}
