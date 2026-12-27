//! Shells a service is known to start (`[[allow.service_shells]]`), and PHP's
//! `mail()`. A shell under a web server is what an intrusion looks like, so
//! everything here errs towards "not allowed": what cannot be read in full,
//! or could mean something else to the shell, stays critical.
//!
//! Judged on what the shell was given after `-c`, argument by argument from
//! the kernel, never on the joined command line.

use super::procs::{is_shell, matches_any, norm_name, program_name};
use crate::config::{Config, ServiceShell, ShellMatch};
use tripvex_common::ProcInfo;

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
    "env", "sudo", "doas", "su", "runuser", "nohup", "nice", "ionice", "timeout", "xargs",
    "setsid", "stdbuf", "time", "exec", "eval", "command", "builtin", "source", ".", "ssh",
    "flock", "chroot", "watch", "script",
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
fn versioned(name: &str, program: &str) -> bool {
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

/// The shell ended before its command could be read, and may well have been a
/// command this service is known to run: it has some listed, or the shell
/// ran the system's mail program, and nothing else, under PHP.
pub fn unread_but_likely_known(p: &ProcInfo, service: &str, direct: bool, cfg: &Config) -> bool {
    if p.shell.is_none() && !p.cmdline.is_empty() {
        // Its command line was seen, only not what it was started with.
        return p.cmdline.split_once(" -c ").is_some_and(|(_, c)| {
            allowed(c.strip_prefix("-- ").unwrap_or(c), service, direct, cfg).is_some()
        });
    }
    let mailed = match p.shell.as_deref() {
        None => false,
        Some(s) if s.ended_after.is_empty() => return false,
        Some(s) => s.ended_after == SENDMAIL,
    };
    expected(service, cfg) || (mailed && direct && runs_php(service))
}

/// A program opened to be run, as fanotify reported it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Debug)]
pub struct Opened {
    pub pid: u32,
    /// 0 if the process was gone when the report was read.
    pub ppid: u32,
    pub path: String,
    /// It begins with "#!": the process opens its interpreter next.
    pub script: bool,
}

/// Did shell `pid` run the mail program and nothing else, by turning into it
/// or as its child? `opened` is oldest first; `mailer` is where
/// /usr/sbin/sendmail leads.
///
/// A child can be gone too before its parent is known. The first such process
/// after the shell is taken for its child: a guess, and good enough to alert
/// without containing. Nobody can count on it, as nearly always the command
/// is read and judged.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn only_mailed<'a>(opened: impl Iterator<Item = &'a Opened>, pid: u32, mailer: &str) -> bool {
    let mut opened = opened.skip_while(|o| o.pid != pid);
    if !opened
        .next()
        .is_some_and(|o| is_shell(&norm_name(crate::util::basename(&o.path))))
    {
        return false;
    }
    let mut child = None;
    let mut interpreter_of = None;
    let mut mailed = false;
    for o in opened {
        let orphan = o.ppid == 0 && child.is_none_or(|c| c == o.pid);
        if o.pid != pid && o.ppid != pid && !orphan {
            continue;
        }
        child = Some(o.pid);
        if interpreter_of.take() != Some(o.pid) {
            if o.path != mailer && o.path != SENDMAIL {
                return false;
            }
            mailed = true;
        }
        if o.script {
            interpreter_of = Some(o.pid);
        }
    }
    mailed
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

/// The command a shell was given, or why it is not known for certain.
pub fn command_of(p: &ProcInfo) -> Result<String, String> {
    let Some(s) = p.shell.as_deref().filter(|s| s.ended_after.is_empty()) else {
        return Err("it had already ended when its command was read".into());
    };
    if s.argv.is_empty() {
        return Err(format!(
            "its command is longer than {} bytes or not valid text",
            MAX_COMMAND
        ));
    }
    if !s.env.is_empty() {
        return Err(format!(
            "it was started with {} set differently from the service, which can make any command run other code",
            s.env.join(", ")
        ));
    }
    if !system_path(&s.exe) {
        return Err("the program is not in a system directory".into());
    }
    if is_shell(&norm_name(&s.name)) {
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
    // here between reading the name and the arguments. They are the command
    // if nothing in them needed quoting, and it is what the shell was seen
    // with. A script has its interpreter in front.
    let named = |a: &String| {
        crate::util::basename(a)
            .chars()
            .take(15)
            .eq(s.name.chars().take(15))
    };
    let from = s.argv.iter().take(3).position(named).unwrap_or_default();
    let command = s.argv[from..].join(" ");
    let seen = p.cmdline.as_str();
    let given = seen
        .split_once(" -c ")
        .map(|(_, c)| without_php_cd(c.strip_prefix("-- ").unwrap_or(c)));
    let same = seen.is_empty() || seen == s.argv.join(" ") || given == Some(command.as_str());
    if same && s.argv.iter().all(|a| !a.is_empty() && a.chars().all(plain)) {
        return Ok(command);
    }
    Err("it had already turned into another program when its command was read".into())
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

/// Variables that can turn a harmless command into any other: web shells set
/// LD_PRELOAD and call `mail()`. One the service itself has is its
/// administrator's doing (a preloaded allocator), and so is one that names
/// only system files. Pure, so it is testable.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn changed_environment(shell: &[u8], parent: &[u8]) -> Vec<String> {
    let parent = environment(parent);
    let mut out: Vec<String> = Vec::new();
    for (k, v) in environment(shell) {
        if v.is_empty() || parent.iter().any(|(pk, pv)| *pk == k && *pv == v) {
            continue;
        }
        let bad = if k == "PATH" {
            v.split(':').any(|d| {
                !d.starts_with('/')
                    || d.split('/').any(|c| c == "..")
                    || ["/tmp", "/var", "/dev", "/home", "/run", "/proc"]
                        .iter()
                        .any(|w| d == *w || d.starts_with(&format!("{}/", w)))
            })
        } else if CODE_PATHS.contains(&k.as_str()) {
            // A bare library name is looked for in the system's directories.
            let bare = |p: &str| k == "LD_PRELOAD" && !p.is_empty() && !p.contains('/');
            v.split([':', ' ']).any(|p| !system_path(p) && !bare(p))
        } else {
            CODE_OPTIONS.contains(&k.as_str())
                || k.starts_with("LD_")
                || k.starts_with("BASH_FUNC_")
        };
        if bad && !out.contains(&k) && out.len() < 8 {
            out.push(crate::util::clip(&k, 64));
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

/// Read how process `pid`, a child of `ppid`, was started. `None` if it has
/// ended, or has not got that far yet. No arguments: they are there, but too
/// long or not valid text.
#[cfg(target_os = "linux")]
pub fn read_start(pid: u32, ppid: u32, start: u64) -> Option<tripvex_common::ShellStart> {
    use crate::util::{read_capped, read_lossy};
    // As long as the kernel lets all of it be.
    const MAX_ENV: u64 = 4 << 20;
    let dir = format!("/proc/{}", pid);
    // Again if it turned into another program meanwhile: the arguments of
    // one must not be judged with the environment of the other.
    for _ in 0..3 {
        let before = image(&read_lossy(format!("{}/stat", dir))?).filter(|i| i.0 == start)?;
        let env = read_capped(format!("{}/environ", dir), MAX_ENV)?;
        let raw = read_capped(format!("{}/cmdline", dir), MAX_COMMAND as u64 + 64)?;
        let exe = std::fs::read_link(format!("{}/exe", dir)).ok()?;
        let stat = read_lossy(format!("{}/stat", dir))?;
        if raw.is_empty() {
            return None;
        }
        if image(&stat)? != before {
            continue;
        }
        let parent = read_capped(format!("/proc/{}/environ", ppid), MAX_ENV).unwrap_or_default();
        let mut changed = changed_environment(&env, &parent);
        if env.len() as u64 >= MAX_ENV {
            changed.push("an environment too large to read".into());
        }
        return Some(tripvex_common::ShellStart {
            argv: arguments(&raw).unwrap_or_default(),
            name: super::procs::parse_stat(&stat)?.0,
            exe: exe.to_string_lossy().into_owned(),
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

    #[test]
    fn a_shell_that_only_ran_the_mail_program() {
        const EXIM: &str = "/usr/sbin/exim4";
        const SH: &str = "/usr/bin/dash";
        let mailed = |l: &[(u32, u32, &str)]| {
            let l: Vec<Opened> = l
                .iter()
                .map(|(pid, ppid, path)| Opened {
                    pid: *pid,
                    ppid: *ppid,
                    path: path.to_string(),
                    script: *path == SENDMAIL,
                })
                .collect();
            only_mailed(l.iter(), 7, EXIM)
        };
        assert!(mailed(&[(7, 1, SH), (7, 1, EXIM)]), "turned into it");
        assert!(mailed(&[(7, 1, SH), (9, 1, "/usr/bin/id"), (8, 7, EXIM)]));
        assert!(
            mailed(&[(7, 1, SH), (8, 7, SENDMAIL), (8, 7, SH)]),
            "a script"
        );
        assert!(!mailed(&[]));
        assert!(!mailed(&[(7, 1, SH)]));
        assert!(mailed(&[(7, 1, SH), (8, 0, EXIM)]), "already gone");
        assert!(mailed(&[(7, 1, SH), (8, 0, SENDMAIL), (8, 0, SH)]));
        assert!(mailed(&[(7, 1, SH), (8, 0, EXIM), (9, 0, "/usr/bin/id")]));
        assert!(!mailed(&[(7, 1, SH), (9, 0, "/usr/bin/id"), (8, 0, EXIM)]));
        assert!(!mailed(&[(8, 0, EXIM), (7, 1, SH)]), "before the shell");
        assert!(!mailed(&[(7, 1, SH), (8, 7, "/tmp/sendmail")]));
        assert!(!mailed(&[(7, 1, SH), (8, 7, "/usr/bin/id"), (7, 1, EXIM)]));
        assert!(!mailed(&[(7, 1, SH), (8, 7, EXIM), (9, 7, "/usr/bin/id")]));
        assert!(!mailed(&[(7, 1, EXIM), (7, 1, SH)]));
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
        let exim = "/usr/sbin/exim4";
        for seen in [
            "",
            "sh -c /usr/sbin/sendmail -t -i",
            "sh -c -- /usr/sbin/sendmail -t -i",
            "sh -c cd '/srv/www' ; /usr/sbin/sendmail -t -i",
            "/usr/sbin/sendmail -t -i",
        ] {
            assert_eq!(
                turned(seen, "sendmail", exim, &mail).unwrap(),
                "/usr/sbin/sendmail -t -i"
            );
        }
        // It did something else first.
        let seen = "sh -c id; exec /usr/sbin/sendmail -t -i";
        assert!(turned(seen, "sendmail", exim, &mail).is_err());
        assert!(turned("", "sendmail", "/tmp/sendmail", &mail).is_err());
        let odd = ["/usr/bin/convert", "a b", "c"];
        assert!(turned("", "convert", "/usr/bin/convert", &odd).is_err());
        // A script has its interpreter in front.
        let script = ["/bin/sh", "/opt/app/daily-report.sh", "now"];
        assert_eq!(
            turned("", "daily-report.sh", "/usr/bin/dash", &script).unwrap(),
            "/opt/app/daily-report.sh now"
        );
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
        assert_eq!(bad("BASH_ENV=/tmp/x ENV=x", ""), ["BASH_ENV", "ENV"]);
        assert_eq!(bad("PERL5OPT=-Mx", ""), ["PERL5OPT"]);
        assert_eq!(bad("BASH_FUNC_id%%=()", ""), ["BASH_FUNC_id%%"]);
        assert_eq!(bad("PATH=/tmp:/usr/bin", "PATH=/usr/bin"), ["PATH"]);
        assert_eq!(bad("PATH=.:/usr/bin", ""), ["PATH"]);
        // A preloaded allocator, a virtual environment, an ordinary request.
        for (shell, parent) in [
            ("LD_PRELOAD=/srv/lib/j.so", "LD_PRELOAD=/srv/lib/j.so"),
            ("LD_PRELOAD=/usr/lib/libjemalloc.so.2", ""),
            ("LD_PRELOAD=libjemalloc.so.2", ""),
            ("PATH=/home/app/bin:/bin", "PATH=/home/app/bin:/bin"),
            ("PATH=/srv/app/venv/bin:/usr/bin:/bin", ""),
            ("HTTP_X=LD_PRELOAD=/tmp/x HOME=/var/www", ""),
            ("", ""),
        ] {
            assert_eq!(bad(shell, parent), none, "{}", shell);
        }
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
        let s = read_start(p.pid, p.ppid, p.start).unwrap();
        assert_eq!(s.argv, ["/bin/sh", "-c", "read x; echo $x"]);
        assert_eq!(s.env, ["LD_LIBRARY_PATH"]);
        assert_eq!(read_start(p.pid, p.ppid, p.start + 1), None);
        drop(c.stdin.take());
        c.wait().unwrap();
        assert_eq!(read_start(p.pid, p.ppid, p.start), None);
    }
}
