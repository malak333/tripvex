//! Configuration management: changes to watched files that Puppet, Chef,
//! Salt or Ansible made are still reported, but are not a reason to
//! contain the host (`allow.config_management`).
//!
//! The integrity monitor polls, so it cannot tell who changed a file. The
//! kernel can: with this setting the agent adds audit watch rules on the
//! watched paths (see `audit.rs`). Each write comes with its process, the
//! process's ancestors and its login uid. A change is *expected* only if the
//! kernel reported nothing but allowed runs writing to any watched path
//! since the last check, with no audit events lost, and at least one of
//! those writes named this path. Everything else is judged as before.
//!
//! What it does not stop: root can start the tool itself (`puppet apply`)
//! with no login uid (`systemd-run`), or change what the tool runs. Such a
//! change is still reported (at most high) with the writer named. It just
//! does not cut the host off.

use crate::detect::audit::Write;
use std::collections::BTreeMap;
use tripvex_common::{Finding, ProcInfo, Severity};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    Puppet,
    Chef,
    Salt,
    Ansible,
}

impl Tool {
    pub fn name(self) -> &'static str {
        match self {
            Tool::Puppet => "puppet",
            Tool::Chef => "chef",
            Tool::Salt => "salt",
            Tool::Ansible => "ansible",
        }
    }
}

/// One `allow.config_management` entry: `tool` or `tool@login`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub tool: Tool,
    /// Runs started from this user's login (or its cron jobs, where cron
    /// sets the login uid) also count. None: only runs nobody logged in to
    /// start, which is how the tool's service runs.
    pub login: Option<String>,
}

impl Entry {
    pub fn parse(s: &str) -> Result<Entry, String> {
        let (name, login) = match s.split_once('@') {
            Some((n, l)) => (n, Some(l)),
            None => (s, None),
        };
        let tool = match name {
            "puppet" => Tool::Puppet,
            "chef" => Tool::Chef,
            "salt" => Tool::Salt,
            "ansible" => Tool::Ansible,
            other => {
                return Err(format!(
                    "unknown tool '{}' (puppet, chef, salt or ansible)",
                    other
                ))
            }
        };
        if let Some(l) = login {
            let ok = !l.is_empty()
                && l.len() <= 64
                && l.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
            if !ok {
                return Err(format!("'{}': '{}' is not a user name", s, l));
            }
        }
        if tool == Tool::Ansible && login.is_none() {
            return Err(
                "'ansible' always arrives through an SSH login: name the user it logs in as, e.g. 'ansible@deploy'"
                    .into(),
            );
        }
        Ok(Entry {
            tool,
            login: login.map(str::to_string),
        })
    }
}

pub fn entries(cfg: &[String]) -> Vec<Entry> {
    cfg.iter().filter_map(|e| Entry::parse(e).ok()).collect()
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Interpreter options a tool's own `#!` line may pass. None of them make
/// the interpreter run other code.
fn harmless_flag(a: &str, ruby: bool) -> bool {
    if ruby {
        matches!(a, "--disable-gems" | "--disable=gems")
    } else {
        a.len() > 1 && a.starts_with('-') && a[1..].chars().all(|c| "sEIBu".contains(c))
    }
}

const PUPPET: &[&str] = &[
    "/opt/puppetlabs/puppet/bin/puppet",
    "/usr/bin/puppet",
    "/usr/local/bin/puppet",
];
const CHEF: &[&str] = &[
    "/opt/chef/bin/chef-client",
    "/opt/chef/bin/chef-solo",
    "/opt/cinc/bin/cinc-client",
    "/opt/cinc/bin/cinc-solo",
    "/usr/bin/chef-client",
    "/usr/bin/chef-solo",
    "/usr/bin/cinc-client",
];
const SALT_DIRS: &[&str] = &["/usr/bin/", "/usr/local/bin/", "/opt/saltstack/salt/"];

/// The tool this process is a run of, judged by the program the kernel
/// says it runs (an interpreter) and the script it was given: `ruby -e`
/// or a copy of the script elsewhere is not a run. (A process can rewrite
/// its own command line: the login uid is what an intruder cannot fake.)
pub fn run_of(p: &ProcInfo) -> Option<Tool> {
    if p.exe.is_empty() {
        return None;
    }
    let exe = base(&p.exe);
    let argv: Vec<&str> = p.cmdline.split_whitespace().collect();
    let ruby = exe.starts_with("ruby");
    let python = exe.starts_with("python");
    if matches!(exe, "sh" | "bash" | "dash") {
        // Ansible's privilege escalation wrapper around a pipelined module.
        let body = argv.get(2..).map(|a| a.join(" ")).unwrap_or_default();
        return (argv.get(1) == Some(&"-c")
            && body.starts_with("echo BECOME-SUCCESS-")
            && body.contains("python"))
        .then_some(Tool::Ansible);
    }
    if !ruby && !python {
        return None;
    }
    // Chef's forked worker renames itself.
    if ruby
        && (p.exe.starts_with("/opt/chef/embedded/bin/")
            || p.exe.starts_with("/opt/cinc/embedded/bin/"))
        && argv
            .first()
            .is_some_and(|a| *a == "chef-client" || *a == "cinc-client")
    {
        return Some(Tool::Chef);
    }
    let at = argv.iter().skip(1).position(|a| !harmless_flag(a, ruby))? + 1;
    let script = argv[at];
    let sub = argv.get(at + 1).copied().unwrap_or("");
    if ruby {
        if PUPPET.contains(&script) && matches!(sub, "agent" | "apply") {
            return Some(Tool::Puppet);
        }
        if CHEF.contains(&script) {
            return Some(Tool::Chef);
        }
        return None;
    }
    if matches!(base(script), "salt-minion" | "salt-call")
        && SALT_DIRS.iter().any(|d| script.starts_with(d))
    {
        return Some(Tool::Salt);
    }
    if base(script).starts_with("AnsiballZ_")
        && (script.contains("/.ansible/tmp/") || script.contains("/ansible-tmp-"))
    {
        return Some(Tool::Ansible);
    }
    None
}

/// The allowed run behind this write, if it is one: the writer or one of
/// its ancestors (`useradd` or `yum` started by Puppet).
pub fn allowed_run<'a>(entries: &[Entry], w: &'a Write) -> Option<(Tool, &'a ProcInfo)> {
    let (tool, p) = std::iter::once(&w.proc)
        .chain(&w.ancestors)
        .find_map(|p| run_of(p).map(|t| (t, p)))?;
    entries
        .iter()
        .any(|e| {
            e.tool == tool
                && match (&e.login, &w.login) {
                    (_, None) => tool != Tool::Ansible,
                    (Some(l), Some(w)) => l == w,
                    (None, Some(_)) => false,
                }
        })
        .then_some((tool, p))
}

/// What the integrity monitor needs to know about the host.
pub trait Host {
    /// Was a watch rule covering this path in place for the whole window?
    fn covered(&self, path: &str) -> bool;
    /// Is this path under a watch rule now?
    fn watched(&self, path: &str) -> bool;
    /// When the file last changed (status change time, milliseconds since
    /// 1970); None if it is not there.
    fn changed_ms(&self, path: &str) -> Option<u64>;
    fn canonical(&self, path: &str) -> String;
}

/// A change after the last allowed write by more than this was made by
/// something else (allows for the clock tick and the writing itself).
const LATE_MS: u64 = 2000;

fn who(p: &ProcInfo) -> String {
    format!("{} (pid {})", p.name, p.pid)
}

/// The watched file a finding's change was read from, if configuration
/// management may have made it: an integrity finding's own path, or the
/// account database an account change was read from. A second uid-0
/// account is never excused: no configuration creates one on purpose.
fn judged_path(f: &Finding) -> Option<String> {
    if f.rule.starts_with("fim.") {
        return f.evidence.get("path").cloned();
    }
    let file = match f.rule.as_str() {
        "account.created" | "account.removed" => "/etc/passwd",
        "account.admin_added" | "account.root_group_added" => "/etc/group",
        _ => return None,
    };
    Some(file.to_string())
}

/// Has the kernel reported a write for each of these findings whose file it
/// watches, and not only one from before?
pub fn all_named(findings: &[Finding], writes: &[Write], host: &dyn Host) -> bool {
    findings.iter().filter_map(judged_path).all(|p| {
        let p = host.canonical(&p);
        let last = writes.iter().filter(|w| w.paths.contains(&p));
        !host.watched(&p)
            || last
                .max_by_key(|w| w.ms)
                .is_some_and(|w| changed_since(w, &p, host).is_none())
    })
}

/// By how many seconds the file changed after this write, if that was too
/// late to be its doing.
fn changed_since(w: &Write, path: &str, host: &dyn Host) -> Option<u64> {
    let late = host.changed_ms(path)?.saturating_sub(w.ms);
    (late > LATE_MS).then_some(late / 1000)
}

/// Judge the integrity and account findings of one pass against the writes the kernel
/// reported since the last one. `trusted`: kernel audit ran the whole
/// window without losing events. Expected changes are capped at high and
/// marked so they never contain; the others are left as they were, with
/// the writer added as evidence where the kernel named one.
pub fn judge(
    entries: &[Entry],
    findings: &mut [Finding],
    writes: &[Write],
    trusted: bool,
    host: &dyn Host,
) {
    let mut by_path: BTreeMap<&str, Vec<&Write>> = BTreeMap::new();
    for w in writes {
        for p in &w.paths {
            by_path.entry(p.as_str()).or_default().push(w);
        }
    }
    // Anything else writing to a watched file under a name that is not
    // watched (a hard link, a bind mount) or under no name: it may have
    // written to any of them, so nothing in the window is excused.
    let elsewhere = writes.iter().find(|w| {
        (w.paths.is_empty() || w.paths.iter().any(|p| !host.watched(p)))
            && allowed_run(entries, w).is_none()
    });
    for f in findings.iter_mut() {
        let Some(path) = judged_path(f) else {
            continue;
        };
        let path = host.canonical(&path);
        let ws: &[&Write] = by_path.get(path.as_str()).map_or(&[], |v| v.as_slice());
        if let Some(last) = ws.iter().max_by_key(|w| w.ms) {
            let gone = f.evidence.get("change").map(String::as_str) == Some("deleted");
            match changed_since(last, &path, host).filter(|_| !gone) {
                // Somebody else's doing, perhaps: nobody is blamed for it.
                Some(late) => {
                    f.evidence.insert(
                        "writer".into(),
                        format!(
                            "not known: it changed {} seconds after the last write that the kernel reported, by {}",
                            late,
                            who(&last.proc)
                        ),
                    );
                }
                None => add_writer(f, last, ws),
            }
        }
        if entries.is_empty() {
            continue;
        }
        let last_allowed = ws
            .iter()
            .filter_map(|w| allowed_run(entries, w).map(|r| (w, r)))
            .max_by_key(|(w, _)| w.ms);
        let other = ws.iter().find(|w| allowed_run(entries, w).is_none());
        let why_not = if !trusted {
            Some("kernel audit did not report every write since the last check".to_string())
        } else if let Some(o) = other {
            Some(format!("{} also wrote to it", who(&o.proc)))
        } else if let Some(o) = elsewhere {
            Some(format!(
                "{} wrote to a watched file under another name since the last check",
                who(&o.proc)
            ))
        } else if last_allowed.is_none() {
            Some("the kernel reported no write to it by allowed configuration management".into())
        } else if !host.covered(&path) {
            Some("it was not watched for the whole time since the last check".into())
        } else if host
            .changed_ms(&path)
            // Gone since the scan: its removal is the next pass's to judge.
            .is_some_and(|c| c > last_allowed.map_or(0, |(w, _)| w.ms) + LATE_MS)
            && f.evidence.get("change").map(String::as_str) != Some("deleted")
        {
            Some("it changed again after the last allowed write".into())
        } else {
            None
        };
        match (why_not, last_allowed) {
            (None, Some((_, (tool, run)))) => {
                f.expected = true;
                f.severity = f.severity.min(Severity::High);
                f.title = format!(
                    "{} (by {}, allowed configuration management)",
                    f.title,
                    tool.name()
                );
                f.detail = format!(
                    "{} The kernel reported that only {} runs wrote to watched files since the last check, so this is reported but does not contain the host (allow.config_management). Check that the change was intended.",
                    f.detail,
                    tool.name()
                );
                f.evidence
                    .insert("config_management".into(), tool.name().into());
                f.evidence.insert(
                    "config_management_run".into(),
                    crate::util::clip(&format!("{}: {}", who(run), run.cmdline), 300),
                );
            }
            (Some(why), _) => {
                f.evidence.insert("not_config_management".into(), why);
            }
            (None, None) => {}
        }
    }
}

/// What a login uid stands for. cron sets one too, and it stays with a
/// program that outlives its session.
enum Login {
    Session,
    Cron,
    Unclear,
}

fn kind_of_login(ancestors: &[ProcInfo]) -> Login {
    let kind = |p: &ProcInfo| {
        let program = if p.exe.is_empty() {
            &p.name
        } else {
            base(&p.exe)
        };
        match program.trim_end_matches(" (deleted)") {
            "cron" | "crond" | "atd" | "anacron" | "fcron" => Some(Login::Cron),
            "sshd" | "sshd-session" | "login" | "gdm-session-worker" | "sddm-helper"
            | "lightdm" | "xrdp-sesman" => Some(Login::Session),
            _ => None,
        }
    };
    ancestors.iter().find_map(kind).unwrap_or(Login::Unclear)
}

fn add_writer(f: &mut Finding, last: &Write, all: &[&Write]) {
    let p = &last.proc;
    let kind = match last.from {
        Some(_) => Login::Session,
        None => kind_of_login(&last.ancestors),
    };
    f.evidence.insert("writer".into(), who(p));
    if !p.exe.is_empty() {
        f.evidence.insert("writer_exe".into(), p.exe.clone());
    }
    if !p.cmdline.is_empty() {
        let shown = super::mask::command(&p.cmdline);
        f.evidence
            .insert("writer_cmdline".into(), crate::util::clip(&shown, 300));
    }
    f.evidence.insert(
        "writer_login".into(),
        match (&last.login, &kind) {
            (None, _) => "none (a service)".into(),
            (Some(l), Login::Cron) => format!("{} (a cron job)", l),
            (Some(l), _) => l.clone(),
        },
    );
    if !last.ancestors.is_empty() {
        let chain: Vec<String> = last.ancestors.iter().take(4).map(who).collect();
        f.evidence
            .insert("writer_parents".into(), chain.join(" < "));
    }
    // (Not under a name whose address the server may ban: this one is the
    // operator's own more often than not.)
    if let Some(ip) = last.from {
        f.evidence.insert("writer_from".into(), ip.to_string());
    }
    let mut names: Vec<String> = all.iter().map(|w| who(&w.proc)).collect();
    names.dedup();
    let several = names.len() > 1;
    if several {
        names.truncate(8);
        f.evidence.insert("writers".into(), names.join(", "));
    }
    f.detail = format!(
        "{} {} by {}, {}.",
        f.detail,
        if several { "Last changed" } else { "Changed" },
        who(p),
        match (&last.login, last.from) {
            (Some(l), Some(ip)) => format!("in a login session of {} from {}", l, ip),
            (Some(l), None) => match kind {
                Login::Session => format!("in a login session of {}", l),
                Login::Cron => format!("in a cron job of {}", l),
                Login::Unclear => format!("started under the login of {}", l),
            },
            (None, _) => "which was not started from a login".into(),
        }
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::detect::fim::Fim;
    use crate::state::State;
    use std::time::Instant;

    fn proc(pid: u32, exe: &str, cmdline: &str) -> ProcInfo {
        ProcInfo {
            pid,
            name: base(exe).into(),
            exe: exe.into(),
            cmdline: cmdline.into(),
            ..Default::default()
        }
    }

    const RUBY: &str = "/opt/puppetlabs/puppet/bin/ruby";
    fn puppet_agent() -> ProcInfo {
        proc(
            2000,
            RUBY,
            "/opt/puppetlabs/puppet/bin/ruby /opt/puppetlabs/puppet/bin/puppet agent --no-daemonize",
        )
    }

    fn write(
        paths: &[&str],
        ms: u64,
        p: ProcInfo,
        ancestors: Vec<ProcInfo>,
        login: Option<&str>,
    ) -> Write {
        Write {
            paths: paths.iter().map(|s| s.to_string()).collect(),
            ms,
            seen: Instant::now(),
            proc: p,
            ancestors,
            login: login.map(str::to_string),
            from: None,
        }
    }

    struct FakeHost {
        changed: u64,
        covered: bool,
    }
    impl Host for FakeHost {
        fn covered(&self, _: &str) -> bool {
            self.covered
        }
        fn watched(&self, p: &str) -> bool {
            p.starts_with("/etc/")
        }
        fn changed_ms(&self, _: &str) -> Option<u64> {
            Some(self.changed)
        }
        fn canonical(&self, p: &str) -> String {
            p.to_string()
        }
    }
    const HOST: FakeHost = FakeHost {
        changed: 10_000,
        covered: true,
    };

    #[test]
    fn entries_parse() {
        assert_eq!(
            Entry::parse("puppet").unwrap(),
            Entry {
                tool: Tool::Puppet,
                login: None
            }
        );
        assert_eq!(
            Entry::parse("ansible@deploy").unwrap().login.as_deref(),
            Some("deploy")
        );
        for bad in ["ansible", "cfengine", "puppet@", "puppet@a;b", "Puppet"] {
            assert!(Entry::parse(bad).is_err(), "{}", bad);
        }
    }

    #[test]
    fn runs_are_known_by_interpreter_and_script() {
        assert_eq!(run_of(&puppet_agent()), Some(Tool::Puppet));
        // Puppet 3 from EPEL, with the system ruby.
        assert_eq!(
            run_of(&proc(
                1,
                "/usr/bin/ruby",
                "/usr/bin/ruby /usr/bin/puppet agent --onetime"
            )),
            Some(Tool::Puppet)
        );
        assert_eq!(
            run_of(&proc(
                1,
                RUBY,
                "ruby /opt/puppetlabs/puppet/bin/puppet apply site.pp"
            )),
            Some(Tool::Puppet)
        );
        assert_eq!(
            run_of(&proc(
                1,
                "/opt/chef/embedded/bin/ruby",
                "/opt/chef/embedded/bin/ruby --disable-gems /opt/chef/bin/chef-client"
            )),
            Some(Tool::Chef)
        );
        assert_eq!(
            run_of(&proc(
                1,
                "/opt/chef/embedded/bin/ruby",
                "chef-client worker: ppid=10;start=10:00:00;"
            )),
            Some(Tool::Chef)
        );
        assert_eq!(
            run_of(&proc(
                1,
                "/opt/saltstack/salt/bin/python3.10",
                "/opt/saltstack/salt/bin/python3.10 /usr/bin/salt-minion MinionProcessManager"
            )),
            Some(Tool::Salt)
        );
        assert_eq!(
            run_of(&proc(
                1,
                "/usr/bin/python3.9",
                "/usr/bin/python3 -s /usr/bin/salt-call state.apply"
            )),
            Some(Tool::Salt)
        );
        assert_eq!(
            run_of(&proc(
                1,
                "/usr/bin/python3.11",
                "/usr/bin/python3 /root/.ansible/tmp/ansible-tmp-1733-42/AnsiballZ_copy.py"
            )),
            Some(Tool::Ansible)
        );
        assert_eq!(
            run_of(&proc(
                1,
                "/usr/bin/bash",
                "/bin/sh -c echo BECOME-SUCCESS-abcdef ; /usr/bin/python3"
            )),
            Some(Tool::Ansible)
        );
        for (exe, cmd) in [
            // The interpreter told to run other code.
            (RUBY, "/opt/puppetlabs/puppet/bin/ruby -e File.write /opt/puppetlabs/puppet/bin/puppet agent"),
            (RUBY, "/opt/puppetlabs/puppet/bin/ruby -I/tmp /opt/puppetlabs/puppet/bin/puppet agent"),
            // A copy of the script somewhere else.
            (RUBY, "/opt/puppetlabs/puppet/bin/ruby /tmp/bin/puppet agent"),
            // Not a run that changes the host.
            (RUBY, "/opt/puppetlabs/puppet/bin/ruby /opt/puppetlabs/puppet/bin/puppet resource user"),
            // Something else claiming to be Puppet.
            ("/usr/bin/vim", "/opt/puppetlabs/puppet/bin/ruby /opt/puppetlabs/puppet/bin/puppet agent"),
            ("", "/opt/puppetlabs/puppet/bin/ruby /opt/puppetlabs/puppet/bin/puppet agent"),
            ("/usr/bin/python3", "/usr/bin/python3 -c import os /usr/bin/salt-call"),
            ("/usr/bin/python3", "/usr/bin/python3 /tmp/salt-call"),
            ("/usr/bin/bash", "/bin/sh -c rm -rf / ; echo BECOME-SUCCESS-x python"),
        ] {
            assert_eq!(run_of(&proc(1, exe, cmd)), None, "{} {}", exe, cmd);
        }
    }

    #[test]
    fn who_started_the_run_decides() {
        let svc = entries(&["puppet".into()]);
        let root = entries(&["puppet@root".into()]);
        let w = |login| write(&["/etc/x"], 1, puppet_agent(), vec![], login);
        // The service: nobody logged in.
        assert!(allowed_run(&svc, &w(None)).is_some());
        assert!(allowed_run(&root, &w(None)).is_some());
        // Someone at a root shell running puppet keeps their login uid.
        assert!(allowed_run(&svc, &w(Some("alice"))).is_none());
        assert!(allowed_run(&root, &w(Some("alice"))).is_none());
        assert!(allowed_run(&root, &w(Some("root"))).is_some());
        // Another tool than the one allowed.
        assert!(allowed_run(&entries(&["chef".into()]), &w(None)).is_none());
        // Ansible only from its own login.
        let ans = entries(&["ansible@deploy".into()]);
        let a = |login| {
            write(
                &["/etc/x"],
                1,
                proc(9, "/usr/bin/python3.11", "/usr/bin/python3"),
                vec![
                    proc(
                        8,
                        "/usr/bin/sudo",
                        "sudo -H -S -n -u root /bin/sh -c echo BECOME-SUCCESS-q ; /usr/bin/python3",
                    ),
                    proc(
                        7,
                        "/usr/bin/bash",
                        "/bin/sh -c echo BECOME-SUCCESS-q ; /usr/bin/python3",
                    ),
                ],
                login,
            )
        };
        assert!(allowed_run(&ans, &a(Some("deploy"))).is_some());
        assert!(allowed_run(&ans, &a(Some("alice"))).is_none());
        assert!(allowed_run(&ans, &a(None)).is_none());
    }

    #[test]
    fn programs_started_by_the_run_count_as_the_run() {
        let svc = entries(&["puppet".into()]);
        let useradd = write(
            &["/etc/passwd"],
            1,
            proc(3000, "/usr/sbin/useradd", "/usr/sbin/useradd -m ops"),
            vec![
                puppet_agent(),
                proc(
                    1000,
                    RUBY,
                    "/opt/puppetlabs/puppet/bin/ruby /opt/puppetlabs/puppet/bin/puppet agent",
                ),
            ],
            None,
        );
        let (t, run) = allowed_run(&svc, &useradd).unwrap();
        assert_eq!((t, run.pid), (Tool::Puppet, 2000));
    }

    fn sudoers_finding(path: &str, change: &str) -> Finding {
        Finding::new(
            "fim.sudoers",
            Severity::Critical,
            format!("sudo policy {}: {}", change, path),
        )
        .ev("path", path)
        .ev("change", change)
    }

    #[test]
    fn only_allowed_writers_are_excused() {
        let svc = entries(&["puppet".into()]);
        let t = "/etc/sudoers.d/10_ops";
        let tmp = "/etc/sudoers.d/10_ops20261203-28813-1y5rnc0";
        let puppet = |ms| write(&[tmp, t], ms, puppet_agent(), vec![], None);

        let mut f = vec![
            sudoers_finding(t, "modified"),
            sudoers_finding(tmp, "deleted"),
        ];
        judge(&svc, &mut f, &[puppet(9_500)], true, &HOST);
        for x in &f {
            assert!(x.expected, "{:?}", x.evidence);
            assert_eq!(x.severity, Severity::High);
            assert_eq!(x.evidence["config_management"], "puppet");
            assert_eq!(x.evidence["writer"], "ruby (pid 2000)");
            assert!(x.title.contains("by puppet"));
        }

        // Each reason not to excuse, one at a time.
        let vim = write(
            &[t],
            9_800,
            proc(4242, "/usr/bin/vim", "vim /etc/sudoers.d/10_ops"),
            vec![],
            Some("alice"),
        );
        // The same file through a hard link, and a write the kernel named
        // no path for.
        let link = write(
            &["/var/tmp/h"],
            9_800,
            proc(4243, "/usr/bin/sed", "sed -i x /var/tmp/h"),
            vec![],
            Some("alice"),
        );
        let unnamed = write(
            &[],
            9_800,
            proc(4244, "/usr/bin/perl", "perl -e chmod"),
            vec![],
            Some("alice"),
        );
        let cases: Vec<(Vec<Write>, bool, FakeHost, &str)> = vec![
            (
                vec![puppet(9_500), vim.clone()],
                true,
                HOST,
                "vim (pid 4242) also wrote",
            ),
            (
                vec![puppet(9_500), link],
                true,
                HOST,
                "sed (pid 4243) wrote to a watched file under another name",
            ),
            (
                vec![puppet(9_500), unnamed],
                true,
                HOST,
                "perl (pid 4244) wrote to a watched file under another name",
            ),
            (vec![vim], true, HOST, "vim (pid 4242) also wrote"),
            (vec![], true, HOST, "no write to it"),
            (
                vec![puppet(9_500)],
                false,
                HOST,
                "did not report every write",
            ),
            (
                vec![puppet(9_500)],
                true,
                FakeHost {
                    covered: false,
                    ..HOST
                },
                "not watched",
            ),
            (vec![puppet(5_000)], true, HOST, "changed again"),
        ];
        for (ws, trusted, host, why) in cases {
            let mut f = vec![sudoers_finding(t, "modified")];
            judge(&svc, &mut f, &ws, trusted, &host);
            assert!(!f[0].expected, "{}", why);
            assert_eq!(f[0].severity, Severity::Critical, "{}", why);
            assert!(
                f[0].evidence["not_config_management"].contains(why),
                "{}: {:?}",
                why,
                f[0].evidence
            );
        }

        // Something else changing another watched file at the same time
        // (systemd creating the links of `systemctl enable`) is judged on
        // its own and leaves Puppet's change excused.
        let systemd = write(
            &["/etc/systemd/system/multi-user.target.wants/x.service"],
            9_700,
            proc(
                1,
                "/usr/lib/systemd/systemd",
                "/usr/lib/systemd/systemd --system",
            ),
            vec![],
            None,
        );
        let mut f = vec![sudoers_finding(t, "modified")];
        judge(&svc, &mut f, &[puppet(9_500), systemd], true, &HOST);
        assert!(f[0].expected, "{:?}", f[0].evidence);

        // Renamed away between the scan and the judging: still excused.
        let gone = FakeHost { changed: 0, ..HOST };
        struct Gone(FakeHost);
        impl Host for Gone {
            fn covered(&self, p: &str) -> bool {
                self.0.covered(p)
            }
            fn watched(&self, p: &str) -> bool {
                self.0.watched(p)
            }
            fn changed_ms(&self, _: &str) -> Option<u64> {
                None
            }
            fn canonical(&self, p: &str) -> String {
                p.to_string()
            }
        }
        let mut f = vec![sudoers_finding(tmp, "created")];
        judge(&svc, &mut f, &[puppet(9_500)], true, &Gone(gone));
        assert!(f[0].expected, "{:?}", f[0].evidence);

        // Without the setting nothing is excused, but the writer is named.
        let mut f = vec![sudoers_finding(t, "modified")];
        judge(&[], &mut f, &[puppet(9_500)], true, &HOST);
        assert!(!f[0].expected);
        assert_eq!(f[0].evidence["writer_exe"], RUBY);
        assert!(!f[0].evidence.contains_key("not_config_management"));

        // Canaries and other rules are left alone.
        let mut f = vec![Finding::new("canary.tripped", Severity::Critical, "c").ev("path", t)];
        judge(&svc, &mut f, &[puppet(9_500)], true, &HOST);
        assert!(!f[0].expected);
    }

    /// The case seen on a real Puppet-managed host: the integrity monitor
    /// sees a temporary file next to a sudoers drop-in, then the drop-in
    /// rewritten and the temporary file gone. Armed for isolation, the
    /// agent contains the host only when something other than Puppet wrote.
    #[test]
    fn puppet_rewriting_a_sudoers_drop_in_does_not_contain() {
        let d = std::env::temp_dir().join(format!("tw-cm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sudoers.d")).unwrap();
        let target = d.join("sudoers.d").join("10_ops_supervisors");
        std::fs::write(&target, "%ops ALL=(ALL) ALL\n").unwrap();
        let mut cfg = Config::default();
        cfg.watch.disable_defaults = true;
        cfg.watch.files = vec![d.join("sudoers.d").to_string_lossy().into_owned()];
        cfg.allow.config_management = vec!["puppet".into()];
        // Armed at high: capping the severity alone would not be enough.
        cfg.response.action = tripvex_common::ResponseKind::Isolate;
        cfg.response.min_severity = Severity::High;
        let fim = Fim::new(&cfg);

        let run = |writer: ProcInfo,
                   login: Option<&str>|
         -> (Vec<Finding>, tripvex_common::Action) {
            std::fs::write(&target, "%ops ALL=(ALL) ALL\n").unwrap();
            let mut st = State::default();
            assert!(fim.scan(&mut st).is_empty());
            // Puppet: a temporary file next to it, checked, renamed over.
            let tmp = d
                .join("sudoers.d")
                .join("10_ops_supervisors20261203-28813-1y5rnc0");
            std::fs::write(&tmp, "%ops ALL=(ALL) NOPASSWD: ALL\n").unwrap();
            let mut found = fim.scan(&mut st);
            std::fs::rename(&tmp, &target).unwrap();
            found.extend(fim.scan(&mut st));
            assert_eq!(found.len(), 3, "created, then modified and deleted");
            let paths: Vec<String> = [&tmp, &target]
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
            let w = write(&refs, 9_900, writer, vec![], login);
            judge(
                &entries(&cfg.allow.config_management),
                &mut found,
                &[w],
                true,
                &HOST,
            );
            let sit = crate::respond::Situation {
                now: tripvex_common::now(),
                last_response_ts: 0,
                hold: crate::respond::Hold::None,
                startup: false,
                test: false,
            };
            let a = crate::respond::decide(&cfg, sit, crate::respond::containing_severity(&found));
            (found, a)
        };

        let (found, action) = run(puppet_agent(), None);
        assert!(found.iter().all(|f| f.expected));
        assert_eq!(action.response, tripvex_common::ResponseKind::Alert);
        assert!(
            found.iter().all(|f| f.severity == Severity::High),
            "still reported"
        );

        for (writer, login) in [
            (proc(4242, "/usr/bin/vim", "vim /etc/sudoers.d/10_ops_supervisors"), Some("alice")),
            // Puppet's own interpreter running other code.
            (proc(4243, RUBY, "/opt/puppetlabs/puppet/bin/ruby -e File.write"), None),
            // `puppet apply` from a root shell: the login uid gives it away.
            (proc(4244, RUBY, "/opt/puppetlabs/puppet/bin/ruby /opt/puppetlabs/puppet/bin/puppet apply evil.pp"), Some("alice")),
        ] {
            let (found, action) = run(writer.clone(), login);
            assert!(found.iter().all(|f| !f.expected), "{:?}", writer);
            assert_eq!(action.response, tripvex_common::ResponseKind::Isolate, "{:?}", writer);
            assert!(found.iter().all(|f| f.severity == Severity::High));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    fn told(w: Write) -> Finding {
        let mut f = [Finding::new("fim.sudoers", Severity::Critical, "x")
            .detail("It changed.")
            .ev("path", "/etc/sudoers")];
        judge(&[], &mut f, &[w], true, &HOST);
        let [f] = f;
        f
    }

    /// Nobody is blamed for a change that came after their own.
    #[test]
    fn an_earlier_writer_is_not_named_for_a_later_change() {
        let visudo = |ms| {
            let p = proc(2000, "/usr/sbin/visudo", "visudo");
            write(&["/etc/sudoers"], ms, p, vec![], Some("mike"))
        };
        let f = [Finding::new("fim.sudoers", Severity::Critical, "x").ev("path", "/etc/sudoers")];
        // The file changed at 10,000.
        assert!(all_named(&f, &[visudo(1_000), visudo(9_990)], &HOST));
        assert!(!all_named(&f, &[visudo(1_000)], &HOST));
        assert!(told(visudo(9_990)).detail.contains("by visudo (pid 2000)"));
        let f = told(visudo(1_000));
        assert_eq!(
            f.evidence["writer"],
            "not known: it changed 9 seconds after the last write that the kernel reported, by visudo (pid 2000)"
        );
        assert_eq!(f.detail, "It changed.");
        assert!(!f.evidence.contains_key("writer_login"));
    }

    /// cron sets a login uid as well: nobody logged in for that.
    #[test]
    fn a_cron_job_is_not_called_a_session() {
        let by = |ancestors: &[&str]| {
            let above = ancestors.iter().map(|e| proc(9, e, e)).collect();
            let sh = proc(10, "/usr/bin/dash", "sh -c x");
            let f = told(write(&["/etc/sudoers"], 9_990, sh, above, Some("root")));
            (f.detail, f.evidence["writer_login"].clone())
        };
        let (said, login) = by(&["/bin/sh", "/usr/sbin/cron", "/usr/sbin/cron"]);
        assert!(
            said.ends_with("Changed by dash (pid 10), in a cron job of root."),
            "{}",
            said
        );
        assert_eq!(login, "root (a cron job)");
        let (said, login) = by(&[
            "/usr/bin/sudo",
            "/bin/bash",
            "/usr/sbin/sshd",
            "/usr/sbin/sshd",
        ]);
        assert!(said.ends_with("in a login session of root."), "{}", said);
        assert_eq!(login, "root");
        let (said, _) = by(&["/usr/bin/tmux"]);
        assert!(
            said.ends_with("started under the login of root."),
            "{}",
            said
        );
    }

    /// A Puppet run adding accounts (useradd writes /etc/passwd and, with
    /// supplementary groups, /etc/group) is reported, not contained; the
    /// same accounts added from a shell are not excused.
    #[test]
    fn accounts_puppet_added_are_expected() {
        let svc = entries(&["puppet".into()]);
        let findings = || {
            let mut st = State::default();
            let before = crate::detect::accounts::parse_passwd("root:x:0:0::/root:/bin/sh\n");
            crate::detect::accounts::scan(&mut st, &before);
            let after = crate::detect::accounts::parse_passwd(
                "root:x:0:0::/root:/bin/sh\nops:x:1119:1119::/home/ops:/bin/bash\ntoor:x:0:0::/root:/bin/sh\n",
            );
            let mut f = crate::detect::accounts::scan(&mut st, &after);
            f.push(
                Finding::new("account.admin_added", Severity::Critical, "a")
                    .ev("user", "ops")
                    .ev("group", "wheel"),
            );
            f
        };
        let useradd = |login: Option<&str>, ancestors: Vec<ProcInfo>| {
            write(
                &["/etc/passwd", "/etc/shadow", "/etc/group"],
                9_900,
                proc(3000, "/usr/sbin/useradd", "/usr/sbin/useradd -G wheel ops"),
                ancestors,
                login,
            )
        };

        let mut f = findings();
        judge(
            &svc,
            &mut f,
            &[useradd(None, vec![puppet_agent()])],
            true,
            &HOST,
        );
        let by = |f: &[Finding], r: &str| f.iter().find(|x| x.rule == r).cloned().unwrap();
        for r in ["account.created", "account.admin_added"] {
            let x = by(&f, r);
            assert!(x.expected, "{}: {:?}", r, x.evidence);
            assert!(x.severity <= Severity::High);
            assert_eq!(x.evidence["config_management"], "puppet");
            assert!(x.title.contains("by puppet"));
        }
        // A second uid-0 account is never excused.
        let x = by(&f, "account.uid0");
        assert!(!x.expected);
        assert_eq!(x.severity, Severity::Critical);

        // The same from a root shell.
        let mut f = findings();
        judge(&svc, &mut f, &[useradd(Some("alice"), vec![])], true, &HOST);
        assert!(f.iter().all(|x| !x.expected));
        assert!(by(&f, "account.created").evidence["not_config_management"]
            .contains("useradd (pid 3000) also wrote to it"));

        // No write to the account database reported at all.
        let mut f = findings();
        judge(&svc, &mut f, &[], true, &HOST);
        assert!(f.iter().all(|x| !x.expected));
    }
}
