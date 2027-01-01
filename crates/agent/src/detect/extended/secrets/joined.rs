//! Reads that belong together: one login, service or program that opens three
//! different kinds of secret one after the other.
//!
//! Each of them alone is what administrators and scripts do every day.
//! Jobs, timers and installed programs are not joined: for those a finding for
//! each file says all there is to say.

use super::super::told::share;
use super::super::{same_program, today, was_read};
use super::names;
use super::*;
use crate::detect::procs::Captured;

/// Three kinds within this time are one finding.
const TOGETHER: Duration = Duration::from_secs(600);
/// Logins, services and programs that are kept for that time.
const MAX_GROUPS: usize = 300;

// ----------------------------------------------------- who is behind a command

/// Whose command this is, whatever shells and `sudo` are in between.
#[derive(Clone, Debug, PartialEq)]
pub enum Behind {
    /// A shell at a prompt, tmux, a console login: "pid:start".
    Session(String),
    /// Single commands over SSH. Each of them is a login of its own.
    Remote,
    /// A network service or an application, by its program.
    Service(String),
    /// Code from a command line or a pipe, or a program that lies where no
    /// software is installed, that runs commands.
    Program(String),
}

/// A shell without a terminal: a program tells it what to do, a CI runner for
/// example, and each job has another shell.
fn fed(shell: &ProcInfo) -> bool {
    still_there(shell).is_some_and(|stat| !procs::has_terminal(&stat))
}

/// `true`: a script stands between them and this program. `service`: is this
/// process a network service or an application?
pub fn behind(
    above: &[ProcInfo],
    by: &ProcInfo,
    service: &dyn Fn(&ProcInfo) -> bool,
) -> (Option<Behind>, bool) {
    if scheduled(above) {
        return (None, false);
    }
    let mut script = false;
    let mut program = None;
    for (i, a) in above.iter().enumerate() {
        let name = called(a);
        let id = || format!("{}:{}", a.pid, a.start);
        if THROUGH.contains(&name.as_str()) {
            continue;
        }
        if SSH.contains(&name.as_str()) {
            return (Some(Behind::Remote), script);
        }
        if PEOPLE.contains(&name.as_str()) {
            return (Some(Behind::Session(id())), script);
        }
        if service(a) {
            let what = if a.exe.is_empty() { &a.name } else { &a.exe };
            return (Some(Behind::Service(what.clone())), script);
        }
        match what_runs(&name, a, &above[i + 1..]) {
            Runs::Script(_) | Runs::Module(_) => script = true,
            // (It was over before anybody looked: most likely a `sh -c`.)
            _ if shell(&name) && !was_read(a) => {}
            Runs::Input | Runs::Nothing if shell(&name) => {
                // What a shell runs in its first moments is in its start-up
                // files, or comes through a pipe. (In 1/100 s.)
                let age = by.start.checked_sub(a.start).filter(|_| a.start > 0);
                if fed(a) {
                    program.get_or_insert_with(|| format!("{} (without a terminal)", name));
                } else if age.is_none_or(|t| t >= 200) {
                    return (Some(Behind::Session(id())), script);
                }
            }
            // `sh -c "cat x"`
            Runs::Code(_) if shell(&name) => {}
            r @ (Runs::Code(_) | Runs::Input) if !script => {
                program.get_or_insert_with(|| title(&name, r));
            }
            Runs::Nothing if !script && !a.exe.is_empty() && !lies_in(&a.exe, INSTALLED) => {
                program.get_or_insert_with(|| a.exe.clone());
            }
            _ => {}
        }
    }
    // (A CI runner in somebody's home runs scripts: then it is none.)
    (program.map(Behind::Program), script)
}

/// What stands for it in a book.
pub fn key_of(who: &Behind) -> String {
    match who {
        Behind::Session(id) => format!("session|{}", id),
        Behind::Remote => "remote".into(),
        Behind::Service(n) => format!("service|{}", same_program(n)),
        Behind::Program(n) => format!("program|{}", same_program(n)),
    }
}

// --------------------------------------------------------------- which count

/// Files that open the same thing are one kind.
fn counts_as(f: &Watched) -> &'static str {
    match f.kind {
        "github" => "git",
        "key" if f.path == Path::new("/etc/mysql/debian.cnf") => "mysql",
        "key"
            if ["/etc/kubernetes", "/etc/rancher"].map(|d| f.path.starts_with(d)) != [false; 2] =>
        {
            "kubernetes"
        }
        kind => kind,
    }
}

/// Known by a name alone, and looked at every day: together they are one.
const WEAK: &[&str] = &["app", "history"];
/// What opens other machines, or everything on this one.
const OPENS_OTHERS: &[&str] = &["hashes", "key", "aws", "gcloud", "azure", "vault"];

/// What these kinds are worth together. `people`: at a prompt it can be
/// ordinary work. A developer looks into the settings for containers, a
/// cluster and an application, and an administrator takes a site to another
/// server.
fn rate(kinds: &BTreeSet<&str>, people: bool) -> Option<Severity> {
    let weak = kinds.iter().filter(|k| WEAK.contains(k)).count();
    let certain = kinds.len() - weak;
    if certain < 2 || certain + weak.min(1) < 3 {
        return None;
    }
    let others = kinds.iter().any(|k| OPENS_OTHERS.contains(k));
    Some(match others && (certain >= 3 || !people) {
        true => Severity::High,
        false => Severity::Medium,
    })
}

/// The files that somebody asked for, and did not only come across: `cat a b`,
/// but not `tar`, `cp -r`, or `grep -r` for some other word in `~/.[a-z]*`.
fn asked_for(r: &Reader) -> Vec<&Arc<Watched>> {
    let name = called(&r.by);
    let is = |list: &[&str]| list.contains(&name.as_str());
    let tool = is(TAKES) || is(SHOWS) || is(MANY);
    let inline = matches!(
        what_runs(&name, &r.by, &r.above),
        Runs::Code(_) | Runs::Input
    );
    let sweeps = copies_all(&name, &r.by) || searches(&name, &r.by, &r.above, false);
    if is(EDITORS) || sweeps || !tool && !inline {
        return Vec::new();
    }
    let files = r.files.iter().filter(|f| !meant_for(&r.by, f));
    files
        .filter(|f| !tool || given(r, &name) || names_one(r, &[f]))
        .collect()
}

// ------------------------------------------------------------------- together

/// What was read by one login, service or program.
struct Group {
    who: Behind,
    /// The latest reader.
    by: ProcInfo,
    /// By kind: the latest read of it. (There are about twenty kinds.)
    reads: BTreeMap<&'static str, Read>,
    told: Option<Severity>,
    touched: bool,
}

struct Read {
    at: Instant,
    /// Nobody had seen this one before.
    new: bool,
    /// No script did it.
    typed: bool,
    files: String,
    command: String,
}

#[derive(Default)]
pub struct Joined {
    groups: BTreeMap<String, Group>,
}

impl Joined {
    /// Note what a reader was asked to open. `new`: it is not known from
    /// before. `typed`: not by a script. `told`: how bad it was said to be, if
    /// it has three kinds itself.
    pub(super) fn note(
        &mut self,
        who: Behind,
        r: &Reader,
        (new, typed): (bool, bool),
        told: Option<Severity>,
    ) {
        let mut kinds: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
        for f in asked_for(r) {
            let files = kinds.entry(counts_as(f)).or_default();
            files.push(f.path.display().to_string());
        }
        // (Of a `cat` that is gone the user is not known: most likely that of
        // what started it.)
        let mut by = r.by.clone();
        if by.user.is_empty() {
            let known = r.above.iter().find(|a| !a.user.is_empty());
            by.user = known.map_or_else(String::new, |a| a.user.clone());
        }
        for (kind, files) in kinds {
            self.add(&who, &by, (kind, &files.join(", ")), (new, typed), told);
        }
    }

    /// The same for a file that only its name tells. It never makes news.
    pub(super) fn named(&mut self, c: &Captured, service: &dyn Fn(&ProcInfo) -> bool) {
        let name = called(&c.p);
        if !names::displays(&name, &c.p.cmdline) {
            return;
        }
        let mut words = c.p.cmdline.split_whitespace().skip(1);
        let Some(file) = words.find_map(|w| Some((names::by_name(w)?, w))) else {
            return;
        };
        // (A script for an application has business with its settings.)
        if let (Some(who), false) = behind(&c.ancestors, &c.p, service) {
            self.add(&who, &c.p, file, (false, true), None);
        }
    }

    fn add(
        &mut self,
        who: &Behind,
        by: &ProcInfo,
        (kind, files): (&'static str, &str),
        (new, typed): (bool, bool),
        told: Option<Severity>,
    ) {
        // (`cat x` and `sudo cat y` in one session belong together.)
        let key = match who {
            Behind::Session(_) => key_of(who),
            _ => format!("{}|{}", key_of(who), by.user),
        };
        if !self.groups.contains_key(&key) {
            self.make_room();
        }
        let g = self.groups.entry(key).or_insert_with(|| Group {
            who: who.clone(),
            by: by.clone(),
            reads: BTreeMap::new(),
            told: None,
            touched: false,
        });
        g.by.clone_from(by);
        g.told = g.told.max(told);
        g.touched = true;
        let at = Instant::now();
        let known = g
            .reads
            .get(kind)
            .filter(|r| at.duration_since(r.at) < TOGETHER);
        let new = new || known.is_some_and(|r| r.new);
        let read = Read {
            at,
            new,
            typed,
            files: clip(files, 200),
            command: clip(&shown(&by.cmdline), 200),
        };
        g.reads.insert(kind, read);
    }

    /// Nobody pushes out what another user did: the oldest of whoever has the
    /// most goes.
    fn make_room(&mut self) {
        if self.groups.len() < MAX_GROUPS {
            return;
        }
        let mut users: BTreeMap<&str, usize> = BTreeMap::new();
        for g in self.groups.values() {
            *users.entry(share(&g.by.user)).or_default() += 1;
        }
        let most = users.into_iter().max_by_key(|(_, n)| *n).map(|(u, _)| u);
        let theirs = self.groups.iter();
        let theirs = theirs.filter(|(_, g)| Some(share(&g.by.user)) == most);
        let last = |g: &Group| g.reads.values().map(|r| r.at).max();
        let oldest = theirs.min_by_key(|(_, g)| last(g)).map(|(k, _)| k.clone());
        if let Some(k) = oldest {
            self.groups.remove(&k);
        }
    }

    /// What has come together by now. `first`: the first pass of this agent,
    /// which says nothing yet.
    pub(super) fn judged(
        &mut self,
        memory: &mut Memory,
        now: Instant,
        first: bool,
    ) -> Vec<Finding> {
        let mut out = Vec::new();
        let today = today();
        let known = self.groups.values().any(|g| g.touched) && memory.knows_the_host(today);
        for (key, g) in &mut self.groups {
            let lately = |r: &Read| now.saturating_duration_since(r.at) < TOGETHER;
            g.reads.retain(|_, r| lately(r));
            if first || !std::mem::take(&mut g.touched) {
                continue;
            }
            let kinds: BTreeSet<&str> = g.reads.keys().copied().collect();
            let people = matches!(g.who, Behind::Session(_));
            let Some(severity) = rate(&kinds, people) else {
                continue;
            };
            if g.told >= Some(severity) || !g.reads.values().any(|r| r.new) {
                continue;
            }
            // What comes back in every login or run of a program is told once.
            let all: Vec<&str> = kinds.into_iter().collect();
            let what = format!("together|{}|{}|{}", key, all.join(","), severity);
            // (It can be what this host does all the time, also a script that
            // somebody starts by hand.)
            let typed = people && g.reads.values().all(|r| r.typed);
            let told = match typed || known {
                true => severity,
                false => Severity::Medium,
            };
            let daily = &mut memory.daily;
            let room = || daily.room(RULE, told, &g.by.user, today);
            if memory.told_secrets.tell_if(&g.by.user, &what, today, room) {
                out.push(finding(key, g, told));
            }
            g.told = Some(severity);
        }
        self.groups.retain(|_, g| !g.reads.is_empty());
        out
    }
}

fn in_words(kind: &'static str) -> &'static str {
    match kind {
        "hashes" => "password hashes",
        "key" => "private keys",
        "tls" => "a server's private key",
        "aws" => "AWS",
        "gcloud" => "Google Cloud",
        "azure" => "Azure",
        "kubernetes" => "Kubernetes",
        "ai" => "AI tools",
        "app" => "application settings",
        "history" => "shell history",
        kind => kind,
    }
}

fn finding(key: &str, g: &Group, severity: Severity) -> Finding {
    let user = &g.by.user;
    let (who, what) = match &g.who {
        Behind::Session(_) => (format!("One session of {}", user), "account"),
        Behind::Remote => (format!("Commands of {} over SSH", user), "account"),
        Behind::Service(n) => (format!("The service {}", clip(basename(n), 60)), "service"),
        Behind::Program(n) => (format!("The program {}", clip(n, 100)), "program"),
    };
    let mut reads: Vec<(&&'static str, &Read)> = g.reads.iter().collect();
    reads.sort_by_key(|(_, r)| r.at);
    let each = |f: &dyn Fn(&(&&'static str, &Read)) -> String, with: &str| {
        // (The command of one that was gone at once is not known.)
        let known = reads.iter().map(f).filter(|t| !t.is_empty());
        known.collect::<Vec<_>>().join(with)
    };
    let files = each(&|(_, r)| r.files.clone(), ", ");
    let took = reads.last().zip(reads.first());
    let took = took.map_or(0, |(l, f)| l.1.at.duration_since(f.1.at).as_secs());
    let session = match &g.who {
        Behind::Session(id) => id.as_str(),
        _ => "",
    };
    procs::base(
        RULE,
        severity,
        format!("{} read {} kinds of secrets within ten minutes: {}", who, reads.len(), each(&|(k, _)| in_words(k).into(), ", ")),
        &g.by,
    )
    .key(format!("together|{}", key))
    .detail(format!("Within {} seconds: {}. There can be a reason for each of them. All of them so close together is how somebody collects what opens other machines and accounts. If nobody here did this, somebody else is using this {}: replace these passwords and keys.", took, clip(&files, 600), what))
    .ev("files", clip(&files, 1000))
    .ev("commands", each(&|(_, r)| r.command.clone(), "\n"))
    .ev("kinds", each(&|(k, _)| k.to_string(), ", "))
    .ev("session", session)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{by, opened};
    use super::*;
    use crate::detect::extended::{old_memory, starts::tests as starts};

    const KEY: &str = "/home/ann/.ssh/id_ed25519";
    const AWS: &str = "/home/ann/.aws/credentials";
    const KUBE: &str = "/home/ann/.kube/config";
    const DOCKER: &str = "/home/ann/.docker/config.json";
    const MYSQL: &str = "/root/.my.cnf";
    const TLS: &str = "/etc/ssl/private/www.key";
    const AI: &str = "/home/ann/.claude/.credentials.json";
    const HIGH: Option<Severity> = Some(Severity::High);
    const MEDIUM: Option<Severity> = Some(Severity::Medium);

    /// A host, and what is told about it.
    struct Host {
        secrets: Secrets,
        memory: Memory,
        pid: u32,
        user: Option<&'static str>,
        later: Duration,
        cfg: Config,
        found: Vec<Finding>,
    }

    impl Default for Host {
        fn default() -> Self {
            Host {
                memory: old_memory(),
                secrets: Secrets::default(),
                pid: 0,
                user: None,
                later: Duration::ZERO,
                cfg: Config::default(),
                found: Vec::new(),
            }
        }
    }

    fn up(pid: u32, cmdline: &str, exe: &str) -> ProcInfo {
        let mut p = by(cmdline, exe);
        (p.pid, p.start) = (pid, 100);
        p
    }

    fn login(pid: u32) -> Vec<ProcInfo> {
        vec![up(pid, "-bash", "/usr/bin/bash")]
    }

    /// `sh -c` below this program.
    fn below(cmdline: &str, exe: &str) -> Vec<ProcInfo> {
        vec![
            up(8, "sh -c cat x", "/usr/bin/dash"),
            up(7, cmdline, exe),
            up(1, "/sbin/init", "/usr/lib/systemd/systemd"),
        ]
    }

    impl Host {
        /// This command runs and opens these.
        fn run(&mut self, above: &[ProcInfo], cmdline: &str, files: &[&str]) {
            self.pid += 1;
            let name = cmdline.split(' ').next().unwrap();
            let mut p = by(cmdline, &format!("/usr/bin/{}", basename(name)));
            p.pid = 1000 + self.pid;
            if let Some(user) = self.user {
                p.user = user.into();
            }
            let service = |a: &ProcInfo| a.name == "php-fpm8.4";
            self.secrets
                .started(&starts::captured(p.clone(), above), &self.cfg, &service);
            // (The kernel does not tell of the others.)
            for f in files.iter().filter(|f| names::by_name(f).is_none()) {
                self.secrets.note(opened(p.clone(), f), |_| above.to_vec());
            }
            let now = Instant::now() + self.later;
            let m = &mut self.memory;
            let found = self.secrets.judged(&self.cfg, now, m, &service, false);
            let joined = |f: &Finding| f.key.contains("together|");
            self.found.extend(found.into_iter().filter(joined));
        }

        /// `cat` for each of these. The worst that is said about them together.
        fn cat(&mut self, above: &[ProcInfo], files: &[&str]) -> Option<Severity> {
            for f in files {
                self.run(above, &format!("cat {}", f), &[f]);
            }
            std::mem::take(&mut self.found)
                .iter()
                .map(|f| f.severity)
                .max()
        }
    }

    fn cat(above: &[ProcInfo], files: &[&str]) -> Option<Severity> {
        Host::default().cat(above, files)
    }

    #[test]
    fn three_kinds_in_one_session() {
        let mut h = Host::default();
        assert_eq!(h.cat(&login(5), &[KEY, AWS]), None);
        h.run(&login(5), "cat /home/ann/.kube/config", &[KUBE]);
        let f = h.found.pop().unwrap();
        assert!(h.found.is_empty());
        assert_eq!((f.severity, f.rule.as_str()), (Severity::High, RULE));
        assert_eq!(
            f.title,
            "One session of root read 3 kinds of secrets within ten minutes: private keys, AWS, Kubernetes"
        );
        assert_eq!(f.evidence["session"], "5:100");
        assert_eq!(f.evidence["commands"].lines().count(), 3);
        // It is told once, and the next session is another.
        assert_eq!(h.cat(&login(5), &[MYSQL, KEY]), None);
        assert_eq!(h.cat(&login(6), &[KEY, AWS, KUBE]), HIGH);

        // One command.
        for cmd in [
            format!("cat {} {} {}", KEY, AWS, KUBE),
            "grep -r secret /home/ann/.aws /home/ann/.ssh /home/ann/.kube".into(),
        ] {
            let mut h = Host::default();
            h.run(&login(5), &cmd, &[KEY, AWS, KUBE]);
            assert_eq!(h.found.len(), 1, "{}", cmd);
        }
        // With `sudo` it is another user, and the same session.
        let mut h = Host {
            user: Some("ann"),
            ..Host::default()
        };
        assert_eq!(h.cat(&login(5), &[AWS, KEY]), None);
        h.user = None;
        let mut sudo = login(5);
        sudo.insert(0, up(9, "sudo cat /root/.my.cnf", "/usr/bin/sudo"));
        assert_eq!(h.cat(&sudo, &[MYSQL]), HIGH);
    }

    /// Nobody is cut off in the middle of ordinary work.
    #[test]
    fn what_people_do_every_day() {
        for (files, want) in [
            // A developer.
            (&[KUBE, DOCKER, "/srv/a/.env"][..], MEDIUM),
            (&[KUBE, DOCKER, "/home/ann/.npmrc"], MEDIUM),
            // An administrator takes a site to another server.
            (&[MYSQL, TLS, "/var/www/html/wp-config.php"], MEDIUM),
            // One of them opens other machines, and one is known by its name
            // alone.
            (&[KEY, KUBE, "/srv/a/.env"], MEDIUM),
            // Two kinds, however many files.
            (
                &[MYSQL, "/etc/mysql/debian.cnf", "/srv/a/wp-config.php"],
                None,
            ),
            (&[KEY, "/srv/a/.env", "/root/.bash_history"], None),
            (&[KEY, KEY, AWS, "/root/.ssh/deploy"], None),
            (
                &[
                    AI,
                    "/root/.codex/auth.json",
                    "/root/.gemini/oauth_creds.json",
                ],
                None,
            ),
            (
                &[
                    "/home/ann/.git-credentials",
                    "/home/ann/.config/gh/hosts.yml",
                    KEY,
                ],
                None,
            ),
        ] {
            assert_eq!(cat(&login(5), files), want, "{:?}", files);
        }
        for cmd in [
            "vim x y z",
            "tar czf x.tgz /home/ann/.aws /home/ann/.ssh /home/ann/.kube",
            "cp -a /home/ann /b",
            // Who moves house, and who looks for a setting.
            "cp -a /home/ann/.aws /home/ann/.bashrc /home/ann/.kube /home/ann/.ssh /b",
            "grep -r word /home",
            "grep -rn proxy /home/ann/.aws /home/ann/.bashrc /home/ann/.kube /home/ann/.ssh",
        ] {
            let mut h = Host::default();
            h.run(&login(5), cmd, &[KEY, AWS, KUBE]);
            assert!(h.found.is_empty(), "{}", cmd);
        }
        // Too far apart.
        let mut h = Host::default();
        assert_eq!(h.cat(&login(5), &[KEY, AWS]), None);
        h.later = Duration::from_secs(601);
        assert_eq!(h.cat(&login(5), &[KUBE]), None);
        // Allowed by the administrator.
        let mut h = Host::default();
        h.cfg.allow.process_names = vec!["cat".into()];
        assert_eq!(h.cat(&login(5), &[KEY, AWS, KUBE]), None);
    }

    /// Names are for anybody to choose, a visitor too: alone they say nothing.
    #[test]
    fn names_alone_are_no_finding() {
        let weak = [
            "/srv/a/.env",
            "wp-config.php",
            "/x/.bash_history",
            "config.php",
        ];
        let fpm = below("php-fpm: pool www", "/usr/sbin/php-fpm8.4");
        for above in [login(5), fpm] {
            assert_eq!(cat(&above, &weak), None);
        }
    }

    #[test]
    fn a_name_completes_what_is_certain() {
        let env = "/srv/a/.env";
        let fpm = || below("php-fpm: pool www", "/usr/sbin/php-fpm8.4");
        for files in [[KEY, KUBE, env], [env, KEY, KUBE]] {
            assert_eq!(cat(&fpm(), &files), HIGH);
        }
        assert_eq!(cat(&fpm(), &[DOCKER, KUBE, env]), MEDIUM);
        // At a prompt it gets worse with the third that is certain.
        let mut h = Host::default();
        assert_eq!(h.cat(&login(5), &[KEY, KUBE, env]), MEDIUM);
        assert_eq!(h.cat(&login(5), &[AWS]), HIGH);
        // A script has business with the settings of its application.
        let mut script = fpm();
        script[0] = up(8, "bash /srv/a/deploy.sh", "/usr/bin/bash");
        assert_eq!(cat(&script, &[env, KEY, KUBE]), None);
        assert_eq!(cat(&script, &[AWS, KEY, KUBE]), HIGH);
    }

    #[test]
    fn whose_reads_belong_together() {
        let sshd = |pid: u32| {
            vec![
                up(pid, "bash -c cat x", "/usr/bin/bash"),
                up(pid - 1, "sshd: root@notty", "/usr/sbin/sshd"),
            ]
        };
        // Each command over SSH is a login: told once, monitoring too.
        let mut h = Host::default();
        for want in [HIGH, None, None] {
            let mut worst = None;
            for (i, f) in [KEY, AWS, KUBE].iter().enumerate() {
                h.pid += 100;
                worst = worst.max(h.cat(&sshd(500 + 10 * i as u32), &[f]));
            }
            assert_eq!(worst, want);
        }
        // What it may have done every day before this was looked at.
        let mut h = Host {
            memory: Memory::default(),
            ..Host::default()
        };
        assert_eq!(h.cat(&sshd(500), &[KEY, AWS, KUBE]), MEDIUM);
        h.memory.told_since = 1;
        h.secrets = Secrets::default();
        assert_eq!(h.cat(&sshd(600), &[KEY, AWS, KUBE]), None);
        for (cmd, exe, want) in [
            ("/tmp/.x/kworker", "/tmp/.x/kworker", HIGH),
            ("python3 -c import os", "/usr/bin/python3.13", HIGH),
            ("php-fpm: pool www", "/usr/sbin/php-fpm8.4", HIGH),
            // Jobs, and what is installed.
            ("/usr/sbin/cron -f", "/usr/sbin/cron", None),
            ("/usr/lib/systemd/systemd", "/usr/lib/systemd/systemd", None),
            ("java -jar x.jar", "/usr/bin/java", None),
            ("python3 /srv/x.py", "/usr/bin/python3.13", None),
            ("zabbix_agentd", "/usr/sbin/zabbix_agentd", None),
        ] {
            assert_eq!(cat(&below(cmd, exe), &[KEY, AWS, KUBE]), want, "{}", cmd);
        }
        assert_eq!(cat(&[], &[KEY, AWS, KUBE]), None, "nobody knows");
        // A CI runner in a home runs each step as a script.
        let mut step = below("Runner.Worker", "/home/ci/runner/bin/Runner.Worker");
        step[0] = up(8, "bash -e /home/ci/_temp/x.sh", "/usr/bin/bash");
        assert_eq!(cat(&step, &[KEY, AWS, KUBE]), None);
        // What a job's code from its command line does is the job's.
        let mut job = below("python3 -c x", "/usr/bin/python3.13");
        job[2] = up(3, "/usr/sbin/CRON -f", "/usr/sbin/cron");
        assert_eq!(cat(&job, &[KEY, AWS, KUBE]), None);

        // What is left of a `sh -c` that ended meanwhile is no login, and a
        // `cat` that is gone belongs to the user of what started it.
        let husk = |pid: u32| ProcInfo {
            pid,
            name: "dash".into(),
            exe: "/usr/bin/dash".into(),
            ..Default::default()
        };
        let mut h = Host::default();
        for (i, f) in [KEY, AWS, KUBE].iter().enumerate() {
            let fpm = up(7, "php-fpm: pool www", "/usr/sbin/php-fpm8.4");
            h.user = (i == 1).then_some("");
            let told = h.cat(&[husk(100 + i as u32), fpm], &[f]);
            assert_eq!(told, if i == 2 { HIGH } else { None });
        }
        let who = behind(&[husk(9)], &by("cat x", "/usr/bin/cat"), &|_| false);
        assert_eq!(who, (None, false));

        // The first moments of a shell are its start-up files.
        let mut young = login(5);
        young[0].start = 4900;
        assert_eq!(
            behind(&young, &by("cat x", "/usr/bin/cat"), &|_| false),
            (None, false)
        );
        let tmux = [up(4, "tmux", "/usr/bin/tmux")];
        let who = behind(&tmux, &by("cat x", "/usr/bin/cat"), &|_| false);
        assert_eq!(who, (Some(Behind::Session("4:100".into())), false));
    }

    /// A CI runner feeds each job to a shell of its own: that is told once.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_shell_that_a_program_feeds() {
        use std::os::unix::process::CommandExt;
        let mut h = Host::default();
        for want in [HIGH, None, None] {
            let mut job = std::process::Command::new("/bin/sh");
            job.stdin(std::process::Stdio::piped());
            // SAFETY: a plain system call, which a child may make.
            unsafe {
                job.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                })
            };
            let mut job = job.spawn().unwrap();
            let sh = procs::read_proc(job.id(), &Default::default()).unwrap();
            let runner = up(7, "gitlab-runner run", "/usr/bin/gitlab-runner");
            let got = h.cat(&[sh, runner], &[KEY, AWS, KUBE]);
            job.kill().unwrap();
            job.wait().unwrap();
            assert_eq!(got, want);
        }
    }

    #[test]
    fn a_script_that_somebody_starts_every_week() {
        let mut h = Host::default();
        let script = |session: u32| {
            let mut above = login(session);
            above.insert(0, up(9, "bash /root/deploy.sh", "/usr/bin/bash"));
            above
        };
        assert_eq!(h.cat(&script(5), &[KEY, AWS, KUBE]), HIGH, "the first time");
        assert_eq!(h.cat(&script(6), &[KEY, AWS, KUBE]), None);
        // Just after the agent came, it can be one that is years old.
        let mut new = Host {
            memory: Memory::default(),
            ..Host::default()
        };
        assert_eq!(new.cat(&script(5), &[KEY, AWS, KUBE]), MEDIUM);
        assert_eq!(new.cat(&login(6), &[KEY, AWS, KUBE]), HIGH, "typed");
        // The same with what version 0.8.0 knew of it.
        let mut old = Host::default();
        old.memory.readers = h.memory.readers.clone();
        assert_eq!(old.cat(&script(7), &[KEY, AWS, KUBE]), None);
    }

    #[test]
    fn one_program_that_reads_three_is_told_of_once() {
        let mut h = Host::default();
        h.run(&login(5), "python3 -c x", &[KEY, AWS, KUBE]);
        assert!(h.found.is_empty(), "cred.read says so for the program");
        assert_eq!(h.cat(&login(5), &[MYSQL]), None);
    }

    #[test]
    fn nothing_is_told_in_the_first_pass() {
        let mut h = Host::default();
        for (pid, f) in [KEY, AWS, KUBE].iter().enumerate() {
            let mut p = by(&format!("cat {}", f), "/usr/bin/cat");
            p.pid = pid as u32;
            h.secrets.note(opened(p, f), |_| login(5));
        }
        let mut pass = |first| {
            let found = h
                .secrets
                .judged(&h.cfg, Instant::now(), &mut h.memory, &|_| false, first);
            found
                .iter()
                .filter(|f| f.severity == Severity::High)
                .count()
        };
        assert_eq!(pass(true), 0);
        assert_eq!(pass(false), 1);
    }

    #[test]
    fn nobody_pushes_out_the_reads_of_others() {
        let mut h = Host::default();
        assert_eq!(h.cat(&login(5), &[KEY, AWS]), None);
        h.user = Some("eve");
        for n in 0..5000 {
            h.run(&login(10_000 + n), "cat .env", &[]);
        }
        assert_eq!(h.secrets.joined.groups.len(), MAX_GROUPS);
        h.user = None;
        assert_eq!(h.cat(&login(5), &[KUBE]), HIGH);
        // Nor does somebody who has thousands of accounts.
        assert_eq!(h.cat(&login(7), &[KEY, AWS]), None);
        for n in 0..400 {
            h.user = Some((100_000 + n).to_string().leak());
            h.run(&login(20_000 + n), "cat .env", &[]);
        }
        h.user = None;
        assert_eq!(h.cat(&login(7), &[KUBE]), HIGH);
        // Many sessions of one user: no more than ten a day, and one that says
        // that there are more.
        h.user = Some("eve");
        let told = (0..50).filter(|n| h.cat(&login(100 + n), &[KEY, AWS, KUBE]).is_some());
        assert_eq!(told.count(), 10);
        assert_eq!(h.memory.daily.summaries().len(), 1);
    }
}
