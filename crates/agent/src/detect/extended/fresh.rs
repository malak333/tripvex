//! Programs that were started right after they were put on this host.
//!
//! Intruders bring their tools along like that. So do installers and
//! deployments, and whoever builds software does it all day long: those are
//! told by what started the program.

use super::code::{self, Given};
use super::places::{self, Places};
use super::{ask, programs, starts, without_numbers, Book, Held, NEW_PROGRAM_RULE};
use crate::detect::procs::{self, norm_name, Captured};
use crate::detect::shells::versioned;
use crate::util::basename;
use std::cell::OnceCell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tripvex_common::{ProcInfo, Severity};

/// A program that was written so many seconds ago is new.
const FRESH: u64 = 600;
/// Programs whose children are what they just built.
const BUILDERS: &[&str] = &[
    "make",
    "gmake",
    "ninja",
    "cmake",
    "ctest",
    "cargo",
    "rustc",
    "go",
    "gcc",
    "g++",
    "cc",
    "c++",
    "clang",
    "clang++",
    "ld",
    "collect2",
    "configure",
    "conftest",
    "meson",
    "scons",
    "waf",
    "bazel",
    "gradle",
    "mvn",
    "ant",
    "sbt",
    "npm",
    "npx",
    "node-gyp",
    "yarn",
    "yarnpkg",
    "corepack",
    "pnpm",
    "pip",
    "pipx",
    "pipenv",
    "poetry",
    "uv",
    "setup",
    "tox",
    "nox",
    "pytest",
    "virtualenv",
    "conda",
    "mamba",
    "gem",
    "bundle",
    "bundler",
    "rake",
    "composer",
    "msbuild",
    "swift",
    "zig",
    "ghc",
    "cabal",
    "stack",
    "libtool",
    "autoreconf",
    "dkms",
    "rpmbuild",
    "dpkg-buildpackage",
    "debuild",
    "makepkg",
    "abuild",
    "gitlab-runner",
    "runner.worker",
    "runner.listener",
    "buildkitd",
    "buildkit-runc",
    "runc",
    "containerd-shim",
    "containerd-shim-runc-v2",
    "dockerd",
    "podman",
    "crun",
    "conmon",
    "snapd",
];
const PACKAGE_MANAGERS: &[&str] = &[
    "dpkg",
    "dpkg-reconfigure",
    "dpkg-preconfigure",
    // (debconf's)
    "frontend",
    "rpm",
    "apt",
    "apt-get",
    "aptitude",
    "unattended-upgrade",
    "unattended-upgrades",
    "yum",
    "dnf",
    "dnf5",
    "microdnf",
    "zypper",
    "pacman",
    "apk",
];
/// These build software, and they run what a company has built, a service that
/// somebody broke into among it.
const RUNTIMES: &[&str] = &[
    "java", "node", "nodejs", "bun", "deno", "dotnet", "python", "pypy", "ruby", "perl", "php",
];
/// What a project has at its top, and where what is built from it goes.
const PROJECT: &[&str] = &[
    "package.json",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "pyproject.toml",
    "setup.py",
    "Cargo.toml",
    "CMakeLists.txt",
    "meson.build",
];
const BUILT: &[&str] = &["node_modules", "target", "build", "dist", "out", "obj"];

/// What a process is called here: for a script by its own name, not that of
/// what runs it.
pub(super) fn names(a: &ProcInfo) -> Vec<String> {
    let name = starts::name_of(a);
    let words: Vec<&str> = a.cmdline.split_whitespace().collect();
    let args = words.get(1..).unwrap_or_default();
    let script = match code::given(&name, args) {
        Some((Given::Script(s) | Given::Module(s), _)) => Some(s),
        Some(_) => None,
        // (What comes after "-c" is a command: whatever else is in there is
        // not started by its first word.)
        None if procs::is_shell(&name) => {
            let c = |a: &str| a.starts_with('-') && !a.starts_with("--") && a.contains('c');
            let first = args.iter().find(|a| !a.starts_with('-') || c(a));
            first.filter(|a| !a.starts_with('-')).copied()
        }
        None => return vec![name],
    };
    // (npm calls itself "npm run build" and no longer names its script.)
    let title = words.first().copied().unwrap_or("");
    let short = |n: &str| {
        let n = norm_name(basename(n));
        let ends = [".js", ".cjs", ".mjs", ".py", ".pl", ".rb", ".phar"];
        let n = ends.iter().find_map(|e| n.strip_suffix(e)).unwrap_or(&n);
        n.strip_suffix("-cli").unwrap_or(n).to_string()
    };
    let mut out = vec![name, short(&a.name), short(title)];
    out.extend(script.map(short));
    out
}

fn one_of(names: &[String], list: &[&str]) -> bool {
    names.iter().any(|n| {
        // aarch64-linux-gnu-gcc-12
        let n = ["-gnu-", "-musl-", "-elf-", "-gnueabihf-"]
            .iter()
            .find_map(|t| n.split_once(t))
            .map_or(n.as_str(), |(_, n)| n);
        list.iter().any(|b| versioned(n, b))
    })
}

pub(super) fn manages_packages(a: &ProcInfo) -> bool {
    // (What is in memory and no copy of a program has whatever name it likes.)
    if crate::detect::memory::is(&a.exe) {
        return false;
    }
    one_of(&names(a), PACKAGE_MANAGERS) || starts::package_script(a)
}

/// Is this a build, or the installation of something?
pub(super) fn builds(a: &ProcInfo) -> bool {
    if crate::detect::memory::is(&a.exe) {
        return false;
    }
    let names = names(a);
    let words: Vec<&str> = a.cmdline.split_whitespace().collect();
    // What a program such as npm was told: `npm run build`
    let told = |tool: &[&str]| -> Vec<&str> {
        let at = words.iter().take(4).position(|w| {
            let n = norm_name(basename(w));
            tool.iter().any(|t| n.starts_with(t))
        });
        let rest = words.get(at.map_or(0, |i| i + 1)..).unwrap_or_default();
        rest.iter()
            .filter(|w| !w.starts_with('-'))
            .take(2)
            .copied()
            .collect()
    };
    if one_of(&names, &["npm", "yarn", "yarnpkg", "pnpm"]) {
        // Many a server is started by `npm start`.
        let serves = |w: &&str| matches!(*w, "start" | "serve");
        return !match told(&["npm", "yarn", "pnpm"])[..] {
            ["run" | "run-script", script] => serves(&script),
            [first, ..] => serves(&first),
            [] => false,
        };
    }
    if one_of(&names, BUILDERS) || manages_packages(a) {
        return true;
    }
    match names[0].as_str() {
        "java" => [
            "org.gradle.",
            "gradle-launcher",
            "gradle-wrapper",
            "classworlds",
            "org.apache.maven",
            "org.apache.tools.ant",
            "sbt-launch",
            "jenkins.war",
            "hudson.remoting",
            "/remoting.jar",
            "/agent.jar",
            "jetbrains.buildserver",
        ]
        .iter()
        .any(|w| a.cmdline.to_ascii_lowercase().contains(w)),
        "dotnet" => matches!(
            told(&["dotnet"]).first(),
            Some(
                &("build"
                    | "run"
                    | "test"
                    | "publish"
                    | "pack"
                    | "restore"
                    | "msbuild"
                    | "tool"
                    | "watch"
                    | "new"
                    | "ef"
                    | "fsi"
                    | "vstest")
            )
        ),
        "bun" | "deno" => matches!(
            told(&["bun", "deno"]).first(),
            Some(&("install" | "add" | "build" | "test" | "x" | "compile" | "create"))
        ),
        n if versioned(n, "python") => names.iter().any(|n| {
            matches!(
                n.as_str(),
                "build" | "venv" | "ensurepip" | "unittest" | "setuptools"
            )
        }),
        _ => false,
    }
}

/// When a file was last changed, and whether it is the one the process sees.
type Written = Option<(u64, bool)>;

/// What is asked of the host, so that the rest can be tested.
struct Host<'a> {
    written: &'a dyn Fn(&Path, u32) -> Written,
    exists: &'a dyn Fn(&Path) -> bool,
}

/// /srv/app/node_modules/esbuild/bin/esbuild, where /srv/app/package.json is.
fn built_there(exe: &Path, exists: &dyn Fn(&Path) -> bool) -> bool {
    const HIDDEN: &[&str] = &[
        ".bin", ".pnpm", ".cache", ".prisma", ".store", ".vite", ".gradle",
    ];
    let mut below: Vec<String> = Vec::new();
    for dir in exe.ancestors().skip(1).take(12) {
        let built = below.last().is_some_and(|d| BUILT.contains(&d.as_str()))
            || below.ends_with(&["debug".into(), "bin".into()])
            || below.ends_with(&["release".into(), "bin".into()]);
        if built && PROJECT.iter().any(|f| exists(&dir.join(f))) {
            let hides = |n: &str| n.starts_with('.') && !HIDDEN.contains(&n);
            return !below.iter().any(|n| hides(n)) && !hides(&exe_name(exe));
        }
        below.push(exe_name(dir).to_ascii_lowercase());
    }
    false
}

fn exe_name(p: &Path) -> String {
    p.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// Programs that are meant to be in /run, which is new after each start:
/// those of container engines and of NixOS, and on disks that were put in.
const IN_RUN: &[&str] = &[
    "/run/containerd/",
    "/run/containers/",
    "/run/crio/",
    "/run/crun/",
    "/run/current-system/",
    "/run/docker/",
    "/run/host/",
    "/run/initramfs/",
    "/run/k3s/",
    "/run/libpod/",
    "/run/media/",
    "/run/runc/",
    "/run/snapd/",
    "/run/wrappers/",
];

/// A program that was written just before it was started. `own`: what was seen
/// in the system's own directories.
fn new_program(
    c: &Captured,
    now: u64,
    host: &Host,
    seen: &mut Book,
    own: &mut Book,
) -> Option<Held> {
    let p = &c.p;
    // (A name can end like this, too.)
    let gone = p.exe.strip_suffix(" (deleted)");
    let exe = gone.filter(|_| !(host.exists)(Path::new(&p.exe)));
    let exe = exe.unwrap_or(&p.exe);
    let place = |dirs: &[&str]| dirs.iter().any(|d| exe.starts_with(d));
    let file = Path::new(exe);
    let dir = file.parent().unwrap_or(Path::new("/"));
    if !place(&["/"])
        || place(&["/nix/", "/gnu/", "/snap/", "/proc/", "/sys/", "/memfd:"])
        || place(IN_RUN)
        // proc.suspicious_path has these.
        || place(&["/tmp/", "/var/tmp/", "/dev/shm/"])
        || p.user.starts_with("container-uid:")
    {
        return None;
    }
    let (written, shown) = (host.written)(file, p.pid)?;
    if !shown || now.saturating_sub(written) > FRESH || written > now + 60 {
        return None;
    }
    let above = &c.ancestors;
    // A package's own script is often gone before it can be seen who started
    // it. Only root can put one there.
    if starts::in_package_dir(exe) && (above.is_empty() || above.iter().any(manages_packages)) {
        return None;
    }
    if above.iter().any(builds) {
        return None;
    }
    let git = |a: &ProcInfo| {
        let n = starts::name_of(a);
        n == "git" || n.starts_with("git-")
    };
    if exe.contains(".git/hooks/") && above.first().is_some_and(git) {
        return None;
    }
    let runs = |a: &ProcInfo| one_of(&[starts::name_of(a)], RUNTIMES);
    if above.iter().any(runs) && built_there(file, host.exists) {
        return None;
    }
    // People build and try things in their own homes. A hidden directory is
    // another matter, but for those where tools for developers live.
    let home = place(&["/home/", "/root/"]);
    let tools = [
        "/.cargo/",
        "/.rustup/",
        "/.local/",
        "/.npm",
        "/.nvm/",
        "/.vscode",
        "/.cursor",
        "/.pyenv/",
        "/.rbenv/",
        "/.cache/",
        "/.venv",
        "/.asdf/",
        "/.bun/",
        "/.deno/",
        "/.dotnet/",
        "/.sdkman/",
        "/.gradle/",
        "/.config/",
        "/.claude",
        "/.windsurf",
        "/.pub-cache/",
        "/.volta/",
        "/.linuxbrew/",
        "/.nix-profile/",
        "/.oh-my-zsh/",
        "/.terraform",
        "/.docker/",
        "/.pulumi/",
        "/.rvm/",
        "/.krew/",
    ];
    let hidden = exe.contains("/.") && !tools.iter().any(|t| exe.contains(t));
    // The first step of building something from its source.
    let configures = || {
        let source = [
            "configure.ac",
            "configure.in",
            "Makefile.in",
            "Makefile.am",
            "config.guess",
            "auto",
        ];
        let by_shell = |a: &ProcInfo| procs::is_shell(&starts::name_of(a));
        exe_name(file) == "configure"
            && above.first().is_none_or(by_shell)
            && source.iter().any(|f| (host.exists)(&dir.join(f)))
    };
    // `make check`: gone too soon to be known who started it.
    let tried = || {
        let makes = PROJECT
            .iter()
            .chain(&["Makefile", "configure", "build.ninja"]);
        above.is_empty() && makes.into_iter().any(|f| (host.exists)(&dir.join(f)))
    };
    let severity = if !hidden && (home || configures() || tried()) {
        Severity::Low
    } else {
        Severity::Medium
    };
    // After an update nearly every program there is new, and what is started
    // from it is looked up once for each time it was written. Of one that no
    // package has, `fim.program_changed` tells too: unless it is gone by then.
    let systems = programs::PROGRAM_DIRS
        .iter()
        .any(|d| dir == Path::new("/").join(d));
    let first = match systems {
        true => own.learn(format!("{} {}", written, exe)),
        false => seen.learn(without_numbers(exe)),
    };
    if !first {
        return None;
    }
    let what = match systems {
        true => "lies in a directory of the system",
        false => "does not lie where packages put their programs",
    };
    let by = above.first();
    Some(Held {
        finding: procs::base(NEW_PROGRAM_RULE, severity, format!("A program was started right after it was put on this host: {}", exe), p)
            .key(exe)
            .detail(format!("{} was written {} seconds before it was started, and {}. Intruders bring their tools along like this. So do installers and deployments: each program is reported once.", exe, now.saturating_sub(written), what))
            .ev("written", crate::util::timestamp(written))
            .ev("started_by", by.map(|a| crate::util::clip(&a.cmdline, 300)).unwrap_or_default()),
        file: file.to_path_buf(),
        kind: ask::Kind::Started,
        told: false,
    })
}

/// The programs that had just been written when they were started: which
/// process, from where, and when it was written. Many are gone again, or have
/// another name, when the next look comes.
static NOTED: Mutex<VecDeque<(u32, PathBuf, u64)>> = Mutex::new(VecDeque::new());

/// Called as soon as a start is heard.
#[cfg(target_os = "linux")]
pub fn note(pid: u32, file: &Path, runs: &places::Quick) {
    let gone = runs.born.filter(|_| runs.links == 0);
    let written = gone.unwrap_or(runs.ctime.0).max(0) as u64;
    if tripvex_common::now().saturating_sub(written) > FRESH || !places::same_root(pid) {
        return;
    }
    let mut n = NOTED.lock().unwrap_or_else(|e| e.into_inner());
    if n.len() >= 512 {
        n.pop_front();
    }
    n.push_back((pid, file.to_path_buf(), written));
}

/// When this file was last changed, and whether it is the one the process
/// sees: a container has other files by the same names. Of one that is gone
/// again, while the program runs on: when it was made, or when it went.
fn written_at(file: &Path, pid: u32) -> Written {
    let noted = NOTED.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(n) = noted.iter().rev().find(|n| n.0 == pid && n.1 == file) {
        return Some((n.2, true));
    }
    drop(noted);
    #[cfg(unix)]
    {
        use places::{at_once, held, same_root};
        let there = held(file).ok().and_then(|h| h.quick());
        let there = there.filter(|f| f.is_file());
        let at = match there {
            Some(f) => f.ctime.0,
            None => {
                let runs = at_once(Path::new(&format!("/proc/{}/exe", pid)))?;
                let born = runs.born.unwrap_or(runs.ctime.0);
                runs.is_file().then_some(born)?
            }
        };
        Some((at.max(0) as u64, same_root(pid)))
    }
    #[cfg(not(unix))]
    {
        let _ = (file, pid);
        None
    }
}

#[derive(Default)]
pub struct Fresh {
    /// The processes one was reported of: an installer can put a program in
    /// two places and become one after the other.
    told: VecDeque<(u32, u64)>,
    own: Book,
}

impl Fresh {
    pub fn judge<'a>(
        &mut self,
        started: impl Iterator<Item = &'a Captured>,
        seen: &mut Book,
    ) -> Vec<Held> {
        let now = tripvex_common::now();
        // Only where that cannot take long.
        let places = OnceCell::new();
        let near = |f: &Path| places.get_or_init(Places::now).near(Path::new("/"), f);
        let host = Host {
            written: &|f, pid| near(f).then(|| written_at(f, pid)).flatten(),
            exists: &|f| near(f) && places::exists(f),
        };
        let own = &mut self.own;
        let found = started.filter_map(|c| {
            let new = new_program(c, now, &host, seen, own)?;
            Some(((c.p.pid, c.p.start), new))
        });
        let found = found.collect();
        self.once_each(found)
    }

    fn once_each(&mut self, found: Vec<((u32, u64), Held)>) -> Vec<Held> {
        let mut out = Vec::new();
        for (id, new) in found {
            if id.1 != 0 {
                if self.told.contains(&id) {
                    continue;
                }
                if self.told.len() >= 256 {
                    self.told.pop_front();
                }
                self.told.push_back(id);
            }
            out.push(new);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::super::starts::tests::p;
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn started(p: ProcInfo, above: &[ProcInfo]) -> Captured {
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

    /// Started 5 seconds after it was written, on a host with these files.
    fn rated(exe: &str, above: &[ProcInfo], files: &[&str]) -> Option<Severity> {
        let host = Host {
            written: &|_, _| Some((NOW - 5, true)),
            exists: &|f| files.iter().any(|x| Path::new(x) == f),
        };
        let c = started(p(100, 40, exe, exe), above);
        Some(new(&c, &host)?.finding.severity)
    }

    fn new(c: &Captured, host: &Host) -> Option<Held> {
        new_program(c, NOW, host, &mut Book::default(), &mut Book::default())
    }

    fn by(exe: &str, cmd: &str) -> Vec<ProcInfo> {
        vec![p(40, 1, exe, cmd)]
    }

    #[test]
    fn a_name_like_that_of_a_deleted_file() {
        for (there, key) in [(true, "/opt/x/run (deleted)"), (false, "/opt/x/run")] {
            let host = Host {
                written: &|f, _| (f == Path::new(key)).then_some((NOW - 5, true)),
                exists: &|_| there,
            };
            let c = started(p(100, 40, "/opt/x/run (deleted)", "run"), &[]);
            let title = new(&c, &host).unwrap().finding.title;
            assert!(title.ends_with(key), "{}", title);
        }
    }

    #[test]
    fn what_a_build_starts() {
        for (exe, cmd) in [
            ("/usr/bin/make", "make check"),
            ("/usr/bin/x86_64-linux-gnu-gcc-12", "gcc x.c"),
            ("/usr/bin/node-18", "node /usr/bin/npm install"),
            ("/usr/bin/node-18", "npm install esbuild"),
            ("/usr/bin/node", "npm run build"),
            (
                "/usr/bin/node",
                "node /usr/lib/node_modules/npm/bin/npm-cli.js ci",
            ),
            ("/usr/bin/node", "node /usr/share/yarn/bin/yarn.js build"),
            ("/usr/bin/python3.12", "python3 -m pip install x"),
            (
                "/usr/bin/python3.12",
                "/usr/bin/python3 /usr/bin/pip3 install x",
            ),
            (
                "/usr/bin/python3.12",
                "/usr/bin/python3 /usr/bin/dnf install x",
            ),
            ("/usr/bin/python3.6", "python3 setup.py build"),
            ("/usr/bin/dash", "/bin/sh ./configure --prefix=/usr"),
            ("/usr/bin/dash", "/bin/sh -e ./configure"),
            (
                "/usr/lib/jvm/java-17/bin/java",
                "java -cp x org.gradle.launcher.daemon.bootstrap.GradleDaemon",
            ),
            (
                "/usr/bin/java",
                "java -classpath /usr/share/maven/boot/plexus-classworlds-2.x.jar x",
            ),
            ("/usr/share/dotnet/dotnet", "dotnet build -c Release"),
            ("/usr/bin/dpkg", "dpkg -i x.deb"),
        ] {
            let r = rated("/srv/x/tool", &by(exe, cmd), &[]);
            assert_eq!(r, None, "{}", cmd);
        }
    }

    #[test]
    fn what_a_server_drops_and_starts() {
        for (exe, cmd) in [
            ("/usr/bin/node", "node /opt/app/server.js"),
            (
                "/usr/bin/dash",
                "sh -c apt-get install -y curl; /srv/x/tool",
            ),
            ("/usr/bin/bash", "bash -ec make --version; /srv/x/tool"),
            ("/usr/bin/node-18", "node server.js"),
            ("/usr/bin/node", "npm start"),
            ("/usr/bin/node", "node /usr/bin/yarn run start"),
            ("/usr/bin/java", "java -jar /opt/app/app.jar"),
            ("/usr/share/dotnet/dotnet", "dotnet /opt/app/App.dll"),
            (
                "/usr/bin/python3.11",
                "/usr/bin/python3 /usr/bin/gunicorn app:app",
            ),
            ("/usr/bin/bash", "-bash"),
            ("/memfd:x/make (deleted)", "make"),
            ("/memfd:runc_cloned:/proc/self/exe (deleted)", "runc init"),
            ("/memfd:dpkg", "dpkg -i x"),
        ] {
            let a = by(exe, cmd);
            // (An application comes with its package.json.)
            let files = ["/opt/app/package.json", "/opt/app/pom.xml"];
            let r = |exe: &str| rated(exe, &a, &files);
            let medium = Some(Severity::Medium);
            assert_eq!(r("/opt/app/helper"), medium, "{}", cmd);
            assert_eq!(r("/opt/app/bin/helper"), medium, "{}", cmd);
            assert_eq!(r("/opt/app/.x/kworker"), medium, "{}", cmd);
            assert_eq!(r("/opt/app/node_modules/.x/k"), medium, "{}", cmd);
            if exe.ends_with("sh") || exe.starts_with("/memfd:") {
                continue;
            }
            // It was just built.
            for built in [
                "/opt/app/node_modules/esbuild/bin/esbuild",
                "/opt/app/node_modules/.bin/esbuild",
                "/opt/app/target/release/x",
                "/opt/app/bin/Debug/net8.0/App",
            ] {
                assert_eq!(r(built), None, "{} {}", cmd, built);
            }
            assert_eq!(rated("/opt/x/target/x", &a, &files), medium);
        }
    }

    #[test]
    fn packages_and_their_scripts() {
        let script = "/var/lib/dpkg/info/cron.postrm";
        assert_eq!(rated(script, &[], &[]), None);
        for (exe, cmd) in [
            ("/usr/bin/dpkg", "/usr/bin/dpkg --configure -a"),
            (
                "/usr/bin/perl",
                "/usr/bin/perl -w /usr/sbin/dpkg-reconfigure tzdata",
            ),
            (
                "/usr/bin/perl",
                "/usr/bin/perl -w /usr/share/debconf/frontend /usr/sbin/dpkg-reconfigure tzdata",
            ),
        ] {
            assert_eq!(rated(script, &by(exe, cmd), &[]), None, "{}", cmd);
        }
        let bash = by("/usr/bin/bash", "-bash");
        let medium = Some(Severity::Medium);
        assert_eq!(rated(script, &bash, &[]), medium);
        assert_eq!(rated("/lib/apk/exec/a.post-install", &[], &[]), None);
        assert_eq!(rated("/opt/x/y", &[], &[]), medium);
    }

    #[test]
    fn hooks_sources_and_homes() {
        let bash = by("/usr/bin/bash", "-bash");
        let git = by("/usr/bin/git", "git commit -m x");
        let hook = "/srv/x/.git/hooks/pre-commit";
        let (low, medium) = (Some(Severity::Low), Some(Severity::Medium));
        assert_eq!(rated(hook, &git, &[]), None);
        assert_eq!(rated(hook, &bash, &[]), medium);
        assert_eq!(rated("/srv/x/tool", &git, &[]), medium);
        let configure = "/usr/local/src/foo-1.2/configure";
        let source = ["/usr/local/src/foo-1.2/Makefile.in"];
        assert_eq!(rated(configure, &bash, &source), low);
        assert_eq!(rated(configure, &bash, &[]), medium);
        let php = by("/usr/sbin/php-fpm8.2", "php-fpm: pool www");
        assert_eq!(rated(configure, &php, &source), medium);
        let foo = "/usr/local/src/foo-1.2/foo";
        let made = ["/usr/local/src/foo-1.2/Makefile"];
        assert_eq!(rated(foo, &[], &made), low);
        assert_eq!(rated(foo, &[], &[]), medium);
        assert_eq!(rated(foo, &php, &made), medium);
        for (exe, want) in [
            ("/root/proj/a.out", low),
            ("/home/ann/proj/a.out", low),
            ("/root/.x/a.out", medium),
            ("/home/ann/.x/a.out", medium),
            ("/srv/a.out", medium),
            ("/tmp/a.out", None),
            ("/usr/bin/x", medium),
            ("/run/x", medium),
            ("/run/docker/x", None),
        ] {
            assert_eq!(rated(exe, &bash, &[]), want, "{}", exe);
        }
    }

    #[test]
    fn each_once() {
        let host = Host {
            written: &|_, _| Some((NOW - 5, true)),
            exists: &|_| false,
        };
        let mut b = Book::default();
        let mut new = |pid: u32, exe: &str| {
            let c = started(p(pid, 40, exe, exe), &by("/usr/bin/bash", "-bash"));
            new_program(&c, NOW, &host, &mut b, &mut Book::default())
                .map(|h| ((pid, u64::from(pid)), h))
        };
        let mut f = Fresh::default();
        let two = [new(7, "/srv/a/esbuild"), new(7, "/srv/b/esbuild")];
        assert_eq!(f.once_each(two.into_iter().flatten().collect()).len(), 1);
        assert!(new(8, "/srv/b/esbuild").is_none(), "learned all the same");
        let one: Vec<_> = new(8, "/srv/releases/a3f9c1e/app").into_iter().collect();
        assert_eq!(f.once_each(one).len(), 1);
        assert!(new(9, "/srv/releases/b71d0aa/app").is_none());
        assert!(new(9, "/srv/releases/b71d0aa/tool").is_some());
        for i in 0..1000 {
            let one = new(
                10_000 + i,
                &format!("/srv/{}/x", "y".repeat(i as usize + 1)),
            );
            f.once_each(one.into_iter().collect());
        }
        assert_eq!(f.told.len(), 256);
        // Long there already.
        let old = Host {
            written: &|_, _| Some((NOW - 2 * FRESH, true)),
            ..host
        };
        let c = started(p(9, 40, "/srv/z", "z"), &[]);
        assert!(self::new(&c, &old).is_none());
    }

    #[test]
    fn programs_of_the_system() {
        let at = std::cell::Cell::new(NOW - 5);
        let host = Host {
            written: &|_, _| Some((at.get(), true)),
            exists: &|_| true,
        };
        let (mut seen, mut own) = (Book::default(), Book::default());
        let mut told = |exe: &str| {
            let c = started(p(100, 40, exe, exe), &by("/usr/bin/bash", "-bash"));
            new_program(&c, NOW, &host, &mut seen, &mut own).is_some()
        };
        assert!(told("/usr/bin/who") && !told("/usr/bin/who"));
        // Written again: looked up again.
        at.set(NOW - 2);
        assert!(told("/usr/bin/who") && !told("/usr/bin/who"));
        assert!(told("/usr/local/bin/x"));
        at.set(NOW - 1);
        assert!(!told("/usr/local/bin/x"));
    }

    #[cfg(unix)]
    #[test]
    fn a_program_that_was_just_written() {
        let d = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let f = d.join(format!("tripvex-new-{}", std::process::id()));
        std::fs::write(&f, "x").unwrap();
        let (written, shown) = written_at(&f, std::process::id()).unwrap();
        assert!(shown && written.abs_diff(tripvex_common::now()) < 60);
        assert!(written_at(&d.join("no"), 0).is_none());
        std::fs::remove_file(&f).unwrap();
    }
}
