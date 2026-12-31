//! Files that run something by themselves: at login, when a package is
//! installed, when the network comes up. `detect::fim` watches them, with the
//! list below, and what it finds is then looked at a little closer. (More
//! such files, where that is not enough, are in `startup`.)

use super::ask::{Held, Kind};
use super::{commands, places};
use crate::detect::fim::Watch;
use crate::packages::Packages;
use std::collections::BTreeSet;
use std::path::Path;
use tripvex_common::{Finding, Severity};

pub const RULE: &str = "fim.run_hook";
pub const PROFILE_RULE: &str = "fim.shell_profile";

const GENERATOR: &str = "systemd generator (runs at every boot or login)";
const NEEDRESTART: &str = "script that runs after an update";

/// (path, what it is). Only what runs by itself, as root or for everyone.
const HOOKS: &[(&str, &str)] = &[
    (
        "/etc/update-motd.d",
        "message of the day script (runs as root at every login)",
    ),
    ("/etc/apt/apt.conf", "apt configuration (can run commands)"),
    (
        "/etc/apt/apt.conf.d",
        "apt configuration (can run commands)",
    ),
    (
        "/etc/dpkg/dpkg.cfg",
        "dpkg configuration (can run commands)",
    ),
    (
        "/etc/dpkg/dpkg.cfg.d",
        "dpkg configuration (can run commands)",
    ),
    ("/etc/yum/pluginconf.d", "yum plugin configuration"),
    ("/usr/lib/yum-plugins", "yum plugin"),
    ("/etc/dnf/plugins", "dnf plugin configuration"),
    ("/etc/dnf/libdnf5-plugins", "dnf plugin configuration"),
    (
        "/etc/dnf/libdnf5-plugins/actions.d",
        "dnf action (runs with every installation)",
    ),
    ("/etc/pacman.d/hooks", "pacman hook"),
    ("/usr/share/libalpm/hooks", "pacman hook"),
    ("/etc/apk/commit_hooks.d", "apk hook"),
    ("/lib/apk/exec", "apk script"),
    (
        "/etc/logrotate.conf",
        "logrotate configuration (can run commands)",
    ),
    (
        "/etc/logrotate.d",
        "logrotate configuration (can run commands)",
    ),
    ("/etc/cron.hourly", "hourly job"),
    ("/etc/cron.daily", "daily job"),
    ("/etc/cron.weekly", "weekly job"),
    ("/etc/cron.monthly", "monthly job"),
    ("/etc/cron.yearly", "yearly job"),
    ("/etc/periodic/15min", "scheduled job"),
    ("/etc/periodic/hourly", "hourly job"),
    ("/etc/periodic/daily", "daily job"),
    ("/etc/periodic/weekly", "weekly job"),
    ("/etc/periodic/monthly", "monthly job"),
    ("/etc/anacrontab", "scheduled jobs"),
    ("/var/spool/at", "job of the 'at' command"),
    ("/var/spool/cron/atjobs", "job of the 'at' command"),
    (
        "/etc/network/interfaces",
        "network configuration (can run commands)",
    ),
    (
        "/etc/network/interfaces.d",
        "network configuration (can run commands)",
    ),
    ("/etc/network/if-up.d", "network script"),
    ("/etc/network/if-down.d", "network script"),
    ("/etc/network/if-pre-up.d", "network script"),
    ("/etc/network/if-post-down.d", "network script"),
    ("/sbin/ifup-local", "network script"),
    ("/etc/NetworkManager/dispatcher.d", "network script"),
    (
        "/etc/NetworkManager/dispatcher.d/pre-up.d",
        "network script",
    ),
    (
        "/etc/NetworkManager/dispatcher.d/pre-down.d",
        "network script",
    ),
    (
        "/etc/NetworkManager/dispatcher.d/no-wait.d",
        "network script",
    ),
    ("/etc/networkd-dispatcher/routable.d", "network script"),
    ("/etc/networkd-dispatcher/configured.d", "network script"),
    ("/etc/networkd-dispatcher/carrier.d", "network script"),
    ("/etc/dhcp/dhclient-enter-hooks.d", "network script"),
    ("/etc/dhcp/dhclient-exit-hooks.d", "network script"),
    ("/etc/dhcp/dhclient-enter-hooks", "network script"),
    ("/etc/dhcp/dhclient-exit-hooks", "network script"),
    ("/etc/ppp/ip-up.d", "network script"),
    ("/etc/udev/rules.d", "device rule (can run commands)"),
    ("/usr/lib/udev/rules.d", "device rule (can run commands)"),
    ("/lib/udev/rules.d", "device rule (can run commands)"),
    ("/etc/modules", "kernel modules to load"),
    ("/etc/modules-load.d", "kernel modules to load"),
    (
        "/etc/modprobe.d",
        "kernel module configuration (can run commands)",
    ),
    (
        "/etc/modprobe.conf",
        "kernel module configuration (can run commands)",
    ),
    ("/etc/systemd/user", "systemd unit for every user"),
    ("/usr/lib/systemd/system", "systemd unit"),
    ("/lib/systemd/system", "systemd unit"),
    ("/usr/lib/systemd/user", "systemd unit for every user"),
    ("/usr/local/lib/systemd/system", "systemd unit"),
    (
        "/etc/systemd/system-generators",
        "systemd generator (runs at every boot)",
    ),
    (
        "/usr/local/lib/systemd/system-generators",
        "systemd generator (runs at every boot)",
    ),
    (
        "/usr/lib/systemd/system-generators",
        "systemd generator (runs at every boot)",
    ),
    ("/run/systemd/system-generators", GENERATOR),
    ("/etc/systemd/user-generators", GENERATOR),
    ("/usr/local/lib/systemd/user-generators", GENERATOR),
    ("/usr/lib/systemd/user-generators", GENERATOR),
    ("/etc/systemd/system-environment-generators", GENERATOR),
    (
        "/usr/local/lib/systemd/system-environment-generators",
        GENERATOR,
    ),
    ("/usr/lib/systemd/system-environment-generators", GENERATOR),
    ("/etc/systemd/user-environment-generators", GENERATOR),
    (
        "/usr/local/lib/systemd/user-environment-generators",
        GENERATOR,
    ),
    ("/usr/lib/systemd/user-environment-generators", GENERATOR),
    (
        "/usr/lib/systemd/system-sleep",
        "script that runs before and after sleep",
    ),
    (
        "/usr/lib/systemd/system-shutdown",
        "script that runs at shutdown",
    ),
    ("/etc/tmpfiles.d", "files created at boot"),
    ("/root/.config/systemd/user", "root's own systemd unit"),
    ("/root/.local/share/systemd/user", "root's own systemd unit"),
    ("/etc/xdg/systemd/user", "systemd unit for every user"),
    ("/etc/needrestart/hook.d", NEEDRESTART),
    ("/etc/needrestart/notify.d", NEEDRESTART),
    ("/etc/needrestart/restart.d", NEEDRESTART),
    (
        "/etc/X11/Xsession.d",
        "script that runs with every desktop session",
    ),
    (
        "/etc/X11/xinit/xinitrc.d",
        "script that runs with every desktop session",
    ),
    (
        "/etc/xdg/autostart",
        "program started with every desktop session",
    ),
    ("/etc/environment", "environment of every session"),
    ("/etc/security/pam_env.conf", "environment of every session"),
    ("/etc/inittab", "boot configuration"),
    ("/etc/init", "boot job (upstart)"),
    ("/etc/rc.d/rc.local", "boot script"),
    ("/etc/rc.d/init.d", "init script"),
    ("/etc/local.d", "boot script"),
    ("/etc/initramfs-tools/hooks", "boot image script"),
    (
        "/etc/initramfs-tools/scripts/init-premount",
        "boot image script",
    ),
    (
        "/etc/initramfs-tools/scripts/local-top",
        "boot image script",
    ),
    (
        "/etc/initramfs-tools/scripts/init-bottom",
        "boot image script",
    ),
    ("/etc/dracut.conf.d", "boot image configuration"),
    (
        "/etc/kernel/postinst.d",
        "script that runs after a kernel update",
    ),
    (
        "/etc/kernel/install.d",
        "script that runs after a kernel update",
    ),
    ("/etc/grub.d", "boot loader script"),
    ("/etc/ssh/sshrc", "script that runs at every SSH login"),
    (
        "/etc/sudo.conf",
        "sudo configuration (names libraries that sudo loads as root)",
    ),
    (
        "/etc/polkit-1/rules.d",
        "polkit rule (decides who may do what root does)",
    ),
    (
        "/var/lib/cloud/scripts/per-boot",
        "boot script (cloud-init)",
    ),
    ("/etc/git", "git configuration for everyone"),
    (
        "/etc/gitconfig",
        "git configuration for everyone (can run commands)",
    ),
    (
        "/etc/bash_completion.d",
        "script that every interactive bash can load",
    ),
];

/// Files a shell reads for everyone, besides those `detect::fim` always
/// watches.
const SHELL: &[&str] = &[
    "/etc/zshrc",
    "/etc/zshenv",
    "/etc/zprofile",
    "/etc/zlogin",
    "/etc/zlogout",
    "/etc/zsh/zshrc",
    "/etc/zsh/zshenv",
    "/etc/zsh/zprofile",
    "/etc/zsh/zlogin",
    "/etc/zsh/zlogout",
    "/etc/csh.cshrc",
    "/etc/csh.login",
    "/etc/csh.logout",
    "/etc/fish/config.fish",
    "/etc/fish/conf.d",
    "/usr/share/fish/vendor_conf.d",
    "/etc/bash_profile",
    "/etc/bash.bash_logout",
    "/etc/skel",
];
/// And those in each home. (`startup` looks at those of users.)
pub const DOTFILES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".bash_aliases",
    ".bash_logout",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".login",
    ".logout",
    ".cshrc",
    ".tcshrc",
    ".kshrc",
    ".ssh/rc",
    ".config/fish/config.fish",
    ".pam_environment",
    ".xprofile",
    ".xsessionrc",
];

/// What the extended profile watches on top of `fim::default_watches`.
pub fn watches() -> Vec<Watch> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
    let watch = |path: String, rule, severity, what| Watch {
        path,
        rule,
        severity,
        what,
    };
    // (One place where /lib leads to /usr/lib, and /etc/xdg/systemd/user to
    // /etc/systemd/user.)
    let twice = |p: &str| {
        p.starts_with("/lib/") && Path::new("/lib").is_symlink()
            || p.starts_with("/etc/xdg/systemd/") && Path::new(p).is_symlink()
    };
    let mut out: Vec<Watch> = HOOKS
        .iter()
        .filter(|(p, _)| !twice(p))
        .map(|(p, what)| watch(p.to_string(), RULE, Severity::Medium, *what))
        .collect();
    for p in SHELL {
        out.push(watch(
            p.to_string(),
            PROFILE_RULE,
            Severity::Medium,
            "system shell profile",
        ));
    }
    for f in DOTFILES.iter().chain(&[".bashrc.d", ".config/fish/conf.d"]) {
        out.push(watch(
            format!("/root/{}", f),
            PROFILE_RULE,
            Severity::Medium,
            "root's shell start-up file",
        ));
    }
    out
}

pub const USERS: &str = "user's shell start-up file";
pub const RUNS_NOTHING: &str =
    "It leads to /dev/null, so it runs nothing: that is how a unit or a hook is switched off, by an administrator or a package. Check that nothing you need was meant.";

/// So much of a file is looked through.
const MAX_FILE: u64 = 1 << 20;

/// Files that programs of packages write or change, so no package has their
/// content on record.
fn generated(path: &str) -> bool {
    matches!(
        path,
        "/etc/modules" | "/etc/modules-load.d/modules.conf" | "/etc/network/interfaces"
    ) || path.starts_with("/etc/apt/apt.conf.d/") && path.contains("autoremove")
}

/// Is a package manager at work, or was it until a moment ago?
pub(super) fn packages_changing() -> bool {
    let just = |p: &str| {
        let m = std::fs::metadata(p).and_then(|m| m.modified());
        m.is_ok_and(|t| t.elapsed().map_or(true, |e| e.as_secs() < 120))
    };
    [
        "/var/lib/dpkg/status",
        "/var/lib/dpkg/lock-frontend",
        "/lib/apk/db/installed",
        "/var/lib/pacman/local",
        "/var/lib/rpm/rpmdb.sqlite",
        "/usr/lib/sysimage/rpm/rpmdb.sqlite",
        "/var/lib/rpm/Packages",
        "/var/lib/rpm/rpmdb.sqlite-wal",
    ]
    .iter()
    .any(|p| just(p))
        || (Packages::here().busy)()
}

/// The counter of the `at` command, and the job it is running: that was there
/// before under its own name.
fn no_job(path: &str) -> bool {
    path.strip_prefix("/var/spool/cron/atjobs/")
        .or_else(|| path.strip_prefix("/var/spool/at/"))
        .is_some_and(|n| n == ".SEQ" || n.starts_with('='))
}

/// Look at what the integrity monitor found, and take out what a package
/// manager is to be asked about first.
pub fn sort_out(found: &mut Vec<Finding>, held: &mut Vec<Held>) {
    sort_out_with(found, held, &packages_changing)
}

fn sort_out_with(
    found: &mut Vec<Finding>,
    held: &mut Vec<Held>,
    packages_changing: &dyn Fn() -> bool,
) {
    let mut keep = Vec::with_capacity(found.len());
    let mut off = Vec::new();
    let path_of = |f: &Finding| f.evidence.get("path").cloned().unwrap_or_default();
    // Directories of drop-ins whose files are reported themselves.
    let dirs: BTreeSet<String> = found
        .iter()
        .filter(|f| f.rule == RULE)
        .filter_map(|f| Some(path_of(f).rsplit_once('/')?.0.to_string()))
        .filter(|d| d.ends_with(".d") && d.contains("/systemd/"))
        .collect();
    for mut f in std::mem::take(found) {
        let path = path_of(&f);
        // (What root changes in its own home, no package brought.)
        let at_home = path.starts_with("/root/") || path.starts_with("/home/");
        let asks = f.rule == RULE && !path.starts_with("/var/lib/dpkg/info/")
            || f.rule == PROFILE_RULE && !at_home;
        if !asks {
            if f.rule == PROFILE_RULE {
                let text = places::read_system(Path::new(&path), MAX_FILE).unwrap_or_default();
                if let Some(why) = commands::suspicious(&commands::text_of(&text)) {
                    f.detail = format!("{} Look at this one: {}.", f.detail, why);
                }
            }
            keep.push(f);
            continue;
        }
        if no_job(&path) || dirs.contains(&path) {
            continue;
        }
        let deleted = f.evidence.get("change").is_some_and(|c| c == "deleted");
        let there = std::fs::symlink_metadata(&path).is_ok();
        // A package is being unpacked: these files are there until it is
        // set up.
        let unpacked = [".dpkg-", ".ucf-", ".rpm"]
            .iter()
            .any(|e| path.rsplit('/').next().unwrap_or("").contains(e));
        if leftover(&path) && (deleted || !there || unpacked && packages_changing()) {
            continue;
        }
        if unpacking(&path) && (deleted || !there) {
            continue;
        }
        if deleted {
            // One less thing that runs by itself.
            f.severity = f.severity.min(Severity::Low);
            keep.push(f);
            continue;
        }
        let real = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone().into());
        if real == Path::new("/dev/null") {
            // (No package has a content on record for it, and there is none.)
            f.severity = f.severity.min(Severity::Low);
            f.detail = RUNS_NOTHING.into();
            off.push(f);
            continue;
        }
        if real.is_dir() || leftover(&path) {
            f.severity = f.severity.min(Severity::Low);
            keep.push(f);
            continue;
        }
        if let Some(text) = places::read_system(&real, MAX_FILE) {
            let text = commands::text_of(&text);
            let odd = commands::suspicious(&text);
            let runs = commands::commands(&path, &text);
            if runs.as_ref().is_some_and(Vec::is_empty) && odd.is_none() {
                f.severity = f.severity.min(Severity::Low);
                f.detail += " Nothing in it runs a command.";
            } else if generated(&path)
                && odd.is_none()
                && !runs
                    .iter()
                    .flatten()
                    .any(|l| commands::odd_command(l).is_some())
                && packages_changing()
            {
                f.severity = f.severity.min(Severity::Low);
                f.detail +=
                    " Packages write this file themselves, and one was just installed or updated.";
            }
            if let Some(why) = odd {
                f.detail = format!("{} Look at this one: {}.", f.detail, why);
            }
        }
        held.push(Held {
            finding: f,
            file: real,
            kind: Kind::Hook,
            told: false,
        });
    }
    keep.extend(switched_off(off));
    *found = keep;
}

/// A package can switch off several units at once: that is one report.
fn switched_off(mut off: Vec<Finding>) -> Option<Finding> {
    let names: Vec<String> = off
        .iter()
        .filter_map(|f| f.evidence.get("path").cloned())
        .collect();
    let mut f = (!off.is_empty()).then(|| off.swap_remove(0))?;
    if names.len() > 1 {
        f.title = format!("{} (+{} more)", f.title, names.len() - 1);
        f.key = format!("{}|and {} more", f.key, names.len() - 1);
        f = f.ev("files", crate::util::clip(&names.join(", "), 2000));
    }
    Some(f)
}

/// What package managers and editors put aside, which nothing runs.
pub fn leftover(path: &str) -> bool {
    // (Here systemd runs whatever there is.)
    if path.contains("/systemd/")
        && ["-generators/", "/system-sleep/", "/system-shutdown/"]
            .iter()
            .any(|d| path.contains(d))
    {
        return false;
    }
    [
        ".dpkg-new",
        ".dpkg-old",
        ".dpkg-dist",
        ".dpkg-tmp",
        ".dpkg-bak",
        ".dpkg-remove",
        ".ucf-dist",
        ".ucf-new",
        ".ucf-old",
        ".rpmnew",
        ".rpmsave",
        ".rpmorig",
        ".pacnew",
        ".pacsave",
        ".apk-new",
        ".swp",
        "~",
    ]
    .iter()
    .any(|e| path.ends_with(e))
        || path.contains(".#")
}

/// The name a file has while rpm or apk unpacks it, and scripts that apk puts
/// there for one run. Some programs would read a file of such a name, so one
/// that stays is looked at like any other.
fn unpacking(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or("");
    let rpm = name
        .rsplit_once(';')
        .is_some_and(|(_, n)| n.len() == 8 && n.bytes().all(|b| b.is_ascii_hexdigit()));
    rpm || name.starts_with(".apk.") || path.starts_with("/lib/apk/exec/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(rule: &str, path: &str, change: &str) -> Finding {
        Finding::new(rule, Severity::Medium, "apt configuration created")
            .ev("path", path)
            .ev("change", change)
    }

    fn sorted(f: Vec<Finding>, busy: bool) -> (Vec<Finding>, Vec<Held>) {
        let (mut f, mut held) = (f, Vec::new());
        sort_out_with(&mut f, &mut held, &|| busy);
        (f, held)
    }

    #[test]
    fn a_new_hook_waits_for_the_package_manager_and_a_deleted_one_is_nothing() {
        let (f, held) = sorted(
            vec![
                found(RULE, "/nowhere/99x", "created"),
                found(RULE, "/nowhere/98x", "deleted"),
                found(RULE, "/nowhere/97x.dpkg-new", "created"),
                found(RULE, "/nowhere/97x.dpkg-new", "deleted"),
                found(PROFILE_RULE, "/etc/nowhere/zshrc", "created"),
                found(PROFILE_RULE, "/etc/nowhere/.bashrc.dpkg-new", "created"),
                found(PROFILE_RULE, "/root/.nowhere", "created"),
                found("fim.cron", "/etc/cron.d/x", "created"),
            ],
            false,
        );
        let paths: Vec<&str> = held.iter().map(|h| &*h.finding.evidence["path"]).collect();
        assert_eq!(paths, ["/nowhere/99x", "/etc/nowhere/zshrc"]);
        assert!(held.iter().all(|h| h.finding.severity == Severity::Medium));
        let left: Vec<_> = f
            .iter()
            .map(|f| (&*f.evidence["path"], f.severity))
            .collect();
        assert_eq!(
            left,
            [
                ("/nowhere/98x", Severity::Low),
                ("/root/.nowhere", Severity::Medium),
                ("/etc/cron.d/x", Severity::Medium)
            ]
        );
    }

    #[test]
    fn the_counter_of_at_is_no_job() {
        let at = |n: &str| found(RULE, &format!("/var/spool/cron/atjobs/{}", n), "created");
        let (f, held) = sorted(vec![at(".SEQ"), at("=0000101c"), at("a0000101c")], false);
        assert!(f.is_empty());
        assert_eq!(held.len(), 1);
        assert!(held[0].finding.evidence["path"].ends_with("a0000101c"));
        assert!(!no_job("/etc/cron.d/.SEQ"));
    }

    #[test]
    fn names_that_are_there_while_a_package_is_unpacked() {
        let dir = std::env::temp_dir().join(format!("tvx-unpack-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for n in ["a.service;6b359979", ".apk.6305bc5c"] {
            let gone = format!("/nowhere/{}", n);
            for c in ["created", "deleted"] {
                let (f, held) = sorted(vec![found(RULE, &gone, c)], true);
                assert!(f.is_empty() && held.is_empty(), "{} {}", gone, c);
            }
            // One that stays is looked up.
            let stays = dir.join(n);
            std::fs::write(&stays, "/usr/share/misc/x\n").unwrap();
            let stays = stays.to_string_lossy().into_owned();
            let (f, held) = sorted(vec![found(RULE, &stays, "created")], true);
            assert!(f.is_empty() && held.len() == 1, "{}", stays);
        }
        for n in [
            "/etc/logrotate.d/a;b",
            "/etc/logrotate.d/a;6b35997",
            "/etc/x/apk.1",
        ] {
            assert!(!unpacking(n), "{}", n);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_name_nothing_reads_is_a_leftover_only_where_names_count() {
        for l in [
            "/etc/profile.d/x.sh.rpmnew",
            "/etc/cron.daily/x~",
            "/etc/skel/.bashrc.dpkg-new",
        ] {
            assert!(leftover(l), "{}", l);
        }
        for h in [
            "/etc/systemd/system-generators/x~",
            "/usr/lib/systemd/system-sleep/x.dpkg-old",
            "/etc/cron.daily/x",
        ] {
            assert!(!leftover(h), "{}", h);
        }
    }

    #[cfg(unix)]
    #[test]
    fn what_is_switched_off_runs_nothing() {
        let d = std::env::temp_dir().join(format!("tripvex-hooks-{}", std::process::id()));
        let units = d.join("systemd/system/x.service.d");
        std::fs::create_dir_all(&units).unwrap();
        let p = |n: &str| d.join(n).to_string_lossy().into_owned();
        for n in ["a.service", "b.service"] {
            std::os::unix::fs::symlink("/dev/null", d.join(n)).unwrap();
        }
        std::fs::write(d.join("real"), "true").unwrap();
        std::fs::write(units.join("o.conf"), "[Service]\nExecStart=/x\n").unwrap();
        let (f, held) = sorted(
            vec![
                found(RULE, &p("a.service"), "created"),
                found(RULE, &p("real"), "created"),
                found(RULE, &p("b.service"), "created"),
                found(RULE, &p("systemd/system/x.service.d"), "created"),
                found(RULE, &p("systemd/system/x.service.d/o.conf"), "created"),
            ],
            false,
        );
        // One low finding for both, and the real one alone. The directory is
        // named with the file in it.
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(
            f[0].evidence["files"],
            format!("{}, {}", p("a.service"), p("b.service"))
        );
        let names: Vec<&str> = held.iter().map(|h| &*h.finding.evidence["path"]).collect();
        assert_eq!(names, [p("real"), p("systemd/system/x.service.d/o.conf")]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn files_that_packages_generate() {
        for p in [
            "/etc/apt/apt.conf.d/02autoremove-postgresql",
            "/etc/apt/apt.conf.d/01autoremove-kernels",
            "/etc/modules",
            "/etc/network/interfaces",
        ] {
            assert!(generated(p), "{}", p);
        }
        for p in [
            "/etc/apt/apt.conf.d/99x",
            "/etc/cron.daily/autoremove",
            "/etc/modules-load.d/x.conf",
        ] {
            assert!(!generated(p), "{}", p);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn every_place_is_watched_once() {
        let mut p: Vec<String> = watches().into_iter().map(|w| w.path).collect();
        let n = p.len();
        p.sort();
        p.dedup();
        assert_eq!(p.len(), n);
        let ours = |r: &str| watches().iter().filter(|w| w.rule == r).count();
        assert!(ours(RULE) > 50 && ours(PROFILE_RULE) > 20);
        // Whatever users have is `startup`'s to look at.
        assert!(watches().iter().all(|w| !w.path.contains(['*', '~'])));
    }
}
