//! File integrity monitoring: SHA-256 baselines of security-critical files,
//! directories (persistence locations) and user-defined canaries.

use crate::config::Config;
use crate::state::State;
use excubitor_common::{Finding, Severity};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DIR_ENTRIES: usize = 2000;
const ABSENT: &str = "absent";

#[derive(Clone, Debug)]
pub struct Watch {
    pub path: String,
    pub rule: &'static str,
    pub severity: Severity,
    pub what: &'static str,
}

fn w(path: &str, rule: &'static str, severity: Severity, what: &'static str) -> Watch {
    Watch {
        path: path.to_string(),
        rule,
        severity,
        what,
    }
}

/// Built-in watch list for the current OS.
pub fn default_watches() -> Vec<Watch> {
    use Severity::*;
    let mut v = Vec::new();
    if cfg!(target_os = "linux") {
        v.extend([
            w(
                "/etc/ld.so.preload",
                "fim.ld_preload",
                Critical,
                "dynamic linker preload (classic rootkit hook)",
            ),
            w(
                "/etc/ld.so.conf",
                "fim.ld_preload",
                High,
                "dynamic linker configuration",
            ),
            w(
                "/etc/ld.so.conf.d",
                "fim.ld_preload",
                High,
                "dynamic linker configuration",
            ),
            w(
                "/root/.ssh/authorized_keys",
                "fim.authorized_keys",
                Critical,
                "root SSH authorized keys",
            ),
            w(
                "/root/.ssh/authorized_keys2",
                "fim.authorized_keys",
                Critical,
                "root SSH authorized keys",
            ),
            w(
                "/home/*/.ssh/authorized_keys",
                "fim.authorized_keys",
                Critical,
                "user SSH authorized keys",
            ),
            w("/etc/passwd", "fim.passwd", Medium, "account database"),
            w("/etc/shadow", "fim.shadow", Medium, "password hashes"),
            w("/etc/group", "fim.passwd", Medium, "group database"),
            w("/etc/sudoers", "fim.sudoers", Critical, "sudo policy"),
            w("/etc/sudoers.d", "fim.sudoers", Critical, "sudo policy"),
            w(
                "/etc/ssh/sshd_config",
                "fim.sshd_config",
                High,
                "SSH daemon configuration",
            ),
            w(
                "/etc/ssh/sshd_config.d",
                "fim.sshd_config",
                High,
                "SSH daemon configuration",
            ),
            w("/etc/pam.d", "fim.pam", High, "PAM authentication stack"),
            w("/etc/crontab", "fim.cron", Medium, "system crontab"),
            w("/etc/cron.d", "fim.cron", Medium, "cron jobs"),
            w("/var/spool/cron", "fim.cron", Medium, "user crontabs"),
            w(
                "/var/spool/cron/crontabs",
                "fim.cron",
                Medium,
                "user crontabs",
            ),
            w(
                "/etc/systemd/system",
                "fim.systemd_unit",
                Medium,
                "systemd units",
            ),
            w("/etc/init.d", "fim.init", Medium, "init scripts"),
            w("/etc/rc.local", "fim.init", Medium, "boot script"),
            w(
                "/etc/profile",
                "fim.shell_profile",
                Medium,
                "system shell profile",
            ),
            w(
                "/etc/profile.d",
                "fim.shell_profile",
                Medium,
                "system shell profile",
            ),
            w(
                "/etc/bash.bashrc",
                "fim.shell_profile",
                Medium,
                "system shell profile",
            ),
            w(
                "/etc/bashrc",
                "fim.shell_profile",
                Medium,
                "system shell profile",
            ),
            w("/etc/hosts", "fim.hosts", Low, "hosts file"),
        ]);
        for bin in [
            "sshd", "sudo", "su", "login", "passwd", "bash", "sh", "ps", "netstat", "ls",
        ] {
            for dir in ["/bin", "/sbin", "/usr/bin", "/usr/sbin"] {
                v.push(Watch {
                    path: format!("{}/{}", dir, bin),
                    rule: "fim.system_binary",
                    severity: High,
                    what: "system binary (trojaned binaries hide intruders)",
                });
            }
        }
    } else if cfg!(target_os = "macos") {
        v.extend([
            w("/etc/sudoers", "fim.sudoers", Critical, "sudo policy"),
            w("/etc/sudoers.d", "fim.sudoers", Critical, "sudo policy"),
            w("/etc/pam.d", "fim.pam", High, "PAM authentication stack"),
            w(
                "/etc/ssh/sshd_config",
                "fim.sshd_config",
                High,
                "SSH daemon configuration",
            ),
            w(
                "/var/root/.ssh/authorized_keys",
                "fim.authorized_keys",
                Critical,
                "root SSH authorized keys",
            ),
            w(
                "/Users/*/.ssh/authorized_keys",
                "fim.authorized_keys",
                Critical,
                "user SSH authorized keys",
            ),
            w(
                "/Library/LaunchDaemons",
                "fim.launchd",
                Medium,
                "launch daemons (persistence)",
            ),
            w(
                "/Library/LaunchAgents",
                "fim.launchd",
                Medium,
                "launch agents (persistence)",
            ),
            w(
                "/Users/*/Library/LaunchAgents",
                "fim.launchd",
                Medium,
                "user launch agents (persistence)",
            ),
            w("/etc/hosts", "fim.hosts", Low, "hosts file"),
            w(
                "/etc/zshrc",
                "fim.shell_profile",
                Medium,
                "system shell profile",
            ),
            w(
                "/etc/profile",
                "fim.shell_profile",
                Medium,
                "system shell profile",
            ),
        ]);
    } else if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        v.push(Watch {
            path: format!(r"{}\System32\drivers\etc\hosts", root),
            rule: "fim.hosts",
            severity: Low,
            what: "hosts file",
        });
        v.push(Watch {
            path: format!(r"{}\Microsoft\Windows\Start Menu\Programs\StartUp", pd),
            rule: "fim.startup",
            severity: High,
            what: "all-users startup folder (persistence)",
        });
        v.push(Watch {
            path: format!(r"{}\System32\Tasks", root),
            rule: "fim.scheduled_task",
            severity: Medium,
            what: "scheduled tasks (persistence)",
        });
        for bin in [
            "sethc.exe",
            "utilman.exe",
            "osk.exe",
            "magnify.exe",
            "narrator.exe",
        ] {
            v.push(Watch {
                path: format!(r"{}\System32\{}", root, bin),
                rule: "fim.accessibility_binary",
                severity: High,
                what: "accessibility binary (sticky-keys style logon backdoor)",
            });
        }
    }
    v
}

/// Commands whose output is fingerprinted like a file (Windows autoruns).
fn command_watches() -> Vec<(&'static str, Vec<&'static str>, &'static str)> {
    if cfg!(windows) {
        vec![
            (
                "reg",
                vec![
                    "query",
                    r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
                ],
                "HKLM Run key",
            ),
            (
                "reg",
                vec![
                    "query",
                    r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                ],
                "HKLM RunOnce key",
            ),
            (
                "reg",
                vec![
                    "query",
                    r"HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
                ],
                "HKLM Run key (32-bit)",
            ),
            (
                "reg",
                vec![
                    "query",
                    r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                    "/v",
                    "Userinit",
                ],
                "Winlogon Userinit",
            ),
            (
                "reg",
                vec![
                    "query",
                    r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                    "/v",
                    "Shell",
                ],
                "Winlogon Shell",
            ),
        ]
    } else {
        Vec::new()
    }
}

/// Expand a single `*` path component.
pub fn expand(pattern: &str) -> Vec<PathBuf> {
    let sep = if pattern.contains('\\') && !pattern.contains('/') {
        '\\'
    } else {
        '/'
    };
    let parts: Vec<&str> = pattern.split(sep).collect();
    let Some(idx) = parts.iter().position(|p| *p == "*") else {
        return vec![PathBuf::from(pattern)];
    };
    let head = parts[..idx].join(&sep.to_string());
    let head = if head.is_empty() {
        sep.to_string()
    } else {
        head
    };
    let tail = parts[idx + 1..].join(&sep.to_string());
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&head) {
        for e in rd.flatten().take(MAX_DIR_ENTRIES) {
            let p = if tail.is_empty() {
                e.path()
            } else {
                e.path().join(&tail)
            };
            out.push(p);
        }
    }
    out.sort();
    out
}

/// Content fingerprint of one file, or `absent`.
pub fn fingerprint(path: &Path) -> String {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return ABSENT.to_string(),
    };
    if meta.is_dir() {
        return "dir".to_string();
    }
    if meta.len() > MAX_HASH_BYTES {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        return format!("big:{}:{}", meta.len(), mtime);
    }
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return format!("unreadable:{:?}", e.kind()),
    };
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) => return format!("unreadable:{:?}", e.kind()),
        }
    }
    excubitor_common::hex(&h.finalize())
}

fn change(old: &str, new: &str) -> &'static str {
    if old == ABSENT {
        "created"
    } else if new == ABSENT {
        "deleted"
    } else {
        "modified"
    }
}

fn finding(wt: &Watch, path: &str, old: &str, new: &str) -> Finding {
    let ch = change(old, new);
    Finding::new(wt.rule, wt.severity, format!("{} {}: {}", wt.what, ch, path))
        .key(format!("{}|{}", path, new))
        .detail(format!(
            "The {} at {} was {} since the last check. Unexpected changes here are a common sign of persistence or privilege escalation.",
            wt.what, path, ch
        ))
        .ev("path", path)
        .ev("change", ch)
        .ev("old_sha256", old)
        .ev("new_sha256", new)
}

pub struct Fim {
    watches: Vec<Watch>,
    canaries: Vec<Watch>,
}

impl Fim {
    pub fn new(cfg: &Config) -> Fim {
        let mut watches = if cfg.watch.disable_defaults {
            Vec::new()
        } else {
            default_watches()
        };
        for f in &cfg.watch.files {
            watches.push(Watch {
                path: f.clone(),
                rule: "fim.watched",
                severity: Severity::High,
                what: "watched path",
            });
        }
        let canaries = cfg
            .watch
            .canaries
            .iter()
            .map(|f| Watch {
                path: f.clone(),
                rule: "canary.tripped",
                severity: Severity::Critical,
                what: "canary",
            })
            .collect();
        Fim { watches, canaries }
    }

    /// Canaries are cheap and checked on every pass.
    pub fn scan_canaries(&self, state: &mut State) -> Vec<Finding> {
        let mut out = Vec::new();
        for wt in &self.canaries {
            check_watch(wt, state, &mut out);
        }
        out
    }

    pub fn scan(&self, state: &mut State) -> Vec<Finding> {
        let mut out = Vec::new();
        for wt in &self.watches {
            check_watch(wt, state, &mut out);
        }
        for (prog, args, what) in command_watches() {
            let key = format!("cmd:{} {}", prog, args.join(" "));
            let Some(o) = crate::util::run_cmd(prog, &args, std::time::Duration::from_secs(10))
            else {
                continue;
            };
            let new = if o.ok {
                excubitor_common::sha256_hex(o.stdout.as_bytes())
            } else {
                ABSENT.to_string()
            };
            match state.files.get(&key).cloned() {
                Some(old) if old != new => {
                    out.push(
                        Finding::new("persist.run_key", Severity::High, format!("{} changed", what))
                            .key(format!("{}|{}", key, new))
                            .detail(format!(
                                "The autorun location '{}' changed. Programs listed there start automatically; attackers use it for persistence.",
                                what
                            ))
                            .ev("query", &key[4..])
                            .ev("current", crate::util::clip(o.stdout.trim(), 1500)),
                    );
                    state.files.insert(key, new);
                    state.touch();
                }
                Some(_) => {}
                None => {
                    state.files.insert(key, new);
                    state.touch();
                }
            }
        }
        out
    }
}

fn check_watch(wt: &Watch, state: &mut State, out: &mut Vec<Finding>) {
    for path in expand(&wt.path) {
        if path.is_dir() {
            check_dir(wt, &path, state, out);
        } else {
            check_file(wt, &path, state, out);
        }
    }
}

fn check_file(wt: &Watch, path: &Path, state: &mut State, out: &mut Vec<Finding>) {
    let key = path.to_string_lossy().to_string();
    let new = fingerprint(path);
    match state.files.get(&key) {
        Some(old) if *old != new => {
            out.push(finding(wt, &key, old, &new));
            state.files.insert(key, new);
            state.touch();
        }
        Some(_) => {}
        None => {
            // First sight of this path: learn it.
            state.files.insert(key, new);
            state.touch();
        }
    }
}

fn check_dir(wt: &Watch, dir: &Path, state: &mut State, out: &mut Vec<Finding>) {
    let dir_key = dir.to_string_lossy().to_string();
    let learned = state.dirs.contains(&dir_key);
    let mut present = BTreeSet::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten().take(MAX_DIR_ENTRIES) {
            let p = e.path();
            let key = p.to_string_lossy().to_string();
            let new = fingerprint(&p);
            present.insert(key.clone());
            match state.files.get(&key) {
                Some(old) if *old != new => {
                    out.push(finding(wt, &key, old, &new));
                    state.files.insert(key, new);
                    state.touch();
                }
                Some(_) => {}
                None => {
                    if learned {
                        out.push(finding(wt, &key, ABSENT, &new));
                    }
                    state.files.insert(key, new);
                    state.touch();
                }
            }
        }
    }
    if !learned {
        state.dirs.insert(dir_key);
        state.touch();
        return;
    }
    // Entries that vanished from a learned directory.
    let gone: Vec<String> = state
        .files
        .iter()
        .filter(|(k, v)| {
            v.as_str() != ABSENT
                && Path::new(k.as_str()).parent() == Some(dir)
                && !present.contains(k.as_str())
        })
        .map(|(k, _)| k.clone())
        .collect();
    for key in gone {
        let old = state.files.remove(&key).unwrap_or_default();
        out.push(finding(wt, &key, &old, ABSENT));
        state.touch();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tw-fim-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn file_lifecycle() {
        let d = tmpdir("file");
        let f = d.join("canary.txt");
        std::fs::write(&f, "v1").unwrap();
        let wt = Watch {
            path: f.to_string_lossy().to_string(),
            rule: "canary.tripped",
            severity: Severity::Critical,
            what: "canary",
        };
        let mut st = State::default();
        let mut out = Vec::new();
        check_watch(&wt, &mut st, &mut out);
        assert!(out.is_empty(), "first pass only learns");
        check_watch(&wt, &mut st, &mut out);
        assert!(out.is_empty(), "unchanged file is quiet");
        std::fs::write(&f, "v2").unwrap();
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].evidence["change"], "modified");
        std::fs::remove_file(&f).unwrap();
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out[1].evidence["change"], "deleted");
        std::fs::write(&f, "v3").unwrap();
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out[2].evidence["change"], "created");
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 3, "each change alerts once");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn dir_lifecycle() {
        let d = tmpdir("dir");
        std::fs::write(d.join("a"), "1").unwrap();
        let wt = Watch {
            path: d.to_string_lossy().to_string(),
            rule: "fim.cron",
            severity: Severity::Medium,
            what: "cron jobs",
        };
        let mut st = State::default();
        let mut out = Vec::new();
        check_watch(&wt, &mut st, &mut out);
        assert!(out.is_empty());
        std::fs::write(d.join("evil"), "* * * * * root sh").unwrap();
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].evidence["change"], "created");
        std::fs::remove_file(d.join("a")).unwrap();
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].evidence["change"], "deleted");
        check_watch(&wt, &mut st, &mut out);
        assert_eq!(out.len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn glob_expansion() {
        let d = tmpdir("glob");
        std::fs::create_dir_all(d.join("alice/.ssh")).unwrap();
        std::fs::create_dir_all(d.join("bob/.ssh")).unwrap();
        let pat = format!("{}/*/.ssh/authorized_keys", d.to_string_lossy());
        let got = expand(&pat);
        assert_eq!(got.len(), 2);
        assert!(got[0].ends_with("alice/.ssh/authorized_keys"));
        assert_eq!(expand("/etc/passwd"), vec![PathBuf::from("/etc/passwd")]);
        let _ = std::fs::remove_dir_all(&d);
    }
}
