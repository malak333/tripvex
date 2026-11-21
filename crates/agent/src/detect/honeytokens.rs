//! Honeytokens: decoy credentials planted on the host. Nothing legitimate
//! ever reads them, so any access, change or deletion means someone is
//! hunting for secrets.
//!
//! Reads are detected through the file's access time, which the agent pins
//! to an old value and re-checks every pass. That needs a filesystem that
//! records access times (not mounted `noatime`; on Windows, last-access
//! updates enabled). Changes and deletions are detected everywhere.

use crate::config::Config;
use crate::state::State;
use excubitor_common::{Finding, Severity};
use std::fs::FileTimes;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DAY: u64 = 86_400;

fn secs(t: std::io::Result<SystemTime>) -> u64 {
    t.ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn base_dir(cfg: &Config) -> PathBuf {
    if let Some(d) = &cfg.honeytokens.dir {
        return d.clone();
    }
    if cfg!(windows) {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        PathBuf::from(format!(r"{}\Backup", drive))
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/var/root")
    } else {
        PathBuf::from("/root")
    }
}

/// Deterministic-looking random text from a seed, drawn from `alphabet`.
fn pseudo(seed: &str, len: usize, alphabet: &[u8]) -> String {
    let mut out = String::with_capacity(len);
    let mut block = excubitor_common::sha256_hex(seed.as_bytes());
    let mut n = 0;
    while out.len() < len {
        for pair in block.as_bytes().chunks(2) {
            if out.len() == len {
                break;
            }
            let v = u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("0"), 16).unwrap_or(0);
            out.push(alphabet[v as usize % alphabet.len()] as char);
        }
        n += 1;
        block = excubitor_common::sha256_hex(format!("{}{}", block, n).as_bytes());
    }
    out
}

const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const PASS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%";

/// (relative path, contents) for every decoy.
fn decoys(seed: &str) -> Vec<(PathBuf, String)> {
    let aws = format!(
        "[default]\naws_access_key_id = AKIA{}\naws_secret_access_key = {}\nregion = us-east-1\n",
        pseudo(&format!("{}aws-id", seed), 16, UPPER),
        pseudo(&format!("{}aws-secret", seed), 40, B64),
    );
    let mut key = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    let body = pseudo(&format!("{}ssh", seed), 70 * 24, B64);
    for line in body.as_bytes().chunks(70) {
        key.push_str(std::str::from_utf8(line).unwrap_or(""));
        key.push('\n');
    }
    key.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    let db = format!(
        "# production database credentials - do not share\nPGHOST=db-prod-01.internal\nPGUSER=app_admin\nPGPASSWORD={}\nMYSQL_ROOT_PASSWORD={}\nREDIS_PASSWORD={}\n",
        pseudo(&format!("{}pg", seed), 24, PASS),
        pseudo(&format!("{}my", seed), 24, PASS),
        pseudo(&format!("{}redis", seed), 32, PASS),
    );
    if cfg!(windows) {
        vec![
            (PathBuf::from("aws_credentials.txt"), aws),
            (PathBuf::from("id_rsa"), key),
            (PathBuf::from("db_passwords.txt"), db),
        ]
    } else {
        // Names that no tool loads automatically, so the decoys cannot
        // interfere with real AWS / SSH / database clients.
        vec![
            (PathBuf::from(".aws").join("credentials.bak"), aws),
            (PathBuf::from(".ssh").join("id_rsa.bak"), key),
            (PathBuf::from("db_backup_passwords.txt"), db),
        ]
    }
}

/// Pin the timestamps: modified long ago, last accessed a day before that,
/// which makes every later read move the access time on all common
/// filesystems (including Linux `relatime`).
fn pin_times(path: &Path, mtime: u64) -> Option<(u64, u64)> {
    let atime = mtime.saturating_sub(DAY);
    let f = std::fs::OpenOptions::new().write(true).open(path).ok()?;
    let times = FileTimes::new()
        .set_modified(UNIX_EPOCH + Duration::from_secs(mtime))
        .set_accessed(UNIX_EPOCH + Duration::from_secs(atime));
    f.set_times(times).ok()?;
    drop(f);
    let m = std::fs::metadata(path).ok()?;
    Some((secs(m.modified()), secs(m.accessed())))
}

fn write_decoy(path: &Path, content: &str) -> Option<(u64, u64, u64)> {
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            std::fs::create_dir_all(parent).ok()?;
            crate::util::restrict_permissions(parent);
        }
    }
    std::fs::write(path, content).ok()?;
    crate::util::restrict_permissions(path);
    let mtime = excubitor_common::now().saturating_sub(97 * DAY);
    let (m, a) = pin_times(path, mtime)?;
    Some((m, a, content.len() as u64))
}

/// Plant any decoy that is not there yet. Existing files that the agent did
/// not create are never touched.
pub fn plant(cfg: &Config, state: &mut State) {
    if !cfg.honeytokens.enabled {
        return;
    }
    let dir = base_dir(cfg);
    let seed = format!(
        "{}|{}|{}",
        crate::util::hostname(),
        state.first_seen_ts,
        dir.display()
    );
    let mut planted = 0;
    for (rel, content) in decoys(&seed) {
        let path = dir.join(rel);
        let key = path.to_string_lossy().to_string();
        if state.honeytokens.contains_key(&key) || path.exists() {
            continue;
        }
        match write_decoy(&path, &content) {
            Some(meta) => {
                state.honeytokens.insert(key, meta);
                state.touch();
                planted += 1;
            }
            None => crate::warn!("could not plant honeytoken {}", path.display()),
        }
    }
    if planted > 0 {
        crate::info!("planted {} honeytoken(s) under {}", planted, dir.display());
        if !reads_are_visible(&dir) {
            crate::warn!(
                "{} does not record file access times: honeytoken reads will go unnoticed here (changes and deletions are still detected)",
                dir.display()
            );
        }
    }
}

/// Does this filesystem move the access time when a file is read?
fn reads_are_visible(dir: &Path) -> bool {
    let probe = dir.join(".excubitor-atime-probe");
    let ok = (|| {
        std::fs::write(&probe, b"probe").ok()?;
        let (_, before) = pin_times(&probe, excubitor_common::now().saturating_sub(97 * DAY))?;
        std::fs::read(&probe).ok()?;
        let after = secs(std::fs::metadata(&probe).ok()?.accessed());
        Some(after != before)
    })()
    .unwrap_or(false);
    let _ = std::fs::remove_file(&probe);
    ok
}

/// Remove every planted decoy (used by `uninstall`).
pub fn remove_all(state: &mut State) {
    for path in std::mem::take(&mut state.honeytokens).into_keys() {
        let _ = std::fs::remove_file(path);
    }
    state.touch();
}

fn tripped(path: &str, how: &str, detail: &str) -> Finding {
    Finding::new("honeytoken.tripped", Severity::Critical, format!("Decoy credential file {}: {}", how, path))
        .key(format!("{}|{}|{}", path, how, excubitor_common::now() / 60))
        .detail(format!(
            "{} This file is a decoy planted by Excubitor; no legitimate program or person has a reason to touch it. Someone is searching this host for credentials.",
            detail
        ))
        .ev("path", path)
        .ev("event", how)
}

/// Check every planted decoy. Only `stat` is used, so the check itself never
/// disturbs the access time.
pub fn scan(cfg: &Config, state: &mut State) -> Vec<Finding> {
    let mut out = Vec::new();
    if !cfg.honeytokens.enabled {
        return out;
    }
    let keys: Vec<String> = state.honeytokens.keys().cloned().collect();
    for key in keys {
        let (mtime, atime, size) = state.honeytokens[&key];
        let path = Path::new(&key);
        let Ok(meta) = std::fs::metadata(path) else {
            out.push(tripped(&key, "deleted", "The decoy was deleted or moved."));
            // Forget it; it is re-planted on the next agent start.
            state.honeytokens.remove(&key);
            state.touch();
            continue;
        };
        let (m, a) = (secs(meta.modified()), secs(meta.accessed()));
        if m != mtime || meta.len() != size {
            out.push(tripped(&key, "modified", "The decoy was changed."));
        } else if a != atime {
            out.push(
                tripped(&key, "read", "The decoy was opened and read.")
                    .ev("accessed_at", crate::util::timestamp(a)),
            );
        } else {
            continue;
        }
        // Re-arm: pin the timestamps again and remember the new values.
        let new = pin_times(path, mtime)
            .map(|(m, a)| (m, a, meta.len()))
            .unwrap_or((m, a, meta.len()));
        state.honeytokens.insert(key, new);
        state.touch();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup(name: &str) -> (Config, State, PathBuf) {
        let d =
            std::env::temp_dir().join(format!("excubitor-honey-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut cfg = Config::default();
        cfg.honeytokens.dir = Some(d.clone());
        (cfg, State::default(), d)
    }

    #[test]
    fn decoys_look_real_and_differ_per_host() {
        let a = decoys("host-a");
        let b = decoys("host-b");
        assert_eq!(a.len(), 3);
        assert!(a[0].1.contains("aws_access_key_id = AKIA"));
        assert!(a[1].1.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(a[2].1.contains("PGPASSWORD="));
        assert_ne!(a[0].1, b[0].1);
        assert_eq!(a[0].1, decoys("host-a")[0].1);
    }

    #[test]
    fn plant_modify_delete() {
        let (cfg, mut st, d) = setup("life");
        plant(&cfg, &mut st);
        assert_eq!(st.honeytokens.len(), 3);
        assert!(scan(&cfg, &mut st).is_empty(), "untouched decoys are quiet");
        plant(&cfg, &mut st);
        assert_eq!(st.honeytokens.len(), 3, "planting is idempotent");

        let victim = st.honeytokens.keys().next().unwrap().clone();
        std::fs::write(&victim, "stolen and replaced").unwrap();
        let f = scan(&cfg, &mut st);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].evidence["event"], "modified");
        assert_eq!(f[0].severity, Severity::Critical);
        assert!(scan(&cfg, &mut st).is_empty(), "re-armed after reporting");

        std::fs::remove_file(&victim).unwrap();
        let f = scan(&cfg, &mut st);
        assert_eq!(f[0].evidence["event"], "deleted");
        assert_eq!(st.honeytokens.len(), 2);
        remove_all(&mut st);
        assert!(st.honeytokens.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn read_is_detected_where_the_filesystem_allows() {
        let (cfg, mut st, d) = setup("read");
        plant(&cfg, &mut st);
        if reads_are_visible(&d) {
            let victim = st.honeytokens.keys().next().unwrap().clone();
            std::fs::read(&victim).unwrap();
            let f = scan(&cfg, &mut st);
            assert_eq!(f.len(), 1, "a read must trip the decoy");
            assert_eq!(f[0].evidence["event"], "read");
            assert!(scan(&cfg, &mut st).is_empty());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn never_overwrites_existing_files() {
        let (cfg, mut st, d) = setup("keep");
        let existing = d.join(if cfg!(windows) {
            "db_passwords.txt"
        } else {
            "db_backup_passwords.txt"
        });
        std::fs::write(&existing, "real file").unwrap();
        plant(&cfg, &mut st);
        assert_eq!(std::fs::read_to_string(&existing).unwrap(), "real file");
        assert_eq!(st.honeytokens.len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }
}
