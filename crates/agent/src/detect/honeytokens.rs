//! Honeytokens: decoy credentials planted on the host. Nothing legitimate
//! ever reads them, so any access, change or deletion means someone is
//! hunting for secrets.
//!
//! Reads are detected two ways. On Linux the kernel reports every open of a
//! decoy (fanotify, which names the process, or inotify), whatever the mount
//! options. Everywhere, the agent also pins each decoy's access time to an
//! old value and re-checks it every pass; that needs a filesystem that
//! records access times (not mounted `noatime`; on Windows, last-access
//! updates enabled). Changes and deletions are detected everywhere.

use crate::config::Config;
use crate::state::State;
use std::fs::FileTimes;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tripvex_common::{Finding, Severity};

pub(super) const DAY: u64 = 86_400;

pub(super) fn secs(t: std::io::Result<SystemTime>) -> u64 {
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
    let mut block = tripvex_common::sha256_hex(seed.as_bytes());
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
        block = tripvex_common::sha256_hex(format!("{}{}", block, n).as_bytes());
    }
    out
}

const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const PASS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%";

/// (relative path, contents) for every decoy: of AWS, an SSH key, a database.
pub(super) fn decoys(seed: &str) -> Vec<(PathBuf, String)> {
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
pub(super) fn pin_times(path: &Path, mtime: u64) -> Option<(u64, u64)> {
    let atime = mtime.saturating_sub(DAY);
    // This open is the agent's own, not an intruder's.
    super::kevents::self_touch(&path.to_string_lossy());
    let f = std::fs::OpenOptions::new().write(true).open(path).ok()?;
    let times = FileTimes::new()
        .set_modified(UNIX_EPOCH + Duration::from_secs(mtime))
        .set_accessed(UNIX_EPOCH + Duration::from_secs(atime));
    if f.set_times(times).is_err() {
        drop(f);
        utimes(path, atime, mtime)?;
    }
    let m = std::fs::metadata(path).ok()?;
    Some((secs(m.modified()), secs(m.accessed())))
}

/// Set the times by path. `set_times` works on the open file (futimens),
/// which Linux has only since 2.6.22; CentOS 5 runs 2.6.18.
#[cfg(unix)]
fn utimes(path: &Path, atime: u64, mtime: u64) -> Option<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let tv = |s: u64| libc::timeval {
        tv_sec: s as _,
        tv_usec: 0,
    };
    let times = [tv(atime), tv(mtime)];
    // SAFETY: a NUL-terminated path and two timevals, as utimes(2) expects.
    (unsafe { libc::utimes(c.as_ptr(), times.as_ptr()) } == 0).then_some(())
}

#[cfg(not(unix))]
fn utimes(_path: &Path, _atime: u64, _mtime: u64) -> Option<()> {
    None
}

pub(super) fn write_new(path: &Path, data: &[u8]) -> std::io::Result<std::fs::File> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(data)?;
    Ok(f)
}

fn write_decoy(path: &Path, content: &str) -> Option<(u64, u64, u64)> {
    if let Some(parent) = path.parent() {
        if !parent.exists() {
            std::fs::create_dir_all(parent).ok()?;
            crate::util::restrict_permissions(parent);
        }
    }
    // Only ever a new file: an existing one, or a link put there by someone
    // else, must not be written through (this runs as root).
    write_new(path, content.as_bytes()).ok()?;
    let mtime = tripvex_common::now().saturating_sub(97 * DAY);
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
        if state.honeytokens.contains_key(&key) || path.symlink_metadata().is_ok() {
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
    let probe = dir.join(".tripvex-atime-probe");
    let ok = (|| {
        let _ = std::fs::remove_file(&probe);
        write_new(&probe, b"probe").ok()?;
        let (_, before) = pin_times(&probe, tripvex_common::now().saturating_sub(97 * DAY))?;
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
    for (path, planted) in std::mem::take(&mut state.extra_decoys) {
        super::extended::decoys::remove(&path, planted);
    }
    state.decoys.clear();
    state.decoys_registered = false;
    state.touch();
}

/// A canary hostname label: 20 random lowercase base32 characters.
fn canary_token() -> Option<String> {
    let mut b = [0u8; 20];
    getrandom::getrandom(&mut b).ok()?;
    let alphabet = b"abcdefghijklmnopqrstuvwxyz234567";
    Some(
        b.iter()
            .map(|x| alphabet[(*x as usize) % 32] as char)
            .collect(),
    )
}

/// (relative path, contents, decoy) for every canary the server's
/// configuration allows. Each points at something that only resolves or
/// works through Tripvex, so using it from anywhere reports itself.
fn canary_files(
    seed: &str,
    dc: &tripvex_common::DecoyConfig,
) -> Option<Vec<(PathBuf, String, tripvex_common::Decoy)>> {
    use tripvex_common::Decoy;
    let mut out = Vec::new();
    let win = cfg!(windows);
    let name = |unix: &str, windows: &str| PathBuf::from(if win { windows } else { unix });
    if !dc.domain.is_empty() {
        let (t1, t2, t3) = (canary_token()?, canary_token()?, canary_token()?);
        let d = &dc.domain;
        let ssh = format!(
            "# jump host for the production database network\nHost bastion-prod\n    HostName {}.{}\n    User deploy\n    IdentityFile ~/.ssh/id_rsa.bak\n    StrictHostKeyChecking accept-new\n",
            t1, d
        );
        let git = format!(
            "https://deploy-bot:{}@{}.{}\n",
            pseudo(&format!("{}git", seed), 40, PASS.split_at(57).0),
            t2,
            d
        );
        let db = format!(
            "# production replica (read/write) - rotate quarterly\nDATABASE_URL=postgres://app_admin:{}@{}.{}:5432/production\n",
            pseudo(&format!("{}dburl", seed), 24, PASS.split_at(57).0),
            t3,
            d
        );
        for (rel, content, token) in [
            (name(".ssh/config.bak", "ssh_config_backup.txt"), ssh, t1),
            (name(".git-credentials.bak", "git-credentials.txt"), git, t2),
            (name(".config/prod-db.env.bak", "prod-db.env.txt"), db, t3),
        ] {
            out.push((
                rel,
                content,
                Decoy {
                    token,
                    kind: "dns".into(),
                    path: String::new(),
                },
            ));
        }
    }
    if let Some(k) = &dc.aws {
        let aws = format!(
            "[prod-admin]\naws_access_key_id = {}\naws_secret_access_key = {}\nregion = us-east-1\n",
            k.access_key_id, k.secret_access_key
        );
        out.push((
            name(".aws/credentials.old", "aws_credentials_prod.txt"),
            aws,
            Decoy {
                token: k.access_key_id.clone(),
                kind: "aws".into(),
                path: String::new(),
            },
        ));
    }
    Some(out)
}

/// Plant the canaries the server offers (once) and return how many are new.
/// They are watched like every other honeytoken, so a local read is caught
/// too. Files that already exist are never overwritten.
pub fn plant_canaries(cfg: &Config, state: &mut State, dc: &tripvex_common::DecoyConfig) -> usize {
    if !cfg.honeytokens.enabled || !cfg.honeytokens.canaries || !state.decoys.is_empty() {
        return 0;
    }
    let dir = base_dir(cfg);
    let seed = format!(
        "{}|{}|{}",
        crate::util::hostname(),
        state.first_seen_ts,
        dir.display()
    );
    let Some(files) = canary_files(&seed, dc) else {
        crate::warn!("no OS random source: canary decoys not planted");
        return 0;
    };
    let mut planted = 0;
    for (rel, content, mut decoy) in files {
        let path = dir.join(rel);
        let key = path.to_string_lossy().to_string();
        if path.symlink_metadata().is_ok() || state.honeytokens.contains_key(&key) {
            continue;
        }
        match write_decoy(&path, &content) {
            Some(meta) => {
                state.honeytokens.insert(key.clone(), meta);
                decoy.path = key;
                state.decoys.push(decoy);
                planted += 1;
            }
            None => crate::warn!("could not plant canary {}", path.display()),
        }
    }
    if planted > 0 {
        state.decoys_registered = false;
        state.touch();
        crate::info!(
            "planted {} canary decoy(s) under {}",
            planted,
            dir.display()
        );
    }
    planted
}

fn register(
    disp: &crate::alert::Dispatcher,
    decoys: &[tripvex_common::Decoy],
) -> Result<tripvex_common::DecoyConfig, String> {
    let (d, list) = (disp.clone(), decoys.to_vec());
    crate::util::within(Duration::from_secs(15), move || d.register_decoys(&list))
        .unwrap_or_else(|| Err("the server did not answer in time".into()))
}

/// Make sure the server knows this host's canaries: ask what it supports,
/// plant, register. Returns true once registered (nothing left to do).
pub fn sync_canaries(cfg: &Config, disp: &crate::alert::Dispatcher, state: &mut State) -> bool {
    if !cfg.honeytokens.enabled || !cfg.honeytokens.canaries {
        return true;
    }
    if state.decoys_registered {
        return true;
    }
    let dc = match register(disp, &state.decoys) {
        Ok(dc) => dc,
        Err(e) => {
            crate::warn!("canary registration deferred: {}", e);
            return false;
        }
    };
    if plant_canaries(cfg, state, &dc) > 0 {
        if let Err(e) = register(disp, &state.decoys) {
            crate::warn!("canary registration deferred: {}", e);
            state.save();
            return false;
        }
    }
    state.decoys_registered = true;
    state.touch();
    state.save();
    true
}

fn tripped(path: &str, how: &str, detail: &str) -> Finding {
    Finding::new("honeytoken.tripped", Severity::Critical, format!("Decoy credential file {}: {}", how, path))
        .key(format!("{}|{}|{}", path, how, tripvex_common::now() / 60))
        .detail(format!(
            "{} This file is a decoy planted by Tripvex; no legitimate program or person has a reason to touch it. Someone is searching this host for credentials.",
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
    super::kevents::watch_decoys(&keys);
    let mut reported = std::collections::HashSet::new();
    // (Those that others can read have a rule of their own.)
    let extra = super::extended::decoys::which(&state.extra_decoys);
    let opens = super::kevents::take_decoy_opens(&|o| extra(o).is_none());
    for open in opens {
        let Some(&(mtime, _, size)) = state.honeytokens.get(&open.path) else {
            continue;
        };
        let allowed = open.proc.as_ref().is_some_and(|p| {
            cfg.allow.process_names.iter().any(|n| n == &p.name)
                || cfg
                    .allow
                    .process_paths
                    .iter()
                    .any(|pre| !p.exe.is_empty() && p.exe.starts_with(pre.as_str()))
        });
        let path = Path::new(&open.path);
        let Ok(meta) = std::fs::metadata(path) else {
            continue; // deleted: reported below
        };
        let changed = secs(meta.modified()) != mtime || meta.len() != size;
        if !allowed && !reported.contains(&open.path) {
            let mut f = tripped(
                &open.path,
                "read",
                "The decoy was opened; the kernel reported it as it happened.",
            )
            .ev("detected_by", open.source);
            if let Some(p) = &open.proc {
                f = f
                    .ev("pid", p.pid)
                    .ev("process", &p.name)
                    .ev("exe", &p.exe)
                    .ev("cmdline", crate::util::clip(&p.cmdline, 500))
                    .ev("user", &p.user);
            }
            out.push(f);
        }
        if changed {
            continue; // reported as a change below, which re-arms it
        }
        // The access time moved too; re-arm it so the same read is not
        // reported again below.
        reported.insert(open.path.clone());
        if let Some((m, a)) = pin_times(path, mtime) {
            state
                .honeytokens
                .insert(open.path.clone(), (m, a, meta.len()));
            state.touch();
        }
    }
    for key in keys {
        if reported.contains(&key) {
            continue;
        }
        let (mtime, atime, size) = state.honeytokens[&key];
        let path = Path::new(&key);
        let meta = std::fs::metadata(path);
        if meta.as_ref().is_err_and(|e| !super::fim::gone(e)) {
            continue; // cannot tell right now; not a deletion
        }
        let Ok(meta) = meta else {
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
        let d = std::env::temp_dir().join(format!("tripvex-honey-{}-{}", name, std::process::id()));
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

    #[cfg(unix)]
    #[test]
    fn a_planted_link_is_never_written_through() {
        let (cfg, mut st, d) = setup("link");
        let victim = d.join("victim");
        for rel in [
            ".aws/credentials.bak",
            ".ssh/id_rsa.bak",
            "db_backup_passwords.txt",
        ] {
            let p = d.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&victim, &p).unwrap(); // dangling
        }
        plant(&cfg, &mut st);
        assert!(!victim.exists(), "root created a file through the link");
        assert!(write_new(&d.join("db_backup_passwords.txt"), b"x").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn an_unreachable_decoy_is_not_a_deleted_one() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: reads this process's own effective uid.
        if unsafe { libc::geteuid() } == 0 {
            return; // root can reach anything
        }
        let (cfg, mut st, d) = setup("unreach");
        plant(&cfg, &mut st);
        let perm = |m| std::fs::set_permissions(&d, std::fs::Permissions::from_mode(m)).unwrap();
        perm(0o000);
        let f = scan(&cfg, &mut st);
        perm(0o700);
        assert!(f.is_empty(), "{:?}", f);
        assert_eq!(st.honeytokens.len(), 3, "still watched");
        let _ = std::fs::remove_dir_all(&d);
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
    fn canaries_follow_the_server_offer() {
        let (cfg, mut st, d) = setup("canary");
        let none = tripvex_common::DecoyConfig::default();
        assert_eq!(plant_canaries(&cfg, &mut st, &none), 0);
        let offer = tripvex_common::DecoyConfig {
            domain: "cdn-assets.example.net".into(),
            aws: Some(tripvex_common::AwsDecoyKey {
                access_key_id: "AKIAABCDEFGHIJKLMNOP".into(),
                secret_access_key: "s".repeat(40),
            }),
        };
        assert_eq!(plant_canaries(&cfg, &mut st, &offer), 4);
        assert_eq!(st.decoys.len(), 4);
        assert!(!st.decoys_registered);
        // Canaries are watched like every other decoy: quiet until touched.
        assert!(scan(&cfg, &mut st).is_empty());
        let dns: Vec<_> = st.decoys.iter().filter(|x| x.kind == "dns").collect();
        assert_eq!(dns.len(), 3);
        for x in &dns {
            assert_eq!(x.token.len(), 20);
            let body = std::fs::read_to_string(&x.path).unwrap();
            assert!(
                body.contains(&format!("{}.cdn-assets.example.net", x.token)),
                "{}",
                body
            );
        }
        let aws = st.decoys.iter().find(|x| x.kind == "aws").unwrap();
        assert!(std::fs::read_to_string(&aws.path)
            .unwrap()
            .contains("AKIAABCDEFGHIJKLMNOP"));
        assert!(st.honeytokens.contains_key(&aws.path));
        // Reading them (as this test just did) trips them locally too.
        if reads_are_visible(&d) {
            assert_eq!(scan(&cfg, &mut st).len(), 4);
        }
        // Planted once only.
        assert_eq!(plant_canaries(&cfg, &mut st, &offer), 0);
        remove_all(&mut st);
        assert!(st.decoys.is_empty());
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
