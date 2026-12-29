//! Is a file on this host the one its package ships?
//!
//! A package update replaces programs that `detect::fim` watches, and to an
//! integrity check that looks like a trojaned binary. The package manager's
//! database says what each file should contain, so the two can be told apart.
//!
//! That is no proof of innocence: root can change the database too, or install
//! a package of their own. A change that matches is therefore still reported,
//! just not rated as high.

use crate::detect::fim;
use md5::{Digest, Md5};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const MAX_PACKAGES: usize = 50_000;
/// Of one package's list of files (the largest are a few megabytes).
const MAX_LIST_BYTES: u64 = 32 * 1024 * 1024;
/// For one answer of another program.
const ANSWER: Duration = Duration::from_secs(10);
/// Any user without rights will do.
#[cfg(unix)]
const NOBODY: u32 = 65534;

/// What the package managers know about a changed file.
#[derive(Clone, Debug, PartialEq)]
pub enum Known {
    /// This package has the content on record: "sudo (dpkg)".
    Ships(String),
    NotOnRecord,
    /// The file has other content by now.
    ChangedAgain,
    NoAnswer,
}

pub struct Packages {
    /// Where the host's file system starts.
    pub root: PathBuf,
    /// Is a package manager changing something now? Its database may then not
    /// have the files yet that it just put in place.
    pub busy: Box<dyn Fn() -> bool + Send>,
}

impl Packages {
    pub fn here() -> Packages {
        Packages {
            root: "/".into(),
            busy: Box::new(at_work),
        }
    }

    /// Which package has this content on record for `file`? The path must be
    /// free of links.
    pub fn look_up(&self, file: &Path, sha256: &str) -> Known {
        // (dpkg and old versions of rpm record nothing better.)
        let mut md5 = Md5::new();
        let now = fim::fingerprint_and(file, &mut |b| md5.update(b));
        if fim::split_fp(&now).0 != sha256 {
            return Known::ChangedAgain;
        }
        self.recorded(file, sha256, &tripvex_common::hex(&md5.finalize()))
    }

    fn recorded(&self, file: &Path, sha256: &str, md5: &str) -> Known {
        self.dpkg(file, md5)
            .or_else(|| self.pacman(file, sha256))
            .map(Known::Ships)
            .unwrap_or_else(|| self.rpm(file, sha256, md5))
    }

    /// Is this path from a package's list the one of `file`? A package can
    /// list /bin/ls where /bin leads to /usr/bin. No other directory may be a
    /// link: whoever makes one could pass off content that is on record for
    /// another file of the same name.
    fn is(&self, listed: &str, file: &Path) -> bool {
        let listed = listed.trim_start_matches("./").trim_start_matches('/');
        let p = self.root.join(listed);
        if p == file {
            return true;
        }
        let dir = listed.rsplit_once('/').map_or("", |(dir, _)| dir);
        ["bin", "sbin", "usr/bin", "usr/sbin"].contains(&dir)
            && p.file_name() == file.file_name()
            && std::fs::canonicalize(self.root.join(dir)).ok().as_deref() == file.parent()
    }

    fn dpkg(&self, file: &Path, md5: &str) -> Option<String> {
        let dir = std::fs::read_dir(self.root.join("var/lib/dpkg/info")).ok()?;
        dir.flatten().take(MAX_PACKAGES).find_map(|e| {
            let name = e.file_name();
            let package = name.to_str()?.strip_suffix(".md5sums")?;
            read(&e.path())?
                .lines()
                .filter_map(|l| l.split_once("  "))
                .any(|(sum, p)| sum == md5 && self.is(p, file))
                .then(|| format!("{} (dpkg)", package))
        })
    }

    fn pacman(&self, file: &Path, sha256: &str) -> Option<String> {
        let dir = std::fs::read_dir(self.root.join("var/lib/pacman/local")).ok()?;
        dir.flatten().take(MAX_PACKAGES).find_map(|e| {
            let owns = read(&e.path().join("files"))?
                .lines()
                .any(|l| self.is(l, file));
            if !owns {
                return None;
            }
            let mtree = e.path().join("mtree");
            let o = crate::util::run_cmd_capped(
                "/usr/bin/gzip",
                &["-dc", "--", mtree.to_str()?],
                ANSWER,
                MAX_LIST_BYTES,
            )?;
            (o.ok && self.mtree_has(&o.stdout, file, sha256))
                .then(|| format!("{} (pacman)", e.file_name().to_string_lossy()))
        })
    }

    /// "./usr/bin/sudo time=1.0 mode=4755 size=1 sha256digest=..."
    fn mtree_has(&self, mtree: &str, file: &Path, sha256: &str) -> bool {
        mtree.lines().any(|l| {
            let mut words = l.split(' ');
            let path = words.next().unwrap_or("");
            words.any(|w| w.strip_prefix("sha256digest=") == Some(sha256)) && self.is(path, file)
        })
    }

    /// Its database has a format of its own, which differs by version.
    fn rpm(&self, file: &Path, sha256: &str, md5: &str) -> Known {
        let programs = ["usr/bin/rpm", "bin/rpm"];
        let programs = programs.iter().map(|p| self.root.join(p));
        let Some(rpm) = programs.into_iter().find(|p| p.is_file()) else {
            return Known::NotOnRecord;
        };
        // (CentOS 5 only knows the older name.)
        for digests in ["FILEDIGESTS", "FILEMD5S"] {
            let mut ask = Command::new(&rpm);
            ask.arg("-qf")
                .arg("--qf")
                .arg(format!("[%{{=NAME}}|%{{{}}}|%{{FILENAMES}}\\n]", digests))
                .arg("--")
                .arg(file);
            without_rights(&mut ask);
            let o = crate::util::run_capped(&mut ask, ANSWER, MAX_LIST_BYTES);
            // (It also says when no package owns the file. Nothing at all
            // means that it could not read its database.)
            if let Some(o) = o.filter(|o| !o.stdout.is_empty()) {
                return match self.rpm_has(&o.stdout, file, sha256, md5) {
                    Some(p) => Known::Ships(p),
                    None => Known::NotOnRecord,
                };
            }
        }
        Known::NoAnswer
    }

    /// "sudo|<digest>|/usr/bin/sudo" for every file of every package that owns
    /// the one asked for: during an update that is the old and the new one.
    fn rpm_has(&self, list: &str, file: &Path, sha256: &str, md5: &str) -> Option<String> {
        list.lines().find_map(|l| {
            let (package, rest) = l.split_once('|')?;
            let (digest, path) = rest.split_once('|')?;
            ((digest == sha256 || digest == md5) && self.is(path, file))
                .then(|| format!("{} (rpm)", package))
        })
    }
}

/// Asked as root, rpm up to version 4.15 locks its database for this. If it is
/// then killed (by a timeout, or by systemd along with the agent), no rpm
/// command works on the host any more. Any user can ask, and rpm takes no lock
/// for one who cannot write there.
fn without_rights(cmd: &mut Command) {
    // (Nothing from root's own rpm settings either.)
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("HOME", "/")
        .current_dir("/");
    #[cfg(unix)]
    if crate::util::is_admin() {
        use std::os::unix::process::CommandExt;
        cmd.uid(NOBODY).gid(NOBODY);
    }
}

fn read(path: &Path) -> Option<String> {
    let f = fim::open_regular(path).ok()??;
    let mut b = Vec::new();
    f.take(MAX_LIST_BYTES).read_to_end(&mut b).ok()?;
    Some(String::from_utf8_lossy(&b).into_owned())
}

#[cfg(target_os = "linux")]
fn at_work() -> bool {
    [
        // apt and its relatives hold the first one from start to end.
        "/var/lib/dpkg/lock-frontend",
        "/var/lib/dpkg/lock",
        "/usr/lib/sysimage/rpm/.rpm.lock",
        "/var/lib/rpm/.rpm.lock",
        "/var/lib/rpm/__db.000", // CentOS 5
    ]
    .iter()
    .any(|p| locked(Path::new(p)))
        || Path::new("/var/lib/pacman/db.lck").exists()
}

#[cfg(not(target_os = "linux"))]
fn at_work() -> bool {
    false
}

/// Does a process hold a lock on this file? Only asks: takes none itself.
#[cfg(target_os = "linux")]
fn locked(path: &Path) -> bool {
    use std::os::fd::AsRawFd;
    let Ok(Some(f)) = fim::open_regular(path) else {
        return false;
    };
    // SAFETY: plain numbers, for which zero is a valid value.
    let mut l: libc::flock = unsafe { std::mem::zeroed() };
    l.l_type = libc::F_RDLCK as _;
    l.l_whence = libc::SEEK_SET as _;
    // SAFETY: the descriptor is open, and `l` outlives the call.
    let r = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETLK, &mut l) };
    r == 0 && l.l_type != libc::F_UNLCK as libc::c_short
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn host(name: &str) -> Packages {
        let d = std::env::temp_dir().join(format!("tw-pkg-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("usr/bin")).unwrap();
        std::os::unix::fs::symlink("usr/bin", d.join("bin")).unwrap();
        Packages {
            root: std::fs::canonicalize(&d).unwrap(),
            busy: Box::new(|| false),
        }
    }

    #[test]
    fn dpkg_lists() {
        let h = host("dpkg");
        let info = h.root.join("var/lib/dpkg/info");
        std::fs::create_dir_all(&info).unwrap();
        std::fs::write(
            info.join("coreutils.md5sums"),
            "aaaa  bin/ls\nbbbb  usr/bin/env\n",
        )
        .unwrap();
        std::fs::write(info.join("coreutils.list"), "cccc  bin/ls\n").unwrap();
        let ls = h.root.join("usr/bin/ls");
        let has = |f: &Path, md5: &str| h.recorded(f, "-", md5);
        use Known::*;
        assert_eq!(has(&ls, "aaaa"), Ships("coreutils (dpkg)".into()));
        assert_eq!(has(&ls, "bbbb"), NotOnRecord, "another file's content");
        assert_eq!(has(&ls, "cccc"), NotOnRecord, "not a list of digests");
        assert_eq!(has(&ls, ""), NotOnRecord);
        assert_eq!(has(&h.root.join("usr/bin/env"), "aaaa"), NotOnRecord);
        assert_eq!(has(&h.root.join("opt/ls"), "aaaa"), NotOnRecord);
        // Another file of the same name, its directory made to lead here.
        std::fs::write(info.join("doc.md5sums"), "dddd  usr/share/doc/x/ls\n").unwrap();
        std::fs::create_dir_all(h.root.join("usr/share/doc")).unwrap();
        std::os::unix::fs::symlink("../../bin", h.root.join("usr/share/doc/x")).unwrap();
        assert!(h.root.join("usr/share/doc/x").is_dir());
        assert_eq!(has(&ls, "dddd"), NotOnRecord);
        // Elsewhere only the path itself counts.
        std::fs::write(
            info.join("sudo-rs.md5sums"),
            "eeee  usr/lib/cargo/bin/sudo\n",
        )
        .unwrap();
        let rs = h.root.join("usr/lib/cargo/bin/sudo");
        assert_eq!(has(&rs, "eeee"), Ships("sudo-rs (dpkg)".into()));
        let _ = std::fs::remove_dir_all(&h.root);
    }

    #[test]
    fn rpm_lists() {
        let h = host("rpm");
        let sudo = h.root.join("usr/bin/sudo");
        let has = |list: &str| h.rpm_has(list, &sudo, "5a5a", "3d3d");
        // The old and the new package, both there during an update.
        let list = "sudo|0101|/usr/bin/sudo\nsudo||/etc/sudoers.d\nsudo|5a5a|/usr/bin/sudo\n";
        assert_eq!(has(list).as_deref(), Some("sudo (rpm)"));
        assert_eq!(has("sudo|3d3d|/bin/sudo").as_deref(), Some("sudo (rpm)"));
        assert_eq!(has("sudo|5a5a|/usr/bin/sudoreplay"), None);
        assert_eq!(has("sudo|5a5a|/usr/sbin/sudo"), None);
        assert_eq!(has("sudo|0101|/usr/bin/sudo"), None);
        assert_eq!(has("file /usr/bin/sudo is not owned by any package"), None);
        let _ = std::fs::remove_dir_all(&h.root);
    }

    /// Puts a script in place of rpm.
    fn stand_in(h: &Packages, script: &str) {
        crate::util::write_script(&h.root.join("usr/bin/rpm"), script);
    }

    #[test]
    fn an_old_rpm_is_asked_in_its_own_words() {
        let h = host("rpm5");
        let sudo = h.root.join("usr/bin/sudo");
        let ask = || h.recorded(&sudo, "5a5a", "3d3d");
        // CentOS 5: no such tag, and MD5.
        stand_in(
            &h,
            r#"case "$3" in *FILEMD5S*) echo "sudo|3d3d|/usr/bin/sudo";; *) echo "unknown tag" >&2; exit 1;; esac"#,
        );
        assert_eq!(ask(), Known::Ships("sudo (rpm)".into()));
        stand_in(&h, "echo \"file $5 is not owned by any package\"; exit 1");
        assert_eq!(ask(), Known::NotOnRecord);
        stand_in(
            &h,
            "echo 'error: cannot open Packages database' >&2; exit 1",
        );
        assert_eq!(ask(), Known::NoAnswer);
        // The file it is asked about, and nothing of the agent's environment.
        stand_in(
            &h,
            r#"[ "$1 $2 $4" = "-qf --qf --" ] && [ "$HOME" = / ] && [ -z "$CARGO_MANIFEST_DIR" ] && [ "$(pwd)" = / ] && echo "sudo|3d3d|/usr/bin/$(basename "$5")""#,
        );
        assert_eq!(ask(), Known::Ships("sudo (rpm)".into()));
        let _ = std::fs::remove_dir_all(&h.root);
    }

    /// As root it would take locks that stay when it is killed.
    #[test]
    fn rpm_is_asked_without_root_s_rights() {
        let h = host("rights");
        stand_in(
            &h,
            r#"[ "$(id -u)" != 0 ] && [ "$(id -G)" != 0 ] && echo "sudo|3d3d|/usr/bin/sudo""#,
        );
        let got = h.recorded(&h.root.join("usr/bin/sudo"), "5a5a", "3d3d");
        assert_eq!(got, Known::Ships("sudo (rpm)".into()));
        let _ = std::fs::remove_dir_all(&h.root);
    }

    /// Someone who can write the package database chooses how much it says.
    #[test]
    fn an_answer_is_read_up_to_a_limit() {
        let h = host("long");
        let ask = || h.recorded(&h.root.join("usr/bin/sudo"), "5a5a", "3d3d");
        let line = "sudo|3d3d|/usr/bin/sudo";
        let after = |bytes: u64| {
            let fill = "yes 'sudo|0101|/usr/bin/sudo' | head -c";
            stand_in(&h, &format!("{} {}; echo; echo '{}'", fill, bytes, line));
        };
        after(1_000_000);
        assert_eq!(ask(), Known::Ships("sudo (rpm)".into()));
        after(MAX_LIST_BYTES);
        assert_eq!(ask(), Known::NotOnRecord);
        let _ = std::fs::remove_dir_all(&h.root);
    }

    /// dpkg and rpm lock their database this way while they change it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_locked_database_is_noticed() {
        use std::os::fd::AsRawFd;
        let h = host("lock");
        let path = h.root.join("lock");
        assert!(!locked(&path), "no such file");
        std::fs::write(&path, "").unwrap();
        assert!(!locked(&path));
        let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        // SAFETY: plain numbers, for which zero is a valid value.
        let mut l: libc::flock = unsafe { std::mem::zeroed() };
        l.l_type = libc::F_WRLCK as _;
        // SAFETY: the descriptor is open, and `l` outlives the call. (This kind
        // of lock is also seen by the process that has it.)
        let r = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_OFD_SETLK, &mut l) };
        assert_eq!(r, 0, "{}", std::io::Error::last_os_error());
        assert!(locked(&path));
        assert!(locked(&path), "asking takes no lock and frees none");
        drop(f);
        assert!(!locked(&path));
        let _ = std::fs::remove_dir_all(&h.root);
    }

    #[test]
    fn pacman_lists() {
        let h = host("pacman");
        let sudo = h.root.join("usr/bin/sudo");
        let line = |p: &str, sum: &str| {
            format!("#mtree\n/set type=file uid=0\n{p} time=1.0 mode=4755 size=1 md5digest=5a5a sha256digest={sum}\n")
        };
        assert!(h.mtree_has(&line("./usr/bin/sudo", "5a5a"), &sudo, "5a5a"));
        assert!(!h.mtree_has(&line("./usr/bin/sudo", "0101"), &sudo, "5a5a"));
        assert!(!h.mtree_has(&line("./usr/bin/su", "5a5a"), &sudo, "5a5a"));
        // As it is on disk.
        let local = h.root.join("var/lib/pacman/local/sudo-1.9-1");
        std::fs::create_dir_all(&local).unwrap();
        let mtree = local.join("mtree");
        std::fs::write(&mtree, line("./usr/bin/sudo", "5a5a")).unwrap();
        let gzip = Command::new("/usr/bin/gzip").arg(&mtree).status().unwrap();
        assert!(gzip.success());
        std::fs::rename(local.join("mtree.gz"), &mtree).unwrap();
        std::fs::write(local.join("files"), "%FILES%\nusr/bin/\nusr/bin/sudo\n").unwrap();
        let has = |sum: &str| h.recorded(&sudo, sum, "-");
        assert_eq!(has("5a5a"), Known::Ships("sudo-1.9-1 (pacman)".into()));
        assert_eq!(has("0101"), Known::NotOnRecord);
        std::fs::write(local.join("files"), "%FILES%\nusr/bin/su\n").unwrap();
        assert_eq!(has("5a5a"), Known::NotOnRecord);
        let _ = std::fs::remove_dir_all(&h.root);
    }
}
