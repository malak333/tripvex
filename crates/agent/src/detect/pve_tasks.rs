//! What Proxmox VE writes down about itself: its task log, and which storages
//! it has. (Its access log is read elsewhere.)
//!
//! Everything that is done to guests is a task, whether by the web interface,
//! the API, `qm`, `pct`, the scheduler or high availability. `index` has the
//! finished ones, one line each. When it is longer than 50,000 bytes it becomes
//! `index.1`, and a new one begins with the next task.

use crate::util::clip;
use std::path::{Path, PathBuf};

/// What a task does to a guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    Destroy,
    /// Without asking the guest.
    Stop,
    Shut,
    Make,
    /// It goes on running somewhere else.
    Move,
    /// A volume in a storage: a disk or a backup.
    Image,
    /// Something else that removes disks when it is done, or fails.
    Disks,
    /// The same for snapshots.
    Snapshots,
    Other,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Task {
    pub what: What,
    pub guest: Option<u32>,
    /// For `Image`.
    pub storage: String,
    pub user: String,
    /// Unix seconds. 0: it still runs.
    pub end: u64,
    pub ok: bool,
    pub upid: String,
}

/// `<UPID> <end> <status>` in `index`, and `<UPID> 0` or `<UPID> 1 <end> <status>`
/// in `active`. What does not look like that exactly is not taken.
pub fn task(line: &str, now: u64) -> Option<Task> {
    let (upid, rest) = line.split_once(' ')?;
    // UPID:<node>:<pid>:<its start>:<start>:<type>:<id>:<user>:
    let part: Vec<&str> = upid.split(':').collect();
    let ["UPID", _node, pid, pstart, start, kind, id, user, ""] = part[..] else {
        return None;
    };
    let hex = |s: &str| match (8..=9).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
    {
        true => u64::from_str_radix(s, 16).ok(),
        false => None,
    };
    let word = |s: &str| {
        s.len() <= 80
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@!._+-".contains(&b))
    };
    let start = hex(pid).and(hex(pstart)).and(hex(start))?;
    if line.len() > 4096 || upid.len() > 400 || kind.is_empty() || !word(kind) || !word(id) {
        return None;
    }
    let (end, status) = match rest.split_once(' ') {
        Some(("1", rest)) => rest.split_once(' ')?,
        Some(done) => done,
        None => ("", ""),
    };
    let end = match end {
        "" => 0,
        end => hex(end)?,
    };
    // (A clock that was wrong, or somebody who wants it to count for ever.)
    if end > now + 300 || start > now + 300 {
        return None;
    }
    let what = match kind {
        "qmdestroy" | "vzdestroy" => What::Destroy,
        "qmstop" | "vzstop" | "hastop" => What::Stop,
        "qmshutdown" | "vzshutdown" | "stopall" | "qmsuspend" | "vzsuspend" | "suspendall" => {
            What::Shut
        }
        // (Not a clone: that names the guest it is made from.)
        "qmcreate" | "vzcreate" => What::Make,
        "qmigrate" | "vzmigrate" | "hamigrate" => What::Move,
        "imgdel" => What::Image,
        "qmrestore" | "vzrestore" | "qmclone" | "vzclone" | "qmmove" | "move_volume"
        | "qmtemplate" | "vztemplate" => What::Disks,
        "qmdelsnapshot" | "vzdelsnapshot" | "qmsnapshot" | "vzsnapshot" | "qmrollback"
        | "vzrollback" | "vzdump" => What::Snapshots,
        _ => What::Other,
    };
    let (guest, storage) = id.split_once('@').unwrap_or((id, ""));
    Some(Task {
        what,
        guest: guest
            .parse()
            .ok()
            .filter(|n| (100..1_000_000_000).contains(n)),
        storage: storage.into(),
        user: clip(user, 80),
        end,
        ok: status == "OK" || status.starts_with("WARNINGS:"),
        upid: upid.into(),
    })
}

/// One of the storages in /etc/pve/storage.cfg.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Store {
    pub kind: String,
    pub name: String,
    path: String,
    content: Vec<String>,
    /// Another name for its directory with backups.
    dumps: Option<String>,
    disabled: bool,
}

impl Store {
    pub fn has_backups(&self) -> bool {
        !self.disabled && (self.kind == "pbs" || self.content.iter().any(|c| c == "backup"))
    }

    /// Are the volumes of guests in it their disks?
    pub fn has_disks_only(&self) -> bool {
        let disks = |c: &String| c == "images" || c == "rootdir";
        !self.has_backups() && self.content.iter().any(disks)
    }

    /// Where its backups are, if that is a directory of this host.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn dump_dir(&self) -> Option<PathBuf> {
        let own = matches!(self.kind.as_str(), "dir" | "btrfs") && self.path.starts_with('/');
        let sub = self.dumps.as_deref().unwrap_or("dump");
        (own && self.has_backups()).then(|| Path::new(&self.path).join(sub.trim_start_matches('/')))
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn stores(cfg: &str) -> Vec<Store> {
    let mut out: Vec<Store> = Vec::new();
    for l in cfg.lines().filter(|l| !l.trim_start().starts_with('#')) {
        if !l.starts_with([' ', '\t']) {
            if let Some((kind, name)) = l.split_once(':') {
                if out.len() >= 64 {
                    break;
                }
                out.push(Store {
                    kind: kind.trim().into(),
                    name: name.trim().into(),
                    ..Store::default()
                });
            }
            continue;
        }
        let Some(s) = out.last_mut() else { continue };
        let l = l.trim();
        let (key, value) = l.split_once([' ', '\t']).unwrap_or((l, ""));
        let list = || value.split(',').map(str::trim);
        match key {
            "path" => s.path = value.trim().into(),
            "content" => s.content = list().map(String::from).collect(),
            "content-dirs" => {
                s.dumps = list().find_map(|d| d.strip_prefix("backup=").map(String::from))
            }
            "disable" => s.disabled = value.trim() != "0",
            _ => {}
        }
    }
    out
}

/// The guest whose backup this is, and when it was made as its name says.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn backup(name: &str) -> Option<(u32, u64)> {
    // vzdump-qemu-100-2026_12_30-02_00_00.vma.zst
    let rest = name.strip_prefix("vzdump-")?;
    let (_, rest) = rest
        .split_once('-')
        .filter(|(k, _)| matches!(*k, "qemu" | "lxc" | "openvz"))?;
    let (guest, rest) = rest.split_once('-')?;
    let (time, end) = rest.split_once('.')?;
    let archive = ["tgz", "tar", "vma"]
        .iter()
        .find_map(|e| end.strip_prefix(e))
        .is_some_and(|e| matches!(e, "" | ".gz" | ".lzo" | ".zst" | ".bz2"));
    let digits: String = time.chars().filter(char::is_ascii_digit).collect();
    let is = archive && time.len() == 19 && digits.len() == 14;
    is.then(|| Some((guest.parse().ok()?, digits.parse().ok()?)))?
}

/// The guest that a process is: `kvm -id 100 -name web,... `, or the
/// `lxc-start -F -n 101` in front of a container.
pub fn guest(p: &tripvex_common::ProcInfo) -> Option<(u32, String)> {
    // (Whatever a container calls its programs, it cannot start one below the
    // first process of the host.)
    if p.ppid != 1 || p.user != "root" {
        return None;
    }
    let exe = p.exe.trim_end_matches(" (deleted)");
    let words: Vec<&str> = p.cmdline.split_whitespace().take(64).collect();
    let after = |o: &str| {
        let at = words.iter().position(|w| *w == o)?;
        words.get(at + 1).copied()
    };
    if exe == "/usr/bin/kvm" || exe.starts_with("/usr/bin/qemu-system-") {
        let name = after("-name").and_then(|n| n.split(',').next());
        return Some((after("-id")?.parse().ok()?, clip(name.unwrap_or(""), 64)));
    }
    if exe == "/usr/bin/lxc-start" {
        // (`[lxc monitor] /var/lib/lxc 101`, where it went to the background.)
        let n = after("-n").or_else(|| words.last().copied())?;
        return Some((n.parse().ok()?, String::new()));
    }
    None
}

// -------------------------------------------------------------- the task log

/// `index`, read as it grows. The file that was read from stays open: its last
/// lines are written just before it gets another name.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub struct Log {
    dir: PathBuf,
    open: Option<Open>,
}

#[cfg(target_os = "linux")]
struct Open {
    file: std::fs::File,
    id: (u64, u64),
    at: u64,
}

#[cfg(target_os = "linux")]
impl Log {
    const AT_ONCE: u64 = 1 << 20;

    /// `dir`: without links on the way.
    pub fn new(dir: PathBuf) -> Log {
        Log { dir, open: None }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// New lines since the last call. The first time all there are, with those
    /// of the file before.
    pub fn fresh(&mut self) -> Vec<String> {
        let mut out = match &mut self.open {
            Some(o) => o.rest(),
            None => {
                let old = self.find("index.1");
                old.map_or_else(Vec::new, |mut o| o.rest())
            }
        };
        let id = self.open.as_ref().map(|o| o.id);
        let index = self.dir.join("index");
        let there = super::extended::places::held_now(&index);
        let there = there.and_then(|h| h.quick()).map(|q| q.id);
        if there.is_some() && there != id {
            if let Some(mut o) = self.find("index") {
                out.extend(o.rest());
                self.open = Some(o);
            }
        }
        out
    }

    /// Whoever the directory belongs to: no link is followed, and nothing but a
    /// regular file on a disk is opened.
    fn find(&self, name: &str) -> Option<Open> {
        let held = super::extended::places::held_now(&self.dir.join(name))?;
        let id = held.quick().filter(|q| q.is_file())?.id;
        let file = held.open()?;
        Some(Open { file, id, at: 0 })
    }
}

#[cfg(target_os = "linux")]
impl Open {
    fn rest(&mut self) -> Vec<String> {
        use std::io::{Read, Seek, SeekFrom};
        let mut buf = Vec::new();
        if self.file.metadata().is_ok_and(|m| m.len() < self.at) {
            self.at = 0; // emptied
        }
        if self.file.seek(SeekFrom::Start(self.at)).is_err()
            || (&self.file)
                .take(Log::AT_ONCE)
                .read_to_end(&mut buf)
                .is_err()
        {
            return Vec::new();
        }
        // (Half a line is read again. One without an end is no log.)
        let end = buf.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        let end = match end {
            0 if buf.len() as u64 >= Log::AT_ONCE => buf.len(),
            end => end,
        };
        self.at += end as u64;
        let text = String::from_utf8_lossy(&buf[..end]);
        text.lines()
            .filter(|l| l.len() <= 4096)
            .map(String::from)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tripvex_common::ProcInfo;

    const NOW: u64 = 0x6B2B_0000;

    #[test]
    fn lines_of_the_task_log() {
        let line = |kind: &str, id: &str, user: &str, rest: &str| {
            format!(
                "UPID:pve-1:0000A1B2:00C3D4E5:6B2AFFF0:{}:{}:{}: {}",
                kind, id, user, rest
            )
        };
        let t = task(&line("qmdestroy", "100", "root@pam", "6B2AFFFF OK"), NOW).unwrap();
        assert_eq!((t.what, t.guest, t.ok), (What::Destroy, Some(100), true));
        assert_eq!((t.user.as_str(), t.end), ("root@pam", 0x6B2A_FFFF));
        for (kind, id, what, guest) in [
            ("vzstop", "101", What::Stop, Some(101)),
            ("stopall", "", What::Shut, None),
            ("qmclone", "100", What::Disks, Some(100)),
            ("qmcreate", "100", What::Make, Some(100)),
            ("hamigrate", "100", What::Move, Some(100)),
            ("vzdelsnapshot", "101", What::Snapshots, Some(101)),
            ("imgdel", "100@local-zfs", What::Image, Some(100)),
            ("imgdel", "local", What::Image, None),
            ("vncshell", "", What::Other, None),
        ] {
            let t = task(
                &line(kind, id, "ann@pve!token", "6B2AFFFF WARNINGS: 1"),
                NOW,
            )
            .unwrap();
            assert_eq!((t.what, t.guest, t.ok), (what, guest, true), "{}", kind);
        }
        assert!(
            !task(
                &line("qmdestroy", "100", "a@pve", "6B2AFFFF VM is running"),
                NOW
            )
            .unwrap()
            .ok
        );
        // As in `active`.
        assert_eq!(
            task(&line("qmrestore", "100", "a@pve", "0"), NOW)
                .unwrap()
                .end,
            0
        );
        assert_eq!(
            task(&line("qmrestore", "100", "a@pve", "1 6B2AFFFF OK"), NOW)
                .unwrap()
                .end,
            0x6B2A_FFFF
        );
        for bad in [
            line("qmdestroy", "100", "a@pve", "6B2C0000 OK"), // tomorrow
            line("qmdestroy", "100", "a@pve", "xyz OK"),
            line("qmdestroy", "1/0", "a@pve", "6B2AFFFF OK"),
            line("qm\tdestroy", "100", "a@pve", "6B2AFFFF OK"),
            line("qmdestroy", "100", "a@pve:x", "6B2AFFFF OK"),
            line(
                "qmdestroy",
                "100",
                "a@pve",
                &format!("6B2AFFFF {}", "x".repeat(5000)),
            ),
            line("qmdestroy", "100", "a@pve", "6B2AFFFF OK").replace("0000A1B2", "A1B2"),
            "UPID:x 6B2AFFFF OK".into(),
            String::new(),
        ] {
            assert_eq!(task(&bad, NOW), None, "{}", bad);
        }
    }

    #[test]
    fn storages() {
        let all = stores("# x\ndir: local\n\tpath /var/lib/vz\n\tcontent iso,vztmpl,backup\n\ndir: usb\n\tpath /mnt/usb\n\tcontent backup\n\tcontent-dirs backup=old,iso=x\n\ndir: off\n\tpath /x\n\tcontent backup\n\tdisable\n\nzfspool: local-zfs\n\tpool rpool/data\n\tcontent images,rootdir\n\nnfs: nas\n\tpath /mnt/pve/nas\n\tcontent images,backup\n\npbs: main\n\tserver 192.0.2.7\n");
        let names = |f: fn(&Store) -> bool| -> Vec<&str> {
            all.iter()
                .filter(|s| f(s))
                .map(|s| s.name.as_str())
                .collect()
        };
        assert_eq!(names(Store::has_backups), ["local", "usb", "nas", "main"]);
        assert_eq!(names(Store::has_disks_only), ["local-zfs"]);
        let dirs: Vec<PathBuf> = all.iter().filter_map(Store::dump_dir).collect();
        if cfg!(unix) {
            assert_eq!(
                dirs,
                [PathBuf::from("/var/lib/vz/dump"), "/mnt/usb/old".into()]
            );
        }
        assert!(stores("\tpath /x\nnonsense\n").is_empty());
    }

    #[test]
    fn names_of_backups() {
        assert_eq!(
            backup("vzdump-qemu-100-2026_12_30-02_00_00.vma.zst"),
            Some((100, 20261230020000))
        );
        assert_eq!(
            backup("vzdump-lxc-101-2026_12_30-02_00_00.tgz"),
            Some((101, 20261230020000))
        );
        for no in [
            "vzdump-qemu-100-2026_12_30-02_00_00.log",
            "vzdump-qemu-100-2026_12_30-02_00_00.vma.dat",
            "vzdump-qemu-100-now.vma",
            "vzdump-other-100-2026_12_30-02_00_00.vma",
            "debian.iso",
        ] {
            assert_eq!(backup(no), None, "{}", no);
        }
    }

    #[test]
    fn processes_that_are_guests() {
        let p = |exe: &str, cmdline: &str| ProcInfo {
            pid: 500,
            ppid: 1,
            exe: exe.into(),
            cmdline: cmdline.into(),
            user: "root".into(),
            ..Default::default()
        };
        let kvm = p(
            "/usr/bin/qemu-system-x86_64 (deleted)",
            "/usr/bin/kvm -id 100 -name web,debug-threads=on -no-shutdown",
        );
        assert_eq!(guest(&kvm), Some((100, "web".into())));
        let lxc = p("/usr/bin/lxc-start", "/usr/bin/lxc-start -F -n 101");
        assert_eq!(guest(&lxc), Some((101, String::new())));
        let lxc = p("/usr/bin/lxc-start", "[lxc monitor] /var/lib/lxc 101");
        assert_eq!(guest(&lxc), Some((101, String::new())));
        for other in [
            ProcInfo {
                ppid: 900,
                ..kvm.clone()
            },
            ProcInfo {
                user: "container-uid:0".into(),
                ..kvm.clone()
            },
            p("/tmp/kvm", "/usr/bin/kvm -id 100"),
            p("/usr/bin/kvm", "/usr/bin/kvm -id"),
            p("/usr/bin/lxc-start", "/usr/bin/lxc-start -F -n web"),
        ] {
            assert_eq!(guest(&other), None, "{:?}", other);
        }
    }
}
