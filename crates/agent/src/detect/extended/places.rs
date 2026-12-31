//! Looking at files that others control, without being held up by them.
//!
//! A network file system whose server is gone does not answer, and neither
//! does a FIFO that nobody writes to: whoever asks waits for ever. The rules
//! here walk many more directories than the agent did before, so they ask
//! first.
//!
//! An ordinary user can have such a file system too, in a namespace of their
//! own, and a link in their home can lead there at any moment. So nothing that
//! a user may own is looked up with a link on the way: `real` finds out where
//! a path leads, and `stat`, `read`, `open` and `list` only take such a path.

#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::Metadata;
use std::path::{Component, Path, PathBuf};

/// File systems on local disks or in memory. (Others can hang.)
pub const LOCAL: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs", "jfs", "reiserfs", "bcachefs",
    "overlay", "tmpfs", "vfat", "exfat", "ntfs3", "nilfs2",
];
/// What the kernel itself answers for.
const KERNEL: &[&str] = &[
    "aufs",
    "binfmt_misc",
    "bpf",
    "cgroup",
    "cgroup2",
    "configfs",
    "debugfs",
    "devpts",
    "devtmpfs",
    "efivarfs",
    "erofs",
    "fusectl",
    "hugetlbfs",
    "iso9660",
    "mqueue",
    "nsfs",
    "proc",
    "pstore",
    "ramfs",
    "rootfs",
    "rpc_pipefs",
    "securityfs",
    "selinuxfs",
    "squashfs",
    "sysfs",
    "tracefs",
    "udf",
];

/// The mounts of this host that may not answer, as they are now.
#[derive(Debug, Default, Clone)]
pub struct Places {
    far: Vec<PathBuf>,
    /// Nothing here can be trusted to answer.
    closed: bool,
}

/// More mounts than fit in here nobody has for a good reason, and anybody can
/// make as many as they like in a namespace of their own.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MOST_MOUNTS: u64 = 256 * 1024;

impl Places {
    pub fn now() -> Places {
        Places::of(&crate::util::read_lossy("/proc/self/mounts").unwrap_or_default())
    }

    /// As that process sees them: one in a container has others. In a user
    /// namespace of their own ordinary users can mount things too, and so can
    /// root in many a container. One that never answers can lie below one that
    /// looks harmless. So nothing in there is looked at.
    #[cfg(unix)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn of_process(pid: u32) -> Places {
        let same = |what: &str| {
            let of = |pid: &str| std::fs::read_link(format!("/proc/{}/ns/{}", pid, what)).ok();
            let theirs = of(&pid.to_string());
            theirs.is_none() || theirs == of("self")
        };
        if !same("user") {
            return Places::closed();
        }
        if same("mnt") && same_root(pid) {
            return Places::now();
        }
        let list = crate::util::read_capped(format!("/proc/{}/mounts", pid), MOST_MOUNTS);
        Places::of_other(&list.unwrap_or_default(), Places::now())
    }

    fn closed() -> Places {
        Places {
            closed: true,
            ..Places::default()
        }
    }

    /// A path can be looked up as that process sees it, or as this one does.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn of_other(theirs: &[u8], own: Places) -> Places {
        if theirs.len() as u64 >= MOST_MOUNTS {
            return Places::closed();
        }
        let mut all = Places::of(&String::from_utf8_lossy(theirs));
        all.far.extend(own.far);
        all
    }

    pub fn of(mounts: &str) -> Places {
        let mut far = Vec::new();
        for l in mounts.lines() {
            let mut f = l.split_whitespace();
            let (Some(dir), Some(ty)) = (f.nth(1), f.next()) else {
                continue;
            };
            let dir = PathBuf::from(unescaped(dir));
            // (A host whose root lies on the network waits for it anyway.)
            if !LOCAL.contains(&ty)
                && !KERNEL.contains(&ty)
                && dir != Path::new("/")
                && !far.contains(&dir)
            {
                far.push(dir);
            }
        }
        Places {
            far,
            ..Places::default()
        }
    }

    /// Can this be looked at without waiting for another machine? What lies
    /// on the same mount as `base` can: that one is in use anyway, such as
    /// home directories on a file server.
    pub fn near(&self, base: &Path, p: &Path) -> bool {
        let far = |m: &PathBuf| p.starts_with(m) && !base.starts_with(m);
        !self.closed && !self.far.iter().any(far)
    }

    /// The first mount at or below `dir` that is left out.
    pub fn left_out(&self, dir: &Path) -> Option<&Path> {
        let mut at = self.far.iter().filter(|m| m.starts_with(dir));
        at.next().map(PathBuf::as_path)
    }

    /// Where a path leads to, with every link followed: like
    /// `fs::canonicalize`, but `None` as soon as it leaves for a place that
    /// may not answer.
    pub fn real(&self, base: &Path, p: &Path) -> Option<PathBuf> {
        self.real_within(base, p, &mut 10_000)
    }

    /// The same with a limit: links in a user's home can be made to take
    /// very many steps. `None` once there are none left.
    pub fn real_within(&self, base: &Path, p: &Path, steps: &mut u32) -> Option<PathBuf> {
        self.real_below("/", base, p, steps)
    }

    /// The same as a process sees it. `top`: its `/proc/<pid>/root/`.
    pub fn real_below(&self, top: &str, base: &Path, p: &Path, steps: &mut u32) -> Option<PathBuf> {
        let mut out = PathBuf::from("/");
        let mut at = Held::top(top).ok()?;
        let mut todo: Vec<std::ffi::OsString> = Vec::new();
        let push = |todo: &mut Vec<std::ffi::OsString>, p: &Path| {
            for c in p.components().rev() {
                match c {
                    Component::Normal(n) => todo.push(n.into()),
                    Component::ParentDir => todo.push("..".into()),
                    _ => {}
                }
            }
        };
        if !p.is_absolute() {
            return None;
        }
        push(&mut todo, p);
        let mut links = 0;
        while let Some(n) = todo.pop() {
            *steps = steps.checked_sub(1)?;
            if n == ".." {
                out.pop();
                at = at.entry(&n).ok()?;
                continue;
            }
            let next = out.join(&n);
            if !self.near(base, &next) {
                return None;
            }
            let there = at.entry(&n).ok()?;
            if there.metadata().ok()?.is_symlink() {
                links += 1;
                if links > 40 {
                    return None;
                }
                let to = there.leads_to().ok()?;
                if to.is_absolute() {
                    out = PathBuf::from("/");
                    at = Held::top(top).ok()?;
                }
                push(&mut todo, &to);
            } else {
                (out, at) = (next, there);
            }
        }
        Some(out)
    }
}

/// Is there a local disk, or memory, behind this device, as that process sees
/// it? The kernel says so, whatever the paths are. In a user namespace of their
/// own (an unprivileged container) users can mount some things that rest on
/// others, so only what they cannot mount counts there.
#[cfg(target_os = "linux")]
pub fn answers(pid: u32, device: u64) -> bool {
    answering(pid).is_some_and(|all| all.contains(&device))
}

/// All such devices.
#[cfg(target_os = "linux")]
fn answering(pid: u32) -> Option<HashSet<u64>> {
    let of = |pid: &str| std::fs::read_link(format!("/proc/{}/ns/user", pid)).ok();
    let theirs = of(&pid.to_string())?;
    let list = crate::util::read_capped(format!("/proc/{}/mountinfo", pid), MOST_MOUNTS)?;
    let own_users = Some(theirs) == of("self");
    ((list.len() as u64) < MOST_MOUNTS)
        .then(|| answering_in(&String::from_utf8_lossy(&list), own_users))
}

#[cfg(target_os = "linux")]
fn answering_in(mountinfo: &str, own_users: bool) -> HashSet<u64> {
    const RESTS_ON_OTHERS: &[&str] = &["overlay", "tmpfs"];
    let device = |l: &str| {
        // 36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw
        let (a, b) = l.split(' ').nth(2)?.split_once(':')?;
        let ty = l.split_once(" - ")?.1.split(' ').next()?;
        let answers = LOCAL.contains(&ty) && (own_users || !RESTS_ON_OTHERS.contains(&ty))
            || matches!(ty, "squashfs" | "erofs" | "iso9660");
        answers.then_some(libc::makedev(a.parse().ok()?, b.parse().ok()?) as u64)
    };
    mountinfo.lines().filter_map(device).collect()
}

/// A directory as /proc/mounts names it: there, some characters are written as
/// their number.
pub fn unescaped(dir: &str) -> String {
    let mut out = dir.to_string();
    for (number, c) in [
        ("\\040", " "),
        ("\\011", "\t"),
        ("\\012", "\n"),
        ("\\134", "\\"),
    ] {
        out = out.replace(number, c);
    }
    out
}

/// Something that was reached without following a link. Its path can lead
/// elsewhere a moment later. This cannot.
pub struct Held {
    /// Where to ask for it.
    path: PathBuf,
    #[cfg(target_os = "linux")]
    file: Option<std::fs::File>,
}

impl Held {
    /// For what only root decides about.
    pub fn by_name(path: PathBuf) -> Held {
        Held {
            path,
            #[cfg(target_os = "linux")]
            file: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn of(file: std::fs::File) -> Held {
        use std::os::fd::AsRawFd;
        Held {
            path: format!("/proc/self/fd/{}", file.as_raw_fd()).into(),
            file: Some(file),
        }
    }

    /// Where to begin: a directory (with a slash at its end, if it is one of
    /// the links below /proc), or an open file there.
    pub fn top(path: &str) -> std::io::Result<Held> {
        // Without user namespaces (Linux 3.8) nobody but root can have such a
        // file system out of sight, and names do.
        #[cfg(target_os = "linux")]
        {
            static USERS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            if *USERS.get_or_init(|| Path::new("/proc/self/ns/user").exists()) {
                let file = crate::detect::fim::hold(libc::AT_FDCWD, Path::new(path), 0)?;
                return Ok(Held::of(file));
            }
        }
        Ok(Held::by_name(path.into()))
    }

    /// What this directory has under that name. A link is not followed, and
    /// has nothing in it.
    fn entry(&self, name: &OsStr) -> std::io::Result<Held> {
        #[cfg(target_os = "linux")]
        if let Some(f) = &self.file {
            use std::os::fd::AsRawFd;
            let (from, name) = (f.as_raw_fd(), Path::new(name));
            return crate::detect::fim::hold(from, name, libc::O_NOFOLLOW).map(Held::of);
        }
        if self.metadata()?.is_symlink() {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let path = self.path.join(name);
        std::fs::symlink_metadata(&path)?;
        Ok(Held::by_name(path))
    }

    /// (Of a link: its own.)
    pub fn metadata(&self) -> std::io::Result<Metadata> {
        #[cfg(target_os = "linux")]
        if let Some(f) = &self.file {
            return f.metadata();
        }
        std::fs::symlink_metadata(&self.path)
    }

    /// The same without waiting for an answer, whatever this is.
    #[cfg(unix)]
    pub fn quick(&self) -> Option<Quick> {
        at_once(&self.path)
    }

    /// Is it this very thing, whatever becomes of its name?
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn is_open(&self) -> bool {
        #[cfg(target_os = "linux")]
        return self.file.is_some();
        #[cfg(not(target_os = "linux"))]
        false
    }

    /// The path to ask for it by.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where this link leads to.
    pub fn leads_to(&self) -> std::io::Result<PathBuf> {
        #[cfg(target_os = "linux")]
        if let Some(f) = &self.file {
            use std::os::{fd::AsRawFd, unix::ffi::OsStringExt};
            let mut b = vec![0u8; libc::PATH_MAX as usize];
            // SAFETY: an open descriptor, an empty name that ends in a NUL
            // byte, and a buffer of that size.
            let n = unsafe {
                libc::readlinkat(f.as_raw_fd(), c"".as_ptr(), b.as_mut_ptr().cast(), b.len())
            };
            b.truncate(usize::try_from(n).map_err(|_| std::io::Error::last_os_error())?);
            return Ok(std::ffi::OsString::from_vec(b).into());
        }
        std::fs::read_link(&self.path)
    }

    /// The regular file that this is, opened without waiting.
    pub fn open(&self) -> Option<std::fs::File> {
        crate::detect::fim::open_regular(&self.path).ok()?
    }

    /// The first `max` bytes of that file.
    pub fn read(&self, max: u64) -> Option<Vec<u8>> {
        use std::io::Read;
        let mut out = Vec::new();
        self.open()?.take(max).read_to_end(&mut out).ok()?;
        Some(out)
    }
}

/// What lies at this path, if no link is on the way.
pub fn held(path: &Path) -> std::io::Result<Held> {
    held_below("/", path)
}

/// The same as a process sees it. `top`: its `/proc/<pid>/root/`.
pub fn held_below(top: &str, path: &Path) -> std::io::Result<Held> {
    let mut at = Held::top(top)?;
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => at = at.entry(n)?,
            _ => return Err(std::io::ErrorKind::InvalidInput.into()),
        }
    }
    Ok(at)
}

/// The same as that process sees it. `None`: it cannot be asked for without the
/// danger to wait for ever.
///
/// Where users can mount things themselves (see `Places::of_process`) no list
/// of the mounts is good for longer than a moment. So there each step is taken
/// from a directory that is held, once it is known to be on a disk.
#[cfg(target_os = "linux")]
pub fn held_by(pid: u32, path: &Path) -> Option<std::io::Result<Held>> {
    let (top, root) = (format!("/proc/{}/root/", pid), Path::new("/"));
    let places = Places::of_process(pid);
    if !places.closed {
        return places.near(root, path).then(|| held_below(&top, path));
    }
    let devices = answering(pid)?;
    let mounts = crate::util::read_capped(format!("/proc/{}/mounts", pid), MOST_MOUNTS)?;
    if !Places::of_other(&mounts, Places::now()).near(root, path) {
        return None;
    }
    let on_disk = |h: &Held| h.quick().is_some_and(|q| devices.contains(&q.id.0));
    let mut at = Held::top(&top).ok().filter(on_disk)?;
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => match at.entry(n) {
                Ok(next) => at = Some(next).filter(on_disk)?,
                Err(e) => return Some(Err(e)),
            },
            _ => return None,
        }
    }
    Some(Ok(at))
}

/// The same for a file in a directory that is not root's: `None` if it lies
/// where nobody may answer. Whoever owns the directory can have something
/// mounted there at any moment, and gone again at the next look at the mounts.
/// So nothing is looked up in what a step led to before that was seen to be
/// there still, and not to be mounted by somebody who may not answer.
#[cfg(target_os = "linux")]
pub fn held_now(path: &Path) -> Option<Held> {
    held_while(path, || Places::now().near(Path::new("/"), path))
}

#[cfg(target_os = "linux")]
fn held_while(path: &Path, near: impl Fn() -> bool) -> Option<Held> {
    let id = |h: &Held| h.quick().map(|q| q.id);
    let mut at = Held::top("/").ok()?;
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => {
                let next = at.entry(n).ok()?;
                if !near() {
                    return None;
                }
                let still = at.entry(n).ok()?;
                id(&next).filter(|i| id(&still) == Some(*i))?;
                at = next;
            }
            _ => return None,
        }
    }
    Some(at)
}

/// The first `max` bytes of the regular file there.
#[cfg(target_os = "linux")]
#[allow(dead_code)] // the output of Proxmox VE's tasks
pub fn read_now(path: &Path, max: u64) -> Option<Vec<u8>> {
    let held = held_now(path)?;
    held.quick().filter(Quick::is_file)?;
    held.read(max)
}

/// `fs::symlink_metadata` for a path without links on the way.
pub fn stat(path: &Path) -> std::io::Result<Metadata> {
    held(path)?.metadata()
}

pub fn exists(path: &Path) -> bool {
    held(path).is_ok()
}

pub fn is_dir(path: &Path) -> bool {
    stat(path).is_ok_and(|m| m.is_dir())
}

/// `fs::read_link`, the same way.
pub fn leads_to(path: &Path) -> std::io::Result<PathBuf> {
    held(path)?.leads_to()
}

/// The first `max` bytes of a file that only root decides about: links are
/// followed. Anything else is not opened, and opening never waits.
pub fn read_system(path: &Path, max: u64) -> Option<Vec<u8>> {
    Held::by_name(path.into()).read(max)
}

/// The regular file at a path without links, opened without waiting. Anything
/// else is not opened.
pub fn open(path: &Path) -> Option<std::fs::File> {
    let held = held(path).ok()?;
    held.metadata().ok().filter(|m| m.is_file())?;
    held.open()
}

/// Its first `max` bytes.
pub fn read(path: &Path, max: u64) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    open(path)?.take(max).read_to_end(&mut out).ok()?;
    Some(out)
}

/// `fs::read_dir` for a path without links.
pub fn list(dir: &Path) -> std::io::Result<List> {
    let at = held(dir)?;
    if at.metadata()?.is_symlink() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let entries = std::fs::read_dir(&at.path)?;
    let dir = dir.to_path_buf();
    Ok(List { dir, entries })
}

pub struct List {
    dir: PathBuf,
    entries: std::fs::ReadDir,
}

pub struct Entry {
    path: PathBuf,
    entry: std::fs::DirEntry,
}

impl Iterator for List {
    type Item = std::io::Result<Entry>;

    fn next(&mut self) -> Option<Self::Item> {
        let entry = match self.entries.next()? {
            Ok(e) => e,
            Err(e) => return Some(Err(e)),
        };
        let path = self.dir.join(entry.file_name());
        Some(Ok(Entry { path, entry }))
    }
}

impl Entry {
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }

    pub fn file_name(&self) -> std::ffi::OsString {
        self.entry.file_name()
    }

    pub fn file_type(&self) -> std::io::Result<std::fs::FileType> {
        self.entry.file_type()
    }

    #[cfg(unix)]
    pub fn number(&self) -> u64 {
        use std::os::unix::fs::DirEntryExt;
        self.entry.ino()
    }

    #[cfg(not(unix))]
    pub fn number(&self) -> u64 {
        0
    }
}

/// Is this open file the one that has this name, or one that had it and is
/// gone? Any process can have been handed one from somewhere else.
/// `top`: as for `held_below`.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn has_name(top: &str, name: &Path, file: &Quick) -> bool {
    let id = |p: &Path| held_below(top, p).ok()?.quick().map(|q| q.id);
    id(name) == Some(file.id)
        || file.links == 0 && name.parent().and_then(id).is_some_and(|d| d.0 == file.id.0)
}

/// A file as the kernel knows it already.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Quick {
    /// Which file it is: its file system, and its number there.
    pub id: (u64, u64),
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u64,
    pub size: u64,
    pub mtime: (i64, i64),
    pub ctime: (i64, i64),
    /// When it was made, where the file system keeps that.
    pub born: Option<i64>,
}

#[cfg(unix)]
impl Quick {
    pub fn is_file(&self) -> bool {
        self.mode & 0o170_000 == 0o100_000
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn is_fifo(&self) -> bool {
        self.mode & 0o170_000 == 0o010_000
    }

    fn of(m: &std::fs::Metadata) -> Quick {
        use std::os::unix::fs::MetadataExt;
        Quick {
            id: (m.dev(), m.ino()),
            mode: m.mode(),
            uid: m.uid(),
            gid: m.gid(),
            links: m.nlink(),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
            born: None,
        }
    }
}

/// What `/proc/<pid>/exe`, `root` or `fd/0` leads to, without asking whoever
/// provides that file system: it can be the user's own, and never answer.
#[cfg(unix)]
pub fn at_once(p: &Path) -> Option<Quick> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
        // SAFETY: an all-zero statx is valid, and the call only writes to it.
        let mut s: libc::statx = unsafe { std::mem::zeroed() };
        // (The system call itself: see `procs::program`.)
        // SAFETY: a NUL-terminated path and a valid out pointer.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_statx,
                libc::AT_FDCWD,
                path.as_ptr(),
                libc::AT_STATX_DONT_SYNC,
                libc::STATX_BASIC_STATS | libc::STATX_BTIME,
                &mut s as *mut libc::statx,
            )
        };
        if rc == 0 {
            let time = |t: libc::statx_timestamp| (t.tv_sec, i64::from(t.tv_nsec));
            return Some(Quick {
                id: (
                    libc::makedev(s.stx_dev_major, s.stx_dev_minor) as u64,
                    s.stx_ino,
                ),
                mode: u32::from(s.stx_mode),
                uid: s.stx_uid,
                gid: s.stx_gid,
                links: u64::from(s.stx_nlink),
                size: s.stx_size,
                mtime: time(s.stx_mtime),
                ctime: time(s.stx_ctime),
                born: (s.stx_mask & libc::STATX_BTIME != 0).then_some(s.stx_btime.tv_sec),
            });
        }
        // Before Linux 4.11 nobody but root could mount such a thing out of
        // sight.
        let e = std::io::Error::last_os_error().raw_os_error();
        if !matches!(e, Some(libc::ENOSYS) | Some(libc::EPERM)) {
            return None;
        }
    }
    std::fs::metadata(p).ok().map(|m| Quick::of(&m))
}

/// Does this process see the files of this host under the same names, unlike
/// one in a container? (Also if it has ended.)
#[cfg(unix)]
pub fn same_root(pid: u32) -> bool {
    let id = |p: &str| at_once(Path::new(p)).map(|f| f.id);
    let theirs = id(&format!("/proc/{}/root/", pid));
    theirs.is_none() || theirs == id("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_that_may_not_answer() {
        let p = Places::of(
            "/dev/sda1 / ext4 rw 0 0\nproc /proc proc rw 0 0\nnas:/a /srv/my\\040data nfs4 rw 0 0\nnas:/home /home nfs rw 0 0\nsshfs#x /data fuse.sshfs rw 0 0\n/dev/sdb1 /data/disk ext4 rw 0 0\nsystemd-1 /misc autofs rw 0 0\n",
        );
        let root = Path::new("/");
        for far in [
            "/srv/my data",
            "/srv/my data/x",
            "/data",
            "/data/disk/x",
            "/misc/a",
        ] {
            assert!(!p.near(root, Path::new(far)), "{}", far);
        }
        for near in ["/", "/srv", "/srv/other", "/database", "/proc/1", "/etc"] {
            assert!(p.near(root, Path::new(near)), "{}", near);
        }
        let ann = Path::new("/home/ann");
        assert!(p.near(ann, Path::new("/home/ann/.ssh/id_rsa")));
        assert!(!p.near(ann, Path::new("/data/x")));
        assert_eq!(
            p.left_out(Path::new("/srv")),
            Some(Path::new("/srv/my data"))
        );
        assert_eq!(p.left_out(Path::new("/etc")), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_device_that_answers() {
        let of = |a, b| libc::makedev(a, b) as u64;
        let all = "36 35 252:7 / / rw,relatime master:1 - ext4 /dev/mapper/a rw\n40 36 0:51 / /x rw - fuse.x x rw\n41 36 0:52 / /y rw - overlay overlay rw,lowerdir=/x\n42 36 0:53 / /z\\040- rw shared:3 master:1 - nfs4 nas:/a rw\n";
        for (device, own, theirs) in [
            (of(252, 7), true, true),
            (of(0, 51), false, false),
            // It can rest on the one before.
            (of(0, 52), true, false),
            (of(0, 53), false, false),
            // (Not mounted there, or not any more.)
            (of(0, 60), false, false),
        ] {
            assert_eq!(answering_in(all, true).contains(&device), own);
            assert_eq!(answering_in(all, false).contains(&device), theirs);
        }
        let exe = at_once(Path::new("/proc/self/exe")).unwrap();
        assert!(!answers(std::process::id(), exe.id.0 + 12345));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_as_another_user_namespace_sees_it() {
        use std::os::unix::process::CommandExt;
        let d = std::env::temp_dir().canonicalize().unwrap();
        let d = d.join(format!("tvx-held-by-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let file = d.join("x");
        std::fs::write(&file, "x").unwrap();
        let id = at_once(&file).unwrap().id;
        let is = |pid: u32, path: &Path| held_by(pid, path).map(|h| h.unwrap().quick().unwrap().id);
        assert_eq!(is(std::process::id(), &file), Some(id));
        let mut c = std::process::Command::new("sleep");
        // SAFETY: a single system call between fork and exec.
        unsafe {
            c.arg("60").pre_exec(
                || match libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                },
            );
        }
        if let Ok(mut c) = c.spawn() {
            let pid = c.id();
            assert!(!Places::of_process(pid).near(Path::new("/"), &file));
            // (In a container the disk can be one that they could mount.)
            let on_disk = answers(pid, id.0) && answers(pid, at_once(Path::new("/")).unwrap().id.0);
            let seen = is(pid, &file);
            assert_eq!(seen, on_disk.then_some(id));
            // What the kernel makes up is on no disk.
            assert_eq!(is(pid, Path::new("/proc/version")), None);
            std::fs::remove_file(&file).unwrap();
            if on_disk {
                let gone = held_by(pid, &file).unwrap().err().unwrap();
                assert_eq!(gone.kind(), std::io::ErrorKind::NotFound);
            }
            let _ = c.kill();
            let _ = c.wait();
        } else {
            eprintln!("skipped: no user namespaces here");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// As with a file system that is mounted there for a moment only.
    #[cfg(target_os = "linux")]
    #[test]
    fn what_was_there_for_a_moment() {
        let d = std::env::temp_dir().canonicalize().unwrap();
        let d = d.join(format!("tvx-moment-{}", std::process::id()));
        let (dir, other) = (d.join("logs"), d.join("other"));
        for d in [&dir, &other] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("log"), "x").unwrap();
        }
        let file = dir.join("log");
        let id = |p: &Path| at_once(p).unwrap().id;
        assert_eq!(held_now(&file).unwrap().quick().unwrap().id, id(&file));
        assert_eq!(read_now(&file, 9).unwrap(), b"x");
        assert!(held_while(&file, || false).is_none());
        for (what, instead) in [(&dir, &other), (&file, &other.join("log"))] {
            // The first look at the mounts after this one was opened.
            let looks = std::cell::Cell::new(what.components().count() - 1);
            let near = || {
                looks.set(looks.get() - 1);
                if looks.get() == 0 {
                    std::fs::rename(what, d.join("away")).unwrap();
                    std::fs::rename(instead, what).unwrap();
                }
                true
            };
            assert!(held_while(&file, near).is_none(), "{:?}", what);
            assert_eq!(looks.get(), 0, "it went no further");
            std::fs::rename(what, instead).unwrap();
            std::fs::rename(d.join("away"), what).unwrap();
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn mounts_of_another_process() {
        let own = || Places::of("nas:/a /srv/nas nfs4 rw 0 0\n");
        let p = Places::of_other(b"/dev/sda1 / ext4 rw 0 0\nx /data fuse.x rw 0 0\n", own());
        let near = |p: &Places, f: &str| p.near(Path::new("/"), Path::new(f));
        assert!(near(&p, "/etc/x") && !near(&p, "/data/x") && !near(&p, "/srv/nas/x"));
        // So many that not all of them could be read.
        let many = "t /a tmpfs rw 0 0\n".repeat(MOST_MOUNTS as usize / 10);
        let p = Places::of_other(&many.as_bytes()[..MOST_MOUNTS as usize], own());
        assert!(!near(&p, "/etc/x") && !near(&p, "/"));
        assert_eq!(p.real(Path::new("/"), Path::new("/etc")), None);
    }

    #[cfg(unix)]
    #[test]
    fn what_the_kernel_knows_already() {
        use std::os::unix::fs::MetadataExt;
        let d = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let f = d.join(format!("tripvex-quick-{}", std::process::id()));
        std::fs::write(&f, "text").unwrap();
        let (q, m) = (at_once(&f).unwrap(), std::fs::metadata(&f).unwrap());
        assert_eq!(Quick { born: None, ..q }, Quick::of(&m));
        assert!(q.is_file() && !q.is_fifo() && q.links == 1);
        assert!(q.born.is_none_or(|b| (b - m.mtime()).abs() < 60));
        assert!(has_name("/", &f, &q) && !has_name("/", &d, &q));
        // Handed over from somewhere else.
        let other = |links| Quick {
            id: (q.id.0 + 1, q.id.1),
            links,
            ..q
        };
        assert!(!has_name("/", &f, &other(1)));
        std::fs::remove_file(&f).unwrap();
        assert!(at_once(&f).is_none());
        assert!(!has_name("/", &f, &q));
        assert!(has_name("/", &f, &Quick { links: 0, ..q }));
        assert!(!has_name("/", &f, &other(0)));
    }

    #[test]
    fn names_of_mounts() {
        assert_eq!(unescaped("/a\\040b\\011c\\012d"), "/a b\tc\nd");
        assert_eq!(unescaped("/a\\134040b"), "/a\\040b");
        let p = Places::of("x /home/u/a\\134b fuse.x rw 0 0\n");
        assert!(!p.near(Path::new("/"), Path::new("/home/u/a\\b/c")));
    }

    #[cfg(unix)]
    #[test]
    fn follows_links_only_where_it_may() {
        use std::os::unix::fs::symlink;
        let d = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("tripvex-places-{}", std::process::id()));
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::create_dir_all(d.join("far")).unwrap();
        std::fs::write(d.join("a/b/f"), "text").unwrap();
        symlink("a", d.join("l")).unwrap();
        symlink("../b/f", d.join("a/b/g")).unwrap();
        symlink("loop", d.join("loop")).unwrap();
        symlink(d.join("far/x"), d.join("away")).unwrap();
        let p = Places {
            far: vec![d.join("far")],
            ..Places::default()
        };
        let real = |n: &str| p.real(Path::new("/"), &d.join(n));
        assert_eq!(real("l/b/g"), Some(d.join("a/b/f")));
        for none in ["loop", "away", "not/there", "far", "far/x"] {
            assert_eq!(real(none), None, "{}", none);
        }
        let mut steps = 30;
        assert!(p
            .real_within(Path::new("/"), &d.join("l/b/g"), &mut steps)
            .is_some());
        assert!(steps > 0);
        assert_eq!(
            p.real_within(Path::new("/"), &d.join("l/b/g"), &mut 3),
            None
        );
        assert_eq!(read_system(&d.join("l/b/g"), 2).unwrap(), b"te");
        assert_eq!(read(&d.join("a/b/f"), 2).unwrap(), b"te");
        assert!(read(&d, 10).is_none());
        // What a user can put a link in the way of a moment later.
        for on_the_way in ["l/b/f", "l/b", "l/not"] {
            let p = d.join(on_the_way);
            assert!(stat(&p).is_err() && !exists(&p) && !is_dir(&p));
            assert!(read(&p, 2).is_none() && list(&p).is_err() && leads_to(&p).is_err());
        }
        let link = d.join("a/b/g");
        assert!(stat(&link).unwrap().is_symlink() && read(&link, 2).is_none());
        assert_eq!(leads_to(&link).unwrap(), Path::new("../b/f"));
        assert!(!is_dir(&d.join("l")) && list(&d.join("l")).is_err());
        assert!(is_dir(&d.join("a")) && leads_to(&d.join("a")).is_err());
        assert!(crate::detect::fim::gone(
            &stat(&d.join("a/none/x")).err().unwrap()
        ));
        let mut all: Vec<PathBuf> = list(&d.join("a/b"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        all.sort();
        assert_eq!(all, [d.join("a/b/f"), link]);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
