//! Many files that become unreadable at once.
//!
//! Ransomware reads a file, writes its encrypted content next to it or over
//! it, and goes on to the next. What it is called and how it is made does not
//! matter for that: what it leaves behind looks like random numbers, under a
//! name that says something else, and what was there before is gone.
//!
//! Both have to be seen. A backup that is encrypted, a copy of one, or a
//! video for a player looks random as well, but nobody lost anything by it.
//! So the thread that hears of a write (`Watch`) notes at once what was there
//! before, and what became of it is judged a moment later (`Encryption`).

use super::places::{self, Places};
use crate::util::clip;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tripvex_common::{Finding, ProcInfo, Severity};

pub const RULE: &str = "fs.mass_encryption";
/// So many files within `WITHIN` are more than somebody encrypts by hand.
pub const MANY: usize = 20;
const WITHIN: Duration = Duration::from_secs(60);
/// What is read of a file.
pub const HEAD: usize = 4096;
/// In files larger than this, the middle is looked at as well.
const LARGE: u64 = 16 * 1024;
/// A file gets its last name after it was written, and the original goes
/// after that. So long nothing is said.
pub const SETTLED: Duration = Duration::from_secs(1);
/// The originals can also be removed when all the copies are made.
const KEEP: Duration = Duration::from_secs(300);
/// A file that is no older when it is encrypted is a step on the way of the
/// job that made it, such as a dump, and not somebody's data.
const YOUNG: Duration = Duration::from_millis(1500);
/// What was not touched for this long is not part of what goes on now.
const OLD: Duration = Duration::from_secs(600);
/// A program that keeps its files encrypted writes them again and again.
const AGAIN: Duration = Duration::from_secs(900);

const MAX_ITEMS: usize = 5000;
const MAX_BYTES: usize = 4 << 20;
/// Names in one directory, and in all that are remembered.
const MAX_NAMES: usize = 10_000;
const MAX_ALL_NAMES: usize = 100_000;
/// Files that were written lately.
const MAX_HEARD: usize = 20_000;
/// What one user can have listed in a second.
const USER_NAMES: usize = 20_000;
/// (A test must not depend on what else the machine has to do.)
const SLOWER: u64 = if cfg!(test) { 100 } else { 1 };
/// What a pass may take for all of them.
const PASS_TIME: Duration = Duration::from_millis(600 * SLOWER);
/// What looking may take: at one directory, and at each user's in a second.
const LIST_TIME: Duration = Duration::from_millis(50 * SLOWER);
const USER_TIME: Duration = Duration::from_millis(200 * SLOWER);

// ------------------------------------------------------------------- names

/// Names of files that people and programs keep their data in. These hold
/// text.
const TEXT: &str = "txt csv tsv json xml html htm css js md rst yml yaml toml conf cfg ini log \
    sql py php rb java c h cpp cs go rs sh pl lua tex rtf eml ics vcf svg properties";
/// These have a form of their own that does not look random.
const BARE: &str = "ibd frm myd db mdb vmdk qcow2 vdi";
/// These start with a mark that says what they are, or can hold anything that
/// does.
const MARKED: &str = "pdf doc docx xls xlsx ppt pptx odt ods odp jpg jpeg png gif bmp tif tiff \
    webp mp3 wav flac ogg mp4 avi mov mkv zip gz tgz bz2 xz 7z rar tar sqlite psd dwg pem crt key \
    bak dump";
/// Looks random by nature, and nothing in it says why.
const RANDOM: &str = "bin dat raw part crdownload tmp swp ts m4s aac ac3 dts opus jxl avif heic \
    npy npz pkl h5 rdb sst wt idx pack img iso";
/// Packed, without a mark that could be told: what was packed is removed.
const PACKED: &str = "br lzma sz zz zpaq deflate";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Text,
    Bare,
    Marked,
}

fn extension(p: &Path) -> String {
    let e = p.extension().unwrap_or_default();
    e.to_string_lossy().to_ascii_lowercase()
}

fn listed(list: &str, ext: &str) -> bool {
    !ext.is_empty() && list.split(' ').any(|e| e == ext)
}

fn kind(p: &Path) -> Option<Kind> {
    let ext = extension(p);
    [
        (TEXT, Kind::Text),
        (BARE, Kind::Bare),
        (MARKED, Kind::Marked),
    ]
    .iter()
    .find(|(list, _)| listed(list, &ext))
    .map(|(_, k)| *k)
}

/// `report.csv` for "report.csv.locked" and for
/// "report.csv.id-1234.[mail@example.com].xyz". `known`: there is, or was, a
/// file by this name, whatever kind it is.
fn original(path: &Path, known: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let shorter = |p: &PathBuf| p.extension().map(|_| p.with_extension(""));
    std::iter::successors(Some(path.to_path_buf()), shorter)
        .skip(1)
        .take(8)
        .find(|o| kind(o).is_some() || known(o))
}

/// Places where files come and go, or are packed and sealed by jobs.
fn left_out(path: &Path) -> bool {
    [
        "/proc/",
        "/sys/",
        "/var/cache/",
        "/var/log/",
        "/var/spool/",
        "/var/lib/dpkg/",
        "/var/lib/rpm/",
    ]
    .iter()
    .any(|d| path.starts_with(d))
}

/// A directory where files with names of any kind come and go.
fn passing(dir: &Path) -> bool {
    dir.components().any(|c| {
        let c = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        c.contains("cache") || matches!(c.as_str(), "tmp" | "temp" | "shm" | "spool")
    })
}

// ----------------------------------------------------------------- content

/// What cannot be read any more.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Content {
    /// It looks random.
    Random,
    /// The work of openssl, gpg, age or zip: these write a new file, and
    /// never over the one they read.
    Tool,
}

/// Does this file look like one that was encrypted? `head`: how it starts.
/// `middle`: some of the middle of a large one, and of its last quarter.
pub fn content(path: &Path, head: &[u8], middle: impl FnOnce() -> Vec<u8>) -> Option<Content> {
    // Programs that keep single files encrypted, and brokers' message logs.
    const KEPT: &[&[u8]] = &[b"\0GITCRYPT", b"$ANSIBLE_VAULT;", b"HBEGIN:", b"BKLO"];
    let own = kind(path);
    let ext = extension(path);
    if KEPT.iter().any(|m| head.starts_with(m))
        || ext == "log" && messages(head)
        // Keys are random numbers.
        || ext == "key" && head.len() <= 256
    {
        return None;
    }
    const TOOLS: &[&[u8]] = &[
        b"Salted__",
        b"U2FsdGVkX1",
        b"age-encryption.org/",
        b"-----BEGIN AGE ENCRYPTED FILE",
        b"-----BEGIN PGP MESSAGE",
    ];
    if TOOLS.iter().any(|m| head.starts_with(m)) || locked_zip(head) {
        return Some(Content::Tool);
    }
    // (A name that promises text is not kept by the mark of a picture.)
    if !matches!(own, Some(Kind::Text | Kind::Bare)) && marked(head) {
        return None;
    }
    // (Some write a header of their own first.)
    let rest = (head.len() / 2).min(head.len().saturating_sub(512));
    if random(head) || rest > 0 && random(&head[rest..]) {
        return Some(match packets(head) {
            true => Content::Tool,
            false => Content::Random,
        });
    }
    if !matches!(ext.as_str(), "pem" | "crt" | "key") && digits(head) {
        return Some(Content::Random);
    }
    // Some leave the first part of a file alone, to be done sooner. Only of
    // text it is known what the rest should look like.
    let under = own.or_else(|| kind(&original(path, |_| false)?));
    // (In two places: a dump with pictures in it is no different in one.)
    let rest = || {
        let m = middle();
        let (a, b) = m.split_at(m.len() / 2);
        random(a) && random(b)
    };
    (under == Some(Kind::Text) && rest()).then_some(Content::Random)
}

/// Starts like a format that is compressed, or otherwise looks random.
fn marked(h: &[u8]) -> bool {
    const MARKS: &[&[u8]] = &[
        b"\x1f\x8b",
        b"\x1f\x9d",
        b"\xfd7zXZ\0",
        b"BZh",
        b"\x28\xb5\x2f\xfd",
        b"\x04\x22\x4d\x18",
        b"LZIP",
        b"\x89LZO",
        b"\xff\x06\0\0sNaPpY",
        b"LRZI",
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"PK\x07\x08",
        b"7z\xbc\xaf",
        b"Rar!",
        b"\xff\xd8\xff",
        b"\x89PNG",
        b"GIF8",
        b"RIFF",
        b"%PDF",
        b"ID3",
        b"OggS",
        b"fLaC",
        b"\x1a\x45\xdf\xa3",
        b"\x7fELF",
        b"\0asm",
        b"\xca\xfe\xba\xbe",
        b"PACK",
        b"DIRC",
        b"SQLite",
        b"PGDMP",
        b"PAR1",
        b"\x5d\0\0",
        b"LUKS",
        b"wOFF",
        b"wOF2",
        b"\xd0\xcf\x11\xe0",
        b"QFI\xfb",
        b"TAPE\0",
        b"MSSQLBAK",
        b"\x78\x01",
        b"\x78\x5e",
        b"\x78\x9c",
        b"\x78\xda",
        b"II*\0",
        b"MM\0*",
        b"8BPS",
        b"Obj\x01",
        b"ORC",
        b"\xed\xab\xee\xdb",
        b"!<arch>",
        b"MZ",
        b"\0\0\x01\0",
        b"\x30\x82",
        b"AC10",
        b"\0\0\x01\xba",
        b"\0\0\x01\xb3",
        b"\xff\x0a",
        b"\0\0\0\x0cJXL ",
        b"\0\0\0\x0cjP  ",
        b"\xff\x4f\xff\x51",
    ];
    MARKS.iter().any(|m| h.starts_with(m))
        // MPEG audio frames; ISO media ("....ftyp"); tar; a bitmap, with four
        // zeros after its size.
        || h.len() > 1 && h[0] == 0xff && h[1] & 0xe0 == 0xe0
        || h.len() > 8 && [&b"ftyp"[..], b"moov", b"mdat", b"wide", b"free", b"skip"].contains(&&h[4..8])
        || h.len() > 262 && &h[257..262] == b"ustar"
        || h.len() > 10 && h.starts_with(b"BM") && h[6..10] == [0; 4]
}

/// A segment of a message broker (Kafka and what speaks like it): a number
/// that starts low, a length, and the version of the format.
fn messages(h: &[u8]) -> bool {
    h.len() > 61 && h[..2] == [0, 0] && h[8] < 0x40 && h[16] <= 2
}

/// A zip archive whose first file is encrypted.
fn locked_zip(h: &[u8]) -> bool {
    h.len() > 30 && h.starts_with(b"PK\x03\x04") && h[6] & 1 == 1
}

/// How a message by OpenPGP starts: for whom it is, or how the passphrase was
/// made a key.
fn packets(h: &[u8]) -> bool {
    matches!(
        h,
        [0x84 | 0xc1, _, 3, ..] | [0x85, _, _, 3, ..] | [0x8c | 0xc3, _, 4..=6, ..]
    )
}

/// No different from random numbers, as far as so many bytes can show.
fn random(b: &[u8]) -> bool {
    let n = b.len();
    if n < 16 {
        return false;
    }
    let count = counted(b);
    if n < 512 {
        // Too few to say by how evenly they are spread: but hardly any of
        // 256 values comes twice, and only four in ten can be printed.
        let text = b
            .iter()
            .filter(|c| c.is_ascii_graphic() || c.is_ascii_whitespace())
            .count();
        let different = count.iter().filter(|c| **c > 0).count() as f64;
        let expected = 256.0 * (1.0 - (1.0 - 1.0 / 256.0_f64).powi(n as i32));
        let share = text as f64 / n as f64;
        return different > 0.85 * expected
            && share > 0.1
            && share < 0.65
            && std::str::from_utf8(b).is_err();
    }
    // Less than one in a million come to less than this.
    entropy(&count, n) > 8.0 - 290.0 / n as f64
}

/// Random numbers, written as base64 or hexadecimal digits and nothing else.
fn digits(h: &[u8]) -> bool {
    let digit = |c: &u8| c.is_ascii_alphanumeric() || b"+/-_=".contains(c);
    let line = h.iter().position(|c| *c == b'\n').unwrap_or(h.len());
    let line = h[..line].strip_suffix(b"\r").unwrap_or(&h[..line]);
    // (Shorter lines are a list of something, such as checksums.)
    if line.len() < 60 || !line.iter().all(digit) {
        return false;
    }
    if h.starts_with(b"gAAAA") {
        return true;
    }
    let all: Vec<u8> = h.iter().copied().filter(|c| !b"\r\n".contains(c)).collect();
    if !all.iter().all(digit) {
        return false;
    }
    let hex = all.iter().all(u8::is_ascii_hexdigit);
    // (So is 'sha256sum' without the names: a line of 64.)
    if hex && line.len() < h.len().min(HEAD) && matches!(line.len(), 64 | 96 | 128) {
        return false;
    }
    // (Words and paths without a space between them come to about 4.5.)
    let (bits, values) = if hex { (4.0, 16.0) } else { (6.0, 64.0) };
    let less = if hex { 0.1 } else { 0.3 };
    entropy(&counted(&all), all.len()) > bits - values / all.len() as f64 - less
}

fn counted(b: &[u8]) -> [u32; 256] {
    let mut count = [0u32; 256];
    b.iter().for_each(|c| count[*c as usize] += 1);
    count
}

fn entropy(count: &[u32; 256], n: usize) -> f64 {
    let p = count
        .iter()
        .filter(|c| **c > 0)
        .map(|c| f64::from(*c) / n as f64);
    p.map(|p| -p * p.log2()).sum()
}

/// Emptied, or overwritten with one and the same byte.
fn wiped(head: &[u8]) -> bool {
    head.windows(2).all(|w| w[0] == w[1])
}

// -------------------------------------------------------------- the disk

/// What can be learned about a file.
#[derive(Clone, Debug, PartialEq)]
pub struct Meta {
    pub ino: u64,
    pub len: u64,
    pub owner: u32,
    /// Where the kernel and the file system say so, and only of a file that
    /// was opened.
    pub born: Option<SystemTime>,
    /// Content or anything else about it. (Nobody can set this back.)
    pub changed: SystemTime,
}

/// A file, how it starts, and what follows if it is large.
pub struct Opened {
    pub meta: Meta,
    pub head: Vec<u8>,
    pub middle: Vec<u8>,
}

impl Opened {
    fn unreadable(&self, p: &Path) -> bool {
        wiped(&self.head) || content(p, &self.head, || self.middle.clone()).is_some()
    }
}

pub struct Entry {
    pub name: std::ffi::OsString,
    pub ino: u64,
    pub dir: bool,
}

/// Where files are looked at.
pub trait Disk {
    /// Can this directory be looked at without waiting for another machine?
    fn near(&self, dir: &Path) -> bool;
    /// A regular file, not opened, and no link followed.
    fn meta(&self, p: &Path) -> Option<Meta>;
    fn open(&self, p: &Path) -> Option<Opened>;
    /// Files and directories in one, up to `MAX_NAMES`.
    fn list(&self, dir: &Path) -> Vec<Entry>;
    /// When something was last added to a directory or taken from it.
    fn dir_changed(&self, dir: &Path) -> Option<SystemTime>;
}

/// The one of this host.
pub struct Here(Places);

impl Here {
    pub fn now() -> Here {
        Here(Places::now())
    }
}

#[cfg(unix)]
mod here {
    use super::*;
    use std::fs::{File, Metadata};
    use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};

    fn changed(m: &Metadata) -> SystemTime {
        let secs = Duration::from_secs(m.ctime().max(0) as u64);
        SystemTime::UNIX_EPOCH + secs + Duration::from_nanos(m.ctime_nsec().max(0) as u64)
    }

    fn born(f: &File, m: &Metadata) -> Option<SystemTime> {
        #[cfg(target_os = "linux")]
        {
            let _ = m;
            let us = crate::detect::logins::created_us(f);
            (us > 0).then(|| SystemTime::UNIX_EPOCH + Duration::from_micros(us))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = f;
            m.created().ok()
        }
    }

    fn known(m: &Metadata, born: Option<SystemTime>) -> Meta {
        Meta {
            ino: m.ino(),
            len: m.len(),
            owner: m.uid(),
            born,
            changed: changed(m),
        }
    }

    pub fn of(f: &File) -> Option<Meta> {
        let m = f.metadata().ok().filter(|m| m.is_file())?;
        Some(known(&m, born(f, &m)))
    }

    pub fn middle(f: &File, len: u64) -> Vec<u8> {
        if len <= LARGE {
            return Vec::new();
        }
        let mut b = some(f, len / 2, HEAD / 2);
        b.extend(some(f, len / 4 * 3, HEAD / 2));
        b
    }

    fn some(f: &File, at: u64, n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n];
        let n = f.read_at(&mut b, at).unwrap_or(0);
        b.truncate(n);
        b
    }

    impl Disk for Here {
        fn near(&self, dir: &Path) -> bool {
            self.0.real(Path::new("/"), dir).as_deref() == Some(dir)
        }

        fn meta(&self, p: &Path) -> Option<Meta> {
            let m = places::stat(p).ok()?;
            m.is_file().then(|| known(&m, None))
        }

        fn open(&self, p: &Path) -> Option<Opened> {
            // (Opening a device can have effects.)
            let held = places::held(p).ok()?;
            held.metadata().ok().filter(|m| m.is_file())?;
            let mut o = std::fs::OpenOptions::new();
            let flags = libc::O_NONBLOCK | libc::O_NOCTTY;
            // The agent's own look must not pass for somebody's reading.
            #[cfg(target_os = "linux")]
            let flags = flags | libc::O_NOATIME;
            let f = o.read(true).custom_flags(flags).open(held.path()).ok()?;
            let meta = of(&f)?;
            Some(Opened {
                head: some(&f, 0, HEAD),
                middle: middle(&f, meta.len),
                meta,
            })
        }

        fn list(&self, dir: &Path) -> Vec<Entry> {
            let begun = Instant::now();
            let Ok(rd) = places::list(dir) else {
                return Vec::new();
            };
            rd.flatten()
                .take(MAX_NAMES)
                .enumerate()
                .take_while(|(i, _)| i % 512 != 511 || begun.elapsed() < LIST_TIME)
                .filter_map(|(_, e)| {
                    let t = e.file_type().ok()?;
                    (t.is_file() || t.is_dir()).then(|| Entry {
                        name: e.file_name(),
                        ino: e.number(),
                        dir: t.is_dir(),
                    })
                })
                .collect()
        }

        fn dir_changed(&self, dir: &Path) -> Option<SystemTime> {
            places::stat(dir).ok().map(|m| changed(&m))
        }
    }
}

#[cfg(not(unix))]
impl Disk for Here {
    fn near(&self, _dir: &Path) -> bool {
        false
    }
    fn meta(&self, _p: &Path) -> Option<Meta> {
        None
    }
    fn open(&self, _p: &Path) -> Option<Opened> {
        None
    }
    fn list(&self, _dir: &Path) -> Vec<Entry> {
        Vec::new()
    }
    fn dir_changed(&self, _dir: &Path) -> Option<SystemTime> {
        None
    }
}

/// When a process started, by the clock on the wall. `start`: in ticks since
/// the host did.
#[cfg(target_os = "linux")]
pub(super) fn began(start: u64) -> Option<SystemTime> {
    let clock = |id| {
        // SAFETY: an all-zero timespec is valid, and the call only writes it.
        let mut t: libc::timespec = unsafe { std::mem::zeroed() };
        let ok = unsafe { libc::clock_gettime(id, &mut t) } == 0;
        ok.then(|| Duration::new(t.tv_sec.max(0) as u64, t.tv_nsec.max(0) as u32))
    };
    // SAFETY: a plain call.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    if start == 0 {
        return None;
    }
    // (Before Linux 2.6.39 there is only the other one.)
    let up = clock(libc::CLOCK_BOOTTIME).or_else(|| clock(libc::CLOCK_MONOTONIC))?;
    let ago = up.checked_sub(Duration::from_millis(start.saturating_mul(1000) / ticks))?;
    SystemTime::now().checked_sub(ago)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn began(_start: u64) -> Option<SystemTime> {
    None
}

// ------------------------------------------------------ as it is written

fn hash(name: &std::ffi::OsStr) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    name.hash(&mut h);
    h.finish()
}

/// What was in a directory when the first such file was written there.
#[derive(Clone, Debug)]
pub struct View {
    dir: PathBuf,
    /// Whose file it was.
    owner: u32,
    at: Instant,
    /// Name, file, and what is known of it. In order.
    names: Vec<(u64, u64, Named)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Named {
    /// Its name says nothing.
    Any,
    /// It has a name of a known kind.
    Typed,
    /// The same, but it was gone when the directory was listed. It was
    /// written not long before, and could be read then.
    Heard,
}

impl View {
    fn of(dir: &Path, owner: u32, at: Instant, list: &[Entry]) -> View {
        let files = list.iter().filter(|e| !e.dir);
        let mut names: Vec<_> = files
            .map(|e| {
                let typed = kind(Path::new(&e.name)).is_some();
                let named = if typed { Named::Typed } else { Named::Any };
                (hash(&e.name), e.ino, named)
            })
            .collect();
        names.sort_unstable();
        View {
            dir: dir.to_path_buf(),
            owner,
            at,
            names,
        }
    }

    /// (A directory without files takes some room as well.)
    fn room(&self) -> usize {
        self.names.len() + 10
    }

    /// The file that had this name.
    fn file(&self, p: &Path) -> Option<u64> {
        let n = hash(p.file_name()?);
        let i = self.names.binary_search_by_key(&n, |e| e.0).ok()?;
        Some(self.names[i].1)
    }
}

/// The original next to a copy, when the copy was written.
#[derive(Clone, Debug, PartialEq)]
struct Beside {
    path: PathBuf,
    ino: u64,
    len: u64,
    changed: SystemTime,
    was: Was,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Was {
    /// Somebody's data.
    Readable,
    /// It was emptied or overwritten just before.
    JustSpoiled,
    /// Made by the job that encrypts it, or not readable for long.
    Nobodys,
}

/// A file that was written and cannot be read.
#[derive(Clone, Debug)]
pub struct Item {
    pub path: PathBuf,
    ino: u64,
    owner: u32,
    pub by: ProcInfo,
    /// When that process started.
    began: Option<SystemTime>,
    pub at: Instant,
    wall: SystemTime,
    born: Option<SystemTime>,
    dir_changed: Option<SystemTime>,
    content: Content,
    /// Others like it have lain here for long.
    kept: bool,
    /// In a container, or where else the paths are not this host's.
    away: bool,
    beside: Option<Beside>,
    views: Vec<View>,
}

impl Item {
    /// Written where nothing next to it can be looked at.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn away(
        path: &Path,
        meta: &Meta,
        content: Content,
        by: ProcInfo,
        at: Instant,
        wall: SystemTime,
    ) -> Item {
        Item {
            path: path.to_path_buf(),
            ino: meta.ino,
            owner: meta.owner,
            began: began(by.start),
            by,
            at,
            wall,
            born: meta.born,
            dir_changed: None,
            content,
            kept: false,
            away: true,
            beside: None,
            views: Vec::new(),
        }
    }

    /// What it takes in a queue, besides `by`.
    pub fn size(&self) -> usize {
        let text = |p: &Path| p.as_os_str().len();
        let views = self.views.iter();
        std::mem::size_of::<Item>()
            + text(&self.path)
            + self.beside.as_ref().map_or(0, |b| text(&b.path))
            + views.map(|v| 200 + 24 * v.names.len()).sum::<usize>()
    }

    /// Was this file there before the program that wrote it was started?
    fn existed(&self) -> Option<bool> {
        let before = |t: SystemTime| {
            let ago = self.wall.duration_since(t).unwrap_or_default();
            // (A service that runs for months did not make all it finds.)
            ago > Duration::from_secs(3600)
                || ago > YOUNG
                    && self.began.is_some_and(|b| {
                        b.duration_since(t)
                            .is_ok_and(|d| d > Duration::from_millis(100))
                    })
        };
        // Nothing was added to its directory since.
        if self.dir_changed.is_some_and(before) {
            return Some(true);
        }
        match (self.born.map(before), self.began) {
            (Some(false), None) => None,
            (known, _) => known,
        }
    }
}

struct Known {
    at: Instant,
    /// There are files of known kinds.
    typed: bool,
    /// By ending: are these kept encrypted here?
    kept: Vec<(String, bool)>,
}

/// Notes what is there while files are being written. Used by the thread that
/// hears of it, so all it does is limited.
#[derive(Default)]
pub struct Eyes {
    /// Files of known kinds that were written and can be read, by directory
    /// and name. Whoever is fast has removed them before anybody can look.
    heard: BTreeMap<(u64, u64), (u64, Instant)>,
    order: VecDeque<((u64, u64), Instant)>,
    dirs: HashMap<PathBuf, Known>,
    /// What listing took for each user in this second, and how many names.
    spent: HashMap<u32, (Instant, Duration, usize)>,
}

impl Eyes {
    /// A file was written that can be read.
    fn readable(&mut self, path: &Path, ino: u64, at: Instant) {
        let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
            return;
        };
        if kind(path).is_none() {
            return;
        }
        let k = (hash(dir.as_os_str()), hash(name));
        self.heard.insert(k, (ino, at));
        self.order.push_back((k, at));
        while self.order.len() > MAX_HEARD {
            // (Unless it was written again since.)
            if let Some((k, at)) = self.order.pop_front() {
                if self.heard.get(&k).is_some_and(|h| h.1 == at) {
                    self.heard.remove(&k);
                }
            }
        }
    }

    /// What is in a directory, and what was a moment ago.
    fn view(&self, dir: &Path, owner: u32, at: Instant, list: &[Entry]) -> View {
        let mut v = View::of(dir, owner, at, list);
        let d = hash(dir.as_os_str());
        let there: HashSet<u64> = v.names.iter().map(|n| n.0).collect();
        let heard = self.heard.range((d, 0)..=(d, u64::MAX));
        let gone = heard.filter(|((_, n), (_, t))| {
            let ago = at.saturating_duration_since(*t);
            ago > YOUNG && ago < AGAIN && !there.contains(n)
        });
        v.names
            .extend(gone.map(|((_, n), (ino, _))| (*n, *ino, Named::Heard)));
        v.names.sort_unstable();
        v
    }

    fn list<D: Disk>(&mut self, disk: &D, dir: &Path, owner: u32) -> Vec<Entry> {
        let now = Instant::now();
        if self.spent.len() > 1000 {
            self.spent.clear();
        }
        let new = (now, Duration::ZERO, 0);
        let s = self.spent.entry(owner).or_insert(new);
        if now.duration_since(s.0) > Duration::from_secs(1) {
            *s = new;
        }
        if s.1 > USER_TIME || s.2 > USER_NAMES {
            return Vec::new();
        }
        let out = disk.list(dir);
        s.1 += now.elapsed();
        s.2 += out.len() + 10;
        out
    }

    /// Have files like this one been here for long, which cannot be read
    /// either? Then this is where encrypted files are kept.
    fn kept<D: Disk>(
        &self,
        disk: &D,
        path: &Path,
        owner: u32,
        wall: SystemTime,
        list: &[Entry],
    ) -> bool {
        let ext = extension(path);
        let dir = path.parent().unwrap_or(Path::new("/"));
        let files = || list.iter().filter(|e| !e.dir).map(|e| Path::new(&e.name));
        let alike = |p: &&Path| extension(p) == ext;
        if kind(path).is_none() {
            let plain = files().filter(|p| kind(p).is_some()).count();
            if files().filter(alike).count() < plain {
                return false;
            }
        }
        let mut seen = 0;
        for p in files().filter(alike).take(32).map(|n| dir.join(n)) {
            let old = disk.meta(&p).is_some_and(|m| {
                let ago = wall.duration_since(m.changed).unwrap_or_default();
                // (Nobody can say this of what others keep.)
                m.len > 0 && m.owner == owner && ago > OLD
            });
            if p == path || !old {
                continue;
            }
            let Some(o) = disk.open(&p) else { continue };
            if content(&p, &o.head, || o.middle).is_none() {
                return false;
            }
            seen += 1;
            if seen >= 3 {
                return true;
            }
        }
        false
    }

    fn known(&self, dir: &Path, at: Instant) -> bool {
        let k = self.dirs.get(dir);
        k.is_some_and(|k| at.saturating_duration_since(k.at) < KEEP)
    }

    /// The first such file in a directory: what else is there? This comes
    /// before anything else, because every moment some of it is gone.
    fn glance<D: Disk>(
        &mut self,
        disk: &D,
        dir: &Path,
        owner: u32,
        at: Instant,
    ) -> Option<Vec<Entry>> {
        (!self.known(dir, at) && disk.near(dir)).then(|| self.list(disk, dir, owner))
    }

    /// A file was written that cannot be read. What was there before it?
    /// `list`: what `glance` found. (Its directory is known to be near.)
    #[allow(clippy::too_many_arguments)]
    fn seen<D: Disk>(
        &mut self,
        disk: &D,
        path: &Path,
        meta: &Meta,
        content: Content,
        by: ProcInfo,
        list: Option<Vec<Entry>>,
        at: Instant,
        wall: SystemTime,
    ) -> Option<Item> {
        let dir = path.parent()?;
        let ext = extension(path);
        if self.dirs.len() > 4096 {
            self.dirs.retain(|_, k| at.duration_since(k.at) < WITHIN);
            if self.dirs.len() > 4096 {
                self.dirs.clear();
            }
        }
        let mut views = Vec::new();
        let new = !self.known(dir, at);
        let asked = |k: &Known| k.kept.len() >= 8 || k.kept.iter().any(|(e, _)| *e == ext);
        if new || !asked(&self.dirs[dir]) {
            let list = list.unwrap_or_else(|| self.list(disk, dir, meta.owner));
            let kept = self.kept(disk, path, meta.owner, wall, &list);
            if new {
                let view = self.view(dir, meta.owner, at, &list);
                let k = Known {
                    at,
                    typed: view.names.iter().any(|n| n.2 != Named::Any),
                    kept: Vec::new(),
                };
                self.dirs.insert(dir.to_path_buf(), k);
                views.push(view);
            }
            if let Some(k) = self.dirs.get_mut(dir) {
                k.kept.push((ext.clone(), kept));
            }
        }
        let here = &self.dirs[dir];
        let kept = here.kept.iter().any(|(e, k)| *e == ext && *k);
        let typed = here.typed;
        let next = original(path, |o| disk.meta(o).is_some());
        // Nothing says what this could have been, and no name that it gets
        // later will: a cache, a store of its own.
        if next.is_none() && kind(path).is_none() && !typed {
            return None;
        }
        let beside = next.as_deref().and_then(|o| {
            let f = disk.open(o)?;
            let bad = f.unreadable(o);
            let ago = |t: SystemTime| wall.duration_since(t).unwrap_or_default();
            let was = match (bad, f.meta.born) {
                (true, Some(b))
                    if ago(b) > YOUNG
                        && meta.born.is_some_and(|c| c > b)
                        && f.meta.changed >= meta.born.unwrap_or(wall) =>
                {
                    Was::JustSpoiled
                }
                (true, _) => Was::Nobodys,
                (false, b) if ago(b.unwrap_or(f.meta.changed)) < YOUNG => Was::Nobodys,
                _ => Was::Readable,
            };
            Some(Beside {
                path: o.to_path_buf(),
                ino: f.meta.ino,
                len: f.meta.len,
                changed: f.meta.changed,
                was,
            })
        });
        // It is gone already. Where every directory holds one file or two, the
        // ones next to it tell more: they will be next.
        if new && next.is_some() && beside.is_none() {
            if let Some(up) = dir.parent().filter(|u| u.parent().is_some()) {
                if !self.known(up, at) && disk.near(up) {
                    let list = self.list(disk, up, meta.owner);
                    let k = Known {
                        at,
                        typed: list
                            .iter()
                            .any(|e| !e.dir && kind(Path::new(&e.name)).is_some()),
                        kept: Vec::new(),
                    };
                    views.push(self.view(up, meta.owner, at, &list));
                    self.dirs.insert(up.to_path_buf(), k);
                    for d in list.iter().filter(|e| e.dir).take(64) {
                        let d = up.join(&d.name);
                        if self.dirs.contains_key(&d) || !disk.near(&d) {
                            continue;
                        }
                        let list = self.list(disk, &d, meta.owner);
                        views.push(self.view(&d, meta.owner, at, &list));
                    }
                }
            }
        }
        Some(Item {
            path: path.to_path_buf(),
            ino: meta.ino,
            owner: meta.owner,
            began: began(by.start),
            by,
            at,
            wall,
            born: meta.born,
            dir_changed: disk.dir_changed(dir),
            content,
            kept,
            away: false,
            beside,
            views,
        })
    }
}

/// The `Eyes` on this host's disk.
#[cfg(target_os = "linux")]
pub struct Watch {
    eyes: Eyes,
    disk: Here,
    at: Instant,
    /// Says when a file system was mounted.
    mounts: Option<std::fs::File>,
    ours: Vec<Mount>,
    /// What other processes have mounted where.
    theirs: VecDeque<(u32, Instant, Vec<Mount>)>,
}

#[cfg(target_os = "linux")]
impl Watch {
    pub fn new() -> Watch {
        Watch {
            eyes: Eyes::default(),
            mounts: std::fs::File::open("/proc/self/mounts").ok(),
            disk: Here::now(),
            at: Instant::now(),
            ours: Vec::new(),
            theirs: VecDeque::new(),
        }
    }

    /// Whoever mounts something that does not answer must not have it looked
    /// at because it was not there a moment ago.
    fn refresh(&mut self) {
        use std::os::fd::AsRawFd;
        let new = self.mounts.as_ref().map(|f| {
            let mut p = libc::pollfd {
                fd: f.as_raw_fd(),
                events: libc::POLLPRI,
                revents: 0,
            };
            // SAFETY: one live pollfd, and it does not wait.
            unsafe { libc::poll(&mut p, 1, 0) != 0 }
        });
        if new.unwrap_or_else(|| self.at.elapsed() > Duration::from_secs(5)) {
            self.disk = Here::now();
            self.at = Instant::now();
            self.ours.clear();
        }
    }

    /// Where a file lies here that has this path for a process in a
    /// container.
    fn here(&mut self, pid: u32, path: &Path, ino: u64) -> Option<PathBuf> {
        // (Anybody can mount a great many things in a namespace of his own.)
        let read = |p: String| {
            let b = super::places::read_system(Path::new(&p), 256 * 1024)?;
            Some(Mount::all(&String::from_utf8_lossy(&b)))
        };
        let old = |t: &(u32, Instant, Vec<Mount>)| t.1.elapsed() > Duration::from_secs(5);
        self.theirs.retain(|t| !old(t));
        if !self.theirs.iter().any(|t| t.0 == pid) {
            let m = read(format!("/proc/{}/mountinfo", pid)).unwrap_or_default();
            self.theirs.truncate(15);
            self.theirs.push_front((pid, Instant::now(), m));
        }
        if self.ours.is_empty() {
            self.ours = read("/proc/self/mountinfo".into()).unwrap_or_default();
        }
        let theirs = &self.theirs.iter().find(|t| t.0 == pid)?.2;
        Mount::elsewhere(theirs, path, &self.ours)
            .into_iter()
            .take(16)
            .find(|p| {
                p.parent().is_some_and(|d| self.disk.near(d))
                    && self.disk.meta(p).is_some_and(|m| m.ino == ino)
            })
    }

    /// A file was closed after writing. `who`: the process, unless it may do
    /// what it likes.
    pub fn written(
        &mut self,
        file: std::fs::File,
        path: &Path,
        head: &[u8],
        pid: u32,
        who: impl FnOnce() -> Option<ProcInfo>,
    ) -> Option<Item> {
        use std::os::fd::AsRawFd;
        if left_out(path) {
            return None;
        }
        let len = || file.metadata().map_or(0, |m| m.len());
        let content = content(path, head, || here::middle(&file, len()));
        let meta = here::of(&file)?;
        let (at, wall) = (Instant::now(), SystemTime::now());
        let Some(content) = content else {
            self.eyes.readable(path, meta.ino, at);
            return None;
        };
        // It was open for writing, but nothing was written.
        if wall.duration_since(meta.changed).unwrap_or_default() > WITHIN {
            return None;
        }
        self.refresh();
        let dir = path.parent()?;
        let list = self.eyes.glance(&self.disk, dir, meta.owner, at);
        let by = who()?;
        let near = self.disk.near(dir);
        let found = near && self.disk.meta(path).is_some_and(|m| m.ino == meta.ino);
        // Under this path there is another file, or none: and it was not
        // renamed just now.
        let link = || std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok();
        let (path, list) = if !found && link().as_deref() == Some(path) {
            match self.here(pid, path, meta.ino) {
                Some(p) => (p, None),
                None => return Some(Item::away(path, &meta, content, by, at, wall)),
            }
        } else {
            (path.to_path_buf(), list)
        };
        self.eyes
            .seen(&self.disk, &path, &meta, content, by, list, at, wall)
    }
}

/// A line of /proc/<pid>/mountinfo.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Debug)]
struct Mount {
    device: String,
    /// What part of that file system is mounted.
    root: PathBuf,
    on: PathBuf,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl Mount {
    fn all(text: &str) -> Vec<Mount> {
        let path = |s: &str| PathBuf::from(places::unescaped(s));
        text.lines()
            .filter_map(|l| {
                let mut f = l.split(' ').skip(2);
                Some(Mount {
                    device: f.next()?.to_string(),
                    root: path(f.next()?),
                    on: path(f.next()?),
                })
            })
            .collect()
    }

    /// The paths that a path of `theirs` can have among `ours`.
    fn elsewhere(theirs: &[Mount], path: &Path, ours: &[Mount]) -> Vec<PathBuf> {
        // (The last one mounted lies on top.)
        let on = theirs.iter().filter(|m| path.starts_with(&m.on));
        let Some(m) = on.max_by_key(|m| m.on.components().count()) else {
            return Vec::new();
        };
        let inside = m.root.join(path.strip_prefix(&m.on).unwrap_or(path));
        let same = ours.iter().filter(|o| o.device == m.device);
        same.filter_map(|o| Some(o.on.join(inside.strip_prefix(&o.root).ok()?)))
            .collect()
    }
}

// ----------------------------------------------------------------- judged

/// Who wrote a file, and with whom they are counted.
struct By {
    p: ProcInfo,
    user: String,
    /// The same program of the same user; children of the same process.
    keys: Vec<String>,
}

impl By {
    fn of(mut p: ProcInfo, owner: u32) -> By {
        p.cmdline = clip(&p.cmdline, 500);
        let program = p.exe.trim_end_matches(" (deleted)");
        let program = if program.is_empty() { &p.name } else { program };
        // (If it was gone too soon to ask, whose file it is says who.)
        let user = match p.user.is_empty() {
            true => format!("owner {}", owner),
            false => p.user.clone(),
        };
        let mut keys = vec![format!("{}|{}", user, program)];
        if p.ppid > 1 {
            keys.push(format!("child of {}", p.ppid));
        }
        By { p, user, keys }
    }
}

enum Fate {
    New,
    /// The original is still there.
    Waits(PathBuf),
    /// Nobody saw the original.
    Unproven,
    /// Nothing says what this was.
    Loose,
    /// What is lost, and when that was noticed.
    Lost(PathBuf, Instant),
}

struct Held {
    item: Item,
    by: Arc<By>,
    fate: Fate,
    size: usize,
}

impl Held {
    /// Is it known, or to be expected, that something was lost?
    fn counts(&self) -> bool {
        match self.fate {
            Fate::New => {
                let was = self.item.beside.as_ref().map(|b| b.was);
                self.item.existed() == Some(true) || was.is_some_and(|w| w != Was::Nobodys)
            }
            Fate::Waits(_) | Fate::Lost(..) => true,
            Fate::Unproven | Fate::Loose => false,
        }
    }

    fn lost(&self) -> Option<(&Path, Instant)> {
        match &self.fate {
            Fate::Lost(p, at) => Some((p, *at)),
            _ => None,
        }
    }
}

/// A directory as it is now.
struct Listing {
    names: HashSet<u64>,
    files: HashMap<u64, std::ffi::OsString>,
    typed: Vec<u64>,
}

/// Directories are listed once in a pass.
struct Now<'a, D: Disk> {
    disk: &'a D,
    dirs: HashMap<PathBuf, Option<Listing>>,
}

impl<D: Disk> Now<'_, D> {
    fn list(&mut self, dir: &Path) -> Option<&Listing> {
        if !self.dirs.contains_key(dir) {
            let names = self.dirs.values().flatten().map(|l| l.files.len() + 10);
            if names.sum::<usize>() > MAX_ALL_NAMES {
                self.dirs.clear();
            }
            let l = self.disk.near(dir).then(|| {
                let all = self.disk.list(dir);
                let files = all.into_iter().filter(|e| !e.dir);
                let mut l = Listing {
                    names: HashSet::new(),
                    files: HashMap::new(),
                    typed: Vec::new(),
                };
                for e in files {
                    let h = hash(&e.name);
                    l.names.insert(h);
                    if kind(Path::new(&e.name)).is_some() {
                        l.typed.push(h);
                    }
                    l.files.insert(e.ino, e.name);
                }
                l
            });
            self.dirs.insert(dir.to_path_buf(), l);
        }
        self.dirs[dir].as_ref()
    }
}

#[derive(Default)]
pub struct Encryption {
    items: VecDeque<Held>,
    bytes: usize,
    views: HashMap<PathBuf, View>,
    /// What all of them take.
    names: usize,
    /// Paths that could not be read before either.
    seen: HashMap<u64, Instant>,
    /// Who was reported: once a minute, and only while it goes on.
    told: HashMap<String, Instant>,
}

/// Whose there are the most of. Room is made at their expense, so that nobody
/// can push out what others did.
pub fn most<K: std::hash::Hash + Ord>(all: impl Iterator<Item = (K, usize)>) -> Option<K> {
    let mut n: HashMap<K, usize> = HashMap::new();
    all.for_each(|(who, size)| *n.entry(who).or_default() += size);
    let most = n
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)));
    most.map(|(who, _)| who)
}

impl Encryption {
    pub fn note(&mut self, mut item: Item) {
        for v in std::mem::take(&mut item.views) {
            self.view(v);
        }
        if item.began.is_none() {
            item.began = began(item.by.start);
        }
        // Most come from the process the last ones came from.
        let same = |h: &&Held| {
            let p = &h.by.p;
            (p.pid, p.start, p.ppid) == (item.by.pid, item.by.start, item.by.ppid)
                && p.exe == item.by.exe
        };
        let by = match self.items.iter().rev().take(32).find(same) {
            Some(h) => h.by.clone(),
            None => Arc::new(By::of(std::mem::take(&mut item.by), item.owner)),
        };
        item.by = ProcInfo::default();
        let size = item.size() + by.p.cmdline.len() + 200;
        while self.items.len() >= MAX_ITEMS || self.bytes + size > MAX_BYTES {
            let all = self.items.iter().map(|h| (h.by.user.as_str(), h.size));
            let Some(who) = most(all).map(str::to_string) else {
                break;
            };
            // First of all those by which nobody lost anything: they are no
            // cover for the others. (Some at a time: this is asked again for
            // each that comes.)
            let theirs = |h: &&Held| h.by.user == who;
            let idle = self.items.iter().filter(theirs).any(|h| !h.counts());
            let mut n = 0;
            let bytes = &mut self.bytes;
            self.items.retain(|h| {
                let goes = n < 250 && h.by.user == who && !(idle && h.counts());
                if goes {
                    n += 1;
                    *bytes -= h.size;
                }
                !goes
            });
        }
        self.bytes += size;
        self.items.push_back(Held {
            item,
            by,
            fate: Fate::New,
            size,
        });
    }

    fn view(&mut self, mut v: View) {
        if let Some(old) = self.views.remove(&v.dir) {
            self.names -= old.room();
            if v.at.saturating_duration_since(old.at) < KEEP {
                // What was there first is what counts.
                let known: HashSet<u64> = old.names.iter().map(|n| n.0).collect();
                let new = v.names.iter().filter(|n| !known.contains(&n.0));
                let new = new.take(MAX_NAMES);
                let mut names: Vec<_> = old
                    .names
                    .iter()
                    .take(MAX_NAMES)
                    .chain(new)
                    .copied()
                    .collect();
                names.sort_unstable();
                v = View { names, ..old };
            }
        }
        while self.names + v.room() > MAX_ALL_NAMES {
            let all = self.views.values().map(|v| (v.owner, v.room()));
            let Some(who) = most(all) else { break };
            // The older half of theirs. (One at a time would take long.)
            let theirs = self.views.values().filter(|v| v.owner == who);
            let mut at: Vec<Instant> = theirs.map(|v| v.at).collect();
            at.sort_unstable();
            let until = at[at.len() / 2];
            let names = &mut self.names;
            self.views.retain(|_, v| {
                let goes = v.owner == who && v.at <= until;
                if goes {
                    *names -= v.room();
                }
                !goes
            });
        }
        self.names += v.room();
        self.views.insert(v.dir.clone(), v);
    }

    /// Those of which something can still become `MANY`.
    fn enough(&self) -> HashSet<String> {
        let mut n: HashMap<&str, usize> = HashMap::new();
        for h in &self.items {
            for k in &h.by.keys {
                *n.entry(k).or_default() += 1;
            }
        }
        let many = n.into_iter().filter(|(_, n)| *n >= MANY);
        many.map(|(k, _)| k.to_string()).collect()
    }

    pub fn judged<D: Disk>(&mut self, now: Instant, disk: impl FnOnce() -> D) -> Vec<Finding> {
        let since = |t: Instant| now.saturating_duration_since(t);
        self.items.retain(|h| {
            let stays = match h.lost() {
                Some((_, at)) => since(at) <= WITHIN,
                None => since(h.item.at) <= KEEP,
            };
            if !stays {
                self.bytes -= h.size;
            }
            stays
        });
        let names = &mut self.names;
        self.views.retain(|_, v| {
            let stays = since(v.at) <= KEEP + WITHIN;
            if !stays {
                *names -= v.room();
            }
            stays
        });
        self.told.retain(|_, t| since(*t) < 2 * WITHIN);
        let enough = self.enough();
        if enough.is_empty() {
            return Vec::new();
        }
        self.look(now, &enough, &disk());
        self.groups(now)
    }

    /// What has become of each file by now?
    fn look<D: Disk>(&mut self, now: Instant, enough: &HashSet<String>, disk: &D) {
        let mut dirs = Now {
            disk,
            dirs: HashMap::new(),
        };
        if self.seen.len() > 4 * MAX_ITEMS {
            self.seen
                .retain(|_, t| now.saturating_duration_since(*t) < AGAIN);
            if self.seen.len() > 4 * MAX_ITEMS {
                self.seen.clear();
            }
        }
        // One who writes a great many must not hold up the look at others'.
        let mut spent: HashMap<String, Duration> = HashMap::new();
        let whole = Instant::now();
        let mut items = std::mem::take(&mut self.items);
        items.retain_mut(|h| {
            if !h.by.keys.iter().any(|k| enough.contains(k))
                || now.saturating_duration_since(h.item.at) < SETTLED
                || !matches!(h.fate, Fate::New | Fate::Waits(_))
            {
                return true;
            }
            let took = spent.entry(h.by.user.clone()).or_default();
            if *took > USER_TIME || whole.elapsed() > PASS_TIME {
                return true;
            }
            let begun = Instant::now();
            let fate = self.fate(h, now, &mut dirs);
            *took += begun.elapsed();
            let stays = fate.is_some();
            match fate {
                Some(f) => h.fate = f,
                None => self.bytes -= h.size,
            }
            stays
        });
        self.items = items;
        self.vanished(now, &mut dirs, &mut spent);
    }

    /// `None`: nobody lost anything by it.
    fn fate<D: Disk>(&mut self, h: &mut Held, now: Instant, dirs: &mut Now<D>) -> Option<Fate> {
        let it = &mut h.item;
        if it.away {
            // All there is to go by is the file itself.
            let own = kind(&it.path).is_some();
            return match it.existed() {
                Some(true) if own => Some(Fate::Lost(it.path.clone(), it.at)),
                Some(false) if own => None,
                _ => (own || original(&it.path, |_| false).is_some()).then_some(Fate::Unproven),
            };
        }
        let dir = it.path.parent()?.to_path_buf();
        let mut before = None;
        if matches!(h.fate, Fate::New) {
            before = self.seen.insert(hash(it.path.as_os_str()), it.at);
        }
        // It may have another name by now.
        let ino = dirs.disk.meta(&it.path).map(|m| m.ino);
        if ino != Some(it.ino) {
            let name = dirs.list(&dir)?.files.get(&it.ino)?;
            it.path = dir.join(name);
            before = self.seen.insert(hash(it.path.as_os_str()), it.at);
        }
        let it = &h.item;
        if let Fate::Waits(o) = &h.fate {
            return Some(match self.gone(it, o, dirs)? {
                true => Fate::Lost(o.clone(), now),
                false => Fate::Waits(o.clone()),
            });
        }
        let path = &it.path;
        // (What could not be read before is not lost now.)
        let again = before.is_some_and(|t| t < it.at && it.at.duration_since(t) < AGAIN);
        if it.kept || again {
            return None;
        }
        let ext = extension(path);
        let view = self.views.get(&dir);
        let was = |p: &Path| view.and_then(|v| v.file(p));
        let lost = |p: &Path| Some(Fate::Lost(p.to_path_buf(), it.at));
        let beside = |p: &Path| it.beside.as_ref().filter(|b| b.path == p);
        let own = kind(path).is_some();
        let existed = it.existed();
        // It took the place of a file, or was written over one.
        let replaced = match beside(path) {
            Some(b) => b.ino != it.ino && b.was != Was::Nobodys,
            None => was(path).is_some_and(|i| i != it.ino),
        };
        // (A zip archive that is encrypted is still what its name says.)
        if own
            && (replaced || existed == Some(true))
            && !(ext == "zip" && it.content == Content::Tool)
        {
            return lost(path);
        }
        let next = original(path, |o| beside(o).is_some() || was(o).is_some());
        if let Some(o) = next.filter(|_| !listed(PACKED, &ext)) {
            if beside(&o).is_some_and(|b| b.was == Was::Nobodys) {
                return None;
            }
            let seen = beside(&o).is_some() || was(&o).is_some();
            return match self.gone(it, &o, dirs)? {
                false => Some(Fate::Waits(o)),
                true if seen => lost(&o),
                // Written over the original, which then got this name.
                true if existed == Some(true) && it.content == Content::Random => lost(&o),
                true => Some(Fate::Unproven),
            };
        }
        // The same, and the name says nothing.
        let typed =
            view.is_some_and(|v| v.names.iter().any(|n| n.1 == it.ino && n.2 != Named::Any));
        if typed && existed == Some(true) {
            return lost(path);
        }
        if own {
            return existed.is_none().then_some(Fate::Unproven);
        }
        if listed(RANDOM, &ext) || listed(PACKED, &ext) {
            return None;
        }
        // (An old file that was written over, but nobody saw its old name.)
        Some(match existed {
            Some(true) => Fate::Unproven,
            _ => Fate::Loose,
        })
    }

    /// Is the original of this copy gone, or not readable any more? `None`:
    /// it only has another name.
    fn gone<D: Disk>(&self, it: &Item, o: &Path, dirs: &mut Now<D>) -> Option<bool> {
        let dir = o.parent()?;
        let beside = it.beside.as_ref().filter(|b| b.path == o);
        let Some(m) = dirs.disk.meta(o) else {
            let view = self.views.get(dir);
            let ino = match beside {
                Some(b) => Some(b.ino),
                None => view.and_then(|v| v.file(o)),
            };
            // (The number of a file that is gone is given to the next new one:
            // often that is the next copy.)
            let moved = |i: u64| {
                let name = dirs.list(dir).and_then(|l| l.files.get(&i)).cloned();
                let now = name.filter(|_| i != it.ino).map(|n| dir.join(n));
                now.is_some_and(|p| dirs.disk.open(&p).is_some_and(|f| !f.unreadable(&p)))
            };
            return (!ino.is_some_and(moved)).then_some(true);
        };
        let Some(b) = beside else {
            return Some(false);
        };
        if b.was == Was::JustSpoiled {
            return Some(true);
        }
        if (m.ino, m.len, m.changed) == (b.ino, b.len, b.changed) {
            return Some(false);
        }
        let Some(f) = dirs.disk.open(o) else {
            return Some(false);
        };
        Some(f.unreadable(o))
    }

    /// Files of known kinds are gone from a directory, and as many new ones
    /// lie there of which nobody can say what they are.
    fn vanished<D: Disk>(
        &mut self,
        now: Instant,
        dirs: &mut Now<D>,
        spent: &mut HashMap<String, Duration>,
    ) {
        let mut loose: BTreeMap<(String, PathBuf), Vec<usize>> = BTreeMap::new();
        for (i, h) in self.items.iter().enumerate() {
            if matches!(h.fate, Fate::Loose) {
                let dir = h.item.path.parent().unwrap_or(Path::new("/"));
                let k = (h.by.keys[0].clone(), dir.to_path_buf());
                loose.entry(k).or_default().push(i);
            }
        }
        for ((_, dir), items) in loose {
            let user = self.items[items[0]].by.user.clone();
            let took = spent.entry(user).or_default();
            if passing(&dir) || *took > USER_TIME {
                continue;
            }
            let Some(v) = self.views.get_mut(&dir) else {
                continue;
            };
            let begun = Instant::now();
            let l = dirs.list(&dir);
            *took += begun.elapsed();
            let Some(l) = l else { continue };
            // (Those with a copy next to them are counted with it.)
            let known: HashSet<u64> = v.names.iter().map(|n| n.0).collect();
            let claimed: HashSet<u64> = self
                .items
                .iter()
                .filter_map(|h| h.lost())
                .filter(|(p, _)| p.parent() == Some(&dir))
                .filter_map(|(p, _)| p.file_name().map(hash))
                .collect();
            // (As above: the number can be that of a new file by now.)
            let new: HashSet<u64> = self.items.iter().map(|h| h.item.ino).collect();
            let there = |ino: &u64| l.files.contains_key(ino) && !new.contains(ino);
            let gone: HashSet<u64> = v
                .names
                .iter()
                .filter(|n| n.2 == Named::Typed && !l.names.contains(&n.0) && !there(&n.1))
                .map(|n| n.0)
                .filter(|n| !claimed.contains(n))
                .collect();
            // Where such files come and go, they do so all the time.
            let fresh = l.typed.iter().filter(|n| !known.contains(n)).count();
            if gone.len() < 5 || fresh > gone.len() / 2 {
                continue;
            }
            let mut used = 0;
            for i in items {
                let h = &mut self.items[i];
                let there = h
                    .item
                    .path
                    .file_name()
                    .is_some_and(|n| l.names.contains(&hash(n)));
                if used < gone.len() && there {
                    h.fate = Fate::Lost(h.item.path.clone(), now);
                    used += 1;
                }
            }
            let mut left = used;
            self.names -= used;
            v.names.retain(|n| {
                let goes = left > 0 && gone.contains(&n.0);
                left -= usize::from(goes);
                !goes
            });
        }
    }

    /// Those who made so many unreadable within a minute, the one with the
    /// most first.
    fn groups(&mut self, now: Instant) -> Vec<Finding> {
        let mut out = Vec::new();
        let ago = |t: Instant| now.saturating_duration_since(t);
        loop {
            // The same program of a user first. Loops start one process for
            // each file, and not always the same program: so then the
            // children of one process.
            let best = [0, 1].iter().find_map(|kind| {
                let mut groups: BTreeMap<&str, Group> = BTreeMap::new();
                for (i, h) in self.items.iter().enumerate() {
                    let key = h.by.keys.get(*kind);
                    let told = |k: &String| self.told.get(k).is_some_and(|t| ago(*t) < WITHIN);
                    let Some(k) = key.filter(|k| !told(k)) else {
                        continue;
                    };
                    let g = groups.entry(k).or_default();
                    match &h.fate {
                        // (Older ones wait until there are enough to look.)
                        Fate::Lost(p, at) if ago(*at) <= WITHIN => {
                            g.lost.insert(p, i);
                        }
                        Fate::Unproven if ago(h.item.at) <= WITHIN => g.unproven.push(i),
                        _ => {}
                    }
                }
                let all = groups.into_values().map(|g| g.all(&self.items));
                all.filter(|all| all.len() >= MANY)
                    .max_by_key(BTreeSet::len)
            });
            let Some(best) = best else {
                return out;
            };
            let held: Vec<&Held> = best.iter().map(|i| &self.items[*i]).collect();
            out.push(finding(&held));
            for h in held {
                for k in &h.by.keys {
                    self.told.insert(k.clone(), now);
                }
            }
            let mut i = 0;
            self.items.retain(|h| {
                let goes = best.contains(&i);
                i += 1;
                if goes {
                    self.bytes -= h.size;
                }
                !goes
            });
        }
    }
}

/// What one program made unreadable, by number.
#[derive(Default)]
struct Group<'a> {
    lost: BTreeMap<&'a Path, usize>,
    unproven: Vec<usize>,
}

impl Group<'_> {
    /// Of some it was too late to see what was there before. If it was seen
    /// of others that the same program gave the same ending, it was the same
    /// with these.
    fn all(self, items: &VecDeque<Held>) -> BTreeSet<usize> {
        let mut all: BTreeSet<usize> = self.lost.into_values().collect();
        let kind = |i: &usize| {
            let h = &items[*i];
            (h.by.keys[0].as_str(), extension(&h.item.path))
        };
        let lost: BTreeMap<_, usize> = ranked(all.iter().map(kind)).into_iter().collect();
        // (The same file can be reported under two paths.)
        let known: HashSet<u64> = all.iter().map(|i| items[*i].item.ino).collect();
        let mut more = self.unproven;
        more.retain(|i| !known.contains(&items[*i].item.ino));
        for (k, n) in ranked(more.iter().map(kind)) {
            let seen = lost.get(&k).copied().unwrap_or(0);
            if seen >= 5 && 10 * seen >= n {
                all.extend(more.iter().filter(|i| kind(i) == k));
            }
        }
        all
    }
}

/// How often each comes, the most first.
fn ranked<T: Ord>(all: impl Iterator<Item = T>) -> Vec<(T, usize)> {
    let mut n: BTreeMap<T, usize> = BTreeMap::new();
    all.for_each(|x| *n.entry(x).or_default() += 1);
    let mut out: Vec<_> = n.into_iter().collect();
    out.sort_by_key(|x| std::cmp::Reverse(x.1));
    out
}

fn finding(held: &[&Held]) -> Finding {
    let n = held.len();
    let dirs = ranked(held.iter().filter_map(|h| h.item.path.parent()));
    let (dir, most) = dirs.first().copied().unwrap_or((Path::new("/"), n));
    // Where none of them holds many: what they have in common.
    let mut above = dir;
    while let Some(up) = above.parent() {
        if dirs.iter().all(|(d, _)| d.starts_with(above)) {
            break;
        }
        above = up;
    }
    let (place, dir) = if 2 * most >= n {
        (format!("in {}", dir.display()), dir)
    } else if above.parent().is_some() {
        let place = format!("in {} directories below {}", dirs.len(), above.display());
        (place, above)
    } else {
        let place = format!(
            "in {} directories, most of them in {}",
            dirs.len(),
            dir.display()
        );
        (place, dir)
    };
    let programs = ranked(held.iter().map(|h| h.by.keys[0].as_str()));
    let who = ranked(held.iter().map(|h| (h.by.p.pid, h.by.p.start)));
    let top = held
        .iter()
        .find(|h| Some((h.by.p.pid, h.by.p.start)) == who.first().map(|w| w.0));
    let none = ProcInfo::default();
    let p = top.map_or(&none, |h| &h.by.p);
    let some =
        |n: usize, it: &mut dyn Iterator<Item = String>| it.take(n).collect::<Vec<_>>().join(", ");
    let name = |p: &ProcInfo| match p.name.is_empty() {
        true => "an unknown program".to_string(),
        false => p.name.clone(),
    };
    let counted = |v: &[(&str, usize)]| {
        let mut it = v.iter().map(|(k, n)| {
            let (user, program) = k.split_once('|').unwrap_or(("", k));
            format!("{} of {} ({})", crate::util::basename(program), user, n)
        });
        some(5, &mut it)
    };
    let one = programs.len() == 1;
    let by = match (one, who.len()) {
        (true, 1) => name(p),
        (true, n) => format!("{} ({} processes)", name(p), n),
        _ => format!(
            "several programs with the same parent: {}",
            counted(&programs)
        ),
    };
    let mut f = Finding::new(RULE, Severity::High, format!("{} files were encrypted within a minute {}", n, place))
        .key(format!("{}|{}", programs.first().map_or("", |p| p.0), dir.display()))
        .detail(format!("The content of {} files in {} {} was replaced by what looks like random numbers, or removed after such a copy was made. This is what ransomware does. It was written by {}. If you do not know that program, stop it, and restore the files from a backup this host cannot reach. If this is a job of yours that encrypts files and removes the originals, give this rule a lower severity on this host ([rules.\"fs.mass_encryption\"] in the agent's configuration).", n, dirs.len(), if dirs.len() == 1 { "directory" } else { "directories" }, by));
    // Where they do not belong together, none of them speaks for all: the
    // address of its login would be taken for the intruder's.
    let siblings = p.ppid > 1 && held.iter().all(|h| h.by.p.ppid == p.ppid);
    if one && (who.len() == 1 || siblings) && p.pid > 0 {
        f = f.ev("pid", p.pid);
    }
    if one {
        f = f
            .ev("process", &p.name)
            .ev("exe", &p.exe)
            .ev("cmdline", clip(&p.cmdline, 500))
            .ev("user", &p.user);
    } else {
        f = f.ev("programs", counted(&programs));
    }
    if who.len() > 1 {
        f = f.ev("processes", who.len());
    }
    f.ev("files", n)
        .ev(
            "examples",
            clip(
                &some(
                    5,
                    &mut held.iter().map(|h| h.item.path.display().to_string()),
                ),
                600,
            ),
        )
        .ev(
            "directories",
            clip(
                &some(
                    10,
                    &mut dirs.iter().map(|(d, n)| format!("{} ({})", d.display(), n)),
                ),
                600,
            ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    /// Bytes that look random, always the same.
    fn noise(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
            })
            .collect()
    }

    fn base64(b: &[u8]) -> Vec<u8> {
        const D: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bits = b.iter().flat_map(|x| (0..8).rev().map(move |i| x >> i & 1));
        let bits: Vec<u8> = bits.collect();
        let digit = |c: &[u8; 6]| D[c.iter().fold(0, |a, b| a << 1 | *b as usize)];
        bits.as_chunks().0.iter().map(digit).collect()
    }

    const TABLE: &str = "name,street,town\nMiller,Main Street 1,Springfield\n";

    #[test]
    fn random_content_is_told_from_everything_else() {
        for n in [16, 24, 32, 48, 100, 300, 511, 512, 1000, 4096] {
            let bad = (0..200).filter(|s| !random(&noise(n, *s + 1))).count();
            let most = match n {
                ..24 => 20,
                24..512 => 6,
                _ => 0,
            };
            assert!(bad <= most, "{} of 200 with {} bytes were missed", bad, n);
        }
        let text = TABLE.repeat(100);
        for n in [24, 60, 200, 700, 4096] {
            assert!(!random(&text.as_bytes()[..n]), "{}", n);
        }
        // Base64 and hexadecimal digits are text, too.
        let hex = tripvex_common::hex(&noise(2048, 3));
        assert!(!random(hex.as_bytes()));
        // Numbers in binary: many zeros.
        let table: Vec<u8> = (0..1000u32).flat_map(|i| i.to_le_bytes()).collect();
        assert!(!random(&table));
        assert!(!random(&noise(12, 1)), "too short to say");
        for words in [
            "Цена 12, шт. 340",
            "価格は12円、数量は34個",
            "año señal: ¿qué? ñu",
        ] {
            assert!(!random(words.as_bytes()), "{}", words);
        }
    }

    #[test]
    fn random_numbers_written_as_digits() {
        for n in [64, 100, 400, 3000] {
            for s in 1..50 {
                assert!(digits(&base64(&noise(n, s))), "{} {}", n, s);
                assert!(digits(tripvex_common::hex(&noise(n, s)).as_bytes()));
            }
        }
        let lines: Vec<u8> = base64(&noise(3000, 5))
            .chunks(76)
            .flat_map(|l| [l, b"\n"].concat())
            .collect();
        assert!(digits(&lines));
        let token = [&b"gAAAAABl"[..], &base64(&noise(60, 1))].concat();
        assert!(digits(&token));
        let sums: String = (0..60)
            .map(|i| tripvex_common::hex(&noise(32, i + 1)) + "\n")
            .collect();
        let keys: Vec<u8> = (0..60)
            .flat_map(|i| [base64(&noise(33, i + 1)), b"\n".to_vec()].concat())
            .collect();
        let numbers: String = (0..900u32).map(|i| (i * 7919).to_string()).collect();
        for list in [
            sums.as_bytes(),
            &keys,
            numbers.as_bytes(),
            TABLE.as_bytes(),
            b"",
            "ACGT".repeat(500).as_bytes(),
            "thisIsAllOneLongWordWithoutAnySpacesButItIsStillText"
                .repeat(9)
                .as_bytes(),
        ] {
            let l = String::from_utf8_lossy(list);
            assert!(!digits(list), "{}", clip(&l, 80));
        }
    }

    #[test]
    fn what_cannot_be_read() {
        let n = noise(4096, 7);
        let with = |start: &[u8]| [start, &n].concat()[..HEAD].to_vec();
        let of = |p: &str, h: &[u8]| content(Path::new(p), h, Vec::new);
        let (random, tool) = (Some(Content::Random), Some(Content::Tool));
        for p in [
            "/srv/a.csv",
            "/srv/a.pdf",
            "/srv/a.csv.locked",
            "/srv/0a1b",
            "/srv/a.PHP",
            "/srv/index.php.locked",
            "/srv/t.ibd",
            "/srv/t.MYD",
        ] {
            assert_eq!(of(p, &n), random, "{}", p);
            assert_eq!(of(p, b"Salted__1234567"), tool, "{}", p);
            assert_eq!(of(p, TABLE.as_bytes()), None, "{}", p);
        }
        // Compressed, or a picture: but text is not kept by such a mark.
        for m in [
            &b"\x1f\x8b\x08"[..],
            b"PK\x03\x04\x14\0\0\0",
            b"LZIP\x01",
            b"\x89LZO\0",
            b"\xff\x06\0\0sNaPpY",
            b"BM\x36\x10\0\0\0\0\0\0\x36",
        ] {
            assert_eq!(of("/var/www/x.log.1", &with(m)), None, "{:?}", m);
            assert_eq!(of("/srv/a.jpg", &with(m)), None, "{:?}", m);
            assert_eq!(of("/srv/a.csv", &with(m)), random, "{:?}", m);
        }
        for m in [&b"BM"[..], b"PK"] {
            assert_eq!(of("/srv/a.csv.locked", &with(m)), random, "{:?}", m);
        }
        assert_eq!(of("/srv/a.csv.zip", &with(b"PK\x03\x04\x14\0\x09\0")), tool);
        assert_eq!(
            of("/srv/a.csv.gpg", &with(b"\x8c\x0d\x04\x09\x03\x02")),
            tool
        );
        assert_eq!(
            of("/srv/a.csv.asc", b"-----BEGIN PGP MESSAGE-----\n\n"),
            tool
        );
        assert_eq!(of("/srv/a.csv", &base64(&noise(900, 1))), random);
        // A header of its own before the rest.
        let head = with(b"{\"v\":1,\"alg\":\"AES-256-CTR\"}\n".repeat(20).as_slice());
        assert_eq!(of("/srv/a.csv.locked", &head), random);
        // Kept encrypted, keys, and a broker's messages.
        for m in [
            &b"\0GITCRYPT\0"[..],
            b"$ANSIBLE_VAULT;1.1;AES256\n",
            b"HBEGIN:x",
        ] {
            assert_eq!(of("/srv/a.yml", &with(m)), None, "{:?}", m);
        }
        assert_eq!(of("/etc/x.key", &noise(48, 1)), None);
        assert_eq!(of("/etc/x.pem", &base64(&noise(900, 1))), None);
        let batch = b"\0\0\0\0\0\0\x03\xe8\0\0\x17\x70\0\0\0\0\x02\x1a\x2b\x3c";
        let batch = with(&[&batch[..], &[0; 41]].concat());
        assert_eq!(of("/srv/k/00000000000000001000.log", &batch), None);
    }

    #[test]
    fn a_first_part_that_was_left_alone() {
        let of = |p: &str, middle: &[u8]| {
            let m = middle.to_vec();
            content(Path::new(p), TABLE.repeat(90).as_bytes(), || m)
        };
        let (n, t) = (noise(4096, 3), TABLE.repeat(90));
        assert_eq!(of("/srv/a.csv", &n), Some(Content::Random));
        assert_eq!(of("/srv/a.csv.x", &n), Some(Content::Random));
        assert_eq!(of("/srv/a.csv", t.as_bytes()), None);
        let picture = [&n[..2048], &t.as_bytes()[..2048]].concat();
        assert_eq!(of("/srv/a.sql", &picture), None);
        // A database or a document can hold a picture.
        for p in ["/srv/a.ibd", "/srv/a.bak", "/srv/a", "/srv/a.docx.x"] {
            assert_eq!(of(p, &n), None, "{}", p);
        }
    }

    #[test]
    fn the_name_without_what_was_added() {
        let of = |p: &str| original(Path::new(p), |_| false);
        let a = Some(PathBuf::from("/srv/a.csv"));
        assert_eq!(of("/srv/a.csv.locked"), a);
        assert_eq!(of("/srv/a.csv.id-12.[x@example.com].abc"), a);
        assert_eq!(of("/srv/a.csv"), None);
        assert_eq!(of("/srv/ledger.crypt"), None);
        assert_eq!(of("/srv/.csv"), None);
        let there = |p: &Path| p == Path::new("/srv/ledger");
        assert_eq!(
            original(Path::new("/srv/ledger.crypt"), there),
            Some("/srv/ledger".into())
        );
    }

    // ------------------------------------------------- a disk to play it on

    #[derive(Clone)]
    struct F {
        ino: u64,
        data: Vec<u8>,
        born: Duration,
        changed: Duration,
        owner: u32,
    }

    #[derive(Default)]
    struct Fake {
        files: RefCell<BTreeMap<PathBuf, F>>,
        dirs: RefCell<BTreeMap<PathBuf, Duration>>,
        /// Does the kernel say when a file was made?
        no_birth: Cell<bool>,
    }

    fn wall(d: Duration) -> SystemTime {
        SystemTime::UNIX_EPOCH + d
    }

    impl Disk for Rc<Fake> {
        fn near(&self, _dir: &Path) -> bool {
            true
        }
        fn meta(&self, p: &Path) -> Option<Meta> {
            let files = self.files.borrow();
            let f = files.get(p)?;
            Some(Meta {
                ino: f.ino,
                len: f.data.len() as u64,
                owner: f.owner,
                born: None,
                changed: wall(f.changed),
            })
        }
        fn open(&self, p: &Path) -> Option<Opened> {
            let mut meta = self.meta(p)?;
            let f = self.files.borrow()[p].clone();
            meta.born = (!self.no_birth.get()).then(|| wall(f.born));
            let cut = |at: usize, n: usize| f.data.iter().skip(at).take(n).copied();
            let large = meta.len > LARGE;
            let rest = cut(f.data.len() / 2, HEAD / 2);
            let rest = rest.chain(cut(f.data.len() / 4 * 3, HEAD / 2));
            Some(Opened {
                meta,
                head: cut(0, HEAD).collect(),
                middle: rest.filter(|_| large).collect(),
            })
        }
        fn list(&self, dir: &Path) -> Vec<Entry> {
            let files = self.files.borrow();
            let dirs = self.dirs.borrow();
            let in_it = |p: &&PathBuf| p.parent() == Some(dir);
            let f = files.iter().filter(|(p, _)| in_it(p));
            let f = f.map(|(p, f)| (p, f.ino, false));
            let d = dirs.keys().filter(in_it).map(|p| (p, 0, true));
            f.chain(d)
                .map(|(p, ino, dir)| Entry {
                    name: p.file_name().unwrap().into(),
                    ino,
                    dir,
                })
                .collect()
        }
        fn dir_changed(&self, dir: &Path) -> Option<SystemTime> {
            self.dirs.borrow().get(dir).map(|t| wall(*t))
        }
    }

    /// A host with an agent on it.
    struct Host {
        disk: Rc<Fake>,
        eyes: Eyes,
        judge: Encryption,
        start: Instant,
        now: Duration,
        /// Files that were closed after writing and by whom, for the agent.
        events: VecDeque<(u64, ProcInfo, Duration)>,
        inos: u64,
        /// Numbers of files that are gone: these are given out again.
        free: BTreeSet<u64>,
        found: Vec<Finding>,
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// (process, when it started)
    type Who = (ProcInfo, Duration);

    impl Host {
        /// With readable files that have been there for long.
        fn with(files: impl IntoIterator<Item = String>) -> Host {
            let mut h = Host {
                disk: Rc::default(),
                eyes: Eyes::default(),
                judge: Encryption::default(),
                start: Instant::now(),
                now: secs(1_000_000),
                events: VecDeque::new(),
                inos: 100,
                free: BTreeSet::new(),
                found: Vec::new(),
            };
            let me = h.who("setup", "root", 1);
            for f in files {
                h.write(&f, TABLE.repeat(3).as_bytes(), &me);
            }
            h.events.clear();
            h.now += secs(900_000);
            h
        }

        fn who(&self, name: &str, user: &str, pid: u32) -> Who {
            let by = ProcInfo {
                pid,
                ppid: 1,
                name: name.into(),
                exe: format!("/usr/bin/{}", name),
                cmdline: format!("{} x", name),
                user: user.into(),
                ..Default::default()
            };
            (by, self.now)
        }

        fn touch_dir(&self, p: &Path) {
            for d in p.ancestors().skip(1) {
                let mut dirs = self.disk.dirs.borrow_mut();
                if d == p.parent().unwrap() || !dirs.contains_key(d) {
                    dirs.insert(d.into(), self.now);
                }
            }
        }

        fn write(&mut self, p: &str, data: &[u8], who: &Who) {
            let path = PathBuf::from(p);
            self.now += Duration::from_micros(50);
            if !self.disk.files.borrow().contains_key(&path) {
                self.touch_dir(&path);
                self.inos += 1;
                let f = F {
                    ino: self.free.pop_first().unwrap_or(self.inos),
                    data: vec![],
                    born: self.now,
                    changed: self.now,
                    owner: 0,
                };
                self.disk.files.borrow_mut().insert(path.clone(), f);
            }
            let mut files = self.disk.files.borrow_mut();
            let f = files.get_mut(&path).unwrap();
            f.data = data.to_vec();
            f.changed = self.now;
            self.events.push_back((f.ino, who.0.clone(), who.1));
        }

        fn remove(&mut self, p: &str) {
            self.now += Duration::from_micros(10);
            self.touch_dir(Path::new(p));
            let f = self.disk.files.borrow_mut().remove(Path::new(p)).unwrap();
            self.free.insert(f.ino);
        }

        fn rename(&mut self, a: &str, b: &str) {
            self.now += Duration::from_micros(10);
            self.touch_dir(Path::new(b));
            let mut files = self.disk.files.borrow_mut();
            let mut f = files.remove(Path::new(a)).unwrap();
            f.changed = self.now;
            if let Some(old) = files.insert(b.into(), f) {
                self.free.insert(old.ino);
            }
        }

        fn at(&self) -> Instant {
            self.start + (self.now - secs(1_000_000))
        }

        /// The agent hears of what was written so far.
        fn hear(&mut self) {
            while let Some((ino, by, began)) = self.events.pop_front() {
                let path = {
                    let files = self.disk.files.borrow();
                    let at = files.iter().find(|(_, f)| f.ino == ino);
                    at.map(|(p, _)| p.clone())
                };
                let Some(path) = path.filter(|p| !left_out(p)) else {
                    continue;
                };
                let o = self.disk.open(&path).unwrap();
                let (at, now) = (self.at(), wall(self.now));
                let Some(c) = content(&path, &o.head, || o.middle) else {
                    self.eyes.readable(&path, o.meta.ino, at);
                    continue;
                };
                let dir = path.parent().unwrap();
                let list = self.eyes.glance(&self.disk, dir, o.meta.owner, at);
                let item = self
                    .eyes
                    .seen(&self.disk, &path, &o.meta, c, by, list, at, now);
                if let Some(mut i) = item {
                    i.began = Some(wall(began));
                    self.judge.note(i);
                }
            }
        }

        /// So much time goes by, with a pass every five seconds.
        fn wait(&mut self, s: u64) {
            self.hear();
            for _ in 0..s.div_ceil(5) {
                self.now += secs(5);
                let disk = self.disk.clone();
                self.found.extend(self.judge.judged(self.at(), || disk));
            }
        }

        /// Numbers of files in what was found.
        fn counts(&self) -> Vec<usize> {
            let n = |f: &Finding| f.evidence["files"].parse().unwrap();
            self.found.iter().map(n).collect()
        }
    }

    fn csv(n: usize) -> impl Iterator<Item = String> {
        (0..n).map(|i| format!("/srv/d/{}.csv", i))
    }

    /// Something is done to each of 60 files, and the agent is as fast as it
    /// is: it hears of each write some files later.
    fn each(late: usize, mut what: impl FnMut(&mut Host, &str, &[u8], &Who)) -> Host {
        let mut h = Host::with(csv(60));
        let me = h.who("python3", "ann", 700);
        h.now += secs(1);
        for (i, f) in csv(60).enumerate() {
            what(&mut h, &f, &noise(600, i as u64 + 1), &me);
            if i % (late + 1) == late {
                h.hear();
            }
        }
        h.wait(10);
        h
    }

    #[test]
    fn the_ways_to_make_files_unreadable() {
        type Way = (&'static str, fn(&mut Host, &str, &[u8], &Who));
        let ways: &[Way] = &[
            ("in place", |h, f, n, me| h.write(f, n, me)),
            ("in place, as text", |h, f, n, me| {
                h.write(f, &base64(n), me)
            }),
            ("in place, then renamed", |h, f, n, me| {
                h.write(f, n, me);
                h.rename(f, &format!("{}.crypt", f));
            }),
            ("renamed, then in place", |h, f, n, me| {
                h.rename(f, &format!("{}.crypt", f));
                h.write(&format!("{}.crypt", f), n, me);
            }),
            ("a copy, original removed", |h, f, n, me| {
                h.write(&format!("{}.locked", f), n, me);
                h.remove(f);
            }),
            ("a copy, original emptied", |h, f, n, me| {
                h.write(&format!("{}.locked", f), n, me);
                h.write(f, b"", me);
            }),
            ("a copy, original overwritten with zeros", |h, f, n, me| {
                h.write(&format!("{}.locked", f), n, me);
                h.write(f, &[0; 300], me);
            }),
            ("a copy in the original's place", |h, f, n, me| {
                h.write(&format!("{}.x1", f), n, me);
                h.rename(&format!("{}.x1", f), f);
            }),
            ("a temporary copy in the original's place", |h, f, n, me| {
                h.write("/srv/d/.tmpA1", n, me);
                h.rename("/srv/d/.tmpA1", f);
            }),
            ("a temporary name first", |h, f, n, me| {
                h.write(&format!("{}.tmp", f), n, me);
                h.rename(&format!("{}.tmp", f), &format!("{}.locked", f));
                h.remove(f);
            }),
            ("a random name", |h, f, n, me| {
                h.write(&format!("/srv/d/{}", tripvex_common::hex(&n[..8])), n, me);
                h.remove(f);
            }),
            ("a random name with an ending", |h, f, n, me| {
                let name = tripvex_common::hex(&n[..8]);
                h.write(&format!("/srv/d/{}.locked", name), n, me);
                h.remove(f);
            }),
        ];
        for (name, way) in ways {
            for late in [0, 1, 7] {
                let h = each(late, way);
                let n = h.counts();
                assert_eq!(n.len(), 1, "{}, {} late: {:?}", name, late, n);
                assert!(n[0] >= 45, "{}, {} late: {:?}", name, late, n);
                let f = &h.found[0];
                assert_eq!((f.rule.as_str(), f.severity), (RULE, Severity::High));
                assert_eq!(f.evidence["pid"], "700");
                assert_eq!(f.evidence["user"], "ann");
            }
        }
    }

    #[test]
    fn what_nobody_loses_anything_by() {
        let mut h = Host::with(csv(60).chain((0..40).map(|i| format!("/backup/{}.sql", i))));
        let me = h.who("cp", "root", 700);
        for i in 0..40 {
            let n = noise(3000, i + 1);
            for new in [
                format!("/restore/customer_{}.sql.gz.gpg", i),
                format!("/restore/data.tar.gz.a{}", i),
                format!("/restore/{}.txt", i),
                format!("/restore/{}.bak", i),
                format!("/restore/seg_{}.ts", i),
                // Next to the original, which stays.
                format!("/backup/{}.sql.enc", i),
                format!("/srv/d/{}.bin", i),
                format!("/srv/d/{:x}", i * 77_777),
            ] {
                h.write(&new, &n, &me);
            }
            h.hear();
        }
        h.wait(600);
        assert!(h.found.is_empty(), "{:?}", h.found);
    }

    #[test]
    fn a_job_that_packs_what_it_made() {
        // dump, encrypt, remove: one database after the other.
        let mut h = Host::with(None);
        for i in 0..40 {
            let me = h.who("gpg", "root", 700 + i);
            let f = format!("/backup/{}.sql", i);
            h.write(&f, TABLE.as_bytes(), &me);
            h.now += Duration::from_millis(400);
            h.write(&format!("{}.gpg", f), &noise(600, i as u64 + 1), &me);
            h.hear();
            h.remove(&f);
        }
        h.wait(30);
        assert!(h.found.is_empty(), "{:?}", h.found);
        // And the next night all dumps first: these files are old by then.
        h.now += secs(86_400);
        let me = h.who("gpg", "root", 900);
        (0..40).for_each(|i| h.write(&format!("/backup/{}.sql", i), TABLE.as_bytes(), &me));
        h.hear();
        h.now += secs(20);
        let me = h.who("gpg", "root", 901);
        for i in 0..40 {
            let f = format!("/backup/{}.sql", i);
            h.write(&format!("{}.gpg", f), &noise(600, i as u64 + 99), &me);
            h.hear();
            h.remove(&f);
        }
        h.wait(30);
        assert!(h.found.is_empty(), "{:?}", h.found);
    }

    #[test]
    fn files_that_are_always_encrypted() {
        // Written over every night, without anything readable next to them.
        for name in ["sql.enc", "json", "bak"] {
            let name = |i: u64| format!("/backup/{}.{}", i, name);
            let mut h = Host::with(None);
            let me = h.who("job", "root", 5);
            (0..40).for_each(|i| h.write(&name(i), &noise(700, i + 1), &me));
            h.events.clear();
            for night in 1..4 {
                h.now += secs(86_400);
                let me = h.who("job", "root", 5 + night);
                for i in 0..40 {
                    h.write(&name(i), &noise(700, 100 * u64::from(night) + i), &me);
                    h.hear();
                }
                h.wait(30);
            }
            assert!(h.found.is_empty(), "{:?}", h.found);
        }
        // The state of a service, all the time: that is seen once.
        let mut h = Host::with(None);
        let me = h.who("app", "app", 5);
        (0..40).for_each(|i| h.write(&format!("/srv/s/{}.json", i), &noise(700, i + 1), &me));
        h.events.clear();
        h.now += secs(5);
        let me = h.who("app", "app", 6);
        for round in 0..30 {
            for i in 0..40 {
                let n = noise(700, 100 * round + i);
                h.write(&format!("/srv/s/{}.json", i), &n, &me);
            }
            h.wait(20);
        }
        assert!(h.found.len() <= 1, "{:?}", h.counts());
    }

    #[test]
    fn originals_that_are_removed_later() {
        let mut h = Host::with(csv(60));
        let me = h.who("python3", "ann", 700);
        for (i, f) in csv(60).enumerate() {
            h.write(&format!("{}.locked", f), &noise(600, i as u64 + 1), &me);
        }
        h.wait(100);
        assert!(h.found.is_empty(), "they are still there");
        csv(60).for_each(|f| h.remove(&f));
        h.wait(5);
        assert_eq!(h.counts(), [60]);
        // Moved away, they are not lost.
        let mut h = Host::with(csv(60));
        for (i, f) in csv(60).enumerate() {
            h.write(&format!("{}.locked", f), &noise(600, i as u64 + 1), &me);
        }
        h.hear();
        csv(60).for_each(|f| h.rename(&f, &format!("{}-old", f)));
        h.wait(20);
        assert!(h.found.is_empty());
    }

    #[test]
    fn one_file_in_each_directory() {
        let names = || (0..60).map(|i| format!("/srv/c/{:03}/invoice.csv", i));
        let mut h = Host::with(names());
        let me = h.who("python3", "ann", 700);
        for (i, f) in names().enumerate() {
            h.write(&format!("{}.locked", f), &noise(600, i as u64 + 1), &me);
            h.remove(&f);
            h.hear();
        }
        h.wait(5);
        assert_eq!(h.counts().len(), 1);
        assert!(h.counts()[0] >= 58, "{:?}", h.counts());
        let t = &h.found[0].title;
        assert!(t.ends_with("directories below /srv/c"), "{}", t);
    }

    #[test]
    fn where_the_kernel_does_not_say_when_a_file_was_made() {
        let mut h = Host::with(csv(60));
        h.disk.no_birth.set(true);
        let me = h.who("python3", "ann", 700);
        h.now += secs(1);
        for (i, f) in csv(60).enumerate() {
            h.write(&f, &noise(600, i as u64 + 1), &me);
            h.hear();
        }
        // New ones in another directory.
        let cp = h.who("cp", "root", 701);
        h.now += secs(1);
        for i in 0..40 {
            h.write(&format!("/srv/new/{}.txt", i), &noise(600, i + 1), &cp);
            h.hear();
        }
        h.wait(5);
        assert_eq!(h.counts(), [60]);
    }

    #[test]
    fn a_few_or_slowly_is_not_many() {
        let mut h = Host::with(csv(60));
        let me = h.who("python3", "ann", 700);
        for f in csv(MANY - 1) {
            h.write(&f, &noise(600, 1), &me);
        }
        h.wait(10);
        assert!(h.found.is_empty());
        // The same file over and over is one file.
        (0..100).for_each(|i| h.write("/srv/d/1.csv", &noise(600, i + 1), &me));
        h.wait(10);
        assert!(h.found.is_empty());
        let mut h = Host::with(csv(200));
        for f in csv(200) {
            h.write(&f, &noise(600, 1), &me);
            h.wait(5);
        }
        assert!(h.found.is_empty());
    }

    #[test]
    fn it_is_reported_once_a_minute() {
        let mut h = Host::with(csv(900));
        let me = h.who("python3", "ann", 700);
        for f in csv(900) {
            h.write(&f, &noise(600, 1), &me);
            h.hear();
            h.now += Duration::from_millis(200);
            if f.ends_with("0.csv") || f.ends_with("5.csv") {
                let (at, disk) = (h.at(), h.disk.clone());
                h.found.extend(h.judge.judged(at, || disk));
            }
        }
        assert!(matches!(h.found.len(), 3 | 4), "{:?}", h.counts());
        assert!(h.counts()[1] > 200, "{:?}", h.counts());
        // What came right after the first report is told a minute later: there
        // can be other directories among it.
        let mut h = Host::with(csv(100));
        for (i, f) in csv(100).enumerate() {
            h.write(&f, &noise(600, 1), &me);
            if i % 25 == 24 {
                h.wait(5);
            }
        }
        h.wait(300);
        assert_eq!(h.counts().len(), 2, "{:?}", h.counts());
        assert!(h.counts()[1] >= MANY, "{:?}", h.counts());
    }

    #[test]
    fn whoever_did_most_is_named_and_others_are_not_counted_with_them() {
        let mut h = Host::with(csv(60).chain(["/root/plan.txt".into()]));
        let admin = h.who("openssl", "root", 300);
        let bad = h.who("python3", "ann", 700);
        h.write("/root/plan.txt.enc", b"Salted__12345678", &admin);
        h.remove("/root/plan.txt");
        for f in csv(60) {
            h.write(&format!("{}.locked", f), &noise(600, 1), &bad);
            h.hear();
            h.remove(&f);
        }
        h.wait(5);
        assert_eq!(h.found.len(), 1);
        let f = &h.found[0];
        assert_eq!(f.evidence["pid"], "700");
        assert_eq!(f.evidence["user"], "ann");
        assert!(f.title.ends_with("in /srv/d"), "{}", f.title);
        assert!(!f.evidence["directories"].contains("/root"));
        // Three who did a few each did not do it together.
        let mut h = Host::with(csv(45));
        for (i, f) in csv(45).enumerate() {
            let me = h.who(["python3", "dd", "perl"][i % 3], "root", 700 + i as u32 % 3);
            h.write(&f, &noise(600, 1), &(me.0, h.now));
        }
        h.wait(5);
        assert!(h.found.is_empty(), "{:?}", h.found);
    }

    #[test]
    fn some_that_nobody_saw_before() {
        // So fast that the first originals were gone when the agent looked.
        let run = |late: usize, ending: &str, other: &str| {
            let mut h = Host::with(csv(60));
            let me = h.who("python3", "ann", 700);
            for (i, f) in csv(60).enumerate() {
                h.write(&format!("{}.locked", f), &noise(600, i as u64 + 1), &me);
                h.remove(&f);
                if i >= late {
                    h.hear();
                }
            }
            // The same program also writes new files.
            for i in 0..18 {
                let f = format!("/srv/new/{}.csv.{}", i, ending);
                let by = h.who(other, "ann", 701);
                h.write(&f, &noise(600, i + 1), &by);
            }
            h.wait(5);
            h.counts()
        };
        assert_eq!(run(50, "enc", "python3"), [60]);
        assert_eq!(run(42, "locked", "python3"), [78]);
        assert_eq!(run(42, "locked", "cp"), [60]);
        assert!(run(59, "enc", "python3").is_empty(), "one was seen");
    }

    #[test]
    fn faster_than_anybody_can_look() {
        // The files were written lately, or had been there for long.
        let run = |pause: u64, heard: bool| {
            let mut h = Host::with(None);
            let me = h.who("app", "app", 5);
            csv(60).for_each(|f| h.write(&f, TABLE.as_bytes(), &me));
            if heard {
                h.hear();
            }
            h.events.clear();
            h.now += secs(pause);
            let me = h.who("python3", "ann", 700);
            for (i, f) in csv(60).enumerate() {
                h.write(&format!("{}.locked", f), &noise(600, i as u64 + 1), &me);
                h.remove(&f);
            }
            h.wait(5);
            h.counts()
        };
        assert_eq!(run(5, true), [60]);
        assert!(run(5, false).is_empty(), "nobody can say");
        assert!(run(1, true).is_empty(), "part of the same job");
        assert!(run(4000, true).is_empty(), "too long ago to say");
        // There is an end to what is remembered.
        let mut e = Eyes::default();
        let at = Instant::now();
        for i in 0..3 * MAX_HEARD as u64 {
            let f = format!("/srv/{}.csv", i % (2 * MAX_HEARD as u64));
            e.readable(Path::new(&f), i, at);
            e.readable(Path::new("/srv/same.csv"), i, at + Duration::from_nanos(i));
        }
        assert!(e.heard.len() <= MAX_HEARD && e.order.len() <= MAX_HEARD);
        assert_eq!(
            e.heard[&(hash("/srv".as_ref()), hash("same.csv".as_ref()))].0,
            59_999
        );
    }

    #[test]
    fn a_loop_that_starts_a_process_for_each_file() {
        let run = |one: &[&str], parent: u32, users: &[&str]| {
            let mut h = Host::with(csv(40));
            for (i, f) in csv(40).enumerate() {
                h.now += secs(1);
                let mut me = h.who(one[i % one.len()], users[i % users.len()], 700 + i as u32);
                me.0.ppid = parent;
                h.write(&f, &noise(600, 1), &me);
                h.hear();
            }
            h.wait(5);
            h.found
        };
        let f = run(&["dd"], 50, &["root"]);
        assert_eq!(f.len(), 1);
        assert_eq!(
            (&*f[0].evidence["process"], &*f[0].evidence["processes"]),
            ("dd", "40")
        );
        assert!(f[0].evidence.contains_key("pid"));
        // Not always the same program.
        let f = run(&["dd", "cp", "tee"], 50, &["root"]);
        assert_eq!(f.len(), 1);
        assert!(!f[0].evidence.contains_key("pid"));
        assert!(
            f[0].evidence["programs"].contains("cp of root (13)"),
            "{:?}",
            f[0]
        );
        // From everywhere, but one user's: none of them speaks for all.
        let mut h = Host::with(csv(40));
        for (i, f) in csv(40).enumerate() {
            h.now += secs(1);
            let mut me = h.who("dd", "ann", 700 + i as u32);
            me.0.ppid = 50 + i as u32;
            h.write(&f, &noise(600, 1), &me);
        }
        h.wait(5);
        assert_eq!(h.found.len(), 1);
        assert!(!h.found[0].evidence.contains_key("pid"));
        assert!(run(&["dd"], 1, &["ann", "bob", "eve"]).is_empty());
    }

    #[test]
    fn nobody_pushes_out_what_others_did() {
        let mut h = Host::with(csv(60));
        let bad = h.who("python3", "ann", 700);
        let loud = h.who("cp", "bob", 701);
        for f in csv(30) {
            h.write(&f, &noise(600, 1), &bad);
        }
        for i in 0..(2 * MAX_ITEMS) {
            let f = format!("/home/bob/{}/{}.csv.x", i % 50, i);
            h.write(&f, &noise(600, 1), &loud);
        }
        // The same under many names, and of his own he hides nothing either.
        for i in 0..MAX_ITEMS {
            let many = h.who(&format!("cp{}", i / 25), "bob", 2000 + i as u32);
            if i % 100 == 0 {
                let f = format!("/srv/d/{}.csv", 30 + i / 200);
                h.write(&f, &noise(600, 1), &loud);
            }
            h.write(&format!("/home/bob/{}.csv.y", i), &noise(600, 1), &many);
        }
        h.hear();
        assert!(h.judge.items.len() <= MAX_ITEMS && h.judge.bytes <= MAX_BYTES);
        let names: usize = h.judge.views.values().map(View::room).sum();
        assert!(names <= MAX_ALL_NAMES && names == h.judge.names);
        h.wait(5);
        assert_eq!(h.counts(), [30, 25]);
        h.wait(600);
        assert_eq!((h.judge.items.len(), h.judge.bytes), (0, 0));
        assert!(h.judge.views.is_empty() && h.judge.names == 0);
    }

    #[cfg(unix)]
    #[test]
    fn on_this_disk() {
        use std::os::unix::fs::symlink;
        let d = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("tripvex-enc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub")).unwrap();
        let n = noise(40_000, 5);
        std::fs::write(d.join("a.csv"), &n).unwrap();
        symlink("a.csv", d.join("l.csv")).unwrap();
        let here = Here::now();
        assert!(here.near(&d) && !here.near(&d.join("not/there")));
        let o = here.open(&d.join("a.csv")).unwrap();
        assert_eq!(
            (o.meta.len, o.head.len(), o.middle.len()),
            (40_000, HEAD, HEAD)
        );
        assert_eq!(o.head, n[..HEAD]);
        let (a, b) = o.middle.split_at(HEAD / 2);
        assert_eq!((a, b), (&n[20_000..22_048], &n[30_000..32_048]));
        let m = here.meta(&d.join("a.csv")).unwrap();
        assert_eq!((m.ino, m.changed), (o.meta.ino, o.meta.changed));
        assert!(m.changed.elapsed().unwrap_or_default() < Duration::from_secs(60));
        assert!(here.meta(&d.join("l.csv")).is_none() && here.open(&d.join("l.csv")).is_none());
        assert!(here.open(&d).is_none());
        let mut l: Vec<_> = here.list(&d).into_iter().map(|e| (e.name, e.dir)).collect();
        l.sort();
        assert_eq!(l, [("a.csv".into(), false), ("sub".into(), true)]);
        // As the listening thread uses it.
        #[cfg(target_os = "linux")]
        {
            let me = std::process::id();
            let mut w = Watch::new();
            let f = std::fs::File::open(d.join("a.csv")).unwrap();
            let who = || Some(ProcInfo::default());
            let i = w.written(f, &d.join("a.csv"), &n[..HEAD], me, who).unwrap();
            assert_eq!((i.views.len(), i.away), (1, false));
            assert_eq!(i.views[0].file(&d.join("a.csv")), Some(i.ino));
            assert!(i.existed() != Some(true));
            let found = w.here(me, &d.join("a.csv"), i.ino);
            assert_eq!(found, Some(d.join("a.csv")));
            assert_eq!(w.here(me, &d.join("a.csv"), i.ino + 1), None);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn paths_of_a_container() {
        let ours = Mount::all(
            "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n40 22 0:50 / /var/lib/docker/overlay2/ab/merged rw - overlay overlay rw\n41 22 8:17 / /srv/my\\040data rw - ext4 /dev/sdb1 rw\n",
        );
        let theirs = Mount::all(
            "90 80 0:50 / / rw - overlay overlay rw\n91 90 8:1 /var/lib/docker/volumes/db/_data /data rw - ext4 /dev/sda1 rw\n92 90 8:17 /b /data/b rw - ext4 /dev/sdb1 rw\n",
        );
        let of = |p: &str| Mount::elsewhere(&theirs, Path::new(p), &ours);
        let is = |p: &str| vec![PathBuf::from(p)];
        assert_eq!(
            of("/data/a.csv"),
            is("/var/lib/docker/volumes/db/_data/a.csv")
        );
        assert_eq!(
            of("/srv/a.csv"),
            is("/var/lib/docker/overlay2/ab/merged/srv/a.csv")
        );
        assert_eq!(of("/data/b/c.csv"), is("/srv/my data/b/c.csv"));
        assert!(Mount::elsewhere(&[], Path::new("/a"), &ours).is_empty());
    }

    #[test]
    fn where_nothing_else_can_be_looked_at() {
        // In a container whose files are not to be found from the host.
        let run = |name: &str, old: bool| {
            let mut h = Host::with(None);
            let by = h.who("python3", "ann", 700);
            for i in 0..40 {
                let meta = Meta {
                    ino: i,
                    len: 600,
                    owner: 0,
                    born: Some(wall(h.now - secs(if old { 86_400 } else { 0 }))),
                    changed: wall(h.now),
                };
                let path = PathBuf::from(format!("/data/{}{}", i, name));
                let (at, now) = (h.at(), wall(h.now));
                let mut item = Item::away(&path, &meta, Content::Random, by.0.clone(), at, now);
                item.began = Some(wall(by.1));
                h.judge.note(item);
            }
            h.wait(5);
            h.counts()
        };
        assert_eq!(run(".csv", true), [40]);
        assert!(run(".csv", false).is_empty());
        assert!(
            run(".csv.locked", false).is_empty(),
            "nobody saw an original"
        );
        assert!(run("", true).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn when_this_process_started() {
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
        let (_, _, start) = crate::detect::procs::parse_stat(&stat).unwrap();
        let ago = began(start).unwrap().elapsed().unwrap();
        assert!(ago < Duration::from_secs(600), "{:?}", ago);
        assert_eq!(began(0), None);
    }
}
