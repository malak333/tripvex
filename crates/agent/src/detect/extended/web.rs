//! Scripts that a web server writes itself.
//!
//! A web shell is a script among the files a web server runs, and it gets
//! there through the web application, so the server (or PHP, or Tomcat, or a
//! program that one of them started) is what writes it. Applications that
//! update or install their own code do the same, but not in the folder for
//! uploads, and many files at a time.
//!
//! The kernel tells of every file that is written (see `files`), but not of
//! those that are renamed or linked into the site. So the directories are
//! looked at as well.

use super::orders::{self, Bytes, Content, Kind, Lang};
use super::places::{self, Places};
use super::Memory;
use crate::config::Config;
use crate::detect::procs::{self, Captured};
use crate::state::plain;
use crate::util::clip;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::{File, Metadata};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};
use tripvex_common::{Finding, ProcInfo, Severity};

pub const RULE: &str = "web.script_written";
/// More files than this in one go are an update.
const UPDATE: usize = 20;
/// An update is over when nothing was written for this long.
const QUIET: Duration = Duration::from_secs(4);
const AT_MOST: Duration = Duration::from_secs(60);
/// On a slow host it goes on after a break.
const BREAK: Duration = Duration::from_secs(120);
const WHOLE_UPDATE: Duration = Duration::from_secs(600);
/// So long an update may need what it unpacks.
const UNPACKED: Duration = Duration::from_secs(600);
/// What waits to be reported: so many files, and so much of memory.
const MAX_WAITING: usize = 5000;
const MAX_HELD: usize = 4 << 20;

// ------------------------------------------------------------- where it lies

const ROOTS: &[&str] = &[
    "/var/www",
    "/srv/www",
    "/srv/http",
    "/usr/share/nginx/html",
    "/usr/local/nginx/html",
    "/usr/local/apache2/htdocs",
    "/usr/local/www",
    "/var/lib/tomcat",
    "/usr/share/tomcat",
    "/var/lib/nginx/html",
    "/usr/share/nginx/www",
];
/// Directories that are a web root wherever they are.
const NAMED: &[&str] = &[
    "/public_html/",
    "/htdocs/",
    "/wwwroot/",
    "/webapps/",
    "/docroot/",
];

/// From the web servers' own configuration.
#[derive(Default)]
struct Configured {
    roots: HashSet<PathBuf>,
    /// Directories with programs for the web server (`ScriptAlias`).
    programs: HashSet<PathBuf>,
}

static CONFIGURED: Mutex<Option<Configured>> = Mutex::new(None);

/// How much of this path is the web root it lies in?
fn root_of(p: &Path) -> Option<usize> {
    let s = p.to_string_lossy();
    let fixed = ROOTS.iter().filter_map(|r| {
        let rest = s.strip_prefix(r)?;
        // (With what follows "tomcat": /var/lib/tomcat9/webapps.)
        let end = rest.find('/')?;
        (end == 0 || r.contains("tomcat")).then_some(r.len() + end)
    });
    let named = NAMED
        .iter()
        .filter_map(|d| s.rfind(d).map(|i| i + d.len() - 1));
    let configured = CONFIGURED.lock().unwrap_or_else(|e| e.into_inner());
    let configured = configured.as_ref().and_then(|c| {
        let mut above = p.ancestors().skip(1);
        above.find(|a| c.roots.contains(*a))
    });
    let configured = configured.map(|r| r.to_string_lossy().len());
    fixed.chain(named).chain(configured).max()
}

/// Is this among the files a web server hands out or runs?
pub fn served(p: &Path) -> bool {
    root_of(p).is_some()
}

/// What a web server may run by its name.
pub fn script_name(p: &Path) -> bool {
    p.file_name()
        .is_some_and(|n| orders::by_name(&n.to_string_lossy()).is_some())
}

/// The directories between the web root and the file, or all above it.
fn folders(p: &Path) -> Vec<String> {
    let s = p.to_string_lossy().to_ascii_lowercase();
    let s = s.get(root_of(p).unwrap_or(0)..).unwrap_or_default();
    let mut dirs: Vec<String> = s
        .split('/')
        .filter(|d| !d.is_empty())
        .map(String::from)
        .collect();
    dirs.pop();
    dirs
}

/// Below these lies the application's own code.
const CODE: &[&str] = &[
    "wp-admin",
    "wp-includes",
    "apps",
    "lib",
    "vendor",
    "node_modules",
];
/// Add-ons, and directories that applications give to their own code: a
/// folder "images" or "files" below is a part of it.
const ADDONS: &[&str] = &[
    "plugins",
    "themes",
    "modules",
    "components",
    "extensions",
    "administrator",
    "src",
    "core",
    "inc",
    "include",
    "includes",
    "classes",
    "library",
    "libraries",
    "templates",
];

fn uploads_in(dirs: &[String]) -> Option<usize> {
    let upload = |d: &str| {
        d.starts_with("uploads")
            || d.ends_with("uploads")
            || d.ends_with("_upload")
            || matches!(d, "uploaded_files" | "upload_files" | "userfiles")
    };
    let often = |d: &str| {
        matches!(
            d,
            "upload"
                | "uploaded"
                | "media"
                | "files"
                | "images"
                | "img"
                | "avatars"
                | "attachments"
                | "pictures"
                | "documents"
        )
    };
    let below = |i: usize, of: &[&str]| dirs[..i].iter().any(|d| of.contains(&d.as_str()));
    dirs.iter().enumerate().position(|(i, d)| {
        // (An add-on has a folder "media-uploads" for the code that does it.)
        let addon = below(i, ADDONS);
        (d == "uploads" || (upload(d) || often(d)) && !addon)
            && !below(i, CODE)
            && !upgrade(&dirs[..i])
    })
}

/// Where WordPress unpacks what it installs.
fn upgrade(dirs: &[String]) -> bool {
    dirs.windows(2)
        .any(|d| d[0] == "wp-content" && d[1].starts_with("upgrade"))
}

pub fn uploads(p: &Path) -> bool {
    uploads_in(&folders(p)).is_some()
}

/// Compiled templates, sessions: applications write these all the time.
fn cache(dirs: &[String]) -> bool {
    (0..dirs.len()).any(|i| {
        let before = i.checked_sub(1).map_or("", |b| dirs[b].as_str());
        let code = dirs[..i]
            .iter()
            .any(|d| matches!(d.as_str(), "vendor" | "node_modules" | "src" | "lib"));
        match dirs[i].as_str() {
            "cache" | "caches" | "compile" | "compiled" | "twig" | "smarty" | "generated" => !code,
            "templates_c" | "sessions" | "typo3temp" | "tmp" | "temp" | "__pycache__" => true,
            "framework" => before == "storage",
            "catalina" => before == "work",
            d => {
                d.ends_with("_cache") || d.ends_with("-cache") && !ADDONS.contains(&before) && !code
            }
        }
    })
}

/// Compiled templates that an application keeps in the folder for uploads.
fn templates(dirs: &[String]) -> bool {
    dirs.windows(2)
        .any(|d| d[0] == "files" && matches!(d[1].as_str(), "php" | "cache"))
        || dirs.iter().any(|d| d == "templates_c")
        || dirs.contains(&"cache".into()) && dirs.contains(&"twig".into())
}

/// Files that people keep in Nextcloud and the like. The web server does not
/// run those.
fn kept_for_people(p: &Path, exists: &dyn Fn(&Path) -> bool) -> bool {
    let marked = |d: &Path| exists(&d.join(".ocdata")) || exists(&d.join(".ncdata"));
    p.ancestors().skip(1).take(40).any(marked)
}

/// Where PHP keeps an upload until the application takes it, and where
/// applications put what they still work on.
pub fn on_its_way(p: &Path) -> bool {
    let name = p.file_name().unwrap_or_default().to_string_lossy();
    let php = |n: &str| {
        n.strip_prefix("php")
            .is_some_and(|n| n.len() >= 6 && n.bytes().all(|b| b.is_ascii_alphanumeric()))
    };
    php(&name)
        || !name.starts_with("sess_")
            && ["/tmp/", "/var/tmp/", "/dev/shm/", "/var/lib/php/"]
                .iter()
                .any(|d| p.starts_with(d))
            && !p.components().any(|c| c.as_os_str() == "sessions")
}

/// Can a file at this path be a script, whatever is in it?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Concern {
    /// By its name.
    Named,
    /// By where it lies: a web server can be made to run anything there.
    Below,
}

pub fn concern(p: &Path) -> Option<Concern> {
    let name = p.file_name()?.to_string_lossy();
    if orders::by_name(&name).is_some() {
        Some(Concern::Named)
    } else {
        (served(p) || for_programs(p)).then_some(Concern::Below)
    }
}

fn for_programs(p: &Path) -> bool {
    let c = CONFIGURED.lock().unwrap_or_else(|e| e.into_inner());
    c.as_ref().is_some_and(|c| {
        !c.programs.is_empty() && p.ancestors().skip(1).any(|a| c.programs.contains(a))
    })
}

/// Logs, databases and texts hold what visitors send, code among it: that
/// alone does not make them scripts.
fn text(p: &Path) -> bool {
    const TEXTS: &[&str] = &[
        ".txt", ".md", ".html", ".htm", ".log", ".csv", ".json", ".xml", ".sql", ".db",
    ];
    let name = p.file_name().unwrap_or_default().to_string_lossy();
    let name = name.to_ascii_lowercase();
    let dir = p.parent().and_then(Path::file_name).unwrap_or_default();
    orders::by_name(&name).is_none()
        && (TEXTS.iter().any(|e| name.ends_with(e))
            || name.contains(".log.")
            || name.contains(".sqlite")
            || name.starts_with("sess_")
            || dir == "log"
            || dir == "logs"
            || dir == "sessions")
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Rated {
    severity: Severity,
    /// Reported at once, by its full name, and never counted to an update.
    strong: bool,
}

/// What does it say about this host that a web server wrote this?
fn rate(p: &Path, c: &Content, exists: &dyn Fn(&Path) -> bool) -> Option<Rated> {
    let name = p.file_name()?.to_string_lossy();
    let lang = orders::by_name(&name);
    let below = served(p);
    let programs = !below && for_programs(p);
    let dirs = folders(p);
    let keeps = templates(&dirs) || cache(&dirs);
    let upload = below && !templates(&dirs) && uploads_in(&dirs).is_some();
    let rated = |severity| {
        Some(Rated {
            severity,
            strong: false,
        })
    };
    let strong = |severity| {
        Some(Rated {
            severity,
            strong: true,
        })
    };
    match (lang, c.kind) {
        (_, Kind::Other) => None,
        // A web server only heeds these among the files it hands out.
        (Some(Lang::Settings), _) if !below => None,
        // Programs run nowhere else.
        (Some(Lang::Cgi) | None, _) if !below && !programs => None,
        (None, Kind::Orders) if text(p) => rated(Severity::Medium),
        (_, Kind::Orders) if keeps && !upload => strong(Severity::Medium),
        (_, Kind::Orders) => strong(Severity::High),
        (_, Kind::Idle) => rated(Severity::Low),
        (Some(Lang::Settings), _) if upload || keeps => rated(Severity::Low),
        (Some(Lang::Settings), _) => rated(Severity::Medium),
        _ if upload => {
            if kept_for_people(p, exists) {
                return rated(Severity::Low);
            }
            // People attach texts about code.
            if text(p) {
                return rated(Severity::Medium);
            }
            strong(Severity::High)
        }
        _ if keeps => rated(Severity::Low),
        _ => rated(Severity::Medium),
    }
}

/// Is it worth telling the next pass?
pub fn counts(p: &Path, c: &Content) -> bool {
    rate(p, c, &|_| false).is_some()
}

// ------------------------------------------------------------- what is in it

/// The start and the end of an open file.
#[cfg(unix)]
fn bytes(f: &File, m: &Metadata) -> Option<Bytes> {
    use std::os::unix::fs::FileExt;
    let part = |from: u64, most: usize| {
        let mut b = vec![0u8; most];
        let mut n = 0;
        while n < most {
            match f.read_at(&mut b[n..], from + n as u64) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        b.truncate(n);
        Some(b)
    };
    let (head, tail) = (orders::HEAD as u64, orders::TAIL as u64);
    let most = m.len().clamp(1, head) as usize;
    Some(Bytes {
        head: part(0, most)?,
        tail: if m.len() > head {
            part((m.len() - tail).max(head), orders::TAIL)?
        } else {
            Vec::new()
        },
        whole: m.len() <= head + tail,
    })
}

#[cfg(not(unix))]
fn bytes(_f: &File, _m: &Metadata) -> Option<Bytes> {
    None
}

/// Look into an open file that goes by this name.
pub fn content(p: &Path, f: &File) -> Option<(Content, FileId)> {
    let m = f.metadata().ok()?;
    let name = p.file_name()?.to_string_lossy();
    Some((orders::judge(&name, &bytes(f, &m)?), file_id(&m)))
}

/// The file itself, whatever its name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FileId {
    dev: u64,
    ino: u64,
    changed: i64,
}

impl FileId {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn same(&self, o: &FileId) -> bool {
        (self.dev, self.ino) == (o.dev, o.ino)
    }
}

#[cfg(unix)]
pub fn file_id(m: &Metadata) -> FileId {
    use std::os::unix::fs::MetadataExt;
    FileId {
        dev: m.dev(),
        ino: m.ino(),
        changed: m.mtime().wrapping_mul(1_000_000_000) + m.mtime_nsec(),
    }
}

#[cfg(not(unix))]
pub fn file_id(_m: &Metadata) -> FileId {
    FileId::default()
}

// --------------------------------------------------- what the kernel reported

/// Who wrote a script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Writer {
    Web,
    /// Somebody else, such as an administrator who installs an application.
    Other,
    /// Somebody else with the rights of a user, not of root.
    User,
}

/// The scripts whose writing the kernel reported, by the file and not by its
/// name: one that has another name now was renamed or linked.
#[derive(Default)]
struct Heard {
    files: HashMap<(u64, u64), (u64, i64, Writer)>,
    order: VecDeque<(u64, u64)>,
}

static HEARD: Mutex<Option<Heard>> = Mutex::new(None);
const MAX_HEARD: usize = 8192;

fn name_hash(p: &Path) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    p.hash(&mut h);
    h.finish()
}

pub fn heard(id: FileId, p: &Path, by: Writer) {
    let mut h = HEARD.lock().unwrap_or_else(|e| e.into_inner());
    let h = h.get_or_insert_with(Default::default);
    let file = (id.dev, id.ino);
    if h.files
        .insert(file, (name_hash(p), id.changed, by))
        .is_none()
    {
        h.order.push_back(file);
        if h.order.len() > MAX_HEARD {
            if let Some(old) = h.order.pop_front() {
                h.files.remove(&old);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Known {
    No,
    /// At this path: it was judged then.
    Here(Writer),
    /// It had another name.
    Elsewhere(Writer),
}

fn known(id: FileId, p: &Path) -> Known {
    let h = HEARD.lock().unwrap_or_else(|e| e.into_inner());
    let found = h.as_ref().and_then(|h| h.files.get(&(id.dev, id.ino)));
    match found {
        // (Also if it was still being written when it was looked at.)
        Some((name, changed, by)) if *name == name_hash(p) && *changed >= id.changed => {
            Known::Here(*by)
        }
        // Its time was set afterwards, or this is another file with the
        // number of one that is gone.
        Some((_, changed, by)) if *changed != id.changed => match by {
            Writer::Web => Known::No,
            _ => Known::Elsewhere(Writer::User),
        },
        Some((_, _, by)) => Known::Elsewhere(*by),
        None => Known::No,
    }
}

// ---------------------------------------------------------------- the engine

#[derive(Clone, Debug, Default)]
pub struct Written {
    pub path: PathBuf,
    pub by: ProcInfo,
    /// The web service that started the program that wrote it.
    pub service: Option<Box<ProcInfo>>,
    /// The program was gone before anybody could look at it. It may be known
    /// from its start.
    pub unsure: bool,
    /// It was found, and nobody saw it written: so it was renamed or linked.
    pub found: bool,
    /// What a link leads to.
    pub target: Option<PathBuf>,
    pub content: Content,
    pub id: FileId,
}

impl Written {
    /// What it takes in memory, besides `by`.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn size(&self) -> usize {
        let service = self.service.as_deref().map_or(0, crate::detect::proc_size);
        let lines = self.content.orders.iter().map(|o| 64 + o.line.len());
        self.path.as_os_str().len() + service + lines.sum::<usize>()
    }
}

/// A program that started, and the web service above it.
struct Start {
    pid: u32,
    p: ProcInfo,
    service: Option<Box<ProcInfo>>,
    at: Instant,
}

#[derive(Default)]
pub struct Web {
    /// These don't wait.
    strong: BTreeMap<PathBuf, (Written, Rated)>,
    plain: BTreeMap<PathBuf, (Written, Rated)>,
    /// There was no room for so many more.
    more: usize,
    more_strong: usize,
    held: usize,
    first: Option<Instant>,
    last: Option<Instant>,
    /// What an update unpacked, and since when it lies there.
    unpacked: BTreeMap<PathBuf, (Written, Instant)>,
    /// Waiting for word from the kernel about who wrote them.
    unsure: Vec<(Written, Instant)>,
    starts: VecDeque<Start>,
    update: Option<Update>,
    roots: Roots,
}

struct Update {
    folder: PathBuf,
    since: Instant,
    last: Instant,
}

impl Web {
    /// Remember which programs a web service started: when one of them has
    /// written a file, it can be gone already.
    pub fn started(&mut self, cfg: &Config, started: &[Captured]) {
        self.starts
            .retain(|s| s.at.elapsed() < Duration::from_secs(60));
        for c in started {
            let above = c.ancestors.iter().take(2);
            let mut web = above.filter(|a| service(a, cfg));
            let service = web.next().map(|a| Box::new(a.clone()));
            if self.starts.len() >= 1024 {
                self.starts.pop_front();
            }
            self.starts.push_back(Start {
                pid: c.p.pid,
                // (Only the name of the others is of use.)
                p: if service.is_some() {
                    c.p.clone()
                } else {
                    ProcInfo::default()
                },
                service,
                at: Instant::now(),
            });
        }
        let waiting = std::mem::take(&mut self.unsure);
        for (mut w, at) in waiting {
            let start = self.starts.iter().rev().find(|s| s.pid == w.by.pid);
            match start {
                Some(s) if s.service.is_some() => {
                    (w.by, w.service, w.unsure) = (s.p.clone(), s.service.clone(), false);
                    self.note(w, at);
                }
                Some(_) => heard(w.id, &w.path, Writer::User),
                None if at.elapsed() < Duration::from_secs(5) => self.unsure.push((w, at)),
                None => {}
            }
        }
    }

    pub fn note(&mut self, w: Written, now: Instant) {
        if w.unsure {
            if self.unsure.len() < 256 {
                self.unsure.push((w, now));
            }
            return;
        }
        if !w.found {
            heard(w.id, &w.path, Writer::Web);
        }
        let Some(rated) = rate(&w.path, &w.content, &places::exists) else {
            return;
        };
        if !rated.strong && upgrade(&folders(&w.path)) {
            if self.unpacked.len() < MAX_WAITING && self.held < MAX_HELD {
                self.held += w.size();
                self.unpacked.entry(w.path.clone()).or_insert((w, now));
            }
            return;
        }
        if !rated.strong {
            self.first.get_or_insert(now);
            self.last = Some(now);
        }
        // What is in it now counts, and not what was at first.
        let (into, other) = if rated.strong {
            (&mut self.strong, &mut self.plain)
        } else {
            (&mut self.plain, &mut self.strong)
        };
        if rated.strong {
            other.remove(&w.path);
        } else if other.contains_key(&w.path) {
            return;
        }
        if into.len() < MAX_WAITING && self.held < MAX_HELD || into.contains_key(&w.path) {
            self.held += w.size();
            into.insert(w.path.clone(), (w, rated));
        } else if rated.strong {
            self.more_strong += 1;
        } else {
            self.more += 1;
        }
    }

    /// Is there one that was not reported yet?
    pub fn waits(&self) -> bool {
        self.first.is_some() || !self.unsure.is_empty() || !self.roots.found.is_empty()
    }

    pub fn judged(&mut self, now: Instant, memory: &mut Memory) -> Vec<Finding> {
        for w in self.roots.settled(now) {
            self.note(w, now);
        }
        let mut out = Vec::new();
        let strong: Vec<(Written, Rated)> =
            std::mem::take(&mut self.strong).into_values().collect();
        let more = std::mem::take(&mut self.more_strong);
        out.extend(report_strong(strong, more, memory));
        self.held = self.waiting();
        let (Some(first), Some(last)) = (self.first, self.last) else {
            return out;
        };
        let over = now.duration_since(last) >= QUIET
            || now.duration_since(first) >= AT_MOST
            || self.more > 0;
        if !over {
            return out;
        }
        (self.first, self.last) = (None, None);
        let more = std::mem::take(&mut self.more);
        let plain = std::mem::take(&mut self.plain).into_values();
        self.held = self.waiting();
        let (low, medium): (Vec<_>, Vec<_>) = plain.partition(|(_, r)| r.severity == Severity::Low);
        let mut medium: Vec<Written> = medium.into_iter().map(|(w, _)| w).collect();
        let mut low: Vec<Written> = low.into_iter().map(|(w, _)| w).collect();
        // The rest of an update that was reported already?
        if let Some(u) = &mut self.update {
            if last.duration_since(u.last) > BREAK || last.duration_since(u.since) > WHOLE_UPDATE {
                self.update = None;
            } else {
                let before = medium.len();
                medium.retain(|w| !w.path.starts_with(&u.folder));
                if medium.len() < before {
                    u.last = last;
                }
            }
        }
        // (Without any of them it is not known where the others are. They came
        // together with what is reported here, or was just now.)
        let more = if medium.is_empty() { 0 } else { more };
        if medium.len() + more > UPDATE {
            let folder = common_folder(&medium);
            let again = !memory.scripts.learn(format!(
                "+ {}",
                super::without_numbers(&folder.to_string_lossy())
            ));
            out.push(report_update(&medium, more, &folder, again));
            self.update = Some(Update {
                folder,
                since: first,
                last,
            });
        } else {
            out.extend(report_plain(&medium, Severity::Medium, memory));
        }
        if let Some(u) = &self.update {
            low.retain(|w| !w.path.starts_with(&u.folder));
        }
        if low.len() > UPDATE {
            // Compiled anew: once is enough.
            let folder = common_folder(&low);
            let key = super::without_numbers(&folder.to_string_lossy());
            if memory.scripts.learn(format!("~+ {}", key)) {
                out.push(report_update(&low, 0, &folder, true));
            }
        } else {
            out.extend(report_plain(&low, Severity::Low, memory));
        }
        out
    }

    fn waiting(&self) -> usize {
        let plain = self.plain.values().map(|(w, _)| w.size());
        let unpacked = self.unpacked.values().map(|(w, _)| w.size());
        plain.chain(unpacked).sum()
    }

    /// Look at the web roots for what has come there without being written,
    /// and for all that is new where the kernel does not report.
    pub fn look(
        &mut self,
        places: &Places,
        covers: impl Fn(&Path) -> bool,
        services: &HashMap<u32, ProcInfo>,
        memory: &mut Memory,
    ) {
        self.roots.look(places, &covers, services);
        // Unpacked, and never put in its place.
        let old: Vec<PathBuf> = self
            .unpacked
            .iter()
            .filter(|(_, (_, at))| at.elapsed() >= UNPACKED)
            .map(|(p, _)| p.clone())
            .collect();
        let there = |p: &Path| places.near(Path::new("/"), p) && places::exists(p);
        for p in old {
            if let Some((w, _)) = self.unpacked.remove(&p).filter(|_| there(&p)) {
                let rated = Rated {
                    severity: Severity::Medium,
                    strong: false,
                };
                self.first.get_or_insert(Instant::now());
                self.last = Some(Instant::now());
                self.plain.insert(p, (w, rated));
            }
        }
        // A web shell that was deleted and is there again is a new one.
        let before = memory.scripts.seen.len();
        memory.scripts.seen.retain(|s| {
            let Some((_, p)) = s.strip_prefix("! ").and_then(|s| s.split_once(' ')) else {
                return true;
            };
            let gone = |e: std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
            let p = Path::new(p);
            !places.near(Path::new("/"), p) || !places::stat(p).is_err_and(gone)
        });
        memory.scripts.changed |= before != memory.scripts.seen.len();
    }
}

pub fn service(p: &ProcInfo, cfg: &Config) -> bool {
    procs::is_service(p, cfg) == Some(true) && !procs::allowed(p, cfg)
}

fn common_folder(files: &[Written]) -> PathBuf {
    let mut dirs = files.iter().filter_map(|w| w.path.parent());
    let Some(first) = dirs.next() else {
        return PathBuf::new();
    };
    dirs.fold(first.to_path_buf(), |mut c, d| {
        while !d.starts_with(&c) && c.pop() {}
        c
    })
}

// ------------------------------------------------------------- the findings

fn who(w: &Written) -> String {
    let name = |p: &ProcInfo| {
        if p.name.is_empty() {
            "The web server".to_string()
        } else {
            clip(&p.name, 100)
        }
    };
    match &w.service {
        Some(s) => format!("{} (started by {})", name(&w.by), name(s)),
        None => name(&w.by),
    }
}

/// How a title starts.
fn starts(w: &Written, many: bool) -> String {
    if w.found {
        let are = if many { "are" } else { "is" };
        format!("New among the web server's files {}", are)
    } else {
        format!("{} wrote", who(w))
    }
}

/// `w` comes first in it.
fn finding(w: &Written, files: &[&Written], more: usize, severity: Severity) -> Finding {
    let mut f = Finding::new(RULE, severity, String::new());
    let list: Vec<String> = files
        .iter()
        .take(20)
        .map(|w| clip(&w.path.display().to_string(), 300))
        .collect();
    let (n, all) = (list.len(), files.len() + more);
    if all > 1 {
        let rest = match all - n {
            0 => String::new(),
            r => format!(", and {} more", r),
        };
        f = f.ev("files", format!("{}{}", clip(&list.join(", "), 4000), rest));
    }
    if let Some(t) = &w.target {
        f = f.ev("leads_to", t.display());
    }
    let service = w.service.as_deref().unwrap_or(&w.by);
    f.ev("path", w.path.display())
        .ev("process", &w.by.name)
        .ev("exe", &w.by.exe)
        .ev("user", &w.by.user)
        .ev("service", &service.name)
        // (Not as "pid": nobody is to be banned or stopped for it.)
        .ev(
            "service_pid",
            if service.pid > 0 {
                service.pid.to_string()
            } else {
                String::new()
            },
        )
}

fn plus(n: usize) -> String {
    match n {
        0 | 1 => String::new(),
        n => format!(" (+{} more)", n - 1),
    }
}

/// How a file got there that nobody saw written.
fn found(w: &Written) -> String {
    if !w.found {
        return String::new();
    }
    let how = match &w.target {
        Some(t) => format!("It is a link to {}.", t.display()),
        None => "It was not written there: it was renamed or linked, or came while nobody watched."
            .to_string(),
    };
    format!(
        " {} It belongs to {}, the user {} runs as, which does not prove who put it there.",
        how,
        if w.by.user.is_empty() {
            "the web server's user"
        } else {
            &w.by.user
        },
        if w.by.name.is_empty() {
            "the web server"
        } else {
            &w.by.name
        }
    )
}

fn report_strong(
    files: Vec<(Written, Rated)>,
    more: usize,
    memory: &mut Memory,
) -> Option<Finding> {
    // For each file, the first line that is not known yet.
    let mut new: Vec<(Written, Severity, Option<String>)> = Vec::new();
    for (w, r) in files {
        let path = w.path.display();
        let mut learn = |mark: &str| memory.scripts.learn(format!("! {} {}", mark, path));
        let mut line = None;
        let mut is_new = false;
        if w.content.orders.is_empty() {
            is_new = learn("-");
        }
        for o in &w.content.orders {
            if learn(&o.mark) && !is_new {
                (is_new, line) = (true, Some(o.line.clone()));
            }
        }
        if is_new {
            new.push((w, r.severity, line));
        }
    }
    // Those that take orders first.
    new.sort_by_key(|(w, s, l)| (l.is_none(), std::cmp::Reverse(*s), w.found));
    let (w, _, line) = new.first()?;
    let severity = new.iter().map(|(_, s, _)| *s).max()?;
    let files: Vec<&Written> = new.iter().map(|(w, _, _)| w).collect();
    let name = w.path.file_name().unwrap_or_default().to_string_lossy();
    let settings = orders::by_name(&name) == Some(Lang::Settings);
    let (what, detail) = if line.is_some() && settings {
        (
            "settings that make the web server run other files",
            "With these settings the web server runs files as code that are none by their names, such as pictures, or runs a file before every page. That is how a web shell is hidden. Look at the file and at what it names, and find the request that wrote it in the access log.",
        )
    } else if line.is_some() {
        (
            "a script that runs what visitors send it",
            "Whoever calls it can run commands or code on this host: that is a web shell. Look at it before you delete it, find the request that wrote it in the access log, and look for what else came from there.",
        )
    } else {
        (
            "a script",
            "It lies where uploads go. That is where web shells are put: scripts an intruder calls to run commands on this host. Look at it before you delete it, and find the request that wrote it in the access log.",
        )
    };
    let mut f = finding(w, &files, more, severity);
    f.title = format!(
        "{} {}: {}{}",
        starts(w, false),
        what,
        clip(&w.path.display().to_string(), 300),
        plus(new.len() + more)
    );
    let mark = w.content.orders.first().map_or("", |o| &o.mark);
    f = f
        .key(format!("{}|{}|{}", w.path.display(), new.len(), mark))
        .detail(format!("{}{}", detail, found(w)));
    if let Some(l) = line {
        f.changed_lines = format!("+ {}", plain(l, 200));
    }
    Some(f)
}

fn report_plain(files: &[Written], severity: Severity, memory: &mut Memory) -> Option<Finding> {
    let mut new: Vec<&Written> = files
        .iter()
        // A name with a date or a hash in it is another one every time.
        .filter(|w| {
            let path = super::without_numbers(&w.path.to_string_lossy());
            match severity {
                Severity::Low => {
                    !memory.scripts.knows(&path) && memory.scripts.learn(format!("~ {}", path))
                }
                _ => memory.scripts.learn(path),
            }
        })
        .collect();
    // (Who wrote it says more than where it was found.)
    new.sort_by_key(|w| w.found);
    let w = new.first()?;
    let detail = if severity == Severity::Low {
        "Nothing speaks for an intruder: it does nothing, or lies where applications keep compiled templates or the files of their users."
    } else {
        "Applications that update themselves or install add-ons do this. If nobody did that now, an intruder may have left a script to come back with: look at it, and find the request that wrote it in the access log."
    };
    let mut f = finding(w, &new, 0, severity);
    f.title = format!(
        "{} a script: {}{}",
        starts(w, false),
        clip(&w.path.display().to_string(), 300),
        plus(new.len())
    );
    Some(
        f.key(format!("{}|{}", w.path.display(), new.len()))
            .detail(format!("{}{}", detail, found(w))),
    )
}

fn report_update(files: &[Written], more: usize, folder: &Path, again: bool) -> Finding {
    let nobody = Written::default();
    // (Who wrote it says more than where it was found.)
    let seen = files.iter().find(|w| !w.found);
    let w = seen.or(files.first()).unwrap_or(&nobody);
    let all: Vec<&Written> = files.iter().collect();
    let n = files.len() + more;
    let mut f = finding(
        w,
        &all,
        more,
        // (It is known to do that.)
        if again {
            Severity::Low
        } else {
            Severity::Medium
        },
    );
    f.title = format!(
        "{} {} scripts below {}",
        starts(w, true),
        n,
        clip(&folder.display().to_string(), 300)
    );
    f.key(format!("{}|{}", folder.display(), n))
        .detail("That many at a time are an application that updates itself or installs an add-on. If nobody did that now, look at what was written. A script among them that runs what visitors send it is reported by itself.")
        .ev("path", folder.display())
        .ev("scripts", n)
}

// ------------------------------------------------- looking at the directories

/// Directories that are kept, how deep they may lie, and what their names may
/// take up.
const MAX_DIRS: usize = 20_000;
const MAX_DEPTH: u8 = 32;
const MAX_NAMES: usize = 8 << 20;
/// One look takes no longer than this. The next goes on where it stopped.
const LOOK: Duration = Duration::from_millis(200);
/// A directory with more in it is read a bit at a time, after the others.
const PIECE: usize = 4000;
const A_DAY: Duration = Duration::from_secs(24 * 3600);

struct Dir {
    /// When it was changed: the first can be set by its owner, the second
    /// cannot.
    times: (i64, i64),
    /// When it was looked at last.
    seen: SystemTime,
    below: Vec<OsString>,
    depth: u8,
    round: u32,
}

/// A directory to be looked at.
struct Next {
    path: PathBuf,
    depth: u8,
    /// Everything that changed after this is new. `None`: only learn it.
    since: Option<SystemTime>,
}

/// A directory that is being read.
struct Reading {
    at: Next,
    entries: places::List,
    /// Something was added to it or taken away, and it was not only given
    /// another owner.
    added: bool,
}

/// The directories below the web roots, and when each last changed.
#[derive(Default)]
struct Roots {
    dirs: HashMap<PathBuf, Dir>,
    names: usize,
    known: HashSet<PathBuf>,
    left: VecDeque<Next>,
    reading: VecDeque<Reading>,
    round: u32,
    /// Seen, but the kernel's word about them may still be on its way.
    found: Vec<(Written, Instant)>,
    /// When a warning was last given about each.
    told: HashMap<PathBuf, Instant>,
}

/// What a look needs to know.
struct Look<'a> {
    places: &'a Places,
    covers: &'a dyn Fn(&Path) -> bool,
    /// Is this file system covered? (Asked once for each.)
    covered: HashMap<u64, bool>,
    services: &'a HashMap<u32, ProcInfo>,
    until: Instant,
}

fn web_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = ROOTS.iter().map(PathBuf::from).collect();
    for t in ["/var/lib", "/opt", "/usr/share"] {
        let tomcats = std::fs::read_dir(t).into_iter().flatten().flatten();
        roots.extend(
            tomcats
                .map(|e| e.path())
                .filter(|p| p.to_string_lossy().contains("tomcat"))
                .map(|p| p.join("webapps")),
        );
    }
    let configured = CONFIGURED.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = &*configured {
        roots.extend(c.roots.iter().chain(&c.programs).cloned());
    }
    roots
}

impl Roots {
    /// What was found, if the kernel did not report it in the meantime.
    fn settled(&mut self, now: Instant) -> Vec<Written> {
        let wait = |at: &Instant| now.duration_since(*at) < Duration::from_secs(2);
        if !self.found.iter().any(|(_, at)| !wait(at)) {
            return Vec::new();
        }
        let (keep, ready) = std::mem::take(&mut self.found)
            .into_iter()
            .partition(|(_, at)| wait(at));
        self.found = keep;
        let ready: Vec<(Written, Instant)> = ready;
        ready
            .into_iter()
            .map(|(w, _)| w)
            .filter(|w| !matches!(known(w.id, &w.path), Known::Here(_)))
            .inspect(|w| {
                if w.target.is_none() {
                    heard(w.id, &w.path, Writer::Web);
                }
            })
            .collect()
    }

    fn warn(&mut self, p: &Path, what: &str) {
        let at = self.told.get(p);
        if at.is_none_or(|t| t.elapsed() >= A_DAY) && (at.is_some() || self.told.len() < 100) {
            crate::warn!("{}: {}", p.display(), what);
            self.told.insert(p.to_path_buf(), Instant::now());
        }
    }

    fn look(
        &mut self,
        places: &Places,
        covers: &dyn Fn(&Path) -> bool,
        services: &HashMap<u32, ProcInfo>,
    ) {
        self.walk(web_roots(), places, covers, services, LOOK);
    }

    fn walk(
        &mut self,
        roots: Vec<PathBuf>,
        places: &Places,
        covers: &dyn Fn(&Path) -> bool,
        services: &HashMap<u32, ProcInfo>,
        most: Duration,
    ) {
        let from = Instant::now();
        let mut look = Look {
            places,
            covers,
            covered: HashMap::new(),
            services,
            until: from + most * 3 / 4,
        };
        if self.left.is_empty() {
            self.start(roots, places);
        }
        while Instant::now() < look.until {
            let Some(next) = self.left.pop_front() else {
                self.finish();
                break;
            };
            self.visit(next, &mut look);
        }
        // (Some time for the long ones, however many the others are.)
        look.until = from + most;
        for _ in 0..self.reading.len() {
            let Some(mut r) = self.reading.pop_front() else {
                break;
            };
            if self.read(&mut r, &mut look) {
                self.reading.push_back(r);
            }
            if Instant::now() >= look.until {
                break;
            }
        }
    }

    /// A new round, from the web roots on.
    fn start(&mut self, mut roots: Vec<PathBuf>, places: &Places) {
        let top = Path::new("/");
        self.round = self.round.wrapping_add(1);
        for r in &roots {
            if !places.near(top, r) || places.left_out(r).is_some() {
                self.warn(r, "this web root, or a part of it, is on a network file system: new scripts there are only found if the agent hears of them as they are written");
            }
        }
        // (By the paths the kernel uses: a web root is often a link.)
        roots = roots.iter().filter_map(|r| places.real(top, r)).collect();
        roots.sort();
        roots.dedup();
        self.known.retain(|r| roots.binary_search(r).is_ok());
        for path in roots {
            // The first time everything there is new.
            let since = self.known.contains(&path).then(SystemTime::now);
            self.known.insert(path.clone());
            self.left.push_back(Next {
                path,
                depth: 0,
                since,
            });
        }
    }

    /// The round is over: forget what is gone.
    fn finish(&mut self) {
        let round = self.round;
        let mut names = 0;
        self.dirs.retain(|p, d| {
            let stays = d.round == round;
            if stays {
                names += size(p, &d.below);
            }
            stays
        });
        self.names = names;
        if self.dirs.len() >= MAX_DIRS || self.names >= MAX_NAMES {
            self.warn(Path::new("/"), "there are more directories in the web roots than are looked at: not every script that is renamed or linked into them will be found");
        }
    }

    fn visit(&mut self, next: Next, look: &mut Look) {
        if !look.places.near(Path::new("/"), &next.path) {
            return;
        }
        let Some(times) = dir_times(&next.path) else {
            return;
        };
        let now = SystemTime::now();
        let known = self.dirs.get_mut(&next.path);
        let mut since = next.since;
        let mut added = true;
        if let Some(d) = known {
            if d.round == self.round {
                return;
            }
            d.round = self.round;
            if d.times == times {
                // Nothing was added here.
                let depth = d.depth + 1;
                let seen = d.seen;
                let below: Vec<PathBuf> = d.below.iter().map(|n| next.path.join(n)).collect();
                self.left.extend(below.into_iter().map(|path| Next {
                    path,
                    depth,
                    since: Some(seen),
                }));
                return;
            }
            added = d.times.0 != times.0;
            since = Some(d.seen.min(now));
            (d.times, d.seen) = (times, now);
        } else {
            if self.dirs.len() >= MAX_DIRS || self.names >= MAX_NAMES {
                return;
            }
            self.names += size(&next.path, &[]);
            self.dirs.insert(
                next.path.clone(),
                Dir {
                    times,
                    seen: now,
                    below: Vec::new(),
                    depth: next.depth,
                    round: self.round,
                },
            );
        }
        // (One that is being read still will be read again when it is through.)
        if self.reading.iter().any(|r| r.at.path == next.path) {
            if let Some(d) = self.dirs.get_mut(&next.path) {
                d.times = (0, 0);
                d.seen = since.unwrap_or(now);
            }
            return;
        }
        let Ok(entries) = places::list(&next.path) else {
            return;
        };
        let mut r = Reading {
            at: Next { since, ..next },
            entries,
            added,
        };
        let old = self
            .dirs
            .get_mut(&r.at.path)
            .map(|d| std::mem::take(&mut d.below));
        for n in old.into_iter().flatten() {
            self.names = self.names.saturating_sub(n.len());
        }
        if self.read(&mut r, look) {
            if self.reading.len() < 8 {
                self.reading.push_back(r);
            } else if let Some(d) = self.dirs.get_mut(&r.at.path) {
                // Its turn comes in the next round.
                d.times = (0, 0);
                d.seen = r.at.since.unwrap_or(now);
            }
        }
    }

    /// Go through the next entries of a directory. Are there more?
    fn read(&mut self, r: &mut Reading, look: &mut Look) -> bool {
        for _ in 0..PIECE {
            if self.found.len() >= MAX_WAITING {
                return true;
            }
            let Some(e) = r.entries.next() else {
                return false;
            };
            let Ok(e) = e else {
                return false;
            };
            let Ok(t) = e.file_type() else {
                continue;
            };
            let p = e.path();
            if t.is_dir() {
                if r.at.depth >= MAX_DEPTH {
                    continue;
                }
                let new = !self.dirs.contains_key(&p);
                if new && (self.dirs.len() >= MAX_DIRS || self.names >= MAX_NAMES) {
                    continue;
                }
                if let Some(d) = self.dirs.get_mut(&r.at.path) {
                    self.names += e.file_name().len();
                    d.below.push(e.file_name());
                }
                self.left.push_back(Next {
                    path: p,
                    depth: r.at.depth + 1,
                    since: r.at.since,
                });
            } else if let Some(since) = r.at.since {
                let new = if t.is_symlink() {
                    link(&p, since, look)
                } else if t.is_file() {
                    file(&p, since, r.added, look).into_iter().collect()
                } else {
                    Vec::new()
                };
                self.found
                    .extend(new.into_iter().map(|w| (w, Instant::now())));
            }
            if Instant::now() >= look.until {
                return true;
            }
        }
        true
    }
}

fn size(p: &Path, below: &[OsString]) -> usize {
    p.as_os_str().len() + below.iter().map(|n| n.len()).sum::<usize>()
}

#[cfg(unix)]
fn dir_times(p: &Path) -> Option<(i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let m = places::stat(p).ok().filter(|m| m.is_dir())?;
    let ns = |s: i64, ns: i64| s.wrapping_mul(1_000_000_000).wrapping_add(ns);
    Some((ns(m.mtime(), m.mtime_nsec()), ns(m.ctime(), m.ctime_nsec())))
}

#[cfg(not(unix))]
fn dir_times(_p: &Path) -> Option<(i64, i64)> {
    None
}

/// Can something with this time (of a file) have happened after that? The
/// kernel's clock for files is behind by a little, and old file systems only
/// know whole seconds.
#[cfg(unix)]
fn after(secs: i64, nanos: i64, since: SystemTime) -> bool {
    let at = Duration::new(secs.max(0) as u64, nanos.clamp(0, 999_999_999) as u32);
    let behind = Duration::from_millis(if nanos == 0 { 1000 } else { 50 });
    SystemTime::UNIX_EPOCH + at + behind >= since
}

/// A script that belongs to a web server's user and is new at this place.
#[cfg(unix)]
fn file(p: &Path, since: SystemTime, added: bool, look: &mut Look) -> Option<Written> {
    use std::os::unix::fs::MetadataExt;
    let named = orders::by_name(&p.file_name()?.to_string_lossy()).is_some();
    let covered = |look: &mut Look, dev: u64| {
        let covers = look.covers;
        *look
            .covered
            .entry(dev)
            .or_insert_with(|| p.parent().is_some_and(covers))
    };
    let m = places::stat(p).ok()?;
    let by = look.services.get(&m.uid()).filter(|_| m.uid() != 0)?;
    // What is in the others was looked at as it was written.
    if !named && covered(look, m.dev()) {
        return None;
    }
    let id = file_id(&m);
    let known = known(id, p);
    let moved = known == Known::Elsewhere(Writer::Web);
    if matches!(known, Known::Here(_) | Known::Elsewhere(Writer::Other)) {
        return None;
    }
    if !moved && !after(m.ctime(), m.ctime_nsec(), since) {
        return None;
    }
    let (content, seen) = read_file(p)?;
    if seen != id {
        return None;
    }
    let rated = rate(p, &content, &places::exists)?;
    if !rated.strong && !moved {
        // An administrator who gives it to the web server's user leaves its
        // time as it is.
        let user = matches!(known, Known::Elsewhere(_));
        // Something else may have been added, too.
        let older = || {
            let born = places::held(p).ok().and_then(|h| h.quick()?.born);
            born.is_some_and(|b| !after(b, 0, since))
        };
        if user
            || !(added && !(covered(look, m.dev()) && older())
                || after(m.mtime(), m.mtime_nsec(), since))
        {
            return None;
        }
    }
    Some(Written {
        path: p.to_path_buf(),
        by: ProcInfo {
            pid: 0,
            ..named_only(by)
        },
        found: covered(look, m.dev()),
        content,
        id,
        ..Default::default()
    })
}

/// Whose is it, without what is of no use here.
pub fn named_only(p: &ProcInfo) -> ProcInfo {
    ProcInfo {
        cmdline: String::new(),
        shell: None,
        ..p.clone()
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
pub fn read_file(p: &Path) -> Option<(Content, FileId)> {
    let f = places::open(p)?;
    content(p, &f)
}

/// Scripts elsewhere that a link of the web server's user leads to.
#[cfg(unix)]
fn link(p: &Path, since: SystemTime, look: &mut Look) -> Vec<Written> {
    use std::os::unix::fs::MetadataExt;
    let new = || {
        let m = places::stat(p).ok()?;
        let by = look.services.get(&m.uid()).filter(|_| m.uid() != 0)?;
        if !after(m.ctime(), m.ctime_nsec(), since) {
            return None;
        }
        // (What lies in a web root is found there.)
        let to = look.places.real(Path::new("/"), p)?;
        (!served(&to)).then_some((by, to))
    };
    let Some((by, to)) = new() else {
        return Vec::new();
    };
    let one = |name: PathBuf, to: PathBuf| {
        let f = places::open(&to)?;
        let own = f
            .metadata()
            .is_ok_and(|m| look.services.contains_key(&m.uid()) && m.uid() != 0);
        // Judged by the name it has in the web root.
        let (content, id) = content(&name, &f)?;
        let rated = rate(&name, &content, &|_| false)?;
        // (Applications link to their own files elsewhere.)
        (content.kind == Kind::Orders || own && rated.severity > Severity::Low).then(|| Written {
            path: name,
            by: ProcInfo {
                pid: 0,
                ..named_only(by)
            },
            found: true,
            target: Some(to),
            content,
            id,
            ..Default::default()
        })
    };
    if !places::is_dir(&to) {
        return one(p.to_path_buf(), to).into_iter().collect();
    }
    let entries = places::list(&to).into_iter().flatten().flatten();
    entries
        .take(500)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| orders::by_name(&e.file_name().to_string_lossy()).is_some())
        .take(50)
        .filter_map(|e| one(p.join(e.file_name()), e.path()))
        .collect()
}

#[cfg(not(unix))]
fn file(_p: &Path, _since: SystemTime, _added: bool, look: &mut Look) -> Option<Written> {
    let _ = (look.covers, &look.covered, look.services);
    None
}

#[cfg(not(unix))]
fn link(_p: &Path, _since: SystemTime, _look: &mut Look) -> Vec<Written> {
    Vec::new()
}

// --------------------------------------------------------- the configuration

/// Read the document roots from Apache's and nginx's configuration.
pub fn read_roots(places: &Places) {
    let top = Path::new("/");
    let mut c = Configured::default();
    for d in [
        "/etc/apache2/sites-enabled",
        "/etc/apache2",
        "/etc/apache2/conf-enabled",
        "/etc/httpd/conf",
        "/etc/httpd/conf.d",
        "/etc/nginx",
        "/etc/nginx/conf.d",
        "/etc/nginx/sites-enabled",
        "/etc/apache2/vhosts.d",
        "/etc/nginx/http.d",
        "/usr/local/apache2/conf",
        "/usr/local/nginx/conf",
    ] {
        let files = std::fs::read_dir(d).into_iter().flatten().flatten();
        for f in files.take(500) {
            let Some(real) = places.real(top, &f.path()) else {
                continue;
            };
            let text = places::read(&real, 1 << 20).unwrap_or_default();
            let (roots, programs) = document_roots(&String::from_utf8_lossy(&text));
            c.roots.extend(roots);
            c.programs.extend(programs);
        }
    }
    // The kernel gives paths without links in them.
    let real = |p: &PathBuf| places.real(top, p).filter(|p| own_directory(p));
    let fixed = ROOTS
        .iter()
        .map(PathBuf::from)
        .chain(["/var/www/html".into()]);
    let linked: Vec<PathBuf> = c.roots.iter().cloned().chain(fixed).collect();
    c.roots.extend(linked.iter().filter_map(real).take(1000));
    let linked: Vec<PathBuf> = c.programs.iter().filter_map(real).take(1000).collect();
    c.programs.extend(linked);
    *CONFIGURED.lock().unwrap_or_else(|e| e.into_inner()) = Some(c);
}

/// Not a directory of the system's, which a mistake in the configuration can
/// name: it would cover everything.
fn own_directory(p: &Path) -> bool {
    const SYSTEM: &[&str] = &[
        "/",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib32",
        "/lib64",
        "/media",
        "/mnt",
        "/opt",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/srv",
        "/sys",
        "/tmp",
        "/usr",
        "/var",
        "/usr/lib",
        "/usr/lib64",
        "/usr/share",
        "/usr/local",
        "/usr/local/share",
        "/var/cache",
        "/var/lib",
        "/var/log",
        "/var/spool",
        "/var/tmp",
    ];
    p.is_absolute()
        && !SYSTEM.iter().any(|s| p == Path::new(s))
        && !p.components().any(|c| c.as_os_str() == "..")
}

/// Web roots, and directories with programs for the web server.
fn document_roots(text: &str) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let (mut roots, mut programs) = (Vec::new(), Vec::new());
    for l in text.lines() {
        let l = l.trim();
        if l.starts_with('#') {
            continue;
        }
        // (nginx takes a whole server in one line. A path with one of these
        // in it stands in quotes, and is too rare to matter.)
        for s in l.split([';', '{', '}']) {
            let words = words(s);
            let Some(key) = words.first() else {
                continue;
            };
            let key = key.to_ascii_lowercase();
            let path = match key.as_str() {
                "documentroot" | "root" => words.get(1),
                // Apache's has the address in front, nginx's stands inside
                // of a `location`.
                "alias" if words.len() == 2 => words.get(1),
                "alias" | "scriptalias" => words.get(2),
                _ => None,
            };
            // Not with variables in it.
            let Some(p) = path.filter(|p| !p.contains(['$', '%', '*'])) else {
                continue;
            };
            let p: PathBuf = Path::new(p).components().collect();
            // (Icons, manuals and the packages' own applications.)
            let system = key.ends_with("alias")
                && ["/usr", "/etc", "/lib", "/bin", "/sbin"]
                    .iter()
                    .any(|d| p.starts_with(d))
                && !p.starts_with("/usr/local");
            if !own_directory(&p) || system {
                continue;
            }
            if key == "scriptalias" {
                programs.push(p);
            } else {
                roots.push(p);
            }
        }
    }
    (roots, programs)
}

/// The words of a line, with quotes taken off.
fn words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s.trim_start();
    while let Some(c) = rest.chars().next() {
        let quoted = matches!(c, '"' | '\'');
        let body = if quoted { &rest[1..] } else { rest };
        let end = if quoted {
            body.find(c)
        } else {
            body.find(char::is_whitespace)
        };
        let end = end.unwrap_or(body.len());
        out.push(body[..end].to_string());
        rest = body[end..].trim_start_matches(c).trim_start();
        if !quoted {
            rest = body[end..].trim_start();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::extended::anything;

    const SHELL: &str = "<?php system($_GET['c']); ?>";

    fn judged_as(p: &str, h: &[u8]) -> Content {
        let name = Path::new(p).file_name().unwrap().to_string_lossy();
        let b = Bytes {
            head: h.to_vec(),
            tail: Vec::new(),
            whole: true,
        };
        orders::judge(&name, &b)
    }

    fn rated(p: &str, h: &str) -> Option<Severity> {
        rate(Path::new(p), &judged_as(p, h.as_bytes()), &|p| {
            p == Path::new("/var/www/html/cloud/data/.ocdata")
        })
        .map(|r| r.severity)
    }

    const HIGH: Option<Severity> = Some(Severity::High);
    const MEDIUM: Option<Severity> = Some(Severity::Medium);
    const LOW: Option<Severity> = Some(Severity::Low);

    #[test]
    fn what_a_script_says_by_where_it_lies() {
        let page = "<?php echo $title;";
        let site = |p: &str, h: &str| rated(&format!("/var/www/html/{}", p), h);
        for p in [
            "uploads/img.php",
            "wp-content/uploads/2026/12/x.phtml",
            "uploads/a.php.jpg",
            "uploads/cat.gif",
            "sites/default/files/x.php",
            "storage/uploads/x.pHp",
            "images/x.php7",
            "upload/x.php",
            "wp-content/plugins/form/uploads/x.php",
            "wp-content/uploads/cache/x.php",
            "Uploads/st.sh",
        ] {
            assert_eq!(site(p, page), HIGH, "{}", p);
        }
        // The application's own files, whatever they are called.
        for p in [
            "conf.php",
            "wp-admin/upload.php",
            "wp-admin/includes/class-file-upload-upgrader.php",
            "wp-includes/images/x.php",
            "apps/files/lib/Controller/C0.php",
            "lib/private/Files/View.php",
            "wp-content/plugins/gallery/images/view.php",
            "wp-content/plugins/gallery/upload.php",
            "wp-content/plugins/redux/sample/media-uploads/gallery.php",
            "wp-content/plugins/forms/includes/file-uploads/class-upload.php",
            "vendor/x/uploads/a.php",
            "core/modules/media/a.php",
            "includes/upload/UploadBase.php",
            "x.shtml.php",
            "run.py",
        ] {
            assert_eq!(site(p, page), MEDIUM, "{}", p);
        }
        for p in [
            "cache/a1.php",
            "sites/default/files/php/twig/a_b.php",
            "application/files/cache/x.php",
            "storage/framework/views/ab.php",
            "wp-content/uploads/cache/wpml/twig/ab/cd.php",
            "cloud/data/ann/files/homework.py",
            "cloud/data/ann/files/index.php",
        ] {
            assert_eq!(site(p, page), LOW, "{}", p);
        }
        // Whatever takes orders is a web shell, wherever it lies.
        for p in [
            "conf.php",
            "wp-admin/upload.php",
            "uploads/cat.gif",
            "uploads/st",
            "cloud/data/ann/files/index.php",
            "wp-content/upgrade/a/a.php",
        ] {
            assert_eq!(site(p, SHELL), HIGH, "{}", p);
        }
        // What a visitor sends also gets into logs and databases.
        for p in [
            "app/storage/logs/app-2026-12-30.log",
            "wp-content/debug.log",
            "wp-content/database/.ht.sqlite-wal",
            "sessions/sess_1a2b3c4d5e",
            "uploads/howto.txt",
            "logs/visits",
        ] {
            assert_eq!(site(p, SHELL), MEDIUM, "{}", p);
        }
        assert_eq!(site("logs/visits.php", SHELL), HIGH);
        assert_eq!(site("cache/a1.php", SHELL), MEDIUM);
        assert_eq!(rated("/srv/app/x.php", SHELL), HIGH);
        assert_eq!(rated("/srv/app/x.php", page), MEDIUM);
        assert_eq!(rated("/tmp/x.php", SHELL), MEDIUM);
        assert_eq!(rated("/tmp/x.php", page), LOW);
    }

    #[test]
    fn files_that_say_nothing() {
        // Files that keep others out of a folder, as many add-ons write them.
        for (p, h) in [
            ("uploads/gallery/index.php", "<?php // Silence is golden."),
            ("uploads/shop/.htaccess", "deny from all"),
            ("sites/default/files/.htaccess", "Require all denied"),
            ("cache/index.php", "<?php exit;"),
        ] {
            assert_eq!(rated(&format!("/var/www/html/{}", p), h), LOW, "{}", p);
        }
        let ht = "/var/www/html/uploads/.htaccess";
        assert_eq!(rated(ht, "AddType application/x-httpd-php .jpg"), HIGH);
        let ini = "/var/www/html/.user.ini";
        assert_eq!(rated(ini, "auto_prepend_file=uploads/a.jpg"), HIGH);
        assert_eq!(rated("/var/www/html/.htaccess", "Options -Indexes"), MEDIUM);
        for (p, h) in [
            // What people keep on a file share.
            ("/srv/cloud-data/ann/files/homework.py", "print('hello')"),
            ("/srv/cloud-data/ann/files/a.pl", "print 1;"),
            ("/srv/cloud-data/ann/files/build.sh", "#!/bin/sh\nmake"),
            (
                "/srv/cloud-data/ann/files/.htaccess",
                "AddType x-httpd-php .jpg",
            ),
            ("/srv/notes/howto.txt", "write <?php first"),
            ("/srv/notes/php", "about php"),
            ("/var/www/html/uploads/cat.gif", "GIF89a.."),
            ("/var/www/html/uploads/report.pdf", "%PDF-1.4"),
            ("/var/www/html/index.html", "<p>hello</p>"),
        ] {
            assert_eq!(rated(p, h), None, "{}", p);
        }
    }

    #[test]
    fn files_on_their_way() {
        let on = |p: &str| on_its_way(Path::new(p));
        assert!(on("/tmp/phpAbC123"));
        assert!(on("/srv/app/tmp/phpAbC123"), "PHP can be told where");
        assert!(on("/srv/app/tmp/php8t36e3k37kaf0TAtep3"), "since PHP 8.4");
        assert!(on("/tmp/data.txt"));
        assert!(on("/tmp/systemd-private-1-apache2.service-x/tmp/a"));
        assert!(!on("/tmp/sess_abcdef"));
        assert!(!on("/var/lib/php/sessions/sess_abcdef"));
        assert!(!on("/var/www/html/phpinfo.php"));
        assert!(!on("/var/www/html/uploads/new.jpg"));
        assert_eq!(concern(Path::new("/tmp/phpAbC123")), None);
        assert_eq!(concern(Path::new("/tmp/a.php")), Some(Concern::Named));
        assert_eq!(concern(Path::new("/var/www/html/a")), Some(Concern::Below));
        assert_eq!(concern(Path::new("/var/log/a")), None);
    }

    fn by() -> ProcInfo {
        ProcInfo {
            pid: 40,
            name: "php-fpm8.2".into(),
            user: "www-data".into(),
            start: 1,
            ..Default::default()
        }
    }

    fn written(p: &str, h: &str) -> Written {
        Written {
            path: p.into(),
            by: by(),
            content: judged_as(p, h.as_bytes()),
            ..Default::default()
        }
    }

    /// Write these, and wait until it is over.
    fn all(w: &mut Web, m: &mut Memory, files: &[(String, &str)]) -> Vec<Finding> {
        let t = Instant::now();
        for (p, h) in files {
            w.note(written(&format!("/var/www/html/{}", p), h), t);
        }
        w.judged(t + QUIET, m)
    }

    fn one(w: &mut Web, m: &mut Memory, p: &str, h: &str) -> Vec<Finding> {
        all(w, m, &[(p.into(), h)])
    }

    #[test]
    fn uploads_are_reported_at_once_and_the_rest_later() {
        let (mut w, mut m) = (Web::default(), Memory::default());
        let t = Instant::now();
        let later = t + Duration::from_secs(5);
        let page = "<?php echo $title;";
        w.note(written("/var/www/html/uploads/img.php", page), t);
        let f = w.judged(t, &mut m);
        assert_eq!((f.len(), f[0].severity), (1, Severity::High));
        assert!(
            !f[0].evidence.contains_key("pid"),
            "nobody is banned for it"
        );
        assert_eq!(f[0].evidence["service_pid"], "40");
        assert_eq!(f[0].changed_lines, "");
        w.note(written("/var/www/html/conf.php", page), t);
        assert!(w.judged(t, &mut m).is_empty(), "there may be more to come");
        let f = w.judged(later, &mut m);
        assert_eq!((f.len(), f[0].severity), (1, Severity::Medium));
        // The application writes it again and again.
        assert!(one(&mut w, &mut m, "conf.php", "<?php echo $other;").is_empty());
        let f = one(&mut w, &mut m, "cache/a1.php", page);
        assert_eq!(f[0].severity, Severity::Low);
        assert!(one(&mut w, &mut m, "cache/a2.php", page).is_empty());
        // Nothing of what is in them goes out.
        let secret = "<?php $CONFIG = array('dbpassword' => 'made-up-password');";
        let f = one(&mut w, &mut m, "config.php", secret);
        assert!(!format!("{:?}", f).contains("dbpassword"), "{:?}", f);
    }

    #[test]
    fn an_update_is_one_finding() {
        let (mut w, mut m) = (Web::default(), Memory::default());
        let page = "<?php echo $title;";
        let name = |i: usize| "a".repeat(i + 1);
        let core: Vec<(String, &str)> = (0..300)
            .map(|i| (format!("wp-admin/{}.php", name(i)), page))
            .chain((0..30).map(|i| (format!("wp-content/upgrade/x/{}.php", name(i)), page)))
            .chain([("wp-admin/Cache/base.php".into(), page)])
            .collect();
        let f = all(&mut w, &mut m, &core);
        assert_eq!((f.len(), f[0].severity), (1, Severity::Medium), "{:?}", f);
        assert!(f[0].title.contains("wrote 300 scripts below"), "{:?}", f);
        assert_eq!(f[0].evidence["path"], "/var/www/html/wp-admin");
        assert!(m.scripts.seen.len() < 5, "one by one there are too many");
        // The rest of it, on a slow host.
        assert!(one(&mut w, &mut m, "wp-admin/zz.php", page).is_empty());
        w.more = 100;
        assert!(one(&mut w, &mut m, "wp-admin/zzz.php", page).is_empty());
        assert_eq!(w.more, 0);
        // Next month.
        w.update = None;
        let f = all(&mut w, &mut m, &core);
        assert_eq!((f.len(), f[0].severity), (1, Severity::Low), "{:?}", f);
        w.update = None;
        // One file is no update, wherever there was one.
        let f = one(&mut w, &mut m, "wp-admin/new.php", page);
        assert_eq!((f.len(), f[0].severity), (1, Severity::Medium), "{:?}", f);
        // Compiled templates.
        let twig: Vec<(String, &str)> = (0..30)
            .map(|i| (format!("var/cache/{}.php", name(i)), page))
            .collect();
        let f = all(&mut w, &mut m, &twig);
        assert_eq!((f.len(), f[0].severity), (1, Severity::Low), "{:?}", f);
        assert!(all(&mut w, &mut m, &twig).is_empty());
    }

    #[test]
    fn read_while_it_was_written() {
        let p = Path::new("/var/www/html/slow.php");
        let id = |changed| FileId {
            dev: u64::MAX,
            ino: 1,
            changed,
        };
        assert_eq!(known(id(10), p), Known::No);
        heard(id(20), p, Writer::Web);
        assert_eq!(known(id(20), p), Known::Here(Writer::Web));
        let early = known(id(10), p);
        assert_eq!(early, Known::Here(Writer::Web), "the rest came later");
        assert_eq!(known(id(30), p), Known::No, "changed since");
        let moved = known(id(20), Path::new("/var/www/html/other.php"));
        assert_eq!(moved, Known::Elsewhere(Writer::Web));
    }

    #[test]
    fn known_when_the_report_arrives() {
        // Not before: a report can be lost on the way.
        let p = PathBuf::from("/var/www/html/arrives.php");
        let id = FileId {
            dev: u64::MAX,
            ino: 2,
            changed: 5,
        };
        let w = Written {
            path: p.clone(),
            id,
            ..Default::default()
        };
        let mut web = Web::default();
        let unsure = Written {
            unsure: true,
            ..w.clone()
        };
        web.note(unsure, Instant::now());
        assert_eq!(known(id, &p), Known::No);
        web.note(w, Instant::now());
        assert_eq!(known(id, &p), Known::Here(Writer::Web));
    }

    #[test]
    fn what_was_only_found() {
        let (mut w, mut m) = (Web::default(), Memory::default());
        let page = "<?php echo $title;";
        let t = Instant::now();
        let found = |i: usize| Written {
            found: true,
            ..written(&format!("/srv/www/s/{}.php", "a".repeat(i + 1)), page)
        };
        w.note(found(0), t);
        w.note(written("/srv/www/s/b.php", page), t);
        assert!(w.waits());
        let f = w.judged(t + QUIET, &mut m);
        assert!(!w.waits());
        assert_eq!(
            f[0].title, "php-fpm8.2 wrote a script: /srv/www/s/b.php (+1 more)",
            "who wrote it is worth more"
        );
        w.roots.found.push((found(1), t));
        assert!(w.waits());
        w.roots.found.clear();
        w.note(found(1), t);
        let f = w.judged(t + QUIET, &mut m);
        let title = "New among the web server's files is a script: /srv/www/s/aa.php";
        assert_eq!(f[0].title, title);
        assert!(f[0].detail.contains("does not prove who"), "{:?}", f);
        (2..30).for_each(|i| w.note(found(i), t));
        let f = w.judged(t + QUIET, &mut m);
        let title = "New among the web server's files are 28 scripts below /srv/www/s";
        assert_eq!(f[0].title, title);
    }

    #[test]
    fn a_web_shell_among_other_files() {
        let (mut w, mut m) = (Web::default(), Memory::default());
        let page = "<?php echo $title;";
        assert_eq!(one(&mut w, &mut m, "part0.php", page).len(), 1);
        let mut files: Vec<(String, &str)> =
            (1..25).map(|i| (format!("part{}.php", i), page)).collect();
        files.push(("part25.php".into(), SHELL));
        let f = all(&mut w, &mut m, &files);
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].title.ends_with("/part25.php"), "{}", f[0].title);
        assert_eq!(f[0].changed_lines, "+ system($_GET['c']); ?>");
        // Behind others that lie where uploads go.
        let f = all(
            &mut w,
            &mut m,
            &[
                ("uploads/a.php".into(), page),
                ("uploads/z.php".into(), SHELL),
            ],
        );
        assert_eq!(f.len(), 1);
        assert!(f[0].title.contains("/z.php (+1 more)"), "{}", f[0].title);
        assert!(f[0].evidence["files"].starts_with("/var/www/html/uploads/z.php, "));
        // In a cache: medium, and another one is another one.
        for p in ["cache/s1.php", "cache/s2.php"] {
            let f = one(&mut w, &mut m, p, SHELL);
            assert_eq!((f.len(), f[0].severity), (1, Severity::Medium), "{}", p);
        }
    }

    #[test]
    fn a_file_that_changes() {
        let (mut w, mut m) = (Web::default(), Memory::default());
        let t = Instant::now();
        // Written in two parts.
        let p = "/var/www/html/date.php";
        w.note(written(p, "<?php // date helper"), t);
        assert!(w.judged(t, &mut m).is_empty());
        w.note(written(p, SHELL), t);
        let f = w.judged(t, &mut m);
        assert_eq!((f.len(), f[0].severity), (1, Severity::High));
        assert!(w.judged(t + QUIET, &mut m).is_empty());
        // The same again says nothing new, another line does.
        assert!(one(&mut w, &mut m, "date.php", SHELL).is_empty());
        let more = "<?php system($_GET['c']); ?>\n<?php eval($_POST['x']);";
        let f = one(&mut w, &mut m, "date.php", more);
        assert_eq!(f[0].changed_lines, "+ eval($_POST['x']);");
        // Settings that were harmless.
        assert_eq!(
            one(&mut w, &mut m, ".htaccess", "Options -Indexes").len(),
            1
        );
        let f = one(
            &mut w,
            &mut m,
            ".htaccess",
            "Options -Indexes\nAddType application/x-httpd-php .jpg",
        );
        assert_eq!((f.len(), f[0].severity), (1, Severity::High));
        assert!(f[0].title.contains("settings"), "{}", f[0].title);
        // One that did nothing.
        let page = "<?php echo $title;";
        let f = one(&mut w, &mut m, "a/index.php", "<?php // nothing");
        assert_eq!(f[0].severity, Severity::Low);
        let f = one(&mut w, &mut m, "a/index.php", page);
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(one(&mut w, &mut m, "a/index.php", "<?php // nothing").is_empty());
    }

    #[test]
    fn programs_that_a_web_service_starts() {
        let cfg = Config::default();
        let (mut w, mut m) = (Web::default(), Memory::default());
        let p = |pid: u32, name: &str| ProcInfo {
            pid,
            name: name.into(),
            exe: format!("/usr/bin/{}", name),
            start: 1,
            ..Default::default()
        };
        let captured = |pid, name: &str, above: &[&str]| Captured {
            started_by: Vec::new(),
            opened: false,
            p: p(pid, name),
            ancestors: above.iter().map(|n| p(7, n)).collect(),
            program: None,
            socket: None,
            pipe: None,
            memory: Default::default(),
        };
        let gone = |pid| Written {
            by: ProcInfo {
                pid,
                ..Default::default()
            },
            unsure: true,
            ..written("/var/www/html/uploads/i.php", "<?php echo 1;")
        };
        let t = Instant::now();
        w.note(gone(50), t);
        assert!(w.judged(t, &mut m).is_empty(), "nobody knows who that was");
        w.started(
            &cfg,
            &[
                captured(50, "cp", &["sh", "apache2", "systemd"]),
                captured(51, "cp", &["bash", "sshd", "systemd"]),
                captured(52, "cp", &["a", "b", "apache2"]),
            ],
        );
        let f = w.judged(t, &mut m);
        assert!(
            f[0].title.starts_with("cp (started by apache2) wrote a"),
            "{:?}",
            f
        );
        assert_eq!(f[0].evidence["service_pid"], "7");
        for pid in [51, 52] {
            w.note(gone(pid), t);
            w.started(&cfg, &[]);
            assert!(w.judged(t, &mut Memory::default()).is_empty());
            assert!(w.unsure.is_empty());
        }
    }

    #[cfg(unix)] // ("/srv" is not an absolute path on Windows.)
    #[test]
    fn document_roots_from_the_configuration() {
        let read = |s: &str| {
            let (roots, programs) = document_roots(s);
            let text = |v: Vec<PathBuf>| -> Vec<String> {
                v.iter().map(|p| p.display().to_string()).collect()
            };
            (text(roots), text(programs))
        };
        let apache = "<VirtualHost *:80>\n  DocumentRoot \"/data/site one/public\"\n  #DocumentRoot /old\n Alias /shop /data/shop2/\n alias \"/x y\" '/data/x y'\n Alias /icons/ \"/usr/share/apache2/icons/\"\n ScriptAlias /cgi/ /data/cgi/\n ScriptAlias /cgi-bin/ /usr/lib/cgi-bin/\n</VirtualHost>";
        let (roots, programs) = read(apache);
        assert_eq!(roots, ["/data/site one/public", "/data/shop2", "/data/x y"]);
        assert_eq!(programs, ["/data/cgi"]);
        let nginx = "server {\n  root /srv/app/web;\n  root $home/x;\n  root /;\n root /var;\n}\nserver { listen 80; root /data/one/htm; location /i/ { alias /data/i/; } }\nroot /site;";
        let (roots, _) = read(nginx);
        assert_eq!(roots, ["/srv/app/web", "/data/one/htm", "/data/i", "/site"]);
        assert!(served(Path::new("/var/www/html/x")));
        assert!(served(Path::new("/var/lib/tomcat9/webapps/x.jsp")));
        assert!(served(Path::new("/home/ann/public_html/x.php")));
        assert!(!served(Path::new("/var/wwwx/x")));
        assert!(!served(Path::new("/etc/passwd")));
    }

    #[cfg(unix)]
    mod roots {
        use super::*;
        use std::os::unix::fs::MetadataExt;

        struct Site {
            dir: PathBuf,
            roots: Roots,
            services: HashMap<u32, ProcInfo>,
            uid: u32,
        }

        const LONG: Duration = Duration::from_secs(20);

        impl Site {
            fn new(name: &str) -> Site {
                let dir = std::env::temp_dir().join(format!(
                    "tripvex-web-{}-{}",
                    name,
                    std::process::id()
                ));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(dir.join("htdocs/uploads")).unwrap();
                let dir = std::fs::canonicalize(dir).unwrap();
                // (Files of root's are not a web server's.)
                let uid = match std::fs::metadata(&dir).unwrap().uid() {
                    0 => 33,
                    uid => uid,
                };
                let mut s = Site {
                    dir,
                    roots: Roots::default(),
                    services: HashMap::from([(uid, by())]),
                    uid,
                };
                s.write("htdocs/old.php", SHELL);
                assert!(s.look(false).is_empty(), "what was there is not new");
                s
            }

            fn give(&self, p: &str) {
                use std::os::unix::ffi::OsStrExt;
                let c = self.dir.join(p);
                let c = std::ffi::CString::new(c.as_os_str().as_bytes()).unwrap();
                // SAFETY: a NUL-terminated path. (Only root can, and only
                // root has to.)
                unsafe { libc::lchown(c.as_ptr(), self.uid, u32::MAX) };
            }

            fn write(&self, p: &str, h: &str) {
                std::fs::write(self.dir.join(p), h).unwrap();
                self.give(p);
            }

            fn rename(&self, a: &str, b: &str) {
                std::fs::rename(self.dir.join(a), self.dir.join(b)).unwrap();
            }

            fn heard(&self, p: &str, by: Writer) {
                let p = self.dir.join(p);
                heard(file_id(&std::fs::metadata(&p).unwrap()), &p, by);
            }

            fn look(&mut self, covered: bool) -> Vec<String> {
                // (The clock for files is coarse.)
                std::thread::sleep(Duration::from_millis(100));
                let top = vec![self.dir.join("htdocs")];
                self.roots
                    .walk(top, &Places::default(), &|_| covered, &self.services, LONG);
                let mut out: Vec<String> = self
                    .roots
                    .settled(Instant::now() + LONG)
                    .iter()
                    .map(|w| {
                        let p = w.path.strip_prefix(&self.dir).unwrap();
                        p.strip_prefix("htdocs").unwrap().display().to_string()
                    })
                    .collect();
                out.sort();
                out
            }
        }

        impl Drop for Site {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        /// Its owner puts the time of a directory back.
        fn put_back(p: &Path, m: &Metadata) {
            use std::os::unix::ffi::OsStrExt;
            let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
            let t = libc::timespec {
                tv_sec: m.mtime(),
                tv_nsec: m.mtime_nsec(),
            };
            // SAFETY: a NUL-terminated path and two times.
            let r = unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), [t, t].as_ptr(), 0) };
            assert_eq!(r, 0);
        }

        #[test]
        fn found_without_the_kernel() {
            let mut s = Site::new("poll");
            s.write("htdocs/a.php", SHELL);
            s.write("htdocs/uploads/b.jpg", SHELL);
            s.write("htdocs/uploads/c.jpg", "\u{ff}\u{d8}");
            std::fs::create_dir(s.dir.join("htdocs/new")).unwrap();
            s.write("htdocs/new/d.php", "<?php echo 1;");
            assert_eq!(s.look(false), ["a.php", "new/d.php", "uploads/b.jpg"]);
            assert!(s.look(false).is_empty());
            // The time of the directory is put back.
            let m = std::fs::metadata(s.dir.join("htdocs/uploads")).unwrap();
            s.write("htdocs/uploads/e.php", SHELL);
            put_back(&s.dir.join("htdocs/uploads"), &m);
            let now = std::fs::metadata(s.dir.join("htdocs/uploads")).unwrap();
            assert_eq!(now.mtime_nsec(), m.mtime_nsec());
            assert_eq!(s.look(false), ["uploads/e.php"]);
            // Somebody else's.
            s.services.clear();
            s.write("htdocs/f.php", SHELL);
            assert!(s.look(false).is_empty());
        }

        #[test]
        fn renamed_and_linked_into_the_site() {
            let mut s = Site::new("moved");
            s.write("data.txt", SHELL);
            s.rename("data.txt", "htdocs/a.php");
            s.write("y.php", SHELL);
            std::fs::hard_link(s.dir.join("y.php"), s.dir.join("htdocs/b.php")).unwrap();
            s.heard("y.php", Writer::Web);
            s.write("z.php", SHELL);
            std::os::unix::fs::symlink(s.dir.join("z.php"), s.dir.join("htdocs/c.php")).unwrap();
            s.give("htdocs/c.php");
            s.write("htdocs/uploads/new.jpg", "<?php echo $x;");
            s.rename("htdocs/uploads/new.jpg", "htdocs/uploads/new.php");
            // This one the kernel reported.
            s.write("htdocs/told.php", SHELL);
            s.heard("htdocs/told.php", Writer::Web);
            // These an administrator installed.
            s.write("htdocs/.app.php.Xy12", SHELL);
            s.heard("htdocs/.app.php.Xy12", Writer::Other);
            s.rename("htdocs/.app.php.Xy12", "htdocs/app.php");
            assert_eq!(s.look(true), ["a.php", "b.php", "c.php", "uploads/new.php"]);
            assert!(s.look(true).is_empty());
            // What a link in the site leads to is found where it lies.
            std::os::unix::fs::symlink("a.php", s.dir.join("htdocs/d.php")).unwrap();
            s.give("htdocs/d.php");
            assert!(s.look(true).is_empty());
        }

        #[test]
        fn a_folder_that_is_moved_into_the_site() {
            let mut s = Site::new("folder");
            std::fs::create_dir(s.dir.join("unpacked")).unwrap();
            s.write("unpacked/a.php", "<?php echo $x;");
            s.heard("unpacked/a.php", Writer::Web);
            s.look(true);
            s.rename("unpacked", "htdocs/plugin");
            assert_eq!(s.look(true), ["plugin/a.php"]);
        }

        #[test]
        fn given_to_the_web_server() {
            // An administrator unpacks an application and gives it to the web
            // server's user: its files keep the time they had.
            let mut s = Site::new("chown");
            std::fs::create_dir(s.dir.join("htdocs/app")).unwrap();
            s.write("htdocs/app/a.php", "<?php echo $x;");
            // (That is known in seconds.)
            std::thread::sleep(Duration::from_millis(1100));
            let old = std::fs::metadata("/").unwrap();
            put_back(&s.dir.join("htdocs/app/a.php"), &old);
            s.services.clear();
            s.look(true);
            s.services.insert(s.uid, by());
            let app = s.dir.join("htdocs/app");
            let mode = std::fs::metadata(&app).unwrap().permissions();
            std::fs::set_permissions(&app, mode).unwrap();
            s.give("htdocs/app/a.php");
            assert!(s.look(true).is_empty());
            // The same with a new file next to them, where the file system
            // knows how old they are.
            std::fs::write(app.join("notes.txt"), "x").unwrap();
            let a = app.join("a.php");
            let mode = std::fs::metadata(&a).unwrap().permissions();
            std::fs::set_permissions(&a, mode).unwrap();
            let found = s.look(true);
            if super::super::super::places::at_once(&a)
                .unwrap()
                .born
                .is_some()
            {
                assert!(found.is_empty(), "{:?}", found);
            }
        }

        #[test]
        fn nothing_holds_it_up() {
            use std::os::unix::ffi::OsStrExt;
            let mut s = Site::new("held");
            // A pipe that nobody writes to.
            let p = s.dir.join("htdocs/x.php");
            let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
            // SAFETY: a NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
            s.give("htdocs/x.php");
            std::os::unix::fs::symlink(&p, s.dir.join("htdocs/y.php")).unwrap();
            s.give("htdocs/y.php");
            // Directories far down, and many.
            let mut d = s.dir.join("htdocs/uploads");
            for _ in 0..60 {
                d.push("d");
            }
            std::fs::create_dir_all(&d).unwrap();
            for i in 0..300 {
                std::fs::create_dir(s.dir.join(format!("htdocs/{}", i))).unwrap();
            }
            s.write("htdocs/299/a.php", SHELL);
            assert_eq!(s.look(true), ["299/a.php"]);
            assert!(s.roots.dirs.values().all(|d| d.depth <= MAX_DEPTH));
            assert_eq!(s.roots.dirs.len(), 302 + MAX_DEPTH as usize - 1);
            // With hardly any time it takes many looks, and gets there.
            s.write("htdocs/298/b.php", SHELL);
            let top = vec![s.dir.join("htdocs")];
            let mut looks = 0;
            let mut found = 0;
            while found == 0 && looks < 10_000 {
                let most = Duration::from_micros(20);
                s.roots.walk(
                    top.clone(),
                    &Places::default(),
                    &|_| true,
                    &s.services,
                    most,
                );
                found = s.roots.settled(Instant::now() + LONG).len();
                looks += 1;
            }
            assert_eq!(found, 1);
            assert!(looks > 2, "{}", looks);
        }

        #[test]
        fn a_web_shell_that_comes_back() {
            let s = Site::new("again");
            let p = "htdocs/uploads/s.php";
            let path = s.dir.join(p).display().to_string();
            let (mut w, mut m) = (Web::default(), Memory::default());
            let t = Instant::now();
            s.write(p, SHELL);
            w.note(written(&path, SHELL), t);
            assert_eq!(w.judged(t, &mut m).len(), 1);
            let look =
                |w: &mut Web, m: &mut Memory| w.look(&Places::default(), |_| true, &s.services, m);
            look(&mut w, &mut m);
            w.note(written(&path, SHELL), t);
            assert!(w.judged(t, &mut m).is_empty(), "it is still there");
            std::fs::remove_file(s.dir.join(p)).unwrap();
            look(&mut w, &mut m);
            w.note(written(&path, SHELL), t);
            assert_eq!(w.judged(t, &mut m).len(), 1);
        }
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("web.rs"), |_, t| {
            document_roots(t);
            words(t);
            let p = Path::new(t);
            served(p);
            script_name(p);
            uploads(p);
            on_its_way(p);
            concern(p);
        });
    }
}
