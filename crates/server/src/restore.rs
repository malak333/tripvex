//! Copies of a SQLite database, and putting one back.
//!
//! In WAL mode the newest transactions are in `<db>-wal`, and they are applied
//! to whatever `<db>` is when it is opened next. Copying a backup over `<db>`
//! after a crash therefore brings back the old state, or mixes the two into a
//! corrupt file. `tripvex-server restore` does it properly: nobody has the
//! database open, the backup is checked first, everything that belonged to
//! the old database is set aside under another name (never deleted), and the
//! backup takes its place in one step.

use crate::p;
use crate::store::{self, Location, Store};
use crate::{audit, commands, migrations, util};
use rusqlite::Connection;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// What SQLite may keep next to a database, named after it.
const COMPANIONS: [&str; 3] = ["-wal", "-shm", "-journal"];

/// What must still fit on the disk next to a copy from before a schema
/// change: a server whose disk is full after its upgrade stores no incident.
const SPARE: usize = 16 << 20;

/// Copies from before a schema change that are kept.
const KEEP_COPIES: usize = 3;

fn with(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    s.into()
}

/// Where the database really is: SQLite follows symbolic links, and names its
/// companion files after what they lead to.
fn real(path: &Path) -> PathBuf {
    if let Ok(p) = fs::canonicalize(path) {
        return p;
    }
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    match (
        fs::canonicalize(dir.unwrap_or(Path::new("."))),
        path.file_name(),
    ) {
        (Ok(d), Some(name)) => d.join(name),
        _ => path.to_path_buf(),
    }
}

fn at(path: &Path, what: &str) -> impl Fn(io::Error) -> String {
    let head = format!("{} {}", what, path.display());
    move |e| format!("{}: {}", head, e)
}

fn sql(e: rusqlite::Error) -> String {
    format!("database: {}", e)
}

/// "20261227T101500Z"
fn stamp() -> String {
    util::rfc3339(crate::clock::now()).replace(['-', ':'], "")
}

/// A new file only its owner can read.
fn create_private(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true).write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

/// Make renames in `path`'s directory survive a power cut.
fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        // ("name.db" is in the directory "".)
        let here = dir.as_os_str().is_empty().then(|| Path::new("."));
        match File::open(here.unwrap_or(dir))?.sync_all() {
            // Some network file systems cannot do this for a directory.
            Err(e)
                if !matches!(
                    e.kind(),
                    io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                ) =>
            {
                return Err(e)
            }
            _ => {}
        }
    }
    let _ = path;
    Ok(())
}

/// Give a file this process has just created to `owner`, best effort. Always
/// by its descriptor: the directory belongs to the server's account, which
/// must not be able to point a command run as root at some other file.
fn give(file: &File, owner: Option<(u32, u32)>) {
    #[cfg(unix)]
    if let Some((uid, gid)) = owner {
        let _ = std::os::unix::fs::fchown(file, Some(uid), Some(gid));
    }
    let _ = (file, owner);
}

/// A lock file that is locked. Unlocked explicitly in the end: closing it is
/// not enough while a child process that is just being started shares it.
pub struct Held(pub File);

impl Drop for Held {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// The file that is locked while the database is in use: shared by everything
/// that opens it, exclusive during a restore. It stays when they are done.
pub fn lock_file(db: &Path) -> io::Result<File> {
    let db = real(db);
    let path = with(&db, ".lock");
    match create_private(&path) {
        Ok(f) => {
            // Made by a command run as root: the server needs it too.
            give(&f, owner_for(&db));
            Ok(f)
        }
        // Reading is enough to lock it. (Opening a pipe would wait for ever,
        // and a link would lock some other program's file.)
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            if !fs::symlink_metadata(&path)?.is_file() {
                return Err(io::Error::other("something else has this name: remove it"));
            }
            File::open(&path)
        }
        Err(e) => Err(e),
    }
}

/// Whose the database should be: its present owner's, or else its
/// directory's. Root owning them is more likely a slip (a file put there with
/// `sudo cp`) than meant when the package's account exists.
#[cfg(unix)]
fn owner_for(db: &Path) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let owner = |p: &Path| fs::metadata(p).ok().map(|m| (m.uid(), m.gid()));
    let (file, dir) = (owner(db), db.parent().and_then(owner));
    let account = || {
        let text = fs::read_to_string("/etc/passwd").ok()?;
        let line = text.lines().find(|l| l.starts_with("tripvex:"))?;
        let mut f = line.split(':').skip(2);
        Some((f.next()?.parse().ok()?, f.next()?.parse().ok()?))
    };
    [file, dir]
        .into_iter()
        .flatten()
        .find(|(uid, _)| *uid != 0)
        .or_else(account)
        .or(file)
        .or(dir)
}

#[cfg(not(unix))]
fn owner_for(_: &Path) -> Option<(u32, u32)> {
    None
}

/// Copy an open database into a new file, readable by its owner only.
pub fn copy_database(conn: &Connection, dest: &Path) -> Result<(), String> {
    copy_for(conn, dest, None)
}

fn copy_for(conn: &Connection, dest: &Path, owner: Option<(u32, u32)>) -> Result<(), String> {
    if dest.exists() {
        return Err(format!("{} already exists", dest.display()));
    }
    // Under another name until it is complete: half a copy must not pass for
    // a backup.
    let part = with(dest, ".partial");
    let _ = fs::remove_file(&part);
    let file = create_private(&part).map_err(at(&part, "create"))?;
    give(&file, owner);
    let done = conn
        // (Into an empty file that exists, so its mode is kept.)
        .execute("VACUUM INTO ?1", [part.to_string_lossy()])
        .map_err(sql)
        .and_then(|_| file.sync_all().map_err(at(&part, "write")))
        .and_then(|_| fs::rename(&part, dest).map_err(at(dest, "create")));
    if done.is_err() {
        let _ = fs::remove_file(&part);
    }
    done?;
    sync_dir(dest).map_err(at(dest, "write"))
}

/// The copy to go back to when an upgrade turns out badly.
pub fn copy_before_migration(conn: &Connection, db: &Path, old: i64) -> Result<PathBuf, String> {
    let db = real(db);
    // What a start-up that was killed left half-written.
    for p in copies(&db, true) {
        drop(Scratch(p));
    }
    let to = with(&db, &format!(".before-v{}-{}", old, stamp()));
    // (One that has its final name is complete: from a start-up that was
    // killed within this second.)
    if !to.exists() {
        copy_for(conn, &to, owner_for(&db))?;
        if let Err(e) = room_left(&with(&db, ".spare")) {
            let _ = fs::remove_file(&to);
            return Err(format!("it would fill the disk ({})", e));
        }
    }
    // Now, not when the upgrade is done: one that is killed and started again
    // and again must not fill the disk.
    prune_copies(&db);
    Ok(to)
}

/// Is there room for `SPARE` more bytes?
fn room_left(probe: &Path) -> io::Result<()> {
    // (One is left if an earlier start was killed right here.)
    drop(Scratch(probe.to_path_buf()));
    let mut f = create_private(probe)?;
    let _probe = Scratch(probe.to_path_buf());
    let block = vec![1u8; 1 << 20];
    for _ in 0..SPARE / block.len() {
        io::Write::write_all(&mut f, &block)?;
    }
    f.sync_all()
}

/// `<db>.before-v<n>-<time>`, oldest first (or only the unfinished ones).
fn copies(db: &Path, partial: bool) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (db.parent(), db.file_name()) else {
        return Vec::new();
    };
    let prefix = format!("{}.before-v", name.to_string_lossy());
    let mut found: Vec<(String, PathBuf)> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let rest = name.strip_prefix(&prefix)?;
            // (SQLite may have left a journal of the unfinished one.)
            let rest = rest.strip_suffix("-journal").unwrap_or(rest);
            let (rest, part) = match rest.strip_suffix(".partial") {
                Some(r) => (r, true),
                None => (rest, false),
            };
            let (version, time) = rest.split_once('-')?;
            let ours = version.parse::<u32>().is_ok()
                && time.len() == 16
                && time.ends_with('Z')
                && time
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'T' | b'Z'));
            (ours && part == partial).then(|| (time.to_string(), e.path()))
        })
        .collect();
    found.sort();
    found.into_iter().map(|(_, p)| p).collect()
}

fn prune_copies(db: &Path) {
    let all = copies(&real(db), false);
    for p in all.iter().take(all.len().saturating_sub(KEEP_COPIES)) {
        match fs::remove_file(p) {
            Ok(()) => crate::info!("removed the old copy {}", p.display()),
            Err(e) => crate::warn!("cannot remove the old copy {}: {}", p.display(), e),
        }
    }
}

/// Files that are removed again unless they were put to use.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        for c in COMPANIONS {
            let _ = fs::remove_file(with(&self.0, c));
        }
    }
}

fn running(db: &Path) -> String {
    format!(
        "{} is in use, by a running server or another tripvex-server command: stop it first (systemctl stop tripvex-server), then restore",
        db.display()
    )
}

/// Does any process have the database open? Notices servers from before the
/// lock file too. Leaves the database and its WAL as they are.
fn refuse_if_open(db: &Path) -> Result<(), String> {
    use rusqlite::{config::DbConfig, ErrorCode};
    if !db.exists() {
        return Ok(());
    }
    let ask = || -> rusqlite::Result<()> {
        let flags = rusqlite::OpenFlags::default() - rusqlite::OpenFlags::SQLITE_OPEN_CREATE;
        let c = Connection::open_with_flags(db, flags)?;
        c.busy_timeout(std::time::Duration::from_secs(1))?;
        c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        // Set before the first access, this needs the file for itself: every
        // other connection holds a shared lock on it, idle or not.
        c.query_row("PRAGMA locking_mode=EXCLUSIVE", [], |_| Ok(()))?;
        c.execute_batch("BEGIN EXCLUSIVE; ROLLBACK;")
    };
    match ask().map_err(|e| e.sqlite_error_code()) {
        Err(Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)) => Err(running(db)),
        // Damaged, perhaps: that is what restoring is for.
        _ => Ok(()),
    }
}

/// Copy the backup (with its own WAL, if it has one) next to the database.
/// Returns the copy.
fn fetch(from: &Path, to: &Path) -> Result<File, String> {
    let mut src = File::open(from).map_err(at(from, "read"))?;
    let mut head = Vec::new();
    src.by_ref()
        .take(16)
        .read_to_end(&mut head)
        .map_err(at(from, "read"))?;
    if head.starts_with(&[0x1f, 0x8b]) {
        return Err(format!(
            "{} is compressed: unpack it first (gunzip -k {}), then restore the unpacked file",
            from.display(),
            util::shell_word(&from.to_string_lossy())
        ));
    }
    if head != b"SQLite format 3\0" {
        return Err(format!("{} is not a SQLite database", from.display()));
    }
    let mut dst = create_private(to).map_err(at(to, "create"))?;
    io::copy(&mut head.as_slice().chain(src), &mut dst).map_err(at(to, "write"))?;
    let wal = with(from, "-wal");
    if wal.exists() {
        let mut src = File::open(&wal).map_err(at(&wal, "read"))?;
        let to = with(to, "-wal");
        let mut dst = create_private(&to).map_err(at(&to, "create"))?;
        io::copy(&mut src, &mut dst).map_err(at(&to, "write"))?;
    }
    Ok(dst)
}

/// Is this a sound Tripvex database this binary can use? Returns its schema
/// version. Afterwards it is one file, without a WAL.
fn check(db: &Path, called: &Path) -> Result<i64, String> {
    let bad = |e: String| format!("{} cannot be restored: {}", called.display(), e);
    let conn = store::connect_as_is(db).map_err(bad)?;
    let found: Vec<String> = conn
        .prepare("PRAGMA integrity_check(3)")
        .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
        .map_err(|e| bad(format!("it is damaged ({})", e)))?;
    if found != ["ok"] {
        return Err(bad(format!("it is damaged ({})", found.join("; "))));
    }
    let mode: String = conn
        .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))
        .map_err(|e| bad(e.to_string()))?;
    if mode != "delete" {
        return Err(bad("its write-ahead log cannot be folded in".into()));
    }
    let version = Store::from_sqlite(conn)
        .tx(store::schema_version)
        .map_err(bad)?
        .ok_or_else(|| bad("it is not a Tripvex server database".into()))?;
    if version > migrations::LATEST {
        return Err(bad(format!(
            "it comes from a newer tripvex-server (schema version {}, this one knows up to {}). Install that version first",
            version,
            migrations::LATEST
        )));
    }
    Ok(version)
}

/// See `commands::give_up_releases`. Before the backup is put in place: no
/// server may start with one that still has them.
fn give_up_releases(db: &Path) -> Result<u64, String> {
    Store::from_sqlite(store::connect_as_is(db)?).tx(|tx| {
        // (A database from an old version may not have this table yet.)
        let table = "SELECT 1 FROM sqlite_master WHERE name = 'agent_commands'";
        match tx.one(table, p![])? {
            Some(_) => commands::give_up_releases(tx, crate::clock::now()),
            None => Ok(0),
        }
    })
}

/// Give the new file the old one's owner and mode (0600 or 0640).
fn like_old(file: &File, path: &Path, db: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = fs::metadata(db).map_or(0, |m| m.mode() & 0o040) | 0o600;
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(at(path, "set the mode of"))?;
        if let Some((uid, gid)) = owner_for(db) {
            let mine = file.metadata().map_err(at(path, "read"))?;
            if (mine.uid(), mine.gid()) != (uid, gid) {
                let done = std::os::unix::fs::fchown(file, Some(uid), Some(gid));
                // (Another group of the same account is no reason to stop.)
                if mine.uid() != uid {
                    done.map_err(|e| {
                        format!(
                            "the database belongs to user {}, and this command may not give files to them ({}): run it as root",
                            uid, e
                        )
                    })?;
                }
            }
        }
    }
    let _ = (path, db);
    file.sync_all().map_err(at(path, "write"))
}

/// Move the database and its companions to `<db>.replaced-<time>...`. The
/// database file itself stays in place too (a second name for the same file)
/// until the backup replaces it: were it missing, a server started then would
/// quietly begin with an empty one. None if there was nothing.
fn set_aside(db: &Path) -> Result<Option<PathBuf>, String> {
    let there: Vec<&str> = COMPANIONS
        .into_iter()
        .filter(|c| with(db, c).exists())
        .collect();
    if !db.exists() && there.is_empty() {
        return Ok(None);
    }
    let mut aside = with(db, &format!(".replaced-{}", stamp()));
    let mut n = 1;
    while aside.exists() {
        n += 1;
        aside = with(db, &format!(".replaced-{}-{}", stamp(), n));
    }
    if db.exists() && fs::hard_link(db, &aside).is_err() {
        fs::rename(db, &aside).map_err(at(db, "set aside"))?;
    }
    for (i, c) in there.iter().enumerate() {
        if let Err(e) = fs::rename(with(db, c), with(&aside, c)) {
            put_back(db, &aside, &there[..i]);
            return Err(at(&with(db, c), "set aside")(e));
        }
    }
    Ok(Some(aside))
}

/// Clean up after a restore that was killed. Call it with the lock held, so
/// that none is running. If the old database was being set aside, its log is
/// put back: without it the newest transactions would be missing. A server
/// that is starting may do this at the same time as another command.
pub fn undo_interrupted(db: &Path) -> Result<(), String> {
    let db = real(db);
    let new = with(&db, ".restoring");
    if fs::symlink_metadata(&new).is_err() {
        return Ok(());
    }
    if !db.exists() {
        return Err(format!(
            "a restore of {} was interrupted, and the database is not in place. Run `tripvex-server restore` again (the previous database, if there was one, is next to it: {}.replaced-<time>). To begin with an empty database instead, delete {} first",
            db.display(),
            db.display(),
            new.display()
        ));
    }
    if let Some(aside) = second_name(&db) {
        // Not if a server without this code has written to it since.
        let changed = |p: &Path| fs::metadata(p).and_then(|m| m.modified());
        let untouched = matches!((changed(&db), changed(&new)), (Ok(d), Ok(n)) if d <= n);
        if untouched {
            for c in ["-wal", "-journal"] {
                if with(&aside, c).exists() && !with(&db, c).exists() {
                    let done = fs::rename(with(&aside, c), with(&db, c));
                    // (Gone: another command was faster.)
                    if let Err(e) = done.or_else(|e| match e.kind() {
                        io::ErrorKind::NotFound => Ok(()),
                        _ => Err(e),
                    }) {
                        return Err(format!(
                            "a restore was interrupted, and its first steps cannot be undone: {}",
                            at(&with(&aside, c), "put back")(e)
                        ));
                    }
                }
            }
            // (SQLite makes a new -shm file.)
            let _ = fs::remove_file(with(&aside, "-shm"));
            if !with(&aside, "-wal").exists() && !with(&aside, "-journal").exists() {
                let _ = fs::remove_file(&aside);
            }
        }
    }
    drop(Scratch(new));
    crate::warn!(
        "a restore of {} was interrupted before it was done: the database is the one from before it. Run the restore again if you still want it",
        db.display()
    );
    Ok(())
}

/// The `<db>.replaced-<time>` that is the very file `db` is (see `set_aside`).
fn second_name(db: &Path) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let id = |p: &Path| fs::symlink_metadata(p).ok().map(|m| (m.dev(), m.ino()));
        let mine = id(db)?;
        let prefix = format!("{}.replaced-", db.file_name()?.to_string_lossy());
        fs::read_dir(db.parent()?)
            .ok()?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
            .map(|e| e.path())
            .find(|p| id(p) == Some(mine))
    }
    #[cfg(not(unix))]
    {
        let _ = db;
        None
    }
}

fn put_back(db: &Path, aside: &Path, companions: &[&str]) {
    for c in companions {
        let _ = fs::rename(with(aside, c), with(db, c));
    }
    if db.exists() {
        let _ = fs::remove_file(aside);
    } else {
        let _ = fs::rename(aside, db);
    }
}

#[derive(Debug)]
pub struct Restored {
    pub db: PathBuf,
    pub schema: i64,
    /// Where the database that was there before is now.
    pub aside: Option<PathBuf>,
    /// So many releases of hosts were waiting in it (`give_up_releases`).
    pub releases: u64,
    /// Why the audit log does not say so, if it does not.
    pub not_audited: Option<String>,
}

/// Replace the SQLite database at `loc` with the backup `from`.
pub fn restore(
    loc: &Location,
    from: &Path,
    audit_key: Result<Option<String>, String>,
    actor: &str,
) -> Result<Restored, String> {
    let Location::Sqlite(path) = loc else {
        return Err("this server uses PostgreSQL: stop every tripvex-server, restore with pg_restore or your provider's snapshots, and start them again".into());
    };
    if store::in_memory(path) {
        return Err(format!("{} is not a database file", path));
    }
    let db = real(Path::new(path));
    let from = fs::canonicalize(from).map_err(at(from, "read"))?;
    if from == db {
        return Err("--from names the database itself, not a backup of it".into());
    }
    if let Some(dir) = db.parent().filter(|d| !d.exists()) {
        fs::create_dir_all(dir).map_err(at(dir, "create"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            if let Some((uid, gid)) = owner_for(&db) {
                let _ = std::os::unix::fs::lchown(dir, Some(uid), Some(gid));
            }
        }
    }
    // Kept to the end: no server can start in the middle.
    let lock = lock_file(&db).map_err(at(&with(&db, ".lock"), "open"))?;
    let _held = match lock.try_lock() {
        Ok(()) => Some(Held(lock)),
        Err(fs::TryLockError::WouldBlock) => return Err(running(&db)),
        Err(fs::TryLockError::Error(e)) => {
            crate::warn!(
                "this file system has no locks ({}): make sure that no server is running",
                e
            );
            None
        }
    };
    if db.exists() {
        undo_interrupted(&db)?;
    }
    refuse_if_open(&db)?;

    drop(Scratch(with(&db, ".restoring")));
    let new = Scratch(with(&db, ".restoring"));
    let file = fetch(&from, &new.0)?;
    let schema = check(&new.0, &from)?;
    let releases = give_up_releases(&new.0)
        .map_err(|e| format!("cannot prepare the backup, nothing was changed: {}", e))?;
    like_old(&file, &new.0, &db)?;
    drop(file);

    // Copying and checking may have taken minutes.
    refuse_if_open(&db)?;
    let aside = set_aside(&db)?;
    if let Err(e) = fs::rename(&new.0, &db) {
        if let Some(a) = &aside {
            let moved: Vec<&str> = COMPANIONS
                .into_iter()
                .filter(|c| with(a, c).exists())
                .collect();
            put_back(&db, a, &moved);
        }
        return Err(format!(
            "cannot put the backup in place, nothing was changed: {}",
            at(&db, "replace")(e)
        ));
    }
    sync_dir(&db).map_err(at(&db, "write"))?;

    // Once more, where it is now; and leave a trace in its audit log.
    let after = |e: String| {
        format!(
            "the backup is in place but does not open: {}. The previous database is {}",
            e,
            aside
                .as_ref()
                .map_or("none".into(), |a| a.display().to_string())
        )
    };
    let s = Store::from_sqlite(store::connect_as_is(&db).map_err(after)?);
    if s.tx(store::schema_version).map_err(after)? != Some(schema) {
        return Err(after("its schema version changed".into()));
    }
    let entry = audit::Entry::new(actor, "cli", "database.restore", &from.to_string_lossy())
        .details(serde_json::json!({
            "schema": schema,
            "previous": aside.as_ref().map(|a| a.display().to_string()),
            "releases_given_up": releases,
        }));
    let not_audited = audit_key
        .and_then(|key| {
            s.tx(|tx| {
                let key = key.as_deref().map(str::as_bytes);
                audit::append(tx, key, &entry, crate::clock::now()).map(|_| ())
            })
        })
        .err();
    Ok(Restored {
        db,
        schema,
        aside,
        releases,
        not_audited,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agentkeys::{self, Asker};
    use crate::store::{Dialect, Options};

    const KEY: &str = "audit-key-0123456789abcdef-0123";
    const CRASH_DB: &str = "TRIPVEX_TEST_CRASH_DB";

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Dir {
            let d = std::env::temp_dir().join(format!("tripvex-{}-{}", name, std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            Dir(fs::canonicalize(d).unwrap())
        }
        fn at(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
        fn names(&self) -> Vec<String> {
            let mut v: Vec<String> = fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            v.sort();
            v
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn loc(p: &Path) -> Location {
        Location::Sqlite(p.to_string_lossy().into())
    }

    fn open(p: &Path) -> Result<Store, String> {
        let opts = Options {
            pool_size: 1,
            ca_file: None,
        };
        Store::open(&loc(p), &opts)
    }

    fn put_back_from(db: &Path, from: &Path) -> Result<Restored, String> {
        restore(&loc(db), from, Ok(Some(KEY.into())), "cli:test")
    }

    fn note(s: &Store, what: &str) {
        let e = audit::Entry::system("test.note", what);
        s.tx(|tx| {
            tx.exec("INSERT INTO settings(key, value) VALUES($1, 'x')", p![what])?;
            audit::append(tx, Some(KEY.as_bytes()), &e, 5).map(|_| ())
        })
        .unwrap();
    }

    fn enroll(s: &Store, id: &str, proof: &str) -> agentkeys::Enrollment {
        s.tx(|tx| agentkeys::enroll(tx, id, &Asker::default(), proof, false, 1))
            .unwrap()
    }

    /// Every row of every table.
    fn dump(s: &Store) -> Vec<String> {
        try_dump(s).unwrap()
    }

    fn try_dump(s: &Store) -> Result<Vec<String>, String> {
        s.tx(|tx| {
            let mut out = Vec::new();
            for t in tx.query(
                "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
                p![],
            )? {
                for r in tx.query(&format!("SELECT * FROM {}", t.text(0)), p![])? {
                    out.push(format!("{} {:?}", t.text(0), r.0));
                }
            }
            out.sort();
            Ok(out)
        })
    }

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(p).unwrap().mode() & 0o777
    }

    /// Not a test: the server that `a_crashed_server_is_restored` kills.
    #[test]
    #[ignore]
    fn crashing_server() {
        let Some(db) = std::env::var_os(CRASH_DB) else {
            return;
        };
        let s = open(Path::new(&db)).unwrap();
        note(&s, "after-the-backup");
        enroll(&s, "web-02", "");
        s.tx(|tx| agentkeys::reset(tx, "web-01", 9)).unwrap();
        fs::write(with(Path::new(&db), ".ready"), "").unwrap();
        std::thread::sleep(std::time::Duration::from_secs(60));
    }

    fn crash(db: &Path) {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "restore::tests::crashing_server", "--ignored"])
            .env(CRASH_DB, db)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let ready = with(db, ".ready");
        for _ in 0..600 {
            if ready.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(ready.exists());
        // While it runs, nothing can be restored.
        let e = put_back_from(db, &with(db, ".backup")).unwrap_err();
        assert!(e.contains("stop it first"), "{}", e);
        child.kill().unwrap();
        child.wait().unwrap();
        fs::remove_file(ready).unwrap();
        assert!(fs::metadata(with(db, "-wal")).unwrap().len() > 0);
    }

    #[test]
    fn a_crashed_server_is_restored() {
        let dir = Dir::new("restore");
        let (db, backup) = (dir.at("t.db"), dir.at("t.db.backup"));
        let proof = "p".repeat(64);
        let (before, secret, issued) = {
            let s = open(&db).unwrap();
            let secret = s.tx(|tx| agentkeys::load_secret(tx, None)).unwrap();
            note(&s, "before-the-backup");
            let issued = enroll(&s, "web-01", &proof);
            s.backup_to(&backup).unwrap();
            assert!(s.backup_to(&backup).unwrap_err().contains("already exists"));
            (dump(&s), secret, issued)
        };
        #[cfg(unix)]
        assert_eq!(mode(&backup), 0o600);
        crash(&db);

        // What the documentation used to say: the old log undoes it, or
        // damages the database, depending on what the log holds.
        let naive = dir.at("naive.db");
        fs::copy(&backup, &naive).unwrap();
        fs::copy(with(&db, "-wal"), with(&naive, "-wal")).unwrap();
        assert_ne!(open(&naive).and_then(|s| try_dump(&s)), Ok(before.clone()));

        let r = put_back_from(&db, &backup).unwrap();
        assert_eq!((r.schema, r.not_audited), (migrations::LATEST, None));
        assert!(!with(&db, "-wal").exists());
        let s = open(&db).unwrap();
        let now: Vec<String> = dump(&s);
        // Only the note about the restore was added.
        let new: Vec<&String> = now.iter().filter(|l| !before.contains(l)).collect();
        assert!(
            new.iter()
                .all(|l| l.contains("database.restore") || l.contains("audit_head")),
            "{:?}",
            new
        );
        assert_eq!(now.len(), before.len() + 1);
        assert!(audit::verify_store(&s, Some(KEY.as_bytes())).unwrap().ok());
        // The agent's key is the one it has, and it can ask for it again.
        assert_eq!(s.tx(|tx| agentkeys::load_secret(tx, None)).unwrap(), secret);
        let (key, asking) = s
            .tx(|tx| agentkeys::generation(tx, "web-01"))
            .unwrap()
            .unwrap();
        assert!(!asking && issued == agentkeys::Enrollment::Issued(key));
        assert_eq!(enroll(&s, "web-01", &proof), issued);
        drop(s);
        // (It was 0644 here: its group keeps reading it, others do not.)
        #[cfg(unix)]
        assert_eq!(mode(&db), 0o640);

        // The previous database is complete, its log included, and can be
        // put back the same way.
        let aside = r.aside.unwrap();
        assert!(with(&aside, "-wal").exists());
        put_back_from(&db, &aside).unwrap();
        let s = open(&db).unwrap();
        let (reset, asking) = s
            .tx(|tx| agentkeys::generation(tx, "web-01"))
            .unwrap()
            .unwrap();
        assert!(asking && reset > key, "{reset} after {key}");
        assert!(dump(&s).iter().any(|l| l.contains("after-the-backup")));
        assert!(!dir.names().iter().any(|n| n.contains("restoring")));
    }

    /// What was handed out after the backup is forgotten, but not by those who
    /// have it: a number is not used for something else after a restore.
    #[test]
    fn numbers_are_not_used_again_after_a_restore() {
        let dir = Dir::new("restore-numbers");
        let (db, backup) = (dir.at("t.db"), dir.at("b.db"));
        let proof = "p".repeat(64);
        // As an administrator does it.
        let approve = |s: &Store, id: &str, now: u64| {
            s.tx(|tx| {
                agentkeys::enroll(tx, id, &Asker::default(), &proof, true, now)?;
                Ok(agentkeys::approve(tx, id, None, now)?.0)
            })
            .unwrap()
        };
        let new_key = |s: &Store, id: &str, now: u64| {
            s.tx(|tx| agentkeys::reset(tx, id, now)).unwrap();
            approve(s, id, now)
        };
        let command = |s: &Store, now: u64| {
            s.tx(|tx| {
                tx.exec(
                    "INSERT INTO agents(id, first_seen, last_seen) VALUES('web-01', 1, 1) ON CONFLICT(id) DO NOTHING",
                    p![],
                )?;
                tx.exec("UPDATE agent_commands SET status = 'done'", p![])?;
                commands::queue_release_agent(tx, None, "web-01", false, now)?.unwrap();
                let taken = commands::take(tx, "web-01", now)?;
                assert_eq!(taken.len(), 1);
                Ok(taken[0].0)
            })
            .unwrap()
        };
        let s = open(&db).unwrap();
        let mut keys = vec![new_key(&s, "web-01", 1000), new_key(&s, "web-01", 1001)];
        let mut ids = vec![command(&s, 1002)];
        new_key(&s, "web-03", 1003);
        s.tx(|tx| agentkeys::reset(tx, "web-03", 1004)).unwrap();
        s.backup_to(&backup).unwrap();
        keys.extend((0..3).map(|n| new_key(&s, "web-01", 1010 + n / 2)));
        ids.extend((0..3).map(|n| command(&s, 1020 + n / 2)));
        let late = ["web-02", "web-03"].map(|id| approve(&s, id, 1030));
        s.tx(|tx| agentkeys::block(tx, "web-01", 1031)).unwrap();
        drop(s);

        put_back_from(&db, &backup).unwrap();
        let s = open(&db).unwrap();
        // (Blocking makes a new one too.)
        s.tx(|tx| agentkeys::block(tx, "web-01", 2000)).unwrap();
        let (now, _) = s
            .tx(|tx| agentkeys::generation(tx, "web-01"))
            .unwrap()
            .unwrap();
        assert!(!keys.contains(&now), "{now} in {keys:?}");
        keys.push(now);
        for n in 0..5 {
            let (key, id) = (new_key(&s, "web-01", 2001), command(&s, 2002 + n / 3));
            assert!(!keys.contains(&key), "{key} in {keys:?}");
            assert!(ids.iter().all(|i| *i < id), "{id} after {ids:?}");
            keys.push(key);
            ids.push(id);
        }
        for (id, old) in ["web-02", "web-03"].into_iter().zip(late) {
            assert_ne!(approve(&s, id, 2003), old, "{id}");
        }
    }

    /// The host may have carried it out since, and be cut off again: agents up
    /// to 0.8.0 then answer "done" and do nothing.
    #[test]
    fn a_release_that_waited_in_the_backup_does_not_go_out() {
        let dir = Dir::new("restore-release");
        let (db, backup) = (dir.at("t.db"), dir.at("b.db"));
        let now = crate::clock::now();
        let s = open(&db).unwrap();
        s.tx(|tx| {
            for id in ["web-01", "web-02", "web-03"] {
                tx.exec(
                    "INSERT INTO agents(id, first_seen, last_seen) VALUES($1, 1, 1)",
                    p![id],
                )?;
                agentkeys::enroll(tx, id, &Asker::default(), "", false, 1)?;
            }
            // Waiting; on its way; and answered.
            for id in ["web-01", "web-02", "web-03"] {
                commands::queue_release_agent(tx, None, id, false, now)?.unwrap();
            }
            for id in ["web-02", "web-03"] {
                assert_eq!(commands::take(tx, id, now)?.len(), 1);
            }
            tx.exec(
                "UPDATE agent_commands SET status = 'done', result = 'x' WHERE agent_id = 'web-03'",
                p![],
            )?;
            commands::fan_out(tx, "inc-1", "web-01", commands::LOCK, "deploy", now).map(|_| ())
        })
        .unwrap();
        s.backup_to(&backup).unwrap();
        drop(s);

        assert_eq!(put_back_from(&db, &backup).unwrap().releases, 2);
        let s = open(&db).unwrap();
        s.tx(|tx| {
            for (id, locks) in [("web-01", 0), ("web-02", 1), ("web-03", 1)] {
                // (Also when it would go out once more.)
                let got = commands::take(tx, id, now + 30)?;
                assert!(got.iter().all(|c| c.1 == commands::LOCK), "{got:?}");
                assert_eq!(got.len(), locks, "{id}");
                // Another one can be asked for at once.
                commands::queue_release_agent(tx, None, id, false, now + 31)?.unwrap();
                assert_eq!(commands::take(tx, id, now + 32)?.len(), 1);
            }
            let given_up = "SELECT agent_id FROM agent_commands WHERE status = 'skipped' AND result LIKE '%restored from a backup%' ORDER BY id";
            let given_up: Vec<String> =
                tx.query(given_up, p![])?.iter().map(|r| r.text(0)).collect();
            assert_eq!(given_up, ["web-01", "web-02"]);
            Ok(())
        })
        .unwrap();
        drop(s);
        // One that is over does not come back if the clock is set back later.
        let old = store::connect_as_is(&backup).unwrap();
        old.execute_batch(&format!(
            "UPDATE agent_commands SET status = 'recalled', sent_ts = {} WHERE agent_id = 'web-03' AND kind = 'release_host'",
            now - 100
        ))
        .unwrap();
        drop(old);
        assert_eq!(put_back_from(&db, &backup).unwrap().releases, 2);
        let s = open(&db).unwrap();
        let got = s.tx(|tx| commands::take(tx, "web-03", now - 60)).unwrap();
        assert!(got.iter().all(|c| c.1 == commands::LOCK), "{got:?}");
        drop(s);
        // If they can't be given up, the backup is not put in place.
        let old = store::connect_as_is(&backup).unwrap();
        old.execute_batch("CREATE TRIGGER full BEFORE UPDATE ON agent_commands BEGIN SELECT RAISE(ABORT, 'disk is full'); END").unwrap();
        let was = fs::read(&db).unwrap();
        let e = put_back_from(&db, &backup).unwrap_err();
        assert!(e.contains("nothing was changed") && e.contains("disk is full"));
        assert!(fs::read(&db).unwrap() == was);
        assert!(!dir.names().iter().any(|n| n.contains("restoring")));
        // Nothing waits in one from an old version.
        old.execute_batch("DROP TABLE agent_commands").unwrap();
        drop(old);
        assert_eq!(put_back_from(&db, &backup).unwrap().releases, 0);
    }

    #[test]
    fn nothing_is_replaced_while_the_database_is_open() {
        let dir = Dir::new("restore-busy");
        let (db, backup) = (dir.at("t.db"), dir.at("b.db"));
        let s = open(&db).unwrap();
        s.backup_to(&backup).unwrap();
        assert!(put_back_from(&db, &backup)
            .unwrap_err()
            .contains("stop it first"));
        drop(s);
        // A server from before the lock file existed, doing nothing.
        let old = store::connect_as_is(&db).unwrap();
        old.execute_batch("PRAGMA journal_mode=WAL; INSERT INTO settings VALUES('old', 'x');")
            .unwrap();
        let files = |suffix: &str| fs::read(with(&db, suffix)).unwrap();
        let (was, wal) = (files(""), files("-wal"));
        assert!(put_back_from(&db, &backup)
            .unwrap_err()
            .contains("stop it first"));
        assert!(was == files("") && wal == files("-wal"), "left as it was");
        drop(old);
        // During a restore nobody else gets in.
        let l = lock_file(&db).unwrap();
        l.try_lock().unwrap();
        let l = Held(l);
        assert!(open(&db).err().unwrap().contains("being restored"));
        drop(l);
        put_back_from(&db, &backup).unwrap();
        open(&db).unwrap();
    }

    /// The data directory belongs to the server's account. A link it plants
    /// must not make a command run as root create or take over other files.
    #[cfg(unix)]
    #[test]
    fn a_planted_link_is_not_followed() {
        let dir = Dir::new("restore-link");
        let (db, other) = (dir.at("t.db"), dir.at("other"));
        std::os::unix::fs::symlink(&other, with(&db, ".lock")).unwrap();
        assert!(lock_file(&db).is_err());
        assert!(!other.exists());
        fs::write(&other, "mine").unwrap();
        assert!(lock_file(&db).is_err(), "nor locked");
        fs::remove_file(with(&db, ".lock")).unwrap();
        // Nor does a pipe make it wait for ever.
        let pipe = std::process::Command::new("mkfifo")
            .arg(with(&db, ".lock"))
            .status();
        assert!(pipe.unwrap().success());
        assert!(lock_file(&db).is_err());
        fs::remove_file(with(&db, ".lock")).unwrap();
        let s = open(&db).unwrap();
        let backup = dir.at("b.db");
        s.backup_to(&backup).unwrap();
        drop(s);
        std::os::unix::fs::symlink(&other, with(&db, ".restoring")).unwrap();
        put_back_from(&db, &backup).unwrap();
        assert_eq!(fs::read(&other).unwrap(), b"mine");
        open(&db).unwrap();
    }

    #[test]
    fn a_useless_backup_changes_nothing() {
        let dir = Dir::new("restore-bad");
        let db = dir.at("t.db");
        note(&open(&db).unwrap(), "mine");
        let good = dir.at("good.db");
        open(&db).unwrap().backup_to(&good).unwrap();
        let was = fs::read(&db).unwrap();
        let bad = dir.at("bad.db");
        let refused = |why: &str| {
            let e = put_back_from(&db, &bad).unwrap_err();
            assert!(e.contains(why), "{}: {}", why, e);
            assert!(fs::read(&db).unwrap() == was, "{}", why);
            let _ = fs::remove_file(&bad);
        };
        refused("read");
        fs::write(&bad, [0x1f, 0x8b, 8, 0]).unwrap();
        refused("gunzip");
        fs::write(&bad, "hello").unwrap();
        refused("not a SQLite database");
        Connection::open(&bad)
            .unwrap()
            .execute_batch("CREATE TABLE x(a)")
            .unwrap();
        refused("not a Tripvex");
        fs::copy(&good, &bad).unwrap();
        Connection::open(&bad)
            .unwrap()
            .execute_batch("INSERT INTO schema_migrations VALUES(999, 0)")
            .unwrap();
        refused("newer tripvex-server");
        let mut bytes = fs::read(&good).unwrap();
        let n = bytes.len();
        bytes[8192..n].fill(0x5a);
        fs::write(&bad, bytes).unwrap();
        refused("damaged");
        assert!(put_back_from(&db, &db).unwrap_err().contains("itself"));
        assert!(
            !dir.names().iter().any(|n| n.contains(".re")),
            "{:?}",
            dir.names()
        );
        let pg = Location::Postgres("postgres://db/t".into());
        assert!(restore(&pg, &good, Ok(None), "x")
            .unwrap_err()
            .contains("pg_restore"));

        // On a new machine there is nothing to set aside.
        let new = dir.at("new/t.db");
        assert_eq!(put_back_from(&new, &good).unwrap().aside, None);
        assert!(dump(&open(&new).unwrap())
            .iter()
            .any(|l| l.contains("mine")));
    }

    /// A database as an older release left it.
    fn old_database(db: &Path) {
        let c = Connection::open(db).unwrap();
        c.execute_batch("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_ts INTEGER NOT NULL);").unwrap();
        for v in 1..=7 {
            c.execute_batch(&migrations::script(v, Dialect::Sqlite))
                .unwrap();
            c.execute("INSERT INTO schema_migrations VALUES(?1, 1)", [v])
                .unwrap();
        }
        c.execute_batch("INSERT INTO settings VALUES('from', 'v7')")
            .unwrap();
    }

    fn version(db: &Path) -> i64 {
        let s = Store::open_as_is(&loc(db)).unwrap();
        s.tx(store::schema_version).unwrap().unwrap()
    }

    #[test]
    fn a_schema_change_leaves_a_way_back() {
        let dir = Dir::new("copy");
        let db = dir.at("t.db");
        old_database(&db);
        // Taking a backup changes nothing.
        let backup = dir.at("backup.db");
        Store::open_as_is(&loc(&db))
            .unwrap()
            .backup_to(&backup)
            .unwrap();
        assert_eq!((version(&db), version(&backup)), (7, 7));
        // Neither does asking for one of a database that is not there.
        assert!(Store::open_as_is(&loc(&dir.at("none.db"))).is_err());
        assert!(!dir.at("none.db").exists());

        // Copies of earlier upgrades, someone's own file, and a leftover.
        for n in [
            "v3-20260101T000000Z",
            "v4-20260201T000000Z",
            "v6-20260301T000000Z",
        ] {
            fs::write(with(&db, &format!(".before-{}", n)), "x").unwrap();
        }
        fs::write(with(&db, ".before-v3-mine"), "x").unwrap();
        fs::write(with(&db, ".before-v7-20260401T000000Z.partial"), "x").unwrap();
        fs::write(
            with(&db, ".before-v7-20260402T000000Z.partial-journal"),
            "x",
        )
        .unwrap();
        drop(open(&db).unwrap());
        assert_eq!(version(&db), migrations::LATEST);
        let copies = copies(&db, false);
        assert_eq!(copies.len(), KEEP_COPIES, "{:?}", copies);
        let copy = copies.last().unwrap().clone();
        assert!(copy.to_string_lossy().contains(".before-v7-"));
        assert_eq!(version(&copy), 7);
        #[cfg(unix)]
        assert_eq!(mode(&copy), 0o600);
        assert!(with(&db, ".before-v3-mine").exists());
        assert!(!dir
            .names()
            .iter()
            .any(|n| n.contains(".partial") || n.contains("v3-2026")));
        // Up to date: no more copies.
        drop(open(&db).unwrap());
        assert_eq!(super::copies(&db, false).len(), KEEP_COPIES);

        // Going back: this binary puts the copy in place without upgrading
        // it, for the older one to start with.
        let r = put_back_from(&db, &copy).unwrap();
        assert_eq!((r.schema, r.not_audited), (7, None));
        assert_eq!(version(&db), 7);
    }

    /// Killed between setting the old database aside and putting the backup
    /// in its place: its newest transactions are in the log that was moved.
    #[test]
    fn a_restore_that_was_killed_loses_nothing() {
        let killed = |name: &str| {
            let dir = Dir::new(name);
            let (db, backup) = (dir.at("t.db"), dir.at("t.db.backup"));
            open(&db).unwrap().backup_to(&backup).unwrap();
            crash(&db);
            fs::write(with(&db, ".restoring"), fs::read(&backup).unwrap()).unwrap();
            set_aside(&db).unwrap().unwrap();
            (dir, db, backup)
        };
        let newest = |db: &Path| {
            let s = open(db).unwrap();
            dump(&s).iter().any(|l| l.contains("after-the-backup"))
        };
        // The server is started instead of the restore.
        let (dir, db, _) = killed("restore-killed");
        assert!(newest(&db), "{:?}", dir.names());
        let left = dir.names();
        assert!(!left.iter().any(|n| n.contains(".re")), "{:?}", left);

        // Or the restore is run again: what it sets aside is complete.
        let (_dir, db, backup) = killed("restore-killed-2");
        let aside = put_back_from(&db, &backup).unwrap().aside.unwrap();
        assert!(!newest(&db));
        put_back_from(&db, &aside).unwrap();
        assert!(newest(&db));

        // Unless something has written to the database since: the log no
        // longer fits it.
        let (_dir, db, _) = killed("restore-killed-3");
        let old = store::connect_as_is(&db).unwrap();
        old.execute_batch("INSERT INTO settings VALUES('old', 'x')")
            .unwrap();
        old.close().unwrap();
        assert!(!newest(&db));
        assert!(dump(&open(&db).unwrap()).iter().any(|l| l.contains("old")));
    }

    /// Where a file cannot have two names, the database is missing for a
    /// moment: a server must not begin with an empty one then.
    #[test]
    fn a_restore_that_was_killed_leaves_no_empty_database() {
        let dir = Dir::new("restore-gone");
        let (db, backup) = (dir.at("t.db"), dir.at("b.db"));
        note(&open(&db).unwrap(), "mine");
        open(&db).unwrap().backup_to(&backup).unwrap();
        fs::copy(&backup, with(&db, ".restoring")).unwrap();
        fs::rename(&db, with(&db, ".replaced-20260101T000000Z")).unwrap();
        let e = open(&db).err().expect("began with an empty database");
        assert!(e.contains("restore"), "{}", e);
        assert!(!db.exists());
        put_back_from(&db, &backup).unwrap();
        assert!(dump(&open(&db).unwrap()).iter().any(|l| l.contains("mine")));
    }

    /// `backup --to name.db`, in the current directory.
    #[test]
    fn a_backup_may_have_a_plain_name() {
        let name = format!("tripvex-plain-{}.db", std::process::id());
        let r = Store::sqlite_memory().backup_to(Path::new(&name));
        let made = Path::new(&name).exists();
        let _ = fs::remove_file(&name);
        assert_eq!((r, made), (Ok(()), true));
    }

    /// An upgrade that is killed after its copy is made, and started again by
    /// the service manager, over and over.
    #[test]
    fn an_upgrade_that_never_ends_does_not_fill_the_disk() {
        let dir = Dir::new("copy-loop");
        let db = dir.at("t.db");
        old_database(&db);
        for minute in 10..16 {
            let name = format!(".before-v7-20260101T00{}00Z", minute);
            fs::write(with(&db, &name), "x").unwrap();
        }
        let conn = store::connect_as_is(&db).unwrap();
        // (Twice within a second, most likely.)
        for _ in 0..3 {
            let made = copy_before_migration(&conn, &db, 7).unwrap();
            let all = copies(&db, false);
            assert_eq!((all.len(), all.last()), (KEEP_COPIES, Some(&made)));
            assert_eq!(version(&made), 7);
        }
    }

    #[test]
    fn no_copy_no_schema_change() {
        let dir = Dir::new("nocopy");
        // The copy's name is too long for the file system.
        let db = dir.at(&"d".repeat(235));
        old_database(&db);
        let e = open(&db).err().unwrap();
        assert!(e.contains("nothing was changed"), "{}", e);
        assert!(e.contains("copy_before_migration"), "{}", e);
        assert_eq!(version(&db), 7);
        let opts = Options {
            pool_size: 1,
            ca_file: None,
        };
        drop(Store::open_with(&loc(&db), &opts, false).unwrap());
        assert_eq!(version(&db), migrations::LATEST);
    }
}
