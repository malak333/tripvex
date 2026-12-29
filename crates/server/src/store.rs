//! Storage backends.
//!
//! * **SQLite**: one file, one writer. Right for a single server and up to a
//!   few thousand agents.
//! * **PostgreSQL**: a connection pool shared by any number of server
//!   processes behind a load balancer. Right for large fleets and for running
//!   more than one server for availability.
//!
//! Every query in the server is written once, in the SQL both engines share,
//! with `$1`-style placeholders. Parameters and results go through [`Val`],
//! so callers never see driver types. Everything runs inside a transaction
//! obtained from [`Store::tx`]; all methods are blocking and are called from
//! the blocking thread pool (see `AppState::tx`).

use crate::clock;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A query parameter or a result column.
#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    /// SQL NULL (bound as text; integer columns use 0 instead of NULL).
    Null,
    Int(i64),
    Text(String),
    Bool(bool),
}

impl From<i64> for Val {
    fn from(v: i64) -> Val {
        Val::Int(v)
    }
}
impl From<i32> for Val {
    fn from(v: i32) -> Val {
        Val::Int(v as i64)
    }
}
impl From<u32> for Val {
    fn from(v: u32) -> Val {
        Val::Int(v as i64)
    }
}
impl From<u64> for Val {
    fn from(v: u64) -> Val {
        Val::Int(i64::try_from(v).unwrap_or(i64::MAX))
    }
}
impl From<usize> for Val {
    fn from(v: usize) -> Val {
        Val::Int(i64::try_from(v).unwrap_or(i64::MAX))
    }
}
impl From<bool> for Val {
    fn from(v: bool) -> Val {
        Val::Bool(v)
    }
}
impl From<&str> for Val {
    fn from(v: &str) -> Val {
        Val::Text(v.to_string())
    }
}
impl From<String> for Val {
    fn from(v: String) -> Val {
        Val::Text(v)
    }
}
impl From<&String> for Val {
    fn from(v: &String) -> Val {
        Val::Text(v.clone())
    }
}
impl<T: Into<Val>> From<Option<T>> for Val {
    fn from(v: Option<T>) -> Val {
        v.map_or(Val::Null, Into::into)
    }
}

/// Build a parameter slice: `p![a, b, c]`.
#[macro_export]
macro_rules! p {
    () => { &[] as &[$crate::store::Val] };
    ($($x:expr),+ $(,)?) => { &[$($crate::store::Val::from($x)),+] as &[$crate::store::Val] };
}

/// One result row.
#[derive(Clone, Debug, Default)]
pub struct Row(pub Vec<Val>);

impl Row {
    pub fn int(&self, i: usize) -> i64 {
        match self.0.get(i) {
            Some(Val::Int(v)) => *v,
            Some(Val::Bool(b)) => *b as i64,
            Some(Val::Text(s)) => s.trim().parse().unwrap_or(0),
            _ => 0,
        }
    }
    pub fn uint(&self, i: usize) -> u64 {
        self.int(i).max(0) as u64
    }
    pub fn text(&self, i: usize) -> String {
        match self.0.get(i) {
            Some(Val::Text(s)) => s.clone(),
            Some(Val::Int(v)) => v.to_string(),
            Some(Val::Bool(b)) => b.to_string(),
            _ => String::new(),
        }
    }
    pub fn boolean(&self, i: usize) -> bool {
        match self.0.get(i) {
            Some(Val::Bool(b)) => *b,
            Some(Val::Int(v)) => *v != 0,
            Some(Val::Text(s)) => matches!(s.as_str(), "1" | "t" | "true"),
            _ => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dialect {
    Sqlite,
    Postgres,
}

/// A transaction. Commits when the closure given to [`Store::tx`] returns
/// `Ok`, rolls back otherwise.
pub trait Tx {
    fn dialect(&self) -> Dialect;
    /// Run a statement; returns the number of rows changed.
    fn exec(&mut self, sql: &str, params: &[Val]) -> Result<u64, String>;
    fn query(&mut self, sql: &str, params: &[Val]) -> Result<Vec<Row>, String>;
    /// Several statements without parameters (migrations).
    fn batch(&mut self, sql: &str) -> Result<(), String>;

    fn one(&mut self, sql: &str, params: &[Val]) -> Result<Option<Row>, String> {
        Ok(self.query(sql, params)?.into_iter().next())
    }
    /// Serialise with every other holder of the same lock id until the end of
    /// this transaction (PostgreSQL advisory lock; SQLite has one writer).
    fn lock(&mut self, id: i64) -> Result<(), String> {
        if self.dialect() == Dialect::Postgres {
            self.query("SELECT pg_advisory_xact_lock($1)", p![id])?;
        }
        Ok(())
    }
    /// Set this server's `clock` by the database's.
    fn set_clock(&mut self) -> Result<(), String> {
        if self.dialect() == Dialect::Postgres {
            let before = clock::own_ms();
            if let Some(r) = self.one(clock::PG_NOW_MS, p![])? {
                clock::set(before, r.uint(0));
            }
        }
        Ok(())
    }
}

/// Lock ids for [`Tx::lock`].
pub mod locks {
    pub const MIGRATE: i64 = 0x7472_6970_0001;
    pub const AUDIT: i64 = 0x7472_6970_0002;
    /// Queuing a host release: one waiting per host, however many click.
    pub const RELEASE: i64 = 0x7472_6970_0003;
}

#[derive(Clone)]
pub struct Store {
    inner: Arc<Inner>,
    /// When a write last went through (see `ping`).
    written: Arc<Mutex<Option<Instant>>>,
    /// Written and removed again to see whether a SQLite database's disk has
    /// room (see `room`). None for one in memory.
    room_file: Option<PathBuf>,
    /// PostgreSQL has no room for temporary files, but for incidents: said once.
    no_temp: Arc<AtomicBool>,
    /// Held (shared) while the SQLite database is open, so that a restore
    /// does not replace it underneath.
    _lock: Option<Arc<crate::restore::Held>>,
}

/// How long a write that went through counts as "the database takes writes".
const WRITE_CHECK_EVERY: Duration = Duration::from_secs(10);

/// How much room the database's disk must have for the server to be ready:
/// about what one large incident takes.
const ROOM: usize = 1024 * 1024;

type PgConnections =
    r2d2_postgres::PostgresConnectionManager<tokio_postgres_rustls::MakeRustlsConnect>;
type Pool = r2d2::Pool<PgManager>;

/// Hands out connections that know their age. After a failover a connection
/// can stay up while the server behind it became a read-only standby: when
/// one says so, every connection made before is replaced.
struct PgManager {
    connections: PgConnections,
    era: Arc<PgEra>,
}

#[derive(Default)]
struct PgEra {
    now: AtomicU64,
    changed: Mutex<Option<Instant>>,
}

impl PgEra {
    /// A connection of era `seen` turned out to be read-only. True when it is
    /// worth trying another one. A database that is read-only for good must
    /// not be flooded with new connections: a new era at most every five
    /// seconds.
    fn read_only(&self, seen: u64) -> bool {
        let mut g = self.changed.lock().unwrap_or_else(|p| p.into_inner());
        if seen != self.now.load(Ordering::SeqCst) {
            return true;
        }
        if g.is_some_and(|t| t.elapsed() < Duration::from_secs(5)) {
            return false;
        }
        *g = Some(Instant::now());
        self.now.fetch_add(1, Ordering::SeqCst);
        true
    }
}

struct PgConnection {
    client: postgres::Client,
    era: u64,
}

/// A PostgreSQL error that says what happened: the driver's own text is only
/// "db error" or "error connecting to server".
#[derive(Debug)]
struct PgError(postgres::Error);

impl std::error::Error for PgError {}

impl std::fmt::Display for PgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // (Not the DETAIL: it can quote the row, and this goes to the log.)
        if let Some(d) = self.0.as_db_error() {
            write!(f, "{} (SQLSTATE {})", d.message(), d.code().code())?;
            return d.hint().map_or(Ok(()), |h| write!(f, ". {}", h));
        }
        write!(f, "{}", self.0)?;
        let mut cause = std::error::Error::source(&self.0);
        while let Some(c) = cause {
            write!(f, ": {}", c)?;
            cause = c.source();
        }
        Ok(())
    }
}

fn pg_err(e: postgres::Error) -> String {
    format!("database: {}", PgError(e))
}

/// Did the database itself fail, and not refuse something for a reason that
/// the caller may be told?
pub fn failed(e: &str) -> bool {
    e.starts_with("database: ")
}

impl r2d2::ManageConnection for PgManager {
    type Connection = PgConnection;
    type Error = PgError;

    fn connect(&self) -> Result<PgConnection, PgError> {
        let era = self.era.now.load(Ordering::SeqCst);
        let mut client = self.connections.connect().map_err(PgError)?;
        // Another database server may have taken over, with a clock of its own.
        let before = clock::own_ms();
        let row = client.query_one(clock::PG_NOW_MS, &[]).map_err(PgError)?;
        clock::set(before, row.get::<_, i64>(0).max(0) as u64);
        Ok(PgConnection { client, era })
    }
    fn is_valid(&self, c: &mut PgConnection) -> Result<(), PgError> {
        self.connections.is_valid(&mut c.client).map_err(PgError)
    }
    fn has_broken(&self, c: &mut PgConnection) -> bool {
        c.client.is_closed() || c.era != self.era.now.load(Ordering::SeqCst)
    }
}

/// Owns the PostgreSQL pool. Each connection of the synchronous driver
/// carries a small runtime of its own, which must never be dropped on an
/// async worker thread (tokio panics), so the pool is always dropped on a
/// plain thread.
struct PgPool(Option<Pool>, Arc<PgEra>);

impl PgPool {
    fn size(&self) -> u32 {
        self.0.as_ref().map_or(0, |p| p.max_size())
    }

    /// A connection of the current era.
    fn get(&self) -> Result<r2d2::PooledConnection<PgManager>, String> {
        let pool = self
            .0
            .as_ref()
            .unwrap_or_else(|| unreachable!("pool is only taken on drop"));
        loop {
            let c = pool
                .get()
                .map_err(|e| format!("database: no connection available: {}", e))?;
            if c.era == self.1.now.load(Ordering::SeqCst) {
                return Ok(c);
            }
            // (Dropped here, and not put back: see `has_broken`.)
        }
    }
}

impl Drop for PgPool {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::thread::spawn(move || drop(p)).join();
        }
    }
}

enum Inner {
    Sqlite(Mutex<rusqlite::Connection>),
    Postgres(PgPool),
}

/// Rewrite `$N` placeholders to SQLite's `?N`.
fn sqlite_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' && chars.peek().is_some_and(|n| n.is_ascii_digit()) {
            out.push('?');
        } else {
            out.push(c);
        }
    }
    out
}

impl rusqlite::ToSql for Val {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        use rusqlite::types::{ToSqlOutput, Value, ValueRef};
        Ok(match self {
            Val::Null => ToSqlOutput::Owned(Value::Null),
            Val::Int(i) => ToSqlOutput::Owned(Value::Integer(*i)),
            Val::Bool(b) => ToSqlOutput::Owned(Value::Integer(*b as i64)),
            Val::Text(s) => ToSqlOutput::Borrowed(ValueRef::Text(s.as_bytes())),
        })
    }
}

struct SqliteTx<'a>(rusqlite::Transaction<'a>);

fn sqlite_err(e: rusqlite::Error) -> String {
    format!("database: {}", e)
}

impl Tx for SqliteTx<'_> {
    fn dialect(&self) -> Dialect {
        Dialect::Sqlite
    }
    fn exec(&mut self, sql: &str, params: &[Val]) -> Result<u64, String> {
        let mut st = self
            .0
            .prepare_cached(&sqlite_sql(sql))
            .map_err(sqlite_err)?;
        st.execute(rusqlite::params_from_iter(params.iter()))
            .map(|n| n as u64)
            .map_err(sqlite_err)
    }
    fn query(&mut self, sql: &str, params: &[Val]) -> Result<Vec<Row>, String> {
        use rusqlite::types::ValueRef;
        let mut st = self
            .0
            .prepare_cached(&sqlite_sql(sql))
            .map_err(sqlite_err)?;
        let n = st.column_count();
        let rows = st
            .query_map(rusqlite::params_from_iter(params.iter()), |r| {
                let mut out = Vec::with_capacity(n);
                for i in 0..n {
                    out.push(match r.get_ref(i)? {
                        ValueRef::Null => Val::Null,
                        ValueRef::Integer(v) => Val::Int(v),
                        ValueRef::Real(f) => Val::Int(f as i64),
                        ValueRef::Text(t) | ValueRef::Blob(t) => {
                            Val::Text(String::from_utf8_lossy(t).into_owned())
                        }
                    });
                }
                Ok(Row(out))
            })
            .map_err(sqlite_err)?;
        rows.collect::<Result<_, _>>().map_err(sqlite_err)
    }
    fn batch(&mut self, sql: &str) -> Result<(), String> {
        self.0.execute_batch(sql).map_err(sqlite_err)
    }
}

mod pg {
    use super::{Dialect, Row, Tx, Val};
    use postgres::types::{to_sql_checked, IsNull, ToSql, Type};
    use std::sync::atomic::{AtomicBool, Ordering};

    impl ToSql for Val {
        fn to_sql(
            &self,
            ty: &Type,
            out: &mut bytes::BytesMut,
        ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
            match self {
                Val::Null => Ok(IsNull::Yes),
                Val::Int(i) => i.to_sql(ty, out),
                Val::Bool(b) => b.to_sql(ty, out),
                // PostgreSQL text cannot hold NUL; one hostile value must
                // not fail a whole batch of other agents' writes.
                Val::Text(s) if s.contains('\0') => s.replace('\0', "\u{fffd}").to_sql(ty, out),
                Val::Text(s) => s.as_str().to_sql(ty, out),
            }
        }
        fn accepts(_: &Type) -> bool {
            true
        }
        to_sql_checked!();
    }

    fn ty(v: &Val) -> Type {
        match v {
            Val::Int(_) => Type::INT8,
            Val::Bool(_) => Type::BOOL,
            Val::Null | Val::Text(_) => Type::TEXT,
        }
    }

    pub struct PgTx<'a, 'b> {
        pub tx: postgres::Transaction<'a>,
        /// Set when the last error was a serialisation failure or deadlock:
        /// the whole transaction is worth retrying.
        pub retry: &'b AtomicBool,
        /// Set when the server refused to write: it is a standby now.
        pub read_only: &'b AtomicBool,
    }

    /// The connection is closed, or its server says that it is going away.
    pub fn gone(e: &postgres::Error) -> bool {
        use postgres::error::SqlState;
        e.is_closed()
            || std::error::Error::source(e).is_some_and(|s| s.is::<std::io::Error>())
            || e.code()
                .is_some_and(|c| *c == SqlState::ADMIN_SHUTDOWN || *c == SqlState::CRASH_SHUTDOWN)
    }

    impl PgTx<'_, '_> {
        fn err(&self, e: postgres::Error) -> String {
            use postgres::error::SqlState;
            if let Some(code) = e.code() {
                if *code == SqlState::T_R_SERIALIZATION_FAILURE
                    || *code == SqlState::T_R_DEADLOCK_DETECTED
                {
                    self.retry.store(true, Ordering::SeqCst);
                }
                if *code == SqlState::READ_ONLY_SQL_TRANSACTION {
                    self.read_only.store(true, Ordering::SeqCst);
                }
            }
            super::pg_err(e)
        }
    }

    fn decode(row: &postgres::Row) -> Result<Row, String> {
        let mut out = Vec::with_capacity(row.len());
        for (i, col) in row.columns().iter().enumerate() {
            let t = col.type_();
            let e = |e: postgres::Error| format!("database: column {}: {}", col.name(), e);
            let v = if *t == Type::INT8 {
                row.try_get::<_, Option<i64>>(i).map_err(e)?.map(Val::Int)
            } else if *t == Type::INT4 {
                row.try_get::<_, Option<i32>>(i)
                    .map_err(e)?
                    .map(|v| Val::Int(v as i64))
            } else if *t == Type::INT2 {
                row.try_get::<_, Option<i16>>(i)
                    .map_err(e)?
                    .map(|v| Val::Int(v as i64))
            } else if *t == Type::BOOL {
                row.try_get::<_, Option<bool>>(i).map_err(e)?.map(Val::Bool)
            } else if *t == Type::VOID {
                None
            } else {
                row.try_get::<_, Option<String>>(i)
                    .map_err(e)?
                    .map(Val::Text)
            };
            out.push(v.unwrap_or(Val::Null));
        }
        Ok(Row(out))
    }

    impl Tx for PgTx<'_, '_> {
        fn dialect(&self) -> Dialect {
            Dialect::Postgres
        }
        fn exec(&mut self, sql: &str, params: &[Val]) -> Result<u64, String> {
            let typed: Vec<(&(dyn ToSql + Sync), Type)> = params
                .iter()
                .map(|v| (v as &(dyn ToSql + Sync), ty(v)))
                .collect();
            let r = self.tx.execute_typed(sql, &typed);
            r.map_err(|e| self.err(e))
        }
        fn query(&mut self, sql: &str, params: &[Val]) -> Result<Vec<Row>, String> {
            let typed: Vec<(&(dyn ToSql + Sync), Type)> = params
                .iter()
                .map(|v| (v as &(dyn ToSql + Sync), ty(v)))
                .collect();
            let r = self.tx.query_typed(sql, &typed);
            let rows = r.map_err(|e| self.err(e))?;
            rows.iter().map(decode).collect()
        }
        fn batch(&mut self, sql: &str) -> Result<(), String> {
            let r = self.tx.batch_execute(sql);
            r.map_err(|e| self.err(e))
        }
    }
}

/// TLS settings for PostgreSQL: public CAs plus an optional private CA.
fn pg_tls(ca_file: Option<&Path>) -> Result<tokio_postgres_rustls::MakeRustlsConnect, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca_file {
        let pem =
            std::fs::read(path).map_err(|e| format!("db_ca_file {}: {}", path.display(), e))?;
        let mut added = 0;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|e| format!("db_ca_file {}: {}", path.display(), e))?;
            roots
                .add(cert)
                .map_err(|e| format!("db_ca_file {}: {}", path.display(), e))?;
            added += 1;
        }
        if added == 0 {
            return Err(format!(
                "db_ca_file {}: no certificates found",
                path.display()
            ));
        }
    }
    let cfg = tripvex_common::tls::client_config_builder()
        .map_err(|e| format!("tls: {}", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_postgres_rustls::MakeRustlsConnect::new(cfg))
}

/// Where the data lives, parsed from `server.database_url`.
#[derive(Clone, Debug, PartialEq)]
pub enum Location {
    Sqlite(String),
    Postgres(String),
}

impl Location {
    pub fn parse(url: &str) -> Result<Location, String> {
        let u = url.trim();
        if let Some(rest) = u.strip_prefix("sqlite://") {
            if rest.is_empty() {
                return Err("database_url: sqlite:// needs a path".into());
            }
            return Ok(Location::Sqlite(rest.to_string()));
        }
        if let Some(rest) = u.strip_prefix("sqlite:") {
            return Ok(Location::Sqlite(rest.to_string()));
        }
        if u.starts_with("postgres://") || u.starts_with("postgresql://") {
            return Ok(Location::Postgres(u.to_string()));
        }
        Err("database_url must start with sqlite:// or postgres://".into())
    }

    /// Safe to log: the password is replaced.
    pub fn redacted(&self) -> String {
        match self {
            Location::Sqlite(p) => format!("sqlite://{}", p),
            Location::Postgres(u) => {
                let Some((scheme, rest)) = u.split_once("://") else {
                    return "postgres://".into();
                };
                // Passwords may contain '@', or be given as a parameter.
                let (base, query) = match rest.split_once('?') {
                    Some((b, q)) => (b, Some(q)),
                    None => (rest, None),
                };
                let base = match base.rsplit_once('@') {
                    Some((creds, host)) => {
                        format!("{}:***@{}", creds.split(':').next().unwrap_or(""), host)
                    }
                    None => base.to_string(),
                };
                let query = query.map_or(String::new(), |q| {
                    let safe: Vec<String> = q
                        .split('&')
                        .map(|kv| match kv.split_once('=') {
                            Some((k, _)) if k.to_ascii_lowercase().contains("pass") => {
                                format!("{}=***", k)
                            }
                            _ => kv.to_string(),
                        })
                        .collect();
                    format!("?{}", safe.join("&"))
                });
                format!("{}://{}{}", scheme, base, query)
            }
        }
    }
}

pub struct Options {
    pub pool_size: u32,
    pub ca_file: Option<std::path::PathBuf>,
}

/// Was the connection refused because of the options sent with it?
fn options_refused(e: &postgres::Error) -> bool {
    e.as_db_error()
        .is_some_and(|d| d.message().contains("startup parameter"))
}

impl Store {
    /// Open the database, creating it or bringing its schema up to date as
    /// needed. A copy of a SQLite database is written before its schema
    /// changes.
    #[cfg(test)]
    pub fn open(loc: &Location, opts: &Options) -> Result<Store, String> {
        Store::open_with(loc, opts, true)
    }

    /// `open`, with the copy before a schema change only if `copy` is set.
    pub fn open_with(loc: &Location, opts: &Options, copy: bool) -> Result<Store, String> {
        if let Location::Postgres(_) = loc {
            // The synchronous driver must not run on an async worker thread;
            // connecting and migrating on a plain thread is safe anywhere.
            let (loc, opts) = (
                loc.clone(),
                Options {
                    pool_size: opts.pool_size,
                    ca_file: opts.ca_file.clone(),
                },
            );
            return std::thread::spawn(move || Store::open_inner(&loc, &opts, copy))
                .join()
                .map_err(|_| "database connection thread panicked".to_string())?;
        }
        Store::open_inner(loc, opts, copy)
    }

    /// Open a SQLite database that exists, exactly as it is: nothing is
    /// created and its schema is not touched (`tripvex-server backup`).
    pub fn open_as_is(loc: &Location) -> Result<Store, String> {
        let Location::Sqlite(path) = loc else {
            return Err(PG_BACKUP.into());
        };
        let lock = lock_shared(path)?;
        let mut s = Store::from_sqlite(connect_as_is(Path::new(path))?);
        s._lock = lock.map(Arc::new);
        Ok(s)
    }

    pub fn from_sqlite(conn: rusqlite::Connection) -> Store {
        Store {
            inner: Arc::new(Inner::Sqlite(Mutex::new(conn))),
            written: Default::default(),
            room_file: None,
            no_temp: Default::default(),
            _lock: None,
        }
    }

    fn open_inner(loc: &Location, opts: &Options, copy: bool) -> Result<Store, String> {
        let (mut lock, mut room_file) = (None, None);
        let inner = match loc {
            Location::Sqlite(path) => {
                make_dir_of(path)?;
                lock = lock_shared(path)?;
                let conn = open_sqlite(path)?;
                // (Its own idea of the path: that has no links left, which
                // could lead to another disk.)
                if let Some(real) = conn.path().filter(|_| !in_memory(path)) {
                    room_file = Some(PathBuf::from(format!("{}-room", real)));
                }
                Inner::Sqlite(Mutex::new(conn))
            }
            Location::Postgres(url) => {
                let mut cfg: postgres::Config =
                    url.parse().map_err(|e| format!("database_url: {}", e))?;
                // A database that stops answering must not hang the server.
                if cfg.get_connect_timeout().is_none() {
                    cfg.connect_timeout(Duration::from_secs(5));
                }
                cfg.tcp_user_timeout(Duration::from_secs(30));
                if cfg.get_options().is_none() {
                    let plain = cfg.clone();
                    cfg.options(
                        "-c lock_timeout=20000 -c idle_in_transaction_session_timeout=60000",
                    );
                    // Connection poolers (PgBouncer) refuse such options.
                    // (Not waiting longer than the pool itself would.)
                    let (probe, tls) = (cfg.clone(), pg_tls(opts.ca_file.as_deref())?);
                    let (tx, rx) = std::sync::mpsc::channel();
                    std::thread::spawn(move || {
                        let e = probe.connect(tls).err();
                        let _ = tx.send(e.is_some_and(|e| options_refused(&e)));
                    });
                    if rx.recv_timeout(Duration::from_secs(10)).unwrap_or(false) {
                        crate::warn!(
                            "the database (a connection pooler?) takes no session options: set lock_timeout for the role itself, see OPERATIONS.md"
                        );
                        cfg = plain;
                    }
                }
                let era = Arc::new(PgEra::default());
                let mgr = PgManager {
                    connections: PgConnections::new(cfg, pg_tls(opts.ca_file.as_deref())?),
                    era: era.clone(),
                };
                let pool = r2d2::Pool::builder()
                    .max_size(opts.pool_size.max(1))
                    .min_idle(Some(opts.pool_size.clamp(1, 4)))
                    .connection_timeout(Duration::from_secs(10))
                    // A broken connection is detected and dropped on return;
                    // skipping the per-checkout probe saves a round trip.
                    .test_on_check_out(false)
                    .build(mgr)
                    .map_err(|e| {
                        format!("cannot connect to PostgreSQL ({}): {}", loc.redacted(), e)
                    })?;
                Inner::Postgres(PgPool(Some(pool), era))
            }
        };
        let s = Store {
            inner: Arc::new(inner),
            written: Default::default(),
            room_file,
            no_temp: Default::default(),
            _lock: lock.map(Arc::new),
        };
        s.migrate(loc, copy)?;
        Ok(s)
    }

    /// Bring the schema up to date, with a way back.
    fn migrate(&self, loc: &Location, copy: bool) -> Result<(), String> {
        let latest = crate::migrations::LATEST;
        let old = self.tx(schema_version)?.filter(|v| *v < latest);
        let Some(old) = old else {
            // New, up to date, or (refused there) from a newer release.
            return crate::migrations::run(self);
        };
        let (Inner::Sqlite(m), Location::Sqlite(path)) = (&*self.inner, loc) else {
            crate::warn!(
                "upgrading the database schema from version {} to {}: going back to an older tripvex-server needs a pg_dump (or snapshot) taken before this",
                old, latest
            );
            return crate::migrations::run(self);
        };
        let mut made = None;
        if copy && !in_memory(path) {
            let conn = m.lock().unwrap_or_else(|p| p.into_inner());
            let to = crate::restore::copy_before_migration(&conn, Path::new(path), old).map_err(|e| {
                format!(
                    "the database has to be upgraded from schema version {} to {}, but the copy to go back to could not be written, so nothing was changed: {}. Make room for a second copy of the database next to it; or take a backup elsewhere and set server.copy_before_migration = false",
                    old, latest, e
                )
            })?;
            crate::info!(
                "upgrading the database schema from version {} to {}; a copy from before is in {}",
                old,
                latest,
                to.display()
            );
            made = Some(to);
        }
        let done = crate::migrations::run(self);
        if let Some(to) = made {
            // Nothing changed, so the copy is of no use; a service that is
            // started again and again must not fill the disk.
            if done.is_err() && self.tx(schema_version) == Ok(Some(old)) {
                let _ = std::fs::remove_file(&to);
            }
        }
        done
    }

    /// A fresh, empty database for a test: in-memory SQLite, or a new
    /// PostgreSQL database when TRIPVEX_TEST_POSTGRES_URL is set (CI runs
    /// the whole suite both ways).
    #[cfg(test)]
    pub fn memory() -> Store {
        Store::open(
            &test_location(),
            &Options {
                pool_size: 4,
                ca_file: None,
            },
        )
        .unwrap()
    }

    /// In-memory SQLite regardless of the environment.
    #[cfg(test)]
    pub fn sqlite_memory() -> Store {
        Store::open(
            &Location::Sqlite(":memory:".into()),
            &Options {
                pool_size: 1,
                ca_file: None,
            },
        )
        .unwrap()
    }

    /// Make a SQLite database refuse writes, as a read-only file system does.
    #[cfg(test)]
    pub fn set_read_only(&self, on: bool) {
        if let Inner::Sqlite(m) = &*self.inner {
            let c = m.lock().unwrap();
            c.pragma_update(None, "query_only", on).unwrap();
        }
        *self.written.lock().unwrap() = None;
    }

    pub fn dialect(&self) -> Dialect {
        match &*self.inner {
            Inner::Sqlite(_) => Dialect::Sqlite,
            Inner::Postgres(_) => Dialect::Postgres,
        }
    }

    /// Run `f` in a transaction. PostgreSQL serialisation failures and
    /// deadlocks are retried (the closure must therefore be repeatable).
    pub fn tx<T, F>(&self, mut f: F) -> Result<T, String>
    where
        F: FnMut(&mut dyn Tx) -> Result<T, String>,
    {
        match &*self.inner {
            Inner::Sqlite(m) => {
                // A poisoned lock only means a thread panicked mid-query; the
                // transaction was rolled back, so keep serving.
                let mut conn = m.lock().unwrap_or_else(|p| p.into_inner());
                // Immediate: upgrading a read to a write fails at once (no
                // waiting) when another process, such as the CLI, wrote.
                let tx = conn
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .map_err(sqlite_err)?;
                let mut t = SqliteTx(tx);
                let out = f(&mut t)?;
                t.0.commit().map_err(sqlite_err)?;
                Ok(out)
            }
            Inner::Postgres(pool) => {
                let (mut attempt, mut dead) = (0, 0);
                loop {
                    let mut conn = pool.get()?;
                    let era = conn.era;
                    let (retry, read_only) = (AtomicBool::new(false), AtomicBool::new(false));
                    let tx = match conn.client.transaction() {
                        Ok(tx) => tx,
                        // Dead since it was last used (the database was
                        // restarted): nothing has happened yet, so take
                        // another one. All of the pool may be like this.
                        Err(e) if dead < 2 * pool.size() && pg::gone(&e) => {
                            dead += 1;
                            continue;
                        }
                        Err(e) => return Err(pg_err(e)),
                    };
                    attempt += 1;
                    let mut t = pg::PgTx {
                        tx,
                        retry: &retry,
                        read_only: &read_only,
                    };
                    match f(&mut t) {
                        Ok(v) => match t.tx.commit() {
                            Ok(()) => return Ok(v),
                            Err(e) => {
                                let code = e.code().cloned();
                                let retryable = code.is_some_and(|c| {
                                    c == postgres::error::SqlState::T_R_SERIALIZATION_FAILURE
                                });
                                if !retryable || attempt >= 3 {
                                    return Err(pg_err(e));
                                }
                            }
                        },
                        Err(e) => {
                            drop(t);
                            let other = read_only.load(Ordering::SeqCst) && pool.1.read_only(era);
                            if !(other || retry.load(Ordering::SeqCst)) || attempt >= 3 {
                                return Err(e);
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(20 * attempt));
                }
            }
        }
    }

    /// Does the database answer, and take writes? For `/readyz`: reading
    /// alone works on a full disk, a read-only file system or a PostgreSQL
    /// standby, where no incident could be stored. One small row is written,
    /// and the disk is asked for room, at most every ten seconds while that
    /// works.
    pub fn ping(&self) -> Result<(), String> {
        let last = *self.written.lock().unwrap_or_else(|p| p.into_inner());
        if last.is_some_and(|t| t.elapsed() < WRITE_CHECK_EVERY) {
            // It may have become a standby since, also while this waited.
            let writable = self.tx(|tx| match tx.dialect() {
                Dialect::Sqlite => tx.query("SELECT 1", p![]).map(|_| true),
                Dialect::Postgres => Ok(tx
                    .one("SELECT current_setting('transaction_read_only')", p![])?
                    .is_some_and(|r| r.text(0) == "off")),
            });
            if writable == Ok(true) {
                return Ok(());
            }
            // Ask by writing, now and until that works.
            *self.written.lock().unwrap_or_else(|p| p.into_inner()) = None;
            writable?;
        }
        let now = crate::clock::now();
        self.tx(|tx| {
            tx.exec(
                "INSERT INTO settings(key, value) VALUES('write_check', $1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                p![now.to_string()],
            )
        })?;
        self.room()?;
        *self.written.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
        Ok(())
    }

    /// Has the database's disk room for another incident? The small row does
    /// not tell: it replaces itself in space the database already has, and so
    /// succeeds for minutes on a full disk that refuses every incident.
    fn room(&self) -> Result<(), String> {
        match &*self.inner {
            Inner::Sqlite(_) => match &self.room_file {
                Some(f) => {
                    let r = room_for_file(f);
                    r.map_err(|e| format!("no room next to the database ({}): {}", f.display(), e))
                }
                None => Ok(()),
            },
            Inner::Postgres(_) => {
                let Err(e) = self.room_for_temp_file() else {
                    self.no_temp.store(false, Ordering::SeqCst);
                    return Ok(());
                };
                // Temporary files can be on another disk than the tables
                // (Aurora does that): only a table can tell then.
                self.room_for_table()
                    .map_err(|table| format!("{}; asked with a table: {}", e, table))?;
                if !self.no_temp.swap(true, Ordering::SeqCst) {
                    crate::warn!(
                        "PostgreSQL could not write a temporary file, but a table still has room, so incidents are stored. If it keeps temporary files on another disk, look whether that one is full: {}",
                        e
                    );
                }
                Ok(())
            }
        }
    }

    /// Room for a temporary file of PostgreSQL's own, where it keeps the
    /// database: new space every time (rows would get the space of deleted
    /// ones), without a lock or a trace, and PostgreSQL removes it even after
    /// a crash.
    fn room_for_temp_file(&self) -> Result<(), String> {
        self.tx(|tx| {
            // In kB, -1 without a limit. (PostgreSQL would refuse, and put
            // that in its log every time.)
            let limit = tx.one(
                "SELECT setting::bigint FROM pg_settings WHERE name = 'temp_file_limit'",
                p![],
            )?;
            let limit = limit.map_or(-1, |r| r.int(0));
            if (0..2 * ROOM as i64 / 1024).contains(&limit) {
                return Err(format!("temp_file_limit is only {} kB", limit));
            }
            tx.query(PG_SMALL_MEMORY, p![])?;
            tx.query(PG_ROOM, p![]).map(|_| ())
        })
    }

    /// Room for a new PostgreSQL table, which is never committed. Not for
    /// every check: each one leaves dead rows in the system catalogs.
    fn room_for_table(&self) -> Result<(), String> {
        let mut fits = false;
        let undone = self.tx(|tx| {
            fits = false;
            tx.batch(PG_ROOM_TABLE)?;
            fits = true;
            Err("only a trial".into())
        });
        if fits {
            return Ok(());
        }
        undone
    }

    /// Online copy of a SQLite database (`tripvex-server backup`).
    pub fn backup_to(&self, dest: &Path) -> Result<(), String> {
        match &*self.inner {
            Inner::Sqlite(m) => {
                let conn = m.lock().unwrap_or_else(|p| p.into_inner());
                crate::restore::copy_database(&conn, dest)
            }
            Inner::Postgres(_) => Err(PG_BACKUP.into()),
        }
    }
}

/// For this transaction: little memory, so that `PG_ROOM` goes to a file, and
/// that file on the database's own disk.
const PG_SMALL_MEMORY: &str =
    "SELECT set_config('work_mem', '64kB', true), set_config('temp_tablespaces', '', true)";
/// Writes a little more than `ROOM` bytes: 14 a row. (The comment is for who
/// finds it in PostgreSQL's log.)
const PG_ROOM: &str =
    "SELECT /* tripvex: has the disk room? */ COUNT(*) FROM generate_series(1, 80000)";
/// As much in a table, 36 bytes a row, without a temporary file. The name is
/// this connection's own: two servers must not wait for each other.
const PG_ROOM_TABLE: &str = "DO $$ BEGIN
    PERFORM set_config('work_mem', '16MB', true);
    EXECUTE format('CREATE UNLOGGED TABLE tripvex_room_%s AS SELECT g FROM generate_series(1, 30000) g', pg_backend_pid());
END $$";

/// Write `ROOM` bytes to a new file and remove it. (Not synced: a full disk
/// refuses the write itself, and this way it need not reach the disk.)
fn room_for_file(path: &Path) -> std::io::Result<()> {
    use std::io::Write;
    // One left behind by a server that was killed.
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = std::fs::File::create_new(path)?;
    let written = f.write_all(&vec![0x5a; ROOM]);
    drop(f);
    let removed = std::fs::remove_file(path);
    written.and(removed)
}

const PG_BACKUP: &str =
    "backups of a PostgreSQL database are taken with pg_dump or your provider's snapshots";

/// The schema version of a Tripvex database, None for an empty one. Changes
/// nothing.
pub fn schema_version(tx: &mut dyn Tx) -> Result<Option<i64>, String> {
    let count = match tx.dialect() {
        Dialect::Sqlite => "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = $1",
        Dialect::Postgres => {
            "SELECT COUNT(*) FROM pg_tables WHERE schemaname = current_schema() AND tablename = $1"
        }
    };
    let has = |tx: &mut dyn Tx, table: &str| {
        Ok::<_, String>(tx.one(count, p![table])?.is_some_and(|r| r.int(0) > 0))
    };
    if !has(tx, "incidents")? || !has(tx, "agents")? {
        return Ok(None);
    }
    // (Release 0.1 did not record a version.)
    if !has(tx, "schema_migrations")? {
        return Ok(Some(1));
    }
    let v = tx.one(
        "SELECT COALESCE(MAX(version), 1) FROM schema_migrations",
        p![],
    )?;
    Ok(v.map(|r| r.int(0)))
}

/// No file that could be copied or locked.
pub fn in_memory(path: &str) -> bool {
    path == ":memory:" || path.starts_with("file:")
}

fn lock_shared(path: &str) -> Result<Option<crate::restore::Held>, String> {
    if in_memory(path) {
        return Ok(None);
    }
    let file = match crate::restore::lock_file(Path::new(path)) {
        Ok(f) => f,
        // No reason not to serve: a restore also asks SQLite itself.
        Err(e) => {
            crate::warn!("cannot open the lock file next to {}: {}", path, e);
            return Ok(None);
        }
    };
    match file.try_lock_shared() {
        Ok(()) => {
            let held = crate::restore::Held(file);
            crate::restore::undo_interrupted(Path::new(path))?;
            Ok(Some(held))
        }
        Err(std::fs::TryLockError::WouldBlock) => Err(format!(
            "{} is being restored: try again when `tripvex-server restore` is done",
            path
        )),
        Err(std::fs::TryLockError::Error(e)) => {
            crate::warn!("cannot lock {}: {}", path, e);
            Ok(None)
        }
    }
}

fn make_dir_of(path: &str) -> Result<(), String> {
    match Path::new(path).parent() {
        Some(dir) if !in_memory(path) && !dir.as_os_str().is_empty() => {
            std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {}", dir.display(), e))
        }
        _ => Ok(()),
    }
}

/// A connection to a database file that exists; no setting is changed.
pub fn connect_as_is(path: &Path) -> Result<rusqlite::Connection, String> {
    use rusqlite::OpenFlags;
    let flags = OpenFlags::default() - OpenFlags::SQLITE_OPEN_CREATE;
    let conn = rusqlite::Connection::open_with_flags(path, flags)
        .map_err(|e| format!("open {}: {}", path.display(), e))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(sqlite_err)?;
    Ok(conn)
}

fn open_sqlite(path: &str) -> Result<rusqlite::Connection, String> {
    let conn = if path == ":memory:" {
        rusqlite::Connection::open_in_memory().map_err(sqlite_err)?
    } else {
        rusqlite::Connection::open(path).map_err(|e| format!("open {}: {}", path, e))?
    };
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(sqlite_err)?;
    // journal_mode returns a row, so it cannot go through execute_batch.
    let _mode: String = conn
        .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
        .map_err(sqlite_err)?;
    conn.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;")
        .map_err(sqlite_err)?;
    conn.set_prepared_statement_cache_capacity(128);
    Ok(conn)
}

/// Where a test's database lives (see `Store::memory`).
#[cfg(test)]
pub fn test_location() -> Location {
    match std::env::var("TRIPVEX_TEST_POSTGRES_URL") {
        Ok(admin) if !admin.trim().is_empty() => {
            let name = format!("tvx_test_{}", &crate::util::random_token().unwrap()[..16]);
            let (admin2, name2) = (admin.clone(), name.clone());
            std::thread::spawn(move || {
                let mut c = postgres::Client::connect(&admin2, postgres::NoTls)
                    .expect("connect to TRIPVEX_TEST_POSTGRES_URL");
                // What earlier runs left behind would fill the disk in time.
                // (One still in use is not dropped.)
                static CLEAN: std::sync::Once = std::sync::Once::new();
                CLEAN.call_once(|| {
                    let old = "SELECT datname FROM pg_database WHERE datname LIKE 'tvx_test_%'";
                    for r in c.query(old, &[]).unwrap_or_default() {
                        let name: String = r.get(0);
                        let _ = c.batch_execute(&format!("DROP DATABASE IF EXISTS {}", name));
                    }
                });
                c.batch_execute(&format!("CREATE DATABASE {}", name2))
                    .unwrap();
            })
            .join()
            .unwrap();
            // Swap the database name in the URL.
            let (head, query) = match admin.split_once('?') {
                Some((h, q)) => (h.to_string(), format!("?{}", q)),
                None => (admin.clone(), String::new()),
            };
            let base = head.rsplit_once('/').map_or(head.as_str(), |(b, _)| b);
            Location::Postgres(format!("{}/{}{}", base, name, query))
        }
        _ => Location::Sqlite(":memory:".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A throwaway self-signed CA, only for parsing.
    const TEST_CA: &str = "-----BEGIN CERTIFICATE-----\nMIIBajCCARCgAwIBAgIUAYzJeU5twHGGLVtJGZH7yqADlJMwCgYIKoZIzj0EAwIw\nGjEYMBYGA1UEAwwPVHJpcHZleCB0ZXN0IENBMCAXDTI2MTIxNDAwMjQyMFoYDzIx\nMjYxMTIwMDAyNDIwWjAaMRgwFgYDVQQDDA9UcmlwdmV4IHRlc3QgQ0EwWTATBgcq\nhkjOPQIBBggqhkjOPQMBBwNCAATepHNVxT6g8IRNHJZwvZATlvMRCTpHLDNu7v03\nM6dZqJ/jlxg0RKVXHU9nYPqwzzlc4S0RmVWd8e9HEkWDDwZaozIwMDAdBgNVHQ4E\nFgQU9WeVXOuLsd0nfv6rx5Te4RMDTvEwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjO\nPQQDAgNIADBFAiA4KKRfrETIGcMcOG0n52v+Jk/QmFLqWeYye7/P8aYbMwIhAL74\n54RrW0VO2CVwfQwUUYRf52sCb4MxcKRFEyhiJtEU\n-----END CERTIFICATE-----";
    const TEST_PUBKEY: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE3qRzVcU+oPCETRyWcL2QE5bzEQk6
Rywzbu79NzOnWaif45cYNESlVx1PZ2D6sM85XOEtEZlVnfHvRxJFgw8GWg==
-----END PUBLIC KEY-----";

    #[test]
    fn db_ca_file_reads_certificates_and_skips_other_blocks() {
        let dir = std::env::temp_dir().join(format!("tvx-pg-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mixed = dir.join("mixed.pem");
        std::fs::write(&mixed, format!("{TEST_PUBKEY}\n{TEST_CA}\n")).unwrap();
        assert!(pg_tls(Some(&mixed)).is_ok());

        let pubkey_only = dir.join("pubkey.pem");
        std::fs::write(&pubkey_only, TEST_PUBKEY).unwrap();
        let err = pg_tls(Some(&pubkey_only)).err().unwrap();
        assert!(err.contains("no certificates found"), "{err}");

        assert!(pg_tls(Some(&dir.join("missing.pem"))).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn placeholders_and_locations() {
        assert_eq!(
            sqlite_sql("a = $1 AND b = $12 OR c = '$'"),
            "a = ?1 AND b = ?12 OR c = '$'"
        );
        assert_eq!(
            Location::parse("sqlite:///var/lib/x.db").unwrap(),
            Location::Sqlite("/var/lib/x.db".into())
        );
        assert_eq!(
            Location::parse("sqlite::memory:").unwrap(),
            Location::Sqlite(":memory:".into())
        );
        assert!(Location::parse("mysql://x").is_err());
        let pg =
            Location::parse("postgres://tripvex:s3cret@db:5432/tripvex?sslmode=require").unwrap();
        assert_eq!(
            pg.redacted(),
            "postgres://tripvex:***@db:5432/tripvex?sslmode=require"
        );
        assert!(!pg.redacted().contains("s3cret"));
        let q = Location::parse("postgres://db/tv?user=u&password=s3cret").unwrap();
        assert!(!q.redacted().contains("s3cret"));
        let at = Location::parse("postgres://u:p@ss@db/tv").unwrap();
        assert!(!at.redacted().contains("ss@"), "{}", at.redacted());
    }

    #[test]
    fn a_connection_that_became_read_only_is_replaced() {
        let e = PgEra::default();
        assert!(e.read_only(0), "worth another try, on a new connection");
        assert!(e.read_only(0), "another connection from before");
        assert!(!e.read_only(1), "the new one too: the database itself is");
        assert_eq!(e.now.load(Ordering::SeqCst), 1);
        // On a real PostgreSQL, if there is one.
        let s = Store::memory();
        if s.dialect() != Dialect::Postgres {
            return;
        }
        // (From a plain thread, as everywhere.)
        s.ping().unwrap();
        let writes = || {
            *s.written.lock().unwrap() = None;
            s.ping()
        };
        for _ in 0..8 {
            s.tx(|tx| tx.batch("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY"))
                .unwrap();
        }
        writes().unwrap();
    }

    /// After the database was restarted, or a firewall dropped idle
    /// connections, nobody gets an error for each one left in the pool.
    #[test]
    fn dead_connections_are_replaced_unnoticed() {
        let s = Store::memory();
        if s.dialect() != Dialect::Postgres {
            return;
        }
        s.tx(|tx| {
            tx.query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                 WHERE datname = current_database() AND pid <> pg_backend_pid()",
                p![],
            )
        })
        .unwrap();
        // (One inside the other, so that each of the pool is used.)
        fn each(s: &Store, left: usize) -> Result<(), String> {
            s.tx(|tx| {
                tx.query("SELECT 1", p![])?;
                if left > 1 {
                    each(s, left - 1)?;
                }
                Ok(())
            })
        }
        assert_eq!(each(&s, 4), Ok(()));
    }

    /// Run `f` on each of the pool's connections (one inside the other).
    fn on_each(s: &Store, left: usize, f: &dyn Fn(&mut dyn Tx) -> Result<(), String>) {
        s.tx(|tx| {
            if left > 1 {
                on_each(s, left - 1, f);
            }
            f(tx)
        })
        .unwrap();
    }

    /// The server is ready only if the database's disk has room, and asks for
    /// new space: rows go into the space of deleted ones, also when the disk
    /// is full. (`scripts/full-disk-e2e.sh` fills real disks.)
    #[test]
    fn a_postgresql_disk_is_asked_for_new_space() {
        let s = Store::memory();
        if s.dialect() != Dialect::Postgres {
            return;
        }
        s.ping().unwrap();
        let plan = s
            .tx(|tx| {
                tx.query(PG_SMALL_MEMORY, p![])?;
                tx.query(&format!("EXPLAIN (ANALYZE, BUFFERS) {}", PG_ROOM), p![])
            })
            .unwrap();
        let plan: Vec<String> = plan.iter().map(|r| r.text(0)).collect();
        // "Buffers: temp read=130 written=130", in blocks of 8 kB.
        let written: usize = plan
            .iter()
            .find_map(|l| l.split_once("temp ")?.1.split_once("written="))
            .and_then(|(_, n)| n.split(' ').next()?.parse().ok())
            .unwrap_or(0);
        assert!(written * 8192 >= ROOM, "{} blocks: {:?}", written, plan);

        // A limit on temporary files is no full disk: a table is asked then.
        on_each(&s, 4, &|tx| tx.batch("SET temp_file_limit = '100kB'"));
        let refused = s.tx(|tx| {
            tx.query(PG_SMALL_MEMORY, p![])?;
            tx.query(PG_ROOM, p![])
        });
        let e = refused.err().unwrap();
        assert!(e.contains("(SQLSTATE 53400)"), "{e}");
        assert_eq!(s.room(), Ok(()));
        // The second opinion, which needs no temporary file, leaves nothing.
        assert_eq!(s.room_for_table(), Ok(()));
        let left = s.tx(|tx| {
            tx.one(
                "SELECT COUNT(*) FROM pg_class WHERE relname LIKE 'tripvex_room%'",
                p![],
            )
        });
        assert_eq!(left.unwrap().unwrap().int(0), 0);
        on_each(&s, 4, &|tx| tx.batch("SET search_path = ''"));
        // (No schema for a table: the same as no room for one.)
        let e = s.room().err().unwrap();
        assert!(e.contains("temp_file_limit is only 100 kB"), "{e}");
        assert!(e.contains("(SQLSTATE 3F000)"), "{e}");
    }

    /// The log must say what PostgreSQL said ("No space left on device"),
    /// but not repeat what was in the row.
    #[test]
    fn a_postgresql_error_says_what_happened() {
        let s = Store::memory();
        if s.dialect() != Dialect::Postgres {
            return;
        }
        let twice = s.tx(|tx| {
            let sql = "INSERT INTO settings(key, value) VALUES('of-the-row', '1')";
            tx.exec(sql, p![])?;
            tx.exec(sql, p![])
        });
        let e = twice.err().unwrap();
        assert!(e.starts_with("database: duplicate key value"), "{e}");
        assert!(e.contains("(SQLSTATE 23505)"), "{e}");
        assert!(!e.contains("of-the-row"), "{e}");
        // Nobody listens there.
        let gone = Location::parse("postgres://u:s3cret@127.0.0.1:1/db?connect_timeout=1").unwrap();
        let options = Options {
            pool_size: 1,
            ca_file: None,
        };
        let e = Store::open(&gone, &options).err().unwrap();
        assert!(e.to_lowercase().contains("connection refused"), "{e}");
        assert!(!e.contains("s3cret"), "{e}");
    }

    #[test]
    fn a_sqlite_disk_is_asked_for_room_where_the_database_is() {
        let dir = std::env::temp_dir().join(format!("tvx-room-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("disk")).unwrap();
        std::fs::File::create(dir.join("disk/t.db")).unwrap();
        // The database is reached through a link, as from a small system disk.
        std::os::unix::fs::symlink(dir.join("disk/t.db"), dir.join("link.db")).unwrap();
        let loc = Location::Sqlite(dir.join("link.db").to_string_lossy().into_owned());
        let options = Options {
            pool_size: 1,
            ca_file: None,
        };
        let s = Store::open(&loc, &options).unwrap();
        let asked = || {
            *s.written.lock().unwrap() = None;
            s.ping()
        };
        let file = dir.join("disk/t.db-room");
        // One that a killed server left behind is no obstacle.
        std::fs::write(&file, "x").unwrap();
        assert_eq!(asked(), Ok(()));
        assert!(!file.exists());
        assert!(!dir.join("link.db-room").exists());
        // No file can be written there.
        std::fs::create_dir(&file).unwrap();
        let e = asked().unwrap_err();
        assert!(e.contains("no room next to the database"), "{e}");
        assert!(asked().is_err(), "asked again until it works");
        std::fs::remove_dir(&file).unwrap();
        assert_eq!(asked(), Ok(()));
        drop(s);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn values_round_trip() {
        let s = Store::sqlite_memory();
        let rows = s
            .tx(|tx| {
                tx.batch("CREATE TABLE t(a INTEGER, b TEXT, c INTEGER)")?;
                tx.exec("INSERT INTO t VALUES($1, $2, $3)", p![7i64, "x", true])?;
                tx.exec(
                    "INSERT INTO t VALUES($1, $2, $3)",
                    p![8i64, None::<String>, false],
                )?;
                tx.query("SELECT a, b, c FROM t ORDER BY a", p![])
            })
            .unwrap();
        assert_eq!(rows[0].int(0), 7);
        assert_eq!(rows[0].text(1), "x");
        assert!(rows[0].boolean(2));
        assert_eq!(rows[1].text(1), "");
        assert!(!rows[1].boolean(2));
        // A failed closure rolls back.
        let _ = s.tx(|tx| {
            tx.exec("INSERT INTO t VALUES(9, 'y', 0)", p![])?;
            Err::<(), _>("boom".to_string())
        });
        let n = s.tx(|tx| tx.query("SELECT COUNT(*) FROM t", p![])).unwrap();
        assert_eq!(n[0].int(0), 2);
    }
}
