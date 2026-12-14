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

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
}

type Pool =
    r2d2::Pool<r2d2_postgres::PostgresConnectionManager<tokio_postgres_rustls::MakeRustlsConnect>>;

/// Owns the PostgreSQL pool. Each connection of the synchronous driver
/// carries a small runtime of its own, which must never be dropped on an
/// async worker thread (tokio panics), so the pool is always dropped on a
/// plain thread.
struct PgPool(Option<Pool>);

impl PgPool {
    fn pool(&self) -> &Pool {
        self.0
            .as_ref()
            .unwrap_or_else(|| unreachable!("pool is only taken on drop"))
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
            }
            format!("database: {}", e)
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
    let _ = rustls::crypto::ring::default_provider().install_default();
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
    let cfg = rustls::ClientConfig::builder()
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
    pub fn open(loc: &Location, opts: &Options) -> Result<Store, String> {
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
            return std::thread::spawn(move || Store::open_inner(&loc, &opts))
                .join()
                .map_err(|_| "database connection thread panicked".to_string())?;
        }
        Store::open_inner(loc, opts)
    }

    fn open_inner(loc: &Location, opts: &Options) -> Result<Store, String> {
        let inner = match loc {
            Location::Sqlite(path) => Inner::Sqlite(Mutex::new(open_sqlite(path)?)),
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
                let mgr = r2d2_postgres::PostgresConnectionManager::new(
                    cfg,
                    pg_tls(opts.ca_file.as_deref())?,
                );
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
                Inner::Postgres(PgPool(Some(pool)))
            }
        };
        let s = Store {
            inner: Arc::new(inner),
        };
        crate::migrations::run(&s)?;
        Ok(s)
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
                let pool = pool.pool();
                let mut attempt = 0;
                loop {
                    attempt += 1;
                    let mut client = pool
                        .get()
                        .map_err(|e| format!("database: no connection available: {}", e))?;
                    let retry = AtomicBool::new(false);
                    let tx = client
                        .transaction()
                        .map_err(|e| format!("database: {}", e))?;
                    let mut t = pg::PgTx { tx, retry: &retry };
                    match f(&mut t) {
                        Ok(v) => match t.tx.commit() {
                            Ok(()) => return Ok(v),
                            Err(e) => {
                                let code = e.code().cloned();
                                let retryable = code.is_some_and(|c| {
                                    c == postgres::error::SqlState::T_R_SERIALIZATION_FAILURE
                                });
                                if !retryable || attempt >= 3 {
                                    return Err(format!("database: {}", e));
                                }
                            }
                        },
                        Err(e) => {
                            drop(t);
                            if !retry.load(Ordering::SeqCst) || attempt >= 3 {
                                return Err(e);
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(20 * attempt));
                }
            }
        }
    }

    /// Cheap liveness probe for `/readyz`.
    pub fn ping(&self) -> Result<(), String> {
        self.tx(|tx| tx.query("SELECT 1", p![]).map(|_| ()))
    }

    /// Online copy of a SQLite database (`tripvex-server backup`).
    pub fn backup_to(&self, dest: &Path) -> Result<(), String> {
        match &*self.inner {
            Inner::Sqlite(m) => {
                if dest.exists() {
                    return Err(format!("{} already exists", dest.display()));
                }
                let conn = m.lock().unwrap_or_else(|p| p.into_inner());
                conn.execute("VACUUM INTO ?1", [dest.to_string_lossy()])
                    .map_err(sqlite_err)?;
                Ok(())
            }
            Inner::Postgres(_) => Err(
                "backups of a PostgreSQL database are taken with pg_dump or your provider's snapshots"
                    .into(),
            ),
        }
    }
}

fn open_sqlite(path: &str) -> Result<rusqlite::Connection, String> {
    let conn = if path == ":memory:" {
        rusqlite::Connection::open_in_memory().map_err(sqlite_err)?
    } else {
        if let Some(dir) = Path::new(path).parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir)
                    .map_err(|e| format!("create {}: {}", dir.display(), e))?;
            }
        }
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
