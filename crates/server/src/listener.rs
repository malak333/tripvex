//! The TCP side of the server: who may hold a connection, and for how long.
//!
//! Anyone who can reach the port can open connections without a token, and
//! every one costs a file descriptor. So:
//!
//! * a new connection has `header_timeout_secs` for its TLS handshake and
//!   first request header together;
//! * between requests it is closed after `idle_timeout_secs`, counted from
//!   the end of the last request, so neither a header sent a byte at a time
//!   nor HTTP/2 pings prolong it;
//! * at most `max_connections` are open in all, and
//!   `max_connections_per_address` from one address (IPv6: one /64).
//!   Connections over a cap are closed at once.
//!
//! While a request is being handled, `request_timeout_secs` is the limit.
//! Trusted proxies carry many clients over few long-lived connections: they
//! are exempt from the cap per address and may keep connections unused.

use crate::config::{cidr_contains, ServerCfg};
use axum_server::accept::Accept;
use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use axum_server::{Handle, Server};
use std::collections::HashMap;
use std::future::{ready, Future, Ready};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;

/// Trusted proxies may keep a connection unused this long (load balancers
/// reuse theirs for up to ten minutes and count on the server not to hang up).
const PROXY_IDLE: Duration = Duration::from_secs(650);

/// A client that stopped reading in the middle of an answer.
const WRITE_LIMIT: Duration = Duration::from_secs(300);

/// File descriptors kept for everything but clients: the database, notifier
/// deliveries, identity providers, log and certificate files.
const FD_RESERVE: usize = 512;

/// The most memory a connection may fill with a request header, before anyone
/// knows who is asking (hyper's default is 400 KiB, which makes gigabytes of
/// the connections one address may open).
const MAX_HEADER: usize = 64 * 1024;

/// Requests at once on one HTTP/2 connection, for the same reason: each takes
/// memory, and the caps count connections. (hyper's default is 200.)
const MAX_STREAMS: u32 = 16;

/// How often refused connections are logged at most.
const LOG_EVERY: Duration = Duration::from_secs(60);

pub struct Connections {
    max: usize,
    per_address: usize,
    header: Duration,
    idle: Duration,
    proxies: Vec<(IpAddr, u8)>,
    open: Mutex<Open>,
    refused_total: AtomicU64,
    refused_address: AtomicU64,
    slow: AtomicU64,
}

#[derive(Default)]
struct Open {
    total: usize,
    by_address: HashMap<IpAddr, usize>,
    logged: Option<Instant>,
    unlogged: u64,
}

/// What `max_connections` really is, given the process's descriptor limit.
fn fit(max: usize, fd_limit: Option<usize>, other: usize) -> usize {
    let Some(fds) = fd_limit else { return max };
    let room = fds.saturating_sub(FD_RESERVE + other).max(fds / 2).max(1);
    max.min(room)
}

/// The cap per address, when `max` had to be lowered: still not all of it, or
/// one machine could keep everyone else out.
fn fit_address(per_address: usize, max: usize, wanted: usize) -> usize {
    if max < wanted {
        per_address.min((max / 2).max(1))
    } else {
        per_address
    }
}

/// The soft limit on open files (Linux; elsewhere it is not checked).
fn fd_limit() -> Option<usize> {
    let text = std::fs::read_to_string("/proc/self/limits").ok()?;
    let line = text.lines().find(|l| l.starts_with("Max open files"))?;
    line.split_whitespace().nth(3)?.parse().ok()
}

impl Connections {
    pub fn new(cfg: &ServerCfg) -> Arc<Connections> {
        let other = cfg.db_pool_size as usize + cfg.delivery_concurrency;
        let max = fit(cfg.max_connections, fd_limit(), other);
        let per_address = fit_address(cfg.max_connections_per_address, max, cfg.max_connections);
        if max < cfg.max_connections {
            crate::warn!(
                "this process may only open {} files: accepting at most {} connections instead of max_connections = {}, and {} from one address (raise LimitNOFILE in the service unit)",
                fd_limit().unwrap_or(0),
                max,
                cfg.max_connections,
                per_address
            );
        }
        Arc::new(Connections {
            max,
            per_address,
            header: Duration::from_secs(cfg.header_timeout_secs),
            idle: Duration::from_secs(cfg.idle_timeout_secs),
            proxies: cfg.proxies.clone(),
            open: Default::default(),
            refused_total: AtomicU64::new(0),
            refused_address: AtomicU64::new(0),
            slow: AtomicU64::new(0),
        })
    }

    fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<Permit> {
        let ip = ip.to_canonical();
        let proxy = self.proxies.iter().any(|n| cidr_contains(n, &ip));
        let key = crate::util::network(ip);
        let mut g = self.open.lock().unwrap_or_else(|p| p.into_inner());
        let mine = g.by_address.get(&key).copied().unwrap_or(0);
        let why = if g.total >= self.max {
            self.refused_total.fetch_add(1, Ordering::Relaxed);
            format!("{} connections are open (max_connections)", g.total)
        } else if !proxy && mine >= self.per_address {
            self.refused_address.fetch_add(1, Ordering::Relaxed);
            format!(
                "that address already has {} open (max_connections_per_address; a proxy or load balancer belongs in trusted_proxies)",
                mine
            )
        } else {
            g.total += 1;
            *g.by_address.entry(key).or_insert(0) += 1;
            return Some(Permit {
                all: self.clone(),
                key,
                proxy,
            });
        };
        g.unlogged += 1;
        if g.logged.is_none_or(|t| t.elapsed() >= LOG_EVERY) {
            let n = std::mem::take(&mut g.unlogged);
            g.logged = Some(Instant::now());
            drop(g);
            crate::warn!(
                "refused {} connection(s) since the last such line, the latest from {}: {}",
                n,
                ip,
                why
            );
        }
        None
    }

    /// Accepting itself failed: out of file descriptors, most likely.
    fn accept_failed(&self, e: &io::Error) {
        let mut g = self.open.lock().unwrap_or_else(|p| p.into_inner());
        if g.logged.is_none_or(|t| t.elapsed() >= LOG_EVERY) {
            g.logged = Some(Instant::now());
            let total = g.total;
            drop(g);
            crate::error!(
                "cannot accept connections: {} ({} open; compare max_connections with LimitNOFILE)",
                e,
                total
            );
        }
    }

    /// This process's connection metrics, for the /metrics page.
    pub fn metrics(&self) -> String {
        let open = self.open.lock().unwrap_or_else(|p| p.into_inner()).total;
        format!(
            "# HELP tripvex_connections_open Client connections open on this server.\n# TYPE tripvex_connections_open gauge\ntripvex_connections_open {}\n\
             # HELP tripvex_connections_max Client connections this server accepts at once.\n# TYPE tripvex_connections_max gauge\ntripvex_connections_max {}\n\
             # HELP tripvex_connections_refused_total Connections closed at once because a cap was reached, since this server started.\n# TYPE tripvex_connections_refused_total counter\n\
             tripvex_connections_refused_total{{reason=\"total\"}} {}\ntripvex_connections_refused_total{{reason=\"address\"}} {}\n\
             # HELP tripvex_connections_slow_total Connections closed because no complete request arrived in time, since this server started.\n# TYPE tripvex_connections_slow_total counter\ntripvex_connections_slow_total {}\n",
            open,
            self.max,
            self.refused_total.load(Ordering::Relaxed),
            self.refused_address.load(Ordering::Relaxed),
            self.slow.load(Ordering::Relaxed),
        )
    }
}

/// One open connection's place under the caps.
struct Permit {
    all: Arc<Connections>,
    key: IpAddr,
    proxy: bool,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut g = self.all.open.lock().unwrap_or_else(|p| p.into_inner());
        g.total -= 1;
        if let Some(n) = g.by_address.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                g.by_address.remove(&self.key);
            }
        }
    }
}

/// What a connection is doing, shared by its stream and its service.
struct Activity(Mutex<Requests>);

struct Requests {
    running: usize,
    any: bool,
    /// When the connection opened, or its last request ended.
    since: Instant,
}

impl Activity {
    fn begin(self: &Arc<Self>) -> Running {
        let mut g = self.0.lock().unwrap_or_else(|p| p.into_inner());
        g.running += 1;
        g.any = true;
        Running(self.clone())
    }
}

struct Running(Arc<Activity>);

impl Drop for Running {
    fn drop(&mut self) {
        let mut g = self.0 .0.lock().unwrap_or_else(|p| p.into_inner());
        g.running -= 1;
        g.since = Instant::now();
    }
}

/// Counts the requests of one connection.
#[derive(Clone)]
pub struct Tracked<S> {
    inner: S,
    activity: Arc<Activity>,
}

impl<S, R> tower::Service<R> for Tracked<S>
where
    S: tower::Service<R>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: R) -> Self::Future {
        let running = self.activity.begin();
        let answer = self.inner.call(req);
        Box::pin(async move {
            let _running = running;
            answer.await
        })
    }
}

/// The accepted socket: gives its place back when dropped, and fails once
/// the client has taken too long.
pub struct Guarded {
    io: TcpStream,
    activity: Arc<Activity>,
    timer: Pin<Box<tokio::time::Sleep>>,
    /// The client is not reading what it is being sent.
    write_blocked: bool,
    permit: Permit,
}

impl Guarded {
    /// Called whenever the socket has nothing to do. True once it is over.
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        let all = &self.permit.all;
        loop {
            let now = Instant::now();
            let (deadline, first) = {
                let g = self.activity.0.lock().unwrap_or_else(|p| p.into_inner());
                let limit = match (self.permit.proxy, g.any) {
                    (true, _) => all.idle.max(PROXY_IDLE),
                    (false, false) => all.header,
                    (false, true) if self.write_blocked => all.idle.max(WRITE_LIMIT),
                    (false, true) => all.idle,
                };
                ((g.running == 0).then(|| g.since + limit), !g.any)
            };
            let wake = match deadline {
                Some(d) if d <= now => {
                    if first {
                        all.slow.fetch_add(1, Ordering::Relaxed);
                    }
                    return true;
                }
                Some(d) => d,
                // A request is running: look again later.
                None if self.timer.deadline() > now => self.timer.deadline(),
                None => now + all.idle,
            };
            if self.timer.deadline() != wake {
                self.timer.as_mut().reset(wake);
            }
            if self.timer.as_mut().poll(cx).is_pending() {
                return false;
            }
        }
    }

    fn pending<T>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        if self.expired(cx) {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        Poll::Pending
    }

    fn wrote(
        &mut self,
        r: Poll<io::Result<usize>>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        self.write_blocked = r.is_pending();
        match r {
            Poll::Pending => self.pending(cx),
            r => r,
        }
    }
}

impl AsyncRead for Guarded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.io).poll_read(cx, buf) {
            Poll::Pending => self.pending(cx),
            r => r,
        }
    }
}

impl AsyncWrite for Guarded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write(cx, buf);
        self.wrote(r, cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.wrote(r, cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Lets a connection in, or closes it (before any TLS work).
#[derive(Clone)]
struct Gate(Arc<Connections>);

impl<S> Accept<TcpStream, S> for Gate {
    type Stream = Guarded;
    type Service = Tracked<S>;
    type Future = Ready<io::Result<(Guarded, Tracked<S>)>>;

    fn accept(&self, io: TcpStream, service: S) -> Self::Future {
        let permit = match io.peer_addr() {
            Ok(peer) => self.0.admit(peer.ip()),
            Err(e) => return ready(Err(e)),
        };
        let Some(permit) = permit else {
            return ready(Err(io::Error::other("over the connection limit")));
        };
        let activity = Arc::new(Activity(Mutex::new(Requests {
            running: 0,
            any: false,
            since: Instant::now(),
        })));
        ready(Ok((
            Guarded {
                io,
                activity: activity.clone(),
                timer: Box::pin(tokio::time::sleep(self.0.header)),
                write_blocked: false,
                permit,
            },
            Tracked {
                inner: service,
                activity,
            },
        )))
    }
}

/// Serve `app` until `handle` says to stop.
pub async fn serve(
    listener: TcpListener,
    tls: Option<RustlsConfig>,
    all: Arc<Connections>,
    app: axum::Router,
    handle: Handle<SocketAddr>,
) -> io::Result<()> {
    let service = app.into_make_service_with_connect_info::<SocketAddr>();
    let gate = Gate(all.clone());
    let header = all.header;
    // (Failed handshakes have an address: port scans, not worth a line.)
    let on_error = move |peer: Option<&SocketAddr>, e: &io::Error| {
        if peer.is_none() {
            all.accept_failed(e);
        }
    };
    let mut server = Server::from_listener(listener)
        .handle(handle)
        .accept_error_handler(on_error);
    server.http_builder().http1().max_buf_size(MAX_HEADER);
    match tls {
        Some(tls) => {
            let tls = RustlsAcceptor::new(tls)
                .handshake_timeout(header)
                .acceptor(gate);
            let mut server = server.acceptor(tls);
            // Notices a peer that vanished in the middle of a request.
            server
                .http_builder()
                .http2()
                .max_concurrent_streams(MAX_STREAMS)
                .keep_alive_interval(Some(Duration::from_secs(30)))
                .keep_alive_timeout(Duration::from_secs(20));
            server.serve(service).await
        }
        // Without TLS nobody negotiates HTTP/2.
        None => server.acceptor(gate).http1_only().serve(service).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A throwaway CA and a certificate for "localhost", only for these tests.
    const CA: &str = "-----BEGIN CERTIFICATE-----
MIIBaTCCARCgAwIBAgIUHoJtnJ7aRUXDAghSLHoD2jAyZQQwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPVHJpcHZleCB0ZXN0IENBMCAXDTI2MTIyNzE0NDQyMloYDzIx
MjYxMjAzMTQ0NDIyWjAaMRgwFgYDVQQDDA9UcmlwdmV4IHRlc3QgQ0EwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAASMLD1njGdfHQASZC9nllFABjYu37L1XZdnaUhf
XMSVXI3iawxOIU+VZQXgvm+Udk9As89/Ht6vyKUzh4EdeOKxozIwMDAdBgNVHQ4E
FgQUt/zSYRCXop+zNnwHTVt+CUmvgUYwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjO
PQQDAgNHADBEAiAcvOEJaMfcPZV+MeR1mFPwFZ2jYECilfuOy2PrsVc0fAIgbkzM
YFkjrpc7J6pMI4CgSMJhfZgD7RgpuzrorI8ddhU=
-----END CERTIFICATE-----";
    const CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBqjCCAVCgAwIBAgIUAZgqyNC2w7OnJPN4QY3saYeGSKgwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPVHJpcHZleCB0ZXN0IENBMCAXDTI2MTIyNzE0NDQyMloYDzIx
MjYxMjAzMTQ0NDIyWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAATApFehKoahK9Z3Y3Xokaq3lPWPGePkPYXKNK09zN1OXtxE
gC+I1ClIS0LeLLa/CrSK6e8cfe1oqhU007C5KLkPo3gwdjAUBgNVHREEDTALggls
b2NhbGhvc3QwEwYDVR0lBAwwCgYIKwYBBQUHAwEwCQYDVR0TBAIwADAdBgNVHQ4E
FgQUSjhuhvwEPoJ86mMzztqt8D/b1VIwHwYDVR0jBBgwFoAUt/zSYRCXop+zNnwH
TVt+CUmvgUYwCgYIKoZIzj0EAwIDSAAwRQIgOM1flM76JuCgTYiPJRLW2Q5vaqeH
CgkM+KG9tQuXLCwCIQDuTN3fF25ACLMniZOfAMM+CEKmxyQTyqdgMiQ0Ybhvvg==
-----END CERTIFICATE-----";
    const KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJXMqYcf2Rb91qAYb
LInzI69w3lkTF5JOffP2WfjFN9+hRANCAATApFehKoahK9Z3Y3Xokaq3lPWPGePk
PYXKNK09zN1OXtxEgC+I1ClIS0LeLLa/CrSK6e8cfe1oqhU007C5KLkP
-----END PRIVATE KEY-----";

    fn limits(max: usize, per_address: usize, header_ms: u64, idle_ms: u64) -> Connections {
        Connections {
            max,
            per_address,
            header: Duration::from_millis(header_ms),
            idle: Duration::from_millis(idle_ms),
            proxies: Vec::new(),
            open: Default::default(),
            refused_total: AtomicU64::new(0),
            refused_address: AtomicU64::new(0),
            slow: AtomicU64::new(0),
        }
    }

    struct Running {
        addr: SocketAddr,
        all: Arc<Connections>,
        handle: Handle<SocketAddr>,
        task: tokio::task::JoinHandle<io::Result<()>>,
    }

    async fn start(all: Connections, tls: bool) -> Running {
        let app = axum::Router::new()
            .route("/", get(|| async { "hello" }))
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(900)).await;
                    "slow"
                }),
            )
            .route("/big", get(|| async { "x".repeat(8 * 1024 * 1024) }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (all, handle) = (Arc::new(all), Handle::new());
        let tls = match tls {
            true => {
                tripvex_common::tls::install_default_provider();
                Some(
                    RustlsConfig::from_pem(CERT.into(), KEY.into())
                        .await
                        .unwrap(),
                )
            }
            false => None,
        };
        let task = tokio::spawn(serve(listener, tls, all.clone(), app, handle.clone()));
        Running {
            addr,
            all,
            handle,
            task,
        }
    }

    /// Send a request and read the answer up to `end`.
    async fn ask(c: &mut TcpStream, path: &str, end: &str) -> io::Result<String> {
        c.write_all(format!("GET {} HTTP/1.1\r\nHost: t\r\n\r\n", path).as_bytes())
            .await?;
        let mut got = Vec::new();
        while !got.ends_with(end.as_bytes()) {
            let mut b = [0u8; 4096];
            match c.read(&mut b).await? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                n => got.extend_from_slice(&b[..n]),
            }
        }
        Ok(String::from_utf8_lossy(&got).into_owned())
    }

    /// How long until the server hangs up. (Tests give the timeout that must
    /// not be the reason 60 s, so that they pass on a slow machine too.)
    async fn closed_after(c: &mut TcpStream) -> Duration {
        let at = Instant::now();
        let mut b = [0u8; 4096];
        let end = async { while matches!(c.read(&mut b).await, Ok(n) if n > 0) {} };
        tokio::time::timeout(Duration::from_secs(30), end)
            .await
            .expect("the server never closed the connection");
        at.elapsed()
    }

    fn open(r: &Running) -> usize {
        r.all.open.lock().unwrap().total
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn half_a_header_is_cut_off() {
        let r = start(limits(100, 100, 400, 60_000), false).await;
        let mut c = TcpStream::connect(r.addr).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nX-A: ")
            .await
            .unwrap();
        // Still sending, a byte at a time: that does not buy more time.
        let (mut rd, mut wr) = c.into_split();
        tokio::spawn(async move {
            while wr.write_all(b"a").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let mut b = [0u8; 100];
        let _ = tokio::time::timeout(Duration::from_secs(30), rd.read(&mut b))
            .await
            .expect("still open");
        // Nothing sent at all: the same.
        let mut silent = TcpStream::connect(r.addr).await.unwrap();
        closed_after(&mut silent).await;
        assert_eq!(r.all.slow.load(Ordering::Relaxed), 2);
    }

    /// What one connection can make the server keep in memory is limited, or
    /// the caps on connections would not protect it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connection_cannot_fill_the_memory() {
        // A header without end is refused long before its time is up.
        let r = start(limits(100, 100, 60_000, 60_000), false).await;
        let mut c = TcpStream::connect(r.addr).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n").await.unwrap();
        let line = format!("X-A: {}\r\n", "a".repeat(4000));
        for _ in 0..30 {
            // (Fails once the server has hung up.)
            let _ = c.write_all(line.as_bytes()).await;
        }
        closed_after(&mut c).await;
        // An ordinary large one is not.
        let mut c = TcpStream::connect(r.addr).await.unwrap();
        c.write_all(format!("GET / HTTP/1.1\r\n{}", line.repeat(8)).as_bytes())
            .await
            .unwrap();
        c.write_all(b"Host: t\r\n\r\n").await.unwrap();
        let mut b = [0u8; 15];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"HTTP/1.1 200 OK");

        // HTTP/2: the server says how many requests it takes at once.
        let r = start(limits(100, 100, 60_000, 60_000), true).await;
        let (addr, ca) = (r.addr, CA);
        let settings = tokio::task::spawn_blocking(move || http2_settings(addr, ca))
            .await
            .unwrap();
        let streams = settings.iter().find(|(id, _)| *id == 3).map(|s| s.1);
        assert_eq!(streams, Some(MAX_STREAMS), "{:?}", settings);
    }

    /// The settings an HTTP/2 server announces: (id, value).
    fn http2_settings(addr: SocketAddr, ca: &str) -> Vec<(u16, u32)> {
        use rustls::pki_types::{pem::PemObject, CertificateDer};
        use std::io::{Read, Write};
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca.as_bytes()).unwrap())
            .unwrap();
        let mut cfg = tripvex_common::tls::client_config_builder()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let name = "localhost".try_into().unwrap();
        let tls = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
        let tcp = std::net::TcpStream::connect(addr).unwrap();
        let mut c = rustls::StreamOwned::new(tls, tcp);
        // The preface, and settings of our own (none).
        c.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
            .unwrap();
        let mut head = [0u8; 9];
        c.read_exact(&mut head).unwrap();
        assert_eq!(head[3], 4, "a SETTINGS frame comes first");
        let mut body = vec![0u8; usize::from(head[1]) * 256 + usize::from(head[2])];
        c.read_exact(&mut body).unwrap();
        body.chunks(6)
            .map(|s| {
                let value = u32::from_be_bytes([s[2], s[3], s[4], s[5]]);
                (u16::from_be_bytes([s[0], s[1]]), value)
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn kept_alive_connections_work_until_they_are_idle() {
        let r = start(limits(100, 100, 2000, 3000), false).await;
        let mut c = TcpStream::connect(r.addr).await.unwrap();
        // Longer in all than either timeout, never idle for one.
        for _ in 0..4 {
            assert!(ask(&mut c, "/", "hello").await.unwrap().contains("200"));
            tokio::time::sleep(Duration::from_millis(900)).await;
        }
        // The next header sent slowly counts as idle too.
        c.write_all(b"GET / HT").await.unwrap();
        let took = closed_after(&mut c).await;
        // (The server's clock starts a little before this one.)
        assert!(took >= Duration::from_millis(1700), "{:?}", took);
        assert_eq!(r.all.slow.load(Ordering::Relaxed), 0);
        // A request may take longer than the idle time.
        let r = start(limits(100, 100, 60_000, 300), false).await;
        let mut c = TcpStream::connect(r.addr).await.unwrap();
        assert!(ask(&mut c, "/slow", "slow").await.is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_large_answer_read_slowly_is_not_cut_short() {
        let r = start(limits(100, 100, 60_000, 300), false).await;
        let mut c = TcpStream::connect(r.addr).await.unwrap();
        c.write_all(b"GET /big HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1000)).await;
        let mut all = Vec::new();
        c.read_to_end(&mut all).await.unwrap();
        assert!(all.len() > 8 * 1024 * 1024, "{}", all.len());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_cap_holds_and_a_proxy_is_still_served() {
        // Everyone in this test comes from 127.0.0.1.
        let r = start(limits(100, 3, 60_000, 60_000), false).await;
        let mut held = Vec::new();
        for _ in 0..3 {
            let mut c = TcpStream::connect(r.addr).await.unwrap();
            ask(&mut c, "/", "hello").await.unwrap();
            held.push(c);
        }
        for _ in 0..5 {
            let mut c = TcpStream::connect(r.addr).await.unwrap();
            closed_after(&mut c).await;
        }
        assert_eq!(open(&r), 3);
        assert_eq!(r.all.refused_address.load(Ordering::Relaxed), 5);
        assert!(r.all.metrics().contains("{reason=\"address\"} 5"));
        // Those let in still work, and one that leaves makes room.
        assert!(ask(&mut held[0], "/", "hello").await.is_ok());
        held.pop();
        for _ in 0..50 {
            if open(&r) == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut c = TcpStream::connect(r.addr).await.unwrap();
        assert!(ask(&mut c, "/", "hello").await.is_ok());

        // A trusted proxy is not held to the cap per address, only to the
        // total, and may keep a connection it does not use.
        let mut l = limits(4, 1, 200, 200);
        l.proxies = vec![("127.0.0.0".parse().unwrap(), 8)];
        let r = start(l, false).await;
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(TcpStream::connect(r.addr).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(ask(&mut held[0], "/", "hello").await.is_ok());
        let mut fifth = TcpStream::connect(r.addr).await.unwrap();
        closed_after(&mut fifth).await;
        assert_eq!(r.all.refused_total.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn one_address_at_its_cap_leaves_room_for_others() {
        let all = Arc::new(limits(100, 2, 1, 1));
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let _held = [
            all.admit(ip("203.0.113.1")).unwrap(),
            all.admit(ip("203.0.113.1")).unwrap(),
        ];
        assert!(all.admit(ip("203.0.113.1")).is_none());
        assert!(
            all.admit(ip("::ffff:203.0.113.1")).is_none(),
            "the same one"
        );
        assert!(all.admit(ip("203.0.113.2")).is_some());
        // One IPv6 customer has a whole /64 of addresses.
        let _six = [
            all.admit(ip("2001:db8::1")).unwrap(),
            all.admit(ip("2001:db8::2")).unwrap(),
        ];
        assert!(all.admit(ip("2001:db8::3")).is_none());
        assert!(all.admit(ip("2001:db8:0:1::1")).is_some());
        drop(_held);
        drop(_six);
        let g = all.open.lock().unwrap();
        assert_eq!((g.total, g.by_address.len()), (0, 0));
    }

    #[test]
    fn descriptors_are_left_for_everything_else() {
        assert_eq!(fit(32_768, None, 48), 32_768);
        assert_eq!(fit(32_768, Some(65_536), 48), 32_768);
        assert_eq!(fit(100_000, Some(65_536), 48), 65_536 - 512 - 48);
        assert_eq!(fit(32_768, Some(1024), 48), 512);
        // One address does not get all of what is left; what the config says
        // counts when it fits.
        assert_eq!(fit_address(4096, 512, 32_768), 256);
        assert_eq!(fit_address(100, 512, 32_768), 100);
        assert_eq!(fit_address(4096, 32_768, 32_768), 4096);
        assert_eq!(fit_address(500, 500, 500), 500);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stopping_lets_running_requests_finish() {
        let r = start(limits(100, 100, 5000, 60_000), false).await;
        // An idle connection does not hold the server up.
        let mut idle = TcpStream::connect(r.addr).await.unwrap();
        ask(&mut idle, "/", "hello").await.unwrap();
        let mut busy = TcpStream::connect(r.addr).await.unwrap();
        let answer = tokio::spawn(async move { ask(&mut busy, "/slow", "slow").await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        r.handle.graceful_shutdown(Some(Duration::from_secs(50)));
        assert!(answer.await.unwrap().is_ok());
        let stopped = tokio::time::timeout(Duration::from_secs(30), r.task).await;
        stopped.expect("still waiting").unwrap().unwrap();
        assert_eq!(r.all.open.lock().unwrap().total, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_has_the_same_limits() {
        let r = start(limits(3, 3, 800, 60_000), true).await;
        // Connected, but no handshake; and half of one.
        let mut silent = TcpStream::connect(r.addr).await.unwrap();
        closed_after(&mut silent).await;
        let mut half = TcpStream::connect(r.addr).await.unwrap();
        half.write_all(&[0x16, 3, 1, 2, 0, 1]).await.unwrap();
        closed_after(&mut half).await;

        // A real client is served, also while others sit in the handshake.
        let r = start(limits(3, 3, 60_000, 60_000), true).await;
        let _waiting = [
            TcpStream::connect(r.addr).await.unwrap(),
            TcpStream::connect(r.addr).await.unwrap(),
        ];
        let url = format!("https://localhost:{}/", r.addr.port());
        let ca = std::env::temp_dir().join(format!("tvx-listener-{}.pem", std::process::id()));
        std::fs::write(&ca, CA).unwrap();
        let ca2 = ca.clone();
        let got = tokio::task::spawn_blocking(move || {
            tripvex_common::http::HttpClient::new(Some(&ca2), Duration::from_secs(30))
                .unwrap()
                .request("GET", &url, &[], b"")
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!((got.status, got.body.as_str()), (200, "hello"));
        let _ = std::fs::remove_file(ca);
    }
}
