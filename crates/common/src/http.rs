//! A deliberately tiny blocking HTTP/1.1 client.
//!
//! The agent must be one static binary that runs on very old systems, so this
//! avoids async runtimes and large HTTP stacks. It does exactly what Tripvex
//! needs: send one request with `Connection: close` and read the reply.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_RESPONSE: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq)]
pub struct Url {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_url(u: &str) -> Result<Url, String> {
    let (https, rest) = if let Some(r) = u.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = u.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!(
            "unsupported url '{}' (need http:// or https://)",
            u
        ));
    };
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
        Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
        None => (rest, "/".to_string()),
    };
    if authority.contains('@') {
        return Err("credentials in urls are not supported".into());
    }
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let end = r.find(']').ok_or("bad ipv6 literal")?;
        let host = r[..end].to_string();
        let port = match r[end + 1..].strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| "bad port")?,
            None => default_port,
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().map_err(|_| "bad port")?),
            None => (authority.to_string(), default_port),
        }
    };
    if host.is_empty() {
        return Err("empty host".into());
    }
    Ok(Url {
        https,
        host,
        port,
        path,
    })
}

#[derive(Debug, Clone)]
pub struct Response {
    /// The address that answered (the proxy's, when there is one).
    pub peer: Option<IpAddr>,
    pub status: u16,
    pub body: String,
    /// The `Retry-After` header as sent, if any.
    pub retry_after: Option<String>,
}

impl Response {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

#[derive(Clone)]
pub struct HttpClient {
    timeout: Duration,
    /// The part of `timeout` in which the server has to be there (`with_reach`).
    reach: Duration,
    /// Set once the server is there (`note_reached`).
    reached: Option<Arc<AtomicBool>>,
    #[cfg(feature = "tls")]
    tls: std::sync::Arc<rustls::ClientConfig>,
    proxy: Option<Proxy>,
}

/// An HTTP proxy: HTTPS goes through it with CONNECT (end-to-end TLS, the
/// proxy sees only the host name), plain HTTP as absolute-URI requests.
#[derive(Clone, Debug, PartialEq)]
pub struct Proxy {
    pub host: String,
    pub port: u16,
    /// Value for Proxy-Authorization, from user:password in the URL.
    pub auth: Option<String>,
}

impl Proxy {
    pub fn parse(u: &str) -> Result<Proxy, String> {
        let rest = u
            .strip_prefix("http://")
            .ok_or("proxy url must start with http://")?;
        let authority = rest.split('/').next().unwrap_or("");
        let (creds, hostport) = match authority.rsplit_once('@') {
            Some((c, h)) => (Some(c), h),
            None => (None, authority),
        };
        let p = parse_url(&format!("http://{}/", hostport))?;
        Ok(Proxy {
            host: p.host,
            port: p.port,
            auth: creds.map(|c| format!("Basic {}", base64(c.as_bytes()))),
        })
    }
}

/// Standard base64 (for Proxy-Authorization).
pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

impl HttpClient {
    /// `ca_file`: optional PEM bundle trusted in addition to the built-in
    /// public roots (use it for a self-signed Tripvex server certificate).
    pub fn new(ca_file: Option<&Path>, timeout: Duration) -> Result<HttpClient, String> {
        #[cfg(feature = "tls")]
        {
            Ok(HttpClient {
                timeout,
                reach: timeout,
                reached: None,
                tls: tls_config(ca_file)?,
                proxy: None,
            })
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = ca_file;
            Ok(HttpClient {
                timeout,
                reach: timeout,
                reached: None,
                proxy: None,
            })
        }
    }

    /// The same client with another per-request timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> HttpClient {
        self.timeout = timeout;
        self.reach = timeout;
        self
    }

    /// Give up a server that is not there after this long: no connection to
    /// it, or (with https) no finished TLS handshake. One that is there still
    /// has the whole timeout for its answer.
    pub fn with_reach(mut self, reach: Duration) -> HttpClient {
        self.reach = reach.min(self.timeout);
        self
    }

    /// Set `flag` when a server turns out to be there, whatever becomes of the
    /// request: one that was reached and gave no answer is not one that is slow
    /// to reach.
    pub fn note_reached(mut self, flag: &Arc<AtomicBool>) -> HttpClient {
        self.reached = Some(flag.clone());
        self
    }

    fn is_reached(&self) {
        if let Some(f) = &self.reached {
            f.store(true, Ordering::Relaxed);
        }
    }

    /// Send every request through an HTTP proxy ("http://[user:pass@]host:port").
    pub fn with_proxy(mut self, proxy: &str) -> Result<HttpClient, String> {
        self.proxy = Some(Proxy::parse(proxy)?);
        Ok(self)
    }

    pub fn post_json(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<Response, String> {
        let mut h = vec![("Content-Type".to_string(), "application/json".to_string())];
        h.extend_from_slice(headers);
        self.request("POST", url, &h, body)
    }

    pub fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<Response, String> {
        let u = parse_url(url)?;
        // (Name resolution comes on top: it can take as long as a timeout when
        // DNS is gone, and what then helps is that the last known addresses
        // are asked.)
        let (tcp, deadline, reach) = match &self.proxy {
            Some(p) => connect(&p.host, p.port, self.timeout, self.reach)
                .map_err(|e| format!("proxy {}:{}: {}", p.host, p.port, e))?,
            None => connect(&u.host, u.port, self.timeout, self.reach)?,
        };
        let peer = tcp.peer_addr().ok().map(|a| a.ip());
        let mut tcp = Bounded {
            tcp,
            deadline: reach,
        };
        if let (Some(p), true) = (&self.proxy, u.https) {
            tunnel(&mut tcp, p, &u.host, u.port)?;
        }
        let host_hdr = if (u.https && u.port == 443) || (!u.https && u.port == 80) {
            u.host.clone()
        } else if u.host.contains(':') {
            format!("[{}]:{}", u.host, u.port)
        } else {
            format!("{}:{}", u.host, u.port)
        };
        // Through a proxy, plain HTTP uses the absolute URI.
        let target = match (&self.proxy, u.https) {
            (Some(_), false) => format!("http://{}{}", host_hdr, u.path),
            _ => u.path.clone(),
        };
        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: tripvex/{}\r\nAccept: */*\r\nConnection: close\r\nContent-Length: {}\r\n",
            method,
            target,
            host_hdr,
            env!("CARGO_PKG_VERSION"),
            body.len()
        );
        for (k, v) in headers {
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
                return Err("header contains a line break".into());
            }
            req.push_str(&format!("{}: {}\r\n", k, v));
        }
        if let (Some(p), false) = (&self.proxy, u.https) {
            if let Some(a) = &p.auth {
                req.push_str(&format!("Proxy-Authorization: {}\r\n", a));
            }
        }
        req.push_str("\r\n");
        let mut bytes = req.into_bytes();
        bytes.extend_from_slice(body);

        if u.https {
            #[cfg(feature = "tls")]
            {
                let name = rustls::pki_types::ServerName::try_from(u.host.clone())
                    .map_err(|e| format!("bad tls server name: {}", e))?;
                let mut conn = rustls::ClientConnection::new(self.tls.clone(), name)
                    .map_err(|e| format!("tls: {}", e))?;
                // The handshake alone. A frozen server's machine still takes
                // the connection; only this shows that somebody is there. (It
                // also returns when a read ran into the socket's timeout.)
                while conn.is_handshaking() {
                    conn.complete_io(&mut tcp)
                        .map_err(|e| format!("tls: {}", e))?;
                }
                self.is_reached();
                tcp.deadline = deadline;
                let mut s = rustls::StreamOwned::new(conn, tcp);
                return exchange(&mut s, &bytes, deadline).map(|r| Response { peer, ..r });
            }
            #[cfg(not(feature = "tls"))]
            return Err("this build has no TLS support".into());
        }
        self.is_reached();
        tcp.deadline = deadline;
        exchange(&mut tcp, &bytes, deadline).map(|r| Response { peer, ..r })
    }
}

/// Last successful resolution per host. When DNS stops answering (for
/// example after the agent isolated the host from the network) the client
/// keeps reaching the server at its last known addresses.
type ResolveCache = HashMap<(String, u16), Resolved>;

struct Resolved {
    addrs: Vec<SocketAddr>,
    /// When name resolution last failed (no need to wait for it every time).
    failed: Option<Instant>,
}

/// How long the last known addresses are used without asking DNS again.
const DNS_RETRY: Duration = Duration::from_secs(60);

static RESOLVED: Mutex<Option<ResolveCache>> = Mutex::new(None);

/// Addresses of a host, remembering the last good answer for when name
/// resolution stops working (an isolated host has no DNS).
pub fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    resolve_with(host, port, |h, p| {
        (h, p)
            .to_socket_addrs()
            .map(|a| a.collect())
            .map_err(|e| e.to_string())
    })
}

fn resolve_with(
    host: &str,
    port: u16,
    lookup: impl Fn(&str, u16) -> Result<Vec<SocketAddr>, String>,
) -> Result<Vec<SocketAddr>, String> {
    let key = (host.to_string(), port);
    if let Some(r) = RESOLVED
        .lock()
        .ok()
        .as_ref()
        .and_then(|g| g.as_ref()?.get(&key))
    {
        if r.failed.is_some_and(|t| t.elapsed() < DNS_RETRY) {
            return Ok(r.addrs.clone());
        }
    }
    let found = lookup(host, port);
    let mut g = RESOLVED.lock().map_err(|e| e.to_string())?;
    let m = g.get_or_insert_with(HashMap::new);
    match found {
        Ok(addrs) => {
            if !addrs.is_empty() {
                let r = Resolved {
                    addrs: addrs.clone(),
                    failed: None,
                };
                m.insert(key, r);
            }
            Ok(addrs)
        }
        Err(e) => match m.get_mut(&key) {
            Some(r) => {
                r.failed = Some(Instant::now());
                Ok(r.addrs.clone())
            }
            None => Err(format!("resolve {}: {}", host, e)),
        },
    }
}

/// Addresses a host had before (kept across restarts by the caller), for
/// when it cannot be resolved now. Never replaces a real answer.
pub fn remember(host: &str, port: u16, ips: &[IpAddr]) {
    if ips.is_empty() {
        return;
    }
    if let Ok(mut g) = RESOLVED.lock() {
        g.get_or_insert_with(HashMap::new)
            .entry((host.to_string(), port))
            .or_insert_with(|| Resolved {
                addrs: ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect(),
                failed: None,
            });
    }
}

/// A server that is there takes a connection within this, also when a packet
/// got lost on the way (it is sent again after a second; by a kernel older than
/// 3.1 after three).
pub const REACH: Duration = Duration::from_secs(2);

/// Time for one address when `n` are still to be tried: a dead one must
/// leave enough for the rest.
fn share(left: Duration, n: usize) -> Duration {
    left / n.max(1) as u32
}

/// Time to reach a host with `n` addresses: a name with a dead one (IPv6 that
/// leads nowhere, say) must not get less for the one that works.
fn reach_all(reach: Duration, n: usize, timeout: Duration) -> Duration {
    reach.saturating_mul(n as u32).min(timeout)
}

/// A connection to the host, until when its answer has to be there, and until
/// when the rest of the connection (a proxy's tunnel, the TLS handshake): `reach`
/// for each address. Both from when the name was resolved.
fn connect(
    host: &str,
    port: u16,
    timeout: Duration,
    reach: Duration,
) -> Result<(TcpStream, Instant, Instant), String> {
    let addrs = resolve(host, port)?;
    let mut last = format!("no addresses for {}", host);
    // One budget for all addresses: a firewall that silently drops packets
    // must cost one timeout, not one per address.
    let (start, total) = (Instant::now(), addrs.len());
    let deadline = start + reach_all(reach, total, timeout);
    for (i, a) in addrs.into_iter().enumerate() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&a, share(left, total - i)) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                let _ = s.set_nodelay(true);
                return Ok((s, start + timeout, deadline));
            }
            Err(e) => last = format!("connect {}: {}", a, e),
        }
    }
    Err(last)
}

/// The connection of one request, held to the request's deadline. The
/// socket's own timeouts start again with every read and write, so a peer
/// that sends or takes a byte at a time (in the TLS handshake, or while the
/// request is written) could otherwise keep a request, and whoever waits for
/// it, busy for as long as it likes.
struct Bounded {
    tcp: TcpStream,
    deadline: Instant,
}

impl Bounded {
    /// The time left to wait for the peer.
    fn left(&self) -> std::io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            // Not WouldBlock, which the TLS layer takes for "try again".
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(left)
    }

    /// One write. The socket's timeout cannot hold it to the deadline: on
    /// some systems (macOS, for one) it starts again, inside a single
    /// blocking write, each time the peer takes a little. So nothing waits
    /// in the write itself; the wait for room is here.
    fn put(
        &mut self,
        mut write: impl FnMut(&mut TcpStream) -> std::io::Result<usize>,
    ) -> std::io::Result<usize> {
        self.tcp.set_nonblocking(true)?;
        let mut pause = Duration::from_millis(1);
        let done = loop {
            let left = match self.left() {
                Ok(left) => left,
                Err(late) => break Err(late),
            };
            match write(&mut self.tcp) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(pause.min(left));
                    pause = (pause * 2).min(Duration::from_millis(20));
                }
                done => break done,
            }
        };
        self.tcp.set_nonblocking(false)?;
        done
    }
}

impl Read for Bounded {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // A read returns with the first bytes, so its timeout does hold it.
        // Should it not be set (macOS refuses once the peer has reset the
        // connection), the earlier, longer one stays in force.
        let _ = self.tcp.set_read_timeout(Some(self.left()?));
        self.tcp.read(buf)
    }
}

impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.put(|tcp| tcp.write(buf))
    }

    fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
        self.put(|tcp| tcp.write_vectored(bufs))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// Open a CONNECT tunnel to host:port through the proxy.
fn tunnel(tcp: &mut Bounded, p: &Proxy, host: &str, port: u16) -> Result<(), String> {
    let authority = if host.contains(':') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    };
    let mut req = format!("CONNECT {a} HTTP/1.1\r\nHost: {a}\r\n", a = authority);
    if let Some(a) = &p.auth {
        req.push_str(&format!("Proxy-Authorization: {}\r\n", a));
    }
    req.push_str("\r\n");
    tcp.write_all(req.as_bytes())
        .map_err(|e| format!("proxy write: {}", e))?;
    // Read the proxy's answer byte by byte: nothing past its header may be
    // consumed, the TLS handshake follows directly.
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if Instant::now() > tcp.deadline || head.len() > 8192 {
            return Err("proxy did not answer the CONNECT".into());
        }
        match tcp.read(&mut b) {
            Ok(0) => return Err("proxy closed the connection".into()),
            Ok(_) => head.push(b[0]),
            // A signal came in. The deadline above still holds.
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("proxy read: {}", e)),
        }
    }
    let line = String::from_utf8_lossy(&head);
    let status = line.split_whitespace().nth(1).unwrap_or("");
    if status != "200" {
        return Err(format!(
            "proxy refused the tunnel to {} (HTTP {})",
            authority,
            if status.is_empty() { "?" } else { status }
        ));
    }
    Ok(())
}

fn exchange<S: Read + Write>(s: &mut S, req: &[u8], deadline: Instant) -> Result<Response, String> {
    s.write_all(req).map_err(|e| format!("write: {}", e))?;
    s.flush().map_err(|e| format!("write: {}", e))?;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        if complete(&buf) || buf.len() > MAX_RESPONSE {
            break;
        }
        if Instant::now() > deadline {
            if buf.is_empty() {
                return Err("timed out waiting for response".into());
            }
            break;
        }
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            // A signal arrived during the read: nothing is wrong with the
            // connection. The deadline above still ends the wait.
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            // A peer closing without TLS close_notify is fine once we have data.
            Err(e) => {
                if buf.is_empty() {
                    return Err(format!("read: {}", e));
                }
                break;
            }
        }
    }
    parse_response(&buf)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim())
        } else {
            None
        }
    })
}

/// True once `buf` holds a whole response (when that can be known early).
fn complete(buf: &[u8]) -> bool {
    let Some(end) = find(buf, b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..end]);
    let body = &buf[end + 4..];
    if header(&head, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        return body.ends_with(b"0\r\n\r\n");
    }
    match header(&head, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        Some(n) => body.len() >= n,
        None => false,
    }
}

fn parse_response(buf: &[u8]) -> Result<Response, String> {
    let end = find(buf, b"\r\n\r\n").ok_or("malformed http response")?;
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or("malformed http status line")?;
    let mut body = buf[end + 4..].to_vec();
    if header(&head, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        body = dechunk(&body);
    } else if let Some(n) = header(&head, "content-length").and_then(|v| v.parse::<usize>().ok()) {
        body.truncate(n);
    }
    Ok(Response {
        peer: None,
        status,
        body: String::from_utf8_lossy(&body).to_string(),
        retry_after: header(&head, "retry-after").map(str::to_string),
    })
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(i) = find(b, b"\r\n") {
        let line = String::from_utf8_lossy(&b[..i]);
        let size =
            usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        b = &b[i + 2..];
        if size == 0 || b.len() < size {
            out.extend_from_slice(&b[..size.min(b.len())]);
            break;
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size..];
        if b.starts_with(b"\r\n") {
            b = &b[2..];
        }
    }
    out
}

#[cfg(feature = "tls")]
fn tls_config(ca_file: Option<&Path>) -> Result<std::sync::Arc<rustls::ClientConfig>, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(p) = ca_file {
        let mut n = 0;
        for cert in CertificateDer::pem_file_iter(p)
            .map_err(|e| format!("ca_file {}: {}", p.display(), e))?
        {
            let cert = cert.map_err(|e| format!("ca_file {}: {}", p.display(), e))?;
            roots
                .add(cert)
                .map_err(|e| format!("ca_file {}: {}", p.display(), e))?;
            n += 1;
        }
        if n == 0 {
            return Err(format!("ca_file {}: no certificates found", p.display()));
        }
    }
    let cfg = crate::tls::client_config_builder()
        .map_err(|e| format!("tls: {}", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(std::sync::Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxies() {
        let p = Proxy::parse("http://user:p%40ss@proxy.internal:3128").unwrap();
        assert_eq!((p.host.as_str(), p.port), ("proxy.internal", 3128));
        assert_eq!(p.auth.as_deref(), Some("Basic dXNlcjpwJTQwc3M="));
        assert!(Proxy::parse("http://proxy:8080").unwrap().auth.is_none());
        assert!(Proxy::parse("socks5://proxy:1080").is_err());
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
    }

    #[test]
    fn an_interrupted_read_is_tried_again() {
        // Fails once with EINTR, then answers.
        struct Interrupted(bool, &'static [u8]);
        impl Read for Interrupted {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !std::mem::replace(&mut self.0, true) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                self.1.read(buf)
            }
        }
        impl Write for Interrupted {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut s = Interrupted(false, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            exchange(&mut s, b"GET / HTTP/1.1\r\n\r\n", deadline)
                .unwrap()
                .status,
            200
        );
    }

    #[test]
    fn known_addresses_outlive_dns() {
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let down = |_: &str, _: u16| Err::<Vec<SocketAddr>, String>("no DNS".into());
        assert!(resolve_with("tvx-a.test", 443, down).is_err());
        remember("tvx-a.test", 443, &[ip]);
        let got = resolve_with("tvx-a.test", 443, down).unwrap();
        assert_eq!(got, [SocketAddr::new(ip, 443)]);
        // Not asked again at once: each attempt would wait for a timeout.
        let calls = std::cell::Cell::new(0);
        let counting = |_: &str, _: u16| {
            calls.set(calls.get() + 1);
            Err::<Vec<SocketAddr>, String>("no DNS".into())
        };
        assert!(resolve_with("tvx-a.test", 443, counting).is_ok());
        assert_eq!(calls.get(), 0);
        // A real answer is never replaced by a remembered one.
        let real = SocketAddr::new("192.0.2.8".parse().unwrap(), 443);
        let up = move |_: &str, _: u16| Ok::<_, String>(vec![real]);
        assert_eq!(resolve_with("tvx-b.test", 443, up).unwrap(), [real]);
        remember("tvx-b.test", 443, &[ip]);
        assert_eq!(resolve_with("tvx-b.test", 443, down).unwrap(), [real]);
    }

    #[test]
    fn a_dead_address_leaves_time_for_the_others() {
        let t = Duration::from_secs(10);
        assert_eq!(share(t, 2), Duration::from_secs(5));
        assert_eq!(share(t, 1), t);
        // In a hurry: each has as long as a single one would have.
        assert_eq!(reach_all(REACH, 1, t), REACH);
        assert_eq!(share(reach_all(REACH, 2, t), 2), REACH);
        assert_eq!(reach_all(REACH, 16, t), t);
        assert_eq!(reach_all(t, 2, t), t);
    }

    /// A loopback peer for one connection: runs `step` on it every 50 ms,
    /// for ten seconds unless the client goes away or the test ends first
    /// (the sender is dropped).
    fn slow_peer(
        mut step: impl FnMut(&mut TcpStream) -> bool + Send + 'static,
    ) -> (
        u16,
        std::sync::mpsc::Sender<()>,
        std::thread::JoinHandle<()>,
    ) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let peer = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
            for _ in 0..200 {
                let wait = stopped.recv_timeout(Duration::from_millis(50));
                if !step(&mut s) || wait != Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                    break;
                }
            }
        });
        (port, stop, peer)
    }

    #[test]
    fn a_peer_that_takes_the_request_slowly_cannot_outlast_the_deadline() {
        // Every write gets a little further, which starts the socket's own
        // timeout again: only the deadline ends the request.
        let (port, stop, peer) = slow_peer(|s| {
            let mut some = [0u8; 65536];
            matches!(s.read(&mut some), Ok(n) if n > 0)
        });
        let client = HttpClient::new(None, Duration::from_millis(500)).unwrap();
        let body = vec![0u8; 32 << 20];
        let start = Instant::now();
        let r = client.request("POST", &format!("http://127.0.0.1:{}/", port), &[], &body);
        let took = start.elapsed();
        let e = r.unwrap_err();
        assert!(!e.starts_with("connect"), "{}", e);
        assert!(took < Duration::from_secs(5), "gave up after {:?}", took);
        drop(stop);
        peer.join().unwrap();
    }

    #[cfg(feature = "tls")]
    #[test]
    fn a_trickled_tls_handshake_cannot_outlast_the_deadline() {
        // The start of a TLS record that never ends, a byte at a time: no
        // certificate is needed to keep a handshake waiting.
        let mut record = [0x16u8, 3, 3, 0x10, 0]
            .into_iter()
            .chain(std::iter::repeat(0));
        let (port, stop, peer) = slow_peer(move |s| s.write_all(&[record.next().unwrap()]).is_ok());
        let client = HttpClient::new(None, Duration::from_millis(500)).unwrap();
        let start = Instant::now();
        let r = client.request("POST", &format!("https://127.0.0.1:{}/", port), &[], b"{}");
        let took = start.elapsed();
        let e = r.unwrap_err();
        assert!(e.starts_with("tls: "), "{}", e);
        assert!(took < Duration::from_secs(5), "gave up after {:?}", took);
        drop(stop);
        peer.join().unwrap();
    }

    /// A server that is not there costs `reach`, not the whole timeout. (Its
    /// machine takes the connection: that is not yet the server.)
    #[cfg(feature = "tls")]
    #[test]
    fn a_frozen_server_is_given_up_early() {
        let frozen = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = frozen.local_addr().unwrap().port();
        let client = HttpClient::new(None, Duration::from_secs(30))
            .unwrap()
            .with_reach(Duration::from_millis(300));
        let start = Instant::now();
        let direct = client.request("POST", &format!("https://127.0.0.1:{}/", port), &[], b"{}");
        assert!(direct.unwrap_err().starts_with("tls: "));
        // The same through a proxy that does not get through to it.
        let proxied = client
            .clone()
            .with_proxy(&format!("http://127.0.0.1:{}", port))
            .unwrap()
            .request("POST", "https://tripvex.example.com/", &[], b"{}");
        assert!(proxied.unwrap_err().starts_with("proxy read: "));
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    /// One that is there may take its time to answer.
    #[test]
    fn a_slow_answer_has_the_whole_timeout() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let peer = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut some = [0u8; 4096];
            let _ = s.read(&mut some);
            std::thread::sleep(Duration::from_millis(900));
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        });
        let client = HttpClient::new(None, Duration::from_secs(20))
            .unwrap()
            .with_reach(Duration::from_millis(300));
        let r = client.request("POST", &url, &[], b"{}").unwrap();
        assert_eq!(r.status, 200);
        peer.join().unwrap();
        assert_eq!(
            client.with_timeout(Duration::from_secs(1)).reach,
            Duration::from_secs(1),
            "a new timeout is a new start"
        );
    }

    #[test]
    fn urls() {
        let u = parse_url("https://example.com/a/b?c=1").unwrap();
        assert_eq!(
            (u.https, u.host.as_str(), u.port, u.path.as_str()),
            (true, "example.com", 443, "/a/b?c=1")
        );
        let u = parse_url("http://10.0.0.1:8080").unwrap();
        assert_eq!(
            (u.https, u.host.as_str(), u.port, u.path.as_str()),
            (false, "10.0.0.1", 8080, "/")
        );
        let u = parse_url("http://[::1]:9000/x").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("::1", 9000, "/x")
        );
        assert!(parse_url("ftp://x").is_err());
        assert!(parse_url("http://user:pw@host/").is_err());
    }

    #[test]
    fn responses() {
        let r =
            parse_response(b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\nokEXTRA").unwrap();
        assert_eq!((r.status, r.body.as_str()), (202, "ok"));
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert!(complete(raw));
        let r = parse_response(raw).unwrap();
        assert_eq!(r.body, "Wikipedia");
        assert!(!complete(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab"));
    }
}
