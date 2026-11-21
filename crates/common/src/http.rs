//! A deliberately tiny blocking HTTP/1.1 client.
//!
//! The agent must be one static binary that runs on very old systems, so this
//! avoids async runtimes and large HTTP stacks. It does exactly what Excubitor
//! needs: send one request with `Connection: close` and read the reply.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Mutex;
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
    pub status: u16,
    pub body: String,
}

impl Response {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

#[derive(Clone)]
pub struct HttpClient {
    timeout: Duration,
    #[cfg(feature = "tls")]
    tls: std::sync::Arc<rustls::ClientConfig>,
}

impl HttpClient {
    /// `ca_file`: optional PEM bundle trusted in addition to the built-in
    /// public roots (use it for a self-signed Excubitor server certificate).
    pub fn new(ca_file: Option<&Path>, timeout: Duration) -> Result<HttpClient, String> {
        #[cfg(feature = "tls")]
        {
            Ok(HttpClient {
                timeout,
                tls: tls_config(ca_file)?,
            })
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = ca_file;
            Ok(HttpClient { timeout })
        }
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
        let deadline = Instant::now() + self.timeout;
        let tcp = connect(&u.host, u.port, self.timeout)?;
        let host_hdr = if (u.https && u.port == 443) || (!u.https && u.port == 80) {
            u.host.clone()
        } else if u.host.contains(':') {
            format!("[{}]:{}", u.host, u.port)
        } else {
            format!("{}:{}", u.host, u.port)
        };
        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: excubitor/{}\r\nAccept: */*\r\nConnection: close\r\nContent-Length: {}\r\n",
            method,
            u.path,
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
        req.push_str("\r\n");
        let mut bytes = req.into_bytes();
        bytes.extend_from_slice(body);

        if u.https {
            #[cfg(feature = "tls")]
            {
                let name = rustls::pki_types::ServerName::try_from(u.host.clone())
                    .map_err(|e| format!("bad tls server name: {}", e))?;
                let conn = rustls::ClientConnection::new(self.tls.clone(), name)
                    .map_err(|e| format!("tls: {}", e))?;
                let mut s = rustls::StreamOwned::new(conn, tcp);
                return exchange(&mut s, &bytes, deadline);
            }
            #[cfg(not(feature = "tls"))]
            return Err("this build has no TLS support".into());
        }
        let mut tcp = tcp;
        exchange(&mut tcp, &bytes, deadline)
    }
}

/// Last successful resolution per host. When DNS stops answering (for
/// example after the agent isolated the host from the network) the client
/// keeps reaching the server at its last known addresses.
type ResolveCache = HashMap<(String, u16), Vec<SocketAddr>>;
static RESOLVED: Mutex<Option<ResolveCache>> = Mutex::new(None);

fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let key = (host.to_string(), port);
    match (host, port).to_socket_addrs() {
        Ok(a) => {
            let addrs: Vec<SocketAddr> = a.collect();
            if !addrs.is_empty() {
                if let Ok(mut g) = RESOLVED.lock() {
                    g.get_or_insert_with(HashMap::new)
                        .insert(key, addrs.clone());
                }
            }
            Ok(addrs)
        }
        Err(e) => RESOLVED
            .lock()
            .ok()
            .and_then(|g| g.as_ref().and_then(|m| m.get(&key).cloned()))
            .ok_or_else(|| format!("resolve {}: {}", host, e)),
    }
}

fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addrs = resolve(host, port)?;
    let mut last = format!("no addresses for {}", host);
    for a in addrs {
        match TcpStream::connect_timeout(&a, timeout) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last = format!("connect {}: {}", a, e),
        }
    }
    Err(last)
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
        status,
        body: String::from_utf8_lossy(&body).to_string(),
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
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls: {}", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(std::sync::Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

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
