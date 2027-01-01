//! Tunnels: programs that let somebody outside into this host's network, past
//! the firewall, told by their arguments.
//!
//! The name of a program says little: it is the first thing that is changed.
//! So arguments that no other program has count under any name. Known names
//! only decide how the arguments are read. A name is never an excuse.

use super::arguments::Said;
use super::sends::{host, like_a_host, options, Word};
use super::{code, starts};
use crate::detect::procs::{self, norm_name};
use crate::util::{basename, clip};
use tripvex_common::{ProcInfo, Severity};

pub const RULE: &str = "proc.tunnel";

/// What the arguments of a program say it does.
#[derive(Debug, Default)]
struct Tunnel<'a> {
    kind: &'static str,
    /// Nothing else has such arguments, and hardly anybody needs it.
    sure: bool,
    /// The host on the other side, if it is known.
    to: String,
    opens: String,
    /// Tells this one from others without such a host.
    which: String,
    /// How that host is reached, if not directly.
    through: String,
    /// Passwords and tokens.
    hide: Vec<&'a str>,
}

// --------------------------------------------------------------- arguments

fn option(a: &str) -> Option<(&str, Option<&str>)> {
    let o = a.strip_prefix('-').filter(|o| !o.is_empty())?;
    let o = o.strip_prefix('-').unwrap_or(o);
    Some(match o.split_once('=') {
        Some((n, v)) => (n, Some(v)),
        None => (o, None),
    })
}

/// All values of an option: `-name x`, `--name x`, `--name=x`.
fn values<'a>(args: &[&'a str], names: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if let Some((_, v)) = option(a).filter(|(n, _)| names.contains(n)) {
            out.extend(v.or_else(|| it.next().copied()));
        }
    }
    out
}

/// (The last one counts.)
fn value<'a>(args: &[&'a str], names: &[&str]) -> &'a str {
    values(args, names).last().copied().unwrap_or("")
}

fn has(args: &[&str], names: &[&str]) -> bool {
    let named = |a: &&str| option(a).is_some_and(|(n, _)| names.contains(&n));
    args.iter().any(named)
}

/// The words that are no options, and not the values of these.
fn plain<'a>(args: &[&'a str], valued: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match option(a) {
            None => out.push(*a),
            Some((n, None)) if valued.contains(&n) => drop(it.next()),
            Some(_) => {}
        }
    }
    out
}

/// The words that are no options, for a program with these options. `None`: it
/// was given one that it does not know.
fn known_options<'a>(args: &[&'a str], valued: &[&str], others: &[&str]) -> Option<Vec<&'a str>> {
    let mut words = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match option(a) {
            _ if *a == "--" => words.extend(it.by_ref()),
            Some((n, None)) if valued.contains(&n) => drop(it.next()),
            Some((n, _)) if valued.contains(&n) || others.contains(&n) => {}
            Some(_) if words.is_empty() => return None,
            // (After the first word some read no more options.)
            _ => words.push(*a),
        }
    }
    Some(words)
}

/// (Whoever is in between can say to be the host that is known.)
fn by_way_of(proxy: &str) -> String {
    match proxy {
        "" => String::new(),
        p => format!(", by way of '{}'", clip(&super::shown(p), 100)),
    }
}

/// One with so many arguments that what it opens is not among those read.
/// (Nobody needs that many, but they hide the rest.)
fn too_many(kind: &'static str) -> Tunnel<'static> {
    let more =
        "It has more arguments than this agent reads, which can be meant to hide what it does";
    Tunnel {
        kind,
        opens: more.into(),
        ..Tunnel::default()
    }
}

/// `[bind:]port:host:hostport`, split where it is not inside of brackets.
fn fields(s: &str) -> Vec<&str> {
    let mut inside = false;
    s.split(|c| {
        inside = c == '[' || inside && c != ']';
        c == ':' && !inside
    })
    .collect()
}

fn port(s: &str) -> bool {
    s.parse::<u16>().is_ok_and(|p| p != 0)
}

fn on_this_host(h: &str) -> bool {
    h == "localhost" || h.starts_with("127.") || matches!(h, "[::1]" | "::1")
}

// -------------------------------------------------------- under any name

/// chisel's way to say what is connected with what: `R:socks`,
/// `R:2222:localhost:22`. `Some(true)`: it lets the other side in, or is a
/// way to everywhere.
fn remote(r: &str) -> Option<bool> {
    let (reverse, r) = match r.strip_prefix("R:") {
        Some(r) => (true, r),
        None => (false, r),
    };
    // (chisel passes over what is empty, and takes nearly anything for a host.)
    let last = r.split([':', '[', ']']).rfind(|p| !p.is_empty())?;
    let number = match last.rsplit_once('/') {
        Some((n, p)) if ["tcp", "udp"].contains(&&*p.to_ascii_lowercase()) => n,
        _ => last,
    };
    let socks = matches!(last, "socks" | "udpsocks");
    let few = fields(r).iter().filter(|p| !p.is_empty()).count() <= 4;
    let is = few && (socks || port(number)) && !r.contains(char::is_whitespace);
    is.then_some(reverse || socks)
}

/// `all`: there are no more arguments than these.
fn chisel<'a>(args: &[&'a str], all: bool) -> Option<Tunnel<'a>> {
    const OTHERS: &[&str] = &[
        "tls-skip-verify",
        "socks5",
        "reverse",
        "pid",
        "v",
        "verbose",
    ];
    const CLIENT: &[&str] = &[
        "fingerprint",
        "auth",
        "keepalive",
        "max-retry-count",
        "min-retry-interval",
        "max-retry-interval",
        "proxy",
        "header",
        "hostname",
        "sni",
        "tls-ca",
        "tls-cert",
        "tls-key",
    ];
    const SERVER: &[&str] = &[
        "host",
        "p",
        "port",
        "key",
        "keyfile",
        "keygen",
        "authfile",
        "auth",
        "keepalive",
        "proxy",
        "backend",
        "tls-key",
        "tls-cert",
        "tls-domain",
        "tls-ca",
    ];
    // (`x -- client ...`)
    let at = args.iter().position(|a| !a.starts_with('-'))?;
    let (what, args) = (args[at], &args[at + 1..]);
    let hide = values(args, &["auth", "key"]);
    let of = |sure: bool, to: String, opens: String, which: String| Tunnel {
        kind: "chisel",
        sure,
        to,
        opens,
        which,
        hide,
        ..Tunnel::default()
    };
    if what == "server" {
        let rest = known_options(args, SERVER, OTHERS)?;
        let port = match value(args, &["p", "port"]) {
            "" => "8080",
            p => p,
        };
        let opens = format!("Whoever connects to port {port} of this host can reach its network through it, or make it listen for them");
        return match has(args, &["socks5", "reverse"]) {
            // (Older ones pass over other words. Here they can be a sign that
            // it is another program.)
            true => Some(of(rest.is_empty(), String::new(), opens, port.into())),
            false => (!all && rest.is_empty()).then(|| too_many("chisel")),
        };
    }
    if what != "client" {
        return None;
    }
    let rest = known_options(args, CLIENT, OTHERS)?;
    let Some((server, remotes)) = rest.split_first() else {
        return (!all).then(|| too_many("chisel"));
    };
    let schemes = ["http://", "https://", "ws://", "wss://"];
    let is = like_a_host(server) || schemes.iter().any(|s| server.starts_with(s));
    let remotes: Vec<bool> = remotes.iter().map(|r| remote(r)).collect::<Option<_>>()?;
    let to = host(server);
    if !is || to.is_empty() {
        return None;
    }
    if !remotes.contains(&true) {
        return (!all).then(|| Tunnel {
            to,
            ..too_many("chisel")
        });
    }
    let back = rest[1..].iter().any(|r| r.starts_with("R:"));
    let opens = match back {
        true => format!("Whoever controls {to} can reach this host and its network through it"),
        false => format!("Programs on this host reach the network of {to} through it"),
    };
    let through = by_way_of(value(args, &["proxy"]));
    Some(Tunnel {
        through: through.clone(),
        ..of(true, to, opens + &through, String::new())
    })
}

/// The agent of ligolo-ng.
fn ligolo<'a>(args: &[&'a str], all: bool) -> Option<Tunnel<'a>> {
    const VALUED: &[&str] = &[
        "accept-fingerprint",
        "retry-delay",
        "reconnect-delay",
        "reconnect-timeout",
        "proxy",
        "connect",
        "bind",
        "ua",
    ];
    let others = ["ignore-cert", "v", "retry", "reconnect", "version"];
    args.first().filter(|a| a.starts_with('-'))?;
    let rest = known_options(args, VALUED, &others)?;
    let to = value(args, &["connect"]);
    let trusts = has(args, &["ignore-cert", "accept-fingerprint"]);
    // (Also `https://host:443`.)
    let (web, address) = match to.split_once("://") {
        Some((_, a)) => (true, a),
        None => (false, to),
    };
    if !trusts || !(web || fields(to).len() == 2) || !like_a_host(address) {
        return (!all && rest.is_empty()).then(|| too_many("ligolo-ng"));
    }
    Some({
        let to = host(to);
        Tunnel {
            kind: "ligolo-ng",
            sure: rest.is_empty(),
            opens: format!("Whoever controls {to} can reach this host and its network through it"),
            to,
            ..Tunnel::default()
        }
    })
}

/// These with a value of their own, for a program of another name.
fn by_shape<'a>(args: &[&'a str]) -> Option<Tunnel<'a>> {
    const SCHEMES: &[&str] = &[
        "socks", "socks4", "socks4a", "socks5", "ss", "ssu", "relay", "kcp", "quic", "h2", "h2c",
        "http2", "rtcp", "rudp", "redirect", "obfs4", "forward", "sni",
    ];
    let of_gost = |v: &&str| {
        let scheme = v.split_once("://").map_or("", |(s, _)| s);
        scheme.split('+').any(|s| SCHEMES.contains(&s))
    };
    let first = args.first().copied().unwrap_or("");
    // (`docker run ... socat TCP-LISTEN:80 ...` starts one, and is none.)
    let number = |a: &str| a.bytes().all(|b| b.is_ascii_digit());
    let address = args.iter().find(|a| !a.starts_with('-') && !number(a));
    let of_socat = address.is_some_and(|a| a.contains(':'));
    let of_ssh = |valued: &&str| to_ssh(args, valued).filter(|_| has_full_remote(args, valued));
    // (`sudo -u ann gost -L ...` starts one, and is none.)
    let of_gost = || {
        let alone = plain(args, &["L", "F", "C", "O", "api", "metrics"]).is_empty();
        alone && values(args, &["L", "F"]).iter().any(of_gost)
    };
    match first {
        "local" if has(args, &["to", "t"]) => bore(args),
        "execsvc" if args.len() == 1 => Some(softether()),
        _ if of_gost() => gost(args),
        _ => cloudflared(args, true)
            .or_else(|| socat(args).filter(|_| of_socat))
            .or_else(|| SSH.iter().find_map(of_ssh)),
    }
}

// --------------------------------------------------------------------- ssh

/// The options with a value. (Up to OpenSSH 8.9 `-P` had none.)
const SSH: &[&str] = &["BDEFIJLOPQRSWbceilmopw", "BDEFIJLOQRSWbceilmopw"];
const AUTOSSH: &str = "BDEFIJLMOQRSWbceilmopw";
const DBCLIENT: &str = "RLlpiBJWKIcmbo";

/// Does it name a port here and one there? (`-R 80` alone can be anybody's.)
fn has_full_remote(args: &[&str], valued: &str) -> bool {
    let mut full = false;
    let mut to = "";
    options(args, valued, &[], |w| match w {
        Word::Option("R", v) => {
            let f = fields(v);
            full |= (3..=4).contains(&f.len()) && port(f[f.len() - 1]) && port(f[f.len() - 3]);
            true
        }
        Word::Plain(w) if to.is_empty() => {
            to = w;
            true
        }
        Word::Plain(_) => false,
        Word::Option(..) => true,
    });
    full && !to.starts_with(['/', '.']) && (to.contains('@') || like_a_host(to))
}

fn to_ssh<'a>(args: &[&'a str], valued: &str) -> Option<Tunnel<'a>> {
    let mut to = "";
    let (mut opens, mut listens) = (None, Vec::new());
    let (mut gateway, mut quiet) = (false, false);
    let (mut name, mut through) = ("", "");
    let mut back = |v: &str| {
        let v = v.split_whitespace().collect::<Vec<_>>().join(":");
        let f = fields(&v);
        let n = f.len();
        let socket = f[n - 1].starts_with('/');
        // (`-R /remote.sock:/local.sock` is one, too.)
        let there = match n {
            _ if socket && n > 1 => n - 1,
            3.. => n - 2,
            _ => n,
        };
        let (at, on) = (
            clip(&f[..there].join(":"), 80),
            clip(&f[there..].join(":"), 80),
        );
        opens.get_or_insert(match on.is_empty() {
            true => format!(
                "It opens a way (SOCKS) from {{to}}, at {at}, to everything this host can reach"
            ),
            false => format!("It passes what arrives at {{to}}, at {at}, on to {on}"),
        });
    };
    let mut link = false;
    // (ssh goes on with options after the host. The next word begins the
    // command for the other side.)
    options(args, valued, &[], |w| {
        match w {
            Word::Plain(w) if to.is_empty() => to = w,
            Word::Plain(_) => return false,
            Word::Option("R", v) => back(v),
            Word::Option("D", v) => listens.push(v),
            Word::Option("w", _) => link = true,
            Word::Option("J", v) => through = v,
            Word::Option("g", _) => gateway = true,
            Word::Option("G" | "V" | "Q", _) => quiet = true,
            Word::Option("O", v) => quiet |= v != "forward",
            Word::Option("o", v) => {
                let (k, v) = v.trim().split_once(['=', ' ', '\t']).unwrap_or((v, ""));
                let v = v.trim_matches(['=', ' ', '\t']);
                match k.to_ascii_lowercase().as_str() {
                    "remoteforward" => back(v),
                    "dynamicforward" => listens.push(v),
                    "tunnel" => link |= !v.eq_ignore_ascii_case("no"),
                    "gatewayports" => gateway |= !v.eq_ignore_ascii_case("no"),
                    "hostname" if name.is_empty() => name = v,
                    "proxycommand" | "proxyjump" => through = v,
                    _ => {}
                }
            }
            Word::Option(..) => {}
        }
        true
    });
    // (VS Code uses `-D port` for itself: only this host can use that.)
    let open = listens.into_iter().find(|v| {
        let f = fields(v);
        match f.len() {
            1 => gateway && port(v),
            _ => !v.starts_with('/') && !on_this_host(f[0]),
        }
    });
    // (It can be called like one that is known, and be another.)
    let to = match name {
        "" => host(to),
        name => host(&name.replace("%h", to)),
    };
    let opens = match (opens, open) {
        (Some(o), _) => o.replace("{to}", &to),
        (_, Some(v)) => format!(
            "Whoever connects to {} of this host gets on from {to}",
            clip(v, 80)
        ),
        _ if link => format!("It connects the networks of this host and of {to}"),
        _ => return None,
    };
    let through = by_way_of(through);
    (!quiet && !to.is_empty()).then(|| Tunnel {
        kind: "ssh",
        to,
        opens: opens + &through,
        through,
        ..Tunnel::default()
    })
}

/// PuTTY's: long options with one dash.
fn plink<'a>(args: &[&'a str]) -> Option<Tunnel<'a>> {
    const VALUED: &[&str] = &[
        "-P",
        "-pw",
        "-pwfile",
        "-l",
        "-i",
        "-m",
        "-L",
        "-hostkey",
        "-proxycmd",
        "-loghost",
        "-load",
        "-nc",
    ];
    let mut kept = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match *a {
            "-R" | "-D" => kept.extend([*a].into_iter().chain(it.next().copied())),
            a if VALUED.contains(&a) => drop(it.next()),
            a if a.starts_with('-') => {}
            a => kept.push(a),
        }
    }
    let mut t = to_ssh(&kept, SSH[0])?;
    t.hide = values(args, &["pw"]);
    Some(t)
}

// ----------------------------------------------------------- the others

/// One that connects two addresses, if not both are on this host.
fn socat<'a>(args: &[&'a str]) -> Option<Tunnel<'a>> {
    const NET: &[&str] = &["tcp", "udp", "ssl", "openssl", "dtls", "sctp"];
    const PROXY: &[&str] = &["socks", "proxy"];
    const LOCAL: &[&str] = &["unix", "abstract"];
    let (mut from, mut on) = (None, None);
    for a in args.iter().filter(|a| !a.starts_with('-')) {
        let (kind, rest) = a.split_once(':').unwrap_or((a, ""));
        let kind = kind.to_ascii_lowercase();
        let is = |l: &[&str]| l.iter().any(|k| kind.starts_with(k));
        let mut rest = rest.split(',');
        let address = rest.next().unwrap_or("");
        let listens = ["-listen", "-l", "-recvfrom", "-recv"];
        if listens.iter().any(|l| kind.ends_with(l)) && (is(NET) || is(LOCAL)) {
            let mut bound = rest.filter_map(|o| o.strip_prefix("bind="));
            let here = is(LOCAL) || bound.any(|b| on_this_host(&host(b)));
            from = Some((here, address));
        } else if is(NET) && address.contains(':') || is(PROXY) {
            on = Some((on_this_host(&host(address)), address));
        } else if is(LOCAL) {
            on = Some((true, address));
        }
    }
    let ((here, from), (stays, on)) = (from?, on?);
    let (at, to) = (clip(from, 80), clip(on, 80));
    (!(here && stays)).then(|| Tunnel {
        kind: "socat",
        to: if stays { String::new() } else { host(on) },
        opens: match from.contains('/') {
            true => format!("It passes what arrives at {at} on to {to}"),
            false => format!("It passes what arrives at port {at} of this host on to {to}"),
        },
        which: format!("{at} {to}"),
        ..Tunnel::default()
    })
}

/// `strict`: for a program of another name.
fn cloudflared<'a>(args: &[&'a str], strict: bool) -> Option<Tunnel<'a>> {
    use sha2::{Digest, Sha256};
    let at = args.iter().position(|a| *a == "tunnel")?;
    if strict && args[..at].iter().any(|a| option(a).is_none()) {
        return None;
    }
    let args = &args[at + 1..];
    let (token, url) = (value(args, &["token"]), value(args, &["url"]));
    let words = plain(
        args,
        &[
            "token",
            "token-file",
            "url",
            "config",
            "name",
            "hostname",
            "loglevel",
            "logfile",
            "protocol",
            "metrics",
            "edge-ip-version",
            "credentials-file",
            "cred-file",
            "pidfile",
            "region",
            "retries",
            "tag",
        ],
    );
    let run = words.first() == Some(&"run");
    let is = match strict {
        true => url.contains("://") || run && !token.is_empty(),
        false => run || !url.is_empty() || !token.is_empty() || has(args, &["hello-world"]),
    };
    let which = match (token, words.get(1)) {
        // (Another one's tunnel does not hide behind the one that is known.
        // Nobody finds the token by this.)
        (t, _) if !t.is_empty() => tripvex_common::hex(&Sha256::digest(t.as_bytes())[..4]),
        (_, Some(name)) if run => name.to_string(),
        _ if !url.is_empty() => url.to_string(),
        _ => value(args, &["config"]).to_string(),
    };
    is.then(|| Tunnel {
        kind: "cloudflared",
        opens: outside("Cloudflare"),
        which,
        hide: values(args, &["token"]),
        ..Tunnel::default()
    })
}

fn outside(through: &str) -> String {
    let service = "It makes a service of this host, or of its network, reachable from outside";
    format!("{service} through {through}")
}

fn gost<'a>(args: &[&'a str]) -> Option<Tunnel<'a>> {
    let (listens, on) = (values(args, &["L"]), values(args, &["F"]));
    let config = value(args, &["C"]);
    if listens.is_empty() && on.is_empty() && config.is_empty() {
        return None;
    }
    let to = on.last().map_or_else(String::new, |f| host(f));
    // socks5://user:password@:1080
    let login = |v: &&'a str| {
        let v = v.split_once("://").map_or(*v, |(_, r)| r);
        v.rsplit_once('@').map(|(login, _)| login)
    };
    let opens = match to.is_empty() {
        true => "It passes on what others send to this host".into(),
        false => format!("It passes on what it is sent, through {to}"),
    };
    Some(Tunnel {
        kind: "gost",
        to,
        opens,
        which: listens.first().copied().unwrap_or(config).to_string(),
        hide: listens.iter().chain(&on).filter_map(login).collect(),
        ..Tunnel::default()
    })
}

fn bore<'a>(args: &[&'a str]) -> Option<Tunnel<'a>> {
    let words = plain(
        args,
        &[
            "to",
            "t",
            "secret",
            "s",
            "port",
            "p",
            "local-host",
            "l",
            "min-port",
            "max-port",
        ],
    );
    let to = host(value(args, &["to", "t"]));
    let which = match words[..] {
        ["local", p, ..] if port(p) => p,
        ["server", ..] => "server",
        _ => return None,
    };
    Some(Tunnel {
        kind: "bore",
        opens: match which {
            "server" => "It lets others connect through this host".into(),
            _ => outside(if to.is_empty() { "bore" } else { &to }),
        },
        to,
        which: which.into(),
        hide: values(args, &["secret", "s"]),
        ..Tunnel::default()
    })
}

fn softether() -> Tunnel<'static> {
    Tunnel {
        kind: "SoftEther",
        opens: "It is a VPN that can connect this host's network with others, past a firewall"
            .into(),
        ..Tunnel::default()
    }
}

// ------------------------------------------------------------------ by name

const NAMES: &[&str] = &[
    "ssh",
    "slogin",
    "autossh",
    "dbclient",
    "plink",
    "sshuttle",
    "frpc",
    "frps",
    "gost",
    "cloudflared",
    "ngrok",
    "bore",
    "lt",
    "localtunnel",
    "rathole",
    "vpnserver",
    "vpnbridge",
    "vpnclient",
    "neoreg",
    "regeorg",
    "suo5",
    "yuze",
];

/// The one of these it is: also `frpc_linux_amd64`, `neoreg.py` and Nix's
/// `.cloudflared-wrapped`.
fn known(name: &str) -> Option<&'static str> {
    let n = name.trim_start_matches('.');
    let goes_on = |rest: &str| rest.starts_with(|c: char| !c.is_alphabetic());
    let is = |k: &&&str| {
        n.strip_prefix(**k)
            .is_some_and(|r| r.is_empty() || k.len() > 3 && goes_on(r))
    };
    NAMES.iter().find(is).copied()
}

fn by_name<'a>(name: &str, args: &[&'a str]) -> Option<Tunnel<'a>> {
    let name = known(name)?;
    let first = args.first().copied().unwrap_or("");
    let controls = ["verify", "status", "reload", "stop", "help", "completion"];
    let config = value(args, &["c", "config"]);
    let ports = [
        "s",
        "server_addr",
        "server-addr",
        "p",
        "bind_port",
        "bind-port",
        "config_dir",
    ];
    // (Not `frps-exporter --listen :9100`.)
    let is_frp =
        args.is_empty() || !controls.contains(&first) && (!config.is_empty() || has(args, &ports));
    let web = |url: &str| url.starts_with("http").then(|| host(url));
    let through_shell = |kind, to: String| Tunnel {
        kind,
        sure: true,
        opens: format!(
            "It reaches the network of {to} through a web page that an intruder left there"
        ),
        to,
        ..Tunnel::default()
    };
    Some(match name {
        "ssh" | "slogin" => return SSH.iter().find_map(|s| to_ssh(args, s)),
        // (It starts `ssh`: that is the same one.)
        "autossh" => return to_ssh(args, AUTOSSH),
        "dbclient" => return to_ssh(args, DBCLIENT),
        "plink" => return plink(args),
        "sshuttle" => {
            let mut to = "";
            let mut helps = false;
            options(args, "rxXles", &["remote"], |w| {
                match w {
                    Word::Option("r" | "remote", v) => to = v,
                    Word::Option("firewall" | "hostwatch", _) => helps = true,
                    _ => {}
                }
                true
            });
            let to = host(to);
            if helps || to.is_empty() {
                return None;
            }
            Tunnel {
                kind: "sshuttle",
                opens: format!("It sends connections of this host through {to}"),
                to,
                ..Tunnel::default()
            }
        }
        "frpc" if is_frp => {
            let to = host(value(args, &["s", "server_addr", "server-addr"]));
            Tunnel {
                kind: "frp",
                opens: outside(if to.is_empty() {
                    "the server in its settings"
                } else {
                    &to
                }),
                to,
                which: config.into(),
                hide: values(args, &["t", "token"]),
                ..Tunnel::default()
            }
        }
        "frps" if is_frp => Tunnel {
            kind: "frp",
            opens: "It lets others connect through this host".into(),
            which: match config {
                "" => value(args, &["p", "bind_port", "bind-port"]).into(),
                c => c.into(),
            },
            hide: values(args, &["t", "token"]),
            ..Tunnel::default()
        },
        "gost" => return gost(args),
        "cloudflared" => return cloudflared(args, false),
        "bore" => return bore(args),
        "ngrok" => {
            let words = plain(
                args,
                &[
                    "authtoken",
                    "config",
                    "region",
                    "log",
                    "domain",
                    "url",
                    "hostname",
                ],
            );
            let is = matches!(
                words[..],
                ["http" | "tcp" | "tls" | "start", ..] | ["service", "run", ..]
            );
            if !is {
                return None;
            }
            Tunnel {
                kind: "ngrok",
                opens: outside("ngrok"),
                which: words.join(" "),
                hide: values(args, &["authtoken"]),
                ..Tunnel::default()
            }
        }
        "lt" | "localtunnel" if port(value(args, &["port", "p"])) => {
            let to = match value(args, &["host", "h"]) {
                "" => "localtunnel.me".to_string(),
                h => host(h),
            };
            Tunnel {
                kind: "localtunnel",
                opens: outside(&to),
                to,
                ..Tunnel::default()
            }
        }
        "rathole" if !has(args, &["genkey"]) => {
            let words = plain(args, &[]);
            Tunnel {
                kind: "rathole",
                opens: outside("the server in its settings"),
                which: words.first()?.to_string(),
                ..Tunnel::default()
            }
        }
        "vpnserver" | "vpnbridge" | "vpnclient" if matches!(first, "execsvc" | "start") => {
            softether()
        }
        "neoreg" | "regeorg" => {
            let t = through_shell("Neo-reGeorg", web(value(args, &["u", "url"]))?);
            Tunnel {
                hide: values(args, &["k", "key"]),
                ..t
            }
        }
        "suo5" => through_shell("suo5", web(value(args, &["t", "target"]))?),
        "yuze"
            if args
                .iter()
                .any(|a| matches!(*a, "reverse" | "proxy" | "fwd")) =>
        {
            yuze(args)
        }
        _ => return None,
    })
}

fn yuze<'a>(args: &[&'a str]) -> Tunnel<'a> {
    let to = host(value(args, &["c"]));
    Tunnel {
        kind: "yuze",
        sure: true,
        opens: match to.is_empty() {
            true => "Others can reach this host's network through it".into(),
            false => {
                format!("Whoever controls {to} can reach this host and its network through it")
            }
        },
        to,
        ..Tunnel::default()
    }
}

// ------------------------------------------------------------------ judged

/// Text without these words in it. (A short one only where it stands alone:
/// whoever chose it could garble the rest with it.)
pub fn masked(text: &str, hide: &[String]) -> String {
    let mut out = text.to_string();
    for h in hide.iter().filter(|h| !h.is_empty()) {
        out = match h.len() < 4 {
            true => {
                let words = out.split(' ');
                let word = |w| if w == h { "***" } else { w };
                words.map(word).collect::<Vec<_>>().join(" ")
            }
            false => out.replace(h.as_str(), "***"),
        };
    }
    out
}

/// A program that opens a tunnel. `argv`: its arguments one by one, with its
/// name, if they could be read so. In a command line that is only one text, a
/// file name with spaces in it looks like arguments, and in a web
/// application visitors choose file names.
pub fn opened(p: &ProcInfo, argv: Option<&[String]>) -> Option<Said> {
    let all: Vec<&str> = match argv {
        Some(a) => a.iter().map(String::as_str).collect(),
        None => p.cmdline.split_whitespace().collect(),
    };
    let args = all.get(1..)?;
    let more = args.last() == Some(&procs::CUT);
    let args = &args[..args.len() - usize::from(more)];
    let file = starts::name_of(p);
    let script = code::script(&file, args).and_then(|s| {
        let at = args.iter().position(|a| *a == s)?;
        Some((basename(s), &args[at + 1..]))
    });
    let argv0 = norm_name(basename(all[0]));
    // (`frpc-backup.sh` is no frpc.)
    let is_script = |t: &Tunnel| ["sshuttle", "localtunnel", "Neo-reGeorg"].contains(&t.kind);
    let named = || match script {
        Some((name, args)) => by_name(&name.to_ascii_lowercase(), args).filter(is_script),
        None if known(&file).is_some() => by_name(&file, args),
        None => by_name(&argv0, args),
    };
    // rundll32 x.dll,RunYuze reverse -c ...
    let library = || {
        let runs = |a: &&str| a.to_ascii_lowercase().ends_with(",runyuze");
        (file == "rundll32" && args.iter().any(runs)).then(|| yuze(args))
    };
    // (First what nothing else looks like, whatever it is called.)
    let shape = chisel(args, !more).or_else(|| ligolo(args, !more));
    let shape = shape.filter(|t| t.sure || argv.is_some());
    let (t, by_name) = match shape {
        Some(t) => (t, false),
        None => match library().or_else(named) {
            Some(t) => (t, true),
            None => (argv.and_then(|_| by_shape(args))?, false),
        },
    };
    let hide: Vec<String> = t.hide.iter().map(|h| h.to_string()).collect();
    let mask = |s: &str| clip(&masked(s, &hide), 300);
    let name = match (&script, file.is_empty()) {
        (Some((s, _)), _) if known(&s.to_ascii_lowercase()).is_some() => s.to_string(),
        (_, true) => argv0.clone(),
        _ => file.clone(),
    };
    let name = clip(&name, 100);
    let sure = t.sure && argv.is_some();
    let (title, end) = match sure {
        true => (
            format!("A tunnel through this host is open: {name} ({})", t.kind),
            "A firewall in front of this host does not stop that, and intruders come back this way. The same tunnel is reported again only when it was gone for a month.",
        ),
        false => (
            match t.to.is_empty() {
                true => format!("{name} makes this host reachable through a tunnel"),
                false => format!("{name} opens a tunnel to {}", t.to),
            },
            "Administrators and support staff use tunnels as well: each one is reported once. Is this one of yours?",
        ),
    };
    let own = |n: &&String| {
        let kind = t.kind.split('-').next().unwrap_or("");
        n.contains(kind) || t.kind == "ligolo-ng" && *n == "agent"
    };
    let hidden = !by_name && ![&name, &argv0].iter().any(own);
    let mut detail = format!(
        "{name} was started with the arguments of {}. {}.",
        t.kind,
        mask(&t.opens)
    );
    if hidden {
        detail.push_str(" The program has another name: that is a common way to hide it.");
    }
    if t.sure && !sure {
        detail.push_str(" This could not be checked: only the whole command line was left to read, and in it the name of a file can look the same.");
    }
    let shown = ProcInfo {
        cmdline: masked(&p.cmdline, &hide),
        ..p.clone()
    };
    let severity = if sure {
        Severity::High
    } else {
        Severity::Medium
    };
    let finding = procs::base(RULE, severity, title, &shown)
        .detail(format!("{detail} {end}"))
        .ev("tunnel", t.kind)
        .ev("destination", &t.to)
        .ev("opens", mask(&t.opens));
    // (With `autossh` it is the `ssh` that it starts, too.)
    let who = match t.kind {
        "ssh" => "ssh".to_string(),
        _ => super::same_program(&name),
    };
    let which = if t.to.is_empty() {
        mask(&t.which)
    } else {
        t.to
    };
    Some(Said {
        finding,
        key: format!("{}|{who}|{which}{}", t.kind, t.through),
        hide,
    })
}

#[cfg(test)]
mod tests {
    use super::super::starts::tests::p;
    use super::*;
    use crate::detect::extended::anything;

    fn words(cmd: &str) -> Vec<String> {
        // `'a b'` is one argument.
        let mut inside = false;
        let split = |c: char| {
            inside ^= c == '\'';
            c == ' ' && !inside
        };
        cmd.split(split).map(|w| w.replace('\'', "")).collect()
    }

    /// A program in /opt, or of that path, with these arguments.
    fn told(cmd: &str) -> Option<(Severity, String)> {
        let argv = words(cmd);
        let exe = match argv[0].starts_with('/') {
            true => argv[0].clone(),
            false => format!("/opt/{}", argv[0]),
        };
        let t = opened(&p(9, 1, &exe, &argv.join(" ")), Some(&argv))?;
        Some((t.finding.severity, t.key))
    }

    #[test]
    fn arguments_that_nothing_else_has_are_high_under_any_name() {
        let tunnel = |s: &str| Some((Severity::High, s.to_string()));
        for (cmd, key) in [
            ("x client https://192.0.2.7 R:socks", "chisel|x|192.0.2.7"),
            (
                "bash client --auth u:p --fingerprint=ab -v 192.0.2.7:80 R:2222:localhost:22",
                "chisel|bash|192.0.2.7",
            ),
            (
                "sshd client -v wss://c.example.com/a 5000:socks",
                "chisel|sshd|c.example.com",
            ),
            (
                "nginx client c.example.com 3000 R:0.0.0.0:80:10.0.0.5:80/tcp",
                "chisel|nginx|c.example.com",
            ),
            // A name that says medium is no way out.
            ("frpc client 192.0.2.7:80 R:socks", "chisel|frpc|192.0.2.7"),
            (
                "python3 client 192.0.2.7:80 R:socks",
                "chisel|python#|192.0.2.7",
            ),
            // More words in one argument.
            (
                "x client --header 'A: b c' 192.0.2.7:80 R:[::1]:80:h:80",
                "chisel|x|192.0.2.7",
            ),
            ("x server --reverse -p 443", "chisel|x|443"),
            ("x server --socks5", "chisel|x|8080"),
            (
                "agent -connect 192.0.2.7:11601 -ignore-cert",
                "ligolo-ng|agent|192.0.2.7",
            ),
            (
                "x -retry --connect=192.0.2.7:443 -accept-fingerprint AB",
                "ligolo-ng|x|192.0.2.7",
            ),
            (
                "/usr/bin/python3 /tmp/neoreg.py -k x -u http://www.example.com/t.jsp",
                "Neo-reGeorg|neoreg.py|www.example.com",
            ),
            (
                "suo5-linux-amd64 -t https://www.example.com/x.jsp",
                "suo5|suo#-linux-amd#|www.example.com",
            ),
            ("yuze reverse -c 192.0.2.7:9999", "yuze|yuze|192.0.2.7"),
            (
                "rundll32 a.dll,RunYuze reverse -c 192.0.2.7:9999",
                "yuze|rundll#|192.0.2.7",
            ),
        ] {
            assert_eq!(told(cmd), tunnel(key), "{}", cmd);
        }
    }

    #[test]
    fn what_only_looks_like_it() {
        for cmd in [
            "velociraptor client -v",
            "nomad client",
            "x client",
            "x client host.example.com:80",
            "x client host.example.com:80 3000",
            "x client a b",
            "x client 192.0.2.7:80 R:1:2:3:4:5",
            "x client 192.0.2.7:80 R:70000",
            "x client --config a 192.0.2.7:80 R:socks",
            "x client 192.0.2.7:80 R:socks and more",
            "x server --port 80",
            "x agent -connect 192.0.2.7:1 -ignore-cert",
            "x -connect 192.0.2.7:1",
            "openssl s_client -connect 192.0.2.7:443",
            "neoreg.py generate -k x",
            "curl -L https://example.com/",
            "curl -F a=@b https://example.com/",
            "make tunnel run",
            "npm run tunnel -- --url http://localhost",
            "code tunnel",
            "minikube tunnel",
            "kubectl port-forward pod/x 8080:80",
            "chown -R 1000:1000 /srv",
            "iperf3 -c 192.0.2.7 -R",
            "rsync -aR a:b:c host.example.com:/x",
            "x execsvc more",
            "x local 80",
            // What these start is looked at by itself.
            "sudo socat TCP-LISTEN:80,fork TCP:192.0.2.7:80",
            "timeout 3 /tmp/x TCP-LISTEN:80,fork TCP:192.0.2.7:80",
            "docker run -d alpine/socat TCP-LISTEN:80,fork TCP:192.0.2.7:80",
            "sudo gost -L socks5://:1080",
            "sudo -u ann gost -L socks5://:1080",
            "docker run ginuerzh/gost -L socks5://:1080",
            "sudo ssh -NR 80:localhost:80 u@h.example.com",
            "x",
        ] {
            assert_eq!(told(cmd), None, "{}", cmd);
        }
    }

    /// What the real chisel (1.11, 1.13) and ligolo-ng take. Whoever has read
    /// this file can write all of it.
    #[test]
    fn other_ways_to_write_the_same() {
        for args in [
            "-- client 192.0.2.7:80 R:socks",
            "client -- 192.0.2.7:80 R:socks",
            "client 192.0.2.7:80 R::1080:socks",
            "client 192.0.2.7:80 R::::socks",
            "client 192.0.2.7:80 R:[:socks",
            "client 192.0.2.7:80 R:7000/TCP",
            "client 192.0.2.7:80 R:socks 9999:a+b:80",
            "client 192.0.2.7:80 R:80:a/b:80",
            "client 192.0.2.7:80 R:udpsocks",
            "client 192.0.2.7:80 R:socks --auth a:b",
            "client --verbose --min-retry-interval 5s 192.0.2.7:80 R:socks",
        ] {
            let want = Some((Severity::High, "chisel|x|192.0.2.7".into()));
            assert_eq!(told(&format!("x {}", args)), want, "{}", args);
        }
        for args in [
            "-connect https://192.0.2.7:443 -ignore-cert",
            "-connect a.example.com:1 -connect 192.0.2.7:443 -ignore-cert --",
        ] {
            let want = Some((Severity::High, "ligolo-ng|x|192.0.2.7".into()));
            assert_eq!(told(&format!("x {}", args)), want, "{}", args);
        }
        // Words that the tool passes over, but that others may mean.
        for args in [
            "server --reverse -p 80 now",
            "-connect 192.0.2.7:1 -ignore-cert now -x",
        ] {
            let told = told(&format!("x {}", args)).map(|t| t.0);
            assert_eq!(told, Some(Severity::Medium), "{}", args);
        }
        // More than is read.
        let many = "-v ".repeat(400);
        for args in [
            format!("client {many}192.0.2.7:80 R:socks"),
            format!("client 192.0.2.7:80 {}R:socks", "1 ".repeat(400)),
            format!("server {many}--reverse"),
            format!("{many}-connect 192.0.2.7:1 -ignore-cert"),
        ] {
            let mut argv = words(&format!("x {}", args));
            argv.truncate(256);
            argv.push(procs::CUT.into());
            let t = opened(&p(9, 1, "/opt/x", "x"), Some(&argv)).unwrap();
            assert_eq!(t.finding.severity, Severity::Medium, "{}", t.key);
        }
    }

    /// Visitors of a web application choose file names. That must not cut off
    /// the host.
    #[test]
    fn a_file_name_is_no_tunnel() {
        let line = "convert client 192.0.2.1:80 R:socks x.png";
        let p = p(9, 1, "/usr/bin/convert", line);
        let argv = ["convert", "client 192.0.2.1:80 R:socks", "x.png"].map(String::from);
        assert!(opened(&p, Some(&argv)).is_none());
        // Gone, or on a system that has only the line: nobody can tell.
        let line = "convert client 192.0.2.1:80 R:socks";
        let f = opened(
            &ProcInfo {
                cmdline: line.into(),
                ..p.clone()
            },
            None,
        )
        .unwrap();
        assert_eq!(f.finding.severity, Severity::Medium);
        assert!(f.finding.detail.contains("could not be checked"));
        // What is medium anyway is not taken from a line at all.
        for line in [
            "x -NR 80:localhost:80 a@example.com",
            "x local 80 --to example.com",
        ] {
            let p = ProcInfo {
                cmdline: line.into(),
                ..p.clone()
            };
            assert!(opened(&p, None).is_none(), "{}", line);
        }
    }

    #[test]
    fn ssh_lets_others_in() {
        for cmd in [
            "ssh -R 8080:localhost:22 u@h.example.com",
            "ssh -fNR 1080 h.example.com",
            "ssh h.example.com -R 8080:localhost:22",
            "ssh -oRemoteForward=8080:localhost:22 h.example.com",
            "ssh -o 'remoteforward 8080 localhost:22' h.example.com",
            "ssh -w 0:0 h.example.com",
            "ssh -o Tunnel=ethernet h.example.com",
            "ssh -D 0.0.0.0:1080 h.example.com",
            "ssh -D :1080 h.example.com",
            "ssh -D *:1080 h.example.com",
            "ssh -gD 1080 h.example.com",
            "ssh -o GatewayPorts=yes -o DynamicForward=1080 h.example.com",
            "ssh -R [::1]:80:h:80 ssh://u@h.example.com:22",
            // Sockets are no way around it.
            "ssh -R /remote.sock:/local.sock h.example.com",
            "ssh -R /remote.sock:10.0.0.5:80 h.example.com",
            "ssh -NR 2375:/var/run/docker.sock h.example.com",
            "autossh -M 0 -NR 8080:localhost:22 h.example.com",
            "dbclient -N -R 8080:localhost:22 u@h.example.com",
            "plink -batch -pw abcd -R 8080:localhost:3389 u@h.example.com",
            // Up to 8.9 `-P` had no value.
            "ssh -NPR 8080:localhost:22 h.example.com",
            "ssh -P tag -R 8080:localhost:22 h.example.com",
            // Under another name, with all that belongs to it.
            "x -N -R 8080:localhost:22 u@h.example.com",
            // (One that is only called like `time`.)
            "/tmp/time -NR 8080:localhost:22 u@h.example.com",
            "sshd -i k -R 0.0.0.0:8080:localhost:22 h.example.com",
        ] {
            let want = (Severity::Medium, "ssh|ssh|h.example.com".to_string());
            assert_eq!(told(cmd), Some(want), "{}", cmd);
        }
        for cmd in [
            // (VS Code)
            "ssh -v -T -D 61469 -o ConnectTimeout=15 h.example.com",
            "ssh -D localhost:1080 h.example.com",
            "ssh -D [::1]:1080 h.example.com",
            // (Proxmox VE)
            "ssh -o ExitOnForwardFailure=yes -L 60000:localhost:60000 root@192.0.2.7 qm mtunnel",
            "ssh -L /run/a.sock:/run/b.sock h.example.com",
            "ssh -W 10.0.0.5:22 h.example.com",
            "ssh -J a.example.com h.example.com",
            "ssh git@h.example.com git-upload-pack '/a/b'",
            "ssh h.example.com rsync --server -R . /srv",
            "ssh h.example.com iperf3 -R",
            "ssh -O exit -R 80:a:80 h.example.com",
            "ssh -G -R 80:a:80 h.example.com",
            "ssh -o Tunnel=no h.example.com",
            "ssh-keygen -R h.example.com",
            "sshd -D -R",
            "x -R 80 h.example.com",
            "ssh",
        ] {
            assert_eq!(told(cmd), None, "{}", cmd);
        }
        let t = |cmd: &str| {
            let t = opened(&p(9, 1, "/usr/bin/ssh", cmd), Some(&words(cmd))).unwrap();
            t.finding.evidence["opens"].clone()
        };
        assert_eq!(
            t("ssh -R 8080:localhost:22 h"),
            "It passes what arrives at h, at 8080, on to localhost:22"
        );
        assert!(t("ssh -R *:1080 h").contains("at *:1080, to everything this host can reach"));
        // What the host is called is not where the connection goes.
        let key = |cmd: &str| told(cmd).unwrap().1;
        let known = key("ssh -R 1080 h.example.com");
        assert_eq!(
            key("ssh -o HostName=192.0.2.7 -R 1080 h.example.com"),
            "ssh|ssh|192.0.2.7"
        );
        for other in ["-o 'ProxyCommand=nc 192.0.2.7 22'", "-J 192.0.2.7"] {
            assert_ne!(key(&format!("ssh {other} -R 1080 h.example.com")), known);
        }
        let known = key("x client http://h.example.com R:socks");
        let other = "x client --proxy http://u:p@192.0.2.7:1 http://h.example.com R:socks";
        assert_ne!(key(other), known);
        assert!(!key(other).contains(":p@"), "{}", key(other));
    }

    #[test]
    fn known_programs_are_told_when_they_open_one() {
        let medium = |s: &str| Some((Severity::Medium, s.to_string()));
        for (cmd, key) in [
            (
                "sshuttle -NHr u@h.example.com 0/0",
                "sshuttle|sshuttle|h.example.com",
            ),
            (
                "/usr/bin/python3 /usr/bin/sshuttle -r h.example.com 0/0",
                "sshuttle|sshuttle|h.example.com",
            ),
            ("frpc", "frp|frpc|"),
            ("frpc -c /etc/frpc.toml", "frp|frpc|/etc/frpc.toml"),
            (
                "frpc_linux_amd64 tcp -s 192.0.2.7:7000 -l 22 -r 6000",
                "frp|frpc_linux_amd#|192.0.2.7",
            ),
            ("frps -p 7000", "frp|frps|7000"),
            (
                "gost -L=:8080 -F=relay+tls://192.0.2.7:443",
                "gost|gost|192.0.2.7",
            ),
            ("x -L socks5://:1080", "gost|x|socks5://:1080"),
            (
                "cloudflared --no-autoupdate tunnel --config /etc/c.yml run shop",
                "cloudflared|cloudflared|shop",
            ),
            (
                "cloudflared tunnel --url http://localhost:80",
                "cloudflared|cloudflared|http://localhost:80",
            ),
            (
                "x tunnel --url http://localhost:80",
                "cloudflared|x|http://localhost:80",
            ),
            ("ngrok http 80", "ngrok|ngrok|http 80"),
            (
                "bore local 80 --to b.example.com",
                "bore|bore|b.example.com",
            ),
            ("x local 80 -t b.example.com", "bore|x|b.example.com"),
            ("lt --port 80", "localtunnel|lt|localtunnel.me"),
            ("rathole /etc/r.toml", "rathole|rathole|/etc/r.toml"),
            ("vpnserver execsvc", "SoftEther|vpnserver|"),
            ("x execsvc", "SoftEther|x|"),
            (
                "socat TCP-LISTEN:8080,fork,reuseaddr TCP:192.0.2.7:80",
                "socat|socat|192.0.2.7",
            ),
            (
                "socat UNIX-LISTEN:/tmp/a.sock,fork TCP:192.0.2.7:80",
                "socat|socat|192.0.2.7",
            ),
            (
                "socat tcp-l:2375,fork unix:/var/run/docker.sock",
                "socat|socat|2375 /var/run/docker.sock",
            ),
            (
                "x -T 30 TCP4-LISTEN:80 openssl-connect:192.0.2.7:443",
                "socat|x|192.0.2.7",
            ),
        ] {
            assert_eq!(told(cmd), medium(key), "{}", cmd);
        }
        for cmd in [
            "sshuttle --hostwatch --remote x",
            "frpc reload -c /etc/frpc.toml",
            "frps --version",
            "gost -V",
            "cloudflared access tcp --hostname a.example.com",
            "cloudflared tunnel list",
            "cloudflared tunnel create run",
            "ngrok config add-authtoken abc",
            "bore --help",
            "lt --help",
            "rathole --genkey",
            "vpnserver stop",
            "/usr/bin/bash /root/frpc-backup.sh",
            "/usr/bin/bash /opt/cloudflared-update.sh tunnel run",
            "/usr/bin/python3 /opt/gost.py -L a",
            "frps-exporter --listen :9100",
            "socat - TCP4:localhost:80",
            "socat UNIX-LISTEN:/tmp/a TCP:localhost:5432",
            "socat TCP-LISTEN:80,bind=127.0.0.1 TCP:127.0.0.1:81",
            "socat UNIX-LISTEN:/tmp/a UNIX-CONNECT:/tmp/b",
        ] {
            assert_eq!(told(cmd), None, "{}", cmd);
        }
        // Somebody else's tunnel is another one.
        let run = |token: &str| told(&format!("cloudflared tunnel run --token {}", token));
        assert_ne!(run("abcdef"), run("abcdeg"));
    }

    #[test]
    fn no_password_goes_out() {
        for cmd in [
            "x client --auth me:s3cret 192.0.2.7:80 R:socks",
            "gost -L=me:s3cret@:8080",
            "gost -L socks5://me:s3cret@:1080 -F http://a:s3cret@192.0.2.7:80",
            "bore local 80 --to b.example.com -s s3cret",
            "cloudflared tunnel run --token s3cret",
            "frpc tcp -s 192.0.2.7 -t s3cret",
            "python3 neoreg.py -k s3cret -u http://www.example.com/",
            "plink -pw s3cret -R 80:a:80 h.example.com",
            "ngrok http 80 --authtoken=s3cret",
        ] {
            let argv = words(cmd);
            let exe = format!("/usr/bin/{}", argv[0]);
            let t = opened(&p(9, 1, &exe, cmd), Some(&argv)).unwrap();
            let all = serde_json::to_string(&t.finding).unwrap() + &t.key;
            assert!(!all.contains("s3cret"), "{}", all);
            assert!(all.contains("***"), "{}", all);
        }
        // Whoever chose it does not get to garble the rest.
        assert_eq!(
            masked("a b.example.com -s a", &["a".into()]),
            "*** b.example.com -s ***"
        );
    }

    #[test]
    fn another_name_is_said_to_be_one() {
        let says = |cmd: &str| {
            let argv = words(cmd);
            let exe = format!("/opt/{}", argv[0]);
            let t = opened(&p(9, 1, &exe, cmd), Some(&argv)).unwrap();
            t.finding.detail.contains("another name")
        };
        assert!(says("ssh client 192.0.2.7:80 R:socks"));
        assert!(says("x -NR 80:localhost:80 u@h.example.com"));
        assert!(!says("chisel client 192.0.2.7:80 R:socks"));
        assert!(!says("agent -connect 192.0.2.7:80 -ignore-cert"));
        assert!(!says("ssh -NR 80:localhost:80 u@h.example.com"));
        assert!(!says("socat TCP-LISTEN:80 TCP:192.0.2.7:80"));
    }

    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("tunnels.rs"), |r, t| {
            let name = r.of(NAMES);
            let p = anything::process(r, name, t);
            opened(&p, None);
            let argv: Vec<String> = p.cmdline.split(' ').map(String::from).collect();
            opened(&p, Some(&argv));
            let argv: Vec<String> = t.split(' ').map(String::from).collect();
            opened(&p, Some(&argv));
        });
    }
}
