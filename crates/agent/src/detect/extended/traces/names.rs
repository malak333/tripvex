//! Who tells this host where names lead: its DNS servers, and the modules the
//! C library asks before them.

use super::super::ask::{Held, Kind};
use super::super::places::{self, Places};
use super::super::Memory;
use super::DNS_RULE;
use crate::util::{basename, clip};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use tripvex_common::{Finding, ProcInfo, Severity};

pub const RESOLV: &str = "/etc/resolv.conf";
pub const NSSWITCH: &str = "/etc/nsswitch.conf";
/// Where a resolver on this host writes down whom it asks.
const BEHIND: &[&str] = &[
    "/run/systemd/resolve/resolv.conf",
    "/run/NetworkManager/no-stub-resolv.conf",
];
/// Remembered at most.
const MAX_KNOWN: usize = 200;
/// A resolver whose program is not older than this was just installed.
const INSTALLED: u64 = 3600;

/// Programs that answer DNS questions for their own host.
const LOCAL_RESOLVERS: &[&str] = &[
    "dnsmasq",
    "unbound",
    "systemd-resolved",
    "systemd-resolve",
    "named",
    "pdns_recursor",
    "dnscrypt-proxy",
    "stubby",
    "kresd",
    "coredns",
    "pihole-FTL",
];

/// An address as the C library reads it: `3221226051` and `0xc0.0.0x243` are
/// one too.
fn address(a: &str) -> Option<IpAddr> {
    let a = a.split('%').next()?;
    if let Ok(ip) = a.parse::<IpAddr>() {
        return Some(match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            _ => ip,
        });
    }
    let number = |s: &str| -> Option<u32> {
        let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"));
        match (hex, s.strip_prefix('0')) {
            (Some(h), _) => u32::from_str_radix(h, 16).ok(),
            (_, Some(o)) if !o.is_empty() => u32::from_str_radix(o, 8).ok(),
            _ => s.parse().ok(),
        }
    };
    let parts: Vec<u32> = a.splitn(5, '.').map(number).collect::<Option<_>>()?;
    let (last, first) = parts.split_last()?;
    if first.len() > 3 || first.iter().any(|p| *p > 255) {
        return None;
    }
    // The last part stands for all the bytes that are left.
    let left = 8 * (4 - first.len() as u32);
    if left < 32 && *last >> left != 0 {
        return None;
    }
    let high = first
        .iter()
        .enumerate()
        .fold(0u32, |n, (i, p)| n | p << (24 - 8 * i as u32));
    Some(IpAddr::V4(Ipv4Addr::from(high | last)))
}

pub fn nameservers(text: &str) -> BTreeSet<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next()? == "nameserver").then(|| w.next())?
        })
        .filter_map(address)
        .take(100)
        .collect()
}

/// (0.0.0.0 is the host itself as well.)
fn on_this_host(ip: &IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}

/// The DNS servers that are asked, with the file that names them.
type Used = BTreeMap<IpAddr, &'static str>;

pub fn name_servers(memory: &mut Memory, places: &Places, all: &[ProcInfo]) -> Vec<Finding> {
    let text = |f: &str| -> Option<String> {
        let b = places::read(&places.real(Path::new("/"), Path::new(f))?, 64 << 10)?;
        Some(String::from_utf8_lossy(&b).into_owned())
    };
    let mut used = Used::new();
    let mut waits = false;
    for f in std::iter::once(&RESOLV).chain(BEHIND) {
        let Some(text) = text(f) else {
            continue;
        };
        let here = nameservers(&text);
        waits |= *f != RESOLV && !here.iter().any(|a| !on_this_host(a));
        for a in here {
            used.entry(a).or_insert(f);
        }
    }
    let out = new_name_servers(used, waits, memory, || resolver(all));
    if let Some(text) = text(NSSWITCH) {
        new_modules(&text, memory, |m| library(m, places));
    }
    out
}

/// A program of this host's that answers for it, or was just installed to.
fn resolver(all: &[ProcInfo]) -> Option<String> {
    let system = |exe: &str| {
        ["/usr/", "/lib/", "/sbin/", "/bin/", "/nix/store/"]
            .iter()
            .any(|d| exe.starts_with(d))
    };
    let known = |exe: &str| LOCAL_RESOLVERS.contains(&basename(exe));
    let (listeners, _) = crate::detect::net::list(all);
    let answering = listeners
        .iter()
        .filter(|l| l.port == 53)
        .filter_map(|l| all.iter().find(|p| p.pid == l.pid))
        .find(|p| known(&p.exe) && system(&p.exe));
    if let Some(p) = answering {
        return Some(format!("{} answers there", p.exe));
    }
    let new = |p: &Path| {
        let m = std::fs::metadata(p).ok().filter(|m| m.is_file())?;
        #[cfg(unix)]
        let at = std::os::unix::fs::MetadataExt::ctime(&m).max(0) as u64;
        #[cfg(not(unix))]
        let at = {
            let _ = m;
            0
        };
        (tripvex_common::now().saturating_sub(at) < INSTALLED).then_some(())
    };
    ["/usr/sbin", "/usr/bin", "/usr/lib/systemd", "/lib/systemd"]
        .iter()
        .flat_map(|d| LOCAL_RESOLVERS.iter().map(move |r| Path::new(d).join(r)))
        .find(|p| new(p).is_some())
        .map(|p| format!("{} was just installed", p.display()))
}

/// `waits`: a resolver on this host does not know yet whom to ask. `local`:
/// which program that is.
fn new_name_servers(
    used: Used,
    waits: bool,
    memory: &mut Memory,
    local: impl FnOnce() -> Option<String>,
) -> Vec<Finding> {
    let first = memory.nameservers.is_none();
    if first && (used.is_empty() || waits && used.keys().all(on_this_host)) {
        return Vec::new(); // the network is not up yet
    }
    let known = memory.nameservers.get_or_insert_with(BTreeSet::new);
    let before = clip(&known.iter().cloned().collect::<Vec<_>>().join(", "), 500);
    let names: BTreeSet<String> = used.keys().map(IpAddr::to_string).collect();
    let new: Vec<(IpAddr, &str)> = used
        .into_iter()
        .filter(|(a, _)| known.insert(a.to_string()))
        .collect();
    while known.len() > MAX_KNOWN.max(names.len()) {
        let Some(old) = known.iter().find(|k| !names.contains(*k)).cloned() else {
            break;
        };
        known.remove(&old);
    }
    memory.changed |= !new.is_empty();
    if first || new.is_empty() {
        return Vec::new();
    }
    let (own, others): (Vec<_>, Vec<_>) = new.into_iter().partition(|(a, _)| on_this_host(a));
    let list = |of: &[(IpAddr, &str)]| {
        let l: Vec<String> = of.iter().map(|(a, _)| a.to_string()).collect();
        clip(&l.join(", "), 500)
    };
    let mut out = Vec::new();
    if let Some((_, file)) = others.first() {
        let list = list(&others);
        out.push(Finding::new(DNS_RULE, Severity::Medium, format!("This host asks a new DNS server: {}", list))
            .key(&list)
            .detail(format!("{} names a DNS server that this host has not used before ({}). Whoever runs it decides where names lead, and can send logins and updates to another machine. If the network was changed or the host moved, that explains it.", file, list))
            .ev("path", file)
            .ev("new_servers", &list)
            .ev("known_servers", &before));
    }
    // (One that is asked by a stub which was there before is no news.)
    if let Some((_, file)) = own.first() {
        let list = list(&own);
        let by = local();
        let (severity, why) = match &by {
            Some(by) => (
                Severity::Low,
                format!("{}: that explains it. Look at whom it asks in turn.", by),
            ),
            None => (
                Severity::Medium,
                "No resolver of this host was found that answers there. Find out which program listens on port 53 (ss -lunp 'sport = :53'), and who changed the file.".to_string(),
            ),
        };
        out.push(Finding::new(DNS_RULE, severity, format!("This host asks a DNS server on itself now: {}", list))
            .key(&list)
            .detail(format!("{} names an address of this host as its DNS server ({}). A program on the host decides from now on where names lead. {}", file, list, why))
            .ev("path", file)
            .ev("new_servers", &list)
            .ev("known_servers", &before)
            .ev("resolver", by.unwrap_or_default()));
    }
    out
}

// ----------------------------------------------------------------- modules

/// Part of the C library itself, or named by a distribution also where they
/// are not installed.
const USUAL: &[&str] = &[
    "files",
    "dns",
    "compat",
    "db",
    "nis",
    "nisplus",
    "hesiod",
    "ldap",
    "sss",
    "systemd",
    "resolve",
    "myhostname",
    "mymachines",
    "mdns",
    "mdns4",
    "mdns6",
    "mdns_minimal",
    "mdns4_minimal",
    "mdns6_minimal",
    "winbind",
    "wins",
    "libvirt",
    "libvirt_guest",
    "altfiles",
];

/// Those that look up host names.
fn modules(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for l in text.lines() {
        let l = l.split('#').next().unwrap_or_default().trim();
        let Some(list) = l.strip_prefix("hosts").map(str::trim_start) else {
            continue;
        };
        let Some(list) = list.strip_prefix(':') else {
            continue;
        };
        // [NOTFOUND=return] says when to go on, and names none.
        let mut inside = false;
        let plain: String = list
            .chars()
            .map(|c| {
                inside |= c == '[';
                let shown = if inside { ' ' } else { c };
                inside &= c != ']';
                shown
            })
            .collect();
        out.extend(plain.split_whitespace().take(50).map(|w| clip(w, 100)));
    }
    out
}

/// The file such a module is.
fn library(module: &str, places: &Places) -> Option<PathBuf> {
    if module.contains('/') {
        return None;
    }
    let root = Path::new("/");
    let mut dirs: Vec<PathBuf> = ["/usr/lib64", "/lib64", "/usr/local/lib64"]
        .iter()
        .map(PathBuf::from)
        .collect();
    for d in ["/usr/lib", "/lib", "/usr/local/lib"] {
        // (/usr/lib/x86_64-linux-gnu)
        let inside = std::fs::read_dir(d).into_iter().flatten().take(5000);
        dirs.extend(inside.flatten().map(|e| e.path()).filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().contains("-linux-"))
        }));
        dirs.push(d.into());
    }
    dirs.iter()
        .map(|d| d.join(format!("libnss_{}.so.2", module)))
        .find(|p| places.real(root, p).is_some())
}

fn new_modules(text: &str, memory: &mut Memory, library: impl Fn(&str) -> Option<PathBuf>) {
    let now = modules(text);
    let Some(known) = &mut memory.host_modules else {
        memory.host_modules = Some(now);
        memory.changed = true;
        return;
    };
    let before = clip(&known.iter().cloned().collect::<Vec<_>>().join(" "), 500);
    for m in now {
        if known.contains(&m) || known.len() >= MAX_KNOWN {
            continue;
        }
        let file = library(&m);
        if file.is_none() && USUAL.contains(&&*m) {
            continue; // it does nothing until it is installed
        }
        known.insert(m.clone());
        memory.changed = true;
        let what = match &file {
            Some(f) => format!(
                "That is {}, which every program loads that looks up a name.",
                f.display()
            ),
            None => "There is no such module in the usual directories yet.".into(),
        };
        memory.held.push(Held {
            finding: Finding::new(DNS_RULE, Severity::Medium, format!("Host names are looked up by a new module: {}", m))
                .key(format!("{}|{}", NSSWITCH, m))
                .detail(format!("The line hosts: in {} names the module {} now. {} It decides where names lead, and runs with the rights of the program that asks. If software for this was installed, that explains it.", NSSWITCH, m, what))
                .ev("path", NSSWITCH)
                .ev("module", &m)
                .ev("file", file.as_ref().map(|f| f.display().to_string()).unwrap_or_default())
                .ev("known_modules", &before),
            // (The packages are asked about the module. Without one, about the
            // file that names it.)
            file: file.unwrap_or_else(|| NSSWITCH.into()),
            kind: Kind::Hook,
            told: false,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::extended::anything;

    fn used(a: &[&str]) -> Used {
        a.iter().map(|a| (a.parse().unwrap(), RESOLV)).collect()
    }

    #[test]
    fn a_new_name_server_is_reported_once() {
        let mut m = Memory::default();
        let mut new = |a: &[&str]| new_name_servers(used(a), false, &mut m, || None).len();
        assert_eq!(new(&[]), 0);
        assert_eq!(new(&["192.0.2.1"]), 0, "the first");
        assert_eq!(new(&["192.0.2.66"]), 1);
        for a in ["192.0.2.1", "192.0.2.66"] {
            assert_eq!(new(&[a]), 0, "{}", a);
        }
        // Those in use are not forgotten, however many come and go.
        let mut m = Memory::default();
        let mut new = |a: &[&str]| new_name_servers(used(a), false, &mut m, || None).len();
        new(&["203.0.113.1"]);
        for i in 0..300u32 {
            let a = Ipv4Addr::from(0xc0000200 + i).to_string();
            assert_eq!(new(&["203.0.113.1", &a]), 1);
        }
        assert_eq!(new(&["203.0.113.1"]), 0);
        assert!(m.nameservers.unwrap().len() <= MAX_KNOWN);
    }

    #[test]
    fn addresses_as_the_library_reads_them() {
        let text = "# x\nnameserver 192.0.2.1\nnameserver 127.0.0.53\nsearch example.com\nnameserver fe80::1%eth0\nnameserver example.com\n";
        let want = ["192.0.2.1", "127.0.0.53", "fe80::1"].map(|a| a.parse().unwrap());
        assert_eq!(nameservers(text), BTreeSet::from(want));
        for (a, want) in [
            ("3221226051", "192.0.2.67"),
            ("0xc0000243", "192.0.2.67"),
            ("0300.0.02.0103", "192.0.2.67"),
            ("192.579", "192.0.2.67"),
            ("192.0.579", "192.0.2.67"),
            ("127.1", "127.0.0.1"),
            ("2130706433", "127.0.0.1"),
            ("::ffff:127.0.0.1", "127.0.0.1"),
            ("0", "0.0.0.0"),
        ] {
            assert_eq!(address(a), Some(want.parse().unwrap()), "{}", a);
        }
        for no in [
            "",
            "x",
            "1.2.3.4.5",
            "256.1",
            "1.2.3.256",
            "1.2.65536",
            "4294967296",
            "1..2",
            "08",
            "-1",
        ] {
            assert_eq!(address(no), None, "{}", no);
        }
    }

    #[test]
    fn from_a_server_elsewhere_to_one_on_this_host() {
        let new = |m: &mut Memory, a: &[&str], by: Option<&str>| -> Vec<Severity> {
            new_name_servers(used(a), false, m, || by.map(str::to_string))
                .iter()
                .map(|f| f.severity)
                .collect()
        };
        for own in ["127.0.0.1", "127.0.0.53", "::1", "0.0.0.0"] {
            let mut m = Memory::default();
            assert_eq!(new(&mut m, &["192.0.2.1"], None), []);
            assert_eq!(new(&mut m, &[own], None), [Severity::Medium], "{}", own);
            assert_eq!(new(&mut m, &[own], None), [], "once");
            assert_eq!(new(&mut m, &["192.0.2.1"], None), [], "and back");
        }
        let mut m = Memory::default();
        new(&mut m, &["192.0.2.1"], None);
        let by = Some("/usr/sbin/dnsmasq answers there");
        assert_eq!(new(&mut m, &["127.0.0.1"], by), [Severity::Low]);
        // Its own resolver from the start, and then another server.
        let mut m = Memory::default();
        assert_eq!(new(&mut m, &["127.0.0.1"], None), []);
        assert_eq!(new(&mut m, &["192.0.2.66"], None), [Severity::Medium]);
        // It has one, which does not know its servers yet as the host starts.
        let mut m = Memory::default();
        let mut early = |a: &[&str], waits| new_name_servers(used(a), waits, &mut m, || None).len();
        assert_eq!(early(&["127.0.0.53"], true), 0);
        assert_eq!(early(&["127.0.0.53", "192.0.2.1"], false), 0);
        assert_eq!(early(&["127.0.0.53", "192.0.2.66"], false), 1);
    }

    #[test]
    fn a_module_that_looks_up_names() {
        let line = |s: &str| format!("passwd: files x\n# hosts: files y\nhosts: {}\n", s);
        assert_eq!(
            modules(&line("files mdns4_minimal [NOTFOUND=return] dns # old")),
            BTreeSet::from(["files", "mdns4_minimal", "dns"].map(String::from))
        );
        let mut m = Memory::default();
        let lib = |n: &str| (n == "sss").then(|| PathBuf::from("/usr/lib64/libnss_sss.so.2"));
        let mut new = |s: &str| -> Vec<(PathBuf, Kind)> {
            m.held.clear();
            new_modules(&line(s), &mut m, lib);
            m.held.iter().map(|h| (h.file.clone(), h.kind)).collect()
        };
        assert_eq!(new("files dns"), [], "learned");
        assert_eq!(new("files dns"), []);
        assert_eq!(new("files evil dns"), [(NSSWITCH.into(), Kind::Hook)]);
        assert_eq!(new("files evil dns"), [], "once");
        // Its package says whether it is what it seems.
        let sss = PathBuf::from("/usr/lib64/libnss_sss.so.2");
        assert_eq!(new("files sss dns"), [(sss, Kind::Hook)]);
        assert_eq!(new("files resolve [!UNAVAIL=return] dns"), [], "not there");
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("names.rs"), |_, t| {
            nameservers(t);
            address(t);
            modules(t);
        });
    }
}
