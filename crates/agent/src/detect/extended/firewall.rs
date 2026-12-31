//! Does this host's firewall still keep anything out?
//!
//! There are many ways to switch a firewall off, and not all of them are a
//! command that says so. So the rules are read now and then, and compared with
//! what they did before.

use super::{shown, Memory};
use crate::util;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};
use tripvex_common::{Finding, Severity};

pub use super::starts::FIREWALL_RULE as RULE;
/// How the finding for a command starts.
pub const OFF: &str = "Firewall switched off";

const EVERY: Duration = Duration::from_secs(60);
/// A firewall that is restarted lets everything in for a moment.
const CONFIRM: Duration = Duration::from_secs(15);
/// After a boot it may come up later than the agent.
const AT_START: Duration = Duration::from_secs(180);
const MAX_RULES: u64 = 16 << 20;

/// Rules of programs that come and go by themselves: bans, containers, this
/// agent's own isolation.
fn passing(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "f2b",
        "fail2ban",
        "crowdsec",
        "sshguard",
        "docker",
        "kube",
        "cali",
        "cilium",
        "cni-",
        "netavark",
        "libvirt",
        "tripvex",
        "lxd",
        "incus",
        "ts-input",
        "blocklist",
    ]
    .iter()
    .any(|p| n.contains(p))
}

/// How much of what comes in the rules turn away.
#[derive(Serialize, Deserialize, Default, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Keeps {
    #[default]
    Nothing,
    /// Some ports are closed, everything else is open.
    Ports,
    /// Whatever is not let in by a rule.
    All,
}

/// Over IPv4 and over IPv6.
pub type Both = [Keeps; 2];

/// What a rule applies to, of all that comes in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Reach {
    /// An address, a set of addresses, a connection that is already open. To
    /// turn these away is a ban, or tidiness, and no firewall.
    Few,
    Ports,
    Link,
    Everyone,
}
use Reach::{Everyone, Few, Link, Ports};

#[derive(Debug, PartialEq)]
enum Then {
    Accept,
    Block,
    Return,
    Jump(String),
    Goto(String),
}

#[derive(Debug)]
struct Rule {
    then: Then,
    reach: Reach,
    /// Only for this family (0: IPv4), in a table for both.
    only: Option<usize>,
}

#[derive(Default)]
struct Chain {
    /// The kernel sends what comes in through it, over these families.
    input: [bool; 2],
    /// What none of its rules decides about is turned away.
    closed: bool,
    rules: Vec<Rule>,
}

type Chains = BTreeMap<String, Chain>;

/// The words of a rule. Quoted text is one word.
fn words(l: &str, apart: &[char]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut word: Option<String> = None;
    let (mut quoted, mut escaped) = (false, false);
    for c in l.chars() {
        if quoted {
            match c {
                _ if escaped => escaped = false,
                '\\' => {
                    escaped = true;
                    continue;
                }
                '"' => {
                    quoted = false;
                    continue;
                }
                _ => {}
            }
            word.get_or_insert_with(String::new).push(c);
        } else if c == '"' {
            quoted = true;
            word.get_or_insert_with(String::new);
        } else if c.is_whitespace() || apart.contains(&c) {
            out.extend(word.take());
            if apart.contains(&c) {
                out.push(c.into());
            }
        } else {
            word.get_or_insert_with(String::new).push(c);
        }
    }
    out.extend(word);
    out
}

/// Everybody is meant: 0.0.0.0/0, or half of all addresses.
fn anybody(a: &str) -> bool {
    a.rsplit_once('/')
        .is_some_and(|(_, n)| matches!(n, "0" | "1" | "0.0.0.0" | "128.0.0.0"))
}

fn from(not: bool, addresses: &[&str]) -> Reach {
    // ("All but these" is nearly everybody.)
    if not || addresses.iter().any(|a| anybody(a)) {
        Everyone
    } else {
        Few
    }
}

fn to(not: bool, addresses: &[&str]) -> Reach {
    let odd = |a: &&str| {
        let a = a.to_ascii_lowercase();
        a.starts_with("127.")
            || a.starts_with("ff")
            || a.starts_with("fe80")
            || a.starts_with("::1")
            || a.split('.')
                .next()
                .and_then(|n| n.parse::<u8>().ok())
                .is_some_and(|n| n >= 224)
    };
    match from(not, addresses) {
        Few if !addresses.iter().any(odd) => Ports,
        r => r,
    }
}

fn protocol(not: bool, names: &[&str]) -> Reach {
    let tcp = names
        .iter()
        .any(|p| matches!(*p, "tcp" | "6" | "all" | "0" | "ip"));
    let udp = names.iter().any(|p| matches!(*p, "udp" | "17"));
    match (tcp != not, udp) {
        (true, _) => Everyone,
        (false, true) => Ports,
        _ => Few,
    }
}

fn port(not: bool, ports: &[&str]) -> Reach {
    let most = |p: &&str| {
        let ends = p.split_once([':', '-']);
        ends.is_some_and(|(a, b)| {
            let n = |s: &str, or: u32| s.parse().unwrap_or(or);
            n(b, 65535).saturating_sub(n(a, 0)) > 60000
        })
    };
    if not || ports.iter().any(most) {
        Everyone
    } else {
        Ports
    }
}

/// (What is let in as a new connection is let in.)
fn state(not: bool, states: &[&str]) -> Reach {
    let new = states.iter().any(|s| s.eq_ignore_ascii_case("new"));
    if new != not {
        Everyone
    } else {
        Few
    }
}

fn link(not: bool, names: &[&str]) -> Reach {
    if not {
        Everyone
    } else if names.contains(&"lo") {
        Few
    } else {
        Link
    }
}

fn target(name: &str, goes: bool) -> Option<Then> {
    Some(match name {
        "ACCEPT" => Then::Accept,
        "DROP" | "REJECT" | "TARPIT" => Then::Block,
        "RETURN" => Then::Return,
        n if goes => Then::Goto(n.into()),
        n => Then::Jump(n.into()),
    })
}

/// A rule the way `iptables-save` prints it, after the name of its chain.
fn iptables_rule(w: &[&str]) -> Option<Rule> {
    let mut reach = Everyone;
    let mut not = false;
    let mut i = 0;
    while let Some(o) = w.get(i) {
        let v = w.get(i + 1).copied().unwrap_or("");
        let list: Vec<&str> = v.split(',').collect();
        let (r, n) = match *o {
            "!" => {
                not = true;
                i += 1;
                continue;
            }
            "-j" | "--jump" | "-g" | "--goto" => {
                let then = target(v, o.contains('g'))?;
                return Some(Rule {
                    then,
                    reach,
                    only: None,
                });
            }
            "-s" => (from(not, &[v]), 2),
            "-d" => (to(not, &[v]), 2),
            "-p" => (protocol(not, &[v]), 2),
            "-i" => (link(not, &[v]), 2),
            "-m" => match v {
                "tcp" | "udp" | "comment" | "multiport" | "state" | "conntrack" | "set"
                | "addrtype" | "iprange" => (Everyone, 2),
                _ => (Few, 2),
            },
            "--comment" => (Everyone, 2),
            "-c" => (Everyone, 3),
            "--dport" | "--dports" | "--ports" => (port(not, &list), 2),
            "--sport" | "--sports" => (port(not, &list).max(Few), 2),
            "--state" | "--ctstate" => (state(not, &list), 2),
            // (Every new connection starts with one.)
            "--tcp-flags" if w.get(i + 2) == Some(&"SYN") && !not => (Everyone, 3),
            "--tcp-flags" => (Few, 3),
            "--syn" => (Everyone, 1),
            "--match-set" => match w.get(i + 2) {
                Some(d) if d.starts_with("dst") => (Ports, 3),
                _ => (from(not, &[]), 3),
            },
            // (What is for this host. Anything else does not come in here.)
            "--dst-type" if list.contains(&"LOCAL") && !not => (Everyone, 2),
            "--src-range" => (from(not, &[]), 2),
            _ => (Few, 1),
        };
        reach = reach.min(r);
        not = false;
        i += n;
    }
    None
}

/// The values at `w[i]`: one, a list, or a set in braces. And where it goes on.
fn values<'a>(w: &[&'a str], mut i: usize) -> (bool, Vec<&'a str>, usize) {
    let not = w.get(i) == Some(&"!=");
    i += usize::from(not || w.get(i) == Some(&"=="));
    let mut out = Vec::new();
    if w.get(i) == Some(&"{") {
        i += 1;
        while let Some(v) = w.get(i).filter(|v| **v != "}") {
            if *v != "," {
                out.push(*v);
            }
            i += 1;
        }
        return (not, out, i + 1);
    }
    while let Some(v) = w.get(i) {
        out.push(*v);
        i += 1;
        if w.get(i) != Some(&",") {
            break;
        }
        i += 1;
    }
    (not, out, i)
}

/// Who a comparison with these values lets through. (`true`: all others.)
type Compared = fn(bool, &[&str]) -> Reach;

/// The rules a line of `nft list ruleset` stands for. (With a verdict map it
/// is one for each entry.)
fn nft_rules(w: &[&str]) -> Vec<Rule> {
    let mut reach = Everyone;
    let mut only = None;
    let mut i = 0;
    let end = |then, reach, only| vec![Rule { then, reach, only }];
    while let Some(o) = w.get(i) {
        let next = w.get(i + 1).copied().unwrap_or("");
        // What is compared, and where its values start.
        let (what, at): (Compared, usize) = match *o {
            "accept" => return end(Then::Accept, reach, only),
            "drop" | "reject" => return end(Then::Block, reach, only),
            "return" => return end(Then::Return, reach, only),
            "jump" => return end(Then::Jump(next.into()), reach, only),
            "goto" => return end(Then::Goto(next.into()), reach, only),
            // Extensions of iptables, which older versions print as a remark.
            "xt" if next == "target" => match w.get(i + 2).and_then(|t| target(t, false)) {
                Some(Then::Jump(_)) | None => {
                    i += 3;
                    continue;
                }
                Some(then) => return end(then, reach, only),
            },
            "xt" => {
                let name = w.get(i + 2).copied().unwrap_or("");
                reach = reach.min(known_match(name));
                i += 3;
                continue;
            }
            "#" | "counter" | "log" | ";" => {
                i += 1;
                continue;
            }
            "packets" | "bytes" | "comment" | "prefix" | "level" | "group" | "flags" | "name" => {
                i += 2;
                continue;
            }
            x if x.starts_with("xt_") => {
                match target(&x[3..], false) {
                    // (`xt_LOG` decides nothing.)
                    Some(Then::Jump(m)) if m.starts_with(|c: char| c.is_ascii_uppercase()) => {}
                    Some(Then::Jump(m)) => reach = reach.min(known_match(&m)),
                    Some(then) => return end(then, reach, only),
                    None => {}
                }
                i += 1;
                continue;
            }
            "iifname" | "iif" => (link, i + 1),
            "meta" if matches!(next, "iifname" | "iif") => (link, i + 2),
            "meta" if next == "l4proto" => (protocol, i + 2),
            "meta" if next == "nfproto" => {
                only = match w.get(i + 2) {
                    Some(&"ipv4") => Some(0),
                    Some(&"ipv6") => Some(1),
                    _ => None,
                };
                i += 3;
                continue;
            }
            "ip" | "ip6" => {
                only = Some(usize::from(*o == "ip6"));
                match next {
                    "saddr" => (from, i + 2),
                    "daddr" => (to, i + 2),
                    "protocol" | "nexthdr" => (protocol, i + 2),
                    _ => (|_, _| Few, i + 2),
                }
            }
            "tcp" | "udp" | "th" if next == "dport" => (port, i + 2),
            "tcp" if next == "flags" => {
                // `tcp flags syn / fin,syn,rst,ack`, `... & (...) == syn`
                let rest = &w[i + 2..];
                let to = rest.iter().position(|t| STOPS.contains(t));
                let rest = &rest[..to.unwrap_or(rest.len())];
                let syn = rest.starts_with(&["syn", "/"]) || rest.ends_with(&["==", "syn"]);
                reach = reach.min(if syn { Everyone } else { Few });
                i += 2 + rest.len();
                continue;
            }
            "ct" if next == "state" => (state, i + 2),
            "fib" => {
                let local = w[i..].starts_with(&["fib", "daddr", "type", "local"]);
                reach = reach.min(if local { Everyone } else { Few });
                i += 4;
                continue;
            }
            _ => {
                reach = Few;
                i += 1;
                continue;
            }
        };
        if w.get(at) == Some(&"vmap") {
            return verdict_map(&w[at + 1..], what, reach, only);
        }
        let (not, v, then) = values(w, at);
        reach = reach.min(what(not, &v));
        i = then;
    }
    Vec::new()
}

/// Where the conditions of a rule end for certain.
const STOPS: &[&str] = &[
    "counter", "accept", "drop", "reject", "return", "jump", "goto", "log", "limit", "ct", "meta",
    "comment", "ip", "ip6", "iifname", "iif", "xt",
];

/// The matches of iptables that restrict nothing by themselves.
fn known_match(name: &str) -> Reach {
    match name {
        "comment" | "tcp" | "udp" | "tcpudp" => Everyone,
        "multiport" => Ports,
        _ => Few,
    }
}

/// `tcp dport vmap { 22 : accept, 23 : jump telnet }`
fn verdict_map(
    w: &[&str],
    what: fn(bool, &[&str]) -> Reach,
    reach: Reach,
    only: Option<usize>,
) -> Vec<Rule> {
    let entries = w.split(|t| matches!(*t, "," | "{" | "}"));
    entries
        .filter_map(|e| {
            let at = e.iter().position(|t| *t == ":")?;
            let then = match e.get(at + 1..)? {
                ["accept"] => Then::Accept,
                ["drop"] => Then::Block,
                ["return"] => Then::Return,
                ["jump", c] => Then::Jump((*c).into()),
                ["goto", c] => Then::Goto((*c).into()),
                _ => return None,
            };
            Some(Rule {
                then,
                reach: reach.min(what(false, &e[..at])),
                only,
            })
        })
        .collect()
}

/// The line that says which family the rules after it are for: the text of
/// `iptables-save` doesn't tell.
const V6: &str = "# IPv6";
const V4: &str = "# IPv4";

/// What `nft list ruleset` and `iptables-save` print, chain by chain.
fn chains(text: &str) -> Chains {
    let mut chains = Chains::new();
    let (mut table, mut chain) = (String::new(), String::new());
    let mut families = [true, false];
    let (mut open, mut depth) = (String::new(), 0i64);
    for l in text.lines().map(str::trim) {
        if l == V4 || l == V6 {
            families = [l == V4, l == V6];
            (table, chain) = (String::new(), String::new());
            continue;
        }
        let w: Vec<&str> = l.split_whitespace().collect();
        match w[..] {
            ["table", family, name, ..] => {
                families = match family {
                    "ip" => [true, false],
                    "ip6" => [false, true],
                    "inet" => [true, true],
                    _ => [false, false],
                };
                table = format!("{} {}", family, name);
                chain.clear();
                continue;
            }
            ["chain", name, ..] if !table.starts_with('*') => {
                chain = format!("{}/{}", table, name);
                continue;
            }
            // iptables: "*filter", ":INPUT DROP [0:0]", "-A INPUT -j DROP".
            [t] if t.starts_with('*') => {
                table = format!("{}{}", t, if families[1] { "6" } else { "" });
                continue;
            }
            _ => {}
        }
        if table.starts_with('*') {
            if !table.starts_with("*filter") {
                continue;
            }
            // (Counters come first, if they are printed at all.)
            let l = match l.strip_prefix('[').and_then(|r| r.split_once("] ")) {
                Some((_, rest)) => rest,
                None => l,
            };
            if let Some(c) = l.strip_prefix(':') {
                let mut c = c.split_whitespace();
                let (name, policy) = (c.next().unwrap_or(""), c.next());
                let c = chains.entry(format!("{}/{}", table, name)).or_default();
                if name == "INPUT" {
                    c.input = families;
                }
                c.closed = policy == Some("DROP");
            } else if l.starts_with("-A ") {
                let w = words(l, &[]);
                let w: Vec<&str> = w.iter().map(String::as_str).collect();
                if let Some(mut r) = iptables_rule(w.get(2..).unwrap_or_default()) {
                    if let Then::Jump(n) | Then::Goto(n) = &mut r.then {
                        *n = format!("{}/{}", table, n);
                    }
                    let c = chains.entry(format!("{}/{}", table, w[1])).or_default();
                    c.rules.extend(Some(r).filter(|r| r.reach != Few));
                }
            }
            continue;
        }
        if chain.is_empty() {
            continue;
        }
        if l == "}" && open.is_empty() {
            chain.clear();
            continue;
        }
        // (A long list goes on in the next line.)
        open.push_str(l);
        open.push(' ');
        depth += l.matches('{').count() as i64 - l.matches('}').count() as i64;
        if depth > 0 && open.len() < 1 << 20 {
            continue;
        }
        depth = 0;
        let w = words(&std::mem::take(&mut open), &['{', '}', ',', ';']);
        let w: Vec<&str> = w.iter().map(String::as_str).collect();
        let c = chains.entry(chain.clone()).or_default();
        if w.first() == Some(&"type") && w.contains(&"hook") {
            if w.windows(2).any(|p| p == ["hook", "input"]) {
                c.input = families;
            }
            c.closed = w.windows(2).any(|p| p == ["policy", "drop"]);
            continue;
        }
        for mut r in nft_rules(&w) {
            if let Then::Jump(n) | Then::Goto(n) = &mut r.then {
                *n = format!("{}/{}", table, n);
            }
            c.rules.extend(Some(r).filter(|r| r.reach != Few));
        }
    }
    chains
}

/// What a chain does with what comes in, rule by rule, and whether anything
/// is left for the rules after it.
fn walk<'a>(
    chains: &'a Chains,
    name: &'a str,
    family: usize,
    been: &mut BTreeMap<&'a str, (Keeps, bool)>,
    deep: usize,
) -> (Keeps, bool) {
    if let Some(known) = been.get(name) {
        return *known;
    }
    // (The kernel itself allows 16.)
    if deep > 100 {
        return (Keeps::Nothing, true);
    }
    // (Should a chain lead back to itself.)
    been.insert(name, (Keeps::Nothing, true));
    let mut keeps = Keeps::Nothing;
    let mut left = true;
    let pass = passing(name);
    for r in chains.get(name).map_or(&[][..], |c| &c.rules) {
        if r.only.is_some_and(|f| f != family) {
            continue;
        }
        match &r.then {
            Then::Accept if r.reach == Everyone => left = false,
            Then::Accept => {}
            Then::Return if r.reach == Everyone => break,
            Then::Return => {}
            Then::Block if pass => {}
            Then::Block if r.reach == Ports => keeps = keeps.max(Keeps::Ports),
            Then::Block => {
                keeps = Keeps::All;
                left = r.reach != Everyone;
            }
            Then::Jump(to) | Then::Goto(to) => {
                let (k, l) = walk(chains, to, family, been, deep + 1);
                keeps = keeps.max(if r.reach == Ports {
                    k.min(Keeps::Ports)
                } else {
                    k
                });
                if r.reach == Everyone {
                    left = l;
                    if left && matches!(r.then, Then::Goto(_)) {
                        break;
                    }
                }
            }
        }
        if !left {
            break;
        }
    }
    been.insert(name, (keeps, left));
    (keeps, left)
}

/// How much do these rules keep out? Each chain is read in order: what stands
/// behind a rule that lets everybody in does not count any more.
pub fn keeps(text: &str) -> Both {
    let chains = chains(text);
    let one = |family: usize| {
        let mut been = BTreeMap::new();
        let first = chains.iter().filter(|(_, c)| c.input[family]);
        first
            .map(|(name, c)| {
                let (keeps, left) = walk(&chains, name, family, &mut been, 0);
                if left && c.closed && !passing(name) {
                    Keeps::All
                } else {
                    keeps
                }
            })
            .max()
            .unwrap_or_default()
    };
    [one(0), one(1)]
}

/// A command that takes rules away was given. Often others follow that put new
/// ones in their place, so only a look at the rules tells what it did.
struct Hint {
    /// Medium if it does nothing else, low if it only may have.
    finding: Finding,
    at: Instant,
}

impl Hint {
    fn sure(&self) -> bool {
        self.finding.severity > Severity::Low
    }
}

#[derive(Default)]
pub struct Firewall {
    looked: Option<Instant>,
    /// Look at the next chance, however short ago the last look was.
    due: bool,
    /// How long that took: with a great many rules it is not done often.
    took: Duration,
    /// The last look got no answer.
    blind: bool,
    /// So many looks in a row could not tell.
    failed: u64,
    open_since: Option<Instant>,
    /// The rules were read since the last pass.
    asked: bool,
    /// A program that changes the rules was started.
    touched: Option<Instant>,
    /// When that was, for the rules that were read last.
    changed_at: Option<Instant>,
    hints: Vec<Hint>,
    /// Such a command was reported although there was nothing to switch off.
    for_nothing: bool,
}

/// So many commands are remembered at one time, for so long.
const MAX_HINTS: usize = 10;
const KEEP_HINTS: Duration = Duration::from_secs(150);

/// Is nf_tables part of the kernel itself, not a module? Then nothing in /sys
/// tells of it.
fn built_in() -> bool {
    static BUILT_IN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *BUILT_IN.get_or_init(|| {
        let release = util::read_lossy("/proc/sys/kernel/osrelease").unwrap_or_default();
        let list = format!("/lib/modules/{}/modules.builtin", release.trim());
        if let Some(l) = util::read_lossy(list) {
            return l.contains("/nf_tables.ko");
        }
        // Ten megabytes at most, once.
        let Ok(f) = std::fs::File::open("/proc/kallsyms") else {
            return false;
        };
        use std::io::BufRead;
        std::io::BufReader::with_capacity(1 << 16, f)
            .split(b'\n')
            .map_while(Result::ok)
            .any(|l| l.ends_with(b" nft_register_chain_type"))
    })
}

/// The rules as they are. `None`: that could not be found out.
fn rules() -> Option<String> {
    let mut out = String::new();
    let mut read = |names: &[&str], args: &[&str]| {
        let dirs = ["/usr/sbin", "/sbin", "/usr/bin", "/usr/local/sbin"];
        let p = names
            .iter()
            .flat_map(|n| dirs.iter().map(move |d| format!("{}/{}", d, n)))
            .find(|p| Path::new(p).exists())?;
        let o =
            util::run_cmd_capped(&p, args, Duration::from_secs(5), MAX_RULES).filter(|o| o.ok)?;
        let v6 = names[0].starts_with("ip6");
        out.push_str(&format!("{}\n{}\n", if v6 { V6 } else { V4 }, o.stdout));
        Some(())
    };
    // (Asking would load the kernel's part of it. Without that there are no
    // rules.)
    if Path::new("/sys/module/nf_tables").exists() || built_in() {
        read(&["nft"], &["list", "ruleset"]).or_else(|| {
            let v6 = read(&["ip6tables-nft-save", "ip6tables-save"], &[]);
            read(&["iptables-nft-save", "iptables-save"], &[]).and(v6)
        })?;
    }
    for (names, save) in [
        ("ip_tables_names", "iptables"),
        ("ip6_tables_names", "ip6tables"),
    ] {
        let used = util::read_lossy(format!("/proc/net/{}", names)).unwrap_or_default();
        if used.lines().any(|t| t == "filter") {
            read(
                &[&format!("{}-legacy-save", save), &format!("{}-save", save)],
                &[],
            )?;
        }
    }
    Some(out)
}

impl Firewall {
    pub fn look_soon(&mut self) {
        self.due = true;
    }

    /// Is it still to be seen what became of a change?
    pub fn waits(&self) -> bool {
        // (Where the rules can't be read there is nothing to wait for. A single
        // look can fail.)
        self.failed < 2 && (self.due || self.open_since.is_some())
            || self.hints.iter().any(Hint::sure)
    }

    /// Did this agent read the rules since this was asked last?
    pub fn asked(&mut self) -> bool {
        std::mem::take(&mut self.asked)
    }

    /// A command that changes rules was given.
    pub fn touched(&mut self) {
        self.touched.get_or_insert_with(Instant::now);
    }

    /// Somebody who may do so gave a command that takes rules away.
    pub fn hint(&mut self, finding: Finding, now: Instant) {
        let h = Hint { finding, at: now };
        let most = if h.sure() { MAX_HINTS } else { MAX_HINTS / 2 };
        self.touched();
        if self.hints.len() < most {
            self.hints.push(h);
        }
    }

    /// Is it time to see what became of a command that does nothing but
    /// switch the firewall off?
    fn ripe(&self, now: Instant) -> bool {
        let mut sure = self.hints.iter().filter(|h| h.sure());
        let since = |h: &Hint| now.saturating_duration_since(h.at);
        let Some(first) = sure.next() else {
            return false;
        };
        let last = sure.next_back().unwrap_or(first);
        // (Where the rules can't be read there is nothing to wait for.)
        self.blind || since(last) >= CONFIRM || since(first) >= 4 * CONFIRM
    }

    /// Reading them again would not take up much of the time. (It can take
    /// seconds where there are many rules.)
    fn rested(&self) -> bool {
        self.looked.is_none_or(|t| t.elapsed() >= self.took * 20)
    }

    /// Between two slow passes: only if a command waits for its answer.
    pub fn answer(&mut self, now: Instant, memory: &mut Memory) -> Option<Finding> {
        (self.rested() && self.ripe(now))
            .then(|| self.read(now, memory))
            .flatten()
    }

    pub fn look(&mut self, memory: &mut Memory) -> Option<Finding> {
        let now = Instant::now();
        let long = match self.open_since {
            Some(t) => now.saturating_duration_since(t) >= CONFIRM,
            None => self
                .looked
                .is_none_or(|t| t.elapsed() >= EVERY.max(self.took * 200)),
        };
        // (By then the command has done what it does.)
        let soon = self.touched.is_some_and(|t| t.elapsed().as_secs() >= 2);
        if !self.rested() || !(self.due || long || soon || self.ripe(now)) {
            return None;
        }
        self.read(now, memory)
    }

    fn read(&mut self, now: Instant, memory: &mut Memory) -> Option<Finding> {
        self.changed_at = self.touched.take();
        self.asked = true;
        self.due = false;
        let text = rules();
        self.took = now.elapsed();
        let first = self.looked.replace(now).is_none();
        self.judge(text.as_deref().map(keeps), first, now, memory)
    }

    /// `is`: what the rules keep out now, if they could be read.
    fn judge(
        &mut self,
        is: Option<Both>,
        first: bool,
        now: Instant,
        memory: &mut Memory,
    ) -> Option<Finding> {
        self.blind = is.is_none();
        self.failed = if self.blind { self.failed + 1 } else { 0 };
        let ripe = self.ripe(now);
        self.hints
            .retain(|h| now.saturating_duration_since(h.at) < KEEP_HINTS);
        let mut sure = || {
            let mut h = std::mem::take(&mut self.hints);
            h.retain(Hint::sure);
            h
        };
        let Some(is) = is else {
            let hints = if ripe { sure() } else { Vec::new() };
            return told(hints, "The rules of the firewall could not be read, so whether it still keeps anything out is not known.");
        };
        let was = memory.keeps_out.unwrap_or_default();
        let lost: Vec<usize> = (0..2).filter(|i| is[*i] < was[*i]).collect();
        if lost.is_empty() {
            memory.changed |= memory.keeps_out != Some(is);
            memory.keeps_out = Some(is);
            self.open_since = None;
            if is != Both::default() {
                // Whatever they did, it is not that. (Those of just now may
                // not have done it yet.)
                self.hints
                    .retain(|h| now.saturating_duration_since(h.at).as_secs() < 2);
                return None;
            }
            if !ripe {
                return None;
            }
            let hints = sure();
            if std::mem::replace(&mut self.for_nothing, true) {
                return None;
            }
            // Nothing is open now that was not before. But who does this?
            let mut f = told(hints, "There were no rules that kept anything out before either, so this changed nothing. It is reported once.")?;
            f.severity = Severity::Low;
            f.title = f
                .title
                .replacen(OFF, "Firewall switched off, although none was up", 1);
            return Some(f.key("none"));
        }
        // (In the future, if the host has just started.)
        let from = if first {
            now + AT_START
        } else {
            self.changed_at.unwrap_or(now)
        };
        let since = *self.open_since.get_or_insert(from);
        let long = now >= since && now.duration_since(since) >= CONFIRM;
        if !long && !ripe {
            return None;
        }
        self.open_since = None;
        memory.keeps_out = Some(is);
        memory.changed = true;
        let over = match lost[..] {
            [0] if was[1] > Keeps::Nothing => " over IPv4",
            [1] if was[0] > Keeps::Nothing => " over IPv6",
            _ => "",
        };
        let left = match lost.iter().map(|i| is[*i]).max() {
            Some(Keeps::Ports) => "only rules that close single ports are left",
            _ => "no rule that drops or rejects incoming traffic is left",
        };
        let change = format!("{}{}", left, over);
        let hints = std::mem::take(&mut self.hints);
        let then = format!("The rules were read afterwards: {}.", change);
        if let Some(mut f) = told(hints, &then) {
            f.severity = Severity::Medium;
            return Some(f.key("open").ev("change", change));
        }
        // Someone opened a port, or there never was more than that.
        let ports = lost.iter().all(|i| was[*i] == Keeps::Ports);
        let (severity, title) = if ports {
            let t = "This host's firewall no longer closes any port";
            (Severity::Low, t)
        } else {
            let t = "This host's firewall no longer keeps anything out";
            (Severity::Medium, t)
        };
        Some(
            Finding::new(RULE, severity, format!("{}{}", title, over))
                .key("open")
                .detail("Until now there were firewall rules that turned away what comes in. They are gone, or a rule in front lets everything through. Intruders do this to reach services on this host. Administrators do it while they look for a network problem, and then it should be switched on again.")
                .ev("change", change),
        )
    }
}

/// One finding for all the commands that were given.
fn told(mut hints: Vec<Hint>, what_now: &str) -> Option<Finding> {
    // (The clearest first.)
    hints.sort_by_key(|h| !h.sure());
    let all: Vec<String> = hints
        .iter()
        .filter_map(|h| h.finding.evidence.get("cmdline"))
        .map(|c| util::clip(&shown(c), 200))
        .collect();
    let mut f = hints.into_iter().next()?.finding;
    f.detail = format!("{} {}", f.detail, what_now);
    if all.len() > 1 {
        f = f.ev("commands", all.join("; "));
    }
    Some(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::extended::anything;
    use Keeps::{All, Nothing};

    /// What an `nft` table with these rules for incoming traffic keeps out.
    fn nft(rules: &str) -> Keeps {
        let text = format!("table inet filter {{\n\tset bad {{\n\t\ttype ipv4_addr\n\t\telements = {{ 192.0.2.1,\n\t\t\t     192.0.2.2 }}\n\t}}\n\tchain input {{\n\t\ttype filter hook input priority filter; policy accept;\n\t\t{}\n\t}}\n\tchain rest {{\n\t\tcounter packets 0 bytes 0 drop\n\t}}\n\tchain ssh {{\n\t\ttcp dport 22 accept\n\t}}\n\tchain any {{\n\t\taccept\n\t}}\n}}\n", rules);
        let [v4, v6] = keeps(&text);
        assert_eq!(v4, v6, "{}", rules);
        v4
    }

    fn ipt(policy: &str, rules: &str) -> Keeps {
        let text = format!("*nat\n:PREROUTING ACCEPT [0:0]\n:INPUT DROP [0:0]\nCOMMIT\n*filter\n:INPUT {} [0:0]\n:FORWARD DROP [0:0]\n:f2b-sshd - [0:0]\n:rest - [0:0]\n:any - [0:0]\n:back - [0:0]\n{}\n-A f2b-sshd -s 192.0.2.9/32 -j REJECT --reject-with icmp-port-unreachable\n-A f2b-sshd -j RETURN\n-A rest -j DROP\n-A any -j ACCEPT\n-A back -j RETURN\n-A back -j DROP\nCOMMIT\n", policy, rules);
        assert_eq!(keeps(&text)[1], Nothing);
        let v6 = keeps(&format!("{}\n{}", V6, text));
        assert_eq!(v6, [Nothing, keeps(&text)[0]]);
        v6[1]
    }

    #[test]
    fn rules_that_keep_something_out() {
        for (rules, is) in [
            ("", Nothing),
            ("tcp dport 22 accept", Nothing),
            ("tcp dport 23 drop", Keeps::Ports),
            ("tcp dport vmap { 22 : accept, 23 : drop }", Keeps::Ports),
            ("udp dport 53 jump rest", Keeps::Ports),
            ("drop", All),
            ("meta l4proto tcp reject with tcp reset", All),
            ("tcp flags syn / fin,syn,rst,ack drop", All),
            ("ct state new drop", All),
            ("iifname \"eth0\" counter packets 1 bytes 60 drop", All),
            ("ip saddr != 192.0.2.0/24 drop comment \"accept\"\n\t\tip6 saddr != fd00::/8 drop", All),
            ("jump rest", All),
            ("iifname vmap { \"lo\" : accept, \"eth0\" : jump rest }", All),
            ("ct state vmap { established : accept, related : accept, invalid : drop }\n\t\tjump ssh\n\t\tgoto rest", All),
            // What is let in before that does not matter, as long as it is
            // not everything.
            ("ct state established,related accept\n\t\tiifname \"lo\" accept\n\t\tjump ssh\n\t\tip saddr 192.0.2.7 accept\n\t\tip protocol icmp accept\n\t\tlimit rate 5/minute accept\n\t\tlog prefix \"accept \" drop", All),
            ("tcp dport { 22, 80, 443 } ct state new accept\n\t\tdrop", All),
            ("accept\n\t\tdrop", Nothing),
            ("counter packets 3 bytes 180 accept\n\t\tdrop", Nothing),
            ("accept comment \"x\"\n\t\tjump rest", Nothing),
            ("meta l4proto tcp accept\n\t\tdrop", Nothing),
            ("ct state new accept\n\t\tdrop", Nothing),
            ("tcp dport 0-65535 accept\n\t\tdrop", Nothing),
            ("iifname != \"lo\" accept\n\t\tdrop", Nothing),
            ("jump any\n\t\tdrop", Nothing),
            ("tcp dport 23 drop\n\t\taccept\n\t\tdrop", Keeps::Ports),
            // Bans.
            ("ip saddr 192.0.2.1 drop", Nothing),
            ("ip saddr @bad counter packets 0 bytes 0 drop", Nothing),
            ("ip saddr { 192.0.2.1, 192.0.2.8 } tcp dport 22 reject", Nothing),
            ("ct state invalid drop", Nothing),
            ("limit rate over 100/second drop", Nothing),
            // The way iptables-nft writes its extensions.
            ("counter packets 0 bytes 0 # xt_REJECT", All),
            ("meta l4proto tcp xt match \"tcp\" counter packets 0 bytes 0 xt target \"REJECT\"", All),
            ("ip saddr 192.0.2.1 xt target \"REJECT\"", Nothing),
            ("xt match \"comment\" counter packets 0 bytes 0 accept\n\t\tdrop", Nothing),
            ("xt target \"LOG\"\n\t\tdrop", All),
        ] {
            assert_eq!(nft(rules), is, "{}", rules);
        }
        for (policy, rules, is) in [
            ("DROP", "", All),
            ("ACCEPT", "", Nothing),
            ("ACCEPT", "-A INPUT -p tcp -m tcp --dport 23 -j REJECT --reject-with icmp-port-unreachable", Keeps::Ports),
            ("ACCEPT", "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -j DROP", All),
            ("ACCEPT", "-A INPUT -j rest", All),
            ("ACCEPT", "-A INPUT -i eth0 -m comment --comment \"no -j ACCEPT here\" -j DROP", All),
            ("ACCEPT", "-A INPUT ! -s 192.0.2.0/24 -j DROP", All),
            ("ACCEPT", "-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j DROP", All),
            ("DROP", "-A INPUT -i lo -j ACCEPT\n-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -s 192.0.2.4/32 -j ACCEPT\n-A INPUT -i eth1 -j ACCEPT\n-A INPUT -p icmp -j ACCEPT\n-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT", All),
            ("ACCEPT", "-A INPUT -j ACCEPT\n-A INPUT -j DROP", Nothing),
            ("DROP", "-A INPUT -p tcp -j ACCEPT", Nothing),
            ("DROP", "-A INPUT -s 0.0.0.0/1 -j ACCEPT", Nothing),
            ("DROP", "-A INPUT -m comment --comment \"let me in\" -j ACCEPT", Nothing),
            ("DROP", "-A INPUT -m state --state NEW,ESTABLISHED -j ACCEPT", Nothing),
            ("DROP", "-A INPUT -p tcp -m tcp --dport 1:65535 -j ACCEPT", Nothing),
            ("DROP", "-A INPUT -j any", Nothing),
            ("ACCEPT", "-A INPUT -j back", Nothing),
            // Bans.
            ("ACCEPT", "-A INPUT -s 198.51.100.7/32 -j DROP", Nothing),
            ("ACCEPT", "-A INPUT -m set --match-set blacklist src -j DROP", Nothing),
            ("ACCEPT", "-A INPUT -p tcp -j f2b-sshd", Nothing),
            ("DROP", "-A INPUT -p tcp -j f2b-sshd", All),
        ] {
            assert_eq!(ipt(policy, rules), is, "{} {}", policy, rules);
        }
        assert_eq!(keeps(""), [Nothing; 2]);
        // What is only passed on does not come in here, and what this agent
        // or a ban puts up is no firewall.
        let closed = |table: &str, hook: &str| {
            keeps(&format!("table {} {{\n\tchain input {{\n\t\ttype filter hook {} priority 0; policy drop;\n\t}}\n}}\n", table, hook))
        };
        assert_eq!(closed("inet filter", "input"), [All; 2]);
        assert_eq!(closed("ip6 filter", "input"), [Nothing, All]);
        assert_eq!(closed("inet filter", "forward"), [Nothing; 2]);
        assert_eq!(closed("inet tripvex_isolate", "input"), [Nothing; 2]);
        // For both families, but the rule is for one.
        let mixed = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\tmeta nfproto ipv4 accept\n\t}\n}\n";
        assert_eq!(keeps(mixed), [Nothing, All]);
    }

    /// As `ufw` sets it up. Its rules stay when somebody opens the policy.
    #[test]
    fn ufw_with_its_policy_taken_away() {
        let ufw = |policy: &str| {
            keeps(&format!("*filter\n:INPUT {} [0:0]\n:ufw-before-input - [0:0]\n:ufw-after-input - [0:0]\n:ufw-not-local - [0:0]\n:ufw-skip-to-policy-input - [0:0]\n:ufw-user-input - [0:0]\n-A INPUT -j ufw-before-input\n-A INPUT -j ufw-after-input\n-A ufw-after-input -p udp -m udp --dport 137 -j ufw-skip-to-policy-input\n-A ufw-after-input -m addrtype --dst-type BROADCAST -j ufw-skip-to-policy-input\n-A ufw-before-input -i lo -j ACCEPT\n-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A ufw-before-input -m conntrack --ctstate INVALID -j DROP\n-A ufw-before-input -j ufw-not-local\n-A ufw-before-input -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT\n-A ufw-before-input -j ufw-user-input\n-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN\n-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j LOG\n-A ufw-not-local -j DROP\n-A ufw-skip-to-policy-input -j DROP\n-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n", policy))[0]
        };
        assert_eq!(ufw("DROP"), All);
        assert_eq!(ufw("ACCEPT"), Keeps::Ports);
    }

    #[test]
    fn chains_that_lead_in_circles_or_nowhere() {
        let mut t = String::from("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j c0\n");
        for i in 0..60 {
            // (Two ways from each to the next: 2^60 in all.)
            t += &format!("-A c{} -j c{}\n-A c{} -j c{}\n", i, i + 1, i, i + 1);
        }
        t += "-A c60 -j c0\n-A c60 -j gone\n";
        assert_eq!(keeps(&t)[0], Nothing);
        assert_eq!(keeps(&(t + "-A c60 -j DROP\n"))[0], All);
        for odd in [
            "-A",
            "-A INPUT",
            "-A INPUT -j",
            ":",
            "table",
            "chain",
            "}",
            "*",
            "[",
            "[0:0] ",
        ] {
            keeps(&format!("*filter\n{}\n", odd));
            keeps(&format!("table ip x {{\nchain y {{\n{}\n", odd));
        }
    }

    fn hint(cmd: &str, severity: Severity) -> Finding {
        Finding::new(RULE, severity, format!("{}: {}", OFF, cmd))
            .detail("The command removes all rules of the firewall.")
            .ev("cmdline", cmd)
    }

    struct Test {
        f: Firewall,
        m: Memory,
        t: Instant,
    }

    impl Test {
        fn new() -> Test {
            Test {
                f: Firewall::default(),
                m: Memory::default(),
                t: Instant::now(),
            }
        }
        fn at(&self, s: u64) -> Instant {
            self.t + Duration::from_secs(s)
        }
        fn see(&mut self, is: Keeps, first: bool, s: u64) -> Option<Finding> {
            let at = self.at(s);
            self.f.judge(Some([is, Nothing]), first, at, &mut self.m)
        }
        fn gives(&mut self, cmd: &str, severity: Severity, s: u64) {
            let at = self.at(s);
            self.f.hint(hint(cmd, severity), at);
        }
    }

    #[test]
    fn reported_once_and_not_for_a_restart() {
        let mut t = Test::new();
        let mut see = |is, first, s| t.see(is, first, s).is_some();
        assert!(!see(Nothing, true, 0), "there never was one");
        assert!(!see(All, false, 60));
        assert!(!see(Nothing, false, 120));
        assert!(!see(All, false, 135), "restarted");
        assert!(!see(Nothing, false, 200));
        assert!(see(Nothing, false, 215));
        assert!(!see(Nothing, false, 230));
        assert!(!see(All, false, 300));
        // The agent is started with the host, before the firewall.
        assert!(!see(Nothing, true, 400) && !see(Nothing, false, 420));
        assert!(!see(Nothing, false, 579));
        assert!(see(Nothing, false, 600));
    }

    #[test]
    fn a_command_is_reported_if_the_rules_are_gone_afterwards() {
        let mut t = Test::new();
        assert!(t.see(All, true, 0).is_none());
        t.gives("iptables -F", Severity::Medium, 100);
        t.gives("iptables -P INPUT ACCEPT", Severity::Medium, 101);
        assert!(!t.f.ripe(t.at(110)) && t.f.ripe(t.at(117)));
        assert!(t.see(Nothing, false, 105).is_none(), "wait what follows");
        let f = t.see(Nothing, false, 117).unwrap();
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.title, "Firewall switched off: iptables -F");
        assert_eq!(
            f.evidence["commands"],
            "iptables -F; iptables -P INPUT ACCEPT"
        );
        assert!(f.detail.contains("no rule that drops"), "{}", f.detail);
        assert!(t.see(Nothing, false, 140).is_none());

        // A site's own script, that starts with `iptables -F`.
        assert!(t.see(All, false, 200).is_none());
        for i in 0..5 {
            t.gives("iptables -F", Severity::Medium, 300 + i * 100);
            assert!(t.see(Nothing, false, 301 + i * 100).is_none());
            assert!(t.see(All, false, 317 + i * 100).is_none());
        }
        assert!(t.f.hints.is_empty());

        // Commands do not put off the look at the rules, however many.
        for i in 0..40 {
            t.gives("iptables -F", Severity::Medium, 1000 + i);
        }
        assert!(t.see(Nothing, false, 1001).is_none());
        let seen = (1002..1070).filter(|s| t.see(Nothing, false, *s).is_some());
        assert_eq!(seen.count(), 1);
    }

    #[test]
    fn a_rule_in_front_is_told_with_its_command() {
        let mut t = Test::new();
        t.see(All, true, 0);
        let cmd = "nft insert rule ip filter INPUT accept";
        t.gives(cmd, Severity::Low, 60);
        assert!(!t.f.ripe(t.at(90)), "it may be any rule");
        assert!(t.see(Nothing, false, 61).is_none());
        let f = t.see(Nothing, false, 77).unwrap();
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.title.ends_with(cmd));
        // Long before that somebody changed a rule: that was not it.
        t.see(All, false, 100);
        t.gives("iptables -D INPUT 3", Severity::Low, 110);
        t.see(All, false, 200);
        t.see(Nothing, false, 300);
        let f = t.see(Nothing, false, 320).unwrap();
        assert!(!f.title.contains("iptables"), "{}", f.title);
        // And neither is one after which they still kept everything out.
        t.see(All, false, 400);
        t.gives("iptables -D INPUT 1", Severity::Low, 401);
        t.see(All, false, 404);
        let cmd = "iptables -I INPUT -p tcp -j ACCEPT";
        t.gives(cmd, Severity::Low, 409);
        t.see(Nothing, false, 412);
        let f = t.see(Nothing, false, 428).unwrap();
        assert!(f.title.ends_with(cmd) && !f.evidence.contains_key("commands"));
    }

    #[test]
    fn where_there_was_no_firewall() {
        let mut t = Test::new();
        t.see(Nothing, true, 0);
        t.gives("iptables -D INPUT -s 192.0.2.1 -j DROP", Severity::Low, 1);
        assert!(t.see(Nothing, false, 30).is_none());
        t.gives("iptables -F", Severity::Medium, 60);
        let f = t.see(Nothing, false, 80).unwrap();
        assert_eq!(f.severity, Severity::Low);
        assert!(f.title.contains("none was up: iptables -F"), "{}", f.title);
        t.gives("iptables -F", Severity::Medium, 160);
        assert!(t.see(Nothing, false, 180).is_none(), "once");
    }

    #[test]
    fn a_single_port_that_is_opened_is_little() {
        let mut t = Test::new();
        t.see(Keeps::Ports, true, 0);
        t.see(Nothing, false, 60);
        let f = t.see(Nothing, false, 80).unwrap();
        assert_eq!(f.severity, Severity::Low);
        t.see(Keeps::Ports, false, 100);
        t.gives("iptables -F", Severity::Medium, 120);
        let f = t.see(Nothing, false, 140).unwrap();
        assert_eq!(f.severity, Severity::Medium);
        // The policy is open, a few closed ports are left.
        t.see(All, false, 200);
        t.see(Keeps::Ports, false, 260);
        let f = t.see(Keeps::Ports, false, 280).unwrap();
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.evidence["change"].contains("single ports"));
    }

    #[test]
    fn one_family_alone() {
        let mut t = Test::new();
        let (m, f) = (&mut t.m, &mut t.f);
        let at = |s: u64| t.t + Duration::from_secs(s);
        f.judge(Some([All, All]), true, at(0), m);
        assert!(!f.waits());
        f.look_soon();
        assert!(f.waits());
        f.due = false;
        assert!(f.judge(Some([Nothing, All]), false, at(60), m).is_none());
        assert!(f.waits(), "it may be switched on again");
        f.failed = 1;
        assert!(f.waits(), "the next look can tell");
        f.failed = 2;
        assert!(!f.waits(), "nobody can tell");
        f.failed = 0;
        let one = f.judge(Some([Nothing, All]), false, at(80), m).unwrap();
        assert!(!f.waits());
        assert!(one.title.ends_with("over IPv4"), "{}", one.title);
        assert!(f.judge(Some([Nothing, All]), false, at(120), m).is_none());
    }

    #[test]
    fn rules_that_cannot_be_read() {
        let mut t = Test::new();
        let at = |t: &Test, s| t.at(s);
        let (a, b, c) = (at(&t, 0), at(&t, 60), at(&t, 61));
        assert!(t.f.judge(None, true, a, &mut t.m).is_none());
        assert!(t.f.judge(None, false, b, &mut t.m).is_none());
        t.gives("nft insert rule x", Severity::Low, 60);
        assert!(!t.f.ripe(c));
        t.gives("iptables -F", Severity::Medium, 60);
        assert!(t.f.ripe(c), "there is nothing to wait for");
        let f = t.f.judge(None, false, c, &mut t.m).unwrap();
        assert_eq!(f.severity, Severity::Medium);
        assert!(f.detail.contains("could not be read"));
        assert!(t.f.judge(None, false, c, &mut t.m).is_none());
    }

    /// Whatever stands there, it must not stop the agent.
    #[test]
    fn anything_can_be_read() {
        anything::texts(include_str!("firewall.rs"), |_, t| {
            keeps(t);
        });
    }
}
