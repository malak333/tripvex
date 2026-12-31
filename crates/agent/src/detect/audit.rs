//! Kernel audit events on Linux: new listeners, kernel module loads and
//! unloads, and one process attaching to or reading another's memory, as
//! they happen and with the process that did it.
//! Crashes of setuid programs come from there too, without a rule.
//! With `allow.config_management`, also every write to a watched file, so
//! that changes made by configuration management can be told apart.
//!
//! The audit subsystem is the one kernel interface that reports individual
//! system calls from 2.6.18 (CentOS 5) to current kernels with no eBPF,
//! kernel headers or loader. The agent adds a few rules for rare calls, all
//! keyed `tripvex`, and reads the records one of three ways:
//!
//! - **multicast** (3.16 and later): read-only, beside auditd and journald;
//! - **auditd's log**, where auditd runs on an older kernel;
//! - **as the audit daemon**, where nothing else is. Records that are not
//!   the agent's (SELinux denials, PAM logins) then go to syslog, as the
//!   kernel would have printed them.
//!
//! It never changes or removes anyone else's rules. Where audit is refused
//! (a container or WSL distribution outside the initial PID namespace, a
//! locked configuration, another audit daemon on an old kernel), listeners
//! and modules are polled as before.
//!
//! The parser, the rule encoding and the bookkeeping below are plain code
//! built on every platform, so that they are tested everywhere.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};
use tripvex_common::ProcInfo;

/// The filter key on every rule the agent adds.
pub const KEY: &str = "tripvex";

// Record types (linux/audit.h).
const T_USER_START: u16 = 1105;
const T_USER_END: u16 = 1106;
const T_USER_LOGIN: u16 = 1112;
const T_SYSCALL: u16 = 1300;
const T_PATH: u16 = 1302;
const T_SOCKETCALL: u16 = 1304;
const T_CONFIG_CHANGE: u16 = 1305;
const T_SOCKADDR: u16 = 1306;
const T_CWD: u16 = 1307;
const T_OBJ_PID: u16 = 1318;
const T_EOE: u16 = 1320;
const T_PROCTITLE: u16 = 1327;
const T_KERN_MODULE: u16 = 1330;
/// A process ended by a signal that dumps core. The kernel sends it without
/// any rule, whenever audit is on.
const T_ANOM_ABEND: u16 = 1701;

fn type_number(name: &str) -> Option<u16> {
    Some(match name {
        "USER_START" => T_USER_START,
        "USER_END" => T_USER_END,
        "USER_LOGIN" => T_USER_LOGIN,
        "SYSCALL" => T_SYSCALL,
        "PATH" => T_PATH,
        "SOCKETCALL" => T_SOCKETCALL,
        "CONFIG_CHANGE" => T_CONFIG_CHANGE,
        "SOCKADDR" => T_SOCKADDR,
        "CWD" => T_CWD,
        "OBJ_PID" => T_OBJ_PID,
        "EOE" => T_EOE,
        "PROCTITLE" => T_PROCTITLE,
        "KERN_MODULE" => T_KERN_MODULE,
        "ANOM_ABEND" => T_ANOM_ABEND,
        // auditd names types it does not know `UNKNOWN[1330]`.
        _ => {
            return name
                .strip_prefix("UNKNOWN[")?
                .strip_suffix(']')?
                .parse()
                .ok()
        }
    })
}

// ------------------------------------------------------------------ records

/// One audit record: its type, the serial number of the event it belongs
/// to, and its `key=value` fields as written.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Record {
    pub rtype: u16,
    pub serial: u64,
    /// When the call was made: milliseconds since 1970.
    pub ms: u64,
    fields: Vec<(String, String)>,
}

impl Record {
    fn raw(&self, k: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.as_str())
    }
    fn num(&self, k: &str) -> Option<u64> {
        self.raw(k)?.parse().ok()
    }
    fn hex(&self, k: &str) -> Option<u64> {
        u64::from_str_radix(self.raw(k)?, 16).ok()
    }
    /// A string field: quoted as it is, or hex-encoded when it holds spaces,
    /// quotes or control characters.
    fn text(&self, k: &str) -> Option<String> {
        let v = self.raw(k)?;
        if let Some(q) = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
            return Some(q.to_string());
        }
        if v == "(null)" || v == "?" {
            return None;
        }
        unhex(v).map(|b| String::from_utf8_lossy(&b).into_owned())
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// `key=value key="quoted value" ...`
fn fields(body: &str) -> Vec<(String, String)> {
    let b = body.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        let ks = i;
        while i < b.len() && b[i] != b'=' && b[i] != b' ' {
            i += 1;
        }
        if i >= b.len() || b[i] != b'=' {
            continue;
        }
        let key = &body[ks..i];
        i += 1;
        let vs = i;
        if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
            let q = b[i];
            i += 1;
            while i < b.len() && b[i] != q {
                i += 1;
            }
            i = (i + 1).min(b.len());
        } else {
            while i < b.len() && b[i] != b' ' {
                i += 1;
            }
        }
        out.push((key.to_string(), body[vs..i].to_string()));
    }
    out
}

/// The serial number and the field text of `audit(1700000000.123:456): ...`.
fn header(text: &str) -> Option<(u64, &str)> {
    stamp(text).map(|(serial, _, body)| (serial, body))
}

/// Serial number, time in milliseconds and field text of a record.
fn stamp(text: &str) -> Option<(u64, u64, &str)> {
    let rest = &text[text.find("audit(")? + 6..];
    let close = rest.find("):")?;
    let (time, serial) = rest[..close].rsplit_once(':')?;
    let serial = serial.parse().ok()?;
    let (secs, frac) = time.split_once('.').unwrap_or((time, "0"));
    let ms = secs.parse::<u64>().unwrap_or(0).saturating_mul(1000)
        + format!("{:0<3}", frac)
            .get(..3)
            .and_then(|f| f.parse::<u64>().ok())
            .unwrap_or(0);
    Some((serial, ms, rest[close + 2..].trim()))
}

/// One record as the kernel sends it over netlink.
pub fn parse_body(rtype: u16, text: &str) -> Option<Record> {
    // auditd's ENRICHED format adds interpreted fields after a 0x1d.
    let text = text.split('\u{1d}').next()?;
    let (serial, ms, body) = stamp(text)?;
    Some(Record {
        rtype,
        serial,
        ms,
        fields: fields(body),
    })
}

/// The type of one line of auditd's log: `[node=... ]type=SYSCALL msg=...`.
fn log_type(line: &str) -> Option<u16> {
    type_number(type_name(line)?)
}

fn type_name(line: &str) -> Option<&str> {
    let t = line.find("type=")?;
    line[t + 5..].split(' ').next()
}

/// auditd's own note that it started or stopped: calls made in between are
/// in no log, and starting or stopping it usually deletes every rule.
fn daemon_changed(line: &str) -> bool {
    matches!(
        type_name(line),
        Some("DAEMON_START" | "DAEMON_END" | "DAEMON_ABORT")
    )
}

/// One line of auditd's log.
#[cfg(test)]
pub fn parse_log_line(line: &str) -> Option<Record> {
    parse_body(log_type(line)?, line)
}

/// Records of one event, until its end-of-event record or, on kernels and
/// in logs without one, a moment of quiet.
#[derive(Default)]
pub struct Assembler {
    open: Vec<(u64, Vec<Record>, Instant)>,
}

impl Assembler {
    pub fn push(&mut self, r: Record, now: Instant) -> Vec<Vec<Record>> {
        let mut done = Vec::new();
        let at = self.open.iter().position(|(s, _, _)| *s == r.serial);
        if r.rtype == T_EOE {
            if let Some(i) = at {
                done.push(self.open.remove(i).1);
            }
            return done;
        }
        match at {
            Some(i) => {
                self.open[i].1.push(r);
                self.open[i].2 = now;
            }
            None => {
                if self.open.len() >= 256 {
                    done.push(self.open.remove(0).1);
                }
                self.open.push((r.serial, vec![r], now));
            }
        }
        done
    }

    pub fn flush(&mut self, now: Instant, quiet: Duration) -> Vec<Vec<Record>> {
        let mut done = Vec::new();
        let mut i = 0;
        while i < self.open.len() {
            if now.duration_since(self.open[i].2) >= quiet {
                done.push(self.open.remove(i).1);
            } else {
                i += 1;
            }
        }
        done
    }
}

// -------------------------------------------------------------- system calls

/// System call numbers, per architecture, of the calls the agent audits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arch {
    pub id: u32,
    bind: u32,
    listen: u32,
    connect: u32,
    /// i386 multiplexes socket calls through socketcall(2).
    socketcall: Option<u32>,
    ptrace: u32,
    init_module: u32,
    finit_module: u32,
    delete_module: u32,
    vm_readv: u32,
    vm_writev: u32,
}

pub const X86_64: Arch = Arch {
    id: 0xC000_003E,
    bind: 49,
    listen: 50,
    connect: 42,
    socketcall: None,
    ptrace: 101,
    init_module: 175,
    finit_module: 313,
    delete_module: 176,
    vm_readv: 310,
    vm_writev: 311,
};

pub const I386: Arch = Arch {
    id: 0x4000_0003,
    bind: 361,
    listen: 363,
    connect: 362,
    socketcall: Some(102),
    ptrace: 26,
    init_module: 128,
    finit_module: 350,
    delete_module: 129,
    vm_readv: 347,
    vm_writev: 348,
};

pub const AARCH64: Arch = Arch {
    id: 0xC000_00B7,
    bind: 200,
    listen: 201,
    connect: 203,
    socketcall: None,
    ptrace: 117,
    init_module: 105,
    finit_module: 273,
    delete_module: 106,
    vm_readv: 270,
    vm_writev: 271,
};

/// The architectures whose calls a kernel on this machine can make: a
/// 64-bit x86 kernel also runs 32-bit programs, and an intruder who wants
/// to slip past 64-bit rules builds one.
pub fn arches_for(machine: &str) -> Vec<Arch> {
    match machine {
        "x86_64" => vec![X86_64, I386],
        "i386" | "i486" | "i586" | "i686" => vec![I386],
        "aarch64" | "arm64" => vec![AARCH64],
        _ => Vec::new(),
    }
}

fn arch_by_id(id: u32) -> Option<Arch> {
    [X86_64, I386, AARCH64].into_iter().find(|a| a.id == id)
}

/// The calls that create, write, replace or delete a file, or change its
/// owner or mode.
fn changes_files(arch: u32) -> &'static [u32] {
    if arch == X86_64.id {
        &[
            2, 76, 77, 82, 85, 86, 87, 88, 90, 91, 92, 93, 94, 188, 189, 190, 257, 260, 263, 264,
            265, 266, 268, 316, 437, 452,
        ]
    } else if arch == I386.id {
        &[
            5, 8, 9, 10, 15, 16, 38, 83, 92, 93, 94, 95, 182, 193, 194, 198, 207, 212, 226, 227,
            228, 295, 298, 301, 302, 303, 304, 306, 353, 437, 452,
        ]
    } else if arch == AARCH64.id {
        &[
            5, 6, 7, 35, 36, 37, 38, 45, 46, 52, 53, 54, 55, 56, 276, 437, 452,
        ]
    } else {
        &[]
    }
}

const SYS_BIND: u64 = 2;
const SYS_CONNECT: u64 = 3;
const SYS_LISTEN: u64 = 4;
const PTRACE_ATTACH: u32 = 16;
const PTRACE_SEIZE: u32 = 0x4206;
const EINPROGRESS: i32 = 115;

// Rule fields and operators (linux/audit.h).
const F_ARCH: u32 = 11;
const F_EXIT: u32 = 103;
const F_SUCCESS: u32 = 104;
const F_ARG0: u32 = 200;
const F_WATCH: u32 = 105;
const F_PERM: u32 = 106;
const F_DIR: u32 = 107;
const F_FILTERKEY: u32 = 210;
/// Writes and attribute changes (`-p wa`).
const PERM_WRITE_ATTR: u32 = 2 | 8;
const OP_EQUAL: u32 = 0x4000_0000;
const FILTER_EXIT: u32 = 0x04;
const ACTION_ALWAYS: u32 = 2;
/// Set on a rule that was put in front of the others (`auditctl -A`).
const PREPENDED: u32 = 0x10;

/// One audit rule: the calls, on one architecture, that match every field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub arch: u32,
    pub syscalls: Vec<u32>,
    /// (field, value), each compared for equality.
    pub fields: Vec<(u32, u32)>,
    /// Records outbound connections (dropped first under load).
    pub connect: bool,
    /// A watch on a path instead of system calls: (path, is a directory
    /// tree), for writes and attribute changes, as `auditctl -w path -p wa`.
    pub watch: Option<(String, bool)>,
}

impl Rule {
    pub fn watch(path: &str, dir: bool) -> Rule {
        Rule {
            arch: 0,
            syscalls: Vec::new(),
            fields: Vec::new(),
            connect: false,
            watch: Some((path.to_string(), dir)),
        }
    }
}

/// Every rule the agent adds. All are calls a server makes rarely: binding
/// and listening (a few times per service start), module loads, attaching
/// to another process and reading or writing its memory. Outbound
/// connections only when asked for.
pub fn rules(arches: &[Arch], connect: bool) -> Vec<Rule> {
    let ok = (F_SUCCESS, 1);
    let mut out = Vec::new();
    for a in arches {
        let rule = |syscalls: Vec<u32>, fields: Vec<(u32, u32)>, connect: bool| Rule {
            arch: a.id,
            syscalls,
            fields,
            connect,
            watch: None,
        };
        out.push(rule(vec![a.bind, a.listen], vec![ok], false));
        if let Some(sc) = a.socketcall {
            out.push(rule(vec![sc], vec![(F_ARG0, SYS_BIND as u32), ok], false));
            out.push(rule(vec![sc], vec![(F_ARG0, SYS_LISTEN as u32), ok], false));
        }
        out.push(rule(
            vec![a.init_module, a.finit_module, a.delete_module],
            vec![ok],
            false,
        ));
        // Injection into another process starts with attaching to it: the
        // pokes that follow need not be audited one by one.
        out.push(rule(
            vec![a.ptrace],
            vec![(F_ARG0, PTRACE_ATTACH), ok],
            false,
        ));
        out.push(rule(
            vec![a.ptrace],
            vec![(F_ARG0, PTRACE_SEIZE), ok],
            false,
        ));
        out.push(rule(vec![a.vm_readv, a.vm_writev], vec![ok], false));
        if connect {
            // A non-blocking connect reports EINPROGRESS, not success.
            let pending = (F_EXIT, (-EINPROGRESS) as u32);
            out.push(rule(vec![a.connect], vec![ok], true));
            out.push(rule(vec![a.connect], vec![pending], true));
            if let Some(sc) = a.socketcall {
                out.push(rule(vec![sc], vec![(F_ARG0, SYS_CONNECT as u32), ok], true));
                out.push(rule(
                    vec![sc],
                    vec![(F_ARG0, SYS_CONNECT as u32), pending],
                    true,
                ));
            }
        }
    }
    out
}

/// `struct audit_rule_data`, as AUDIT_ADD_RULE and AUDIT_DEL_RULE take it.
pub fn encode_rule(r: &Rule) -> Vec<u8> {
    let mut mask = [0u32; 64];
    for &s in &r.syscalls {
        if (s as usize) < 64 * 32 {
            mask[s as usize / 32] |= 1 << (s % 32);
        }
    }
    // Strings, in the order of their fields.
    let mut strings: Vec<u8> = Vec::new();
    let mut fields = Vec::new();
    match &r.watch {
        Some((path, dir)) => {
            // Every call; the kernel narrows them to the permission class.
            mask = [u32::MAX; 64];
            fields.push((if *dir { F_DIR } else { F_WATCH }, path.len() as u32));
            strings.extend(path.as_bytes());
            fields.push((F_PERM, PERM_WRITE_ATTR));
        }
        None => {
            fields.push((F_ARCH, r.arch));
            fields.extend(r.fields.iter().copied());
        }
    }
    fields.push((F_FILTERKEY, KEY.len() as u32));
    strings.extend(KEY.as_bytes());
    let mut out = Vec::with_capacity(1040 + strings.len());
    for v in [FILTER_EXIT, ACTION_ALWAYS, fields.len() as u32] {
        out.extend(v.to_ne_bytes());
    }
    for m in mask {
        out.extend(m.to_ne_bytes());
    }
    for i in 0..64 {
        out.extend(fields.get(i).map_or(0, |f| f.0).to_ne_bytes());
    }
    for i in 0..64 {
        out.extend(fields.get(i).map_or(0, |f| f.1).to_ne_bytes());
    }
    for i in 0..64 {
        let op = if i < fields.len() { OP_EQUAL } else { 0 };
        out.extend(op.to_ne_bytes());
    }
    out.extend((strings.len() as u32).to_ne_bytes());
    out.extend(strings);
    out
}

/// Is this rule, as the kernel lists it, a watch on a path? The kernel drops
/// those by itself when the directory goes, which any user can cause for
/// their own: a missing one says nothing about the system call rules.
fn is_watch_rule(data: &[u8]) -> bool {
    let u = |i: usize| -> Option<u32> {
        Some(u32::from_ne_bytes(data.get(i..i + 4)?.try_into().ok()?))
    };
    let count = u(8).map_or(0, |c| c.min(64) as usize);
    (0..count).any(|i| matches!(u(12 + 64 * 4 + 4 * i), Some(F_WATCH | F_DIR)))
}

/// The filter key of a rule as the kernel lists it, if it has one.
pub fn rule_key(data: &[u8]) -> Option<String> {
    let u = |i: usize| -> Option<u32> {
        Some(u32::from_ne_bytes(data.get(i..i + 4)?.try_into().ok()?))
    };
    let count = (u(8)? as usize).min(64);
    let fields_at = 12 + 64 * 4;
    let values_at = fields_at + 64 * 4;
    let buf_at = values_at + 64 * 4 * 2 + 4;
    let mut off = 0usize;
    for i in 0..count {
        let f = u(fields_at + 4 * i)?;
        let v = u(values_at + 4 * i)? as usize;
        if f == F_FILTERKEY {
            let s = data.get(buf_at + off..buf_at + off + v)?;
            return Some(String::from_utf8_lossy(s).into_owned());
        }
        if has_string(f) {
            off += v;
        }
    }
    None
}

/// Can this rule of somebody else's report a change to one of these paths,
/// (path, is a directory tree)? The kernel gives an event the key of the first
/// rule that matches. Rules for hardened hosts (`-w /etc/sudoers -p wa -k
/// scope`, or every `rename` with the key `delete`) are most often loaded
/// before the agent's.
fn may_name<'a>(data: &[u8], mut watched: impl Iterator<Item = &'a (String, bool)>) -> bool {
    let u = |i: usize| -> Option<u32> {
        Some(u32::from_ne_bytes(data.get(i..i + 4)?.try_into().ok()?))
    };
    let count = u(8).map_or(0, |c| c.min(64) as usize);
    let (fields_at, buf_at) = (12 + 64 * 4, 12 + 64 * 4 * 4 + 4);
    if u(0).map(|f| f & !PREPENDED) != Some(FILTER_EXIT) || u(4) != Some(ACTION_ALWAYS) {
        return false;
    }
    let (mut path, mut arch, mut off) = (None, None, 0usize);
    for i in 0..count {
        let (Some(f), Some(v)) = (u(fields_at + 4 * i), u(fields_at + 4 * (64 + i))) else {
            return false;
        };
        match f {
            F_PERM if v & PERM_WRITE_ATTR == 0 => return false,
            F_ARCH => arch = Some(v),
            F_WATCH | F_DIR => {
                let Some(s) = data.get(buf_at + off..buf_at + off + v as usize) else {
                    return false;
                };
                path = Some((String::from_utf8_lossy(s).into_owned(), f == F_DIR));
            }
            _ => {}
        }
        if has_string(f) {
            off += v as usize;
        }
    }
    if let Some((p, tree)) = path {
        let below = |p: &str, dir: &str| {
            p.strip_prefix(dir.trim_end_matches('/'))
                .is_some_and(|r| r.starts_with('/'))
        };
        return watched.any(|(w, all)| *w == p || (tree && below(w, &p)) || (*all && below(&p, w)));
    }
    let calls = |arch: u32| {
        changes_files(arch)
            .iter()
            .any(|s| u(12 + 4 * (*s as usize / 32)).is_some_and(|m| m & (1 << (s % 32)) != 0))
    };
    match arch {
        Some(a) => calls(a),
        None => [X86_64.id, I386.id, AARCH64.id].into_iter().any(calls),
    }
}

/// The text by which a record has this key. (`None`: a rule without one.)
fn key_text(key: Option<&str>) -> String {
    match key {
        None => "key=(null)".into(),
        // As the kernel does it: in hex if there is anything odd in it.
        Some(k) if k.bytes().any(|b| b == b'"' || !(0x21..0x7f).contains(&b)) => {
            let hex: String = k.bytes().map(|b| format!("{:02X}", b)).collect();
            format!("key={}", hex)
        }
        Some(k) => format!("key=\"{}\"", k),
    }
}

/// Fields whose value is the length of a string in the buffer.
fn has_string(f: u32) -> bool {
    matches!(f, 13..=17 | 19..=23 | 105 | 107 | 112 | 210)
}

/// IPv4 or IPv6 address and port from a `SOCKADDR` record's `saddr`.
pub fn sockaddr(hex: &str) -> Option<(String, u16)> {
    let b = unhex(hex)?;
    if b.len() < 4 {
        return None;
    }
    let family = u16::from_ne_bytes([b[0], b[1]]);
    let port = u16::from_be_bytes([b[2], b[3]]);
    match family {
        2 if b.len() >= 8 => Some((
            std::net::Ipv4Addr::new(b[4], b[5], b[6], b[7]).to_string(),
            port,
        )),
        10 if b.len() >= 24 => {
            let a: [u8; 16] = b[8..24].try_into().ok()?;
            let ip = std::net::Ipv6Addr::from(a);
            let shown = match ip.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => ip.to_string(),
            };
            Some((shown, port))
        }
        _ => None,
    }
}

fn is_loopback(addr: &str) -> bool {
    addr.starts_with("127.") || addr == "::1"
}

/// The process that made the call, as the audit record names it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Who {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    /// The login uid: who logged in, whatever they became since.
    pub auid: Option<u32>,
    /// The kernel's number for that login.
    pub ses: Option<u32>,
    pub comm: String,
    pub exe: String,
}

/// What one audited call did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    Bind {
        fd: u64,
        addr: String,
        port: u16,
    },
    Listen {
        fd: u64,
    },
    Connect {
        addr: String,
        port: u16,
    },
    ModuleLoad {
        fd: Option<u64>,
        name: Option<String>,
    },
    ModuleUnload {
        name: Option<String>,
    },
    Ptrace {
        request: u32,
        target: u32,
        target_comm: Option<String>,
    },
    VmAccess {
        write: bool,
        target: u32,
        target_comm: Option<String>,
    },
    /// A write or attribute change under a watch rule: the paths the call
    /// named, absolute.
    Write {
        paths: Vec<String>,
    },
}

/// `name` as an absolute path: relative names are taken from `cwd`. `.`
/// and `..` are resolved as written; trailing slashes are dropped.
pub fn absolute(cwd: Option<&str>, name: &str) -> Option<String> {
    let joined = if name.starts_with('/') {
        name.to_string()
    } else {
        format!("{}/{}", cwd?.trim_end_matches('/'), name)
    };
    if !joined.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for c in joined.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    Some(format!("/{}", parts.join("/")))
}

/// The paths an event's PATH records name, each once. Parent directory
/// records are left out: the entry itself has a record of its own.
fn named_paths(group: &[Record]) -> Vec<String> {
    let cwd = group
        .iter()
        .find(|r| r.rtype == T_CWD)
        .and_then(|r| r.text("cwd"));
    let mut out: Vec<String> = Vec::new();
    for r in group
        .iter()
        .filter(|r| r.rtype == T_PATH && r.raw("nametype") != Some("PARENT"))
    {
        if let Some(p) = r.text("name").and_then(|n| absolute(cwd.as_deref(), &n)) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// The command line of the calling process, from its PROCTITLE record.
pub fn proctitle(group: &[Record]) -> Option<String> {
    let t = group
        .iter()
        .find(|r| r.rtype == T_PROCTITLE)?
        .text("proctitle")?;
    let t: String = t.chars().map(|c| if c == '\0' { ' ' } else { c }).collect();
    Some(t.trim().to_string()).filter(|t| !t.is_empty())
}

/// A path with its directory's symbolic links resolved, so that names for
/// the same file compare equal (`/bin/ls` and `/usr/bin/ls` on a merged
/// /usr, `/proc/self/root/etc/...`). As given where that fails.
pub fn canonical(path: &str) -> String {
    let p = std::path::Path::new(path);
    match (p.parent(), p.file_name()) {
        (Some(dir), Some(name)) => std::fs::canonicalize(dir)
            .map(|d| d.join(name).to_string_lossy().into_owned())
            .unwrap_or_else(|_| path.to_string()),
        _ => path.to_string(),
    }
}

/// A write to a watched path, as the kernel reported it.
#[derive(Clone, Debug)]
pub struct Write {
    /// The paths it named, absolute and through [`canonical`].
    pub paths: Vec<String>,
    /// When it was made: milliseconds since 1970.
    pub ms: u64,
    /// When the agent received it.
    pub seen: Instant,
    /// The process that made it.
    pub proc: ProcInfo,
    /// Its parent, grandparent and so on, as /proc showed them on arrival
    /// (none where the kernel's process ids are another namespace's).
    pub ancestors: Vec<ProcInfo>,
    /// The user who logged in to start it, whatever it became since (a
    /// name, or the uid without one); None for a service nobody logged in
    /// to start. From the kernel's login uid.
    pub login: Option<String>,
    /// The address of the SSH client in whose session it ran.
    pub from: Option<std::net::IpAddr>,
}

/// Is this event one of the agent's own rules?
fn ours(sys: &Record) -> bool {
    sys.text("key")
        .is_some_and(|k| k.split('\u{1}').any(|k| k == KEY))
}

/// The call an event's records describe, if it is one of the agent's.
pub fn interpret(group: &[Record]) -> Option<(Who, Call)> {
    let sys = group.iter().find(|r| r.rtype == T_SYSCALL)?;
    ours(sys).then(|| described(sys, group)).flatten()
}

/// Whether the agent itself made this call. `me`: whether it was this
/// process, if that can be known. A file can also be written by another
/// run of the same program, such as `tripvex-agent install`.
fn is_ours(call: &Call, me: Option<bool>, same_program: bool) -> bool {
    match (call, me) {
        (Call::Write { .. }, Some(me)) => me,
        _ => same_program || me == Some(true),
    }
}

/// The call of an event of somebody else's rule: only a write counts.
fn interpret_others(group: &[Record]) -> Option<(Who, Call)> {
    let sys = group.iter().find(|r| r.rtype == T_SYSCALL)?;
    let change = changes_files(sys.hex("arch")? as u32).contains(&(sys.num("syscall")? as u32));
    (!ours(sys) && change)
        .then(|| described(sys, group))
        .flatten()
}

fn described(sys: &Record, group: &[Record]) -> Option<(Who, Call)> {
    let pending = sys.raw("exit") == Some("-115");
    if sys.raw("success") != Some("yes") && !pending {
        return None;
    }
    let arch = arch_by_id(sys.hex("arch")? as u32)?;
    let nr = sys.num("syscall")? as u32;
    let mut a0 = sys.hex("a0").unwrap_or(0);
    let mut a1 = sys.hex("a1").unwrap_or(0);
    let mut nr_eff = nr;
    if Some(nr) == arch.socketcall {
        // The real arguments are in the SOCKETCALL record.
        let sc = group.iter().find(|r| r.rtype == T_SOCKETCALL);
        nr_eff = match a0 {
            SYS_BIND => arch.bind,
            SYS_LISTEN => arch.listen,
            SYS_CONNECT => arch.connect,
            _ => return None,
        };
        a0 = sc.and_then(|r| r.hex("a0")).unwrap_or(u64::MAX);
        a1 = sc.and_then(|r| r.hex("a1")).unwrap_or(0);
    }
    let addr = || {
        group
            .iter()
            .find(|r| r.rtype == T_SOCKADDR)
            .and_then(|r| r.raw("saddr"))
            .and_then(sockaddr)
    };
    let module = || {
        group
            .iter()
            .find(|r| r.rtype == T_KERN_MODULE)
            .and_then(|r| r.text("name"))
    };
    let obj = || {
        group
            .iter()
            .find(|r| r.rtype == T_OBJ_PID)
            .and_then(|r| r.text("ocomm"))
    };
    let call = if nr_eff == arch.bind {
        let (addr, port) = addr()?;
        Call::Bind { fd: a0, addr, port }
    } else if nr_eff == arch.listen {
        Call::Listen { fd: a0 }
    } else if nr_eff == arch.connect {
        let (addr, port) = addr()?;
        Call::Connect { addr, port }
    } else if nr_eff == arch.init_module {
        Call::ModuleLoad {
            fd: None,
            name: module(),
        }
    } else if nr_eff == arch.finit_module {
        Call::ModuleLoad {
            fd: Some(a0),
            name: module(),
        }
    } else if nr_eff == arch.delete_module {
        Call::ModuleUnload { name: module() }
    } else if nr_eff == arch.ptrace {
        Call::Ptrace {
            request: a0 as u32,
            target: a1 as u32,
            target_comm: obj(),
        }
    } else if nr_eff == arch.vm_readv || nr_eff == arch.vm_writev {
        Call::VmAccess {
            write: nr_eff == arch.vm_writev,
            target: a0 as u32,
            target_comm: obj(),
        }
    } else {
        // Only watch rules match other calls. One that names no path still
        // wrote to a watched file.
        Call::Write {
            paths: named_paths(group),
        }
    };
    let who = Who {
        pid: sys.num("pid")? as u32,
        ppid: sys.num("ppid").unwrap_or(0) as u32,
        uid: sys.num("uid").unwrap_or(u32::MAX as u64) as u32,
        auid: sys
            .num("auid")
            .filter(|a| *a != u32::MAX as u64)
            .map(|a| a as u32),
        ses: session(sys),
        comm: sys.text("comm").unwrap_or_default(),
        exe: sys.text("exe").unwrap_or_default(),
    };
    Some((who, call))
}

/// The kernel's number for the login a record is about.
fn session(r: &Record) -> Option<u32> {
    let ses = r.num("ses")? as u32;
    (ses != u32::MAX).then_some(ses)
}

/// Where the SSH logins came from, as sshd wrote it into the audit log. The
/// kernel adds the login's number to that itself, so nobody can say it of
/// another login. A program can be gone, with all of its session, by the time
/// the agent reads of it in auditd's log; this is still there.
#[derive(Default)]
pub struct Logins(std::collections::VecDeque<Login>);

struct Login {
    ses: u32,
    from: std::net::IpAddr,
    /// When it was over (milliseconds since 1970). What it left running is
    /// not to be laid at that address for ever: someone else may have taken
    /// over its terminal (tmux).
    ended: Option<u64>,
}

impl Logins {
    const MAX: usize = 1024;

    pub fn note(&mut self, r: &Record) {
        let said = r.raw("msg").map(|m| m.trim_matches('\''));
        let (Some(ses), Some(0), Some(said)) = (session(r), r.num("uid"), said) else {
            return;
        };
        let said = Record {
            fields: fields(said),
            ..Record::default()
        };
        let sshd = said.text("exe").is_some_and(|e| super::origin::is_sshd(&e));
        if !sshd || said.raw("res") != Some("success") {
            return;
        }
        let known = self.0.iter_mut().find(|l| l.ses == ses);
        match (r.rtype, known) {
            // (Each command and terminal of the connection has an end too.)
            (T_USER_END, Some(l)) if said.raw("op") == Some("PAM:session_close") => {
                l.ended = Some(r.ms)
            }
            (T_USER_END, _) => {}
            (_, Some(_)) => {}
            (_, None) => {
                let from = said.raw("addr").and_then(|a| a.parse().ok());
                let Some(from) = from.map(|a: std::net::IpAddr| a.to_canonical()) else {
                    return;
                };
                if from.is_loopback() || from.is_unspecified() {
                    return;
                }
                if self.0.len() >= Self::MAX {
                    self.0.pop_front();
                }
                self.0.push_back(Login {
                    ses,
                    from,
                    ended: None,
                });
            }
        }
    }

    /// The address of a login that was not over by then.
    pub fn from(&self, ses: u32, ms: u64) -> Option<std::net::IpAddr> {
        let l = self.0.iter().find(|l| l.ses == ses)?;
        l.ended.is_none_or(|e| ms <= e).then_some(l.from)
    }
}

/// A crash as the kernel reports it. The record names the user who started
/// the program (the real uid), not whether it ran with more rights.
#[derive(Clone, Debug, PartialEq)]
pub struct Crash {
    pub pid: u32,
    pub uid: u32,
    pub auid: Option<u32>,
    pub comm: String,
    /// Not on kernels before 3.14 (CentOS 5 to 7).
    pub exe: String,
    pub sig: u32,
    pub ms: u64,
}

/// A crash that a failed exploit can cause, of a program root did not start:
/// illegal instruction, trap, abort, bus error, segmentation fault.
fn crash(r: &Record) -> Option<Crash> {
    let sig = r.num("sig")? as u32;
    let uid = r.num("uid")? as u32;
    if r.rtype != T_ANOM_ABEND || !matches!(sig, 4 | 5 | 6 | 7 | 11) || uid == 0 {
        return None;
    }
    Some(Crash {
        pid: r.num("pid")? as u32,
        uid,
        auid: r
            .num("auid")
            .filter(|a| *a != u32::MAX as u64)
            .map(|a| a as u32),
        comm: r.text("comm").unwrap_or_default(),
        exe: r.text("exe").unwrap_or_default(),
        sig,
        ms: r.ms,
    })
}

/// Real and effective uid, from /proc/<pid>/status.
fn uids(status: &str) -> Option<(u32, u32)> {
    let l = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let mut n = l.split_whitespace().map(|n| n.parse().ok());
    Some((n.next()??, n.next()??))
}

/// May this file be looked at? Not one that can lie on a file server or in a
/// user's own FUSE mount: when that hangs, so would the reader, and with it
/// every other audit event.
fn on_system_disk(exe: &str) -> bool {
    ["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"]
        .iter()
        .any(|d| exe.starts_with(d))
        && !exe.starts_with("/usr/local/")
}

/// Did it run as root for a user who is not? `file`: owner and mode of the
/// program. `ids`: real and effective uid of the process. On NixOS a small
/// wrapper has the setuid bit and the program itself has none, so either
/// will do.
fn as_root_for_a_user(file: Option<(u32, u32)>, ids: Option<(u32, u32)>) -> bool {
    file.is_some_and(|(owner, mode)| owner == 0 && mode & 0o4000 != 0)
        || ids.is_some_and(|(real, effective)| real != 0 && effective == 0)
}

/// Binds waiting for the listen on the same socket that makes them a
/// listener. A port bound and listened on, then closed within a pass, is
/// still a listener that existed.
#[derive(Default)]
pub struct Pairer {
    binds: HashMap<(u32, u64), (String, u16, Instant)>,
}

impl Pairer {
    pub fn bind(&mut self, pid: u32, fd: u64, addr: String, port: u16, now: Instant) {
        if port == 0 {
            // A client socket, or a port the kernel picks: not a fixed
            // listener. It also replaces whatever that descriptor was.
            self.binds.remove(&(pid, fd));
            return;
        }
        if self.binds.len() >= 4096 {
            self.binds
                .retain(|_, v| now.duration_since(v.2) < Duration::from_secs(120));
            if self.binds.len() >= 4096 {
                self.binds.clear();
            }
        }
        self.binds.insert((pid, fd), (addr, port, now));
    }

    pub fn listen(&mut self, pid: u32, fd: u64) -> Option<(String, u16)> {
        self.binds.remove(&(pid, fd)).map(|(a, p, _)| (a, p))
    }
}

// ------------------------------------------------------------------- events

/// What the agent learned from the kernel, for the next pass.
#[derive(Clone, Debug)]
pub enum Kind {
    /// A TCP socket started listening.
    Listen {
        addr: String,
        port: u16,
    },
    ModuleLoad {
        /// From the kernel (4.11 and later).
        name: Option<String>,
        /// The module file, for finit_module while the loader still ran.
        file: Option<String>,
    },
    ModuleUnload {
        name: Option<String>,
    },
    /// Attached to another process (`op` "attach" / "seize"), or read or
    /// wrote its memory directly ("process_vm_readv" / "process_vm_writev").
    Ptrace {
        op: &'static str,
        write: bool,
        target: ProcInfo,
    },
    /// A program that runs as root for whoever starts it crashed. `uid`: who
    /// started it. `ms`: when, in milliseconds since 1970.
    Crash {
        sig: u32,
        uid: u32,
        ms: u64,
    },
}

#[derive(Clone, Debug)]
pub struct Event {
    pub kind: Kind,
    /// The process that made the call, filled in from /proc at once where
    /// its ids are this namespace's, else from the record.
    pub proc: ProcInfo,
    pub parent: Option<ProcInfo>,
    pub auid: Option<u32>,
}

/// The module name a file holds, as the kernel lists it.
pub fn module_name_of(file: &str) -> String {
    let base = file.rsplit('/').next().unwrap_or(file);
    let stem = base.split(".ko").next().unwrap_or(base);
    stem.replace('-', "_")
}

// ------------------------------------------------------------ module ledger

/// A load that no module list shows: the module unlinked itself.
#[derive(Clone, Debug)]
pub struct HiddenLoad {
    pub name: Option<String>,
    pub file: Option<String>,
    pub loader: ProcInfo,
    pub parent: Option<ProcInfo>,
    /// Which list does not show it.
    pub missing_from: Vec<&'static str>,
}

/// What the module lists did that audit cannot account for.
#[derive(Clone, Debug, Default)]
pub struct ModuleAlarms {
    pub hidden_loads: Vec<HiddenLoad>,
    /// Modules that disappeared from a list without being unloaded:
    /// (module, list).
    pub vanished: Vec<(String, &'static str)>,
}

#[derive(Clone, Debug)]
struct Load {
    id: u64,
    name: Option<String>,
    file: Option<String>,
    loader: ProcInfo,
    parent: Option<ProcInfo>,
    tick: u64,
    at: Instant,
}

/// One module list (/proc/modules or /sys/module) held against the loads
/// and unloads audit reported.
#[derive(Default)]
struct View {
    prev: Option<BTreeSet<String>>,
    /// Loads whose module has not appeared yet.
    waiting: Vec<Load>,
    /// Modules that appeared before their load was read: (name, tick).
    credit: Vec<(String, u64)>,
    /// Modules gone with no unload to explain it yet: (name, tick).
    gone: Vec<(String, u64)>,
    /// Recent unloads: (name, tick).
    unloads: Vec<(Option<String>, u64)>,
}

impl View {
    fn reset(&mut self, now: BTreeSet<String>) {
        *self = View {
            prev: Some(now),
            ..View::default()
        };
    }

    /// Returns the loads hidden from this list and the modules that left
    /// it unexplained.
    fn tick(
        &mut self,
        tick: u64,
        now_at: Instant,
        cur: BTreeSet<String>,
        loads: &[Load],
        unloads: &[Option<String>],
    ) -> (Vec<Load>, Vec<String>) {
        let Some(prev) = self.prev.take() else {
            self.prev = Some(cur);
            return (Vec::new(), Vec::new());
        };
        let appeared: Vec<String> = cur.difference(&prev).cloned().collect();
        let vanished: Vec<String> = prev.difference(&cur).cloned().collect();
        self.waiting.extend(loads.iter().cloned());
        self.unloads
            .extend(unloads.iter().map(|n| (n.clone(), tick)));

        // Each load brings exactly one module into the list.
        for a in appeared {
            self.gone.retain(|(n, _)| *n != a);
            let named = self.waiting.iter().position(|w| {
                w.name.as_deref() == Some(a.as_str())
                    || w.file.as_deref().map(module_name_of).as_deref() == Some(a.as_str())
            });
            let any = || {
                self.waiting
                    .iter()
                    .position(|w| w.name.is_none() && w.file.is_none())
            };
            match named.or_else(any) {
                Some(i) => {
                    self.waiting.remove(i);
                }
                None => self.credit.push((a, tick)),
            }
        }
        // A load read after its module appeared uses up that credit.
        let mut i = 0;
        while i < self.waiting.len() {
            let w = &self.waiting[i];
            let wanted = w
                .name
                .clone()
                .or_else(|| w.file.as_deref().map(module_name_of));
            let c = match &wanted {
                Some(n) => self.credit.iter().position(|(c, _)| c == n),
                None => (!self.credit.is_empty()).then_some(0),
            };
            match c {
                Some(c) => {
                    self.credit.remove(c);
                    self.waiting.remove(i);
                }
                None => i += 1,
            }
        }
        // Each unload takes exactly one module out.
        for v in vanished {
            let named = self
                .unloads
                .iter()
                .position(|(n, _)| n.as_deref() == Some(v.as_str()));
            let any = || self.unloads.iter().position(|(n, _)| n.is_none());
            match named.or_else(any) {
                Some(i) => {
                    self.unloads.remove(i);
                }
                None => self.gone.push((v, tick)),
            }
        }
        // An unload read a pass after its module left explains it then.
        let mut i = 0;
        while i < self.gone.len() {
            let n = self.gone[i].0.clone();
            let u = self
                .unloads
                .iter()
                .position(|(u, _)| u.as_deref() == Some(n.as_str()))
                .or_else(|| self.unloads.iter().position(|(u, _)| u.is_none()));
            match u {
                Some(u) => {
                    self.unloads.remove(u);
                    self.gone.remove(i);
                }
                None => i += 1,
            }
        }

        // Loaded and unloaded again between two looks at the list: in
        // neither. Only unloads of this pass and the last, so that a stray
        // one cannot excuse a later load.
        let mut i = 0;
        while i < self.waiting.len() {
            let w = &self.waiting[i];
            let wanted = w
                .name
                .clone()
                .or_else(|| w.file.as_deref().map(module_name_of));
            let recent = |t: u64| tick - t <= 1;
            let by_name = wanted.as_deref().and_then(|n| {
                self.unloads
                    .iter()
                    .position(|(u, t)| u.as_deref() == Some(n) && recent(*t))
            });
            let any = || {
                self.unloads
                    .iter()
                    .position(|(u, t)| (u.is_none() || wanted.is_none()) && recent(*t))
            };
            match by_name.or_else(any) {
                Some(u) => {
                    self.unloads.remove(u);
                    self.waiting.remove(i);
                }
                None => i += 1,
            }
        }

        // Settled: a pass has gone by, so every record of it has been read.
        let settled = |t: u64| t < tick;
        let mut hidden = Vec::new();
        let mut i = 0;
        while i < self.waiting.len() {
            let w = &self.waiting[i];
            if settled(w.tick) && now_at.duration_since(w.at) >= Duration::from_secs(3) {
                hidden.push(self.waiting.remove(i));
            } else {
                i += 1;
            }
        }
        let mut left = Vec::new();
        self.gone.retain(|(n, t)| {
            if settled(*t) {
                left.push(n.clone());
                false
            } else {
                true
            }
        });
        self.credit.retain(|(_, t)| tick - t < 6);
        self.unloads.retain(|(_, t)| tick - t < 6);
        self.prev = Some(cur);
        (hidden, left)
    }
}

/// Holds /proc/modules and /sys/module against the module loads and
/// unloads audit reports. A rootkit that unlinks itself after loading
/// (or later) leaves a load no list shows, or a module that leaves a list
/// with no unload.
#[derive(Default)]
pub struct ModuleLedger {
    tick: u64,
    next_id: u64,
    procfs: View,
    sysfs: View,
}

impl ModuleLedger {
    /// After an interruption: modules that appeared without a load on record
    /// were loaded during it. They must not excuse a later load that hides.
    pub fn drop_credit(&mut self) {
        self.procfs.credit.clear();
        self.sysfs.credit.clear();
    }

    /// One pass. `reliable` is false when audit or the agent dropped
    /// events since the last pass: the books are then reset, not judged.
    pub fn tick(
        &mut self,
        now: Instant,
        events: &[Event],
        procfs: BTreeSet<String>,
        sysfs: BTreeSet<String>,
        reliable: bool,
    ) -> ModuleAlarms {
        self.tick += 1;
        if !reliable {
            self.procfs.reset(procfs);
            self.sysfs.reset(sysfs);
            return ModuleAlarms::default();
        }
        let mut loads = Vec::new();
        let mut unloads = Vec::new();
        for e in events {
            match &e.kind {
                Kind::ModuleLoad { name, file } => {
                    self.next_id += 1;
                    loads.push(Load {
                        id: self.next_id,
                        name: name.clone(),
                        file: file.clone(),
                        loader: e.proc.clone(),
                        parent: e.parent.clone(),
                        tick: self.tick,
                        at: now,
                    });
                }
                Kind::ModuleUnload { name } => unloads.push(name.clone()),
                _ => {}
            }
        }
        let (hp, lp) = self.procfs.tick(self.tick, now, procfs, &loads, &unloads);
        let (hs, ls) = self.sysfs.tick(self.tick, now, sysfs, &loads, &unloads);
        let mut out = ModuleAlarms::default();
        let mut by_id: Vec<(u64, HiddenLoad)> = Vec::new();
        for (l, list) in hp
            .into_iter()
            .map(|l| (l, "/proc/modules"))
            .chain(hs.into_iter().map(|l| (l, "/sys/module")))
        {
            match by_id.iter_mut().find(|(id, _)| *id == l.id) {
                Some((_, h)) => h.missing_from.push(list),
                None => by_id.push((
                    l.id,
                    HiddenLoad {
                        name: l.name,
                        file: l.file,
                        loader: l.loader,
                        parent: l.parent,
                        missing_from: vec![list],
                    },
                )),
            }
        }
        out.hidden_loads = by_id.into_iter().map(|(_, h)| h).collect();
        out.vanished = lp
            .into_iter()
            .map(|n| (n, "/proc/modules"))
            .chain(ls.into_iter().map(|n| (n, "/sys/module")))
            .collect();
        out
    }
}

/// The names in /proc/modules.
pub fn parse_proc_modules(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(|s| s.to_string())
        .collect()
}

// ------------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(target_os = "linux"))]
mod other {
    use super::Event;
    use crate::config::Config;

    pub fn start(_cfg: &Config) -> Vec<String> {
        Vec::new()
    }
    pub fn probe() -> Vec<String> {
        Vec::new()
    }
    pub fn stop() {}
    pub fn remove_rules() {}
    pub fn active() -> bool {
        false
    }
    pub fn maintain() {}
    pub fn take_events() -> Vec<Event> {
        Vec::new()
    }
    pub fn events_reliable() -> bool {
        true
    }
    pub fn take_writes() -> Vec<super::Write> {
        Vec::new()
    }
    pub fn events_reliable_so_far() -> bool {
        true
    }
    pub fn writes_complete() -> bool {
        true
    }
    pub fn new_gap() -> bool {
        false
    }
    pub fn interrupted(_window: std::time::Duration) -> bool {
        false
    }
    pub fn watch_writes(_dirs: &[(std::path::PathBuf, Option<Vec<String>>)], _needed: bool) {}
    pub fn watched_since(_path: &str) -> Option<std::time::Instant> {
        None
    }
    pub fn connections_of(_pid: u32) -> Vec<String> {
        Vec::new()
    }
}

#[cfg(not(target_os = "linux"))]
pub use other::*;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::config::{AuditMode, Config};
    use crate::detect::{proc_size, procs, Backlog};
    use std::collections::VecDeque;
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
    use std::sync::{Mutex, OnceLock};

    const NETLINK_AUDIT: i32 = 9;
    const AUDIT_GET: u16 = 1000;
    const AUDIT_SET: u16 = 1001;
    const AUDIT_ADD_RULE: u16 = 1011;
    const AUDIT_DEL_RULE: u16 = 1012;
    const AUDIT_LIST_RULES: u16 = 1013;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_ACK: u16 = 4;
    const STATUS_ENABLED: u32 = 1;
    const STATUS_PID: u32 = 4;
    /// Read-only multicast group (3.16 and later).
    const NLGRP_READLOG: u32 = 1;

    const OFF: u8 = 0;
    const MULTICAST: u8 = 1;
    const AUDITD_LOG: u8 = 2;
    const DAEMON: u8 = 3;

    static MODE: AtomicU8 = AtomicU8::new(OFF);
    /// Bumped to stop the reader thread of a mode given up.
    static GENERATION: AtomicU64 = AtomicU64::new(0);
    static RULES: Mutex<Vec<Rule>> = Mutex::new(Vec::new());
    static ENABLED_BY_US: AtomicBool = AtomicBool::new(false);
    /// Audit reports ids as the initial PID namespace sees them; they are
    /// looked up in /proc only once the agent's own call came back under
    /// its own id.
    static TRUSTED: AtomicBool = AtomicBool::new(false);
    static SELF_SEEN: Mutex<Option<u32>> = Mutex::new(None);
    const MAX_EVENTS: usize = 4096;
    const MAX_BYTES: usize = 16 << 20;
    static EVENTS: Mutex<Backlog<Event>> = Mutex::new(Backlog::new());
    static DROPPED: AtomicU64 = AtomicU64::new(0);
    /// Dropped events or kernel losses since the last pass asked.
    static UNRELIABLE: AtomicBool = AtomicBool::new(false);
    /// The agent's rules were missing or auditd was stopped since the last
    /// pass asked: writes to watched files may have gone unseen.
    static WRITES_MISSED: AtomicBool = AtomicBool::new(false);
    /// When auditd last started or stopped, or the agent's system call rules
    /// were last found missing.
    static LAST_GAP: Mutex<Option<Instant>> = Mutex::new(None);
    /// The same, since the last pass asked.
    static NEW_GAP: AtomicBool = AtomicBool::new(false);
    static LOST: AtomicU32 = AtomicU32::new(0);
    static LAST_MAINTAIN: Mutex<Option<Instant>> = Mutex::new(None);
    static CONNECTS: Mutex<Option<HashMap<u32, VecDeque<String>>>> = Mutex::new(None);
    static SEQ: AtomicU32 = AtomicU32::new(1);
    /// Watch rules in place: (path, is a directory tree) -> since when.
    static WATCHES: Mutex<std::collections::BTreeMap<(String, bool), Instant>> =
        Mutex::new(std::collections::BTreeMap::new());
    /// Watch rules the kernel refused (not asked for again).
    static WATCH_REFUSED: Mutex<BTreeSet<(String, bool)>> = Mutex::new(BTreeSet::new());
    /// By what the events of other rules are known that can name a watched
    /// path (see [`may_name`]).
    static OTHERS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    /// No watch rules until then: the kernel could not keep up.
    static WATCHES_OFF: Mutex<Option<Instant>> = Mutex::new(None);
    static WATCHES_NEEDED: AtomicBool = AtomicBool::new(false);
    const WATCHES_OFF_FOR: Duration = Duration::from_secs(3600);
    const MAX_WATCHES: usize = 1024;
    const MAX_WRITES: usize = 4096;
    static WRITES: Mutex<Backlog<Write>> = Mutex::new(Backlog::new());

    fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    fn err_text(e: i32) -> String {
        std::io::Error::from_raw_os_error(e).to_string()
    }

    fn self_exe() -> &'static str {
        static EXE: OnceLock<String> = OnceLock::new();
        EXE.get_or_init(|| {
            std::fs::read_link("/proc/self/exe")
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
    }

    // ------------------------------------------------------------ netlink

    struct Sock(i32);

    impl Drop for Sock {
        fn drop(&mut self) {
            // SAFETY: closing a descriptor this value owns.
            unsafe { libc::close(self.0) };
        }
    }

    fn open(groups: u32) -> Result<Sock, i32> {
        // SAFETY: plain system calls; every pointer is to a live local of
        // the size passed.
        unsafe {
            let mut fd = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_AUDIT,
            );
            if fd < 0 && errno() == libc::EINVAL {
                // Kernels before 2.6.27 know no SOCK_CLOEXEC.
                fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_AUDIT);
                if fd >= 0 {
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
            }
            if fd < 0 {
                return Err(errno());
            }
            let s = Sock(fd);
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as u16;
            addr.nl_groups = groups;
            if libc::bind(
                fd,
                &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) != 0
            {
                return Err(errno());
            }
            Ok(s)
        }
    }

    fn set_timeout(s: &Sock, d: Duration) {
        // SAFETY: a zeroed timeval is valid; then setting an option from a
        // live local of the size passed.
        unsafe {
            let mut tv: libc::timeval = std::mem::zeroed();
            tv.tv_sec = d.as_secs() as _;
            tv.tv_usec = d.subsec_micros() as _;
            libc::setsockopt(
                s.0,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
    }

    fn send(s: &Sock, typ: u16, payload: &[u8]) -> Result<u32, i32> {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let msg = nlmsg(typ, NLM_F_REQUEST | NLM_F_ACK, seq, payload);
        // SAFETY: sending a buffer of the given length to the kernel.
        unsafe {
            let mut dst: libc::sockaddr_nl = std::mem::zeroed();
            dst.nl_family = libc::AF_NETLINK as u16;
            if libc::sendto(
                s.0,
                msg.as_ptr() as *const libc::c_void,
                msg.len(),
                0,
                &dst as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            ) < 0
            {
                return Err(errno());
            }
        }
        Ok(seq)
    }

    /// One datagram: (type, payload). The kernel sends one message per
    /// datagram, and its audit records have long carried a length that
    /// leaves out the header, so the datagram's own length is used.
    fn recv(s: &Sock, buf: &mut [u8]) -> Result<Option<(u16, usize)>, i32> {
        // SAFETY: reading into a buffer of the given length.
        let n = unsafe { libc::recv(s.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            let e = errno();
            return match e {
                libc::EAGAIN | libc::EINTR => Ok(None),
                _ => Err(e),
            };
        }
        let n = n as usize;
        if n < 16 {
            return Ok(None);
        }
        Ok(Some((u16::from_ne_bytes([buf[4], buf[5]]), n)))
    }

    /// Send a request and collect its replies: until the acknowledgement
    /// for most, until NLMSG_DONE for a rule listing, until the status for
    /// AUDIT_GET (newer kernels answer from a thread, after the ack).
    fn transact(s: &Sock, typ: u16, payload: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
        set_timeout(s, Duration::from_millis(1000));
        let seq = send(s, typ, payload)?;
        let mut buf = vec![0u8; 16 + 9000];
        let mut out = Vec::new();
        let mut acked = false;
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(2) {
            let Some((rt, n)) = recv(s, &mut buf)? else {
                continue;
            };
            let rseq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);
            let body = &buf[16..n];
            match rt {
                NLMSG_ERROR => {
                    if rseq != seq || body.len() < 4 {
                        continue;
                    }
                    let e = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                    if e != 0 {
                        return Err(-e);
                    }
                    acked = true;
                }
                NLMSG_DONE => return Ok(out),
                x if x == typ => out.push(body.to_vec()),
                _ => continue,
            }
            let done = match typ {
                AUDIT_GET => acked && !out.is_empty(),
                AUDIT_LIST_RULES => false,
                _ => acked,
            };
            if done {
                return Ok(out);
            }
        }
        if acked && typ != AUDIT_GET {
            return Ok(out);
        }
        Err(libc::ETIMEDOUT)
    }

    fn control(typ: u16, payload: &[u8]) -> Result<Vec<Vec<u8>>, i32> {
        let s = open(0)?;
        transact(&s, typ, payload)
    }

    #[derive(Clone, Copy, Debug, Default)]
    pub struct Status {
        pub enabled: u32,
        pub pid: u32,
        pub lost: u32,
        pub backlog: u32,
    }

    fn get_status() -> Result<Status, i32> {
        let r = control(AUDIT_GET, &[])?;
        let b = r.first().ok_or(libc::EPROTO)?;
        let u = |i: usize| -> u32 {
            b.get(i * 4..i * 4 + 4)
                .map(|s| u32::from_ne_bytes([s[0], s[1], s[2], s[3]]))
                .unwrap_or(0)
        };
        Ok(Status {
            enabled: u(1),
            pid: u(3),
            lost: u(6),
            backlog: u(7),
        })
    }

    /// `struct audit_status` with only `mask` and the masked fields set:
    /// the 32 bytes every kernel since 2.6.x accepts.
    fn status_payload(mask: u32, enabled: u32, pid: u32) -> Vec<u8> {
        let mut v = Vec::with_capacity(32);
        for x in [mask, enabled, 0, pid, 0, 0, 0, 0] {
            v.extend(x.to_ne_bytes());
        }
        v
    }

    fn set_enabled(on: bool) -> Result<(), i32> {
        control(AUDIT_SET, &status_payload(STATUS_ENABLED, on as u32, 0)).map(|_| ())
    }

    fn add_rule(r: &Rule) -> Result<(), i32> {
        match control(AUDIT_ADD_RULE, &encode_rule(r)) {
            Ok(_) => Ok(()),
            Err(libc::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The agent's rules as the kernel lists them.
    fn list_ours() -> Result<Listed, i32> {
        Ok(list_rules()?.0)
    }

    /// Rules as the kernel lists them.
    type Listed = Vec<Vec<u8>>;

    /// The agent's, and everybody else's.
    fn list_rules() -> Result<(Listed, Listed), i32> {
        Ok(control(AUDIT_LIST_RULES, &[])?
            .into_iter()
            .partition(|d| rule_key(d).as_deref() == Some(KEY)))
    }

    /// Which events of other rules to look at.
    fn note_others<'a>(
        others: &[Vec<u8>],
        watched: impl Iterator<Item = &'a (String, bool)> + Clone,
    ) {
        let keys: BTreeSet<String> = others
            .iter()
            .filter(|d| may_name(d, watched.clone()))
            .map(|d| key_text(rule_key(d).as_deref()))
            .collect();
        *lock(&OTHERS) = keys.into_iter().collect();
    }

    fn delete_ours() {
        if let Ok(rules) = list_ours() {
            for r in rules {
                let _ = control(AUDIT_DEL_RULE, &r);
            }
        }
    }

    fn machine() -> String {
        // SAFETY: uname fills a zeroed struct of its own type.
        unsafe {
            let mut u: libc::utsname = std::mem::zeroed();
            if libc::uname(&mut u) != 0 {
                return String::new();
            }
            std::ffi::CStr::from_ptr(u.machine.as_ptr())
                .to_string_lossy()
                .into_owned()
        }
    }

    fn comm_of(pid: u32) -> Option<String> {
        crate::util::read_lossy(format!("/proc/{}/comm", pid)).map(|s| s.trim().to_string())
    }

    fn auditd_running(pid: u32) -> bool {
        if comm_of(pid).as_deref() == Some("auditd") {
            return true;
        }
        // Its id may be another namespace's: look for it by name.
        std::fs::read_dir("/proc")
            .map(|rd| {
                rd.flatten().any(|e| {
                    e.file_name()
                        .to_str()
                        .and_then(|s| s.parse::<u32>().ok())
                        .and_then(comm_of)
                        .as_deref()
                        == Some("auditd")
                })
            })
            .unwrap_or(false)
    }

    fn auditd_log_path() -> PathBuf {
        let conf = crate::util::read_lossy("/etc/audit/auditd.conf").unwrap_or_default();
        for l in conf.lines() {
            if let Some((k, v)) = l.split_once('=') {
                if k.trim() == "log_file" && !v.trim().is_empty() {
                    return PathBuf::from(v.trim());
                }
            }
        }
        PathBuf::from("/var/log/audit/audit.log")
    }

    // ------------------------------------------------------------ records

    /// Turns records into events: from the netlink socket or auditd's log.
    struct Feed {
        gen: u64,
        asm: Assembler,
        pairer: Pairer,
        /// Serials of the events whose other records count, and whether they
        /// are of the agent's own rules.
        wanted: VecDeque<(u64, bool)>,
        users: HashMap<u32, String>,
        users_at: Instant,
        /// As the audit daemon: pass everyone else's records on to syslog.
        forward: Option<Forward>,
        /// Crashes passed on in the current second.
        crashes: (Instant, u32),
        logins: Logins,
        me: u32,
    }

    impl Feed {
        fn new(gen: u64, forward: bool) -> Feed {
            Feed {
                gen,
                asm: Assembler::default(),
                pairer: Pairer::default(),
                wanted: VecDeque::new(),
                users: crate::detect::accounts::uid_names(),
                users_at: Instant::now(),
                forward: forward.then(Forward::new),
                crashes: (Instant::now(), 0),
                logins: Logins::default(),
                me: std::process::id(),
            }
        }

        fn live(&self) -> bool {
            GENERATION.load(Ordering::SeqCst) == self.gen
        }

        fn refresh_users(&mut self) {
            if self.users_at.elapsed() > Duration::from_secs(60) {
                self.users = crate::detect::accounts::uid_names();
                self.users_at = Instant::now();
            }
        }

        /// One record's text, of a known type.
        fn record(&mut self, typ: u16, text: &str, now: Instant) {
            let Some((serial, _)) = header(text) else {
                return;
            };
            // Of no rule, so it has no key. It is still everyone else's too.
            if typ == T_ANOM_ABEND {
                if let Some(c) = parse_body(typ, text).as_ref().and_then(crash) {
                    self.crashed(c, now);
                }
                if let Some(f) = self.forward.as_mut() {
                    f.send(typ, text);
                }
                return;
            }
            let of_login = [T_USER_START, T_USER_END, T_USER_LOGIN];
            if of_login.contains(&typ) && text.contains("sshd") {
                let r = parse_body(typ, text);
                // (A container's sshd may take its own host for the client.)
                let apart = |r: &Record| {
                    let pid = r.num("pid").unwrap_or(0) as u32;
                    crate::detect::origin::in_container(pid)
                };
                if let Some(r) = r.filter(|r| !apart(r)) {
                    self.logins.note(&r);
                }
            }
            let wanted = if typ == T_SYSCALL {
                // Cheap test first: auditd hosts can log thousands a second.
                let ours = text.contains("key=\"tripvex\"") || text.contains("74726970766578");
                let keep = ours || lock(&OTHERS).iter().any(|k| text.contains(k.as_str()));
                if keep {
                    if self.wanted.len() >= 64 {
                        self.wanted.pop_front();
                    }
                    self.wanted.push_back((serial, ours));
                }
                keep.then_some(ours)
            } else {
                let known = self.wanted.iter().find(|(s, _)| *s == serial);
                known.map(|(_, ours)| *ours)
            };
            if wanted != Some(true) {
                if let Some(f) = self.forward.as_mut().filter(|_| typ != T_EOE) {
                    f.send(typ, text);
                }
            }
            if wanted.is_none() {
                return;
            }
            if let Some(r) = parse_body(typ, text) {
                for g in self.asm.push(r, now) {
                    self.event(&g, now);
                }
            }
        }

        fn flush(&mut self, now: Instant) {
            for g in self.asm.flush(now, Duration::from_millis(50)) {
                self.event(&g, now);
            }
        }

        /// Look at once: the process is dying.
        fn crashed(&mut self, c: Crash, now: Instant) {
            use std::os::unix::fs::MetadataExt;
            // Another PID namespace's ids and paths say nothing here.
            if !TRUSTED.load(Ordering::Relaxed) {
                return;
            }
            let status = crate::util::read_lossy(format!("/proc/{}/status", c.pid));
            let ids = status.as_deref().and_then(uids).filter(|i| i.0 == c.uid);
            let stat = |path: &str| {
                let m = std::fs::metadata(path).ok()?;
                Some((m.uid(), m.mode()))
            };
            // The file itself, also from inside a container; by its path only
            // once the process is gone.
            let running = procs::read_proc(c.pid, &self.users).filter(|p| p.name == c.comm);
            let file = running
                .as_ref()
                .filter(|p| on_system_disk(&p.exe))
                .and_then(|_| stat(&format!("/proc/{}/exe", c.pid)));
            let in_container = running
                .as_ref()
                .is_some_and(|p| p.user.starts_with("container-uid:"));
            let file = file.or_else(|| {
                (on_system_disk(&c.exe) && !in_container)
                    .then(|| stat(&c.exe))
                    .flatten()
            });
            if !as_root_for_a_user(file, ids) {
                return;
            }
            // Anyone can crash such a program all day: that must not push
            // other events out before the next pass.
            if now.duration_since(self.crashes.0) >= Duration::from_secs(1) {
                self.crashes = (now, 0);
            }
            self.crashes.1 += 1;
            if self.crashes.1 > 50 {
                return;
            }
            self.refresh_users();
            let mut proc = running.unwrap_or(ProcInfo {
                pid: c.pid,
                name: c.comm,
                ..Default::default()
            });
            if proc.exe.is_empty() {
                proc.exe = c.exe;
            }
            // Who started it, not whom it ran as.
            proc.user = match self.users.get(&c.uid) {
                _ if in_container => format!("container-uid:{}", c.uid),
                Some(name) => name.clone(),
                None => c.uid.to_string(),
            };
            let parent = (proc.ppid > 1)
                .then(|| procs::read_proc(proc.ppid, &self.users))
                .flatten();
            // Several of these make a finding, which names the last.
            crate::detect::origin::note(&proc, parent.as_slice());
            push(Event {
                kind: Kind::Crash {
                    sig: c.sig,
                    uid: c.uid,
                    ms: c.ms,
                },
                proc,
                parent,
                auid: c.auid,
            });
        }

        fn proc_info(
            &self,
            pid: u32,
            ppid: u32,
            uid: Option<u32>,
            comm: &str,
            exe: &str,
        ) -> ProcInfo {
            let mut p = ProcInfo {
                pid,
                ppid,
                name: comm.to_string(),
                exe: exe.to_string(),
                user: uid
                    .and_then(|u| self.users.get(&u).cloned())
                    .unwrap_or_default(),
                ..Default::default()
            };
            if TRUSTED.load(Ordering::Relaxed) {
                if let Some(now) = procs::read_proc(pid, &self.users) {
                    if exe.is_empty() || now.exe == exe || now.exe.starts_with(exe) {
                        return now;
                    }
                    // The pid was reused, or the program changed since.
                    p.start = now.start;
                }
            }
            p
        }

        fn known(&self, pid: u32, comm: Option<String>) -> ProcInfo {
            if TRUSTED.load(Ordering::Relaxed) {
                if let Some(p) = procs::read_proc(pid, &self.users) {
                    return p;
                }
            }
            ProcInfo {
                pid,
                name: comm.unwrap_or_default(),
                ..Default::default()
            }
        }

        /// Parent, grandparent and so on, from /proc.
        fn ancestors(&self, mut pid: u32) -> Vec<ProcInfo> {
            let mut out = Vec::new();
            if !TRUSTED.load(Ordering::Relaxed) {
                return out;
            }
            while pid > 1 && out.len() < 8 {
                let Some(p) = procs::read_proc(pid, &self.users) else {
                    break;
                };
                pid = p.ppid;
                out.push(p);
            }
            out
        }

        fn event(&mut self, group: &[Record], now: Instant) {
            if let Some(i) = group
                .first()
                .and_then(|r| self.wanted.iter().position(|(s, _)| *s == r.serial))
            {
                self.wanted.remove(i);
            }
            let Some((who, call)) = interpret(group).or_else(|| {
                let (who, call) = interpret_others(group)?;
                let Call::Write { mut paths } = call else {
                    return None;
                };
                // Their rules are about other files as well.
                paths.retain(|p| watched_since(&canonical(p)).is_some());
                (!paths.is_empty()).then_some((who, Call::Write { paths }))
            }) else {
                return;
            };
            let me = TRUSTED
                .load(Ordering::Relaxed)
                .then_some(who.pid == self.me);
            if is_ours(&call, me, who.exe == self_exe()) {
                if matches!(call, Call::Bind { .. }) {
                    *lock(&SELF_SEEN) = Some(who.pid);
                }
                return;
            }
            self.refresh_users();
            let kind = match call {
                Call::Bind { fd, addr, port } => {
                    self.pairer.bind(who.pid, fd, addr, port, now);
                    return;
                }
                Call::Listen { fd } => match self.pairer.listen(who.pid, fd) {
                    Some((addr, port)) => Kind::Listen { addr, port },
                    None => return,
                },
                Call::Connect { addr, port } => {
                    record_connect(who.pid, &addr, port);
                    return;
                }
                Call::Write { paths } => {
                    let mut proc =
                        self.proc_info(who.pid, who.ppid, Some(who.uid), &who.comm, &who.exe);
                    if proc.cmdline.is_empty() {
                        proc.cmdline = proctitle(group).unwrap_or_default();
                    }
                    let login = who
                        .auid
                        .map(|a| self.users.get(&a).cloned().unwrap_or_else(|| a.to_string()));
                    let ancestors = self.ancestors(who.ppid);
                    let ms = group.first().map_or(0, |r| r.ms);
                    // Now, while the session is there. A service has none.
                    let from = login.as_ref().and_then(|_| {
                        crate::detect::origin::client(&proc, &ancestors)
                            .or_else(|| self.logins.from(who.ses?, ms))
                    });
                    push_write(Write {
                        paths: paths.iter().map(|p| canonical(p)).collect(),
                        ms,
                        seen: now,
                        proc,
                        ancestors,
                        login,
                        from,
                    });
                    return;
                }
                Call::ModuleLoad { fd, name } => {
                    let file = fd
                        .filter(|_| TRUSTED.load(Ordering::Relaxed))
                        .and_then(|fd| {
                            std::fs::read_link(format!("/proc/{}/fd/{}", who.pid, fd)).ok()
                        })
                        .map(|p| p.to_string_lossy().into_owned());
                    Kind::ModuleLoad { name, file }
                }
                Call::ModuleUnload { name } => Kind::ModuleUnload { name },
                Call::Ptrace {
                    request,
                    target,
                    target_comm,
                } => Kind::Ptrace {
                    op: if request == PTRACE_SEIZE {
                        "seize"
                    } else {
                        "attach"
                    },
                    write: false,
                    target: self.known(target, target_comm),
                },
                Call::VmAccess {
                    write,
                    target,
                    target_comm,
                } => Kind::Ptrace {
                    op: if write {
                        "process_vm_writev"
                    } else {
                        "process_vm_readv"
                    },
                    write,
                    target: self.known(target, target_comm),
                },
            };
            let parent = (who.ppid > 1 && TRUSTED.load(Ordering::Relaxed))
                .then(|| procs::read_proc(who.ppid, &self.users))
                .flatten();
            push(Event {
                kind,
                proc: self.proc_info(who.pid, who.ppid, Some(who.uid), &who.comm, &who.exe),
                parent,
                auid: who.auid,
            });
        }
    }

    fn push(e: Event) {
        let target = match &e.kind {
            Kind::Ptrace { target, .. } => proc_size(target),
            _ => 0,
        };
        let size = proc_size(&e.proc) + e.parent.as_ref().map_or(0, proc_size) + target;
        // A crash can wait for the next pass.
        let urgent = !matches!(e.kind, Kind::Crash { .. });
        note_dropped(lock(&EVENTS).push(e, size, MAX_EVENTS, MAX_BYTES));
        if urgent {
            crate::detect::kevents::wake();
        }
    }

    fn push_write(w: Write) {
        let size = proc_size(&w.proc) + w.ancestors.iter().map(proc_size).sum::<usize>();
        let dropped = lock(&WRITES).push(w, size, MAX_WRITES, MAX_BYTES);
        if dropped > 0 {
            // (Only these: every other event is still there.)
            DROPPED.fetch_add(dropped, Ordering::Relaxed);
            WRITES_MISSED.store(true, Ordering::Relaxed);
        }
    }

    fn note_dropped(n: u64) {
        if n > 0 {
            DROPPED.fetch_add(n, Ordering::Relaxed);
            UNRELIABLE.store(true, Ordering::Relaxed);
        }
    }

    /// Writes to watched paths reported since the last call.
    pub fn take_writes() -> Vec<Write> {
        lock(&WRITES).take()
    }

    /// Keep a watch rule on each of these: a directory (no names) as a
    /// tree, else the named entries in it. Rules for paths no longer
    /// listed are removed. Called after every integrity pass. `needed`: they
    /// tell configuration management from anyone else, so they stay also when
    /// the kernel cannot keep up.
    pub fn watch_writes(dirs: &[(PathBuf, Option<Vec<String>>)], needed: bool) {
        WATCHES_NEEDED.store(needed, Ordering::Relaxed);
        if !active() || lock(&WATCHES_OFF).is_some_and(|until| Instant::now() < until) {
            return;
        }
        let mut want = BTreeSet::new();
        for (dir, names) in dirs {
            let Ok(d) = std::fs::canonicalize(dir) else {
                continue;
            };
            let d = d.to_string_lossy().into_owned();
            match names {
                None => {
                    want.insert((d, true));
                }
                Some(ns) => {
                    for n in ns {
                        want.insert((format!("{}/{}", d.trim_end_matches('/'), n), false));
                    }
                }
            }
        }
        let mut have = lock(&WATCHES);
        let stale: Vec<(String, bool)> = have
            .keys()
            .filter(|k| !want.contains(*k))
            .cloned()
            .collect();
        for k in stale {
            let _ = control(AUDIT_DEL_RULE, &encode_rule(&Rule::watch(&k.0, k.1)));
            have.remove(&k);
        }
        let mut refused = lock(&WATCH_REFUSED);
        let mut said: Vec<String> = Vec::new();
        let mut added = false;
        for k in want {
            if have.contains_key(&k) || refused.contains(&k) {
                continue;
            }
            if have.len() >= MAX_WATCHES {
                break;
            }
            match add_rule(&Rule::watch(&k.0, k.1)) {
                Ok(()) => {
                    have.insert(k, Instant::now());
                    added = true;
                }
                Err(e) => {
                    said.push(format!("{} ({})", k.0, err_text(e)));
                    refused.insert(k);
                }
            }
        }
        if added {
            if let Ok((_, others)) = list_rules() {
                note_others(&others, have.keys());
            }
        }
        // (A kernel without file watches refuses every one of them.)
        if let Some(first) = said.first() {
            crate::info!(
                "kernel audit: no watch on {}{}: who changes it will not be known",
                first,
                match said.len() {
                    1 => String::new(),
                    n => format!(" and {} more paths", n - 1),
                }
            );
        }
    }

    /// Since when a watch rule covers this path (through [`canonical`]):
    /// its own, or one on a directory above it.
    pub fn watched_since(path: &str) -> Option<Instant> {
        lock(&WATCHES)
            .iter()
            .filter(|((p, dir), _)| {
                p == path
                    || (*dir
                        && path.len() > p.len()
                        && path.starts_with(p.as_str())
                        && path[p.len()..].starts_with('/'))
            })
            .map(|(_, t)| *t)
            .min()
    }

    fn record_connect(pid: u32, addr: &str, port: u16) {
        // Port 0: a UDP socket connected only to pick a source address
        // (glibc does this to sort the addresses of a name).
        if is_loopback(addr) || port == 0 {
            return;
        }
        let mut g = lock(&CONNECTS);
        let m = g.get_or_insert_with(HashMap::new);
        if m.len() >= 1024 && !m.contains_key(&pid) {
            m.clear();
        }
        let v = m.entry(pid).or_default();
        let a = if addr.contains(':') {
            format!("[{}]:{}", addr, port)
        } else {
            format!("{}:{}", addr, port)
        };
        if !v.contains(&a) {
            if v.len() >= 16 {
                v.pop_front();
            }
            v.push_back(a);
        }
    }

    /// The outside addresses a process connected to (with `audit_connect`).
    pub fn connections_of(pid: u32) -> Vec<String> {
        lock(&CONNECTS)
            .as_ref()
            .and_then(|m| m.get(&pid))
            .map(|v| v.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Records that are not the agent's, while it is the audit daemon:
    /// they go to syslog as the kernel would have printed them, at most 50
    /// a second.
    struct Forward {
        window: Instant,
        sent: u32,
        dropped: u64,
    }

    impl Forward {
        fn new() -> Forward {
            static OPEN: OnceLock<()> = OnceLock::new();
            OPEN.get_or_init(|| {
                // SAFETY: openlog keeps the identity pointer: it is static.
                unsafe {
                    libc::openlog(c"tripvex-agent".as_ptr(), libc::LOG_PID, libc::LOG_AUTHPRIV)
                };
            });
            Forward {
                window: Instant::now(),
                sent: 0,
                dropped: 0,
            }
        }

        fn send(&mut self, typ: u16, text: &str) {
            if self.window.elapsed() >= Duration::from_secs(1) {
                if self.dropped > 0 {
                    self.line(&format!(
                        "audit: {} records not logged (rate limit)",
                        self.dropped
                    ));
                    self.dropped = 0;
                }
                self.window = Instant::now();
                self.sent = 0;
            }
            if self.sent >= 50 {
                self.dropped += 1;
                return;
            }
            self.sent += 1;
            self.line(&format!(
                "audit: type={} {}",
                typ,
                text.trim_end_matches('\0')
            ));
        }

        fn line(&self, s: &str) {
            let Ok(c) = std::ffi::CString::new(s.replace('\0', " ")) else {
                return;
            };
            // SAFETY: a constant format string and one NUL-terminated
            // argument.
            unsafe { libc::syslog(libc::LOG_NOTICE, c"%s".as_ptr(), c.as_ptr()) };
        }
    }

    // ------------------------------------------------------------ readers

    fn netlink_reader(s: Sock, mut feed: Feed) {
        set_timeout(&s, Duration::from_millis(50));
        let rcvbuf: libc::c_int = 4 << 20;
        // SAFETY: setting an option from a live local of the size passed.
        unsafe {
            libc::setsockopt(
                s.0,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &rcvbuf as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let mut buf = vec![0u8; 16 + 9000];
        while feed.live() {
            match recv(&s, &mut buf) {
                Ok(Some((typ, n))) if (1100..3000).contains(&typ) => {
                    let body = &buf[16..n];
                    let end = body.iter().position(|b| *b == 0).unwrap_or(body.len());
                    let text = String::from_utf8_lossy(&body[..end]);
                    feed.record(typ, &text, Instant::now());
                }
                Ok(_) => {}
                Err(libc::ENOBUFS) => {
                    DROPPED.fetch_add(1, Ordering::Relaxed);
                    UNRELIABLE.store(true, Ordering::Relaxed);
                }
                Err(e) => {
                    crate::warn!("kernel audit events stopped: {}", err_text(e));
                    if feed.live() {
                        MODE.store(OFF, Ordering::SeqCst);
                    }
                    return;
                }
            }
            feed.flush(Instant::now());
        }
    }

    fn open_log(path: &std::path::Path, at_end: bool) -> Option<(std::fs::File, u64)> {
        let mut f = std::fs::File::open(path).ok()?;
        let ino = f.metadata().ok()?.ino();
        if at_end {
            f.seek(SeekFrom::End(0)).ok()?;
        }
        Some((f, ino))
    }

    /// `cur` is opened before the thread starts, so that nothing written
    /// after the start (the self-test) is skipped.
    fn log_reader(path: PathBuf, mut cur: Option<(std::fs::File, u64)>, mut feed: Feed) {
        let open = |at_end: bool| open_log(&path, at_end);
        let mut partial = String::new();
        let mut chunk = Vec::new();
        while feed.live() {
            let mut read_any = false;
            if let Some((f, _)) = &mut cur {
                chunk.clear();
                if f.read_to_end(&mut chunk).is_ok() && !chunk.is_empty() {
                    read_any = true;
                    partial.push_str(&String::from_utf8_lossy(&chunk));
                    let now = Instant::now();
                    while let Some(nl) = partial.find('\n') {
                        let line: String = partial.drain(..=nl).collect();
                        if let Some(t) = log_type(&line) {
                            let msg = line.find("msg=").map_or(line.as_str(), |i| &line[i..]);
                            feed.record(t, msg, now);
                        } else if daemon_changed(&line) {
                            note_gap();
                            // Look for missing rules on the next pass.
                            *lock(&LAST_MAINTAIN) = None;
                        }
                    }
                }
            }
            if !read_any {
                // Rotated or replaced: what the old file held was read.
                // Or truncated in place (copytruncate): shorter than read.
                let moved = match (&mut cur, std::fs::metadata(&path)) {
                    (Some((f, ino)), Ok(m)) => {
                        m.ino() != *ino || f.stream_position().map(|p| m.len() < p).unwrap_or(true)
                    }
                    (None, Ok(_)) => true,
                    _ => false,
                };
                if moved {
                    cur = open(false);
                    partial.clear();
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            feed.flush(Instant::now());
        }
    }

    /// Wait for a bind made by a newly started copy of the agent to come
    /// back through the mode just started: proof that rules and delivery
    /// work, and of whose pids they are. Not the agent's own call: a
    /// process started while audit was off is never audited.
    fn self_test() -> Option<(u32, u32)> {
        *lock(&SELF_SEEN) = None;
        let mut child = std::process::Command::new(self_exe())
            .arg("audit-selftest")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let pid = child.id();
        let _ = child.wait();
        let t = Instant::now();
        while t.elapsed() < Duration::from_millis(2500) {
            if let Some(p) = *lock(&SELF_SEEN) {
                return Some((p, pid));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }

    fn begin(mode: u8, forward: bool) -> Feed {
        let gen = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
        MODE.store(mode, Ordering::SeqCst);
        Feed::new(gen, forward)
    }

    fn give_up() {
        GENERATION.fetch_add(1, Ordering::SeqCst);
        MODE.store(OFF, Ordering::SeqCst);
    }

    fn verified(how: &str) -> Result<String, String> {
        match self_test() {
            Some((seen, spawned)) => {
                let ours = seen == spawned;
                TRUSTED.store(ours, Ordering::SeqCst);
                Ok(if ours {
                    how.to_string()
                } else {
                    format!(
                        "{}; processes named from the record only: audit reports another PID namespace's ids",
                        how
                    )
                })
            }
            None => {
                give_up();
                Err(format!("{}: the agent's own test call never arrived", how))
            }
        }
    }

    fn start_multicast() -> Result<String, String> {
        let s = open(NLGRP_READLOG).map_err(|e| format!("multicast: {}", err_text(e)))?;
        let feed = begin(MULTICAST, false);
        std::thread::spawn(move || netlink_reader(s, feed));
        verified("multicast")
    }

    fn start_log() -> Result<String, String> {
        let path = auditd_log_path();
        if !path.exists() {
            return Err(format!("auditd runs but {} does not exist", path.display()));
        }
        let cur = open_log(&path, true);
        let feed = begin(AUDITD_LOG, false);
        let p = path.clone();
        std::thread::spawn(move || log_reader(p, cur, feed));
        verified(&format!("auditd's log, {}", path.display()))
    }

    fn start_daemon() -> Result<String, String> {
        let s = open(0).map_err(err_text)?;
        transact(
            &s,
            AUDIT_SET,
            &status_payload(STATUS_PID, 0, std::process::id()),
        )
        .map_err(|e| format!("registering as the audit daemon: {}", err_text(e)))?;
        let feed = begin(DAEMON, true);
        std::thread::spawn(move || netlink_reader(s, feed));
        let r = verified("as the audit daemon; other audit records go to syslog");
        if r.is_err() {
            release_daemon();
        }
        r
    }

    fn release_daemon() {
        let _ = control(AUDIT_SET, &status_payload(STATUS_PID, 0, 0));
    }

    pub fn start(cfg: &Config) -> Vec<String> {
        const WHAT: &str = "listeners, module loads, ptrace";
        let cm = &cfg.allow.config_management;
        let writers = |ok: bool| {
            match (ok, cm.is_empty()) {
            (true, false) => Some(format!(
                "writers of watched files: kernel audit watch rules (allow.config_management = {})",
                cm.join(", ")
            )),
            (false, false) => Some("writers of watched files: unknown without kernel audit, so no change is excused as configuration management".to_string()),
            (true, true) => cfg
                .detect
                .file_writers
                .then(|| "writers of watched files: kernel audit watch rules".to_string()),
            (false, true) => None,
        }
        };
        if cfg.detect.kernel_audit == AuditMode::Off {
            let mut v = vec![format!("{}: polling (detect.kernel_audit = \"off\")", WHAT)];
            v.extend(writers(false));
            return v;
        }
        match try_start(cfg) {
            Ok(how) => {
                let mut v = vec![format!("{}: kernel audit ({})", WHAT, how)];
                v.extend(writers(true));
                v
            }
            Err(e) => {
                cleanup();
                let mut v = vec![format!(
                    "{}: listeners polled every {}s, modules every {}s ({})",
                    WHAT, cfg.agent.interval_secs, cfg.detect.fim_interval_secs, e
                )];
                v.extend(writers(false));
                v
            }
        }
    }

    fn try_start(cfg: &Config) -> Result<String, String> {
        let arches = arches_for(&machine());
        if arches.is_empty() {
            return Err(format!("no system call table for {}", machine()));
        }
        let st = get_status().map_err(|e| format!("kernel audit unavailable: {}", err_text(e)))?;
        if st.enabled == 2 {
            return Err("the audit configuration is locked until reboot (enabled = 2)".into());
        }
        // Left by a run that did not stop cleanly.
        delete_ours();
        if st.enabled == 0 {
            let cmdline = crate::util::read_lossy("/proc/cmdline").unwrap_or_default();
            if cmdline.split_whitespace().any(|w| w == "audit=0") {
                return Err("audit is switched off at boot (audit=0)".into());
            }
            set_enabled(true).map_err(|e| format!("enabling audit: {}", err_text(e)))?;
            ENABLED_BY_US.store(true, Ordering::SeqCst);
        }
        let rules = rules(&arches, cfg.detect.audit_connect);
        let mut added = Vec::new();
        let mut refused = None;
        for r in rules {
            match add_rule(&r) {
                Ok(()) => added.push(r),
                Err(e) => {
                    refused.get_or_insert(e);
                }
            }
        }
        if added.is_empty() {
            return Err(format!(
                "audit rules refused: {}",
                err_text(refused.unwrap_or(0))
            ));
        }
        *lock(&RULES) = added;
        LOST.store(st.lost, Ordering::SeqCst);

        let r = receive();
        if r.is_ok() {
            // Losses while modes were tried are not losses of events.
            if let Ok(st) = get_status() {
                LOST.store(st.lost, Ordering::SeqCst);
            }
        }
        r
    }

    /// Start receiving: multicast, else auditd's log, else as the daemon.
    fn receive() -> Result<String, String> {
        let mut why = Vec::new();
        match start_multicast() {
            Ok(how) => return Ok(how),
            Err(e) => why.push(e),
        }
        let st = get_status().map_err(err_text)?;
        if st.pid != 0 {
            if auditd_running(st.pid) {
                return start_log().map_err(|e| {
                    why.push(e);
                    why.join("; ")
                });
            }
            why.push(format!(
                "another audit daemon ({}, pid {}) receives the events",
                comm_of(st.pid).unwrap_or_else(|| "unknown".into()),
                st.pid
            ));
            return Err(why.join("; "));
        }
        start_daemon().map_err(|e| {
            why.push(e);
            why.join("; ")
        })
    }

    fn cleanup() {
        let mode = MODE.load(Ordering::SeqCst);
        give_up();
        delete_ours();
        lock(&RULES).clear();
        lock(&WATCHES).clear();
        lock(&OTHERS).clear();
        if mode == DAEMON {
            release_daemon();
        }
        if ENABLED_BY_US.swap(false, Ordering::SeqCst) {
            let _ = set_enabled(false);
        }
    }

    /// On a clean stop: the agent's rules out, the daemon role and the
    /// enabled flag back as they were.
    pub fn stop() {
        if MODE.load(Ordering::SeqCst) != OFF || !lock(&RULES).is_empty() {
            cleanup();
        }
    }

    pub fn active() -> bool {
        MODE.load(Ordering::SeqCst) != OFF
    }

    /// On uninstall: rules an agent killed without a clean stop left.
    pub fn remove_rules() {
        delete_ours();
    }

    pub fn take_events() -> Vec<Event> {
        lock(&EVENTS).take()
    }

    /// Were all events since the last call delivered?
    pub fn events_reliable() -> bool {
        !UNRELIABLE.swap(false, Ordering::SeqCst)
    }

    /// Were the agent's rules and auditd in place whenever they were looked
    /// at since the last call?
    pub fn writes_complete() -> bool {
        !WRITES_MISSED.swap(false, Ordering::SeqCst)
    }

    /// Both, without resetting them for the next call.
    pub fn events_reliable_so_far() -> bool {
        !UNRELIABLE.load(Ordering::SeqCst) && !WRITES_MISSED.load(Ordering::SeqCst)
    }

    fn note_gap() {
        *lock(&LAST_GAP) = Some(Instant::now());
        NEW_GAP.store(true, Ordering::SeqCst);
    }

    /// Was an interruption noticed since the last call?
    pub fn new_gap() -> bool {
        NEW_GAP.swap(false, Ordering::SeqCst)
    }

    /// Is a call missing from the events perhaps only one that was never
    /// recorded? So when auditd, whose log is read, is not running, or the
    /// agent's system call rules are gone, now or within `window`; or when
    /// audit is off now. Asks the kernel: only for a finding that depends
    /// on it.
    pub fn interrupted(window: Duration) -> bool {
        if lock(&LAST_GAP).is_some_and(|t| t.elapsed() <= window) {
            return true;
        }
        let Ok(st) = get_status() else {
            return true;
        };
        // Another daemon took the agent's place as the one that is told.
        let replaced = MODE.load(Ordering::SeqCst) == DAEMON && st.pid != std::process::id();
        let want = lock(&RULES).len();
        auditd_gone(&st)
            || replaced
            || st.enabled == 0
            || list_ours().map_or(true, |have| system_call_rules(&have) < want)
    }

    /// The agent reads auditd's log, and auditd is not running.
    fn auditd_gone(st: &Status) -> bool {
        MODE.load(Ordering::SeqCst) == AUDITD_LOG && (st.pid == 0 || !auditd_running(st.pid))
    }

    fn system_call_rules(listed: &[Vec<u8>]) -> usize {
        listed.iter().filter(|d| !is_watch_rule(d)).count()
    }

    /// Every 30 seconds: put back rules someone removed (an auditd restart
    /// deletes every rule), watch the kernel's lost counter, and follow
    /// auditd taking over from the agent.
    pub fn maintain() {
        if !active() {
            return;
        }
        {
            let mut last = lock(&LAST_MAINTAIN);
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(30)) {
                return;
            }
            *last = Some(Instant::now());
        }
        let want = lock(&RULES).clone();
        if let Ok((have, others)) = list_rules() {
            let mut watches = lock(&WATCHES);
            note_others(&others, watches.keys());
            let total = want.len() + watches.len();
            if have.len() < total {
                let mut back = 0;
                for r in &want {
                    if add_rule(r).is_ok() {
                        back += 1;
                    }
                }
                // Writes made while they were gone were not seen: each
                // watch counts from now.
                let now = Instant::now();
                watches.retain(|(p, dir), since| {
                    *since = now;
                    add_rule(&Rule::watch(p, *dir)).is_ok()
                });
                back += watches.len();
                crate::warn!(
                    "kernel audit: {} of the agent's {} rules were gone (an auditd restart removes all rules); put back {}",
                    total - have.len(),
                    total,
                    back
                );
                WRITES_MISSED.store(true, Ordering::Relaxed);
                // Module lists are still judged, but with less certainty: a
                // module that hides now must not go unreported.
                if system_call_rules(&have) < want.len() {
                    note_gap();
                }
            }
        }
        let Ok(st) = get_status() else {
            return;
        };
        let before = LOST.swap(st.lost, Ordering::SeqCst);
        if auditd_gone(&st) {
            note_gap();
            WRITES_MISSED.store(true, Ordering::Relaxed);
        }
        if st.lost > before {
            // The kernel counts what it cannot deliver while auditd is
            // stopped. That belongs to the interruption already known of: the
            // module lists are still judged (see `interrupted`), not started
            // over. A loss does not prolong the interruption: any user can
            // cause one. Shorter than the shortest window `interrupted` is
            // asked for, less the pass a finding waits.
            let known = lock(&LAST_GAP).is_some_and(|t| t.elapsed() < Duration::from_secs(31));
            if known {
                WRITES_MISSED.store(true, Ordering::Relaxed);
            } else {
                UNRELIABLE.store(true, Ordering::Relaxed);
            }
            let lost = st.lost - before;
            if lost > 100 && want.iter().any(|r| r.connect) {
                for r in want.iter().filter(|r| r.connect) {
                    let _ = control(AUDIT_DEL_RULE, &encode_rule(r));
                }
                lock(&RULES).retain(|r| !r.connect);
                crate::warn!(
                    "kernel audit lost {} records in 30s: stopped recording outbound connections (detect.audit_connect)",
                    lost
                );
            } else if lost > 100
                && !lock(&WATCHES).is_empty()
                && !WATCHES_NEEDED.load(Ordering::Relaxed)
            {
                for (p, dir) in std::mem::take(&mut *lock(&WATCHES)).into_keys() {
                    let _ = control(AUDIT_DEL_RULE, &encode_rule(&Rule::watch(&p, dir)));
                }
                *lock(&WATCHES_OFF) = Some(Instant::now() + WATCHES_OFF_FOR);
                crate::warn!(
                    "kernel audit lost {} records in 30s: for an hour the agent does not ask who changes watched files (detect.file_writers)",
                    lost
                );
            } else {
                crate::warn!(
                    "kernel audit lost {} records (backlog {})",
                    lost,
                    st.backlog
                );
            }
        }
        if MODE.load(Ordering::SeqCst) == DAEMON && st.pid != std::process::id() {
            // Records since the other daemon started went to it alone.
            note_gap();
            WRITES_MISSED.store(true, Ordering::Relaxed);
            if st.pid != 0 && auditd_running(st.pid) {
                match start_log() {
                    Ok(how) => crate::info!("kernel audit: auditd took over; now reading {}", how),
                    Err(e) => crate::warn!(
                        "kernel audit: auditd took over and its log cannot be read: {}",
                        e
                    ),
                }
            } else {
                give_up();
                crate::warn!(
                    "kernel audit: no longer the audit daemon (pid {} is); polling",
                    st.pid
                );
            }
        }
    }

    /// For `check`: what the kernel offers, changing nothing.
    pub fn probe() -> Vec<String> {
        let arches = arches_for(&machine());
        let line = match get_status() {
            Err(e) => format!("kernel audit: unavailable ({})", err_text(e)),
            Ok(_) if arches.is_empty() => {
                format!("kernel audit: no system call table for {}", machine())
            }
            Ok(st) => {
                let daemon = match st.pid {
                    0 => "no audit daemon".to_string(),
                    p => format!(
                        "audit daemon {} (pid {})",
                        comm_of(p).unwrap_or_else(|| "?".into()),
                        p
                    ),
                };
                let state = match st.enabled {
                    0 => "disabled (the agent enables it)",
                    2 => "locked until reboot",
                    _ => "enabled",
                };
                format!(
                    "kernel audit: available, {}, {}, {} records lost so far",
                    state, daemon, st.lost
                )
            }
        };
        vec![line]
    }

    fn nlmsg(typ: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let len = 16 + payload.len();
        let mut m = Vec::with_capacity((len + 3) & !3);
        m.extend((len as u32).to_ne_bytes());
        m.extend(typ.to_ne_bytes());
        m.extend(flags.to_ne_bytes());
        m.extend(seq.to_ne_bytes());
        m.extend(0u32.to_ne_bytes());
        m.extend(payload);
        while m.len() % 4 != 0 {
            m.push(0);
        }
        m
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn request_layout() {
            let m = nlmsg(AUDIT_GET, NLM_F_REQUEST | NLM_F_ACK, 7, &[1, 2, 3]);
            assert_eq!(m.len(), 20);
            assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()), 19);
            assert_eq!(u16::from_ne_bytes([m[4], m[5]]), 1000);
            assert_eq!(u16::from_ne_bytes([m[6], m[7]]), 5);
            assert_eq!(u32::from_ne_bytes(m[8..12].try_into().unwrap()), 7);
            assert_eq!(&m[16..19], &[1, 2, 3]);
            let s = status_payload(STATUS_PID, 0, 4242);
            assert_eq!(s.len(), 32);
            assert_eq!(u32::from_ne_bytes(s[0..4].try_into().unwrap()), 4);
            assert_eq!(u32::from_ne_bytes(s[12..16].try_into().unwrap()), 4242);
        }

        /// As the audit daemon the agent is the only one who gets a crash
        /// record: it must still reach syslog.
        #[test]
        fn crashes_are_still_passed_on() {
            let mut feed = Feed::new(0, true);
            let sent = |f: &Feed| f.forward.as_ref().unwrap().sent;
            let crash = "audit(5.0:78): auid=1000 uid=1000 gid=1000 ses=1 pid=4294967 comm=\"tripvex-test\" sig=11 res=1";
            feed.record(T_ANOM_ABEND, crash, Instant::now());
            assert_eq!(sent(&feed), 1);
            // Also one that comes with a call of the agent's own rules.
            let call = "audit(5.0:79): arch=c000003e syscall=50 success=yes key=\"tripvex\"";
            feed.record(T_SYSCALL, call, Instant::now());
            assert_eq!(sent(&feed), 1);
            feed.record(T_ANOM_ABEND, &crash.replace(":78", ":79"), Instant::now());
            assert_eq!(sent(&feed), 2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[track_caller]
    fn rec(rtype: u16, text: &str) -> Record {
        parse_body(rtype, text).expect("a record")
    }

    #[test]
    fn records_and_values() {
        let r = rec(
            T_SYSCALL,
            r#"audit(1732800000.123:4567): arch=c000003e syscall=49 success=yes exit=0 a0=3 a1=7ffd a2=10 a3=0 items=0 ppid=1 pid=812 auid=4294967295 uid=0 comm="nc" exe="/usr/bin/nc.openbsd" key="tripvex""#,
        );
        assert_eq!(r.serial, 4567);
        assert_eq!(r.num("pid"), Some(812));
        assert_eq!(r.hex("arch"), Some(0xc000003e));
        assert_eq!(r.text("comm").as_deref(), Some("nc"));
        assert_eq!(r.text("key").as_deref(), Some(KEY));
        // Hex-encoded: a name with a space in it.
        let r = rec(T_SYSCALL, "audit(1.2:3): comm=6D7920746F6F6C exe=(null)");
        assert_eq!(r.text("comm").as_deref(), Some("my tool"));
        assert_eq!(r.text("exe"), None);
    }

    #[test]
    fn log_lines_plain_and_enriched() {
        let l = "type=SYSCALL msg=audit(1732800000.123:99): arch=c000003e syscall=50 success=yes exit=0 a0=3 a1=5 pid=9 ppid=1 uid=0 comm=\"python3\" exe=\"/usr/bin/python3.12\" key=\"tripvex\"\u{1d}ARCH=x86_64 SYSCALL=listen AUID=\"unset\" UID=\"root\"";
        let r = parse_log_line(l).unwrap();
        assert_eq!(r.rtype, T_SYSCALL);
        assert_eq!(r.serial, 99);
        assert_eq!(r.raw("UID"), None);
        let r = parse_log_line("node=web1 type=UNKNOWN[1330] msg=audit(5.0:7): name=\"dummy\"")
            .unwrap();
        assert_eq!(r.rtype, T_KERN_MODULE);
        assert_eq!(r.text("name").as_deref(), Some("dummy"));
        assert!(parse_log_line("type=DAEMON_START msg=audit(1.0:1): op=start").is_none());
    }

    /// The layouts of CentOS 7 (no `exe`), Linux 6 and auditd's log.
    #[test]
    fn crashes() {
        let r = rec(
            T_ANOM_ABEND,
            "audit(1732800000.123:77): auid=1000 uid=1000 gid=1000 ses=4 pid=812 comm=\"su\" reason=\"memory violation\" sig=11",
        );
        let c = crash(&r).unwrap();
        assert_eq!((c.pid, c.uid, c.auid, c.sig), (812, 1000, Some(1000), 11));
        assert_eq!((c.comm.as_str(), c.exe.as_str()), ("su", ""));
        assert_eq!(c.ms, 1_732_800_000_123);
        let line = |uid: u32, sig: u32| {
            format!("audit(5.0:78): auid=4294967295 uid={} gid=33 ses=4294967295 subj=unconfined pid=9 comm=\"su\" exe=\"/usr/bin/su\" sig={} res=1", uid, sig)
        };
        let c = crash(&rec(T_ANOM_ABEND, &line(33, 6))).unwrap();
        assert_eq!((c.exe.as_str(), c.auid), ("/usr/bin/su", None));
        for sig in [4, 5, 6, 7, 11] {
            assert!(crash(&rec(T_ANOM_ABEND, &line(33, sig))).is_some());
        }
        // SIGQUIT is a key press; SIGFPE and a seccomp kill are no exploit's.
        for sig in [3, 8, 31] {
            assert!(crash(&rec(T_ANOM_ABEND, &line(33, sig))).is_none());
        }
        assert!(crash(&rec(T_ANOM_ABEND, &line(0, 11))).is_none(), "root's");
        assert!(crash(&rec(T_SYSCALL, &line(33, 11))).is_none());
        let l = format!("type=ANOM_ABEND msg={}\u{1d}AUID=\"unset\"", line(1000, 11));
        let r = parse_log_line(&l).unwrap();
        assert_eq!(r.rtype, T_ANOM_ABEND);
        assert_eq!(crash(&r).unwrap().uid, 1000);
        // No rule of the agent's asked for it.
        assert!(interpret(&[r]).is_none());
    }

    /// A program on a dead file server, or in a user's own FUSE mount, must
    /// not be asked for: the answer may never come.
    #[test]
    fn only_files_of_the_system_are_looked_at() {
        for exe in ["/usr/bin/su", "/bin/su", "/usr/lib/polkit-1/x", "/sbin/x"] {
            assert!(on_system_disk(exe), "{}", exe);
        }
        for exe in [
            "/home/a/mnt/su",
            "/mnt/nfs/su",
            "/net/h/su",
            "/usr/local/bin/su",
            "",
        ] {
            assert!(!on_system_disk(exe), "{}", exe);
        }
    }

    #[test]
    fn what_ran_as_root_for_a_user() {
        let su = Some((0, 0o104755));
        assert!(as_root_for_a_user(su, None));
        assert!(as_root_for_a_user(su, Some((1000, 1000))));
        // NixOS: the wrapper has the bit, the program does not.
        assert!(as_root_for_a_user(Some((0, 0o100555)), Some((1000, 0))));
        assert!(!as_root_for_a_user(Some((0, 0o100755)), Some((1000, 1000))));
        assert!(!as_root_for_a_user(Some((0, 0o100755)), None));
        // Setuid to someone else, setgid only, and a daemon of root's.
        assert!(!as_root_for_a_user(Some((1000, 0o104755)), None));
        assert!(!as_root_for_a_user(Some((0, 0o102755)), None));
        assert!(!as_root_for_a_user(None, Some((0, 0))));
        assert!(!as_root_for_a_user(None, None));
        let status = "Name:\tsu\nState:\tR\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(uids(status), Some((1000, 0)));
        assert_eq!(uids("Name:\tsu\n"), None);
        assert_eq!(uids("Uid:\t1000\n"), None);
    }

    #[test]
    fn addresses() {
        // AF_INET 0.0.0.0:4444, little-endian family.
        assert_eq!(
            sockaddr("0200115C000000000000000000000000"),
            Some(("0.0.0.0".into(), 4444))
        );
        // AF_INET6 [::]:31337
        assert_eq!(
            sockaddr("0A007A690000000000000000000000000000000000000000"),
            Some(("::".into(), 31337))
        );
        // ::ffff:127.0.0.1:80
        assert_eq!(
            sockaddr("0A0000500000000000000000000000000000FFFF7F00000100000000"),
            Some(("127.0.0.1".into(), 80))
        );
        // AF_UNIX
        assert_eq!(sockaddr("01002F746D702F78"), None);
    }

    fn syscall(serial: u64, nr: u32, a0: &str, a1: &str, extra: &str) -> Record {
        rec(
            T_SYSCALL,
            &format!(
                "audit(1.0:{}): arch=c000003e syscall={} success=yes exit=0 a0={} a1={} a2=0 a3=0 items=0 ppid=100 pid=200 auid=1000 uid=0 comm=\"x\" exe=\"/tmp/x\" {}key=\"tripvex\"",
                serial, nr, a0, a1, extra
            ),
        )
    }

    #[test]
    fn calls() {
        let bind = [
            syscall(1, 49, "3", "0", ""),
            rec(
                T_SOCKADDR,
                "audit(1.0:1): saddr=0200115C000000000000000000000000",
            ),
        ];
        let (who, call) = interpret(&bind).unwrap();
        assert_eq!(who.pid, 200);
        assert_eq!(who.ppid, 100);
        assert_eq!(who.auid, Some(1000));
        assert_eq!(who.exe, "/tmp/x");
        assert_eq!(
            call,
            Call::Bind {
                fd: 3,
                addr: "0.0.0.0".into(),
                port: 4444
            }
        );
        assert_eq!(
            interpret(&[syscall(2, 50, "3", "5", "")]).unwrap().1,
            Call::Listen { fd: 3 }
        );
        let load = [
            syscall(3, 313, "4", "0", ""),
            rec(T_KERN_MODULE, "audit(1.0:3): name=\"dummy\""),
        ];
        assert_eq!(
            interpret(&load).unwrap().1,
            Call::ModuleLoad {
                fd: Some(4),
                name: Some("dummy".into())
            }
        );
        let attach = [
            syscall(4, 101, "10", "3e8", ""),
            rec(
                T_OBJ_PID,
                "audit(1.0:4): opid=1000 oauid=-1 ouid=0 oses=-1 ocomm=\"sshd\"",
            ),
        ];
        assert_eq!(
            interpret(&attach).unwrap().1,
            Call::Ptrace {
                request: 16,
                target: 1000,
                target_comm: Some("sshd".into())
            }
        );
        // Someone else's rule, and a failed call.
        let other = rec(
            T_SYSCALL,
            "audit(1.0:5): arch=c000003e syscall=49 success=yes a0=3 pid=1 key=\"mine\"",
        );
        assert!(interpret(&[other]).is_none());
        let failed = rec(
            T_SYSCALL,
            "audit(1.0:6): arch=c000003e syscall=49 success=no exit=-98 a0=3 pid=1 key=\"tripvex\"",
        );
        assert!(interpret(&[failed]).is_none());
        // Several keys: hex-encoded, separated by 0x01.
        let keys = rec(
            T_SYSCALL,
            "audit(1.0:7): arch=c000003e syscall=50 success=yes a0=3 pid=1 key=6D696E650174726970766578",
        );
        assert!(interpret(&[keys]).is_some());
    }

    #[test]
    fn socketcall_on_i386() {
        let bind = [
            rec(
                T_SYSCALL,
                "audit(1.0:1): arch=40000003 syscall=102 success=yes exit=0 a0=2 a1=bfd0 a2=0 a3=0 pid=5 ppid=1 uid=0 comm=\"nc\" exe=\"/bin/nc\" key=\"tripvex\"",
            ),
            rec(T_SOCKETCALL, "audit(1.0:1): nargs=3 a0=7 a1=bfe0 a2=10"),
            rec(T_SOCKADDR, "audit(1.0:1): saddr=0200115C7F0000010000000000000000"),
        ];
        assert_eq!(
            interpret(&bind).unwrap().1,
            Call::Bind {
                fd: 7,
                addr: "127.0.0.1".into(),
                port: 4444
            }
        );
        let connect = rec(
            T_SYSCALL,
            "audit(1.0:2): arch=40000003 syscall=102 success=no exit=-115 a0=3 a1=bfd0 pid=5 key=\"tripvex\"",
        );
        let addr = rec(
            T_SOCKADDR,
            "audit(1.0:2): saddr=020001BBC63364050000000000000000",
        );
        let sc = rec(T_SOCKETCALL, "audit(1.0:2): nargs=3 a0=4 a1=bfe0 a2=10");
        assert_eq!(
            interpret(&[connect, sc, addr]).unwrap().1,
            Call::Connect {
                addr: "198.51.100.5".into(),
                port: 443
            }
        );
    }

    #[test]
    fn events_assemble() {
        let t = Instant::now();
        let mut a = Assembler::default();
        assert!(a.push(syscall(1, 49, "3", "0", ""), t).is_empty());
        assert!(a
            .push(rec(T_SOCKADDR, "audit(1.0:1): saddr=00"), t)
            .is_empty());
        let done = a.push(rec(T_EOE, "audit(1.0:1): "), t);
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].len(), 2);
        // Without an end record: after a moment of quiet.
        a.push(syscall(2, 50, "3", "0", ""), t);
        assert!(a.flush(t, Duration::from_millis(50)).is_empty());
        assert_eq!(
            a.flush(t + Duration::from_millis(60), Duration::from_millis(50))
                .len(),
            1
        );
    }

    #[test]
    fn binds_become_listeners() {
        let t = Instant::now();
        let mut p = Pairer::default();
        p.bind(10, 3, "0.0.0.0".into(), 4444, t);
        assert_eq!(p.listen(10, 3), Some(("0.0.0.0".into(), 4444)));
        assert_eq!(p.listen(10, 3), None);
        // A descriptor bound to a port, then reused for a client socket.
        p.bind(10, 4, "0.0.0.0".into(), 8080, t);
        p.bind(10, 4, "0.0.0.0".into(), 0, t);
        assert_eq!(p.listen(10, 4), None);
        // Another process's descriptor 3.
        p.bind(11, 3, "0.0.0.0".into(), 5555, t);
        assert_eq!(p.listen(12, 3), None);
    }

    #[test]
    fn rule_encoding() {
        let rs = rules(&[X86_64, I386], false);
        assert!(rs.iter().all(|r| !r.connect));
        assert_eq!(rs.iter().filter(|r| r.arch == I386.id).count(), 7);
        assert_eq!(rs.iter().filter(|r| r.arch == X86_64.id).count(), 5);
        let r = &rs[0];
        let d = encode_rule(r);
        assert_eq!(d.len(), 1040 + KEY.len());
        let u = |i: usize| u32::from_ne_bytes(d[i..i + 4].try_into().unwrap());
        assert_eq!(u(0), FILTER_EXIT);
        assert_eq!(u(4), ACTION_ALWAYS);
        assert_eq!(u(8), 3); // arch, success, key
                             // bind 49 and listen 50 in the first mask word... and the second.
        assert_eq!(u(12 + 4), (1 << (49 - 32)) | (1 << (50 - 32)));
        assert_eq!(u(268), F_ARCH);
        assert_eq!(u(524), X86_64.id);
        assert_eq!(u(780), OP_EQUAL);
        assert_eq!(u(1036), KEY.len() as u32);
        assert_eq!(&d[1040..], KEY.as_bytes());
        assert_eq!(rule_key(&d).as_deref(), Some(KEY));
        let with = rules(&[X86_64], true);
        let pending = with
            .iter()
            .find(|r| r.fields.iter().any(|f| f.0 == F_EXIT))
            .unwrap();
        assert_eq!(pending.fields[0].1, (-115i32) as u32);
    }

    #[test]
    fn watch_rule_encoding() {
        // auditctl -w /etc/sudoers.d -p wa -k tripvex: a tree, every call.
        let d = encode_rule(&Rule::watch("/etc/sudoers.d", true));
        let u = |i: usize| u32::from_ne_bytes(d[i..i + 4].try_into().unwrap());
        assert_eq!((u(0), u(4), u(8)), (FILTER_EXIT, ACTION_ALWAYS, 3));
        assert!((0..64).all(|i| u(12 + 4 * i) == u32::MAX));
        assert_eq!((u(268), u(272), u(276)), (F_DIR, F_PERM, F_FILTERKEY));
        assert_eq!((u(524), u(528), u(532)), (14, 2 | 8, KEY.len() as u32));
        assert!((0..3).all(|i| u(780 + 4 * i) == OP_EQUAL));
        assert_eq!(u(1036), (14 + KEY.len()) as u32);
        assert_eq!(&d[1040..], b"/etc/sudoers.dtripvex");
        assert_eq!(rule_key(&d).as_deref(), Some(KEY));
        // A single file, and no architecture field for either.
        let d = encode_rule(&Rule::watch("/etc/sudoers", false));
        assert_eq!(u32::from_ne_bytes(d[268..272].try_into().unwrap()), F_WATCH);
        assert_eq!(rule_key(&d).as_deref(), Some(KEY));
    }

    /// Hardened hosts have rules for the same files, and the first one that
    /// matches gives the event its key.
    #[test]
    fn rules_of_others_that_can_name_a_watched_file() {
        let watched = [
            ("/etc/sudoers".to_string(), false),
            ("/etc/sudoers.d".to_string(), true),
        ];
        let may = |d: &[u8]| may_name(d, watched.iter());
        for (path, tree, is) in [
            ("/etc/sudoers", false, true),
            ("/etc/sudoers.d", true, true),
            ("/etc/sudoers.d/bob", false, true),
            ("/etc", true, true),
            ("/", true, true),
            ("/etc", false, false),
            ("/etc/sudoers.dx", false, false),
            ("/etc/passwd", false, false),
            ("/etc/sudo", true, false),
        ] {
            let d = encode_rule(&Rule::watch(path, tree));
            assert_eq!(may(&d), is, "{} {}", path, tree);
        }
        // `-p r`, `never`, and another list.
        let put = |mut d: Vec<u8>, at: usize, v: u32| {
            d[at..at + 4].copy_from_slice(&v.to_ne_bytes());
            d
        };
        let d = encode_rule(&Rule::watch("/etc/sudoers", false));
        assert!(!may(&put(d.clone(), 528, 4)));
        assert!(!may(&put(d.clone(), 4, 0)));
        assert!(!may(&put(d.clone(), 0, 5)));
        assert!(may(&put(d.clone(), 0, FILTER_EXIT | PREPENDED)));
        assert!(!may(&d[..700]) && !may(&d[..1045]) && !may(&[]));
        // By system call: `-S rename -k delete` can, `-S execve` cannot.
        for (arch, nr, is) in [
            (X86_64.id, 82, true),
            (X86_64.id, 268, true),
            (X86_64.id, 59, false),
            (I386.id, 38, true),
            (AARCH64.id, 38, true),
            (AARCH64.id, 221, false),
        ] {
            let r = Rule {
                arch,
                syscalls: vec![nr],
                fields: vec![],
                connect: false,
                watch: None,
            };
            assert_eq!(may(&encode_rule(&r)), is, "{:x} {}", arch, nr);
        }
        // None of the agent's own calls is taken for a change to a file.
        for a in [X86_64, I386, AARCH64] {
            for r in rules(&[a], true) {
                assert!(!may(&encode_rule(&r)), "{r:?}");
            }
        }
        assert_eq!(key_text(Some("scope")), "key=\"scope\"");
        assert_eq!(key_text(Some("a\u{1}b")), "key=610162");
        assert_eq!(key_text(None), "key=(null)");
        // Their event is a write; their other calls are nothing.
        let g = |nr: u32, key: &str| {
            [
                rec(
                    T_SYSCALL,
                    &format!(
                        r#"audit(2.5:9): arch=c000003e syscall={} success=yes exit=0 a0=1 a1=2 a2=0 a3=0 items=1 ppid=1 pid=7 auid=1000 uid=0 comm="x" exe="/usr/bin/x" key={}"#,
                        nr, key
                    ),
                ),
                rec(
                    T_PATH,
                    r#"audit(2.5:9): item=0 name="/etc/sudoers" inode=9 nametype=NORMAL"#,
                ),
            ]
        };
        let (_, call) = interpret_others(&g(90, "\"scope\"")).unwrap();
        assert_eq!(
            call,
            Call::Write {
                paths: vec!["/etc/sudoers".into()]
            }
        );
        assert!(interpret(&g(90, "\"scope\"")).is_none());
        assert!(interpret_others(&g(90, "\"tripvex\"")).is_none());
        assert!(interpret_others(&g(59, "\"scope\"")).is_none());
        assert!(interpret_others(&g(49, "(null)")).is_none());
    }

    #[test]
    fn another_run_of_the_agent_is_a_writer_like_any_other() {
        let write = Call::Write { paths: Vec::new() };
        assert!(is_ours(&write, Some(true), true));
        assert!(!is_ours(&write, Some(false), true), "tripvex-agent install");
        assert!(!is_ours(&write, Some(false), false));
        assert!(is_ours(&write, None, true), "in a container");
        // The self-test's own child.
        let bind = Call::Bind {
            fd: 3,
            addr: String::new(),
            port: 1,
        };
        assert!(is_ours(&bind, Some(false), true));
        assert!(is_ours(&bind, Some(true), false));
        assert!(!is_ours(&bind, Some(false), false) && !is_ours(&bind, None, false));
    }

    #[test]
    fn writes_under_watch_rules() {
        // Puppet renaming its checked temporary file over a sudoers drop-in
        // (x86_64 rename = 82), as a 3.10 kernel reports it.
        let g = [
            rec(
                T_SYSCALL,
                r#"audit(1764755301.250:812): arch=c000003e syscall=82 success=yes exit=0 a0=7f a1=7e a2=0 a3=0 items=4 ppid=1 pid=28813 auid=4294967295 uid=0 gid=0 comm="puppet" exe="/opt/puppetlabs/puppet/bin/ruby" key="tripvex""#,
            ),
            rec(T_CWD, r#"audit(1764755301.250:812): cwd="/""#),
            rec(
                T_PATH,
                r#"audit(1764755301.250:812): item=0 name="/etc/sudoers.d/" inode=1 nametype=PARENT"#,
            ),
            rec(
                T_PATH,
                r#"audit(1764755301.250:812): item=1 name="/etc/sudoers.d/" inode=1 nametype=PARENT"#,
            ),
            rec(
                T_PATH,
                r#"audit(1764755301.250:812): item=2 name="/etc/sudoers.d/10_ops_supervisors20261203-28813-1y5rnc0" inode=5 nametype=DELETE"#,
            ),
            rec(
                T_PATH,
                r#"audit(1764755301.250:812): item=3 name="/etc/sudoers.d/10_ops_supervisors" inode=4 nametype=DELETE"#,
            ),
            rec(
                T_PATH,
                r#"audit(1764755301.250:812): item=4 name="/etc/sudoers.d/10_ops_supervisors" inode=5 nametype=CREATE"#,
            ),
            rec(
                T_PROCTITLE,
                "audit(1764755301.250:812): proctitle=2F6F70742F707570706574006167656E74",
            ),
        ];
        let (who, call) = interpret(&g).unwrap();
        assert_eq!((who.pid, who.auid), (28813, None));
        assert_eq!(
            call,
            Call::Write {
                paths: vec![
                    "/etc/sudoers.d/10_ops_supervisors20261203-28813-1y5rnc0".into(),
                    "/etc/sudoers.d/10_ops_supervisors".into(),
                ]
            }
        );
        assert_eq!(g[0].ms, 1_764_755_301_250);
        assert_eq!(proctitle(&g).as_deref(), Some("/opt/puppet agent"));
        // Relative names are taken from the working directory.
        let g = [
            rec(
                T_SYSCALL,
                r#"audit(2.5:9): arch=c000003e syscall=2 success=yes exit=3 a0=1 a1=241 a2=1b6 a3=0 items=2 ppid=1 pid=7 auid=1000 uid=0 comm="vim" exe="/usr/bin/vim" key="tripvex""#,
            ),
            rec(T_CWD, r#"audit(2.5:9): cwd="/root/.ssh""#),
            rec(
                T_PATH,
                r#"audit(2.5:9): item=0 name="../.ssh/./authorized_keys" inode=9 nametype=NORMAL"#,
            ),
        ];
        let (who, call) = interpret(&g).unwrap();
        assert_eq!(who.auid, Some(1000));
        assert_eq!(
            call,
            Call::Write {
                paths: vec!["/root/.ssh/authorized_keys".into()]
            }
        );
        assert_eq!(g[0].ms, 2_500);
        // A failed call wrote nothing; another key is not ours.
        let mut failed = g.clone();
        failed[0] = rec(
            T_SYSCALL,
            r#"audit(2.5:9): arch=c000003e syscall=2 success=no exit=-13 pid=7 uid=0 key="tripvex""#,
        );
        assert!(interpret(&failed).is_none());
        let mut other = g.clone();
        other[0] = rec(
            T_SYSCALL,
            r#"audit(2.5:9): arch=c000003e syscall=2 success=yes exit=3 pid=7 uid=0 key="sudoers""#,
        );
        assert!(interpret(&other).is_none());
    }

    /// Records of CentOS 7 and 6, which the agent reads from auditd's log.
    #[test]
    fn where_a_login_came_from() {
        let line = |l: &str| parse_log_line(l).unwrap();
        let sshd = |kind: &str, ms: &str, ses: u32, op: &str, addr: &str| {
            line(&format!(
                r#"type={} msg=audit(1798696400.{}:866609): pid=30545 uid=0 auid=1000 ses={} subj=system_u:system_r:sshd_t:s0-s0:c0.c1023 msg='op={} acct="lab" exe="/usr/sbin/sshd" hostname={} addr={} terminal=ssh res=success'"#,
                kind, ms, ses, op, addr, addr
            ))
        };
        let at = |ms: u64| 1_798_696_400_000 + ms;
        let a: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let mut l = Logins::default();
        l.note(&sshd(
            "USER_START",
            "031",
            7,
            "PAM:session_open",
            "192.0.2.7",
        ));
        // Not another address later on, and not what sudo says.
        l.note(&sshd("USER_LOGIN", "096", 7, "login", "198.51.100.9"));
        l.note(&line(r#"type=USER_END msg=audit(1798696400.100:9): pid=30551 uid=0 auid=1000 ses=7 msg='op=PAM:session_close acct="root" exe="/usr/bin/sudo" hostname=? addr=? terminal=? res=success'"#));
        assert_eq!(l.from(7, at(9000)), Some(a));
        assert_eq!(l.from(8, at(100)), None);
        // One command is done, the connection is still there.
        l.note(&sshd("USER_END", "120", 7, "login", "192.0.2.7"));
        assert_eq!(l.from(7, at(9000)), Some(a));
        // Over: what was done before is still from there.
        let close = "PAM:session_close";
        l.note(&sshd("USER_END", "145", 7, close, "192.0.2.7"));
        assert_eq!((l.from(7, at(145)), l.from(7, at(146))), (Some(a), None));
        // CentOS 6. (auditd's enriched format says it again behind the 0x1d.)
        l.note(&line("type=USER_LOGIN msg=audit(1798696398.847:253482): user pid=11452 uid=0 auid=500 ses=13878 subj=unconfined_u:system_r:sshd_t:s0-s0:c0.c1023 msg='op=login id=500 exe=\"/usr/sbin/sshd\" hostname=example.com addr=2001:db8::7 terminal=ssh res=success'\u{1d}UID=\"root\""));
        assert_eq!(l.from(13878, at(0)), Some("2001:db8::7".parse().unwrap()));
        // Only sshd's word for it, and run by root: not another program's, not
        // without a login, not a failure, and not from this host itself.
        for (from, to) in [
            (" uid=0 ", " uid=1000 "),
            ("/usr/sbin/sshd", "/tmp/sshd-x"),
            ("ses=9 ", "ses=4294967295 "),
            ("res=success", "res=failed"),
            ("addr=192.0.2.7", "addr=127.0.0.1"),
            ("addr=192.0.2.7", "addr=?"),
        ] {
            let good = r#"type=USER_LOGIN msg=audit(1798696400.031:9): pid=5 uid=0 auid=1000 ses=9 msg='op=login id=1000 exe="/usr/sbin/sshd" hostname=x addr=192.0.2.7 terminal=ssh res=success'"#;
            let mut l = Logins::default();
            l.note(&line(&good.replace(from, to)));
            assert!(l.0.is_empty(), "{} for {}", to, from);
            l.note(&line(good));
            assert_eq!(l.from(9, at(500)), Some(a));
        }
        let mut l = Logins::default();
        for ses in 0..3000 {
            l.note(&sshd("USER_LOGIN", "096", ses, "login", "192.0.2.7"));
        }
        assert_eq!(l.0.len(), Logins::MAX);
        // The number of the writer's own login.
        let g = [rec(
            T_SYSCALL,
            r#"audit(2.5:9): arch=c000003e syscall=2 success=yes exit=3 items=2 ppid=1 pid=7 auid=1000 uid=0 ses=59939 comm="vim" exe="/usr/bin/vim" key="tripvex""#,
        )];
        assert_eq!(interpret(&g).unwrap().0.ses, Some(59939));
    }

    #[test]
    fn absolute_paths() {
        assert_eq!(absolute(None, "/etc//x/").as_deref(), Some("/etc/x"));
        assert_eq!(absolute(Some("/a/b"), "../c").as_deref(), Some("/a/c"));
        assert_eq!(absolute(Some("/"), "x").as_deref(), Some("/x"));
        assert_eq!(absolute(Some("/a"), "../../..").as_deref(), Some("/"));
        assert_eq!(absolute(None, "x"), None);
        assert_eq!(absolute(Some("relative"), "x"), None);
    }

    #[test]
    fn keys_of_listed_rules() {
        // A watch rule: the path comes before the key in the buffer.
        let mut d = vec![0u8; 1040];
        let put = |d: &mut Vec<u8>, i: usize, v: u32| d[i..i + 4].copy_from_slice(&v.to_ne_bytes());
        put(&mut d, 8, 2);
        put(&mut d, 268, 105);
        put(&mut d, 272, F_FILTERKEY);
        put(&mut d, 524, 11);
        put(&mut d, 528, 5);
        put(&mut d, 1036, 16);
        d.extend(b"/etc/shadowmykey");
        assert_eq!(rule_key(&d).as_deref(), Some("mykey"));
        assert_eq!(rule_key(&d[..100]), None);
    }

    #[test]
    fn watches_are_told_from_system_call_rules() {
        for r in rules(&arches_for("x86_64"), true) {
            assert!(!is_watch_rule(&encode_rule(&r)), "{r:?}");
        }
        assert!(is_watch_rule(&encode_rule(&Rule::watch(
            "/etc/sudoers",
            false
        ))));
        assert!(is_watch_rule(&encode_rule(&Rule::watch(
            "/etc/cron.d",
            true
        ))));
        assert!(!is_watch_rule(&[1, 2, 3]));
    }

    #[test]
    fn module_names_from_files() {
        assert_eq!(
            module_name_of("/lib/modules/6.1/kernel/fs/udf/udf.ko.xz"),
            "udf"
        );
        assert_eq!(
            module_name_of("/tmp/nf-conntrack-ftp.ko"),
            "nf_conntrack_ftp"
        );
        assert_eq!(module_name_of("x.ko.zst"), "x");
    }

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    fn load(name: Option<&str>) -> Event {
        Event {
            kind: Kind::ModuleLoad {
                name: name.map(|s| s.to_string()),
                file: None,
            },
            proc: ProcInfo {
                pid: 50,
                name: "insmod".into(),
                ..Default::default()
            },
            parent: None,
            auid: None,
        }
    }

    fn unload(name: Option<&str>) -> Event {
        Event {
            kind: Kind::ModuleUnload {
                name: name.map(|s| s.to_string()),
            },
            ..load(None)
        }
    }

    #[test]
    fn ordinary_loads_and_unloads_are_quiet() {
        let mut l = ModuleLedger::default();
        let t = Instant::now();
        let s = |x: u64| t + Duration::from_secs(x);
        let base = set(&["ext4", "e1000"]);
        let a = l.tick(s(0), &[], base.clone(), base.clone(), true);
        assert!(a.hidden_loads.is_empty() && a.vanished.is_empty());
        // Named load, module visible.
        let two = set(&["ext4", "e1000", "udf"]);
        l.tick(s(5), &[load(Some("udf"))], two.clone(), two.clone(), true);
        // Unnamed (older kernel) load and unload in one pass.
        let a = l.tick(
            s(10),
            &[load(None), unload(None)],
            two.clone(),
            two.clone(),
            true,
        );
        assert!(a.hidden_loads.is_empty() && a.vanished.is_empty());
        // The module appears a pass before its load is read.
        let three = set(&["ext4", "e1000", "udf", "dummy"]);
        l.tick(s(15), &[], three.clone(), three.clone(), true);
        l.tick(s(20), &[load(None)], three.clone(), three.clone(), true);
        // An unload read a pass after the module left.
        l.tick(s(25), &[], two.clone(), two.clone(), true);
        let a = l.tick(
            s(30),
            &[unload(Some("dummy"))],
            two.clone(),
            two.clone(),
            true,
        );
        assert!(
            a.hidden_loads.is_empty() && a.vanished.is_empty(),
            "{:?}",
            a
        );
        for x in 7..12 {
            let a = l.tick(s(x * 5), &[], two.clone(), two.clone(), true);
            assert!(
                a.hidden_loads.is_empty() && a.vanished.is_empty(),
                "{:?}",
                a
            );
        }
        // Many loads at once (boot, udev), in any order.
        let many: Vec<&str> = vec!["ext4", "e1000", "udf", "a", "b", "c", "d"];
        let evs = [load(None), load(Some("b")), load(None), load(None)];
        let a = l.tick(s(70), &evs, set(&many), set(&many), true);
        assert!(a.hidden_loads.is_empty());
        let a = l.tick(s(75), &[], set(&many), set(&many), true);
        assert!(
            a.hidden_loads.is_empty() && a.vanished.is_empty(),
            "{:?}",
            a
        );
    }

    #[test]
    fn loaded_and_unloaded_within_a_pass_is_quiet() {
        let mut l = ModuleLedger::default();
        let t = Instant::now();
        let s = |x: u64| t + Duration::from_secs(x);
        let base = set(&["ext4"]);
        l.tick(s(0), &[], base.clone(), base.clone(), true);
        // Named (4.11 and later) and unnamed, in one pass.
        let evs = [
            load(Some("udf")),
            unload(Some("udf")),
            load(None),
            unload(None),
        ];
        l.tick(s(5), &evs, base.clone(), base.clone(), true);
        // The unload read a pass after the load (auditd's log is slower).
        l.tick(
            s(10),
            &[load(Some("dummy"))],
            base.clone(),
            base.clone(),
            true,
        );
        let a = l.tick(
            s(15),
            &[unload(Some("dummy"))],
            base.clone(),
            base.clone(),
            true,
        );
        assert!(
            a.hidden_loads.is_empty() && a.vanished.is_empty(),
            "{:?}",
            a
        );
        for x in 4..8 {
            let a = l.tick(s(x * 5), &[], base.clone(), base.clone(), true);
            assert!(
                a.hidden_loads.is_empty() && a.vanished.is_empty(),
                "{:?}",
                a
            );
        }
        // An old unload does not excuse a hidden load later.
        l.tick(s(40), &[unload(None)], base.clone(), base.clone(), true);
        l.tick(s(45), &[], base.clone(), base.clone(), true);
        l.tick(s(50), &[], base.clone(), base.clone(), true);
        l.tick(s(55), &[load(None)], base.clone(), base.clone(), true);
        let a = l.tick(s(60), &[], base.clone(), base.clone(), true);
        assert_eq!(a.hidden_loads.len(), 1);
    }

    #[test]
    fn a_module_that_hides_itself_is_found() {
        let mut l = ModuleLedger::default();
        let t = Instant::now();
        let s = |x: u64| t + Duration::from_secs(x);
        let base = set(&["ext4"]);
        l.tick(s(0), &[], base.clone(), base.clone(), true);
        // Loaded, but in neither list.
        let a = l.tick(s(5), &[load(None)], base.clone(), base.clone(), true);
        assert!(a.hidden_loads.is_empty(), "judged a pass later");
        let a = l.tick(s(10), &[], base.clone(), base.clone(), true);
        assert_eq!(a.hidden_loads.len(), 1);
        assert_eq!(
            a.hidden_loads[0].missing_from,
            vec!["/proc/modules", "/sys/module"]
        );
        assert_eq!(a.hidden_loads[0].loader.name, "insmod");
        // Hidden from /proc/modules only.
        let sys = set(&["ext4", "rk"]);
        l.tick(s(15), &[load(Some("rk"))], base.clone(), sys.clone(), true);
        let a = l.tick(s(20), &[], base.clone(), sys.clone(), true);
        assert_eq!(a.hidden_loads.len(), 1);
        assert_eq!(a.hidden_loads[0].name.as_deref(), Some("rk"));
        assert_eq!(a.hidden_loads[0].missing_from, vec!["/proc/modules"]);
        // Loaded long ago, hidden later: gone with no unload.
        let a = l.tick(s(25), &[], set(&[]), sys.clone(), true);
        assert!(a.vanished.is_empty(), "judged a pass later");
        let a = l.tick(s(30), &[], set(&[]), sys.clone(), true);
        assert_eq!(a.vanished, vec![("ext4".to_string(), "/proc/modules")]);
    }

    #[test]
    fn auditd_starting_and_stopping_is_noticed() {
        // CentOS 6, at shutdown.
        let end = "type=DAEMON_END msg=audit(1798242737.850:2334): auditd normal halt, sending auid=0 pid=22783 subj=system_u:system_r:initrc_t:s0 res=success";
        let start =
            "node=h type=DAEMON_START msg=audit(1798242737.850:2335): auditd start, ver=2.4.5";
        assert!(daemon_changed(end));
        assert!(daemon_changed(start));
        for other in [
            "type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=176 success=yes",
            "type=CONFIG_CHANGE msg=audit(1.0:1): op=add_rule",
            // Text a user can get into the log is no record type.
            "type=USER_CMD msg=audit(1.0:1): cmd=\"type=DAEMON_END\"",
        ] {
            assert!(!daemon_changed(other), "{other}");
        }
    }

    #[test]
    fn a_load_missed_in_an_interruption_does_not_excuse_a_hidden_one() {
        let hidden = |drop: bool| {
            let mut l = ModuleLedger::default();
            let t = Instant::now();
            let s = |x: u64| t + Duration::from_secs(x);
            let (one, two) = (set(&["ext4"]), set(&["ext4", "dummy"]));
            l.tick(s(0), &[], one.clone(), one, true);
            // Loaded while nothing was recorded.
            l.tick(s(5), &[], two.clone(), two.clone(), true);
            if drop {
                l.drop_credit();
            }
            // A kernel that names no modules; this one is in no list.
            l.tick(s(10), &[load(None)], two.clone(), two.clone(), true);
            let a = l.tick(s(15), &[], two.clone(), two.clone(), true);
            assert!(a.vanished.is_empty());
            a.hidden_loads.len()
        };
        assert_eq!(hidden(false), 0);
        assert_eq!(hidden(true), 1);
    }

    #[test]
    fn lost_events_reset_the_books() {
        let mut l = ModuleLedger::default();
        let t = Instant::now();
        let base = set(&["ext4"]);
        l.tick(t, &[], base.clone(), base.clone(), true);
        l.tick(
            t + Duration::from_secs(5),
            &[load(None)],
            base.clone(),
            base.clone(),
            true,
        );
        let a = l.tick(t + Duration::from_secs(10), &[], set(&[]), set(&[]), false);
        assert!(a.hidden_loads.is_empty() && a.vanished.is_empty());
        let a = l.tick(t + Duration::from_secs(15), &[], set(&[]), set(&[]), true);
        assert!(a.hidden_loads.is_empty() && a.vanished.is_empty());
    }
}
