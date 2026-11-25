//! Tamper-evident audit log.
//!
//! Every change made through the admin API, every recovery and directory
//! action, every sign-in failure and every use of the break-glass token is
//! appended here. Each entry stores the hash of the entry before it:
//!
//! ```text
//! hash = HMAC-SHA256(audit_key, prev_hash || canonical(entry))   (with server.audit_key)
//! hash = SHA-256(prev_hash || canonical(entry))                  (without)
//! ```
//!
//! so changing, inserting or deleting any entry breaks every later link, and
//! `verify` reports the first broken one. With `audit_key` set, someone with
//! write access to the database alone cannot forge a consistent chain. The
//! server also logs the chain head every hour so an external log store holds
//! independent anchors. Pruning old entries (audit_retention_days) keeps the
//! remaining chain verifiable from its first entry.

use crate::p;
use crate::store::{locks, Row, Tx};
use serde_json::{json, Value};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One thing that happened.
#[derive(Clone, Debug)]
pub struct Entry {
    pub actor: String,
    pub role: String,
    pub action: String,
    pub target: String,
    pub source_ip: String,
    pub outcome: String,
    pub details: Value,
}

impl Entry {
    pub fn new(actor: &str, role: &str, action: &str, target: &str) -> Entry {
        Entry {
            actor: actor.to_string(),
            role: role.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            source_ip: String::new(),
            outcome: "ok".into(),
            details: json!({}),
        }
    }
    pub fn system(action: &str, target: &str) -> Entry {
        Entry::new("system", "", action, target)
    }
    pub fn by(p: &crate::auth::Principal, action: &str, target: &str) -> Entry {
        let mut e = Entry::new(&p.actor, p.role.as_str(), action, target);
        e.source_ip = p.ip.clone();
        e
    }
    pub fn ip(mut self, ip: &str) -> Entry {
        self.source_ip = ip.to_string();
        self
    }
    pub fn outcome(mut self, o: &str) -> Entry {
        self.outcome = o.to_string();
        self
    }
    pub fn details(mut self, d: Value) -> Entry {
        self.details = d;
        self
    }
}

#[allow(clippy::too_many_arguments)]
fn canonical(
    seq: i64,
    ts: i64,
    actor: &str,
    role: &str,
    action: &str,
    target: &str,
    ip: &str,
    outcome: &str,
    details: &str,
) -> String {
    // A JSON array: unambiguous field boundaries, stable across versions.
    json!([seq, ts, actor, role, action, target, ip, outcome, details]).to_string()
}

fn link(key: Option<&[u8]>, prev: &str, canon: &str) -> String {
    let data = format!("{}{}", prev, canon);
    match key {
        Some(k) => tripvex_common::sign::hmac_hex(k, data.as_bytes()),
        None => tripvex_common::sha256_hex(data.as_bytes()),
    }
}

/// Append an entry. Serialised across server processes, so the chain stays
/// linear however many servers write to it.
pub fn append(tx: &mut dyn Tx, key: Option<&[u8]>, e: &Entry, now: u64) -> Result<i64, String> {
    tx.lock(locks::AUDIT)?;
    let last = tx
        .one(
            "SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1",
            p![],
        )?
        .map(|r| (r.int(0), r.text(1)));
    let head = marker(tx, HEAD)?;
    let unmarked = head.is_none();
    // Entries cut off the end must leave a hole, not be papered over.
    let end = match (last, head) {
        (Some((s, _)), Some((ms, mh, _))) if ms > s => Some((ms, mh)),
        (None, Some((ms, mh, _))) => Some((ms, mh)),
        (l, _) => l,
    };
    let (seq, prev) = end.map_or((1, GENESIS.to_string()), |(s, h)| (s + 1, h));
    let ts = now as i64;
    let details = e.details.to_string();
    let canon = canonical(
        seq,
        ts,
        &e.actor,
        &e.role,
        &e.action,
        &e.target,
        &e.source_ip,
        &e.outcome,
        &details,
    );
    let hash = link(key, &prev, &canon);
    tx.exec(
        "INSERT INTO audit_log(seq, ts, actor, role, action, target, source_ip, outcome, details, prev_hash, hash)
         VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        p![seq, ts, &e.actor, &e.role, &e.action, &e.target, &e.source_ip, &e.outcome, details, prev, &hash],
    )?;
    set_marker(tx, key, HEAD, seq, &hash)?;
    // First entry ever, or the first since an upgrade (then there was no
    // record of the end either): record the start. Never just because it is
    // missing, or removing it would hide that the first entries are gone.
    if unmarked && marker(tx, START)?.is_none() {
        if let Some(r) = tx.one("SELECT seq, hash FROM audit_log ORDER BY seq LIMIT 1", p![])? {
            let (fs, fh) = (r.int(0), r.text(1));
            set_marker(tx, key, START, fs, &fh)?;
        }
    }
    Ok(seq)
}

/// Where the chain ends, and where pruning left its start: kept apart from
/// the entries (and keyed), so cutting either end off does not go unnoticed.
const HEAD: &str = "audit_head";
const START: &str = "audit_start";

fn marker_mac(key: Option<&[u8]>, name: &str, seq: i64, hash: &str) -> String {
    link(key, name, &format!("{}|{}", seq, hash))
}

fn set_marker(
    tx: &mut dyn Tx,
    key: Option<&[u8]>,
    name: &str,
    seq: i64,
    hash: &str,
) -> Result<(), String> {
    tx.exec(
        "INSERT INTO settings(key, value) VALUES($1, $2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        p![name, format!("{}|{}|{}", seq, hash, marker_mac(key, name, seq, hash))],
    )?;
    Ok(())
}

fn marker(tx: &mut dyn Tx, name: &str) -> Result<Option<(i64, String, String)>, String> {
    Ok(tx
        .one("SELECT value FROM settings WHERE key = $1", p![name])?
        .and_then(|r| {
            let t = r.text(0);
            let f: Vec<&str> = t.split('|').collect();
            (f.len() == 3).then(|| {
                (
                    f[0].parse().unwrap_or(0),
                    f[1].to_string(),
                    f[2].to_string(),
                )
            })
        }))
}

const COLS: &str =
    "seq, ts, actor, role, action, target, source_ip, outcome, details, prev_hash, hash";

fn entry_json(r: &Row) -> Value {
    json!({
        "seq": r.int(0),
        "ts": r.int(1),
        "time": crate::util::rfc3339(r.uint(1)),
        "actor": r.text(2),
        "role": r.text(3),
        "action": r.text(4),
        "target": r.text(5),
        "source_ip": r.text(6),
        "outcome": r.text(7),
        "details": serde_json::from_str::<Value>(&r.text(8)).unwrap_or(Value::Null),
        "prev_hash": r.text(9),
        "hash": r.text(10),
    })
}

#[derive(Default, Clone, Debug)]
pub struct Filter {
    pub after_seq: i64,
    pub limit: u32,
    pub since_ts: u64,
    pub action: Option<String>,
    pub actor: Option<String>,
    /// The last `limit` entries rather than the first.
    pub newest: bool,
}

/// Oldest first, starting after `after_seq` (for export and paging).
pub fn list(tx: &mut dyn Tx, f: &Filter) -> Result<Vec<Value>, String> {
    let sql = format!(
        "SELECT {} FROM audit_log WHERE seq > $1 AND ts >= $2 AND ($3 IS NULL OR action = $3 OR action LIKE $4)
           AND ($5 IS NULL OR actor = $5) ORDER BY seq {} LIMIT $6",
        COLS,
        if f.newest { "DESC" } else { "" }
    );
    let prefix = f.action.as_ref().map(|a| format!("{}.%", a));
    let mut rows: Vec<Value> = tx
        .query(
            &sql,
            p![
                f.after_seq,
                f.since_ts,
                f.action.clone(),
                prefix,
                f.actor.clone(),
                f.limit.clamp(1, 10_000)
            ],
        )?
        .iter()
        .map(entry_json)
        .collect();
    if f.newest {
        rows.reverse();
    }
    Ok(rows)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub entries: u64,
    pub first_seq: i64,
    pub last_seq: i64,
    pub head: String,
    /// The first entry whose link does not check out, and why.
    pub broken: Option<(i64, String)>,
}

impl Verification {
    pub fn ok(&self) -> bool {
        self.broken.is_none()
    }
    pub fn to_json(&self) -> Value {
        json!({
            "ok": self.ok(),
            "entries": self.entries,
            "first_seq": self.first_seq,
            "last_seq": self.last_seq,
            "head": self.head,
            "broken_at": self.broken.as_ref().map(|b| b.0),
            "reason": self.broken.as_ref().map(|b| b.1.clone()),
            "pruned_before": (self.first_seq > 1).then_some(self.first_seq),
        })
    }
}

/// A verification under way.
#[derive(Clone)]
struct Progress {
    v: Verification,
    prev: Option<(i64, String)>,
    after: i64,
}

impl Progress {
    fn new() -> Progress {
        Progress {
            v: Verification {
                entries: 0,
                first_seq: 0,
                last_seq: 0,
                head: GENESIS.into(),
                broken: None,
            },
            prev: None,
            after: 0,
        }
    }
}

/// Re-compute the chain up to entry `last`.
fn check_chain(tx: &mut dyn Tx, key: Option<&[u8]>, last: i64) -> Result<Verification, String> {
    let mut p = Progress::new();
    while check_page(tx, key, &mut p, last)? {}
    Ok(p.v)
}

/// Re-compute the next page. False when there is nothing more to check.
fn check_page(
    tx: &mut dyn Tx,
    key: Option<&[u8]>,
    p: &mut Progress,
    last: i64,
) -> Result<bool, String> {
    let Progress { v, prev, after } = p;
    {
        let rows = tx.query(
            &format!(
                "SELECT {} FROM audit_log WHERE seq > $1 AND seq <= $2 ORDER BY seq LIMIT 2000",
                COLS
            ),
            p![*after, last],
        )?;
        if rows.is_empty() {
            return Ok(false);
        }
        for r in &rows {
            let seq = r.int(0);
            let stored_prev = r.text(9);
            let stored_hash = r.text(10);
            if v.entries == 0 {
                v.first_seq = seq;
            }
            if let Some((pseq, phash)) = prev.as_ref() {
                if seq != pseq + 1 {
                    v.broken = Some((
                        seq,
                        format!("entry {} follows {}: entries are missing", seq, pseq),
                    ));
                    return Ok(false);
                }
                if &stored_prev != phash {
                    v.broken = Some((seq, "does not link to the entry before it".into()));
                    return Ok(false);
                }
            } else if seq == 1 && stored_prev != GENESIS {
                v.broken = Some((seq, "first entry does not start the chain".into()));
                return Ok(false);
            }
            let canon = canonical(
                seq,
                r.int(1),
                &r.text(2),
                &r.text(3),
                &r.text(4),
                &r.text(5),
                &r.text(6),
                &r.text(7),
                &r.text(8),
            );
            if link(key, &stored_prev, &canon) != stored_hash {
                v.broken = Some((
                    seq,
                    "content does not match its hash (edited, or a different audit_key)".into(),
                ));
                return Ok(false);
            }
            v.entries += 1;
            v.last_seq = seq;
            v.head = stored_hash.clone();
            *prev = Some((seq, stored_hash));
            *after = seq;
        }
    }
    Ok(true)
}

/// Re-compute the whole chain and check where it starts and ends. Page by
/// page in transactions of their own: a long log must not hold up everything
/// that is to be written to it meanwhile.
pub fn verify_store(
    store: &crate::store::Store,
    key: Option<&[u8]>,
) -> Result<Verification, String> {
    verify_between(store, key, || ())
}

/// `between` runs after every page (tests change the log there).
fn verify_between(
    store: &crate::store::Store,
    key: Option<&[u8]>,
    mut between: impl FnMut(),
) -> Result<Verification, String> {
    let mut p = Progress::new();
    loop {
        between();
        let start = p.clone();
        let (next, more) = store.tx(|tx| {
            let mut q = start.clone();
            let more = check_page(tx, key, &mut q, i64::MAX)?;
            Ok((q, more))
        })?;
        p = next;
        if !p.v.ok() {
            // Unless pruning overtook this (the log starts past where it got
            // to), it is so. Looking again is expensive, so only then.
            let at = p.after;
            let overtaken =
                store.tx(|tx| Ok(marker(tx, START)?.is_some_and(|(s, _, _)| s > at)))?;
            if !overtaken {
                return Ok(p.v);
            }
            return store.tx(|tx| finish_verify(tx, key, Progress::new()));
        }
        if !more {
            break;
        }
    }
    store.tx(|tx| finish_verify(tx, key, p.clone()))
}

#[cfg(test)]
pub fn verify(tx: &mut dyn Tx, key: Option<&[u8]>) -> Result<Verification, String> {
    finish_verify(tx, key, Progress::new())
}

/// The rest of the chain, and the records of its ends, with nothing being
/// added in between.
fn finish_verify(
    tx: &mut dyn Tx,
    key: Option<&[u8]>,
    mut p: Progress,
) -> Result<Verification, String> {
    tx.lock(locks::AUDIT)?;
    while check_page(tx, key, &mut p, i64::MAX)? {}
    let mut v = p.v;
    if !v.ok() {
        return Ok(v);
    }
    // Pruned since the first pages were read: the log starts later now.
    if let (Some((s, h, mac)), Some(r)) = (
        marker(tx, START)?,
        tx.one("SELECT seq, hash FROM audit_log ORDER BY seq LIMIT 1", p![])?,
    ) {
        if s > v.first_seq
            && s == r.int(0)
            && h == r.text(1)
            && marker_mac(key, START, s, &h) == mac
        {
            v.entries -= (s - v.first_seq) as u64;
            v.first_seq = s;
        }
    }
    if let Some((seq, hash, mac)) = marker(tx, HEAD)? {
        if marker_mac(key, HEAD, seq, &hash) != mac {
            v.broken = Some((seq, "the record of the last entry was altered".into()));
        } else {
            // An older server may have appended without moving the record;
            // then the entry it names must still be there, unchanged.
            let there = tx
                .one("SELECT hash FROM audit_log WHERE seq = $1", p![seq])?
                .is_some_and(|r| r.text(0) == hash);
            if !there {
                v.broken = Some((seq, format!("entries after {} are missing", v.last_seq)));
            }
        }
        if v.broken.is_none() {
            let ok = marker(tx, START)?.is_some_and(|(s, h, mac)| {
                s == v.first_seq && marker_mac(key, START, s, &h) == mac
            });
            if !ok {
                v.broken = Some((
                    v.first_seq,
                    "the first entries are missing and were not pruned by the server".into(),
                ));
            }
        }
    }
    Ok(v)
}

pub fn head(tx: &mut dyn Tx) -> Result<Option<(i64, String)>, String> {
    Ok(tx
        .one(
            "SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1",
            p![],
        )?
        .map(|r| (r.int(0), r.text(1))))
}

/// Accept that the log starts where it does (an operator's decision: an older
/// server pruned it during an upgrade, say). What is there must check out. The
/// entry that says so is part of the log.
pub fn accept_start(tx: &mut dyn Tx, key: Option<&[u8]>, now: u64) -> Result<i64, String> {
    tx.lock(locks::AUDIT)?;
    if let Some((seq, why)) = check_chain(tx, key, i64::MAX)?.broken {
        return Err(format!("entry {}: {}", seq, why));
    }
    let Some(r) = tx.one("SELECT seq, hash FROM audit_log ORDER BY seq LIMIT 1", p![])? else {
        return Err("the log is empty".into());
    };
    let (seq, hash) = (r.int(0), r.text(1));
    append(
        tx,
        key,
        &Entry::system("audit.start_accepted", &seq.to_string()),
        now,
    )?;
    set_marker(tx, key, START, seq, &hash)?;
    // Not a way to have entries missing from the end accepted.
    let v = finish_verify(tx, key, Progress::new())?;
    match v.broken {
        Some((s, why)) => Err(format!("entry {}: {}", s, why)),
        None => Ok(seq),
    }
}

/// Entries removed by one `prune`.
const PRUNE_PORTION: i64 = 5000;

/// Remove entries from before `cutoff`, a portion at a time (0 = done): the
/// log is locked meanwhile.
pub fn prune(tx: &mut dyn Tx, key: Option<&[u8]>, cutoff: u64) -> Result<u64, String> {
    tx.lock(locks::AUDIT)?;
    // Never sign a start that is wrong or missing: that would hide it. (With
    // neither record, the log is from an older server.)
    if let Some(r) = tx.one("SELECT seq FROM audit_log ORDER BY seq LIMIT 1", p![])? {
        let fine = match marker(tx, START)? {
            Some((seq, h, mac)) => seq == r.int(0) && marker_mac(key, START, seq, &h) == mac,
            None => marker(tx, HEAD)?.is_none(),
        };
        if !fine {
            crate::error!("audit log not pruned: its start does not match the record");
            return Ok(0);
        }
    }
    // By position, up to the first entry worth keeping: clocks may jump, but
    // pruning must never cut a hole. An entry dated in the future stops it
    // until then; telling whose clock was wrong is not safe to guess.
    // Never delete the newest entry.
    let Some((keep, first)) = tx
        .one(
            "SELECT COALESCE((SELECT MIN(seq) FROM audit_log WHERE ts >= $1), MAX(seq)), MIN(seq)
             FROM audit_log HAVING COUNT(*) > 0",
            p![cutoff],
        )?
        .map(|r| (r.int(0), r.int(1)))
    else {
        return Ok(0);
    };
    let keep = keep.min(first + PRUNE_PORTION);
    if keep <= first {
        return Ok(0);
    }
    // Only entries that check out, and lead up to the one kept without a
    // gap: otherwise deleting them would destroy the evidence.
    if let Some((seq, why)) = check_chain(tx, key, keep)?.broken {
        crate::error!("audit log not pruned: entry {}: {}", seq, why);
        return Ok(0);
    }
    let n = tx.exec("DELETE FROM audit_log WHERE seq < $1", p![keep])?;
    if n > 0 {
        if let Some(r) = tx.one("SELECT seq, hash FROM audit_log ORDER BY seq LIMIT 1", p![])? {
            let (seq, hash) = (r.int(0), r.text(1));
            set_marker(tx, key, START, seq, &hash)?;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    fn fill(s: &Store, key: Option<&[u8]>, n: usize) {
        s.tx(|tx| {
            for i in 0..n {
                append(
                    tx,
                    key,
                    &Entry::new("alice", "admin", "apikey.create", &format!("k{}", i))
                        .ip("192.0.2.1")
                        .details(json!({"role": "viewer"})),
                    1000 + i as u64,
                )?;
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn chain_verifies_and_detects_tampering() {
        let s = Store::memory();
        let key = b"audit-key-0123456789abcdef-0123".as_slice();
        fill(&s, Some(key), 5);
        let v = s.tx(|tx| verify(tx, Some(key))).unwrap();
        assert!(v.ok());
        assert_eq!((v.entries, v.first_seq, v.last_seq), (5, 1, 5));
        // The wrong key, or none, does not verify a keyed chain.
        assert!(!s.tx(|tx| verify(tx, None)).unwrap().ok());

        // Edit an entry: detected at that entry.
        s.tx(|tx| tx.exec("UPDATE audit_log SET actor = 'mallory' WHERE seq = 3", p![]))
            .unwrap();
        let v = s.tx(|tx| verify(tx, Some(key))).unwrap();
        assert_eq!(v.broken.as_ref().map(|b| b.0), Some(3));
        s.tx(|tx| tx.exec("UPDATE audit_log SET actor = 'alice' WHERE seq = 3", p![]))
            .unwrap();
        assert!(s.tx(|tx| verify(tx, Some(key))).unwrap().ok());

        // Delete one in the middle: detected.
        s.tx(|tx| tx.exec("DELETE FROM audit_log WHERE seq = 4", p![]))
            .unwrap();
        let v = s.tx(|tx| verify(tx, Some(key))).unwrap();
        assert_eq!(v.broken.as_ref().map(|b| b.0), Some(5));
    }

    #[test]
    fn cutting_off_either_end_is_noticed() {
        let k = b"audit-key-0123456789abcdef-0123".as_slice();
        for (sql, what) in [
            ("DELETE FROM audit_log WHERE seq > 3", "tail"),
            ("DELETE FROM audit_log WHERE seq < 3", "start"),
            ("DELETE FROM audit_log", "everything"),
        ] {
            let s = Store::memory();
            fill(&s, Some(k), 5);
            assert!(s.tx(|tx| verify(tx, Some(k))).unwrap().ok());
            s.tx(|tx| tx.exec(sql, p![])).unwrap();
            assert!(
                !s.tx(|tx| verify(tx, Some(k))).unwrap().ok(),
                "{} removed unnoticed",
                what
            );
            // Nor may carrying on as usual hide it.
            for ts in [5000, 5001] {
                s.tx(|tx| append(tx, Some(k), &Entry::system("later", ""), ts))
                    .unwrap();
                s.tx(|tx| prune(tx, Some(k), 1004)).unwrap();
                assert!(
                    !s.tx(|tx| verify(tx, Some(k))).unwrap().ok(),
                    "{} hidden by later use",
                    what
                );
            }
        }
        // Pruning does not delete the evidence of an edit either.
        let s = Store::memory();
        fill(&s, Some(k), 5);
        s.tx(|tx| {
            tx.exec("UPDATE audit_log SET actor = 'mallory' WHERE seq = 2", p![])?;
            assert_eq!(prune(tx, Some(k), 1004)?, 0);
            assert!(!verify(tx, Some(k))?.ok());
            // All old enough to go: the newest stays.
            tx.exec("UPDATE audit_log SET actor = 'alice' WHERE seq = 2", p![])?;
            assert_eq!(prune(tx, Some(k), 9_999)?, 4);
            assert!(verify(tx, Some(k))?.ok());
            Ok(())
        })
        .unwrap();
        // Nor can the record of the end be rewritten without the key.
        let s = Store::memory();
        fill(&s, Some(k), 5);
        s.tx(|tx| {
            let r = tx
                .one("SELECT hash FROM audit_log WHERE seq = 3", p![])?
                .unwrap();
            let h = r.text(0);
            tx.exec("DELETE FROM audit_log WHERE seq > 3", p![])?;
            set_marker(tx, None, HEAD, 3, &h)
        })
        .unwrap();
        assert!(!s.tx(|tx| verify(tx, Some(k))).unwrap().ok());
        // Out-of-order clocks do not let pruning cut a hole.
        let s = Store::memory();
        s.tx(|tx| {
            for ts in [100u64, 500, 200, 600] {
                append(tx, None, &Entry::system("x", ""), ts)?;
            }
            prune(tx, None, 300)
        })
        .unwrap();
        assert!(s.tx(|tx| verify(tx, None)).unwrap().ok());
    }

    /// Page by page, with entries added and others pruned in between.
    #[test]
    fn verifying_does_not_hold_up_the_log() {
        let s = Store::memory();
        fill(&s, None, 4500);
        assert!(verify_store(&s, None).unwrap().ok());
        let mut p = Progress::new();
        s.tx(|tx| {
            assert!(check_page(tx, None, &mut p, i64::MAX)?);
            assert_eq!(p.v.entries, 2000, "a page at a time");
            append(tx, None, &Entry::system("x", ""), 6000)?;
            assert!(prune(tx, None, 1100)? > 0);
            let v = finish_verify(tx, None, p.clone())?;
            assert!(v.ok(), "{:?}", v);
            assert_eq!((v.first_seq, v.last_seq, v.entries), (101, 4501, 4401));
            // Cutting off the start is still noticed.
            let mut q = Progress::new();
            check_page(tx, None, &mut q, i64::MAX)?;
            tx.exec("DELETE FROM audit_log WHERE seq < 200", p![])?;
            assert!(!finish_verify(tx, None, Progress::new())?.ok());
            Ok(())
        })
        .unwrap();
    }

    /// An older server pruned during a rolling upgrade: an operator can accept
    /// that, on the record. Nothing else becomes acceptable.
    #[test]
    fn a_start_can_be_accepted_by_an_operator() {
        let s = Store::memory();
        fill(&s, None, 10);
        s.tx(|tx| {
            tx.exec("DELETE FROM audit_log WHERE seq < 4", p![])?;
            assert!(!verify(tx, None)?.ok());
            assert_eq!(prune(tx, None, 1008)?, 0);
            assert_eq!(accept_start(tx, None, 5000)?, 4);
            assert!(verify(tx, None)?.ok());
            let on_record = tx.one(
                "SELECT target FROM audit_log WHERE action = 'audit.start_accepted'",
                p![],
            )?;
            assert_eq!(on_record.unwrap().text(0), "4");
            assert!(prune(tx, None, 1008)? > 0, "and pruning works again");
            Ok(())
        })
        .unwrap();
        for cut in [
            "DELETE FROM audit_log WHERE seq = 7",
            "DELETE FROM audit_log WHERE seq > 8",
        ] {
            let s = Store::memory();
            fill(&s, None, 10);
            let r = s.tx(|tx| {
                tx.exec(cut, p![])?;
                accept_start(tx, None, 5000)
            });
            assert!(r.is_err(), "{}", cut);
        }
    }

    /// Pruning overtakes the reader: a gap then, but nobody tampered.
    #[test]
    fn being_overtaken_by_pruning_is_not_tampering() {
        let s = Store::memory();
        fill(&s, None, 6000);
        let mut page = 0;
        let v = verify_between(&s, None, || {
            page += 1;
            if page == 2 {
                s.tx(|tx| prune(tx, None, 6500)).unwrap();
            }
        })
        .unwrap();
        assert!(v.ok(), "{:?}", v);
        assert_eq!(v.first_seq, 5001);
        s.tx(|tx| tx.exec("DELETE FROM audit_log WHERE seq = 5500", p![]))
            .unwrap();
        assert!(!verify_store(&s, None).unwrap().ok(), "a real gap is");
        let mut pages = 0;
        verify_between(&s, None, || pages += 1).unwrap();
        assert_eq!(pages, 1, "and is reported without starting over");
    }

    #[test]
    fn pruning_goes_in_portions_and_never_by_a_bad_clock() {
        // A server whose clock is years behind prunes nothing.
        let s = Store::memory();
        fill(&s, None, 50);
        s.tx(|tx| {
            append(tx, None, &Entry::system("server.start", ""), 5)?;
            assert_eq!(prune(tx, None, 0)?, 0);
            Ok(())
        })
        .unwrap();
        // Cutting off the start along with its record is not signed off.
        s.tx(|tx| {
            tx.exec("DELETE FROM audit_log WHERE seq < 5", p![])?;
            tx.exec("DELETE FROM settings WHERE key = 'audit_start'", p![])?;
            assert_eq!(prune(tx, None, 1020)?, 0);
            assert!(!verify(tx, None)?.ok());
            Ok(())
        })
        .unwrap();
        let s = Store::memory();
        fill(&s, None, PRUNE_PORTION as usize + 50);
        let n = |s: &Store| s.tx(|tx| prune(tx, None, 1_000_000)).unwrap();
        assert_eq!(n(&s), PRUNE_PORTION as u64);
        assert_eq!(n(&s), 49);
        assert_eq!(n(&s), 0);
        assert!(s.tx(|tx| verify(tx, None)).unwrap().ok());
    }

    #[test]
    fn a_log_from_an_older_server_is_adopted() {
        let s = Store::memory();
        fill(&s, None, 6);
        // As the previous release left it: pruned, and no markers.
        s.tx(|tx| {
            tx.exec("DELETE FROM audit_log WHERE seq < 3", p![])?;
            tx.exec("DELETE FROM settings WHERE key LIKE 'audit_%'", p![])?;
            assert!(verify(tx, None)?.ok());
            append(tx, None, &Entry::system("server.start", ""), 3000)?;
            assert!(verify(tx, None)?.ok());
            assert!(marker(tx, START)?.is_some(), "its start is recorded now");
            // Only then: removing the record later does not get it re-signed.
            tx.exec("DELETE FROM audit_log WHERE seq < 5", p![])?;
            tx.exec("DELETE FROM settings WHERE key = 'audit_start'", p![])?;
            append(tx, None, &Entry::system("later", ""), 3001)?;
            assert!(!verify(tx, None)?.ok());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn pruning_keeps_the_rest_verifiable_and_listing_filters() {
        let s = Store::memory();
        fill(&s, None, 6);
        s.tx(|tx| {
            append(tx, None, &Entry::system("directory.disable", "bob"), 2000)?;
            Ok(())
        })
        .unwrap();
        assert_eq!(s.tx(|tx| prune(tx, None, 1003)).unwrap(), 3);
        let v = s.tx(|tx| verify(tx, None)).unwrap();
        assert!(v.ok(), "{:?}", v);
        assert_eq!(v.first_seq, 4);
        assert_eq!(v.to_json()["pruned_before"], 4);
        let page = s
            .tx(|tx| {
                list(
                    tx,
                    &Filter {
                        limit: 2,
                        ..Default::default()
                    },
                )
            })
            .unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0]["seq"], 4);
        let last = s
            .tx(|tx| {
                list(
                    tx,
                    &Filter {
                        limit: 2,
                        newest: true,
                        ..Default::default()
                    },
                )
            })
            .unwrap();
        assert_eq!((&last[0]["seq"], &last[1]["seq"]), (&json!(6), &json!(7)));
        let dir = s
            .tx(|tx| {
                list(
                    tx,
                    &Filter {
                        limit: 10,
                        action: Some("directory".into()),
                        ..Default::default()
                    },
                )
            })
            .unwrap();
        assert_eq!(dir.len(), 1);
        assert_eq!(dir[0]["actor"], "system");
    }
}
