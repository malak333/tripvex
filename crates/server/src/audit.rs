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
    let (seq, prev) = match tx.one(
        "SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1",
        p![],
    )? {
        Some(r) => (r.int(0) + 1, r.text(1)),
        None => (1, GENESIS.to_string()),
    };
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
        p![seq, ts, &e.actor, &e.role, &e.action, &e.target, &e.source_ip, &e.outcome, details, prev, hash],
    )?;
    Ok(seq)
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
}

/// Oldest first, starting after `after_seq` (for export and paging).
pub fn list(tx: &mut dyn Tx, f: &Filter) -> Result<Vec<Value>, String> {
    let sql = format!(
        "SELECT {} FROM audit_log WHERE seq > $1 AND ts >= $2 AND ($3 IS NULL OR action = $3 OR action LIKE $4)
           AND ($5 IS NULL OR actor = $5) ORDER BY seq LIMIT $6",
        COLS
    );
    let prefix = f.action.as_ref().map(|a| format!("{}.%", a));
    Ok(tx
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
        .collect())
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

/// Re-compute the whole chain, a page at a time.
pub fn verify(tx: &mut dyn Tx, key: Option<&[u8]>) -> Result<Verification, String> {
    let mut v = Verification {
        entries: 0,
        first_seq: 0,
        last_seq: 0,
        head: GENESIS.into(),
        broken: None,
    };
    let mut after = 0i64;
    let mut prev: Option<(i64, String)> = None;
    loop {
        let rows = tx.query(
            &format!(
                "SELECT {} FROM audit_log WHERE seq > $1 ORDER BY seq LIMIT 2000",
                COLS
            ),
            p![after],
        )?;
        if rows.is_empty() {
            break;
        }
        for r in &rows {
            let seq = r.int(0);
            let stored_prev = r.text(9);
            let stored_hash = r.text(10);
            if v.entries == 0 {
                v.first_seq = seq;
            }
            if let Some((pseq, phash)) = &prev {
                if seq != pseq + 1 {
                    v.broken = Some((
                        seq,
                        format!("entry {} follows {}: entries are missing", seq, pseq),
                    ));
                    return Ok(v);
                }
                if &stored_prev != phash {
                    v.broken = Some((seq, "does not link to the entry before it".into()));
                    return Ok(v);
                }
            } else if seq == 1 && stored_prev != GENESIS {
                v.broken = Some((seq, "first entry does not start the chain".into()));
                return Ok(v);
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
                return Ok(v);
            }
            v.entries += 1;
            v.last_seq = seq;
            v.head = stored_hash.clone();
            prev = Some((seq, stored_hash));
            after = seq;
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

pub fn prune(tx: &mut dyn Tx, cutoff: u64) -> Result<u64, String> {
    tx.lock(locks::AUDIT)?;
    // Never delete the newest entry: the chain must keep a head.
    tx.exec(
        "DELETE FROM audit_log WHERE ts < $1 AND seq < (SELECT MAX(seq) FROM audit_log)",
        p![cutoff],
    )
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
    fn pruning_keeps_the_rest_verifiable_and_listing_filters() {
        let s = Store::memory();
        fill(&s, None, 6);
        s.tx(|tx| {
            append(tx, None, &Entry::system("directory.disable", "bob"), 2000)?;
            Ok(())
        })
        .unwrap();
        assert_eq!(s.tx(|tx| prune(tx, 1003)).unwrap(), 3);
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
