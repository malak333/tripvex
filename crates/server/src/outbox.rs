//! Durable notification queue (transactional outbox).
//!
//! Notifications are queued in the same transaction that stores the agent's
//! call, so a stored incident can never lose its page, not even if the
//! server crashes or is restarted mid-delivery. Delivery workers lease rows
//! (`lease_ms`); a lease that expires because its worker died is picked up by
//! another worker, on this server or another. On PostgreSQL, `SKIP LOCKED`
//! lets many workers share the queue without blocking each other.

use crate::p;
use crate::store::{Dialect, Tx};

#[derive(Debug, Clone)]
pub struct Item {
    pub id: i64,
    pub notifier: String,
    pub incident_id: String,
    pub phase: String,
    pub payload: String,
    /// Including the attempt this lease is for.
    pub attempts: u32,
}

pub fn enqueue(
    tx: &mut dyn Tx,
    notifier: &str,
    incident_id: &str,
    phase: &str,
    payload: &str,
    now_ms: u64,
) -> Result<(), String> {
    tx.exec(
        "INSERT INTO outbox(notifier, incident_id, phase, payload, next_ms, created_ts) VALUES($1, $2, $3, $4, $5, $6)",
        p![notifier, incident_id, phase, payload, now_ms, now_ms / 1000],
    )?;
    Ok(())
}

/// Lease up to `limit` due items until `lease_until_ms`.
pub fn claim(
    tx: &mut dyn Tx,
    now_ms: u64,
    lease_until_ms: u64,
    limit: u32,
) -> Result<Vec<Item>, String> {
    let lock = if tx.dialect() == Dialect::Postgres {
        "FOR UPDATE SKIP LOCKED"
    } else {
        ""
    };
    let sql = format!(
        "UPDATE outbox SET lease_ms = $1, attempts = attempts + 1
         WHERE id IN (SELECT id FROM outbox WHERE next_ms <= $2 AND lease_ms <= $2 ORDER BY next_ms, id LIMIT $3 {})
         RETURNING id, notifier, incident_id, phase, payload, attempts",
        lock
    );
    let mut items: Vec<Item> = tx
        .query(&sql, p![lease_until_ms, now_ms, limit])?
        .iter()
        .map(|r| Item {
            id: r.int(0),
            notifier: r.text(1),
            incident_id: r.text(2),
            phase: r.text(3),
            payload: r.text(4),
            attempts: r.int(5).max(0) as u32,
        })
        .collect();
    items.sort_by_key(|i| i.id);
    Ok(items)
}

pub fn done(tx: &mut dyn Tx, id: i64) -> Result<(), String> {
    tx.exec("DELETE FROM outbox WHERE id = $1", p![id])?;
    Ok(())
}

pub fn retry(tx: &mut dyn Tx, id: i64, next_ms: u64, error: &str) -> Result<(), String> {
    tx.exec(
        "UPDATE outbox SET next_ms = $2, lease_ms = 0, last_error = $3 WHERE id = $1",
        p![id, next_ms, crate::util::trunc(error, 500)],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    #[test]
    fn lease_retry_and_expiry() {
        let s = Store::memory();
        s.tx(|tx| {
            enqueue(tx, "pd", "i1", "detected", "{}", 1000)?;
            enqueue(tx, "slack", "i1", "detected", "{}", 1000)?;
            enqueue(tx, "pd", "i2", "detected", "{}", 5000)?;
            let got = claim(tx, 1000, 61_000, 10)?;
            assert_eq!(got.len(), 2, "only due items");
            assert!(got.iter().all(|i| i.attempts == 1));
            // Leased items are not handed out twice.
            assert!(claim(tx, 2000, 62_000, 10)?.is_empty());
            retry(tx, got[0].id, 3000, "http 503")?;
            done(tx, got[1].id)?;
            let again = claim(tx, 3000, 63_000, 10)?;
            assert_eq!(again.len(), 1);
            assert_eq!(again[0].attempts, 2);
            // A worker that dies leaves its lease; it expires and is retried.
            let later = claim(tx, 70_000, 130_000, 10)?;
            assert_eq!(later.len(), 2);
            Ok(())
        })
        .unwrap();
    }
}
