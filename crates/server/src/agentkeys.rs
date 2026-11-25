//! Per-agent keys.
//!
//! With one shared token, root on any host could speak for every other
//! host: announce a "clean stop" for a host so its going quiet raises no
//! alarm, or forge incidents in its name. So each agent enrolls once with the
//! shared token and receives a key of its own:
//!
//! ```text
//! key = HMAC-SHA256(agent_key_secret, "tripvex-agent-key|<agent id>|<generation>")
//! ```
//!
//! Every later request is signed with that key and names the agent in
//! `X-Tripvex-Agent`; the server takes the agent's identity from the key and
//! refuses bodies that claim to be someone else. An agent id that has a key
//! cannot be enrolled again (first come, first served) until an admin resets
//! it, which bumps the generation and invalidates the old key. Keys are
//! derived, never stored, so reading the database does not reveal them
//! unless the secret is kept there too (set `server.agent_key_secret` to
//! keep it out).

use crate::p;
use crate::store::Tx;

pub const SETTING: &str = "agent_key_secret";

pub fn derive(secret: &[u8], agent_id: &str, generation: i64) -> String {
    tripvex_common::sign::hmac_hex(
        secret,
        format!("tripvex-agent-key|{}|{}", agent_id, generation).as_bytes(),
    )
}

/// The derivation secret: from the config, or generated once and shared
/// by every server through the database.
pub fn load_secret(tx: &mut dyn Tx, configured: Option<&str>) -> Result<Vec<u8>, String> {
    if let Some(s) = configured {
        return Ok(s.as_bytes().to_vec());
    }
    let fresh = crate::util::random_token()?;
    tx.exec(
        "INSERT INTO settings(key, value) VALUES($1, $2) ON CONFLICT(key) DO NOTHING",
        p![SETTING, fresh],
    )?;
    let v = tx
        .one("SELECT value FROM settings WHERE key = $1", p![SETTING])?
        .map(|r| r.text(0))
        .ok_or("agent key secret missing")?;
    Ok(v.into_bytes())
}

/// (generation, enrollment open) for an agent id with a key.
pub fn generation(tx: &mut dyn Tx, agent_id: &str) -> Result<Option<(i64, bool)>, String> {
    Ok(tx
        .one(
            "SELECT generation, enroll_open FROM agent_keys WHERE agent_id = $1",
            p![agent_id],
        )?
        .map(|r| (r.int(0), r.boolean(1))))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Enrollment {
    Issued(i64),
    /// The id already has a key; only an admin reset re-opens it.
    Taken,
}

pub fn enroll(
    tx: &mut dyn Tx,
    agent_id: &str,
    ip: &str,
    proof: &str,
    now: u64,
) -> Result<Enrollment, String> {
    let proof = if proof.len() >= 32 {
        tripvex_common::sha256_hex(proof.as_bytes())
    } else {
        String::new()
    };
    let inserted = tx.query(
        "INSERT INTO agent_keys(agent_id, generation, enroll_open, enrolled_ts, enrolled_ip, enroll_proof) VALUES($1, 1, FALSE, $2, $3, $4)
         ON CONFLICT(agent_id) DO NOTHING RETURNING generation",
        p![agent_id, now, ip, &proof],
    )?;
    if let Some(r) = inserted.first() {
        return Ok(Enrollment::Issued(r.int(0)));
    }
    // Re-opened by an admin reset: claim it (atomically, once).
    let reopened = tx.query(
        "UPDATE agent_keys SET enroll_open = FALSE, enrolled_ts = $2, enrolled_ip = $3, enroll_proof = $4
         WHERE agent_id = $1 AND enroll_open = TRUE RETURNING generation",
        p![agent_id, now, ip, &proof],
    )?;
    if let Some(r) = reopened.first() {
        return Ok(Enrollment::Issued(r.int(0)));
    }
    // The same installation asking again: its first answer was lost.
    let again = tx.one(
        "SELECT generation, enroll_proof FROM agent_keys WHERE agent_id = $1",
        p![agent_id],
    )?;
    Ok(match again {
        Some(r) if !proof.is_empty() && crate::util::ct_eq(&r.text(1), &proof) => {
            Enrollment::Issued(r.int(0))
        }
        _ => Enrollment::Taken,
    })
}

/// Changes whenever a key is reset, so every server drops its cached keys.
pub fn version(tx: &mut dyn Tx) -> Result<String, String> {
    Ok(tx
        .one(
            "SELECT value FROM settings WHERE key = 'agent_keys_version'",
            p![],
        )?
        .map(|r| r.text(0))
        .unwrap_or_default())
}

/// Invalidate an agent's key and let it enroll again. False if unknown.
pub fn reset(tx: &mut dyn Tx, agent_id: &str, now: u64) -> Result<bool, String> {
    let found = tx.exec(
        "UPDATE agent_keys SET generation = generation + 1, enroll_open = TRUE, enroll_proof = '', reset_ts = $2 WHERE agent_id = $1",
        p![agent_id, now],
    )? > 0;
    if found {
        tx.exec(
            "UPDATE agents SET status = 'offline' WHERE id = $1 AND status = 'blocked'",
            p![agent_id],
        )?;
        tx.exec(
            "INSERT INTO settings(key, value) VALUES('agent_keys_version', $1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            p![crate::util::random_token()?],
        )?;
    }
    Ok(found)
}

/// Shut an agent out for good: its key stops working, and neither the
/// shared token nor its enrollment proof can get it a new one. Only an admin
/// `reset` lets it back in.
pub fn block(tx: &mut dyn Tx, agent_id: &str, now: u64) -> Result<(), String> {
    tx.exec(
        "INSERT INTO agent_keys(agent_id, generation, enroll_open, reset_ts) VALUES($1, 1, FALSE, $2)
         ON CONFLICT(agent_id) DO UPDATE SET generation = agent_keys.generation + 1, enroll_open = FALSE,
           enroll_proof = '', reset_ts = $2",
        p![agent_id, now],
    )?;
    // Expected to go quiet now: no dead-man alarm for it.
    tx.exec(
        "UPDATE agents SET status = 'blocked' WHERE id = $1",
        p![agent_id],
    )?;
    tx.exec(
        "INSERT INTO settings(key, value) VALUES('agent_keys_version', $1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        p![crate::util::random_token()?],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    #[test]
    fn first_come_first_served_until_reset() {
        let s = Store::memory();
        s.tx(|tx| {
            let secret = load_secret(tx, None)?;
            assert_eq!(
                load_secret(tx, None)?,
                secret,
                "generated once, then reused"
            );
            assert_eq!(
                load_secret(tx, Some("configured-secret-0123456789"))?,
                b"configured-secret-0123456789"
            );

            assert_eq!(
                enroll(tx, "web-01", "10.0.0.1", "", 100)?,
                Enrollment::Issued(1)
            );
            assert_eq!(
                enroll(tx, "web-01", "10.6.6.6", "", 101)?,
                Enrollment::Taken
            );
            assert_eq!(generation(tx, "web-01")?, Some((1, false)));
            let k1 = derive(&secret, "web-01", 1);
            assert_ne!(k1, derive(&secret, "web-02", 1));

            assert!(reset(tx, "web-01", 200)?);
            assert!(!reset(tx, "nobody", 200)?);
            assert_eq!(generation(tx, "web-01")?, Some((2, true)));
            assert_eq!(
                enroll(tx, "web-01", "10.0.0.1", "", 201)?,
                Enrollment::Issued(2)
            );
            assert_eq!(
                enroll(tx, "web-01", "10.0.0.1", "", 202)?,
                Enrollment::Taken
            );
            assert_ne!(
                derive(&secret, "web-01", 2),
                k1,
                "the old key stops working"
            );
            // A lost answer: the same installation may ask again, nobody else.
            let (mine, other) = ("m".repeat(64), "o".repeat(64));
            assert_eq!(enroll(tx, "web-09", "ip", &mine, 1)?, Enrollment::Issued(1));
            assert_eq!(enroll(tx, "web-09", "ip", &mine, 2)?, Enrollment::Issued(1));
            assert_eq!(enroll(tx, "web-09", "ip", &other, 3)?, Enrollment::Taken);
            assert_eq!(enroll(tx, "web-09", "ip", "", 4)?, Enrollment::Taken);
            Ok(())
        })
        .unwrap();
    }
}
