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

pub fn enroll(tx: &mut dyn Tx, agent_id: &str, ip: &str, now: u64) -> Result<Enrollment, String> {
    let inserted = tx.query(
        "INSERT INTO agent_keys(agent_id, generation, enroll_open, enrolled_ts, enrolled_ip) VALUES($1, 1, FALSE, $2, $3)
         ON CONFLICT(agent_id) DO NOTHING RETURNING generation",
        p![agent_id, now, ip],
    )?;
    if let Some(r) = inserted.first() {
        return Ok(Enrollment::Issued(r.int(0)));
    }
    // Re-opened by an admin reset: claim it (atomically, once).
    let reopened = tx.query(
        "UPDATE agent_keys SET enroll_open = FALSE, enrolled_ts = $2, enrolled_ip = $3
         WHERE agent_id = $1 AND enroll_open = TRUE RETURNING generation",
        p![agent_id, now, ip],
    )?;
    Ok(match reopened.first() {
        Some(r) => Enrollment::Issued(r.int(0)),
        None => Enrollment::Taken,
    })
}

/// Invalidate an agent's key and let it enroll again. False if unknown.
pub fn reset(tx: &mut dyn Tx, agent_id: &str, now: u64) -> Result<bool, String> {
    Ok(tx.exec(
        "UPDATE agent_keys SET generation = generation + 1, enroll_open = TRUE, reset_ts = $2 WHERE agent_id = $1",
        p![agent_id, now],
    )? > 0)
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
                enroll(tx, "web-01", "10.0.0.1", 100)?,
                Enrollment::Issued(1)
            );
            assert_eq!(enroll(tx, "web-01", "10.6.6.6", 101)?, Enrollment::Taken);
            assert_eq!(generation(tx, "web-01")?, Some((1, false)));
            let k1 = derive(&secret, "web-01", 1);
            assert_ne!(k1, derive(&secret, "web-02", 1));

            assert!(reset(tx, "web-01", 200)?);
            assert!(!reset(tx, "nobody", 200)?);
            assert_eq!(generation(tx, "web-01")?, Some((2, true)));
            assert_eq!(
                enroll(tx, "web-01", "10.0.0.1", 201)?,
                Enrollment::Issued(2)
            );
            assert_eq!(enroll(tx, "web-01", "10.0.0.1", 202)?, Enrollment::Taken);
            assert_ne!(
                derive(&secret, "web-01", 2),
                k1,
                "the old key stops working"
            );
            Ok(())
        })
        .unwrap();
    }
}
