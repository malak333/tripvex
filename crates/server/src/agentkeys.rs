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
//! cannot be enrolled again until an admin resets it, which bumps the
//! generation and invalidates the old key; whoever asks for the new one waits
//! for an admin's approval. No generation comes twice, also if the database is
//! restored from a backup in between (`util::fresh`). A new id gets its key at once (enrollment =
//! "open": first come, first served) or waits as well ("approval"). Keys are
//! derived, never stored, so reading the database does not reveal them
//! unless the secret is kept there too (set `server.agent_key_secret` to
//! keep it out).

use crate::p;
use crate::store::Tx;
use crate::util::fresh;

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

/// The first generation of an agent id's key.
fn first_generation(now: u64) -> Result<u64, String> {
    fresh(now).map(|n| n.from + n.step)
}

/// The one after `agent_keys.generation`, with `fresh` in the parameters `$n`
/// and `$n+1`.
fn next_generation(n: usize) -> String {
    format!(
        "CASE WHEN agent_keys.generation < ${n} THEN ${n} ELSE agent_keys.generation END + ${}",
        n + 1
    )
}

/// (generation, enrollment open) for an agent id with a key. While enrollment
/// is open nobody has the key: `approve` makes the one that is handed out.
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
    /// Waiting for an administrator (enrollment = "approval", or the id's key
    /// was reset). `first` the first time this installation asked.
    Pending {
        request: String,
        first: bool,
    },
    /// Approval needs the installation's proof to tie the key to it.
    NoProof,
    /// Too many enrollments are waiting already (says where).
    Full(String),
}

/// Pending enrollments kept at most; older ones are forgotten after
/// `PENDING_DAYS` without a new request.
pub const MAX_PENDING: i64 = 10_000;
pub const PENDING_DAYS: u64 = 30;
/// Of those, from one address (IPv6: one /64): one host that has the shared
/// token must not fill the list. A site behind one NAT address that brings up
/// more hosts at once has them approved in rounds; refused ones ask again.
pub const MAX_PENDING_PER_ADDRESS: i64 = 1000;

/// What an installation says about itself when it asks.
#[derive(Default)]
pub struct Asker<'a> {
    pub ip: &'a str,
    pub hostname: &'a str,
    pub os: &'a str,
}

fn proof_hash(proof: &str) -> String {
    if proof.len() >= 32 {
        tripvex_common::sha256_hex(proof.as_bytes())
    } else {
        String::new()
    }
}

/// How an administrator tells two requests for one agent id apart.
pub fn request_id(proof_hash: &str) -> String {
    proof_hash.chars().take(12).collect()
}

/// An installation asks for the key of `agent_id`. One that already has it
/// (its first answer was lost) gets it again. A new id gets one at once unless
/// `approval` is on; an id whose key was reset waits for an administrator
/// either way: the reset may have been made because the key, or the shared
/// token, was in the wrong hands.
pub fn enroll(
    tx: &mut dyn Tx,
    agent_id: &str,
    who: &Asker,
    proof: &str,
    approval: bool,
    now: u64,
) -> Result<Enrollment, String> {
    let proof = proof_hash(proof);
    if !approval {
        let inserted = tx.query(
            "INSERT INTO agent_keys(agent_id, generation, enroll_open, enrolled_ts, enrolled_ip, enroll_proof) VALUES($1, $5, FALSE, $2, $3, $4)
             ON CONFLICT(agent_id) DO NOTHING RETURNING generation",
            p![agent_id, now, who.ip, &proof, first_generation(now)?],
        )?;
        if let Some(r) = inserted.first() {
            return Ok(Enrollment::Issued(r.int(0)));
        }
    }
    if let Some(r) = tx.one(
        "SELECT generation, enroll_open, enroll_proof FROM agent_keys WHERE agent_id = $1",
        p![agent_id],
    )? {
        if !r.boolean(1) {
            return Ok(
                if !proof.is_empty() && crate::util::ct_eq(&r.text(2), &proof) {
                    Enrollment::Issued(r.int(0))
                } else {
                    Enrollment::Taken
                },
            );
        }
    }
    if proof.is_empty() {
        return Ok(Enrollment::NoProof);
    }
    tx.exec(
        "DELETE FROM enroll_requests WHERE last_ts < $1",
        p![now.saturating_sub(PENDING_DAYS * 86_400)],
    )?;
    let (host, os) = (
        crate::util::trunc(who.hostname, 255),
        crate::util::trunc(who.os, 128),
    );
    let updated = tx.exec(
        "UPDATE enroll_requests SET last_ts = $3, ip = $4, hostname = $5, os = $6 WHERE agent_id = $1 AND proof = $2",
        p![agent_id, &proof, now, who.ip, &host, &os],
    )?;
    let request = request_id(&proof);
    if updated > 0 {
        return Ok(Enrollment::Pending {
            request,
            first: false,
        });
    }
    if let Err(why) = make_room(tx, who.ip, MAX_PENDING, MAX_PENDING_PER_ADDRESS)? {
        return Ok(Enrollment::Full(why));
    }
    tx.exec(
        "INSERT INTO enroll_requests(agent_id, proof, hostname, os, ip, first_ts, last_ts) VALUES($1, $2, $3, $4, $5, $6, $6)
         ON CONFLICT(agent_id, proof) DO UPDATE SET last_ts = excluded.last_ts",
        p![agent_id, &proof, &host, &os, who.ip, now],
    )?;
    Ok(Enrollment::Pending {
        request,
        first: true,
    })
}

/// The address requests are counted under (see `util::network`).
fn counted(ip: &str) -> String {
    ip.parse()
        .map_or_else(|_| ip.to_string(), |a| crate::util::network(a).to_string())
}

/// Make sure one more request from `ip` fits. When the list is full, the
/// address with the most requests on it loses the one that was not repeated
/// for the longest time, unless that address is the one asking. Err says
/// why there is no room.
fn make_room(
    tx: &mut dyn Tx,
    ip: &str,
    max: i64,
    per_address: i64,
) -> Result<Result<(), String>, String> {
    let mut waiting: std::collections::HashMap<String, i64> = Default::default();
    for r in tx.query("SELECT ip, COUNT(*) FROM enroll_requests GROUP BY ip", p![])? {
        *waiting.entry(counted(&r.text(0))).or_default() += r.int(1);
    }
    let me = counted(ip);
    let mine = waiting.get(&me).copied().unwrap_or(0);
    if mine >= per_address {
        return Ok(Err(format!(
            "{} enrollments from {} are waiting for approval already",
            mine, me
        )));
    }
    let total: i64 = waiting.values().sum();
    if total < max {
        return Ok(Ok(()));
    }
    let top = waiting.iter().max_by_key(|(a, n)| (**n, (*a).clone()));
    let Some((top, _)) = top.filter(|(_, n)| **n > mine) else {
        return Ok(Err(format!(
            "{} enrollments are waiting for approval already",
            total
        )));
    };
    let oldest = tx
        .query(
            "SELECT agent_id, proof, ip FROM enroll_requests ORDER BY last_ts, first_ts, agent_id",
            p![],
        )?
        .into_iter()
        .find(|r| counted(&r.text(2)) == *top);
    if let Some(r) = oldest {
        tx.exec(
            "DELETE FROM enroll_requests WHERE agent_id = $1 AND proof = $2",
            p![r.text(0), r.text(1)],
        )?;
    }
    Ok(Ok(()))
}

/// One enrollment waiting for an administrator.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PendingRequest {
    pub agent_id: String,
    pub request: String,
    pub hostname: String,
    pub os: String,
    pub ip: String,
    pub first_ts: i64,
    pub last_ts: i64,
    /// The id already has a key (an approval would need a reset first).
    pub has_key: bool,
}

pub fn pending(tx: &mut dyn Tx, now: u64) -> Result<Vec<PendingRequest>, String> {
    Ok(tx
        .query(
            "SELECT r.agent_id, r.proof, r.hostname, r.os, r.ip, r.first_ts, r.last_ts,
                    CASE WHEN k.agent_id IS NOT NULL AND k.enroll_open = FALSE THEN 1 ELSE 0 END
             FROM enroll_requests r LEFT JOIN agent_keys k ON k.agent_id = r.agent_id
             WHERE r.last_ts >= $1
             ORDER BY r.first_ts, r.agent_id",
            p![now.saturating_sub(PENDING_DAYS * 86_400)],
        )?
        .iter()
        .map(|r| PendingRequest {
            agent_id: r.text(0),
            request: request_id(&r.text(1)),
            hostname: r.text(2),
            os: r.text(3),
            ip: r.text(4),
            first_ts: r.int(5),
            last_ts: r.int(6),
            has_key: r.int(7) != 0,
        })
        .collect())
}

pub fn pending_count(tx: &mut dyn Tx) -> Result<i64, String> {
    Ok(tx
        .one("SELECT COUNT(*) FROM enroll_requests", p![])?
        .map_or(0, |r| r.int(0)))
}

/// The pending request of `agent_id` that `request` (a prefix of its id,
/// or None when there is only one) names: (proof hash, ip).
fn pick(
    tx: &mut dyn Tx,
    agent_id: &str,
    request: Option<&str>,
) -> Result<(String, String), String> {
    let rows: Vec<(String, String)> = tx
        .query(
            "SELECT proof, ip FROM enroll_requests WHERE agent_id = $1 ORDER BY first_ts",
            p![agent_id],
        )?
        .iter()
        .map(|r| (r.text(0), r.text(1)))
        .filter(|(proof, _)| request.is_none_or(|q| !q.is_empty() && proof.starts_with(q)))
        .collect();
    match rows.len() {
        0 => Err(match request {
            Some(q) => format!("no pending enrollment {} for agent {}", q, agent_id),
            None => format!("no pending enrollment for agent {}", agent_id),
        }),
        1 => Ok(rows.into_iter().next().unwrap_or_default()),
        _ => Err(format!(
            "{} installations ask to enroll as {} ({}): name one with its request id",
            rows.len(),
            agent_id,
            rows.iter()
                .map(|(p, _)| request_id(p))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// Approve a pending enrollment: the installation that asked gets the key
/// the next time it asks. Returns the key generation and the request id.
pub fn approve(
    tx: &mut dyn Tx,
    agent_id: &str,
    request: Option<&str>,
    now: u64,
) -> Result<(i64, String), String> {
    let (proof, ip) = pick(tx, agent_id, request)?;
    let generation = match generation(tx, agent_id)? {
        Some((_, false)) => {
            return Err(format!(
                "agent {} already has a key: reset it first (tripvex-server agent-key reset {})",
                agent_id, agent_id
            ))
        }
        Some((_, true)) => {
            let n = fresh(now)?;
            tx.one(
                &format!(
                    "UPDATE agent_keys SET generation = {}, enroll_open = FALSE, enrolled_ts = $2, enrolled_ip = $3, enroll_proof = $4 WHERE agent_id = $1
                     RETURNING generation",
                    next_generation(5)
                ),
                p![agent_id, now, &ip, &proof, n.from, n.step],
            )?
            .map(|r| r.int(0))
            .ok_or("agent key missing")?
        }
        None => {
            let g = first_generation(now)?;
            tx.exec(
                "INSERT INTO agent_keys(agent_id, generation, enroll_open, enrolled_ts, enrolled_ip, enroll_proof) VALUES($1, $5, FALSE, $2, $3, $4)",
                p![agent_id, now, &ip, &proof, g],
            )?;
            g as i64
        }
    };
    tx.exec(
        "DELETE FROM enroll_requests WHERE agent_id = $1",
        p![agent_id],
    )?;
    tx.exec(
        "INSERT INTO settings(key, value) VALUES('agent_keys_version', $1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        p![crate::util::random_token()?],
    )?;
    Ok((generation, request_id(&proof)))
}

/// Turn pending enrollments away (all of an agent id's, or the one named).
/// Returns how many were removed. They may ask again.
pub fn reject(tx: &mut dyn Tx, agent_id: &str, request: Option<&str>) -> Result<u64, String> {
    match request {
        None => tx.exec(
            "DELETE FROM enroll_requests WHERE agent_id = $1",
            p![agent_id],
        ),
        Some(_) => {
            let (proof, _) = pick(tx, agent_id, request)?;
            tx.exec(
                "DELETE FROM enroll_requests WHERE agent_id = $1 AND proof = $2",
                p![agent_id, &proof],
            )
        }
    }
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

/// Invalidate an agent's key and let it ask for a new one, which then waits
/// for `approve`. False if unknown.
pub fn reset(tx: &mut dyn Tx, agent_id: &str, now: u64) -> Result<bool, String> {
    let n = fresh(now)?;
    let found = tx.exec(
        &format!(
            "UPDATE agent_keys SET generation = {}, enroll_open = TRUE, enroll_proof = '', reset_ts = $2 WHERE agent_id = $1",
            next_generation(3)
        ),
        p![agent_id, now, n.from, n.step],
    )? > 0;
    if found {
        // (It was kept out: it gets an hour to report again.)
        tx.exec(
            "UPDATE agents SET status = 'offline', quiet_seen = 0,
               quiet_ok_until = CASE WHEN quiet_ok_until < $2 THEN $2 ELSE quiet_ok_until END
             WHERE id = $1 AND status = 'blocked'",
            p![agent_id, now + 3600],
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
    let n = fresh(now)?;
    tx.exec(
        &format!(
            "INSERT INTO agent_keys(agent_id, generation, enroll_open, reset_ts) VALUES($1, $3, FALSE, $2)
             ON CONFLICT(agent_id) DO UPDATE SET generation = {}, enroll_open = FALSE,
               enroll_proof = '', reset_ts = $2",
            next_generation(3)
        ),
        p![agent_id, now, n.from, n.step],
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

    fn from(ip: &str) -> Asker<'_> {
        Asker {
            ip,
            hostname: "h",
            os: "linux",
        }
    }

    /// A restored database counts on from where it was when the backup was made.
    #[test]
    fn a_key_does_not_come_twice_if_the_database_is_set_back() {
        let s = Store::memory();
        s.tx(|tx| {
            let proof = "p".repeat(64);
            let ask =
                |tx: &mut dyn Tx, now| enroll(tx, "web-01", &Asker::default(), &proof, false, now);
            // The clock is right; or it was ahead for a while before that.
            for then in [1000, 900_000] {
                tx.exec("DELETE FROM agent_keys", p![])?;
                ask(tx, then)?;
                let (backup, _) = generation(tx, "web-01")?.unwrap();
                let mut seen = std::collections::BTreeSet::from([backup]);
                for n in 0..6 {
                    tx.exec("UPDATE agent_keys SET generation = $1", p![backup])?;
                    if n % 2 == 0 {
                        reset(tx, "web-01", 2000)?;
                    } else {
                        block(tx, "web-01", 2000)?;
                    }
                    let (g, _) = generation(tx, "web-01")?.unwrap();
                    assert!(g > backup && seen.insert(g), "{g} in {seen:?}");
                    if n % 2 == 0 {
                        ask(tx, 2000)?;
                        let (g, _) = approve(tx, "web-01", None, 2000)?;
                        assert!(g > backup && seen.insert(g), "{g} in {seen:?}");
                    }
                }
            }
            Ok(())
        })
        .unwrap();
    }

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
            let (mine, other) = ("m".repeat(64), "o".repeat(64));
            let ask = |tx: &mut dyn Tx, id: &str, proof: &str, now| {
                enroll(tx, id, &from("10.0.0.1"), proof, false, now)
            };

            let Enrollment::Issued(g1) = ask(tx, "web-01", "", 100)? else {
                panic!("a new id gets its key at once");
            };
            assert_eq!(ask(tx, "web-01", "", 101)?, Enrollment::Taken);
            assert_eq!(generation(tx, "web-01")?, Some((g1, false)));
            let k1 = derive(&secret, "web-01", g1);
            assert_ne!(k1, derive(&secret, "web-02", g1));

            // After a reset the first to ask gets nothing: an administrator
            // says which installation it is, in open mode too.
            assert!(reset(tx, "web-01", 200)?);
            assert!(!reset(tx, "nobody", 200)?);
            let g2 = generation(tx, "web-01")?.unwrap();
            assert!(g2.0 > g1 && g2.1, "{g2:?}");
            // Twice at once, or the clock was set back.
            assert!(reset(tx, "web-01", 200)? && reset(tx, "web-01", 50)?);
            let g3 = generation(tx, "web-01")?.unwrap();
            assert!(g3.0 > g2.0 && g3.1, "{g3:?}");
            assert_eq!(ask(tx, "web-01", "", 201)?, Enrollment::NoProof);
            for (proof, first) in [(&other, true), (&mine, true), (&mine, false)] {
                assert_eq!(
                    ask(tx, "web-01", proof, 202)?,
                    Enrollment::Pending {
                        request: request_id(&proof_hash(proof)),
                        first
                    }
                );
            }
            let which = request_id(&proof_hash(&mine));
            let g4 = approve(tx, "web-01", Some(&which), 203)?.0;
            assert!(g4 > g3.0);
            assert_eq!(ask(tx, "web-01", &mine, 204)?, Enrollment::Issued(g4));
            assert_eq!(ask(tx, "web-01", &other, 205)?, Enrollment::Taken);
            assert_ne!(
                derive(&secret, "web-01", g4),
                k1,
                "the old key stops working"
            );
            // A lost answer: the same installation may ask again, nobody else.
            let first = ask(tx, "web-09", &mine, 1)?;
            assert!(matches!(first, Enrollment::Issued(_)));
            assert_eq!(ask(tx, "web-09", &mine, 2)?, first);
            assert_eq!(ask(tx, "web-09", &other, 3)?, Enrollment::Taken);
            assert_eq!(ask(tx, "web-09", "", 4)?, Enrollment::Taken);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn one_token_holder_cannot_fill_the_list() {
        let s = Store::memory();
        s.tx(|tx| {
            let mut n = 0;
            let mut add = |tx: &mut dyn Tx, ip: &str, last: u64| {
                n += 1;
                tx.exec(
                    "INSERT INTO enroll_requests(agent_id, proof, ip, first_ts, last_ts) VALUES($1, $1, $2, $3, $3)",
                    p![format!("{}-{}", ip, n), ip, last],
                )
            };
            let from = |tx: &mut dyn Tx, ip: &str| {
                Ok::<_, String>(
                    tx.one("SELECT COUNT(*) FROM enroll_requests WHERE ip = $1", p![ip])?
                        .map_or(0, |r| r.int(0)),
                )
            };
            for i in 0..5 {
                add(tx, "203.0.113.9", 100 - i)?;
            }
            add(tx, "10.0.0.1", 1)?;
            // Its own limit; others still fit.
            let full = make_room(tx, "203.0.113.9", 100, 5)?.unwrap_err();
            assert!(full.contains("203.0.113.9"), "{}", full);
            assert_eq!(make_room(tx, "10.0.0.1", 100, 5)?, Ok(()));
            assert_eq!(from(tx, "203.0.113.9")?, 5);
            // The list is full: the address that fills it makes room (not the
            // older request of someone else), and gets none itself.
            assert_eq!(make_room(tx, "10.0.0.2", 6, 50)?, Ok(()));
            assert_eq!(from(tx, "203.0.113.9")?, 4);
            assert_eq!(from(tx, "10.0.0.1")?, 1);
            let gone = tx.one("SELECT COUNT(*) FROM enroll_requests WHERE last_ts = 96", p![])?;
            assert_eq!(gone.unwrap().int(0), 0, "the stalest one went");
            assert!(make_room(tx, "203.0.113.9", 5, 50)?.is_err());
            assert_eq!(from(tx, "203.0.113.9")?, 4);
            // All of an IPv6 /64 counts as one.
            for i in 0..6 {
                add(tx, &format!("2001:db8::{}", i), 200)?;
            }
            assert!(make_room(tx, "2001:db8::ffff", 100, 6)?.is_err());
            assert_eq!(make_room(tx, "2001:db8:0:1::1", 100, 6)?, Ok(()));
            Ok(())
        })
        .unwrap();
    }
}
