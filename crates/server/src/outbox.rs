//! Durable notification queue (transactional outbox).
//!
//! Notifications are queued in the same transaction that stores the agent's
//! call, so a stored incident can never lose its page, not even if the
//! server crashes or is restarted mid-delivery. Delivery workers lease rows
//! (`lease_ms`); a lease that expires because its worker died is picked up by
//! another worker, on this server or another. On PostgreSQL, `SKIP LOCKED`
//! lets many workers share the queue without blocking each other.
//!
//! **Fair order.** Every row belongs to a lane (the agent it came from) and
//! has a turn, a time: now, or a while (`APART_MS`) after the turn of the row
//! before it in its lane, if one still waits for the same notifier. Rows go
//! out by turn as fast as the notifier takes them, so a host with thousands
//! waiting stands behind the first alerts of the others. Nothing is dropped to
//! achieve it. The rows of one lane are first tried in their order; one that
//! failed goes back in line and may be overtaken by the next. A turn that has
//! come is before every later one: no row waits for ever. Alarms the server
//! raises itself have lanes of their own, one turn ahead.
//!
//! **Busy notifiers.** A notifier that asks for fewer requests (HTTP 429, or
//! 503 with `Retry-After`) is paused for everyone, costs no attempt, and is
//! then served one delivery at a time until it has stopped complaining.

use crate::p;
use crate::store::{Dialect, Tx, Val};

#[derive(Debug, Clone)]
pub struct Item {
    pub id: i64,
    pub notifier: String,
    pub incident_id: String,
    pub phase: String,
    pub payload: String,
    /// Including the attempt this lease is for.
    pub attempts: u32,
    /// Its notifier was busy a short while ago: the next delivery to it waits
    /// for this one.
    pub careful: bool,
}

/// Whose turn a notification takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lane {
    pub name: String,
    /// Raised by the server itself: ahead of the agents' own.
    pub server: bool,
}

/// Between the turns of two rows of one lane. (This much later in line, not
/// this much later: a notifier that keeps up gets them all at once.)
const APART_MS: i64 = 5 * 60 * 1000;

/// One notification to queue.
pub struct New<'a> {
    pub notifier: &'a str,
    pub incident_id: &'a str,
    pub phase: &'a str,
    pub payload: &'a str,
}

pub fn enqueue(tx: &mut dyn Tx, lane: &Lane, n: New, now_ms: u64) -> Result<(), String> {
    let before = tx
        .one(
            "SELECT turn FROM outbox WHERE notifier = $1 AND lane = $2 ORDER BY turn DESC LIMIT 1",
            p![n.notifier, &lane.name],
        )?
        .map(|r| r.int(0) + APART_MS);
    let now = now_ms as i64 - if lane.server { APART_MS } else { 0 };
    let turn = now.max(before.unwrap_or(now));
    tx.exec(
        "INSERT INTO outbox(notifier, incident_id, phase, payload, next_ms, created_ts, lane, turn)
         VALUES($1, $2, $3, $4, $5, $6, $7, $8)",
        p![
            n.notifier,
            n.incident_id,
            n.phase,
            n.payload,
            now_ms,
            now_ms / 1000,
            &lane.name,
            turn
        ],
    )?;
    Ok(())
}

/// Lease up to `limit` due items until `lease_until_ms`, and one more for each
/// notifier that was busy a short while ago: the queue of another notifier
/// must not keep it waiting.
pub fn claim(
    tx: &mut dyn Tx,
    now_ms: u64,
    lease_until_ms: u64,
    limit: u32,
) -> Result<Vec<Item>, String> {
    let busy: Vec<(String, u64)> = tx
        .query(
            "SELECT notifier, until_ms FROM notifier_pauses WHERE careful_ms > $1",
            p![now_ms],
        )?
        .iter()
        .map(|r| (r.text(0), r.uint(1)))
        .collect();
    let mut params = vec![lease_until_ms.into(), now_ms.into(), limit.into()];
    let mut which = String::new();
    if !busy.is_empty() {
        let marks: Vec<String> = (0..busy.len()).map(|i| format!("${}", i + 4)).collect();
        which = format!("AND notifier NOT IN ({})", marks.join(", "));
        params.extend(busy.iter().map(|(n, _)| Val::from(n)));
    }
    let mut items = lease(tx, &which, &params)?;
    // Those that were busy, and are no longer paused: one at a time.
    for (n, until) in busy {
        if until > now_ms {
            continue;
        }
        let which = "AND notifier = $4
             AND NOT EXISTS (SELECT 1 FROM outbox o WHERE o.notifier = $4 AND o.lease_ms > $2)";
        let one = lease(tx, which, p![lease_until_ms, now_ms, 1, n])?;
        items.extend(one.into_iter().map(|i| Item { careful: true, ..i }));
    }
    items.sort_by_key(|i| i.id);
    Ok(items)
}

/// `params`: lease end, now, limit, then what `which` needs.
fn lease(tx: &mut dyn Tx, which: &str, params: &[Val]) -> Result<Vec<Item>, String> {
    let lock = if tx.dialect() == Dialect::Postgres {
        "FOR UPDATE SKIP LOCKED"
    } else {
        ""
    };
    let sql = format!(
        "UPDATE outbox SET lease_ms = $1, attempts = attempts + 1
         WHERE id IN (SELECT id FROM outbox WHERE next_ms <= $2 AND lease_ms <= $2 {}
                      ORDER BY turn, id LIMIT $3 {})
         RETURNING id, notifier, incident_id, phase, payload, attempts",
        which, lock
    );
    Ok(tx
        .query(&sql, params)?
        .iter()
        .map(|r| Item {
            id: r.int(0),
            notifier: r.text(1),
            incident_id: r.text(2),
            phase: r.text(3),
            payload: r.text(4),
            attempts: r.int(5).max(0) as u32,
            careful: false,
        })
        .collect())
}

pub fn done(tx: &mut dyn Tx, id: i64) -> Result<(), String> {
    tx.exec("DELETE FROM outbox WHERE id = $1", p![id])?;
    Ok(())
}

/// Delivered. The next refusal of a notifier that was busy is then the first
/// in a row again.
pub fn taken(tx: &mut dyn Tx, item: &Item) -> Result<(), String> {
    if item.careful {
        tx.exec(
            "UPDATE notifier_pauses SET strikes = 0 WHERE notifier = $1",
            p![&item.notifier],
        )?;
    }
    done(tx, item.id)
}

/// Not delivered: again at `next_ms`. From now on it stands where a new one
/// would (the server's own ahead of the agents'), or the many retries of a
/// notifier that hangs would come before what waits for one that works.
pub fn retry(
    tx: &mut dyn Tx,
    id: i64,
    now_ms: u64,
    next_ms: u64,
    error: &str,
) -> Result<(), String> {
    tx.exec(
        "UPDATE outbox SET next_ms = $2, lease_ms = 0, last_error = $3 WHERE id = $1",
        p![id, next_ms, crate::util::trunc(error, 500)],
    )?;
    for (server, turn) in [(false, now_ms as i64), (true, now_ms as i64 - APART_MS)] {
        let not = if server { "" } else { "NOT" };
        tx.exec(
            &format!(
                "UPDATE outbox SET turn = $2 WHERE id = $1 AND turn < $2 AND lane {} LIKE '!%'",
                not
            ),
            p![id, turn],
        )?;
    }
    Ok(())
}

/// A notifier is paused at least and at most this long at a time.
pub const MIN_PAUSE_MS: u64 = 1000;
pub const MAX_PAUSE_MS: u64 = 15 * 60 * 1000;
/// How long after a pause deliveries stay one at a time.
const CAREFUL_MS: u64 = 60_000;
/// A notification this old is given up once its notifier has been refusing
/// requests for as long.
pub const MAX_AGE_SECS: u64 = 24 * 3600;
/// Notifications given up in one go.
const EXPIRE_AT_ONCE: u32 = 200;

/// The clock was set back: no pause can be told from a longer one any more.
/// Each notifier that is paused is asked again, with one notification at first.
/// With `only_wrong`, only those whose pause is not of this clock: it began in
/// the future, or is longer than any.
pub fn end_pauses(tx: &mut dyn Tx, now_ms: u64, only_wrong: bool) -> Result<(), String> {
    // (Two servers' times may be a second apart.)
    let (began, ends) = match only_wrong {
        true => (now_ms + 5_000, now_ms + MAX_PAUSE_MS + 5_000),
        false => (0, 0),
    };
    tx.exec(
        "UPDATE notifier_pauses SET until_ms = $1, careful_ms = $2,
           since_ms = CASE WHEN since_ms > $1 THEN $1 ELSE since_ms END
         WHERE (until_ms > $1 OR careful_ms > $2) AND (since_ms > $3 OR until_ms > $4)",
        p![now_ms, now_ms + CAREFUL_MS, began, ends],
    )?;
    Ok(())
}

pub struct Deferred {
    /// The pause in milliseconds, if this began one.
    pub pause: Option<u64>,
    /// How long the notifier has been refusing requests, in milliseconds.
    pub busy_for: u64,
}

/// The notifier was busy: put the item back as if it had not been tried, and
/// leave the notifier alone for `wait_ms` (or, when it did not say how long,
/// for `default_ms`, doubled each time in a row).
pub fn defer(
    tx: &mut dyn Tx,
    item: &Item,
    wait_ms: Option<u64>,
    default_ms: u64,
    now_ms: u64,
    error: &str,
) -> Result<Deferred, String> {
    tx.exec(
        "UPDATE outbox SET lease_ms = 0, last_error = $2, attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END
         WHERE id = $1",
        p![item.id, crate::util::trunc(error, 500)],
    )?;
    // Makes sure there is a row, and locks it.
    let row = tx
        .one(
            "INSERT INTO notifier_pauses(notifier, until_ms, careful_ms, since_ms, strikes) VALUES($1, 0, 0, $2, 0)
             ON CONFLICT(notifier) DO UPDATE SET strikes = notifier_pauses.strikes
             RETURNING until_ms, careful_ms, since_ms, strikes",
            p![&item.notifier, now_ms],
        )?
        .unwrap_or_default();
    if row.uint(0) > now_ms {
        // Sent before the pause began.
        return Ok(Deferred {
            pause: None,
            busy_for: now_ms.saturating_sub(row.uint(2)),
        });
    }
    let (since, strikes) = if row.uint(1) > now_ms {
        (row.uint(2), row.uint(3))
    } else {
        (now_ms, 0)
    };
    let pause = wait_ms
        .unwrap_or_else(|| default_ms.saturating_mul(1 << strikes.min(20)))
        .clamp(MIN_PAUSE_MS.min(default_ms), MAX_PAUSE_MS);
    let until = now_ms + pause;
    tx.exec(
        "UPDATE notifier_pauses SET until_ms = $2, careful_ms = $3, since_ms = $4, strikes = $5 WHERE notifier = $1",
        p![
            &item.notifier,
            until,
            // Long enough to try again, and to remember the strikes.
            until + CAREFUL_MS.max(pause),
            since,
            strikes + 1
        ],
    )?;
    Ok(Deferred {
        pause: Some(pause),
        busy_for: now_ms.saturating_sub(since),
    })
}

/// Remove notifications a busy notifier has not taken since `cutoff`, for
/// the caller to record as failed.
pub fn expire(
    tx: &mut dyn Tx,
    notifier: &str,
    cutoff: u64,
    now_ms: u64,
) -> Result<Vec<Item>, String> {
    let lock = if tx.dialect() == Dialect::Postgres {
        "FOR UPDATE SKIP LOCKED"
    } else {
        ""
    };
    Ok(tx
        .query(
            &format!(
                "DELETE FROM outbox WHERE id IN (SELECT id FROM outbox
                   WHERE notifier = $1 AND created_ts < $2 AND lease_ms <= $4 ORDER BY id LIMIT $3 {})
                 RETURNING id, incident_id, phase, attempts",
                lock
            ),
            p![notifier, cutoff, EXPIRE_AT_ONCE, now_ms],
        )?
        .iter()
        .map(|r| Item {
            id: r.int(0),
            notifier: notifier.to_string(),
            incident_id: r.text(1),
            phase: r.text(2),
            payload: String::new(),
            attempts: r.int(3).max(0) as u32,
            careful: true,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;

    fn lane(name: &str) -> Lane {
        Lane {
            name: name.into(),
            server: name.starts_with('!'),
        }
    }

    fn put(tx: &mut dyn Tx, l: &str, notifier: &str, id: &str, now: u64) -> Result<(), String> {
        let n = New {
            notifier,
            incident_id: id,
            phase: "detected",
            payload: "{}",
        };
        enqueue(tx, &lane(l), n, now)
    }

    /// Claim one at a time, as a single slow worker would.
    fn drain(tx: &mut dyn Tx, now: u64) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(i) = claim(tx, now, now + 60_000, 1).unwrap().pop() {
            done(tx, i.id).unwrap();
            out.push(i.incident_id);
        }
        out
    }

    #[test]
    fn lease_retry_and_expiry() {
        let s = Store::memory();
        s.tx(|tx| {
            put(tx, "a", "pd", "i1", 1000)?;
            put(tx, "a", "slack", "i1", 1000)?;
            put(tx, "a", "pd", "i2", 5000)?;
            let got = claim(tx, 1000, 61_000, 10)?;
            assert_eq!(got.len(), 2, "only due items");
            assert!(got.iter().all(|i| i.attempts == 1));
            // Leased items are not handed out twice.
            assert!(claim(tx, 2000, 62_000, 10)?.is_empty());
            retry(tx, got[0].id, 2000, 3000, "http 503")?;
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

    #[test]
    fn a_notifier_that_hangs_does_not_hold_up_one_that_works() {
        let s = Store::memory();
        s.tx(|tx| {
            for i in 0..100 {
                put(tx, &format!("h{}", i), "dead", &format!("d{}", i), 1000)?;
                put(tx, &format!("h{}", i), "good", &format!("g{}", i), 1001)?;
            }
            // Ten places; each attempt at the dead one takes ten seconds.
            let (mut now, mut left) = (2000, 100);
            for _ in 0..20 {
                for i in claim(tx, now, now + 60_000, 10)? {
                    if i.notifier == "good" {
                        done(tx, i.id)?;
                        left -= 1;
                    } else {
                        retry(tx, i.id, now + 10_000, now + 11_000, "timed out")?;
                    }
                }
                now += 10_000;
            }
            assert_eq!(left, 0, "each of the dead one's went first only once");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn a_retried_alarm_of_the_server_stays_ahead_of_the_agents() {
        let s = Store::memory();
        s.tx(|tx| {
            let min = 60_000;
            put(tx, "!alarm", "pd", "alarm", 100 * min)?;
            let i = claim(tx, 100 * min, 101 * min, 1)?.remove(0);
            put(tx, "h1", "pd", "earlier", 98 * min)?;
            put(tx, "h2", "pd", "agent", 100 * min)?;
            retry(tx, i.id, 101 * min, 102 * min, "timed out")?;
            put(tx, "!alarm", "pd", "next", 102 * min)?;
            put(tx, "h3", "pd", "later", 102 * min)?;
            assert_eq!(
                drain(tx, 102 * min),
                ["alarm", "earlier", "agent", "next", "later"]
            );
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn a_noisy_host_waits_behind_everyone_elses_first_alerts() {
        let s = Store::memory();
        s.tx(|tx| {
            for i in 0..1000 {
                put(tx, "a:noisy", "pd", &format!("n{}", i), 1)?;
            }
            for h in ["b", "c", "d"] {
                put(tx, &format!("a:{}", h), "pd", h, 2)?;
            }
            put(tx, "a:b", "pd", "b2", 2)?;
            put(tx, "!alarm", "pd", "server", 3)?;
            let order = drain(tx, 10);
            assert_eq!(order[..7], ["server", "n0", "b", "c", "d", "n1", "b2"]);
            assert_eq!(order.len(), 1005, "nothing is dropped");
            // Its turns do not follow it: with nothing waiting it is first again.
            put(tx, "a:noisy", "pd", "later", 11)?;
            put(tx, "a:b", "pd", "b3", 11)?;
            assert_eq!(drain(tx, 12), ["later", "b3"]);
            Ok(())
        })
        .unwrap();
    }

    /// A notifier that takes one a minute, and every minute the first alert of
    /// some other host: what is waiting must still get its turn.
    #[test]
    fn first_alerts_do_not_starve_what_is_waiting() {
        let s = Store::memory();
        s.tx(|tx| {
            for i in 0..5 {
                put(tx, "a:web-01", "pd", &format!("w{}", i), 1)?;
            }
            let mut order = Vec::new();
            for i in 1..=100 {
                let now = i * 60_000;
                put(tx, &format!("a:h{}", i % 20), "pd", &format!("h{}", i), now)?;
                let got = claim(tx, now, now + 1000, 1)?.remove(0);
                done(tx, got.id)?;
                order.push(got.incident_id);
            }
            let last = order.iter().position(|o| o == "w4");
            assert!(last.is_some_and(|n| n < 30), "{:?}", order);
            assert_eq!(order.iter().filter(|o| o.starts_with('w')).count(), 5);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn one_incidents_calls_stay_in_order() {
        let s = Store::memory();
        s.tx(|tx| {
            for i in 0..5 {
                put(tx, "a", "pd", &format!("i{}", i), 1)?;
            }
            for _ in 0..4 {
                let i = claim(tx, 1, 2, 1)?.remove(0);
                done(tx, i.id)?;
            }
            let n = New {
                notifier: "pd",
                incident_id: "i4",
                phase: "action",
                payload: "{}",
            };
            enqueue(tx, &lane("a"), n, 1)?;
            assert_eq!(claim(tx, 1, 2, 1)?[0].phase, "detected");
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn a_busy_notifier_is_paused_and_costs_no_attempt() {
        let s = Store::memory();
        s.tx(|tx| {
            for i in 0..5 {
                put(tx, "a", "slack", &format!("s{}", i), 1)?;
            }
            let got = claim(tx, 1000, 61_000, 2)?;
            assert_eq!(got.len(), 2);
            assert_eq!(
                defer(tx, &got[0], Some(30_000), 5000, 1000, "http 429")?.pause,
                Some(30_000)
            );
            // Its other answer from before the pause changes nothing.
            assert_eq!(
                defer(tx, &got[1], Some(9_000), 5000, 1100, "http 429")?.pause,
                None
            );
            assert!(claim(tx, 30_999, 90_000, 10)?.is_empty(), "paused");
            // Nobody else is.
            put(tx, "a", "pd", "p", 2000)?;
            assert_eq!(claim(tx, 2000, 62_000, 10)?[0].notifier, "pd");
            // Then one at a time, in turn, the refusals not counted.
            let one = claim(tx, 31_000, 91_000, 10)?;
            assert_eq!(one.len(), 1);
            assert_eq!((one[0].incident_id.as_str(), one[0].attempts), ("s0", 1));
            assert!(one[0].careful);
            assert!(claim(tx, 31_001, 91_000, 10)?.is_empty());
            done(tx, one[0].id)?;
            assert_eq!(claim(tx, 31_002, 31_003, 10)?.len(), 1);
            // Quiet for a while: at full speed again.
            assert_eq!(claim(tx, 200_000, 260_000, 10)?.len(), 5);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn pauses_grow_when_the_notifier_does_not_say_how_long() {
        let s = Store::memory();
        s.tx(|tx| {
            put(tx, "a", "pd", "i", 1)?;
            let mut now = 1000;
            let mut pauses = Vec::new();
            for _ in 0..12 {
                let i = claim(tx, now, now + 1000, 1)?.remove(0);
                assert_eq!(i.attempts, 1);
                let d = defer(tx, &i, None, 5000, now, "http 429")?;
                assert_eq!(d.busy_for, now - 1000);
                let p = d.pause.unwrap();
                pauses.push(p);
                now += p;
            }
            assert_eq!(pauses[..3], [5000, 10_000, 20_000]);
            assert_eq!(pauses[11], MAX_PAUSE_MS);
            // However long it asks for, it is asked again in time.
            let i = claim(tx, now, now + 1000, 1)?.remove(0);
            let p = defer(tx, &i, Some(u64::MAX), 5000, now, "http 429")?;
            assert_eq!(p.pause, Some(MAX_PAUSE_MS));
            // Quiet for a while, then busy again: counted from there.
            now += 10 * MAX_PAUSE_MS;
            let i = claim(tx, now, now + 1000, 1)?.remove(0);
            let d = defer(tx, &i, None, 5000, now, "http 429")?;
            assert_eq!((d.pause, d.busy_for), (Some(5000), 0));
            Ok(())
        })
        .unwrap();
    }

    /// The summary of a group carries the id of the incident that opened it,
    /// which may be another host's: it must not drag that host's own calls to
    /// the end of the line it stands in itself.
    #[test]
    fn a_group_summary_does_not_hold_up_the_host_that_opened_the_group() {
        let s = Store::memory();
        s.tx(|tx| {
            let new = |phase| New {
                notifier: "pd",
                incident_id: "victim",
                phase,
                payload: "{}",
            };
            enqueue(tx, &lane("a:web-01"), new("detected"), 1)?;
            for i in 0..50 {
                put(tx, "a:noisy", "pd", &format!("n{}", i), 1)?;
            }
            enqueue(tx, &lane("a:noisy"), new("group"), 1)?;
            enqueue(tx, &lane("a:web-01"), new("action"), 1)?;
            let mut order = Vec::new();
            while let Some(i) = claim(tx, 10, 60_000, 1)?.pop() {
                done(tx, i.id)?;
                order.push((i.incident_id, i.phase));
            }
            let at = |phase: &str| order.iter().position(|o| o.1 == phase && o.0 == "victim");
            assert!(at("action") < Some(5), "{:?}", at("action"));
            assert_eq!(at("group"), Some(52), "in the lane that brought it about");
            Ok(())
        })
        .unwrap();
    }

    /// A long queue for one notifier must not keep all the slots from another
    /// that was busy a moment ago.
    #[test]
    fn a_notifier_coming_back_is_not_kept_waiting_by_anothers_queue() {
        let s = Store::memory();
        s.tx(|tx| {
            for i in 0..20 {
                put(tx, "a:noisy", "hook", &format!("n{}", i), 1)?;
            }
            put(tx, "a:web-01", "pd", "page", 1)?;
            let page = claim(tx, 1000, 1001, 100)?
                .into_iter()
                .find(|i| i.notifier == "pd")
                .unwrap();
            defer(tx, &page, Some(1000), 5000, 1000, "http 429")?;
            let got = claim(tx, 2000, 60_000, 4)?;
            assert!(got.iter().any(|i| i.notifier == "pd"), "{:?}", got);
            assert!(got.iter().any(|i| i.notifier == "hook"), "{:?}", got);
            Ok(())
        })
        .unwrap();
    }

    /// Only refusals in a row make the pauses longer: a notifier that takes
    /// some of them in between is not left alone for ever longer.
    #[test]
    fn a_delivery_in_between_ends_the_row_of_refusals() {
        let s = Store::memory();
        s.tx(|tx| {
            let mut now = 1000;
            for i in 0..8 {
                put(tx, "a", "pd", &format!("a{}", i), 1)?;
                put(tx, "a", "pd", &format!("b{}", i), 1)?;
                let i = claim(tx, now, now + 1000, 1)?.remove(0);
                let d = defer(tx, &i, None, 5000, now, "http 429")?;
                assert_eq!(d.pause, Some(5000));
                now += 5000;
                let i = claim(tx, now, now + 1000, 1)?.remove(0);
                assert!(i.careful);
                taken(tx, &i)?;
                now += 100;
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn what_is_too_old_is_given_up() {
        let s = Store::memory();
        s.tx(|tx| {
            put(tx, "a", "pd", "old", 1_000_000)?;
            put(tx, "a", "slack", "other", 1_000_000)?;
            put(tx, "a", "pd", "new", 9_000_000)?;
            let gone = expire(tx, "pd", 5000, 9_000_000)?;
            assert_eq!(gone.len(), 1);
            assert_eq!(gone[0].incident_id, "old");
            assert_eq!(drain(tx, 9_000_000).len(), 2);
            Ok(())
        })
        .unwrap();
    }
}
