//! One clock for all servers that share a database: the database's.
//!
//! What a server stores, another one compares with "now": when an agent was
//! last seen, when a notification is due, who sends it until when, whether a
//! host was isolated before or after its release was asked for. By each
//! server's own clock, two servers a few minutes apart report healthy agents as
//! silent, send pages twice and hold others back. So every time that is stored
//! or compared with a stored one comes from here: this machine's clock, put
//! right by how far the database's is from it.
//!
//! That is measured at each new connection, so before the first use and as soon
//! as another database server has taken over, and every few seconds
//! (`worker::keep_clock`). With SQLite there is only this machine's clock.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tripvex_common::{Finding, Severity};

/// Milliseconds that the database's clock is ahead of this machine's
/// (negative: behind). There is one database per process.
static AHEAD_MS: AtomicI64 = AtomicI64::new(0);

/// Clocks this close count as the same: how long the question took says no
/// more than that.
const SAME_MS: u64 = 1000;

/// From here on the operator is told. Nothing goes wrong yet.
const TELL_MS: u64 = 30_000;

/// Further apart than this, one of the two may be off by any amount: nothing is
/// deleted for its age.
const DELETE_MS: u64 = 600_000;
const DAY_MS: i64 = 86_400_000;

/// The database's time, to the millisecond.
pub const PG_NOW_MS: &str =
    "SELECT CAST(FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000) AS BIGINT)";

/// Seconds since the epoch by the clock that all servers share.
pub fn now() -> u64 {
    now_ms() / 1000
}

/// The same in milliseconds.
pub fn now_ms() -> u64 {
    own_ms().saturating_add_signed(ahead_ms())
}

/// By this machine's own clock: for what is never compared with a stored time,
/// and for those who know nothing of the database's (the log, other services).
pub fn own() -> u64 {
    own_ms() / 1000
}

#[allow(clippy::disallowed_methods)] // The one place.
pub fn own_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// A finding that the server makes itself, at this time.
#[allow(clippy::disallowed_methods)]
pub fn finding(rule: &str, severity: Severity, title: impl Into<String>) -> Finding {
    Finding::new(rule, severity, title).at(now())
}

/// How far the database's clock is ahead of this machine's.
pub fn ahead_ms() -> i64 {
    AHEAD_MS.load(Ordering::Relaxed)
}

/// What to tell the operator about the two clocks, if anything.
pub fn trouble() -> Option<String> {
    trouble_with(ahead_ms())
}

fn trouble_with(ahead: i64) -> Option<String> {
    let by = ahead.unsigned_abs();
    (by >= TELL_MS).then(|| {
        format!(
            "the database's clock is {} s {} this machine's, so one of them is wrong: check the time service on both machines (`timedatectl`). Tripvex goes by the database's{}{}",
            by / 1000,
            if ahead > 0 { "ahead of" } else { "behind" },
            if by > DELETE_MS {
                ", and deletes no old incidents or audit entries until they agree"
            } else {
                ""
            },
            if ahead < -DAY_MS {
                ". If it is the database's clock that is wrong, read \"Clocks\" in docs/OPERATIONS.md before you put it right: what was stored by it can then count as old and be deleted"
            } else {
                ""
            }
        )
    })
}

/// May what is old by `now` be deleted for good? A clock that is months ahead
/// makes everything old.
pub fn may_delete() -> bool {
    ahead_ms().unsigned_abs() <= DELETE_MS
}

/// The database said `db_ms`, asked after `before_ms` by this machine's clock
/// and just now answered.
pub fn set(before_ms: u64, db_ms: u64) {
    AHEAD_MS.store(ahead(before_ms, db_ms, own_ms()), Ordering::Relaxed);
}

/// By how much `db` lies outside the time from `before` to `after`.
fn ahead(before: u64, db: u64, after: u64) -> i64 {
    if db > after.saturating_add(SAME_MS) {
        db.saturating_sub(after) as i64
    } else if db.saturating_add(SAME_MS) < before {
        -(before.saturating_sub(db) as i64)
    } else {
        0
    }
}

/// This machine's time or the database's, whichever is closer to `ts`: a
/// caller whose clock agrees with either has the right time. (A server whose own
/// clock is far off would otherwise refuse every agent, just when it is the
/// only one left.)
pub fn closest_to(ts: u64) -> u64 {
    closest(ts, own(), now())
}

fn closest(ts: u64, own: u64, shared: u64) -> u64 {
    if shared.abs_diff(ts) < own.abs_diff(ts) {
        shared
    } else {
        own
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clocks_differ_when_the_answer_does_not_fit_in_between() {
        // Asked at 100 s, answered at 103 s.
        let ahead = |db| ahead(100_000, db, 103_000);
        for same in [99_000, 100_000, 101_500, 103_000, 104_000] {
            assert_eq!(ahead(same), 0, "{}", same);
        }
        assert_eq!(ahead(343_000), 240_000);
        assert_eq!(ahead(104_001), 1_001);
        assert_eq!(ahead(98_999), -1_001);
        assert_eq!(ahead(0), -100_000);
    }

    #[test]
    fn the_operator_is_told_which_clock_is_where() {
        assert_eq!(trouble_with(0), None);
        assert_eq!(trouble_with(-29_999), None);
        let t = trouble_with(-240_400).unwrap();
        assert!(t.contains("240 s behind this machine's"), "{}", t);
        assert!(!t.contains("deletes"), "{}", t);
        let t = trouble_with(601_000).unwrap();
        assert!(t.contains("601 s ahead of this machine's"), "{}", t);
        assert!(t.contains("deletes no old"), "{}", t);
        assert!(!t.contains("count as old"), "{}", t);
        let t = trouble_with(-90 * DAY_MS).unwrap();
        assert!(t.contains("count as old"), "{}", t);
        assert!(!trouble_with(90 * DAY_MS).unwrap().contains("count as old"));
    }

    #[test]
    fn a_caller_is_right_who_agrees_with_either_clock() {
        // This machine is 20 minutes ahead, or the database is.
        for (own, shared) in [(2200, 1000), (1000, 2200)] {
            assert_eq!(closest(1010, own, shared), 1000);
            assert_eq!(closest(2190, own, shared), 2200);
        }
        assert_eq!(closest(5, 1000, 1000), 1000);
    }
}
