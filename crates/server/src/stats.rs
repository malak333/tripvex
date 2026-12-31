//! False-alarm rate.
//!
//! Responders record a verdict on each incident:
//!
//! * `true_positive`  - a real attack or compromise,
//! * `benign`         - the rule was right, but the activity was authorised
//!   (an admin really did add that account),
//! * `false_positive` - the rule fired on something it should not have,
//! * `undetermined`   - investigated, no conclusion.
//!
//! The false-alarm rate of a rule is false positives / incidents with a
//! verdict, over a time window, with a 95% Wilson score interval so a rate
//! measured on a handful of incidents is not over-trusted. Coverage (how many
//! incidents were reviewed) is always reported next to it: a rate is only as
//! good as the share of incidents behind it. Test alerts are excluded.

use crate::p;
use crate::store::Tx;
use serde_json::{json, Value};

pub const VERDICTS: &[&str] = &["true_positive", "benign", "false_positive", "undetermined"];

/// 95% Wilson score interval for `k` successes out of `n`.
pub fn wilson(k: u64, n: u64) -> (f64, f64) {
    if n == 0 {
        return (0.0, 1.0);
    }
    let (k, n) = (k as f64, n as f64);
    let z = 1.959_963_984_540_054_f64;
    let p = k / n;
    let denom = 1.0 + z * z / n;
    let centre = p + z * z / (2.0 * n);
    let margin = z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt();
    // The bounds are exactly 0 and 1 at the extremes; avoid rounding residue.
    let lo = if k == 0.0 {
        0.0
    } else {
        ((centre - margin) / denom).max(0.0)
    };
    let hi = if k == n {
        1.0
    } else {
        ((centre + margin) / denom).min(1.0)
    };
    (lo, hi)
}

fn round4(x: f64) -> f64 {
    (x * 10_000.0).round() / 10_000.0
}

#[derive(Default, Debug, Clone, PartialEq)]
pub struct Counts {
    pub incidents: u64,
    pub true_positive: u64,
    pub benign: u64,
    pub false_positive: u64,
    pub undetermined: u64,
}

impl Counts {
    pub fn reviewed(&self) -> u64 {
        self.true_positive + self.benign + self.false_positive + self.undetermined
    }
    pub fn to_json(&self) -> Value {
        let reviewed = self.reviewed();
        let (lo, hi) = wilson(self.false_positive, reviewed);
        json!({
            "incidents": self.incidents,
            "reviewed": reviewed,
            "coverage": if self.incidents == 0 { 0.0 } else { round4(reviewed as f64 / self.incidents as f64) },
            "true_positive": self.true_positive,
            "benign": self.benign,
            "false_positive": self.false_positive,
            "undetermined": self.undetermined,
            "false_alarm_rate": if reviewed == 0 { Value::Null } else { json!(round4(self.false_positive as f64 / reviewed as f64)) },
            "ci95": if reviewed == 0 { Value::Null } else { json!([round4(lo), round4(hi)]) },
        })
    }
    fn add(&mut self, verdict: &str, n: u64) {
        self.incidents += n;
        match verdict {
            "true_positive" => self.true_positive += n,
            "benign" => self.benign += n,
            "false_positive" => self.false_positive += n,
            "undetermined" => self.undetermined += n,
            _ => {}
        }
    }
}

/// Rules listed at most. Rule names come from the agents: one of them could
/// otherwise make the report (and /metrics) as long as it likes.
const MAX_RULES: i64 = 200;

/// Overall and per-rule counts for incidents first seen at or after `since`.
/// The overall counts cover every incident; beyond `MAX_RULES`, the rules
/// with the fewest verdicts (then incidents) are left out.
pub fn false_alarms(
    tx: &mut dyn Tx,
    since: u64,
) -> Result<(Counts, Vec<(String, Counts)>), String> {
    let mut total = Counts::default();
    for r in tx.query(
        "SELECT verdict, COUNT(*) FROM incidents WHERE test = FALSE AND first_ts >= $1 GROUP BY verdict",
        p![since],
    )? {
        total.add(&r.text(0), r.uint(1));
    }
    let mut by_rule: Vec<(String, Counts)> = Vec::new();
    for r in tx.query(
        "SELECT ir.rule, i.verdict, COUNT(*) FROM incident_rules ir JOIN incidents i ON i.incident_id = ir.incident_id
         WHERE i.test = FALSE AND i.first_ts >= $1 AND ir.rule IN (
           SELECT r.rule FROM incident_rules r JOIN incidents j ON j.incident_id = r.incident_id
           WHERE j.test = FALSE AND j.first_ts >= $1 GROUP BY r.rule
           ORDER BY SUM(CASE WHEN j.verdict = '' THEN 0 ELSE 1 END) DESC, COUNT(*) DESC, r.rule LIMIT $2)
         GROUP BY ir.rule, i.verdict ORDER BY ir.rule",
        p![since, MAX_RULES],
    )? {
        let rule = r.text(0);
        if by_rule.last().map(|(n, _)| n != &rule).unwrap_or(true) {
            by_rule.push((rule.clone(), Counts::default()));
        }
        if let Some((_, c)) = by_rule.last_mut() {
            c.add(&r.text(1), r.uint(2));
        }
    }
    Ok((total, by_rule))
}

pub fn report(tx: &mut dyn Tx, now: u64, days: u64) -> Result<Value, String> {
    let since = now.saturating_sub(days.saturating_mul(86_400));
    let (total, by_rule) = false_alarms(tx, since)?;
    let rules: Vec<Value> = by_rule
        .iter()
        .map(|(rule, c)| {
            let mut v = c.to_json();
            v["rule"] = json!(rule);
            v
        })
        .collect();
    Ok(json!({
        "window_days": days,
        "since": crate::util::rfc3339(since),
        "generated_at": crate::util::rfc3339(now),
        "definition": "false_alarm_rate = false_positive / reviewed; benign (authorised activity correctly detected) is not a false alarm; ci95 is the Wilson score interval",
        "overall": total.to_json(),
        "rules": rules,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{set_verdict, store_event};
    use crate::notify::tests::sample;
    use crate::store::Store;
    use tripvex_common::Phase;

    #[test]
    fn wilson_interval() {
        let (lo, hi) = wilson(0, 0);
        assert_eq!((lo, hi), (0.0, 1.0));
        let (lo, hi) = wilson(1, 10);
        assert!(
            lo > 0.0 && lo < 0.1 && hi > 0.35 && hi < 0.45,
            "{} {}",
            lo,
            hi
        );
        let (lo, hi) = wilson(0, 1000);
        assert_eq!(lo, 0.0);
        assert!(hi < 0.005);
    }

    /// Made-up rule names must not push out the rules people have judged, nor
    /// change the totals.
    #[test]
    fn many_rules_are_cut_and_the_totals_stay_right() {
        let s = Store::memory();
        s.tx(|tx| {
            for i in 0..MAX_RULES + 50 {
                let mut e = sample(Phase::Detected);
                e.incident_id = format!("i{}", i);
                e.findings[0].rule = format!("a{:04}", i);
                store_event(tx, &e, "{}", 1000, 0, true)?;
            }
            let mut e = sample(Phase::Detected);
            e.incident_id = "real".into();
            store_event(tx, &e, "{}", 1000, 0, true)?;
            set_verdict(tx, "real", "false_positive", "", "alice", 1100)?;
            let (total, rules) = false_alarms(tx, 0)?;
            assert_eq!(total.incidents as i64, MAX_RULES + 51);
            assert_eq!(rules.len() as i64, MAX_RULES);
            assert!(rules
                .iter()
                .any(|(r, c)| r == "proc.reverse_shell" && c.false_positive == 1));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn rates_per_rule() {
        let s = Store::memory();
        s.tx(|tx| {
            for (i, (rule, verdict)) in [
                ("proc.reverse_shell", "true_positive"),
                ("proc.reverse_shell", "false_positive"),
                ("proc.reverse_shell", ""),
                ("account.new_admin", "benign"),
            ]
            .iter()
            .enumerate()
            {
                let mut e = sample(Phase::Detected);
                e.incident_id = format!("i{}", i);
                e.findings[0].rule = rule.to_string();
                store_event(tx, &e, "{}", 1000, 0, true)?;
                if !verdict.is_empty() {
                    set_verdict(tx, &e.incident_id, verdict, "", "alice", 1100)?;
                }
            }
            let mut t = sample(Phase::Detected);
            t.incident_id = "test".into();
            t.test = true;
            store_event(tx, &t, "{}", 1000, 0, true)?;

            let v = report(tx, 2000, 1)?;
            assert_eq!(v["overall"]["incidents"], 4, "tests are excluded");
            assert_eq!(v["overall"]["reviewed"], 3);
            assert_eq!(v["overall"]["false_positive"], 1);
            assert_eq!(v["overall"]["coverage"], 0.75);
            let shell = v["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["rule"] == "proc.reverse_shell")
                .unwrap();
            assert_eq!(shell["false_alarm_rate"], 0.5);
            let admin = v["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["rule"] == "account.new_admin")
                .unwrap();
            assert_eq!(
                admin["false_alarm_rate"], 0.0,
                "benign is not a false alarm"
            );
            // Outside the window.
            assert_eq!(report(tx, 1000 + 3 * 86_400, 1)?["overall"]["incidents"], 0);
            Ok(())
        })
        .unwrap();
    }
}
