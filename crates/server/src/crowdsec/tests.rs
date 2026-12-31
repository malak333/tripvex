use super::*;
use crate::clock::now;
use crate::config::tests::base;
use crate::intake::{self, tests::enrolled, Accepted, Sender};
use crate::notify::tests::sample;
use std::collections::HashMap;
use std::sync::Arc;
use tripvex_common::{Finding, Severity};

const ATTACKER: &str = "203.0.113.9";
const PASSWORD: &str = "example-password";
const LEASE: Duration = Duration::from_secs(120);

fn cfg_at(url: &str, extra: &str) -> Config {
    Config::parse(&format!(
        "{}public_url = \"https://192.0.2.1:8443\"\nadmin_networks = [\"198.51.100.0/28\"]\ntrusted_proxies = [\"192.0.2.10\"]\n[crowdsec]\nenabled = true\nurl = \"{}\"\nmachine_id = \"tripvex\"\npassword = \"{}\"\nnever_ban = [\"198.51.100.128/25\", \"2001:db8:1::/48\"]\n{}",
        base(),
        url,
        PASSWORD,
        extra
    ))
    .unwrap()
}

fn cfg(extra: &str) -> Config {
    cfg_at("http://127.0.0.1:1", extra)
}

fn finding(rule: &str, key: &str, v: &str) -> Finding {
    crate::clock::finding(rule, Severity::Critical, "t").ev(key, v)
}

/// The third call about an incident that names `ip` as a shell's peer.
fn incident(id: &str, agent: &str, ip: &str) -> Envelope {
    let mut e = sample(Phase::Action);
    e.incident_id = id.into();
    e.agent.id = agent.into();
    e.ts = now();
    let ip: IpAddr = ip.parse().unwrap();
    e.findings = vec![finding(
        "proc.socket_shell",
        "remote",
        &SocketAddr::new(ip, 4444).to_string(),
    )];
    e
}

/// A vouched agent sends it from an address of its own.
fn send(s: &Store, c: &Config, e: &Envelope) {
    s.tx(|tx| {
        if !intake::vouched(tx, c, &e.agent.id, now())? {
            enrolled(tx, &e.agent.id, 1);
        }
        let from = Sender {
            ip: "192.0.2.77".parse().unwrap(),
            own_key: true,
            signed: 0,
        };
        let raw = serde_json::to_string(e).unwrap();
        match intake::accept(tx, c, e, &raw, &from, now())? {
            Accepted::Stored(_) => Ok(()),
            Accepted::Refused { .. } => Err("refused".into()),
        }
    })
    .unwrap()
}

/// (address, action, status, note) of an incident's rows.
fn rows(s: &Store, id: &str) -> Vec<(String, String, String, String)> {
    let v = s.tx(|tx| actions_for(tx, id, now())).unwrap();
    let t = |r: &Value, k: &str| r[k].as_str().unwrap().to_string();
    v.iter()
        .map(|r| {
            (
                t(r, "address"),
                t(r, "action"),
                t(r, "status"),
                t(r, "note"),
            )
        })
        .collect()
}

fn statuses(s: &Store, id: &str) -> Vec<String> {
    rows(s, id).into_iter().map(|r| r.2).collect()
}

fn alarms(s: &Store) -> i64 {
    s.tx(|tx| {
        Ok(tx
            .one(
                "SELECT COUNT(*) FROM incidents WHERE incident_id LIKE 'ban-%'",
                p![],
            )?
            .map_or(0, |r| r.int(0)))
    })
    .unwrap()
}

#[test]
fn only_evidence_that_names_an_attacker_counts() {
    let c = cfg("").crowdsec;
    let found = |fs: Vec<Finding>| {
        let mut e = sample(Phase::Action);
        e.findings = fs;
        candidates(&c, &e)
            .into_iter()
            .map(|c| (c.address.map(|a| a.to_string()), c.rule))
            .collect::<Vec<_>>()
    };
    let one = |rule: &str, key: &str, v: &str| found(vec![finding(rule, key, v)]);
    let hit = |a: &str, rule: &str| vec![(Ok(a.to_string()), rule.to_string())];
    for (rule, key, v, want) in [
        ("proc.socket_shell", "remote", "203.0.113.9:4444", ATTACKER),
        (
            "proc.socket_shell",
            "remote",
            "[2001:db8::9]:4444",
            "2001:db8::9",
        ),
        (
            "proc.socket_shell",
            "remote",
            "[::ffff:203.0.113.9]:1",
            ATTACKER,
        ),
        ("auth.guessed_login", "source", ATTACKER, ATTACKER),
        (
            "auth.guessed_login",
            "source",
            " ::ffff:203.0.113.9 ",
            ATTACKER,
        ),
        (
            "auth.bruteforce_success",
            "source",
            "2001:DB8::9%eth0",
            "2001:db8::9",
        ),
        ("proc.reverse_shell", "session_source", ATTACKER, ATTACKER),
        ("honeytoken.tripped", "session_source", ATTACKER, ATTACKER),
    ] {
        assert_eq!(one(rule, key, v), hit(want, rule), "{} {}={}", rule, key, v);
    }
    // Addresses that are, or may be, someone else's.
    for (rule, key, v) in [
        ("proc.reverse_shell", "connections", "203.0.113.9:4444"),
        ("proc.reverse_shell", "cmdline", "nc 203.0.113.9 4444"),
        ("proc.reverse_shell", "remote", "203.0.113.9:4444"),
        ("net.new_listener", "address", ATTACKER),
        ("honeytoken.used_elsewhere", "resolver", ATTACKER),
        ("honeytoken.used_elsewhere", "source", ATTACKER),
        ("auth.bruteforce", "last_source", ATTACKER),
        ("auth.bruteforce", "source", ATTACKER),
        ("auth.unknown_source", "source", ATTACKER),
        ("auth.login_from_banned", "source", ATTACKER),
        ("auth.root_remote_login", "source", ATTACKER),
        ("agent.flooding", "source", ATTACKER),
        ("auth.guessed_login", "source", "  "),
    ] {
        assert!(one(rule, key, v).is_empty(), "{} {}={}", rule, key, v);
    }
    // A name is shown, never looked up.
    for (rule, key, v) in [
        ("auth.guessed_login", "source", "evil.example.com"),
        ("auth.guessed_login", "source", "203.0.113.0/24"),
        ("proc.socket_shell", "remote", ATTACKER),
    ] {
        assert_eq!(one(rule, key, v), vec![(Err(v.into()), rule.to_string())]);
    }
    // Changes by configuration management are nobody's attack.
    let mut f = finding("proc.reverse_shell", "session_source", ATTACKER);
    f.expected = true;
    assert!(found(vec![f]).is_empty());
    // Each address once.
    let twice = ["203.0.113.9:1", "203.0.113.9:2"];
    let f = twice.map(|r| finding("proc.socket_shell", "remote", r));
    assert_eq!(found(f.to_vec()).len(), 1);
    // What the agent calls the rule does not reach CrowdSec unchecked.
    assert_eq!(
        one("on web-01.example.com: x", "session_source", ATTACKER),
        hit(ATTACKER, "finding")
    );
}

#[test]
fn what_was_done_about_the_incident_decides() {
    let (off, on) = (
        cfg("").crowdsec,
        cfg("ban_without_containment = true").crowdsec,
    );
    let high = |rule: &str, key: &str, v: &str| {
        let mut f = finding(rule, key, v);
        f.severity = Severity::High;
        f
    };
    let mut e = sample(Phase::Action);
    e.findings = vec![
        finding("proc.socket_shell", "remote", "203.0.113.1:1"),
        high("auth.guessed_login", "source", "203.0.113.2"),
        high("auth.bruteforce_success", "source", "203.0.113.3"),
    ];
    let last = |c: &CrowdsecCfg, e: &Envelope| {
        candidates(c, e)
            .iter()
            .map(|c| c.address.clone().unwrap().to_string().pop().unwrap())
            .collect::<String>()
    };
    // Contained: all of them.
    assert_eq!(
        (last(&off, &e).as_str(), last(&on, &e).as_str()),
        ("123", "123")
    );
    // Alert only: when asked to, what is severe enough, and guessed logins.
    e.action.as_mut().unwrap().response = ResponseKind::Alert;
    assert_eq!(
        (last(&off, &e).as_str(), last(&on, &e).as_str()),
        ("", "12")
    );
    let lower = cfg("ban_without_containment = true\nmin_severity = \"high\"").crowdsec;
    assert_eq!(last(&lower, &e), "123");
    // Tests, dry runs and the first two calls: never.
    for c in [&off, &on] {
        for response in [ResponseKind::Alert, ResponseKind::Isolate] {
            let mut t = e.clone();
            t.action.as_mut().unwrap().response = response;
            t.test = true;
            assert_eq!(last(c, &t), "");
            t.test = false;
            t.action.as_mut().unwrap().dry_run = true;
            assert_eq!(last(c, &t), "");
        }
        for phase in [Phase::Detected, Phase::Evidence] {
            let mut t = e.clone();
            t.action.as_mut().unwrap().response = ResponseKind::Isolate;
            t.phase = phase;
            assert_eq!(last(c, &t), "");
        }
    }
}

#[test]
fn our_own_and_special_addresses_are_off_limits() {
    let c = cfg("");
    let no = |ip: &str| off_limits(&c, ip.parse().unwrap()).unwrap_or("");
    for ip in [
        ATTACKER,
        "8.8.4.4",
        "100.63.0.1",
        "100.128.0.1",
        "172.32.0.1",
        "2001:db8::9",
    ] {
        assert_eq!(no(ip), "", "{}", ip);
    }
    for (ip, why) in [
        ("0.0.0.0", "not an address"),
        ("0.1.2.3", "not an address"),
        ("127.0.0.53", "not an address"),
        ("169.254.169.254", "not an address"),
        ("224.0.0.1", "not an address"),
        ("240.0.0.1", "not an address"),
        ("255.255.255.255", "not an address"),
        ("::", "not an address"),
        ("::1", "not an address"),
        ("::ffff:127.0.0.1", "not an address"),
        ("fe80::1", "not an address"),
        ("ff02::1", "not an address"),
        ("64:ff9b::c633:64c8", "NAT64"),
        ("64:ff9b:1::a00:1", "NAT64"),
        ("10.0.0.1", "private"),
        ("172.16.0.1", "private"),
        ("192.168.1.1", "private"),
        ("100.64.0.1", "private"),
        ("fd00::1", "private"),
        ("::ffff:10.0.0.1", "private"),
        ("198.51.100.200", "never_ban"),
        ("::ffff:198.51.100.200", "never_ban"),
        ("2001:db8:1::9", "never_ban"),
        ("198.51.100.1", "admin_networks"),
        ("192.0.2.10", "trusted_proxies"),
    ] {
        assert!(no(ip).contains(why), "{}: {:?}", ip, no(ip));
    }
    let c = cfg("ban_private = true");
    let no = |ip: &str| off_limits(&c, ip.parse().unwrap());
    assert_eq!(no("10.0.0.1"), None);
    assert!(no("127.0.0.1").is_some() && no("198.51.100.200").is_some());
}

#[test]
fn a_ban_is_queued_once_with_the_incident() {
    let (s, c) = (Store::memory(), cfg(""));
    let e = incident("i1", "web-01", ATTACKER);
    send(&s, &c, &e);
    // The agent did not get the answer and reports it again; then a call
    // that is not a repetition names it once more.
    send(&s, &c, &e);
    let mut again = e.clone();
    again.seq = 2;
    send(&s, &c, &again);
    assert_eq!(
        rows(&s, "i1"),
        vec![(ATTACKER.into(), "ban".into(), "pending".into(), "".into())]
    );
    assert_eq!(alarms(&s), 0);
    // Not configured: nothing at all.
    let s = Store::memory();
    send(&s, &Config::parse(&base()).unwrap(), &e);
    assert!(rows(&s, "i1").is_empty());
    // Dry run: recorded, not queued.
    send(
        &s,
        &cfg("dry_run = true"),
        &incident("i2", "web-01", ATTACKER),
    );
    assert_eq!(statuses(&s, "i2"), ["dry_run"]);
    // An agent's own dry run or test is no incident.
    let (mut dry, mut test) = (incident("i3", "a", ATTACKER), incident("i4", "a", ATTACKER));
    dry.action.as_mut().unwrap().dry_run = true;
    test.test = true;
    for e in [dry, test] {
        send(&s, &c, &e);
        assert!(rows(&s, &e.incident_id).is_empty());
    }
}

#[test]
fn only_a_vouched_agent_with_its_own_key_can_have_an_address_banned() {
    let (s, c) = (Store::memory(), cfg(""));
    let try_as = |id: &str, agent: &str, own_key: bool| {
        let e = incident(id, agent, ATTACKER);
        let from = Sender {
            ip: "192.0.2.77".parse().unwrap(),
            own_key,
            signed: 0,
        };
        s.tx(|tx| intake::accept(tx, &c, &e, "{}", &from, now()).map(|_| ()))
            .unwrap();
        rows(&s, id).remove(0)
    };
    s.tx(|tx| {
        enrolled(tx, "old", 1);
        enrolled(tx, "new", now() - 60);
        Ok(())
    })
    .unwrap();
    for (id, agent, own_key) in [
        ("i1", "made-up", false),
        ("i2", "made-up", true),
        ("i3", "new", true),
        // The shared token under the name of an agent that has a key.
        ("i4", "old", false),
    ] {
        let r = try_as(id, agent, own_key);
        assert_eq!(r.2, "skipped", "{} {}", agent, own_key);
        assert!(r.3.contains("not trusted"), "{}", r.3);
    }
    assert_eq!(alarms(&s), 0, "and it pages no one");
    // None of them protects its address either.
    let at = "192.0.2.77".parse().unwrap();
    assert_eq!(s.tx(|tx| known(tx, at, now())).unwrap(), None);
    assert_eq!(try_as("i5", "old", true).2, "pending");
    assert!(s.tx(|tx| known(tx, at, now())).unwrap().is_some());
}

#[test]
fn refused_addresses_are_recorded_with_the_reason() {
    let (s, c) = (Store::memory(), cfg("max_per_hour = 100"));
    s.tx(|tx| {
        saw(
            tx,
            "203.0.113.50".parse().unwrap(),
            "operator",
            "alice",
            now(),
        )?;
        saw(
            tx,
            "::ffff:203.0.113.51".parse().unwrap(),
            "agent",
            "db-01",
            now(),
        )?;
        saw(
            tx,
            "203.0.113.52".parse().unwrap(),
            "agent",
            "gone",
            now() - 31 * 86_400,
        )
    })
    .unwrap();
    for (i, (ip, why)) in [
        ("192.168.1.1", "private"),
        ("198.51.100.200", "never_ban"),
        ("198.51.100.1", "admin_networks"),
        ("192.0.2.10", "trusted_proxies"),
        ("169.254.169.254", "not an address of another machine"),
        ("203.0.113.50", "operator alice"),
        ("203.0.113.51", "agent db-01"),
        // The very address this agent reports from.
        ("192.0.2.77", "agent web-01"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("i{}", i);
        send(&s, &c, &incident(&id, "web-01", ip));
        let r = rows(&s, &id).remove(0);
        assert_eq!(r.2, "skipped", "{}", ip);
        assert!(r.3.contains(why), "{}: {}", ip, r.3);
    }
    send(&s, &c, &incident("gone", "web-01", "203.0.113.52"));
    assert_eq!(statuses(&s, "gone"), ["pending"], "forgotten after a month");

    // Reported by a host that was off for hours: not that user's any more.
    let mut late = incident("late", "web-01", ATTACKER);
    late.ts = now() - 4 * 3600;
    send(&s, &c, &late);
    assert!(rows(&s, "late")[0].3.contains("too late"));
    let mut name = incident("name", "web-01", ATTACKER);
    name.findings = vec![finding("auth.guessed_login", "source", "evil.example.com")];
    send(&s, &c, &name);
    assert!(rows(&s, "name")[0].3.contains("host name"));
    assert_eq!(alarms(&s), 0);
}

#[test]
fn an_agent_protects_only_so_many_addresses() {
    let s = Store::memory();
    let ip = |i: u8| IpAddr::V4(Ipv4Addr::new(203, 0, 113, i));
    s.tx(|tx| {
        for i in 0..=100u8 {
            saw(tx, ip(i), "agent", "evil", 1000 + i as u64)?;
        }
        saw(tx, ip(0), "agent", "good", 1)?;
        let n = tx.one("SELECT COUNT(*) FROM known_addresses", p![])?;
        assert_eq!(n.unwrap().int(0), KNOWN_PER_SENDER as i64 + 1);
        assert!(known(tx, ip(100), 1000)?.is_some());
        assert!(known(tx, ip(50), 1000)?.is_none());
        assert_eq!(forget_old(tx, 1 + KNOWN_SECS + 1)?, 1);
        Ok(())
    })
    .unwrap();
}

#[test]
fn a_flood_of_incidents_cannot_ban_without_end() {
    let (s, c) = (Store::memory(), cfg("max_per_hour = 4"));
    let mut n = 0;
    let mut ban = |agent: &str, ip: &str| {
        n += 1;
        let id = format!("i{}", n);
        send(&s, &c, &incident(&id, agent, ip));
        let r = rows(&s, &id).remove(0);
        (r.2, r.3)
    };
    let pending = ("pending".to_string(), String::new());
    assert_eq!(ban("a", "203.0.113.1"), pending);
    assert_eq!(ban("a", "203.0.113.2"), pending);
    let (st, why) = ban("a", "203.0.113.3");
    assert_eq!(st, "skipped");
    assert!(why.contains("half of crowdsec.max_per_hour"), "{}", why);
    // Others still can, and one attacker seen by many hosts counts once.
    assert_eq!(ban("b", "203.0.113.1"), pending);
    assert_eq!(ban("b", "203.0.113.4"), pending);
    assert_eq!(ban("c", "203.0.113.5"), pending);
    let (st, why) = ban("d", "203.0.113.6");
    assert_eq!(st, "skipped");
    assert!(why.contains("already banned this hour"), "{}", why);
    assert_eq!(ban("e", "203.0.113.5"), pending);
    assert_eq!(alarms(&s), 2, "a person has to look at those");
    // An hour later there is room again.
    s.tx(|tx| tx.exec("UPDATE ip_bans SET created_ts = created_ts - 3601", p![]))
        .unwrap();
    assert_eq!(ban("d", "203.0.113.6"), pending);
}

/// Anyone on a host can connect shells to harmless addresses first.
#[test]
fn an_attackers_address_cannot_be_hidden_behind_others() {
    let (s, c) = (Store::memory(), cfg("max_per_hour = 100"));
    let shells = |id: &str, ips: Vec<String>| {
        let mut e = incident(id, "web-01", ATTACKER);
        e.findings = ips
            .iter()
            .map(|ip| finding("proc.socket_shell", "remote", &format!("{}:1", ip)))
            .collect();
        send(&s, &c, &e);
        statuses(&s, id)
    };
    // Those that are never banned do not count.
    let mut ips: Vec<_> = (1..=9).map(|i| format!("10.0.0.{}", i)).collect();
    ips.push(ATTACKER.into());
    let got = shells("i1", ips);
    assert_eq!(got.len(), MAX_PER_INCIDENT + 1);
    assert_eq!(got.last().unwrap(), "pending");
    assert_eq!(alarms(&s), 0);
    // Those over the limit are named in the alarm.
    let ips = (101..=111).map(|i| format!("203.0.113.{}", i)).collect();
    assert_eq!(shells("i2", ips), ["pending"; MAX_PER_INCIDENT]);
    assert_eq!(alarms(&s), 1);
    let alarm = "SELECT summary FROM incidents WHERE incident_id LIKE 'ban-%'";
    let text = s
        .tx(|tx| Ok(tx.one(alarm, p![])?.unwrap().text(0)))
        .unwrap();
    assert!(
        text.contains("203.0.113.106,") && text.ends_with("203.0.113.110, and 1 more"),
        "{}",
        text
    );
}

#[test]
fn a_job_is_claimed_once_and_again_after_a_crash() {
    let (s, c) = (Store::memory(), cfg(""));
    send(&s, &c, &incident("i1", "a", "203.0.113.1"));
    send(&s, &c, &incident("i2", "b", "203.0.113.1"));
    send(&s, &c, &incident("i3", "b", "203.0.113.2"));
    let t = now() * 1000 + 1000;
    let claim = |t: u64| {
        s.tx(|tx| claim(tx, t, t + 120_000, 10))
            .unwrap()
            .into_iter()
            .map(|j| (j.incident_id.clone(), j.attempts, j))
            .collect::<Vec<_>>()
    };
    let ids = |v: &[(String, u32, Job)]| {
        let mut v: Vec<_> = v.iter().map(|j| (j.0.clone(), j.1)).collect();
        v.sort();
        v
    };
    // One address at a time.
    let first = claim(t);
    assert_eq!(ids(&first), [("i1".into(), 1), ("i3".into(), 1)]);
    assert!(claim(t + 119_000).is_empty());
    // The server stopped in the middle: another one takes over.
    let second = claim(t + 120_000);
    assert_eq!(ids(&second), [("i1".into(), 2), ("i3".into(), 2)]);
    let done = Settled {
        status: "done",
        until_ts: now() + 60,
        ..Settled::default()
    };
    let job = |v: &[(String, u32, Job)]| v.iter().find(|j| j.0 == "i1").unwrap().2.clone();
    let finish = |j: &Job| s.tx(|tx| finish(tx, j, &done, 0, now())).unwrap();
    assert!(!finish(&job(&first)), "the first attempt no longer counts");
    assert!(finish(&job(&second)));
    assert_eq!(ids(&claim(t + 120_000)), [("i2".into(), 1)]);
}

/// Runs a job as recorded by `finish`, without CrowdSec.
fn settle(s: &Store, id: &str, status: &'static str) {
    let until_ts = if status == "done" { now() + 3600 } else { 0 };
    s.tx(|tx| {
        let t = now() * 1000 + 3_600_000;
        for j in claim(tx, t, t + 1, 100)? {
            let st = if j.incident_id == id {
                status
            } else {
                "pending"
            };
            let r = Settled {
                status: st,
                until_ts,
                ..Settled::default()
            };
            assert!(finish(tx, &j, &r, 0, now())?);
        }
        Ok(())
    })
    .unwrap();
}

#[test]
fn undoing_ends_what_is_or_may_be_in_force() {
    let (s, c) = (Store::memory(), cfg("max_per_hour = 100"));
    let undo = |id: &str| s.tx(|tx| plan_unban(tx, id, "alice", now())).unwrap();
    let list = |v: &str| vec![v.to_string()];
    let queued = |ip: &str| Undone {
        queued: list(ip),
        ..Undone::default()
    };

    // Not sent yet: it never is.
    send(&s, &c, &incident("new", "a", "203.0.113.1"));
    let u = undo("new");
    assert_eq!((u.cancelled, u.queued.len()), (list("203.0.113.1"), 0));
    assert_eq!(statuses(&s, "new"), ["cancelled"]);
    assert_eq!(undo("new"), Undone::default());

    // In force: once.
    send(&s, &c, &incident("done", "a", "203.0.113.2"));
    settle(&s, "done", "done");
    assert_eq!(undo("done"), queued("203.0.113.2"));
    assert_eq!(undo("done"), Undone::default(), "already on its way");
    settle(&s, "done", "failed");
    assert_eq!(undo("done"), queued("203.0.113.2"), "that failed: again");
    settle(&s, "done", "done");
    assert_eq!(undo("done"), Undone::default());

    // Every answer was lost: it may be in force.
    send(&s, &c, &incident("lost", "a", "203.0.113.3"));
    settle(&s, "lost", "failed");
    assert_eq!(undo("lost"), queued("203.0.113.3"));

    // An attempt is running: the unban waits until that must be over.
    send(&s, &c, &incident("run", "a", "203.0.113.4"));
    let t = now() * 1000 + 1000;
    let j = s.tx(|tx| claim(tx, t, t + 120_000, 100)).unwrap();
    assert_eq!(undo("run"), queued("203.0.113.4"));
    let late = Settled {
        status: "done",
        ..Settled::default()
    };
    let j = j.iter().find(|j| j.incident_id == "run").unwrap();
    assert!(!s.tx(|tx| finish(tx, j, &late, 0, now())).unwrap());
    let next = |t: u64| s.tx(|tx| claim(tx, t, t, 100)).unwrap();
    assert!(!next(t + 119_000).iter().any(|j| j.incident_id == "run"));
    assert!(next(t + 120_000).iter().any(|j| j.incident_id == "run"));

    // Run out by itself, or refused from the start: nothing to do.
    send(&s, &c, &incident("over", "a", "203.0.113.5"));
    settle(&s, "over", "done");
    s.tx(|tx| tx.exec("UPDATE ip_bans SET until_ts = 1", p![]))
        .unwrap();
    send(&s, &c, &incident("never", "a", "192.168.0.1"));
    send(&s, &c, &incident("listed", "a", "203.0.113.6"));
    settle(&s, "listed", "skipped");
    for id in ["over", "never", "listed", "no-such-incident"] {
        assert_eq!(undo(id), Undone::default(), "{}", id);
    }
}

#[test]
fn an_address_stays_banned_while_another_incident_needs_it() {
    let (s, c) = (Store::memory(), cfg(""));
    let undo = |id: &str| s.tx(|tx| plan_unban(tx, id, "alice", now())).unwrap();
    for (id, agent) in [("i1", "a"), ("i2", "b")] {
        send(&s, &c, &incident(id, agent, ATTACKER));
        settle(&s, id, "done");
    }
    let u = undo("i1");
    assert_eq!((u.kept, u.queued.len()), (vec![ATTACKER.to_string()], 0));
    assert_eq!(undo("i1").kept.len(), 1);
    let r = rows(&s, "i1");
    assert_eq!(r.len(), 2, "recorded once: {:?}", r);
    assert!(r[1].3.contains("i2"), "{:?}", r);
    // The first no longer holds it, so the second is free to end both.
    assert_eq!(undo("i2").queued, [ATTACKER]);
    settle(&s, "i2", "done");
    let v = s.tx(|tx| actions_for(tx, "i1", now())).unwrap();
    assert_eq!(v[0]["can_unban"], false);
    assert!(v[0]["until_ts"].as_u64().unwrap() <= now());
}

// A stand-in for CrowdSec's local API, as strict as the real one.

pub struct Alert {
    id: u64,
    value: String,
    origin: String,
    until: u64,
    body: Value,
}

#[derive(Default)]
pub struct Lapi {
    logins: u32,
    /// The tokens it accepts.
    tokens: Vec<String>,
    alerts: Vec<Alert>,
    /// "METHOD /path" of every request, without the query.
    log: Vec<String>,
    /// What it does wrong.
    faults: Vec<String>,
    /// "METHOD /path" -> the answer, instead of doing it.
    answers: HashMap<String, (u16, String)>,
    allowlisted: HashMap<String, String>,
    /// Alerts to store without answering in time.
    swallow: u32,
}

pub type Shared = Arc<Mutex<Lapi>>;

fn serve(
    l: &mut Lapi,
    method: &str,
    path: &str,
    query: &str,
    h: &HashMap<String, String>,
    body: &str,
) -> (u16, String, bool) {
    let what = format!("{} {}", method, path);
    l.log.push(what.clone());
    let header = |k: &str| h.get(k).map_or("", String::as_str);
    let agent = header("user-agent");
    if agent.split('/').count() != 2 || !agent.starts_with("tripvex/") {
        l.faults.push(format!("user agent {}", agent));
    }
    if let Some((status, text)) = l.answers.get(&what) {
        return (*status, text.clone(), false);
    }
    let q: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .map(|(k, v)| (k.into(), v.replace("%3A", ":")))
        .collect();
    let get = |k: &str| q.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let json = serde_json::from_str::<Value>(body).unwrap_or(Value::Null);
    if !body.is_empty() && header("content-type") != "application/json" {
        l.faults.push(format!("{}: content type", what));
    }
    if what == "POST /v1/watchers/login" {
        l.logins += 1;
        let want = json!({"machine_id": "tripvex", "password": PASSWORD, "scenarios": []});
        if json != want || !header("authorization").is_empty() {
            return (
                401,
                r#"{"code":401,"message":"incorrect Username or Password"}"#.into(),
                false,
            );
        }
        let token = format!("token-{}", l.logins);
        l.tokens.push(token.clone());
        let text = json!({"code": 200, "expire": "2030-01-01T00:00:00Z", "token": token});
        return (200, text.to_string(), false);
    }
    let token = header("authorization").strip_prefix("Bearer ");
    if !token.is_some_and(|t| l.tokens.iter().any(|k| k == t)) {
        return (
            401,
            r#"{"code":401,"message":"cookie token is empty"}"#.into(),
            false,
        );
    }
    let bad = |m: &str| (500, json!({ "message": m }).to_string(), false);
    if let (Some(ip), "GET") = (path.strip_prefix("/v1/allowlists/check/"), method) {
        if ip.parse::<IpAddr>().is_err() {
            return bad("invalid address");
        }
        return match l.allowlisted.get(ip) {
            Some(r) => (
                200,
                json!({"allowlisted": true, "reason": r}).to_string(),
                false,
            ),
            None => (200, "{}".into(), false),
        };
    }
    match what.as_str() {
        "GET /v1/alerts" => {
            let known = ["origin", "scope", "value", "has_active_decision"];
            if q.iter().any(|(k, _)| !known.contains(&k.as_str())) {
                return bad("unknown filter");
            }
            let found: Vec<Value> = l
                .alerts
                .iter()
                .filter(|a| Some(a.origin.as_str()) == get("origin") && Some(a.value.as_str()) == get("value") && a.until > now())
                .map(|a| {
                    let left = a.until - now();
                    let left = format!("{}h{}m{}.5s", left / 3600, left % 3600 / 60, left % 60);
                    json!({"id": a.id, "decisions": [
                        {"origin": a.origin, "type": "ban", "scope": "Ip", "value": a.value, "duration": left}]})
                })
                .collect();
            if found.is_empty() {
                return (200, "null".into(), false);
            }
            (200, Value::from(found).to_string(), false)
        }
        "POST /v1/alerts" => {
            let Some(list) = json.as_array() else {
                return (
                    400,
                    r#"{"message":"cannot unmarshal object"}"#.into(),
                    false,
                );
            };
            let mut ids = Vec::new();
            for a in list {
                for k in [
                    "capacity",
                    "events",
                    "events_count",
                    "leakspeed",
                    "message",
                    "scenario",
                    "scenario_hash",
                    "scenario_version",
                    "simulated",
                    "source",
                    "start_at",
                    "stop_at",
                ] {
                    if a.get(k).is_none() {
                        return bad(&format!("{} in body is required", k));
                    }
                }
                let d = &a["decisions"][0];
                for k in ["origin", "type", "scope", "value", "duration", "scenario"] {
                    if d[k].as_str().is_none_or(str::is_empty) {
                        return bad(&format!("decisions.{} in body is required", k));
                    }
                }
                let value = d["value"].as_str().unwrap();
                if value.parse::<IpAddr>().is_err() {
                    continue;
                }
                let secs = d["duration"]
                    .as_str()
                    .unwrap()
                    .strip_suffix('s')
                    .and_then(|s| s.parse::<u64>().ok());
                let Some(secs) = secs else {
                    return bad("invalid duration");
                };
                let id = l.alerts.len() as u64 + 1;
                l.alerts.push(Alert {
                    id,
                    value: value.into(),
                    origin: d["origin"].as_str().unwrap().into(),
                    until: now() + secs,
                    body: a.clone(),
                });
                ids.push(id.to_string());
            }
            let slow = l.swallow > 0;
            l.swallow = l.swallow.saturating_sub(1);
            (201, json!(ids).to_string(), slow)
        }
        "DELETE /v1/decisions" => {
            let known = ["origin", "scopes", "type", "value"];
            if q.iter().any(|(k, _)| !known.contains(&k.as_str())) {
                return bad("unknown filter");
            }
            if get("scopes").is_some_and(|s| s != "Ip") {
                return (200, r#"{"nbDeleted":"0"}"#.into(), false);
            }
            let mut n = 0;
            for a in l.alerts.iter_mut().filter(|a| a.until > now()) {
                if get("origin").is_none_or(|o| o == a.origin)
                    && get("value").is_none_or(|v| v == a.value)
                {
                    a.until = 0;
                    n += 1;
                }
            }
            (200, json!({"nbDeleted": n.to_string()}).to_string(), false)
        }
        _ => (404, "404 page not found".into(), false),
    }
}

/// How long the client under test waits for an answer.
const WAIT: Duration = Duration::from_secs(2);

pub async fn stub() -> (String, Shared) {
    use axum::http::{HeaderMap, Method, StatusCode, Uri};
    let lapi: Shared = Default::default();
    let l2 = lapi.clone();
    let app = axum::Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: axum::body::Bytes| {
            let lapi = l2.clone();
            async move {
                let h = headers
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                    .collect();
                let body = String::from_utf8_lossy(&body).to_string();
                let (status, text, slow) = serve(
                    &mut lapi.lock().unwrap(),
                    method.as_str(),
                    uri.path(),
                    uri.query().unwrap_or(""),
                    &h,
                    &body,
                );
                if slow {
                    tokio::time::sleep(WAIT * 3).await;
                }
                (StatusCode::from_u16(status).unwrap(), text)
            }
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{}", addr), lapi)
}

pub struct Seen {
    pub posts: usize,
    pub active: Vec<String>,
}

/// What reached CrowdSec; fails if anything about it was wrong.
pub fn seen(l: &Shared) -> Seen {
    let l = l.lock().unwrap();
    assert!(l.faults.is_empty(), "{:?}", l.faults);
    Seen {
        posts: l.log.iter().filter(|w| *w == "POST /v1/alerts").count(),
        active: l
            .alerts
            .iter()
            .filter(|a| a.until > now())
            .map(|a| a.value.clone())
            .collect(),
    }
}

/// A server with its queue, working against the stand-in.
struct Rig {
    s: Store,
    c: Config,
    client: Client,
    lapi: Shared,
}

impl Rig {
    async fn new(extra: &str) -> Rig {
        let (url, lapi) = stub().await;
        let c = cfg_at(&url, extra);
        Rig {
            s: Store::memory(),
            client: Client::with_timeout(&c.crowdsec, WAIT).unwrap(),
            c,
            lapi,
        }
    }

    fn answer(&self, what: &str, status: u16, body: &str) {
        let mut l = self.lapi.lock().unwrap();
        l.answers.insert(what.into(), (status, body.into()));
    }

    fn mend(&self) {
        self.lapi.lock().unwrap().answers.clear();
    }

    /// Run what is due (whatever its backoff), and say how it ended.
    fn work(&self) -> Vec<(&'static str, String)> {
        let t = now() * 1000 + 3_600_000;
        let jobs = self.s.tx(|tx| claim(tx, t, t, 10)).unwrap();
        jobs.iter()
            .map(|j| {
                let r = execute(&self.client, &self.c, &self.s, j, LEASE);
                assert!(self.s.tx(|tx| finish(tx, j, &r, 0, now())).unwrap());
                (r.status, r.note)
            })
            .collect()
    }

    fn ban(&self, id: &str, ip: &str) -> (&'static str, String) {
        send(&self.s, &self.c, &incident(id, "web-01", ip));
        self.work().remove(0)
    }

    fn logins(&self) -> u32 {
        self.lapi.lock().unwrap().logins
    }

    fn posts(&self) -> usize {
        seen(&self.lapi).posts
    }
}

/// The client is blocking, as in the server, which runs it on such a thread.
async fn with_rig(extra: &str, f: impl FnOnce(&Rig) + Send + 'static) {
    let rig = Rig::new(extra).await;
    tokio::task::spawn_blocking(move || f(&rig)).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ban_and_its_end() {
    with_rig("duration = \"90m\"", |r| {
        let (st, note) = r.ban("i1", ATTACKER);
        assert_eq!((st, note.as_str()), ("done", "CrowdSec alert 1"));
        assert_eq!(seen(&r.lapi).active, [ATTACKER]);
        {
            let l = r.lapi.lock().unwrap();
            assert_eq!(
                l.log,
                [
                    "POST /v1/watchers/login",
                    "GET /v1/allowlists/check/203.0.113.9",
                    "POST /v1/alerts"
                ]
            );
            let b = &l.alerts[0].body;
            assert_eq!(b["scenario"], "tripvex/proc.socket_shell");
            assert_eq!(
                b["source"],
                json!({"scope": "Ip", "value": ATTACKER, "ip": ATTACKER})
            );
            assert_eq!(b["simulated"], false);
            assert_eq!(b["start_at"], b["stop_at"]);
            let d = &b["decisions"][0];
            assert_eq!(
                (&d["duration"], &d["origin"], &d["type"], &d["scope"]),
                (
                    &json!("5400s"),
                    &json!("tripvex"),
                    &json!("ban"),
                    &json!("Ip")
                )
            );
            // It may be passed on to CrowdSec's Central API.
            let text = b.to_string();
            for private in ["web-01", "example.com", "i1", "4444", "meta"] {
                assert!(!text.contains(private), "{} in {}", private, text);
            }
        }
        // IPv6, in the same words when it is taken back. The token is kept.
        assert_eq!(r.ban("i2", "2001:DB8:0::9").0, "done");
        assert_eq!(r.logins(), 1);
        let v = r.s.tx(|tx| actions_for(tx, "i2", now())).unwrap();
        assert_eq!(
            (&v[0]["alert_id"], &v[0]["can_unban"]),
            (&json!("2"), &json!(true))
        );
        let left = v[0]["until_ts"].as_u64().unwrap() - now();
        assert!((5390..=5400).contains(&left), "{}", left);

        // Someone else's ban of the address is none of our business.
        r.lapi.lock().unwrap().alerts.push(Alert {
            id: 9,
            value: "2001:db8::9".into(),
            origin: "cscli".into(),
            until: now() + 60,
            body: Value::Null,
        });
        r.s.tx(|tx| plan_unban(tx, "i2", "alice", now())).unwrap();
        assert_eq!(r.work(), [("done", "CrowdSec ended the ban".to_string())]);
        assert_eq!(seen(&r.lapi).active, [ATTACKER, "2001:db8::9"]);
        // Gone already: that is fine too.
        r.lapi.lock().unwrap().alerts.clear();
        r.s.tx(|tx| plan_unban(tx, "i1", "alice", now())).unwrap();
        assert_eq!(r.work()[0].0, "done");
        assert_eq!(statuses(&r.s, "i1"), ["done", "done"]);
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_of_crowdsec_costs_one_new_sign_in() {
    with_rig("", |r| {
        assert_eq!(r.ban("i1", "203.0.113.1").0, "done");
        r.lapi.lock().unwrap().tokens.clear();
        assert_eq!(r.ban("i2", "203.0.113.2").0, "done");
        assert_eq!((r.logins(), r.posts()), (2, 2));
        // It refuses every token: tried again later, not in a circle.
        r.answer("GET /v1/allowlists/check/203.0.113.3", 401, "{}");
        let (st, note) = r.ban("i3", "203.0.113.3");
        assert_eq!(st, "pending");
        assert!(note.contains("401"), "{}", note);
        assert_eq!((r.logins(), r.posts()), (3, 2));
        // A wrong password: said in words, and tried again (CrowdSec answers
        // the same when its database has a problem).
        r.answer("POST /v1/watchers/login", 401, "{}");
        let (st, note) = r.work().remove(0);
        assert_eq!(st, "pending");
        assert!(note.contains("crowdsec.password"), "{}", note);
        assert!(!note.contains(PASSWORD));
        r.mend();
        assert_eq!(r.work()[0].0, "done");
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_that_are_no_ban() {
    with_rig("max_per_hour = 100", |r| {
        // Refused: trying again does not help.
        r.answer("POST /v1/alerts", 403, r#"{"message":"access forbidden"}"#);
        let (st, note) = r.ban("i1", "203.0.113.1");
        assert_eq!(st, "failed");
        assert!(
            note.contains("403") && note.contains("forbidden"),
            "{}",
            note
        );
        // "Created", and nothing was.
        r.answer("POST /v1/alerts", 201, "[]");
        let (st, note) = r.ban("i2", "203.0.113.2");
        assert_eq!(st, "failed");
        assert!(note.contains("nothing was stored"), "{}", note);
        for junk in ["", "null", "{}", "<html>", "[null]", "[\"\"]"] {
            r.answer("POST /v1/alerts", 201, junk);
            assert_eq!(
                r.ban(&format!("j{}", junk), "203.0.113.3").0,
                "failed",
                "{}",
                junk
            );
        }
        // Its own trouble: again, up to a limit.
        r.answer("POST /v1/alerts", 500, "database is locked");
        assert_eq!(r.ban("i4", "203.0.113.4").0, "pending");
        for i in 2..=MAX_ATTEMPTS {
            let (st, note) = r.work().remove(0);
            assert!(note.contains("database is locked"));
            assert_eq!(
                st,
                if i == MAX_ATTEMPTS {
                    "failed"
                } else {
                    "pending"
                }
            );
        }
        assert!(seen(&r.lapi).active.is_empty());
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crowdsecs_allowlists_are_asked_first() {
    with_rig("", |r| {
        r.lapi
            .lock()
            .unwrap()
            .allowlisted
            .insert("203.0.113.1".into(), "203.0.113.0/30 from office".into());
        let (st, note) = r.ban("i1", "203.0.113.1");
        assert_eq!(st, "skipped");
        assert!(
            note.contains("allowlist") && note.contains("office"),
            "{}",
            note
        );
        assert_eq!(r.posts(), 0);
        // No answer to that question: no ban on a guess.
        let ask = "GET /v1/allowlists/check/203.0.113.2";
        r.answer(ask, 500, "unable to check");
        assert_eq!(r.ban("i2", "203.0.113.2").0, "pending");
        r.answer(ask, 200, "<html>a proxy</html>");
        assert_eq!(r.work()[0].0, "pending");
        assert_eq!(r.posts(), 0);
        r.answer(ask, 403, "no");
        assert_eq!(r.work()[0].0, "failed");
        assert_eq!(r.posts(), 0);
        // Before 1.6.6 there were none: go on.
        r.answer(
            "GET /v1/allowlists/check/203.0.113.3",
            404,
            "404 page not found",
        );
        assert_eq!(r.ban("i3", "203.0.113.3").0, "done");
        assert_eq!(r.posts(), 1);
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_answer_does_not_ban_twice() {
    with_rig("", |r| {
        r.lapi.lock().unwrap().swallow = 1;
        assert_eq!(r.ban("i1", ATTACKER).0, "pending");
        assert_eq!(r.work(), [("done", "CrowdSec alert 1".to_string())]);
        assert_eq!((r.posts(), seen(&r.lapi).active.len()), (1, 1));
        let v = r.s.tx(|tx| actions_for(tx, "i1", now())).unwrap();
        let left = v[0]["until_ts"].as_u64().unwrap() - now();
        assert!((14_380..=14_400).contains(&left), "{}", left);

        // What is there must last as long as ours would: an older ban that is
        // about to end is not it.
        r.lapi.lock().unwrap().alerts[0].until = now() + 60;
        r.answer("POST /v1/alerts", 500, "busy");
        assert_eq!(r.ban("i2", ATTACKER).0, "pending");
        r.mend();
        // (Nor does it matter if CrowdSec cannot tell.)
        r.answer("GET /v1/alerts", 500, "unknown filter");
        assert_eq!(r.work(), [("done", "CrowdSec alert 2".to_string())]);
        assert_eq!(seen(&r.lapi).active.len(), 2);

        // The answer lost each time, then taken back: both are gone.
        r.s.tx(|tx| plan_unban(tx, "i1", "alice", now())).unwrap();
        r.s.tx(|tx| plan_unban(tx, "i2", "alice", now())).unwrap();
        assert_eq!(r.work()[0].0, "done");
        assert!(seen(&r.lapi).active.is_empty());
    })
    .await
}

/// One host can report one address with every incident it makes up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_that_is_banned_is_not_banned_again_and_again() {
    with_rig("", |r| {
        for i in 0..20 {
            assert_eq!(r.ban(&format!("i{}", i), ATTACKER).0, "done");
        }
        assert_eq!((r.posts(), seen(&r.lapi).active.len()), (1, 1));
        let v = r.s.tx(|tx| actions_for(tx, "i19", now())).unwrap();
        assert_eq!(v[0]["alert_id"], "1");
        // A good part of its time is over, or someone ended it there.
        for until in [now() + 10_000, 0] {
            let before = r.posts();
            for a in r.lapi.lock().unwrap().alerts.iter_mut() {
                a.until = until;
            }
            assert_eq!(r.ban(&format!("again{}", until), ATTACKER).0, "done");
            assert_eq!(r.posts(), before + 1);
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unban_without_an_address_is_never_sent() {
    with_rig("", |r| {
        assert_eq!(r.ban("i1", ATTACKER).0, "done");
        let before = r.lapi.lock().unwrap().log.len();
        for v in [
            "",
            " ",
            "evil.example.com",
            "203.0.113.0/24",
            "203.0.113.9&x=1",
        ] {
            assert!(
                matches!(r.client.unban(v), Err(Fail::Permanent(_))),
                "{:?}",
                v
            );
        }
        assert_eq!(r.lapi.lock().unwrap().log.len(), before);
        assert_eq!(seen(&r.lapi).active, [ATTACKER]);
        // CrowdSec is away: the unban is tried again, then someone is told.
        r.answer("DELETE /v1/decisions", 503, "starting");
        r.s.tx(|tx| plan_unban(tx, "i1", "alice", now())).unwrap();
        assert_eq!(r.work()[0].0, "pending");
        r.mend();
        assert_eq!(r.work()[0].0, "done");
        assert!(seen(&r.lapi).active.is_empty());
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn everything_is_asked_again_before_sending() {
    with_rig("max_per_hour = 100", |r| {
        let run = |c: &Config, id: &str, ip: &str, meanwhile: &dyn Fn()| {
            send(&r.s, &r.c, &incident(id, "web-01", ip));
            meanwhile();
            let t = now() * 1000 + 3_600_000;
            let j = r.s.tx(|tx| claim(tx, t, t, 1)).unwrap().remove(0);
            let s = execute(&r.client, c, &r.s, &j, LEASE);
            r.s.tx(|tx| finish(tx, &j, &s, 0, now())).unwrap();
            (s.status, s.note)
        };
        let nothing = || ();
        let url = &r.c.crowdsec.url;
        for (i, (extra, ip, why)) in [
            ("dry_run = true", "203.0.113.1", "settings changed"),
            ("enabled = false", "203.0.113.2", "settings changed"),
            ("never_ban = [\"203.0.113.3\"]", "203.0.113.3", "never_ban"),
        ]
        .into_iter()
        .enumerate()
        {
            let head = format!(
                "{}public_url = \"https://192.0.2.1:8443\"\n[crowdsec]\nurl = \"{}\"\nmachine_id = \"m\"\npassword = \"p\"\n",
                base(),
                url
            );
            let on = if extra.starts_with("enabled") {
                ""
            } else {
                "enabled = true\n"
            };
            let c = Config::parse(&format!("{}{}{}\n", head, on, extra)).unwrap();
            let (st, note) = run(&c, &format!("i{}", i), ip, &nothing);
            assert_eq!(st, "skipped");
            assert!(note.contains(why), "{}", note);
        }
        // Our own server's address, known only from `public_url`.
        let (st, note) = run(&r.c, "own", "192.0.2.1", &nothing);
        assert_eq!(st, "skipped");
        assert!(note.contains("the address of 192.0.2.1"), "{}", note);
        // An operator has signed in from there meanwhile.
        let (st, note) = run(&r.c, "op", "203.0.113.4", &|| {
            let ip = "203.0.113.4".parse().unwrap();
            r.s.tx(|tx| saw(tx, ip, "operator", "alice", now()))
                .unwrap();
        });
        assert_eq!(st, "skipped");
        assert!(note.contains("operator alice"), "{}", note);
        // It waited longer than the ban would have lasted.
        let (st, note) = run(&r.c, "old", "203.0.113.5", &|| {
            r.s.tx(|tx| tx.exec("UPDATE ip_bans SET created_ts = created_ts - 14400", p![]))
                .unwrap();
        });
        assert_eq!(st, "failed");
        assert!(note.contains("given up"), "{}", note);
        // Time is up: sent now, it could undo an unban that follows.
        send(&r.s, &r.c, &incident("slow", "web-01", "203.0.113.6"));
        let t = now() * 1000 + 3_600_000;
        let j = r.s.tx(|tx| claim(tx, t, t, 1)).unwrap().remove(0);
        let s = execute(&r.client, &r.c, &r.s, &j, Duration::from_secs(20));
        assert_eq!(s.status, "pending");
        assert!(s.note.contains("too long"), "{}", s.note);
        assert_eq!(r.posts(), 0);
    })
    .await
}

/// Two servers work on one queue: every address is sent once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_servers_do_not_send_the_same_ban() {
    let r = Arc::new(Rig::new("max_per_hour = 100").await);
    let r2 = r.clone();
    tokio::task::spawn_blocking(move || {
        for i in 0..12 {
            let ip = format!("203.0.113.{}", i + 1);
            send(&r2.s, &r2.c, &incident(&format!("i{}", i), "web-01", &ip));
        }
    })
    .await
    .unwrap();
    let mut servers = Vec::new();
    for _ in 0..2 {
        let r = r.clone();
        servers.push(tokio::task::spawn_blocking(move || {
            // (Each has its own token.)
            let client = Client::new(&r.c.crowdsec).unwrap();
            let mut n = 0;
            loop {
                let t = now() * 1000 + 1000;
                let jobs = r.s.tx(|tx| claim(tx, t, t + 120_000, 1)).unwrap();
                let Some(j) = jobs.first() else {
                    return n;
                };
                let s = execute(&client, &r.c, &r.s, j, LEASE);
                assert!(r.s.tx(|tx| finish(tx, j, &s, 0, now())).unwrap());
                n += 1;
            }
        }));
    }
    let mut done = 0;
    for s in servers {
        done += s.await.unwrap();
    }
    assert_eq!(done, 12);
    let seen = seen(&r.lapi);
    let mut active = seen.active.clone();
    active.sort();
    active.dedup();
    assert_eq!((seen.posts, seen.active.len(), active.len()), (12, 12, 12));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_test_command_bans_nothing() {
    with_rig("", |r| {
        let text = check(&r.c).unwrap();
        assert!(
            text.contains("signed in") && text.contains("respected"),
            "{}",
            text
        );
        r.answer("GET /v1/allowlists/check/192.0.2.1", 404, "");
        assert!(check(&r.c).unwrap().contains("1.6.6"));
        r.answer("POST /v1/watchers/login", 401, "");
        assert!(check(&r.c).unwrap_err().contains("machine_id"));
        assert_eq!(r.posts(), 0);
    })
    .await
}

#[test]
fn go_durations() {
    for (s, want) in [
        ("3h59m58.123456789s", Some(14_398)),
        ("1m0s", Some(60)),
        ("59.9s", Some(59)),
        ("12ms", Some(0)),
        ("-5s", None),
        ("", Some(0)),
        ("junk", None),
        ("1.2.3s", None),
    ] {
        assert_eq!(go_secs(s), want, "{}", s);
    }
}

#[test]
fn names_that_must_stay_reachable() {
    let c = Config::parse(&format!(
        "{}public_url = \"https://tripvex.example.com\"\ndatabase_url = \"postgres://u:p%40x@db1.example.com:5432,db2.example.com/tripvex?sslmode=require\"\n[[notifier]]\ntype = \"pagerduty\"\nrouting_key = \"k\"\n[[directory]]\ntype = \"entra\"\ntenant_id = \"t\"\nclient_id = \"c\"\nclient_secret = \"s\"\n[[notifier]]\ntype = \"webhook\"\nurl = \"https://ldap.example.com/x\"\n[[notifier]]\ntype = \"webhook\"\nname = \"off\"\nenabled = false\nurl = \"https://off.example.com/x\"\n[[directory]]\ntype = \"active_directory\"\nurl = \"ldaps://dc.example.com:636\"\nbind_dn = \"x\"\nbind_password = \"x\"\nbase_dn = \"x\"\n[crowdsec]\nenabled = true\nurl = \"https://lapi.example.com:8080\"\nmachine_id = \"m\"\npassword = \"p\"\n",
        base()
    ))
    .unwrap();
    let hosts: Vec<String> = own_hosts(&c).into_iter().map(|(h, _)| h).collect();
    assert_eq!(
        hosts,
        [
            "db1.example.com",
            "db2.example.com",
            "dc.example.com",
            "events.pagerduty.com",
            "graph.microsoft.com",
            "lapi.example.com",
            "ldap.example.com",
            "login.microsoftonline.com",
            "tripvex.example.com"
        ]
    );
}
