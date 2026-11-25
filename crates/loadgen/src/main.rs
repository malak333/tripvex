//! Load generator for the Tripvex server.
//!
//! Simulates a fleet: `--agents N` agents heartbeating every
//! `--heartbeat-secs` (so N / heartbeat-secs requests per second), plus
//! `--incidents` incidents per second, each three signed calls, for
//! `--secs` seconds. Every request opens a new connection, as real agents
//! do. Prints achieved rates, latency percentiles and errors.
//!
//!   tripvex-loadgen --url http://127.0.0.1:8443 --token <agent token> \
//!       --agents 100000 --heartbeat-secs 60 --incidents 5 --secs 60
//!
//! The server must accept the shared token for unknown agents
//! (agent_auth = "mixed" or "shared").

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tripvex_common::http::HttpClient;
use tripvex_common::sign;

struct Args {
    url: String,
    token: String,
    agents: u64,
    heartbeat_secs: f64,
    incidents: f64,
    secs: u64,
    threads: usize,
}

fn parse() -> Result<Args, String> {
    let mut a = Args {
        url: "http://127.0.0.1:8443".into(),
        token: String::new(),
        agents: 10_000,
        heartbeat_secs: 60.0,
        incidents: 1.0,
        secs: 30,
        threads: 64,
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let v = it.next().ok_or_else(|| format!("{} needs a value", k))?;
        let num = |v: &str| v.parse::<f64>().map_err(|_| format!("{}: not a number", k));
        match k.as_str() {
            "--url" => a.url = v,
            "--token" => a.token = v,
            "--agents" => a.agents = num(&v)? as u64,
            "--heartbeat-secs" => a.heartbeat_secs = num(&v)?,
            "--incidents" => a.incidents = num(&v)?,
            "--secs" => a.secs = num(&v)? as u64,
            "--threads" => a.threads = num(&v)? as usize,
            _ => return Err(format!("unknown option {}", k)),
        }
    }
    if a.token.is_empty() {
        return Err("--token is required".into());
    }
    Ok(a)
}

#[derive(Default)]
struct Stats {
    lat_us: Mutex<Vec<u64>>,
    ok: AtomicU64,
    errors: AtomicU64,
    status: Mutex<std::collections::BTreeMap<String, u64>>,
}

fn post(client: &HttpClient, url: &str, token: &str, body: &[u8], stats: &Stats) {
    let ts = tripvex_common::now();
    let headers = vec![
        ("Authorization".to_string(), format!("Bearer {}", token)),
        (sign::HDR_TIMESTAMP.to_string(), ts.to_string()),
        (sign::HDR_SIGNATURE.to_string(), sign::sign(token, ts, body)),
    ];
    let t = Instant::now();
    let r = client.post_json(url, &headers, body);
    let us = t.elapsed().as_micros() as u64;
    stats.lat_us.lock().unwrap().push(us);
    let key = match r {
        Ok(r) if r.ok() => {
            stats.ok.fetch_add(1, Ordering::Relaxed);
            return;
        }
        Ok(r) => format!("http {}", r.status),
        Err(e) => e.split(':').next().unwrap_or("error").to_string(),
    };
    stats.errors.fetch_add(1, Ordering::Relaxed);
    *stats.status.lock().unwrap().entry(key).or_default() += 1;
}

fn agent(i: u64) -> serde_json::Value {
    serde_json::json!({"id": format!("load-{:06}", i), "hostname": format!("load-{:06}.example.com", i), "os": "linux", "version": "loadgen"})
}

fn main() {
    let a = match parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {}", e);
            std::process::exit(2);
        }
    };
    let hb_rate = a.agents as f64 / a.heartbeat_secs;
    println!(
        "target: {:.0} heartbeats/s ({} agents every {}s) + {} incidents/s ({:.0} calls/s), {} threads, {}s",
        hb_rate, a.agents, a.heartbeat_secs, a.incidents, a.incidents * 3.0, a.threads, a.secs
    );
    let stats = Arc::new(Stats::default());
    let stop = Arc::new(AtomicBool::new(false));
    let next_agent = Arc::new(AtomicU64::new(0));
    let next_incident = Arc::new(AtomicU64::new(0));
    let client = HttpClient::new(None, Duration::from_secs(10)).expect("client");
    let started = Instant::now();
    let mut handles = Vec::new();
    let total_rate = hb_rate + a.incidents;
    for _ in 0..a.threads {
        let (stats, stop, client) = (stats.clone(), stop.clone(), client.clone());
        let (next_agent, next_incident) = (next_agent.clone(), next_incident.clone());
        let (url, token, agents, incidents) =
            (a.url.clone(), a.token.clone(), a.agents, a.incidents);
        let per_thread = total_rate / a.threads as f64;
        handles.push(std::thread::spawn(move || {
            let gap = Duration::from_secs_f64(1.0 / per_thread.max(0.001));
            let mut due = Instant::now();
            while !stop.load(Ordering::Relaxed) {
                // Pick heartbeat or incident in proportion to their rates.
                let n = next_agent.fetch_add(1, Ordering::Relaxed);
                let is_incident = incidents > 0.0 && (n as f64 * incidents / total_rate).fract() < incidents / total_rate;
                if is_incident {
                    let k = next_incident.fetch_add(1, Ordering::Relaxed);
                    let ag = agent(k % agents.max(1));
                    let id = format!("load-inc-{:010}-{}", k, std::process::id());
                    for (seq, phase) in [(1, "detected"), (2, "evidence"), (3, "action")] {
                        let body = serde_json::json!({
                            "incident_id": id, "phase": phase, "seq": seq, "ts": tripvex_common::now(), "agent": ag,
                            "severity": "high", "summary": "load test finding",
                            "findings": [{"rule": "load.test", "severity": "high", "title": "load test finding",
                                          "key": format!("load|{}", k % 500), "ts": tripvex_common::now(),
                                          "evidence": {"source": format!("198.51.100.{}", k % 200)}}],
                            "action": {"response": "alert", "reason": "load test"}, "test": false
                        });
                        post(&client, &format!("{}/api/v1/events", url), &token, body.to_string().as_bytes(), &stats);
                    }
                } else {
                    let body = serde_json::json!({
                        "agent": agent(n % agents.max(1)), "ts": tripvex_common::now(), "uptime_secs": 1,
                        "response": "isolate", "stopping": false
                    });
                    post(&client, &format!("{}/api/v1/heartbeat", url), &token, body.to_string().as_bytes(), &stats);
                }
                due += gap;
                let now = Instant::now();
                if due > now {
                    std::thread::sleep(due - now);
                } else if now - due > Duration::from_secs(2) {
                    // Falling behind: do not build an unbounded backlog.
                    due = now;
                }
            }
        }));
    }
    std::thread::sleep(Duration::from_secs(a.secs));
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }
    let secs = started.elapsed().as_secs_f64();
    let mut lat = stats.lat_us.lock().unwrap().clone();
    lat.sort_unstable();
    let pct = |p: f64| {
        lat.get(((lat.len() as f64 * p) as usize).min(lat.len().saturating_sub(1)))
            .copied()
            .unwrap_or(0) as f64
            / 1000.0
    };
    let ok = stats.ok.load(Ordering::Relaxed);
    let err = stats.errors.load(Ordering::Relaxed);
    println!(
        "done: {} requests in {:.1}s = {:.0} req/s ({} ok, {} errors)",
        ok + err,
        secs,
        (ok + err) as f64 / secs,
        ok,
        err
    );
    println!(
        "latency ms: p50 {:.1}  p95 {:.1}  p99 {:.1}  max {:.1}",
        pct(0.50),
        pct(0.95),
        pct(0.99),
        pct(1.0)
    );
    for (k, v) in stats.status.lock().unwrap().iter() {
        println!("  error {}: {}", k, v);
    }
    if err > 0 && err * 100 > ok {
        std::process::exit(1);
    }
}
