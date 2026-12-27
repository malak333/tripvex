//! Tripvex server: receives agent alerts, stores them, groups them across
//! hosts, and notifies downstream services (PagerDuty, Alertmanager, Slack,
//! ...). It can also lock compromised accounts in the organisation's
//! identity providers and catch stolen decoy credentials being used.

mod admin;
mod agentkeys;
mod ai;
mod app;
mod audit;
mod auth;
mod brake;
mod canary;
mod clip;
mod commands;
mod config;
mod correlate;
mod db;
mod directory;
mod intake;
mod migrations;
mod notify;
mod outbox;
mod pipeline;
mod stats;
mod store;
mod util;
mod worker;

use config::Config;
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use tripvex_common::{AgentInfo, Envelope, Finding, Phase, Severity};

const DEFAULT_CONFIG: &str = "/etc/tripvex/server.toml";

const USAGE: &str = "tripvex-server - Tripvex alert collection server

USAGE:
    tripvex-server <COMMAND> [ARGS] [--config <path>]

COMMANDS:
    run                     Start the server
    check-config            Validate the configuration file and exit
    migrate                 Apply database schema migrations and exit
    test-notify             Send a clearly labelled test alert through every notifier
    gen-token               Print a new random token (agent_tokens, audit_key, ...)
    api-key create --name <name> --role <viewer|responder|auditor|admin> [--expires-days <n>]
    api-key list
    api-key revoke <id>
    agent-key reset <agent id>   Invalidate an agent's key so it can enroll again
    agent pending           List enrollments waiting for approval (enrollment = approval)
    agent approve <agent id> [--request <id>]   Let the installation that asked have its key
    agent reject <agent id> [--request <id>]    Turn a pending enrollment away
    audit accept-start      Accept where the log starts (after an older server
                            pruned it during an upgrade); recorded in the log
    audit verify            Re-compute the audit log's hash chain
    audit export [--after <seq>]   Print audit entries as JSON lines
    report false-alarms [--days <n>]   Print the false-alarm report (JSON)
    backup --to <file>      Online copy of a SQLite database
    version                 Print the version
    help                    Show this help

OPTIONS:
    --config <path>   Configuration file (default: /etc/tripvex/server.toml)
";

struct Args {
    command: Vec<String>,
    config: PathBuf,
    flags: std::collections::HashMap<String, String>,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        command: Vec::new(),
        config: PathBuf::from(DEFAULT_CONFIG),
        flags: Default::default(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" | "-c" => {
                a.config = PathBuf::from(it.next().ok_or("--config needs a path")?)
            }
            "-h" | "--help" => a.command = vec!["help".into()],
            "-V" | "--version" => a.command = vec!["version".into()],
            s if s.starts_with("--config=") => a.config = PathBuf::from(&s["--config=".len()..]),
            "--name" | "--role" | "--expires-days" | "--after" | "--days" | "--to"
            | "--request" => {
                let v = it.next().ok_or_else(|| format!("{} needs a value", arg))?;
                a.flags.insert(arg.trim_start_matches('-').to_string(), v);
            }
            s if s.starts_with('-') => return Err(format!("unknown option '{}'", s)),
            s => a.command.push(s.to_string()),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => return usage_error(&e),
    };
    let cmd: Vec<&str> = args.command.iter().map(String::as_str).collect();
    let result = match cmd.as_slice() {
        [] | ["help"] => {
            print!("{}", USAGE);
            Ok(())
        }
        ["version"] => {
            println!("tripvex-server {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["gen-token"] => util::random_token().map(|t| println!("{}", t)),
        ["check-config"] => Config::load(&args.config).map(|c| {
            println!(
                "{}: ok ({} agent token(s), database {}, {} notifier(s): {}, {} director(ies){})",
                args.config.display(),
                c.server.agent_tokens.len(),
                c.location().redacted(),
                c.notifiers.len(),
                c.notifiers
                    .iter()
                    .map(|n| n.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                c.directories.len(),
                if c.canary.domain.is_empty() {
                    String::new()
                } else {
                    format!(", canary domain {}", c.canary.domain)
                }
            )
        }),
        ["migrate"] => Config::load(&args.config).and_then(|c| {
            let s = open_store(&c)?;
            println!("database schema at version {}", migrations::version(&s)?);
            Ok(())
        }),
        ["run"] => Config::load(&args.config).and_then(|c| runtime()?.block_on(run(c))),
        ["test-notify"] => {
            Config::load(&args.config).and_then(|c| runtime()?.block_on(test_notify(c)))
        }
        ["api-key", rest @ ..] => Config::load(&args.config).and_then(|c| api_key(&c, rest, &args)),
        ["agent-key", "reset", id] => Config::load(&args.config).and_then(|c| {
            let s = open_store(&c)?;
            let key = c.server.audit_key.as_deref().map(str::as_bytes);
            let now = tripvex_common::now();
            let actor = cli_actor();
            let found = s.tx(|tx| {
                let f = agentkeys::reset(tx, id, now)?;
                if f {
                    audit::append(
                        tx,
                        key,
                        &audit::Entry::new(&actor, "cli", "agent.key_reset", id),
                        now,
                    )?;
                }
                Ok(f)
            })?;
            if found {
                println!(
                    "reset the key of {}: it must enroll again (servers notice within 30 seconds)",
                    id
                );
                Ok(())
            } else {
                Err(format!("no enrolled agent {}", id))
            }
        }),
        ["agent", rest @ ..] => Config::load(&args.config).and_then(|c| agent_cmd(&c, rest, &args)),
        ["audit", rest @ ..] => Config::load(&args.config).and_then(|c| audit_cmd(&c, rest, &args)),
        ["report", "false-alarms"] => Config::load(&args.config).and_then(|c| {
            let days: u64 = args
                .flags
                .get("days")
                .map_or(Ok(90), |d| d.parse())
                .map_err(|_| "--days must be a number")?;
            let s = open_store(&c)?;
            let v = s.tx(|tx| stats::report(tx, tripvex_common::now(), days))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?
            );
            Ok(())
        }),
        ["backup"] => Config::load(&args.config).and_then(|c| {
            let to = args.flags.get("to").ok_or("backup needs --to <file>")?;
            open_store(&c)?.backup_to(std::path::Path::new(to))?;
            println!("backup written to {}", to);
            Ok(())
        }),
        _ => return usage_error(&format!("unknown command '{}'", args.command.join(" "))),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::FAILURE
        }
    }
}

fn usage_error(msg: &str) -> ExitCode {
    eprintln!("error: {}\n\n{}", msg, USAGE);
    ExitCode::from(2)
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start runtime: {}", e))
}

fn open_store(c: &Config) -> Result<store::Store, String> {
    store::Store::open(
        &c.location(),
        &store::Options {
            pool_size: c.server.db_pool_size.min(4),
            ca_file: c.server.db_ca_file.clone(),
        },
    )
}

/// Who ran a CLI command, for the audit log.
fn cli_actor() -> String {
    let user = std::env::var("SUDO_USER")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown".into());
    format!("cli:{}", user)
}

fn api_key(c: &Config, rest: &[&str], args: &Args) -> Result<(), String> {
    let s = open_store(c)?;
    let key = c.server.audit_key.as_deref().map(str::as_bytes);
    let now = tripvex_common::now();
    match rest {
        ["create"] => {
            let name = args
                .flags
                .get("name")
                .ok_or("api-key create needs --name")?;
            let role = auth::Role::parse(
                args.flags
                    .get("role")
                    .ok_or("api-key create needs --role")?,
            )?;
            let days: u64 = args
                .flags
                .get("expires-days")
                .map_or(Ok(0), |d| d.parse())
                .map_err(|_| "--expires-days must be a number")?;
            let expires = if days == 0 { 0 } else { now + days * 86_400 };
            let actor = cli_actor();
            let (id, token) = s.tx(|tx| {
                let (id, token) = auth::create_key(tx, name, role, &actor, expires, now)?;
                audit::append(
                    tx,
                    key,
                    &audit::Entry::new(&actor, "cli", "apikey.create", &id).details(
                        json!({ "name": name, "role": role.as_str(), "expires_ts": expires }),
                    ),
                    now,
                )?;
                Ok((id, token))
            })?;
            eprintln!(
                "created key {} ({}, role {}). The token is shown only once:",
                id,
                name,
                role.as_str()
            );
            println!("{}", token);
            Ok(())
        }
        ["list"] => {
            for k in s.tx(auth::list_keys)? {
                println!(
                    "{}  {:<10} {:<24} {}{}",
                    k["id"].as_str().unwrap_or(""),
                    k["role"].as_str().unwrap_or(""),
                    k["name"].as_str().unwrap_or(""),
                    if k["active"].as_bool().unwrap_or(false) {
                        "active"
                    } else {
                        "revoked"
                    },
                    match k["last_used_ts"].as_u64() {
                        Some(t) if t > 0 => format!(", last used {}", util::rfc3339(t)),
                        _ => String::new(),
                    }
                );
            }
            Ok(())
        }
        ["revoke", id] => {
            let actor = cli_actor();
            let r = s.tx(|tx| {
                let r = auth::revoke(tx, id, now)?;
                if let Some(name) = &r {
                    audit::append(
                        tx,
                        key,
                        &audit::Entry::new(&actor, "cli", "apikey.revoke", id)
                            .details(json!({ "name": name })),
                        now,
                    )?;
                }
                Ok(r)
            })?;
            match r {
                Some(name) => {
                    println!("revoked {} ({})", id, name);
                    Ok(())
                }
                None => Err(format!("no active key {}", id)),
            }
        }
        _ => Err(
            "usage: api-key create --name <n> --role <r> | api-key list | api-key revoke <id>"
                .into(),
        ),
    }
}

fn agent_cmd(c: &Config, rest: &[&str], args: &Args) -> Result<(), String> {
    let s = open_store(c)?;
    let key = c.server.audit_key.as_deref().map(str::as_bytes);
    let request = args.flags.get("request").cloned();
    let now = tripvex_common::now();
    let actor = cli_actor();
    match rest {
        ["pending"] => {
            let rows = s.tx(|tx| agentkeys::pending(tx, now))?;
            if c.server.enrollment != "approval" {
                eprintln!("note: enrollment = \"{}\": agents are not waiting for approval", c.server.enrollment);
            }
            if rows.is_empty() {
                println!("no enrollments waiting");
            }
            for r in rows {
                println!(
                    "{:<24} request {}  {:<24} {:<10} from {:<15} first {}, last {}{}",
                    r.agent_id,
                    r.request,
                    r.hostname,
                    r.os,
                    r.ip,
                    util::rfc3339(r.first_ts as u64),
                    util::rfc3339(r.last_ts as u64),
                    if r.has_key { "  (has a key: reset it first)" } else { "" }
                );
            }
            Ok(())
        }
        ["approve", id] => {
            let (generation, req) = s.tx(|tx| {
                let r = agentkeys::approve(tx, id, request.as_deref(), now)?;
                audit::append(
                    tx,
                    key,
                    &audit::Entry::new(&actor, "cli", "agent.enroll_approved", id)
                        .details(serde_json::json!({ "request": r.1, "generation": r.0 })),
                    now,
                )?;
                Ok(r)
            })?;
            println!(
                "approved {} (request {}, key generation {}): it receives its key the next time it asks (within ten minutes)",
                id, req, generation
            );
            Ok(())
        }
        ["reject", id] => {
            let n = s.tx(|tx| {
                let n = agentkeys::reject(tx, id, request.as_deref())?;
                if n > 0 {
                    audit::append(
                        tx,
                        key,
                        &audit::Entry::new(&actor, "cli", "agent.enroll_rejected", id)
                            .details(serde_json::json!({ "request": request, "removed": n })),
                        now,
                    )?;
                }
                Ok(n)
            })?;
            if n == 0 {
                return Err(format!("no pending enrollment for {}", id));
            }
            println!("removed {} pending enrollment(s) of {}", n, id);
            Ok(())
        }
        _ => Err("usage: agent pending | agent approve <id> [--request <id>] | agent reject <id> [--request <id>]".into()),
    }
}

fn audit_cmd(c: &Config, rest: &[&str], args: &Args) -> Result<(), String> {
    let s = open_store(c)?;
    let key = c.server.audit_key.as_deref().map(str::as_bytes);
    match rest {
        ["verify"] => {
            let v = audit::verify_store(&s, key)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&v.to_json()).map_err(|e| e.to_string())?
            );
            if v.ok() {
                Ok(())
            } else {
                Err("the audit log does not verify".into())
            }
        }
        ["export"] => {
            let mut after: i64 = args
                .flags
                .get("after")
                .map_or(Ok(0), |a| a.parse())
                .map_err(|_| "--after must be a number")?;
            loop {
                let f = audit::Filter {
                    after_seq: after,
                    limit: 5000,
                    ..Default::default()
                };
                let rows = s.tx(|tx| audit::list(tx, &f))?;
                if rows.is_empty() {
                    return Ok(());
                }
                for r in &rows {
                    println!("{}", r);
                    after = r["seq"].as_i64().unwrap_or(after);
                }
            }
        }
        ["accept-start"] => {
            let now = tripvex_common::now();
            let seq = s.tx(|tx| audit::accept_start(tx, key, now))?;
            println!(
                "the audit log now starts at entry {}; this was recorded in it",
                seq
            );
            Ok(())
        }
        _ => Err("usage: audit verify | audit accept-start | audit export [--after <seq>]".into()),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => ctrl_c.await,
        }
    }
    #[cfg(not(unix))]
    ctrl_c.await;
    util::sd_notify("STOPPING=1");
    info!("shutdown signal received, finishing in-flight requests");
}

async fn run(cfg: Config) -> Result<(), String> {
    util::set_json_logs(cfg.server.log_format == "json");
    tripvex_common::tls::install_default_provider();
    let addr = cfg.listen_addr()?;
    let tls = cfg.tls().map(|(c, k)| (c.to_string(), k.to_string()));
    let state = tokio::task::spawn_blocking(move || app::AppState::new(cfg))
        .await
        .map_err(|e| e.to_string())??;
    info!(
        "tripvex-server {} starting: database {} (schema v{}), {} notifier(s), {} director(ies), agents offline after {}s",
        env!("CARGO_PKG_VERSION"),
        state.cfg.location().redacted(),
        migrations::LATEST,
        state.cfg.notifiers.iter().filter(|n| n.enabled).count(),
        state.cfg.directories.iter().filter(|d| d.enabled).count(),
        state.cfg.server.offline_after_secs
    );
    if state.cfg.notifiers.iter().all(|n| !n.enabled) {
        warn!("no notifier is enabled: incidents will be stored but nobody will be told");
    }
    if state.cfg.server.admin_token.is_empty() {
        info!("break-glass admin_token is disabled; sign in with API keys (tripvex-server api-key create)");
    }
    if state.cfg.server.audit_key.is_none() {
        warn!("server.audit_key is not set: the audit chain uses plain SHA-256; set a key so database access alone cannot forge it");
    }
    for d in state.cfg.directories.iter().filter(|d| d.dry_run) {
        warn!(
            "directory {} is in dry-run mode: accounts will not really be disabled",
            d.name
        );
    }
    state
        .audit(
            audit::Entry::system("server.start", env!("CARGO_PKG_VERSION")).details(json!({
                "database": state.cfg.location().redacted(),
            })),
        )
        .await;
    worker::spawn_all(state.clone());
    if let Some(every) = util::watchdog_interval() {
        let s = state.clone();
        tokio::spawn(async move {
            loop {
                // Only report healthy while the database answers.
                let store = s.store.clone();
                if let Ok(Ok(())) = tokio::task::spawn_blocking(move || store.ping()).await {
                    util::sd_notify("WATCHDOG=1");
                }
                tokio::time::sleep(every).await;
            }
        });
    }
    let router = app::router(state.clone());
    let service = router.into_make_service_with_connect_info::<SocketAddr>();

    match tls {
        Some((cert, key)) => {
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key)
                .await
                .map_err(|e| format!("cannot load TLS certificate/key: {}", e))?;
            let handle = axum_server::Handle::new();
            let h = handle.clone();
            tokio::spawn(async move {
                shutdown_signal().await;
                h.graceful_shutdown(Some(Duration::from_secs(10)));
            });
            // Reload the certificate hourly so renewals (certbot, cert-manager)
            // take effect without a restart.
            let reload = tls.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    if let Err(e) = reload.reload_from_pem_file(&cert, &key).await {
                        warn!("TLS certificate reload failed: {}", e);
                    }
                }
            });
            info!("listening on https://{}", addr);
            util::sd_notify("READY=1");
            axum_server::bind_rustls(addr, tls)
                .handle(handle)
                .serve(service)
                .await
                .map_err(|e| format!("server error: {}", e))?;
        }
        None => {
            warn!("TLS is not configured: serving plain HTTP. Set tls_cert/tls_key or put a TLS reverse proxy in front; agent tokens and alerts are otherwise sent in clear text");
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| format!("cannot listen on {}: {}", addr, e))?;
            info!("listening on http://{}", addr);
            util::sd_notify("READY=1");
            // Graceful, but bounded: a stalled client must not hold the
            // server past systemd's stop timeout.
            let (tx, rx) = tokio::sync::watch::channel(false);
            tokio::spawn(async move {
                shutdown_signal().await;
                let _ = tx.send(true);
            });
            let mut stop = rx.clone();
            let mut deadline = rx;
            let serve = axum::serve(listener, service).with_graceful_shutdown(async move {
                let _ = stop.wait_for(|v| *v).await;
            });
            tokio::select! {
                r = serve => r.map_err(|e| format!("server error: {}", e))?,
                _ = async {
                    let _ = deadline.wait_for(|v| *v).await;
                    tokio::time::sleep(Duration::from_secs(10)).await;
                } => warn!("connections still open 10s after the stop signal; stopping anyway"),
            }
        }
    }
    // Write what is still buffered before exiting.
    worker::flush_heartbeats(&state).await;
    state
        .audit(audit::Entry::system(
            "server.stop",
            env!("CARGO_PKG_VERSION"),
        ))
        .await;
    info!("stopped");
    Ok(())
}

async fn test_notify(cfg: Config) -> Result<(), String> {
    if cfg.notifiers.is_empty() {
        return Err("no [[notifier]] entries are configured".into());
    }
    let http = tripvex_common::http::HttpClient::new(None, Duration::from_secs(15))?;
    let now = tripvex_common::now();
    let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "tripvex-server".into());
    let finding = Finding::new("test.alert", Severity::Critical, "Tripvex notifier test")
        .detail("This is a test sent by `tripvex-server test-notify`. No action is required.")
        .ev("sent_at", util::rfc3339(now));
    let env = Envelope {
        incident_id: format!("test-{}", &util::random_token()?[..16]),
        phase: Phase::Detected,
        seq: 1,
        ts: now,
        agent: AgentInfo {
            id: "tripvex-server".into(),
            hostname: host,
            os: std::env::consts::OS.into(),
            ..Default::default()
        },
        severity: Severity::Critical,
        summary: "Tripvex notifier test".into(),
        findings: vec![finding],
        context: None,
        action: None,
        test: true,
    };
    let mut failed = 0;
    for n in &cfg.notifiers {
        if !n.enabled {
            println!("{:<24} skipped (disabled)", n.name);
            continue;
        }
        let out = notify::build(n, &env, cfg.server.public_url.as_deref());
        let client = http.clone();
        let res = match out {
            Ok(o) => tokio::task::spawn_blocking(move || notify::send(&client, &o))
                .await
                .unwrap_or_else(|e| Err(format!("send task failed: {}", e).into()))
                .map_err(|f| f.error),
            Err(e) => Err(e),
        };
        match res {
            Ok(()) => println!("{:<24} ok", n.name),
            Err(e) => {
                failed += 1;
                println!("{:<24} FAILED: {}", n.name, e);
            }
        }
    }
    if failed > 0 {
        return Err(format!("{} notifier(s) failed", failed));
    }
    Ok(())
}
