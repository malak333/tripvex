//! Excubitor server: receives agent alerts, stores them, and notifies
//! downstream services (PagerDuty, Alertmanager, Slack, ...).

mod app;
mod config;
mod db;
mod notify;
mod util;

use config::Config;
use excubitor_common::{AgentInfo, Envelope, Finding, Phase, Severity};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const DEFAULT_CONFIG: &str = "/etc/excubitor/server.toml";

const USAGE: &str = "excubitor-server - Excubitor alert collection server

USAGE:
    excubitor-server <COMMAND> [--config <path>]

COMMANDS:
    run            Start the server
    check-config   Validate the configuration file and exit
    test-notify    Send a clearly labelled test alert through every notifier
    gen-token      Print a new random token (for agent_tokens / admin_token)
    version        Print the version
    help           Show this help

OPTIONS:
    --config <path>   Configuration file (default: /etc/excubitor/server.toml)
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut command = None;
    let mut config = PathBuf::from(DEFAULT_CONFIG);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--config" | "-c" => match it.next() {
                Some(p) => config = PathBuf::from(p),
                None => return usage_error("--config needs a path"),
            },
            "-h" | "--help" => command = Some("help".to_string()),
            "-V" | "--version" => command = Some("version".to_string()),
            s if s.starts_with("--config=") => config = PathBuf::from(&s["--config=".len()..]),
            s if s.starts_with('-') => return usage_error(&format!("unknown option '{}'", s)),
            s if command.is_none() => command = Some(s.to_string()),
            s => return usage_error(&format!("unexpected argument '{}'", s)),
        }
    }
    let result = match command.as_deref() {
        None | Some("help") => {
            print!("{}", USAGE);
            Ok(())
        }
        Some("version") => {
            println!("excubitor-server {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("gen-token") => util::random_token().map(|t| println!("{}", t)),
        Some("check-config") => Config::load(&config).map(|c| {
            println!(
                "{}: ok ({} agent token(s), {} notifier(s): {})",
                config.display(),
                c.server.agent_tokens.len(),
                c.notifiers.len(),
                c.notifiers
                    .iter()
                    .map(|n| n.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }),
        Some("run") => Config::load(&config).and_then(|c| runtime()?.block_on(run(c))),
        Some("test-notify") => {
            Config::load(&config).and_then(|c| runtime()?.block_on(test_notify(c)))
        }
        Some(other) => return usage_error(&format!("unknown command '{}'", other)),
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
    info!("shutdown signal received, finishing in-flight requests");
}

async fn run(cfg: Config) -> Result<(), String> {
    let addr = cfg.listen_addr()?;
    let tls = cfg.tls().map(|(c, k)| (c.to_string(), k.to_string()));
    let state = app::AppState::new(cfg)?;
    info!(
        "excubitor-server {} starting: db {}, {} notifier(s), agents considered offline after {}s",
        env!("CARGO_PKG_VERSION"),
        state.cfg.server.db_path,
        state.cfg.notifiers.iter().filter(|n| n.enabled).count(),
        state.cfg.server.offline_after_secs
    );
    if state.cfg.notifiers.iter().all(|n| !n.enabled) {
        warn!("no notifier is enabled: incidents will be stored but nobody will be told");
    }
    app::spawn_background(state.clone());
    let router = app::router(state);

    match tls {
        Some((cert, key)) => {
            // Explicitly select ring so no other crypto provider is needed.
            let _ = rustls::crypto::ring::default_provider().install_default();
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key)
                .await
                .map_err(|e| format!("cannot load TLS certificate/key: {}", e))?;
            let handle = axum_server::Handle::new();
            let h = handle.clone();
            tokio::spawn(async move {
                shutdown_signal().await;
                h.graceful_shutdown(Some(Duration::from_secs(10)));
            });
            info!("listening on https://{}", addr);
            axum_server::bind_rustls(addr, tls)
                .handle(handle)
                .serve(router.into_make_service())
                .await
                .map_err(|e| format!("server error: {}", e))?;
        }
        None => {
            warn!("TLS is not configured: serving plain HTTP. Set tls_cert/tls_key or put a TLS reverse proxy in front; agent tokens and alerts are otherwise sent in clear text");
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| format!("cannot listen on {}: {}", addr, e))?;
            info!("listening on http://{}", addr);
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown_signal())
                .await
                .map_err(|e| format!("server error: {}", e))?;
        }
    }
    info!("stopped");
    Ok(())
}

async fn test_notify(cfg: Config) -> Result<(), String> {
    if cfg.notifiers.is_empty() {
        return Err("no [[notifier]] entries are configured".into());
    }
    let http = excubitor_common::http::HttpClient::new(None, Duration::from_secs(15))?;
    let now = excubitor_common::now();
    let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "excubitor-server".into());
    let finding = Finding::new("test.alert", Severity::Critical, "Excubitor notifier test")
        .detail("This is a test sent by `excubitor-server test-notify`. No action is required.")
        .ev("sent_at", util::rfc3339(now));
    let env = Envelope {
        incident_id: format!("test-{}", &util::random_token()?[..16]),
        phase: Phase::Detected,
        seq: 1,
        ts: now,
        agent: AgentInfo {
            id: "excubitor-server".into(),
            hostname: host,
            os: std::env::consts::OS.into(),
            ..Default::default()
        },
        severity: Severity::Critical,
        summary: "Excubitor notifier test".into(),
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
                .unwrap_or_else(|e| Err(format!("send task failed: {}", e))),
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
