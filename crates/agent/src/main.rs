//! Excubitor agent: watches a host for signs of a breach, reports each incident
//! to the Excubitor server in three API calls, then responds (alert only,
//! network isolation, or shutdown).

mod alert;
mod config;
mod detect;
mod install;
mod respond;
mod state;
mod util;

use alert::Dispatcher;
use config::Config;
use detect::Engine;
use excubitor_common::{Action, Envelope, Finding, Heartbeat, Phase, ResponseKind, Severity};
use state::State;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static STOP: AtomicBool = AtomicBool::new(false);

const USAGE: &str = "\
excubitor-agent - host breach detection and response

USAGE:
    excubitor-agent <command> [--config <path>]

COMMANDS:
    run             Monitor this host (what the installed service runs)
    check           Run one detection pass and print findings; sends nothing
    baseline        Forget the learned baseline and learn the current state
    test-alert      Send a test incident (3 API calls) to the server
    release         Undo network isolation applied by the agent
    install         Install the binary, a config, and a boot service.
                    One command:  install --server <url> --token <token>
                    (token may also come from the EXCUBITOR_TOKEN environment
                    variable; --config <path> installs that file instead)
    uninstall       Remove the boot service and installed binary
    default-config  Print an annotated example configuration
    version         Print the version

OPTIONS:
    -c, --config <path>   Configuration file
        --dry-run         With `run`: never isolate or shut down, only log it
        --server <url>    With `install`: the Excubitor server URL
        --token <token>   With `install`: the agent token
";

struct Args {
    command: String,
    config: Option<PathBuf>,
    dry_run: bool,
    server: Option<String>,
    token: Option<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let mut a = Args {
        command: String::new(),
        config: None,
        dry_run: false,
        server: None,
        token: std::env::var("EXCUBITOR_TOKEN")
            .ok()
            .filter(|t| !t.is_empty()),
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-c" | "--config" => {
                a.config = Some(PathBuf::from(it.next().ok_or("--config needs a path")?))
            }
            "--dry-run" => a.dry_run = true,
            "--server" => a.server = Some(it.next().ok_or("--server needs a URL")?),
            "--token" => a.token = Some(it.next().ok_or("--token needs a value")?),
            "-h" | "--help" => a.command = "help".into(),
            "-V" | "--version" => a.command = "version".into(),
            s if s.starts_with('-') => return Err(format!("unknown option '{}'", s)),
            s if a.command.is_empty() => a.command = s.to_string(),
            s => return Err(format!("unexpected argument '{}'", s)),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {}\n\n{}", e, USAGE);
            return ExitCode::from(2);
        }
    };
    let cfg_path = args
        .config
        .clone()
        .unwrap_or_else(config::default_config_path);
    let result = match args.command.as_str() {
        "run" => cmd_run(&cfg_path, args.dry_run),
        "check" => cmd_check(&cfg_path, args.config.is_some()),
        "baseline" => cmd_baseline(&cfg_path),
        "test-alert" => cmd_test_alert(&cfg_path),
        "release" => cmd_release(&cfg_path),
        "install" => install::install(
            args.config.as_deref(),
            args.server.as_deref(),
            args.token.as_deref(),
        ),
        "uninstall" => install::uninstall(),
        "default-config" => {
            print!("{}", config::EXAMPLE);
            Ok(())
        }
        "version" => {
            println!(
                "excubitor-agent {} ({}-{})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            Ok(())
        }
        "" | "help" => {
            print!("{}", USAGE);
            Ok(())
        }
        other => Err(format!("unknown command '{}'\n\n{}", other, USAGE)),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::FAILURE
        }
    }
}

fn prepare_state_dir(cfg: &Config) -> Result<(), String> {
    let dir = &cfg.agent.state_dir;
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("cannot create state dir {}: {}", dir.display(), e))?;
    util::restrict_permissions(dir);
    Ok(())
}

#[cfg(unix)]
fn install_signal_handlers() {
    extern "C" fn on_signal(_: libc::c_int) {
        STOP.store(true, Ordering::SeqCst);
    }
    // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
    unsafe {
        libc::signal(
            libc::SIGTERM,
            on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t,
        );
    }
}

#[cfg(not(unix))]
fn install_signal_handlers() {}

fn summarize(findings: &[Finding]) -> String {
    let top = findings
        .iter()
        .max_by_key(|f| f.severity)
        .map(|f| f.title.clone())
        .unwrap_or_default();
    if findings.len() > 1 {
        format!("{} (+{} more)", top, findings.len() - 1)
    } else {
        top
    }
}

/// Report one incident: exactly three API calls, then the response.
fn handle_incident(
    cfg: &Config,
    disp: &Dispatcher,
    engine: &mut Engine,
    findings: Vec<Finding>,
    startup: bool,
    test: bool,
) {
    let incident_id = alert::new_incident_id(&disp.agent.id);
    let severity = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Info);
    let summary = summarize(&findings);
    crate::warn!("INCIDENT {} [{}] {}", incident_id, severity, summary);
    // Decide first, and resolve the servers before anything can cut the
    // network, so every call can say what is being blocked.
    let situation = respond::Situation {
        now: excubitor_common::now(),
        last_response_ts: engine.state.last_response_ts,
        alert_only_until: respond::alert_only_until(cfg, engine.state.first_seen_ts),
        startup,
        test,
    };
    let mut action = respond::decide(cfg, situation, severity);
    let acting = action.response != ResponseKind::Alert;
    let keep = if action.response == ResponseKind::Isolate {
        disp.server_ips()
    } else {
        Vec::new()
    };
    let lock = if acting {
        respond::lock_candidates(cfg, &findings)
    } else {
        Vec::new()
    };
    action.blocked = respond::describe_blocked(&action, &keep, &lock);
    let mut findings = findings;
    if acting && !action.dry_run {
        if let Some(first) = findings.first_mut() {
            first.next_steps.push(match action.response {
                ResponseKind::Isolate => "When the host is clean, reconnect it and unlock accounts with `excubitor-agent release` on its console.".to_string(),
                _ => "The host is powered off. Investigate it offline or from a rescue environment before returning it to service.".to_string(),
            });
        }
    }
    let envelope = |phase: Phase, seq: u8| Envelope {
        incident_id: incident_id.clone(),
        phase,
        seq,
        ts: excubitor_common::now(),
        agent: disp.agent.clone(),
        severity,
        summary: summary.clone(),
        findings: findings.clone(),
        context: None,
        action: Some(action.clone()),
        test,
    };

    // Call 1: what happened, what is being blocked, what to check.
    disp.send_envelope(&envelope(Phase::Detected, 1));
    // Call 2: who is on the box and what is running.
    let mut evidence = envelope(Phase::Evidence, 2);
    evidence.context = Some(engine.context());
    disp.send_envelope(&evidence);
    // Call 3: the response, sent just before it is carried out.
    disp.send_envelope(&envelope(Phase::Action, 3));

    crate::warn!(
        "incident {} response: {} ({})",
        incident_id,
        action.response,
        action.reason
    );
    respond::execute(cfg, &mut engine.state, &action, &keep, &lock);
}

fn cmd_run(cfg_path: &std::path::Path, dry_run: bool) -> Result<(), String> {
    let mut cfg = Config::load(cfg_path)?;
    cfg.validate_for_run()?;
    if dry_run {
        cfg.response.dry_run = true;
    }
    prepare_state_dir(&cfg)?;
    // One agent per host: two would double every alert and race on the state.
    let lock_path = cfg.agent.state_dir.join("agent.lock");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|e| format!("cannot open {}: {}", lock_path.display(), e))?;
    if lock.try_lock().is_err() {
        return Err(format!(
            "another excubitor-agent is already running (lock held on {})",
            lock_path.display()
        ));
    }
    util::log_to_dir(&cfg.agent.state_dir);
    for w in cfg.warnings(cfg_path) {
        crate::warn!("config: {}", w);
    }
    if !util::is_admin() {
        crate::warn!("not running as root/Administrator: detection is limited and isolate/shutdown will fail");
    }
    let disp = Dispatcher::new(&cfg)?;
    let state = State::load(&cfg.agent.state_dir);
    let learning = state.baseline_ts == 0;
    let mut engine = Engine::new(cfg.clone(), state);
    detect::honeytokens::plant(&cfg, &mut engine.state);
    let alert_only_until = respond::alert_only_until(&cfg, engine.state.first_seen_ts);
    install_signal_handlers();
    crate::info!(
        "excubitor-agent {} started: agent id '{}', response '{}'{} at severity >= {}, alerts at >= {}",
        env!("CARGO_PKG_VERSION"),
        disp.agent.id,
        cfg.response.action,
        if cfg.response.dry_run { " (dry run)" } else { "" },
        cfg.response.min_severity,
        cfg.alert.min_severity
    );
    if learning {
        crate::info!("no baseline found: learning the current state of this host");
    }
    if alert_only_until > excubitor_common::now() {
        crate::info!(
            "alert-only period: '{}' arms on {}",
            cfg.response.action,
            util::timestamp(alert_only_until)
        );
    }

    let findings_total = Arc::new(AtomicU64::new(0));
    let started = Instant::now();
    let heartbeat =
        move |stopping: bool, d: &Dispatcher, total: &AtomicU64, cfg: &Config| Heartbeat {
            agent: d.agent.clone(),
            ts: excubitor_common::now(),
            uptime_secs: started.elapsed().as_secs(),
            response: cfg.response.action,
            alert_only_until,
            findings_total: total.load(Ordering::Relaxed),
            stopping,
        };
    {
        let (d, total, cfg) = (disp.clone(), findings_total.clone(), cfg.clone());
        std::thread::spawn(move || {
            let mut healthy = true;
            loop {
                match d.heartbeat(&heartbeat(false, &d, &total, &cfg)) {
                    Ok(()) => {
                        if !healthy {
                            crate::info!("server reachable again");
                        }
                        healthy = true;
                    }
                    Err(e) => {
                        if healthy {
                            crate::warn!("heartbeat failed: {}", e);
                        }
                        healthy = false;
                    }
                }
                let wait = Instant::now();
                while wait.elapsed() < Duration::from_secs(cfg.server.heartbeat_secs) {
                    if STOP.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        });
    }

    disp.flush_spool();
    let mut recent: HashMap<String, u64> = HashMap::new();
    let mut startup = true;
    let mut last_flush = Instant::now();
    while !STOP.load(Ordering::SeqCst) {
        let findings = engine.tick();
        let now = excubitor_common::now();
        recent.retain(|_, t| now.saturating_sub(*t) < cfg.alert.dedup_secs);
        let mut alertable = Vec::new();
        for f in findings {
            findings_total.fetch_add(1, Ordering::Relaxed);
            crate::info!(
                "finding [{}] {}: {} {}",
                f.severity,
                f.rule,
                f.title,
                serde_json::to_string(&f.evidence).unwrap_or_default()
            );
            if f.severity >= cfg.alert.min_severity && recent.insert(f.key.clone(), now).is_none() {
                alertable.push(f);
            }
        }
        if !alertable.is_empty() {
            handle_incident(&cfg, &disp, &mut engine, alertable, startup, false);
        }
        startup = false;
        if last_flush.elapsed() >= Duration::from_secs(60) {
            last_flush = Instant::now();
            disp.flush_spool();
        }
        let wait = Instant::now();
        while wait.elapsed() < Duration::from_secs(cfg.agent.interval_secs)
            && !STOP.load(Ordering::SeqCst)
        {
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    // A stop request may be routine (upgrade) or an intruder switching the
    // agent off, so it is always reported.
    crate::warn!("termination signal received: reporting and stopping");
    let f = Finding::new("agent.stopped", Severity::Medium, "Excubitor agent was stopped")
        .detail("The agent received a termination signal. Expected during maintenance; otherwise someone turned monitoring off.");
    let f = detect::apply_rule_overrides(&cfg, vec![f]);
    if !f.is_empty() {
        handle_incident(&cfg, &disp, &mut engine, f, true, false);
    }
    let _ = disp.heartbeat(&heartbeat(true, &disp, &findings_total, &cfg));
    engine.state.save();
    drop(lock);
    Ok(())
}

/// One pass against a throwaway baseline: prints what the agent can see and
/// anything suspicious that is running right now.
fn cmd_check(cfg_path: &std::path::Path, explicit: bool) -> Result<(), String> {
    let cfg = match Config::load(cfg_path) {
        Ok(c) => c,
        Err(e) if explicit => return Err(e),
        Err(_) => Config::default(),
    };
    let mut engine = Engine::new(cfg.clone(), State::default());
    let findings = engine.tick();
    let ctx = engine.context();
    println!(
        "host: {} ({} {})",
        util::hostname(),
        std::env::consts::OS,
        util::os_version()
    );
    println!(
        "privileged: {}",
        if util::is_admin() {
            "yes"
        } else {
            "no (limited visibility)"
        }
    );
    println!(
        "visible: {} processes, {} listening sockets, {} sessions",
        ctx.processes.len(),
        ctx.listeners.len(),
        ctx.sessions.len()
    );
    for s in &ctx.sessions {
        println!(
            "  session  {} on {} from {}",
            s.user,
            s.line,
            if s.host.is_empty() { "local" } else { &s.host }
        );
    }
    for l in &ctx.listeners {
        println!(
            "  listener {}/{} on {} by {} (pid {})",
            l.port,
            l.proto,
            l.addr,
            if l.process.is_empty() {
                "?"
            } else {
                &l.process
            },
            l.pid
        );
    }
    if findings.is_empty() {
        println!("findings: none");
    } else {
        println!("findings: {}", findings.len());
        for f in &findings {
            println!("  [{}] {}: {}", f.severity, f.rule, f.title);
            for (k, v) in &f.evidence {
                println!("      {} = {}", k, v);
            }
        }
    }
    println!(
        "response configured: {} at severity >= {}",
        cfg.response.action, cfg.response.min_severity
    );
    Ok(())
}

fn cmd_baseline(cfg_path: &std::path::Path) -> Result<(), String> {
    let cfg = Config::load(cfg_path)?;
    prepare_state_dir(&cfg)?;
    let mut state = State::load(&cfg.agent.state_dir);
    state.reset_baseline();
    let mut engine = Engine::new(cfg, state);
    engine.tick();
    println!(
        "baseline learned: {} files, {} accounts, {} listeners. Restart the agent service to use it.",
        engine.state.files.len(),
        engine.state.users.len(),
        engine.state.listeners.len()
    );
    Ok(())
}

fn cmd_test_alert(cfg_path: &std::path::Path) -> Result<(), String> {
    let cfg = Config::load(cfg_path)?;
    cfg.validate_for_run()?;
    prepare_state_dir(&cfg)?;
    let disp = Dispatcher::new(&cfg)?;
    let mut engine = Engine::new(cfg.clone(), State::default());
    engine.tick();
    let f = Finding::new("test.alert", Severity::High, "Excubitor test alert")
        .detail("Sent by `excubitor-agent test-alert` to verify the alert path end to end. No action is required.")
        .ev("requested_by", std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_default());
    let id = alert::new_incident_id(&disp.agent.id);
    let mut ok = true;
    for (phase, seq) in [
        (Phase::Detected, 1u8),
        (Phase::Evidence, 2),
        (Phase::Action, 3),
    ] {
        let env = Envelope {
            incident_id: id.clone(),
            phase,
            seq,
            ts: excubitor_common::now(),
            agent: disp.agent.clone(),
            severity: Severity::High,
            summary: f.title.clone(),
            findings: vec![f.clone()],
            context: (phase == Phase::Evidence).then(|| engine.context()),
            action: (phase == Phase::Action).then(|| Action {
                reason: "test alert: no response is taken".into(),
                ..Action::default()
            }),
            test: true,
        };
        ok &= disp.send_envelope(&env);
    }
    if ok {
        println!("test incident {} delivered (3/3 calls).", id);
        Ok(())
    } else {
        Err(format!(
            "test incident {} was not fully delivered; see the messages above",
            id
        ))
    }
}

fn cmd_release(cfg_path: &std::path::Path) -> Result<(), String> {
    let cfg = Config::load(cfg_path).unwrap_or_default();
    let mut state = State::load(&cfg.agent.state_dir);
    for note in respond::release(&mut state, &cfg.agent.state_dir) {
        println!("{}", note);
    }
    println!("release finished. Investigate the incident before reconnecting this host.");
    Ok(())
}
