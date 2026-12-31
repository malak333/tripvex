//! Tripvex agent: watches a host for signs of a breach, reports each incident
//! to the Tripvex server in three API calls, then responds (alert only,
//! network isolation, or shutdown).

mod alert;
mod arm;
mod commands;
mod config;
mod detect;
mod hypervisor;
mod install;
mod packages;
mod release;
mod respond;
mod serverhost;
mod state;
mod util;
mod work;

use alert::Dispatcher;
use config::Config;
use detect::Engine;
use state::State;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tripvex_common::{
    Action, Envelope, Finding, Heartbeat, PartlyWatched, Phase, ResponseKind, Severity,
};

static STOP: AtomicBool = AtomicBool::new(false);
/// Whether the host is isolated, for heartbeats: 0 not known yet, 1 no, 2 yes.
static ISOLATED: AtomicU8 = AtomicU8::new(0);

fn note_isolation(state: &State) {
    let isolated = !state.isolation.is_empty() && !state.isolation_lapsed;
    ISOLATED.store(if isolated { 2 } else { 1 }, Ordering::Relaxed);
}

/// Send the next heartbeat now. (The server takes a host that raises an alert
/// without a containment for connected, until a heartbeat says otherwise.)
static HEARTBEAT_NOW: AtomicBool = AtomicBool::new(false);

/// When this host last contained itself, and for which incident. A release
/// that was fetched before that was not meant for it.
static CONTAINED: std::sync::Mutex<Option<(Instant, String)>> = std::sync::Mutex::new(None);

/// Whether a critical finding would be acted on, for heartbeats: 0 not known
/// yet, 1 no, 2 yes.
static ARMED: AtomicU8 = AtomicU8::new(0);
static ALERT_ONLY_UNTIL: AtomicU64 = AtomicU64::new(0);
/// When planned work ends, for heartbeats (0: there is none).
static WORK_UNTIL: AtomicU64 = AtomicU64::new(0);

/// The paths that are watched only in part, for heartbeats: not known before
/// the first pass.
static PARTLY_WATCHED: std::sync::Mutex<Option<PartlyWatched>> = std::sync::Mutex::new(None);

/// What keeps this host from acting right now.
fn current_hold(cfg: &Config, disp: &Dispatcher, state: &mut State, now: u64) -> respond::Hold {
    match respond::machine_hold(cfg, &disp.heard(), state, now) {
        respond::Hold::None => respond::arming_hold(cfg, state, now),
        hold => hold,
    }
}

/// `current_hold`, also noted for the heartbeats.
fn note_hold(cfg: &Config, disp: &Dispatcher, state: &mut State) -> respond::Hold {
    let now = tripvex_common::now();
    if respond::settle_arming(cfg, state, now) {
        crate::info!(
            "{}",
            if state.arming == Some(state::Arming::Armed) {
                "this host was armed before the upgrade and stays armed"
            } else {
                "this host was not armed yet when the agent was upgraded: it waits for `tripvex-agent arm`"
            }
        );
    }
    let hold = current_hold(cfg, disp, state, now);
    ALERT_ONLY_UNTIL.store(
        respond::alert_only_until(cfg, state, hold, now),
        Ordering::Relaxed,
    );
    WORK_UNTIL.store(
        match hold {
            respond::Hold::Work(t) => t,
            _ => 0,
        },
        Ordering::Relaxed,
    );
    ARMED.store(
        if respond::would_act(cfg, hold) { 2 } else { 1 },
        Ordering::Relaxed,
    );
    hold
}

fn yes_no(v: &AtomicU8) -> Option<bool> {
    match v.load(Ordering::Relaxed) {
        0 => None,
        v => Some(v == 2),
    }
}

const USAGE: &str = "\
tripvex-agent - host breach detection and response

USAGE:
    tripvex-agent <command> [--config <path>]

COMMANDS:
    run             Monitor this host (what the installed service runs)
    check           Run one detection pass and print findings; sends nothing
    baseline        Forget the learned baseline and learn the current state
    test-alert      Send a test incident (3 API calls) to the server
    release         Undo network isolation and unlock the accounts the agent
                    locked (--keep-accounts: leave those locked). First lists
                    the incidents behind them; asks before it goes on
                    (--yes: does not ask)
    arm             Let this host isolate itself or shut down from now on.
                    First lists what would have done so already; asks before
                    it goes on (--yes: does not ask)
    disarm          Only alert from now on, whatever the config says, until
                    the next `arm`. For planned work, better with an end:
                    disarm --for 2h   (then the host arms itself again)
    install         Install or upgrade the binary and the boot service.
                    A new host:  install --server <url> --token <token>
                    (token may also come from the TRIPVEX_TOKEN environment
                    variable; --config <path> installs that file instead).
                    A config that is already there is kept
    uninstall       Remove the boot service and installed binary
    default-config  Print an annotated example configuration
    version         Print the version

OPTIONS:
    -c, --config <path>   Configuration file
        --dry-run         With `run`: never isolate or shut down, only log it
        --keep-accounts   With `release`: reconnect, but unlock nobody
        --for <time>      With `disarm`: only for so long (30m, 2h, 1h30m, 1d;
                          at most 7d)
        --yes             With `arm`: the listed findings were reviewed.
                          With `release`: undo everything, without asking
        --server <url>    With `install`: the Tripvex server URL
        --token <token>   With `install`: the agent token
        --ca-file <pem>   With `install`: CA certificate(s) of a server with a
                          private or self-signed certificate; copied beside
                          the config
        --allow-http      With `install`: accept an http:// server on another
                          machine (the token travels unencrypted)
        --replace-config  With `install`: write a new config over the one
                          there, which is kept as agent.toml.bak-<time>
";

struct Args {
    command: String,
    config: Option<PathBuf>,
    dry_run: bool,
    keep_accounts: bool,
    yes: bool,
    work_secs: Option<u64>,
    server: Option<String>,
    token: Option<String>,
    ca_file: Option<PathBuf>,
    allow_http: bool,
    replace_config: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let mut a = Args {
        command: String::new(),
        config: None,
        dry_run: false,
        keep_accounts: false,
        yes: false,
        work_secs: None,
        ca_file: None,
        allow_http: false,
        replace_config: false,
        server: None,
        token: std::env::var("TRIPVEX_TOKEN")
            .ok()
            .filter(|t| !t.is_empty()),
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-c" | "--config" => {
                a.config = Some(PathBuf::from(it.next().ok_or("--config needs a path")?))
            }
            "--keep-accounts" => a.keep_accounts = true,
            "--dry-run" => a.dry_run = true,
            "--yes" => a.yes = true,
            "--for" => {
                let s = it.next().ok_or("--for needs a time, such as 2h")?;
                a.work_secs = Some(work::length(&s)?)
            }
            "--ca-file" => {
                a.ca_file = Some(PathBuf::from(it.next().ok_or("--ca-file needs a path")?))
            }
            "--allow-http" => a.allow_http = true,
            "--replace-config" => a.replace_config = true,
            "--server" => a.server = Some(it.next().ok_or("--server needs a URL")?),
            "--token" => a.token = Some(it.next().ok_or("--token needs a value")?),
            "-h" | "--help" => a.command = "help".into(),
            "-V" | "--version" => a.command = "version".into(),
            s if s.starts_with('-') => return Err(format!("unknown option '{}'", s)),
            s if a.command.is_empty() => a.command = s.to_string(),
            s => return Err(format!("unexpected argument '{}'", s)),
        }
    }
    if a.work_secs.is_some() && a.command != "disarm" {
        return Err("--for only goes with `disarm`".into());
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
        "release" => release::command(&cfg_path, args.keep_accounts, args.yes),
        "arm" => arm::command(&cfg_path, true, args.yes, None),
        "disarm" => arm::command(&cfg_path, false, args.yes, args.work_secs),
        "install" => install::install(&install::Options {
            config: args.config.as_deref(),
            server: args.server.as_deref(),
            token: args.token.as_deref(),
            ca_file: args.ca_file.as_deref(),
            allow_http: args.allow_http,
            replace_config: args.replace_config,
        }),
        "uninstall" => install::uninstall(),
        // Not for people, these two: what the service manager runs before it
        // brings the network up, and the call the agent makes at start, from a
        // newly started process, to see its audit rules work (see
        // detect/audit.rs).
        "isolate-at-boot" => Config::load(&cfg_path).and_then(|c| respond::isolate_at_boot(&c)),
        "audit-selftest" => {
            let _ = std::net::UdpSocket::bind("127.0.0.1:0");
            Ok(())
        }
        "default-config" => {
            print!("{}", config::example());
            Ok(())
        }
        "version" => {
            println!(
                "tripvex-agent {} ({}-{})",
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

/// The file whose lock says that an agent is running.
fn open_lock(cfg: &Config) -> Result<std::fs::File, String> {
    let path = cfg.agent.state_dir.join("agent.lock");
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| format!("cannot open {}: {}", path.display(), e))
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

/// `more` findings are in the same report, but did not cause it.
fn summarize(findings: &[Finding], more: usize) -> String {
    let top = findings
        .iter()
        .max_by_key(|f| f.severity)
        .map(|f| f.title.clone())
        .unwrap_or_default();
    let more = more + findings.len().saturating_sub(1);
    if more > 0 {
        format!("{} (+{} more)", top, more)
    } else {
        top
    }
}

/// Will this power the host off? (Not in a dry run.)
fn goes_down(action: &Action) -> bool {
    action.response == ResponseKind::Shutdown && !action.dry_run
}

/// Report one incident: exactly three API calls, then the response.
/// Has the detection loop stopped moving? Generous: handling an incident
/// waits for the network and for account tools.
fn stuck(idle_secs: u64, interval_secs: u64) -> bool {
    idle_secs > (interval_secs.saturating_mul(10)).max(300)
}

/// Findings in calls of bounded size, the worst first. Nothing is dropped.
fn batches(mut findings: Vec<Finding>) -> Vec<Vec<Finding>> {
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    findings.chunks(50).map(|c| c.to_vec()).collect()
}

/// An action as announced while a second opinion is still awaited.
fn pending(action: &Action) -> Action {
    let mut a = action.clone();
    a.reason = format!("{}; second opinion pending", a.reason);
    for b in a.blocked.iter_mut() {
        *b = format!("(pending a second opinion, not applied yet) {}", b);
    }
    a
}

fn handle_incident(
    cfg: &Config,
    disp: &Dispatcher,
    engine: &mut Engine,
    findings: Vec<Finding>,
    startup: bool,
    test: bool,
) {
    // An `arm` or `disarm` that is waiting comes first: also before findings
    // left over from the last run, and between the parts of a large batch.
    arm::serve(cfg, &mut engine.state);
    let incident_id = alert::new_incident_id(&disp.agent.id);
    let mut findings = findings;
    let severity = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Info);
    let summary = summarize(&findings, 0);
    crate::warn!("INCIDENT {} [{}] {}", incident_id, severity, summary);
    // Decide first, and resolve the servers before anything can cut the
    // network, so every call can say what is being blocked.
    let now = tripvex_common::now();
    let situation = respond::Situation {
        now,
        last_response_ts: engine.state.last_response_ts,
        hold: current_hold(cfg, disp, &mut engine.state, now),
        startup,
        test,
        own: startup && findings.iter().all(|f| about_itself(&f.rule)),
    };
    // For whoever arms this host later.
    let noted = respond::note_unheeded(cfg, &mut engine.state, situation, &findings);
    // Changes made by allowed configuration management are reported but
    // never contain the host.
    let containing = respond::containing_severity(&findings);
    let mut action = respond::decide(cfg, situation, containing);
    if !test
        && cfg.response.action != ResponseKind::Alert
        && containing < cfg.response.min_severity
        && severity >= cfg.response.min_severity
    {
        // (`noticed`: it came out late, but it is from the first pass.)
        let old = |f: &&tripvex_common::Finding| f.evidence.contains_key(detect::extended::NOTICED);
        let mut expected = findings.iter().filter(|f| f.expected).peekable();
        let excused = if expected.peek().is_some() && expected.all(|f| old(&f)) {
            "what happened before the agent was started is reported, never contained"
        } else {
            "changes made by allowed configuration management are reported, never contained (allow.config_management)"
        };
        action.reason = if findings.iter().all(|f| f.expected) {
            excused.to_string()
        } else {
            format!(
                "{}; the other findings ({}) are below response.min_severity {}",
                excused, containing, cfg.response.min_severity
            )
        };
    }
    // Once the host is off, there is no answer to what is still being looked up.
    let held = if goes_down(&action) {
        engine.unchecked()
    } else {
        Vec::new()
    };
    let summary = summarize(&findings, held.len());
    findings.extend(held);
    let severity = findings.iter().map(|f| f.severity).max();
    let severity = severity.unwrap_or(Severity::Info);
    let acting = action.response != ResponseKind::Alert;
    let keep = if action.response == ResponseKind::Isolate {
        disp.server_ips_within(Duration::from_secs(5))
    } else {
        Vec::new()
    };
    // DNS may be gone, or only some names resolve: never isolate without
    // the last known server addresses.
    remember_servers(&mut engine.state, &keep);
    let keep: Vec<std::net::IpAddr> = if action.response == ResponseKind::Isolate {
        engine
            .state
            .server_ips
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect()
    } else {
        keep
    };
    let lock = if acting {
        respond::lock_candidates(cfg, &findings)
    } else {
        Vec::new()
    };
    action.blocked = respond::describe_blocked(&action, &keep, &lock);
    // The server can extend the lockout to the organisation's directories.
    action.accounts = lock.clone();
    // While a second opinion is still to be asked, the first two calls must
    // not claim that anything has been blocked: it may yet be held.
    let ask_first = acting && !action.dry_run && cfg.response.ai_review;
    let tentative = if ask_first {
        pending(&action)
    } else {
        action.clone()
    };
    let plain_findings = findings.clone();
    if acting && !action.dry_run {
        if let Some(first) = findings.first_mut() {
            first.next_steps.push(match action.response {
                ResponseKind::Isolate => "When the host is clean, reconnect it and unlock accounts with `tripvex-agent release` on its console.".to_string(),
                _ => "The host is powered off. Investigate it offline or from a rescue environment before returning it to service.".to_string(),
            });
        }
    }
    let envelope = |phase: Phase, seq: u8| Envelope {
        incident_id: incident_id.clone(),
        phase,
        seq,
        ts: tripvex_common::now(),
        agent: disp.agent.clone(),
        severity,
        summary: summary.clone(),
        findings: if ask_first {
            plain_findings.clone()
        } else {
            findings.clone()
        },
        context: None,
        action: Some(tentative.clone()),
        test,
    };

    // Call 1: what happened, what is being blocked, what to check.
    // Containment waits at most this long for the first two calls; they are
    // spooled, and delivered later if the server is slow or unreachable.
    let until = Instant::now() + Duration::from_secs(10);
    let left = || {
        until
            .saturating_duration_since(Instant::now())
            .max(Duration::from_secs(1))
    };
    let told = disp.send_within(&envelope(Phase::Detected, 1), left());
    // Call 2: who is on the box and what is running.
    let mut evidence = envelope(Phase::Evidence, 2);
    evidence.context = Some(engine.context());
    disp.send_within(&evidence, left());
    // Second opinion before containment: the server may hold it (AI review,
    // fleet brake).
    if ask_first {
        let ask = action.clone();
        second_opinion(cfg, &mut action, told, || {
            disp.review(
                &incident_id,
                &ask,
                Duration::from_secs(cfg.response.review_timeout_secs),
            )
        });
    }
    // Whoever saw the first alert may have run `disarm` since, and the answer
    // to it may have shown that this is the server's machine.
    if acting {
        arm::serve(cfg, &mut engine.state);
        let h = current_hold(cfg, disp, &mut engine.state, tripvex_common::now());
        if h != respond::Hold::None && action.response != ResponseKind::Alert {
            hold(&mut action, &h.reason());
            // (A rehearsal is noted already.)
            if !noted {
                let s = respond::Situation {
                    hold: h,
                    ..situation
                };
                respond::note_unheeded(cfg, &mut engine.state, s, &plain_findings);
            }
        }
    }
    if acting && action.response == ResponseKind::Alert {
        // Held: there is nothing to release or bring back.
        findings = plain_findings.clone();
    }
    let envelope = |phase: Phase, seq: u8| Envelope {
        incident_id: incident_id.clone(),
        phase,
        seq,
        ts: tripvex_common::now(),
        agent: disp.agent.clone(),
        severity,
        summary: summary.clone(),
        findings: findings.clone(),
        context: None,
        action: Some(action.clone()),
        test,
    };
    // Call 3: the response, sent just before it is carried out.
    disp.send_within(&envelope(Phase::Action, 3), Duration::from_secs(3));

    crate::warn!(
        "incident {} response: {} ({})",
        incident_id,
        action.response,
        action.reason
    );
    let lock = if action.response == ResponseKind::Alert {
        Vec::new()
    } else {
        lock
    };
    // (Before this is saved: somebody may have released this host while all of
    // that took its time.)
    release::follow_notes(cfg, &mut engine.state);
    engine.handled_these(&plain_findings);
    if goes_down(&action) {
        engine.stop_waiting();
    }
    let cause = release::Cause {
        incident: &incident_id,
        title: &summary,
    };
    let failed = respond::execute(cfg, &mut engine.state, &action, &keep, &lock, &cause);
    note_isolation(&engine.state);
    if commands::contains(&action) {
        *CONTAINED.lock().unwrap_or_else(|p| p.into_inner()) =
            Some((Instant::now(), incident_id.clone()));
    }
    if failed.is_empty() {
        return;
    }
    // Call 3 announced containment; say plainly that it did not work.
    let f = Finding::new(
        "response.failed",
        Severity::Critical,
        format!("Containment failed: {}", failed.join("; ")),
    )
    .detail("The agent announced a response and could not carry it out. This host is NOT fully contained: act by hand.")
    .ev("incident", &incident_id);
    let Some(f) = detect::apply_rule_overrides(cfg, vec![f]).pop() else {
        return;
    };
    let id = alert::new_incident_id(&disp.agent.id);
    for (phase, seq) in [
        (Phase::Detected, 1u8),
        (Phase::Evidence, 2),
        (Phase::Action, 3),
    ] {
        disp.send_envelope(&Envelope {
            incident_id: id.clone(),
            phase,
            seq,
            ts: tripvex_common::now(),
            agent: disp.agent.clone(),
            severity: f.severity,
            summary: f.title.clone(),
            findings: vec![f.clone()],
            context: None,
            action: Some(Action {
                reason: "reporting a failed response".into(),
                ..Action::default()
            }),
            test,
        });
    }
}

fn about_itself(rule: &str) -> bool {
    rule.starts_with("agent.") || rule.starts_with("response.")
}

/// Tell the server something about the agent itself. It never contains the
/// host (`startup`), whatever response.min_severity is.
fn report_self(cfg: &Config, disp: &Dispatcher, engine: &mut Engine, f: Finding) {
    let f = detect::apply_rule_overrides(cfg, vec![f]);
    if !f.is_empty() {
        util::alive();
        handle_incident(cfg, disp, engine, f, true, false);
    }
}

/// Keeps an isolated host isolated, and tells the server when it was not.
#[derive(Default)]
struct Upkeep {
    last: Option<Instant>,
    /// Found before there was a way to tell the server.
    found: respond::Upkeep,
    lapses: respond::Lapses,
    /// Looks in a row after which the host was not cut off.
    in_vain: u32,
}

impl Upkeep {
    /// Often: another program can undo the isolation at any time. Less often
    /// once it could not be put back for half a minute, because each try takes
    /// a while.
    fn run(&mut self, cfg: &Config, disp: &Dispatcher, engine: &mut Engine, hold: respond::Hold) {
        let mut found = std::mem::take(&mut self.found);
        let every = if self.in_vain >= 6 { 30 } else { 5 };
        if self
            .last
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(every))
        {
            self.last = Some(Instant::now());
            if found == respond::Upkeep::Fine {
                // A server's machine that an earlier version isolated, or a
                // hypervisor from before it was exempted, is not cut off again
                // once its rules are gone.
                let held = hold.is_about_this_machine();
                found = respond::maintain(cfg, &mut engine.state, false, held);
                note_isolation(&engine.state);
            }
            self.in_vain = match engine.state.isolation_lapsed {
                true => self.in_vain.saturating_add(1),
                false => 0,
            };
        }
        if let Some(f) = self.lapses.note(&found, Instant::now()) {
            report_self(cfg, disp, engine, f);
            HEARTBEAT_NOW.store(true, Ordering::Relaxed);
        }
        respond::told(&mut engine.state, &found);
    }
}

/// Ask the server before containment, as far as it can answer. It judges the
/// incident as it has it, so all that counts is whether the first call, with
/// the findings, got there (`told`); without the evidence it only knows less.
fn second_opinion(
    cfg: &Config,
    action: &mut Action,
    told: alert::Sent,
    ask: impl FnOnce() -> Result<tripvex_common::ReviewDecision, String>,
) {
    match told {
        alert::Sent::Delivered => apply_review(cfg, action, ask()),
        // The server is there, but stored nothing it could review: asking
        // would only cost time. This is not `review_unreachable`: a host that
        // reports too much must not become one that is never contained.
        alert::Sent::Refused => {
            crate::warn!(
                "the server refused the report (over its limit): containing without a review"
            );
            action.reason = format!(
                "{}. Not reviewed: the server takes no more reports from this host for now (over its hourly limit); proceeding",
                action.reason
            );
        }
        alert::Sent::Failed => apply_review(
            cfg,
            action,
            Err("the incident could not be delivered".into()),
        ),
    }
}

/// Fold the server's review into the action. Holding turns containment into
/// alert-only; an unreachable server follows `response.review_unreachable`.
fn apply_review(
    cfg: &Config,
    action: &mut Action,
    decision: Result<tripvex_common::ReviewDecision, String>,
) {
    match decision {
        Ok(d) if d.proceed => {
            if !d.reason.is_empty() {
                action.reason = format!("{}. {}", action.reason, d.reason);
            }
        }
        Ok(d) => {
            crate::warn!("containment HELD by the server's review: {}", d.reason);
            hold(action, &format!("held after review: {}", d.reason));
        }
        Err(e) if cfg.response.review_unreachable == "hold" => {
            crate::warn!(
                "review unreachable ({}); response.review_unreachable = hold",
                e
            );
            hold(
                action,
                &format!("the server could not be asked for its review ({}); response.review_unreachable = hold", e),
            );
        }
        Err(e) => {
            crate::warn!("review unreachable ({}); proceeding with containment", e);
            action.reason = format!(
                "{}. Review unavailable (server unreachable: {}); proceeding as configured",
                action.reason, e
            );
        }
    }
}

fn hold(action: &mut Action, why: &str) {
    action.reason = format!("{} - {}; alerting only", action.reason, why);
    action.response = ResponseKind::Alert;
    action.mode.clear();
    action.blocked.clear();
    action.accounts.clear();
}

fn cmd_run(cfg_path: &std::path::Path, dry_run: bool) -> Result<(), String> {
    let mut cfg = Config::load(cfg_path)?;
    cfg.validate_for_run()?;
    if dry_run {
        cfg.response.dry_run = true;
    }
    prepare_state_dir(&cfg)?;
    // One agent per host: two would double every alert and race on the state.
    let lock = open_lock(&cfg)?;
    if lock.try_lock().is_err() {
        return Err(format!(
            "another tripvex-agent is already running (lock held on agent.lock in {})",
            cfg.agent.state_dir.display()
        ));
    }
    util::log_to_dir(&cfg.agent.state_dir);
    release::starting(&cfg);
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
    for line in detect::kevents::start(&cfg) {
        crate::info!("{}", line);
    }
    if engine.state.would_have_since == 0 {
        engine.state.would_have_since = tripvex_common::now();
        engine.state.touch();
    }
    let mut hold = note_hold(&cfg, &disp, &mut engine.state);
    install_signal_handlers();
    crate::info!(
        "tripvex-agent {} started: agent id '{}', response '{}'{} at severity >= {}, alerts at >= {}",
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
    if cfg.response.action != ResponseKind::Alert && hold != respond::Hold::None {
        crate::info!("{}", hold.reason());
    }

    let findings_total = Arc::new(AtomicU64::new(0));
    let started = Instant::now();
    let heartbeat =
        move |stopping: bool, d: &Dispatcher, total: &AtomicU64, cfg: &Config| Heartbeat {
            agent: d.agent.clone(),
            ts: tripvex_common::now(),
            // (0 is what an agent says that does not know.)
            uptime_secs: started.elapsed().as_secs().max(1),
            response: cfg.response.action,
            alert_only_until: ALERT_ONLY_UNTIL.load(Ordering::Relaxed),
            findings_total: total.load(Ordering::Relaxed),
            stopping,
            isolated: yes_no(&ISOLATED),
            armed: yes_no(&ARMED),
            partly_watched: PARTLY_WATCHED
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone(),
            work_until: Some(WORK_UNTIL.load(Ordering::Relaxed)).filter(|t| *t > 0),
        };
    // Commands from heartbeat answers are carried out by the main loop,
    // which owns the agent's state.
    let (cmd_tx, cmd_rx) =
        std::sync::mpsc::channel::<(tripvex_common::Command, commands::Fetched)>();
    util::alive();
    {
        let (d, total, cfg) = (disp.clone(), findings_total.clone(), cfg.clone());
        std::thread::spawn(move || {
            let mut healthy = true;
            loop {
                // A heartbeat says "this host is being watched". When the
                // detection loop hangs (a dead network mount), that is not
                // so: stay silent, and the server raises the alarm.
                let idle = util::idle_secs();
                if stuck(idle, cfg.agent.interval_secs) {
                    crate::error!(
                        "detection has not moved for {}s: no heartbeat until it does",
                        idle
                    );
                    std::thread::sleep(Duration::from_secs(5));
                    if STOP.load(Ordering::SeqCst) {
                        return;
                    }
                    continue;
                }
                let fetched = commands::Fetched {
                    untold: d.untold_containments(),
                    asked: Instant::now(),
                };
                match d.heartbeat(&heartbeat(false, &d, &total, &cfg)) {
                    Ok(cmds) => {
                        for c in cmds {
                            let _ = cmd_tx.send((c, fetched.clone()));
                        }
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
                // +/-10% jitter: a fleet restarted together (or a server
                // that comes back) is not hit by every agent at once.
                let base = Duration::from_secs(cfg.server.heartbeat_secs);
                let wait_for = util::jitter(base, 10);
                let wait = Instant::now();
                while wait.elapsed() < wait_for {
                    if STOP.load(Ordering::SeqCst) {
                        return;
                    }
                    if HEARTBEAT_NOW.swap(false, Ordering::Relaxed) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        });
    }

    // An isolated host has no DNS: use the addresses known before.
    let known: Vec<std::net::IpAddr> = engine
        .state
        .server_ips
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();
    disp.remember_servers(&known);
    // Before anything on the network: a rebooted host is isolated again.
    // (Also if that was done before the network came up: what is known about
    // this network's DHCP servers now was not known then.)
    release::serve(&cfg, &mut engine.state);
    let held = hold.is_about_this_machine();
    let mut upkeep = Upkeep {
        found: respond::maintain(&cfg, &mut engine.state, true, held),
        ..Upkeep::default()
    };
    let servers = |state: &State| -> std::collections::BTreeSet<String> {
        state.server_ips.iter().cloned().collect()
    };
    let before = servers(&engine.state);
    remember_servers(
        &mut engine.state,
        &disp.server_ips_within(Duration::from_secs(5)),
    );
    // The server has moved, and the config now says where to: an isolated host
    // must be able to reach it there.
    if servers(&engine.state) != before {
        let found = respond::maintain(&cfg, &mut engine.state, true, held);
        if upkeep.found == respond::Upkeep::Fine {
            upkeep.found = found;
        }
    }
    note_isolation(&engine.state);
    // Trade the shared token for this agent's own key (once).
    let mut enrolled = match enroll_within(&disp) {
        Ok(true) => true,
        Ok(false) => {
            crate::warn!("the server does not issue per-agent keys: using the shared token");
            false
        }
        Err(e) => {
            crate::warn!("enrollment deferred: {}", e);
            false
        }
    };
    disp.flush_spool_in_background();
    let mut canaries_done = detect::honeytokens::sync_canaries(&cfg, &disp, &mut engine.state);
    let mut last_canary_try = Instant::now();
    let mut recent: HashMap<String, u64> = HashMap::new();
    let mut startup = true;
    let mut last_flush = Instant::now();
    let mut last_upkeep: Option<Instant> = None;
    // Seen by an earlier run that was killed before it could act on them.
    let (act, report) = engine.take_pending(tripvex_common::now());
    for (left, startup) in [(act, false), (report, true)] {
        if !left.is_empty() {
            crate::warn!("{} finding(s) left over from the previous run", left.len());
        }
        for part in batches(left) {
            util::alive();
            handle_incident(&cfg, &disp, &mut engine, part, startup, false);
        }
    }
    if engine.state.lost {
        if cfg.response.action != ResponseKind::Alert {
            let hold = respond::arming_hold(&cfg, &engine.state, tripvex_common::now());
            let armed = hold == respond::Hold::None;
            report_self(&cfg, &disp, &mut engine, arm::lost_report(armed));
        }
        engine.state.lost = false;
        engine.state.touch();
        engine.state.save();
    }
    let mut last_reminder: Option<Instant> = None;
    let guard = Arc::new(std::sync::Mutex::new(commands::Guard::default()));
    let serve_commands = |state: &mut State| {
        while let Ok((c, fetched)) = cmd_rx.try_recv() {
            let contained = CONTAINED.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let (status, result) =
                commands::run(&cfg, state, &guard, &c, &fetched, contained.as_ref());
            note_isolation(state);
            let (d, guard) = (disp.clone(), guard.clone());
            std::thread::spawn(move || {
                let named = guard.lock().unwrap_or_else(|p| p.into_inner()).named(&c);
                // The server asks only for 90 seconds what came of a release:
                // tell it, also when it is just being restarted.
                for left in (0..5).rev() {
                    // Whoever reads the answer looks for the incident it names.
                    d.deliver_first(&named);
                    match d.command_result(c.id, status, &result) {
                        Ok(()) => {
                            guard.lock().unwrap_or_else(|p| p.into_inner()).answered(&c);
                            return;
                        }
                        Err(e) if left == 0 => {
                            crate::warn!("could not report command {} result: {}", c.id, e)
                        }
                        Err(_) => std::thread::sleep(Duration::from_secs(15)),
                    }
                }
            });
        }
    };
    while !STOP.load(Ordering::SeqCst) {
        util::alive();
        release::serve(&cfg, &mut engine.state);
        let asked = arm::serve(&cfg, &mut engine.state);
        // Also right after a reboot: isolation lasts until it is released.
        if asked || last_upkeep.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
            last_upkeep = Some(Instant::now());
            hold = note_hold(&cfg, &disp, &mut engine.state);
        }
        upkeep.run(&cfg, &disp, &mut engine, hold);
        // Forgotten only once they are on their way (or spooled).
        let reports = arm::reports(&engine.state);
        let n = reports.len();
        for f in reports {
            report_self(&cfg, &disp, &mut engine, f);
        }
        if n > 0 {
            // (Not one that was added while these were sent.)
            let had = &mut engine.state.arming_reports;
            had.drain(..n.min(had.len()));
            engine.state.touch();
            engine.state.save();
        }
        if let Some(d) = disp.take_dropped() {
            report_self(&cfg, &disp, &mut engine, alert::dropped_report(&d));
            disp.dropped_reported();
        }
        if last_reminder.is_none_or(|t| t.elapsed() >= Duration::from_secs(86_400)) {
            if let Some(why) = arm::overdue(&cfg, &engine.state, hold, tripvex_common::now()) {
                last_reminder = Some(Instant::now());
                crate::warn!("{}", why);
            }
        }
        if work::time_is_up(&mut engine.state, tripvex_common::now()) {
            engine.look_at_everything();
        }
        let findings = engine.tick();
        *PARTLY_WATCHED.lock().unwrap_or_else(|p| p.into_inner()) = Some(engine.partly_watched());
        let now = tripvex_common::now();
        // (`abs_diff`: a clock that was put back must not silence a finding
        // until it is the old time again.)
        recent.retain(|_, t| now.abs_diff(*t) < cfg.alert.dedup_secs);
        let mut alertable = Vec::new();
        for f in findings {
            findings_total.fetch_add(1, Ordering::Relaxed);
            // (Not the lines of a changed file: other users can read some logs.
            // `tripvex-agent check` and the server have them.)
            crate::info!(
                "finding [{}] {}: {} {}",
                f.severity,
                f.rule,
                f.title,
                serde_json::to_string(&f.evidence).unwrap_or_default()
            );
            if engine.alerts(&f) && recent.insert(f.key.clone(), now).is_none() {
                alertable.push(f);
            }
        }
        if !alertable.is_empty() {
            for part in batches(alertable) {
                util::alive();
                handle_incident(&cfg, &disp, &mut engine, part, startup, false);
            }
        }
        engine.handled();
        let now = tripvex_common::now();
        if work::finish(&cfg, &mut engine.state, now, |state| {
            respond::machine_hold(&cfg, &disp.heard(), state, now)
        }) {
            hold = note_hold(&cfg, &disp, &mut engine.state);
        }
        serve_commands(&mut engine.state);
        note_isolation(&engine.state);
        startup = false;
        if last_flush.elapsed() >= Duration::from_secs(60) {
            last_flush = Instant::now();
            if !enrolled {
                enrolled = match enroll_within(&disp) {
                    Ok(has_key) => has_key,
                    Err(e) => {
                        crate::warn!("enrollment deferred: {}", e);
                        false
                    }
                };
            }
            disp.flush_spool_in_background();
        }
        if !canaries_done && last_canary_try.elapsed() >= Duration::from_secs(600) {
            last_canary_try = Instant::now();
            canaries_done = detect::honeytokens::sync_canaries(&cfg, &disp, &mut engine.state);
        }
        let wait = Instant::now();
        while wait.elapsed() < Duration::from_secs(cfg.agent.interval_secs)
            && !STOP.load(Ordering::SeqCst)
            && !release::requested(&cfg)
            && !arm::requested(&cfg)
        {
            // The kernel reported something worth a pass now (a suspicious
            // process start, a watched file or decoy touched).
            if wait.elapsed() >= Duration::from_secs(1)
                && (detect::kevents::take_wake() || engine.waited_enough())
            {
                break;
            }
            // At once, not after the next pass, which may isolate the host
            // for something new: the release would then be refused.
            serve_commands(&mut engine.state);
            upkeep.run(&cfg, &disp, &mut engine, hold);
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    // It may have been told to stop because it hung, and somebody has released
    // this host in the meantime. If that is more than a day ago, the next agent
    // no longer follows the note: the state saved below must not say isolated.
    release::serve(&cfg, &mut engine.state);
    note_isolation(&engine.state);

    // A stop request may be routine (upgrade) or an intruder switching the
    // agent off, so it is always reported.
    crate::warn!("termination signal received: reporting and stopping");
    let f = Finding::new("agent.stopped", Severity::Medium, "Tripvex agent was stopped")
        .detail("The agent received a termination signal. Expected during maintenance; otherwise someone turned monitoring off.");
    let mut last = detect::apply_rule_overrides(&cfg, vec![f]);
    // Those of the integrity rules are asked about again after a restart, if
    // there is one. Those of the extended profile are not: this is the last word.
    last.extend(engine.unchecked_at_stop());
    if !last.is_empty() {
        util::alive();
        handle_incident(&cfg, &disp, &mut engine, last, true, false);
    }
    let _ = disp.heartbeat(&heartbeat(true, &disp, &findings_total, &cfg));
    engine.state.save();
    detect::audit::stop();
    drop(lock);
    Ok(())
}

/// One pass against a throwaway baseline: prints what the agent can see and
/// anything suspicious that is running right now.
fn cmd_check(cfg_path: &std::path::Path, explicit: bool) -> Result<(), String> {
    let missing = cfg_path
        .symlink_metadata()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    let cfg = if explicit || !missing {
        // With an error in it the agent does not start: the defaults would
        // say something else than what this host does.
        Config::load(cfg_path)?
    } else {
        println!("no {}: checking with the defaults", cfg_path.display());
        Config::default()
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
            for l in f.changed_lines.lines() {
                println!("      {}", l);
            }
        }
    }
    for line in detect::kevents::probe() {
        println!("{}", line);
    }
    println!(
        "response configured: {} at severity >= {}",
        cfg.response.action, cfg.response.min_severity
    );
    println!("{}", armed_line(&cfg));
    Ok(())
}

/// Would this host act on a breach? For `check`, which asks nobody: a server
/// known by name only is recognised by the running agent.
fn armed_line(cfg: &Config) -> String {
    if cfg.response.action == ResponseKind::Alert {
        return "armed: no (response.action is \"alert\")".into();
    }
    let now = tripvex_common::now();
    let root = util::is_admin();
    // The state belongs to root.
    let mut state = if root {
        arm::look(cfg, now)
    } else {
        State::default()
    };
    let hold = respond::machine_hold(cfg, &Default::default(), &mut state, now);
    if hold != respond::Hold::None {
        return format!("armed: no ({})", hold.reason());
    }
    if !root {
        return "armed: run this as root to see".into();
    }
    match respond::arming_hold(cfg, &state, now) {
        respond::Hold::None if cfg.response.dry_run => "armed: yes, but dry_run is on".into(),
        respond::Hold::None => "armed: yes".into(),
        hold => format!("armed: no ({})", hold.reason()),
    }
}

fn cmd_baseline(cfg_path: &std::path::Path) -> Result<(), String> {
    let cfg = Config::load(cfg_path)?;
    prepare_state_dir(&cfg)?;
    // A running agent would write its own state over this.
    let lock = open_lock(&cfg)?;
    if lock.try_lock().is_err() {
        return Err("the agent is running: stop it first (systemctl stop tripvex-agent)".into());
    }
    release::drop_old_notes(&cfg);
    let mut state = State::load(&cfg.agent.state_dir);
    state.reset_baseline();
    let mut engine = Engine::new(cfg, state);
    engine.tick();
    engine.handled();
    println!(
        "baseline learned: {} files, {} accounts, {} listeners. Start the agent service to use it.",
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
    if let Err(e) = disp.enroll() {
        eprintln!("warning: enrollment failed, using the shared token: {}", e);
    }
    let mut engine = Engine::new(cfg.clone(), State::default());
    engine.tick();
    let f = Finding::new("test.alert", Severity::High, "Tripvex test alert")
        .detail("Sent by `tripvex-agent test-alert` to verify the alert path end to end. No action is required.")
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
            ts: tripvex_common::now(),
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
        ok &= disp.send_envelope(&env) == alert::Sent::Delivered;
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

/// Remember server addresses (for isolating when DNS is gone). Added to, not
/// replaced: one name failing to resolve must not forget the others.
fn remember_servers(state: &mut State, ips: &[std::net::IpAddr]) {
    let before = state.server_ips.clone();
    for ip in ips.iter().rev().map(|i| i.to_string()) {
        // Newest first; one seen again is not the one to drop.
        state.server_ips.retain(|k| *k != ip);
        state.server_ips.insert(0, ip);
    }
    state.server_ips.truncate(16);
    if state.server_ips != before {
        state.touch();
    }
}

fn enroll_within(disp: &Dispatcher) -> Result<bool, String> {
    let d = disp.clone();
    util::within(Duration::from_secs(20), move || d.enroll())
        .unwrap_or_else(|| Err("the server did not answer in time".into()))
}

#[cfg(test)]
mod review_tests {
    use super::*;

    #[test]
    fn a_heartbeat_does_not_call_a_lapsed_isolation_isolated() {
        let mut st = State::default();
        let told = |st: &State| {
            note_isolation(st);
            yes_no(&ISOLATED)
        };
        assert_eq!(told(&st), Some(false));
        st.isolation = vec!["iptables".into()];
        assert_eq!(told(&st), Some(true));
        st.isolation_lapsed = true;
        assert_eq!(told(&st), Some(false));
        assert!(about_itself("agent.isolation_undone") && about_itself("response.failed"));
        assert!(!about_itself("proc.service_shell"));
    }

    fn containing() -> Action {
        Action {
            response: ResponseKind::Isolate,
            reason: "severity critical reached response.min_severity critical".into(),
            blocked: vec!["All network traffic".into()],
            accounts: vec!["mallory".into()],
            ..Action::default()
        }
    }

    #[test]
    fn a_hung_detection_loop_is_noticed() {
        assert!(!stuck(120, 5));
        assert!(stuck(301, 5));
        assert!(!stuck(301, 60) && stuck(601, 60));
    }

    #[test]
    fn a_report_is_headed_by_what_caused_it() {
        let f = |t: &str, s| Finding::new("r", s, t);
        assert_eq!(summarize(&[f("a", Severity::High)], 0), "a");
        let two = [f("a", Severity::High), f("b", Severity::Low)];
        assert_eq!(summarize(&two, 0), "a (+1 more)");
        // With two programs that are still being looked up.
        assert_eq!(summarize(&two[..1], 2), "a (+2 more)");
    }

    #[test]
    fn a_dry_run_powers_nothing_off() {
        let action = |response, dry_run| Action {
            response,
            dry_run,
            ..Default::default()
        };
        assert!(goes_down(&action(ResponseKind::Shutdown, false)));
        assert!(!goes_down(&action(ResponseKind::Shutdown, true)));
        assert!(!goes_down(&action(ResponseKind::Isolate, false)));
        assert!(!goes_down(&action(ResponseKind::Alert, false)));
    }

    #[test]
    fn findings_are_batched_not_dropped() {
        let mut fs: Vec<Finding> = (0..120)
            .map(|i| Finding::new("x", Severity::High, format!("f{}", i)))
            .collect();
        fs.push(Finding::new("x", Severity::Critical, "worst"));
        let b = batches(fs);
        assert_eq!(b.iter().map(Vec::len).collect::<Vec<_>>(), [50, 50, 21]);
        assert_eq!(b[0][0].title, "worst");
    }

    #[test]
    fn nothing_is_announced_as_blocked_before_the_review() {
        let a = pending(&containing());
        assert!(a.blocked.iter().all(|b| b.contains("not applied yet")));
        assert!(a.reason.contains("pending"));
    }

    #[test]
    fn one_name_failing_does_not_forget_the_other_servers() {
        let mut st = State::default();
        let ip = |s: &str| -> std::net::IpAddr { s.parse().unwrap() };
        remember_servers(&mut st, &[ip("192.0.2.1"), ip("192.0.2.2")]);
        remember_servers(&mut st, &[ip("192.0.2.3")]);
        remember_servers(&mut st, &[]);
        for a in ["192.0.2.1", "192.0.2.2", "192.0.2.3"] {
            assert!(st.server_ips.iter().any(|s| s == a), "{}", a);
        }
        for i in 0..100u8 {
            remember_servers(&mut st, &[ip(&format!("198.51.100.{}", i))]);
        }
        assert_eq!(st.server_ips.len(), 16);
        assert_eq!(st.server_ips[0], "198.51.100.99");
        // A stable server is not pushed out by one whose address changes.
        for i in 100..200u8 {
            remember_servers(
                &mut st,
                &[ip("192.0.2.1"), ip(&format!("198.51.100.{}", i))],
            );
            assert!(st.server_ips.iter().any(|s| s == "192.0.2.1"));
        }
    }

    /// With `hold`, only a server that cannot be reached holds containment.
    #[test]
    fn a_refused_report_does_not_hold_containment() {
        use alert::Sent;
        let mut cfg = Config::default();
        cfg.response.review_unreachable = "hold".into();
        let after = |cfg: &Config, told, proceed| {
            let mut a = containing();
            let mut asked = false;
            second_opinion(cfg, &mut a, told, || {
                asked = true;
                Ok(tripvex_common::ReviewDecision {
                    proceed,
                    ..Default::default()
                })
            });
            (asked, a)
        };
        let (asked, a) = after(&cfg, Sent::Refused, false);
        assert!(!asked && a.response == ResponseKind::Isolate);
        assert!(a.reason.contains("hourly limit"), "{}", a.reason);
        let (asked, a) = after(&cfg, Sent::Failed, true);
        assert!(!asked && a.response == ResponseKind::Alert);
        cfg.response.review_unreachable = "proceed".into();
        let (asked, a) = after(&cfg, Sent::Failed, true);
        assert!(!asked && a.response == ResponseKind::Isolate);
        // The server's own answer counts, whatever became of the evidence.
        let (asked, a) = after(&cfg, Sent::Delivered, false);
        assert!(asked && a.response == ResponseKind::Alert);
        let (_, a) = after(&cfg, Sent::Delivered, true);
        assert_eq!(a.response, ResponseKind::Isolate);
    }

    /// A disarm that waits is honoured before the next decision, and one that
    /// comes while the server is asked before the containment.
    #[test]
    fn a_disarm_during_an_incident_stops_the_containment() {
        for at_once in [true, false] {
            let d = std::env::temp_dir().join(format!(
                "tripvex-disarm-{}-{}",
                at_once,
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            let mut cfg = Config::default();
            cfg.agent.state_dir = d.clone();
            cfg.response.action = ResponseKind::Isolate;
            cfg.response.alert_only_days = 0;
            // Should this fail, nothing may happen to the machine.
            cfg.response.dry_run = true;
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            // (An address of this machine would make it the server's.)
            cfg.response.contain_server_host = true;
            cfg.response.contain_hypervisor = true;
            cfg.server.urls = vec![format!("http://{}", l.local_addr().unwrap())];
            cfg.server.token = "t".repeat(32);
            let request = d.join("arm.request");
            if at_once {
                std::fs::write(&request, "disarm\nalice\n").unwrap();
            }
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                for mut s in l.incoming().flatten() {
                    let mut buf = vec![0u8; 1 << 20];
                    let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
                    let mut text = String::new();
                    while let Ok(n) = s.read(&mut buf) {
                        text.push_str(&String::from_utf8_lossy(&buf[..n]));
                        if n == 0 {
                            break;
                        }
                    }
                    if text.contains("\"seq\":1") && !at_once {
                        std::fs::write(&request, "disarm\nalice\n").unwrap();
                    }
                    let _ = s.write_all(b"HTTP/1.1 200 X\r\nContent-Length: 0\r\n\r\n");
                    let _ = tx.send(text);
                }
            });
            let disp = Dispatcher::new(&cfg).unwrap();
            let mut engine = Engine::new(cfg.clone(), State::load(&d));
            let f = Finding::new("fim.sudoers", Severity::Critical, "x");
            handle_incident(&cfg, &disp, &mut engine, vec![f], false, false);
            let last = rx.iter().take(3).last().unwrap();
            assert!(last.contains("\"seq\":3"));
            assert!(last.contains("\"response\":\"alert\""), "{}", last);
            assert!(last.contains("disarmed"), "{}", last);
            assert_eq!(engine.state.last_response_ts, 0);
            assert_eq!(engine.state.arming, Some(state::Arming::Disarmed));
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn review_outcomes() {
        let cfg = Config::default();
        let mut a = containing();
        let ok = tripvex_common::ReviewDecision {
            proceed: true,
            reason: "AI review: malicious (97% confident)".into(),
            ..Default::default()
        };
        apply_review(&cfg, &mut a, Ok(ok));
        assert_eq!(a.response, ResponseKind::Isolate);
        assert!(a.reason.contains("97% confident"));

        let mut a = containing();
        let held = tripvex_common::ReviewDecision {
            proceed: false,
            reason: "judged benign".into(),
            ..Default::default()
        };
        apply_review(&cfg, &mut a, Ok(held));
        assert_eq!(a.response, ResponseKind::Alert);
        assert!(a.blocked.is_empty() && a.accounts.is_empty());

        // Server unreachable (outage, firewall): proceed by default...
        let mut a = containing();
        apply_review(&cfg, &mut a, Err("connect: timed out".into()));
        assert_eq!(a.response, ResponseKind::Isolate);
        assert!(a.reason.contains("unreachable"));
        // ...or hold when configured.
        let mut strict = Config::default();
        strict.response.review_unreachable = "hold".into();
        let mut a = containing();
        apply_review(&strict, &mut a, Err("connect: timed out".into()));
        assert_eq!(a.response, ResponseKind::Alert);
    }
}
