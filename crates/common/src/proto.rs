//! Wire protocol between agent and server.
//!
//! Every incident produces exactly three API calls from the agent, all sharing
//! one `incident_id`:
//!
//! 1. `detected` - what tripped, sent the moment it is seen.
//! 2. `evidence` - a snapshot of sessions, processes and listening sockets.
//! 3. `action`   - what the agent is about to do (shut the host down, or not).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

pub const API_EVENTS: &str = "/api/v1/events";
pub const API_HEARTBEAT: &str = "/api/v1/heartbeat";
/// Agent trades the shared enrollment token for a key of its own.
pub const API_ENROLL: &str = "/api/v1/enroll";
/// Agent asks for a second opinion before isolating or shutting down.
pub const API_REVIEW: &str = "/api/v1/review";
/// Agent reports what it did with a command from a heartbeat answer.
pub const API_COMMAND_RESULT: &str = "/api/v1/commands/result";
/// Agent registers its decoy credentials and learns how to build canaries.
pub const API_DECOYS: &str = "/api/v1/decoys";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" | "med" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" | "crit" => Ok(Severity::Critical),
            other => Err(format!("unknown severity '{}'", other)),
        }
    }
}

/// The evidence that holds lines of a changed file. The server keeps it to
/// itself: a chat or an AI provider gets it only where that is asked for.
pub const CHANGED_LINES: &str = "changed_lines";

/// One thing a detector noticed.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Finding {
    /// Stable rule id, e.g. `proc.reverse_shell`.
    pub rule: String,
    pub severity: Severity,
    pub title: String,
    #[serde(default)]
    pub detail: String,
    /// De-duplication key (rule + subject).
    #[serde(default)]
    pub key: String,
    pub ts: u64,
    /// Why it was flagged: structured key/value evidence.
    #[serde(default)]
    pub evidence: BTreeMap<String, String>,
    /// What a responder should check next, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
    /// The agent tied this change to a writer it was told to expect
    /// (allowed configuration management): reported, never contained.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub expected: bool,
    /// The lines of a file that changed. Not in `evidence`, because a server
    /// that does not know them would pass them on to every notifier; this it
    /// ignores. The server files them under `CHANGED_LINES` in the evidence.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub changed_lines: String,
}

impl Finding {
    pub fn new(rule: &str, severity: Severity, title: impl Into<String>) -> Finding {
        let title = title.into();
        Finding {
            rule: rule.to_string(),
            severity,
            key: format!("{}|{}", rule, title),
            title,
            detail: String::new(),
            ts: crate::now(),
            evidence: BTreeMap::new(),
            next_steps: Vec::new(),
            expected: false,
            changed_lines: String::new(),
        }
    }
    /// Made at this time, by another clock than this machine's.
    pub fn at(mut self, ts: u64) -> Finding {
        self.ts = ts;
        self
    }
    pub fn detail(mut self, d: impl Into<String>) -> Finding {
        self.detail = d.into();
        self
    }
    pub fn key(mut self, k: impl AsRef<str>) -> Finding {
        self.key = format!("{}|{}", self.rule, k.as_ref());
        self
    }
    pub fn ev(mut self, k: &str, v: impl ToString) -> Finding {
        let v = v.to_string();
        if !v.is_empty() {
            self.evidence.insert(k.to_string(), v);
        }
        self
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct AgentInfo {
    pub id: String,
    pub hostname: String,
    pub os: String,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub version: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Detected,
    Evidence,
    Action,
}

impl Phase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Phase::Detected => "detected",
            Phase::Evidence => "evidence",
            Phase::Action => "action",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Session {
    pub user: String,
    #[serde(default)]
    pub line: String,
    #[serde(default)]
    pub host: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    #[serde(default)]
    pub exe: String,
    #[serde(default)]
    pub cmdline: String,
    #[serde(default)]
    pub user: String,
    /// Opaque start marker used to tell re-used pids apart.
    #[serde(default)]
    pub start: u64,
    /// How a shell was started, for the agent's own judgement. Never sent.
    #[serde(skip)]
    pub shell: Option<Box<ShellStart>>,
}

/// How a shell was started, read argument by argument: in `cmdline` the
/// arguments are joined, and one cannot be told from the next.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShellStart {
    pub argv: Vec<String>,
    /// Name and program of the process when the arguments were read: a shell
    /// often turns into the command it runs.
    pub name: String,
    pub exe: String,
    /// Environment variables that decide which code runs, where they differ
    /// from the parent's and point outside the system's directories.
    pub env: Vec<String>,
    /// Set if it ended before any of this could be read, and only the program
    /// it ran is known.
    pub ended_after: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Listener {
    pub proto: String,
    pub addr: String,
    pub port: u16,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub process: String,
}

/// Host snapshot attached to the `evidence` call.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Context {
    #[serde(default)]
    pub sessions: Vec<Session>,
    #[serde(default)]
    pub processes: Vec<ProcInfo>,
    #[serde(default)]
    pub listeners: Vec<Listener>,
}

/// How the agent responds to a breach. Chosen in the agent config.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum ResponseKind {
    /// Send the alerts and keep running.
    #[default]
    Alert,
    /// Cut the host off the network (the Tripvex server stays reachable).
    Isolate,
    /// Power the host off.
    Shutdown,
}

impl ResponseKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ResponseKind::Alert => "alert",
            ResponseKind::Isolate => "isolate",
            ResponseKind::Shutdown => "shutdown",
        }
    }
}

impl fmt::Display for ResponseKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the agent decided to do, attached to the `action` call.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Action {
    /// The response being taken for this incident. `alert` means nothing
    /// beyond alerting (severity below the response threshold, cooldown, ...).
    pub response: ResponseKind,
    /// Sub-mode, e.g. `poweroff` / `graceful` for shutdown.
    #[serde(default)]
    pub mode: String,
    /// True when the response is only simulated.
    #[serde(default)]
    pub dry_run: bool,
    /// Human readable explanation of the decision.
    #[serde(default)]
    pub reason: String,
    /// What is being blocked, one plain sentence per item (empty = nothing).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<String>,
    /// Local accounts the agent is locking on the host. The server can
    /// extend the lockout to the organisation's identity providers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Envelope {
    pub incident_id: String,
    pub phase: Phase,
    /// 1, 2 or 3.
    pub seq: u8,
    pub ts: u64,
    pub agent: AgentInfo,
    /// Highest severity among the findings.
    pub severity: Severity,
    pub summary: String,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<Context>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<Action>,
    /// Set by `tripvex-agent test-alert`.
    #[serde(default)]
    pub test: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Heartbeat {
    pub agent: AgentInfo,
    pub ts: u64,
    #[serde(default)]
    pub uptime_secs: u64,
    /// The response this agent is configured with.
    #[serde(default)]
    pub response: ResponseKind,
    /// Unix time until which the agent only alerts (0 = already armed).
    #[serde(default)]
    pub alert_only_until: u64,
    #[serde(default)]
    pub findings_total: u64,
    /// True on the final heartbeat of a clean stop (service stop / uninstall).
    #[serde(default)]
    pub stopping: bool,
    /// Whether this agent holds the host isolated right now. `None` from
    /// agents before 0.3.2, and before the agent has looked at its state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolated: Option<bool>,
    /// Whether containment is armed: a critical finding would really isolate
    /// or shut down this host. `None` from agents before 0.5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub armed: Option<bool>,
    /// Watched paths that this agent watches only in part. `None` from older
    /// agents, which do not say, and before the first pass over the files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partly_watched: Option<PartlyWatched>,
    /// Planned work on this host (`tripvex-agent disarm --for`): it only
    /// alerts until this Unix time, and then arms itself again. `None` when
    /// there is none, and from older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_until: Option<u64>,
}

/// Watched paths with more entries than an agent looks at. A change to one
/// of the others goes unnoticed.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PartlyWatched {
    /// How many entries of a path the agent looks at.
    #[serde(default)]
    pub limit: u64,
    /// Some of the paths.
    #[serde(default)]
    pub paths: Vec<String>,
    /// How many there are besides those.
    #[serde(default)]
    pub more: u64,
}

/// One decoy credential planted on a host. `token` is the value that shows
/// up when the decoy is used somewhere else: the canary hostname label, or
/// the AWS access key id.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Decoy {
    pub token: String,
    /// `dns` (hostname that resolves through the Tripvex server) or `aws`.
    pub kind: String,
    /// Where the decoy file is on the host.
    pub path: String,
}

/// Body of `POST /api/v1/decoys`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DecoyRegistration {
    pub agent: AgentInfo,
    #[serde(default)]
    pub decoys: Vec<Decoy>,
}

/// A real, permissionless AWS access key handed to an agent to plant.
/// Any use of it shows up in CloudTrail and is reported to Tripvex.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AwsDecoyKey {
    pub access_key_id: String,
    pub secret_access_key: String,
}

/// Answer to `POST /api/v1/decoys`: what the agent may plant. Empty fields
/// mean the server has no canary of that kind configured.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DecoyConfig {
    /// Canary domain: `<token>.<domain>` resolves through the Tripvex server.
    #[serde(default)]
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws: Option<AwsDecoyKey>,
}

/// Body of `POST /api/v1/enroll` (signed with the shared token).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EnrollRequest {
    pub agent: AgentInfo,
    /// Secret chosen by the agent; repeating it gets the same key again
    /// (the first answer was lost). Empty from older agents.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proof: String,
}

/// The agent's own key. Requests are then signed with it and carry the
/// agent id in `X-Tripvex-Agent`; the shared token no longer speaks for
/// this agent.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AgentKey {
    pub agent_id: String,
    pub key: String,
}

/// Body of `POST /api/v1/review`: the incident (already reported in calls 1
/// and 2) and the containment the agent is about to carry out.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ReviewRequest {
    pub agent: AgentInfo,
    pub incident_id: String,
    pub action: Action,
}

/// The server's answer: `proceed` true lets containment go ahead.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ReviewDecision {
    pub proceed: bool,
    /// One plain sentence for the action call and the alerts.
    pub reason: String,
    /// "ok", "unavailable", "disabled", "error", or "fleet_brake" (held: the
    /// same routine change is reaching the whole fleet).
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub verdict: String,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub summary: String,
}

/// An instruction for an agent, delivered in a heartbeat answer.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub id: i64,
    /// "lock_account", "unlock_account" or "release_host" (arg
    /// "unlock_accounts" or "keep_accounts", as `tripvex-agent release`
    /// without and with `--keep-accounts`).
    pub kind: String,
    pub arg: String,
    pub incident_id: String,
    /// HMAC of "<id>|<kind>|<arg>|<incident_id>" under the agent's own key,
    /// so only the server that issued the key can command the agent.
    pub sig: String,
}

impl Command {
    pub fn payload(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.id, self.kind, self.arg, self.incident_id
        )
    }
}

/// Body of `POST /api/v1/commands/result`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CommandResult {
    pub agent: AgentInfo,
    pub id: i64,
    /// "done", "failed" or "skipped".
    pub status: String,
    pub result: String,
}
