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
        }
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
    /// Cut the host off the network (the Excubitor server stays reachable).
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
    /// Set by `excubitor-agent test-alert`.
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
}
