//! Server configuration (TOML).
//!
//! Any secret can be kept out of the file: a value of `"file:/path"` is
//! replaced by the contents of that file (trailing newline removed) and
//! `"env:NAME"` by that environment variable. This works with systemd
//! credentials (`LoadCredential=`), Kubernetes secrets and vault agents.

use crate::store::Location;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use tripvex_common::http::parse_url;
use tripvex_common::{Phase, Severity};

pub const MIN_TOKEN_LEN: usize = 24;

pub const NOTIFIER_TYPES: &[&str] = &[
    "pagerduty",
    "alertmanager",
    "slack",
    "discord",
    "teams",
    "opsgenie",
    "datadog",
    "splunk_hec",
    "telegram",
    "ntfy",
    "webhook",
];

pub const DIRECTORY_TYPES: &[&str] = &["okta", "entra", "active_directory", "fleet"];

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerCfg,
    #[serde(default, rename = "notifier")]
    pub notifiers: Vec<NotifierCfg>,
    #[serde(default)]
    pub correlation: CorrelationCfg,
    #[serde(default)]
    pub canary: CanaryCfg,
    #[serde(default, rename = "directory")]
    pub directories: Vec<DirectoryCfg>,
    #[serde(default)]
    pub ai: AiCfg,
    #[serde(default)]
    pub limits: LimitsCfg,
    #[serde(default)]
    pub fleet_brake: FleetBrakeCfg,
    #[serde(default)]
    pub crowdsec: CrowdsecCfg,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct ServerCfg {
    #[serde(default = "d_listen")]
    pub listen: String,
    /// `sqlite:///path/to/file.db` or `postgres://user:pass@host/db`.
    /// When unset, `db_path` is used with SQLite.
    #[serde(default)]
    pub database_url: Option<String>,
    #[serde(default = "d_db")]
    pub db_path: String,
    /// PostgreSQL connections per server process.
    #[serde(default = "d_pool")]
    pub db_pool_size: u32,
    /// Extra CA certificate (PEM) trusted for the PostgreSQL connection.
    #[serde(default)]
    pub db_ca_file: Option<PathBuf>,
    #[serde(default)]
    pub agent_tokens: Vec<String>,
    /// How agents authenticate:
    /// * "mixed" (default): agents enroll with a shared token and then use
    ///   their own key; the shared token still works for agents that have
    ///   not enrolled yet, never for one that has.
    /// * "per_agent": the shared token is only good for enrolling.
    /// * "shared": every agent uses the shared token (not recommended: any
    ///   host can then speak for any other).
    #[serde(default = "d_agent_auth")]
    pub agent_auth: String,
    /// Who decides that an agent id gets its key:
    /// * "open" (the default when the setting is missing): the first agent to
    ///   enroll with the shared token. After a key reset the id waits for an
    ///   administrator all the same.
    /// * "approval" (what new installations ship with): every enrollment
    ///   waits until an administrator approves it (`tripvex-server agent
    ///   approve <id>`); the shared token is then good for nothing but asking.
    #[serde(default = "d_enrollment")]
    pub enrollment: String,
    /// Secret from which per-agent keys are derived. When unset, one is
    /// generated and kept in the database (shared by every server).
    #[serde(default)]
    pub agent_key_secret: Option<String>,
    /// Break-glass administrator token. Empty disables it; day-to-day access
    /// should use named API keys (`tripvex-server api-key create`).
    #[serde(default)]
    pub admin_token: String,
    #[serde(default)]
    pub metrics_token: Option<String>,
    #[serde(default)]
    pub tls_cert: Option<String>,
    #[serde(default)]
    pub tls_key: Option<String>,
    #[serde(default = "d_offline")]
    pub offline_after_secs: u64,
    /// A host whose agent has not been heard of for this long, whatever the
    /// reason, raises a critical alarm (0: never). See `quiet_after`.
    #[serde(default = "d_quiet")]
    pub quiet_after_secs: u64,
    #[serde(default = "d_retention")]
    pub retention_days: u64,
    #[serde(default)]
    pub public_url: Option<String>,

    /// Key for the audit log's HMAC chain. Without it the chain uses plain
    /// SHA-256, which still detects edits by anyone who does not recompute
    /// every later entry.
    #[serde(default)]
    pub audit_key: Option<String>,
    /// Audit entries older than this are deleted. 0 keeps them forever.
    #[serde(default = "d_audit_retention")]
    pub audit_retention_days: u64,
    /// Also audit reads of incident details (not only changes).
    #[serde(default)]
    pub audit_reads: bool,
    /// Reverse proxies whose X-Forwarded-For header is believed (CIDRs).
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Networks (CIDRs) the dashboard, the admin API and /metrics answer.
    /// Empty: every network. Agents' calls, health checks and the public
    /// false-alarm rate are answered from anywhere.
    #[serde(default)]
    pub admin_networks: Vec<String>,
    /// Serve the aggregate false-alarm rate without authentication at
    /// `/api/v1/public/false-alarm-rate`.
    #[serde(default)]
    pub publish_false_alarm_rate: bool,
    /// Per-agent series in /metrics are dropped above this many agents.
    #[serde(default = "d_series")]
    pub metrics_agent_series_limit: u32,
    /// "text" or "json".
    #[serde(default = "d_log_format")]
    pub log_format: String,
    #[serde(default = "d_req_timeout")]
    pub request_timeout_secs: u64,
    #[serde(default = "d_max_conc")]
    pub max_concurrent_requests: usize,
    /// Client connections open at once, in all and from one address (IPv6:
    /// one /64). More are closed at once. `trusted_proxies` are exempt from
    /// the second limit.
    #[serde(default = "d_max_conn")]
    pub max_connections: usize,
    #[serde(default = "d_max_conn_addr")]
    pub max_connections_per_address: usize,
    /// Time for a new connection's TLS handshake and first request header.
    #[serde(default = "d_header_timeout")]
    pub header_timeout_secs: u64,
    /// A connection with no request for this long is closed.
    #[serde(default = "d_idle_timeout")]
    pub idle_timeout_secs: u64,
    /// Before an upgrade changes the schema of a SQLite database, write a
    /// copy next to it (and refuse to go on when that fails).
    #[serde(default = "d_true")]
    pub copy_before_migration: bool,
    /// Heartbeats are written in batches at most this often.
    #[serde(default = "d_hb_flush")]
    pub heartbeat_flush_ms: u64,
    /// Notifier deliveries attempted at the same time.
    #[serde(default = "d_parallel")]
    pub delivery_concurrency: usize,

    #[serde(skip)]
    pub proxies: Vec<(IpAddr, u8)>,
    #[serde(skip)]
    pub admin_nets: Vec<(IpAddr, u8)>,
    #[serde(skip)]
    pub location: Option<Location>,
}

impl ServerCfg {
    /// After how many seconds a host counts as quiet, if that is told: never
    /// before it counts as offline.
    pub fn quiet_after(&self) -> Option<u64> {
        (self.quiet_after_secs > 0).then(|| self.quiet_after_secs.max(self.offline_after_secs))
    }
}

fn d_agent_auth() -> String {
    "mixed".into()
}
fn d_enrollment() -> String {
    "open".into()
}
fn d_listen() -> String {
    "0.0.0.0:8443".into()
}
fn d_db() -> String {
    "/var/lib/tripvex-server/tripvex.db".into()
}
fn d_pool() -> u32 {
    16
}
fn d_offline() -> u64 {
    180
}
fn d_quiet() -> u64 {
    900
}
fn d_retention() -> u64 {
    90
}
fn d_audit_retention() -> u64 {
    400
}
fn d_series() -> u32 {
    1000
}
fn d_log_format() -> String {
    "text".into()
}
fn d_req_timeout() -> u64 {
    30
}
fn d_max_conc() -> usize {
    4096
}
fn d_max_conn() -> usize {
    32_768
}
fn d_max_conn_addr() -> usize {
    4096
}
fn d_header_timeout() -> u64 {
    15
}
fn d_idle_timeout() -> u64 {
    75
}
fn d_hb_flush() -> u64 {
    2000
}
fn d_parallel() -> usize {
    32
}
fn d_true() -> bool {
    true
}
fn d_min_sev() -> String {
    "medium".into()
}
fn d_window() -> u64 {
    1800
}
fn d_notify_at() -> Vec<u64> {
    vec![2, 5, 10, 25, 50, 100, 250, 500, 1000]
}
fn d_dir_sev() -> String {
    "critical".into()
}
fn d_per_hour() -> u32 {
    5
}
fn d_login() -> String {
    "{user}".into()
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct NotifierCfg {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "d_min_sev")]
    pub min_severity: String,
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default)]
    pub phases: Option<Vec<String>>,
    /// Rules and hosts, with `*` for any text: see `routing.rs`.
    #[serde(default)]
    pub also_rules: Vec<String>,
    #[serde(default)]
    pub only_rules: Option<Vec<String>>,
    #[serde(default)]
    pub except_rules: Vec<String>,
    #[serde(default)]
    pub only_hosts: Option<Vec<String>>,
    #[serde(default)]
    pub except_hosts: Vec<String>,
    /// Also send it the lines that changed in a file, not only how many.
    #[serde(default)]
    pub file_lines: bool,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub routing_key: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub site: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub bot_token: Option<String>,
    #[serde(default)]
    pub chat_id: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,

    /// Resolved by `validate`.
    #[serde(skip)]
    pub severity: Option<Severity>,
    #[serde(skip)]
    pub phase_list: Vec<Phase>,
}

/// Cross-host grouping: incidents with the same rule and indicator (source
/// address, account, program, file) on different hosts become one group.
/// Every host still pages; summaries say how far the attack has spread.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct CorrelationCfg {
    pub enabled: bool,
    /// An incident joins a group whose latest incident is at most this old.
    pub window_secs: u64,
    /// Send a summary when the group reaches these host counts.
    pub notify_at_hosts: Vec<u64>,
}

impl Default for CorrelationCfg {
    fn default() -> Self {
        CorrelationCfg {
            enabled: true,
            window_secs: d_window(),
            notify_at_hosts: d_notify_at(),
        }
    }
}

/// What one agent may send in an hour (0 = no limit). A call over the limit
/// is refused with 429 and sent again by the agent later. Of each limit the
/// last quarter is for critical incidents only, and the one before for
/// critical and high ones.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsCfg {
    /// New incidents per agent.
    pub incidents_per_hour: u64,
    /// Stored bytes of incident calls per agent.
    pub bytes_per_hour: u64,
    /// New incidents of all hosts together that share a source address and
    /// could be made up: on the shared token, or enrolled for less than a day
    /// without an administrator's approval. (Together they may also store ten
    /// times `bytes_per_hour`.)
    pub new_hosts_incidents_per_hour: u64,
}

impl Default for LimitsCfg {
    fn default() -> Self {
        LimitsCfg {
            incidents_per_hour: 300,
            bytes_per_hour: 100_000_000,
            new_hosts_incidents_per_hour: 3000,
        }
    }
}

/// When a routine kind of change contains one host after another, stop after
/// a few and ask a person (see `brake.rs`).
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct FleetBrakeCfg {
    pub enabled: bool,
    /// Hosts contained for these rules within the window before others are
    /// held.
    pub max_hosts: u32,
    pub window_minutes: u64,
    /// Rules that are routine when an administrator is behind them.
    pub rules: Vec<String>,
}

impl Default for FleetBrakeCfg {
    fn default() -> Self {
        FleetBrakeCfg {
            enabled: true,
            max_hosts: 5,
            window_minutes: 60,
            rules: vec![
                "account.admin_added".into(),
                "fim.sudoers".into(),
                "fim.authorized_keys".into(),
            ],
        }
    }
}

/// Decoys that report their own use from anywhere.
#[derive(Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields, default)]
pub struct CanaryCfg {
    /// Domain delegated to this server (or with a wildcard record pointing
    /// at it). Agents plant decoys that point at `<token>.<domain>`.
    pub domain: String,
    /// UDP address for the built-in authoritative DNS responder, e.g.
    /// "0.0.0.0:53". Empty = no DNS listener (HTTP hits still work).
    pub dns_listen: String,
    /// IPv4 address returned for `<token>.<domain>` so follow-up HTTP
    /// requests reach this server. Empty = answer with no address.
    pub dns_answer_ip: String,
    /// Name server name for the delegated zone (NS/SOA answers).
    pub dns_ns_name: String,
    /// Shared secret for `POST /api/v1/canary/aws` (CloudTrail events).
    pub aws_ingest_token: String,
    #[serde(rename = "aws_key")]
    pub aws_keys: Vec<AwsKeyCfg>,

    #[serde(skip)]
    pub answer_ip: Option<std::net::Ipv4Addr>,
}

#[derive(Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct AwsKeyCfg {
    pub access_key_id: String,
    pub secret_access_key: String,
}

/// AI review of incidents through the Claude API (Anthropic).
///
/// The server sends an incident's findings and host snapshot to Claude and
/// stores the assessment with the incident. Before an agent isolates or
/// shuts down a host it can ask for the same review as a double-check:
///
/// * `gate = "advise"` (default): the assessment is recorded and quoted in
///   the alerts, but never stops containment.
/// * `gate = "veto"`: containment is held (the host is only alerted on)
///   when Claude judges the activity benign with at least
///   `veto_confidence`, except for rules in `never_veto`.
/// * `gate = "off"`: no review before containment.
///
/// When the API cannot be reached (outage, timeout, firewall, bad key),
/// `on_unavailable` decides: "proceed" (default) acts as if there were no
/// review, "hold" alerts only. After a failure, calls are skipped for
/// `breaker_secs` so a blocked API does not slow every incident down.
/// Evidence comes from possibly hostile hosts, so it is passed to the model
/// strictly as data, and a veto never applies to the rules in `never_veto`.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields, default)]
pub struct AiCfg {
    pub enabled: bool,
    /// "anthropic" (Claude, default) or "openai" (ChatGPT).
    pub provider: String,
    pub api_key: String,
    /// Empty: the provider's default model.
    pub model: String,
    /// API base URL: an internal gateway or proxy endpoint if direct access
    /// is not allowed. Empty: the provider's public API.
    pub base_url: String,
    /// HTTP(S) proxy for outbound calls, e.g. "http://proxy.internal:3128".
    pub proxy: String,
    /// Also send it the lines that changed in a file, not only how many.
    pub send_file_lines: bool,
    /// Review every incident at or above `min_severity` (advisory).
    pub review_incidents: bool,
    pub min_severity: String,
    pub gate: String,
    pub veto_confidence: f64,
    pub never_veto: Vec<String>,
    pub on_unavailable: String,
    /// Time allowed for the containment double-check.
    pub gate_timeout_secs: u64,
    /// Time allowed for advisory reviews.
    pub timeout_secs: u64,
    pub max_tokens: u32,
    pub breaker_secs: u64,

    #[serde(skip)]
    pub severity: Option<Severity>,
}

impl Default for AiCfg {
    fn default() -> Self {
        AiCfg {
            enabled: false,
            provider: "anthropic".into(),
            api_key: String::new(),
            model: String::new(),
            base_url: String::new(),
            proxy: String::new(),
            send_file_lines: false,
            review_incidents: true,
            min_severity: "high".into(),
            gate: "advise".into(),
            veto_confidence: 0.9,
            never_veto: vec![
                "honeytoken.tripped".into(),
                "honeytoken.used_elsewhere".into(),
                "fim.canary".into(),
            ],
            on_unavailable: "proceed".into(),
            gate_timeout_secs: 12,
            timeout_secs: 45,
            max_tokens: 1500,
            breaker_secs: 300,
            severity: None,
        }
    }
}

/// An identity provider in which accounts are disabled when an agent
/// locks them on a host.
#[derive(Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct DirectoryCfg {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// Act only for incidents at or above this severity.
    #[serde(default = "d_dir_sev")]
    pub min_severity: String,
    /// Record what would be done without calling the provider.
    #[serde(default)]
    pub dry_run: bool,
    /// How a host account name maps to a directory login: `{user}` is the
    /// local name, e.g. "{user}@example.com".
    #[serde(default = "d_login")]
    pub login_format: String,
    /// Logins never disabled (break-glass and service accounts).
    #[serde(default)]
    pub protect: Vec<String>,
    /// Hard cap on disables per hour, so a flood of incidents (or an
    /// attacker gaming the agent) cannot lock out the whole company.
    #[serde(default = "d_per_hour")]
    pub max_per_hour: u32,
    /// Okta org URL, or Active Directory LDAP URL (ldaps://dc:636).
    #[serde(default)]
    pub url: Option<String>,
    /// Okta API token (SSWS).
    #[serde(default)]
    pub api_token: Option<String>,
    /// Entra ID.
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Overrides for sovereign clouds and tests.
    #[serde(default)]
    pub login_url: Option<String>,
    #[serde(default)]
    pub graph_url: Option<String>,
    /// Active Directory.
    #[serde(default)]
    pub bind_dn: Option<String>,
    #[serde(default)]
    pub bind_password: Option<String>,
    #[serde(default)]
    pub base_dn: Option<String>,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Upgrade a plain ldap:// connection with StartTLS.
    #[serde(default)]
    pub starttls: bool,

    #[serde(skip)]
    pub severity: Option<Severity>,
}

impl DirectoryCfg {
    pub fn min(&self) -> Severity {
        self.severity.unwrap_or(Severity::Critical)
    }
    /// Directory login for a local account name.
    pub fn login_for(&self, user: &str) -> String {
        self.login_format.replace("{user}", user)
    }
    pub fn protects(&self, login: &str) -> bool {
        self.protect.iter().any(|p| p.eq_ignore_ascii_case(login))
    }
}

/// Ban the attacker's address in CrowdSec (its local API, "LAPI").
#[derive(Deserialize, Debug, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct CrowdsecCfg {
    pub enabled: bool,
    /// The one LAPI that all bouncers read.
    pub url: String,
    /// A machine account there (`cscli machines add`).
    pub machine_id: String,
    pub password: String,
    /// Extra CA certificate (PEM) trusted for the LAPI.
    pub ca_file: Option<PathBuf>,
    /// Findings at or above this severity count. In an incident that
    /// contained its host, all that name an attacker's address do.
    pub min_severity: String,
    /// How long a ban lasts: "30m", "4h", "2d".
    pub duration: String,
    /// Addresses and networks that are never banned.
    pub never_ban: Vec<String>,
    /// Also ban private addresses (RFC 1918, 100.64.0.0/10, fc00::/7).
    pub ban_private: bool,
    /// Different addresses banned per hour, half of it for any one host.
    pub max_per_hour: u32,
    /// Also ban for hosts that only alerted, or were kept from acting.
    pub ban_without_containment: bool,
    /// Record what would be banned without telling CrowdSec.
    pub dry_run: bool,

    #[serde(skip)]
    pub severity: Option<Severity>,
    #[serde(skip)]
    pub duration_secs: u64,
    #[serde(skip)]
    pub never_nets: Vec<(IpAddr, u8)>,
}

impl Default for CrowdsecCfg {
    fn default() -> Self {
        CrowdsecCfg {
            enabled: false,
            url: "http://127.0.0.1:8080".into(),
            machine_id: String::new(),
            password: String::new(),
            ca_file: None,
            min_severity: "critical".into(),
            duration: "4h".into(),
            never_ban: Vec::new(),
            ban_private: false,
            max_per_hour: 10,
            ban_without_containment: false,
            dry_run: false,
            severity: None,
            duration_secs: 4 * 3600,
            never_nets: Vec::new(),
        }
    }
}

impl CrowdsecCfg {
    pub fn min(&self) -> Severity {
        self.severity.unwrap_or(Severity::Critical)
    }

    fn validate(&mut self, server: &ServerCfg) -> Result<(), String> {
        self.severity = Some(
            self.min_severity
                .parse::<Severity>()
                .map_err(|e| format!("crowdsec.min_severity: {}", e))?,
        );
        // (LAPI versions before 1.8 forget alerts, with their bans, after
        // seven days.)
        self.duration_secs = tripvex_common::span::parse(&self.duration)
            .filter(|s| (60..=7 * 86_400 - 3600).contains(s))
            .ok_or_else(|| {
                format!(
                    "crowdsec.duration '{}' must be between \"1m\" and \"167h\" (a number and s, m, h or d)",
                    self.duration
                )
            })?;
        self.never_nets = self
            .never_ban
            .iter()
            .map(|c| {
                let (ip, bits) = parse_cidr(c).map_err(|e| format!("crowdsec.never_ban: {}", e))?;
                // ("::ffff:198.51.100.0/120": addresses are compared as IPv4.)
                Ok::<_, String>(match ip.to_canonical() {
                    v4 if v4 != ip && bits >= 96 => (v4, bits - 96),
                    _ => (ip, bits),
                })
            })
            .collect::<Result<_, _>>()?;
        if self.max_per_hour == 0 {
            return Err(
                "crowdsec.max_per_hour must be at least 1 (enabled = false turns bans off)".into(),
            );
        }
        let u = parse_url(&self.url).map_err(|e| format!("crowdsec.url: {}", e))?;
        if !self.enabled {
            return Ok(());
        }
        let here = u.host.eq_ignore_ascii_case("localhost")
            || u.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if !u.https && !here {
            return Err("crowdsec.url must be https:// unless CrowdSec runs on this machine (127.0.0.1): the password would cross the network readable. See docs/CROWDSEC.md".into());
        }
        for (name, v) in [
            ("machine_id", &self.machine_id),
            ("password", &self.password),
        ] {
            if v.trim().is_empty() {
                return Err(format!(
                    "crowdsec.{} is required (create a machine account with `cscli machines add`, see docs/CROWDSEC.md)",
                    name
                ));
            }
            if v.starts_with("REPLACE-WITH") {
                return Err(format!("crowdsec.{} still holds the example value", name));
            }
        }
        if server.public_url.is_none() {
            return Err("crowdsec needs server.public_url: the address your agents reach this server at must never be banned, and the server cannot find it out by itself".into());
        }
        if server.agent_auth == "shared" {
            return Err("crowdsec needs per-agent keys: with server.agent_auth = \"shared\" anyone who has the agent token could have any address banned. Set it to \"mixed\" or \"per_agent\"".into());
        }
        // (An unusable ca_file: found here, or no address is ever banned and
        // no alarm says so.)
        crate::crowdsec::Client::new(self).map(|_| ())
    }
}

/// See `Config::storage`.
pub struct Storage {
    pub location: Location,
    /// The audit key, none, or why it cannot be read now.
    pub audit_key: Result<Option<String>, String>,
}

fn parse_phase(s: &str) -> Result<Phase, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "detected" => Ok(Phase::Detected),
        "evidence" => Ok(Phase::Evidence),
        "action" => Ok(Phase::Action),
        o => Err(format!(
            "unknown phase '{}' (use detected, evidence, action)",
            o
        )),
    }
}

fn present(v: &Option<String>) -> bool {
    v.as_deref().is_some_and(|s| !s.trim().is_empty())
}

/// Replace `file:` / `env:` references with the secret they point to.
pub fn resolve_secret(field: &str, v: &mut String) -> Result<(), String> {
    if let Some(path) = v.strip_prefix("file:") {
        let text = std::fs::read_to_string(path.trim())
            .map_err(|e| format!("{}: cannot read {}: {}", field, path.trim(), e))?;
        *v = text.trim_end_matches(['\r', '\n']).to_string();
    } else if let Some(name) = v.strip_prefix("env:") {
        *v = std::env::var(name.trim())
            .map_err(|_| format!("{}: environment variable {} is not set", field, name.trim()))?;
    }
    Ok(())
}

fn resolve_opt(field: &str, v: &mut Option<String>) -> Result<(), String> {
    if let Some(s) = v.as_mut() {
        resolve_secret(field, s)?;
    }
    Ok(())
}

/// Parse "10.0.0.0/8", "192.0.2.7" or "2001:db8::/32".
pub fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let (ip, bits) = match s.trim().split_once('/') {
        Some((ip, b)) => (ip, Some(b)),
        None => (s.trim(), None),
    };
    let ip: IpAddr = ip
        .parse()
        .map_err(|_| format!("'{}' is not an address or CIDR", s))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = match bits {
        Some(b) => b
            .parse::<u8>()
            .ok()
            .filter(|b| *b <= max)
            .ok_or_else(|| format!("'{}' has an invalid prefix length", s))?,
        None => max,
    };
    Ok((ip, bits))
}

pub fn cidr_contains(net: &(IpAddr, u8), ip: &IpAddr) -> bool {
    match (net.0, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            let mask = if net.1 == 0 {
                0
            } else {
                u32::MAX << (32 - net.1)
            };
            u32::from(n) & mask == u32::from(*a) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            let mask = if net.1 == 0 {
                0
            } else {
                u128::MAX << (128 - net.1)
            };
            u128::from(n) & mask == u128::from(*a) & mask
        }
        _ => false,
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
        Config::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let mut cfg: Config = toml::from_str(text).map_err(|e| format!("config error: {}", e))?;
        cfg.resolve_secrets()?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Only what is needed to reach the stored data. Backing up and restoring
    /// must work while the server is stopped, and then other secrets the file
    /// names (systemd credentials) may not exist.
    pub fn storage(path: &Path) -> Result<Storage, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
        let mut cfg: Config = toml::from_str(&text).map_err(|e| format!("config error: {}", e))?;
        let s = &mut cfg.server;
        resolve_opt("server.database_url", &mut s.database_url)?;
        let location = match s.database_url.as_deref().filter(|u| !u.trim().is_empty()) {
            Some(u) => Location::parse(u)?,
            None => Location::Sqlite(s.db_path.clone()),
        };
        let audit_key =
            resolve_opt("server.audit_key", &mut s.audit_key).map(|()| s.audit_key.take());
        Ok(Storage {
            location,
            audit_key: audit_key.map(|k| k.filter(|k| !k.is_empty())),
        })
    }

    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        self.server
            .listen
            .parse()
            .map_err(|_| format!("server.listen '{}' is not ip:port", self.server.listen))
    }

    pub fn tls(&self) -> Option<(&str, &str)> {
        match (
            self.server.tls_cert.as_deref(),
            self.server.tls_key.as_deref(),
        ) {
            (Some(c), Some(k)) if !c.is_empty() && !k.is_empty() => Some((c, k)),
            _ => None,
        }
    }

    pub fn location(&self) -> Location {
        self.server
            .location
            .clone()
            .unwrap_or_else(|| Location::Sqlite(self.server.db_path.clone()))
    }

    fn resolve_secrets(&mut self) -> Result<(), String> {
        let s = &mut self.server;
        for t in s.agent_tokens.iter_mut() {
            resolve_secret("server.agent_tokens", t)?;
        }
        resolve_secret("server.admin_token", &mut s.admin_token)?;
        resolve_opt("server.metrics_token", &mut s.metrics_token)?;
        resolve_opt("server.audit_key", &mut s.audit_key)?;
        resolve_opt("server.database_url", &mut s.database_url)?;
        resolve_opt("server.agent_key_secret", &mut s.agent_key_secret)?;
        resolve_secret("ai.api_key", &mut self.ai.api_key)?;
        resolve_secret("canary.aws_ingest_token", &mut self.canary.aws_ingest_token)?;
        for k in self.canary.aws_keys.iter_mut() {
            resolve_secret("canary.aws_key.secret_access_key", &mut k.secret_access_key)?;
        }
        for n in self.notifiers.iter_mut() {
            for v in [
                &mut n.url,
                &mut n.routing_key,
                &mut n.api_key,
                &mut n.token,
                &mut n.bot_token,
                &mut n.secret,
            ] {
                resolve_opt("notifier", v)?;
            }
        }
        for d in self.directories.iter_mut() {
            for v in [&mut d.api_token, &mut d.client_secret, &mut d.bind_password] {
                resolve_opt("directory", v)?;
            }
        }
        resolve_secret("crowdsec.password", &mut self.crowdsec.password)
    }

    fn validate(&mut self) -> Result<(), String> {
        let s = &mut self.server;
        s.listen
            .parse::<SocketAddr>()
            .map_err(|_| format!("server.listen '{}' is not ip:port", s.listen))?;
        if s.agent_tokens.is_empty() {
            return Err("server.agent_tokens must contain at least one token (generate one with `tripvex-server gen-token`)".into());
        }
        for (name, v) in s
            .agent_tokens
            .iter()
            .map(|t| ("agent_tokens", t))
            .chain([
                ("admin_token", &s.admin_token),
                ("canary.aws_ingest_token", &self.canary.aws_ingest_token),
            ])
            .chain(s.metrics_token.iter().map(|t| ("metrics_token", t)))
            .chain(s.audit_key.iter().map(|t| ("audit_key", t)))
            .chain(s.agent_key_secret.iter().map(|t| ("agent_key_secret", t)))
        {
            if v.starts_with("REPLACE-WITH") {
                return Err(format!("{} still holds the example value, which is public: set your own (tripvex-server gen-token)", name));
            }
        }
        if s.agent_tokens.iter().any(|t| t.len() < MIN_TOKEN_LEN) {
            return Err(format!(
                "every entry of server.agent_tokens must be at least {} characters",
                MIN_TOKEN_LEN
            ));
        }
        if !matches!(s.agent_auth.as_str(), "mixed" | "per_agent" | "shared") {
            return Err("server.agent_auth must be \"mixed\", \"per_agent\" or \"shared\"".into());
        }
        if !matches!(s.enrollment.as_str(), "open" | "approval") {
            return Err("server.enrollment must be \"open\" or \"approval\"".into());
        }
        if s.enrollment == "approval" && s.agent_auth == "shared" {
            return Err("server.enrollment = \"approval\" needs per-agent keys: agent_auth must be \"mixed\" or \"per_agent\"".into());
        }
        if let Some(k) = &s.agent_key_secret {
            if k.is_empty() {
                s.agent_key_secret = None;
            } else if k.len() < MIN_TOKEN_LEN {
                return Err(format!(
                    "server.agent_key_secret must be at least {} characters",
                    MIN_TOKEN_LEN
                ));
            }
        }
        if !s.admin_token.is_empty() {
            if s.admin_token.len() < MIN_TOKEN_LEN {
                return Err(format!(
                    "server.admin_token must be at least {} characters (or empty to disable it)",
                    MIN_TOKEN_LEN
                ));
            }
            if s.agent_tokens.iter().any(|t| t == &s.admin_token) {
                return Err("server.admin_token must differ from the agent tokens".into());
            }
        }
        if let Some(t) = &s.metrics_token {
            if t.is_empty() {
                s.metrics_token = None;
            } else if t.len() < MIN_TOKEN_LEN {
                return Err(format!(
                    "server.metrics_token must be at least {} characters",
                    MIN_TOKEN_LEN
                ));
            }
        }
        if let Some(k) = &s.audit_key {
            if k.is_empty() {
                s.audit_key = None;
            } else if k.len() < MIN_TOKEN_LEN {
                return Err(format!(
                    "server.audit_key must be at least {} characters",
                    MIN_TOKEN_LEN
                ));
            }
        }
        if present(&s.tls_cert) != present(&s.tls_key) {
            return Err("server.tls_cert and server.tls_key must be set together".into());
        }
        if s.offline_after_secs < 10 {
            return Err("server.offline_after_secs must be at least 10".into());
        }
        if let Some(u) = &s.public_url {
            if u.is_empty() {
                s.public_url = None;
            } else {
                parse_url(u).map_err(|e| format!("server.public_url: {}", e))?;
            }
        }
        if s.db_path.trim().is_empty() {
            return Err("server.db_path must not be empty".into());
        }
        s.location = match s.database_url.as_deref().filter(|u| !u.trim().is_empty()) {
            Some(u) => Some(Location::parse(u)?),
            None => None,
        };
        if !(1..=512).contains(&s.db_pool_size) {
            return Err("server.db_pool_size must be between 1 and 512".into());
        }
        s.proxies = s
            .trusted_proxies
            .iter()
            .map(|c| parse_cidr(c).map_err(|e| format!("server.trusted_proxies: {}", e)))
            .collect::<Result<_, _>>()?;
        s.admin_nets = s
            .admin_networks
            .iter()
            .map(|c| parse_cidr(c).map_err(|e| format!("server.admin_networks: {}", e)))
            .collect::<Result<_, _>>()?;
        if !matches!(s.log_format.as_str(), "text" | "json") {
            return Err("server.log_format must be \"text\" or \"json\"".into());
        }
        if s.request_timeout_secs == 0 || s.max_concurrent_requests == 0 {
            return Err(
                "server.request_timeout_secs and server.max_concurrent_requests must be positive"
                    .into(),
            );
        }
        if s.max_connections == 0
            || s.max_connections_per_address == 0
            || s.header_timeout_secs == 0
            || s.idle_timeout_secs == 0
        {
            return Err("server.max_connections, max_connections_per_address, header_timeout_secs and idle_timeout_secs must be positive".into());
        }
        if s.heartbeat_flush_ms > 30_000 {
            return Err("server.heartbeat_flush_ms must be at most 30000".into());
        }
        if s.delivery_concurrency == 0 {
            return Err("server.delivery_concurrency must be positive".into());
        }

        let a = &mut self.ai;
        a.severity = Some(
            a.min_severity
                .parse::<Severity>()
                .map_err(|e| format!("ai.min_severity: {}", e))?,
        );
        if !matches!(a.gate.as_str(), "off" | "advise" | "veto") {
            return Err("ai.gate must be \"off\", \"advise\" or \"veto\"".into());
        }
        if !matches!(a.on_unavailable.as_str(), "proceed" | "hold") {
            return Err("ai.on_unavailable must be \"proceed\" or \"hold\"".into());
        }
        if !(0.5..=1.0).contains(&a.veto_confidence) {
            return Err("ai.veto_confidence must be between 0.5 and 1.0".into());
        }
        if a.gate_timeout_secs == 0 || a.gate_timeout_secs > 120 || a.timeout_secs == 0 {
            return Err("ai.gate_timeout_secs must be 1-120 and ai.timeout_secs positive".into());
        }
        if a.enabled && a.gate_timeout_secs >= self.server.request_timeout_secs {
            return Err("ai.gate_timeout_secs must be below server.request_timeout_secs".into());
        }
        if !crate::ai::PROVIDERS.contains(&a.provider.as_str()) {
            return Err("ai.provider must be \"anthropic\" or \"openai\"".into());
        }
        // The proxy and endpoint also serve a key saved from the dashboard.
        if !a.base_url.trim().is_empty() {
            parse_url(&a.base_url).map_err(|e| format!("ai.base_url: {}", e))?;
        }
        if !a.proxy.is_empty() {
            tripvex_common::http::Proxy::parse(&a.proxy).map_err(|e| format!("ai.proxy: {}", e))?;
        }
        if a.enabled && a.api_key.trim().is_empty() {
            return Err(
                "ai.api_key is required when ai.enabled = true (use \"env:ANTHROPIC_API_KEY\" or \"env:OPENAI_API_KEY\"), or add the key in the dashboard instead"
                    .into(),
            );
        }

        let c = &mut self.correlation;
        if c.window_secs < 60 {
            return Err("correlation.window_secs must be at least 60".into());
        }
        c.notify_at_hosts.sort_unstable();
        c.notify_at_hosts.dedup();
        c.notify_at_hosts.retain(|n| *n >= 2);

        let b = &self.fleet_brake;
        if b.max_hosts < 1 {
            return Err(
                "fleet_brake.max_hosts must be at least 1 (enabled = false switches the brake off)"
                    .into(),
            );
        }
        if !(1..=10_080).contains(&b.window_minutes) {
            return Err("fleet_brake.window_minutes must be between 1 and 10080 (a week)".into());
        }
        if b.enabled && b.rules.is_empty() {
            return Err("fleet_brake.rules must name at least one rule (enabled = false switches the brake off)".into());
        }
        for r in &b.rules {
            if !crate::clip::plain_rule(r) {
                return Err(format!("fleet_brake.rules: '{}' is not a rule name", r));
            }
            if crate::brake::NEVER_HELD.iter().any(|n| r.starts_with(n)) {
                return Err(format!(
                    "fleet_brake.rules: {} is never routine, and must always contain a host",
                    r
                ));
            }
        }

        let k = &mut self.canary;
        if !k.domain.is_empty() {
            let d = k.domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if d.split('.').count() < 2
                || d.split('.').any(|l| {
                    l.is_empty()
                        || l.len() > 63
                        || !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                })
            {
                return Err(format!(
                    "canary.domain '{}' is not a valid domain",
                    k.domain
                ));
            }
            let own = self
                .server
                .public_url
                .as_deref()
                .and_then(|u| parse_url(u).ok());
            if own.is_some_and(|u| {
                let h = u.host.to_ascii_lowercase();
                h == d || h.ends_with(&format!(".{}", d))
            }) {
                return Err(
                    "canary.domain must not contain this server's own name (server.public_url)"
                        .into(),
                );
            }
            k.domain = d;
        }
        if !k.dns_listen.is_empty() {
            if k.domain.is_empty() {
                return Err("canary.dns_listen needs canary.domain".into());
            }
            k.dns_listen
                .parse::<SocketAddr>()
                .map_err(|_| format!("canary.dns_listen '{}' is not ip:port", k.dns_listen))?;
        }
        if !k.dns_answer_ip.is_empty() {
            k.answer_ip = Some(k.dns_answer_ip.parse().map_err(|_| {
                format!(
                    "canary.dns_answer_ip '{}' is not an IPv4 address",
                    k.dns_answer_ip
                )
            })?);
        }
        if !k.aws_ingest_token.is_empty() && k.aws_ingest_token.len() < MIN_TOKEN_LEN {
            return Err(format!(
                "canary.aws_ingest_token must be at least {} characters",
                MIN_TOKEN_LEN
            ));
        }
        for key in &k.aws_keys {
            let id = &key.access_key_id;
            if !(id.starts_with("AKIA")
                && id.len() == 20
                && id.chars().all(|c| c.is_ascii_alphanumeric()))
                || key.secret_access_key.len() < 30
            {
                return Err(format!(
                    "canary.aws_key '{}' is not an AWS access key pair",
                    id
                ));
            }
        }
        if !k.aws_keys.is_empty() && k.aws_ingest_token.is_empty() {
            return Err(
                "canary.aws_key needs canary.aws_ingest_token, or nobody can report its use".into(),
            );
        }

        let mut names = HashSet::new();
        for (i, n) in self.notifiers.iter_mut().enumerate() {
            let at = format!("notifier #{} ({})", i + 1, n.kind);
            if !NOTIFIER_TYPES.contains(&n.kind.as_str()) {
                return Err(format!(
                    "{}: unknown type; supported: {}",
                    at,
                    NOTIFIER_TYPES.join(", ")
                ));
            }
            if n.name.trim().is_empty() {
                n.name = n.kind.clone();
                if names.contains(&n.name) {
                    n.name = format!("{}-{}", n.kind, i + 1);
                }
            }
            if n.name.chars().any(|c| c.is_control()) || n.name.len() > 64 {
                return Err(format!("{}: invalid name", at));
            }
            if !names.insert(n.name.clone()) {
                return Err(format!("{}: duplicate notifier name '{}'", at, n.name));
            }
            n.severity = Some(
                n.min_severity
                    .parse::<Severity>()
                    .map_err(|e| format!("{}: min_severity: {}", at, e))?,
            );
            n.phase_list = match &n.phases {
                Some(list) => {
                    let mut out = Vec::new();
                    for p in list {
                        out.push(parse_phase(p).map_err(|e| format!("{}: {}", at, e))?);
                    }
                    if out.is_empty() {
                        return Err(format!("{}: phases must not be empty", at));
                    }
                    out
                }
                None if n.kind == "webhook" => {
                    vec![Phase::Detected, Phase::Evidence, Phase::Action]
                }
                None => vec![Phase::Detected, Phase::Action],
            };
            for (field, list) in [("only_rules", &n.only_rules), ("only_hosts", &n.only_hosts)] {
                if list.as_ref().is_some_and(Vec::is_empty) {
                    return Err(format!("{}: {} must name at least one", at, field));
                }
            }
            for (field, list) in [
                ("also_rules", Some(&n.also_rules)),
                ("only_rules", n.only_rules.as_ref()),
                ("except_rules", Some(&n.except_rules)),
            ] {
                for r in list.into_iter().flatten() {
                    if !crate::clip::plain_rule(&r.replace('*', "x")) {
                        return Err(format!("{}: {}: '{}' is not a rule name", at, field, r));
                    }
                }
            }
            for (field, list) in [
                ("only_hosts", n.only_hosts.as_ref()),
                ("except_hosts", Some(&n.except_hosts)),
            ] {
                for h in list.into_iter().flatten() {
                    if h.is_empty() || h.chars().any(|c| c.is_whitespace() || c.is_control()) {
                        return Err(format!("{}: {}: '{}' is not a host name", at, field, h));
                    }
                }
            }
            let need = |ok: bool, field: &str| {
                if ok {
                    Ok(())
                } else {
                    Err(format!("{}: '{}' is required", at, field))
                }
            };
            match n.kind.as_str() {
                "pagerduty" => need(present(&n.routing_key), "routing_key")?,
                "alertmanager" | "slack" | "discord" | "teams" | "ntfy" | "webhook" => {
                    need(present(&n.url), "url")?
                }
                "opsgenie" | "datadog" => need(present(&n.api_key), "api_key")?,
                "splunk_hec" => {
                    need(present(&n.url), "url")?;
                    need(present(&n.token), "token")?;
                }
                "telegram" => {
                    need(present(&n.bot_token), "bot_token")?;
                    need(present(&n.chat_id), "chat_id")?;
                }
                _ => {}
            }
            if let Some(r) = n.region.as_deref() {
                if !matches!(r, "" | "us" | "eu") {
                    return Err(format!("{}: region must be \"us\" or \"eu\"", at));
                }
            }
            if let Some(u) = n.url.as_deref().filter(|u| !u.is_empty()) {
                parse_url(u).map_err(|e| format!("{}: url: {}", at, e))?;
            }
            for (k, v) in &n.headers {
                if k.is_empty() || k.contains([':', '\r', '\n', ' ']) || v.contains(['\r', '\n']) {
                    return Err(format!("{}: invalid header '{}'", at, k));
                }
            }
        }

        let mut names = HashSet::new();
        for (i, d) in self.directories.iter_mut().enumerate() {
            let at = format!("directory #{} ({})", i + 1, d.kind);
            if !DIRECTORY_TYPES.contains(&d.kind.as_str()) {
                return Err(format!(
                    "{}: unknown type; supported: {}",
                    at,
                    DIRECTORY_TYPES.join(", ")
                ));
            }
            if d.name.trim().is_empty() {
                d.name = d.kind.clone();
            }
            if d.name.chars().any(|c| c.is_control()) || d.name.len() > 64 {
                return Err(format!("{}: invalid name", at));
            }
            if !names.insert(d.name.clone()) {
                return Err(format!("{}: duplicate directory name '{}'", at, d.name));
            }
            d.severity = Some(
                d.min_severity
                    .parse::<Severity>()
                    .map_err(|e| format!("{}: min_severity: {}", at, e))?,
            );
            if !d.login_format.contains("{user}") {
                return Err(format!("{}: login_format must contain {{user}}", at));
            }
            if d.max_per_hour == 0 {
                return Err(format!(
                    "{}: max_per_hour must be at least 1 (set enabled = false to turn it off)",
                    at
                ));
            }
            let need = |ok: bool, field: &str| {
                if ok {
                    Ok(())
                } else {
                    Err(format!("{}: '{}' is required", at, field))
                }
            };
            match d.kind.as_str() {
                "okta" => {
                    need(present(&d.url), "url")?;
                    need(present(&d.api_token), "api_token")?;
                    parse_url(d.url.as_deref().unwrap_or(""))
                        .map_err(|e| format!("{}: url: {}", at, e))?;
                }
                "entra" => {
                    need(present(&d.tenant_id), "tenant_id")?;
                    need(present(&d.client_id), "client_id")?;
                    need(present(&d.client_secret), "client_secret")?;
                }
                "active_directory" => {
                    need(present(&d.url), "url")?;
                    need(present(&d.bind_dn), "bind_dn")?;
                    need(present(&d.bind_password), "bind_password")?;
                    need(present(&d.base_dn), "base_dn")?;
                    let u = d.url.as_deref().unwrap_or("");
                    if !(u.starts_with("ldaps://") || (u.starts_with("ldap://") && d.starttls)) {
                        return Err(format!(
                            "{}: url must be ldaps://, or ldap:// with starttls = true (credentials and account changes must be encrypted)",
                            at
                        ));
                    }
                }
                _ => {}
            }
        }
        self.crowdsec.validate(&self.server)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const AGENT_TOKEN: &str = "agent-token-0123456789abcdef-0123";
    pub const ADMIN_TOKEN: &str = "admin-token-0123456789abcdef-0123";

    pub fn base() -> String {
        format!(
            "[server]\nlisten = \"127.0.0.1:0\"\ndb_path = \":memory:\"\nagent_tokens = [\"{}\"]\nadmin_token = \"{}\"\n",
            AGENT_TOKEN, ADMIN_TOKEN
        )
    }

    #[test]
    fn minimal_ok() {
        let c = Config::parse(&base()).unwrap();
        assert_eq!(c.server.offline_after_secs, 180);
        assert_eq!(c.server.retention_days, 90);
        assert!(c.tls().is_none());
        assert_eq!(c.location(), Location::Sqlite(":memory:".into()));
        assert!(c.correlation.enabled);
        // On by default, with room for a real host under attack.
        assert_eq!(c.limits.incidents_per_hour, 300);
        assert!(c.fleet_brake.enabled && c.fleet_brake.max_hosts == 5);
    }

    #[test]
    fn fleet_brake_settings_are_checked() {
        let p = |s: &str| Config::parse(&format!("{}[fleet_brake]\n{}\n", base(), s));
        assert_eq!(p("max_hosts = 1").unwrap().fleet_brake.max_hosts, 1);
        for bad in [
            "max_hosts = 0",
            "window_minutes = 0",
            "rules = []",
            "rules = [\"a b\"]",
            "rules = [\"log.cleared\"]",
            "hosts = 3",
        ] {
            assert!(p(bad).is_err(), "{}", bad);
        }
        assert!(p("enabled = false\nrules = []").is_ok());
    }

    #[test]
    fn rejects_bad_tokens() {
        assert!(
            Config::parse("[server]\nadmin_token = \"admin-token-0123456789abcdef-0123\"\n")
                .is_err()
        );
        let short = base().replace(AGENT_TOKEN, "short");
        assert!(Config::parse(&short).unwrap_err().contains("at least 24"));
        let short_admin = base().replace(ADMIN_TOKEN, "short");
        assert!(Config::parse(&short_admin)
            .unwrap_err()
            .contains("admin_token"));
        // An empty admin token disables break-glass access.
        let none = base().replace(ADMIN_TOKEN, "");
        assert!(Config::parse(&none).unwrap().server.admin_token.is_empty());
        let same = base().replace(ADMIN_TOKEN, AGENT_TOKEN);
        assert!(Config::parse(&same).unwrap_err().contains("differ"));
    }

    #[test]
    fn secrets_from_files_and_environment() {
        let dir = std::env::temp_dir().join(format!("tripvex-secret-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("admin");
        std::fs::write(&f, format!("{}\n", ADMIN_TOKEN)).unwrap();
        std::env::set_var("TRIPVEX_TEST_AGENT_TOKEN", AGENT_TOKEN);
        let text = base()
            .replace(
                &format!("\"{}\"", AGENT_TOKEN),
                "\"env:TRIPVEX_TEST_AGENT_TOKEN\"",
            )
            .replace(ADMIN_TOKEN, &format!("file:{}", f.display()));
        let c = Config::parse(&text).unwrap();
        assert_eq!(c.server.admin_token, ADMIN_TOKEN);
        assert_eq!(c.server.agent_tokens[0], AGENT_TOKEN);
        let missing = base().replace(ADMIN_TOKEN, "env:TRIPVEX_TEST_NOT_SET_ANYWHERE");
        assert!(Config::parse(&missing).unwrap_err().contains("not set"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn database_and_proxies() {
        let c = Config::parse(&format!(
            "{}database_url = \"postgres://tv:pw@db/tripvex\"\ntrusted_proxies = [\"10.0.0.0/8\", \"::1\"]\n",
            base()
        ))
        .unwrap();
        assert!(matches!(c.location(), Location::Postgres(_)));
        let net = c.server.proxies[0];
        assert!(cidr_contains(&net, &"10.9.8.7".parse().unwrap()));
        assert!(!cidr_contains(&net, &"11.0.0.1".parse().unwrap()));
        assert!(cidr_contains(&c.server.proxies[1], &"::1".parse().unwrap()));
        assert!(Config::parse(&format!("{}database_url = \"mysql://x\"\n", base())).is_err());
        assert!(
            Config::parse(&format!("{}trusted_proxies = [\"10.0.0.0/40\"]\n", base())).is_err()
        );
    }

    #[test]
    fn rejects_unknown_fields_and_half_tls() {
        assert!(Config::parse(&format!("{}bogus = 1\n", base())).is_err());
        assert!(Config::parse(&format!("{}tls_cert = \"/x.pem\"\n", base()))
            .unwrap_err()
            .contains("together"));
    }

    #[test]
    fn directory_and_canary_validation() {
        let ok = format!(
            "{}[canary]\ndomain = \"Canary.Example.NET.\"\ndns_listen = \"127.0.0.1:5353\"\ndns_answer_ip = \"192.0.2.10\"\n\
             [[directory]]\ntype = \"okta\"\nurl = \"https://example.okta.com\"\napi_token = \"t\"\nlogin_format = \"{{user}}@example.com\"\n\
             [[directory]]\ntype = \"active_directory\"\nurl = \"ldaps://dc01.example.com\"\nbind_dn = \"CN=x\"\nbind_password = \"p\"\nbase_dn = \"DC=example,DC=com\"\n",
            base()
        );
        let c = Config::parse(&ok).unwrap();
        assert_eq!(c.canary.domain, "canary.example.net");
        assert_eq!(c.directories[0].login_for("alice"), "alice@example.com");
        assert_eq!(c.directories[1].min(), Severity::Critical);
        let plain_ldap = ok.replace("ldaps://dc01", "ldap://dc01");
        assert!(Config::parse(&plain_ldap)
            .unwrap_err()
            .contains("encrypted"));
        let no_user = ok.replace("{user}@example.com", "everyone@example.com");
        assert!(Config::parse(&no_user).unwrap_err().contains("{user}"));
        let bad_domain = ok.replace("Canary.Example.NET.", "not a domain");
        assert!(Config::parse(&bad_domain).is_err());
        let orphan_key = format!(
            "{}[[canary.aws_key]]\naccess_key_id = \"AKIAABCDEFGHIJKLMNOP\"\nsecret_access_key = \"0123456789012345678901234567890123456789\"\n",
            base()
        );
        assert!(Config::parse(&orphan_key)
            .unwrap_err()
            .contains("aws_ingest_token"));
    }

    #[test]
    fn limits_that_only_matter_with_ai_do_not_stop_others() {
        let t = format!("{}request_timeout_secs = 10\n", base());
        assert!(Config::parse(&t).is_ok());
        let ai = format!("{}[ai]\nenabled = true\napi_key = \"k\"\n", t);
        assert!(Config::parse(&ai)
            .unwrap_err()
            .contains("gate_timeout_secs"));
        let own = format!(
            "{}public_url = \"https://tv.example.net\"\n[canary]\ndomain = \"example.net\"\n",
            base()
        );
        assert!(Config::parse(&own).unwrap_err().contains("own name"));
    }

    #[test]
    fn notifier_validation() {
        let c = Config::parse(&format!(
            "{}[[notifier]]\ntype = \"pagerduty\"\nrouting_key = \"k\"\nmin_severity = \"high\"\n[[notifier]]\ntype = \"webhook\"\nurl = \"http://127.0.0.1:1/x\"\n[[notifier]]\ntype = \"webhook\"\nurl = \"http://127.0.0.1:1/y\"\nphases = [\"action\"]\n",
            base()
        ))
        .unwrap();
        assert_eq!(c.notifiers[0].name, "pagerduty");
        assert_eq!(c.notifiers[0].min(), Severity::High);
        assert_eq!(
            c.notifiers[0].phase_list,
            vec![Phase::Detected, Phase::Action]
        );
        assert_eq!(c.notifiers[1].phase_list.len(), 3);
        assert_eq!(c.notifiers[2].name, "webhook-3");
        assert_eq!(c.notifiers[0].phase_list, [Phase::Detected, Phase::Action]);

        let missing = format!("{}[[notifier]]\ntype = \"slack\"\n", base());
        assert!(Config::parse(&missing)
            .unwrap_err()
            .contains("'url' is required"));
        let unknown = format!("{}[[notifier]]\ntype = \"carrier-pigeon\"\n", base());
        assert!(Config::parse(&unknown)
            .unwrap_err()
            .contains("unknown type"));
        let bad_phase = format!(
            "{}[[notifier]]\ntype = \"slack\"\nurl = \"https://x/y\"\nphases = [\"nope\"]\n",
            base()
        );
        assert!(Config::parse(&bad_phase)
            .unwrap_err()
            .contains("unknown phase"));
    }

    #[test]
    fn crowdsec_settings_are_checked() {
        let base = || format!("{}public_url = \"https://tripvex.example.com\"\n", base());
        let with = |extra: &str| {
            Config::parse(&format!(
                "{}[crowdsec]\nenabled = true\nmachine_id = \"tripvex\"\npassword = \"example\"\n{}",
                base(),
                extra
            ))
        };
        let c = with("never_ban = [\"198.51.100.0/24\", \"203.0.113.9\"]\nduration = \"90m\"")
            .unwrap()
            .crowdsec;
        assert_eq!((c.duration_secs, c.never_nets.len()), (5400, 2));
        let c6 = with("never_ban = [\"::ffff:198.51.100.0/120\"]").unwrap();
        assert_eq!(
            c6.crowdsec.never_nets,
            [parse_cidr("198.51.100.0/24").unwrap()]
        );
        assert_eq!(c.min(), Severity::Critical);
        assert!(!c.ban_private && !c.ban_without_containment && !c.dry_run);
        assert_eq!(with("").unwrap().crowdsec.duration_secs, 14_400);
        with("url = \"https://lapi.example.com:8080\"").unwrap();
        with("url = \"http://[::1]:8080\"").unwrap();
        with("duration = \"167h\"").unwrap();
        for (bad, why) in [
            ("url = \"http://lapi.example.com:8080\"", "https"),
            ("url = \"lapi.example.com\"", "url"),
            ("duration = \"30s\"", "duration"),
            ("duration = \"7d\"", "duration"),
            ("duration = \"4\"", "duration"),
            ("duration = \"\"", "duration"),
            ("duration = \"99999999999999999999h\"", "duration"),
            ("duration = \"9999999999999999d\"", "duration"),
            ("never_ban = [\"gateway\"]", "never_ban"),
            ("max_per_hour = 0", "max_per_hour"),
            ("min_severity = \"worst\"", "min_severity"),
            ("approval = true", "approval"),
            ("ca_file = \"/nope/ca.pem\"", "ca_file /nope/ca.pem"),
        ] {
            let e = with(bad).unwrap_err();
            assert!(e.contains(why), "{}: {}", bad, e);
        }
        // Off: nothing needs to be filled in.
        assert!(!Config::parse(&base()).unwrap().crowdsec.enabled);
        let off = format!("{}[crowdsec]\nca_file = \"/nope/ca.pem\"\n", base());
        assert!(!Config::parse(&off).unwrap().crowdsec.enabled);
        for (id, pw, why) in [
            ("", "example", "machine_id"),
            ("tripvex", "", "password"),
            ("tripvex", "REPLACE-WITH-PASSWORD", "example value"),
        ] {
            let e = Config::parse(&format!(
                "{}[crowdsec]\nenabled = true\nmachine_id = \"{}\"\npassword = \"{}\"\n",
                base(),
                id,
                pw
            ))
            .unwrap_err();
            assert!(e.contains(why), "{}", e);
        }
        // Anyone with the shared token could name any address.
        let e = Config::parse(&format!(
            "{}agent_auth = \"shared\"\n[crowdsec]\nenabled = true\nmachine_id = \"tripvex\"\npassword = \"example\"\n",
            base()
        ))
        .unwrap_err();
        assert!(e.contains("per-agent keys"), "{}", e);
        // The address its own agents need could be banned.
        let e = Config::parse(&format!(
            "{}[crowdsec]\nenabled = true\nmachine_id = \"tripvex\"\npassword = \"example\"\n",
            super::tests::base()
        ))
        .unwrap_err();
        assert!(e.contains("server.public_url"), "{}", e);
    }

    /// What a stopped server's config still tells: the systemd credentials it
    /// names are gone by then.
    #[test]
    fn storage_is_found_without_the_other_secrets() {
        let f = std::env::temp_dir().join(format!("tripvex-storage-{}.toml", std::process::id()));
        let text = "[server]\ndb_path = \"/x/t.db\"\nagent_tokens = [\"file:/nope/a\"]\naudit_key = \"file:/nope/k\"\n";
        std::fs::write(&f, text).unwrap();
        assert!(Config::load(&f).is_err());
        let s = Config::storage(&f).unwrap();
        assert_eq!(s.location, Location::Sqlite("/x/t.db".into()));
        assert!(s.audit_key.unwrap_err().contains("/nope/k"));
        std::fs::write(&f, base()).unwrap();
        assert_eq!(Config::storage(&f).unwrap().audit_key, Ok(None));
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn example_config_parses() {
        let text = include_str!("../server.example.toml");
        // As shipped it must be refused: its tokens are public. So must it
        // when only some of them were replaced.
        assert!(Config::parse(text).unwrap_err().contains("example value"));
        for left in [
            "agent_tokens = [\"",
            "admin_token = \"",
            "audit_key = \"",
            "agent_key_secret = \"",
        ] {
            let shipped = format!("\n{}REPLACE-WITH", left);
            assert!(text.contains(&shipped), "{}", left);
            let t = text
                .replace(&shipped, "\nKEEP")
                .replace("REPLACE-WITH", "my-own-secret")
                .replace("\nKEEP", &shipped);
            assert!(
                Config::parse(&t).unwrap_err().contains("example value"),
                "{}",
                left
            );
        }
        // CI does this with sed, once per line.
        let text = &text
            .lines()
            .map(|l| l.replacen("REPLACE-WITH", "my-own-secret", 1) + "\n")
            .collect::<String>();
        let c = Config::parse(text).unwrap();
        assert!(!c.server.agent_tokens.is_empty());
        // New installations approve their agents; old configs keep working.
        assert_eq!(c.server.enrollment, "approval");
        assert!(c.server.audit_key.is_some() && c.server.agent_key_secret.is_some());
        assert_eq!(Config::parse(&base()).unwrap().server.enrollment, "open");

        // Uncomment every "# setting" line: all documented examples must be valid.
        let full: String = text
            .lines()
            .map(|l| match l.strip_prefix("# ") {
                Some(rest) if !l.starts_with("##") => rest,
                _ => l,
            })
            .collect::<Vec<_>>()
            .join("\n");
        // The examples reference secrets in files and environment variables
        // that do not exist here; stand in plain values for them.
        let mut full = full;
        for scheme in ["\"file:", "\"env:"] {
            while let Some(start) = full.find(scheme) {
                let end = start + 1 + full[start + 1..].find('"').unwrap();
                full.replace_range(start..=end, "\"example-secret-value-0123456789abcdef\"");
            }
        }
        // This file is read when it is set.
        let ca = "ca_file = \"/etc/tripvex/tls/crowdsec-ca.pem\"";
        assert!(full.contains(ca));
        let e = Config::parse(&full).unwrap_err();
        assert!(e.contains("crowdsec: ca_file"), "{}", e);
        let c = Config::parse(&full.replace(ca, "")).unwrap();
        let mut kinds: Vec<&str> = c.notifiers.iter().map(|n| n.kind.as_str()).collect();
        kinds.sort();
        let mut all = NOTIFIER_TYPES.to_vec();
        all.sort();
        assert_eq!(kinds, all, "the example must document every notifier type");
        let mut dirs: Vec<&str> = c.directories.iter().map(|d| d.kind.as_str()).collect();
        dirs.sort();
        let mut all = DIRECTORY_TYPES.to_vec();
        all.sort();
        assert_eq!(dirs, all, "the example must document every directory type");
        assert!(c.tls().is_some());
        assert!(!c.canary.domain.is_empty());
    }
}
