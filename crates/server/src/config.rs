//! Server configuration (TOML).

use excubitor_common::http::parse_url;
use excubitor_common::{Phase, Severity};
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;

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

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerCfg,
    #[serde(default, rename = "notifier")]
    pub notifiers: Vec<NotifierCfg>,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct ServerCfg {
    #[serde(default = "d_listen")]
    pub listen: String,
    #[serde(default = "d_db")]
    pub db_path: String,
    #[serde(default)]
    pub agent_tokens: Vec<String>,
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
    #[serde(default = "d_retention")]
    pub retention_days: u64,
    #[serde(default)]
    pub public_url: Option<String>,
}

fn d_listen() -> String {
    "0.0.0.0:8443".into()
}
fn d_db() -> String {
    "/var/lib/excubitor-server/excubitor.db".into()
}
fn d_offline() -> u64 {
    180
}
fn d_retention() -> u64 {
    90
}
fn d_true() -> bool {
    true
}
fn d_min_sev() -> String {
    "medium".into()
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

impl NotifierCfg {
    pub fn min(&self) -> Severity {
        self.severity.unwrap_or(Severity::Medium)
    }
    pub fn wants(&self, sev: Severity, phase: Phase) -> bool {
        self.enabled && sev >= self.min() && self.phase_list.contains(&phase)
    }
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

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
        Config::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let mut cfg: Config = toml::from_str(text).map_err(|e| format!("config error: {}", e))?;
        cfg.validate()?;
        Ok(cfg)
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

    fn validate(&mut self) -> Result<(), String> {
        let s = &mut self.server;
        s.listen
            .parse::<SocketAddr>()
            .map_err(|_| format!("server.listen '{}' is not ip:port", s.listen))?;
        if s.agent_tokens.is_empty() {
            return Err("server.agent_tokens must contain at least one token (generate one with `excubitor-server gen-token`)".into());
        }
        if s.agent_tokens.iter().any(|t| t.len() < MIN_TOKEN_LEN) {
            return Err(format!(
                "every entry of server.agent_tokens must be at least {} characters",
                MIN_TOKEN_LEN
            ));
        }
        if s.admin_token.len() < MIN_TOKEN_LEN {
            return Err(format!(
                "server.admin_token must be at least {} characters",
                MIN_TOKEN_LEN
            ));
        }
        if s.agent_tokens.iter().any(|t| t == &s.admin_token) {
            return Err("server.admin_token must differ from the agent tokens".into());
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
        Ok(())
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
    }

    #[test]
    fn rejects_bad_tokens() {
        assert!(
            Config::parse("[server]\nadmin_token = \"admin-token-0123456789abcdef-0123\"\n")
                .is_err()
        );
        let short = base().replace(AGENT_TOKEN, "short");
        assert!(Config::parse(&short).unwrap_err().contains("at least 24"));
        let no_admin = base().replace(ADMIN_TOKEN, "");
        assert!(Config::parse(&no_admin)
            .unwrap_err()
            .contains("admin_token"));
        let same = base().replace(ADMIN_TOKEN, AGENT_TOKEN);
        assert!(Config::parse(&same).unwrap_err().contains("differ"));
    }

    #[test]
    fn rejects_unknown_fields_and_half_tls() {
        assert!(Config::parse(&format!("{}bogus = 1\n", base())).is_err());
        assert!(Config::parse(&format!("{}tls_cert = \"/x.pem\"\n", base()))
            .unwrap_err()
            .contains("together"));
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
        assert!(c.notifiers[0].wants(Severity::Critical, Phase::Detected));
        assert!(!c.notifiers[0].wants(Severity::Medium, Phase::Detected));
        assert!(!c.notifiers[0].wants(Severity::Critical, Phase::Evidence));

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
    fn example_config_parses() {
        let text = include_str!("../server.example.toml");
        let c = Config::parse(text).unwrap();
        assert!(!c.server.agent_tokens.is_empty());

        // Uncomment every "# setting" line: all documented examples must be valid.
        let full: String = text
            .lines()
            .map(|l| match l.strip_prefix("# ") {
                Some(rest) if !l.starts_with("##") => rest,
                _ => l,
            })
            .collect::<Vec<_>>()
            .join("\n");
        let c = Config::parse(&full).unwrap();
        let mut kinds: Vec<&str> = c.notifiers.iter().map(|n| n.kind.as_str()).collect();
        kinds.sort();
        let mut all = NOTIFIER_TYPES.to_vec();
        all.sort();
        assert_eq!(kinds, all, "the example must document every notifier type");
        assert!(c.tls().is_some());
    }
}
