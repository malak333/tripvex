//! Agent configuration (TOML).

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tripvex_common::{ResponseKind, Severity};

const EXAMPLE: &str = include_str!("../agent.example.toml");

/// The starter configuration for the system this runs on.
pub fn example() -> String {
    example_for(ALERTS_BY_DEFAULT)
}

fn example_for(alerts_by_default: bool) -> String {
    if !alerts_by_default {
        return EXAMPLE.to_string();
    }
    EXAMPLE.replace(
        "action = \"isolate\"",
        "# The Windows and macOS agents are alpha: they only alert unless you choose\n\
         # otherwise. Try \"isolate\" and `tripvex-agent release` on a test machine first.\n\
         action = \"alert\"",
    )
}

/// Windows and macOS agents are alpha: without `response.action` they alert.
const ALERTS_BY_DEFAULT: bool = cfg!(any(windows, target_os = "macos"));

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub agent: AgentCfg,
    pub server: ServerCfg,
    pub alert: AlertCfg,
    pub response: ResponseCfg,
    pub allow: AllowCfg,
    pub watch: WatchCfg,
    pub honeytokens: HoneyCfg,
    pub detect: DetectCfg,
    /// Per-rule overrides keyed by rule id, e.g. `[rules."proc.suspicious_path"]`.
    pub rules: BTreeMap<String, RuleCfg>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct AgentCfg {
    /// Stable agent id. Defaults to the hostname.
    pub id: String,
    pub state_dir: PathBuf,
    /// Seconds between detection passes.
    pub interval_secs: u64,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct ServerCfg {
    /// Tripvex server base URLs, tried in order.
    pub urls: Vec<String>,
    pub token: String,
    /// Extra PEM CA bundle to trust (self-signed server certificates).
    pub ca_file: Option<PathBuf>,
    pub heartbeat_secs: u64,
    /// Per-request timeout.
    pub timeout_secs: u64,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct AlertCfg {
    /// Findings at or above this severity open an incident (3 API calls).
    pub min_severity: Severity,
    /// Seconds during which an identical finding is not re-alerted.
    pub dedup_secs: u64,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct ResponseCfg {
    /// `isolate` (network cut-off, default on Linux), `shutdown` or `alert`
    /// (default on Windows and macOS).
    pub action: ResponseKind,
    /// Who arms the host: an administrator, with `tripvex-agent arm`
    /// (default), or the end of `alert_only_days`.
    pub arming: ArmingMode,
    /// The time to review alerts before containment is armed, counted from
    /// the agent's first run. 0 = armed at once, whatever `arming` says.
    pub alert_only_days: u64,
    /// Isolate or shut down even the machine that runs the Tripvex server,
    /// which leaves every other host without it.
    pub contain_server_host: bool,
    /// Isolate or shut down a Proxmox VE node like any other host (default).
    /// That can cut off or stop its guests, and take other nodes of its cluster
    /// down with it: false makes the agent there only alert.
    pub contain_hypervisor: bool,
    /// Also lock the account named in the triggering finding and end its
    /// sessions (never root / Administrator).
    pub lock_account: bool,
    /// Findings at or above this severity trigger `action`.
    pub min_severity: Severity,
    /// Log what would happen instead of doing it.
    pub dry_run: bool,
    /// `poweroff` (immediate, default) or `graceful`.
    pub shutdown_mode: String,
    /// After a response fires, do not fire again for this long (boot-loop guard).
    pub cooldown_secs: u64,
    /// Extra IPs / CIDRs that stay reachable while isolated (e.g. a jump host),
    /// on the ports of `isolate_allow_ports` only.
    pub isolate_allow: Vec<String>,
    /// Local TCP ports the `isolate_allow` hosts can still connect to while
    /// isolated (default SSH only). Everything else from them is cut, so an
    /// attacker on a jump host cannot keep using a hole in a web app.
    pub isolate_allow_ports: Vec<u16>,
    /// Before isolating or shutting down, ask the server for its AI review
    /// (a second opinion; the server's `[ai]` settings decide whether it can
    /// hold the containment).
    pub ai_review: bool,
    /// How long to wait for that review.
    pub review_timeout_secs: u64,
    /// When the server cannot be asked: "proceed" (default) or "hold".
    /// "hold" lets an attacker who blocks the server prevent containment,
    /// so it is not recommended.
    pub review_unreachable: String,
    /// Carry out account lockouts the server sends for incidents on other
    /// hosts (the same local account locked fleet-wide).
    pub fleet_lockout: bool,
    /// Carry out a release (reconnect the network, and unlock accounts
    /// unless asked to keep them locked) that a responder sends from the
    /// server's dashboard. false: only `tripvex-agent release` on the host.
    pub remote_release: bool,
    /// Local accounts never locked, whoever asks (root and uid 0 are
    /// always protected).
    pub never_lock: Vec<String>,
}

/// Who ends the alert-only time of a new host.
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ArmingMode {
    /// An administrator who has reviewed the alerts (default).
    #[default]
    Manual,
    /// The clock: `alert_only_days` after the first run.
    Auto,
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(deny_unknown_fields, default)]
pub struct AllowCfg {
    /// If non-empty, interactive logins by any other user are flagged.
    pub users: Vec<String>,
    /// If non-empty, remote logins from any other source are flagged.
    /// Entries are IPs, IPv4 CIDRs, or string prefixes such as `10.1.`.
    /// `auth.guessed_login` and `auth.login_from_banned` skip these.
    pub login_sources: Vec<String>,
    /// Process names never flagged by process rules.
    pub process_names: Vec<String>,
    /// Executable path prefixes never flagged by process rules.
    pub process_paths: Vec<String>,
    /// TCP ports that may start listening without an alert.
    pub listen_ports: Vec<u16>,
    /// Configuration management whose changes to watched files are reported
    /// but never contained (Linux, with kernel audit): "puppet", "chef",
    /// "salt", each optionally "@<login user>"; "ansible@<login user>".
    pub config_management: Vec<String>,
    /// Commands a service is known to run through a shell (Linux): reported
    /// at low, never contained. See `detect::shells`.
    pub service_shells: Vec<ServiceShell>,
}

/// One `[[allow.service_shells]]` entry.
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceShell {
    /// Process name of the service, as the alert shows it. "php-fpm" also
    /// covers "php-fpm8.2".
    pub service: String,
    /// The command as the shell got it after `-c`.
    pub command: String,
    #[serde(default, rename = "match")]
    pub how: ShellMatch,
}

#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ShellMatch {
    /// The whole command (default).
    #[default]
    Exact,
    /// The command and any plain arguments after it.
    Prefix,
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(deny_unknown_fields, default)]
pub struct WatchCfg {
    /// Extra files or directories to integrity-check.
    pub files: Vec<String>,
    /// Canary (honeypot) paths: any change is critical.
    pub canaries: Vec<String>,
    /// Skip the built-in per-OS watch list.
    pub disable_defaults: bool,
    /// Whose changed lines are shown in an alert.
    pub show_changes: ShowChanges,
}

/// The files of which the agent keeps a copy, to say what changed in them.
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ShowChanges {
    /// Those of the built-in watch list (default).
    #[default]
    Defaults,
    /// Also those listed in `files`.
    All,
    /// None.
    Off,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct HoneyCfg {
    /// Plant decoy credentials (fake AWS keys, SSH key, database passwords)
    /// and treat any access to them as a breach.
    pub enabled: bool,
    /// Directory to plant them in. Default: the superuser's home directory
    /// (`C:\Backup` on Windows).
    pub dir: Option<PathBuf>,
    /// Also plant decoys that report their own use from anywhere (canary
    /// hostnames, real permissionless AWS keys), when the server offers them.
    pub canaries: bool,
    /// Decoys that others than root can read (extended profile, Linux).
    pub extra: Vec<ExtraDecoy>,
}

/// One `[[honeytokens.extra]]` entry.
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExtraDecoy {
    pub path: String,
    /// A group of this host, or "everyone".
    pub readable_by: String,
}

impl ExtraDecoy {
    /// What can never be right.
    fn validate(all: &[ExtraDecoy]) -> Result<(), String> {
        if all.len() > 20 {
            return Err("more than 20 entries".into());
        }
        for (i, e) in all.iter().enumerate() {
            let mut parts = e.path.split('/').skip(1);
            let why = if !e.path.starts_with('/')
                || parts.any(|p| ["", ".", ".."].contains(&p))
                || e.path.contains(char::is_control)
            {
                "path must be a whole one, from / to the name of the file"
            } else if all[..i].iter().any(|o| o.path == e.path) {
                "path is listed twice"
            } else if e.readable_by.is_empty()
                || e.readable_by.len() > 32
                || e.readable_by.starts_with(['-', '.'])
                || !e
                    .readable_by
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
            {
                "readable_by must be the name of a group, or \"everyone\""
            } else {
                continue;
            };
            return Err(format!("{:?}: {}", e.path, why));
        }
        Ok(())
    }
}

impl Default for HoneyCfg {
    fn default() -> Self {
        HoneyCfg {
            enabled: true,
            dir: None,
            canaries: true,
            extra: Vec::new(),
        }
    }
}

/// Which rules are active.
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// Only detections that are almost never benign (default).
    #[default]
    HighCertainty,
    /// Every rule, including the noisier heuristics.
    Extended,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields, default)]
pub struct DetectCfg {
    pub profile: Profile,
    pub fim_interval_secs: u64,
    /// Failed logins from one source (within 10 minutes) that make a
    /// following successful login count as a brute-force success.
    pub bruteforce_threshold: usize,
    /// Extra services whose shell children are flagged, by the name of the
    /// process or of its program.
    pub service_names: Vec<String>,
    /// Extra process names treated as known attack tools.
    pub bad_process_names: Vec<String>,
    /// Also report listeners bound only to loopback.
    pub include_loopback: bool,
    /// Linux: listeners, module loads and ptrace from the kernel's audit
    /// subsystem as they happen.
    pub kernel_audit: AuditMode,
    /// Linux, with `kernel_audit`: name the process that changed a watched
    /// file, and who had logged in to start it.
    pub file_writers: bool,
    /// Linux, with `kernel_audit`: also record outbound connections as
    /// evidence for findings about the processes that made them.
    pub audit_connect: bool,
}

/// Whether the agent uses the kernel audit subsystem.
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuditMode {
    /// Use it where the kernel allows (default).
    #[default]
    Auto,
    /// Never touch it: poll instead.
    Off,
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(deny_unknown_fields, default)]
pub struct RuleCfg {
    pub enabled: Option<bool>,
    pub severity: Option<Severity>,
}

impl Default for AgentCfg {
    fn default() -> Self {
        AgentCfg {
            id: String::new(),
            state_dir: default_state_dir(),
            interval_secs: 5,
        }
    }
}
impl Default for ServerCfg {
    fn default() -> Self {
        ServerCfg {
            urls: Vec::new(),
            token: String::new(),
            ca_file: None,
            heartbeat_secs: 60,
            timeout_secs: 5,
        }
    }
}
impl Default for AlertCfg {
    fn default() -> Self {
        AlertCfg {
            min_severity: Severity::Medium,
            dedup_secs: 600,
        }
    }
}
impl Default for ResponseCfg {
    fn default() -> Self {
        ResponseCfg {
            action: if ALERTS_BY_DEFAULT {
                ResponseKind::Alert
            } else {
                ResponseKind::Isolate
            },
            arming: ArmingMode::Manual,
            alert_only_days: 14,
            contain_server_host: false,
            contain_hypervisor: true,
            lock_account: true,
            min_severity: Severity::Critical,
            dry_run: false,
            shutdown_mode: "poweroff".to_string(),
            cooldown_secs: 900,
            isolate_allow: Vec::new(),
            isolate_allow_ports: vec![22],
            ai_review: true,
            review_timeout_secs: 20,
            review_unreachable: "proceed".to_string(),
            fleet_lockout: true,
            remote_release: true,
            never_lock: Vec::new(),
        }
    }
}
impl Default for DetectCfg {
    fn default() -> Self {
        DetectCfg {
            profile: Profile::HighCertainty,
            fim_interval_secs: 30,
            bruteforce_threshold: 5,
            service_names: Vec::new(),
            bad_process_names: Vec::new(),
            include_loopback: false,
            kernel_audit: AuditMode::Auto,
            file_writers: true,
            audit_connect: false,
        }
    }
}

pub fn default_config_path() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\ProgramData\Tripvex\agent.toml")
    } else {
        PathBuf::from("/etc/tripvex/agent.toml")
    }
}

pub fn default_state_dir() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\ProgramData\Tripvex\state")
    } else {
        PathBuf::from("/var/lib/tripvex")
    }
}

/// `state_dir = "..."`, read without the rest of the file.
fn state_dir_line(line: &str) -> Option<PathBuf> {
    let v = line.trim().strip_prefix("state_dir")?.trim_start();
    let v = format!("v {}", v);
    let v: toml::Table = toml::from_str(&v).ok()?;
    v.get("v")?.as_str().map(PathBuf::from)
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let mut cfg: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        cfg.agent.interval_secs = cfg.agent.interval_secs.clamp(1, 3600);
        cfg.server.heartbeat_secs = cfg.server.heartbeat_secs.clamp(5, 86400);
        cfg.server.timeout_secs = cfg.server.timeout_secs.clamp(1, 60);
        cfg.detect.fim_interval_secs = cfg.detect.fim_interval_secs.max(1);
        cfg.detect.bruteforce_threshold = cfg.detect.bruteforce_threshold.max(1);
        match cfg.response.shutdown_mode.as_str() {
            "poweroff" | "graceful" => {}
            other => {
                return Err(format!(
                    "response.shutdown_mode must be 'poweroff' or 'graceful', got '{}'",
                    other
                ))
            }
        }
        cfg.response.review_timeout_secs = cfg.response.review_timeout_secs.clamp(1, 120);
        if !matches!(cfg.response.review_unreachable.as_str(), "proceed" | "hold") {
            return Err(format!(
                "response.review_unreachable must be 'proceed' or 'hold', got '{}'",
                cfg.response.review_unreachable
            ));
        }
        for a in &cfg.response.isolate_allow {
            // These end up in firewall rules: accept only real addresses or
            // CIDRs (anything else would make isolation fail).
            let (ip, bits) = match a.split_once('/') {
                Some((ip, b)) => (ip, Some(b)),
                None => (a.as_str(), None),
            };
            let ok = match ip.parse::<std::net::IpAddr>() {
                Ok(addr) => bits.is_none_or(|b| {
                    b.parse::<u8>()
                        .is_ok_and(|n| n <= if addr.is_ipv4() { 32 } else { 128 })
                }),
                Err(_) => false,
            };
            if !ok {
                return Err(format!(
                    "response.isolate_allow: '{}' is not an IP address or CIDR",
                    a
                ));
            }
        }
        if cfg.response.isolate_allow_ports.is_empty()
            || cfg.response.isolate_allow_ports.contains(&0)
        {
            return Err(
                "response.isolate_allow_ports must list TCP ports from 1 to 65535 (default [22])"
                    .to_string(),
            );
        }
        cfg.response.isolate_allow_ports.sort_unstable();
        cfg.response.isolate_allow_ports.dedup();
        for u in &cfg.server.urls {
            tripvex_common::http::parse_url(u).map_err(|e| format!("server.urls: {}", e))?;
        }
        for e in &cfg.allow.config_management {
            crate::detect::cm::Entry::parse(e)
                .map_err(|why| format!("allow.config_management: {}", why))?;
        }
        for e in &cfg.allow.service_shells {
            crate::detect::shells::validate(e)
                .map_err(|why| format!("allow.service_shells: {:?}: {}", e.command, why))?;
        }
        ExtraDecoy::validate(&cfg.honeytokens.extra)
            .map_err(|why| format!("honeytokens.extra: {}", why))?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
        Config::parse(&text).map_err(|e| format!("{}: {}", path.display(), e))
    }

    /// `load`, for undoing things (`disarm`, `release`): that must not wait
    /// for the config to be repaired. Of one that cannot be used only the
    /// state directory is taken, and the error is returned as well.
    pub fn load_for_undo(path: &Path) -> (Config, Option<String>) {
        let e = match Config::load(path) {
            Ok(c) => return (c, None),
            Err(e) => e,
        };
        let mut cfg = Config::default();
        let text = crate::util::read_lossy(path).unwrap_or_default();
        if let Some(d) = text.lines().find_map(state_dir_line) {
            cfg.agent.state_dir = d;
        }
        (cfg, Some(e))
    }

    /// Problems that should stop `run`, as opposed to parse errors.
    pub fn validate_for_run(&self) -> Result<(), String> {
        if self.server.urls.is_empty() {
            return Err("server.urls is empty: the agent has nowhere to send alerts".into());
        }
        if self.server.token.len() < 24 {
            return Err(
                "server.token must be at least 24 characters (see `tripvex-server gen-token`)"
                    .into(),
            );
        }
        Ok(())
    }

    /// Non-fatal configuration smells worth logging.
    pub fn warnings(&self, path: &Path) -> Vec<String> {
        let mut w = Vec::new();
        for u in &self.server.urls {
            if let Ok(p) = tripvex_common::http::parse_url(u) {
                if !p.https && !crate::serverhost::is_loopback_host(&p.host) {
                    w.push(format!(
                        "server url {} is plain http: alerts and the token travel unencrypted",
                        u
                    ));
                }
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(m) = std::fs::metadata(path) {
                if m.mode() & 0o077 != 0 {
                    w.push(format!(
                        "{} is readable by other users; it holds the server token (chmod 600)",
                        path.display()
                    ));
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
        }
        if !self.allow.config_management.is_empty() {
            if !cfg!(target_os = "linux") {
                w.push("allow.config_management works on Linux only: its changes are treated like anyone else's here".into());
            } else if self.detect.kernel_audit == AuditMode::Off {
                w.push("allow.config_management needs kernel audit to name who changed a file; with detect.kernel_audit = \"off\" no change is excused".into());
            }
        }
        if !self.allow.service_shells.is_empty() && !cfg!(target_os = "linux") {
            w.push("allow.service_shells works on Linux only: a shell started by a service is treated as an intrusion here, listed or not".into());
        }
        if !self.honeytokens.extra.is_empty() {
            let rule = crate::detect::extended::decoys::RULE;
            let why = if !cfg!(target_os = "linux") {
                "they work on Linux only".to_string()
            } else if !self.honeytokens.enabled {
                "honeytokens.enabled is false".to_string()
            } else if !crate::detect::rule_active(self, rule) {
                format!(
                    "the rule {} is off (it needs detect.profile = \"extended\")",
                    rule
                )
            } else {
                String::new()
            };
            if !why.is_empty() {
                w.push(format!(
                    "the decoys of honeytokens.extra are not planted: {}",
                    why
                ));
            }
        }
        if self.response.action != ResponseKind::Alert
            && self.response.min_severity < Severity::High
        {
            w.push(format!(
                "response.min_severity = {} is low for response.action = {}; expect false-positive containment",
                self.response.min_severity, self.response.action
            ));
        }
        // (Half an hour, so that one report may get lost.)
        if self.response.action != ResponseKind::Alert && self.server.heartbeat_secs > 1800 {
            w.push(format!(
                "server.heartbeat_secs = {} is long: a release from the dashboard reaches this host with a heartbeat, and is given up if none comes within an hour; use 1800 or less",
                self.server.heartbeat_secs
            ));
        }
        w
    }

    pub fn agent_id(&self) -> String {
        if self.agent.id.is_empty() {
            crate::util::hostname()
        } else {
            self.agent.id.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_parses() {
        let c = Config::parse(EXAMPLE).expect("example config must parse");
        assert_eq!(c.response.action, ResponseKind::Isolate);
        assert_eq!(c.response.arming, ArmingMode::Manual);
        assert_eq!(c.response.alert_only_days, 14);
        assert!(!c.response.contain_server_host);
        assert!(c.response.contain_hypervisor);
        assert_eq!(c.detect.profile, Profile::HighCertainty);
        assert!(c.honeytokens.enabled);
        assert_eq!(c.alert.min_severity, Severity::Medium);
        assert!(
            c.validate_for_run().is_err(),
            "example token is a placeholder"
        );
    }

    #[test]
    fn windows_and_macos_only_alert_unless_told_otherwise() {
        let alpha = example_for(true);
        let c = Config::parse(&alpha).unwrap();
        assert_eq!(c.response.action, ResponseKind::Alert);
        assert!(alpha.contains("alpha"), "says why");
        let linux = Config::parse(&example_for(false)).unwrap();
        assert_eq!(linux.response.action, ResponseKind::Isolate);
        // The same without a line for it in the file...
        let c = Config::parse("").unwrap();
        let alerts = cfg!(any(windows, target_os = "macos"));
        assert_eq!(c.response.action == ResponseKind::Alert, alerts);
        let e = Config::parse(&example()).unwrap();
        assert_eq!(e.response.action, c.response.action);
        // ...while a file that asks for isolation keeps it everywhere.
        let c = Config::parse("[response]\naction = \"isolate\"").unwrap();
        assert_eq!(c.response.action, ResponseKind::Isolate);
    }

    /// A setting that is renamed or misspelt there would stop an agent.
    #[test]
    fn the_example_configurations_are_valid() {
        for (name, text) in [
            (
                "small-fleet",
                include_str!("../../../examples/small-fleet/agent.toml"),
            ),
            (
                "postgres-ha",
                include_str!("../../../examples/postgres-ha/agent.toml"),
            ),
            (
                "alert-only-rollout",
                include_str!("../../../examples/alert-only-rollout/agent.toml"),
            ),
        ] {
            let c = Config::parse(text).unwrap_or_else(|e| panic!("{}: {}", name, e));
            assert_eq!(c.response.arming, ArmingMode::Manual, "{}", name);
        }
    }

    #[test]
    fn undoing_finds_the_state_directory_of_a_broken_config() {
        let f = std::env::temp_dir().join(format!("tripvex-undo-{}.toml", std::process::id()));
        for (text, dir) in [
            (
                "[agent]\nstate_dir = \"/srv/tvx\" # ours\n[response\n",
                "/srv/tvx",
            ),
            ("[agent]\n  state_dir='/srv/tvx'\nbogus = 1\n", "/srv/tvx"),
            ("[agent]\nstate_dir = \"/srv/tvx\"\n", "/srv/tvx"),
            ("[agent]\n# state_dir = \"/no\"\n[response\n", ""),
        ] {
            std::fs::write(&f, text).unwrap();
            let want = match dir {
                "" => default_state_dir(),
                d => PathBuf::from(d),
            };
            let (c, e) = Config::load_for_undo(&f);
            assert_eq!(c.agent.state_dir, want, "{}", text);
            assert_eq!(e.is_some(), Config::parse(text).is_err());
        }
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn arming_is_manual_unless_asked() {
        let mode = |t: &str| Config::parse(t).map(|c| c.response.arming);
        assert_eq!(mode("").unwrap(), ArmingMode::Manual);
        assert_eq!(
            mode("[response]\narming = \"manual\"").unwrap(),
            ArmingMode::Manual
        );
        assert_eq!(
            mode("[response]\narming = \"auto\"").unwrap(),
            ArmingMode::Auto
        );
        assert!(mode("[response]\narming = \"later\"").is_err());
    }

    #[test]
    fn defaults_and_overrides() {
        let c = Config::parse(
            r#"
            [server]
            urls = ["https://tw.example.com:8443"]
            token = "0123456789abcdef0123456789abcdef"
            [response]
            action = "shutdown"
            min_severity = "high"
            [detect]
            profile = "extended"
            [rules."proc.suspicious_path"]
            enabled = false
            [rules."net.new_listener"]
            severity = "low"
            "#,
        )
        .unwrap();
        assert!(c.validate_for_run().is_ok());
        assert_eq!(c.response.action, ResponseKind::Shutdown);
        assert_eq!(c.detect.profile, Profile::Extended);
        assert_eq!(c.rules["proc.suspicious_path"].enabled, Some(false));
        assert_eq!(c.rules["net.new_listener"].severity, Some(Severity::Low));
    }

    #[test]
    fn rejects_bad_input() {
        assert!(Config::parse("[response]\naction = \"explode\"").is_err());
        assert!(Config::parse("[response]\nshutdown_mode = \"nuke\"").is_err());
        assert!(Config::parse("[server]\nurls = [\"ftp://x\"]").is_err());
        assert!(Config::parse("[agent]\nbogus = 1").is_err());
        assert!(Config::parse("[response]\nisolate_allow = [\"10.0.0.1; rm -rf /\"]").is_err());
        assert!(
            Config::parse("[response]\nisolate_allow = [\"10.0.0.0/24\", \"fd00::1\"]").is_ok()
        );
        // Allowed hosts reach SSH only, unless other ports are named.
        assert_eq!(
            Config::parse("").unwrap().response.isolate_allow_ports,
            vec![22]
        );
        assert_eq!(
            Config::parse("[response]\nisolate_allow_ports = [443, 22, 443]")
                .unwrap()
                .response
                .isolate_allow_ports,
            vec![22, 443]
        );
        for bad in ["[]", "[0]", "[70000]", "[\"all\"]"] {
            let t = format!("[response]\nisolate_allow_ports = {}", bad);
            assert!(Config::parse(&t).is_err(), "{}", bad);
        }
        for bad in [
            "deadbeef",
            "10.0.0.0/33",
            "fd00::/129",
            "10.0.0.1/x",
            "::1/",
        ] {
            let t = format!("[response]\nisolate_allow = [\"{}\"]", bad);
            assert!(Config::parse(&t).is_err(), "{} must be refused", bad);
        }
    }

    #[test]
    fn service_shell_entries() {
        let c = Config::parse(
            r#"
            [[allow.service_shells]]
            service = "php-fpm"
            command = "/usr/bin/convert "
            match = "prefix"
            [[allow.service_shells]]
            service = "apache2"
            command = "/opt/app/report.sh --daily"
            "#,
        )
        .unwrap();
        assert_eq!(c.allow.service_shells[0].how, ShellMatch::Prefix);
        assert_eq!(c.allow.service_shells[1].how, ShellMatch::Exact);
        for bad in [
            "service = \"php-fpm\"",
            "command = \"/usr/bin/id\"",
            "service = \"php-fpm\"\ncommand = \"\"",
            "service = \"php-fpm\"\ncommand = \"/bin/sh\"",
            "service = \"php-fpm\"\ncommand = \"/usr/bin/id\"\nmatch = \"regex\"",
            "service = \"php-fpm\"\ncommand = \"/usr/bin/id\"\nuser = \"x\"",
        ] {
            let t = format!("[[allow.service_shells]]\n{}", bad);
            assert!(Config::parse(&t).is_err(), "{:?} must be refused", bad);
        }
    }

    #[test]
    fn decoys_for_other_accounts() {
        let entry = |path: &str, who: &str| {
            format!(
                "[[honeytokens.extra]]\npath = {:?}\nreadable_by = {:?}\n",
                path, who
            )
        };
        let good = entry("/var/backups/site.env", "www-data") + &entry("/srv/x.key", "everyone");
        let mut c = Config::parse(&good).unwrap();
        assert_eq!(c.honeytokens.extra.len(), 2);
        assert_eq!(c.honeytokens.extra[0].readable_by, "www-data");
        let said = |c: &Config| {
            let w = c.warnings(Path::new("/nowhere"));
            w.iter()
                .any(|w| w.contains("honeytokens.extra are not planted"))
        };
        assert!(said(&c), "not in the smaller profile");
        c.detect.profile = Profile::Extended;
        assert_eq!(said(&c), !cfg!(target_os = "linux"));
        c.honeytokens.enabled = false;
        assert!(said(&c));
        for bad in [
            entry("var/x", "app"),
            entry("", "app"),
            entry("/", "app"),
            entry("/var/x/", "app"),
            entry("/var/../x", "app"),
            entry("/var//x", "app"),
            entry("/var/./x", "app"),
            entry("/var/x\n", "app"),
            entry("/var/x", ""),
            entry("/var/x", "a b"),
            entry("/var/x", "-app"),
            entry("/var/x", "app") + &entry("/var/x", "web"),
            (0..21)
                .map(|i| entry(&format!("/var/{}", i), "app"))
                .collect(),
            entry("/var/x", "app") + "user = \"x\"",
            "[[honeytokens.extra]]\npath = \"/var/x\"".into(),
        ] {
            assert!(Config::parse(&bad).is_err(), "{:?} must be refused", bad);
        }
    }

    #[test]
    fn config_management_entries() {
        let c = Config::parse(
            "[allow]\nconfig_management = [\"puppet\", \"chef@root\", \"salt\", \"ansible@deploy\"]",
        )
        .unwrap();
        assert_eq!(c.allow.config_management.len(), 4);
        for bad in ["cfengine", "ansible", "puppet@", "puppet@a b", "@root", ""] {
            let t = format!("[allow]\nconfig_management = [\"{}\"]", bad);
            assert!(Config::parse(&t).is_err(), "{:?} must be refused", bad);
        }
    }
}
