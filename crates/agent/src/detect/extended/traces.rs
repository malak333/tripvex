//! Traces that somebody removes, and settings that somebody turns: logs,
//! shell histories, name servers, the agent's own configuration.

mod histories;
mod logs;
mod names;
mod rotation;
mod settings;

pub use histories::Histories;
pub use logs::{Logs, Look};
pub use names::{name_servers, NSSWITCH, RESOLV};
#[cfg(target_os = "linux")]
pub use rotation::worth_a_wait;
pub use settings::{own_config, OwnConfig};

pub const LOG_RULE: &str = "log.emptied";
pub const HISTORY_RULE: &str = "log.history_cleared";
pub const DNS_RULE: &str = "net.dns_changed";
pub const CONFIG_RULE: &str = "agent.config_changed";

#[cfg(all(test, unix))]
mod tests {
    use std::path::{Path, PathBuf};

    /// A directory of its own for a test, by its real path.
    pub fn dir(name: &str) -> PathBuf {
        let d = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("tripvex-traces-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    pub fn append(p: &Path, text: &str) {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }
}
