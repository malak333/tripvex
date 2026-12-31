//! Is this a Proxmox VE node, and is its cluster file system there?
//!
//! Isolating a node cuts it off from its cluster and may cut off its guests;
//! shutting it down stops them. It is contained like any other host, unless
//! `response.contain_hypervisor` is false: then the agent there only alerts. As
//! in `serverhost`, being taken for one can switch containment off, so only what
//! root alone can put there counts.

use std::path::{Component, Path, PathBuf};

/// Proxmox VE's cluster file system, and the database it keeps. Both stay
/// while the service is stopped or restarting; its mount does not.
#[cfg(any(target_os = "linux", test))]
const NODE_FILES: [&str; 2] = ["/usr/bin/pmxcfs", "/var/lib/pve-cluster/config.db"];

const CLUSTER_DIR: &str = "/etc/pve";

/// The reason given with an alert that is not acted on.
pub fn reason() -> String {
    "this machine is a Proxmox VE node and response.contain_hypervisor is false: alerting only. \
     Look at it now, by hand. To let the agent contain it, take that setting out of agent.toml"
        .into()
}

#[cfg(target_os = "linux")]
pub fn is_node() -> bool {
    use std::os::unix::fs::MetadataExt;
    has_node_files(|p| std::fs::metadata(p).ok().map(|m| (m.uid(), m.mode())))
}

#[cfg(not(target_os = "linux"))]
pub fn is_node() -> bool {
    false
}

/// `stat` gives (uid, mode).
#[cfg(any(target_os = "linux", test))]
fn has_node_files(stat: impl Fn(&Path) -> Option<(u32, u32)>) -> bool {
    NODE_FILES.iter().all(|f| {
        stat(Path::new(f)).is_some_and(|m| crate::serverhost::only_root_put_it_there(f, m, &stat))
    })
}

/// Where the cluster file system belongs, and whether it is there now.
pub struct ClusterFs {
    pub dir: PathBuf,
    /// None: this is no Proxmox VE node, or it cannot be told.
    pub mounted: fn() -> Option<bool>,
}

impl ClusterFs {
    pub fn here() -> ClusterFs {
        ClusterFs {
            dir: CLUSTER_DIR.into(),
            mounted: cluster_dir_mounted,
        }
    }

    /// Is what `path` leads to on the cluster file system?
    pub fn holds(&self, path: &Path) -> bool {
        #[cfg(unix)]
        use crate::detect::fim::real;
        #[cfg(not(unix))]
        use std::fs::canonicalize as real;
        (self.mounted)() == Some(true) && real(path).is_ok_and(|p| p.starts_with(&self.dir))
    }

    /// Does `path` name something there, itself or as a link? Also when that
    /// is missing, so only the one plain link that Proxmox VE makes is followed.
    pub fn is_named_by(&self, path: &Path) -> bool {
        let link = crate::detect::fim::link(path);
        let p = link.as_deref().unwrap_or(path);
        p.starts_with(&self.dir) && !p.components().any(|c| c == Component::ParentDir)
    }
}

#[cfg(target_os = "linux")]
fn cluster_dir_mounted() -> Option<bool> {
    let mounts = crate::util::read_lossy("/proc/self/mountinfo")?;
    if is_fuse_mount(&mounts, CLUSTER_DIR) {
        return Some(true);
    }
    is_node().then_some(false)
}

#[cfg(not(target_os = "linux"))]
fn cluster_dir_mounted() -> Option<bool> {
    None
}

/// Is a FUSE file system the last one mounted at `dir`, so the one that is
/// seen there? (Only root can mount something at a directory of root's.)
#[cfg(any(target_os = "linux", test))]
fn is_fuse_mount(mountinfo: &str, dir: &str) -> bool {
    mountinfo
        .lines()
        .filter_map(|l| {
            let (mount, fs) = l.split_once(" - ")?;
            (mount.split(' ').nth(4)? == dir).then(|| fs.split(' ').next())?
        })
        .next_back()
        .is_some_and(|t| t == "fuse" || t.starts_with("fuse."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_is_known_by_files_only_root_can_put_there() {
        // ("/usr" is not an absolute path on Windows.)
        if cfg!(windows) {
            return;
        }
        // As Proxmox VE installs them, with one of them changed.
        let node = |path: &'static str, other: Option<(u32, u32)>| {
            has_node_files(|p| match p.to_str() {
                Some(p) if p == path => other,
                Some("/usr/bin/pmxcfs") => Some((0, 0o100755)),
                Some("/var/lib/pve-cluster/config.db") => Some((0, 0o100600)),
                Some("/var/lib/pve-cluster") => Some((0, 0o40750)),
                _ => Some((0, 0o40755)),
            })
        };
        assert!(node("", None));
        for f in NODE_FILES {
            assert!(!node(f, None), "{} is missing", f);
            assert!(!node(f, Some((1000, 0o100755))), "{} is a user's", f);
            assert!(!node(f, Some((0, 0o100666))), "{} can be written", f);
        }
        for d in ["/usr/bin", "/var/lib/pve-cluster", "/var/lib"] {
            assert!(!node(d, Some((0, 0o41777))), "{} can be written", d);
            assert!(!node(d, Some((1000, 0o40755))), "{} is a user's", d);
        }
    }

    #[test]
    fn the_cluster_file_system_is_a_fuse_mount() {
        let root = "26 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n";
        let pve = "411 26 0:49 / /etc/pve rw,nosuid,nodev,relatime shared:229 - fuse /dev/fuse rw,user_id=0,group_id=0,default_permissions,allow_other\n";
        let at = |s: &str| is_fuse_mount(s, "/etc/pve");
        assert!(at(&format!("{root}{pve}")));
        assert!(!at(root));
        assert!(!at(""));
        // Something else at that place, or a user's mount at another.
        let other = pve.replace("- fuse /dev/fuse", "- tmpfs tmpfs");
        assert!(!at(&other));
        assert!(!at(&format!("{pve}{other}")), "mounted over it");
        for dir in ["/etc/pve2", "/home/eve/etc/pve", "/etc/pve/priv"] {
            assert!(!at(&pve.replace("/etc/pve", dir)), "{}", dir);
        }
    }

    #[test]
    fn the_reason_says_what_to_do() {
        let r = reason();
        assert!(r.contains("contain_hypervisor") && r.contains("by hand"));
    }
}
