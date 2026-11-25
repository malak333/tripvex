//! Persistent agent state: the learned baseline and response bookkeeping.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// What an account looked like before Tripvex locked it.
#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq, Eq)]
#[serde(default)]
pub struct LockPrior {
    /// Its password was already locked.
    pub password_locked: bool,
    /// Its expiry field in /etc/shadow (days, or empty).
    pub expire: String,
    /// The incident it was locked for.
    pub incident: String,
    /// Other incidents that want it locked as well.
    pub also: BTreeSet<String>,
}

#[derive(Serialize, Deserialize, Default, Debug)]
#[serde(default)]
pub struct State {
    /// When the agent first ran on this host; starts the alert-only period.
    pub first_seen_ts: u64,
    /// When the baseline was first learned (0 = never).
    pub baseline_ts: u64,
    /// path -> fingerprint for every integrity-checked file.
    pub files: BTreeMap<String, String>,
    /// Directories whose listing has been learned.
    pub dirs: BTreeSet<String>,
    /// Local accounts: name -> uid.
    pub users: BTreeMap<String, u32>,
    pub users_learned: bool,
    /// Known TCP listeners ("tcp:22").
    pub listeners: BTreeSet<String>,
    pub listeners_learned: bool,
    /// When a containment response last fired (boot-loop guard).
    pub last_response_ts: u64,
    /// How the host was isolated, if it currently is (for `release`).
    pub isolation: Vec<String>,
    /// This agent applied the isolation itself and keeps it in force. False
    /// in state written by versions that never did (it may be stale).
    pub isolation_managed: bool,
    /// Accounts the agent locked (for `release`).
    pub locked_accounts: Vec<String>,
    /// How each locked account was before (restored on unlock).
    pub lock_prior: BTreeMap<String, LockPrior>,
    /// Commands already carried out, and the answer given (no replays).
    pub done_commands: Vec<(String, String)>,
    /// Findings seen but not yet handled (the agent may be killed meanwhile).
    pub pending: Vec<tripvex_common::Finding>,
    /// `pending` came from a start-up scan (which never contains the host).
    pub pending_startup: bool,
    /// Watch patterns that had a complete first pass.
    pub globs: BTreeSet<String>,
    /// Primary-group members are part of `admins` (since 0.2).
    pub admins_primary: bool,
    /// Members of groups that amount to root ("docker:bob").
    pub root_groups: BTreeSet<String>,
    pub root_groups_learned: bool,
    /// Server addresses as last resolved, for isolating when DNS is down.
    pub server_ips: Vec<String>,
    /// Members of administrative groups ("sudo:alice").
    pub admins: BTreeSet<String>,
    pub admins_learned: bool,
    /// Planted honeytokens: path -> (mtime, atime, size) as last set.
    pub honeytokens: BTreeMap<String, (u64, u64, u64)>,
    /// Canary decoys planted on this host (also watched as honeytokens).
    pub decoys: Vec<tripvex_common::Decoy>,
    /// The server has acknowledged `decoys`.
    pub decoys_registered: bool,
    #[serde(skip)]
    path: PathBuf,
    #[serde(skip)]
    dirty: bool,
}

impl State {
    pub fn load(state_dir: &Path) -> State {
        let path = state_dir.join("state.json");
        let mut s: State = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(s) => s,
                Err(e) => {
                    crate::warn!(
                        "state file {} is corrupt ({}); re-learning the baseline",
                        path.display(),
                        e
                    );
                    State::default()
                }
            },
            Err(_) => State::default(),
        };
        s.path = path;
        s
    }

    pub fn touch(&mut self) {
        self.dirty = true;
    }

    pub fn save(&mut self) {
        if !self.dirty || self.path.as_os_str().is_empty() {
            return;
        }
        match serde_json::to_vec(self) {
            Ok(bytes) => match crate::util::write_private(&self.path, &bytes) {
                Ok(()) => self.dirty = false,
                Err(e) => crate::error!("cannot save state to {}: {}", self.path.display(), e),
            },
            Err(e) => crate::error!("cannot serialise state: {}", e),
        }
    }

    /// Forget the learned baseline (keeps response bookkeeping).
    pub fn reset_baseline(&mut self) {
        self.baseline_ts = 0;
        self.files.clear();
        self.dirs.clear();
        self.users.clear();
        self.users_learned = false;
        self.listeners.clear();
        self.listeners_learned = false;
        self.admins.clear();
        self.admins_learned = false;
        self.admins_primary = false;
        self.root_groups.clear();
        self.root_groups_learned = false;
        self.globs.clear();
        self.pending.clear();
        self.dirty = true;
    }
}
