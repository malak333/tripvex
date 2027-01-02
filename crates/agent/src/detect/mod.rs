//! Detection engine: runs every detector once per pass and returns findings.

pub mod accounts;
pub mod audit;
pub mod bans;
pub mod changes;
pub mod cm;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub mod extended;
pub mod failures;
pub mod fim;
pub mod honeytokens;
pub mod kevents;
mod line;
pub mod logins;
pub mod mask;
pub mod memory;
pub mod net;
pub mod origin;
pub mod playbook;
pub mod procs;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub mod pve;
mod pve_tasks;
pub mod shells;
pub mod updates;
pub mod usual;
pub mod windows;

use crate::config::{Config, Profile};
use crate::state::State;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};
use tripvex_common::{Context, Finding, PartlyWatched, Severity};

const CONTEXT_MAX_PROCS: usize = 500;

/// Events waiting for the next pass, bounded in number and in memory: a
/// process start carries the command lines of its parents too, and any user
/// can make those long and the starts many. The oldest go first.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct Backlog<T> {
    items: std::collections::VecDeque<(usize, T)>,
    bytes: usize,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl<T> Backlog<T> {
    pub(crate) const fn new() -> Self {
        Backlog {
            items: std::collections::VecDeque::new(),
            bytes: 0,
        }
    }

    /// Returns how many older ones had to go.
    pub(crate) fn push(&mut self, item: T, size: usize, max: usize, max_bytes: usize) -> u64 {
        let mut dropped = 0;
        while !self.items.is_empty() && (self.items.len() >= max || self.bytes + size > max_bytes) {
            if let Some((n, _)) = self.items.pop_front() {
                self.bytes -= n;
                dropped += 1;
            }
        }
        self.bytes += size;
        self.items.push_back((size, item));
        dropped
    }

    pub(crate) fn take(&mut self) -> Vec<T> {
        self.bytes = 0;
        std::mem::take(&mut self.items)
            .into_iter()
            .map(|(_, i)| i)
            .collect()
    }
}

/// Roughly what one process takes in a backlog.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn proc_size(p: &tripvex_common::ProcInfo) -> usize {
    let shell = p.shell.as_ref().map_or(0, |s| {
        s.exe.len() + s.argv.iter().map(|a| a.len() + 24).sum::<usize>()
    });
    std::mem::size_of_val(p) + p.name.len() + p.exe.len() + p.cmdline.len() + p.user.len() + shell
}

pub struct Engine {
    cfg: Config,
    pub state: State,
    fim: fim::Fim,
    procs: procs::ProcMon,
    logins: logins::LoginMon,
    last_slow: Option<Instant>,
    modules: Option<BTreeSet<String>>,
    /// When the slow pass last found a new module it could not tie to a
    /// load audit reported (that load's event may still be on its way).
    listed_alone: Option<Instant>,
    /// Module lists held against the loads audit reports.
    ledger: audit::ModuleLedger,
    /// Recent process starts: pid -> (parent, when seen).
    parents: std::collections::HashMap<u32, (u32, Instant)>,
    /// Finds the ports that containers have open.
    elsewhere: net::Elsewhere,
    context: Context,
    /// The next pass is the first of this run.
    first: bool,
    /// `allow.config_management`.
    cm: Vec<cm::Entry>,
    /// Writes to watched files the kernel reported since the last
    /// integrity pass started.
    writes: Vec<audit::Write>,
    /// Kernel audit ran, and lost nothing, since then.
    writes_reliable: bool,
    /// When the last integrity pass started.
    fim_window: Option<Instant>,
    /// Tells package updates of watched programs from tampering.
    updates: updates::Updates,
    /// The rules of the extended profile that need more than a look.
    extended: extended::Extended,
    /// What the watched files said at the last pass.
    copies: Option<changes::Copies>,
    /// What only Windows tells.
    windows: windows::Windows,
}

impl Engine {
    pub fn new(cfg: Config, mut state: State) -> Engine {
        fix_first_seen(&mut state, tripvex_common::now(), CLOCK_PATIENCE);
        let cm = cm::entries(&cfg.allow.config_management);
        let fim = fim::Fim::new(&cfg);
        Engine {
            extended: extended::Extended::new(&cfg),
            windows: windows::Windows::new(&cfg),
            copies: changes::Copies::open(&cfg, &fim, &state),
            fim,
            cfg,
            state,
            procs: procs::ProcMon::default(),
            logins: logins::LoginMon::new(),
            last_slow: None,
            modules: None,
            listed_alone: None,
            ledger: audit::ModuleLedger::default(),
            parents: std::collections::HashMap::new(),
            elsewhere: net::Elsewhere::default(),
            context: Context::default(),
            first: true,
            cm,
            writes: Vec::new(),
            writes_reliable: false,
            fim_window: None,
            updates: updates::Updates::new(crate::packages::Packages::here()),
        }
    }

    /// The next pass looks at the files too, whenever it last did.
    pub fn look_at_everything(&mut self) {
        self.last_slow = None;
        self.extended.look_at_everything();
    }

    /// Snapshot of the host as of the last pass, for the evidence call.
    pub fn context(&self) -> Context {
        self.context.clone()
    }

    /// The watched paths that have too many entries to watch them all.
    pub fn partly_watched(&self) -> PartlyWatched {
        // (Longer than the time between two passes over the files.)
        let settle = 600 + 2 * self.cfg.detect.fim_interval_secs;
        self.fim.partly_watched(Duration::from_secs(settle))
    }

    /// One detection pass.
    pub fn tick(&mut self) -> Vec<Finding> {
        let mut out = Vec::new();
        fix_first_seen(&mut self.state, tripvex_common::now(), CLOCK_PATIENCE);
        self.state.extended.runs_today(extended::today());

        // Started since the last pass, captured as they started.
        let started = kevents::take_execs(&self.cfg);
        // Listeners, module loads and ptrace, as the kernel's audit
        // subsystem reported them.
        let heard = audit::take_events();
        let reliable = audit::events_reliable();
        let writes_complete = audit::writes_complete();
        audit::maintain();
        let name_writers = !self.cm.is_empty() || self.cfg.detect.file_writers;
        if name_writers {
            self.collect_writes(reliable && writes_complete);
        }
        // Parents of processes that may be gone by now, for ptrace targets:
        // an event can be read a pass after the start it follows.
        let now = Instant::now();
        self.parents
            .retain(|_, (_, at)| now.duration_since(*at) < Duration::from_secs(30));
        if self.parents.len() > 8192 {
            self.parents.clear();
        }
        for c in &started {
            self.parents.insert(c.p.pid, (c.p.ppid, now));
        }
        let parents: std::collections::HashMap<u32, u32> =
            self.parents.iter().map(|(p, (pp, _))| (*p, *pp)).collect();
        let links = origin::links(&started);
        // (First: what is not among the processes then has ended.)
        let wrote = self.windows.read_starts();
        let mut plist = procs::list();
        if self.first {
            self.say_who_is_covered(&plist);
        }
        let ended = self.windows.ended(&mut plist, wrote);
        let mut starts: Vec<(u32, u64)> = Vec::new();
        starts.extend(started.iter().chain(&ended).map(|c| (c.p.pid, c.p.start)));
        out.extend(
            self.extended
                .fast(&self.cfg, &mut self.state, &started, &plist),
        );
        let mut found = self.procs.scan(&self.cfg, &mut plist, started);
        // (After that: it fills in command lines.)
        #[cfg(not(target_os = "linux"))]
        {
            let (cfg, state) = (&self.cfg, &mut self.state);
            let mut f = self.extended.elsewhere(cfg, state, &ended, &plist);
            windows::say_where_from(&mut f, &ended);
            out.extend(f);
        }
        let memory = &mut self.state.extended;
        found.extend(self.windows.judge(&self.cfg, memory, &ended, &plist));
        self.tell_once(&mut found);
        out.extend(found);
        out.extend(procs::scan_ptrace(&self.cfg, &heard, &parents));
        out.extend(self.procs.scan_crashes(&self.cfg, &heard));

        let (listeners, all_listed) = net::list(&plist);
        #[cfg(target_os = "linux")]
        self.extended
            .serving(&self.cfg, &mut self.state, &listeners, &plist);
        // Those audit reported first: they name the process, even if the
        // listener closed again within the pass.
        let mut opened = net::heard(&heard);
        opened.extend(listeners.iter().cloned());
        let pass = net::Pass {
            complete: all_listed,
            elsewhere: self.elsewhere.look(&self.cfg, &self.state, &opened),
            first: self.first,
            now: tripvex_common::now(),
            at: Instant::now(),
        };
        out.extend(net::scan(&self.cfg, &mut self.state, &opened, pass));
        if audit::active() {
            out.extend(self.audited_modules(&heard, reliable));
        }

        let sessions = logins::sessions(&plist);
        self.logins.syslog_running = logins::syslog_daemon(&plist);
        self.logins.fail2ban_seen |= bans::fail2ban_running(&plist);
        let now = tripvex_common::now();
        out.extend(sign_ins(
            &self.cfg,
            &mut self.state,
            &mut self.logins,
            &sessions,
            now,
        ));
        let memory = &mut self.state.extended;
        out.extend(self.windows.defender(&self.cfg, memory, &plist));
        out.extend(self.extended.rest(&mut self.state));

        out.extend(self.fim.scan_canaries(&mut self.state));
        out.extend(honeytokens::scan(&self.cfg, &mut self.state));

        // Every fim_interval_secs, or as soon as the kernel reports that a
        // watched file changed (at most once a second). With configuration
        // management allowed, once the files have been left alone for 2s:
        // its write, check and rename are then judged finished, with the
        // kernel's reports of them in.
        let settled = self.cm.is_empty()
            || kevents::fim_settled(Duration::from_secs(2), Duration::from_secs(10));
        let slow_due = self
            .last_slow
            .map(|t| {
                t.elapsed() >= Duration::from_secs(self.cfg.detect.fim_interval_secs)
                    || (kevents::fim_dirty() && settled && t.elapsed() >= Duration::from_secs(1))
                    || self.extended.due(&self.cfg)
            })
            .unwrap_or(true);
        if slow_due {
            let started = Instant::now();
            self.last_slow = Some(started);
            kevents::clear_fim_dirty();
            let before = updates::fingerprints(&self.fim, &self.state);
            let mut changed = self.fim.scan(&mut self.state);
            if let Some(c) = &mut self.copies {
                c.explain(&mut changed);
                c.learn(&self.state);
            }
            changed.extend(self.extended.start_up_files(&self.cfg, &mut self.state));
            // Read in the same window as the files, so that an account
            // configuration management added (useradd under a Puppet run)
            // is judged by who wrote /etc/passwd and /etc/group.
            let mut accts = Vec::new();
            if let Some(users) = accounts::current() {
                accts.extend(accounts::scan(&mut self.state, &users));
            }
            if let Some(admins) = accounts::current_admins() {
                accts.extend(accounts::scan_admins(&mut self.state, &admins));
            }
            if let Some(members) = accounts::current_root_groups() {
                accts.extend(accounts::scan_root_groups(&mut self.state, &members));
            }
            // Elsewhere accounts are not read from those files.
            if cfg!(target_os = "linux") {
                changed.append(&mut accts);
            }
            if name_writers {
                self.await_writers(&changed);
                self.judge_writers(&mut changed, started);
            }
            // (What the start-up scan finds is never acted on, so it is not
            // held back either: it would come out as something new.)
            let ask = !self.first && updates::matter(&self.cfg);
            let programs = self.fim.programs();
            let mut found = updates::hold(&mut self.state, programs, &before, changed, ask);
            self.extended.sort_out(&mut self.state, &mut found);
            out.extend(found);
            out.extend(accts);
            out.extend(
                self.extended
                    .slow(&self.cfg, &mut self.state, &self.fim, &plist),
            );
            let dirs = self.extended.watch_dirs(&self.cfg, self.fim.watch_dirs());
            kevents::watch_dirs(&self.extended.watch_homes(&self.cfg, &dirs));
            if !self.cm.is_empty() {
                audit::watch_writes(&dirs, true);
            } else if name_writers {
                // Only for what would be reported.
                let cfg = &self.cfg;
                let own = |rule: &str| rule == OWN_FILES;
                let mut dirs = self.fim.dirs_of(&|r| rule_active(cfg, r) && !own(r));
                // Not whole directories of the operator's own: there can be
                // any amount of writing in those.
                let files = self.fim.dirs_of(&|r| rule_active(cfg, r) && own(r));
                dirs.extend(files.into_iter().filter(|(_, names)| names.is_some()));
                audit::watch_writes(&dirs, false);
            }
            let found = self.kernel_modules(&[]);
            if !found.is_empty() {
                self.listed_alone = Some(Instant::now());
            }
            out.extend(found);
        }
        out.extend(self.updates.judged(&mut self.state));
        out.extend(self.extended.judged(&mut self.state));
        if self.cfg.detect.audit_connect {
            for f in &mut out {
                let Some(pid) = f.evidence.get("pid").and_then(|p| p.parse::<u32>().ok()) else {
                    continue;
                };
                let seen = audit::connections_of(pid);
                if !seen.is_empty() {
                    f.evidence.insert("connections".into(), seen.join(", "));
                }
            }
        }

        if self.state.baseline_ts == 0 {
            self.state.baseline_ts = tripvex_common::now();
            self.state.touch();
        }
        let out = apply_rule_overrides(&self.cfg, out);
        starts.extend(plist.iter().map(|p| (p.pid, p.start)));
        let mut out = extended::one_per_start(out, cfg!(windows), starts.into_iter());
        out.extend(self.extended.started_differently());
        origin::attach(&mut out, &links);
        // Saved together with the baseline that makes them "seen": if the
        // agent is killed before handling them, the next start does.
        self.state.pending = out.iter().filter(|f| self.alerts(f)).cloned().collect();
        self.state.pending_startup = std::mem::take(&mut self.first);
        if !self.state.pending.is_empty() {
            self.state.touch();
        }
        // If this pass hung, somebody may have released this host by now.
        if self.state.is_kept_in(&self.cfg.agent.state_dir) {
            crate::release::follow_notes(&self.cfg, &mut self.state);
        }
        self.state.save();
        self.extended.saved(&self.state);

        let mut processes = evidence_first(plist, &out);
        processes.truncate(CONTEXT_MAX_PROCS);
        for p in &mut processes {
            p.cmdline = crate::util::clip(&p.cmdline, 300);
        }
        self.context = Context {
            sessions,
            processes,
            listeners,
        };

        out
    }

    /// A shell under one of these may contain the host, and until 0.8.0 it did
    /// not count.
    fn say_who_is_covered(&self, all: &[tripvex_common::ProcInfo]) {
        let mut new = procs::named_by_program(all, &self.cfg);
        if new.is_empty() || !rule_active(&self.cfg, "proc.service_shell") {
            return;
        }
        let more = new.len().saturating_sub(20);
        new.truncate(20);
        let more = match more {
            0 => String::new(),
            n => format!(" and {} more", n),
        };
        crate::warn!(
            "detect.service_names also goes by a program's file name, and so covers: {}{}. A shell under one of them is reported as proc.service_shell, critical if the system started it. If the application runs commands as part of its work, allow them ([[allow.service_shells]], see docs/RULES.md)",
            new.join(", "),
            more
        );
    }

    /// Drop what was reported before and is the same again (`same_key`).
    fn tell_once(&mut self, found: &mut Vec<Finding>) {
        let (cfg, memory) = (&self.cfg, &mut self.state.extended);
        // (Of a rule that is off nothing is noted: it may be on tomorrow.)
        found.retain(|f| !told_once(f) || rule_active(cfg, &f.rule) && memory.tell(f, false));
    }

    /// Is this one reported to the server?
    pub fn alerts(&self, f: &Finding) -> bool {
        f.severity >= self.cfg.alert.min_severity || self.extended.is_sure(f)
    }

    /// The findings of the last pass have been handled.
    pub fn handled(&mut self) {
        if !self.state.pending.is_empty() {
            self.state.pending.clear();
            self.state.touch();
            self.state.save();
        }
    }

    /// These have been dealt with, as far as they can be: called before the
    /// response, which may power the host off and never return.
    pub fn handled_these(&mut self, done: &[Finding]) {
        let before = self.state.pending.len();
        self.state
            .pending
            .retain(|p| !done.iter().any(|d| d.rule == p.rule && d.key == p.key));
        if self.state.pending.len() != before {
            self.state.touch();
            self.state.save();
        }
    }

    /// Is it time for a pass, because the package manager took too long?
    pub fn waited_enough(&self) -> bool {
        self.updates.waited_enough()
    }

    /// What the package manager is still being asked about, unanswered.
    pub fn unchecked(&self) -> Vec<Finding> {
        let mut f = self.as_they_are(&self.state.held);
        f.extend(self.waiting());
        f
    }

    /// Those of the extended profile's rules.
    fn waiting(&self) -> Vec<Finding> {
        let held = self.extended.unchecked(&self.state);
        let mut f = apply_rule_overrides(&self.cfg, held);
        f.retain(|f| f.severity >= self.cfg.alert.min_severity);
        f
    }

    fn as_they_are(&self, held: &[updates::Held]) -> Vec<Finding> {
        let mut f = apply_rule_overrides(&self.cfg, updates::unchecked(held));
        f.retain(|f| f.severity >= self.cfg.alert.min_severity);
        f
    }

    /// The same, when the agent stops. One that is started again soon still
    /// looks them up, and one that is started much later is done with them.
    pub fn unchecked_at_stop(&mut self) -> Vec<Finding> {
        if !self.state.held.is_empty() {
            self.state.held.iter_mut().for_each(|h| h.told = true);
            self.state.touch();
        }
        let f = self.unchecked();
        extended::Extended::told(&mut self.state);
        f
    }

    /// They have been reported unchecked, and the host is about to go down.
    pub fn stop_waiting(&mut self) {
        self.updates.forget();
        extended::Extended::stop_waiting(&mut self.state);
        if !self.state.held.is_empty() {
            self.state.held.clear();
            self.state.touch();
            self.state.save();
        }
    }

    /// Findings an earlier run saw but did not get to handle, as (to act on,
    /// only to report). Forgotten before they are handled, so they cannot
    /// crash the agent in a loop. Only recent findings that were not from a
    /// start-up scan may still contain the host: days later someone has dealt
    /// with it, and powering it off again would be wrong.
    pub fn take_pending(&mut self, now: u64) -> (Vec<Finding>, Vec<Finding>) {
        let p = std::mem::take(&mut self.state.pending);
        let recent = |f: &Finding| now.saturating_sub(f.ts) <= LEFTOVER_SECS;
        // The package manager is asked again about recent changes (`judged`).
        let (held, mut old): (Vec<_>, Vec<_>) = std::mem::take(&mut self.state.held)
            .into_iter()
            .partition(|h| recent(&h.finding));
        self.state.held = held;
        if !p.is_empty() || !old.is_empty() {
            self.state.touch();
            self.state.save();
        }
        let startup = self.state.pending_startup;
        let (act, mut report): (Vec<_>, Vec<_>) =
            p.into_iter().partition(|f| !startup && recent(f));
        old.retain(|h| !h.told);
        report.extend(self.as_they_are(&old));
        (act, report)
    }

    /// Writes to watched files from the kernel, for the next integrity pass.
    fn collect_writes(&mut self, reliable: bool) {
        let mut w = audit::take_writes();
        if !reliable || !audit::active() {
            self.writes_reliable = false;
        }
        self.writes.append(&mut w);
        // Bounded: a window that overflows is not trusted. The newest say who
        // made the last change.
        let over = self.writes.len().saturating_sub(8192);
        if over > 0 {
            self.writes_reliable = false;
            self.writes.drain(..over);
        }
    }

    /// The kernel's report of a write can come a moment after the change it
    /// made was seen. Without configuration management to tell apart, nothing
    /// else has waited for it.
    fn await_writers(&mut self, changed: &[Finding]) {
        if !audit::active() {
            return;
        }
        let since = Instant::now();
        while !cm::all_named(changed, &self.writes, &LiveHost { window: None })
            && since.elapsed() < Duration::from_millis(500)
        {
            std::thread::sleep(Duration::from_millis(25));
            self.collect_writes(true);
        }
    }

    /// Tell configuration management's changes from anyone else's, then
    /// start the next window.
    fn judge_writers(&mut self, changed: &mut [Finding], started: Instant) {
        // The latest reports, read after the scan.
        self.collect_writes(audit::events_reliable_so_far());
        let host = LiveHost {
            window: self.fim_window,
        };
        let trusted = self.writes_reliable && self.fim_window.is_some() && audit::active();
        cm::judge(&self.cm, changed, &self.writes, trusted, &host);
        // Not left open: a missing name must not look like a missing feature.
        if cfg!(target_os = "linux") && !self.first {
            for f in changed.iter_mut().filter(|f| f.rule.starts_with("fim.")) {
                if f.evidence.contains_key("writer") {
                    continue;
                }
                let path = f.evidence.get("path").map(|p| audit::canonical(p));
                let watched = path.as_ref().is_some_and(|p| cm::Host::watched(&host, p));
                let why = if !audit::active() {
                    "not known: kernel audit is not available on this host, or switched off"
                } else if f.rule == OWN_FILES && !watched {
                    "not known: the kernel is asked about files that watch.files names one by one, not about whole directories"
                } else if !path.is_some_and(|p| cm::Host::covered(&host, &p)) {
                    "not known: the kernel did not watch this file for the agent when it changed"
                } else if !trusted {
                    "not known: not every write that the kernel reported arrived"
                } else {
                    "not known: the kernel did not report the write (changed through another name, or not on this host)"
                };
                f.evidence.insert("writer".into(), why.into());
            }
        }
        // Kept a little longer: an event read just before this pass may
        // be for a write the next one sees.
        let keep = started
            .checked_sub(Duration::from_secs(2))
            .unwrap_or(started);
        self.writes.retain(|w| w.seen >= keep);
        self.writes_reliable = audit::active();
        self.fim_window = Some(started);
    }

    /// New entries in /proc/modules since the last look, with the process
    /// that loaded each where audit reported it.
    fn kernel_modules(&mut self, loads: &[&audit::Event]) -> Vec<Finding> {
        let mut out = Vec::new();
        if !cfg!(target_os = "linux") {
            return out;
        }
        let Some(now) =
            crate::util::read_lossy("/proc/modules").map(|t| audit::parse_proc_modules(&t))
        else {
            return out;
        };
        if let Some(prev) = &self.modules {
            for m in now.difference(prev) {
                let mut f = Finding::new("kernel.module_loaded", Severity::Low, format!("Kernel module loaded: {}", m))
                    .key(m)
                    .detail("A kernel module was loaded after the agent started. Usually hardware or filesystem support; rarely a rootkit.")
                    .ev("module", m);
                if let Some(e) = loader_of(m, loads) {
                    f = loader_evidence(f, e);
                }
                out.push(f);
            }
        }
        self.modules = Some(now);
        out
    }

    /// Module loads as audit reports them: judged at once, and held
    /// against /proc/modules and /sys/module for a module that hides.
    fn audited_modules(&mut self, heard: &[audit::Event], reliable: bool) -> Vec<Finding> {
        let mut out = Vec::new();
        let Some(procfs) =
            crate::util::read_lossy("/proc/modules").map(|t| audit::parse_proc_modules(&t))
        else {
            return out;
        };
        let sysfs = std::fs::read_dir("/sys/module")
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect::<BTreeSet<String>>()
            })
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| procfs.clone());
        let loads: Vec<&audit::Event> = heard
            .iter()
            .filter(|e| matches!(e.kind, audit::Kind::ModuleLoad { .. }))
            .collect();
        if !loads.is_empty() {
            let had_list = self.modules.is_some();
            let listed = self.kernel_modules(&loads);
            // Loaders the new list entries were tied to.
            let tied: BTreeSet<String> = listed
                .iter()
                .filter_map(|f| f.evidence.get("loader_pid").cloned())
                .collect();
            let mut unnamed_told = BTreeSet::new();
            // Loaded and unloaded again before the list was read: still a
            // load, where audit names the module.
            let current = self.modules.clone().unwrap_or_default();
            let mut told: BTreeSet<String> = listed
                .iter()
                .filter_map(|f| f.evidence.get("module").cloned())
                .collect();
            for e in &loads {
                let audit::Kind::ModuleLoad { name, file } = &e.kind else {
                    continue;
                };
                let Some(m) = name
                    .clone()
                    .or_else(|| file.as_deref().map(audit::module_name_of))
                else {
                    // Kernels before 4.x name no module, and init_module
                    // gives no file (CentOS 5/6). A load that left nothing new
                    // in the list was unloaded again (one that hides is the
                    // ledger's). Unless the slow pass just listed a module
                    // alone: that may be this load, seen before its event.
                    let recent = self
                        .listed_alone
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(3));
                    if had_list
                        && !recent
                        && !tied.contains(&e.proc.pid.to_string())
                        && unnamed_told.insert(e.proc.pid)
                    {
                        let f = Finding::new("kernel.module_loaded", Severity::Low, format!("Kernel module loaded and unloaded again by {} (pid {})", e.proc.name, e.proc.pid))
                            .key(format!("?|{}|{}", e.proc.pid, e.proc.start))
                            .detail("A kernel module was loaded after the agent started and was gone again before the module list was read. This kernel does not report the module's name: the loader's command line usually shows it. Usually a probe by modprobe or a test; a module that does its work and leaves is also a way to run code in the kernel unseen.")
                            .ev("module", "unknown (not named by this kernel)");
                        out.push(loader_evidence(f, e));
                    }
                    continue;
                };
                if current.contains(&m) || !told.insert(m.clone()) {
                    continue;
                }
                let f = Finding::new("kernel.module_loaded", Severity::Low, format!("Kernel module loaded and unloaded again: {}", m))
                    .key(format!("{}|{}", m, e.proc.pid))
                    .detail("A kernel module was loaded after the agent started and was gone again before the module list was read. Usually a probe by modprobe or a test; a module that does its work and leaves is also a way to run code in the kernel unseen.")
                    .ev("module", &m);
                out.push(loader_evidence(f, e));
            }
            out.extend(listed);
        }
        let alarms = self
            .ledger
            .tick(Instant::now(), heard, procfs, sysfs, reliable);
        if audit::new_gap() {
            self.ledger.drop_credit();
        }
        // Asked only when it matters. Passes are judged one later, and rules
        // that went missing are looked for every 30 seconds.
        let interrupted = !(alarms.hidden_loads.is_empty() && alarms.vanished.is_empty())
            && audit::interrupted(Duration::from_secs(30 + 3 * self.cfg.agent.interval_secs));
        for h in alarms.hidden_loads {
            let name = h
                .name
                .clone()
                .or_else(|| h.file.as_deref().map(audit::module_name_of));
            let shown = name.clone().unwrap_or_else(|| "name unknown".into());
            let f = hidden_load_finding(&h, &shown, interrupted)
                .ev("module", name.unwrap_or_default())
                .ev("missing_from", h.missing_from.join(" and "));
            let e = audit::Event {
                kind: audit::Kind::ModuleLoad {
                    name: h.name,
                    file: h.file,
                },
                proc: h.loader,
                parent: h.parent,
                auid: None,
            };
            out.push(loader_evidence(f, &e));
        }
        for (m, list) in alarms.vanished {
            out.push(vanished_module_finding(&m, list, interrupted));
        }
        out
    }
}

/// The login rules, with what is known of each account.
fn sign_ins(
    cfg: &Config,
    state: &mut State,
    logins: &mut logins::LoginMon,
    sessions: &[tripvex_common::Session],
    now: u64,
) -> Vec<Finding> {
    let on = logins::UNUSUAL.iter().any(|r| rule_active(cfg, r));
    let today = usual::day(now).filter(|_| on);
    let known = &mut state.extended.sign_ins;
    if let Some(d) = today.filter(|d| known.wake(*d)) {
        known.locals(accounts::can_log_in().into_iter(), d);
    }
    let out = logins.scan_with(cfg, sessions, known, today);
    if known.take_changed() {
        state.touch();
    }
    out
}

/// Added to what a module list shows when unloads may have gone unrecorded.
const AUDIT_WAS_INTERRUPTED: &str = "Kernel audit was stopped or restarted, or the agent's audit rules were removed, at about that time, so an ordinary unload would not have been recorded either. A shutdown can do this, and so can restarting auditd and the firewall together. If neither was happening, find out who did it and treat the host as suspect: a rootkit that hides itself looks the same.";

/// A module load that one of the lists never showed. `interrupted`: its
/// unload may have gone unrecorded.
fn hidden_load_finding(h: &audit::HiddenLoad, shown: &str, interrupted: bool) -> Finding {
    let lists = h.missing_from.join(" and ");
    let (pid, by) = (h.loader.pid, &h.loader.name);
    let key = format!("{}|{}|{}", pid, h.loader.start, shown);
    let loaded = format!(
        "The kernel reported that {} (pid {}) loaded a kernel module, but {} never listed it.",
        by, pid, lists
    );
    if interrupted {
        return Finding::new(
            "kernel.module_hidden",
            Severity::Medium,
            format!("Kernel module not listed after loading ({}) by {} (pid {}), while audit was interrupted", shown, by, pid),
        )
        .key(format!("interrupted|{}", key))
        .detail(format!("{} {}", loaded, AUDIT_WAS_INTERRUPTED));
    }
    Finding::new(
        "kernel.module_hidden",
        Severity::Critical,
        format!("Kernel module hidden after loading ({}) by {} (pid {})", shown, by, pid),
    )
    .key(key)
    .detail(format!(
        "{} A module that takes itself off the module list is how kernel rootkits hide: treat the kernel as compromised and rebuild the host from known-good media.",
        loaded
    ))
}

/// A module that left a list with no unload on record.
fn vanished_module_finding(m: &str, list: &str, interrupted: bool) -> Finding {
    let f = if interrupted {
        Finding::new(
            "kernel.module_hidden",
            Severity::Medium,
            format!("Kernel module gone while audit was interrupted: {}", m),
        )
        .key(format!("interrupted|{}|{}", m, list))
        .detail(format!(
            "The module '{}' left {} and no unload (delete_module) was recorded. {}",
            m, list, AUDIT_WAS_INTERRUPTED
        ))
    } else {
        Finding::new("kernel.module_hidden", Severity::Critical, format!("Kernel module disappeared without being unloaded: {}", m))
            .key(format!("gone|{}|{}", m, list))
            .detail(format!(
                "The module '{}' left {} but no unload (delete_module) was made. Rootkits take themselves off the module list this way after loading: treat the kernel as compromised and rebuild the host from known-good media.",
                m, list
            ))
    };
    f.ev("module", m).ev("missing_from", list)
}

/// The host as configuration-management judging sees it.
struct LiveHost {
    /// When the window being judged started.
    window: Option<Instant>,
}

impl cm::Host for LiveHost {
    fn covered(&self, path: &str) -> bool {
        match (self.window, audit::watched_since(path)) {
            (Some(w), Some(since)) => since <= w,
            _ => false,
        }
    }
    fn watched(&self, path: &str) -> bool {
        audit::watched_since(path).is_some()
    }
    fn changed_ms(&self, path: &str) -> Option<u64> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = fim::look(path.as_ref()).ok()?;
            Some((m.ctime().max(0) as u64) * 1000 + (m.ctime_nsec().max(0) as u64) / 1_000_000)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            None
        }
    }
    fn canonical(&self, path: &str) -> String {
        audit::canonical(path)
    }
}

/// The load audit reported for a module: by name, else the only loader.
fn loader_of<'a>(m: &str, loads: &[&'a audit::Event]) -> Option<&'a audit::Event> {
    let named = loads.iter().find(|e| match &e.kind {
        audit::Kind::ModuleLoad { name, file } => {
            name.as_deref() == Some(m)
                || file.as_deref().map(audit::module_name_of).as_deref() == Some(m)
        }
        _ => false,
    });
    // Else the one process that made every load: modprobe loading a
    // module and the modules it needs.
    let one = || {
        let first = loads.first()?;
        loads
            .iter()
            .all(|e| e.proc.pid == first.proc.pid)
            .then_some(first)
    };
    named.or_else(one).copied()
}

fn loader_evidence(f: Finding, e: &audit::Event) -> Finding {
    let file = match &e.kind {
        audit::Kind::ModuleLoad { file, .. } => file.clone().unwrap_or_default(),
        _ => String::new(),
    };
    let parent = e
        .parent
        .as_ref()
        .map(|p| format!("{} (pid {})", p.name, p.pid))
        .unwrap_or_default();
    f.ev("loader", &e.proc.name)
        .ev("loader_pid", e.proc.pid)
        .ev("loader_exe", &e.proc.exe)
        .ev("loader_cmdline", crate::util::clip(&e.proc.cmdline, 300))
        .ev("loader_user", &e.proc.user)
        .ev("loader_parent", parent)
        .ev(
            "login_uid",
            e.auid.map(|a| a.to_string()).unwrap_or_default(),
        )
        .ev("module_file", file)
}

/// How old a finding left over from the previous run may be to act on it.
const LEFTOVER_SECS: u64 = 600;

/// Before this the clock has not been set (no battery, no NTP yet).
const CLOCK_SANE: u64 = 1_700_000_000;

/// How long the clock may be behind before that is taken for the truth.
const CLOCK_PATIENCE: std::time::Duration = std::time::Duration::from_secs(86_400);

/// The alert-only period counts from the first start. A first start with a
/// wrong clock (1970, or far ahead) must neither end it at once when the
/// clock is corrected, nor make it last for years.
///
/// "Far ahead" can also mean that the clock is behind right now, until NTP
/// answers. Counting from there would end the period as soon as it is
/// corrected, so that is believed only once it has lasted for `patience`.
fn fix_first_seen(state: &mut State, now: u64, patience: std::time::Duration) {
    if now < CLOCK_SANE || state.first_seen_ts <= now + 86_400 {
        state.behind_since = None;
    } else {
        state
            .behind_since
            .get_or_insert_with(std::time::Instant::now);
    }
    let wrong = state.first_seen_ts == 0
        || (now >= CLOCK_SANE && state.first_seen_ts < CLOCK_SANE)
        || state.behind_since.is_some_and(|t| t.elapsed() >= patience);
    if wrong {
        state.first_seen_ts = now;
        state.touch();
    }
}

/// Processes for the evidence call: those the findings name, with their
/// ancestors, then the newest. Only so many fit, and an attacker can make
/// any number of others.
fn evidence_first(
    procs: Vec<tripvex_common::ProcInfo>,
    findings: &[Finding],
) -> Vec<tripvex_common::ProcInfo> {
    use std::collections::{HashMap, HashSet};
    let parent: HashMap<u32, u32> = procs.iter().map(|p| (p.pid, p.ppid)).collect();
    let mut named: HashSet<u32> = HashSet::new();
    for f in findings {
        for k in ["pid", "service_pid"] {
            let mut cur = f.evidence.get(k).and_then(|v| v.parse::<u32>().ok());
            for _ in 0..8 {
                let Some(pid) = cur.filter(|p| *p != 0 && named.insert(*p)) else {
                    break;
                };
                cur = parent.get(&pid).copied();
            }
        }
    }
    let mut procs = procs;
    procs.sort_by_key(|p| (!named.contains(&p.pid), std::cmp::Reverse((p.start, p.pid))));
    procs
}

/// The rule for what the operator lists in `watch.files`.
const OWN_FILES: &str = "fim.watched";

/// The default rule set: detections that are almost never benign.
pub const HIGH_CERTAINTY: &[&str] = &[
    "honeytoken.tripped",
    "canary.tripped",
    "account.uid0",
    "account.admin_added",
    "log.cleared",
    "log.clear_attempt",
    "log.truncated",
    "proc.service_shell",
    "proc.service_shell_allowed",
    "proc.socket_shell",
    "auth.guessed_login",
    "proc.suid_crash",
    "proc.kills_rivals",
    "fim.sudoers",
    "fim.authorized_keys",
    "agent.stopped",
    "agent.armed",
    "agent.disarmed",
    "agent.alerts_dropped",
    "agent.isolation_undone",
    "response.failed",
    "test.alert",
];

/// The key of a finding that is not to be reported again for the same thing
/// (`Engine::tell_once`): a nightly backup, a monitoring job. A hash, because
/// two long commands can begin alike.
pub(super) fn same_key(parts: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(parts.join("\0").as_bytes());
    format!("{}{}", SAME, tripvex_common::hex(&hash[..16]))
}
const SAME: &str = "same|";

/// Does this finding have such a key?
fn told_once(f: &Finding) -> bool {
    let key = f.key.strip_prefix(&f.rule);
    key.and_then(|k| k.strip_prefix('|'))
        .is_some_and(|k| k.starts_with(SAME))
}

/// Is this rule reported at all, by the profile and its override?
pub(super) fn rule_active(cfg: &Config, rule: &str) -> bool {
    let set = cfg.rules.get(rule).and_then(|r| r.enabled);
    set.unwrap_or(cfg.detect.profile != Profile::HighCertainty || HIGH_CERTAINTY.contains(&rule))
}

/// Will this finding be an alert, once the overrides are applied?
pub(super) fn will_alert(cfg: &Config, f: &Finding) -> bool {
    let set = cfg.rules.get(&f.rule).and_then(|r| r.severity);
    rule_active(cfg, &f.rule) && set.unwrap_or(f.severity) >= cfg.alert.min_severity
}

/// Apply the detection profile and per-rule overrides, and attach the
/// "what to check" steps.
pub fn apply_rule_overrides(cfg: &Config, findings: Vec<Finding>) -> Vec<Finding> {
    findings
        .into_iter()
        .filter_map(|mut f| {
            if !rule_active(cfg, &f.rule) {
                return None;
            }
            extended::mark_campaign(cfg, &mut f);
            if let Some(s) = cfg.rules.get(&f.rule).and_then(|r| r.severity) {
                // What the rules of the extended profile rate low is harmless
                // most of the time: a package that was installed, a backup.
                let low = f.severity == Severity::Low && extended::rates_low(&f.rule);
                f.severity = if low { s.min(f.severity) } else { s };
            }
            playbook::annotate(&mut f);
            Some(f)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuleCfg;

    /// Nothing is remembered while nobody asks for it, and nothing reported
    /// that was not learned first: also after an update.
    #[cfg(not(windows))] // (There it is the event log that tells of logins.)
    #[test]
    fn what_is_known_of_accounts_is_kept_with_the_state() {
        let session = |host: &str| tripvex_common::Session {
            user: "alice".into(),
            line: format!("pts/{}", host.len()),
            host: host.into(),
        };
        let day = |n: u64| 1_800_000_000 + n * 86_400;
        let kept = |s: &State| serde_json::to_string(&s.extended.sign_ins).unwrap();
        let mut cfg = Config::default();
        let mut state: State = serde_json::from_str(r#"{"extended":{"learned":true}}"#).unwrap();
        let empty = kept(&state);
        let pass = |cfg: &Config, state: &mut State, host: &str, now: u64| {
            let mut m = logins::LoginMon::default();
            sign_ins(cfg, state, &mut m, &[], now);
            let f = sign_ins(cfg, state, &mut m, &[session(host)], now);
            f.into_iter().map(|f| f.rule).collect::<Vec<_>>()
        };
        assert_eq!(pass(&cfg, &mut state, "192.0.2.1", day(0)), ["auth.login"]);
        assert_eq!(kept(&state), empty);
        cfg.detect.profile = Profile::Extended;
        // The clock is not set yet.
        pass(&cfg, &mut state, "192.0.2.1", 86_400);
        assert_eq!(kept(&state), empty);
        for d in 1..20 {
            // Each time the agent was started again.
            state = serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
            let f = pass(&cfg, &mut state, "192.0.2.1", day(d));
            assert_eq!(f, ["auth.login"]);
        }
        // Those who never came are known, too.
        #[cfg(target_os = "linux")]
        assert!(kept(&state).contains("\"root\":"));
        let learned = serde_json::to_string(&state).unwrap();
        let f = pass(&cfg, &mut state, "203.0.113.9", day(20));
        assert_eq!(f, ["auth.new_network"]);
        let mut state: State = serde_json::from_str(&learned).unwrap();
        state.reset_baseline();
        assert_eq!(kept(&state), empty);
        let f = pass(&cfg, &mut state, "203.0.113.9", day(20));
        assert_eq!(f, ["auth.login"]);
    }

    /// CentOS 6 stops auditd before the firewall, which unloads its modules:
    /// a shutdown isolated the host.
    #[test]
    fn a_module_gone_while_audit_was_interrupted_does_not_contain() {
        let sure = vanished_module_finding("ip6_tables", "/proc/modules", false);
        let unsure = vanished_module_finding("ip6_tables", "/proc/modules", true);
        assert_eq!(sure.severity, Severity::Critical);
        assert_eq!(unsure.severity, Severity::Medium);
        let h = audit::HiddenLoad {
            name: Some("rk".into()),
            file: None,
            loader: Default::default(),
            parent: None,
            missing_from: vec!["/proc/modules"],
        };
        let load = hidden_load_finding(&h, "rk", false);
        let load_unsure = hidden_load_finding(&h, "rk", true);
        assert_eq!(load.severity, Severity::Critical);
        assert_eq!(load_unsure.severity, Severity::Medium);
        // A certain one that follows is not taken for the same finding.
        assert_ne!(sure.key, unsure.key);
        assert_ne!(load.key, load_unsure.key);
    }

    #[test]
    fn a_backlog_is_bounded_in_number_and_in_memory() {
        let mut q = Backlog::new();
        assert_eq!((0..5).map(|i| q.push(i, 10, 4, 1000)).sum::<u64>(), 1);
        assert_eq!(q.push(5, 990, 4, 1000), 3, "the oldest make room");
        assert_eq!(q.take(), [4, 5]);
        assert_eq!(q.push(6, 5000, 4, 1000), 0, "one always fits");
        assert_eq!(q.push(7, 1, 4, 1000), 1);
        assert_eq!((q.take(), q.bytes), (vec![7], 0));
    }

    #[test]
    fn the_same_thing_is_told_once_for_each_user() {
        let scan = |user: &str| {
            Finding::new("proc.attack_tool", Severity::Medium, "x")
                .key(same_key(&["scanner", "nmap"]))
                .ev("user", user)
        };
        let mut e = Engine::new(Config::default(), State::default());
        let told = |e: &mut Engine, f: Finding| {
            let mut found = vec![f];
            e.tell_once(&mut found);
            found.len()
        };
        // Switched off: it is not noted, and comes when it is on.
        assert_eq!(told(&mut e, scan("a")), 0);
        e.cfg.detect.profile = Profile::Extended;
        let all = ["a", "a", "b", "b"].map(|u| told(&mut e, scan(u)));
        assert_eq!(all, [1, 0, 1, 0]);
        let other = Finding::new("proc.attack_tool", Severity::High, "x").key("1|2");
        assert_eq!(told(&mut e, other.clone()) + told(&mut e, other), 2);
        // Somebody who makes up a new one every time: ten a day, and that
        // there were more.
        let n: usize = (0..50)
            .map(|i| told(&mut e, scan("c").key(same_key(&[&i.to_string()]))))
            .sum();
        assert_eq!(n, 10);
        e.extended = extended::Extended::new(&Config::default());
        assert_eq!(e.extended.rest(&mut e.state).len(), 1);
        assert!(e.extended.rest(&mut e.state).is_empty());
        e.state.reset_baseline();
        assert_eq!(told(&mut e, scan("a")), 1, "a new baseline forgets it");
        assert_ne!(same_key(&["a", "b"]), same_key(&["ab"]));
    }

    #[test]
    fn an_override_does_not_raise_what_is_most_likely_harmless() {
        let mut cfg = Config::default();
        let rated = |cfg: &Config, rule: &str, s| {
            let f = apply_rule_overrides(cfg, vec![Finding::new(rule, s, "x")]);
            f[0].severity
        };
        for rule in ["fim.run_hook", "fim.hosts"] {
            for (set, low, medium) in [
                (Severity::High, Severity::Low, Severity::High),
                (Severity::Info, Severity::Info, Severity::Info),
            ] {
                let r = RuleCfg {
                    enabled: Some(true),
                    severity: Some(set),
                };
                cfg.rules.insert(rule.into(), r);
                // (All others: as they are told.)
                let low = if rule == "fim.hosts" { set } else { low };
                assert_eq!(rated(&cfg, rule, Severity::Low), low);
                assert_eq!(rated(&cfg, rule, Severity::Medium), medium);
            }
        }
    }

    /// Someone who raised `proc.service_shell` did not mean the commands
    /// they allowed.
    #[test]
    fn an_override_for_service_shells_leaves_allowed_ones_alone() {
        let mut cfg = Config::default();
        cfg.rules.insert(
            "proc.service_shell".into(),
            RuleCfg {
                enabled: Some(true),
                severity: Some(Severity::Critical),
            },
        );
        let f = Finding::new(shells::ALLOWED_RULE, Severity::Low, "x");
        let out = apply_rule_overrides(&cfg, vec![f]);
        assert_eq!(out[0].severity, Severity::Low);
        assert!(out[0].severity < cfg.alert.min_severity, "only logged");
    }

    #[test]
    fn overrides() {
        let mut cfg = Config::default();
        cfg.detect.profile = Profile::Extended;
        cfg.rules.insert(
            "a.off".into(),
            RuleCfg {
                enabled: Some(false),
                severity: None,
            },
        );
        cfg.rules.insert(
            "a.low".into(),
            RuleCfg {
                enabled: None,
                severity: Some(Severity::Low),
            },
        );
        let f = apply_rule_overrides(
            &cfg,
            vec![
                Finding::new("a.off", Severity::Critical, "x"),
                Finding::new("a.low", Severity::Critical, "y"),
                Finding::new("a.keep", Severity::High, "z"),
            ],
        );
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[1].severity, Severity::High);
        assert!(!f[0].next_steps.is_empty());
    }

    #[test]
    fn a_wrong_clock_at_first_start_neither_arms_nor_disarms() {
        const NOW: u64 = 1_800_000_000;
        let first = |seen: u64, now: u64| {
            let mut st = State::default();
            st.first_seen_ts = seen;
            fix_first_seen(&mut st, now, std::time::Duration::ZERO);
            st.first_seen_ts
        };
        assert_eq!(first(0, NOW), NOW);
        assert_eq!(first(90, NOW), NOW, "started in 1970");
        assert_eq!(first(90, 120), 90, "clock still unset: wait for it");
        assert_eq!(first(NOW * 2, NOW), NOW, "started in the far future");
        assert_eq!(first(NOW - 5 * 86_400, NOW), NOW - 5 * 86_400);
        assert_eq!(first(NOW + 600, NOW), NOW + 600, "small corrections");
        // The clock is two years behind until NTP answers: the day the agent
        // was installed is not forgotten over it.
        let mut st = State::default();
        st.first_seen_ts = NOW;
        fix_first_seen(&mut st, NOW - 700 * 86_400, CLOCK_PATIENCE);
        assert_eq!(st.first_seen_ts, NOW);
        fix_first_seen(&mut st, NOW + 60, CLOCK_PATIENCE);
        assert_eq!((st.first_seen_ts, st.behind_since), (NOW, None));
    }

    #[test]
    fn evidence_shows_the_attacker_first() {
        let p = |pid, ppid, start| tripvex_common::ProcInfo {
            pid,
            ppid,
            start,
            name: "x".into(),
            ..Default::default()
        };
        let mut procs: Vec<_> = (1..2000u32).map(|i| p(i, 1, i as u64)).collect();
        procs.push(p(5001, 5000, 3));
        procs.push(p(5000, 4999, 2));
        procs.push(p(4999, 1, 1));
        let f = Finding::new("proc.service_shell", Severity::Critical, "s").ev("pid", 5001);
        let out = evidence_first(procs, &[f]);
        let first: BTreeSet<u32> = out.iter().take(4).map(|p| p.pid).collect();
        assert_eq!(first, BTreeSet::from([5001, 5000, 4999, 1]));
        assert_eq!(out[4].pid, 1999, "then the newest");
        assert_eq!(out.len(), 2002);
    }

    /// Killed between seeing a finding and handling it: the next start has it.
    #[test]
    fn findings_survive_being_killed() {
        let d = std::env::temp_dir().join(format!("tripvex-pending-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut st = State::load(&d);
        st.pending = vec![Finding::new("account.uid0", Severity::Critical, "x")];
        st.touch();
        st.save();
        let mut e = Engine::new(Config::default(), State::load(&d));
        let now = tripvex_common::now();
        let (act, report) = e.take_pending(now);
        assert_eq!((act.len(), report.len()), (1, 0));
        assert!(State::load(&d).pending.is_empty(), "handled at most once");
        let y = Finding::new("account.uid0", Severity::Critical, "y").key("y");
        let z = Finding::new("account.uid0", Severity::Critical, "z").key("z");
        // Powered on days later, or killed during its start-up scan: told,
        // but not cut off (or powered off) again.
        e.state.pending = vec![y.clone()];
        let (act, report) = e.take_pending(now + 86_400);
        assert_eq!((act.len(), report.len()), (0, 1));
        e.state.pending = vec![y.clone()];
        e.state.pending_startup = true;
        let (act, report) = e.take_pending(now);
        assert_eq!((act.len(), report.len()), (0, 1));
        // The response may never return: what it is for is gone before.
        e.state.pending = vec![y.clone(), z];
        e.handled_these(&[y]);
        let left = State::load(&d).pending;
        assert_eq!((left.len(), left[0].key.as_str()), (1, "account.uid0|z"));
        e.handled();
        assert!(State::load(&d).pending.is_empty());
        // Learning a new baseline forgets everything that was learned.
        e.state.globs.insert("/home/*/x".into());
        e.state.root_groups_learned = true;
        e.state.pending = vec![Finding::new("a", Severity::High, "b")];
        e.state.reset_baseline();
        assert!(e.state.globs.is_empty() && !e.state.root_groups_learned);
        assert!(e.state.pending.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A load audit reported without a module name (kernels before 4.x
    /// with init_module) that left nothing new in the list: told, with its
    /// loader, unless the slow pass may just have listed that module.
    #[cfg(target_os = "linux")]
    #[test]
    fn unnamed_load_gone_again() {
        if std::fs::read_to_string("/proc/modules").is_err() {
            return;
        }
        let d = std::env::temp_dir().join(format!("tripvex-kmod-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut e = Engine::new(Config::default(), State::load(&d));
        let load = audit::Event {
            kind: audit::Kind::ModuleLoad {
                name: None,
                file: None,
            },
            proc: tripvex_common::proto::ProcInfo {
                pid: 42,
                name: "modprobe".into(),
                cmdline: "modprobe ac97_bus".into(),
                start: 7,
                ..Default::default()
            },
            parent: None,
            auid: None,
        };
        let loaded = |out: &[Finding]| {
            out.iter()
                .filter(|f| f.rule == "kernel.module_loaded")
                .map(|f| f.title.clone())
                .collect::<Vec<_>>()
        };
        // No module list yet: nothing to compare with.
        assert!(loaded(&e.audited_modules(std::slice::from_ref(&load), true)).is_empty());
        let out = e.audited_modules(std::slice::from_ref(&load), true);
        assert_eq!(
            loaded(&out),
            ["Kernel module loaded and unloaded again by modprobe (pid 42)"]
        );
        let f = out
            .iter()
            .find(|f| f.rule == "kernel.module_loaded")
            .unwrap();
        assert_eq!(f.evidence["loader_cmdline"], "modprobe ac97_bus");
        e.listed_alone = Some(Instant::now());
        assert!(loaded(&e.audited_modules(&[load], true)).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A whole pass: what it finds is on disk before anyone acts on it.
    #[test]
    fn a_pass_saves_what_it_found() {
        let d = std::env::temp_dir().join(format!("tripvex-tick-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("h")).unwrap();
        let mut cfg = Config::default();
        cfg.honeytokens.dir = Some(d.join("h"));
        let mut e = Engine::new(cfg.clone(), State::load(&d));
        honeytokens::plant(&cfg, &mut e.state);
        e.tick();
        assert!(e.state.pending_startup);
        e.handled();
        // (The decoys' names differ between systems.)
        let decoy = e.state.honeytokens.keys().next().unwrap().clone();
        std::fs::write(decoy, "touched").unwrap();
        assert!(!e.first, "only the first pass is the start-up scan");
        let f = e.tick();
        assert!(!e.state.pending_startup);
        assert!(f.iter().any(|f| f.rule == "honeytoken.tripped"));
        let saved = State::load(&d).pending;
        assert!(saved.iter().any(|f| f.rule == "honeytoken.tripped"));
        e.handled();
        assert!(State::load(&d).pending.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn high_certainty_profile_is_the_default() {
        let mut cfg = Config::default();
        let all = || {
            vec![
                Finding::new("honeytoken.tripped", Severity::Critical, "a"),
                Finding::new("fim.sudoers", Severity::Critical, "b"),
                Finding::new("net.new_listener", Severity::Medium, "c"),
                Finding::new("proc.suspicious_path", Severity::High, "d"),
            ]
        };
        let kept: Vec<String> = apply_rule_overrides(&cfg, all())
            .into_iter()
            .map(|f| f.rule)
            .collect();
        assert_eq!(kept, vec!["honeytoken.tripped", "fim.sudoers"]);
        // One extended rule can be switched on individually.
        cfg.rules.insert(
            "net.new_listener".into(),
            RuleCfg {
                enabled: Some(true),
                severity: None,
            },
        );
        assert_eq!(apply_rule_overrides(&cfg, all()).len(), 3);
        cfg.detect.profile = Profile::Extended;
        assert_eq!(apply_rule_overrides(&cfg, all()).len(), 4);
    }
}
