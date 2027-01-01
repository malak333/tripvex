//! A Proxmox VE node: guests that are stopped or destroyed one after the other,
//! and their backups. Who encrypts a node does this first.
//!
//! It is seen in three ways, and none of them hides what another one sees: the
//! guests that run (they are processes of root's), the directories with
//! backups, and Proxmox VE's own task log, which also knows who it was.

use super::recovery::{about, about_guest, Actor, Found, Kind, RULE as BACKUP_RULE, WINDOW};
use crate::detect::procs::Captured;
#[cfg(target_os = "linux")]
use crate::detect::pve_tasks::Log;
use crate::detect::pve_tasks::{self as pve, Store, Task, What};
use serde::{Deserialize, Serialize};
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tripvex_common::{Finding, ProcInfo, Severity};

pub const RULE: &str = "vm.mass_removed";

/// One or two are retired every day.
const SEVERAL: usize = 3;
/// So many are many on a node with a hundred, too.
const MANY: usize = 10;
const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
/// Who destroys a guest that is not older made it.
const YOUNG: u64 = 8 * DAY;
/// Judged so long after the last one, and so long after the third at most.
const QUIET_TASKS: u64 = 20;
const QUIET_STOPS: u64 = 30;
const AT_MOST: u64 = 60;
/// Proxmox VE did it itself, if it had to do with that guest so recently.
const RECENT: u64 = 900;

const MAX_GUESTS: usize = 4096;
const MAX_DUMPS: usize = 16;
const MAX_FILES: usize = 5000;

// ------------------------------------------------------------------- memory

/// What is known about a node, in the agent's state.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Known {
    /// When the last task ended that was looked at. `None`: none was, so the
    /// log is history.
    tasks_until: Option<u64>,
    /// Guests made here in the last days: who destroys them made them.
    made: BTreeMap<u32, u64>,
    /// Those in use: since when, and when they were last seen running.
    used: BTreeMap<u32, (u64, u64)>,
    dumps: Vec<Dump>,
    /// When a backup of a guest went that had been here for a day.
    lost: BTreeMap<u32, u64>,
    #[serde(skip)]
    pub(super) changed: bool,
}

impl Known {
    /// Was it in use until today, and for longer than a test? Guests that are
    /// made to be destroyed again, also as a clone or from a backup, are not.
    fn in_use(&self, guest: u32, now: u64) -> bool {
        self.used.get(&guest).is_some_and(|(since, last)| {
            now.saturating_sub(*last) < 30 * HOUR && now.saturating_sub(*since) > YOUNG
        })
    }
}

/// A directory with backups.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
#[serde(default)]
struct Dump {
    dir: String,
    /// Which disk that was: another can be there next week.
    disk: String,
    /// When it was last one of the storages.
    listed: u64,
    /// (guest, when it was made by its name, when it was first seen)
    files: Vec<(u32, u64, u64)>,
}

struct Guest {
    name: String,
    since: u64,
    down: Option<u64>,
    /// By the kernel, which was out of memory.
    killed: bool,
    told: bool,
}

/// A guest that was destroyed, or a disk of it.
struct Lost {
    guest: u32,
    at: u64,
    task: Option<Task>,
    by: Option<Arc<Actor>>,
    /// While the agent was not running: it may have been stopped for that work.
    missed: bool,
}

pub struct Guests {
    root: PathBuf,
    is_node: fn() -> bool,
    /// Whose a file or directory is, and its mode.
    whose: fn(&Path) -> Option<(u32, u32)>,
    node: bool,
    /// Only root can have written the task log.
    roots: bool,
    #[cfg(target_os = "linux")]
    log: Option<Log>,
    log_read: bool,
    /// Those of the last minutes.
    tasks: VecDeque<Task>,
    lost: Vec<Lost>,
    /// Backups that were deleted one by one.
    images: Vec<Task>,
    running: BTreeMap<u32, Guest>,
    /// `qm stop 100` and the like: (when, guest, who).
    commands: VecDeque<(u64, u32, Arc<Actor>)>,
    stores: Option<Vec<Store>>,
    /// There are backups that are not looked at here.
    elsewhere: bool,
    /// Directories as they were last listed.
    listed: BTreeMap<String, (i64, i64)>,
    dumps_changed: Option<u64>,
    /// ... while the agent was not running.
    dumps_missed: bool,
    /// How many guests' processes the kernel has killed for want of memory.
    killed: Option<u64>,
    /// The cluster's file system is being asked something.
    asking: Arc<AtomicBool>,
}

impl Default for Guests {
    fn default() -> Guests {
        Guests {
            root: PathBuf::from("/"),
            is_node: crate::hypervisor::is_node,
            whose,
            node: false,
            roots: false,
            #[cfg(target_os = "linux")]
            log: None,
            log_read: false,
            tasks: VecDeque::new(),
            lost: Vec::new(),
            images: Vec::new(),
            running: BTreeMap::new(),
            commands: VecDeque::new(),
            stores: None,
            elsewhere: false,
            listed: BTreeMap::new(),
            dumps_changed: None,
            dumps_missed: false,
            killed: None,
            asking: Arc::default(),
        }
    }
}

#[cfg(unix)]
fn whose(p: &Path) -> Option<(u32, u32)> {
    super::places::at_once(p).map(|q| (q.uid, q.mode))
}

#[cfg(not(unix))]
fn whose(_p: &Path) -> Option<(u32, u32)> {
    None
}

/// The most that happened within `WINDOW`, of what is sorted by time: from
/// where to where, if those are several guests.
fn together(all: &[(u64, u32)], several: usize) -> Option<std::ops::Range<usize>> {
    let mut best: Option<(usize, std::ops::Range<usize>)> = None;
    for (i, (from, _)) in all.iter().enumerate() {
        let end = i + all[i..]
            .iter()
            .take_while(|(at, _)| at - from <= WINDOW)
            .count();
        let guests: BTreeSet<u32> = all[i..end].iter().map(|a| a.1).collect();
        if guests.len() >= several && best.as_ref().is_none_or(|b| guests.len() > b.0) {
            best = Some((guests.len(), i..end));
        }
        if end == all.len() && best.is_some() {
            break;
        }
    }
    best.map(|b| b.1)
}

/// Is it over, or has it gone on for long enough?
fn settled(at: &[u64], quiet: u64, several: usize, now: u64) -> bool {
    let last = at.iter().max().copied().unwrap_or(now);
    let enough = at.get(several - 1).copied().unwrap_or(now);
    now >= last + quiet || now >= enough + AT_MOST
}

impl Guests {
    pub fn is_node(&self) -> bool {
        self.node
    }

    /// Is something being looked into?
    pub fn waits(&self) -> bool {
        let guests: BTreeSet<u32> = self.lost.iter().map(|l| l.guest).collect();
        let down = self
            .running
            .values()
            .filter(|g| g.down.is_some() && !g.told);
        guests.len() >= SEVERAL || down.count() >= SEVERAL || self.images.len() >= 5
    }

    pub fn started(&mut self, c: &Captured, now: u64) {
        if !self.node {
            return;
        }
        if let Some(n) = about_guest(&c.p) {
            if self.commands.len() >= 64 {
                self.commands.pop_front();
            }
            self.commands.push_back((now, n, Arc::new(Actor::of(c))));
        }
    }

    /// What Proxmox VE wrote down, and which guests run.
    pub fn pass(&mut self, all: &[ProcInfo], now: u64, known: &mut Known) {
        if !self.node {
            return;
        }
        #[cfg(target_os = "linux")]
        if let Some(log) = &mut self.log {
            let lines = log.fresh();
            self.note(&lines, now, known);
        }
        // (Of those in this group: anybody can have a process of their own killed.)
        let events = self.root.join("sys/fs/cgroup/qemu.slice/memory.events");
        let killed = crate::util::read_lossy(events).and_then(|s| {
            let n = s.lines().find_map(|l| l.strip_prefix("oom_kill "))?;
            n.trim().parse::<u64>().ok()
        });
        let more = killed
            .unwrap_or(0)
            .saturating_sub(self.killed.or(killed).unwrap_or(0));
        self.killed = killed;
        if !all.is_empty() {
            self.look_at(all, more, now, known);
        }
        self.tasks.retain(|t| now.abs_diff(t.end) < RECENT);
        self.commands.retain(|c| now.abs_diff(c.0) < WINDOW);
    }

    /// Lines of the task log.
    fn note(&mut self, lines: &[String], now: u64, known: &mut Known) {
        let first = !std::mem::replace(&mut self.log_read, true);
        let until = known.tasks_until;
        let mut last = until.unwrap_or(0);
        for t in lines
            .iter()
            .filter_map(|l| pve::task(l, now))
            .filter(|t| t.end > 0)
        {
            last = last.max(t.end);
            let new = until.is_some_and(|u| !first || t.end > u) && now.saturating_sub(t.end) < DAY;
            let made = match (t.what, t.guest, t.ok) {
                (What::Make, Some(n), true) => {
                    known.made.insert(n, t.end);
                    known.changed = true;
                    None
                }
                (What::Destroy, Some(n), true) => known.made.remove(&n),
                _ => None,
            };
            if new && t.ok {
                let store = self.stores.iter().flatten().find(|s| s.name == t.storage);
                match (t.what, t.guest) {
                    // (The log can say it was made just now. That it has been
                    // running for long is seen.)
                    (What::Destroy, Some(n)) if made.is_none() || known.in_use(n, now) => {
                        self.lose(n, t.end, Some(t.clone()), None, first)
                    }
                    (What::Image, Some(n)) if store.is_some_and(Store::has_disks_only) => {
                        self.lose(n, t.end, Some(t.clone()), None, first)
                    }
                    // (A file that belongs to a guest and is no disk.)
                    (What::Image, Some(_)) if store.is_some_and(Store::has_backups) => {
                        self.images.push(t.clone())
                    }
                    _ => {}
                }
            }
            if self.tasks.len() >= MAX_GUESTS {
                self.tasks.pop_front();
            }
            self.tasks.push_back(t);
        }
        // (An empty log is one that was read, too.)
        let last = if last == 0 { now } else { last };
        if known.tasks_until != Some(last) {
            known.tasks_until = Some(last);
            known.changed = true;
        }
        known.made.retain(|_, at| now.saturating_sub(*at) < YOUNG);
        while known.made.len() > 1000 {
            known.made.pop_first();
        }
        self.images.truncate(1000);
    }

    fn lose(
        &mut self,
        guest: u32,
        at: u64,
        task: Option<Task>,
        by: Option<Arc<Actor>>,
        missed: bool,
    ) {
        if self.lost.len() < 1000 {
            self.lost.push(Lost {
                guest,
                at,
                task,
                by,
                missed,
            });
        }
    }

    fn look_at(&mut self, all: &[ProcInfo], mut killed: u64, now: u64, known: &mut Known) {
        let mut up = BTreeSet::new();
        for p in all {
            let Some((n, name)) = pve::guest(p).filter(|_| up.len() < MAX_GUESTS) else {
                continue;
            };
            up.insert(n);
            let g = self.running.entry(n).or_insert_with(|| Guest {
                name,
                since: super::encryption::began(p.start)
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(now, |t| t.as_secs().min(now)),
                down: None,
                killed: false,
                told: false,
            });
            // (Restarted, or stopped for its backup.)
            (g.down, g.killed, g.told) = (None, false, false);
            let (since, last) = known.used.get(&n).copied().unwrap_or((g.since, 0));
            if now.saturating_sub(g.since) >= HOUR && now.saturating_sub(last) > 6 * HOUR {
                known.used.insert(n, (since, now));
                known.changed = true;
            }
        }
        for (n, g) in &mut self.running {
            if !up.contains(n) && g.down.is_none() {
                g.down = Some(now);
                g.killed = killed > 0;
                killed = killed.saturating_sub(1);
            }
        }
        // (One that ran for a few minutes was a test, or started for a backup.)
        self.running.retain(|_, g| {
            g.down
                .is_none_or(|t| now.saturating_sub(t) < WINDOW && t.saturating_sub(g.since) >= HOUR)
        });
        known
            .used
            .retain(|_, (_, last)| now.saturating_sub(*last) < 40 * DAY);
    }

    /// Those that are being done now.
    fn active(&self, now: u64) -> Vec<Task> {
        #[cfg(target_os = "linux")]
        if let Some(log) = &self.log {
            let active = super::places::read_now(&log.dir().join("active"), 256 * 1024);
            let active = String::from_utf8_lossy(&active.unwrap_or_default()).into_owned();
            let tasks = active.lines().take(1000).filter_map(|l| pve::task(l, now));
            return tasks.filter(|t| t.end == 0).collect();
        }
        let _ = now;
        Vec::new()
    }

    /// Did Proxmox VE delete this disk (or snapshot) of a guest itself? Then
    /// what counts is the task.
    pub fn explains(&self, now: u64) -> impl Fn(u32, bool) -> bool + '_ {
        let active = OnceCell::new();
        move |n, disk| {
            let is = |t: &Task| {
                t.guest == Some(n)
                    && match t.what {
                        What::Destroy | What::Make | What::Move | What::Image | What::Disks => true,
                        What::Snapshots => !disk,
                        _ => false,
                    }
            };
            self.tasks.iter().any(is) || active.get_or_init(|| self.active(now)).iter().any(is)
        }
    }

    /// Ask the cluster's own file system, which may not answer: never while it
    /// still owes an answer, or a thread is left behind each time.
    fn ask_cluster<T: Send + 'static>(
        &self,
        f: impl FnOnce(PathBuf) -> Option<T> + Send + 'static,
    ) -> Option<T> {
        if self.asking.swap(true, Ordering::Relaxed) {
            return None;
        }
        let (dir, asking) = (self.root.join("etc/pve"), self.asking.clone());
        crate::util::within(std::time::Duration::from_secs(2), move || {
            let answer = f(dir);
            asking.store(false, Ordering::Relaxed);
            answer
        })?
    }

    /// The guests that are configured, on whatever node of the cluster.
    fn configured(&self) -> Option<BTreeSet<u32>> {
        self.ask_cluster(|dir| {
            let mut all = BTreeSet::new();
            for node in std::fs::read_dir(dir.join("nodes")).ok()?.flatten() {
                for kind in ["qemu-server", "lxc"] {
                    let list = std::fs::read_dir(node.path().join(kind)).ok()?.flatten();
                    all.extend(list.filter_map(|e| {
                        let name = e.file_name().into_string().ok()?;
                        name.strip_suffix(".conf")?.parse::<u32>().ok()
                    }));
                }
            }
            Some(all)
        })
    }

    /// `disks`: what was deleted without Proxmox VE (guest, when, by whom).
    pub fn judged(
        &mut self,
        disks: Vec<(u32, u64, Arc<Actor>)>,
        now: u64,
        known: &mut Known,
    ) -> Vec<Found> {
        if !self.node {
            return Vec::new();
        }
        for (n, at, by) in disks {
            self.lose(n, at, None, Some(by), false);
        }
        let mut out = Vec::new();
        out.extend(self.destroyed(now, known));
        out.extend(self.stopped(now));
        out.extend(self.backups_deleted(now));
        out.extend(self.last_backups(now, known));
        out
    }

    fn named(&self, guests: &BTreeSet<u32>) -> String {
        let name = |n: &u32| match self.running.get(n) {
            Some(g) if !g.name.is_empty() => format!("{} ({})", n, g.name),
            _ => n.to_string(),
        };
        let some: Vec<String> = guests.iter().take(3).map(name).collect();
        match guests.len() - some.len() {
            0 => some.join(", "),
            more => format!("{} and {} more", some.join(", "), more),
        }
    }

    /// The finding, with who did it as far as that is known.
    fn about(
        &self,
        rule: &str,
        severity: Severity,
        title: String,
        guests: &BTreeSet<u32>,
        by: Option<&Arc<Actor>>,
        tasks: &[&Task],
    ) -> Finding {
        let command = self.commands.iter().rev().find(|c| guests.contains(&c.1));
        let by = by.or(command.map(|c| &c.2));
        let mut f = match by {
            Some(by) => about(rule, severity, title, by),
            None => Finding::new(rule, severity, title),
        };
        let mut users: Vec<&str> = tasks.iter().map(|t| t.user.as_str()).collect();
        users.dedup();
        users.truncate(3);
        if !users.is_empty() {
            f = f.ev("proxmox_user", users.join(", "));
        }
        if !tasks.is_empty() {
            let ids: Vec<&str> = tasks.iter().take(3).map(|t| t.upid.as_str()).collect();
            f = f.ev("tasks", ids.join("\n"));
        }
        let list: Vec<String> = guests.iter().take(50).map(u32::to_string).collect();
        f.ev("guests", list.join(", "))
    }

    fn destroyed(&mut self, now: u64, known: &Known) -> Option<Found> {
        // (Still running, so that went wrong. Not if it was made again.)
        let runs = |l: &Lost| {
            self.running
                .get(&l.guest)
                .is_some_and(|g| g.down.is_none() && g.since < l.at)
        };
        let mut lost = std::mem::take(&mut self.lost);
        lost.retain(|l| !runs(l));
        lost.sort_by_key(|l| l.at);
        let at: Vec<(u64, u32)> = lost.iter().map(|l| (l.at, l.guest)).collect();
        let Some(range) = together(&at, SEVERAL) else {
            lost.retain(|l| now.saturating_sub(l.at) <= WINDOW + AT_MOST);
            self.lost = lost;
            return None;
        };
        let times: Vec<u64> = lost[range.clone()].iter().map(|l| l.at).collect();
        if !settled(&times, QUIET_TASKS, SEVERAL, now) {
            self.lost = lost;
            return None;
        }
        let group: Vec<Lost> = lost.drain(range).collect();
        self.lost = lost;
        let guests: BTreeSet<u32> = group.iter().map(|l| l.guest).collect();
        let used = |n: &u32| known.in_use(*n, now);
        let in_use = guests.iter().filter(|n| used(n)).count();
        // Where others than root can write the task log, it is not enough: then
        // the guests must have run, and be gone.
        let there = (in_use > 0 && !self.roots)
            .then(|| self.configured())
            .flatten();
        let is_gone = |n: &u32| used(n) && there.as_ref().is_some_and(|t| !t.contains(n));
        let by_root = |l: &Lost| l.by.as_ref().is_some_and(|a| a.root);
        let sure = |l: &&Lost| !l.missed && (by_root(l) || self.roots || is_gone(&l.guest));
        let checked: BTreeSet<u32> = group.iter().filter(sure).map(|l| l.guest).collect();
        let checked = checked.len() >= SEVERAL;
        let severity = match in_use > 0 && checked {
            true => Severity::High,
            false => Severity::Medium,
        };
        let tasks: Vec<&Task> = group.iter().filter_map(|l| l.task.as_ref()).collect();
        let whole = tasks.iter().filter(|t| t.what == What::Destroy).count() > 0;
        let by = group.iter().rev().find_map(|l| l.by.as_ref());
        let n = guests.len();
        let title = match whole {
            true => format!("{} guests destroyed: {}", n, self.named(&guests)),
            false => format!("Disks of {} guests deleted: {}", n, self.named(&guests)),
        };
        let mut detail = match whole {
            true => "Their disks are gone.".to_string(),
            false if tasks.is_empty() => "The guests themselves were not destroyed, only their disks, and not through Proxmox.".into(),
            false => "The guests themselves were not destroyed, only their disks.".into(),
        };
        detail.push_str(match (in_use > 0, checked) {
            (true, true) => " At least one of them was in use until today. If nobody on your team is retiring them right now, act before you look for the cause: take the node off the network.",
            (true, false) if group.iter().any(|l| l.missed) => " At least one of them was in use until today. It happened while the agent was not running: look yourself, if nobody on your team did it.",
            (true, false) => " At least one of them was in use until today. That they are gone rests on Proxmox's task log alone, which others than root can write on this node: look yourself.",
            _ => " None of them had been in use for more than a few days, or until today, so this may be somebody tidying up.",
        });
        detail.push_str(" Before a job that destroys guests to build them again, run `tripvex-agent disarm --for 2h`: then the node is not cut off for it.");
        let user = tasks
            .first()
            .map_or_else(|| "root".to_string(), |t| t.user.clone());
        let list: Vec<String> = guests.iter().map(u32::to_string).collect();
        let key = match in_use > 0 {
            true => format!("gone|{}", list.join(",")),
            false => "gone|unused".into(),
        };
        let f = self
            .about(RULE, severity, title, &guests, by, &tasks)
            .key(&key)
            .detail(detail)
            .ev("in_use", in_use);
        Some(Found {
            kind: Kind::Destroyed,
            user,
            key,
            step: 0,
            counts: in_use > 0 && checked,
            f,
        })
    }

    fn stopped(&mut self, now: u64) -> Option<Found> {
        let moved = |n: &u32| {
            let is = |t: &Task| t.guest == Some(*n) && t.what == What::Move && t.ok;
            self.tasks.iter().any(is)
        };
        let of = |g: &Guest| g.down.filter(|_| !g.killed);
        let down: Vec<(u64, u32)> = self
            .running
            .iter()
            .filter(|(n, g)| !g.told && !moved(n))
            .filter_map(|(n, g)| Some((of(g)?, *n)))
            .collect();
        // Of those that ran ten minutes ago.
        let ran = self
            .running
            .values()
            .filter(|g| now.saturating_sub(g.since) >= HOUR);
        let ran = ran.count();
        let n = down.len();
        let mut times: Vec<u64> = down.iter().map(|d| d.0).collect();
        times.sort_unstable();
        if n < SEVERAL || n < MANY && 2 * n < ran || !settled(&times, QUIET_STOPS, SEVERAL, now) {
            return None;
        }
        let guests: BTreeSet<u32> = down.iter().map(|d| d.1).collect();
        let is = |t: &&Task| {
            matches!(t.what, What::Stop | What::Shut) && t.guest.is_none_or(|n| guests.contains(&n))
        };
        let tasks: Vec<&Task> = self.tasks.iter().filter(is).collect();
        let forced: BTreeSet<u32> = tasks
            .iter()
            .filter(|t| t.what == What::Stop)
            .filter_map(|t| t.guest)
            .collect();
        let user = tasks.first().map_or_else(String::new, |t| t.user.clone());
        let how = match (tasks.is_empty(), forced.len()) {
            (true, _) => "not by a task of Proxmox: from inside, or their processes were ended",
            (_, 0) => "shut down in order",
            _ => "cut off, at least some of them, not shut down",
        };
        let title = format!(
            "{} of {} running guests stopped within ten minutes: {}",
            n,
            ran,
            self.named(&guests)
        );
        // (A lab that is switched off every evening is told of once. The same
        // at another time of the day is something else.)
        let key = format!("stopped|{}", now % DAY / (3 * HOUR));
        let f = self
            .about(RULE, Severity::Medium, title, &guests, None, &tasks)
            .key(format!("stopped|{}", user))
            .detail("That is normal before maintenance. (With `tripvex-agent disarm --for 2h` before it, nothing that is done then cuts the node off.) If nobody is doing any, look at once: ransomware for hypervisors stops the guests so that it can encrypt their disks, and there may be minutes left.")
            .ev("stopped_of", format!("{} of {}", n, ran))
            .ev("how", how);
        for n in &guests {
            if let Some(g) = self.running.get_mut(n) {
                g.told = true;
            }
        }
        Some(Found {
            kind: Kind::Stopped,
            user,
            key,
            step: 0,
            counts: true,
            f,
        })
    }

    /// Backups deleted through Proxmox VE, wherever they are.
    fn backups_deleted(&mut self, now: u64) -> Option<Found> {
        const ENOUGH: usize = 5;
        self.images.sort_by_key(|t| t.end);
        let at: Vec<(u64, u32)> = self
            .images
            .iter()
            .map(|t| (t.end, t.guest.unwrap_or(0)))
            .collect();
        let range = together(&at, 1).filter(|r| r.len() >= ENOUGH);
        let Some(range) = range else {
            self.images
                .retain(|t| now.saturating_sub(t.end) <= WINDOW + AT_MOST);
            return None;
        };
        let times: Vec<u64> = at[range.clone()].iter().map(|a| a.0).collect();
        if !settled(&times, QUIET_TASKS, ENOUGH, now) {
            return None;
        }
        let group: Vec<Task> = self.images.drain(range).collect();
        let tasks: Vec<&Task> = group.iter().collect();
        let guests: BTreeSet<u32> = tasks.iter().filter_map(|t| t.guest).collect();
        let storages: BTreeSet<&str> = tasks.iter().map(|t| t.storage.as_str()).collect();
        let storages = storages.into_iter().collect::<Vec<_>>().join(", ");
        let title = format!(
            "{} backups of {} guests deleted in Proxmox",
            tasks.len(),
            guests.len()
        );
        let user = tasks[0].user.clone();
        let f = self
            .about(BACKUP_RULE, Severity::Medium, title, &guests, None, &tasks)
            .key(format!("images|{}", user))
            .detail("They were deleted one by one, not by the storage's own rules for old backups. The agent did not check what is left. When somebody makes room, it looks like this. If nobody did, look at once which backups are left: whoever wants a ransom starts here.")
            .ev("storage", &storages)
            .ev("left", "not known");
        Some(Found {
            kind: Kind::Backups,
            key: format!("images|{}", storages),
            step: 0,
            user,
            counts: self.roots,
            f,
        })
    }

    fn last_backups(&mut self, now: u64, known: &mut Known) -> Option<Found> {
        // (Moved to another storage: there it is a moment later.)
        self.dumps_changed.filter(|t| now >= t + AT_MOST)?;
        let left: BTreeSet<u32> = known
            .dumps
            .iter()
            .filter(|d| now.saturating_sub(d.listed) < 25 * HOUR)
            .flat_map(|d| d.files.iter().map(|f| f.0))
            .collect();
        let lost: BTreeSet<u32> = known
            .lost
            .iter()
            .filter(|(n, t)| now.saturating_sub(**t) < DAY && !left.contains(n))
            .map(|(n, _)| *n)
            .collect();
        self.dumps_changed = None;
        let missed = std::mem::take(&mut self.dumps_missed);
        let enough = |n: &BTreeSet<u32>| n.len() >= SEVERAL || n.len() == 2 && left.is_empty();
        if !enough(&lost) {
            return None;
        }
        // (Told now. The next ones are something else.)
        known.lost.retain(|n, _| !lost.contains(n));
        known.changed = true;
        let there = self.configured().unwrap_or_default();
        let is_there = |n: &&u32| there.contains(n) || self.running.contains_key(n);
        let of_guests = enough(&lost.iter().filter(is_there).copied().collect());
        let is = |t: &&Task| t.what == What::Image && t.guest.is_some_and(|n| lost.contains(&n));
        let tasks: Vec<&Task> = self.tasks.iter().filter(is).collect();
        let (severity, detail) = match () {
            _ if !of_guests => (Severity::Medium, "These guests had backups on this node, and now have none. Most of the guests are no longer there themselves, so this may be somebody tidying up. If nobody did, look at once which backups are left: whoever wants a ransom starts here."),
            _ if self.elsewhere => (Severity::Medium, "These guests had backups on this node, and now have none here. Backups elsewhere were not checked: look at the other storages now, whether they still have some. If you moved the backups there, this is it."),
            _ if missed => (Severity::Medium, "These guests had backups on this node, and now have none. They were deleted while the agent was not running. If nobody on your team did it, act before you look for the cause: take the node off the network."),
            _ => (Severity::High, "These guests had backups on this node, and now have none. The rules for old backups never delete the last one, and no other storage for backups is set up here. If nobody on your team did it just now, act before you look for the cause: take the node off the network."),
        };
        let title = format!(
            "Last backup on this node deleted for {} guests: {}",
            lost.len(),
            self.named(&lost)
        );
        let list: Vec<String> = lost.iter().map(u32::to_string).collect();
        let key = format!("last|{}", list.join(","));
        let f = self
            .about(BACKUP_RULE, severity, title, &lost, None, &tasks)
            .key(&key)
            .detail(detail)
            .ev("left", if self.elsewhere { "not known" } else { "none" });
        Some(Found {
            kind: Kind::Backups,
            user: "root".into(),
            key,
            step: 0,
            counts: true,
            f,
        })
    }
}

// ------------------------------------------------------------------- files

/// Which mount a path lies on.
fn mount_of(mounts: &str, path: &Path) -> PathBuf {
    let dirs = mounts.lines().filter_map(|l| l.split(' ').nth(1));
    let dirs = dirs.map(|d| PathBuf::from(super::places::unescaped(d)));
    dirs.filter(|d| path.starts_with(d))
        .max_by_key(|d| d.components().count())
        .unwrap_or_else(|| "/".into())
}

#[cfg(target_os = "linux")]
impl Guests {
    /// Which storages there are, and the backups in them: every
    /// `fim_interval_secs`.
    pub fn look(&mut self, places: &super::places::Places, now: u64, known: &mut Known) {
        use crate::serverhost::only_root_put_it_there;
        self.node = (self.is_node)();
        if !self.node {
            return;
        }
        let top = Path::new("/");
        let dir = self.root.join("var/log/pve/tasks");
        if let Some(dir) = places.real(top, &dir) {
            if self.log.as_ref().is_none_or(|l| l.dir() != dir) {
                self.log = Some(Log::new(dir.clone()));
                self.log_read = false;
            }
            // (Asked every time: the directory can be given to others.)
            let index = dir.join("index");
            self.roots = (self.whose)(&index)
                .is_some_and(|i| only_root_put_it_there(&index.to_string_lossy(), i, self.whose));
        }
        let cfg = self.ask_cluster(|d| crate::util::read_capped(d.join("storage.cfg"), 256 * 1024));
        if let Some(cfg) = cfg {
            if self.stores.is_none() && !known.lost.is_empty() {
                self.dumps_changed = Some(now); // just before the agent stopped
            }
            self.stores = Some(pve::stores(&String::from_utf8_lossy(&cfg)));
        }
        let Some(stores) = &self.stores else { return };
        let backups: Vec<&Store> = stores.iter().filter(|s| s.has_backups()).collect();
        let far = |d: &PathBuf| !places.near(top, d);
        self.elsewhere = backups.iter().any(|s| s.dump_dir().is_none_or(|d| far(&d)));
        let mut dirs: BTreeMap<PathBuf, bool> = backups
            .iter()
            .filter_map(|s| s.dump_dir())
            .map(|d| (d, true))
            .collect();
        dirs.insert(self.root.join("var/lib/vz/dump"), true);
        // (Whoever takes it out of the list first does not get around this.)
        for d in known
            .dumps
            .iter()
            .filter(|d| now.saturating_sub(d.listed) < DAY)
        {
            dirs.entry(PathBuf::from(&d.dir)).or_insert(false);
        }
        let mounts = crate::util::read_lossy("/proc/self/mounts").unwrap_or_default();
        for (dir, listed) in dirs.into_iter().take(64).filter(|(d, _)| !far(d)) {
            let real = places.real(top, &dir);
            let link = |d: &Path| super::places::stat(d).is_ok_and(|m| m.is_symlink());
            if real.is_none() && dir.ancestors().any(link) {
                // It leads to where nobody may answer: not gone, but elsewhere.
                self.elsewhere = true;
                known.dumps.retain(|d| Path::new(&d.dir) != dir);
                continue;
            }
            self.look_into(&dir, real, listed, &mounts, now, known);
        }
        known
            .dumps
            .retain(|d| now.saturating_sub(d.listed) < 40 * DAY);
        known.lost.retain(|_, t| now.saturating_sub(*t) < DAY);
    }

    /// `real`: `None` if it is not there.
    fn look_into(
        &mut self,
        dir: &Path,
        real: Option<PathBuf>,
        listed: bool,
        mounts: &str,
        now: u64,
        known: &mut Known,
    ) {
        use super::places;
        let name = dir.to_string_lossy().into_owned();
        let mount = mount_of(mounts, real.as_deref().unwrap_or(dir));
        let born = places::at_once(&mount).and_then(|q| q.born);
        let disk = format!("{} {}", mount.display(), born.unwrap_or(0));
        let at = known
            .dumps
            .iter()
            .position(|d| d.dir == name && d.disk == disk);
        if let Some(d) = at.and_then(|i| known.dumps.get_mut(i)) {
            if listed && now.saturating_sub(d.listed) > HOUR {
                d.listed = now;
                known.changed = true;
            }
        }
        let mtime = real
            .as_deref()
            .and_then(places::at_once)
            .map_or((0, 0), |q| q.mtime);
        if at.is_some() && self.listed.get(&name) == Some(&mtime) {
            return;
        }
        let mut files: BTreeSet<(u32, u64)> = BTreeSet::new();
        let list = real.as_deref().map(places::list);
        if let Some(Ok(list)) = list {
            for (n, e) in list.enumerate() {
                if n >= 4 * MAX_FILES || files.len() >= MAX_FILES {
                    crate::warn!(
                        "{}: too many files, backups that are deleted there are not noticed",
                        name
                    );
                    known.dumps.retain(|d| d.dir != name);
                    return;
                }
                let Ok(e) = e else { return };
                files.extend(e.file_name().to_str().and_then(pve::backup));
            }
        } else if list.is_some() {
            return; // (it is there, and does not say what is in it)
        }
        let missed = self.listed.insert(name.clone(), mtime).is_none();
        let Some(i) = at else {
            // Seen for the first time: this is how it always was.
            if !files.is_empty() && known.dumps.len() < MAX_DUMPS {
                known.dumps.push(Dump {
                    dir: name,
                    disk,
                    listed: now,
                    files: files.into_iter().map(|(g, t)| (g, t, now)).collect(),
                });
                known.changed = true;
            }
            return;
        };
        let have = &mut known.dumps[i].files;
        let before = have.len();
        for (guest, _, seen) in have.iter().filter(|(g, t, _)| !files.contains(&(*g, *t))) {
            // (Many make it here and move it away at once.)
            if now.saturating_sub(*seen) >= DAY {
                known.lost.insert(*guest, now);
            }
        }
        have.retain(|(g, t, _)| files.contains(&(*g, *t)));
        let gone = before - have.len();
        let known_ones: BTreeSet<(u32, u64)> = have.iter().map(|(g, t, _)| (*g, *t)).collect();
        let new: Vec<(u32, u64)> = files.difference(&known_ones).copied().collect();
        have.extend(new.iter().map(|(g, t)| (*g, *t, now)));
        if gone > 0 {
            self.dumps_changed = Some(now);
            self.dumps_missed |= missed;
        }
        known.changed |= gone > 0 || !new.is_empty();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::super::places::Places;
    use super::super::recovery::{seen_as_roots, Recovery};
    use super::super::{removed, Memory};
    use super::*;
    use std::io::Write;
    use Severity::{High, Medium};

    const T: u64 = 1_798_000_000;

    /// A node made of files, with guests that are processes.
    struct Node {
        dir: PathBuf,
        g: Guests,
        r: Recovery,
        m: Memory,
        up: BTreeMap<u32, u64>,
        now: u64,
        /// The rule that is switched off.
        off: &'static str,
    }

    impl Drop for Node {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Node {
        /// With these guests running for a long time, and nothing to report.
        fn new(name: &str, guests: std::ops::Range<u32>) -> Node {
            let dir = std::fs::canonicalize(std::env::temp_dir()).unwrap();
            let dir = dir.join(format!("tripvex-node-{}-{}", name, std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            for d in [
                "etc/pve/nodes/node/qemu-server",
                "etc/pve/nodes/node/lxc",
                "var/log/pve/tasks",
                "var/lib/vz/dump",
                "sys/fs/cgroup/qemu.slice",
            ] {
                std::fs::create_dir_all(dir.join(d)).unwrap();
            }
            let mut n = Node {
                g: Guests::default(),
                r: Recovery::default(),
                m: Memory::default(),
                up: guests.map(|g| (g, 0)).collect(),
                now: T,
                off: "",
                dir,
            };
            n.storages("zfspool: local-zfs\n\tpool rpool/data\n\tcontent images,rootdir\n");
            for g in n.up.keys() {
                n.write(&format!("etc/pve/nodes/node/qemu-server/{}.conf", g), "");
            }
            n.write("var/log/pve/tasks/index", "");
            n.restarted();
            assert!(n.pass().is_empty());
            // (They have been running for long.)
            n.now += YOUNG + 7200;
            assert!(n.pass().is_empty());
            n
        }

        fn write(&self, name: &str, text: &str) {
            std::fs::write(self.dir.join(name), text).unwrap();
        }

        fn storages(&self, more: &str) {
            let vz = self.dir.join("var/lib/vz");
            let local = format!(
                "dir: local\n\tpath {}\n\tcontent iso,vztmpl,backup\n\n",
                vz.display()
            );
            self.write("etc/pve/storage.cfg", &(local + more));
        }

        /// The agent started again, with what it had kept.
        fn restarted(&mut self) {
            let kept = serde_json::to_string(&self.m).unwrap();
            self.m = serde_json::from_str(&kept).unwrap();
            self.r = Recovery::default();
            self.g = Guests {
                root: self.dir.clone(),
                is_node: || true,
                whose: |_| Some((0, 0o40755)),
                ..Guests::default()
            };
        }

        fn append(&self, name: &str, kind: &str, id: &str, user: &str, end: u64, status: &str) {
            let line = format!(
                "UPID:node:0000A1B2:00C3D4E5:{:08X}:{}:{}:{}: {:08X} {}\n",
                end - 1,
                kind,
                id,
                user,
                end,
                status
            );
            let path = self.dir.join("var/log/pve/tasks").join(name);
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(path)
                .unwrap()
                .write_all(line.as_bytes())
                .unwrap();
        }

        fn task(&self, kind: &str, id: &str) {
            self.append("index", kind, id, "ann@pve", self.now, "OK");
        }

        fn processes(&self) -> Vec<ProcInfo> {
            let mut all = vec![ProcInfo {
                pid: 1,
                name: "systemd".into(),
                user: "root".into(),
                ..Default::default()
            }];
            all.extend(self.up.iter().map(|(n, start)| {
                let vm = n % 2 == 0;
                ProcInfo {
                    pid: 4_200_000 + n,
                    ppid: 1,
                    start: *start,
                    name: if vm { "kvm" } else { "lxc-start" }.into(),
                    exe: if vm {
                        "/usr/bin/qemu-system-x86_64"
                    } else {
                        "/usr/bin/lxc-start"
                    }
                    .into(),
                    cmdline: match vm {
                        true => format!(
                            "/usr/bin/kvm -id {} -name web{},debug-threads=on -daemonize",
                            n, n
                        ),
                        false => format!("/usr/bin/lxc-start -F -n {}", n),
                    },
                    user: "root".into(),
                    ..Default::default()
                }
            }));
            all
        }

        fn started(&mut self, new: &[Captured]) -> Vec<Finding> {
            let places = Places::now();
            self.g.look(&places, self.now, &mut self.m.removals.node);
            let all = self.processes();
            removed(
                &mut self.r,
                &mut self.g,
                new.iter(),
                &all,
                self.now,
                &mut self.m,
                |rule| self.off != rule,
            )
        }

        fn pass(&mut self) -> Vec<Finding> {
            self.started(&[])
        }

        /// Passes for so long.
        fn wait(&mut self, secs: u64) -> Vec<Finding> {
            let mut out = self.pass();
            for _ in 0..secs / 10 {
                self.now += 10;
                out.extend(self.pass());
            }
            out
        }

        fn stop(&mut self, guests: std::ops::Range<u32>) {
            guests.for_each(|g| {
                self.up.remove(&g);
            });
        }

        fn dump(&self, guest: u32, day: u32) -> PathBuf {
            let name = format!(
                "var/lib/vz/dump/vzdump-qemu-{}-2026_12_{:02}-02_00_00.vma.zst",
                guest, day
            );
            self.write(&name, "x");
            // (Within one tick of the clock the directory looks the same.)
            std::thread::sleep(std::time::Duration::from_millis(15));
            self.dir.join(name)
        }
    }

    fn rated(f: &[Finding]) -> Vec<(&str, Severity)> {
        f.iter().map(|f| (f.rule.as_str(), f.severity)).collect()
    }

    /// Of root's.
    fn command(n: u32, cmdline: &str) -> Captured {
        let program = cmdline.split(' ').next().unwrap();
        let c = Captured {
            p: ProcInfo {
                pid: 4_300_000 + n,
                start: 7,
                name: crate::util::basename(program).into(),
                exe: program.into(),
                cmdline: cmdline.into(),
                user: "root".into(),
                ..Default::default()
            },
            opened: false,
            ancestors: Vec::new(),
            started_by: Vec::new(),
            program: None,
            socket: None,
            pipe: None,
            memory: Default::default(),
        };
        seen_as_roots(&c.p);
        c
    }

    #[test]
    fn a_rule_that_is_off_makes_nothing_worse() {
        for (off, want) in [("", High), (RULE, Medium)] {
            let mut n = Node::new("off", 100..104);
            n.off = off;
            n.stop(100..104);
            assert_eq!(n.wait(60).len(), usize::from(off.is_empty()));
            let c = command(1, "/usr/sbin/zfs destroy rpool/srv@a,b,c,d,e");
            let mut f = n.started(&[c]);
            f.extend(n.wait(60));
            assert_eq!(rated(&f), [(BACKUP_RULE, want)]);
        }
    }

    #[test]
    fn guests_destroyed_through_the_web_interface() {
        let mut n = Node::new("destroyed", 100..108);
        n.stop(100..103);
        assert!(n.wait(700).is_empty(), "three of eight");
        for g in ["100", "101", "102"] {
            n.task("qmdestroy", g);
        }
        assert!(n.pass().is_empty(), "more may follow");
        assert!(n.m.removals_wait);
        let f = n.wait(30);
        assert_eq!(rated(&f), [(RULE, High)]);
        assert_eq!(f[0].title, "3 guests destroyed: 100, 101, 102");
        assert_eq!(f[0].evidence["proxmox_user"], "ann@pve");
        assert!(!f[0].evidence.contains_key("pid") && !n.m.removals_wait);
        assert!(n.wait(700).is_empty());
        // Those that nobody used.
        let mut n = Node::new("unused", 100..108);
        for g in ["200", "201", "202"] {
            n.task("vzdestroy", g);
        }
        assert_eq!(rated(&n.wait(30)), [(RULE, Medium)]);
        // Two are retired every day, and what failed destroyed nothing.
        let mut n = Node::new("two", 100..108);
        n.stop(100..103);
        n.wait(700);
        n.task("qmdestroy", "100");
        n.task("qmdestroy", "101");
        n.append(
            "index",
            "qmdestroy",
            "102",
            "ann@pve",
            n.now,
            "can't lock file",
        );
        assert!(n.wait(700).is_empty());
    }

    #[test]
    fn a_log_that_others_can_write_is_not_enough() {
        let mut n = Node::new("others", 100..108);
        n.stop(100..103);
        n.wait(700);
        n.g.whose = |p| Some((if p.ends_with("tasks") { 33 } else { 0 }, 0o40755));
        for g in 100..106 {
            n.task("qmdestroy", &g.to_string());
        }
        let f = n.wait(30);
        assert_eq!(rated(&f), [(RULE, Medium)]);
        assert!(f[0].detail.contains("look yourself"));
        assert!(f[0].title.starts_with("3 guests"), "the others still run");
        // Now they are gone, from the cluster's files too. That the log says they
        // were made just before excuses nothing.
        let mut n = Node::new("others2", 100..108);
        n.g.whose = |_| Some((33, 0o40755));
        (100..103).for_each(|g| n.task("qmcreate", &g.to_string()));
        n.stop(100..103);
        n.wait(700);
        for g in 100..103 {
            n.task("qmdestroy", &g.to_string());
            std::fs::remove_file(
                n.dir
                    .join(format!("etc/pve/nodes/node/qemu-server/{}.conf", g)),
            )
            .unwrap();
        }
        assert_eq!(rated(&n.wait(30)), [(RULE, High)]);
    }

    #[test]
    fn what_was_there_before_the_agent_is_history() {
        let mut n = Node::new("history", 100..108);
        for g in 200..210 {
            n.append(
                "index.1",
                "qmdestroy",
                &g.to_string(),
                "ann@pve",
                n.now - 60,
                "OK",
            );
            n.task("qmdestroy", &(g + 10).to_string());
        }
        n.m = Memory::default();
        n.restarted();
        assert!(n.wait(700).is_empty());
        n.now += 7200;
        assert!(n.pass().is_empty());
        // While it was stopped is told, but never as high: it may have been
        // stopped for that work.
        n.now += YOUNG;
        n.pass();
        n.stop(100..103);
        n.now += 3600;
        for g in 100..103 {
            n.task("qmdestroy", &g.to_string());
        }
        n.now += 3600;
        n.restarted();
        let f = n.wait(30);
        assert_eq!(rated(&f), [(RULE, Medium)]);
        assert!(f[0].detail.contains("while the agent was not running"));
        n.restarted();
        assert!(n.wait(30).is_empty(), "once");
    }

    #[test]
    fn guests_that_were_made_to_be_destroyed() {
        let mut n = Node::new("ci", 100..108);
        for g in 300..310 {
            n.append(
                "index",
                "vzcreate",
                &g.to_string(),
                "ci@pve",
                n.now - 30,
                "OK",
            );
            n.task("vzdestroy", &g.to_string());
        }
        assert!(n.wait(700).is_empty());
        // Clones, whose task does not name them: they were in use since yesterday.
        n.up.extend((310..313).map(|g| (g, 0)));
        n.pass();
        n.now += DAY;
        n.pass();
        n.stop(310..313);
        n.pass();
        (310..313).for_each(|g| n.task("vzdestroy", &g.to_string()));
        assert_eq!(rated(&n.wait(30)), [(RULE, Medium)]);
        // A clone names the guest it is made from: that excuses nothing, and
        // neither does making one again after it was destroyed.
        n.stop(100..103);
        n.wait(700);
        for g in ["100", "101", "102"] {
            n.append("index", "qmclone", g, "ann@pve", n.now - 5, "OK");
            n.task("qmdestroy", g);
            n.append("index", "qmcreate", g, "ann@pve", n.now + 1, "OK");
        }
        assert_eq!(rated(&n.wait(30)), [(RULE, High)]);
    }

    #[test]
    fn guests_that_are_stopped() {
        let mut n = Node::new("stopped", 100..108);
        n.stop(100..104);
        n.task("qmstop", "100");
        let f = n.wait(60);
        assert_eq!(rated(&f), [(RULE, Medium)]);
        assert_eq!(f[0].evidence["stopped_of"], "4 of 8");
        assert!(f[0].title.contains("100 (web100), 101"));
        assert!(f[0].detail.contains("tripvex-agent disarm --for"));
        // Every day at this time, and then at another.
        let at = n.now;
        for (later, told) in [(DAY, 0), (2 * DAY, 0), (2 * DAY + 12 * HOUR, 1)] {
            n.up.extend((100..104).map(|g| (g, 0)));
            n.now = at + later - 7200;
            n.pass();
            n.now = at + later - 60;
            n.pass();
            n.stop(100..104);
            n.task("qmstop", "100");
            assert_eq!(n.wait(60).len(), told, "{}", later);
        }

        for (name, few) in [("three", 100..103), ("none", 100..100)] {
            let mut n = Node::new(name, 100..108);
            n.stop(few);
            assert!(n.wait(700).is_empty(), "less than half");
        }
        // One after the other is restarted, or stopped for its backup.
        let mut n = Node::new("restart", 100..104);
        for g in 100..104 {
            n.stop(g..g + 1);
            assert!(n.wait(50).is_empty());
            n.up.insert(g, 0);
            assert!(n.wait(10).is_empty());
        }
        // They run on another node now.
        let mut n = Node::new("moved", 100..104);
        n.stop(100..104);
        (100..104).for_each(|g| n.task("qmigrate", &g.to_string()));
        assert!(n.wait(700).is_empty());
        // Not if that failed: whoever stops them could have tried it first.
        let mut n = Node::new("not-moved", 100..104);
        for g in 100..104 {
            n.append(
                "index",
                "qmigrate",
                &g.to_string(),
                "ann@pve",
                n.now,
                "failed",
            );
        }
        n.stop(100..104);
        assert_eq!(rated(&n.wait(60)), [(RULE, Medium)]);
        // The kernel ended them.
        let mut n = Node::new("memory", 100..104);
        const EVENTS: &str = "sys/fs/cgroup/qemu.slice/memory.events";
        n.write(EVENTS, "oom 9\noom_kill 2\noom_group_kill 0\n");
        n.pass();
        n.stop(100..103);
        n.write(EVENTS, "oom 9\noom_kill 5\noom_group_kill 0\n");
        assert!(n.wait(700).is_empty());
    }

    #[test]
    fn stopped_and_then_their_snapshots() {
        let mut n = Node::new("both", 100..104);
        n.stop(100..104);
        assert_eq!(rated(&n.wait(60)), [(RULE, Medium)]);
        n.started(&[command(1, "/usr/sbin/lvremove -f vg/a vg/b vg/c vg/d vg/e")]);
        let f = n.wait(60);
        assert_eq!(rated(&f), [(BACKUP_RULE, High)]);
        assert!(f[0].evidence["together_with"].contains("guests stopped"));
    }

    #[test]
    fn disks_deleted_past_proxmox() {
        let zfs = |g: u32| {
            command(
                g,
                &format!("/usr/sbin/zfs destroy -r rpool/data/vm-{}-disk-0", g),
            )
        };
        let mut n = Node::new("disks", 100..108);
        n.stop(100..103);
        n.wait(700);
        let new: Vec<Captured> = (100..103).map(zfs).collect();
        let mut f = n.started(&new);
        f.extend(n.wait(60));
        assert_eq!(rated(&f), [(RULE, High)]);
        assert!(f[0].title.starts_with("Disks of 3 guests deleted"));
        assert!(f[0].evidence["cmdline"].contains("zfs destroy"));
        // By Proxmox itself: once, as what the tasks say.
        let mut n = Node::new("disks2", 100..108);
        n.stop(100..103);
        n.wait(700);
        n.started(&new);
        (100..103).for_each(|g| n.task("qmdestroy", &g.to_string()));
        let f = n.wait(60);
        assert_eq!(rated(&f), [(RULE, High)]);
        assert!(f[0].title.starts_with("3 guests destroyed"));
        // One that is being restored, for an hour.
        let mut n = Node::new("disks3", 100..108);
        let active = (100..103).map(|g| {
            format!(
                "UPID:node:0000A1B2:00C3D4E5:{:08X}:qmrestore:{}:root@pam: 0\n",
                n.now, g
            )
        });
        n.write("var/log/pve/tasks/active", &active.collect::<String>());
        n.stop(100..103);
        n.wait(700);
        n.started(&new);
        assert!(n.wait(60).is_empty());
        // `imgdel` in a storage for disks.
        (100..103).for_each(|g| n.task("imgdel", &format!("{}@local-zfs", g)));
        assert_eq!(rated(&n.wait(60)), [(RULE, High)]);
    }

    #[test]
    fn backups_deleted_in_proxmox() {
        let mut n = Node::new("images", 100..108);
        n.storages("pbs: main\n\tserver 192.0.2.7\n");
        for i in 0..6 {
            n.task("imgdel", &format!("{}@main", 100 + i % 2));
        }
        n.task("imgdel", "local");
        let f = n.wait(60);
        assert_eq!(rated(&f), [(BACKUP_RULE, Medium)]);
        assert_eq!(f[0].title, "6 backups of 2 guests deleted in Proxmox");
        (0..4).for_each(|_| n.task("imgdel", "100@main"));
        assert!(n.wait(700).is_empty());
    }

    #[test]
    fn the_last_backups_are_deleted() {
        let node = |name: &str| {
            let mut n = Node::new(name, 100..104);
            for g in 100..105 {
                n.dump(g, 28);
                n.dump(g, 29);
            }
            assert!(n.pass().is_empty());
            n.now += DAY + 60;
            assert!(n.pass().is_empty());
            n
        };
        let delete = |n: &Node, day: u32| {
            for g in 100..105 {
                let _ = std::fs::remove_file(n.dump(g, day));
            }
        };
        let mut n = node("last");
        delete(&n, 28);
        assert!(n.wait(100).is_empty(), "one is left");
        delete(&n, 29);
        let f = n.wait(100);
        assert_eq!(rated(&f), [(BACKUP_RULE, High)]);
        assert!(f[0]
            .title
            .starts_with("Last backup on this node deleted for 5 guests"));
        assert!(n.wait(100).is_empty());
        // The same are not told again when some have a new one, and one more
        // guest loses its last.
        n.dump(100, 30);
        n.dump(105, 28);
        n.wait(100);
        n.now += DAY - 600;
        n.wait(100);
        n.dump(101, 30);
        std::fs::remove_file(n.dump(105, 28)).unwrap();
        assert!(n.wait(100).is_empty());
        // With the whole directory. While the agent was stopped, it may have been
        // stopped for that.
        for (name, away) in [("directory", false), ("away", true)] {
            let mut n = node(name);
            std::fs::remove_dir_all(n.dir.join("var/lib/vz/dump")).unwrap();
            if away {
                n.restarted();
            }
            let severity = if away { Medium } else { High };
            assert_eq!(rated(&n.wait(100)), [(BACKUP_RULE, severity)]);
        }
        // Of guests that were retired long ago.
        let mut n = node("retired");
        n.stop(100..103);
        n.wait(700);
        for g in 100..103 {
            let conf = format!("etc/pve/nodes/node/qemu-server/{}.conf", g);
            std::fs::remove_file(n.dir.join(conf)).unwrap();
            [28, 29]
                .iter()
                .for_each(|d| std::fs::remove_file(n.dump(g, *d)).unwrap());
        }
        let f = n.wait(100);
        assert_eq!(rated(&f), [(BACKUP_RULE, Medium)]);
        assert!(f[0].detail.contains("no longer there themselves"));
        // There is another storage with backups, which is not looked at.
        let mut n = node("elsewhere");
        n.storages("nfs: nas\n\tpath /mnt/pve/nas\n\tcontent backup\n");
        delete(&n, 28);
        delete(&n, 29);
        let f = n.wait(100);
        assert_eq!(rated(&f), [(BACKUP_RULE, Medium)]);
        assert!(f[0].detail.contains("Backups elsewhere were not checked"));
        // Taken out of the list first.
        let mut n = Node::new("unlisted", 100..104);
        let other = n.dir.join("other/dump");
        std::fs::create_dir_all(&other).unwrap();
        n.storages(&format!(
            "dir: other\n\tpath {}\n\tcontent backup\n",
            n.dir.join("other").display()
        ));
        for g in 100..104 {
            std::fs::rename(
                n.dump(g, 28),
                other.join(format!("vzdump-lxc-{}-2026_12_28-02_00_00.tar.zst", g)),
            )
            .unwrap();
        }
        n.pass();
        n.now += DAY + 60;
        n.pass();
        n.storages("");
        n.wait(30);
        std::fs::remove_dir_all(&other).unwrap();
        assert_eq!(rated(&n.wait(100)), [(BACKUP_RULE, High)]);
        // Moved to a file server, with a link to it.
        let mut n = node("link");
        std::fs::remove_dir_all(n.dir.join("var/lib/vz/dump")).unwrap();
        std::os::unix::fs::symlink("/nowhere/dump", n.dir.join("var/lib/vz/dump")).unwrap();
        assert!(n.wait(100).is_empty());
        // Moved to another storage of this node.
        let mut n = node("moved-dumps");
        let other = n.dir.join("other/dump");
        std::fs::create_dir_all(&other).unwrap();
        n.storages(&format!(
            "dir: other\n\tpath {}\n\tcontent backup\n",
            n.dir.join("other").display()
        ));
        for e in std::fs::read_dir(n.dir.join("var/lib/vz/dump"))
            .unwrap()
            .flatten()
        {
            std::fs::rename(e.path(), other.join(e.file_name())).unwrap();
        }
        assert!(n.wait(100).is_empty());
    }

    /// Made here every night, and moved to a file server ten minutes later.
    #[test]
    fn backups_that_never_stay() {
        let mut n = Node::new("rclone", 100..104);
        for night in 1..4 {
            let files: Vec<PathBuf> = (100..105).map(|g| n.dump(g, night)).collect();
            assert!(n.wait(600).is_empty());
            files.iter().for_each(|f| std::fs::remove_file(f).unwrap());
            assert!(n.wait(100).is_empty());
            n.now += DAY - 700;
        }
        // Retention: a new one, and then the oldest goes.
        for day in 4..9 {
            (100..105).for_each(|g| drop(n.dump(g, day)));
            assert!(n.wait(20).is_empty());
            (100..105).for_each(|g| std::fs::remove_file(n.dump(g, day - 1)).unwrap());
            assert!(n.wait(100).is_empty());
            n.now += DAY;
        }
    }

    #[test]
    fn a_log_that_gets_another_name_between_two_passes() {
        let n = Node::new("rename", 100..102);
        let dir = n.dir.join("var/log/pve/tasks");
        let mut log = Log::new(dir.clone());
        log.fresh();
        n.task("qmstop", "100");
        assert_eq!(log.fresh().len(), 1);
        n.task("qmstop", "101");
        std::fs::rename(dir.join("index"), dir.join("index.1")).unwrap();
        n.task("qmstop", "102");
        n.write("var/log/pve/tasks/half", "");
        let new = log.fresh();
        assert_eq!(new.len(), 2, "{:?}", new);
        assert!(new[0].contains(":101:") && new[1].contains(":102:"));
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("index"))
            .unwrap();
        f.write_all(b"UPID:half").unwrap();
        assert!(log.fresh().is_empty());
        f.write_all(b" a line\n").unwrap();
        assert_eq!(log.fresh(), ["UPID:half a line"]);
        // Something else in its place is not opened, and nobody waits for it.
        std::fs::rename(dir.join("index"), dir.join("index.1")).unwrap();
        let fifo = std::ffi::CString::new(dir.join("index").to_str().unwrap()).unwrap();
        // SAFETY: a path that ends in a NUL byte.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        assert!(log.fresh().is_empty());
        std::fs::remove_file(dir.join("index")).unwrap();
        std::os::unix::fs::symlink("index.1", dir.join("index")).unwrap();
        assert!(log.fresh().is_empty());
    }

    #[test]
    fn a_cluster_that_does_not_answer_is_not_asked_again() {
        let n = Node::new("hangs", 100..102);
        assert_eq!(n.g.configured().unwrap().len(), 2);
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let none = n.g.ask_cluster(move |_| rx.recv().ok());
        assert!(none.is_none());
        let before = std::time::Instant::now();
        (0..100).for_each(|_| assert!(n.g.configured().is_none()));
        assert!(before.elapsed().as_secs() < 1);
        // It is back.
        tx.send(()).unwrap();
        while n.g.asking.load(Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(n.g.configured().is_some());
    }

    #[test]
    fn no_node_no_work() {
        let mut g = Guests {
            is_node: || false,
            ..Guests::default()
        };
        let mut known = Known::default();
        g.look(&Places::now(), T, &mut known);
        g.pass(&[], T, &mut known);
        assert!(g.log.is_none() && !known.changed);
        assert!(g.judged(Vec::new(), T, &mut known).is_empty());
    }

    #[test]
    fn which_mount() {
        let m = "/dev/a / ext4 rw 0 0\n/dev/b /mnt/my\\040disk ext4 rw 0 0\n";
        assert_eq!(
            mount_of(m, Path::new("/mnt/my disk/dump")),
            PathBuf::from("/mnt/my disk")
        );
        assert_eq!(mount_of(m, Path::new("/mnt/other")), PathBuf::from("/"));
    }
}
