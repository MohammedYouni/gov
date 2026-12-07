//! Session governor: the *reversible OS levers*.
//!
//! Hard invariants (each has a unit test):
//!
//! * I1: a process whose name matches the blocklist (anti-cheat, shell, audio,
//!   launchers, security) is never touched by ANY lever.
//! * I2: levers only touch processes in the active console session.
//! * I3: the game gets exactly ONE `OpenProcess` (limited rights). Failure means
//!   `protected`: no retry, no wider access, no launcher-wide mask.
//! * I4: CPU sets are the only placement primitive; hard affinity masks are never
//!   set, and a game that already has one is left alone.
//! * I5: no standby purge, no `EmptyWorkingSet` on the game, no
//!   `PROCESS_MODE_BACKGROUND_BEGIN`.
//! * I6: write-ahead undo. The journal hits disk BEFORE a lever is pulled, so a
//!   crash at any instant is recoverable from the next service start.
//! * I7: battery or thermal droop means no narrowing and no EPP override.

use crate::governor::contextual_bandit::Action;
use crate::governor::topology::{CpuKey, Topology};
use crate::v5_common::ffi::{self, EppState, Guid, OwnedHandle, PowerStatus, ProcEntry};
use crate::v5_common::json::Json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;

// ------------------------------------------------------------------ name policy

/// Exact (lowercase) image names that no lever may ever touch.
pub const HARD_BLOCKLIST: &[&str] = &[
    "idle", "system", "registry", "memory compression", "memcompression", "smss.exe", "csrss.exe", "wininit.exe",
    "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe", "dwm.exe", "audiodg.exe", "explorer.exe",
    "fontdrvhost.exe", "sihost.exe", "ctfmon.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe",
    "textinputhost.exe", "vgc.exe", "vgtray.exe", "vgk.sys", "bedaisy.sys", "beservice.exe", "beservice_x64.exe",
    "battleye.exe", "easyanticheat.exe", "easyanticheat_eos.exe", "easyanticheat_launcher.exe", "steam.exe",
    "epicgameslauncher.exe", "riotclientservices.exe", "riotclientux.exe",
    "riotclientuxrender.exe", "battle.net.exe", "origin.exe", "eadesktop.exe", "ubisoftconnect.exe",
    "msmpeng.exe", "securityhealthservice.exe", "svchost.exe", "noire-watcher.exe", "noire-gui.exe",
];

const BLOCK_PREFIXES: &[&str] = &["easyanticheat", "vgk", "vgc", "vgtray", "bedaisy", "beservice", "eac_"];
const BLOCK_SUBSTRINGS: &[&str] = &["anticheat", "anti-cheat", "battleye"];

/// Known background offenders eligible for EcoQoS + memory-priority demotion.
/// Voice/chat (discord) and music (spotify) are deliberately absent: EcoQoS on an
/// audio path produces glitches, which is exactly the stutter we remove.
pub const BACKGROUND_CANDIDATES: &[&str] = &[
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "onedrive.exe",
    "dropbox.exe", "googledrivefs.exe", "steamwebhelper.exe", "ms-teams.exe", "teams.exe", "slack.exe",
    "code.exe", "microsoftedgeupdate.exe", "googleupdate.exe", "adobeupdateservice.exe", "ccxprocess.exe",
    "creative cloud helper.exe", "widgets.exe", "phoneexperiencehost.exe", "yourphone.exe", "searchapp.exe",
    "onedrivestandaloneupdater.exe", "officeclicktorun.exe", "javaw_updater.exe", "wallpaper32.exe",
];

pub fn is_blocked(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    HARD_BLOCKLIST.contains(&n.as_str())
        || BLOCK_PREFIXES.iter().any(|p| n.starts_with(p))
        || BLOCK_SUBSTRINGS.iter().any(|p| n.contains(p))
}

pub fn is_candidate(name: &str, extra: &[String]) -> bool {
    if is_blocked(name) {
        return false;
    }
    let n = name.to_ascii_lowercase();
    BACKGROUND_CANDIDATES.contains(&n.as_str()) || extra.iter().any(|e| e.eq_ignore_ascii_case(&n))
}

// ----------------------------------------------------------------------- config

#[derive(Clone, Debug)]
pub struct GovernorConfig {
    pub dir: PathBuf,
    pub epp_enabled: bool,
    pub epp_target: u32,
    pub epp_allow_laptop_ac: bool,
    pub min_cpuset_width: usize,
    pub trim_enabled: bool,
    pub trim_min_ws_bytes: u64,
    pub trim_cooldown_s: u64,
    pub bg_mem_priority: u32,
    pub bg_cap: usize,
    pub extra_candidates: Vec<String>,
}

impl GovernorConfig {
    pub fn new(dir: PathBuf) -> GovernorConfig {
        GovernorConfig {
            dir,
            epp_enabled: true,
            epp_target: 25,
            epp_allow_laptop_ac: false,
            min_cpuset_width: 6,
            trim_enabled: true,
            trim_min_ws_bytes: 1536 * 1024 * 1024,
            trim_cooldown_s: 60,
            bg_mem_priority: ffi::MEMORY_PRIORITY_LOW,
            bg_cap: 48,
            extra_candidates: Vec::new(),
        }
    }
    pub fn undo_path(&self) -> PathBuf {
        self.dir.join("governor_undo.json")
    }
}

// --------------------------------------------------------------------- OS trait

/// Everything the governor needs from Windows. `WinOs` = real; tests use `FakeOs`.
pub trait Os {
    type Handle;
    fn open_game(&self, pid: u32) -> Result<Self::Handle, u32>;
    fn hard_affinity(&self, h: &Self::Handle) -> Option<bool>;
    fn set_game_cpu_sets(&self, h: &Self::Handle, ids: &[u32]) -> Result<(), u32>;
    /// `clear_ignore=true` ⇒ Control=IGNORE_TIMER_RESOLUTION, State=0 (honour our
    /// timer request); `false` ⇒ Control=0 (system managed).
    fn set_game_timer(&self, h: &Self::Handle, clear_ignore: bool) -> Result<(), u32>;
    fn set_pid_qos(&self, pid: u32, eco: bool) -> Result<(), u32>;
    fn get_pid_mem_priority(&self, pid: u32) -> Result<u32, u32>;
    fn set_pid_mem_priority(&self, pid: u32, prio: u32) -> Result<(), u32>;
    fn set_pid_cpu_sets(&self, pid: u32, ids: &[u32]) -> Result<(), u32>;
    fn trim_pid(&self, pid: u32) -> Result<(), u32>;
    fn snapshot(&self, tids_for: u32) -> Vec<ProcEntry>;
    fn power(&self) -> Option<PowerStatus>;
    fn foreground_pid(&self) -> u32;
    fn console_session(&self) -> u32;
    fn epp_read(&self) -> Result<EppState, u32>;
    fn epp_write(&self, scheme: &Guid, v: u32) -> Result<(), u32>;
}

pub struct WinOs;

impl WinOs {
    fn with_pid<T>(pid: u32, f: impl FnOnce(&OwnedHandle) -> Result<T, u32>) -> Result<T, u32> {
        let h = ffi::open_process(pid, ffi::BACKGROUND_ACCESS_MASK)?;
        f(&h) // handle closed by Drop on every path
    }
}

impl Os for WinOs {
    type Handle = OwnedHandle;
    fn open_game(&self, pid: u32) -> Result<OwnedHandle, u32> {
        ffi::open_process(pid, ffi::GAME_ACCESS_MASK)
    }
    fn hard_affinity(&self, h: &OwnedHandle) -> Option<bool> {
        ffi::process_has_hard_affinity(h)
    }
    fn set_game_cpu_sets(&self, h: &OwnedHandle, ids: &[u32]) -> Result<(), u32> {
        ffi::set_process_cpu_sets(h, ids)
    }
    fn set_game_timer(&self, h: &OwnedHandle, clear_ignore: bool) -> Result<(), u32> {
        let c = ffi::PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION;
        if clear_ignore {
            ffi::set_power_throttling(h, c, 0)
        } else {
            ffi::set_power_throttling(h, 0, 0)
        }
    }
    fn set_pid_qos(&self, pid: u32, eco: bool) -> Result<(), u32> {
        let c = ffi::PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
        WinOs::with_pid(pid, |h| if eco { ffi::set_power_throttling(h, c, c) } else { ffi::set_power_throttling(h, 0, 0) })
    }
    fn get_pid_mem_priority(&self, pid: u32) -> Result<u32, u32> {
        WinOs::with_pid(pid, ffi::get_memory_priority)
    }
    fn set_pid_mem_priority(&self, pid: u32, prio: u32) -> Result<(), u32> {
        WinOs::with_pid(pid, |h| ffi::set_memory_priority(h, prio))
    }
    fn set_pid_cpu_sets(&self, pid: u32, ids: &[u32]) -> Result<(), u32> {
        WinOs::with_pid(pid, |h| ffi::set_process_cpu_sets(h, ids))
    }
    fn trim_pid(&self, pid: u32) -> Result<(), u32> {
        let h = ffi::open_process(pid, ffi::TRIM_ACCESS_MASK)?;
        ffi::trim_working_set(&h)
    }
    fn snapshot(&self, tids_for: u32) -> Vec<ProcEntry> {
        ffi::snapshot_processes(tids_for)
    }
    fn power(&self) -> Option<PowerStatus> {
        ffi::power_status()
    }
    fn foreground_pid(&self) -> u32 {
        ffi::foreground_pid()
    }
    fn console_session(&self) -> u32 {
        ffi::console_session_id()
    }
    fn epp_read(&self) -> Result<EppState, u32> {
        ffi::epp_read()
    }
    fn epp_write(&self, scheme: &Guid, v: u32) -> Result<(), u32> {
        ffi::epp_write(scheme, v)
    }
}

// ------------------------------------------------------------------ undo journal

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcUndo {
    pub pid: u32,
    pub create_time: u64,
    pub qos: bool,
    pub mem_prio: Option<u32>,
    pub cpu_sets: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GameUndo {
    pub pid: u32,
    pub exe: String,
    pub create_time: u64,
    pub cpu_set: bool,
    pub timer: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EppUndo {
    pub scheme: Guid,
    pub original: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UndoRecord {
    pub written_unix: u64,
    pub game: Option<GameUndo>,
    pub procs: Vec<ProcUndo>,
    pub epp: Option<EppUndo>,
}

impl UndoRecord {
    pub fn is_empty(&self) -> bool {
        self.game.is_none() && self.procs.is_empty() && self.epp.is_none()
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("version", Json::Int(1)),
            ("written_unix", Json::from(self.written_unix)),
            (
                "game",
                match &self.game {
                    Some(g) => Json::obj(vec![
                        ("pid", Json::from(g.pid)),
                        ("exe", Json::from(g.exe.as_str())),
                        ("create_time", Json::from(g.create_time)),
                        ("cpu_set", Json::Bool(g.cpu_set)),
                        ("timer", Json::Bool(g.timer)),
                    ]),
                    None => Json::Null,
                },
            ),
            (
                "procs",
                Json::Arr(
                    self.procs
                        .iter()
                        .map(|p| {
                            Json::obj(vec![
                                ("pid", Json::from(p.pid)),
                                ("create_time", Json::from(p.create_time)),
                                ("qos", Json::Bool(p.qos)),
                                ("mem_prio", p.mem_prio.map(Json::from).unwrap_or(Json::Null)),
                                ("cpu_sets", Json::Bool(p.cpu_sets)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "epp",
                match &self.epp {
                    Some(e) => Json::obj(vec![("scheme", Json::from(e.scheme.to_braced())), ("original", Json::from(e.original))]),
                    None => Json::Null,
                },
            ),
        ])
    }

    pub fn from_json(j: &Json) -> UndoRecord {
        let mut r = UndoRecord { written_unix: j.get("written_unix").and_then(|v| v.as_u64()).unwrap_or(0), ..Default::default() };
        if let Some(g) = j.get("game").filter(|g| g.as_obj().is_some()) {
            r.game = Some(GameUndo {
                pid: g.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                exe: g.get("exe").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                create_time: g.get("create_time").and_then(|v| v.as_u64()).unwrap_or(0),
                cpu_set: g.get("cpu_set").and_then(|v| v.as_bool()).unwrap_or(false),
                timer: g.get("timer").and_then(|v| v.as_bool()).unwrap_or(false),
            });
        }
        if let Some(a) = j.get("procs").and_then(|v| v.as_arr()) {
            for p in a.iter().take(1024) {
                r.procs.push(ProcUndo {
                    pid: p.get("pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                    create_time: p.get("create_time").and_then(|v| v.as_u64()).unwrap_or(0),
                    qos: p.get("qos").and_then(|v| v.as_bool()).unwrap_or(false),
                    mem_prio: p.get("mem_prio").and_then(|v| v.as_u64()).map(|v| v as u32),
                    cpu_sets: p.get("cpu_sets").and_then(|v| v.as_bool()).unwrap_or(false),
                });
            }
        }
        if let Some(e) = j.get("epp").filter(|e| e.as_obj().is_some()) {
            if let Some(s) = e.get("scheme").and_then(|v| v.as_str()).and_then(Guid::parse) {
                r.epp = Some(EppUndo { scheme: s, original: e.get("original").and_then(|v| v.as_u64()).unwrap_or(0).min(100) as u32 });
            }
        }
        r
    }
}

// -------------------------------------------------------------------- decisions

/// Decision #3: no P-core pinning / EPP override on battery, battery saver, or
/// thermal droop. Unknown power state is treated as unsafe.
pub fn power_safe(p: Option<&PowerStatus>, thermal_droop: bool) -> bool {
    match p {
        Some(p) => thermal_droop || p.ac_online != Some(true) || p.battery_saver,
        None => true,
    }
}

/// Should the AC EPP bias be applied right now?
pub fn epp_decision(p: Option<&PowerStatus>, thermal_droop: bool, cfg: &GovernorConfig) -> bool {
    let Some(p) = p else { return false };
    cfg.epp_enabled && !thermal_droop && p.ac_online == Some(true) && !p.battery_saver && (!p.battery_present || cfg.epp_allow_laptop_ac)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    pub pid: u32,
    pub protected: bool,
    pub open_error: u32,
    pub observe_only: bool,
    pub hard_affinity: bool,
    pub create_time: u64,
}

#[derive(Clone, Debug, Default)]
pub struct ApplyReport {
    pub applied: Vec<String>,
    pub skipped: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct GameSample {
    pub game_alive: bool,
    pub runnable_threads: u32,
    pub set_len: usize,
    pub set_active: bool,
    pub runnable_exceeds_set: bool,
    pub background_cpu_pct: f64,
    pub foreground: bool,
}

#[derive(Clone, Debug, Default)]
pub struct RecoveryReport {
    pub procs_restored: usize,
    pub procs_skipped_stale: usize,
    pub epp_restored: bool,
    pub game_restored: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Pressure {
    pub pages_input_per_s: f64,
    pub pages_input_baseline: f64,
    pub avail_mb: f64,
}

struct Active<H> {
    pid: u32,
    exe: String,
    create_time: u64,
    handle: Option<H>,
    protected: bool,
    cpuset: Option<Vec<u32>>,
    hot: Option<CpuKey>,
    timer_wanted: bool,
    timer_applied: bool,
    background: bool,
    shield: bool,
    last_rescan_ms: u64,
}

struct TrimCheck {
    pid: u32,
    before: f64,
    at_ms: u64,
    orig_prio: Option<u32>,
}

pub struct SessionGovernor<O: Os> {
    os: O,
    pub cfg: GovernorConfig,
    pub topo: Topology,
    undo: UndoRecord,
    active: Option<Active<O::Handle>>,
    pub trim_banned: bool,
    rights_stripped: bool,
    last_trim_unix: u64,
    trim_check: Option<TrimCheck>,
    pub epp_applied: bool,
    prev_cpu: HashMap<u32, u64>,
    prev_wall_ms: u64,
    log: VecDeque<String>,
    self_pid: u32,
}

fn write_undo(path: &std::path::Path, rec: &mut UndoRecord) -> bool {
    rec.written_unix = ffi::unix_secs();
    if rec.is_empty() {
        let _ = std::fs::remove_file(path);
        return true;
    }
    crate::governor::contextual_bandit::atomic_write(path, rec.to_json().to_pretty().as_bytes()).is_ok()
}

fn push_log(log: &mut VecDeque<String>, s: String) {
    if log.len() >= 256 {
        log.pop_front();
    }
    log.push_back(s);
}

impl<O: Os> SessionGovernor<O> {
    pub fn new(os: O, cfg: GovernorConfig, topo: Topology) -> Self {
        SessionGovernor {
            os,
            cfg,
            topo,
            undo: UndoRecord::default(),
            active: None,
            trim_banned: false,
            rights_stripped: false,
            last_trim_unix: 0,
            trim_check: None,
            epp_applied: false,
            prev_cpu: HashMap::new(),
            prev_wall_ms: 0,
            log: VecDeque::new(),
            self_pid: std::process::id(),
        }
    }

    pub fn os(&self) -> &O {
        &self.os
    }
    pub fn drain_log(&mut self) -> Vec<String> {
        self.log.drain(..).collect()
    }
    /// True once a SET_* call came back ACCESS_DENIED on an opened handle: the
    /// anti-cheat stripped the rights. The handle is dropped and never retried.
    pub fn rights_stripped(&self) -> bool {
        self.rights_stripped
    }
    pub fn current_exe(&self) -> Option<&str> {
        self.active.as_ref().map(|a| a.exe.as_str())
    }
    pub fn has_active(&self) -> bool {
        self.active.is_some()
    }
    pub fn is_protected(&self) -> bool {
        self.active.as_ref().map(|a| a.protected).unwrap_or(false)
    }
    pub fn current_cpuset(&self) -> Option<&[u32]> {
        self.active.as_ref().and_then(|a| a.cpuset.as_deref())
    }

    fn persist(&mut self) -> bool {
        let ok = write_undo(&self.cfg.undo_path(), &mut self.undo);
        if !ok {
            push_log(&mut self.log, "undo journal write failed".to_string());
        }
        ok
    }

    // ----------------------------------------------------------- crash recovery

    /// Called once at service start, BEFORE anything else. Reverts whatever a
    /// previous (crashed or killed) instance left behind, then removes the journal.
    pub fn recover(&mut self) -> RecoveryReport {
        let mut rep = RecoveryReport::default();
        let path = self.cfg.undo_path();
        let Some(rec) = std::fs::read_to_string(&path).ok().and_then(|t| Json::parse(&t).ok()).map(|j| UndoRecord::from_json(&j)) else {
            return rep;
        };
        let snap = self.os.snapshot(0);
        let alive: HashMap<u32, u64> = snap.iter().map(|p| (p.pid, p.create_time)).collect();
        for p in &rec.procs {
            // pid + creation time guards against PID reuse by an unrelated process.
            if alive.get(&p.pid) != Some(&p.create_time) || is_blocked(&snap.iter().find(|e| e.pid == p.pid).map(|e| e.name.clone()).unwrap_or_default()) {
                rep.procs_skipped_stale += 1;
                continue;
            }
            if p.qos {
                let _ = self.os.set_pid_qos(p.pid, false);
            }
            if let Some(m) = p.mem_prio {
                let _ = self.os.set_pid_mem_priority(p.pid, m);
            }
            if p.cpu_sets {
                let _ = self.os.set_pid_cpu_sets(p.pid, &[]);
            }
            rep.procs_restored += 1;
        }
        if let Some(g) = &rec.game {
            if alive.get(&g.pid) == Some(&g.create_time) {
                if let Ok(h) = self.os.open_game(g.pid) {
                    if g.cpu_set {
                        let _ = self.os.set_game_cpu_sets(&h, &[]);
                    }
                    if g.timer {
                        let _ = self.os.set_game_timer(&h, false);
                    }
                    rep.game_restored = true;
                }
            }
        }
        if let Some(e) = &rec.epp {
            rep.epp_restored = self.os.epp_write(&e.scheme, e.original).is_ok();
        }
        let _ = std::fs::remove_file(&path);
        push_log(&mut self.log, format!("crash recovery: {rep:?}"));
        rep
    }

    // ---------------------------------------------------------------- session

    /// `force_protected` = this exe is already known to strip handle rights
    /// (`Profile::handle_denied`): do not even open it.
    pub fn begin_session(&mut self, pid: u32, exe: &str, force_protected: bool) -> SessionInfo {
        if self.active.is_some() {
            self.end_session();
        }
        let snap = self.os.snapshot(pid);
        let entry = snap.iter().find(|p| p.pid == pid);
        let console = self.os.console_session();
        let create_time = entry.map(|e| e.create_time).unwrap_or(0);
        // I2: a game outside the console session is observe-only.
        let observe_only = entry.map(|e| e.session != console).unwrap_or(true) || is_blocked(exe);
        let (handle, protected, open_error) = if observe_only {
            (None, true, 0)
        } else if force_protected {
            (None, true, ffi::ERROR_ACCESS_DENIED)
        } else {
            // I3: exactly one OpenProcess; denial is a stable property of the exe.
            match self.os.open_game(pid) {
                Ok(h) => (Some(h), false, 0),
                Err(e) => (None, true, e),
            }
        };
        let hard = handle.as_ref().and_then(|h| self.os.hard_affinity(h)).unwrap_or(false);
        self.prev_cpu = snap.iter().map(|p| (p.pid, p.cpu_100ns)).collect();
        self.prev_wall_ms = 0;
        self.undo.game = Some(GameUndo { pid, exe: exe.to_ascii_lowercase(), create_time, cpu_set: false, timer: false });
        self.active = Some(Active {
            pid,
            exe: exe.to_ascii_lowercase(),
            create_time,
            handle,
            protected,
            cpuset: None,
            hot: None,
            timer_wanted: false,
            timer_applied: false,
            background: false,
            shield: false,
            last_rescan_ms: 0,
        });
        push_log(&mut self.log, format!("session begin pid={pid} exe={exe} protected={protected} err={open_error} hard_affinity={hard} observe_only={observe_only}"));
        SessionInfo { pid, protected, open_error, observe_only, hard_affinity: hard, create_time }
    }

    /// Apply a committed bundle. Safe to call with any action: handle-requiring
    /// parts are skipped for protected games (mask is also enforced upstream).
    pub fn apply_action(&mut self, action: Action, hot: Option<CpuKey>, smt_contention: f64, thermal_droop: bool, now_ms: u64) -> ApplyReport {
        let mut rep = ApplyReport::default();
        if self.active.is_none() {
            rep.skipped.push("no active session".into());
            return rep;
        }
        if let Some(a) = self.active.as_mut() {
            a.hot = hot;
        }
        let power = self.os.power();
        let safe = power_safe(power.as_ref(), thermal_droop);

        if action.cpu_set() {
            self.apply_cpu_set(hot, safe, &mut rep);
        }
        if action.timer() {
            if let Some(a) = self.active.as_mut() {
                if a.handle.is_some() {
                    a.timer_wanted = true;
                    rep.applied.push("timer: armed (foreground-gated)".into());
                } else {
                    rep.skipped.push("timer: no game handle".into());
                }
            }
        }
        if action.background() {
            let shield = hot.is_some() && smt_contention >= 0.5 && !safe;
            if let Some(a) = self.active.as_mut() {
                a.background = true;
                a.shield = shield;
            }
            let snap = self.os.snapshot(0);
            let n = self.contain_background(&snap, now_ms);
            rep.applied.push(format!("background: contained {n} process(es), shield={shield}"));
        }
        // A bundle that did nothing must not look like a success.
        if rep.applied.is_empty() && rep.skipped.is_empty() {
            rep.skipped.push("observe only".into());
        }
        let lines: Vec<String> = rep.applied.iter().map(|s| format!("apply {}: {s}", action.name())).chain(rep.skipped.iter().map(|s| format!("skip {}: {s}", action.name()))).collect();
        for l in lines {
            push_log(&mut self.log, l);
        }
        rep
    }

    fn apply_cpu_set(&mut self, hot: Option<CpuKey>, safe: bool, rep: &mut ApplyReport) {
        let min_w = self.cfg.min_cpuset_width;
        let Some(plan) = self.topo.plan_game_set(hot, safe, min_w) else {
            rep.skipped.push("cpu set: empty topology".into());
            return;
        };
        let avail = self.topo.available().len();
        let Some(a) = self.active.as_mut() else { return };
        let Some(h) = a.handle.as_ref() else {
            rep.skipped.push("cpu set: no game handle (protected)".into());
            return;
        };
        // I4: leave a game that already installed a hard mask alone.
        if self.os.hard_affinity(h) == Some(true) {
            rep.skipped.push("cpu set: game has a hard affinity mask; left alone".into());
            return;
        }
        if plan.ids.len() >= avail && !plan.widened_for_power {
            rep.skipped.push(format!("cpu set: plan covers all {avail} CPUs ({}); nothing to do", plan.note));
            return;
        }
        // I6: journal first.
        if let Some(g) = self.undo.game.as_mut() {
            g.cpu_set = true;
        }
        let persisted = write_undo(&self.cfg.undo_path(), &mut self.undo);
        if !persisted {
            rep.skipped.push("cpu set: undo journal not writable; refusing to act".into());
            return;
        }
        match self.os.set_game_cpu_sets(h, &plan.ids) {
            Ok(()) => {
                rep.applied.push(format!("cpu set: {} CPUs ({}), sibling excluded={:?}", plan.ids.len(), plan.note, plan.excluded_sibling));
                a.cpuset = Some(plan.ids);
            }
            Err(e) => {
                rep.skipped.push(format!("cpu set: SetProcessDefaultCpuSets failed ({e})"));
                if e == ffi::ERROR_ACCESS_DENIED {
                    // Handle opened but SET_* rights were stripped: protected, stable, no retry.
                    a.handle = None;
                    a.protected = true;
                    self.rights_stripped = true;
                    if let Some(g) = self.undo.game.as_mut() {
                        g.cpu_set = false;
                    }
                }
            }
        }
    }

    /// Candidate scan + demotion. Returns how many processes were newly handled.
    fn contain_background(&mut self, snap: &[ProcEntry], now_ms: u64) -> usize {
        let console = self.os.console_session();
        let Some(a) = self.active.as_mut() else { return 0 };
        a.last_rescan_ms = now_ms;
        let game_pid = a.pid;
        let shield_ids = match (a.shield, a.hot) {
            (true, Some(h)) => Some(self.topo.background_shield_set(h)),
            _ => None,
        };
        // Drop journal entries of processes that exited / pids that were reused.
        let live: HashMap<u32, u64> = snap.iter().map(|p| (p.pid, p.create_time)).collect();
        self.undo.procs.retain(|u| live.get(&u.pid) == Some(&u.create_time));
        let known: HashSet<u32> = self.undo.procs.iter().map(|u| u.pid).collect();

        let mut fresh: Vec<ProcUndo> = Vec::new();
        for p in snap {
            if fresh.len() + self.undo.procs.len() >= self.cfg.bg_cap {
                break;
            }
            if p.pid == game_pid || p.pid == self.self_pid || p.pid == 0 || p.pid == 4 || known.contains(&p.pid) {
                continue;
            }
            if p.session != console || !is_candidate(&p.name, &self.cfg.extra_candidates) {
                continue; // I1 + I2
            }
            let orig = self.os.get_pid_mem_priority(p.pid).ok();
            fresh.push(ProcUndo { pid: p.pid, create_time: p.create_time, qos: true, mem_prio: orig, cpu_sets: shield_ids.is_some() });
        }
        if fresh.is_empty() {
            return 0;
        }
        // I6: write-ahead.
        self.undo.procs.extend(fresh.iter().cloned());
        if !self.persist() {
            self.undo.procs.truncate(self.undo.procs.len() - fresh.len());
            return 0;
        }
        let mut handled = 0;
        let prio = self.cfg.bg_mem_priority;
        for u in &fresh {
            let q = self.os.set_pid_qos(u.pid, true).is_ok();
            let m = self.os.set_pid_mem_priority(u.pid, prio).is_ok();
            let c = match &shield_ids {
                Some(ids) => self.os.set_pid_cpu_sets(u.pid, ids).is_ok(),
                None => true,
            };
            if q || m || c {
                handled += 1;
            }
        }
        handled
    }

    /// Revert everything the *bundle* did (QoS/memory priority/cpu sets/timer),
    /// leaving EPP to its own reflex. Used by rollback and by session end.
    pub fn rollback_bundle(&mut self) {
        let Some(a) = self.active.as_mut() else { return };
        if let Some(h) = a.handle.as_ref() {
            if a.cpuset.is_some() {
                let _ = self.os.set_game_cpu_sets(h, &[]);
                a.cpuset = None;
            }
            if a.timer_applied {
                let _ = self.os.set_game_timer(h, false);
                a.timer_applied = false;
            }
        }
        a.timer_wanted = false;
        a.background = false;
        let procs = std::mem::take(&mut self.undo.procs);
        let snap = self.os.snapshot(0);
        let live: HashMap<u32, u64> = snap.iter().map(|p| (p.pid, p.create_time)).collect();
        for u in procs {
            if live.get(&u.pid) != Some(&u.create_time) {
                continue;
            }
            if u.qos {
                let _ = self.os.set_pid_qos(u.pid, false);
            }
            if let Some(m) = u.mem_prio {
                let _ = self.os.set_pid_mem_priority(u.pid, m);
            }
            if u.cpu_sets {
                let _ = self.os.set_pid_cpu_sets(u.pid, &[]);
            }
        }
        if let Some(g) = self.undo.game.as_mut() {
            g.cpu_set = false;
            g.timer = false;
        }
        self.persist();
        push_log(&mut self.log, "bundle rolled back".to_string());
    }

    /// Starvation reflex: widen the game's CPU set to everything available.
    pub fn widen(&mut self) -> bool {
        let ids = self.topo.widen_all();
        let Some(a) = self.active.as_mut() else { return false };
        let (Some(h), Some(_)) = (a.handle.as_ref(), a.cpuset.as_ref()) else { return false };
        match self.os.set_game_cpu_sets(h, &ids) {
            Ok(()) => {
                a.cpuset = Some(ids);
                push_log(&mut self.log, "starvation reflex: CPU set widened".to_string());
                true
            }
            Err(e) => {
                push_log(&mut self.log, format!("widen failed ({e})"));
                false
            }
        }
    }

    // -------------------------------------------------------------------- EPP

    pub fn update_epp(&mut self, thermal_droop: bool) {
        let power = self.os.power();
        let want = epp_decision(power.as_ref(), thermal_droop, &self.cfg);
        if want && !self.epp_applied {
            match self.os.epp_read() {
                Ok(orig) => {
                    // I6: persist the ORIGINAL value before the first write.
                    self.undo.epp = Some(EppUndo { scheme: orig.scheme, original: orig.ac_value });
                    if !self.persist() {
                        self.undo.epp = None;
                        return;
                    }
                    if self.os.epp_write(&orig.scheme, self.cfg.epp_target).is_ok() {
                        self.epp_applied = true;
                        push_log(&mut self.log, format!("EPP {} -> {}", orig.ac_value, self.cfg.epp_target));
                    } else {
                        self.undo.epp = None;
                        self.persist();
                    }
                }
                Err(e) => push_log(&mut self.log, format!("EPP read failed ({e}); skipping bias")),
            }
        } else if !want && self.epp_applied {
            self.restore_epp();
        }
    }

    pub fn restore_epp(&mut self) {
        if let Some(e) = self.undo.epp.clone() {
            if self.os.epp_write(&e.scheme, e.original).is_ok() {
                push_log(&mut self.log, format!("EPP restored to {}", e.original));
                self.undo.epp = None;
                self.epp_applied = false;
                self.persist();
            } else {
                push_log(&mut self.log, "EPP restore failed; journal kept for retry".to_string());
            }
        } else {
            self.epp_applied = false;
        }
    }

    // ------------------------------------------------------------------- tick

    /// ~1 Hz: foreground-gated timer, background rescans, hard-fault trim
    /// bookkeeping, starvation inputs, background CPU share. One snapshot.
    pub fn tick(&mut self, now_ms: u64, pressure: &Pressure, thermal_droop: bool) -> GameSample {
        let mut s = GameSample::default();
        let Some(pid) = self.active.as_ref().map(|a| a.pid) else { return s };
        let snap = self.os.snapshot(pid);
        let console = self.os.console_session();
        let game = snap.iter().find(|p| p.pid == pid);
        s.game_alive = game.is_some_and(|g| Some(g.create_time) == self.active.as_ref().map(|a| a.create_time));
        if let Some(g) = game {
            s.runnable_threads = g.runnable_threads;
        }
        if let Some(a) = self.active.as_ref() {
            s.set_len = a.cpuset.as_ref().map(|c| c.len()).unwrap_or(0);
            s.set_active = a.cpuset.is_some();
            s.runnable_exceeds_set = s.set_active && (s.runnable_threads as usize) > s.set_len;
        }

        // background CPU share (non-game, in-session, non-idle)
        let ncpu = self.topo.cpus.len().max(1) as f64;
        if self.prev_wall_ms > 0 && now_ms > self.prev_wall_ms {
            let dt100 = (now_ms - self.prev_wall_ms) as f64 * 10_000.0;
            let mut sum = 0u64;
            for p in &snap {
                if p.pid == pid || p.pid == 0 || p.session != console {
                    continue;
                }
                if let Some(prev) = self.prev_cpu.get(&p.pid) {
                    sum += p.cpu_100ns.saturating_sub(*prev);
                }
            }
            s.background_cpu_pct = (sum as f64 / (dt100 * ncpu) * 100.0).clamp(0.0, 100.0);
        }
        self.prev_cpu = snap.iter().map(|p| (p.pid, p.cpu_100ns)).collect();
        self.prev_wall_ms = now_ms;

        // EPP reflex (battery / thermal => restore immediately)
        if self.epp_applied {
            let power = self.os.power();
            if !epp_decision(power.as_ref(), thermal_droop, &self.cfg) {
                self.restore_epp();
            }
        }

        // timer resolution: only while the game is the foreground process
        let fg = self.os.foreground_pid();
        s.foreground = fg == pid;
        if let Some(a) = self.active.as_mut() {
            if let Some(h) = a.handle.as_ref() {
                if a.timer_wanted && s.foreground && !a.timer_applied {
                    if let Some(g) = self.undo.game.as_mut() {
                        g.timer = true;
                    }
                    match self.os.set_game_timer(h, true) {
                        Ok(()) => a.timer_applied = true,
                        Err(e) if e == ffi::ERROR_ACCESS_DENIED => {
                            a.handle = None;
                            a.protected = true;
                            a.timer_wanted = false;
                            self.rights_stripped = true;
                        }
                        Err(_) => {}
                    }
                } else if a.timer_applied && !s.foreground {
                    let _ = self.os.set_game_timer(h, false);
                    a.timer_applied = false;
                }
            }
        }

        // reflex: contain newly-started candidates every 10 s while A1/A4/A5 is live
        let rescan = self.active.as_ref().map(|a| a.background && now_ms.saturating_sub(a.last_rescan_ms) >= 10_000).unwrap_or(false);
        if rescan {
            let n = self.contain_background(&snap, now_ms);
            if n > 0 {
                push_log(&mut self.log, format!("reflex: contained {n} new background process(es)"));
            }
        }

        self.trim_logic(&snap, pid, now_ms, pressure);
        s
    }

    // --------------------------------------------------- hard-fault single-shot trim

    fn trim_logic(&mut self, snap: &[ProcEntry], game_pid: u32, now_ms: u64, p: &Pressure) {
        // 1) evaluate a pending trim 8 s later
        if let Some(tc) = &self.trim_check {
            if now_ms.saturating_sub(tc.at_ms) >= 8_000 {
                let worse = p.pages_input_per_s > tc.before * 1.2 && p.pages_input_per_s > 300.0;
                if worse {
                    self.trim_banned = true;
                    push_log(&mut self.log, format!("trim of pid {} made page-ins worse ({:.0} -> {:.0}/s); banned for this boot", tc.pid, tc.before, p.pages_input_per_s));
                }
                if let Some(orig) = tc.orig_prio {
                    let _ = self.os.set_pid_mem_priority(tc.pid, orig);
                }
                self.trim_check = None;
            }
            return;
        }
        // 2) decide on a new one-shot
        if !self.cfg.trim_enabled || self.trim_banned {
            return;
        }
        let now_unix = ffi::unix_secs();
        if now_unix.saturating_sub(self.last_trim_unix) < self.cfg.trim_cooldown_s && self.last_trim_unix != 0 {
            return;
        }
        let rising = p.pages_input_per_s > 500.0_f64.max(p.pages_input_baseline * 3.0);
        if !rising || p.avail_mb <= 0.0 || p.avail_mb > 3072.0 {
            return;
        }
        let console = self.os.console_session();
        let game_ppid = snap.iter().find(|e| e.pid == game_pid).map(|e| e.ppid).unwrap_or(0);
        let victim = snap
            .iter()
            .filter(|e| {
                e.pid != game_pid
                    && e.pid != game_ppid
                    && e.pid != self.self_pid
                    && e.session == console
                    && !is_blocked(&e.name)
                    && e.ws_bytes >= self.cfg.trim_min_ws_bytes
            })
            .max_by_key(|e| e.ws_bytes);
        let Some(v) = victim else { return };
        // The game itself can never be a victim (I5), guarded again here.
        if v.pid == game_pid {
            return;
        }
        let orig = self.os.get_pid_mem_priority(v.pid).ok();
        let _ = self.os.set_pid_mem_priority(v.pid, self.cfg.bg_mem_priority);
        match self.os.trim_pid(v.pid) {
            Ok(()) => {
                self.last_trim_unix = now_unix;
                self.trim_check = Some(TrimCheck { pid: v.pid, before: p.pages_input_per_s, at_ms: now_ms, orig_prio: orig });
                push_log(&mut self.log, format!("one-shot trim of {} (pid {}, {} MiB) at {:.0} page-ins/s", v.name, v.pid, v.ws_bytes >> 20, p.pages_input_per_s));
            }
            Err(e) => {
                if let Some(o) = orig {
                    let _ = self.os.set_pid_mem_priority(v.pid, o);
                }
                self.last_trim_unix = now_unix;
                push_log(&mut self.log, format!("trim of pid {} failed ({e})", v.pid));
            }
        }
    }

    /// Full cleanup: bundle, timer, EPP, journal. Idempotent.
    pub fn end_session(&mut self) {
        if self.active.is_some() {
            self.rollback_bundle();
        }
        if let Some(tc) = self.trim_check.take() {
            if let Some(orig) = tc.orig_prio {
                let _ = self.os.set_pid_mem_priority(tc.pid, orig);
            }
        }
        self.restore_epp();
        self.undo = UndoRecord { epp: self.undo.epp.clone(), ..Default::default() };
        self.persist();
        if self.active.take().is_some() {
            push_log(&mut self.log, "session ended; all levers restored".to_string());
        }
    }
}

impl<O: Os> Drop for SessionGovernor<O> {
    fn drop(&mut self) {
        // Panic/unwind or normal shutdown: leave the machine as we found it.
        self.end_session();
    }
}

// ------------------------------------------------------------------------ tests

#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    pub struct FakeOs {
        pub calls: RefCell<Vec<String>>,
        pub procs: RefCell<Vec<ProcEntry>>,
        pub deny_open: bool,
        pub hard_mask: bool,
        pub power: RefCell<Option<PowerStatus>>,
        pub fg: RefCell<u32>,
        pub console: u32,
        pub epp: RefCell<u32>,
        pub mem_prio: RefCell<BTreeMap<u32, u32>>,
        pub trim_fails: bool,
        pub strip_rights: bool,
    }

    pub fn ac_desktop() -> PowerStatus {
        PowerStatus { ac_online: Some(true), battery_present: false, battery_saver: false, battery_percent: 0 }
    }

    pub fn proc(pid: u32, name: &str, session: u32, ws_mb: u64) -> ProcEntry {
        ProcEntry { pid, ppid: 1, name: name.to_string(), session, create_time: 1000 + pid as u64, cpu_100ns: 0, threads: 4, runnable_threads: 0, ws_bytes: ws_mb << 20, hard_faults: 0, tids: vec![] }
    }

    impl FakeOs {
        pub fn new(procs: Vec<ProcEntry>) -> FakeOs {
            FakeOs {
                calls: RefCell::new(vec![]),
                procs: RefCell::new(procs),
                deny_open: false,
                hard_mask: false,
                power: RefCell::new(Some(ac_desktop())),
                fg: RefCell::new(0),
                console: 1,
                epp: RefCell::new(50),
                mem_prio: RefCell::new(BTreeMap::new()),
                trim_fails: false,
                strip_rights: false,
            }
        }
        pub fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
        pub fn has(&self, prefix: &str) -> bool {
            self.calls.borrow().iter().any(|c| c.starts_with(prefix))
        }
        fn rec(&self, s: String) {
            self.calls.borrow_mut().push(s);
        }
    }

    impl Os for FakeOs {
        type Handle = u32;
        fn open_game(&self, pid: u32) -> Result<u32, u32> {
            self.rec(format!("open_game {pid}"));
            if self.deny_open {
                Err(5)
            } else {
                Ok(pid)
            }
        }
        fn hard_affinity(&self, _h: &u32) -> Option<bool> {
            Some(self.hard_mask)
        }
        fn set_game_cpu_sets(&self, h: &u32, ids: &[u32]) -> Result<(), u32> {
            self.rec(format!("game_cpusets {h} {ids:?}"));
            if self.strip_rights && !ids.is_empty() {
                return Err(5);
            }
            Ok(())
        }
        fn set_game_timer(&self, h: &u32, clear: bool) -> Result<(), u32> {
            self.rec(format!("game_timer {h} {clear}"));
            if self.strip_rights && clear {
                return Err(5);
            }
            Ok(())
        }
        fn set_pid_qos(&self, pid: u32, eco: bool) -> Result<(), u32> {
            self.rec(format!("qos {pid} {eco}"));
            Ok(())
        }
        fn get_pid_mem_priority(&self, pid: u32) -> Result<u32, u32> {
            Ok(*self.mem_prio.borrow().get(&pid).unwrap_or(&5))
        }
        fn set_pid_mem_priority(&self, pid: u32, prio: u32) -> Result<(), u32> {
            self.rec(format!("mem {pid} {prio}"));
            self.mem_prio.borrow_mut().insert(pid, prio);
            Ok(())
        }
        fn set_pid_cpu_sets(&self, pid: u32, ids: &[u32]) -> Result<(), u32> {
            self.rec(format!("pid_cpusets {pid} {ids:?}"));
            Ok(())
        }
        fn trim_pid(&self, pid: u32) -> Result<(), u32> {
            self.rec(format!("trim {pid}"));
            if self.trim_fails {
                Err(5)
            } else {
                Ok(())
            }
        }
        fn snapshot(&self, tids_for: u32) -> Vec<ProcEntry> {
            let mut v = self.procs.borrow().clone();
            for p in v.iter_mut() {
                if p.pid == tids_for {
                    p.tids = vec![1, 2, 3];
                }
            }
            v
        }
        fn power(&self) -> Option<PowerStatus> {
            *self.power.borrow()
        }
        fn foreground_pid(&self) -> u32 {
            *self.fg.borrow()
        }
        fn console_session(&self) -> u32 {
            self.console
        }
        fn epp_read(&self) -> Result<EppState, u32> {
            Ok(EppState { scheme: ffi::GUID_PERFEPP, ac_value: *self.epp.borrow() })
        }
        fn epp_write(&self, _scheme: &Guid, v: u32) -> Result<(), u32> {
            self.rec(format!("epp {v}"));
            *self.epp.borrow_mut() = v;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::*;
    use super::*;
    use crate::governor::topology::testkit;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("noire_sg_{}_{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn world() -> Vec<ProcEntry> {
        vec![
            proc(4, "system", 0, 100),
            proc(100, "dwm.exe", 1, 300),
            proc(101, "vgc.exe", 1, 100),
            proc(102, "easyanticheat.exe", 1, 100),
            proc(103, "steam.exe", 1, 300),
            proc(104, "explorer.exe", 1, 400),
            proc(105, "audiodg.exe", 1, 100),
            proc(106, "lsass.exe", 0, 100),
            proc(200, "chrome.exe", 1, 900),
            proc(201, "OneDrive.exe", 1, 200),
            proc(202, "msedge.exe", 2, 800), // other session
            proc(300, "game-win64-shipping.exe", 1, 6000),
        ]
    }

    fn gov(os: FakeOs, tag: &str) -> SessionGovernor<FakeOs> {
        let mut cfg = GovernorConfig::new(tmpdir(tag));
        cfg.epp_enabled = true;
        SessionGovernor::new(os, cfg, testkit::hybrid())
    }

    fn pressure(p: f64) -> Pressure {
        Pressure { pages_input_per_s: p, pages_input_baseline: 50.0, avail_mb: 1500.0 }
    }

    #[test]
    fn blocklist_is_absolute_and_disjoint_from_candidates() {
        for n in [
            "dwm.exe", "DWM.EXE", "csrss.exe", "audiodg.exe", "lsass.exe", "explorer.exe", "vgc.exe", "vgk.sys", "BEService.exe",
            "BEDaisy.sys", "EasyAntiCheat_EOS.exe", "EasyAntiCheat.exe", "steam.exe", "EpicGamesLauncher.exe", "FooAntiCheatBar.exe",
            "system", "noire-watcher.exe", "battleye.exe", "eac_launcher.exe",
        ] {
            assert!(is_blocked(n), "{n}");
            assert!(!is_candidate(n, &[n.to_string()]), "extra list must not override the blocklist: {n}");
        }
        for c in BACKGROUND_CANDIDATES {
            assert!(!is_blocked(c), "candidate {c} is blocklisted");
        }
        assert!(!BACKGROUND_CANDIDATES.contains(&"discord.exe") && !BACKGROUND_CANDIDATES.contains(&"spotify.exe"));
    }

    #[test]
    fn protected_game_gets_background_only_and_no_game_calls() {
        let mut os = FakeOs::new(world());
        os.deny_open = true;
        let mut g = gov(os, "prot");
        let info = g.begin_session(300, "game-win64-shipping.exe", false);
        assert!(info.protected && info.open_error == 5);
        // exactly ONE open attempt, never retried
        assert_eq!(g.os().calls().iter().filter(|c| c.starts_with("open_game")).count(), 1);
        // even if a handle-needing bundle slips through, it is skipped
        let r = g.apply_action(Action::A5, Some(2), 0.0, false, 1000);
        assert!(r.skipped.iter().any(|s| s.contains("no game handle")));
        assert!(!g.os().has("game_cpusets") && !g.os().has("game_timer"));
        // background part still ran, on chrome + onedrive only
        assert!(g.os().has("qos 200 true") && g.os().has("qos 201 true"));
        assert!(g.os().has("mem 200 2"));
        for banned in [100, 101, 102, 103, 104, 105, 106, 4, 300] {
            assert!(!g.os().has(&format!("qos {banned} ")), "touched {banned}");
            assert!(!g.os().has(&format!("mem {banned} ")), "touched {banned}");
        }
        assert!(!g.os().has("qos 202"), "other session must be untouched (I2)");
        assert_eq!(g.os().calls().iter().filter(|c| c.starts_with("open_game")).count(), 1);
    }

    #[test]
    fn unprotected_cpu_set_applied_then_cleared_on_end() {
        let mut g = gov(FakeOs::new(world()), "cpuset");
        let info = g.begin_session(300, "game-win64-shipping.exe", false);
        assert!(!info.protected);
        let r = g.apply_action(Action::A2, Some(crate::governor::topology::cpu_key(0, 2)), 0.0, false, 1000);
        assert!(r.applied.iter().any(|s| s.contains("cpu set")), "{r:?}");
        let set = g.current_cpuset().unwrap().to_vec();
        assert!(set.iter().all(|id| *id < 16) && !set.contains(&3));
        // journal exists on disk while the lever is pulled (I6)
        assert!(g.cfg.undo_path().exists());
        g.end_session();
        let last = g.os().calls().into_iter().rev().find(|c| c.starts_with("game_cpusets")).unwrap();
        assert_eq!(last, "game_cpusets 300 []", "null mask clears");
        assert!(!g.cfg.undo_path().exists(), "journal removed after clean exit");
    }

    #[test]
    fn hard_affinity_is_never_overridden() {
        let mut os = FakeOs::new(world());
        os.hard_mask = true;
        let mut g = gov(os, "hard");
        g.begin_session(300, "game-win64-shipping.exe", false);
        let r = g.apply_action(Action::A2, None, 0.0, false, 0);
        assert!(r.skipped.iter().any(|s| s.contains("hard affinity")));
        assert!(!g.os().has("game_cpusets"));
    }

    #[test]
    fn battery_and_thermal_widen_instead_of_pinning() {
        let os = FakeOs::new(world());
        *os.power.borrow_mut() = Some(PowerStatus { ac_online: Some(false), battery_present: true, battery_saver: false, battery_percent: 70 });
        let mut g = gov(os, "batt");
        g.begin_session(300, "game-win64-shipping.exe", false);
        g.apply_action(Action::A2, Some(2), 0.0, false, 0);
        assert_eq!(g.current_cpuset().unwrap().len(), 32, "all CPUs, no P-core pinning");

        let mut g = gov(FakeOs::new(world()), "therm");
        g.begin_session(300, "game-win64-shipping.exe", false);
        g.apply_action(Action::A2, Some(2), 0.0, true, 0);
        assert_eq!(g.current_cpuset().unwrap().len(), 32);
        assert!(!epp_decision(Some(&ac_desktop()), true, &g.cfg));
    }

    #[test]
    fn power_policy_pure_functions() {
        let cfg = GovernorConfig::new(PathBuf::new());
        let ac = ac_desktop();
        assert!(epp_decision(Some(&ac), false, &cfg));
        assert!(!epp_decision(Some(&ac), true, &cfg));
        assert!(!epp_decision(None, false, &cfg));
        let laptop_ac = PowerStatus { battery_present: true, ..ac };
        assert!(!epp_decision(Some(&laptop_ac), false, &cfg), "laptop on AC is opt-in");
        let mut cfg2 = cfg.clone();
        cfg2.epp_allow_laptop_ac = true;
        assert!(epp_decision(Some(&laptop_ac), false, &cfg2));
        let saver = PowerStatus { battery_saver: true, ..ac };
        assert!(!epp_decision(Some(&saver), false, &cfg));
        assert!(power_safe(None, false) && power_safe(Some(&saver), false) && power_safe(Some(&ac), true));
        assert!(!power_safe(Some(&ac), false));
    }

    #[test]
    fn starvation_widen_sets_all_available() {
        let mut g = gov(FakeOs::new(world()), "widen");
        g.begin_session(300, "game-win64-shipping.exe", false);
        assert!(!g.widen(), "no active set yet → nothing to widen");
        g.apply_action(Action::A2, Some(2), 0.0, false, 0);
        assert!(g.current_cpuset().unwrap().len() < 32);
        assert!(g.widen());
        assert_eq!(g.current_cpuset().unwrap().len(), 32);
    }

    #[test]
    fn epp_is_journaled_before_write_and_restored() {
        let mut g = gov(FakeOs::new(world()), "epp");
        g.begin_session(300, "game-win64-shipping.exe", false);
        g.update_epp(false);
        assert!(g.epp_applied);
        assert_eq!(*g.os().epp.borrow(), 25);
        let text = std::fs::read_to_string(g.cfg.undo_path()).unwrap();
        let rec = UndoRecord::from_json(&Json::parse(&text).unwrap());
        assert_eq!(rec.epp.as_ref().unwrap().original, 50, "ORIGINAL value persisted");
        // thermal droop → reflex restore mid-session
        g.update_epp(true);
        assert!(!g.epp_applied);
        assert_eq!(*g.os().epp.borrow(), 50);
        g.update_epp(false); // re-apply, then clean exit restores
        assert_eq!(*g.os().epp.borrow(), 25);
        g.end_session();
        assert_eq!(*g.os().epp.borrow(), 50);
        assert!(!g.cfg.undo_path().exists());
    }

    #[test]
    fn drop_restores_everything_even_without_end_session() {
        let os = FakeOs::new(world());
        let dir;
        {
            let mut g = gov(os, "drop");
            dir = g.cfg.dir.clone();
            g.begin_session(300, "game-win64-shipping.exe", false);
            g.update_epp(false);
            g.apply_action(Action::A4, Some(2), 0.0, false, 0);
            assert!(dir.join("governor_undo.json").exists());
        }
        assert!(!dir.join("governor_undo.json").exists());
    }

    #[test]
    fn crash_recovery_reverts_only_matching_processes() {
        let dir = tmpdir("recover");
        let rec = UndoRecord {
            written_unix: 1,
            game: Some(GameUndo { pid: 300, exe: "game.exe".into(), create_time: 1300, cpu_set: true, timer: true }),
            procs: vec![
                ProcUndo { pid: 200, create_time: 1200, qos: true, mem_prio: Some(5), cpu_sets: true },
                // PID reuse: same pid, different creation time → must NOT be touched
                ProcUndo { pid: 201, create_time: 777, qos: true, mem_prio: Some(5), cpu_sets: false },
                // dead process
                ProcUndo { pid: 999, create_time: 1, qos: true, mem_prio: None, cpu_sets: false },
                // a blocklisted process that somehow ended up in a journal is still not touched
                ProcUndo { pid: 100, create_time: 1100, qos: true, mem_prio: Some(5), cpu_sets: false },
            ],
            epp: Some(EppUndo { scheme: ffi::GUID_PERFEPP, original: 60 }),
        };
        std::fs::write(dir.join("governor_undo.json"), rec.to_json().to_pretty()).unwrap();
        let os = FakeOs::new(world());
        let mut g = SessionGovernor::new(os, GovernorConfig::new(dir.clone()), testkit::hybrid());
        let rep = g.recover();
        assert_eq!(rep.procs_restored, 1);
        assert_eq!(rep.procs_skipped_stale, 3);
        assert!(rep.epp_restored && rep.game_restored);
        let c = g.os().calls();
        assert!(c.contains(&"qos 200 false".to_string()) && c.contains(&"mem 200 5".to_string()) && c.contains(&"pid_cpusets 200 []".to_string()));
        assert!(!c.iter().any(|x| x.contains(" 201 ") || x.contains(" 999 ") || x.contains(" 100 ")));
        assert!(c.contains(&"epp 60".to_string()));
        assert!(c.contains(&"game_cpusets 300 []".to_string()) && c.contains(&"game_timer 300 false".to_string()));
        assert!(!dir.join("governor_undo.json").exists());
        // a corrupt journal is ignored without panic
        std::fs::write(dir.join("governor_undo.json"), "{{{{").unwrap();
        let rep = g.recover();
        assert_eq!(rep.procs_restored, 0);
    }

    #[test]
    fn undo_journal_json_round_trip() {
        let r = UndoRecord {
            written_unix: 42,
            game: Some(GameUndo { pid: 1, exe: "a.exe".into(), create_time: 9, cpu_set: true, timer: false }),
            procs: vec![ProcUndo { pid: 2, create_time: 3, qos: true, mem_prio: Some(4), cpu_sets: false }, ProcUndo { pid: 5, create_time: 6, qos: false, mem_prio: None, cpu_sets: true }],
            epp: Some(EppUndo { scheme: ffi::GUID_DXGI, original: 33 }),
        };
        let back = UndoRecord::from_json(&Json::parse(&r.to_json().to_compact()).unwrap());
        assert_eq!(back, r);
        assert!(UndoRecord::from_json(&Json::parse("{}").unwrap()).is_empty());
    }

    #[test]
    fn timer_lever_is_foreground_gated() {
        let os = FakeOs::new(world());
        let mut g = gov(os, "timer");
        g.begin_session(300, "game-win64-shipping.exe", false);
        g.apply_action(Action::A3, None, 0.0, false, 0);
        assert!(!g.os().has("game_timer"));
        *g.os().fg.borrow_mut() = 777;
        g.tick(1000, &pressure(0.0), false);
        assert!(!g.os().has("game_timer"), "not foreground → untouched");
        *g.os().fg.borrow_mut() = 300;
        g.tick(2000, &pressure(0.0), false);
        assert!(g.os().calls().contains(&"game_timer 300 true".to_string()));
        *g.os().fg.borrow_mut() = 5;
        g.tick(3000, &pressure(0.0), false);
        assert_eq!(g.os().calls().last().unwrap(), "game_timer 300 false");
    }

    #[test]
    fn trim_is_single_shot_never_game_never_blocked_and_banned_if_worse() {
        let mut procs = world();
        procs.push(proc(400, "hog.exe", 1, 4000));
        procs.push(proc(401, "dwm_like_giant.exe", 1, 3000)); // allowed (not blocklisted)
        let mut g = gov(FakeOs::new(procs), "trim");
        g.cfg.trim_cooldown_s = 0;
        g.begin_session(300, "game-win64-shipping.exe", false);
        // no pressure → nothing
        g.tick(1000, &pressure(100.0), false);
        assert!(!g.os().has("trim"));
        // pressure → exactly one trim of the biggest eligible foreign process
        g.tick(2000, &pressure(4000.0), false);
        let trims: Vec<String> = g.os().calls().into_iter().filter(|c| c.starts_with("trim")).collect();
        assert_eq!(trims, vec!["trim 400"], "game (6000 MB) and blocklisted are never victims");
        // while a check is pending no second trim happens
        g.tick(3000, &pressure(4000.0), false);
        assert_eq!(g.os().calls().iter().filter(|c| c.starts_with("trim")).count(), 1);
        // after 8 s page-ins got worse → banned, priority restored
        g.tick(11_000, &pressure(9000.0), false);
        assert!(g.trim_banned);
        assert!(g.os().calls().contains(&"mem 400 5".to_string()));
        g.tick(30_000, &pressure(9000.0), false);
        assert_eq!(g.os().calls().iter().filter(|c| c.starts_with("trim")).count(), 1, "banned for the boot");
    }

    #[test]
    fn trim_not_banned_when_it_helps_and_respects_availability() {
        let mut procs = world();
        procs.push(proc(400, "hog.exe", 1, 4000));
        let mut g = gov(FakeOs::new(procs), "trim2");
        g.cfg.trim_cooldown_s = 0;
        g.begin_session(300, "game-win64-shipping.exe", false);
        g.tick(1000, &Pressure { pages_input_per_s: 4000.0, pages_input_baseline: 50.0, avail_mb: 16000.0 }, false);
        assert!(!g.os().has("trim"), "plenty of free RAM → page-ins are not a foreign working set problem");
        g.tick(2000, &pressure(4000.0), false);
        g.tick(11_000, &pressure(500.0), false);
        assert!(!g.trim_banned);
    }

    #[test]
    fn trim_never_touches_game_even_if_it_is_the_only_big_process() {
        let mut g = gov(FakeOs::new(world()), "trim3");
        g.cfg.trim_cooldown_s = 0;
        g.begin_session(300, "game-win64-shipping.exe", false);
        g.tick(1000, &pressure(9000.0), false);
        assert!(!g.os().has("trim 300"));
        assert!(!g.os().has("trim 100"));
    }

    #[test]
    fn rollback_bundle_restores_background_state() {
        let mut g = gov(FakeOs::new(world()), "rb");
        g.begin_session(300, "game-win64-shipping.exe", false);
        g.apply_action(Action::A4, Some(2), 0.0, false, 0);
        assert!(g.os().has("qos 200 true"));
        g.rollback_bundle();
        let c = g.os().calls();
        assert!(c.contains(&"qos 200 false".to_string()) && c.contains(&"qos 201 false".to_string()));
        assert!(c.contains(&"mem 200 5".to_string()));
        assert!(g.current_cpuset().is_none());
    }

    #[test]
    fn smt_shield_confines_background_off_hot_core() {
        let mut g = gov(FakeOs::new(world()), "shield");
        g.begin_session(300, "game-win64-shipping.exe", false);
        g.apply_action(Action::A1, Some(crate::governor::topology::cpu_key(0, 4)), 0.9, false, 0);
        let line = g.os().calls().into_iter().find(|c| c.starts_with("pid_cpusets 200")).unwrap();
        assert!(!line.contains(" 4,") && !line.contains(" 5,") && !line.contains("[4,") && !line.contains(", 5,") && !line.contains(", 4,"), "{line}");
    }

    #[test]
    fn stripped_rights_are_detected_lazily_and_never_retried() {
        let mut os = FakeOs::new(world());
        os.strip_rights = true; // OpenProcess succeeds, SET_* is denied
        let mut g = gov(os, "strip");
        let info = g.begin_session(300, "game-win64-shipping.exe", false);
        assert!(!info.protected, "cannot know yet");
        let r = g.apply_action(Action::A4, Some(2), 0.0, false, 0);
        assert!(r.skipped.iter().any(|s| s.contains("failed (5)")));
        assert!(g.rights_stripped() && g.is_protected());
        let n = g.os().calls().iter().filter(|c| c.starts_with("game_cpusets")).count();
        assert_eq!(n, 1);
        // second attempt: no more game calls at all
        g.apply_action(Action::A2, Some(2), 0.0, false, 1);
        assert_eq!(g.os().calls().iter().filter(|c| c.starts_with("game_cpusets")).count(), 1);
        // background part of A4 still worked
        assert!(g.os().has("qos 200 true"));
        // timer lever: same rule
        let mut os = FakeOs::new(world());
        os.strip_rights = true;
        *os.fg.borrow_mut() = 300;
        let mut g = gov(os, "strip2");
        g.begin_session(300, "game-win64-shipping.exe", false);
        g.apply_action(Action::A3, None, 0.0, false, 0);
        g.tick(1000, &pressure(0.0), false);
        g.tick(2000, &pressure(0.0), false);
        assert!(g.rights_stripped());
        assert_eq!(g.os().calls().iter().filter(|c| c.starts_with("game_timer")).count(), 1);
    }

    #[test]
    fn force_protected_never_opens_the_game() {
        let mut g = gov(FakeOs::new(world()), "force");
        let info = g.begin_session(300, "game-win64-shipping.exe", true);
        assert!(info.protected && !info.observe_only);
        assert!(!g.os().has("open_game"));
    }

    #[test]
    fn game_in_other_session_is_observe_only() {
        let mut procs = world();
        procs[11].session = 2;
        let mut g = gov(FakeOs::new(procs), "sess");
        let info = g.begin_session(300, "game-win64-shipping.exe", false);
        assert!(info.observe_only && info.protected);
        assert!(!g.os().has("open_game"), "never even opens a handle outside the console session");
    }

    #[test]
    fn tick_reports_starvation_inputs_and_background_cpu() {
        let mut procs = world();
        procs[11].runnable_threads = 20;
        procs[8].cpu_100ns = 0;
        let mut g = gov(FakeOs::new(procs), "tick");
        g.begin_session(300, "game-win64-shipping.exe", false);
        g.apply_action(Action::A2, Some(2), 0.0, false, 0);
        g.tick(1000, &pressure(0.0), false);
        // chrome burns 1 s of CPU in the next second on a 32-thread machine ≈ 3.1 %
        g.os().procs.borrow_mut()[8].cpu_100ns = 10_000_000;
        let s = g.tick(2000, &pressure(0.0), false);
        assert!(s.game_alive && s.set_active);
        assert!(s.runnable_exceeds_set, "20 runnable > {} set", s.set_len);
        assert!((s.background_cpu_pct - 3.125).abs() < 0.2, "{}", s.background_cpu_pct);
    }

    #[test]
    fn blocked_game_name_is_never_acted_on() {
        let mut procs = world();
        procs.push(proc(500, "vgc.exe", 1, 10));
        let mut g = gov(FakeOs::new(procs), "blk");
        let info = g.begin_session(500, "vgc.exe", false);
        assert!(info.observe_only);
        assert!(!g.os().has("open_game"));
    }
}
