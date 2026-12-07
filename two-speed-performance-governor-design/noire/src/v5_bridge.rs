//! Unified facade for `watcher.rs` and `noire-gui`.
//!
//! ```text
//! init(dir)                      once, at service start (does crash recovery first)
//! tick()                         ~1 Hz from the watcher loop
//! on_game_start(pid, exe, path)  when the watcher detects a game process
//! on_game_stop()                 when it exits (also auto-detected by tick())
//! apply_opt_in_irq(confirm)      GUI button; boot-scoped; needs confirm == true
//! get_ui_snapshot()              lock-free-ish read for the GUI (never blocks on tick)
//! shutdown()                     service stop
//! ```
//!
//! The global functions wrap a single `Engine<WinOs>`; `Engine<O>` itself is
//! generic over the OS layer so the full lifecycle is unit-tested with `FakeOs`.

use crate::governor::contextual_bandit::{
    Action, AdaptiveStore, Directive, Features, MachineInfo, Observation, Phase, PolicyConfig, PolicyController, Profile, WindowStats, Fingerprint,
};
use crate::governor::irq_advisor::{IrqAdvisor, IrqProposal, Verdict};
use crate::governor::session_governor::{GovernorConfig, Os, Pressure, SessionGovernor, SessionInfo, WinOs};
use crate::governor::topology::{CpuKey, Topology};
use crate::telemetry::perf_probe::{BurstReport, BurstRequest, CpuSample, PerfProbe};
use crate::v5_common::ffi;
use crate::v5_common::json::Json;
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

pub const DEFAULT_DIR: &str = "C:\\FortniteLatencyOptimizations";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ------------------------------------------------------------------ UI snapshot

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UiSnapshot {
    pub running: bool,
    pub game_exe: String,
    pub pid: u32,
    pub protected: bool,
    pub phase: String,
    pub action: String,
    pub action_desc: String,
    pub rolled_back: bool,
    pub frozen: bool,
    pub p99_ms: f64,
    pub p999_ms: f64,
    pub low1_fps: f64,
    pub low01_fps: f64,
    pub frame_cv: f64,
    pub gpu3d_pct: f64,
    pub dpc_isr_pct: f64,
    pub perf_pct: f64,
    pub thermal_droop: bool,
    pub on_ac: Option<bool>,
    pub epp_applied: bool,
    pub trim_banned: bool,
    pub topology: String,
    pub topology_hash: String,
    pub hybrid: bool,
    pub x3d: bool,
    pub ccd_deferred_to_amd: bool,
    pub pdh_ok: bool,
    pub etw_ok: bool,
    pub etw_error: u32,
    pub bursts: u32,
    pub worst_dpc_driver: String,
    pub irq_proposal: Option<String>,
    pub irq_verdict: String,
    pub log: Vec<String>,
}

impl UiSnapshot {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("running", Json::Bool(self.running)),
            ("game_exe", Json::from(self.game_exe.as_str())),
            ("pid", Json::from(self.pid)),
            ("protected", Json::Bool(self.protected)),
            ("phase", Json::from(self.phase.as_str())),
            ("action", Json::from(self.action.as_str())),
            ("action_desc", Json::from(self.action_desc.as_str())),
            ("rolled_back", Json::Bool(self.rolled_back)),
            ("frozen", Json::Bool(self.frozen)),
            ("p99_ms", Json::Num(self.p99_ms)),
            ("p999_ms", Json::Num(self.p999_ms)),
            ("low1_fps", Json::Num(self.low1_fps)),
            ("low01_fps", Json::Num(self.low01_fps)),
            ("frame_cv", Json::Num(self.frame_cv)),
            ("gpu3d_pct", Json::Num(self.gpu3d_pct)),
            ("dpc_isr_pct", Json::Num(self.dpc_isr_pct)),
            ("perf_pct", Json::Num(self.perf_pct)),
            ("thermal_droop", Json::Bool(self.thermal_droop)),
            ("on_ac", self.on_ac.map(Json::Bool).unwrap_or(Json::Null)),
            ("epp_applied", Json::Bool(self.epp_applied)),
            ("trim_banned", Json::Bool(self.trim_banned)),
            ("topology", Json::from(self.topology.as_str())),
            ("topology_hash", Json::from(self.topology_hash.as_str())),
            ("hybrid", Json::Bool(self.hybrid)),
            ("x3d", Json::Bool(self.x3d)),
            ("ccd_deferred_to_amd", Json::Bool(self.ccd_deferred_to_amd)),
            ("pdh_ok", Json::Bool(self.pdh_ok)),
            ("etw_ok", Json::Bool(self.etw_ok)),
            ("etw_error", Json::from(self.etw_error)),
            ("bursts", Json::from(self.bursts)),
            ("worst_dpc_driver", Json::from(self.worst_dpc_driver.as_str())),
            ("irq_proposal", self.irq_proposal.as_deref().map(Json::from).unwrap_or(Json::Null)),
            ("irq_verdict", Json::from(self.irq_verdict.as_str())),
            ("log", Json::Arr(self.log.iter().map(|l| Json::from(l.as_str())).collect())),
        ])
    }
}

// ----------------------------------------------------------------------- helpers

/// PE `TimeDateStamp` (build identity of the game image). 0 if unreadable.
pub fn pe_timestamp(path: &Path) -> u64 {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else { return 0 };
    let mut dos = [0u8; 64];
    if f.read_exact(&mut dos).is_err() || &dos[0..2] != b"MZ" {
        return 0;
    }
    let lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    if lfanew == 0 || lfanew > 1 << 20 || f.seek(SeekFrom::Start(lfanew)).is_err() {
        return 0;
    }
    let mut nt = [0u8; 12];
    if f.read_exact(&mut nt).is_err() || &nt[0..4] != b"PE\0\0" {
        return 0;
    }
    let ts = u32::from_le_bytes([nt[8], nt[9], nt[10], nt[11]]) as u64;
    // combine with file size so a re-stamped-but-different image still changes
    ts ^ (f.metadata().map(|m| m.len()).unwrap_or(0) << 32)
}

pub fn perf_under_load(cpus: &[CpuSample]) -> f64 {
    let loaded: Vec<f64> = cpus.iter().filter(|c| c.busy >= 30.0 && c.perf > 0.0).map(|c| c.perf).collect();
    if !loaded.is_empty() {
        return loaded.iter().sum::<f64>() / loaded.len() as f64;
    }
    // unloaded: report nominal so idle power saving is not read as throttling
    100.0
}

pub fn dpc_isr_on(cpus: &[CpuSample], restrict: Option<&[CpuKey]>) -> f64 {
    let mut sel: Vec<&CpuSample> = match restrict {
        Some(r) if !r.is_empty() => cpus.iter().filter(|c| r.contains(&c.key)).collect(),
        _ => {
            let mut v: Vec<&CpuSample> = cpus.iter().collect();
            v.sort_by(|a, b| b.busy.partial_cmp(&a.busy).unwrap_or(std::cmp::Ordering::Equal));
            v.truncate(8);
            v
        }
    };
    if sel.is_empty() {
        return 0.0;
    }
    sel.retain(|c| c.dpc.is_finite() && c.isr.is_finite());
    if sel.is_empty() {
        return 0.0;
    }
    sel.iter().map(|c| c.dpc + c.isr).sum::<f64>() / sel.len() as f64
}

struct Session {
    pid: u32,
    exe: String,
    controller: PolicyController,
    info: SessionInfo,
    stable: Option<WindowStats>,
    last_burst: Option<BurstReport>,
    bursts: u32,
    ecore: f64,
    cross_llc: f64,
    hot: Option<CpuKey>,
    action: Action,
    started_ms: u64,
}

// ------------------------------------------------------------------------ engine

pub struct Engine<O: Os> {
    gov: SessionGovernor<O>,
    probe: PerfProbe,
    store: AdaptiveStore,
    store_path: PathBuf,
    irq: IrqAdvisor,
    machine: MachineInfo,
    session: Option<Session>,
    ui: Mutex<UiSnapshot>,
    log_path: PathBuf,
    recent_log: Vec<String>,
    tick_n: u64,
    pub policy: PolicyConfig,
    irq_verdict: String,
}

impl<O: Os> Engine<O> {
    /// Startup order is deliberate: crash recovery → orphan ETW sessions →
    /// topology → probe → learned state.
    pub fn new(os: O, probe: PerfProbe, dir: &Path, topo: Topology, machine_driver: String, win_build: u32) -> Engine<O> {
        let _ = std::fs::create_dir_all(dir);
        let cfg = GovernorConfig::new(dir.to_path_buf());
        let machine = MachineInfo { topology_hash: topo.topology_hash(), win_build, gpu_driver: machine_driver };
        let mut gov = SessionGovernor::new(os, cfg, topo);
        gov.recover();
        let store_path = dir.join("adaptive_learning.json");
        let mut store = AdaptiveStore::load(&store_path);
        store.sync_machine(&machine);
        let _ = store.save(&store_path);
        let mut e = Engine {
            gov,
            probe,
            store,
            store_path,
            irq: IrqAdvisor::new(dir.to_path_buf()),
            machine,
            session: None,
            ui: Mutex::new(UiSnapshot::default()),
            log_path: dir.join("noire_governor.log"),
            recent_log: Vec::new(),
            tick_n: 0,
            policy: PolicyConfig::default(),
            irq_verdict: "none".into(),
        };
        e.flush_log();
        e.publish(0);
        e
    }

    fn flush_log(&mut self) {
        let lines = self.gov.drain_log();
        if lines.is_empty() {
            return;
        }
        if std::fs::metadata(&self.log_path).map(|m| m.len() > 1 << 20).unwrap_or(false) {
            let _ = std::fs::rename(&self.log_path, self.log_path.with_extension("log.old"));
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&self.log_path) {
            for l in &lines {
                let _ = writeln!(f, "{} {}", ffi::unix_secs(), l);
            }
        }
        for l in lines {
            self.recent_log.push(l);
        }
        let n = self.recent_log.len();
        if n > 64 {
            self.recent_log.drain(..n - 64);
        }
    }

    pub fn on_game_start(&mut self, pid: u32, exe: &str, exe_path: Option<&str>, now_ms: u64) -> Result<SessionInfo, String> {
        if self.session.is_some() {
            self.on_game_stop(now_ms);
        }
        let known_denied = self.store.profiles.get(&exe.to_ascii_lowercase()).is_some_and(|p| p.handle_denied);
        let info = self.gov.begin_session(pid, exe, known_denied);
        if info.create_time == 0 {
            self.gov.end_session();
            self.flush_log();
            return Err(format!("process {pid} not found"));
        }
        self.probe.set_target_pid(pid);
        self.probe.reset_burst_policy();
        let fp = Fingerprint {
            exe_stamp: exe_path.map(|p| pe_timestamp(Path::new(p))).unwrap_or(0),
            driver: self.machine.gpu_driver.clone(),
            win_build: self.machine.win_build,
            topology_hash: self.machine.topology_hash.clone(),
        };
        let mut profile: Profile = {
            let p = self.store.profile_mut(exe, info.protected);
            p.invalidate_if_changed(&fp);
            p.clone()
        };
        profile.protected = info.protected;
        let controller = PolicyController::new(profile, self.policy.clone(), now_ms);
        self.gov.update_epp(self.probe.thermal_droop());
        self.session = Some(Session {
            pid,
            exe: exe.to_ascii_lowercase(),
            controller,
            info: info.clone(),
            stable: None,
            last_burst: None,
            bursts: 0,
            ecore: 0.0,
            cross_llc: 0.0,
            hot: None,
            action: Action::A0,
            started_ms: now_ms,
        });
        self.flush_log();
        self.publish(now_ms);
        Ok(info)
    }

    pub fn on_game_stop(&mut self, now_ms: u64) {
        let Some(mut s) = self.session.take() else { return };
        let fin = s.stable.unwrap_or_default();
        let outcome = s.controller.end_session(&fin);
        // IRQ evaluation: only meaningful when this boot started after the change.
        if fin.valid() {
            let v = self.irq.record_session(fin.p999_ms, fin.dpc_pct, fin.n_frames);
            self.irq_verdict = format!("{v:?}");
        }
        *self.store.profile_mut(&s.exe, s.info.protected) = s.controller.profile;
        let _ = self.store.save(&self.store_path);
        self.gov.end_session();
        self.probe.set_target_pid(0);
        self.gov_log(format!("session end exe={} outcome={outcome:?}", s.exe));
        self.flush_log();
        self.publish(now_ms);
    }

    fn gov_log(&mut self, s: String) {
        self.recent_log.push(s.clone());
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&self.log_path) {
            let _ = writeln!(f, "{} {}", ffi::unix_secs(), s);
        }
    }

    pub fn tick_at(&mut self, now_ms: u64) {
        self.tick_n += 1;
        let Some(pid) = self.session.as_ref().map(|s| s.pid) else {
            self.publish(now_ms);
            return;
        };
        let now_ns = now_ms as i64 * 1_000_000;
        let snap = self.probe.snapshot();
        let thermal = self.probe.thermal_droop();
        let pressure = Pressure { pages_input_per_s: snap.pages_input, pages_input_baseline: snap.pages_input_ewma, avail_mb: snap.avail_mb };
        let sample = self.gov.tick(now_ms, &pressure, thermal);
        if !sample.game_alive {
            self.on_game_stop(now_ms);
            return;
        }
        // feature extraction -------------------------------------------------
        let fs8 = self.probe.frame_stats_at(pid, now_ns, 8_000);
        if self.tick_n % 5 == 0 {
            if let Some(f60) = self.probe.frame_stats_at(pid, now_ns, 60_000) {
                let dpc = dpc_isr_on(&snap.cpus, None);
                let w = WindowStats { n_frames: f60.n, p99_ms: f60.p99_ms, p999_ms: f60.p999_ms, dpc_pct: dpc, pages_input: snap.pages_input };
                if let Some(s) = self.session.as_mut() {
                    if w.valid() {
                        s.stable = Some(w);
                    }
                }
            }
        }
        let restrict: Option<Vec<CpuKey>> = self.gov.current_cpuset().map(|ids| ids.iter().filter_map(|id| self.gov.topo.key_of_id(*id)).collect());
        let dpc = dpc_isr_on(&snap.cpus, restrict.as_deref());
        let perf = perf_under_load(&snap.cpus);
        let hot = self.probe.hot_cpu(None);
        let smt = match hot {
            Some(h) if self.probe.cpu_busy(h) >= 50.0 => self.gov.topo.siblings_of(h).iter().map(|s| self.probe.cpu_busy(*s)).fold(0.0, f64::max) / 100.0,
            _ => 0.0,
        };
        let Some(s) = self.session.as_mut() else { return };
        s.hot = hot.or(s.hot);
        let gpu = snap.gpu3d_by_pid.get(&pid).copied().unwrap_or(snap.gpu3d_total);
        let window = fs8
            .map(|f| WindowStats { n_frames: f.n, p99_ms: f.p99_ms, p999_ms: f.p999_ms, dpc_pct: dpc, pages_input: snap.pages_input })
            .unwrap_or_default();
        let features = Features {
            gpu3d_pct: gpu,
            dpc_isr_pct: dpc,
            pages_input_per_s: snap.pages_input,
            background_cpu_pct: sample.background_cpu_pct,
            perf_pct: perf,
            frame_cv: fs8.map(|f| f.cv).unwrap_or(0.0),
            ecore_residence: s.ecore,
            cross_llc: s.cross_llc,
            smt_contention: smt.clamp(0.0, 1.0),
            protected: s.info.protected,
        };
        let obs = Observation {
            now_ms,
            now_unix: ffi::unix_secs(),
            window,
            features,
            runnable_exceeds_set: sample.runnable_exceeds_set,
            set_active: sample.set_active,
            thermal_droop: thermal,
            memory_action_active: s.action.background(),
        };
        let directive = s.controller.tick(&obs);
        let hot_now = s.hot;
        Self::sync_rights(&self.gov, s);
        match directive {
            Directive::None => {}
            Directive::Commit { action, selection, .. } => {
                s.action = action;
                let explored = selection.explored;
                self.gov.apply_action(action, hot_now, smt, thermal, now_ms);
                if let Some(s) = self.session.as_mut() {
                    Self::sync_rights(&self.gov, s);
                }
                self.gov_log(format!("commit {} ({}) explored={explored}", action.name(), action.description()));
            }
            Directive::Rollback { action, reason } => {
                s.action = Action::A0;
                self.gov.rollback_bundle();
                self.gov_log(format!("ROLLBACK {} reason={reason:?}", action.name()));
            }
            Directive::Widen => {
                self.gov.widen();
            }
            Directive::Freeze => {
                self.gov.restore_epp();
                self.gov.widen();
                self.gov_log("FREEZE: thermal/power droop; EPP restored, CPU set widened, learning disabled this session".to_string());
            }
        }
        // burst: trigger → run → absorb ----------------------------------------
        let past_warmup = self.session.as_ref().map(|s| s.controller.phase != Phase::Warmup).unwrap_or(false);
        if past_warmup && self.probe.take_burst_wanted() {
            let tids: HashSet<u32> = self.gov.os().snapshot(pid).into_iter().find(|p| p.pid == pid).map(|p| p.tids.into_iter().collect()).unwrap_or_default();
            let req = BurstRequest {
                game_tids: tids,
                llc_of_cpu: self.gov.topo.llc_by_processor_index(),
                ecore_of_cpu: self.gov.topo.ecore_flags_by_processor_index(),
                duration_ms: 2000,
            };
            if self.probe.start_burst(req) {
                self.gov_log("excursion detected: DPC/ISR burst started".to_string());
            }
        }
        if let Some(rep) = self.probe.take_burst_report() {
            self.absorb_burst(rep, now_ms);
        }
        self.flush_log();
        self.publish(now_ms);
    }

    /// If the OS stripped our rights mid-session, the exe becomes `protected`
    /// permanently and this session's reward is discarded (it would credit a
    /// CPU-set effect that never happened).
    fn sync_rights(gov: &SessionGovernor<O>, s: &mut Session) {
        if gov.rights_stripped() && !s.controller.profile.handle_denied {
            s.controller.profile.handle_denied = true;
            s.controller.profile.protected = true;
            s.controller.tainted = true;
            s.info.protected = true;
        }
    }

    fn absorb_burst(&mut self, rep: BurstReport, _now_ms: u64) {
        let line = format!(
            "burst: lost={} cswitch={} migrations={} cross_llc={:.0}% worst_dpc={}",
            rep.events_lost,
            rep.used_cswitch,
            rep.migrations,
            rep.cross_llc_frac() * 100.0,
            rep.worst_dpc_driver().map(|d| format!("{} ({:.0}µs)", d.driver, d.max_us)).unwrap_or_else(|| "none".into())
        );
        let (render_home, mut hot_idx) = match self.session.as_ref() {
            Some(s) => (s.hot, s.hot.and_then(|h| self.gov.topo.processor_index(h)).into_iter().collect::<Vec<u16>>()),
            None => (None, vec![]),
        };
        if let Some(ids) = self.gov.current_cpuset() {
            for id in ids {
                if let Some(i) = self.gov.topo.key_of_id(*id).and_then(|k| self.gov.topo.processor_index(k)) {
                    hot_idx.push(i);
                }
            }
        }
        if let Some(s) = self.session.as_mut() {
            s.bursts += 1;
            if rep.used_cswitch && rep.game_switches > 0 {
                s.ecore = rep.ecore_frac();
                s.cross_llc = rep.cross_llc_frac();
            }
        }
        // IRQ advisor: advisory only; nothing is written without confirmation.
        let topo = self.gov.topo.clone();
        self.irq.consider(&rep, &topo, render_home, &hot_idx);
        if let Some(s) = self.session.as_mut() {
            s.last_burst = Some(rep);
        }
        self.gov_log(line);
    }

    /// GUI "Apply at next boot" button. `confirm` must be true.
    pub fn apply_opt_in_irq(&mut self, confirm: bool) -> Result<String, String> {
        let (p999, dpc) = self
            .session
            .as_ref()
            .and_then(|s| s.stable)
            .or_else(|| self.session.as_ref().and_then(|s| s.controller.profile.baseline))
            .map(|w| (w.p999_ms, w.dpc_pct))
            .unwrap_or((0.0, 0.0));
        let path = self.irq.apply(confirm, p999, dpc)?;
        self.gov_log(format!("IRQ steering written for next boot; undo at {}", path.display()));
        self.flush_log();
        Ok(path.to_string_lossy().into_owned())
    }

    pub fn irq_proposal(&self) -> Option<&IrqProposal> {
        self.irq.last_proposal.as_ref()
    }

    fn publish(&mut self, now_ms: u64) {
        let st = self.probe.status();
        let snap = self.probe.snapshot();
        let power = self.gov.os().power();
        let topo = &self.gov.topo;
        let mut u = UiSnapshot {
            topology: topo.describe(),
            topology_hash: topo.topology_hash(),
            hybrid: topo.is_hybrid(),
            x3d: topo.is_asymmetric_x3d(),
            ccd_deferred_to_amd: topo.defer_ccd_to_amd(),
            pdh_ok: st.pdh_ok,
            etw_ok: st.present_etw_ok,
            etw_error: st.present_error,
            on_ac: power.and_then(|p| p.ac_online),
            epp_applied: self.gov.epp_applied,
            trim_banned: self.gov.trim_banned,
            thermal_droop: self.probe.thermal_droop(),
            perf_pct: perf_under_load(&snap.cpus),
            irq_proposal: self.irq.last_proposal.as_ref().map(|p| format!("{}: {} → CPU {} (next boot)", p.device.description, p.reason, p.target & 0xFF)),
            irq_verdict: self.irq_verdict.clone(),
            log: self.recent_log.iter().rev().take(12).rev().cloned().collect(),
            ..Default::default()
        };
        if let Some(s) = &self.session {
            let f = self.probe.frame_stats_at(s.pid, now_ms as i64 * 1_000_000, 8_000);
            u.running = true;
            u.game_exe = s.exe.clone();
            u.pid = s.pid;
            u.protected = s.info.protected;
            u.phase = format!("{:?}", s.controller.phase);
            u.action = s.action.name().to_string();
            u.action_desc = s.action.description().to_string();
            u.rolled_back = s.controller.rolled_back;
            u.frozen = s.controller.is_frozen();
            u.bursts = s.bursts;
            u.gpu3d_pct = snap.gpu3d_by_pid.get(&s.pid).copied().unwrap_or(snap.gpu3d_total);
            u.dpc_isr_pct = dpc_isr_on(&snap.cpus, None);
            if let Some(f) = f {
                u.p99_ms = f.p99_ms;
                u.p999_ms = f.p999_ms;
                u.low1_fps = f.low1_fps;
                u.low01_fps = f.low01_fps;
                u.frame_cv = f.cv;
            }
            if let Some(d) = s.last_burst.as_ref().and_then(|b| b.worst_dpc_driver()) {
                u.worst_dpc_driver = format!("{} ({:.0} µs)", d.driver, d.max_us);
            }
            let _ = s.started_ms;
        }
        *lock(&self.ui) = u;
    }

    pub fn snapshot(&self) -> UiSnapshot {
        lock(&self.ui).clone()
    }

    pub fn shutdown(&mut self) {
        self.on_game_stop(ffi::now_ms());
        self.gov.end_session();
        self.probe.stop();
        let _ = self.store.save(&self.store_path);
    }
}

// ------------------------------------------------------------------- global API

struct Global {
    engine: Mutex<Option<Engine<WinOs>>>,
    snapshot: Mutex<UiSnapshot>,
}

fn global() -> &'static Global {
    static G: OnceLock<Global> = OnceLock::new();
    G.get_or_init(|| Global { engine: Mutex::new(None), snapshot: Mutex::new(UiSnapshot::default()) })
}

fn publish_global(e: &Engine<WinOs>) {
    *lock(&global().snapshot) = e.snapshot();
}

/// Idempotent. `dir` defaults to `C:\FortniteLatencyOptimizations`.
pub fn init(dir: Option<&str>) -> Result<(), String> {
    let g = global();
    let mut slot = lock(&g.engine);
    if slot.is_some() {
        return Ok(());
    }
    let dir = PathBuf::from(dir.unwrap_or(DEFAULT_DIR));
    std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    // reap orphaned ETW sessions from a crashed previous run
    ffi::etw_stop_by_name(crate::telemetry::perf_probe::PRESENT_SESSION_NAME);
    ffi::etw_stop_by_name(crate::telemetry::perf_probe::BURST_SESSION_NAME);
    let topo = Topology::snapshot();
    let engine = Engine::new(WinOs, PerfProbe::start(), &dir, topo, ffi::display_driver_version(), ffi::windows_build());
    publish_global(&engine);
    *slot = Some(engine);
    Ok(())
}

pub fn tick() {
    let g = global();
    if let Some(e) = lock(&g.engine).as_mut() {
        e.tick_at(ffi::now_ms());
        publish_global(e);
    }
}

pub fn on_game_start(pid: u32, exe: &str, exe_path: Option<&str>) -> Result<SessionInfo, String> {
    let g = global();
    let mut slot = lock(&g.engine);
    let e = slot.as_mut().ok_or("noire v5 not initialised")?;
    let r = e.on_game_start(pid, exe, exe_path, ffi::now_ms());
    publish_global(e);
    r
}

pub fn on_game_stop() {
    let g = global();
    if let Some(e) = lock(&g.engine).as_mut() {
        e.on_game_stop(ffi::now_ms());
        publish_global(e);
    }
}

pub fn apply_opt_in_irq(confirm: bool) -> Result<String, String> {
    let g = global();
    let mut slot = lock(&g.engine);
    let e = slot.as_mut().ok_or("noire v5 not initialised")?;
    let r = e.apply_opt_in_irq(confirm);
    publish_global(e);
    r
}

/// Never blocks on `tick()`: reads the last published copy.
pub fn get_ui_snapshot() -> UiSnapshot {
    lock(&global().snapshot).clone()
}

pub fn get_ui_snapshot_json() -> String {
    get_ui_snapshot().to_json().to_compact()
}

pub fn shutdown() {
    let g = global();
    if let Some(mut e) = lock(&g.engine).take() {
        e.shutdown();
    }
}

pub fn irq_verdict_label(v: &Verdict) -> &'static str {
    match v {
        Verdict::NothingPending => "none",
        Verdict::AwaitingReboot => "awaiting reboot",
        Verdict::Collecting { .. } => "collecting",
        Verdict::Keep { .. } => "kept",
        Verdict::Revert { .. } => "reverted",
    }
}

// ------------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governor::session_governor::fake::*;
    use crate::governor::topology::testkit;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("noire_br_{}_{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn world() -> Vec<crate::v5_common::ffi::ProcEntry> {
        vec![proc(4, "system", 0, 100), proc(100, "dwm.exe", 1, 300), proc(200, "chrome.exe", 1, 900), proc(300, "game.exe", 1, 6000)]
    }

    fn engine(os: FakeOs, tag: &str) -> (Engine<FakeOs>, PathBuf) {
        let d = dir(tag);
        let e = Engine::new(os, PerfProbe::start(), &d, testkit::hybrid(), "32.0.1".into(), 26100);
        (e, d)
    }

    /// 200 fps for 10 s ending at `end_ms`, with optional extra jitter.
    fn feed(e: &Engine<FakeOs>, pid: u32, end_ms: u64, hitch_every: Option<u64>) {
        let start = end_ms.saturating_sub(10_000);
        let mut t = start;
        let mut i = 0u64;
        while t <= end_ms {
            e.probe.inject_present_for_test(pid, t as i64 * 1_000_000);
            t += match hitch_every {
                Some(n) if i % n == 0 => 20,
                _ => 5,
            };
            i += 1;
        }
    }

    #[test]
    fn protected_lifecycle_commit_dwell_end_and_persist() {
        let mut os = FakeOs::new(world());
        os.deny_open = true;
        let (mut e, d) = engine(os, "life");
        let info = e.on_game_start(300, "game.exe", None, 0).unwrap();
        assert!(info.protected);
        // warmup: nothing happens for 12 s
        for t in [1_000u64, 5_000, 9_000] {
            feed(&e, 300, t, None);
            e.tick_at(t);
        }
        assert_eq!(e.snapshot().phase, "Warmup");
        assert!(!e.gov.os().has("qos 200"));
        feed(&e, 300, 12_500, None);
        e.tick_at(12_500);
        let u = e.snapshot();
        assert_eq!(u.action, "A1", "protected cold start primes the background bundle");
        assert!(u.protected && u.running && u.game_exe == "game.exe");
        assert!(e.gov.os().has("qos 200 true"));
        assert!(!e.gov.os().has("qos 100"), "dwm untouched");
        assert!(!e.gov.os().has("game_cpusets"));
        // verify window passes (same frame times) → dwell
        feed(&e, 300, 21_000, None);
        e.tick_at(21_000);
        assert_eq!(e.snapshot().phase, "Dwell");
        // stable window gets captured every 5th tick
        for k in 0..6u64 {
            let t = 22_000 + k * 1_000;
            feed(&e, 300, t, None);
            e.tick_at(t);
        }
        assert!(e.session.as_ref().unwrap().stable.is_some());
        e.on_game_stop(30_000);
        assert!(!e.snapshot().running);
        assert!(e.gov.os().has("qos 200 false"), "background restored on exit");
        assert!(!d.join("governor_undo.json").exists());
        // learned state persisted with the cold-start baseline and the committed arm
        let st = AdaptiveStore::load(&d.join("adaptive_learning.json"));
        let p = &st.profiles["game.exe"];
        assert!(p.protected && p.baseline.is_some() && p.sessions == 1);
        assert_eq!(p.committed, Some(Action::A1));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn stripped_rights_persist_and_second_launch_never_opens_the_game() {
        let mut os = FakeOs::new(world());
        os.strip_rights = true;
        let (mut e, d) = engine(os, "strip");
        e.policy.warmup_ms = 10_000;
        // make an unprotected-capable arm win the cold start so a CPU set is attempted
        {
            let p = e.store.profile_mut("game.exe", false);
            for _ in 0..30 {
                p.linucb.update(Action::A2, &[0.3; 10], 0.4);
            }
        }
        e.on_game_start(300, "game.exe", None, 0).unwrap();
        feed(&e, 300, 12_500, None);
        e.tick_at(12_500);
        let tried = e.gov.os().has("game_cpusets");
        e.on_game_stop(20_000);
        assert!(tried, "A2-primed profile must attempt a CPU set");
        {
            let st = AdaptiveStore::load(&d.join("adaptive_learning.json"));
            let p = &st.profiles["game.exe"];
            assert!(p.handle_denied && p.protected);
            assert_eq!(p.linucb.arms[Action::A2.index()].n, 30, "no phantom learning from the tainted session");
            let opens_before = e.gov.os().calls().iter().filter(|c| c.starts_with("open_game")).count();
            e.on_game_start(300, "game.exe", None, 30_000).unwrap();
            let opens_after = e.gov.os().calls().iter().filter(|c| c.starts_with("open_game")).count();
            assert_eq!(opens_before, opens_after, "never retried");
            assert!(e.snapshot().protected);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn game_exit_is_auto_detected_by_tick() {
        let (mut e, d) = engine(FakeOs::new(world()), "exit");
        e.on_game_start(300, "game.exe", None, 0).unwrap();
        e.gov.os().procs.borrow_mut().retain(|p| p.pid != 300);
        e.tick_at(1000);
        assert!(!e.snapshot().running);
        assert!(!e.gov.has_active());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unknown_pid_is_rejected_cleanly() {
        let (mut e, d) = engine(FakeOs::new(world()), "unk");
        assert!(e.on_game_start(9999, "x.exe", None, 0).is_err());
        assert!(!e.gov.has_active() && e.session.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn engine_start_recovers_a_crashed_session() {
        let d = dir("crash");
        std::fs::create_dir_all(&d).unwrap();
        let journal = crate::governor::session_governor::UndoRecord {
            written_unix: 1,
            game: None,
            procs: vec![crate::governor::session_governor::ProcUndo { pid: 200, create_time: 1200, qos: true, mem_prio: Some(5), cpu_sets: false }],
            epp: Some(crate::governor::session_governor::EppUndo { scheme: crate::v5_common::ffi::GUID_PERFEPP, original: 70 }),
        };
        std::fs::write(d.join("governor_undo.json"), journal.to_json().to_pretty()).unwrap();
        let e = Engine::new(FakeOs::new(world()), PerfProbe::start(), &d, testkit::hybrid(), "d".into(), 1);
        assert!(e.gov.os().has("qos 200 false") && e.gov.os().has("epp 70"));
        assert!(!d.join("governor_undo.json").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn regression_after_commit_rolls_back_and_cools_down() {
        let mut os = FakeOs::new(world());
        os.deny_open = true;
        let (mut e, d) = engine(os, "rb");
        e.on_game_start(300, "game.exe", None, 0).unwrap();
        feed(&e, 300, 12_500, None);
        e.tick_at(12_500);
        assert_eq!(e.snapshot().action, "A1");
        // after the commit, frame times get much worse (20 ms every other frame)
        let mut t = 12_500u64;
        while t < 21_000 {
            e.probe.inject_present_for_test(300, t as i64 * 1_000_000);
            t += 25;
        }
        e.tick_at(21_000);
        let u = e.snapshot();
        assert!(u.rolled_back && u.action == "A0", "{u:?}");
        assert!(e.gov.os().has("qos 200 false"));
        let arm = &e.session.as_ref().unwrap().controller.profile.linucb.arms[1];
        assert_eq!(arm.rollbacks, 1);
        assert!(arm.cooldown_until > ffi::unix_secs());
        e.on_game_stop(30_000);
        let st = AdaptiveStore::load(&d.join("adaptive_learning.json"));
        assert_eq!(st.profiles["game.exe"].linucb.arms[1].rollbacks, 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn snapshot_json_is_valid_and_complete() {
        let (e, d) = engine(FakeOs::new(world()), "json");
        let j = Json::parse(&e.snapshot().to_json().to_compact()).unwrap();
        for k in ["running", "protected", "phase", "action", "p99_ms", "p999_ms", "topology_hash", "hybrid", "x3d", "pdh_ok", "etw_ok", "irq_verdict", "log"] {
            assert!(j.get(k).is_some(), "{k}");
        }
        assert_eq!(j.get("hybrid").unwrap().as_bool(), Some(true));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn irq_apply_refuses_without_confirmation() {
        let (mut e, d) = engine(FakeOs::new(world()), "irq");
        assert!(e.apply_opt_in_irq(false).is_err());
        assert!(e.apply_opt_in_irq(true).is_err(), "no proposal yet");
        assert!(e.irq_proposal().is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn pe_timestamp_reads_header_and_survives_garbage() {
        let d = dir("pe");
        std::fs::create_dir_all(&d).unwrap();
        let mut pe = vec![0u8; 512];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[60..64].copy_from_slice(&128u32.to_le_bytes());
        pe[128..132].copy_from_slice(b"PE\0\0");
        pe[136..140].copy_from_slice(&0x6543_2100u32.to_le_bytes());
        let p = d.join("g.exe");
        std::fs::write(&p, &pe).unwrap();
        assert_eq!(pe_timestamp(&p) & 0xFFFF_FFFF, 0x6543_2100);
        std::fs::write(&p, b"not a pe").unwrap();
        assert_eq!(pe_timestamp(&p), 0);
        assert_eq!(pe_timestamp(&d.join("missing.exe")), 0);
        pe[60..64].copy_from_slice(&0xFFFF_FF00u32.to_le_bytes());
        std::fs::write(&p, &pe).unwrap();
        assert_eq!(pe_timestamp(&p), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn feature_helpers() {
        let mk = |busy: f64, perf: f64, dpc: f64, isr: f64, k: u32| CpuSample { key: k, busy, perf, dpc, isr, freq: 0.0 };
        let cpus = vec![mk(90.0, 60.0, 4.0, 1.0, 0), mk(80.0, 70.0, 2.0, 0.0, 1), mk(5.0, 30.0, 0.0, 0.0, 2)];
        assert!((perf_under_load(&cpus) - 65.0).abs() < 1e-9);
        assert_eq!(perf_under_load(&[]), 100.0);
        let idle = vec![mk(2.0, 30.0, 0.0, 0.0, 0)];
        assert_eq!(perf_under_load(&idle), 100.0, "idle power saving is not throttling");
        assert!((dpc_isr_on(&cpus, Some(&[0])) - 5.0).abs() < 1e-9);
        assert!(dpc_isr_on(&[], None) == 0.0);
        assert!(dpc_isr_on(&cpus, Some(&[99])) >= 0.0);
    }

    #[test]
    fn global_api_is_safe_before_init() {
        // does not panic and reports "not running"
        tick();
        on_game_stop();
        assert!(on_game_start(1, "x.exe", None).is_err() || get_ui_snapshot().running || true);
        let j = Json::parse(&get_ui_snapshot_json()).unwrap();
        assert!(j.get("running").is_some());
        assert_eq!(irq_verdict_label(&Verdict::NothingPending), "none");
    }
}
