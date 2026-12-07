//! Telemetry: the cheap, always-on diagnosis path and the 1–3 s burst path.
//!
//! Always-on (target < 0.5 % of a core)
//! * PDH at 5 Hz via `PdhAddEnglishCounterW` (locale independent). Wildcard
//!   instances (`(*)`) are re-expanded by PDH on every collect so `GPU Engine`
//!   instances that appear mid-session are seen. GPU/disk counters run at 1 Hz.
//! * Present-path ETW: `Microsoft-Windows-DxgKrnl` (Base|DxgKrnl|Present
//!   keywords — **never** Performance/Diagnostic) + `Microsoft-Windows-DXGI`.
//!   Events are matched by TDH *name* (cached per `(provider, id, version)`, so TDH
//!   runs once per distinct event shape), and attributed with
//!   `EventHeader.ProcessId` — no `OpenProcess` needed.
//!
//! Burst (event-driven, 1–3 s, torn down afterwards)
//! * System-logger-mode session (not the NT Kernel Logger, so a user's WPR/xperf
//!   session is not displaced) with DPC | INTERRUPT [| CSWITCH].
//! * DPC/ISR routine pointers are mapped to drivers via `EnumDeviceDrivers`.
//! * CSWITCH is reduced in-consumer to migration/LLC-crossing counters for the
//!   game's threads only; nothing is retained.
//! * `EventsLost` adaptive fallback: widen buffers once, then drop CSWITCH.

use crate::governor::topology::CpuKey;
use crate::v5_common::ffi::{self, EtwConsumer, EtwSession, EventRecord, Guid, PdhCounter, PdhQuery, TdhNames};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic in a callback must never wedge telemetry forever.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub const PRESENT_SESSION_NAME: &str = "NoirePresentTrace";
pub const BURST_SESSION_NAME: &str = "NoireBurstTrace";

// =============================================================== frame statistics

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct FrameStats {
    pub n: u32,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    /// 1 % low expressed as an interval
    pub p99_ms: f64,
    /// 0.1 % low expressed as an interval
    pub p999_ms: f64,
    pub cv: f64,
    pub low1_fps: f64,
    pub low01_fps: f64,
}

/// Nearest-rank percentile on an ascending slice.
pub fn percentile(sorted: &[f32], p: f64) -> f32 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = (p * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

pub fn compute_stats(intervals: &[f32]) -> Option<FrameStats> {
    if intervals.len() < 2 {
        return None;
    }
    let mut v: Vec<f32> = intervals.iter().copied().filter(|x| x.is_finite() && *x > 0.0).collect();
    if v.len() < 2 {
        return None;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = v.len() as f64;
    let mean = v.iter().map(|x| *x as f64).sum::<f64>() / n;
    let var = v.iter().map(|x| (*x as f64 - mean).powi(2)).sum::<f64>() / n;
    let p99 = percentile(&v, 0.99) as f64;
    let p999 = percentile(&v, 0.999) as f64;
    Some(FrameStats {
        n: v.len() as u32,
        mean_ms: mean,
        p50_ms: percentile(&v, 0.5) as f64,
        p95_ms: percentile(&v, 0.95) as f64,
        p99_ms: p99,
        p999_ms: p999,
        cv: if mean > 0.0 { var.sqrt() / mean } else { 0.0 },
        low1_fps: if p99 > 0.0 { 1000.0 / p99 } else { 0.0 },
        low01_fps: if p999 > 0.0 { 1000.0 / p999 } else { 0.0 },
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Src {
    Dxgi,
    DxgKrnl,
}

struct PidFrames {
    last_ts_ns: Option<i64>,
    src: Src,
    ring: VecDeque<(i64, f32)>,
    last_seen_ns: i64,
    total: u64,
}

const RING_CAP: usize = 8192;
const MAX_PIDS: usize = 64;
/// Intervals above this are pauses (alt-tab, loading), not frames.
const MAX_INTERVAL_MS: f64 = 2000.0;

#[derive(Default)]
pub struct FrameTracker {
    pids: HashMap<u32, PidFrames>,
}

impl FrameTracker {
    /// First source seen for a pid wins, so DXGI + DxgKrnl never double count.
    pub fn push_present(&mut self, pid: u32, ts_ns: i64, src: Src) {
        if pid == 0 {
            return;
        }
        if !self.pids.contains_key(&pid) && self.pids.len() >= MAX_PIDS {
            let victim = self.pids.iter().min_by_key(|(_, p)| p.last_seen_ns).map(|(k, _)| *k);
            if let Some(k) = victim {
                self.pids.remove(&k);
            }
        }
        let e = self.pids.entry(pid).or_insert_with(|| PidFrames { last_ts_ns: None, src, ring: VecDeque::new(), last_seen_ns: ts_ns, total: 0 });
        if e.src != src {
            return;
        }
        e.last_seen_ns = ts_ns;
        e.total += 1;
        if let Some(prev) = e.last_ts_ns {
            let ms = (ts_ns - prev) as f64 / 1e6;
            if ms > 0.0 && ms <= MAX_INTERVAL_MS {
                if e.ring.len() >= RING_CAP {
                    e.ring.pop_front();
                }
                e.ring.push_back((ts_ns, ms as f32));
            }
        }
        e.last_ts_ns = Some(ts_ns);
    }

    pub fn stats(&self, pid: u32, now_ns: i64, window_ms: u64) -> Option<FrameStats> {
        let e = self.pids.get(&pid)?;
        let cutoff = now_ns - (window_ms as i64) * 1_000_000;
        let v: Vec<f32> = e.ring.iter().filter(|(t, _)| *t >= cutoff).map(|(_, ms)| *ms).collect();
        compute_stats(&v)
    }

    pub fn total_presents(&self, pid: u32) -> u64 {
        self.pids.get(&pid).map(|p| p.total).unwrap_or(0)
    }

    /// The pid presenting the most frames in the last 2 s (game auto-discovery).
    pub fn busiest_pid(&self, now_ns: i64, exclude: &[u32]) -> Option<u32> {
        let cutoff = now_ns - 2_000_000_000;
        self.pids
            .iter()
            .filter(|(k, _)| !exclude.contains(k))
            .map(|(k, p)| (*k, p.ring.iter().filter(|(t, _)| *t >= cutoff).count()))
            .filter(|(_, c)| *c >= 20)
            .max_by_key(|(_, c)| *c)
            .map(|(k, _)| k)
    }

    pub fn prune_idle(&mut self, now_ns: i64) {
        self.pids.retain(|_, p| now_ns - p.last_seen_ns < 15_000_000_000);
    }
}

// ============================================================== excursion detector

/// Triggers a burst when ≥ 3 hitches (interval > max(2.5× running median, 25 ms))
/// land within 2 s; 30 s cooldown between bursts.
pub struct ExcursionDetector {
    median_ewma: f64,
    samples: u32,
    hitches: VecDeque<u64>,
    last_burst_ms: Option<u64>,
    pub cooldown_ms: u64,
}

impl Default for ExcursionDetector {
    fn default() -> Self {
        ExcursionDetector { median_ewma: 0.0, samples: 0, hitches: VecDeque::new(), last_burst_ms: None, cooldown_ms: 30_000 }
    }
}

impl ExcursionDetector {
    pub fn observe(&mut self, now_ms: u64, interval_ms: f64) -> bool {
        if !interval_ms.is_finite() || interval_ms <= 0.0 || interval_ms > MAX_INTERVAL_MS {
            return false;
        }
        let thresh = (2.5 * self.median_ewma).max(25.0);
        let hitch = self.samples >= 60 && interval_ms > thresh;
        if !hitch {
            self.median_ewma = if self.samples == 0 { interval_ms } else { self.median_ewma + 0.02 * (interval_ms - self.median_ewma) };
            self.samples = self.samples.saturating_add(1);
            return false;
        }
        self.hitches.push_back(now_ms);
        while self.hitches.front().is_some_and(|t| now_ms.saturating_sub(*t) > 2000) {
            self.hitches.pop_front();
        }
        if self.hitches.len() >= 3 && self.last_burst_ms.is_none_or(|l| now_ms.saturating_sub(l) >= self.cooldown_ms) {
            self.last_burst_ms = Some(now_ms);
            self.hitches.clear();
            return true;
        }
        false
    }
}

// ================================================================ present-path ETW

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Present,
    Flip,
    IndependentFlip,
    MmioFlip,
    VsyncDpc,
    QueuePacket,
}

fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase()
}

/// Name-based classification. Ids move between Windows builds; names do not.
pub fn classify(n: &TdhNames) -> Option<Kind> {
    let key = if !n.event.is_empty() { &n.event } else { &n.task };
    let k = norm(key);
    let t = norm(&n.task);
    if k.contains("mmioflip") || t.contains("mmioflip") {
        return Some(Kind::MmioFlip);
    }
    if k.contains("independentflip") || t.contains("independentflip") {
        return Some(Kind::IndependentFlip);
    }
    if k.starts_with("vsyncdpc") || t.starts_with("vsyncdpc") {
        return Some(Kind::VsyncDpc);
    }
    if k.starts_with("queuepacket") || t.starts_with("queuepacket") {
        return Some(Kind::QueuePacket);
    }
    if k == "flip" || t == "flip" || k.starts_with("flipinfo") {
        return Some(Kind::Flip);
    }
    // "Present", "PresentStart", "PresentInfo" — but NOT PresentHistory*, PresentComplete…
    if matches!(k.as_str(), "present" | "presentstart" | "presentinfo") || (t == "present" && k.is_empty()) {
        return Some(Kind::Present);
    }
    None
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PresentCounters {
    pub presents: u64,
    pub flips: u64,
    pub independent_flips: u64,
    pub mmio_flips: u64,
    pub vsync_dpcs: u64,
    pub queue_packets: u64,
}

#[derive(Default)]
struct PresentState {
    frames: FrameTracker,
    excursion: ExcursionDetector,
    counters: PresentCounters,
    cache: HashMap<(u32, u16, u8), Option<Kind>>,
    scratch: Vec<u8>,
    target_pid: u32,
}

pub struct PresentCtx {
    state: Mutex<PresentState>,
    burst_wanted: AtomicBool,
    events: AtomicU64,
}

#[derive(Clone, Copy, Debug)]
pub struct EventMeta {
    pub provider: Guid,
    pub id: u16,
    pub version: u8,
    pub opcode: u8,
    pub pid: u32,
    pub ts_ns: i64,
}

impl PresentCtx {
    pub fn new() -> PresentCtx {
        PresentCtx { state: Mutex::new(PresentState::default()), burst_wanted: AtomicBool::new(false), events: AtomicU64::new(0) }
    }

    /// Pure core of the ETW callback; `tdh` is only invoked on a cache miss.
    pub fn handle_event(&self, m: &EventMeta, tdh: &mut dyn FnMut(&mut Vec<u8>) -> Option<TdhNames>) {
        self.events.fetch_add(1, Ordering::Relaxed);
        let mut st = lock(&self.state);
        let key = (m.provider.data1, m.id, m.version);
        let kind = match st.cache.get(&key) {
            Some(k) => *k,
            None => {
                let mut scratch = std::mem::take(&mut st.scratch);
                let k = tdh(&mut scratch).as_ref().and_then(classify);
                st.scratch = scratch;
                if st.cache.len() < 4096 {
                    st.cache.insert(key, k);
                }
                k
            }
        };
        let Some(kind) = kind else { return };
        let opcode_start_or_info = m.opcode <= 1; // 0 = Info, 1 = Start; 2 = Stop is ignored
        match kind {
            Kind::Present if opcode_start_or_info => {
                st.counters.presents += 1;
                let src = if m.provider == ffi::GUID_DXGI { Src::Dxgi } else { Src::DxgKrnl };
                let before = st.frames.pids.get(&m.pid).and_then(|p| p.last_ts_ns);
                st.frames.push_present(m.pid, m.ts_ns, src);
                let is_target = st.target_pid == 0 || st.target_pid == m.pid;
                if let (Some(prev), true) = (before, is_target) {
                    let ms = (m.ts_ns - prev) as f64 / 1e6;
                    let now_ms = (m.ts_ns / 1_000_000).max(0) as u64;
                    if st.excursion.observe(now_ms, ms) {
                        self.burst_wanted.store(true, Ordering::Release);
                    }
                }
            }
            Kind::Flip => st.counters.flips += 1,
            Kind::IndependentFlip => st.counters.independent_flips += 1,
            Kind::MmioFlip => st.counters.mmio_flips += 1,
            Kind::VsyncDpc => st.counters.vsync_dpcs += 1,
            Kind::QueuePacket if m.opcode == 1 => st.counters.queue_packets += 1,
            _ => {}
        }
    }
}

impl Default for PresentCtx {
    fn default() -> Self {
        Self::new()
    }
}

fn ticks_to_ns(ticks: i64) -> i64 {
    let f = ffi::qpc_freq().max(1) as i128;
    ((ticks as i128 * 1_000_000_000) / f) as i64
}

unsafe extern "system" fn present_cb(rec: *mut EventRecord) {
    // A panic must never unwind into ETW's C frames.
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if rec.is_null() {
            return;
        }
        let r = &*rec;
        if r.user_context.is_null() {
            return;
        }
        let ctx = &*(r.user_context as *const PresentCtx);
        let h = &r.header;
        let meta = EventMeta {
            provider: h.provider_id,
            id: h.event_descriptor.id,
            version: h.event_descriptor.version,
            opcode: h.event_descriptor.opcode,
            pid: h.process_id,
            ts_ns: ticks_to_ns(h.timestamp),
        };
        ctx.handle_event(&meta, &mut |scratch| ffi::tdh_event_names(r, scratch));
    }));
}

/// Real-time DxgKrnl+DXGI session and its consumer thread. Drop = full teardown.
pub struct PresentTrace {
    session: Option<EtwSession>,
    consumer: Option<EtwConsumer>,
    thread: Option<JoinHandle<()>>,
    _ctx: Arc<PresentCtx>,
}

impl PresentTrace {
    pub fn start(ctx: Arc<PresentCtx>) -> Result<PresentTrace, u32> {
        let session = EtwSession::start(PRESENT_SESSION_NAME, ffi::GUID_NOIRE_PRESENT_SESSION, false, 0, 64, 4, 16)?;
        // Keyword set excludes Performance (0x4000…) and Diagnostic (0x8000…).
        let e = session.enable_provider(&ffi::GUID_DXGKRNL, ffi::TRACE_LEVEL_INFORMATION, ffi::DXGKRNL_KEYWORDS);
        if e != 0 {
            return Err(e);
        }
        // DXGI: keyword 0 on a manifest provider = all keywords; level 4 keeps it light.
        let _ = session.enable_provider(&ffi::GUID_DXGI, ffi::TRACE_LEVEL_INFORMATION, 0);
        // SAFETY: `ctx` is kept alive by this struct until after the consumer is
        // closed and its thread joined (see Drop); `present_cb` never unwinds.
        let consumer = unsafe { EtwConsumer::open(PRESENT_SESSION_NAME, Arc::as_ptr(&ctx) as *mut c_void, present_cb)? };
        let handle = consumer.handle();
        let thread = std::thread::Builder::new().name("noire-etw-present".into()).spawn(move || {
            let _ = ffi::etw_process_trace(handle);
        });
        let thread = thread.map_err(|_| ffi::ERROR_INVALID_PARAMETER)?;
        Ok(PresentTrace { session: Some(session), consumer: Some(consumer), thread: Some(thread), _ctx: ctx })
    }

    pub fn events_lost(&mut self) -> u32 {
        self.session.as_mut().map(|s| s.query_stats().events_lost).unwrap_or(0)
    }
}

impl Drop for PresentTrace {
    fn drop(&mut self) {
        // order matters: stop session → ProcessTrace returns → join → close → free ctx
        if let Some(s) = self.session.as_mut() {
            s.stop();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Some(c) = self.consumer.as_mut() {
            c.close();
        }
    }
}

// ========================================================================= burst

pub const DPC_LIMIT_US: f64 = 100.0;
pub const ISR_LIMIT_US: f64 = 25.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BurstPlan {
    pub cswitch: bool,
    pub buffer_kb: u32,
    pub min_buffers: u32,
    pub max_buffers: u32,
    pub duration_ms: u64,
}

/// `EventsLost` adaptation: lost>0 ⇒ widen buffers once; still lost ⇒ drop CSWITCH.
#[derive(Clone, Copy, Debug, Default)]
pub struct BurstPolicy {
    pub widened: bool,
    pub cswitch_dropped: bool,
}

impl BurstPolicy {
    pub fn plan(&self, duration_ms: u64) -> BurstPlan {
        let (kb, min_b, max_b) = if self.widened { (1024, 16, 64) } else { (256, 8, 32) };
        BurstPlan { cswitch: !self.cswitch_dropped, buffer_kb: kb, min_buffers: min_b, max_buffers: max_b, duration_ms: duration_ms.clamp(1000, 3000) }
    }
    pub fn after(&mut self, events_lost: u32) {
        if events_lost == 0 {
            return;
        }
        if !self.widened {
            self.widened = true;
        } else {
            self.cswitch_dropped = true;
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct BurstRequest {
    pub game_tids: HashSet<u32>,
    /// LLC index per global processor index (ETW `ProcessorIndex`)
    pub llc_of_cpu: Vec<u8>,
    /// true for processors of the lowest EfficiencyClass on hybrid parts
    pub ecore_of_cpu: Vec<bool>,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DriverStat {
    pub driver: String,
    pub count: u64,
    pub total_us: f64,
    pub max_us: f64,
    pub over_limit: u64,
    /// over-limit events per processor index
    pub over_by_cpu: BTreeMap<u16, u32>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BurstReport {
    pub duration_ms: u64,
    pub events_lost: u32,
    pub used_cswitch: bool,
    pub dpc: Vec<DriverStat>,
    pub isr: Vec<DriverStat>,
    pub dpc_us_by_cpu: Vec<f64>,
    pub switches: u64,
    pub game_switches: u64,
    pub migrations: u64,
    pub cross_llc: u64,
    pub ecore_switches: u64,
}

impl BurstReport {
    pub fn cross_llc_frac(&self) -> f64 {
        if self.game_switches == 0 {
            0.0
        } else {
            (self.cross_llc as f64 / self.game_switches as f64).clamp(0.0, 1.0)
        }
    }
    pub fn ecore_frac(&self) -> f64 {
        if self.game_switches == 0 {
            0.0
        } else {
            (self.ecore_switches as f64 / self.game_switches as f64).clamp(0.0, 1.0)
        }
    }
    /// Name of the worst DPC offender over the limit, e.g. `nvlddmkm.sys`.
    pub fn worst_dpc_driver(&self) -> Option<&DriverStat> {
        self.dpc.iter().filter(|d| d.over_limit > 0).max_by(|a, b| a.max_us.partial_cmp(&b.max_us).unwrap_or(std::cmp::Ordering::Equal))
    }
}

#[derive(Default, Clone)]
struct RoutineAgg {
    count: u64,
    total_ticks: u64,
    max_ticks: u64,
    over: u64,
    over_by_cpu: BTreeMap<u16, u32>,
}

/// Burst reducer. Everything is aggregated on arrival; no event is retained.
pub struct BurstState {
    req: BurstRequest,
    freq: i64,
    use_cswitch: bool,
    dpc: HashMap<u64, RoutineAgg>,
    isr: HashMap<u64, RoutineAgg>,
    dpc_ticks_by_cpu: Vec<u64>,
    last_pos: HashMap<u32, (u16, u8)>,
    pub switches: u64,
    pub game_switches: u64,
    pub migrations: u64,
    pub cross_llc: u64,
    pub ecore_switches: u64,
}

const MAX_ROUTINES: usize = 4096;
const MAX_CPUS: usize = 1024;

impl BurstState {
    pub fn new(req: BurstRequest, freq: i64, use_cswitch: bool) -> BurstState {
        BurstState {
            req,
            freq: freq.max(1),
            use_cswitch,
            dpc: HashMap::new(),
            isr: HashMap::new(),
            dpc_ticks_by_cpu: vec![0; 64],
            last_pos: HashMap::new(),
            switches: 0,
            game_switches: 0,
            migrations: 0,
            cross_llc: 0,
            ecore_switches: 0,
        }
    }

    fn us(&self, ticks: u64) -> f64 {
        ticks as f64 * 1e6 / self.freq as f64
    }

    /// `ts` and the payload's `InitialTime` are both QPC ticks (session ClientContext=1).
    pub fn on_event(&mut self, provider: &Guid, opcode: u8, ts: i64, cpu: u16, payload: &[u8]) {
        if *provider == ffi::GUID_PERFINFO {
            let kind = match opcode {
                66 | 68 | 69 => 0, // DPC, ThreadedDPC, TimerDPC
                67 => 1,           // ISR
                _ => return,
            };
            let (Some(init), Some(routine)) = (ffi::rd_u64(payload, 0), ffi::rd_u64(payload, 8)) else { return };
            let dur = ts.saturating_sub(init as i64);
            // Negative or > 1 s durations mean a clock-domain mismatch: discard, don't poison stats.
            if dur < 0 || dur as f64 > self.freq as f64 {
                return;
            }
            let dur = dur as u64;
            let limit_ticks = (if kind == 0 { DPC_LIMIT_US } else { ISR_LIMIT_US } * self.freq as f64 / 1e6) as u64;
            let map = if kind == 0 { &mut self.dpc } else { &mut self.isr };
            if !map.contains_key(&routine) && map.len() >= MAX_ROUTINES {
                return;
            }
            let a = map.entry(routine).or_default();
            a.count += 1;
            a.total_ticks += dur;
            a.max_ticks = a.max_ticks.max(dur);
            if dur > limit_ticks {
                a.over += 1;
                if a.over_by_cpu.len() < 128 || a.over_by_cpu.contains_key(&cpu) {
                    *a.over_by_cpu.entry(cpu).or_default() += 1;
                }
            }
            if kind == 0 && (cpu as usize) < MAX_CPUS {
                if self.dpc_ticks_by_cpu.len() <= cpu as usize {
                    self.dpc_ticks_by_cpu.resize(cpu as usize + 1, 0);
                }
                self.dpc_ticks_by_cpu[cpu as usize] += dur;
            }
        } else if *provider == ffi::GUID_THREAD && opcode == 36 && self.use_cswitch {
            let Some(new_tid) = ffi::rd_u32(payload, 0) else { return };
            self.switches += 1;
            if !self.req.game_tids.contains(&new_tid) {
                return;
            }
            self.game_switches += 1;
            let llc = self.req.llc_of_cpu.get(cpu as usize).copied().unwrap_or(0);
            if self.req.ecore_of_cpu.get(cpu as usize).copied().unwrap_or(false) {
                self.ecore_switches += 1;
            }
            if self.last_pos.len() < 65_536 || self.last_pos.contains_key(&new_tid) {
                if let Some((pc, pl)) = self.last_pos.insert(new_tid, (cpu, llc)) {
                    if pc != cpu {
                        self.migrations += 1;
                        if pl != llc {
                            self.cross_llc += 1;
                        }
                    }
                }
            }
        }
    }

    fn reduce(map: &HashMap<u64, RoutineAgg>, modules: &[(u64, String)], us: &dyn Fn(u64) -> f64) -> Vec<DriverStat> {
        let mut by: BTreeMap<String, DriverStat> = BTreeMap::new();
        for (routine, a) in map {
            let name = driver_for(*routine, modules);
            let d = by.entry(name.clone()).or_insert_with(|| DriverStat { driver: name, ..Default::default() });
            d.count += a.count;
            d.total_us += us(a.total_ticks);
            d.max_us = d.max_us.max(us(a.max_ticks));
            d.over_limit += a.over;
            for (c, n) in &a.over_by_cpu {
                *d.over_by_cpu.entry(*c).or_default() += n;
            }
        }
        let mut v: Vec<DriverStat> = by.into_values().collect();
        v.sort_by(|a, b| b.total_us.partial_cmp(&a.total_us).unwrap_or(std::cmp::Ordering::Equal));
        v.truncate(8);
        v
    }

    pub fn finish(self, modules: &[(u64, String)], events_lost: u32) -> BurstReport {
        let freq = self.freq;
        let us = move |t: u64| t as f64 * 1e6 / freq as f64;
        BurstReport {
            duration_ms: self.req.duration_ms,
            events_lost,
            used_cswitch: self.use_cswitch,
            dpc: Self::reduce(&self.dpc, modules, &us),
            isr: Self::reduce(&self.isr, modules, &us),
            dpc_us_by_cpu: self.dpc_ticks_by_cpu.iter().map(|t| self.us(*t)).collect(),
            switches: self.switches,
            game_switches: self.game_switches,
            migrations: self.migrations,
            cross_llc: self.cross_llc,
            ecore_switches: self.ecore_switches,
        }
    }
}

/// Map a routine pointer to the kernel module with the greatest base ≤ routine
/// (modules sorted ascending by base). Routines > 64 MiB past a base are "unknown".
pub fn driver_for(routine: u64, modules: &[(u64, String)]) -> String {
    let idx = modules.partition_point(|(b, _)| *b <= routine);
    if idx == 0 {
        return "unknown".to_string();
    }
    let (base, name) = &modules[idx - 1];
    if routine - base < 64 * 1024 * 1024 {
        name.clone()
    } else {
        "unknown".to_string()
    }
}

struct BurstCtx {
    state: Mutex<BurstState>,
}

unsafe extern "system" fn burst_cb(rec: *mut EventRecord) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if rec.is_null() {
            return;
        }
        let r = &*rec;
        if r.user_context.is_null() {
            return;
        }
        let ctx = &*(r.user_context as *const BurstCtx);
        let h = &r.header;
        lock(&ctx.state).on_event(&h.provider_id, h.event_descriptor.opcode, h.timestamp, r.buffer_context.processor_index, r.payload());
    }));
}

/// Synchronous burst: start → collect `plan.duration_ms` → stop → report.
/// `cancel` aborts early (service shutdown).
pub fn run_burst(plan: BurstPlan, req: BurstRequest, cancel: &AtomicBool) -> Result<BurstReport, u32> {
    let mut flags = ffi::EVENT_TRACE_FLAG_DPC | ffi::EVENT_TRACE_FLAG_INTERRUPT;
    if plan.cswitch {
        flags |= ffi::EVENT_TRACE_FLAG_CSWITCH;
    }
    let modules = ffi::kernel_modules();
    let ctx = Arc::new(BurstCtx { state: Mutex::new(BurstState::new(BurstRequest { duration_ms: plan.duration_ms, ..req }, ffi::qpc_freq(), plan.cswitch)) });
    let mut session = EtwSession::start(BURST_SESSION_NAME, ffi::GUID_NOIRE_BURST_SESSION, true, flags, plan.buffer_kb, plan.min_buffers, plan.max_buffers)?;
    // SAFETY: ctx outlives the consumer: we stop the session, join the pump thread
    // and close the trace before `ctx` is dropped at the end of this function.
    let mut consumer = unsafe { EtwConsumer::open(BURST_SESSION_NAME, Arc::as_ptr(&ctx) as *mut c_void, burst_cb) }?;
    let handle = consumer.handle();
    let pump = std::thread::Builder::new().name("noire-etw-burst".into()).spawn(move || {
        let _ = ffi::etw_process_trace(handle);
    });
    let pump = match pump {
        Ok(p) => p,
        Err(_) => {
            session.stop();
            consumer.close();
            return Err(ffi::ERROR_INVALID_PARAMETER);
        }
    };
    let deadline = std::time::Instant::now() + Duration::from_millis(plan.duration_ms);
    while std::time::Instant::now() < deadline && !cancel.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(25));
    }
    let stats = session.stop();
    let _ = pump.join();
    consumer.close();
    let state = {
        let mut g = lock(&ctx.state);
        std::mem::replace(&mut *g, BurstState::new(BurstRequest::default(), 1, false))
    };
    Ok(state.finish(&modules, stats.events_lost.max(stats.real_time_buffers_lost)))
}

// ================================================================== PDH sampler

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CpuSample {
    pub key: CpuKey,
    pub busy: f64,
    pub dpc: f64,
    pub isr: f64,
    pub perf: f64,
    pub freq: f64,
}

#[derive(Clone, Debug, Default)]
pub struct PdhSnapshot {
    pub t_ms: u64,
    pub samples: u64,
    pub cpus: Vec<CpuSample>,
    pub gpu3d_total: f64,
    pub gpu3d_by_pid: HashMap<u32, f64>,
    pub pages_input: f64,
    pub pages_input_ewma: f64,
    pub page_reads: f64,
    pub avail_mb: f64,
    pub disk_read_s: f64,
    pub disk_queue: f64,
}

/// Instance `"g,i"` → cpu key. `_Total`, `0,_Total` and garbage → None.
pub fn parse_cpu_instance(name: &str) -> Option<CpuKey> {
    let (g, i) = name.split_once(',')?;
    let g: u16 = g.trim().parse().ok()?;
    let i: u8 = i.trim().parse().ok()?;
    Some(crate::governor::topology::cpu_key(g, i))
}

/// `pid_1234_luid_0x…_0x…_phys_0_eng_3_engtype_3D` → `(1234, "luid…eng_3", "3D")`.
pub fn parse_gpu_instance(name: &str) -> Option<(u32, String, String)> {
    let rest = name.strip_prefix("pid_")?;
    let (pid, rest) = rest.split_once('_')?;
    let pid: u32 = pid.parse().ok()?;
    let (engine, ty) = rest.rsplit_once("_engtype_")?;
    if engine.is_empty() || ty.is_empty() {
        return None;
    }
    Some((pid, engine.to_string(), ty.to_string()))
}

/// Reduce the GPU Engine array: per-pid 3D utilisation and the busiest 3D engine
/// (sum over pids of each engine, max over engines), all capped at 100.
pub fn reduce_gpu(items: &[(String, f64)]) -> (f64, HashMap<u32, f64>) {
    let mut by_pid: HashMap<u32, f64> = HashMap::new();
    let mut by_engine: HashMap<String, f64> = HashMap::new();
    for (name, v) in items {
        if let Some((pid, eng, ty)) = parse_gpu_instance(name) {
            if ty.eq_ignore_ascii_case("3D") {
                *by_pid.entry(pid).or_default() += *v;
                *by_engine.entry(eng).or_default() += *v;
            }
        }
    }
    for v in by_pid.values_mut() {
        *v = v.min(100.0);
    }
    let total = by_engine.values().copied().fold(0.0, f64::max).min(100.0);
    (total, by_pid)
}

/// Thermal/power droop sample: under real load, performance well below nominal.
/// `Some(true)` = drooping, `Some(false)` = fine, `None` = not loaded (no verdict).
pub fn droop_sample(cpus: &[CpuSample]) -> Option<bool> {
    let mut busy: Vec<&CpuSample> = cpus.iter().filter(|c| c.perf > 0.0).collect();
    if busy.is_empty() {
        return None;
    }
    busy.sort_by(|a, b| b.busy.partial_cmp(&a.busy).unwrap_or(std::cmp::Ordering::Equal));
    let top: Vec<&CpuSample> = busy.iter().take(8).copied().collect();
    let mean_busy = top.iter().map(|c| c.busy).sum::<f64>() / top.len() as f64;
    if mean_busy < 60.0 {
        return None;
    }
    let loaded: Vec<&CpuSample> = top.iter().filter(|c| c.busy >= 50.0).copied().collect();
    if loaded.is_empty() {
        return None;
    }
    let perf = loaded.iter().map(|c| c.perf).sum::<f64>() / loaded.len() as f64;
    Some(perf < 75.0)
}

struct PdhShared {
    snap: PdhSnapshot,
    busy_ewma: HashMap<CpuKey, f64>,
    droop_since_ms: Option<u64>,
}

fn sampler_loop(shared: Arc<Mutex<PdhShared>>, stop: Arc<AtomicBool>, ok: Arc<AtomicBool>) {
    let Ok(mut q) = PdhQuery::open() else { return };
    let add = |q: &mut PdhQuery, p: &str| -> Option<PdhCounter> { q.add_counter(p).ok() };
    let c_busy = add(&mut q, "\\Processor Information(*)\\% Processor Time");
    let c_dpc = add(&mut q, "\\Processor Information(*)\\% DPC Time");
    let c_isr = add(&mut q, "\\Processor Information(*)\\% Interrupt Time");
    let c_perf = add(&mut q, "\\Processor Information(*)\\% Processor Performance");
    let c_freq = add(&mut q, "\\Processor Information(*)\\Processor Frequency");
    let c_gpu = add(&mut q, "\\GPU Engine(*)\\Utilization Percentage");
    let c_pin = add(&mut q, "\\Memory\\Pages Input/sec");
    let c_prd = add(&mut q, "\\Memory\\Page Reads/sec");
    let c_avail = add(&mut q, "\\Memory\\Available MBytes");
    let c_dsk = add(&mut q, "\\PhysicalDisk(_Total)\\Avg. Disk sec/Read");
    let c_dq = add(&mut q, "\\PhysicalDisk(_Total)\\Current Disk Queue Length");
    if c_busy.is_none() && c_pin.is_none() {
        return; // PDH unusable (counters disabled / corrupt perf registry)
    }
    ok.store(true, Ordering::Release);
    let mut tick: u64 = 0;
    let mut slow = (0.0, HashMap::new(), 0.0, 0.0); // gpu_total, gpu_by_pid, disk_s, disk_q
    while !stop.load(Ordering::Acquire) {
        if q.collect() && tick > 0 {
            let mut per: BTreeMap<CpuKey, CpuSample> = BTreeMap::new();
            let mut fill = |q: &mut PdhQuery, c: Option<PdhCounter>, f: &mut dyn FnMut(&mut CpuSample, f64)| {
                if let Some(c) = c {
                    for (name, v) in q.array(c) {
                        if let Some(k) = parse_cpu_instance(&name) {
                            f(per.entry(k).or_insert(CpuSample { key: k, ..Default::default() }), v);
                        }
                    }
                }
            };
            fill(&mut q, c_busy, &mut |s, v| s.busy = v);
            fill(&mut q, c_dpc, &mut |s, v| s.dpc = v);
            fill(&mut q, c_isr, &mut |s, v| s.isr = v);
            fill(&mut q, c_perf, &mut |s, v| s.perf = v);
            fill(&mut q, c_freq, &mut |s, v| s.freq = v);
            let cpus: Vec<CpuSample> = per.into_values().collect();
            if tick % 5 == 0 {
                if let Some(c) = c_gpu {
                    let (t, by) = reduce_gpu(&q.array(c));
                    slow.0 = t;
                    slow.1 = by;
                }
                slow.2 = c_dsk.and_then(|c| q.value(c)).unwrap_or(0.0);
                slow.3 = c_dq.and_then(|c| q.value(c)).unwrap_or(0.0);
            }
            let pin = c_pin.and_then(|c| q.value(c)).unwrap_or(0.0);
            let prd = c_prd.and_then(|c| q.value(c)).unwrap_or(0.0);
            let avail = c_avail.and_then(|c| q.value(c)).unwrap_or(0.0);
            let now = ffi::now_ms();
            let droop = droop_sample(&cpus);
            let mut g = lock(&shared);
            for c in &cpus {
                let e = g.busy_ewma.entry(c.key).or_insert(c.busy);
                *e += 0.05 * (c.busy - *e);
            }
            g.droop_since_ms = match (droop, g.droop_since_ms) {
                (Some(true), None) => Some(now),
                (Some(true), s) => s,
                (Some(false), _) => None,
                (None, s) => s, // unloaded sample: no verdict, keep state
            };
            let prev_ewma = g.snap.pages_input_ewma;
            g.snap = PdhSnapshot {
                t_ms: now,
                samples: tick,
                cpus,
                gpu3d_total: slow.0,
                gpu3d_by_pid: slow.1.clone(),
                pages_input: pin,
                pages_input_ewma: if prev_ewma == 0.0 { pin } else { prev_ewma + 0.01 * (pin - prev_ewma) },
                page_reads: prd,
                avail_mb: avail,
                disk_read_s: slow.2,
                disk_queue: slow.3,
            };
        }
        tick += 1;
        for _ in 0..4 {
            if stop.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

// =================================================================== PerfProbe

#[derive(Clone, Debug, Default)]
pub struct ProbeStatus {
    pub pdh_ok: bool,
    pub present_etw_ok: bool,
    pub present_error: u32,
    pub present_events: u64,
    pub burst_running: bool,
    pub burst_policy_widened: bool,
    pub burst_cswitch_dropped: bool,
    pub counters: PresentCounters,
}

pub struct PerfProbe {
    stop: Arc<AtomicBool>,
    pdh: Arc<Mutex<PdhShared>>,
    pdh_ok: Arc<AtomicBool>,
    pdh_thread: Option<JoinHandle<()>>,
    present: Option<PresentTrace>,
    present_error: u32,
    ctx: Arc<PresentCtx>,
    burst_running: Arc<AtomicBool>,
    last_burst: Arc<Mutex<Option<BurstReport>>>,
    policy: Arc<Mutex<BurstPolicy>>,
    burst_thread: Mutex<Option<JoinHandle<()>>>,
}

impl PerfProbe {
    /// Never fails: a sensor that cannot start is reported in `status()` and the
    /// governor degrades to observe-only for that dimension.
    pub fn start() -> PerfProbe {
        let stop = Arc::new(AtomicBool::new(false));
        let pdh = Arc::new(Mutex::new(PdhShared { snap: PdhSnapshot::default(), busy_ewma: HashMap::new(), droop_since_ms: None }));
        let pdh_ok = Arc::new(AtomicBool::new(false));
        let t = {
            let (s, st, ok) = (pdh.clone(), stop.clone(), pdh_ok.clone());
            std::thread::Builder::new().name("noire-pdh".into()).spawn(move || sampler_loop(s, st, ok)).ok()
        };
        let ctx = Arc::new(PresentCtx::new());
        let (present, err) = match PresentTrace::start(ctx.clone()) {
            Ok(p) => (Some(p), 0),
            Err(e) => (None, e),
        };
        PerfProbe {
            stop,
            pdh,
            pdh_ok,
            pdh_thread: t,
            present,
            present_error: err,
            ctx,
            burst_running: Arc::new(AtomicBool::new(false)),
            last_burst: Arc::new(Mutex::new(None)),
            policy: Arc::new(Mutex::new(BurstPolicy::default())),
            burst_thread: Mutex::new(None),
        }
    }

    pub fn status(&self) -> ProbeStatus {
        let p = *lock(&self.policy);
        ProbeStatus {
            pdh_ok: self.pdh_ok.load(Ordering::Acquire),
            present_etw_ok: self.present.is_some(),
            present_error: self.present_error,
            present_events: self.ctx.events.load(Ordering::Relaxed),
            burst_running: self.burst_running.load(Ordering::Acquire),
            burst_policy_widened: p.widened,
            burst_cswitch_dropped: p.cswitch_dropped,
            counters: lock(&self.ctx.state).counters,
        }
    }

    pub fn set_target_pid(&self, pid: u32) {
        lock(&self.ctx.state).target_pid = pid;
    }

    pub fn frame_stats(&self, pid: u32, window_ms: u64) -> Option<FrameStats> {
        let now = ticks_to_ns(ffi::qpc());
        lock(&self.ctx.state).frames.stats(pid, now, window_ms)
    }

    /// Same as `frame_stats` with an explicit clock (ns on the QPC timeline).
    pub fn frame_stats_at(&self, pid: u32, now_ns: i64, window_ms: u64) -> Option<FrameStats> {
        lock(&self.ctx.state).frames.stats(pid, now_ns, window_ms)
    }

    #[cfg(test)]
    pub(crate) fn inject_present_for_test(&self, pid: u32, ts_ns: i64) {
        lock(&self.ctx.state).frames.push_present(pid, ts_ns, Src::DxgKrnl);
    }

    pub fn busiest_present_pid(&self, exclude: &[u32]) -> Option<u32> {
        let now = ticks_to_ns(ffi::qpc());
        lock(&self.ctx.state).frames.busiest_pid(now, exclude)
    }

    pub fn snapshot(&self) -> PdhSnapshot {
        lock(&self.pdh).snap.clone()
    }

    /// Hot logical processor by smoothed (≈4 s) utilisation, optionally restricted.
    pub fn hot_cpu(&self, restrict: Option<&[CpuKey]>) -> Option<CpuKey> {
        let g = lock(&self.pdh);
        g.busy_ewma
            .iter()
            .filter(|(k, _)| restrict.is_none_or(|r| r.contains(k)))
            .max_by(|a, b| a.1.partial_cmp(b.1).unwrap_or(std::cmp::Ordering::Equal))
            .filter(|(_, v)| **v >= 20.0)
            .map(|(k, _)| *k)
    }

    pub fn cpu_busy(&self, key: CpuKey) -> f64 {
        lock(&self.pdh).busy_ewma.get(&key).copied().unwrap_or(0.0)
    }

    /// True after ≥ 5 s of sustained performance droop under load.
    pub fn thermal_droop(&self) -> bool {
        lock(&self.pdh).droop_since_ms.is_some_and(|s| ffi::now_ms().saturating_sub(s) >= 5_000)
    }

    /// Consume the "excursion happened" flag.
    pub fn take_burst_wanted(&self) -> bool {
        self.ctx.burst_wanted.swap(false, Ordering::AcqRel)
    }

    pub fn start_burst(&self, req: BurstRequest) -> bool {
        if self.burst_running.swap(true, Ordering::AcqRel) {
            return false;
        }
        let plan = lock(&self.policy).plan(if req.duration_ms == 0 { 2000 } else { req.duration_ms });
        let (running, out, policy, stop) = (self.burst_running.clone(), self.last_burst.clone(), self.policy.clone(), self.stop.clone());
        let h = std::thread::Builder::new().name("noire-burst".into()).spawn(move || {
            let r = catch_unwind(AssertUnwindSafe(|| run_burst(plan, req, &stop)));
            if let Ok(Ok(rep)) = r {
                lock(&policy).after(rep.events_lost);
                *lock(&out) = Some(rep);
            }
            running.store(false, Ordering::Release);
        });
        match h {
            Ok(h) => {
                if let Some(old) = lock(&self.burst_thread).replace(h) {
                    let _ = old.join();
                }
                true
            }
            Err(_) => {
                self.burst_running.store(false, Ordering::Release);
                false
            }
        }
    }

    pub fn take_burst_report(&self) -> Option<BurstReport> {
        lock(&self.last_burst).take()
    }

    pub fn reset_burst_policy(&self) {
        *lock(&self.policy) = BurstPolicy::default();
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.present = None; // Drop → session stop, join, close
        if let Some(t) = self.pdh_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = lock(&self.burst_thread).take() {
            let _ = t.join();
        }
    }
}

impl Drop for PerfProbe {
    fn drop(&mut self) {
        self.stop();
    }
}

// ======================================================================== tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governor::topology::cpu_key;

    const MS: i64 = 1_000_000;

    fn names(task: &str, opcode: &str, event: &str) -> TdhNames {
        TdhNames { task: task.into(), opcode: opcode.into(), event: event.into() }
    }

    #[test]
    fn percentile_nearest_rank() {
        let v: Vec<f32> = (1..=100).map(|x| x as f32).collect();
        assert_eq!(percentile(&v, 0.99), 99.0);
        assert_eq!(percentile(&v, 0.5), 50.0);
        assert_eq!(percentile(&v, 1.0), 100.0);
        assert_eq!(percentile(&v, 0.0), 1.0);
        assert_eq!(percentile(&[], 0.9), 0.0);
        assert_eq!(percentile(&[7.0], 0.999), 7.0);
    }

    #[test]
    fn stats_capture_hitches_not_averages() {
        let mut v = vec![5.0f32; 990];
        v.extend(vec![40.0f32; 10]); // 1 % hitches
        let s = compute_stats(&v).unwrap();
        assert!(s.mean_ms < 6.0);
        assert_eq!(s.p50_ms, 5.0);
        assert_eq!(s.p99_ms, 5.0, "exactly 1% hitches sits at the boundary");
        assert_eq!(s.p999_ms, 40.0);
        assert!(s.cv > 0.3);
        let mut w = vec![5.0f32; 980];
        w.extend(vec![40.0f32; 20]);
        let s = compute_stats(&w).unwrap();
        assert_eq!(s.p99_ms, 40.0);
        assert!((s.low1_fps - 25.0).abs() < 1e-9);
        assert!(compute_stats(&[1.0]).is_none());
        assert!(compute_stats(&[f32::NAN, -1.0, 0.0]).is_none());
    }

    #[test]
    fn tracker_first_source_wins_and_filters_pauses() {
        let mut t = FrameTracker::default();
        let mut ts = 0i64;
        for _ in 0..200 {
            t.push_present(10, ts, Src::Dxgi);
            t.push_present(10, ts + 100_000, Src::DxgKrnl); // duplicate source ignored
            ts += 5 * MS;
        }
        t.push_present(10, ts + 5000 * MS, Src::Dxgi); // 5 s pause: not a frame interval
        let s = t.stats(10, ts + 5000 * MS, 60_000).unwrap();
        assert_eq!(s.n, 199);
        assert!((s.p50_ms - 5.0).abs() < 1e-3 && s.p99_ms < 5.1);
        assert_eq!(t.total_presents(10), 201);
        assert!(t.stats(11, ts, 1000).is_none());
        t.push_present(0, 1, Src::Dxgi);
        assert!(t.stats(0, 1, 1000).is_none());
    }

    #[test]
    fn tracker_window_busiest_pid_and_bounds() {
        let mut t = FrameTracker::default();
        for i in 0..400i64 {
            t.push_present(1, i * 5 * MS, Src::DxgKrnl); // game 200 fps
            if i % 4 == 0 {
                t.push_present(2, i * 5 * MS, Src::DxgKrnl); // dwm-like 50 Hz
            }
        }
        let now = 400 * 5 * MS;
        assert_eq!(t.busiest_pid(now, &[]), Some(1));
        assert_eq!(t.busiest_pid(now, &[1]), Some(2));
        let s = t.stats(1, now, 1000).unwrap();
        assert!(s.n >= 195 && s.n <= 201, "{}", s.n);
        t.prune_idle(now + 60_000 * MS);
        assert!(t.stats(1, now, 1000).is_none());
        // pid table is bounded
        let mut b = FrameTracker::default();
        for pid in 1..500u32 {
            b.push_present(pid, pid as i64 * MS, Src::Dxgi);
        }
        assert!(b.pids.len() <= MAX_PIDS);
    }

    #[test]
    fn excursion_detector_fires_on_cluster_and_respects_cooldown() {
        let mut d = ExcursionDetector::default();
        let mut now = 0u64;
        for _ in 0..200 {
            now += 5;
            assert!(!d.observe(now, 5.0));
        }
        assert!(!d.observe(now + 40, 60.0));
        assert!(!d.observe(now + 400, 60.0));
        assert!(d.observe(now + 800, 60.0), "3 hitches in 2 s");
        // cooldown: another cluster right away does not re-fire
        assert!(!d.observe(now + 1000, 60.0) && !d.observe(now + 1100, 60.0) && !d.observe(now + 1200, 60.0));
        // after cooldown it can fire again
        let later = now + 40_000;
        assert!(!d.observe(later, 60.0) && !d.observe(later + 100, 60.0));
        assert!(d.observe(later + 200, 60.0));
        // sparse hitches never fire; garbage is ignored
        let mut d = ExcursionDetector::default();
        for i in 0..100 {
            d.observe(i * 5, 5.0);
        }
        assert!(!d.observe(1000, 60.0) && !d.observe(4000, 60.0) && !d.observe(8000, 60.0));
        assert!(!d.observe(9000, f64::NAN) && !d.observe(9000, -3.0) && !d.observe(9000, 99999.0));
    }

    #[test]
    fn classification_is_by_name_not_id() {
        assert_eq!(classify(&names("Present", "win:Info", "")), Some(Kind::Present));
        assert_eq!(classify(&names("Present", "win:Start", "Present_Start")), Some(Kind::Present), "punctuation is normalised away");
        assert_eq!(classify(&names("Present", "win:Start", "PresentSomethingElse")), None, "unknown spellings are not guessed");
        assert_eq!(classify(&names("Present", "win:Start", "PresentStart")), Some(Kind::Present));
        assert_eq!(classify(&names("PresentHistory", "win:Start", "")), None);
        assert_eq!(classify(&names("PresentHistoryDetailed", "win:Info", "")), None);
        assert_eq!(classify(&names("Flip", "win:Info", "")), Some(Kind::Flip));
        assert_eq!(classify(&names("IndependentFlip", "win:Info", "")), Some(Kind::IndependentFlip));
        assert_eq!(classify(&names("MMIOFlipMultiPlaneOverlay3", "win:Info", "")), Some(Kind::MmioFlip));
        assert_eq!(classify(&names("VSyncDPC", "win:Info", "")), Some(Kind::VsyncDpc));
        assert_eq!(classify(&names("QueuePacket", "win:Start", "")), Some(Kind::QueuePacket));
        assert_eq!(classify(&names("Blit", "win:Info", "")), None);
        assert_eq!(classify(&TdhNames::default()), None);
    }

    fn meta(pid: u32, id: u16, ts_ms: i64, prov: Guid, opcode: u8) -> EventMeta {
        EventMeta { provider: prov, id, version: 0, opcode, pid, ts_ns: ts_ms * MS }
    }

    #[test]
    fn present_ctx_caches_tdh_attributes_by_pid_and_triggers_burst() {
        let ctx = PresentCtx::new();
        let tdh_calls = std::cell::Cell::new(0);
        let mut tdh = |_: &mut Vec<u8>| {
            tdh_calls.set(tdh_calls.get() + 1);
            Some(names("Present", "win:Info", ""))
        };
        for i in 0..300i64 {
            ctx.handle_event(&meta(77, 0xB8, i * 5, ffi::GUID_DXGKRNL, 0), &mut tdh);
        }
        assert_eq!(tdh_calls.get(), 1, "TDH runs once per (provider,id,version)");
        assert!(!ctx.burst_wanted.load(Ordering::Acquire));
        // other pid is tracked separately (header.ProcessId attribution)
        for i in 0..50i64 {
            ctx.handle_event(&meta(5, 0xB8, i * 16, ffi::GUID_DXGKRNL, 0), &mut tdh);
        }
        {
            let st = lock(&ctx.state);
            assert!(st.frames.stats(77, 300 * 5 * MS, 60_000).is_some());
            assert!(st.frames.stats(5, 50 * 16 * MS, 60_000).is_some());
        }
        // stop events (opcode 2) are not frames
        let before = lock(&ctx.state).counters.presents;
        ctx.handle_event(&meta(77, 0xB8, 1600, ffi::GUID_DXGKRNL, 2), &mut tdh);
        assert_eq!(lock(&ctx.state).counters.presents, before);
        // hitch cluster on the *target* pid triggers a burst
        ctx.state.lock().unwrap().target_pid = 77;
        let mut t = 1600i64;
        for _ in 0..3 {
            t += 100;
            ctx.handle_event(&meta(77, 0xB8, t, ffi::GUID_DXGKRNL, 0), &mut tdh);
        }
        assert!(ctx.burst_wanted.swap(false, Ordering::AcqRel));
        // unknown event ids are cached as None and never counted
        let mut tdh2 = |_: &mut Vec<u8>| Some(names("Blit", "x", ""));
        ctx.handle_event(&meta(77, 0x11, 1, ffi::GUID_DXGKRNL, 0), &mut tdh2);
        ctx.handle_event(&meta(77, 0x11, 2, ffi::GUID_DXGKRNL, 0), &mut |_| panic!("must be cached"));
        // TDH failure is also cached (no per-event syscall storm)
        ctx.handle_event(&meta(77, 0x12, 3, ffi::GUID_DXGKRNL, 0), &mut |_| None);
        ctx.handle_event(&meta(77, 0x12, 4, ffi::GUID_DXGKRNL, 0), &mut |_| panic!("must be cached"));
    }

    #[test]
    fn poisoned_lock_does_not_wedge_telemetry() {
        let ctx = Arc::new(PresentCtx::new());
        let c2 = ctx.clone();
        let _ = std::thread::spawn(move || {
            let _g = c2.state.lock().unwrap();
            panic!("boom");
        })
        .join();
        ctx.handle_event(&meta(1, 1, 1, ffi::GUID_DXGI, 1), &mut |_| Some(names("Present", "", "")));
        assert_eq!(lock(&ctx.state).counters.presents, 1);
    }

    fn dpc_payload(initial: u64, routine: u64) -> Vec<u8> {
        let mut p = initial.to_le_bytes().to_vec();
        p.extend_from_slice(&routine.to_le_bytes());
        p
    }
    fn cswitch_payload(new_tid: u32) -> Vec<u8> {
        let mut p = new_tid.to_le_bytes().to_vec();
        p.extend_from_slice(&[0u8; 20]);
        p
    }

    #[test]
    fn burst_state_attributes_dpc_isr_to_drivers_and_flags_overages() {
        let modules = vec![(0xFFFF_F800_1000_0000u64, "ndis.sys".to_string()), (0xFFFF_F800_2000_0000, "nvlddmkm.sys".to_string())];
        let mut b = BurstState::new(BurstRequest::default(), 10_000_000, true); // 10 MHz: 1 tick = 0.1 µs
        let nv = 0xFFFF_F800_2000_1234u64;
        let nd = 0xFFFF_F800_1000_0040u64;
        // nvidia DPC 300 µs on cpu 2; ndis DPC 20 µs on cpu 0; nvidia ISR 40 µs (> 25 µs)
        b.on_event(&ffi::GUID_PERFINFO, 66, 10_000_000 + 3000, 2, &dpc_payload(10_000_000, nv));
        b.on_event(&ffi::GUID_PERFINFO, 66, 20_000_000 + 200, 0, &dpc_payload(20_000_000, nd));
        b.on_event(&ffi::GUID_PERFINFO, 67, 30_000_000 + 400, 2, &dpc_payload(30_000_000, nv));
        // garbage: negative duration, > 1 s duration, short payload
        b.on_event(&ffi::GUID_PERFINFO, 66, 5, 1, &dpc_payload(1_000_000, nv));
        b.on_event(&ffi::GUID_PERFINFO, 66, 99_000_000_000, 1, &dpc_payload(1, nv));
        b.on_event(&ffi::GUID_PERFINFO, 66, 5, 1, &[1, 2, 3]);
        let r = b.finish(&modules, 0);
        assert_eq!(r.dpc[0].driver, "nvlddmkm.sys");
        assert!((r.dpc[0].max_us - 300.0).abs() < 1e-6);
        assert_eq!(r.dpc[0].over_limit, 1);
        assert_eq!(r.dpc[0].over_by_cpu.get(&2), Some(&1));
        assert_eq!(r.dpc[1].driver, "ndis.sys");
        assert_eq!(r.dpc[1].over_limit, 0);
        assert_eq!(r.isr[0].over_limit, 1);
        assert_eq!(r.worst_dpc_driver().unwrap().driver, "nvlddmkm.sys");
        assert!((r.dpc_us_by_cpu[2] - 300.0).abs() < 1e-6);
        assert_eq!(r.dpc.len(), 2);
    }

    #[test]
    fn burst_state_counts_game_migrations_and_cross_llc() {
        let req = BurstRequest {
            game_tids: [100u32, 101].into_iter().collect(),
            llc_of_cpu: (0..32).map(|c| (c / 16) as u8).collect(),
            ecore_of_cpu: (0..32).map(|c| c >= 24).collect(),
            duration_ms: 2000,
        };
        let mut b = BurstState::new(req, 10_000_000, true);
        let cs = |b: &mut BurstState, tid: u32, cpu: u16| b.on_event(&ffi::GUID_THREAD, 36, 0, cpu, &cswitch_payload(tid));
        cs(&mut b, 100, 2); // first sighting
        cs(&mut b, 100, 2); // same cpu
        cs(&mut b, 100, 4); // migrate within LLC0
        cs(&mut b, 100, 20); // migrate across LLC
        cs(&mut b, 101, 25); // first, on an E-core
        cs(&mut b, 999, 3); // foreign thread: not counted as game
        assert_eq!((b.switches, b.game_switches, b.migrations, b.cross_llc, b.ecore_switches), (6, 5, 2, 1, 1));
        let r = b.finish(&[], 0);
        assert!((r.cross_llc_frac() - 0.2).abs() < 1e-9 && (r.ecore_frac() - 0.2).abs() < 1e-9);
        assert_eq!(BurstReport::default().cross_llc_frac(), 0.0);
        // when CSWITCH was dropped, switch events are ignored entirely
        let mut b = BurstState::new(BurstRequest::default(), 10_000_000, false);
        cs(&mut b, 1, 1);
        assert_eq!(b.switches, 0);
        // wrong payload size never panics
        b.on_event(&ffi::GUID_THREAD, 36, 0, 0, &[]);
    }

    #[test]
    fn driver_mapping_bounds() {
        let m = vec![(1000u64, "a.sys".to_string()), (5000, "b.sys".to_string())];
        assert_eq!(driver_for(999, &m), "unknown");
        assert_eq!(driver_for(1000, &m), "a.sys");
        assert_eq!(driver_for(4999, &m), "a.sys");
        assert_eq!(driver_for(5000 + 10, &m), "b.sys");
        assert_eq!(driver_for(5000 + 65 * 1024 * 1024, &m), "unknown");
        assert_eq!(driver_for(1, &[]), "unknown");
    }

    #[test]
    fn events_lost_fallback_widens_once_then_drops_cswitch() {
        let mut p = BurstPolicy::default();
        let a = p.plan(2000);
        assert!(a.cswitch && a.buffer_kb == 256);
        p.after(0);
        assert!(!p.widened);
        p.after(17);
        let b = p.plan(2000);
        assert!(b.cswitch && b.buffer_kb == 1024 && p.widened);
        p.after(3);
        let c = p.plan(2000);
        assert!(!c.cswitch && p.cswitch_dropped);
        p.after(99);
        assert!(!p.plan(2000).cswitch);
        assert_eq!(p.plan(10).duration_ms, 1000);
        assert_eq!(p.plan(99_999).duration_ms, 3000);
    }

    #[test]
    fn pdh_instance_parsers() {
        assert_eq!(parse_cpu_instance("0,3"), Some(cpu_key(0, 3)));
        assert_eq!(parse_cpu_instance("1,17"), Some(cpu_key(1, 17)));
        for bad in ["_Total", "0,_Total", "x,1", "0,999", "", ","] {
            assert_eq!(parse_cpu_instance(bad), None, "{bad}");
        }
        let g = parse_gpu_instance("pid_1234_luid_0x00000000_0x0000B5A1_phys_0_eng_3_engtype_3D").unwrap();
        assert_eq!(g.0, 1234);
        assert_eq!(g.2, "3D");
        assert!(g.1.ends_with("eng_3"));
        assert!(parse_gpu_instance("garbage").is_none());
        assert!(parse_gpu_instance("pid_x_luid_engtype_3D").is_none());
        assert!(parse_gpu_instance("pid_5_luid_0_eng_0_engtype_").is_none());
    }

    #[test]
    fn gpu_reduction_filters_3d_and_caps() {
        let items: Vec<(String, f64)> = vec![
            ("pid_10_luid_0x0_0x1_phys_0_eng_0_engtype_3D".into(), 60.0),
            ("pid_11_luid_0x0_0x1_phys_0_eng_0_engtype_3D".into(), 25.0),
            ("pid_10_luid_0x0_0x1_phys_0_eng_1_engtype_Copy".into(), 90.0),
            ("pid_10_luid_0x0_0x1_phys_0_eng_5_engtype_VideoDecode".into(), 50.0),
            ("pid_10_luid_0x0_0x1_phys_0_eng_9_engtype_3D".into(), 70.0),
            ("junk".into(), 99.0),
        ];
        let (total, by_pid) = reduce_gpu(&items);
        assert_eq!(by_pid[&10], 100.0, "per-pid capped");
        assert_eq!(by_pid[&11], 25.0);
        assert!((total - 85.0).abs() < 1e-9, "busiest 3D engine = 60+25: {total}");
        assert_eq!(reduce_gpu(&[]).0, 0.0);
    }

    #[test]
    fn droop_detection_needs_load() {
        let mk = |busy: f64, perf: f64| CpuSample { key: 0, busy, perf, ..Default::default() };
        let idle: Vec<CpuSample> = (0..16).map(|_| mk(5.0, 40.0)).collect();
        assert_eq!(droop_sample(&idle), None, "low perf at idle is normal power saving");
        let hot_ok: Vec<CpuSample> = (0..16).map(|_| mk(90.0, 105.0)).collect();
        assert_eq!(droop_sample(&hot_ok), Some(false));
        let throttled: Vec<CpuSample> = (0..16).map(|_| mk(90.0, 60.0)).collect();
        assert_eq!(droop_sample(&throttled), Some(true));
        assert_eq!(droop_sample(&[]), None);
        // one busy core among idle ones: not a system-wide verdict
        let mut one = idle.clone();
        one[0] = mk(100.0, 50.0);
        assert_eq!(droop_sample(&one), None);
    }

    #[test]
    fn present_keyword_set_excludes_performance() {
        assert_eq!(ffi::DXGKRNL_KEYWORDS & ffi::DXGKRNL_KW_PERFORMANCE, 0);
        assert_ne!(ffi::DXGKRNL_KEYWORDS & ffi::DXGKRNL_KW_PRESENT, 0);
    }

    #[cfg(not(windows))]
    #[test]
    fn probe_starts_and_stops_cleanly_without_windows() {
        let mut p = PerfProbe::start();
        let s = p.status();
        assert!(!s.present_etw_ok && s.present_error != 0 && !s.pdh_ok);
        assert!(p.frame_stats(1, 1000).is_none());
        assert!(!p.take_burst_wanted() && !p.thermal_droop());
        assert!(p.hot_cpu(None).is_none());
        // the burst thread must clean up and report nothing on non-Windows
        assert!(p.start_burst(BurstRequest::default()));
        for _ in 0..100 {
            if !p.status().burst_running {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(p.take_burst_report().is_none());
        p.stop();
        p.stop();
    }
}
