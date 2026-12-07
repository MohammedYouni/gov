//! Opt-in, boot-scoped interrupt-affinity advisor.
//!
//! * Never part of the closed loop and never applied live: the registry policy
//!   is consumed by the PnP manager at device start (next device restart/boot).
//! * Proposes at most ONE device, only when a burst trace *names* a driver whose
//!   DPC/ISR overages are concentrated on CPU 0 or on the game's cores.
//!   (A single overage is a lead, not a hitch: ≥ 5 over-limit events required.)
//! * NVMe is excluded unless the trace itself proves `stornvme` is the offender.
//! * Writes `IrqPolicySpecifiedProcessors` (= 4) + `AssignmentSetOverride`
//!   (KAFFINITY, little-endian, one logical processor; its SMT sibling is left idle).
//! * Always generates a `.reg` undo in `…\Backups\` BEFORE touching the registry.
//! * Judges the next boot's 0.1 % low; reverts to the default policy if it did not improve.

use crate::governor::topology::{cpu_key, CpuKey, Topology};
use crate::telemetry::perf_probe::{BurstReport, DriverStat};
use crate::v5_common::ffi::{self, RegKey, HKEY_LOCAL_MACHINE};
use crate::v5_common::json::Json;
use std::path::{Path, PathBuf};

pub const IRQ_POLICY_SPECIFIED_PROCESSORS: u32 = 4;
pub const MIN_OVER_LIMIT_EVENTS: u64 = 5;
pub const NVME_PROOF_EVENTS: u64 = 20;
pub const CONCENTRATION: f64 = 0.6;
const KEEP_IMPROVEMENT: f64 = 0.03;
const SESSIONS_NEEDED: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceClass {
    Gpu,
    Usb,
    Network,
    Audio,
    Nvme,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PciDevice {
    /// e.g. `PCI\VEN_10DE&DEV_2684&SUBSYS_…&REV_A1\4&2a9f…&0&0019`
    pub instance_path: String,
    pub class: DeviceClass,
    pub description: String,
    pub service: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IrqProposal {
    pub device: PciDevice,
    pub target: CpuKey,
    pub mask: u64,
    pub driver: String,
    pub over_limit: u64,
    pub max_us: f64,
    pub hot_cpu_index: u16,
    pub reason: String,
}

// ------------------------------------------------------------------ classification

pub fn class_for_driver(driver: &str) -> DeviceClass {
    let d = driver.to_ascii_lowercase();
    if ["nvlddmkm", "amdkmdag", "amdkmdap", "igdkmd", "dxgkrnl", "nvlddmkm"].iter().any(|g| d.contains(g)) {
        DeviceClass::Gpu
    } else if ["usbxhci", "ucx01000", "usbport", "usbehci", "ucx"].iter().any(|g| d.contains(g)) {
        DeviceClass::Usb
    } else if d.contains("nvme") {
        DeviceClass::Nvme
    } else if ["ndis", "netwtw", "rt640", "rtnic", "e2f", "e1d", "e1r", "igc", "ixgb", "bcmwl", "mrvlpcie", "wdiwifi", "netwbw"].iter().any(|g| d.contains(g)) {
        DeviceClass::Network
    } else if ["portcls", "hdaudbus", "hdaudio", "rtkvhd", "usbaudio"].iter().any(|g| d.contains(g)) {
        DeviceClass::Audio
    } else {
        DeviceClass::Other
    }
}

pub fn classify_device(class_name: &str, service: &str, desc: &str) -> DeviceClass {
    let c = class_name.to_ascii_lowercase();
    let s = service.to_ascii_lowercase();
    let d = desc.to_ascii_lowercase();
    if s.contains("nvme") || d.contains("nvm express") || d.contains("nvme") {
        DeviceClass::Nvme
    } else if c == "display" {
        DeviceClass::Gpu
    } else if c == "usb" || s.starts_with("usb") || d.contains("xhci") {
        DeviceClass::Usb
    } else if c == "net" {
        DeviceClass::Network
    } else if c == "media" {
        DeviceClass::Audio
    } else {
        DeviceClass::Other
    }
}

/// `@oem42.inf,%dev%;NVIDIA GeForce RTX 4090` → `NVIDIA GeForce RTX 4090`.
pub fn clean_device_desc(raw: &str) -> String {
    raw.rsplit(';').next().unwrap_or(raw).trim().to_string()
}

/// The path ends up in a .reg file and a registry key name: allow only the
/// characters PnP instance ids actually use, so nothing can inject syntax.
pub fn valid_instance_path(p: &str) -> bool {
    let parts: Vec<&str> = p.split('\\').collect();
    parts.len() == 3
        && parts[0] == "PCI"
        && parts.iter().all(|c| !c.is_empty() && *c != "." && *c != "..")
        && p.len() < 260
        && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '&' | '_' | '\\' | '.' | '-' | '{' | '}'))
}

pub fn affinity_key_path(instance_path: &str) -> String {
    format!("SYSTEM\\CurrentControlSet\\Enum\\{instance_path}\\Device Parameters\\Interrupt Management\\Affinity Policy")
}

/// Registry enumeration of present PCI devices (no setupapi needed).
pub fn enumerate_pci_devices() -> Vec<PciDevice> {
    let mut out = Vec::new();
    let Ok(root) = RegKey::open(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Enum\\PCI", ffi::KEY_ENUMERATE_SUB_KEYS | ffi::KEY_QUERY_VALUE) else {
        return out;
    };
    for dev in root.subkeys().into_iter().take(512) {
        let Ok(dk) = RegKey::open(HKEY_LOCAL_MACHINE, &format!("SYSTEM\\CurrentControlSet\\Enum\\PCI\\{dev}"), ffi::KEY_ENUMERATE_SUB_KEYS | ffi::KEY_QUERY_VALUE) else { continue };
        for inst in dk.subkeys().into_iter().take(16) {
            let path = format!("PCI\\{dev}\\{inst}");
            if !valid_instance_path(&path) {
                continue;
            }
            let Ok(k) = RegKey::open(HKEY_LOCAL_MACHINE, &format!("SYSTEM\\CurrentControlSet\\Enum\\{path}"), ffi::KEY_QUERY_VALUE) else { continue };
            // present devices have a bound service/driver
            let service = k.query_string("Service").unwrap_or_default();
            if service.is_empty() {
                continue;
            }
            let desc = clean_device_desc(&k.query_string("DeviceDesc").unwrap_or_default());
            let class = classify_device(&k.query_string("Class").unwrap_or_default(), &service, &desc);
            out.push(PciDevice { instance_path: path, class, description: desc, service });
        }
    }
    out
}

// ---------------------------------------------------------------------- proposal

fn dominant_cpu(d: &DriverStat) -> Option<(u16, f64)> {
    let total: u32 = d.over_by_cpu.values().sum();
    if total == 0 {
        return None;
    }
    let (cpu, n) = d.over_by_cpu.iter().max_by_key(|(_, n)| **n)?;
    Some((*cpu, *n as f64 / total as f64))
}

/// Sacrificial core: a P-class (or non-V-Cache-CCD on dual-CCD X3D) physical core
/// that is neither CPU 0's core, the render home, nor the render home's sibling.
/// Returns the first logical processor of that core (its SMT sibling gets no mask bit).
pub fn choose_target(topo: &Topology, render_home: Option<CpuKey>) -> Option<CpuKey> {
    let mut avoid: Vec<CpuKey> = vec![cpu_key(0, 0)];
    avoid.extend(topo.siblings_of(cpu_key(0, 0)));
    if let Some(h) = render_home {
        avoid.push(h);
        avoid.extend(topo.siblings_of(h));
    }
    let avail = topo.available();
    let p = if topo.is_hybrid() { topo.p_class() } else { None };
    let v = topo.vcache_llc();
    let mut cores: Vec<_> = topo
        .physical_cores()
        .into_iter()
        .filter(|c| {
            let first = &topo.cpus[c.cpus[0]];
            c.group == 0
                && first.lp < 64
                && c.cpus.iter().all(|i| avail.iter().any(|a| a.id == topo.cpus[*i].id))
                && !c.cpus.iter().any(|i| avoid.contains(&topo.cpus[*i].key()))
                && p.is_none_or(|pc| first.eff == pc)
        })
        .collect();
    if let Some(vl) = v {
        // keep stacked-cache CCD clean for the game if the other CCD has candidates
        if cores.iter().any(|c| topo.cpus[c.cpus[0]].llc != vl) {
            cores.retain(|c| topo.cpus[c.cpus[0]].llc != vl);
        }
    }
    cores.sort_by_key(|c| std::cmp::Reverse((c.group, c.core)));
    let c = cores.first()?;
    c.cpus.iter().map(|i| topo.cpus[*i].key()).min()
}

/// Propose a single-device change, or `None` when the evidence is insufficient.
/// `hot_indices` = global processor indices of the render home / game set.
pub fn propose(burst: &BurstReport, topo: &Topology, devices: &[PciDevice], render_home: Option<CpuKey>, hot_indices: &[u16]) -> Option<IrqProposal> {
    let mut offenders: Vec<(&DriverStat, bool)> = burst.dpc.iter().map(|d| (d, false)).chain(burst.isr.iter().map(|d| (d, true))).collect();
    offenders.sort_by(|a, b| b.0.max_us.partial_cmp(&a.0.max_us).unwrap_or(std::cmp::Ordering::Equal));
    for (d, is_isr) in offenders {
        if d.over_limit < MIN_OVER_LIMIT_EVENTS {
            continue;
        }
        let Some((cpu, share)) = dominant_cpu(d) else { continue };
        if share < CONCENTRATION || !(cpu == 0 || hot_indices.contains(&cpu)) {
            continue;
        }
        let class = class_for_driver(&d.driver);
        if class == DeviceClass::Other {
            continue;
        }
        if class == DeviceClass::Nvme && d.over_limit < NVME_PROOF_EVENTS {
            continue; // NVMe is already spread; pinning it is a common regression
        }
        let Some(dev) = devices.iter().find(|x| x.class == class && valid_instance_path(&x.instance_path)) else { continue };
        let target = choose_target(topo, render_home)?;
        let mask = 1u64.checked_shl(target & 0xFF)?;
        return Some(IrqProposal {
            device: dev.clone(),
            target,
            mask,
            driver: d.driver.clone(),
            over_limit: d.over_limit,
            max_us: d.max_us,
            hot_cpu_index: cpu,
            reason: format!(
                "{} {} overran its {} limit {} times (max {:.0} µs), {:.0}% of them on CPU {}",
                d.driver,
                if is_isr { "ISR" } else { "DPC" },
                if is_isr { "25 µs" } else { "100 µs" },
                d.over_limit,
                d.max_us,
                share * 100.0,
                cpu
            ),
        });
    }
    None
}

// ------------------------------------------------------------------- .reg output

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExistingPolicy {
    pub key_exists: bool,
    pub device_policy: Option<u32>,
    pub assignment_set: Option<Vec<u8>>,
}

pub fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(",")
}

pub fn mask_bytes(mask: u64) -> [u8; 8] {
    mask.to_le_bytes()
}

pub fn generate_apply_reg(p: &IrqProposal) -> String {
    format!(
        "Windows Registry Editor Version 5.00\r\n\r\n; NOIRE v5.1 IRQ steering for {desc}\r\n; {reason}\r\n[HKEY_LOCAL_MACHINE\\{key}]\r\n\"DevicePolicy\"=dword:{pol:08x}\r\n\"AssignmentSetOverride\"=hex:{mask}\r\n",
        desc = p.device.description.replace(['\r', '\n'], " "),
        reason = p.reason.replace(['\r', '\n'], " "),
        key = affinity_key_path(&p.device.instance_path),
        pol = IRQ_POLICY_SPECIFIED_PROCESSORS,
        mask = hex_bytes(&mask_bytes(p.mask)),
    )
}

/// Exact inverse of the apply file. If the key did not exist before, the key is
/// deleted (`[-…]`); otherwise each value is restored or deleted (`"x"=-`).
pub fn generate_undo_reg(p: &IrqProposal, ex: &ExistingPolicy) -> String {
    let key = format!("HKEY_LOCAL_MACHINE\\{}", affinity_key_path(&p.device.instance_path));
    let mut s = String::from("Windows Registry Editor Version 5.00\r\n\r\n; NOIRE v5.1 UNDO — restores the previous interrupt affinity policy (takes effect at next device start/boot)\r\n");
    if !ex.key_exists {
        s.push_str(&format!("[-{key}]\r\n"));
        return s;
    }
    s.push_str(&format!("[{key}]\r\n"));
    match ex.device_policy {
        Some(v) => s.push_str(&format!("\"DevicePolicy\"=dword:{v:08x}\r\n")),
        None => s.push_str("\"DevicePolicy\"=-\r\n"),
    }
    match &ex.assignment_set {
        Some(b) => s.push_str(&format!("\"AssignmentSetOverride\"=hex:{}\r\n", hex_bytes(b))),
        None => s.push_str("\"AssignmentSetOverride\"=-\r\n"),
    }
    s
}

pub fn read_existing(instance_path: &str) -> ExistingPolicy {
    match RegKey::open(HKEY_LOCAL_MACHINE, &affinity_key_path(instance_path), ffi::KEY_QUERY_VALUE) {
        Ok(k) => ExistingPolicy {
            key_exists: true,
            device_policy: k.query_dword("DevicePolicy"),
            assignment_set: k.query_raw("AssignmentSetOverride").filter(|(t, _)| *t == ffi::REG_BINARY).map(|(_, b)| b),
        },
        Err(_) => ExistingPolicy::default(),
    }
}

// ------------------------------------------------------------------ state + eval

#[derive(Clone, Debug, PartialEq)]
pub struct IrqState {
    pub device_path: String,
    pub description: String,
    pub driver: String,
    pub applied_unix: u64,
    pub undo_reg_path: String,
    pub existing: ExistingPolicy,
    pub baseline_p999_ms: f64,
    pub baseline_dpc_pct: f64,
    pub samples_p999: Vec<f64>,
    pub samples_dpc: Vec<f64>,
    pub resolved: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Verdict {
    NothingPending,
    AwaitingReboot,
    Collecting { have: usize, need: usize },
    Keep { improvement: f64 },
    Revert { improvement: f64 },
}

impl IrqState {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("device_path", Json::from(self.device_path.as_str())),
            ("description", Json::from(self.description.as_str())),
            ("driver", Json::from(self.driver.as_str())),
            ("applied_unix", Json::from(self.applied_unix)),
            ("undo_reg_path", Json::from(self.undo_reg_path.as_str())),
            ("existing_key", Json::Bool(self.existing.key_exists)),
            ("existing_policy", self.existing.device_policy.map(Json::from).unwrap_or(Json::Null)),
            ("existing_set", self.existing.assignment_set.as_ref().map(|b| Json::from(hex_bytes(b))).unwrap_or(Json::Null)),
            ("baseline_p999_ms", Json::Num(self.baseline_p999_ms)),
            ("baseline_dpc_pct", Json::Num(self.baseline_dpc_pct)),
            ("samples_p999", Json::arr_f64(&self.samples_p999)),
            ("samples_dpc", Json::arr_f64(&self.samples_dpc)),
            ("resolved", self.resolved.as_deref().map(Json::from).unwrap_or(Json::Null)),
        ])
    }

    pub fn from_json(j: &Json) -> Option<IrqState> {
        let s = |k: &str| j.get(k).and_then(|v| v.as_str()).map(|x| x.to_string());
        let f = |k: &str| j.get(k).and_then(|v| v.as_f64()).filter(|v| v.is_finite());
        let device_path = s("device_path").filter(|p| valid_instance_path(p))?;
        let set = j.get("existing_set").and_then(|v| v.as_str()).and_then(|h| {
            let b: Option<Vec<u8>> = h.split(',').map(|x| u8::from_str_radix(x, 16).ok()).collect();
            b.filter(|b| !b.is_empty() && b.len() <= 64)
        });
        Some(IrqState {
            device_path,
            description: s("description").unwrap_or_default(),
            driver: s("driver").unwrap_or_default(),
            applied_unix: j.get("applied_unix").and_then(|v| v.as_u64())?,
            undo_reg_path: s("undo_reg_path").unwrap_or_default(),
            existing: ExistingPolicy {
                key_exists: j.get("existing_key").and_then(|v| v.as_bool()).unwrap_or(false),
                device_policy: j.get("existing_policy").and_then(|v| v.as_u64()).map(|v| v as u32),
                assignment_set: set,
            },
            baseline_p999_ms: f("baseline_p999_ms").unwrap_or(0.0),
            baseline_dpc_pct: f("baseline_dpc_pct").unwrap_or(0.0),
            samples_p999: j.get("samples_p999").and_then(|v| v.as_f64_vec()).unwrap_or_default(),
            samples_dpc: j.get("samples_dpc").and_then(|v| v.as_f64_vec()).unwrap_or_default(),
            resolved: s("resolved"),
        })
    }

    /// Feed one stable session window measured AFTER the reboot.
    pub fn record_session(&mut self, now_boot_unix: u64, p999_ms: f64, dpc_pct: f64, n_frames: u32) -> Verdict {
        let v = self.verdict(now_boot_unix);
        if matches!(v, Verdict::AwaitingReboot | Verdict::NothingPending) || self.resolved.is_some() {
            return v;
        }
        if n_frames >= 1000 && p999_ms.is_finite() && p999_ms > 0.0 && self.samples_p999.len() < 8 {
            self.samples_p999.push(p999_ms);
            self.samples_dpc.push(if dpc_pct.is_finite() { dpc_pct } else { 0.0 });
        }
        let v = self.verdict(now_boot_unix);
        match v {
            Verdict::Keep { .. } => self.resolved = Some("keep".into()),
            Verdict::Revert { .. } => self.resolved = Some("revert".into()),
            _ => {}
        }
        v
    }

    pub fn verdict(&self, now_boot_unix: u64) -> Verdict {
        // The change only takes effect at the first boot that started after applying.
        if now_boot_unix <= self.applied_unix + 5 {
            return Verdict::AwaitingReboot;
        }
        if self.samples_p999.len() < SESSIONS_NEEDED {
            return Verdict::Collecting { have: self.samples_p999.len(), need: SESSIONS_NEEDED };
        }
        let med = |v: &[f64]| {
            let mut s = v.to_vec();
            s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            s[s.len() / 2]
        };
        let p = med(&self.samples_p999);
        let d = med(&self.samples_dpc);
        let improvement = if self.baseline_p999_ms > 0.0 { (self.baseline_p999_ms - p) / self.baseline_p999_ms } else { 0.0 };
        let dpc_worse = d > self.baseline_dpc_pct + 1.0;
        if improvement >= KEEP_IMPROVEMENT && !dpc_worse {
            Verdict::Keep { improvement }
        } else {
            // "Default policy if the next session does not improve."
            Verdict::Revert { improvement }
        }
    }
}

// ----------------------------------------------------------------------- manager

pub struct IrqAdvisor {
    pub dir: PathBuf,
    pub state: Option<IrqState>,
    pub last_proposal: Option<IrqProposal>,
}

impl IrqAdvisor {
    pub fn new(dir: PathBuf) -> IrqAdvisor {
        let state = std::fs::read_to_string(dir.join("irq_state.json")).ok().and_then(|t| Json::parse(&t).ok()).and_then(|j| IrqState::from_json(&j));
        IrqAdvisor { dir, state, last_proposal: None }
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.dir.join("Backups")
    }

    fn save_state(&self) -> std::io::Result<()> {
        match &self.state {
            Some(s) => crate::governor::contextual_bandit::atomic_write(&self.dir.join("irq_state.json"), s.to_json().to_pretty().as_bytes()),
            None => {
                let _ = std::fs::remove_file(self.dir.join("irq_state.json"));
                Ok(())
            }
        }
    }

    pub fn consider(&mut self, burst: &BurstReport, topo: &Topology, render_home: Option<CpuKey>, hot_indices: &[u16]) -> Option<&IrqProposal> {
        // one change at a time: don't propose while a previous one is unresolved
        if self.state.as_ref().is_some_and(|s| s.resolved.is_none()) {
            return None;
        }
        let devices = enumerate_pci_devices();
        self.last_proposal = propose(burst, topo, &devices, render_home, hot_indices);
        self.last_proposal.as_ref()
    }

    /// Apply the pending proposal. `confirmed` must come from an explicit GUI
    /// confirmation; without it nothing is written. Order: undo `.reg` → apply
    /// `.reg` (for the record) → registry write → state file.
    pub fn apply(&mut self, confirmed: bool, baseline_p999_ms: f64, baseline_dpc_pct: f64) -> Result<PathBuf, String> {
        if !confirmed {
            return Err("IRQ steering requires explicit user confirmation".into());
        }
        let p = self.last_proposal.clone().ok_or("no pending IRQ proposal")?;
        if !valid_instance_path(&p.device.instance_path) {
            return Err("refusing: device instance path failed validation".into());
        }
        if self.state.as_ref().is_some_and(|s| s.resolved.is_none()) {
            return Err("a previous IRQ change is still being evaluated".into());
        }
        let existing = read_existing(&p.device.instance_path);
        std::fs::create_dir_all(self.backups_dir()).map_err(|e| format!("backup dir: {e}"))?;
        let stamp = ffi::unix_secs();
        let undo_path = self.backups_dir().join(format!("irq_undo_{stamp}.reg"));
        let apply_path = self.backups_dir().join(format!("irq_apply_{stamp}.reg"));
        write_reg(&undo_path, &generate_undo_reg(&p, &existing)).map_err(|e| format!("undo .reg: {e}"))?;
        write_reg(&apply_path, &generate_apply_reg(&p)).map_err(|e| format!("apply .reg: {e}"))?;
        let k = RegKey::create(HKEY_LOCAL_MACHINE, &affinity_key_path(&p.device.instance_path), ffi::KEY_SET_VALUE).map_err(|e| format!("registry open failed ({e})"))?;
        k.set_dword("DevicePolicy", IRQ_POLICY_SPECIFIED_PROCESSORS).map_err(|e| format!("DevicePolicy write failed ({e})"))?;
        k.set_binary("AssignmentSetOverride", &mask_bytes(p.mask)).map_err(|e| format!("AssignmentSetOverride write failed ({e})"))?;
        self.state = Some(IrqState {
            device_path: p.device.instance_path.clone(),
            description: p.device.description.clone(),
            driver: p.driver.clone(),
            applied_unix: stamp,
            undo_reg_path: undo_path.to_string_lossy().into_owned(),
            existing,
            baseline_p999_ms,
            baseline_dpc_pct,
            samples_p999: vec![],
            samples_dpc: vec![],
            resolved: None,
        });
        self.save_state().map_err(|e| format!("state: {e}"))?;
        self.last_proposal = None;
        Ok(undo_path)
    }

    /// Restore the previous policy through the registry (effective next boot).
    pub fn revert(&mut self) -> Result<(), String> {
        let s = self.state.clone().ok_or("nothing to revert")?;
        if !valid_instance_path(&s.device_path) {
            return Err("invalid stored device path".into());
        }
        let path = affinity_key_path(&s.device_path);
        if !s.existing.key_exists {
            // we created the key: remove both values (the empty key is harmless)
            if let Ok(k) = RegKey::open(HKEY_LOCAL_MACHINE, &path, ffi::KEY_SET_VALUE) {
                let _ = k.delete_value("DevicePolicy");
                let _ = k.delete_value("AssignmentSetOverride");
            }
        } else if let Ok(k) = RegKey::open(HKEY_LOCAL_MACHINE, &path, ffi::KEY_SET_VALUE) {
            match s.existing.device_policy {
                Some(v) => {
                    let _ = k.set_dword("DevicePolicy", v);
                }
                None => {
                    let _ = k.delete_value("DevicePolicy");
                }
            }
            match &s.existing.assignment_set {
                Some(b) => {
                    let _ = k.set_binary("AssignmentSetOverride", b);
                }
                None => {
                    let _ = k.delete_value("AssignmentSetOverride");
                }
            }
        }
        if let Some(st) = self.state.as_mut() {
            st.resolved = Some("reverted".into());
        }
        self.save_state().map_err(|e| format!("state: {e}"))
    }

    /// Feed a stable post-reboot window; auto-reverts on a negative verdict.
    pub fn record_session(&mut self, p999_ms: f64, dpc_pct: f64, n_frames: u32) -> Verdict {
        let Some(st) = self.state.as_mut() else { return Verdict::NothingPending };
        let v = st.record_session(ffi::boot_unix(), p999_ms, dpc_pct, n_frames);
        let _ = self.save_state();
        if matches!(v, Verdict::Revert { .. }) {
            let _ = self.revert();
        }
        v
    }
}

fn write_reg(path: &Path, text: &str) -> std::io::Result<()> {
    // regedit imports UTF-16LE with BOM reliably; ASCII-only content is also accepted
    // as UTF-16, so write UTF-16LE + BOM for maximum compatibility.
    let mut bytes = vec![0xFF, 0xFE];
    for u in text.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    std::fs::write(path, bytes)
}

// ------------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::governor::topology::testkit;
    use std::collections::BTreeMap;

    fn dev(class: DeviceClass, path: &str) -> PciDevice {
        PciDevice { instance_path: path.into(), class, description: format!("{class:?} device"), service: "svc".into() }
    }

    fn devices() -> Vec<PciDevice> {
        vec![
            dev(DeviceClass::Nvme, "PCI\\VEN_144D&DEV_A80C&SUBSYS_A801144D&REV_00\\4&1&0&0010"),
            dev(DeviceClass::Gpu, "PCI\\VEN_10DE&DEV_2684&SUBSYS_00001043&REV_A1\\4&2a9f&0&0019"),
            dev(DeviceClass::Usb, "PCI\\VEN_1022&DEV_15B6&SUBSYS_00001043&REV_00\\4&3&0&0044"),
        ]
    }

    fn stat(driver: &str, over: u64, max_us: f64, cpu: u16, n: u32) -> DriverStat {
        let mut m = BTreeMap::new();
        m.insert(cpu, n);
        m.insert(9, (over as u32).saturating_sub(n));
        DriverStat { driver: driver.into(), count: 1000, total_us: 5000.0, max_us, over_limit: over, over_by_cpu: m }
    }

    fn report(dpc: Vec<DriverStat>) -> BurstReport {
        BurstReport { dpc, ..Default::default() }
    }

    #[test]
    fn proposes_for_named_gpu_driver_concentrated_on_cpu0() {
        let t = testkit::hybrid();
        let r = report(vec![stat("nvlddmkm.sys", 12, 420.0, 0, 11)]);
        let p = propose(&r, &t, &devices(), Some(cpu_key(0, 2)), &[0, 2, 3]).unwrap();
        assert_eq!(p.device.class, DeviceClass::Gpu);
        assert!(p.reason.contains("nvlddmkm.sys") && p.reason.contains("CPU 0"));
        // target: a P-core (lp < 16), not CPU0's core, not the render home or its sibling
        let lp = p.target & 0xFF;
        assert!(lp < 16 && lp / 2 != 0 && lp / 2 != 1, "{lp}");
        assert_eq!(p.mask.count_ones(), 1, "exactly one logical processor; SMT sibling left idle");
        assert_eq!(p.mask, 1u64 << lp);
    }

    #[test]
    fn single_overage_or_diffuse_or_irrelevant_cpu_is_not_a_proposal() {
        let t = testkit::hybrid();
        let d = devices();
        // one overage = a lead, not a hitch
        assert!(propose(&report(vec![stat("nvlddmkm.sys", 4, 900.0, 0, 4)]), &t, &d, None, &[0]).is_none());
        // concentrated on a cpu that is neither 0 nor a game cpu
        assert!(propose(&report(vec![stat("nvlddmkm.sys", 20, 900.0, 7, 19)]), &t, &d, None, &[2, 3]).is_none());
        // diffuse (<60 % on any cpu)
        let mut s = stat("nvlddmkm.sys", 20, 900.0, 0, 8);
        s.over_by_cpu.insert(5, 6);
        s.over_by_cpu.insert(9, 6);
        assert!(propose(&report(vec![s]), &t, &d, None, &[0]).is_none());
        // unknown driver / unmatched device class
        assert!(propose(&report(vec![stat("randomdrv.sys", 50, 900.0, 0, 50)]), &t, &d, None, &[0]).is_none());
        assert!(propose(&report(vec![stat("ndis.sys", 50, 900.0, 0, 50)]), &t, &d, None, &[0]).is_none(), "no NIC in the device list");
        assert!(propose(&BurstReport::default(), &t, &d, None, &[0]).is_none());
    }

    #[test]
    fn nvme_excluded_unless_trace_proves_it() {
        let t = testkit::hybrid();
        let d = devices();
        assert!(propose(&report(vec![stat("stornvme.sys", 12, 900.0, 0, 12)]), &t, &d, None, &[0]).is_none());
        let p = propose(&report(vec![stat("stornvme.sys", 40, 900.0, 0, 40)]), &t, &d, None, &[0]).unwrap();
        assert_eq!(p.device.class, DeviceClass::Nvme);
    }

    #[test]
    fn target_selection_rules() {
        let h = testkit::hybrid();
        let t = choose_target(&h, Some(cpu_key(0, 14))).unwrap();
        assert!((t & 0xFF) < 16, "P-core only on hybrid");
        let sib = h.siblings_of(cpu_key(0, 14));
        assert!(t != cpu_key(0, 14) && !sib.contains(&t));
        // dual-CCD X3D: prefer the non-V-Cache CCD
        let x = testkit::x3d(false);
        let t = choose_target(&x, Some(cpu_key(0, 4))).unwrap();
        assert!((t & 0xFF) >= 16, "frequency CCD, keeps V-Cache clean: {}", t & 0xFF);
        // never CPU 0 / its sibling
        let hmg = testkit::homogeneous();
        let t = choose_target(&hmg, None).unwrap();
        assert!((t & 0xFF) / 2 != 0);
        assert!(choose_target(&Topology::default(), None).is_none());
    }

    #[test]
    fn reg_apply_text_is_exact() {
        let p = IrqProposal {
            device: dev(DeviceClass::Gpu, "PCI\\VEN_10DE&DEV_2684\\4&2a9f&0&0019"),
            target: cpu_key(0, 12),
            mask: 1 << 12,
            driver: "nvlddmkm.sys".into(),
            over_limit: 9,
            max_us: 410.0,
            hot_cpu_index: 0,
            reason: "x\ny".into(),
        };
        let s = generate_apply_reg(&p);
        assert!(s.starts_with("Windows Registry Editor Version 5.00\r\n"));
        assert!(s.contains("[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Enum\\PCI\\VEN_10DE&DEV_2684\\4&2a9f&0&0019\\Device Parameters\\Interrupt Management\\Affinity Policy]"));
        assert!(s.contains("\"DevicePolicy\"=dword:00000004"));
        assert!(s.contains("\"AssignmentSetOverride\"=hex:00,10,00,00,00,00,00,00"), "{s}");
        assert!(!s.contains("x\ny"), "newlines in free text cannot inject .reg syntax");
    }

    #[test]
    fn reg_undo_covers_all_prior_states() {
        let p = IrqProposal {
            device: dev(DeviceClass::Usb, "PCI\\VEN_1022&DEV_15B6\\4&3&0&0044"),
            target: cpu_key(0, 6),
            mask: 1 << 6,
            driver: "usbxhci.sys".into(),
            over_limit: 9,
            max_us: 200.0,
            hot_cpu_index: 0,
            reason: "r".into(),
        };
        let none = generate_undo_reg(&p, &ExistingPolicy::default());
        assert!(none.contains("[-HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Enum\\PCI\\VEN_1022&DEV_15B6\\4&3&0&0044\\Device Parameters\\Interrupt Management\\Affinity Policy]"));
        let empty_key = generate_undo_reg(&p, &ExistingPolicy { key_exists: true, ..Default::default() });
        assert!(empty_key.contains("\"DevicePolicy\"=-") && empty_key.contains("\"AssignmentSetOverride\"=-"));
        let full = generate_undo_reg(&p, &ExistingPolicy { key_exists: true, device_policy: Some(5), assignment_set: Some(vec![3, 0, 0, 0, 0, 0, 0, 0]) });
        assert!(full.contains("\"DevicePolicy\"=dword:00000005") && full.contains("\"AssignmentSetOverride\"=hex:03,00,00,00,00,00,00,00"));
    }

    #[test]
    fn instance_path_validation_blocks_injection() {
        assert!(valid_instance_path("PCI\\VEN_10DE&DEV_2684&SUBSYS_00001043&REV_A1\\4&2a9f&0&0019"));
        for bad in ["", "USB\\x\\y", "PCI\\only_two", "PCI\\a\\b\\c", "PCI\\a\"]\\b", "PCI\\a\r\n[HKEY]\\b", "PCI\\a b\\c", "PCI\\..\\..\\x", "PCI\\..\\x", "PCI\\\\x", "PCI\\a\\."] {
            assert!(!valid_instance_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn classification_helpers() {
        assert_eq!(class_for_driver("nvlddmkm.sys"), DeviceClass::Gpu);
        assert_eq!(class_for_driver("USBXHCI.SYS"), DeviceClass::Usb);
        assert_eq!(class_for_driver("ndis.sys"), DeviceClass::Network);
        assert_eq!(class_for_driver("stornvme.sys"), DeviceClass::Nvme);
        assert_eq!(class_for_driver("portcls.sys"), DeviceClass::Audio);
        assert_eq!(class_for_driver("foo.sys"), DeviceClass::Other);
        assert_eq!(classify_device("Display", "nvlddmkm", "x"), DeviceClass::Gpu);
        assert_eq!(classify_device("SCSIAdapter", "stornvme", "Standard NVM Express Controller"), DeviceClass::Nvme);
        assert_eq!(classify_device("USB", "USBXHCI", "xHCI"), DeviceClass::Usb);
        assert_eq!(clean_device_desc("@oem42.inf,%x%;NVIDIA GeForce RTX 4090"), "NVIDIA GeForce RTX 4090");
        assert_eq!(clean_device_desc("Plain"), "Plain");
    }

    fn st(baseline: f64) -> IrqState {
        IrqState {
            device_path: "PCI\\VEN_10DE&DEV_2684\\4&2a9f&0&0019".into(),
            description: "GPU".into(),
            driver: "nvlddmkm.sys".into(),
            applied_unix: 1_000,
            undo_reg_path: "C:\\x\\undo.reg".into(),
            existing: ExistingPolicy { key_exists: true, device_policy: Some(0), assignment_set: None },
            baseline_p999_ms: baseline,
            baseline_dpc_pct: 2.0,
            samples_p999: vec![],
            samples_dpc: vec![],
            resolved: None,
        }
    }

    #[test]
    fn next_boot_evaluation_keep_and_revert() {
        // not rebooted yet: nothing is recorded
        let mut s = st(20.0);
        assert_eq!(s.record_session(1_003, 15.0, 1.0, 5000), Verdict::AwaitingReboot);
        assert!(s.samples_p999.is_empty());
        // after reboot: need two good windows
        assert_eq!(s.record_session(2_000, 15.0, 1.0, 5000), Verdict::Collecting { have: 1, need: 2 });
        assert_eq!(s.record_session(2_000, 15.5, 1.0, 20), Verdict::Collecting { have: 1, need: 2 }); // too few frames: ignored
        match s.record_session(2_000, 16.0, 1.2, 5000) {
            Verdict::Keep { improvement } => assert!(improvement > 0.15),
            v => panic!("{v:?}"),
        }
        assert_eq!(s.resolved.as_deref(), Some("keep"));
        // no improvement → revert to default
        let mut s = st(20.0);
        s.record_session(2_000, 20.0, 2.0, 5000);
        assert!(matches!(s.record_session(2_000, 20.4, 2.0, 5000), Verdict::Revert { .. }));
        // improvement but DPC got worse → revert
        let mut s = st(20.0);
        s.record_session(2_000, 15.0, 6.0, 5000);
        assert!(matches!(s.record_session(2_000, 15.0, 6.5, 5000), Verdict::Revert { .. }));
        // garbage input never recorded
        let mut s = st(20.0);
        s.record_session(2_000, f64::NAN, 1.0, 5000);
        s.record_session(2_000, -1.0, 1.0, 5000);
        assert!(s.samples_p999.is_empty());
    }

    #[test]
    fn state_json_round_trip_and_hostile_input() {
        let mut s = st(20.0);
        s.existing.assignment_set = Some(vec![1, 0, 0, 0, 0, 0, 0, 0]);
        s.samples_p999 = vec![15.0, 16.0];
        s.resolved = Some("keep".into());
        let back = IrqState::from_json(&Json::parse(&s.to_json().to_pretty()).unwrap()).unwrap();
        assert_eq!(back, s);
        // path validation applies on load too (a tampered state file can't redirect writes)
        let mut j = s.to_json();
        if let Json::Obj(m) = &mut j {
            m.insert("device_path".into(), Json::from("SYSTEM\\Evil\\Key"));
        }
        assert!(IrqState::from_json(&j).is_none());
        assert!(IrqState::from_json(&Json::Null).is_none());
    }

    #[test]
    fn apply_requires_confirmation_and_a_proposal() {
        let dir = std::env::temp_dir().join(format!("noire_irq_{}", std::process::id()));
        let mut a = IrqAdvisor::new(dir.clone());
        assert!(a.apply(false, 20.0, 1.0).is_err());
        assert!(a.apply(true, 20.0, 1.0).unwrap_err().contains("no pending"));
        assert!(!dir.join("Backups").exists(), "nothing written without confirmation");
        assert_eq!(a.record_session(10.0, 1.0, 5000), Verdict::NothingPending);
        assert!(a.revert().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reg_files_are_utf16_with_bom() {
        let dir = std::env::temp_dir().join(format!("noire_reg_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("t.reg");
        write_reg(&p, "Windows Registry Editor Version 5.00\r\n").unwrap();
        let b = std::fs::read(&p).unwrap();
        assert_eq!(&b[..2], &[0xFF, 0xFE]);
        assert_eq!(b.len(), 2 + 2 * "Windows Registry Editor Version 5.00\r\n".len());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
