//! CPU topology model: pure parser + deterministic placement planners.
//!
//! Sources
//! * `GetSystemCpuSetInformation` → `SYSTEM_CPU_SET_INFORMATION` (32 B records).
//! * `GetLogicalProcessorInformationEx(RelationCache)` → L3 sizes + group masks.
//! * Service/driver presence of the *AMD 3D V-Cache Performance Optimizer*.
//!
//! Invariants
//! * Nothing here touches the OS except `Topology::snapshot()`.
//! * A planner never returns an id that is parked, or allocated to another
//!   process, and never returns an empty set when any CPU is available.
//! * `topology_hash` ignores *dynamic* state (parked/allocated) so it only changes
//!   on real hardware/firmware topology changes.

use crate::v5_common::ffi::{self, rd_u16, rd_u32, rd_u8};
use std::collections::{BTreeMap, BTreeSet};

/// Key identifying a logical processor across processor groups: `(group<<8)|index`.
pub type CpuKey = u32;

pub fn cpu_key(group: u16, lp: u8) -> CpuKey {
    ((group as u32) << 8) | lp as u32
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuInfo {
    /// CPU Set id (what `SetProcessDefaultCpuSets` takes).
    pub id: u32,
    pub group: u16,
    pub lp: u8,
    pub core: u8,
    pub llc: u8,
    pub numa: u8,
    pub eff: u8,
    pub parked: bool,
    pub allocated: bool,
    pub allocated_to_target: bool,
    pub realtime: bool,
}

impl CpuInfo {
    pub fn key(&self) -> CpuKey {
        cpu_key(self.group, self.lp)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheInfo {
    pub level: u8,
    pub size_bytes: u64,
    pub kind: u32,
    /// `(group, affinity mask)` pairs this cache instance covers.
    pub masks: Vec<(u16, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Core {
    pub group: u16,
    pub core: u8,
    /// indices into `Topology::cpus`
    pub cpus: Vec<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanKind {
    /// Hybrid: high-EfficiencyClass cores.
    HighEfficiency,
    /// Dual-CCD X3D without AMD's optimizer: the large-L3 CCD.
    VCacheCcd,
    /// Everything available (X3D deferral, homogeneous CPU, power-safe widen).
    AllAvailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub ids: Vec<u32>,
    pub kind: PlanKind,
    pub excluded_sibling: Option<CpuKey>,
    pub widened_for_power: bool,
    pub note: &'static str,
}

#[derive(Clone, Debug, Default)]
pub struct Topology {
    pub cpus: Vec<CpuInfo>,
    pub l3: Vec<CacheInfo>,
    pub vcache_optimizer: bool,
}

impl Topology {
    // ------------------------------------------------------------- acquisition

    /// Live snapshot. Errors are folded into an empty topology (governor then
    /// runs in observe-only mode) – never a panic.
    pub fn snapshot() -> Topology {
        let cpu_raw = ffi::system_cpu_set_info_raw().unwrap_or_default();
        let cache_raw = ffi::cache_relationship_raw().unwrap_or_default();
        let mut t = Topology::from_raw(&cpu_raw, &cache_raw, detect_vcache_optimizer());
        t.cpus.sort_by_key(|c| (c.group, c.lp));
        t
    }

    pub fn from_raw(cpu_sets: &[u8], cache_ex: &[u8], vcache_optimizer: bool) -> Topology {
        Topology { cpus: parse_cpu_sets(cpu_sets), l3: parse_l3_caches(cache_ex), vcache_optimizer }
    }

    // ------------------------------------------------------------ derived data

    pub fn is_empty(&self) -> bool {
        self.cpus.is_empty()
    }

    pub fn eff_classes(&self) -> Vec<u8> {
        let s: BTreeSet<u8> = self.cpus.iter().map(|c| c.eff).collect();
        s.into_iter().collect()
    }

    /// Hybrid ⇔ more than one distinct `EfficiencyClass`. Never hardcode "1 = P".
    pub fn is_hybrid(&self) -> bool {
        self.eff_classes().len() > 1
    }
    pub fn p_class(&self) -> Option<u8> {
        self.eff_classes().last().copied()
    }
    pub fn e_class(&self) -> Option<u8> {
        self.eff_classes().first().copied()
    }

    pub fn physical_cores(&self) -> Vec<Core> {
        let mut m: BTreeMap<(u16, u8), Vec<usize>> = BTreeMap::new();
        for (i, c) in self.cpus.iter().enumerate() {
            m.entry((c.group, c.core)).or_default().push(i);
        }
        m.into_iter().map(|((group, core), cpus)| Core { group, core, cpus }).collect()
    }

    pub fn has_smt(&self) -> bool {
        self.physical_cores().iter().any(|c| c.cpus.len() > 1)
    }

    /// Other logical processors on the same physical core as `key`.
    pub fn siblings_of(&self, key: CpuKey) -> Vec<CpuKey> {
        let Some(me) = self.cpus.iter().find(|c| c.key() == key) else { return Vec::new() };
        self.cpus
            .iter()
            .filter(|c| c.group == me.group && c.core == me.core && c.key() != key)
            .map(|c| c.key())
            .collect()
    }

    /// LLC index → member cpu indices.
    pub fn llc_groups(&self) -> BTreeMap<u8, Vec<usize>> {
        let mut m: BTreeMap<u8, Vec<usize>> = BTreeMap::new();
        for (i, c) in self.cpus.iter().enumerate() {
            m.entry(c.llc).or_default().push(i);
        }
        m
    }

    /// L3 size for an LLC index, looked up through the cache group masks.
    pub fn llc_size(&self, llc: u8) -> u64 {
        let Some(&first) = self.llc_groups().get(&llc).and_then(|v| v.first()) else { return 0 };
        let c = &self.cpus[first];
        let bit = 1u64 << (c.lp & 63);
        self.l3
            .iter()
            .find(|l| l.masks.iter().any(|(g, m)| *g == c.group && m & bit != 0))
            .map(|l| l.size_bytes)
            .unwrap_or(0)
    }

    /// Asymmetric-L3 (X3D-like) detection: ≥2 LLC groups whose sizes differ by
    /// ≥ 1.5×. Returns `(vcache_llc, other_llc_sizes_max)`.
    pub fn vcache_llc(&self) -> Option<u8> {
        let sizes: Vec<(u8, u64)> = self.llc_groups().keys().map(|&l| (l, self.llc_size(l))).filter(|(_, s)| *s > 0).collect();
        if sizes.len() < 2 {
            return None;
        }
        let (big_l, big) = sizes.iter().copied().max_by_key(|(_, s)| *s)?;
        let small = sizes.iter().map(|(_, s)| *s).min()?;
        if small > 0 && big as f64 >= small as f64 * 1.5 {
            Some(big_l)
        } else {
            None
        }
    }

    pub fn is_asymmetric_x3d(&self) -> bool {
        self.vcache_llc().is_some()
    }

    /// `llc` for every processor in global (group-major) index order — the order
    /// ETW's `BufferContext.ProcessorIndex` uses.
    pub fn llc_by_processor_index(&self) -> Vec<u8> {
        let mut v: Vec<&CpuInfo> = self.cpus.iter().collect();
        v.sort_by_key(|c| (c.group, c.lp));
        v.into_iter().map(|c| c.llc).collect()
    }

    /// Deterministic descriptor (independent of ids and parked/allocated state).
    pub fn describe(&self) -> String {
        let mut llc: Vec<(u64, usize)> =
            self.llc_groups().iter().map(|(l, v)| (self.llc_size(*l), v.len())).collect();
        llc.sort();
        let mut eff: BTreeMap<u8, usize> = BTreeMap::new();
        for c in &self.cpus {
            *eff.entry(c.eff).or_default() += 1;
        }
        let cores = self.physical_cores();
        let smt = cores.iter().filter(|c| c.cpus.len() > 1).count();
        let llc_s: Vec<String> = llc.iter().map(|(s, n)| format!("{}x{}", s >> 20, n)).collect();
        let eff_s: Vec<String> = eff.iter().map(|(e, n)| format!("{e}x{n}")).collect();
        format!("llc[{}]|eff[{}]|cores{}|smt{}|n{}", llc_s.join(","), eff_s.join(","), cores.len(), smt, self.cpus.len())
    }

    /// FNV-1a 64 over `describe()` → 16 lowercase hex chars.
    pub fn topology_hash(&self) -> String {
        format!("{:016x}", fnv1a64(self.describe().as_bytes()))
    }

    // ------------------------------------------------------------ availability

    /// Not parked, not exclusively reserved by someone else.
    pub fn available(&self) -> Vec<&CpuInfo> {
        self.cpus.iter().filter(|c| !c.parked && (!c.allocated || c.allocated_to_target)).collect()
    }

    pub fn available_ids(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.available().iter().map(|c| c.id).collect();
        v.sort_unstable();
        v
    }

    // ---------------------------------------------------------------- planners

    /// Decide whether CCD placement is ours to do.
    pub fn defer_ccd_to_amd(&self) -> bool {
        self.is_asymmetric_x3d() && self.vcache_optimizer
    }

    /// Build the CPU set for bundle A2/A4/A5.
    ///
    /// * `power_safe=false` is required for any narrowing; on battery/thermal
    ///   droop we widen to everything available (decision #3).
    /// * `hot` is the busiest logical processor during warmup; its SMT siblings
    ///   are dropped from the set (never the hot core itself).
    /// * `min_width` protects against the pool-starvation deadlock: if the plan is
    ///   narrower, it is padded from remaining available CPUs.
    pub fn plan_game_set(&self, hot: Option<CpuKey>, power_safe: bool, min_width: usize) -> Option<Placement> {
        let avail = self.available();
        if avail.is_empty() {
            return None;
        }
        let all: Vec<u32> = self.available_ids();
        if power_safe {
            return Some(Placement { ids: all, kind: PlanKind::AllAvailable, excluded_sibling: None, widened_for_power: true, note: "power/thermal safe: widened" });
        }

        let (mut base, kind, note): (Vec<&CpuInfo>, PlanKind, &'static str) = if self.is_hybrid() {
            let p = self.p_class().unwrap_or(0);
            (avail.iter().copied().filter(|c| c.eff == p).collect(), PlanKind::HighEfficiency, "hybrid: high efficiency class")
        } else if self.is_asymmetric_x3d() && !self.vcache_optimizer {
            let v = self.vcache_llc().unwrap_or(0);
            (avail.iter().copied().filter(|c| c.llc == v).collect(), PlanKind::VCacheCcd, "x3d: large-L3 CCD (no AMD optimizer)")
        } else if self.defer_ccd_to_amd() {
            (avail.clone(), PlanKind::AllAvailable, "x3d: CCD placement deferred to AMD optimizer")
        } else {
            (avail.clone(), PlanKind::AllAvailable, "homogeneous: all CPUs")
        };
        if base.is_empty() {
            base = avail.clone();
        }

        let mut excluded = None;
        if let Some(h) = hot {
            // Only meaningful if the hot CPU is inside the plan and an SMT sibling exists.
            if base.iter().any(|c| c.key() == h) {
                let sib = self.siblings_of(h);
                if !sib.is_empty() {
                    base.retain(|c| !sib.contains(&c.key()));
                    excluded = sib.first().copied();
                }
            }
        }

        let mut ids: Vec<u32> = base.iter().map(|c| c.id).collect();
        // Pad to min_width: first from the same plan's excluded siblings is NOT
        // allowed (that defeats isolation); pad from other available CPUs.
        let want = min_width.min(avail.len());
        if ids.len() < want {
            let have: BTreeSet<u32> = ids.iter().copied().collect();
            let sib_keys: Vec<CpuKey> = excluded.into_iter().collect();
            let mut extra: Vec<&CpuInfo> = avail.iter().copied().filter(|c| !have.contains(&c.id) && !sib_keys.contains(&c.key())).collect();
            // prefer same class / same LLC as the plan, i.e. lowest efficiency distance
            let target_eff = base.first().map(|c| c.eff).unwrap_or(0);
            extra.sort_by_key(|c| ((c.eff as i32 - target_eff as i32).abs(), c.llc, c.group, c.lp));
            for c in extra {
                if ids.len() >= want {
                    break;
                }
                ids.push(c.id);
            }
            // last resort: if still short, allow the sibling
            if ids.len() < want {
                for c in &avail {
                    if ids.len() >= want {
                        break;
                    }
                    if !ids.contains(&c.id) {
                        ids.push(c.id);
                    }
                }
            }
        }
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() {
            ids = all;
        }
        Some(Placement { ids, kind, excluded_sibling: excluded, widened_for_power: false, note })
    }

    /// Starvation reflex: immediately widen to every available CPU.
    pub fn widen_all(&self) -> Vec<u32> {
        self.available_ids()
    }

    /// CPUs a *background* process may use when shielding the hot core and its
    /// SMT sibling(s): all available minus hot minus siblings. Never empty.
    pub fn background_shield_set(&self, hot: CpuKey) -> Vec<u32> {
        let mut drop_keys = self.siblings_of(hot);
        drop_keys.push(hot);
        let ids: Vec<u32> = self.available().iter().filter(|c| !drop_keys.contains(&c.key())).map(|c| c.id).collect();
        if ids.is_empty() {
            self.available_ids()
        } else {
            let mut ids = ids;
            ids.sort_unstable();
            ids
        }
    }

    /// Global (group-major) processor index of a cpu key — what ETW reports.
    pub fn processor_index(&self, key: CpuKey) -> Option<u16> {
        let mut keys: Vec<CpuKey> = self.cpus.iter().map(|c| c.key()).collect();
        keys.sort_unstable();
        keys.iter().position(|k| *k == key).map(|i| i as u16)
    }

    /// For hybrid parts: true for every processor (global index order) whose
    /// EfficiencyClass is the lowest; all-false on homogeneous CPUs.
    pub fn ecore_flags_by_processor_index(&self) -> Vec<bool> {
        let low = if self.is_hybrid() { self.e_class() } else { None };
        let mut v: Vec<&CpuInfo> = self.cpus.iter().collect();
        v.sort_by_key(|c| (c.group, c.lp));
        v.into_iter().map(|c| Some(c.eff) == low).collect()
    }

    pub fn key_of_id(&self, id: u32) -> Option<CpuKey> {
        self.cpus.iter().find(|c| c.id == id).map(|c| c.key())
    }
}

pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in data {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Is AMD's 3D V-Cache Performance Optimizer present? Looks for a service/driver
/// whose name contains `3dvcache` / `amd3dvcache` (e.g. `amd3dvcacheSvc`, driver
/// `amd3dvcache`), then confirms via the SCM when possible. A present-but-stopped
/// service counts as present: the PPM provisioning still owns CCD policy.
pub fn detect_vcache_optimizer() -> bool {
    !ffi::find_services_containing(&["3dvcache", "amd3dv", "amdvcache"]).is_empty()
}

// ----------------------------------------------------------------- parsers

/// `SYSTEM_CPU_SET_INFORMATION` records: Size@0, Type@4 (0 = CpuSetInformation),
/// Id@8, Group@12 (u16), LogicalProcessorIndex@14, CoreIndex@15,
/// LastLevelCacheIndex@16, NumaNodeIndex@17, EfficiencyClass@18, AllFlags@19.
pub fn parse_cpu_sets(buf: &[u8]) -> Vec<CpuInfo> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= buf.len() {
        let size = rd_u32(buf, off).unwrap_or(0) as usize;
        if size < 24 || off + size > buf.len() {
            break; // malformed: stop rather than mis-parse
        }
        if rd_u32(buf, off + 4) == Some(0) && size >= 20 {
            let flags = rd_u8(buf, off + 19).unwrap_or(0);
            out.push(CpuInfo {
                id: rd_u32(buf, off + 8).unwrap_or(0),
                group: rd_u16(buf, off + 12).unwrap_or(0),
                lp: rd_u8(buf, off + 14).unwrap_or(0),
                core: rd_u8(buf, off + 15).unwrap_or(0),
                llc: rd_u8(buf, off + 16).unwrap_or(0),
                numa: rd_u8(buf, off + 17).unwrap_or(0),
                eff: rd_u8(buf, off + 18).unwrap_or(0),
                parked: flags & 0x1 != 0,
                allocated: flags & 0x2 != 0,
                allocated_to_target: flags & 0x4 != 0,
                realtime: flags & 0x8 != 0,
            });
        }
        off += size;
    }
    out
}

/// `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` (RelationCache = 2):
/// Relationship@0, Size@4, Level@8, CacheSize@12, Type@16, GroupCount@38 (u16),
/// GROUP_AFFINITY[]@40 (16 B each: u64 mask, u16 group, 6 pad). Only L3 kept.
pub fn parse_l3_caches(buf: &[u8]) -> Vec<CacheInfo> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= buf.len() {
        let rel = rd_u32(buf, off).unwrap_or(u32::MAX);
        let size = rd_u32(buf, off + 4).unwrap_or(0) as usize;
        if size < 8 || off + size > buf.len() {
            break;
        }
        if rel == 2 && size >= 40 {
            let level = rd_u8(buf, off + 8).unwrap_or(0);
            if level == 3 {
                let gc = rd_u16(buf, off + 38).unwrap_or(0) as usize;
                let gc = gc.clamp(1, 8);
                let mut masks = Vec::new();
                for g in 0..gc {
                    let o = off + 40 + g * 16;
                    if o + 10 > off + size {
                        break;
                    }
                    let m = ffi::rd_u64(buf, o).unwrap_or(0);
                    let grp = rd_u16(buf, o + 8).unwrap_or(0);
                    masks.push((grp, m));
                }
                out.push(CacheInfo {
                    level,
                    size_bytes: rd_u32(buf, off + 12).unwrap_or(0) as u64,
                    kind: rd_u32(buf, off + 16).unwrap_or(0),
                    masks,
                });
            }
        }
        off += size;
    }
    out
}

// ------------------------------------------------------------------- tests

#[cfg(test)]
pub(crate) mod testkit {
    use super::*;

    pub struct Spec {
        pub id: u32,
        pub group: u16,
        pub lp: u8,
        pub core: u8,
        pub llc: u8,
        pub eff: u8,
        pub flags: u8,
    }

    pub fn cpu_bytes(specs: &[Spec]) -> Vec<u8> {
        let mut b = Vec::new();
        for s in specs {
            let mut r = [0u8; 32];
            r[0..4].copy_from_slice(&32u32.to_le_bytes());
            r[4..8].copy_from_slice(&0u32.to_le_bytes());
            r[8..12].copy_from_slice(&s.id.to_le_bytes());
            r[12..14].copy_from_slice(&s.group.to_le_bytes());
            r[14] = s.lp;
            r[15] = s.core;
            r[16] = s.llc;
            r[18] = s.eff;
            r[19] = s.flags;
            b.extend_from_slice(&r);
        }
        b
    }

    pub fn l3_bytes(l3: &[(u32, u64)]) -> Vec<u8> {
        let mut b = Vec::new();
        for (size, mask) in l3 {
            let mut r = vec![0u8; 56];
            r[0..4].copy_from_slice(&2u32.to_le_bytes());
            r[4..8].copy_from_slice(&56u32.to_le_bytes());
            r[8] = 3;
            r[12..16].copy_from_slice(&size.to_le_bytes());
            r[38..40].copy_from_slice(&1u16.to_le_bytes());
            r[40..48].copy_from_slice(&mask.to_le_bytes());
            b.extend_from_slice(&r);
        }
        b
    }

    /// 7950X3D-like: 2 CCD × 8 cores × SMT2 = 32 LPs. CCD0 96 MB (V-Cache), CCD1 32 MB.
    pub fn x3d(optimizer: bool) -> Topology {
        let mut specs = Vec::new();
        for lp in 0..32u8 {
            specs.push(Spec { id: 100 + lp as u32, group: 0, lp, core: lp / 2, llc: lp / 16, eff: 0, flags: 0 });
        }
        Topology::from_raw(&cpu_bytes(&specs), &l3_bytes(&[(96 << 20, 0x0000_FFFF), (32 << 20, 0xFFFF_0000)]), optimizer)
    }

    /// 14900K-like: 8 P-cores ×2 SMT (eff 1) + 16 E-cores (eff 0). One 36 MB L3.
    pub fn hybrid() -> Topology {
        let mut specs = Vec::new();
        for lp in 0..16u8 {
            specs.push(Spec { id: lp as u32, group: 0, lp, core: lp / 2, llc: 0, eff: 1, flags: 0 });
        }
        for e in 0..16u8 {
            let lp = 16 + e;
            specs.push(Spec { id: lp as u32, group: 0, lp, core: 8 + e, llc: 0, eff: 0, flags: 0 });
        }
        Topology::from_raw(&cpu_bytes(&specs), &l3_bytes(&[(36 << 20, 0xFFFF_FFFF)]), false)
    }

    /// 5800X-like homogeneous: 8 cores × SMT2, one 32 MB L3.
    pub fn homogeneous() -> Topology {
        let mut specs = Vec::new();
        for lp in 0..16u8 {
            specs.push(Spec { id: lp as u32, group: 0, lp, core: lp / 2, llc: 0, eff: 0, flags: 0 });
        }
        Topology::from_raw(&cpu_bytes(&specs), &l3_bytes(&[(32 << 20, 0xFFFF)]), false)
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;

    #[test]
    fn parses_cpu_sets_and_flags() {
        let b = cpu_bytes(&[
            Spec { id: 7, group: 1, lp: 3, core: 2, llc: 1, eff: 2, flags: 0b0101 },
            Spec { id: 8, group: 1, lp: 4, core: 2, llc: 1, eff: 2, flags: 0b0010 },
        ]);
        let v = parse_cpu_sets(&b);
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].id, v[0].group, v[0].lp, v[0].core, v[0].llc, v[0].eff), (7, 1, 3, 2, 1, 2));
        assert!(v[0].parked && !v[0].allocated && v[0].allocated_to_target);
        assert!(v[1].allocated && !v[1].parked);
        assert_eq!(v[0].key(), cpu_key(1, 3));
    }

    #[test]
    fn malformed_buffers_do_not_panic() {
        let b = cpu_bytes(&[Spec { id: 1, group: 0, lp: 0, core: 0, llc: 0, eff: 0, flags: 0 }]);
        for cut in 0..b.len() {
            let _ = parse_cpu_sets(&b[..cut]);
        }
        assert!(parse_cpu_sets(&[0xFF; 64]).is_empty());
        let mut z = vec![0u8; 64]; // size = 0 would loop forever if unguarded
        z[4] = 0;
        assert!(parse_cpu_sets(&z).is_empty());
        let l = l3_bytes(&[(1 << 20, 1)]);
        for cut in 0..l.len() {
            let _ = parse_l3_caches(&l[..cut]);
        }
        assert!(parse_l3_caches(&[0xAA; 100]).is_empty());
    }

    #[test]
    fn hybrid_classes_sorted_not_hardcoded() {
        let t = hybrid();
        assert!(t.is_hybrid());
        assert_eq!(t.eff_classes(), vec![0, 1]);
        assert_eq!(t.p_class(), Some(1));
        assert_eq!(t.e_class(), Some(0));
        assert!(t.has_smt());
        assert_eq!(t.physical_cores().len(), 24);
        assert!(!t.is_asymmetric_x3d());
    }

    #[test]
    fn x3d_detection_and_sizes() {
        let t = x3d(false);
        assert!(t.is_asymmetric_x3d());
        assert_eq!(t.vcache_llc(), Some(0));
        assert_eq!(t.llc_size(0), 96 << 20);
        assert_eq!(t.llc_size(1), 32 << 20);
        assert!(!homogeneous().is_asymmetric_x3d());
        assert!(!hybrid().is_asymmetric_x3d());
    }

    #[test]
    fn x3d_plan_without_optimizer_pins_vcache_ccd_smt_aware() {
        let t = x3d(false);
        let hot = Some(cpu_key(0, 4)); // core 2 → sibling lp 5
        let p = t.plan_game_set(hot, false, 6).unwrap();
        assert_eq!(p.kind, PlanKind::VCacheCcd);
        // all ids from CCD0 (lp 0..15 → ids 100..115), minus sibling lp5 (id 105)
        assert!(p.ids.iter().all(|id| (100..116).contains(id)));
        assert!(!p.ids.contains(&105));
        assert!(p.ids.contains(&104));
        assert_eq!(p.excluded_sibling, Some(cpu_key(0, 5)));
    }

    #[test]
    fn x3d_with_optimizer_defers_ccd_but_keeps_smt_isolation() {
        let t = x3d(true);
        assert!(t.defer_ccd_to_amd());
        let p = t.plan_game_set(Some(cpu_key(0, 4)), false, 6).unwrap();
        assert_eq!(p.kind, PlanKind::AllAvailable);
        assert!(p.note.contains("deferred"));
        // spans both CCDs (we do NOT narrow to a CCD)…
        assert!(p.ids.iter().any(|id| *id >= 116) && p.ids.iter().any(|id| *id < 116));
        // …but the hot core's sibling is still isolated.
        assert!(!p.ids.contains(&105));
        assert_eq!(p.ids.len(), 31);
    }

    #[test]
    fn hybrid_plan_picks_p_class_and_never_e_cores() {
        let t = hybrid();
        let p = t.plan_game_set(Some(cpu_key(0, 2)), false, 6).unwrap();
        assert_eq!(p.kind, PlanKind::HighEfficiency);
        assert!(p.ids.iter().all(|id| *id < 16));
        assert!(!p.ids.contains(&3));
        assert_eq!(p.ids.len(), 15);
    }

    #[test]
    fn power_safe_widens_to_everything_available() {
        let t = hybrid();
        let p = t.plan_game_set(Some(cpu_key(0, 2)), true, 6).unwrap();
        assert!(p.widened_for_power);
        assert_eq!(p.kind, PlanKind::AllAvailable);
        assert_eq!(p.ids.len(), 32);
        assert!(p.excluded_sibling.is_none());
    }

    #[test]
    fn parked_and_foreign_allocated_are_filtered_everywhere() {
        let mut specs = Vec::new();
        for lp in 0..8u8 {
            let flags = match lp {
                0 => 1,      // parked
                1 => 2,      // allocated to someone else
                2 => 2 | 4,  // allocated to *us*
                _ => 0,
            };
            specs.push(Spec { id: lp as u32, group: 0, lp, core: lp / 2, llc: 0, eff: 0, flags });
        }
        let t = Topology::from_raw(&cpu_bytes(&specs), &l3_bytes(&[(16 << 20, 0xFF)]), false);
        let ids = t.available_ids();
        assert_eq!(ids, vec![2, 3, 4, 5, 6, 7]);
        let p = t.plan_game_set(None, false, 4).unwrap();
        assert!(!p.ids.contains(&0) && !p.ids.contains(&1));
        assert_eq!(t.widen_all(), ids);
    }

    #[test]
    fn min_width_padding_prevents_starvation_deadlock() {
        let t = hybrid();
        // Only 2 P-cores available → plan must be padded to min_width without the sibling.
        let mut t2 = t.clone();
        for c in t2.cpus.iter_mut() {
            if c.eff == 1 && c.lp >= 4 {
                c.parked = true;
            }
        }
        let p = t2.plan_game_set(Some(cpu_key(0, 0)), false, 6).unwrap();
        assert!(p.ids.len() >= 6, "{:?}", p.ids);
        assert!(!p.ids.contains(&1), "sibling of hot core must stay out");
    }

    #[test]
    fn hash_is_deterministic_and_topology_sensitive() {
        assert_eq!(x3d(false).topology_hash(), x3d(true).topology_hash());
        assert_ne!(x3d(false).topology_hash(), hybrid().topology_hash());
        assert_ne!(hybrid().topology_hash(), homogeneous().topology_hash());
        assert_eq!(homogeneous().topology_hash().len(), 16);
        // parking is dynamic state and must not change the hash
        let mut t = homogeneous();
        let h = t.topology_hash();
        t.cpus[0].parked = true;
        assert_eq!(t.topology_hash(), h);
        // a 7800X3D (single CCD) differs from a 7950X3D
        let mut specs = Vec::new();
        for lp in 0..16u8 {
            specs.push(Spec { id: lp as u32, group: 0, lp, core: lp / 2, llc: 0, eff: 0, flags: 0 });
        }
        let single = Topology::from_raw(&cpu_bytes(&specs), &l3_bytes(&[(96 << 20, 0xFFFF)]), true);
        assert_ne!(single.topology_hash(), x3d(true).topology_hash());
    }

    #[test]
    fn background_shield_excludes_hot_and_sibling() {
        let t = homogeneous();
        let s = t.background_shield_set(cpu_key(0, 6));
        assert!(!s.contains(&6) && !s.contains(&7));
        assert_eq!(s.len(), 14);
    }

    #[test]
    fn processor_index_and_ecore_flags() {
        let t = hybrid();
        assert_eq!(t.processor_index(cpu_key(0, 5)), Some(5));
        assert_eq!(t.processor_index(cpu_key(3, 5)), None);
        let f = t.ecore_flags_by_processor_index();
        assert_eq!(f.len(), 32);
        assert!(!f[0] && !f[15] && f[16] && f[31]);
        assert!(homogeneous().ecore_flags_by_processor_index().iter().all(|b| !b));
    }

    #[test]
    fn empty_topology_is_safe() {
        let t = Topology::default();
        assert!(t.plan_game_set(None, false, 4).is_none());
        assert!(t.topology_hash().len() == 16);
        assert!(t.widen_all().is_empty());
        assert!(!t.is_hybrid() && !t.is_asymmetric_x3d());
    }

    #[test]
    fn llc_by_processor_index_is_group_major() {
        let t = x3d(false);
        let v = t.llc_by_processor_index();
        assert_eq!(v.len(), 32);
        assert_eq!(v[0], 0);
        assert_eq!(v[31], 1);
    }
}
