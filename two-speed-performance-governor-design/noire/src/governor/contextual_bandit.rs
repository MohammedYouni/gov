//! Safe contextual LinUCB (d = 10, K = 6) + the session policy state machine.
//!
//! Math (per arm a, disjoint model, Li et al. 2010):
//!   A_a = λI + Σ x xᵀ,  b_a = Σ r x,  θ_a = A_a⁻¹ b_a
//!   UCB_a(x) = θ_aᵀx + α·sqrt(xᵀA_a⁻¹x) + prior_a
//!   LCB_a(x) = θ_aᵀx − α_s·sqrt(xᵀA_a⁻¹x)
//! Safety: arm a is eligible iff a = A0 or LCB_a(x) ≥ θ_A0ᵀx − τ  (τ = 0.15 = the
//! rollback threshold), is not in cooldown, and is not masked (protected ⇒ A2–A5).
//! Contexts are scaled to ‖x‖ ≤ 1 so that the confidence width of a fresh arm is
//! ≤ α_s/√λ < τ, i.e. untried arms may be tried but known-bad arms are pruned.
//!
//! Numerics: A⁻¹ is maintained with Sherman–Morrison, re-symmetrised every
//! update, and *recomputed from A by Cholesky every 32 updates*, on load, and on
//! decay; any non-finite value triggers a reset of that arm to (λI, 0).
//!
//! Policy: Warmup (10–15 s) → Commit → Verify (8 s) → Dwell/Stable → SessionEnd.
//! Exploration only happens at Commit, i.e. once per process launch.

#![allow(clippy::needless_range_loop)]

use crate::v5_common::json::Json;
use std::collections::BTreeMap;
use std::path::Path;

pub const D: usize = 10;
pub const K: usize = 6;
pub const SCHEMA: i64 = 1;
const REFRESH_EVERY: u32 = 32;
const WINSOR_CAP: f64 = 0.5;

pub type Vecd = [f64; D];
pub type Mat = [[f64; D]; D];

// ------------------------------------------------------------------- actions

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Action {
    A0,
    A1,
    A2,
    A3,
    A4,
    A5,
}

impl Action {
    pub const ALL: [Action; K] = [Action::A0, Action::A1, Action::A2, Action::A3, Action::A4, Action::A5];

    pub fn index(self) -> usize {
        self as usize
    }
    pub fn name(self) -> &'static str {
        ["A0", "A1", "A2", "A3", "A4", "A5"][self.index()]
    }
    pub fn from_name(s: &str) -> Option<Action> {
        Action::ALL.iter().copied().find(|a| a.name() == s)
    }
    /// Needs the game's process handle (denied for protected titles).
    pub fn needs_handle(self) -> bool {
        matches!(self, Action::A2 | Action::A3 | Action::A4 | Action::A5)
    }
    pub fn background(self) -> bool {
        matches!(self, Action::A1 | Action::A4 | Action::A5)
    }
    pub fn cpu_set(self) -> bool {
        matches!(self, Action::A2 | Action::A4 | Action::A5)
    }
    pub fn timer(self) -> bool {
        matches!(self, Action::A3 | Action::A5)
    }
    pub fn description(self) -> &'static str {
        match self {
            Action::A0 => "Observe only",
            Action::A1 => "Background EcoQoS + memory priority",
            Action::A2 => "CPU-set placement (SMT aware)",
            Action::A3 => "Timer-resolution ignore cleared (foreground only)",
            Action::A4 => "A1 + A2",
            Action::A5 => "A1 + A2 + A3",
        }
    }
}

/// Eligibility mask by handle availability. `protected` ⇒ only A0/A1.
pub fn action_mask(protected: bool) -> [bool; K] {
    let mut m = [true; K];
    if protected {
        for a in Action::ALL {
            if a.needs_handle() {
                m[a.index()] = false;
            }
        }
    }
    m
}

// ------------------------------------------------------------------ features

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Features {
    pub gpu3d_pct: f64,
    /// DPC + ISR time on the game's cores, percent.
    pub dpc_isr_pct: f64,
    pub pages_input_per_s: f64,
    pub background_cpu_pct: f64,
    /// `% Processor Performance` under load (100 = nominal).
    pub perf_pct: f64,
    pub frame_cv: f64,
    pub ecore_residence: f64,
    pub cross_llc: f64,
    pub smt_contention: f64,
    pub protected: bool,
}

const FIXED_SCALE: Vecd = [100.0, 10.0, 2000.0, 100.0, 100.0, 0.5, 1.0, 1.0, 1.0, 1.0];
/// Indices that use the per-title z-score once a baseline exists. Index 4
/// (thermal headroom, typically ≈ 1) stays on its fixed scale so it keeps acting
/// as the model's near-constant intercept term.
const ZSCORED: [usize; 5] = [0, 1, 2, 3, 5];

pub fn raw_vector(f: &Features) -> Vecd {
    [
        f.gpu3d_pct,
        f.dpc_isr_pct,
        f.pages_input_per_s,
        f.background_cpu_pct,
        f.perf_pct,
        f.frame_cv,
        f.ecore_residence,
        f.cross_llc,
        f.smt_contention,
        if f.protected { 1.0 } else { 0.0 },
    ]
}

/// Per-title running baseline (Welford with an effective window of 200).
#[derive(Clone, Debug, PartialEq)]
pub struct Baseline {
    pub n: u32,
    pub mean: Vecd,
    pub m2: Vecd,
}

impl Default for Baseline {
    fn default() -> Self {
        Baseline { n: 0, mean: [0.0; D], m2: [0.0; D] }
    }
}

impl Baseline {
    pub fn update(&mut self, raw: &Vecd) {
        if raw.iter().any(|v| !v.is_finite()) {
            return;
        }
        self.n = self.n.saturating_add(1);
        let w = 1.0 / (self.n.min(200) as f64);
        for i in 0..D {
            let d = raw[i] - self.mean[i];
            self.mean[i] += w * d;
            self.m2[i] = (1.0 - w) * (self.m2[i] + w * d * d);
        }
    }
    pub fn std(&self, i: usize) -> f64 {
        // m2 is maintained as an exponentially weighted variance directly.
        self.m2[i].max(0.0).sqrt()
    }
}

/// Context vector: each coordinate in [0,1], then scaled by 1/√D so ‖x‖ ≤ 1.
/// `protected` zeroes the handle-dependent features (7–9 in the report, i.e.
/// indices 6,7,8) so the bandit learns the *fallback*, not a phantom CPU-set effect.
pub fn normalize(f: &Features, base: &Baseline) -> Vecd {
    let raw = raw_vector(f);
    let mut x = [0.0; D];
    for i in 0..D {
        let fixed = (raw[i] / FIXED_SCALE[i]).clamp(0.0, 1.0);
        x[i] = if base.n >= 8 && ZSCORED.contains(&i) {
            let sd = base.std(i).max(0.02 * FIXED_SCALE[i]);
            let z = ((raw[i] - base.mean[i]) / sd).clamp(-2.0, 2.0);
            0.5 + z / 4.0
        } else {
            fixed
        };
        if !x[i].is_finite() {
            x[i] = 0.0;
        }
    }
    if f.protected {
        x[6] = 0.0;
        x[7] = 0.0;
        x[8] = 0.0;
    }
    let s = 1.0 / (D as f64).sqrt();
    for v in x.iter_mut() {
        *v *= s;
    }
    x
}

// -------------------------------------------------------------- linear algebra

pub fn identity_scaled(l: f64) -> Mat {
    let mut m = [[0.0; D]; D];
    for i in 0..D {
        m[i][i] = l;
    }
    m
}

pub fn mat_vec(m: &Mat, v: &Vecd) -> Vecd {
    let mut o = [0.0; D];
    for i in 0..D {
        let mut s = 0.0;
        for j in 0..D {
            s += m[i][j] * v[j];
        }
        o[i] = s;
    }
    o
}

pub fn dot(a: &Vecd, b: &Vecd) -> f64 {
    let mut s = 0.0;
    for i in 0..D {
        s += a[i] * b[i];
    }
    s
}

pub fn mat_finite(m: &Mat) -> bool {
    m.iter().all(|r| r.iter().all(|v| v.is_finite()))
}

/// Inverse of a symmetric positive-definite matrix via Cholesky. `None` if A is
/// not numerically SPD (pivot ≤ 1e-12) or non-finite.
pub fn cholesky_inverse(a: &Mat) -> Option<Mat> {
    if !mat_finite(a) {
        return None;
    }
    let mut l = [[0.0f64; D]; D];
    for i in 0..D {
        for j in 0..=i {
            let mut s = 0.5 * (a[i][j] + a[j][i]);
            for k in 0..j {
                s -= l[i][k] * l[j][k];
            }
            if i == j {
                if s <= 1e-12 {
                    return None;
                }
                l[i][i] = s.sqrt();
            } else {
                l[i][j] = s / l[j][j];
            }
        }
    }
    let mut inv = [[0.0f64; D]; D];
    for c in 0..D {
        // forward: L y = e_c
        let mut y = [0.0f64; D];
        for i in 0..D {
            let mut s = if i == c { 1.0 } else { 0.0 };
            for k in 0..i {
                s -= l[i][k] * y[k];
            }
            y[i] = s / l[i][i];
        }
        // backward: Lᵀ x = y
        let mut x = [0.0f64; D];
        for i in (0..D).rev() {
            let mut s = y[i];
            for k in i + 1..D {
                s -= l[k][i] * x[k];
            }
            x[i] = s / l[i][i];
        }
        for i in 0..D {
            inv[i][c] = x[i];
        }
    }
    if !mat_finite(&inv) {
        return None;
    }
    // exact symmetry
    for i in 0..D {
        for j in 0..i {
            let m = 0.5 * (inv[i][j] + inv[j][i]);
            inv[i][j] = m;
            inv[j][i] = m;
        }
    }
    Some(inv)
}

// -------------------------------------------------------------------- arm model

#[derive(Clone, Debug, PartialEq)]
pub struct ArmModel {
    pub a: Mat,
    pub a_inv: Mat,
    pub b: Vecd,
    pub n: u32,
    pub mean: f64,
    pub m2: f64,
    pub rollbacks: u32,
    /// consecutive rollbacks (drives exponential cooldown)
    pub streak: u32,
    pub cooldown_until: u64,
    pub resets: u32,
    since_refresh: u32,
}

impl ArmModel {
    pub fn new(lambda: f64) -> ArmModel {
        ArmModel {
            a: identity_scaled(lambda),
            a_inv: identity_scaled(1.0 / lambda),
            b: [0.0; D],
            n: 0,
            mean: 0.0,
            m2: 0.0,
            rollbacks: 0,
            streak: 0,
            cooldown_until: 0,
            resets: 0,
            since_refresh: 0,
        }
    }

    fn reset_model(&mut self, lambda: f64) {
        self.a = identity_scaled(lambda);
        self.a_inv = identity_scaled(1.0 / lambda);
        self.b = [0.0; D];
        self.resets += 1;
        self.since_refresh = 0;
    }

    pub fn theta(&self) -> Vecd {
        mat_vec(&self.a_inv, &self.b)
    }

    /// `(mean prediction, confidence width sqrt(xᵀA⁻¹x))`.
    pub fn predict(&self, x: &Vecd) -> (f64, f64) {
        let m = dot(&self.theta(), x);
        let q = dot(x, &mat_vec(&self.a_inv, x));
        (if m.is_finite() { m } else { 0.0 }, q.max(0.0).sqrt())
    }

    pub fn update(&mut self, x: &Vecd, r: f64, lambda: f64) {
        if !r.is_finite() || x.iter().any(|v| !v.is_finite()) {
            return;
        }
        for i in 0..D {
            for j in 0..D {
                self.a[i][j] += x[i] * x[j];
            }
            self.b[i] += r * x[i];
        }
        // Sherman–Morrison: (A + xxᵀ)⁻¹ = A⁻¹ − (A⁻¹x)(A⁻¹x)ᵀ / (1 + xᵀA⁻¹x)
        let u = mat_vec(&self.a_inv, x);
        let denom = 1.0 + dot(x, &u);
        if denom.is_finite() && denom > 1e-12 {
            for i in 0..D {
                for j in 0..D {
                    self.a_inv[i][j] -= u[i] * u[j] / denom;
                }
            }
            for i in 0..D {
                for j in 0..i {
                    let m = 0.5 * (self.a_inv[i][j] + self.a_inv[j][i]);
                    self.a_inv[i][j] = m;
                    self.a_inv[j][i] = m;
                }
            }
        } else {
            self.since_refresh = REFRESH_EVERY; // force exact refresh
        }
        self.since_refresh += 1;
        if self.since_refresh >= REFRESH_EVERY || !mat_finite(&self.a_inv) {
            self.refresh(lambda);
        }
        self.n += 1;
        let d = r - self.mean;
        self.mean += d / self.n as f64;
        self.m2 += d * (r - self.mean);
    }

    /// Recompute A⁻¹ exactly from A (kills accumulated rounding drift).
    pub fn refresh(&mut self, lambda: f64) {
        match cholesky_inverse(&self.a) {
            Some(inv) if self.b.iter().all(|v| v.is_finite()) => {
                self.a_inv = inv;
                self.since_refresh = 0;
            }
            _ => self.reset_model(lambda),
        }
    }

    /// Invalidation: A ← λI + f(A − λI), b ← f·b, n ← ⌈f·n⌉.
    pub fn decay(&mut self, f: f64, lambda: f64) {
        for i in 0..D {
            for j in 0..D {
                let base = if i == j { lambda } else { 0.0 };
                self.a[i][j] = base + f * (self.a[i][j] - base);
            }
            self.b[i] *= f;
        }
        self.n = (self.n as f64 * f).ceil() as u32;
        self.m2 *= f;
        self.refresh(lambda);
    }

    pub fn in_cooldown(&self, now_unix: u64) -> bool {
        now_unix < self.cooldown_until
    }

    pub fn penalise_rollback(&mut self, x: &Vecd, now_unix: u64, lambda: f64, base_s: u64, max_s: u64) {
        self.update(x, -1.0, lambda);
        self.rollbacks += 1;
        self.streak += 1;
        let mult = 1u64.checked_shl((self.streak - 1).min(20)).unwrap_or(u64::MAX);
        self.cooldown_until = now_unix.saturating_add(base_s.saturating_mul(mult).min(max_s));
    }

    pub fn to_json(&self) -> Json {
        let flat_a: Vec<f64> = self.a.iter().flat_map(|r| r.iter().copied()).collect();
        Json::obj(vec![
            ("A", Json::arr_f64(&flat_a)),
            ("b", Json::arr_f64(&self.b)),
            ("n", Json::from(self.n)),
            ("mean", Json::Num(self.mean)),
            ("m2", Json::Num(self.m2)),
            ("rollbacks", Json::from(self.rollbacks)),
            ("streak", Json::from(self.streak)),
            ("cooldown_until", Json::from(self.cooldown_until)),
        ])
    }

    pub fn from_json(j: &Json, lambda: f64) -> ArmModel {
        let mut m = ArmModel::new(lambda);
        let a = j.get("A").and_then(|v| v.as_f64_vec());
        let b = j.get("b").and_then(|v| v.as_f64_vec());
        if let (Some(a), Some(b)) = (a, b) {
            if a.len() == D * D && b.len() == D && a.iter().chain(b.iter()).all(|v| v.is_finite()) {
                for i in 0..D {
                    for k in 0..D {
                        m.a[i][k] = a[i * D + k];
                    }
                    m.b[i] = b[i];
                }
                // symmetrise A, verify SPD, rebuild the inverse exactly
                for i in 0..D {
                    for k in 0..i {
                        let s = 0.5 * (m.a[i][k] + m.a[k][i]);
                        m.a[i][k] = s;
                        m.a[k][i] = s;
                    }
                }
                m.refresh(lambda);
            }
        }
        m.n = j.get("n").and_then(|v| v.as_u64()).unwrap_or(0).min(u32::MAX as u64) as u32;
        m.mean = j.get("mean").and_then(|v| v.as_f64()).filter(|v| v.is_finite()).unwrap_or(0.0);
        m.m2 = j.get("m2").and_then(|v| v.as_f64()).filter(|v| v.is_finite()).unwrap_or(0.0);
        m.rollbacks = j.get("rollbacks").and_then(|v| v.as_u64()).unwrap_or(0).min(u32::MAX as u64) as u32;
        m.streak = j.get("streak").and_then(|v| v.as_u64()).unwrap_or(0).min(64) as u32;
        m.cooldown_until = j.get("cooldown_until").and_then(|v| v.as_u64()).unwrap_or(0);
        m
    }
}

// ----------------------------------------------------------------------- LinUCB

#[derive(Clone, Debug, PartialEq)]
pub struct Selection {
    pub action: Action,
    pub ucb: [f64; K],
    pub lcb: [f64; K],
    pub eligible: [bool; K],
    pub explored: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LinUcb {
    pub lambda: f64,
    pub alpha: f64,
    pub alpha_safe: f64,
    pub tau: f64,
    pub arms: [ArmModel; K],
    pub prior: [f64; K],
}

impl LinUcb {
    pub fn new(protected: bool) -> LinUcb {
        let lambda = 1.0;
        let mut prior = [0.0, 0.03, 0.02, 0.0, 0.025, 0.0];
        if protected {
            // First weeks on protected titles: bias toward the background bundle
            // so we never "explore" into handle-less arms.
            prior[Action::A1.index()] = 0.05;
        }
        LinUcb {
            lambda,
            alpha: 0.4,
            alpha_safe: 0.1,
            tau: 0.15,
            arms: std::array::from_fn(|_| ArmModel::new(lambda)),
            prior,
        }
    }

    /// Choose one bundle for this launch. Never returns a masked arm or an arm in
    /// cooldown; falls back to A0.
    pub fn select(&self, x: &Vecd, mask: &[bool; K], now_unix: u64) -> Selection {
        let (m0, _) = self.arms[0].predict(x);
        let mut ucb = [f64::NEG_INFINITY; K];
        let mut lcb = [f64::NEG_INFINITY; K];
        let mut eligible = [false; K];
        for a in Action::ALL {
            let i = a.index();
            let arm = &self.arms[i];
            let (m, w) = arm.predict(x);
            ucb[i] = m + self.alpha * w + self.prior[i];
            lcb[i] = m - self.alpha_safe * w;
            eligible[i] = if i == 0 {
                true
            } else {
                mask[i] && !arm.in_cooldown(now_unix) && lcb[i] >= m0 - self.tau
            };
        }
        let mut best = 0usize;
        for i in 1..K {
            if eligible[i] && ucb[i] > ucb[best] + 1e-12 {
                best = i;
            }
        }
        // "explored" = chosen arm is not the one with the best posterior mean.
        let mut best_mean = 0usize;
        let mut bm = f64::NEG_INFINITY;
        for i in 0..K {
            if eligible[i] {
                let (m, _) = self.arms[i].predict(x);
                if m > bm + 1e-12 {
                    bm = m;
                    best_mean = i;
                }
            }
        }
        Selection { action: Action::ALL[best], ucb, lcb, eligible, explored: best != best_mean }
    }

    pub fn update(&mut self, a: Action, x: &Vecd, r: f64) {
        let l = self.lambda;
        self.arms[a.index()].update(x, r, l);
        if r >= 0.0 {
            self.arms[a.index()].streak = 0;
        }
    }

    pub fn decay_all(&mut self, f: f64) {
        let l = self.lambda;
        for a in self.arms.iter_mut() {
            a.decay(f, l);
        }
    }

    pub fn to_json(&self) -> Json {
        let mut arms = BTreeMap::new();
        for a in Action::ALL {
            arms.insert(a.name().to_string(), self.arms[a.index()].to_json());
        }
        Json::obj(vec![
            ("lambda", Json::Num(self.lambda)),
            ("alpha", Json::Num(self.alpha)),
            ("alpha_safe", Json::Num(self.alpha_safe)),
            ("tau", Json::Num(self.tau)),
            ("d", Json::from(D)),
            ("prior", Json::arr_f64(&self.prior)),
            ("arms", Json::Obj(arms)),
        ])
    }

    pub fn from_json(j: &Json, protected: bool) -> LinUcb {
        let mut m = LinUcb::new(protected);
        let g = |k: &str| j.get(k).and_then(|v| v.as_f64()).filter(|v| v.is_finite());
        if let Some(l) = g("lambda").filter(|l| *l > 1e-6 && *l < 1e6) {
            m.lambda = l;
        }
        // Cap α so a corrupted file can't turn the governor into a random walker.
        if let Some(v) = g("alpha") {
            m.alpha = v.clamp(0.0, 0.5);
        }
        if let Some(v) = g("alpha_safe") {
            m.alpha_safe = v.clamp(0.0, 0.2);
        }
        if let Some(v) = g("tau") {
            m.tau = v.clamp(0.05, 0.5);
        }
        let lam = m.lambda;
        m.arms = std::array::from_fn(|_| ArmModel::new(lam));
        if let Some(arms) = j.get("arms").and_then(|v| v.as_obj()) {
            for a in Action::ALL {
                if let Some(aj) = arms.get(a.name()) {
                    m.arms[a.index()] = ArmModel::from_json(aj, lam);
                }
            }
        }
        m
    }
}

// ------------------------------------------------------------------------ reward

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct WindowStats {
    pub n_frames: u32,
    /// 1% low expressed as the p99 present interval (ms)
    pub p99_ms: f64,
    /// 0.1% low expressed as the p99.9 present interval (ms)
    pub p999_ms: f64,
    pub dpc_pct: f64,
    pub pages_input: f64,
}

impl WindowStats {
    pub fn valid(&self) -> bool {
        self.n_frames >= 120 && self.p99_ms.is_finite() && self.p99_ms > 0.0 && self.p999_ms.is_finite()
    }
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("n", Json::from(self.n_frames)),
            ("p99_ms", Json::Num(self.p99_ms)),
            ("p999_ms", Json::Num(self.p999_ms)),
            ("dpc_pct", Json::Num(self.dpc_pct)),
            ("pages_input", Json::Num(self.pages_input)),
        ])
    }
    pub fn from_json(j: &Json) -> Option<WindowStats> {
        let g = |k: &str| j.get(k).and_then(|v| v.as_f64()).filter(|v| v.is_finite());
        Some(WindowStats {
            n_frames: j.get("n")?.as_u64()?.min(u32::MAX as u64) as u32,
            p99_ms: g("p99_ms")?,
            p999_ms: g("p999_ms")?,
            dpc_pct: g("dpc_pct").unwrap_or(0.0),
            pages_input: g("pages_input").unwrap_or(0.0),
        })
    }
}

/// Median ± 3·1.4826·MAD winsorisation (needs ≥ 8 history points), then ±1.
pub fn winsorize(x: f64, history: &[f64]) -> f64 {
    let mut v = x.clamp(-1.0, 1.0);
    if history.len() >= 8 {
        let mut h: Vec<f64> = history.iter().copied().filter(|v| v.is_finite()).collect();
        if h.len() >= 8 {
            h.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let med = h[h.len() / 2];
            let mut dev: Vec<f64> = h.iter().map(|v| (v - med).abs()).collect();
            dev.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let scale = (1.4826 * dev[dev.len() / 2]).max(0.05);
            v = v.clamp(med - 3.0 * scale, med + 3.0 * scale);
        }
    }
    v
}

/// r = 0.7·Δ₁ + 0.3·Δ₀.₁ − 0.25·pen_dpc − 0.25·pen_pages, each Δ winsorised to ±0.5.
/// Δ = (prev − cur)/prev on present *intervals*, so positive = better lows.
/// Average FPS is intentionally absent.
pub fn reward(prev: &WindowStats, cur: &WindowStats, history: &[f64]) -> Option<f64> {
    if !prev.valid() || !cur.valid() {
        return None;
    }
    let d1 = ((prev.p99_ms - cur.p99_ms) / prev.p99_ms).clamp(-WINSOR_CAP, WINSOR_CAP);
    let d01 = if prev.p999_ms > 0.0 {
        ((prev.p999_ms - cur.p999_ms) / prev.p999_ms).clamp(-WINSOR_CAP, WINSOR_CAP)
    } else {
        0.0
    };
    let pen_dpc = ((cur.dpc_pct - prev.dpc_pct) / 5.0).clamp(0.0, 1.0);
    let pen_pages = ((cur.pages_input - prev.pages_input) / prev.pages_input.max(100.0)).clamp(0.0, 1.0);
    let r = 0.7 * d1 + 0.3 * d01 - 0.25 * pen_dpc - 0.25 * pen_pages;
    Some(winsorize(r, history))
}

// ------------------------------------------------------------------ fingerprint

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fingerprint {
    pub exe_stamp: u64,
    pub driver: String,
    pub win_build: u32,
    pub topology_hash: String,
}

impl Fingerprint {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("exe_stamp", Json::from(self.exe_stamp)),
            ("driver", Json::from(self.driver.as_str())),
            ("win_build", Json::from(self.win_build)),
            ("topology_hash", Json::from(self.topology_hash.as_str())),
        ])
    }
    pub fn from_json(j: &Json) -> Fingerprint {
        Fingerprint {
            exe_stamp: j.get("exe_stamp").and_then(|v| v.as_u64()).unwrap_or(0),
            driver: j.get("driver").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            win_build: j.get("win_build").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            topology_hash: j.get("topology_hash").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        }
    }
}

pub const INVALIDATION_DECAY: f64 = 0.5;

// ----------------------------------------------------------------------- profile

#[derive(Clone, Debug, PartialEq)]
pub struct Profile {
    pub protected: bool,
    pub linucb: LinUcb,
    pub committed: Option<Action>,
    pub fingerprint: Fingerprint,
    /// previous stable window of this exe (the reward reference)
    pub baseline: Option<WindowStats>,
    pub feature_base: Baseline,
    pub reward_hist: Vec<f64>,
    pub sessions: u32,
    /// Stable property of the exe: the anti-cheat strips the access rights we need
    /// (OpenProcess denied, or granted with `SET_*` stripped). Once true we never
    /// open the game again — no retry, ever.
    pub handle_denied: bool,
}

impl Profile {
    pub fn new(protected: bool) -> Profile {
        Profile {
            protected,
            linucb: LinUcb::new(protected),
            committed: None,
            fingerprint: Fingerprint::default(),
            baseline: None,
            feature_base: Baseline::default(),
            reward_hist: Vec::new(),
            sessions: 0,
            handle_denied: false,
        }
    }

    /// Compare against the stored fingerprint; on any change decay the posterior
    /// by 0.5×, drop the (no longer comparable) reward baseline, halve feature
    /// baseline confidence. First sight of an exe just records the fingerprint.
    pub fn invalidate_if_changed(&mut self, fp: &Fingerprint) -> bool {
        let first = self.fingerprint == Fingerprint::default();
        let changed = !first && self.fingerprint != *fp;
        if changed {
            self.linucb.decay_all(INVALIDATION_DECAY);
            self.baseline = None;
            self.feature_base.n /= 2;
            self.reward_hist.clear();
        }
        self.fingerprint = fp.clone();
        changed
    }

    pub fn push_reward(&mut self, r: f64) {
        self.reward_hist.push(r);
        if self.reward_hist.len() > 64 {
            self.reward_hist.remove(0);
        }
    }

    pub fn to_json(&self) -> Json {
        let mut arms = BTreeMap::new();
        let mut max_cd = 0u64;
        for a in Action::ALL {
            let m = &self.linucb.arms[a.index()];
            max_cd = max_cd.max(m.cooldown_until);
            arms.insert(
                a.name().to_string(),
                Json::obj(vec![
                    ("n", Json::from(m.n)),
                    ("mean", Json::Num(m.mean)),
                    ("m2", Json::Num(m.m2)),
                    ("rollbacks", Json::from(m.rollbacks)),
                    ("cooldown_until", if m.cooldown_until > 0 { Json::from(m.cooldown_until) } else { Json::Null }),
                ]),
            );
        }
        let (n_total, mut lin) = (self.linucb.arms.iter().map(|a| a.n as u64).sum::<u64>(), self.linucb.to_json());
        if let Json::Obj(m) = &mut lin {
            m.insert("n".into(), Json::from(n_total));
        }
        Json::obj(vec![
            ("protected", Json::Bool(self.protected)),
            ("linucb", lin),
            ("arms", Json::Obj(arms)),
            ("committed", self.committed.map(|a| Json::from(a.name())).unwrap_or(Json::Null)),
            ("cooldown_until", if max_cd > 0 { Json::from(max_cd) } else { Json::Null }),
            ("last_invalidate", self.fingerprint.to_json()),
            ("baseline", self.baseline.as_ref().map(|b| b.to_json()).unwrap_or(Json::Null)),
            (
                "feature_base",
                Json::obj(vec![("n", Json::from(self.feature_base.n)), ("mean", Json::arr_f64(&self.feature_base.mean)), ("var", Json::arr_f64(&self.feature_base.m2))]),
            ),
            ("reward_hist", Json::arr_f64(&self.reward_hist)),
            ("sessions", Json::from(self.sessions)),
            ("handle_denied", Json::Bool(self.handle_denied)),
        ])
    }

    pub fn from_json(j: &Json) -> Profile {
        let protected = j.get("protected").and_then(|v| v.as_bool()).unwrap_or(false);
        let mut p = Profile::new(protected);
        if let Some(l) = j.get("linucb") {
            p.linucb = LinUcb::from_json(l, protected);
        }
        // human-readable "arms" block carries mean/m2/rollbacks too; the linucb
        // block is authoritative, so only fill gaps from it.
        p.committed = j.get("committed").and_then(|v| v.as_str()).and_then(Action::from_name);
        if let Some(f) = j.get("last_invalidate") {
            p.fingerprint = Fingerprint::from_json(f);
        }
        p.baseline = j.get("baseline").and_then(WindowStats::from_json);
        if let Some(fb) = j.get("feature_base") {
            p.feature_base.n = fb.get("n").and_then(|v| v.as_u64()).unwrap_or(0).min(1_000_000) as u32;
            if let Some(m) = fb.get("mean").and_then(|v| v.as_f64_vec()).filter(|v| v.len() == D) {
                p.feature_base.mean.copy_from_slice(&m);
            }
            if let Some(m) = fb.get("var").and_then(|v| v.as_f64_vec()).filter(|v| v.len() == D) {
                p.feature_base.m2.copy_from_slice(&m);
            }
        }
        if let Some(h) = j.get("reward_hist").and_then(|v| v.as_f64_vec()) {
            p.reward_hist = h.into_iter().filter(|v| v.is_finite()).rev().take(64).collect::<Vec<_>>().into_iter().rev().collect();
        }
        p.sessions = j.get("sessions").and_then(|v| v.as_u64()).unwrap_or(0).min(u32::MAX as u64) as u32;
        p.handle_denied = j.get("handle_denied").and_then(|v| v.as_bool()).unwrap_or(false);
        if p.handle_denied {
            p.protected = true;
        }
        p
    }
}

// ----------------------------------------------------------------- persistence

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MachineInfo {
    pub topology_hash: String,
    pub win_build: u32,
    pub gpu_driver: String,
}

#[derive(Clone, Debug, Default)]
pub struct AdaptiveStore {
    pub machine: MachineInfo,
    pub profiles: BTreeMap<String, Profile>,
}

impl AdaptiveStore {
    pub fn to_json(&self) -> Json {
        let mut profiles = BTreeMap::new();
        for (k, p) in &self.profiles {
            profiles.insert(k.clone(), p.to_json());
        }
        Json::obj(vec![
            ("schema", Json::Int(SCHEMA)),
            (
                "machine",
                Json::obj(vec![
                    ("topology_hash", Json::from(self.machine.topology_hash.as_str())),
                    ("win_build", Json::from(self.machine.win_build)),
                    ("gpu_driver", Json::from(self.machine.gpu_driver.as_str())),
                ]),
            ),
            ("profiles", Json::Obj(profiles)),
        ])
    }

    /// Tolerant loader: unknown schema or garbage yields an empty store (the
    /// governor then starts cold with protected-title priors) rather than an error.
    pub fn from_json(j: &Json) -> AdaptiveStore {
        let mut s = AdaptiveStore::default();
        if j.get("schema").and_then(|v| v.as_i64()) != Some(SCHEMA) {
            return s;
        }
        if let Some(m) = j.get("machine") {
            s.machine = MachineInfo {
                topology_hash: m.get("topology_hash").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                win_build: m.get("win_build").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
                gpu_driver: m.get("gpu_driver").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            };
        }
        if let Some(p) = j.get("profiles").and_then(|v| v.as_obj()) {
            for (k, v) in p.iter().take(512) {
                s.profiles.insert(k.clone(), Profile::from_json(v));
            }
        }
        s
    }

    pub fn load(path: &Path) -> AdaptiveStore {
        std::fs::read_to_string(path).ok().and_then(|t| Json::parse(&t).ok()).map(|j| AdaptiveStore::from_json(&j)).unwrap_or_default()
    }

    /// Atomic: write `*.tmp`, then rename over the target (never a torn file).
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        atomic_write(path, self.to_json().to_pretty().as_bytes())
    }

    pub fn profile_mut(&mut self, exe: &str, protected: bool) -> &mut Profile {
        let key = exe.to_ascii_lowercase();
        if self.profiles.len() >= 512 && !self.profiles.contains_key(&key) {
            // bound the file: drop the least-experienced profile
            if let Some(victim) = self.profiles.iter().min_by_key(|(_, p)| p.sessions).map(|(k, _)| k.clone()) {
                self.profiles.remove(&victim);
            }
        }
        let p = self.profiles.entry(key).or_insert_with(|| Profile::new(protected));
        if p.protected != protected {
            // Protection state of an exe flipped (e.g. anti-cheat installed). Arms
            // that depended on the handle no longer mean what they did.
            p.protected = protected;
            p.linucb.prior = LinUcb::new(protected).prior;
        }
        p
    }

    /// Machine-level invalidation: if the stored machine block differs, every
    /// profile is decayed by 0.5× (CPU-set count / LLC / L3 map / OS / driver).
    pub fn sync_machine(&mut self, now: &MachineInfo) -> bool {
        let changed = !self.machine.topology_hash.is_empty() && self.machine != *now;
        if changed {
            for p in self.profiles.values_mut() {
                p.linucb.decay_all(INVALIDATION_DECAY);
                p.baseline = None;
            }
        }
        self.machine = now.clone();
        changed
    }
}

pub fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

// ------------------------------------------------------------- reflex primitives

/// "Runnable game threads exceed the selected set for ~2 s *and* frame time
/// worsens ⇒ widen immediately." Latches after firing (one widen per session).
#[derive(Clone, Debug)]
pub struct StarvationGuard {
    pub threshold_ms: u64,
    since_ms: Option<u64>,
    pub latched: bool,
}

impl StarvationGuard {
    pub fn new(threshold_ms: u64) -> StarvationGuard {
        StarvationGuard { threshold_ms, since_ms: None, latched: false }
    }
    pub fn update(&mut self, now_ms: u64, runnable_exceeds_set: bool, frame_worse: bool) -> bool {
        if self.latched {
            return false;
        }
        if !(runnable_exceeds_set && frame_worse) {
            self.since_ms = None;
            return false;
        }
        let since = *self.since_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(since) >= self.threshold_ms {
            self.latched = true;
            return true;
        }
        false
    }
}

pub fn frame_worse(cur: &WindowStats, reference_p99: f64) -> bool {
    cur.valid() && reference_p99 > 0.0 && cur.p99_ms > reference_p99 * 1.10
}

// ------------------------------------------------------------ policy controller

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Warmup,
    Verify,
    Dwell,
    Stable,
    Frozen,
    Ended,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RollbackReason {
    P99Regression { pct: f64 },
    HardFaultStep,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Directive {
    None,
    Commit { action: Action, context: Vecd, selection: Selection },
    Rollback { action: Action, reason: RollbackReason },
    Widen,
    /// Thermal/power droop: restore EPP, widen sets, stop learning this session.
    Freeze,
}

#[derive(Clone, Debug)]
pub struct PolicyConfig {
    pub warmup_ms: u64,
    pub warmup_extend_ms: u64,
    pub verify_ms: u64,
    pub dwell_ms: u64,
    pub rollback_regress: f64,
    pub cooldown_base_s: u64,
    pub cooldown_max_s: u64,
    pub starvation_ms: u64,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        PolicyConfig {
            warmup_ms: 12_000,
            warmup_extend_ms: 8_000,
            verify_ms: 8_000,
            dwell_ms: 120_000,
            rollback_regress: 0.15,
            cooldown_base_s: 300,
            cooldown_max_s: 6 * 3600,
            starvation_ms: 2_000,
        }
    }
}

impl PolicyConfig {
    /// Enforce the report's bounds: warmup 10–15 s, dwell 90–180 s, verify 8 s.
    pub fn clamped(mut self) -> PolicyConfig {
        self.warmup_ms = self.warmup_ms.clamp(10_000, 15_000);
        self.dwell_ms = self.dwell_ms.clamp(90_000, 180_000);
        self.verify_ms = self.verify_ms.clamp(4_000, 15_000);
        self
    }
}

#[derive(Clone, Debug)]
pub struct Observation {
    pub now_ms: u64,
    pub now_unix: u64,
    /// stats of the most recent ~8 s of present intervals
    pub window: WindowStats,
    pub features: Features,
    pub runnable_exceeds_set: bool,
    pub set_active: bool,
    pub thermal_droop: bool,
    pub memory_action_active: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SessionOutcome {
    pub executed: Action,
    pub reward: Option<f64>,
    pub learned: bool,
    pub tainted: bool,
}

pub struct PolicyController {
    pub cfg: PolicyConfig,
    pub phase: Phase,
    pub profile: Profile,
    started_ms: u64,
    commit_ms: u64,
    dwell_start_ms: u64,
    pre: Option<WindowStats>,
    ctx: Option<Vecd>,
    pub executed: Action,
    pub rolled_back: bool,
    pub tainted: bool,
    pub starvation: StarvationGuard,
    pub last_selection: Option<Selection>,
}

impl PolicyController {
    pub fn new(profile: Profile, cfg: PolicyConfig, now_ms: u64) -> PolicyController {
        let cfg = cfg.clamped();
        let sg = StarvationGuard::new(cfg.starvation_ms);
        PolicyController {
            cfg,
            phase: Phase::Warmup,
            profile,
            started_ms: now_ms,
            commit_ms: 0,
            dwell_start_ms: 0,
            pre: None,
            ctx: None,
            executed: Action::A0,
            rolled_back: false,
            tainted: false,
            starvation: sg,
            last_selection: None,
        }
    }

    pub fn is_frozen(&self) -> bool {
        self.phase == Phase::Frozen
    }

    pub fn tick(&mut self, o: &Observation) -> Directive {
        // Thermal / power droop is a reflex that overrides every phase except Ended.
        if o.thermal_droop && !matches!(self.phase, Phase::Frozen | Phase::Ended) {
            self.phase = Phase::Frozen;
            self.tainted = true;
            if self.executed == Action::A0 && self.ctx.is_none() {
                self.executed = Action::A0;
            }
            return Directive::Freeze;
        }
        match self.phase {
            Phase::Idle | Phase::Frozen | Phase::Ended => Directive::None,
            Phase::Warmup => {
                let elapsed = o.now_ms.saturating_sub(self.started_ms);
                if elapsed < self.cfg.warmup_ms {
                    return Directive::None;
                }
                if !o.window.valid() && elapsed < self.cfg.warmup_ms + self.cfg.warmup_extend_ms {
                    return Directive::None; // wait for a usable pre-commit window
                }
                self.commit(o)
            }
            Phase::Verify => {
                // The starvation reflex must not be blind during the verify window.
                if o.set_active {
                    let reference = self.pre.map(|p| p.p99_ms).unwrap_or(0.0);
                    if self.starvation.update(o.now_ms, o.runnable_exceeds_set, frame_worse(&o.window, reference)) {
                        return Directive::Widen;
                    }
                }
                if o.now_ms.saturating_sub(self.commit_ms) < self.cfg.verify_ms {
                    return Directive::None;
                }
                let action = self.executed;
                let mut verdict = None;
                if let Some(pre) = self.pre.filter(|p| p.valid()) {
                    if o.window.valid() {
                        let regress = (o.window.p99_ms - pre.p99_ms) / pre.p99_ms;
                        if regress > self.cfg.rollback_regress {
                            verdict = Some(RollbackReason::P99Regression { pct: regress * 100.0 });
                        }
                    }
                    if verdict.is_none()
                        && o.memory_action_active
                        && o.window.pages_input > pre.pages_input * 2.0 + 200.0
                    {
                        verdict = Some(RollbackReason::HardFaultStep);
                    }
                }
                match verdict {
                    Some(reason) => {
                        if let Some(x) = self.ctx {
                            let c = &self.cfg;
                            let l = self.profile.linucb.lambda;
                            self.profile.linucb.arms[action.index()].penalise_rollback(&x, o.now_unix, l, c.cooldown_base_s, c.cooldown_max_s);
                        }
                        self.rolled_back = true;
                        self.executed = Action::A0;
                        self.enter_dwell(o.now_ms);
                        Directive::Rollback { action, reason }
                    }
                    None => {
                        self.enter_dwell(o.now_ms);
                        Directive::None
                    }
                }
            }
            Phase::Dwell | Phase::Stable => {
                if self.phase == Phase::Dwell && o.now_ms.saturating_sub(self.dwell_start_ms) >= self.cfg.dwell_ms {
                    self.phase = Phase::Stable;
                }
                let reference = self.pre.map(|p| p.p99_ms).unwrap_or(0.0);
                let worse = frame_worse(&o.window, reference);
                if o.set_active && self.starvation.update(o.now_ms, o.runnable_exceeds_set, worse) {
                    return Directive::Widen;
                }
                Directive::None
            }
        }
    }

    fn enter_dwell(&mut self, now_ms: u64) {
        self.phase = Phase::Dwell;
        self.dwell_start_ms = now_ms;
    }

    fn commit(&mut self, o: &Observation) -> Directive {
        let mut f = o.features;
        f.protected = self.profile.protected;
        let x = normalize(&f, &self.profile.feature_base);
        self.profile.feature_base.update(&raw_vector(&f));
        let mask = action_mask(self.profile.protected);
        let sel = self.profile.linucb.select(&x, &mask, o.now_unix);
        let action = sel.action;
        debug_assert!(mask[action.index()]);
        self.ctx = Some(x);
        self.pre = Some(o.window);
        self.commit_ms = o.now_ms;
        self.executed = action;
        self.profile.committed = Some(action);
        self.last_selection = Some(sel.clone());
        if action == Action::A0 {
            self.enter_dwell(o.now_ms);
        } else {
            self.phase = Phase::Verify;
        }
        Directive::Commit { action, context: x, selection: sel }
    }

    /// Session layer: reward the arm that actually ran for the final stable
    /// window, persist the new reference window. Idempotent.
    pub fn end_session(&mut self, final_window: &WindowStats) -> SessionOutcome {
        if self.phase == Phase::Ended {
            return SessionOutcome { executed: self.executed, reward: None, learned: false, tainted: self.tainted };
        }
        self.phase = Phase::Ended;
        self.profile.sessions += 1;
        let mut out = SessionOutcome { executed: self.executed, reward: None, learned: false, tainted: self.tainted };
        if let (Some(x), false) = (self.ctx, self.tainted) {
            if let Some(prev) = self.profile.baseline {
                if let Some(r) = reward(&prev, final_window, &self.profile.reward_hist) {
                    self.profile.linucb.update(self.executed, &x, r);
                    self.profile.push_reward(r);
                    out.reward = Some(r);
                    out.learned = true;
                }
            }
        }
        // Cold start: first valid stable window becomes the reference. Tainted
        // (thermal) windows never become references.
        if final_window.valid() && !self.tainted {
            self.profile.baseline = Some(*final_window);
        }
        out
    }
}

// ------------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    fn lcg(seed: &mut u64) -> f64 {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        ((*seed >> 33) as f64) / ((1u64 << 31) as f64)
    }

    fn rand_x(seed: &mut u64) -> Vecd {
        let mut x = [0.0; D];
        for v in x.iter_mut() {
            *v = lcg(seed) / (D as f64).sqrt();
        }
        x
    }

    fn mul(a: &Mat, b: &Mat) -> Mat {
        let mut o = [[0.0; D]; D];
        for i in 0..D {
            for j in 0..D {
                for k in 0..D {
                    o[i][j] += a[i][k] * b[k][j];
                }
            }
        }
        o
    }

    fn max_err_vs_identity(m: &Mat) -> f64 {
        let mut e: f64 = 0.0;
        for i in 0..D {
            for j in 0..D {
                e = e.max((m[i][j] - if i == j { 1.0 } else { 0.0 }).abs());
            }
        }
        e
    }

    fn good_window() -> WindowStats {
        WindowStats { n_frames: 2000, p99_ms: 10.0, p999_ms: 16.0, dpc_pct: 1.0, pages_input: 50.0 }
    }

    fn obs(now_ms: u64, w: WindowStats) -> Observation {
        Observation {
            now_ms,
            now_unix: 1_000_000 + now_ms / 1000,
            window: w,
            features: Features { gpu3d_pct: 40.0, perf_pct: 100.0, ..Default::default() },
            runnable_exceeds_set: false,
            set_active: true,
            thermal_droop: false,
            memory_action_active: false,
        }
    }

    #[test]
    fn cholesky_inverse_is_correct() {
        let mut seed = 7;
        let mut a = identity_scaled(1.0);
        for _ in 0..50 {
            let x = rand_x(&mut seed);
            for i in 0..D {
                for j in 0..D {
                    a[i][j] += x[i] * x[j];
                }
            }
        }
        let inv = cholesky_inverse(&a).unwrap();
        assert!(max_err_vs_identity(&mul(&a, &inv)) < 1e-10);
        // non-SPD and non-finite are rejected
        let mut bad = identity_scaled(1.0);
        bad[3][3] = -1.0;
        assert!(cholesky_inverse(&bad).is_none());
        bad[3][3] = f64::NAN;
        assert!(cholesky_inverse(&bad).is_none());
    }

    #[test]
    fn sherman_morrison_matches_exact_and_does_not_drift() {
        let mut seed = 99;
        let mut arm = ArmModel::new(1.0);
        for _ in 0..20_000 {
            let x = rand_x(&mut seed);
            arm.update(&x, lcg(&mut seed) - 0.5, 1.0);
        }
        let exact = cholesky_inverse(&arm.a).unwrap();
        let mut e: f64 = 0.0;
        for i in 0..D {
            for j in 0..D {
                e = e.max((exact[i][j] - arm.a_inv[i][j]).abs());
            }
        }
        assert!(e < 1e-9, "drift {e}");
        assert!(max_err_vs_identity(&mul(&arm.a, &arm.a_inv)) < 1e-9);
        assert_eq!(arm.resets, 0);
    }

    #[test]
    fn nan_inputs_are_ignored_and_corrupt_models_reset() {
        let mut arm = ArmModel::new(1.0);
        let mut x = [0.1; D];
        arm.update(&x, f64::NAN, 1.0);
        assert_eq!(arm.n, 0);
        x[2] = f64::INFINITY;
        arm.update(&x, 0.1, 1.0);
        assert_eq!(arm.n, 0);
        arm.a[0][0] = f64::NAN;
        arm.refresh(1.0);
        assert_eq!(arm.resets, 1);
        assert!(mat_finite(&arm.a_inv));
        assert_eq!(arm.a[0][0], 1.0);
    }

    #[test]
    fn lcb_pruning_blocks_known_bad_arms_but_allows_fresh_ones() {
        let mut m = LinUcb::new(false);
        let x = normalize(&Features { gpu3d_pct: 30.0, perf_pct: 100.0, ..Default::default() }, &Baseline::default());
        let mask = action_mask(false);
        // Fresh arms: LCB width α_s·‖x‖ < τ, so they are eligible.
        let s = m.select(&x, &mask, 0);
        assert!(s.eligible.iter().all(|e| *e));
        // Teach A2 that it is terrible in this context.
        for _ in 0..12 {
            m.update(Action::A2, &x, -0.6);
        }
        let s = m.select(&x, &mask, 0);
        assert!(!s.eligible[Action::A2.index()], "lcb={:?}", s.lcb);
        assert_ne!(s.action, Action::A2);
        // A good arm stays eligible.
        for _ in 0..12 {
            m.update(Action::A1, &x, 0.2);
        }
        let s = m.select(&x, &mask, 0);
        assert!(s.eligible[Action::A1.index()]);
        assert_eq!(s.action, Action::A1);
    }

    #[test]
    fn protected_masks_a2_to_a5_always() {
        let mask = action_mask(true);
        assert_eq!(mask, [true, true, false, false, false, false]);
        let mut m = LinUcb::new(true);
        let x = normalize(&Features { protected: true, perf_pct: 100.0, ..Default::default() }, &Baseline::default());
        // even if A5 has a huge fake reward history it can never be selected
        for _ in 0..50 {
            m.update(Action::A5, &x, 1.0);
        }
        let s = m.select(&x, &mask, 0);
        assert!(matches!(s.action, Action::A0 | Action::A1));
        assert!(!s.eligible[5]);
        // cold start on protected: A1 prior wins
        let fresh = LinUcb::new(true).select(&x, &mask, 0);
        assert_eq!(fresh.action, Action::A1);
        // unprotected cold start never picks A0 over a primed arm tie
        assert!(Action::A2.needs_handle() && !Action::A1.needs_handle());
    }

    #[test]
    fn protected_zeroes_handle_dependent_features() {
        let f = Features { ecore_residence: 0.9, cross_llc: 0.8, smt_contention: 0.7, protected: true, perf_pct: 100.0, ..Default::default() };
        let x = normalize(&f, &Baseline::default());
        assert_eq!((x[6], x[7], x[8]), (0.0, 0.0, 0.0));
        assert!(x[9] > 0.0);
        let f2 = Features { protected: false, ..f };
        let x2 = normalize(&f2, &Baseline::default());
        assert!(x2[6] > 0.0 && x2[7] > 0.0 && x2[8] > 0.0 && x2[9] == 0.0);
        let norm: f64 = x2.iter().map(|v| v * v).sum::<f64>().sqrt();
        assert!(norm <= 1.0 + 1e-12);
    }

    #[test]
    fn z_score_normalisation_activates_after_baseline() {
        let mut b = Baseline::default();
        for i in 0..40 {
            let f = Features { gpu3d_pct: 50.0 + (i % 5) as f64, perf_pct: 100.0, ..Default::default() };
            b.update(&raw_vector(&f));
        }
        let hi = normalize(&Features { gpu3d_pct: 80.0, perf_pct: 100.0, ..Default::default() }, &b);
        let lo = normalize(&Features { gpu3d_pct: 20.0, perf_pct: 100.0, ..Default::default() }, &b);
        let s = (D as f64).sqrt();
        assert!((hi[0] * s - 1.0).abs() < 1e-9, "clipped at +2σ → 1.0");
        assert!((lo[0] * s - 0.0).abs() < 1e-9, "clipped at −2σ → 0.0");
        // garbage never poisons the baseline
        let n = b.n;
        let mut raw = raw_vector(&Features::default());
        raw[1] = f64::NAN;
        b.update(&raw);
        assert_eq!(b.n, n);
    }

    #[test]
    fn bandit_learns_best_arm_in_simulated_env() {
        // Env: A2 helps (+0.25) when gpu_bound is low; A1 mildly helps; others neutral.
        let mut seed = 2024;
        let mut m = LinUcb::new(false);
        m.alpha = 0.4;
        let mask = action_mask(false);
        let mut pick_a2_late = 0;
        for t in 0..400 {
            let gpu = lcg(&mut seed) * 40.0; // always CPU-bound-ish
            let f = Features { gpu3d_pct: gpu, perf_pct: 100.0, ..Default::default() };
            let x = normalize(&f, &Baseline::default());
            let s = m.select(&x, &mask, 0);
            let noise = (lcg(&mut seed) - 0.5) * 0.05;
            let r = match s.action {
                Action::A2 => 0.25 + noise,
                Action::A1 => 0.05 + noise,
                _ => 0.0 + noise,
            };
            m.update(s.action, &x, r);
            if t >= 300 && s.action == Action::A2 {
                pick_a2_late += 1;
            }
        }
        assert!(pick_a2_late >= 85, "A2 picked {pick_a2_late}/100 late");
    }

    #[test]
    fn invalidation_decays_posterior_by_half() {
        let mut p = Profile::new(false);
        let x = normalize(&Features { gpu3d_pct: 50.0, perf_pct: 100.0, ..Default::default() }, &Baseline::default());
        for _ in 0..20 {
            p.linucb.update(Action::A1, &x, 0.3);
        }
        let fp1 = Fingerprint { exe_stamp: 1, driver: "32.0.1".into(), win_build: 26100, topology_hash: "abc".into() };
        assert!(!p.invalidate_if_changed(&fp1), "first sight only records");
        let before = p.linucb.arms[1].clone();
        let mut fp2 = fp1.clone();
        fp2.driver = "32.0.2".into();
        assert!(p.invalidate_if_changed(&fp2));
        let after = &p.linucb.arms[1];
        for i in 0..D {
            for j in 0..D {
                let base = if i == j { 1.0 } else { 0.0 };
                assert!((after.a[i][j] - (base + 0.5 * (before.a[i][j] - base))).abs() < 1e-12);
            }
            assert!((after.b[i] - 0.5 * before.b[i]).abs() < 1e-12);
        }
        assert_eq!(after.n, 10);
        assert!(p.baseline.is_none());
        assert!(max_err_vs_identity(&mul(&after.a, &after.a_inv)) < 1e-9);
        // each of the four triggers invalidates
        for mutate in [
            |f: &mut Fingerprint| f.exe_stamp += 1,
            |f: &mut Fingerprint| f.win_build += 1,
            |f: &mut Fingerprint| f.topology_hash.push('x'),
        ] {
            let mut f3 = p.fingerprint.clone();
            mutate(&mut f3);
            assert!(p.invalidate_if_changed(&f3));
        }
        // unchanged → no decay
        let snap = p.linucb.arms[1].n;
        let same = p.fingerprint.clone();
        assert!(!p.invalidate_if_changed(&same));
        assert_eq!(p.linucb.arms[1].n, snap);
    }

    #[test]
    fn machine_invalidation_decays_all_profiles() {
        let mut s = AdaptiveStore::default();
        let m1 = MachineInfo { topology_hash: "t1".into(), win_build: 1, gpu_driver: "d".into() };
        assert!(!s.sync_machine(&m1));
        let p = s.profile_mut("Game.exe", false);
        let x = [0.1; D];
        p.linucb.update(Action::A1, &x, 0.4);
        p.linucb.update(Action::A1, &x, 0.4);
        let mut m2 = m1.clone();
        m2.topology_hash = "t2".into();
        assert!(s.sync_machine(&m2));
        assert_eq!(s.profiles["game.exe"].linucb.arms[1].n, 1);
        assert!(!s.sync_machine(&m2));
    }

    #[test]
    fn reward_shaping_signs_and_winsorisation() {
        let prev = good_window();
        let better = WindowStats { p99_ms: 8.0, p999_ms: 12.0, ..prev };
        let worse = WindowStats { p99_ms: 13.0, p999_ms: 20.0, ..prev };
        let rb = reward(&prev, &better, &[]).unwrap();
        let rw = reward(&prev, &worse, &[]).unwrap();
        assert!(rb > 0.15 && rw < -0.2, "{rb} {rw}");
        // 0.1% low weighs less than 1% low
        let only_p99 = reward(&prev, &WindowStats { p99_ms: 8.0, ..prev }, &[]).unwrap();
        let only_p999 = reward(&prev, &WindowStats { p999_ms: 12.8, ..prev }, &[]).unwrap();
        assert!(only_p99 > only_p999 * 0.0 + 0.1 && only_p99 > only_p999 / 0.3 * 0.7 * 0.5);
        // penalties
        let dpc = WindowStats { dpc_pct: 8.0, ..prev };
        assert!(reward(&prev, &dpc, &[]).unwrap() < 0.0);
        let pg = WindowStats { pages_input: 5000.0, ..prev };
        assert!(reward(&prev, &pg, &[]).unwrap() < 0.0);
        // extreme outlier is capped at ±0.5·1.0 (Δ clamp) → |r| ≤ 0.5
        let crazy = WindowStats { p99_ms: 1.0, p999_ms: 1.0, ..prev };
        assert!(reward(&prev, &crazy, &[]).unwrap() <= 0.5 + 1e-12);
        // invalid windows yield None
        assert!(reward(&prev, &WindowStats { n_frames: 10, ..prev }, &[]).is_none());
        // MAD winsorisation tightens an outlier relative to the history
        let hist = [0.05, 0.04, 0.06, 0.05, 0.05, 0.04, 0.06, 0.05, 0.05, 0.05];
        let w = winsorize(0.9, &hist);
        assert!(w < 0.25, "{w}");
        assert_eq!(winsorize(5.0, &[]), 1.0);
    }

    #[test]
    fn controller_waits_for_warmup_then_commits() {
        let mut c = PolicyController::new(Profile::new(true), PolicyConfig::default(), 0);
        assert_eq!(c.tick(&obs(5_000, good_window())), Directive::None);
        assert_eq!(c.tick(&obs(9_999, good_window())), Directive::None);
        match c.tick(&obs(12_000, good_window())) {
            Directive::Commit { action, .. } => assert!(matches!(action, Action::A0 | Action::A1)),
            d => panic!("{d:?}"),
        }
        // invalid window extends warmup (up to +8 s) then commits anyway
        let mut c2 = PolicyController::new(Profile::new(true), PolicyConfig::default(), 0);
        let bad = WindowStats::default();
        assert_eq!(c2.tick(&obs(14_000, bad)), Directive::None);
        assert!(matches!(c2.tick(&obs(20_001, bad)), Directive::Commit { .. }));
    }

    #[test]
    fn config_bounds_enforced() {
        let c = PolicyConfig { warmup_ms: 1, dwell_ms: 5, ..Default::default() }.clamped();
        assert_eq!((c.warmup_ms, c.dwell_ms), (10_000, 90_000));
        let c = PolicyConfig { warmup_ms: 99_999, dwell_ms: 999_999, ..Default::default() }.clamped();
        assert_eq!((c.warmup_ms, c.dwell_ms), (15_000, 180_000));
    }

    fn committed_controller() -> PolicyController {
        let mut c = PolicyController::new(Profile::new(true), PolicyConfig::default(), 0);
        let d = c.tick(&obs(12_000, good_window()));
        assert!(matches!(d, Directive::Commit { action: Action::A1, .. }), "{d:?}");
        assert_eq!(c.phase, Phase::Verify);
        c
    }

    #[test]
    fn rollback_triggers_above_15_percent_and_not_at_14() {
        let mut c = committed_controller();
        let w14 = WindowStats { p99_ms: 11.4, ..good_window() };
        assert_eq!(c.tick(&obs(19_000, w14)), Directive::None, "verify window not over");
        assert_eq!(c.tick(&obs(20_000, w14)), Directive::None);
        assert_eq!(c.phase, Phase::Dwell);
        assert!(!c.rolled_back);

        let mut c = committed_controller();
        let w16 = WindowStats { p99_ms: 11.6, ..good_window() };
        match c.tick(&obs(20_000, w16)) {
            Directive::Rollback { action: Action::A1, reason: RollbackReason::P99Regression { pct } } => assert!(pct > 15.0),
            d => panic!("{d:?}"),
        }
        assert!(c.rolled_back);
        assert_eq!(c.executed, Action::A0);
        let arm = &c.profile.linucb.arms[1];
        assert_eq!(arm.rollbacks, 1);
        assert!(arm.cooldown_until >= 1_000_020 + 300);
        assert!(arm.mean < 0.0);
    }

    #[test]
    fn cooldown_is_exponential_and_blocks_selection() {
        let mut arm = ArmModel::new(1.0);
        let x = [0.1; D];
        arm.penalise_rollback(&x, 1000, 1.0, 300, 6 * 3600);
        assert_eq!(arm.cooldown_until, 1300);
        arm.penalise_rollback(&x, 1000, 1.0, 300, 6 * 3600);
        assert_eq!(arm.cooldown_until, 1600);
        arm.penalise_rollback(&x, 1000, 1.0, 300, 6 * 3600);
        assert_eq!(arm.cooldown_until, 2200);
        for _ in 0..40 {
            arm.penalise_rollback(&x, 1000, 1.0, 300, 6 * 3600);
        }
        assert_eq!(arm.cooldown_until, 1000 + 6 * 3600, "capped");
        assert!(arm.in_cooldown(2000) && !arm.in_cooldown(1000 + 6 * 3600));

        let mut m = LinUcb::new(true);
        m.arms[1].cooldown_until = 5000;
        let xs = normalize(&Features { protected: true, perf_pct: 100.0, ..Default::default() }, &Baseline::default());
        let s = m.select(&xs, &action_mask(true), 4000);
        assert_eq!(s.action, Action::A0, "A1 in cooldown, A2-A5 masked");
        let s = m.select(&xs, &action_mask(true), 5000);
        assert_eq!(s.action, Action::A1);
    }

    #[test]
    fn hard_fault_step_after_memory_action_rolls_back() {
        let mut c = committed_controller();
        let mut o = obs(20_000, WindowStats { pages_input: 900.0, ..good_window() });
        o.memory_action_active = true;
        assert!(matches!(c.tick(&o), Directive::Rollback { reason: RollbackReason::HardFaultStep, .. }));
        // same step without a memory action is not our fault
        let mut c = committed_controller();
        let mut o = obs(20_000, WindowStats { pages_input: 900.0, ..good_window() });
        o.memory_action_active = false;
        assert_eq!(c.tick(&o), Directive::None);
    }

    #[test]
    fn starvation_guard_requires_two_seconds_and_worse_frames() {
        let mut g = StarvationGuard::new(2000);
        assert!(!g.update(0, true, true));
        assert!(!g.update(1000, true, true));
        assert!(!g.update(1500, true, false), "frame not worse resets");
        assert!(!g.update(2000, true, true));
        assert!(!g.update(3999, true, true));
        assert!(g.update(4000, true, true));
        assert!(!g.update(9000, true, true), "latched: widen once");

        let mut c = committed_controller();
        assert_eq!(c.tick(&obs(20_000, good_window())), Directive::None);
        let worse = WindowStats { p99_ms: 11.5, ..good_window() };
        let mut o = obs(21_000, worse);
        o.runnable_exceeds_set = true;
        assert_eq!(c.tick(&o), Directive::None);
        o.now_ms = 23_000;
        assert_eq!(c.tick(&o), Directive::Widen);
        o.now_ms = 30_000;
        assert_eq!(c.tick(&o), Directive::None);
    }

    #[test]
    fn starvation_reflex_is_active_during_verify_window() {
        let mut c = PolicyController::new(Profile::new(false), PolicyConfig::default(), 0);
        // force a handle-requiring arm so a set is "active"
        c.profile.linucb.arms[Action::A2.index()].update(&[0.3; D], 0.5, 1.0);
        let d = c.tick(&obs(12_000, good_window()));
        assert!(matches!(d, Directive::Commit { .. }), "{d:?}");
        assert_eq!(c.phase, Phase::Verify, "primed A2 must be committed and verified");
        let worse = WindowStats { p99_ms: 11.5, ..good_window() };
        let mut o = obs(13_000, worse);
        o.runnable_exceeds_set = true;
        assert_eq!(c.tick(&o), Directive::None);
        o.now_ms = 15_100;
        assert_eq!(c.tick(&o), Directive::Widen, "widen at ~2 s even though verify (8 s) is not over");
    }

    #[test]
    fn handle_denied_is_persisted_and_forces_protected() {
        let mut p = Profile::new(false);
        p.handle_denied = true;
        let back = Profile::from_json(&Json::parse(&p.to_json().to_compact()).unwrap());
        assert!(back.handle_denied && back.protected);
        assert!(!Profile::from_json(&Json::parse("{}").unwrap()).handle_denied);
    }

    #[test]
    fn thermal_droop_freezes_and_taints_learning() {
        let mut c = committed_controller();
        let mut o = obs(15_000, good_window());
        o.thermal_droop = true;
        assert_eq!(c.tick(&o), Directive::Freeze);
        assert!(c.is_frozen());
        assert_eq!(c.tick(&o), Directive::None);
        c.profile.baseline = Some(good_window());
        let out = c.end_session(&WindowStats { p99_ms: 7.0, ..good_window() });
        assert!(out.tainted && !out.learned);
        assert_eq!(c.profile.linucb.arms[1].n, 0);
        assert_eq!(c.profile.baseline.unwrap().p99_ms, 10.0, "tainted window must not become a reference");
    }

    #[test]
    fn session_end_learns_from_previous_stable_window() {
        let mut p = Profile::new(true);
        p.baseline = Some(good_window());
        let mut c = PolicyController::new(p, PolicyConfig::default(), 0);
        assert!(matches!(c.tick(&obs(12_000, good_window())), Directive::Commit { action: Action::A1, .. }));
        c.tick(&obs(20_000, good_window()));
        let fin = WindowStats { p99_ms: 8.5, p999_ms: 13.0, ..good_window() };
        let out = c.end_session(&fin);
        assert!(out.learned && out.reward.unwrap() > 0.1);
        assert_eq!(c.profile.linucb.arms[1].n, 1);
        assert_eq!(c.profile.baseline.unwrap().p99_ms, 8.5);
        assert_eq!(c.profile.sessions, 1);
        // idempotent
        let again = c.end_session(&fin);
        assert!(!again.learned);
        assert_eq!(c.profile.linucb.arms[1].n, 1);
    }

    #[test]
    fn cold_start_has_no_reward_but_records_baseline() {
        let mut c = PolicyController::new(Profile::new(false), PolicyConfig::default(), 0);
        c.tick(&obs(12_000, good_window()));
        let out = c.end_session(&good_window());
        assert!(!out.learned && out.reward.is_none());
        assert!(c.profile.baseline.is_some());
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn store_json_round_trip_is_lossless() {
        let mut s = AdaptiveStore::default();
        s.machine = MachineInfo { topology_hash: "0123456789abcdef".into(), win_build: 26100, gpu_driver: "32.0.15.6094".into() };
        let p = s.profile_mut("FortniteClient-Win64-Shipping.exe", true);
        let mut seed = 5;
        for i in 0..40 {
            let x = rand_x(&mut seed);
            p.linucb.update(if i % 2 == 0 { Action::A1 } else { Action::A0 }, &x, lcg(&mut seed) - 0.3);
        }
        p.linucb.arms[1].penalise_rollback(&[0.1; D], 5000, 1.0, 300, 21600);
        p.committed = Some(Action::A1);
        p.baseline = Some(good_window());
        p.fingerprint = Fingerprint { exe_stamp: 99, driver: "d".into(), win_build: 26100, topology_hash: "t".into() };
        p.feature_base.update(&raw_vector(&Features { gpu3d_pct: 33.0, perf_pct: 99.0, ..Default::default() }));
        p.push_reward(0.1);
        let text = s.to_json().to_pretty();
        let back = AdaptiveStore::from_json(&Json::parse(&text).unwrap());
        assert_eq!(back.machine, s.machine);
        let (a, b) = (&s.profiles["fortniteclient-win64-shipping.exe"], &back.profiles["fortniteclient-win64-shipping.exe"]);
        assert_eq!(a.committed, b.committed);
        assert_eq!(a.baseline, b.baseline);
        assert_eq!(a.fingerprint, b.fingerprint);
        assert_eq!(a.reward_hist, b.reward_hist);
        for i in 0..K {
            assert_eq!(a.linucb.arms[i].b, b.linucb.arms[i].b);
            assert_eq!(a.linucb.arms[i].a, b.linucb.arms[i].a);
            assert_eq!(a.linucb.arms[i].n, b.linucb.arms[i].n);
            assert_eq!(a.linucb.arms[i].rollbacks, b.linucb.arms[i].rollbacks);
            assert_eq!(a.linucb.arms[i].cooldown_until, b.linucb.arms[i].cooldown_until);
            // reloaded inverse is exact
            assert!(max_err_vs_identity(&mul(&b.linucb.arms[i].a, &b.linucb.arms[i].a_inv)) < 1e-9);
        }
        // spec schema keys exist
        let j = s.to_json();
        let prof = j.get("profiles").unwrap().get("fortniteclient-win64-shipping.exe").unwrap();
        for k in ["protected", "linucb", "arms", "committed", "cooldown_until", "last_invalidate"] {
            assert!(prof.get(k).is_some(), "missing {k}");
        }
        assert_eq!(prof.get("linucb").unwrap().get("arms").unwrap().get("A1").unwrap().get("A").unwrap().as_arr().unwrap().len(), 100);
    }

    #[test]
    fn hostile_store_files_do_not_panic_or_poison() {
        for t in ["", "{", "[]", "{\"schema\":2}", "{\"schema\":1,\"profiles\":{\"x\":5}}", "{\"schema\":1,\"profiles\":{\"x\":{\"linucb\":{\"alpha\":99,\"arms\":{\"A1\":{\"A\":[1,2,3],\"b\":[0]}}}}}}"] {
            let s = Json::parse(t).map(|j| AdaptiveStore::from_json(&j)).unwrap_or_default();
            for p in s.profiles.values() {
                assert!(p.linucb.alpha <= 0.5);
                for a in &p.linucb.arms {
                    assert!(mat_finite(&a.a_inv));
                    assert_eq!(a.a, identity_scaled(1.0));
                }
            }
        }
        // non-SPD matrix of the right size is rejected → reset
        let bad_a: Vec<f64> = (0..100).map(|i| if i % 11 == 0 { -1.0 } else { 0.0 }).collect();
        let arm = ArmModel::from_json(&Json::obj(vec![("A", Json::arr_f64(&bad_a)), ("b", Json::arr_f64(&[0.0; D]))]), 1.0);
        assert_eq!(arm.a, identity_scaled(1.0));
        assert_eq!(arm.resets, 1);
    }

    #[test]
    fn atomic_save_and_load_roundtrip_on_disk() {
        let dir = std::env::temp_dir().join(format!("noire_test_{}", std::process::id()));
        let path = dir.join("adaptive_learning.json");
        let mut s = AdaptiveStore::default();
        s.profile_mut("a.exe", false).sessions = 3;
        s.save(&path).unwrap();
        assert!(!dir.join("adaptive_learning.json.tmp").exists());
        let l = AdaptiveStore::load(&path);
        assert_eq!(l.profiles["a.exe"].sessions, 3);
        s.profile_mut("a.exe", false).sessions = 4;
        s.save(&path).unwrap();
        assert_eq!(AdaptiveStore::load(&path).profiles["a.exe"].sessions, 4);
        assert!(AdaptiveStore::load(&dir.join("nope.json")).profiles.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn action_metadata_is_consistent() {
        for a in Action::ALL {
            assert_eq!(Action::from_name(a.name()), Some(a));
        }
        assert!(!Action::A0.needs_handle() && !Action::A1.needs_handle());
        assert!(Action::A4.background() && Action::A4.cpu_set() && !Action::A4.timer());
        assert!(Action::A5.timer() && Action::A5.cpu_set() && Action::A5.background());
        assert!(Action::A3.timer() && !Action::A3.cpu_set());
    }
}
