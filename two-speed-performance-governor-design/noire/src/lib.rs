//! NOIRE v5.1 — two-speed closed-loop governor.
//!
//! Module map (see NOIRE_v5_1_Integration_Guide.md):
//! * `v5_common::{ffi,json}`  — hand-written Win32 FFI + manual JSON.
//! * `telemetry::perf_probe`  — always-on PDH + present-path ETW, burst ETW.
//! * `governor::topology`     — CPU-set / cache topology model and planners.
//! * `governor::contextual_bandit` — d=10 safe LinUCB + policy state machine.
//! * `governor::session_governor`  — reversible OS levers with undo journal.
//! * `governor::irq_advisor`  — opt-in, boot-scoped IRQ affinity advisor.
//! * `v5_bridge`              — facade consumed by watcher.rs / noire-gui.
//!
//! Everything that does not touch the OS compiles and unit-tests on any host;
//! only the `extern "system"` calls are `cfg(windows)`.

#![allow(unknown_lints)]
#![allow(clippy::too_many_arguments)]
// `is_multiple_of` needs Rust >= 1.90; NOIRE's MSRV is 1.82 (is_none_or).
#![allow(clippy::manual_is_multiple_of)]

pub mod governor;
pub mod telemetry;
pub mod v5_bridge;
pub mod v5_common;
