# NOIRE v5.1 — Two-Speed Governor: Integration Guide

Pure Rust, **zero crates**. MSRV **1.82** (`Option::is_none_or`, `offset_of!` in tests, `inspect_err`).
Targets: `x86_64-pc-windows-gnu` (MinGW) and `x86_64-pc-windows-msvc`.

## 1. Drop-in file map

```
Cargo.toml                         [dependencies] stays EMPTY (invariant)
build.rs                           emits `cargo:rustc-link-lib=dylib=…`
src/lib.rs                         pub mod governor; telemetry; v5_bridge; v5_common;
src/v5_common/{mod,ffi,json}.rs
src/telemetry/{mod,perf_probe}.rs
src/governor/{mod,topology,contextual_bandit,session_governor,irq_advisor}.rs
src/v5_bridge.rs
```

If `noire_core` is already a crate with its own `lib.rs`, add only these lines:

```rust
pub mod v5_common { pub mod ffi; pub mod json; }   // or keep your existing v5_common/mod.rs and add `pub mod ffi; pub mod json;`
pub mod telemetry { pub mod perf_probe; }
pub mod governor  { pub mod topology; pub mod contextual_bandit; pub mod session_governor; pub mod irq_advisor; }
pub mod v5_bridge;
```

> If your existing `v5_common::ffi` already declares some of the same imports (e.g. `CloseHandle`),
> there is no conflict: this module keeps its raw imports in a private `mod sys`, so only the safe
> wrappers (`open_process`, `RegKey`, `PdhQuery`, …) and the `#[repr(C)]` types are public.

## 2. `build.rs`

The supplied `build.rs` links `kernel32 user32 advapi32 ntdll pdh tdh powrprof wevtapi setupapi cfgmgr32`.
The extern blocks also carry `#[link(name = …, kind = "dylib")]`, so the crate links even if a
downstream `build.rs` omits some of them. `wevtapi`, `setupapi`, `cfgmgr32` are linked for GUI-side device
enumeration but **not used by v5.1 code** (the IRQ advisor enumerates through the registry).

MinGW notes: all import libraries above ship with `mingw-w64` (`libpdh.a`, `libtdh.a`, `libpowrprof.a`, `libntdll.a`, …).
No `-municode`, no CRT additions.

## 3. `watcher.rs` wiring (Session 0 SYSTEM daemon)

```rust
use noire_core::v5_bridge;

fn main() {
    let _mutex = acquire_global_mutex("Global\\NoireWatcherMutex");   // existing
    // 1) FIRST thing: crash recovery + orphan-ETW cleanup + topology + sensors.
    if let Err(e) = v5_bridge::init(None) {          // None = C:\FortniteLatencyOptimizations
        log(format!("v5 init failed: {e}"));          // watcher keeps running without v5
    }
    let mut tracked: Option<u32> = None;
    loop {
        // existing game detection yields (pid, exe_name, full_path)
        match (detect_game(), tracked) {
            (Some(g), None) => {
                if v5_bridge::on_game_start(g.pid, &g.exe, g.path.as_deref()).is_ok() { tracked = Some(g.pid); }
            }
            (None, Some(_)) => { v5_bridge::on_game_stop(); tracked = None; }
            _ => {}
        }
        v5_bridge::tick();                            // ~1 Hz; cheap (one NtQuerySystemInformation + a few locks)
        std::thread::sleep(std::time::Duration::from_secs(1));
        if stop_requested() { break; }
    }
    v5_bridge::shutdown();                            // restores QoS / CPU sets / EPP, stops ETW
}
```

Service control handler (`SERVICE_CONTROL_STOP` / `SHUTDOWN` / `PRESHUTDOWN`) must call `v5_bridge::shutdown()`.
`Drop` of the governor also restores everything on unwind, and the write-ahead journal
`governor_undo.json` covers `TerminateProcess`/power loss: the next `init()` reverts it.

**Rules the watcher must keep**

* Pass the game's real `exe` name (e.g. `FortniteClient-Win64-Shipping.exe`), never the launcher's.
* Do **not** call any affinity API on the game or its launcher from the existing code path while v5 is active.
* The watcher must stay out of `EasyAntiCheat*`, `vgc.exe`, `BEService.exe` (already on its blocklist; v5 enforces the same list independently).

## 4. `noire-gui` wiring

`get_ui_snapshot()` never blocks on `tick()`; it copies the last published snapshot.

```rust
let snap = noire_core::v5_bridge::get_ui_snapshot();       // struct
let json = noire_core::v5_bridge::get_ui_snapshot_json();   // same, compact JSON (named-pipe / IPC friendly)
```

If the GUI is a separate process (it is: `noire-gui.exe`), expose the JSON through the existing
`src/v5_bridge.rs` IPC channel (named pipe or the shared state file) — the watcher is the only process
that owns `Engine`. Fields of interest:

| field | meaning |
|---|---|
| `phase` | `Warmup / Verify / Dwell / Stable / Frozen / Ended` |
| `action`, `action_desc` | committed bundle `A0…A5` |
| `protected` | handle denied/stripped → direct placement disabled, background bundle only |
| `p99_ms / p999_ms / low1_fps / low01_fps` | live 8 s present-interval statistics |
| `thermal_droop`, `on_ac`, `epp_applied` | power/thermal reflex state |
| `ccd_deferred_to_amd` | AMD 3D V-Cache optimizer detected → no CCD placement |
| `worst_dpc_driver` | last burst's worst DPC offender (e.g. `nvlddmkm.sys (420 µs)`) |
| `irq_proposal` | advisory text; non-null enables the "Apply at next boot" button |
| `irq_verdict` | result of judging the next boot's 0.1 % low |

**IRQ button** (opt-in, confirmation dialog first; EN/AR strings needed):

```rust
match noire_core::v5_bridge::apply_opt_in_irq(user_confirmed) {
    Ok(undo_reg_path) => show_toast(format!("Applied for next boot. Undo: {undo_reg_path}")),
    Err(e)            => show_error(e),
}
```

`apply_opt_in_irq(false)` is a hard error by construction. Nothing is restarted live; the PnP manager
consumes the policy at the next device start/boot. Files written to `C:\FortniteLatencyOptimizations\Backups\`:
`irq_undo_<unix>.reg` (written **first**), `irq_apply_<unix>.reg`; state in `irq_state.json`.

## 5. Files owned by v5.1 (all in `C:\FortniteLatencyOptimizations`)

| file | purpose | crash behaviour |
|---|---|---|
| `adaptive_learning.json` | LinUCB posterior, baselines, fingerprints (schema 1) | atomic temp+rename; bad schema ⇒ cold start |
| `governor_undo.json` | write-ahead undo journal (QoS, mem priority, CPU sets, timer, **original EPP**) | reverted by next `init()`; PID reuse guarded by creation time |
| `irq_state.json` | pending IRQ experiment + next-boot evaluation samples | tamper-checked device path |
| `Backups\irq_*.reg` | UTF-16LE `.reg` apply/undo | never deleted automatically |
| `noire_governor.log` | decision log, rotated at 1 MiB | – |

## 6. `packaging/noire.nsi` additions

```nsis
Section "NOIRE v5.1 governor data"
  CreateDirectory "C:\FortniteLatencyOptimizations\Backups"
  nsExec::Exec 'icacls "C:\FortniteLatencyOptimizations" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"'
SectionEnd

Section "Uninstall"
  ; 1. let the watcher revert levers (QoS, CPU sets, EPP) from the journal
  nsExec::Exec '"$INSTDIR\noire-watcher.exe" --recover-and-exit'   ; calls v5_bridge::init(None) then shutdown()
  ; 2. make sure no ETW session outlives the product
  nsExec::Exec 'logman stop NoirePresentTrace -ets'
  nsExec::Exec 'logman stop NoireBurstTrace -ets'
  ; 3. IRQ policy is boot-scoped: if irq_state.json exists, import the undo file
  IfFileExists "C:\FortniteLatencyOptimizations\irq_state.json" 0 +2
    MessageBox MB_YESNO "NOIRE changed an interrupt-affinity policy. Restore the previous policy now (takes effect at next boot)?" IDNO +2
      nsExec::Exec 'cmd /c for %f in ("C:\FortniteLatencyOptimizations\Backups\irq_undo_*.reg") do reg import "%f"'
SectionEnd
```

`--recover-and-exit` is a three-line addition to the watcher's `main`:
`if args.contains("--recover-and-exit") { let _ = v5_bridge::init(None); v5_bridge::shutdown(); return; }`

## 7. Windows smoke-test checklist (REQUIRED before release)

The sandbox that produced this code type-checks and lints against `x86_64-pc-windows-gnu`, and unit-tests all pure
logic plus the full session lifecycle with a recording fake OS — but it cannot execute Win32. Verify on real hardware:

1. `v5_bridge::init(None)` as SYSTEM: `get_ui_snapshot().pdh_ok && etw_ok`; `logman query -ets` lists `NoirePresentTrace`.
2. Launch any D3D11/12 game: `p99_ms` becomes non-zero within 2 s (proves DXGI/DxgKrnl name matching on this build; if `etw_ok` but no frames, dump `classify()` names once).
3. Inject a hitch (alt-tab spam): within ~2 s a burst runs (`bursts` increments, `NoireBurstTrace` appears then disappears).
4. Protected title (Fortnite): `protected = true`, action ∈ {A0, A1}; `qos`/`mem` lines in `noire_governor.log`; no `game_cpusets`.
5. `taskkill /f /im noire-watcher.exe` mid-game, restart: log shows `crash recovery`, EPP back to original (`powercfg /q`).
6. Unplug AC on a laptop: EPP restored within one tick; CPU set widened.
7. Dual-CCD X3D with AMD optimizer installed: `ccd_deferred_to_amd = true`; CPU set spans both CCDs minus the hot core's SMT sibling.
8. `etw_ok = false` with error 5 ⇒ not running as SYSTEM/admin (ETW real-time needs *Performance Log Users* or admin).

## 8. Known limitations (by design / not yet implemented)

* **MsUntilDisplayed** is not reconstructed (needs Flip/MMIO/VSync correlation by present id). Reward uses present-to-present intervals (`p99`, `p99.9`).
* **DISK_IO** burst flag is not consumed; PDH `Avg. Disk sec/Read` + `Pages Input/sec` cover the coarse case.
* `% Processor Performance` thermal detection is a heuristic (≥ 5 s below 75 % under load); it cannot distinguish a user power plan with a low max-state from throttling.
* `smt_contention` is the busy fraction of the hot core's sibling (PDH can't attribute it to a foreign process).
* LinUCB is **disjoint per arm** (K = 6 independent 10×10 models). `thermal_headroom` (≈ 1.0 on a healthy machine) doubles as the intercept term because `d = 10` is fixed by the specification.
* `ReservedCpuSets`, standby purge, hard affinity, timer-resolution forcing, driver loading: **absent by construction**.
