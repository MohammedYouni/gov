import tests from "./tests.json";

export const testsByModule = tests as Record<string, string[]>;
export const testCount = Object.values(testsByModule).reduce((a, v) => a + v.length, 0);

export interface Finding {
  area: string;
  failure: string;
  solution: string;
  where: string;
}

export const findings: Finding[] = [
  // ---- sensors
  { area: "PDH", failure: "Localized Windows installs rename counters (\"% Processor Time\" → \"Prozessorzeit (%)\"); classic PdhAddCounter silently fails.", solution: "Every counter is added with PdhAddEnglishCounterW. Failure of an individual counter degrades only that dimension.", where: "ffi::PdhQuery::add_counter" },
  { area: "PDH", failure: "Wildcard instances churn: GPU Engine instances are per-PID and appear mid-session; per-CPU names are \"group,index\" and \"_Total\" pollutes sums.", solution: "(*) wildcard re-expanded on every collect; names parsed into (pid, engine, engtype) and (group<<8|lp) keys; busiest 3D engine = Σ over pids, max over engines. GPU/disk sampled at 1 Hz, CPU at 5 Hz.", where: "perf_probe::parse_gpu_instance / parse_cpu_instance / reduce_gpu" },
  { area: "PDH", failure: "First collect has no rate data; CStatus can be NEW_DATA or invalid; szName pointers are absolute addresses inside the buffer.", solution: "Tick 0 is discarded; only VALID/NEW status accepted; pointer-to-offset conversion with bounds checks (garbage pointer ⇒ entry skipped).", where: "ffi::parse_pdh_array" },
  { area: "ETW", failure: "DxgKrnl 'Performance' keyword changes runtime behavior and makes the trace lie (PresentMon warning). Event ids move between builds.", solution: "Keyword mask = Base|DxgKrnl|Present with a compile-time assert that Performance/Diagnostic bits are clear. Events matched by TDH name, classified once per (provider,id,version) and cached (failures cached too).", where: "ffi::DXGKRNL_KEYWORDS, perf_probe::classify" },
  { area: "ETW", failure: "A crashed run leaves a named real-time session behind; StartTrace then fails with ERROR_ALREADY_EXISTS forever.", solution: "Start reaps the orphan by name and retries once; init() also stops both session names up-front.", where: "ffi::EtwSession::start, v5_bridge::init" },
  { area: "ETW", failure: "Burst tracing must not displace a user's WPR/xperf (NT Kernel Logger is a singleton); only 8 system loggers exist.", solution: "System-logger mode with a private session GUID/name (never SystemTraceControlGuid). Session lives 1–3 s and is torn down.", where: "perf_probe::run_burst" },
  { area: "ETW", failure: "Buffer overrun: events silently dropped, DPC statistics then under-report exactly the spikes we care about.", solution: "EventsLost / RealTimeBuffersLost are read at stop. First loss ⇒ widen buffers (256 KB→1 MB, 32→64); second ⇒ drop CSWITCH, keep DPC/ISR. Policy persists for the game session.", where: "perf_probe::BurstPolicy" },
  { area: "ETW", failure: "DPC/ISR InitialTime and the header timestamp can be in different clock domains → nonsense durations.", solution: "Session ClientContext=1 (QPC) + PROCESS_TRACE_MODE_RAW_TIMESTAMP so both align; negative or >1 s durations are discarded, never aggregated.", where: "EtwPropsBuf::new, BurstState::on_event" },
  { area: "ETW", failure: "A panic inside an ETW callback unwinds into ntdll C frames (UB); a poisoned Mutex would wedge telemetry forever.", solution: "Callbacks wrap bodies in catch_unwind; every lock() recovers from poisoning; ctx lifetime is pinned by Arc until stop → join → close.", where: "present_cb / burst_cb / lock()" },
  { area: "ETW", failure: "Image-load rundown is unreliable for naming a DPC's driver (and costs another kernel flag).", solution: "Routine pointer → driver via sorted EnumDeviceDrivers bases (≤ 64 MiB window). No IMAGE_LOAD flag.", where: "perf_probe::driver_for" },
  // ---- handle-less diagnostics
  { area: "Protected", failure: "Anti-cheat can also GRANT the handle with SET_* rights stripped: OpenProcess succeeds, SetProcessInformation later fails ACCESS_DENIED.", solution: "Lazy detection on the first SET_* denial: handle dropped, exe marked handle_denied (persisted), never retried; later launches don't even call OpenProcess. The tainted session is excluded from learning.", where: "SessionGovernor::rights_stripped, Profile::handle_denied" },
  { area: "Protected", failure: "Without a handle you lose thread states, working set and CPU times — the diagnosis inputs.", solution: "NtQuerySystemInformation(SystemProcessInformation) gives per-process working set, hard faults, thread states/tids and CPU time with NO handle (works on protected games).", where: "ffi::parse_process_snapshot" },
  { area: "Protected", failure: "Cold start on a protected title: an optimistic bandit would explore into arms that cannot run.", solution: "A2–A5 are masked; A1 carries a +0.05 prior; first session records a baseline instead of learning from nothing.", where: "action_mask, LinUcb::new" },
  // ---- placement
  { area: "CPU sets", failure: "A CPU set that is too narrow deadlocks the game's own thread pool even though the API call succeeded.", solution: "min-width padding (never re-adding the isolated SMT sibling unless unavoidable) + 2 s starvation reflex active in Verify AND Dwell, widening to every available CPU.", where: "Topology::plan_game_set, StarvationGuard" },
  { area: "CPU sets", failure: "A hard affinity mask silently overrides CPU sets (empty intersection ⇒ set ignored).", solution: "GetProcessAffinityMask pre-check; a game with its own mask is left alone; NOIRE never sets a hard mask.", where: "SessionGovernor::apply_cpu_set" },
  { area: "CPU sets", failure: "Dual-CCD X3D: a second parker fights AMD's PPM driver.", solution: "Optimizer service detected ⇒ CCD placement deferred; only SMT-sibling isolation + background QoS remain.", where: "Topology::defer_ccd_to_amd" },
  { area: "Safety", failure: "Crash/kill leaves EcoQoS, CPU sets or a modified EPP in place (EPP lives in the user's power plan!).", solution: "Write-ahead journal: persisted BEFORE each lever. Original EPP stored before the first write. Recovery guards PID reuse with creation time and re-checks the blocklist.", where: "SessionGovernor::recover" },
  { area: "Safety", failure: "EcoQoS on audio/voice paths creates glitches — the stutter we are removing.", solution: "Candidate list is allow-list based; discord/spotify excluded; blocklist (dwm, audiodg, anti-cheat, launchers…) is checked first and cannot be overridden by user extras.", where: "is_blocked / is_candidate" },
  // ---- learning
  { area: "LinUCB", failure: "Sherman–Morrison accumulates rounding error; A⁻¹ loses symmetry and eventually positive-definiteness.", solution: "Re-symmetrise every update; exact Cholesky recompute every 32 updates, on load and after decay; non-SPD/non-finite ⇒ arm reset to (λI, 0). Verified: 20 000 updates, max error < 1e-9.", where: "ArmModel::update / refresh" },
  { area: "LinUCB", failure: "A safety bound with the exploration α would prune every fresh arm (width ≈ 1.2 ≫ τ) — nothing would ever be tried.", solution: "‖x‖ ≤ 1 scaling and a separate α_s = 0.1: fresh arms are eligible (width ≤ 0.1 < τ = 0.15) but arms with LCB < θ_A0ᵀx − τ are pruned.", where: "normalize, LinUcb::select" },
  { area: "LinUCB", failure: "Confounded reward: thermal throttling or stripped rights would credit a bundle with an effect it never had; the polluted window would also become the next reference.", solution: "Tainted sessions neither update the posterior nor replace the baseline. Winsorise to median ± 3·MAD.", where: "PolicyController::end_session, winsorize" },
  { area: "IRQ", failure: "Registry instance paths flow into a .reg file and a key name; a tampered state file could redirect writes.", solution: "Strict validator (PCI\\<dev>\\<inst>, allowed charset, no ./..); re-validated on state load; undo .reg written FIRST, UTF-16LE with BOM.", where: "irq_advisor::valid_instance_path" },
  { area: "IRQ", failure: "Judging a boot-scoped change before the reboot would score noise.", solution: "boot_unix = now − uptime must be later than applied_unix; ≥ 2 windows of ≥ 1000 frames; keep only if 0.1 % low improves ≥ 3 % and DPC does not worsen, else revert to default.", where: "IrqState::verdict" },
];

export const invariants: { id: string; text: string; tests: string[] }[] = [
  { id: "I1", text: "Blocklisted processes (anti-cheat, dwm, csrss, audiodg, lsass, explorer, launchers…) are never touched by any lever.", tests: ["blocklist_is_absolute_and_disjoint_from_candidates", "protected_game_gets_background_only_and_no_game_calls", "blocked_game_name_is_never_acted_on", "crash_recovery_reverts_only_matching_processes"] },
  { id: "I2", text: "Levers act only inside the active console session.", tests: ["game_in_other_session_is_observe_only", "protected_game_gets_background_only_and_no_game_calls"] },
  { id: "I3", text: "Exactly one OpenProcess per game; denial/stripping is permanent, never retried; no VM_*/CREATE_THREAD/SUSPEND rights exist in any mask.", tests: ["game_access_mask_has_no_forbidden_rights", "protected_game_gets_background_only_and_no_game_calls", "stripped_rights_are_detected_lazily_and_never_retried", "force_protected_never_opens_the_game", "stripped_rights_persist_and_second_launch_never_opens_the_game"] },
  { id: "I4", text: "Soft CPU sets only; hard masks never set and never overridden.", tests: ["hard_affinity_is_never_overridden", "unprotected_cpu_set_applied_then_cleared_on_end", "x3d_with_optimizer_defers_ccd_but_keeps_smt_isolation"] },
  { id: "I5", text: "No standby purge, no EmptyWorkingSet on the game; trim is single-shot with a ban on regression.", tests: ["trim_is_single_shot_never_game_never_blocked_and_banned_if_worse", "trim_never_touches_game_even_if_it_is_the_only_big_process", "trim_not_banned_when_it_helps_and_respects_availability"] },
  { id: "I6", text: "Write-ahead undo: journal on disk before the lever; full restore on exit, Drop and next start.", tests: ["epp_is_journaled_before_write_and_restored", "drop_restores_everything_even_without_end_session", "crash_recovery_reverts_only_matching_processes", "engine_start_recovers_a_crashed_session", "undo_journal_json_round_trip"] },
  { id: "I7", text: "Battery / thermal droop ⇒ widen, never pin; no EPP override.", tests: ["battery_and_thermal_widen_instead_of_pinning", "power_policy_pure_functions", "power_safe_widens_to_everything_available", "thermal_droop_freezes_and_taints_learning", "droop_detection_needs_load"] },
  { id: "I8", text: "Present trace never enables the DxgKrnl Performance keyword; events are matched by name and attributed by ProcessId.", tests: ["performance_keyword_never_enabled", "present_keyword_set_excludes_performance", "classification_is_by_name_not_id", "present_ctx_caches_tdh_attributes_by_pid_and_triggers_burst"] },
  { id: "I9", text: "IRQ steering is opt-in, boot-scoped, undo-first, never live.", tests: ["apply_requires_confirmation_and_a_proposal", "irq_apply_refuses_without_confirmation", "reg_apply_text_is_exact", "reg_undo_covers_all_prior_states", "next_boot_evaluation_keep_and_revert", "nvme_excluded_unless_trace_proves_it"] },
  { id: "I10", text: "Malformed OS/JSON/file payloads never panic.", tests: ["malformed_buffers_do_not_panic", "process_snapshot_parser_survives_truncation_and_garbage", "rejects_malformed_without_panic", "hostile_store_files_do_not_panic_or_poison", "poisoned_lock_does_not_wedge_telemetry", "readers_never_panic_out_of_range"] },
];

export const audit: { n: number; sev: "bug" | "design" | "lint" | "test"; title: string; detail: string }[] = [
  { n: 1, sev: "design", title: "Stripped (not denied) handles", detail: "Self-review of the 'protected' definition: anti-cheat callbacks usually leave OpenProcess succeeding with reduced rights. Added lazy ACCESS_DENIED detection on SET_* calls, persisted handle_denied, and force_protected on later launches (no retry across launches either)." },
  { n: 2, sev: "bug", title: "Starvation reflex blind during Verify", detail: "The 2 s widen guard only ran in Dwell/Stable, leaving the first 8 s after a commit unprotected — exactly when a too-narrow set is most likely. Guard now runs in Verify too (test: starvation_reflex_is_active_during_verify_window)." },
  { n: 3, sev: "bug", title: "perf_under_load returned a constant", detail: "Idle branch was `min(100).max(100)`; simplified to the intended 'nominal when unloaded' so idle power saving is never read as throttling." },
  { n: 4, sev: "bug", title: "Instance-path validator accepted '.' / '..' components", detail: "Characters were allowed individually; components are now rejected when empty, '.' or '..' (registry does not traverse, but the .reg writer and key builder should not rely on that)." },
  { n: 5, sev: "design", title: "Public registry API exposed raw HKEY", detail: "clippy::not_unsafe_ptr_arg_deref flagged RegKey::open/create. Replaced with a closed RegRoot enum — no raw pointer in any safe public signature." },
  { n: 6, sev: "lint", title: "Leftover scaffolding in apply_cpu_set", detail: "Removed dead blocks, introduced write_undo() so the journal path is a single audited function used by persist() and the CPU-set path." },
  { n: 7, sev: "lint", title: "Docs/clippy", detail: "Overindented doc lists, manual is_multiple_of (kept MSRV 1.82 via targeted allow), chunks_exact→as_chunks (MSRV), field_reassign in a test." },
  { n: 8, sev: "test", title: "Weak/incorrect test assertions fixed", detail: "rd_wstr offset-0 semantics, runnable-vs-set-width fixture (12 < 15), present-name normalisation expectation, and two conditional tests (stripped rights, Verify starvation) were made unconditional so they cannot pass vacuously." },
  { n: 9, sev: "design", title: "Facts verified against primary sources", detail: "PerfInfo opcodes 66/68/69 = DPC variants, 67 = ISR; QPC + RAW_TIMESTAMP + ClientContext=1 aligns InitialTime with the header; DxgKrnl keywords Base=0x1, Present=0x8000000, Performance=0x4000…; EnableFlags honoured for system-logger sessions." },
];

export const limitations = [
  "Not executed on Windows in the build sandbox: Win32 paths (PDH, ETW, registry, SCM, power) are type-checked and linted against x86_64-pc-windows-gnu but unverified at runtime — see the smoke-test checklist in the guide.",
  "MsUntilDisplayed is not reconstructed (needs Flip/MMIO/VSync correlation by present id); the reward uses present-to-present p99/p99.9.",
  "DISK_IO burst flag is not consumed; PDH disk latency + Pages Input/sec cover the coarse case.",
  "LinUCB is disjoint per arm; thermal_headroom doubles as the intercept because d = 10 is fixed by the spec.",
  "Thermal droop is a heuristic (≥ 5 s below 75 % % Processor Performance under load).",
  "setupapi / cfgmgr32 / wevtapi are linked as requested but unused by v5.1 code.",
];
