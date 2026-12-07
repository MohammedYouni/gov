import { useMemo, useState } from "react";
import { CodeViewer } from "./components/CodeViewer";
import { StateMachine } from "./components/StateMachine";
import { audit, findings, invariants, limitations, testCount, testsByModule } from "./data/content";
import { rustLineCount, sourceFiles } from "./data/sources";
import { cn } from "./utils/cn";

type Tab = "s1" | "s2" | "s3" | "s4";
const TABS: { id: Tab; n: string; title: string }[] = [
  { id: "s1", n: "01", title: "Explore & Enhance" },
  { id: "s2", n: "02", title: "Blueprint" },
  { id: "s3", n: "03", title: "Implementation" },
  { id: "s4", n: "04", title: "Audit & Tests" },
];

const MATH = `CONTEXT  (d = 10)                       x ∈ [0,1]¹⁰,  then  x ← x / √10   so  ‖x‖ ≤ 1
  x₁ gpu_bound    x₂ dpc+isr on game cores   x₃ hard-fault rate    x₄ background cpu
  x₅ thermal headroom (≈ 1, doubles as intercept)   x₆ frame-time CV
  x₇ e-core residence   x₈ cross-LLC fraction   x₉ SMT contention   x₁₀ protected
  cold:  xᵢ = clip(rawᵢ / sᵢ, 0, 1),   s = [100, 10, 2000, 100, 100, 0.5, 1, 1, 1, 1]
  warm (n ≥ 8, i ∈ {1,2,3,4,6}):  xᵢ = ½ + clip(zᵢ, −2, 2)/4,   zᵢ = (rawᵢ − μᵢ) / max(σᵢ, 0.02·sᵢ)
  protected = 1  ⇒  x₇ = x₈ = x₉ = 0      (learn the fallback, not a phantom CPU-set effect)

PER-ARM MODEL  (disjoint LinUCB, K = 6)
  A_a = λI + Σ x xᵀ        b_a = Σ r x        θ_a = A_a⁻¹ b_a
  Sherman–Morrison:  A⁻¹ ← A⁻¹ − (A⁻¹x)(A⁻¹x)ᵀ / (1 + xᵀA⁻¹x),  re-symmetrise,
                     exact Cholesky recompute every 32 updates / on load / after decay
  UCB_a(x) = θ_aᵀx + α·√(xᵀA_a⁻¹x) + prior_a          α = 0.4 (hard cap 0.5)
  LCB_a(x) = θ_aᵀx − α_s·√(xᵀA_a⁻¹x)                   α_s = 0.1

SAFE SELECTION  (once per launch, at Commit)
  eligible(a) ⇔ a = A0  ∨  [ mask_a ∧ now ≥ cooldown_a ∧ LCB_a(x) ≥ θ_A0ᵀx − τ ],   τ = 0.15
  mask(protected) = {A0, A1};   pick argmax_{eligible} UCB_a (ties → lowest id); fallback A0

REWARD  (present intervals; average FPS never appears)
  Δ₁   = clip((p99_prev   − p99_cur)   / p99_prev,   ±0.5)
  Δ₀.₁ = clip((p99.9_prev − p99.9_cur) / p99.9_prev, ±0.5)
  pen_dpc = clip((dpc_cur − dpc_prev)/5, 0, 1)     pen_pg = clip((pg_cur − pg_prev)/max(pg_prev, 100), 0, 1)
  r = winsor( 0.7·Δ₁ + 0.3·Δ₀.₁ − 0.25·pen_dpc − 0.25·pen_pg )
      winsor: clip ±1, then median ± 3·1.4826·MAD once ≥ 8 history points
  rollback (p99 +15 % in 8 s, or page-ins ×2+200 after a memory action):
      update(x, −1);  cooldown = min(300 s · 2^(streak−1), 6 h)

INVALIDATION  (exe image stamp | GPU driver | OS build | topology hash changes)
  A ← λI + 0.5·(A − λI)     b ← 0.5·b     n ← ⌈0.5·n⌉     baseline ← ∅     then refresh A⁻¹`;

const SCHEMA = `// adaptive_learning.json  (schema 1, atomic temp+rename)
{
  "schema": 1,
  "machine": { "topology_hash": "9c3f0e1a7b2d4c55", "win_build": 26100, "gpu_driver": "32.0.15.6094" },
  "profiles": {
    "fortniteclient-win64-shipping.exe": {
      "protected": true,
      "handle_denied": false,
      "linucb": { "lambda": 1.0, "alpha": 0.4, "alpha_safe": 0.1, "tau": 0.15, "d": 10, "n": 12,
                  "arms": { "A0": { "A": [/*100*/], "b": [/*10*/], "n": 3, "mean": 0.0, "m2": 0.0, "rollbacks": 0, "streak": 0, "cooldown_until": 0 },
                            "A1": { "A": [/*100*/], "b": [/*10*/], "n": 9, "mean": 0.04, "m2": 0.01, "rollbacks": 1, "streak": 0, "cooldown_until": 0 } } },
      "arms": { "A1": { "n": 9, "mean": 0.04, "m2": 0.01, "rollbacks": 1, "cooldown_until": null } },
      "committed": "A1",
      "cooldown_until": null,
      "last_invalidate": { "exe_stamp": 1698765432, "driver": "32.0.15.6094", "win_build": 26100, "topology_hash": "9c3f…" },
      "baseline": { "n": 6200, "p99_ms": 9.8, "p999_ms": 15.1, "dpc_pct": 1.1, "pages_input": 42.0 },
      "feature_base": { "n": 31, "mean": [/*10*/], "var": [/*10*/] },
      "reward_hist": [0.04, 0.07], "sessions": 12
    }
  }
}

// governor_undo.json  (write-ahead; deleted on clean exit)
{ "version": 1, "written_unix": 1767225600,
  "game":  { "pid": 4120, "exe": "game.exe", "create_time": 133800000000000000, "cpu_set": true, "timer": false },
  "procs": [ { "pid": 8812, "create_time": 133800000000000001, "qos": true, "mem_prio": 5, "cpu_sets": false } ],
  "epp":   { "scheme": "{381b4222-f694-41f0-9685-ff5bb260df2e}", "original": 50 } }`;

const MODULES: [string, string, string][] = [
  ["noire-pdh (thread)", "PdhQuery, counters", "writes PdhShared under one Mutex; 5 Hz CPU/mem, 1 Hz GPU/disk"],
  ["noire-etw-present (thread)", "EtwSession + EtwConsumer", "callback → PresentCtx.state Mutex (leaf lock, µs-scale); atomics for flags"],
  ["noire-burst (transient)", "burst session, BurstCtx", "reducer Mutex; torn down in 1–3 s; stop → join → close → free ctx"],
  ["watcher main thread", "Engine<WinOs> (global Mutex)", "tick() ≈ 1 Hz; one NtQuerySystemInformation snapshot per tick"],
  ["noire-gui", "reads UiSnapshot", "separate snapshot Mutex: never blocks on tick()"],
];

export default function App() {
  const [tab, setTab] = useState<Tab>("s1");
  const [area, setArea] = useState("All");
  const [tq, setTq] = useState("");

  const areas = useMemo(() => ["All", ...Array.from(new Set(findings.map((f) => f.area)))], []);
  const shown = findings.filter((f) => area === "All" || f.area === area);

  return (
    <div className="min-h-screen bg-[#0a0a0b] text-zinc-200 selection:bg-amber-400/30">
      <div className="pointer-events-none fixed inset-0 bg-[radial-gradient(60%_40%_at_70%_-10%,rgba(251,191,36,0.10),transparent),radial-gradient(40%_30%_at_0%_30%,rgba(56,189,248,0.05),transparent)]" />
      <header className="relative border-b border-white/10">
        <div className="mx-auto max-w-7xl px-5 py-10">
          <div className="font-mono text-xs uppercase tracking-[0.35em] text-amber-300/80">NOIRE v5.1.0 · engineering dossier</div>
          <h1 className="mt-3 max-w-4xl text-3xl font-semibold leading-tight tracking-tight text-zinc-50 sm:text-5xl">
            Two-speed closed-loop latency governor, in pure Rust.
          </h1>
          <p className="mt-4 max-w-3xl text-zinc-400">
            Cheap always-on diagnosis, a small set of reversible OS levers, and a safe contextual bandit that only changes policy between stable windows — never inside a fight, and never by reaching into an anti-cheat-protected process.
          </p>
          <div className="mt-6 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Stat k={testCount.toString()} v="unit tests passing" />
            <Stat k={rustLineCount.toLocaleString()} v="lines of Rust, 0 crates" />
            <Stat k="2 targets" v="clippy -D warnings clean" />
            <Stat k="10 / 10" v="invariants test-mapped" />
          </div>
        </div>
      </header>

      <nav className="sticky top-0 z-20 border-b border-white/10 bg-[#0a0a0b]/85 backdrop-blur">
        <div className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-5">
          {TABS.map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={cn("whitespace-nowrap border-b-2 px-4 py-3 text-sm transition", tab === t.id ? "border-amber-400 text-amber-200" : "border-transparent text-zinc-500 hover:text-zinc-300")}
            >
              <span className="mr-2 font-mono text-xs opacity-60">{t.n}</span>
              {t.title}
            </button>
          ))}
        </div>
      </nav>

      <main className="relative mx-auto max-w-7xl px-5 py-10">
        {tab === "s1" && (
          <section className="space-y-6">
            <Head title="Stage 1 — edge cases found, upgrades built" sub={`${findings.length} non-obvious failure modes beyond the baseline report. Each row names the code that handles it.`} />
            <div className="flex flex-wrap gap-2">
              {areas.map((a) => (
                <button key={a} onClick={() => setArea(a)} className={cn("rounded-full border px-3 py-1 text-xs", a === area ? "border-amber-400 bg-amber-400/10 text-amber-200" : "border-white/10 text-zinc-500 hover:text-zinc-300")}>
                  {a}
                </button>
              ))}
            </div>
            <div className="grid gap-4 md:grid-cols-2">
              {shown.map((f, i) => (
                <article key={i} className="rounded-2xl border border-white/10 bg-white/[0.02] p-5">
                  <div className="flex items-center justify-between">
                    <span className="rounded-md bg-amber-400/10 px-2 py-0.5 font-mono text-[11px] uppercase tracking-wider text-amber-300">{f.area}</span>
                    <code className="truncate pl-3 text-[11px] text-zinc-500">{f.where}</code>
                  </div>
                  <p className="mt-3 text-sm text-zinc-400"><b className="text-red-300/90">Failure · </b>{f.failure}</p>
                  <p className="mt-2 text-sm text-zinc-200"><b className="text-emerald-300/90">Built · </b>{f.solution}</p>
                </article>
              ))}
            </div>
            <div className="rounded-2xl border border-white/10 p-5">
              <h3 className="font-semibold text-zinc-100">Architectural upgrades over the baseline report</h3>
              <ul className="mt-3 grid gap-2 text-sm text-zinc-400 md:grid-cols-2">
                {[
                  "Handle-less diagnosis: NtQuerySystemInformation yields working sets, hard faults, thread states and CPU time for protected games.",
                  "Stripped-handle detection (granted but SET_* denied) with permanent, persisted no-retry.",
                  "Handle-free SMT isolation: background candidates are shielded off the hot core's sibling via soft CPU sets.",
                  "Whole stack generic over an Os trait: the full lifecycle (commit → rollback → crash recovery) is unit-tested with a recording fake.",
                  "Per-title z-score context baselines with a fixed-scale cold start.",
                  "Tainted-session rule: thermal/stripped-rights windows never train the bandit or become references.",
                  "Sacrificial-core chooser keeps the V-Cache CCD clean on dual-CCD X3D and never picks CPU 0's core or the render home.",
                  "Boot-time aware IRQ judge: only scores windows from the first boot after the change.",
                ].map((t) => (
                  <li key={t} className="flex gap-2"><span className="text-amber-400">▸</span>{t}</li>
                ))}
              </ul>
            </div>
          </section>
        )}

        {tab === "s2" && (
          <section className="space-y-10">
            <Head title="Stage 2 — blueprint" sub="Modules, concurrency, state machine, equations, schemas." />

            <div className="grid gap-4 lg:grid-cols-4">
              {[
                ["SENSORS (always on, < 0.5 %)", "PDH 5 Hz · DxgKrnl+DXGI present ETW by ProcessId · NtQuery snapshot @1 Hz", "perf_probe.rs"],
                ["REFLEX (no learning, seconds)", "starvation widen · thermal freeze · rollback · EcoQoS on new updaters · EPP restore", "session_governor.rs"],
                ["POLICY (once per launch)", "Warmup 10–15 s → safe LinUCB commit → Verify 8 s → Dwell ≥ 90–180 s", "contextual_bandit.rs"],
                ["SESSION (persisted)", "reward → posterior, baseline, invalidation decay, undo journal, IRQ next-boot judge", "adaptive_learning.json"],
              ].map(([t, d, f], i) => (
                <div key={t} className="relative rounded-2xl border border-white/10 bg-white/[0.02] p-5">
                  <div className="font-mono text-xs text-amber-300">{i + 1}</div>
                  <div className="mt-1 text-sm font-semibold text-zinc-100">{t}</div>
                  <p className="mt-2 text-sm text-zinc-400">{d}</p>
                  <code className="mt-3 block text-[11px] text-zinc-500">{f}</code>
                </div>
              ))}
            </div>

            <div>
              <h3 className="mb-3 text-lg font-semibold text-zinc-100">Concurrency & locking model</h3>
              <div className="overflow-x-auto rounded-2xl border border-white/10">
                <table className="w-full text-left text-sm">
                  <thead className="bg-white/5 text-xs uppercase tracking-wider text-zinc-500"><tr><th className="p-3">Thread</th><th className="p-3">Owns</th><th className="p-3">Synchronisation</th></tr></thead>
                  <tbody>
                    {MODULES.map(([a, b, c]) => (
                      <tr key={a} className="border-t border-white/5"><td className="p-3 font-mono text-xs text-amber-200">{a}</td><td className="p-3 text-zinc-300">{b}</td><td className="p-3 text-zinc-400">{c}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="mt-3 text-sm text-zinc-500">Lock order: Engine → leaf locks (probe/PDH/ETW). No callback ever takes the Engine lock, so there is no cycle; ETW teardown order is stop → join → close → free context.</p>
            </div>

            <div>
              <h3 className="mb-3 text-lg font-semibold text-zinc-100">Policy state machine (interactive)</h3>
              <StateMachine />
            </div>

            <div>
              <h3 className="mb-3 text-lg font-semibold text-zinc-100">Mathematical specification</h3>
              <pre className="overflow-x-auto rounded-2xl border border-white/10 bg-black/60 p-5 font-mono text-[12.5px] leading-relaxed text-zinc-300">{MATH}</pre>
            </div>

            <div>
              <h3 className="mb-3 text-lg font-semibold text-zinc-100">Persistent schemas</h3>
              <pre className="overflow-x-auto rounded-2xl border border-white/10 bg-black/60 p-5 font-mono text-[12.5px] leading-relaxed text-zinc-300">{SCHEMA}</pre>
            </div>

            <div>
              <h3 className="mb-3 text-lg font-semibold text-zinc-100">Action bundles</h3>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {[
                  ["A0", "Observe only", false],
                  ["A1", "Background EcoQoS + memory priority (+ SMT shield)", false],
                  ["A2", "CPU-set placement, SMT sibling of hot core left out", true],
                  ["A3", "Clear timer-resolution ignore, foreground only", true],
                  ["A4", "A1 + A2", true],
                  ["A5", "A1 + A2 + A3", true],
                ].map(([id, d, h]) => (
                  <div key={id as string} className="rounded-xl border border-white/10 p-4">
                    <div className="flex items-center justify-between"><span className="font-mono text-amber-300">{id}</span>
                      <span className={cn("rounded px-2 py-0.5 text-[10px] uppercase", h ? "bg-red-400/10 text-red-300" : "bg-emerald-400/10 text-emerald-300")}>{h ? "needs handle · masked if protected" : "no handle"}</span></div>
                    <p className="mt-2 text-sm text-zinc-400">{d as string}</p>
                  </div>
                ))}
              </div>
            </div>
          </section>
        )}

        {tab === "s3" && (
          <section className="space-y-6">
            <Head title="Stage 3 — complete implementation" sub="The real files from /noire, loaded verbatim. Copy any file, or search within it." />
            <CodeViewer />
            <div className="rounded-2xl border border-white/10 p-5 text-sm text-zinc-400">
              Build &amp; verify locally: <code className="text-amber-200">cargo test</code> · <code className="text-amber-200">cargo clippy --all-targets -- -D warnings</code> · <code className="text-amber-200">cargo build --release --target x86_64-pc-windows-gnu</code>. Files: {sourceFiles.length}, Rust lines: {rustLineCount.toLocaleString()}.
            </div>
          </section>
        )}

        {tab === "s4" && (
          <section className="space-y-10">
            <Head title="Stage 4 — self-audit & verification" sub="What was run, what the review found and fixed, and what is still unverified." />

            <div className="grid gap-4 md:grid-cols-3">
              <Check ok title={`cargo test — ${testCount} passed`} body="Host build; pure logic + full lifecycle against a recording FakeOs." />
              <Check ok title="clippy -D warnings" body="Clean on the host and on x86_64-pc-windows-gnu (--all-targets)." />
              <Check ok title="cargo check / release rlib, windows-gnu" body="All extern \u201csystem\u201d signatures compile against the real target." />
            </div>

            <div>
              <h3 className="mb-3 text-lg font-semibold text-zinc-100">Findings fixed during the review</h3>
              <div className="space-y-3">
                {audit.map((a) => (
                  <div key={a.n} className="flex gap-4 rounded-xl border border-white/10 bg-white/[0.02] p-4">
                    <div className="font-mono text-sm text-zinc-600">{String(a.n).padStart(2, "0")}</div>
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-zinc-100">{a.title}</span>
                        <span className={cn("rounded px-1.5 py-0.5 text-[10px] uppercase", { bug: "bg-red-400/10 text-red-300", design: "bg-sky-400/10 text-sky-300", lint: "bg-zinc-400/10 text-zinc-300", test: "bg-amber-400/10 text-amber-300" }[a.sev])}>{a.sev}</span>
                      </div>
                      <p className="mt-1 text-sm text-zinc-400">{a.detail}</p>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <h3 className="mb-3 text-lg font-semibold text-zinc-100">Invariant → test matrix</h3>
              <div className="space-y-3">
                {invariants.map((i) => (
                  <div key={i.id} className="rounded-xl border border-white/10 p-4">
                    <div className="flex gap-3"><span className="font-mono text-amber-300">{i.id}</span><p className="text-sm text-zinc-200">{i.text}</p></div>
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {i.tests.map((t) => (<code key={t} className="rounded bg-white/5 px-2 py-0.5 text-[11px] text-zinc-400">{t}</code>))}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
                <h3 className="text-lg font-semibold text-zinc-100">Complete test inventory ({testCount})</h3>
                <input value={tq} onChange={(e) => setTq(e.target.value)} placeholder="filter tests…" className="w-56 rounded-lg border border-white/10 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-100 placeholder:text-zinc-600" />
              </div>
              <div className="grid gap-4 md:grid-cols-2">
                {Object.entries(testsByModule).map(([m, list]) => {
                  const f = list.filter((t) => t.includes(tq.toLowerCase()));
                  if (!f.length) return null;
                  return (
                    <div key={m} className="rounded-xl border border-white/10 p-4">
                      <div className="flex justify-between"><code className="text-sm text-amber-200">{m}</code><span className="text-xs text-zinc-500">{f.length}/{list.length}</span></div>
                      <ul className="mt-2 space-y-0.5 font-mono text-[11.5px] text-zinc-400">
                        {f.map((t) => (<li key={t}><span className="text-emerald-400">✓</span> {t}</li>))}
                      </ul>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="rounded-2xl border border-amber-400/30 bg-amber-400/5 p-5">
              <h3 className="font-semibold text-amber-200">Honest limits — read before shipping</h3>
              <ul className="mt-3 space-y-2 text-sm text-zinc-300">
                {limitations.map((l) => (<li key={l} className="flex gap-2"><span className="text-amber-400">!</span>{l}</li>))}
              </ul>
            </div>
          </section>
        )}
      </main>

      <footer className="relative border-t border-white/10 py-8 text-center text-xs text-zinc-600">NOIRE v5.1.0 — governor dossier · sources are rendered from /noire at build time</footer>
    </div>
  );
}

function Head({ title, sub }: { title: string; sub: string }) {
  return (
    <div>
      <h2 className="text-2xl font-semibold tracking-tight text-zinc-50">{title}</h2>
      <p className="mt-1 max-w-3xl text-zinc-500">{sub}</p>
    </div>
  );
}

function Stat({ k, v }: { k: string; v: string }) {
  return (
    <div className="rounded-xl border border-white/10 bg-white/[0.03] px-4 py-3">
      <div className="text-xl font-semibold text-amber-200">{k}</div>
      <div className="text-xs text-zinc-500">{v}</div>
    </div>
  );
}

function Check({ ok, title, body }: { ok: boolean; title: string; body: string }) {
  return (
    <div className={cn("rounded-xl border p-4", ok ? "border-emerald-400/30 bg-emerald-400/5" : "border-red-400/30 bg-red-400/5")}>
      <div className="font-medium text-emerald-200">{ok ? "✓ " : "✗ "}{title}</div>
      <p className="mt-1 text-sm text-zinc-400">{body}</p>
    </div>
  );
}
