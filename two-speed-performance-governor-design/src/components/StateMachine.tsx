import { useMemo, useState } from "react";
import { cn } from "../utils/cn";

type PhaseId = "Idle" | "Warmup" | "Commit" | "Verify" | "Dwell" | "Stable" | "Rollback" | "Widen" | "Frozen" | "Ended" | "Recovery";

interface Step {
  t: number;
  phase: PhaseId;
  note: string;
}

const scenarios: Record<string, { label: string; blurb: string; steps: Step[] }> = {
  healthy: {
    label: "Healthy session",
    blurb: "Warm up, commit once, verify, dwell, learn at exit.",
    steps: [
      { t: 0, phase: "Warmup", note: "Process detected. Sensors only. No lever is touched for 10–15 s." },
      { t: 12, phase: "Commit", note: "Context x built (d = 10), LinUCB picks one bundle among eligible arms. Journal written, levers applied." },
      { t: 12.1, phase: "Verify", note: "8 s watch window; p99 present interval compared with the pre-commit window." },
      { t: 20, phase: "Dwell", note: "Verdict: no regression > 15 %. Dwell ≥ 120 s; exploration rate in-match = 0." },
      { t: 140, phase: "Stable", note: "Stable-window statistics are collected (last 60 s of present intervals)." },
      { t: 900, phase: "Ended", note: "Exit: reward = winsorised Δp99/Δp99.9 vs previous stable window; posterior updated; baseline stored; every lever restored." },
    ],
  },
  r14: {
    label: "Regression 14 %",
    blurb: "Below the 15 % threshold: keep the bundle.",
    steps: [
      { t: 0, phase: "Warmup", note: "Warmup." },
      { t: 12, phase: "Commit", note: "Bundle committed." },
      { t: 12.1, phase: "Verify", note: "Verify window running." },
      { t: 20, phase: "Dwell", note: "p99 +14 % < 15 % ⇒ no rollback. A noisy-but-acceptable window must not cause thrash." },
      { t: 900, phase: "Ended", note: "Learns normally from the final stable window." },
    ],
  },
  r16: {
    label: "Regression 16 %",
    blurb: "Above threshold: rollback, big negative update, cooldown.",
    steps: [
      { t: 0, phase: "Warmup", note: "Warmup." },
      { t: 12, phase: "Commit", note: "Bundle committed." },
      { t: 12.1, phase: "Verify", note: "Verify window running." },
      { t: 20, phase: "Rollback", note: "p99 +16 % ⇒ rollback_bundle(); arm gets update(x, −1.0); cooldown = 300 s × 2^(streak−1), capped at 6 h." },
      { t: 20.1, phase: "Dwell", note: "Running as A0; no further moves this process." },
      { t: 900, phase: "Ended", note: "A0 is rewarded with the final window. The rolled-back arm is not rewarded twice." },
    ],
  },
  starve: {
    label: "CPU-set starvation",
    blurb: "Runnable threads exceed the set for ~2 s while frames worsen.",
    steps: [
      { t: 0, phase: "Warmup", note: "Warmup." },
      { t: 12, phase: "Commit", note: "A2/A4/A5 narrows the CPU set." },
      { t: 12.1, phase: "Verify", note: "Starvation guard is armed in Verify as well as Dwell." },
      { t: 15, phase: "Widen", note: "runnable > |set| for 2 s AND p99 > 1.10 × reference ⇒ set := every available CPU. Latched: one widen per session." },
      { t: 20, phase: "Dwell", note: "Continues; widening is not a rollback and does not poison the arm (the session's window still scores it)." },
      { t: 900, phase: "Ended", note: "Cleanup: null CPU set." },
    ],
  },
  thermal: {
    label: "Thermal droop",
    blurb: "≥ 5 s of sustained frequency droop under load.",
    steps: [
      { t: 0, phase: "Warmup", note: "Warmup." },
      { t: 12, phase: "Commit", note: "Bundle committed." },
      { t: 60, phase: "Frozen", note: "Perf < 75 % under load for 5 s ⇒ restore EPP, widen sets, stop acting. Session tainted: no learning, window can't become a reference." },
      { t: 900, phase: "Ended", note: "Posterior untouched; the throttle never trains the bandit." },
    ],
  },
  crash: {
    label: "Service crash",
    blurb: "TerminateProcess / power loss mid-session.",
    steps: [
      { t: 0, phase: "Warmup", note: "Warmup." },
      { t: 12, phase: "Commit", note: "governor_undo.json written BEFORE the levers (incl. the original EPP value)." },
      { t: 80, phase: "Dwell", note: "…watcher is killed here." },
      { t: 95, phase: "Recovery", note: "Next init(): journal read; PID + creation-time guard; QoS/mem priority/CPU sets reverted; EPP restored; journal deleted." },
    ],
  },
};

const MAIN: PhaseId[] = ["Warmup", "Commit", "Verify", "Dwell", "Stable", "Ended"];
const SIDE: PhaseId[] = ["Rollback", "Widen", "Frozen", "Recovery"];

export function StateMachine() {
  const [key, setKey] = useState("healthy");
  const sc = scenarios[key];
  const max = sc.steps[sc.steps.length - 1].t;
  const [t, setT] = useState(0);
  const [pre, setPre] = useState(10);
  const [post, setPost] = useState(11.6);

  const idx = useMemo(() => {
    let i = 0;
    sc.steps.forEach((s, k) => {
      if (s.t <= t) i = k;
    });
    return i;
  }, [sc, t]);
  const active = sc.steps[idx];
  const visited = new Set(sc.steps.slice(0, idx + 1).map((s) => s.phase));
  const regress = ((post - pre) / pre) * 100;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap gap-2">
        {Object.entries(scenarios).map(([k, v]) => (
          <button
            key={k}
            onClick={() => {
              setKey(k);
              setT(0);
            }}
            className={cn(
              "rounded-full border px-3 py-1.5 text-sm transition",
              k === key ? "border-amber-400 bg-amber-400/10 text-amber-200" : "border-white/10 text-zinc-400 hover:border-white/30 hover:text-zinc-200",
            )}
          >
            {v.label}
          </button>
        ))}
      </div>
      <p className="text-sm text-zinc-400">{sc.blurb}</p>

      <div className="rounded-2xl border border-white/10 bg-black/40 p-5">
        <div className="flex flex-wrap items-center gap-2">
          {MAIN.map((p, i) => (
            <div key={p} className="flex items-center gap-2">
              <PhaseBox id={p} active={active.phase === p} visited={visited.has(p)} />
              {i < MAIN.length - 1 && <span className="text-zinc-600">→</span>}
            </div>
          ))}
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span className="text-xs uppercase tracking-widest text-zinc-500">reflex branches</span>
          {SIDE.map((p) => (
            <PhaseBox key={p} id={p} active={active.phase === p} visited={visited.has(p)} side />
          ))}
        </div>

        <div className="mt-6">
          <input type="range" min={0} max={max} step={0.1} value={t} onChange={(e) => setT(parseFloat(e.target.value))} className="w-full accent-amber-400" />
          <div className="mt-1 flex justify-between font-mono text-xs text-zinc-500">
            <span>t = {t.toFixed(1)} s</span>
            <span>{max} s</span>
          </div>
        </div>
        <div className="mt-4 rounded-xl border border-amber-400/20 bg-amber-400/5 p-4">
          <div className="font-mono text-xs uppercase tracking-widest text-amber-300">{active.phase}</div>
          <p className="mt-1 text-sm leading-relaxed text-zinc-200">{active.note}</p>
        </div>
      </div>

      <div className="rounded-2xl border border-white/10 bg-black/40 p-5">
        <h4 className="font-semibold text-zinc-100">Rollback arithmetic</h4>
        <p className="mt-1 text-sm text-zinc-400">
          Rule: rollback iff (p99<sub>post</sub> − p99<sub>pre</sub>) / p99<sub>pre</sub> &gt; 0.15 over the 8 s verify window.
        </p>
        <div className="mt-3 grid gap-4 sm:grid-cols-3">
          <label className="text-sm text-zinc-400">
            pre p99 (ms)
            <input type="number" step="0.1" value={pre} onChange={(e) => setPre(parseFloat(e.target.value) || 0)} className="mt-1 w-full rounded-lg border border-white/10 bg-zinc-900 px-3 py-2 font-mono text-zinc-100" />
          </label>
          <label className="text-sm text-zinc-400">
            post p99 (ms)
            <input type="number" step="0.1" value={post} onChange={(e) => setPost(parseFloat(e.target.value) || 0)} className="mt-1 w-full rounded-lg border border-white/10 bg-zinc-900 px-3 py-2 font-mono text-zinc-100" />
          </label>
          <div className="flex flex-col justify-end">
            <div className={cn("rounded-lg border px-3 py-2 font-mono text-sm", pre > 0 && regress > 15 ? "border-red-500/40 bg-red-500/10 text-red-300" : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300")}>
              {pre > 0 ? `${regress >= 0 ? "+" : ""}${regress.toFixed(1)} % → ${regress > 15 ? "ROLLBACK + cooldown" : "keep"}` : "—"}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function PhaseBox({ id, active, visited, side }: { id: PhaseId; active: boolean; visited: boolean; side?: boolean }) {
  return (
    <span
      className={cn(
        "rounded-lg border px-3 py-1.5 font-mono text-xs transition",
        active ? "border-amber-400 bg-amber-400 text-black" : visited ? (side ? "border-red-400/50 bg-red-400/10 text-red-200" : "border-amber-400/40 bg-amber-400/10 text-amber-200") : "border-white/10 text-zinc-500",
      )}
    >
      {id}
    </span>
  );
}
