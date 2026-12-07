import { useMemo, useState } from "react";
import { sourceFiles } from "../data/sources";
import { cn } from "../utils/cn";

function lineClass(l: string): string {
  const t = l.trimStart();
  if (t.startsWith("//") || t.startsWith("#!") || t.startsWith("/*") || t.startsWith("*")) return "text-zinc-500";
  if (t.startsWith("pub ") || t.startsWith("fn ") || t.startsWith("impl") || t.startsWith("struct ") || t.startsWith("enum ") || t.startsWith("mod ") || t.startsWith("use ")) return "text-amber-100";
  if (t.startsWith("#[")) return "text-sky-300/80";
  return "text-zinc-300";
}

export function CodeViewer() {
  const [sel, setSel] = useState(0);
  const [q, setQ] = useState("");
  const [copied, setCopied] = useState(false);
  const file = sourceFiles[sel];
  const isMd = file.path.endsWith(".md");

  const hits = useMemo(() => {
    if (!q.trim()) return null;
    const n = q.toLowerCase();
    const out: { line: number; text: string }[] = [];
    file.content.split("\n").forEach((l, i) => {
      if (l.toLowerCase().includes(n) && out.length < 200) out.push({ line: i + 1, text: l });
    });
    return out;
  }, [q, file]);

  const lines = useMemo(() => file.content.split("\n"), [file]);
  const groups = Array.from(new Set(sourceFiles.map((f) => f.group)));

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(file.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard may be unavailable in sandboxed iframes */
    }
  };

  return (
    <div className="grid gap-4 lg:grid-cols-[280px_1fr]">
      <aside className="space-y-4 rounded-2xl border border-white/10 bg-black/40 p-3 lg:max-h-[78vh] lg:overflow-auto">
        {groups.map((g) => (
          <div key={g}>
            <div className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-[0.2em] text-zinc-500">{g}</div>
            {sourceFiles.map((f, i) =>
              f.group !== g ? null : (
                <button
                  key={f.path}
                  onClick={() => {
                    setSel(i);
                    setQ("");
                  }}
                  className={cn("block w-full rounded-lg px-2 py-2 text-left transition", i === sel ? "bg-amber-400/10 text-amber-200" : "text-zinc-400 hover:bg-white/5 hover:text-zinc-200")}
                >
                  <div className="truncate font-mono text-xs">{f.path}</div>
                  <div className="mt-0.5 flex justify-between text-[11px] text-zinc-500">
                    <span className="truncate pr-2">{f.blurb}</span>
                    <span className="shrink-0">{f.lines}</span>
                  </div>
                </button>
              ),
            )}
          </div>
        ))}
      </aside>

      <section className="min-w-0 rounded-2xl border border-white/10 bg-black/60">
        <div className="flex flex-wrap items-center gap-3 border-b border-white/10 px-4 py-3">
          <div className="min-w-0 flex-1">
            <div className="truncate font-mono text-sm text-zinc-100">{file.path}</div>
            <div className="text-xs text-zinc-500">{file.lines.toLocaleString()} lines · {(file.content.length / 1024).toFixed(1)} KiB</div>
          </div>
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="search in file…" className="w-44 rounded-lg border border-white/10 bg-zinc-900 px-3 py-1.5 text-sm text-zinc-100 placeholder:text-zinc-600" />
          <button onClick={copy} className="rounded-lg border border-amber-400/40 px-3 py-1.5 text-sm text-amber-200 hover:bg-amber-400/10">
            {copied ? "Copied" : "Copy file"}
          </button>
        </div>
        {hits ? (
          <div className="max-h-[70vh] overflow-auto p-4 font-mono text-xs">
            <div className="mb-2 text-zinc-500">{hits.length} match(es){hits.length === 200 ? " (first 200)" : ""}</div>
            {hits.map((h) => (
              <div key={h.line} className="flex gap-3 whitespace-pre text-zinc-300">
                <span className="w-10 shrink-0 text-right text-zinc-600">{h.line}</span>
                <span>{h.text}</span>
              </div>
            ))}
          </div>
        ) : isMd ? (
          <pre className="max-h-[70vh] overflow-auto whitespace-pre-wrap p-5 font-mono text-[13px] leading-relaxed text-zinc-300">{file.content}</pre>
        ) : (
          <div className="max-h-[70vh] overflow-auto p-4 font-mono text-[12px] leading-[1.55]">
            {lines.map((l, i) => (
              <div key={i} className="flex gap-3 whitespace-pre">
                <span className="w-10 shrink-0 select-none text-right text-zinc-600">{i + 1}</span>
                <span className={lineClass(l)}>{l || " "}</span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
