// The dossier displays the *actual* Rust sources from /noire, imported verbatim at build time.
const raw = import.meta.glob(
  [
    "../../noire/Cargo.toml",
    "../../noire/build.rs",
    "../../noire/NOIRE_v5_1_Integration_Guide.md",
    "../../noire/src/**/*.rs",
  ],
  { query: "?raw", import: "default", eager: true },
) as Record<string, string>;

export interface SourceFile {
  path: string;
  content: string;
  lines: number;
  group: string;
  blurb: string;
}

const ORDER: [string, string, string][] = [
  ["NOIRE_v5_1_Integration_Guide.md", "Docs", "Exact wiring for watcher.rs, noire-gui, build.rs, NSIS, smoke tests"],
  ["Cargo.toml", "Crate", "Dependency table is empty — invariant"],
  ["build.rs", "Crate", "Links pdh, tdh, powrprof, advapi32, ntdll, wevtapi, setupapi, cfgmgr32"],
  ["src/lib.rs", "Crate", "Module map + lint policy"],
  ["src/v5_common/ffi.rs", "Foundation", "extern \"system\" table, #[repr(C)] types, RAII wrappers, byte-level parsers"],
  ["src/v5_common/json.rs", "Foundation", "Panic-free, lossless JSON (Int/Num split, depth-bounded)"],
  ["src/telemetry/perf_probe.rs", "Telemetry", "5 Hz PDH + present-path ETW + burst DPC/ISR/CSWITCH reducer"],
  ["src/governor/topology.rs", "Governor", "CPU-set/cache parser, X3D deferral, hash, placement planners"],
  ["src/governor/contextual_bandit.rs", "Governor", "d=10 safe LinUCB, reward, policy state machine, persistence"],
  ["src/governor/session_governor.rs", "Governor", "Reversible levers, blocklist, write-ahead undo journal, Os trait"],
  ["src/governor/irq_advisor.rs", "Governor", "Opt-in boot-scoped IRQ steering, .reg undo, next-boot judge"],
  ["src/v5_bridge.rs", "Facade", "init / tick / on_game_start / on_game_stop / apply_opt_in_irq / get_ui_snapshot"],
];

export const sourceFiles: SourceFile[] = ORDER.flatMap(([path, group, blurb]) => {
  const key = Object.keys(raw).find((k) => k.endsWith("/" + path));
  if (!key) return [];
  const content = raw[key];
  return [{ path, group, blurb, content, lines: content.split("\n").length }];
});

export const rustLineCount = sourceFiles.filter((f) => f.path.endsWith(".rs")).reduce((a, f) => a + f.lines, 0);
