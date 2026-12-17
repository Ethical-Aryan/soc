import {
  Activity,
  Bot,
  Clock,
  FileText,
  FolderSearch,
  Lock,
  Search,
  Server,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react';
import { CyberGlobeCanvas } from '@/components/landing/CyberGlobeCanvas';

const TIMELINE_BARS = [
  24, 38, 30, 56, 44, 68, 52, 82, 60, 48, 72, 92, 64, 42, 76, 58, 86, 49, 66, 39,
];
const LOWER_BARS = [18, 28, 22, 40, 32, 48, 36, 62, 46, 34, 52, 70, 42, 26, 58, 38];
const RAIL_ICONS = [Activity, Upload, ShieldAlert, FolderSearch, Share2, Bot, Server, FileText];

export function HeroConsolePreview({ onOpenConsole }: { onOpenConsole: () => void }) {
  return (
    <div className="relative mx-auto w-full max-w-[1080px]">
      {/* Soft glow aura behind console frame */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute -top-10 left-1/2 h-40 w-[72%] -translate-x-1/2 rounded-full bg-[#2dd4bf]/16 blur-3xl"
      />

      <div className="vg-preview-glow relative overflow-hidden rounded-2xl p-2 sm:p-3">
        {/* Top chrome filter bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] px-2.5 pb-2.5 pt-1">
          <div className="flex items-center gap-2">
            <div className="flex h-7 w-7 items-center justify-center rounded-lg border border-vg-emerald-border bg-vg-emerald-bg text-vg-emerald">
              <ShieldCheck className="h-4 w-4" strokeWidth={2} />
            </div>
            <div className="hidden items-center gap-1.5 sm:flex">
              {['Scope: Full Pipeline', 'Framework: MITRE ATT&CK', 'Schema: Canonical UTC'].map(
                (chip) => (
                  <span
                    key={chip}
                    className="rounded-md border border-white/[0.07] bg-white/[0.025] px-2 py-1 font-mono text-[10px] text-vg-text-secondary"
                  >
                    {chip}
                  </span>
                ),
              )}
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#2dd4bf]/25 bg-[#07201e]/80 px-2.5 py-0.5 font-mono text-[9px] uppercase tracking-[0.09em] text-vg-emerald-bright">
              <span className="vg-pulse-dot h-1.5 w-1.5 rounded-full bg-vg-emerald" />
              Illustrative Preview
            </span>
            <div className="hidden items-center gap-1.5 rounded-md border border-white/[0.07] bg-black/40 px-2.5 py-1 text-[10px] text-vg-text-dim md:flex">
              <Search className="h-3 w-3" />
              <span>Search IPs, hosts, rules…</span>
            </div>
          </div>
        </div>

        {/* Main console interior */}
        <div className="relative mt-2 grid grid-cols-1 gap-2.5 lg:grid-cols-[44px_210px_1fr_220px]">
          {/* Slim icon rail */}
          <div className="hidden flex-col items-center gap-2 rounded-xl border border-white/[0.05] bg-black/40 py-3 lg:flex">
            {RAIL_ICONS.map((Icon, i) => (
              <button
                key={i}
                type="button"
                onClick={onOpenConsole}
                aria-label="Open VaultGuard workspace"
                className={`flex h-7 w-7 cursor-pointer items-center justify-center rounded-lg transition-colors ${
                  i === 0
                    ? 'border border-[#2dd4bf]/35 bg-[#0d2b29] text-vg-emerald-bright'
                    : 'text-vg-text-dim hover:bg-white/[0.04] hover:text-vg-text-secondary'
                }`}
              >
                <Icon className="h-3.5 w-3.5" strokeWidth={1.75} />
              </button>
            ))}
          </div>

          {/* Left mini panel: Threat Activity Timeline */}
          <div className="hidden flex-col justify-between gap-2.5 lg:flex">
            <div className="flex-1 rounded-xl border border-white/[0.06] bg-[#050d0d]/85 p-3">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-vg-text">Threat Activity</span>
                <Clock className="h-3 w-3 text-vg-text-dim" />
              </div>
              <p className="mt-0.5 font-mono text-[9px] text-vg-text-dim">Normalized UTC Window</p>
              <div className="mt-4 flex h-[78px] items-end gap-[3px]">
                {TIMELINE_BARS.map((h, i) => (
                  <div
                    key={i}
                    className="flex-1 rounded-t-[2px] bg-gradient-to-t from-[#0d9488]/25 via-[#2dd4bf]/65 to-[#99f6e4]/90"
                    style={{ height: `${h}%` }}
                  />
                ))}
              </div>
              <div className="mt-3 flex h-[48px] items-end gap-[3px] border-t border-white/[0.05] pt-2">
                {LOWER_BARS.map((h, i) => (
                  <div
                    key={i}
                    className="flex-1 rounded-t-[2px] bg-gradient-to-t from-[#0f766e]/20 to-[#5eead4]/70"
                    style={{ height: `${h}%` }}
                  />
                ))}
              </div>
              <div className="mt-3 flex items-center justify-between font-mono text-[9px] text-vg-text-dim">
                <span>00:00</span>
                <span>12:00</span>
                <span>24:00</span>
              </div>
            </div>

            <div className="rounded-xl border border-white/[0.06] bg-[#050d0d]/85 p-3">
              <div className="flex items-center justify-between text-[10px] text-vg-text-muted">
                <span>Integrity Chain</span>
                <Lock className="h-3 w-3 text-vg-emerald" />
              </div>
              <div className="mt-1.5 font-mono text-[18px] font-semibold tracking-tight text-vg-text tabular-nums">
                SHA-256
              </div>
              <p className="mt-0.5 text-[10px] text-vg-emerald">Verified Custody Ledger</p>
            </div>
          </div>

          {/* Center globe stage */}
          <div className="relative flex min-h-[270px] flex-col justify-between overflow-hidden rounded-xl border border-[#2dd4bf]/15 bg-[radial-gradient(circle_at_50%_46%,rgba(16,66,63,0.45),rgba(3,9,9,0.96)_72%)] p-3.5 sm:min-h-[340px]">
            <div className="relative z-10 flex items-start justify-between gap-2">
              <div>
                <h2 className="text-[14px] font-semibold tracking-tight text-vg-text sm:text-[16px]">
                  Security Operations Center
                </h2>
                <p className="text-[10px] text-vg-text-muted sm:text-[11px]">
                  Deterministic Threat Reconstruction &amp; Correlation
                </p>
              </div>
              <span className="hidden rounded-md border border-white/[0.07] bg-black/45 px-2 py-0.5 font-mono text-[9px] text-vg-text-secondary sm:inline-flex">
                6 Rules · IForest
              </span>
            </div>

            <div className="relative -my-2 flex flex-1 items-center justify-center">
              <CyberGlobeCanvas className="h-[210px] w-full max-w-[380px] sm:h-[260px]" />
            </div>

            {/* Command prompt bar inside hero preview */}
            <button
              type="button"
              onClick={onOpenConsole}
              className="relative z-10 flex w-full cursor-pointer items-center justify-between gap-2 rounded-xl border border-[#2dd4bf]/28 bg-[#041010]/85 px-3 py-2 text-left backdrop-blur-md transition-colors hover:border-[#5eead4]/50"
            >
              <span className="flex min-w-0 items-center gap-2 text-[11px] text-vg-text-secondary">
                <Sparkles className="h-3.5 w-3.5 shrink-0 text-vg-emerald-bright" />
                <span className="truncate">Ask Threat Intelligence about correlated evidence…</span>
              </span>
              <span className="hidden shrink-0 items-center gap-1 rounded-full border border-[#2dd4bf]/30 bg-[#082422] px-2.5 py-0.5 font-mono text-[9px] text-vg-emerald-bright sm:inline-flex">
                AI Security Analyst
              </span>
            </button>
          </div>

          {/* Right stacked telemetry cards */}
          <div className="grid grid-cols-2 gap-2.5 lg:flex lg:flex-col">
            {/* Arc radar card */}
            <div className="rounded-xl border border-white/[0.06] bg-[#050d0d]/85 p-3">
              <div className="flex items-center justify-between text-[10px] font-medium text-vg-text">
                <span>Detection Engine</span>
                <ShieldAlert className="h-3 w-3 text-vg-emerald" />
              </div>
              <svg viewBox="0 0 140 76" className="mx-auto mt-1 h-[62px] w-full max-w-[140px]">
                <defs>
                  <linearGradient id="previewGaugeGrad" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#0d9488" />
                    <stop offset="65%" stopColor="#2dd4bf" />
                    <stop offset="100%" stopColor="#99f6e4" />
                  </linearGradient>
                </defs>
                <path
                  d="M 16 66 A 54 54 0 0 1 124 66"
                  fill="none"
                  stroke="rgba(94,234,212,0.14)"
                  strokeWidth="8"
                  strokeLinecap="round"
                />
                <path
                  d="M 16 66 A 54 54 0 0 1 108 32"
                  fill="none"
                  stroke="url(#previewGaugeGrad)"
                  strokeWidth="8"
                  strokeLinecap="round"
                />
                <text
                  x="70"
                  y="56"
                  textAnchor="middle"
                  className="fill-[#eef7f6] font-mono text-[18px] font-semibold"
                >
                  6+ML
                </text>
                <text
                  x="70"
                  y="69"
                  textAnchor="middle"
                  className="fill-[#67827f] font-mono text-[7px] uppercase tracking-[0.08em]"
                >
                  Explainable Rules
                </text>
              </svg>
            </div>

            {/* Attack path coverage grid */}
            <div className="flex flex-1 flex-col justify-between rounded-xl border border-white/[0.06] bg-[#050d0d]/85 p-3">
              <div className="flex items-center justify-between text-[10px] font-medium text-vg-text">
                <span>Pipeline Specs</span>
                <Bot className="h-3 w-3 text-vg-emerald" />
              </div>
              <div className="mt-2 grid grid-cols-2 gap-1.5 font-mono">
                {[
                  { label: 'Sources', value: '5', color: 'text-vg-emerald-bright' },
                  { label: 'Node Types', value: '6', color: 'text-vg-text' },
                  { label: 'PDF Sec', value: '12', color: 'text-vg-amber' },
                  { label: 'Tables', value: '15', color: 'text-vg-text' },
                ].map((stat) => (
                  <div
                    key={stat.label}
                    className="rounded-lg border border-white/[0.05] bg-white/[0.02] p-2"
                  >
                    <div className="text-[8px] uppercase text-vg-text-dim">{stat.label}</div>
                    <div className={`mt-0.5 text-[14px] font-semibold tabular-nums ${stat.color}`}>
                      {stat.value}
                    </div>
                  </div>
                ))}
              </div>
              <div className="mt-2 flex items-center justify-between border-t border-white/[0.05] pt-2 text-[9px] text-vg-text-muted">
                <span>Citation Validation</span>
                <span className="font-mono text-vg-emerald">Active</span>
              </div>
            </div>
          </div>
        </div>

        {/* Bottom capability readout strip */}
        <div className="mt-2.5 grid grid-cols-2 gap-2 border-t border-white/[0.06] px-2 pt-2.5 sm:grid-cols-4">
          {[
            ['Streaming Parser', 'CSV · JSON · JSONL'],
            ['Graph Engine', 'NetworkX · Union-Find'],
            ['AI Guardrails', 'Read-Only RAG'],
            ['Evidence Export', 'ReportLab PDF'],
          ].map(([k, v]) => (
            <div key={k} className="flex items-center justify-between rounded-lg bg-white/[0.02] px-2.5 py-1.5">
              <span className="text-[10px] text-vg-text-muted">{k}</span>
              <span className="hidden font-mono text-[10px] text-vg-emerald-bright xl:inline">
                {v}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
