import { useState } from 'react';
import {
  Bot,
  ChevronDown,
  Cpu,
  Database,
  FileText,
  GitBranch,
  Lock,
  Network,
  Shield,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { cn } from '@/utils/cn';

const STACK_STANDARDS = [
  { name: 'MITRE ATT&CK', icon: Shield },
  { name: 'PostgreSQL 16', icon: Database },
  { name: 'FastAPI', icon: Cpu },
  { name: 'NetworkX', icon: Network },
  { name: 'scikit-learn', icon: GitBranch },
  { name: 'ReportLab PDF', icon: FileText },
];

const TREND_POINTS = [
  { label: '00:00', y: 74, v: 18 },
  { label: '04:00', y: 66, v: 26 },
  { label: '08:00', y: 58, v: 34 },
  { label: '12:00', y: 40, v: 58 },
  { label: '16:00', y: 46, v: 49 },
  { label: '20:00', y: 26, v: 78 },
  { label: '24:00', y: 22, v: 84 },
];

const VOLUME_BARS = [
  24, 32, 28, 44, 36, 52, 60, 48, 72, 66, 80, 56, 46, 68, 86, 62, 74, 92, 70, 54, 64, 48, 58, 76,
];

const AI_FEATURES = [
  {
    id: 'rca',
    title: 'Root Cause Analysis',
    desc: 'Traces correlated sessions, source IPs, and privilege changes across normalized UTC logs without inventing missing links.',
    nodes: [0, 1, 2],
  },
  {
    id: 'classify',
    title: 'Automated Threat Classification',
    desc: 'Explains every triggered rule alongside Isolation Forest behavioral anomalies with separated severity and confidence scores.',
    nodes: [3, 4],
  },
  {
    id: 'attribution',
    title: 'Evidence-Backed Attribution',
    desc: 'Separates confirmed observations, suspicious indicators, and analyst hypotheses with explicit missing-evidence callouts.',
    nodes: [5, 6],
  },
  {
    id: 'mitre',
    title: 'MITRE ATT&CK Mapping',
    desc: 'Links brute-force, privilege escalation, compromise, exfiltration, and network anomalies straight to MITRE tactics & techniques.',
    nodes: [2, 7, 8],
  },
  {
    id: 'guard',
    title: 'Prompt-Injection Defense',
    desc: 'Wraps logs in <untrusted_log_evidence> boundaries and strips unverified or hallucinated event citations server-side.',
    nodes: [6, 9],
  },
];

const RADIAL_LABELS = [
  'auth_logs',
  'windows_sec',
  'firewall',
  'ml_iforest',
  'mitre_rules',
  'union_find',
  'rag_guard',
  'web_access',
  'timeline',
  'sha256_pdf',
];

export function StandardsStrip() {
  return (
    <section className="mx-auto w-full max-w-[1140px] px-5 pt-16 sm:px-8 sm:pt-24">
      <p className="text-center text-[12px] font-medium text-vg-text-muted">
        Built on Industry Frameworks &amp; Open Forensic Infrastructure
      </p>
      <div className="mt-6 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {STACK_STANDARDS.map(({ name, icon: Icon }) => (
          <div
            key={name}
            className="vg-glass-card flex items-center justify-center gap-2 rounded-xl px-3 py-3.5 text-[12px] font-medium text-vg-text-secondary transition-colors hover:border-[#2dd4bf]/30 hover:text-vg-text"
          >
            <Icon className="h-3.5 w-3.5 shrink-0 text-vg-emerald/80" strokeWidth={1.75} />
            <span className="truncate">{name}</span>
          </div>
        ))}
      </div>
    </section>
  );
}

export function CapabilitiesBento() {
  const [hoverIdx, setHoverIdx] = useState(3);
  const activePt = TREND_POINTS[hoverIdx];
  const areaLine = TREND_POINTS.map((p, i) => `${i === 0 ? 'M' : 'L'} ${i * 55 + 16} ${p.y}`).join(
    ' ',
  );
  const areaFill = `${areaLine} L ${6 * 55 + 16} 96 L 16 96 Z`;

  return (
    <section id="capabilities" className="mx-auto w-full max-w-[1140px] px-5 pt-24 sm:px-8 sm:pt-32">
      <div className="text-center">
        <span className="vg-eyebrow-pill">
          <Sparkles className="h-3 w-3 text-vg-emerald-bright" />
          Core Capabilities
        </span>
        <h2 className="mt-4 bg-gradient-to-b from-white via-[#e6f5f3] to-[#8cb0ac] bg-clip-text text-[28px] font-semibold tracking-[-0.025em] text-transparent sm:text-[40px]">
          Everything Your SOC Team Needs
        </h2>
        <p className="mx-auto mt-3 max-w-xl text-[13px] leading-relaxed text-vg-text-muted sm:text-[14px]">
          Complete threat detection, attack reconstruction, and forensic reporting unified in a
          single obsidian workspace.
        </p>
      </div>

      <div className="mt-12 grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Card 1: Threat Detection Gauge */}
        <article className="vg-glass-card vg-glass-card-hover flex flex-col justify-between rounded-2xl p-6 lg:col-span-5">
          <div>
            <h3 className="text-[16px] font-semibold tracking-tight text-vg-text">
              Threat Detection
            </h3>
            <p className="mt-1 text-[12px] leading-relaxed text-vg-text-muted">
              Six explainable MITRE ATT&amp;CK rules paired with Isolation Forest anomaly baselines.
            </p>
          </div>

          <div className="mt-5 rounded-xl border border-white/[0.06] bg-[#040b0b]/90 p-4">
            <div className="flex items-center justify-between text-[11px] font-medium text-vg-text-secondary">
              <span>Posture &amp; Rule Coverage</span>
              <span className="font-mono text-[10px] text-vg-emerald-bright">6 / 6 Active</span>
            </div>
            <svg viewBox="0 0 220 120" className="mx-auto mt-2 h-[126px] w-full max-w-[230px]">
              <defs>
                <linearGradient id="socHealthArc" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stopColor="#ef4444" />
                  <stop offset="35%" stopColor="#f59e0b" />
                  <stop offset="72%" stopColor="#10b981" />
                  <stop offset="100%" stopColor="#5eead4" />
                </linearGradient>
              </defs>
              <path
                d="M 28 104 A 82 82 0 0 1 192 104"
                fill="none"
                stroke="rgba(255,255,255,0.08)"
                strokeWidth="12"
                strokeLinecap="round"
              />
              <path
                d="M 28 104 A 82 82 0 0 1 180 62"
                fill="none"
                stroke="url(#socHealthArc)"
                strokeWidth="12"
                strokeLinecap="round"
              />
              <circle cx="180" cy="62" r="6" fill="#5eead4" stroke="#030808" strokeWidth="3" />
              <text
                x="110"
                y="84"
                textAnchor="middle"
                className="fill-[#eef7f6] font-mono text-[32px] font-semibold"
              >
                0–100
              </text>
              <text
                x="110"
                y="102"
                textAnchor="middle"
                className="fill-[#5eead4] font-mono text-[10px] uppercase tracking-[0.12em]"
              >
                Risk Scoring
              </text>
            </svg>
            <div className="mt-1 flex items-center justify-between border-t border-white/[0.05] pt-2.5 text-[10px] text-vg-text-muted">
              <span>False-Positive Triage Ledger</span>
              <span className="font-mono text-vg-emerald">Append-Only</span>
            </div>
          </div>
        </article>

        {/* Card 2: Incident Analytics Area Chart */}
        <article className="vg-glass-card vg-glass-card-hover flex flex-col justify-between rounded-2xl p-6 lg:col-span-7">
          <div>
            <h3 className="text-[16px] font-semibold tracking-tight text-vg-text">
              Incident Analytics
            </h3>
            <p className="mt-1 text-[12px] leading-relaxed text-vg-text-muted">
              Correlate sessions, severity spikes, and reconstruction stages inside canonical UTC
              time windows.
            </p>
          </div>

          <div className="mt-5 rounded-xl border border-white/[0.06] bg-[#040b0b]/90 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-3 text-[11px] font-medium text-vg-text-secondary">
                <span>Signal Volume Curve</span>
                <span className="inline-flex items-center gap-1 font-mono text-[10px] text-vg-emerald-bright">
                  <span className="h-1.5 w-1.5 rounded-full bg-vg-emerald" />
                  Illustrative
                </span>
              </div>
              <span className="rounded-md border border-white/[0.07] bg-white/[0.03] px-2 py-0.5 font-mono text-[10px] text-vg-text-muted">
                UTC Window
              </span>
            </div>

            <div className="relative mt-3">
              <svg viewBox="0 0 362 112" className="h-[146px] w-full">
                <defs>
                  <linearGradient id="incidentAreaFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#2dd4bf" stopOpacity="0.28" />
                    <stop offset="100%" stopColor="#030808" stopOpacity="0.02" />
                  </linearGradient>
                </defs>
                {[24, 48, 72, 96].map((y) => (
                  <line
                    key={y}
                    x1="12"
                    x2="352"
                    y1={y}
                    y2={y}
                    stroke="rgba(94,234,212,0.08)"
                    strokeDasharray="3 4"
                  />
                ))}
                <path d={areaFill} fill="url(#incidentAreaFill)" />
                <path d={areaLine} fill="none" stroke="#2dd4bf" strokeWidth="2" />
                {TREND_POINTS.map((p, i) => {
                  const x = i * 55 + 16;
                  const active = i === hoverIdx;
                  return (
                    <g
                      key={p.label}
                      className="cursor-pointer"
                      onMouseEnter={() => setHoverIdx(i)}
                      onClick={() => setHoverIdx(i)}
                    >
                      <rect x={x - 20} y={0} width={40} height={112} fill="transparent" />
                      {active && (
                        <line
                          x1={x}
                          x2={x}
                          y1={p.y}
                          y2={96}
                          stroke="rgba(94,234,212,0.45)"
                          strokeDasharray="2 3"
                        />
                      )}
                      <circle
                        cx={x}
                        cy={p.y}
                        r={active ? 5 : 2.8}
                        fill={active ? '#5eead4' : '#060e0e'}
                        stroke="#2dd4bf"
                        strokeWidth={active ? 2.5 : 1.5}
                      />
                      <text
                        x={x}
                        y={109}
                        textAnchor="middle"
                        className="fill-[#465d5a] font-mono text-[8px]"
                      >
                        {p.label}
                      </text>
                    </g>
                  );
                })}
                <g transform={`translate(${Math.min(286, Math.max(20, hoverIdx * 55 - 12))}, ${Math.max(4, activePt.y - 26)})`}>
                  <rect width="56" height="18" rx="9" fill="#2dd4bf" />
                  <text
                    x="28"
                    y="12"
                    textAnchor="middle"
                    className="fill-[#021411] font-mono text-[8.5px] font-semibold"
                  >
                    {activePt.v} evts
                  </text>
                </g>
              </svg>
            </div>
          </div>
        </article>

        {/* Card 3: Network Visibility Topology */}
        <article className="vg-glass-card vg-glass-card-hover flex flex-col justify-between rounded-2xl p-6 lg:col-span-7">
          <div>
            <h3 className="text-[16px] font-semibold tracking-tight text-vg-text">
              Network Visibility
            </h3>
            <p className="mt-1 text-[12px] leading-relaxed text-vg-text-muted">
              Union-Find correlation and NetworkX centrality map pivot paths across users, hosts,
              databases, and protected resources.
            </p>
          </div>

          <div className="mt-5 rounded-xl border border-white/[0.06] bg-[#040b0b]/90 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-medium text-vg-text-secondary">
              <span>Attack Graph Topology</span>
              <div className="flex items-center gap-3 font-mono text-[9px] uppercase">
                <span className="inline-flex items-center gap-1.5 text-vg-critical">
                  <span className="h-1.5 w-1.5 rounded-full bg-vg-critical" /> Attack Path
                </span>
                <span className="inline-flex items-center gap-1.5 text-vg-emerald">
                  <span className="h-1.5 w-1.5 rounded-full bg-vg-emerald" /> Normal
                </span>
              </div>
            </div>

            <svg viewBox="0 0 460 156" className="mt-2 h-[156px] w-full">
              {/* Background grid dots */}
              <defs>
                <pattern id="topoDots" width="24" height="24" patternUnits="userSpaceOnUse">
                  <circle cx="2" cy="2" r="1" fill="rgba(94,234,212,0.09)" />
                </pattern>
              </defs>
              <rect width="460" height="156" fill="url(#topoDots)" rx="8" />

              {/* Normal path */}
              <path
                d="M 52 84 C 110 84, 118 42, 186 42 C 254 42, 260 44, 336 44"
                fill="none"
                stroke="#2dd4bf"
                strokeOpacity="0.6"
                strokeWidth="1.75"
              />
              {/* Attack path */}
              <path
                className="vg-flow-dash"
                d="M 52 84 C 110 84, 122 108, 198 108 C 256 108, 256 80, 314 80 C 350 80, 360 116, 408 116"
                fill="none"
                stroke="#f87171"
                strokeWidth="2"
              />
              <path
                d="M 314 80 C 352 80, 356 44, 408 44"
                fill="none"
                stroke="#fbbf24"
                strokeOpacity="0.7"
                strokeWidth="1.6"
              />

              {[
                { x: 52, y: 84, label: 'k.verma_svc', stroke: '#2dd4bf' },
                { x: 186, y: 42, label: 'proxy-01', stroke: '#2dd4bf' },
                { x: 198, y: 108, label: 'app-srv-01', stroke: '#f87171' },
                { x: 314, y: 80, label: 'prod-db-02', stroke: '#f87171' },
                { x: 336, y: 44, label: 'auth-api', stroke: '#2dd4bf' },
                { x: 408, y: 44, label: 'cron/sync', stroke: '#fbbf24' },
                { x: 408, y: 116, label: '203.0.113.210', stroke: '#f87171' },
              ].map((n) => (
                <g key={n.label}>
                  <circle cx={n.x} cy={n.y} r="13" fill={n.stroke} fillOpacity="0.12" />
                  <circle
                    cx={n.x}
                    cy={n.y}
                    r="6"
                    fill="#040b0b"
                    stroke={n.stroke}
                    strokeWidth="2"
                  />
                  <text
                    x={n.x}
                    y={n.y + 23}
                    textAnchor="middle"
                    className="fill-[#9bb5b2] font-mono text-[8.5px]"
                  >
                    {n.label}
                  </text>
                </g>
              ))}
            </svg>
          </div>
        </article>

        {/* Card 4: Forensic Intelligence Bar Equalizer */}
        <article className="vg-glass-card vg-glass-card-hover flex flex-col justify-between rounded-2xl p-6 lg:col-span-5">
          <div>
            <h3 className="text-[16px] font-semibold tracking-tight text-vg-text">
              Forensic Intelligence
            </h3>
            <p className="mt-1 text-[12px] leading-relaxed text-vg-text-muted">
              Bounded-memory log parsing with SHA-256 deduplication and 12-section PDF forensic
              reports.
            </p>
          </div>

          <div className="mt-5 rounded-xl border border-white/[0.06] bg-[#040b0b]/90 p-4">
            <div className="flex items-center justify-between text-[11px] font-medium text-vg-text-secondary">
              <span>Telemetry Ingestion Pulse</span>
              <Lock className="h-3.5 w-3.5 text-vg-emerald" />
            </div>
            <div className="mt-2 font-mono text-[22px] font-semibold tracking-tight text-vg-text tabular-nums">
              12-Section PDF
            </div>
            <p className="text-[10px] text-vg-text-dim">XML-safe ReportLab · SHA-256 Manifest</p>

            <div className="mt-5 flex h-[86px] items-end gap-[3px]">
              {VOLUME_BARS.map((h, i) => (
                <div
                  key={i}
                  className="flex-1 rounded-t-[2px] bg-gradient-to-t from-[#0d9488]/20 via-[#2dd4bf]/65 to-[#99f6e4]/95 transition-opacity hover:opacity-100"
                  style={{ height: `${h}%`, opacity: 0.72 + (i % 3) * 0.1 }}
                />
              ))}
            </div>
            <div className="mt-2 flex items-center justify-between font-mono text-[9px] text-vg-text-dim">
              <span>00:00</span>
              <span>06:00</span>
              <span>12:00</span>
              <span>18:00</span>
              <span>24:00</span>
            </div>
          </div>
        </article>
      </div>
    </section>
  );
}

export function AiAnalystShowcase() {
  const [openIdx, setOpenIdx] = useState(0);
  const activeNodes = new Set(AI_FEATURES[openIdx]?.nodes ?? []);

  return (
    <section
      id="ai-analyst"
      className="mx-auto w-full max-w-[1140px] px-5 pt-24 sm:px-8 sm:pt-32"
    >
      <div className="text-center">
        <span className="vg-eyebrow-pill">
          <Bot className="h-3 w-3 text-vg-emerald-bright" />
          AI Analyst
        </span>
        <h2 className="mt-4 bg-gradient-to-b from-white via-[#e6f5f3] to-[#8cb0ac] bg-clip-text text-[28px] font-semibold tracking-[-0.025em] text-transparent sm:text-[40px]">
          Meet Your AI Security Analyst
        </h2>
        <p className="mx-auto mt-3 max-w-xl text-[13px] leading-relaxed text-vg-text-muted sm:text-[14px]">
          Accelerate investigations with a read-only RAG assistant grounded strictly in retrieved
          evidence and verified citations.
        </p>
      </div>

      <div className="vg-glass-card mt-12 grid grid-cols-1 items-center gap-8 overflow-hidden rounded-2xl p-5 sm:p-8 lg:grid-cols-12">
        {/* Interactive Accordion */}
        <div className="space-y-2 lg:col-span-6">
          {AI_FEATURES.map((item, idx) => {
            const isOpen = idx === openIdx;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setOpenIdx(idx)}
                className={cn(
                  'w-full cursor-pointer rounded-xl border px-4 py-3.5 text-left transition-all',
                  isOpen
                    ? 'border-[#2dd4bf]/35 bg-gradient-to-r from-[#0d2b28]/80 to-[#061212]/90 shadow-[inset_0_1px_0_rgba(153,246,228,0.18)]'
                    : 'border-white/[0.06] bg-white/[0.015] hover:border-white/[0.14] hover:bg-white/[0.03]',
                )}
              >
                <div className="flex items-center justify-between gap-3">
                  <span
                    className={cn(
                      'text-[14px] font-medium',
                      isOpen ? 'text-vg-text' : 'text-vg-text-secondary',
                    )}
                  >
                    {item.title}
                  </span>
                  <ChevronDown
                    className={cn(
                      'h-4 w-4 shrink-0 text-vg-text-dim transition-transform',
                      isOpen && 'rotate-180 text-vg-emerald-bright',
                    )}
                  />
                </div>
                {isOpen && (
                  <p className="mt-2 text-[12px] leading-relaxed text-vg-text-muted">{item.desc}</p>
                )}
              </button>
            );
          })}
        </div>

        {/* Radial Connection Diagram */}
        <div className="relative flex items-center justify-center lg:col-span-6">
          <div
            aria-hidden="true"
            className="pointer-events-none absolute h-64 w-64 rounded-full bg-[#2dd4bf]/10 blur-3xl"
          />
          <svg viewBox="0 0 420 340" className="relative h-[300px] w-full max-w-[420px] sm:h-[340px]">
            <defs>
              <radialGradient id="coreGlow" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor="#2dd4bf" stopOpacity="0.32" />
                <stop offset="100%" stopColor="#030808" stopOpacity="0" />
              </radialGradient>
            </defs>

            <circle cx="210" cy="170" r="146" fill="url(#coreGlow)" />
            <circle
              cx="210"
              cy="170"
              r="116"
              fill="none"
              stroke="rgba(94,234,212,0.12)"
              strokeDasharray="3 5"
            />
            <circle cx="210" cy="170" r="78" fill="none" stroke="rgba(94,234,212,0.14)" />

            {RADIAL_LABELS.map((label, idx) => {
              const angle = (idx / RADIAL_LABELS.length) * Math.PI * 2 - Math.PI / 2;
              const rx = 210 + Math.cos(angle) * 116;
              const ry = 170 + Math.sin(angle) * 116;
              const lx = 210 + Math.cos(angle) * 150;
              const ly = 170 + Math.sin(angle) * 138;
              const active = activeNodes.has(idx);
              const ctrlAngle = angle + 0.35;
              const cpx = 210 + Math.cos(ctrlAngle) * 68;
              const cpy = 170 + Math.sin(ctrlAngle) * 68;

              return (
                <g key={label}>
                  <path
                    d={`M 210 170 Q ${cpx} ${cpy} ${rx} ${ry}`}
                    fill="none"
                    stroke={active ? '#5eead4' : 'rgba(94,234,212,0.2)'}
                    strokeWidth={active ? 1.8 : 1}
                    className="transition-all duration-300"
                  />
                  <circle
                    cx={rx}
                    cy={ry}
                    r={active ? 4.5 : 3}
                    fill={active ? '#5eead4' : '#0d2624'}
                    stroke={active ? '#ccfbf1' : '#2dd4bf'}
                    strokeWidth={active ? 1.5 : 1}
                  />
                  <text
                    x={lx}
                    y={ly + 3}
                    textAnchor="middle"
                    className={cn(
                      'font-mono text-[8.5px] transition-colors',
                      active ? 'fill-[#99f6e4] font-semibold' : 'fill-[#67827f]',
                    )}
                  >
                    {label}
                  </text>
                </g>
              );
            })}

            {/* Center Core */}
            <circle cx="210" cy="170" r="34" fill="#061716" stroke="#2dd4bf" strokeOpacity="0.6" />
            <circle cx="210" cy="170" r="24" fill="#0b2a27" />
            <foreignObject x="194" y="154" width="32" height="32">
              <div className="flex h-full w-full items-center justify-center text-vg-emerald-bright">
                <ShieldCheck className="h-6 w-6" strokeWidth={1.9} />
              </div>
            </foreignObject>
          </svg>
        </div>
      </div>
    </section>
  );
}
