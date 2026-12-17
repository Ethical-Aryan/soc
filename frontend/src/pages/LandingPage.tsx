import { useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  ArrowUpRight,
  Clock,
  FileText,
  Share2,
  ShieldAlert,
  Sparkles,
  Upload,
} from 'lucide-react';
import { HeroConsolePreview } from '@/components/landing/HeroConsolePreview';
import {
  AiAnalystShowcase,
  CapabilitiesBento,
  StandardsStrip,
} from '@/components/landing/LandingSections';
import { VaultGuardMark } from '@/layouts/AppShell';
import { useVaultStore } from '@/services/useVaultStore';

const NAV_LINKS = [
  { label: 'Home', href: '#top' },
  { label: 'Platform', href: '#preview' },
  { label: 'Capabilities', href: '#capabilities' },
  { label: 'AI Analyst', href: '#ai-analyst' },
  { label: 'Workflow', href: '#workflow' },
];

const STEPS = [
  {
    step: '01',
    title: 'Ingest',
    desc: 'Stream CSV, JSON, or JSONL logs with SHA-256 deduplication and UTC normalization.',
    icon: Upload,
  },
  {
    step: '02',
    title: 'Detect',
    desc: 'Evaluate 6 MITRE ATT&CK rules and Isolation Forest behavioral anomaly baselines.',
    icon: ShieldAlert,
  },
  {
    step: '03',
    title: 'Reconstruct',
    desc: 'Correlate timelines and interactive NetworkX attack graphs across every entity.',
    icon: Share2,
  },
  {
    step: '04',
    title: 'Report',
    desc: 'Query grounded AI evidence citations and export 12-section forensic PDF reports.',
    icon: FileText,
  },
];

export function LandingPage() {
  const navigate = useNavigate();
  const isAuthenticated = useVaultStore((s) => s.isAuthenticated);
  const goToApp = () => navigate(isAuthenticated ? '/dashboard' : '/login');

  return (
    <div id="top" className="min-h-screen overflow-x-hidden bg-vg-void text-vg-text">
      {/* Atmospheric Hero Zone */}
      <div className="vg-hero-rays relative pb-12">
        {/* Faint dot matrix overlay masked softly */}
        <div
          aria-hidden="true"
          className="vg-dot-grid pointer-events-none absolute inset-0 opacity-45 [mask-image:radial-gradient(ellipse_75%_65%_at_50%_18%,#000_20%,transparent_80%)]"
        />

        {/* Floating Centered Pill Navbar */}
        <header className="relative z-20 mx-auto flex h-20 w-full max-w-[1200px] items-center justify-between gap-4 px-5 sm:px-8">
          <a href="#top" className="shrink-0">
            <VaultGuardMark />
          </a>

          <nav
            aria-label="Landing navigation"
            className="hidden items-center gap-1 rounded-full border border-white/[0.09] bg-[#061212]/75 p-1 backdrop-blur-md md:flex"
          >
            {NAV_LINKS.map((link, idx) => (
              <a
                key={link.label}
                href={link.href}
                className={
                  idx === 0
                    ? 'rounded-full border border-[#2dd4bf]/20 bg-[#0d2826]/90 px-3.5 py-1.5 text-[12px] font-medium text-vg-text transition-colors'
                    : 'rounded-full px-3.5 py-1.5 text-[12px] font-medium text-vg-text-secondary transition-colors hover:bg-white/[0.05] hover:text-vg-text'
                }
              >
                {link.label}
              </a>
            ))}
          </nav>

          <button
            type="button"
            onClick={goToApp}
            className="vg-btn-glass inline-flex cursor-pointer items-center gap-1.5 rounded-full px-4 py-2 text-[12px] font-medium transition-colors"
          >
            {isAuthenticated ? 'Open Console' : 'Sign In'}
            <ArrowRight className="h-3.5 w-3.5 text-vg-emerald-bright" />
          </button>
        </header>

        {/* Centered Hero Copy */}
        <section className="relative z-10 mx-auto max-w-4xl px-5 pt-10 text-center sm:px-8 sm:pt-14">
          <span className="vg-eyebrow-pill">
            <Sparkles className="h-3 w-3 text-vg-emerald-bright" />
            AI-Powered Digital Forensics Platform
          </span>

          <h1 className="mt-6 bg-gradient-to-b from-white via-[#eaf7f5] to-[#8cb3ae] bg-clip-text text-[40px] leading-[1.06] font-semibold tracking-[-0.035em] text-transparent sm:text-[60px]">
            Detect, Analyze and
            <br />
            Stop Threats Fast
          </h1>

          <p className="mx-auto mt-5 max-w-2xl text-[14px] leading-relaxed text-vg-text-secondary sm:text-[16px]">
            Gain complete forensic visibility with explainable MITRE ATT&amp;CK detections,
            deterministic attack reconstruction, and citation-verified AI investigation.
          </p>

          <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
            <button
              type="button"
              onClick={goToApp}
              className="vg-cta-glow inline-flex cursor-pointer items-center gap-2 rounded-full px-6 py-2.5 text-[13px] font-semibold transition-all"
            >
              {isAuthenticated ? 'Open Console' : 'Start Investigating'}
              <ArrowUpRight className="h-4 w-4" />
            </button>
            <a
              href="#capabilities"
              className="vg-btn-glass inline-flex items-center gap-2 rounded-full px-6 py-2.5 text-[13px] font-medium transition-all"
            >
              Explore Capabilities
            </a>
          </div>
        </section>

        {/* Glowing Console Showcase */}
        <div id="preview" className="relative z-10 mx-auto mt-14 px-4 sm:mt-16 sm:px-8">
          <HeroConsolePreview onOpenConsole={goToApp} />
        </div>
      </div>

      {/* Standards & Stack Strip */}
      <StandardsStrip />

      {/* Capabilities Bento Grid */}
      <CapabilitiesBento />

      {/* AI Analyst Accordion + Radial Map */}
      <AiAnalystShowcase />

      {/* How It Works 4-Step Strip */}
      <section
        id="workflow"
        className="mx-auto w-full max-w-[1140px] px-5 pb-20 pt-24 sm:px-8 sm:pt-32"
      >
        <div className="flex flex-col items-start justify-between gap-4 sm:flex-row sm:items-end">
          <div>
            <span className="vg-eyebrow-pill">How It Works</span>
            <h2 className="mt-4 bg-gradient-to-b from-white via-[#e6f5f3] to-[#8cb0ac] bg-clip-text text-[26px] font-semibold tracking-[-0.025em] text-transparent sm:text-[34px]">
              From Raw Logs to Evidence-Backed Reports
            </h2>
          </div>
          <p className="max-w-sm text-[12px] leading-relaxed text-vg-text-muted sm:text-right">
            Every alert, timeline link, and PDF section derives strictly from persisted PostgreSQL
            or local evidence records.
          </p>
        </div>

        <div className="mt-8 grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
          {STEPS.map((item) => {
            const Icon = item.icon;
            return (
              <div
                key={item.title}
                className="vg-glass-card vg-glass-card-hover rounded-2xl p-5"
              >
                <div className="flex items-center justify-between">
                  <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-[#2dd4bf]/25 bg-[#07201e] text-vg-emerald-bright">
                    <Icon className="h-4 w-4" strokeWidth={1.8} />
                  </div>
                  <span className="font-mono text-[11px] text-vg-text-dim">{item.step}</span>
                </div>
                <h3 className="mt-4 text-[15px] font-semibold text-vg-text">{item.title}</h3>
                <p className="mt-1.5 text-[12px] leading-relaxed text-vg-text-muted">{item.desc}</p>
              </div>
            );
          })}
        </div>

        {/* Bottom CTA Banner */}
        <div className="vg-glass-card relative mt-14 overflow-hidden rounded-2xl px-6 py-10 text-center sm:px-10">
          <div
            aria-hidden="true"
            className="pointer-events-none absolute -top-20 left-1/2 h-48 w-[60%] -translate-x-1/2 rounded-full bg-[#2dd4bf]/14 blur-3xl"
          />
          <h3 className="relative text-[22px] font-semibold tracking-tight text-vg-text sm:text-[26px]">
            Ready to reconstruct your next investigation?
          </h3>
          <p className="relative mx-auto mt-2 max-w-lg text-[13px] text-vg-text-muted">
            Sign in to upload CSV or JSON logs, evaluate MITRE ATT&amp;CK rules, inspect interactive
            attack graphs, and query your AI Security Analyst.
          </p>
          <div className="relative mt-6">
            <button
              type="button"
              onClick={goToApp}
              className="vg-cta-glow inline-flex cursor-pointer items-center gap-2 rounded-full px-6 py-2.5 text-[13px] font-semibold transition-all"
            >
              {isAuthenticated ? 'Open Console' : 'Launch VAULTGUARD'}
              <ArrowRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      </section>

      <footer className="border-t border-white/[0.06] bg-[#020606]">
        <div className="mx-auto flex max-w-[1140px] flex-wrap items-center justify-between gap-4 px-5 py-6 text-[12px] text-vg-text-dim sm:px-8">
          <VaultGuardMark />
          <div className="flex items-center gap-5">
            <a href="#capabilities" className="hover:text-vg-text-secondary">
              Capabilities
            </a>
            <a href="#ai-analyst" className="hover:text-vg-text-secondary">
              AI Analyst
            </a>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-white/[0.08] bg-white/[0.02] px-2.5 py-0.5 font-mono text-[10px] text-vg-text-muted">
              <Clock className="h-3 w-3 text-vg-emerald" /> UTC
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}
