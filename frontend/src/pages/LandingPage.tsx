import { useNavigate } from 'react-router-dom';
import {
  ArrowRight,
  Bot,
  Clock,
  FileText,
  Lock,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { Button } from '@/components/ui/Primitives';
import { VaultGuardMark } from '@/layouts/AppShell';
import { useVaultStore } from '@/services/useVaultStore';

const PIPELINE = [
  { step: '01', title: 'Ingest', desc: 'Stream CSV/JSON logs with SHA-256 hashing & schema validation.', icon: Upload },
  { step: '02', title: 'Detect', desc: 'Run 6 explainable MITRE ATT&CK rules with separate severity & confidence.', icon: ShieldAlert },
  { step: '03', title: 'Reconstruct', desc: 'Correlate timelines & interactive entity graphs with zero invented stages.', icon: Share2 },
  { step: '04', title: 'Report', desc: 'Verify citations with safe RAG and export 12-section forensic PDFs.', icon: FileText },
];

const FEATURES = [
  {
    icon: ShieldCheck,
    title: 'Evidence-First Integrity',
    desc: 'Raw logs stay untouched under UUID keys with SHA-256 manifests and append-only custody logs.',
  },
  {
    icon: ShieldAlert,
    title: 'Deterministic Rules',
    desc: 'Brute force, privilege escalation, compromise indicators, data anomalies, and network sweeps—no LLM guesswork.',
  },
  {
    icon: Clock,
    title: 'Honest Attack Timelines',
    desc: 'Separates confirmed observations, suspicious indicators, and analyst hypotheses while surfacing missing logs.',
  },
  {
    icon: Share2,
    title: 'Attack Relationship Graph',
    desc: 'Aggregated React Flow graphs powered by NetworkX centrality across users, IPs, servers, DBs, and resources.',
  },
  {
    icon: Bot,
    title: 'Prompt-Injection-Safe AI',
    desc: 'Read-only RAG explainer isolates untrusted log text, strips fabricated citations, and works offline.',
  },
  {
    icon: Lock,
    title: 'Enterprise Access Control',
    desc: 'Argon2id hashing, JWT authentication, least-privilege RBAC, rate limiting, and audit trails.',
  },
];

export function LandingPage() {
  const navigate = useNavigate();
  const isAuthenticated = useVaultStore((s) => s.isAuthenticated);
  const loginDemo = useVaultStore((s) => s.login);

  const handleTryDemo = () => {
    loginDemo('arjun.rao@vaultguard.local', 'lead_investigator');
    navigate('/dashboard');
  };

  return (
    <div className="min-h-screen bg-vg-void text-vg-text flex flex-col">
      {/* Minimal Header */}
      <header className="sticky top-0 z-20 bg-vg-void/95 border-b border-vg-border">
        <div className="max-w-6xl mx-auto px-6 h-16 flex items-center justify-between gap-4">
          <VaultGuardMark />
          <nav className="hidden md:flex items-center gap-7 text-[13px] text-vg-text-secondary">
            <a href="#pipeline" className="hover:text-vg-text transition-colors">
              Pipeline
            </a>
            <a href="#capabilities" className="hover:text-vg-text transition-colors">
              Capabilities
            </a>
            <a href="#trust" className="hover:text-vg-text transition-colors">
              Security
            </a>
          </nav>
          <div className="flex items-center gap-2.5">
            {isAuthenticated ? (
              <Button variant="primary" size="md" onClick={() => navigate('/dashboard')}>
                Open Console
                <ArrowRight className="w-3.5 h-3.5" />
              </Button>
            ) : (
              <>
                <Button variant="ghost" size="sm" onClick={() => navigate('/login')}>
                  Sign In
                </Button>
                <Button variant="primary" size="sm" onClick={handleTryDemo}>
                  Launch Demo
                  <ArrowRight className="w-3.5 h-3.5" />
                </Button>
              </>
            )}
          </div>
        </div>
      </header>

      {/* Hero */}
      <main className="flex-1">
        <section className="max-w-6xl mx-auto px-6 pt-20 pb-20 lg:pt-28 lg:pb-24">
          <div className="max-w-3xl">
            <div className="text-[11px] font-mono uppercase tracking-[0.14em] text-vg-emerald mb-4">
              Digital Forensics &amp; Threat Reconstruction
            </div>
            <h1 className="text-[38px] sm:text-[52px] leading-[1.08] font-semibold tracking-tight text-vg-text">
              Turn fragmented logs into defensible investigations.
            </h1>
            <p className="mt-5 text-[16px] leading-relaxed text-vg-text-secondary max-w-2xl">
              VAULTGUARD ingests server, authentication, Windows, and firewall telemetry, runs
              explainable detection rules, reconstructs honest timelines and attack graphs, and
              generates evidence-backed PDF reports.
            </p>
            <div className="mt-8 flex flex-wrap items-center gap-3">
              <Button variant="primary" size="md" onClick={() => navigate('/login')}>
                Sign In to Live API
                <ArrowRight className="w-4 h-4" />
              </Button>
              <Button variant="secondary" size="md" onClick={handleTryDemo}>
                Explore Demo Console
              </Button>
            </div>
          </div>

          {/* 4-step pipeline bar */}
          <div
            id="pipeline"
            className="mt-16 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 border border-vg-border bg-vg-surface rounded-[2px] divide-y sm:divide-y-0 sm:divide-x divide-vg-border"
          >
            {PIPELINE.map((item) => {
              const Icon = item.icon;
              return (
                <div key={item.step} className="p-6">
                  <div className="flex items-center justify-between mb-4">
                    <Icon className="w-5 h-5 text-vg-emerald" strokeWidth={1.6} />
                    <span className="text-[11px] font-mono text-vg-text-dim">{item.step}</span>
                  </div>
                  <h2 className="text-[15px] font-semibold text-vg-text">{item.title}</h2>
                  <p className="mt-1.5 text-[13px] leading-relaxed text-vg-text-secondary">
                    {item.desc}
                  </p>
                </div>
              );
            })}
          </div>
        </section>

        {/* Capabilities */}
        <section id="capabilities" className="border-t border-vg-border bg-vg-surface/40">
          <div className="max-w-6xl mx-auto px-6 py-20">
            <div className="max-w-xl mb-12">
              <div className="text-[11px] font-mono uppercase tracking-[0.14em] text-vg-emerald mb-2">
                Platform Capabilities
              </div>
              <h2 className="text-[28px] font-semibold tracking-tight text-vg-text">
                Built for clarity under incident pressure.
              </h2>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-10">
              {FEATURES.map((feat) => {
                const Icon = feat.icon;
                return (
                  <div key={feat.title} className="space-y-2.5">
                    <Icon className="w-5 h-5 text-vg-emerald" strokeWidth={1.6} />
                    <h3 className="text-[15px] font-semibold text-vg-text">{feat.title}</h3>
                    <p className="text-[13px] leading-relaxed text-vg-text-secondary">
                      {feat.desc}
                    </p>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        {/* Trust / Guarantees */}
        <section id="trust" className="border-t border-vg-border">
          <div className="max-w-6xl mx-auto px-6 py-16 flex flex-col lg:flex-row lg:items-center justify-between gap-8">
            <div className="max-w-xl">
              <h2 className="text-[22px] font-semibold text-vg-text">
                No fabricated timelines. No black-box verdicts.
              </h2>
              <p className="mt-2 text-[14px] text-vg-text-secondary">
                Every detection, correlation edge, AI citation, and PDF section links directly back
                to preserved raw evidence and documents what is missing.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3 shrink-0">
              <Button variant="primary" size="md" onClick={() => navigate('/login')}>
                Open Console
                <ArrowRight className="w-4 h-4" />
              </Button>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="border-t border-vg-border">
        <div className="max-w-6xl mx-auto px-6 py-6 flex flex-col sm:flex-row items-center justify-between gap-3 text-[12px] text-vg-text-muted">
          <span>VAULTGUARD · Digital Forensics &amp; Threat Reconstruction</span>
          <div className="flex items-center gap-5 font-mono text-[11px]">
            <button
              type="button"
              onClick={() => navigate('/login')}
              className="hover:text-vg-text cursor-pointer"
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={handleTryDemo}
              className="hover:text-vg-emerald cursor-pointer"
            >
              Demo Mode
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}
