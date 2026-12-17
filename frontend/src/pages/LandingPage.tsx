import { useNavigate } from 'react-router-dom';
import { ArrowRight, Clock, FileText, Share2, ShieldAlert, Upload } from 'lucide-react';
import { Button } from '@/components/ui/Primitives';
import { VaultGuardMark } from '@/layouts/AppShell';
import { useVaultStore } from '@/services/useVaultStore';

const STEPS = [
  { title: 'Ingest', desc: 'Upload CSV or JSON security logs.', icon: Upload },
  { title: 'Detect', desc: 'Evaluate rules and ML anomaly baselines.', icon: ShieldAlert },
  { title: 'Reconstruct', desc: 'Correlate timelines and attack graphs.', icon: Share2 },
  { title: 'Report', desc: 'Investigate evidence and export PDFs.', icon: FileText },
];

export function LandingPage() {
  const navigate = useNavigate();
  const isAuthenticated = useVaultStore((s) => s.isAuthenticated);

  return (
    <div className="min-h-screen bg-vg-void text-vg-text flex flex-col">
      <header className="border-b border-vg-border">
        <div className="max-w-5xl mx-auto px-6 h-16 flex items-center justify-between">
          <VaultGuardMark />
          <Button
            variant="primary"
            size="sm"
            onClick={() => navigate(isAuthenticated ? '/dashboard' : '/login')}
          >
            {isAuthenticated ? 'Open Console' : 'Sign In'}
            <ArrowRight className="w-3.5 h-3.5" />
          </Button>
        </div>
      </header>

      <main className="flex-1 flex flex-col justify-center max-w-5xl w-full mx-auto px-6 py-16">
        <div className="max-w-2xl">
          <h1 className="text-[36px] sm:text-[48px] leading-[1.1] font-semibold tracking-tight text-vg-text">
            Digital forensics and threat reconstruction.
          </h1>
          <p className="mt-4 text-[15px] text-vg-text-secondary">
            Ingest security telemetry, detect anomalies, map attack paths, and generate evidence-backed reports.
          </p>
          <div className="mt-7">
            <Button
              variant="primary"
              size="md"
              onClick={() => navigate(isAuthenticated ? '/dashboard' : '/login')}
            >
              {isAuthenticated ? 'Open Console' : 'Sign In'}
              <ArrowRight className="w-4 h-4" />
            </Button>
          </div>
        </div>

        <div className="mt-14 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 border border-vg-border bg-vg-surface rounded-[2px] divide-y sm:divide-y-0 sm:divide-x divide-vg-border">
          {STEPS.map((item) => {
            const Icon = item.icon;
            return (
              <div key={item.title} className="p-5">
                <Icon className="w-4 h-4 text-vg-emerald mb-3" strokeWidth={1.6} />
                <h2 className="text-[14px] font-semibold text-vg-text">{item.title}</h2>
                <p className="mt-1 text-[12px] text-vg-text-secondary">{item.desc}</p>
              </div>
            );
          })}
        </div>
      </main>

      <footer className="border-t border-vg-border">
        <div className="max-w-5xl mx-auto px-6 py-5 flex items-center justify-between text-[12px] text-vg-text-dim">
          <span>VAULTGUARD</span>
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px]">
            <Clock className="w-3 h-3" /> UTC
          </span>
        </div>
      </footer>
    </div>
  );
}
