import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowLeft, ArrowRight } from 'lucide-react';
import { ApiRequestError, loginBackend } from '@/api/client';
import { Button, Input } from '@/components/ui/Primitives';
import { VaultGuardMark } from '@/layouts/AppShell';
import { useVaultStore } from '@/services/useVaultStore';
import { cn } from '@/utils/cn';

export function LoginPage() {
  const navigate = useNavigate();
  const loginLive = useVaultStore((s) => s.loginLive);
  const loginDemo = useVaultStore((s) => s.login);

  const [mode, setMode] = useState<'live' | 'demo'>('live');
  const [email, setEmail] = useState('demo@vaultguard.dev');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (mode === 'demo') {
      loginDemo(email.trim() || 'arjun.rao@vaultguard.local', 'lead_investigator');
      navigate('/dashboard');
      return;
    }
    setBusy(true);
    try {
      const res = await loginBackend(email.trim(), password);
      loginLive(res.access_token, res.user);
      navigate('/dashboard');
    } catch (err) {
      setError(
        err instanceof ApiRequestError
          ? err.message
          : 'Could not reach the backend API. Switch to Demo Mode or start FastAPI.',
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-vg-void text-vg-text flex flex-col">
      <header className="px-6 h-16 flex items-center justify-between max-w-5xl w-full mx-auto">
        <Link to="/" className="inline-flex items-center gap-2 text-[12px] text-vg-text-secondary hover:text-vg-text">
          <ArrowLeft className="w-3.5 h-3.5" />
          Back
        </Link>
        <VaultGuardMark />
        <div className="w-12" />
      </header>

      <main className="flex-1 flex items-center justify-center px-6 pb-16">
        <div className="w-full max-w-sm space-y-6">
          <div className="text-center">
            <h1 className="text-[22px] font-semibold tracking-tight text-vg-text">
              Sign in to VAULTGUARD
            </h1>
            <p className="text-[13px] text-vg-text-secondary mt-1">
              One session unlocks ingestion, graph, AI, and PDF reports.
            </p>
          </div>

          <div className="grid grid-cols-2 border border-vg-border rounded-[2px] bg-vg-surface p-0.5">
            <button
              type="button"
              onClick={() => {
                setMode('live');
                setError('');
              }}
              className={cn(
                'py-2 text-[12px] font-medium rounded-[2px] cursor-pointer transition-colors',
                mode === 'live'
                  ? 'bg-vg-emerald-bg text-vg-emerald-bright'
                  : 'text-vg-text-muted hover:text-vg-text',
              )}
            >
              Live API
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('demo');
                setError('');
              }}
              className={cn(
                'py-2 text-[12px] font-medium rounded-[2px] cursor-pointer transition-colors',
                mode === 'demo'
                  ? 'bg-vg-elevated text-vg-text'
                  : 'text-vg-text-muted hover:text-vg-text',
              )}
            >
              Demo Preview
            </button>
          </div>

          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="login-email" className="block text-[12px] text-vg-text-secondary">
                Email
              </label>
              <Input
                id="login-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full h-10 font-mono text-[13px]"
                required
              />
            </div>

            {mode === 'live' && (
              <div className="space-y-1.5">
                <label htmlFor="login-password" className="block text-[12px] text-vg-text-secondary">
                  Password
                </label>
                <Input
                  id="login-password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter password"
                  className="w-full h-10 font-mono text-[13px]"
                  required
                />
              </div>
            )}

            {error && (
              <div className="px-3 py-2 text-[12px] border border-vg-critical-border bg-vg-critical-bg text-vg-critical rounded-[2px]">
                {error}
              </div>
            )}

            <Button type="submit" variant="primary" size="md" className="w-full h-10" disabled={busy}>
              {busy ? 'Signing in…' : mode === 'live' ? 'Sign In' : 'Open Demo Console'}
              <ArrowRight className="w-4 h-4" />
            </Button>
          </form>

          <p className="text-center text-[11px] text-vg-text-dim">
            {mode === 'live'
              ? 'Authenticates against FastAPI JWT stored strictly in memory.'
              : 'Uses synthetic RFC 5737 preview fixtures with no backend required.'}
          </p>
        </div>
      </main>
    </div>
  );
}
