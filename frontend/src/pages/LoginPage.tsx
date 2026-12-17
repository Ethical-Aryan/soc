import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowLeft, ArrowRight, ShieldCheck } from 'lucide-react';
import { ApiRequestError, loginBackend, registerBackend } from '@/api/client';
import { Button, Input } from '@/components/ui/Primitives';
import { VaultGuardMark } from '@/layouts/AppShell';
import { useVaultStore } from '@/services/useVaultStore';

export function LoginPage() {
  const navigate = useNavigate();
  const loginLive = useVaultStore((s) => s.loginLive);

  const [action, setAction] = useState<'signin' | 'register'>('signin');
  const [email, setEmail] = useState('');
  const [username, setUsername] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      if (action === 'register') {
        const cleanUser = username.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
        await registerBackend({
          email: email.trim(),
          username: username.trim(),
          full_name: fullName.trim(),
          password,
          workspace_id: `ws-${cleanUser || Date.now()}`,
        });
      }
      const res = await loginBackend(email.trim(), password);
      loginLive(res.access_token, res.user);
      navigate('/dashboard');
    } catch (err) {
      setError(
        err instanceof ApiRequestError
          ? err.message
          : 'Unable to reach the backend API.',
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="vg-hero-rays relative flex min-h-screen flex-col overflow-hidden bg-vg-void text-vg-text">
      <div
        aria-hidden="true"
        className="vg-dot-grid pointer-events-none absolute inset-0 opacity-40 [mask-image:radial-gradient(ellipse_70%_70%_at_50%_40%,#000_20%,transparent_80%)]"
      />

      <header className="relative z-10 mx-auto flex h-20 w-full max-w-5xl items-center justify-between px-6">
        <Link
          to="/"
          className="inline-flex items-center gap-2 rounded-full border border-white/[0.09] bg-[#061212]/70 px-3.5 py-1.5 text-[12px] text-vg-text-secondary backdrop-blur-md transition-colors hover:border-[#2dd4bf]/30 hover:text-vg-text"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back
        </Link>
        <VaultGuardMark />
      </header>

      <main className="relative z-10 flex flex-1 items-center justify-center px-4 pb-16">
        <div className="vg-glass-card w-full max-w-[410px] rounded-2xl p-7 sm:p-8">
          <div className="mb-6 flex flex-col items-center text-center">
            <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-2xl border border-[#2dd4bf]/35 bg-[#07201e] shadow-[0_0_28px_-6px_rgba(45,212,191,0.5)]">
              <ShieldCheck className="h-6 w-6 text-vg-emerald-bright" strokeWidth={1.8} />
            </div>
            <h1 className="text-[22px] font-semibold tracking-tight text-vg-text">
              {action === 'register' ? 'Create account' : 'Sign in'}
            </h1>
            <p className="mt-1 text-[12px] text-vg-text-muted">
              {action === 'register'
                ? 'Provision an isolated forensic workspace.'
                : 'Access your VAULTGUARD SOC workspace.'}
            </p>
          </div>

          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="login-email" className="block text-[12px] font-medium text-vg-text-secondary">
                Email
              </label>
              <Input
                id="login-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@vaultguard.dev"
                className="h-10 w-full rounded-xl font-mono text-[13px]"
                required
              />
            </div>

            {action === 'register' && (
              <>
                <div className="space-y-1.5">
                  <label htmlFor="reg-fullname" className="block text-[12px] font-medium text-vg-text-secondary">
                    Full Name
                  </label>
                  <Input
                    id="reg-fullname"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Alex Rivera"
                    className="h-10 w-full rounded-xl text-[13px]"
                    required
                  />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="reg-username" className="block text-[12px] font-medium text-vg-text-secondary">
                    Username
                  </label>
                  <Input
                    id="reg-username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="arivera"
                    className="h-10 w-full rounded-xl font-mono text-[13px]"
                    required
                  />
                </div>
              </>
            )}

            <div className="space-y-1.5">
              <label htmlFor="login-password" className="block text-[12px] font-medium text-vg-text-secondary">
                Password
              </label>
              <Input
                id="login-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="h-10 w-full rounded-xl font-mono text-[13px]"
                required
              />
            </div>

            {error && (
              <div className="rounded-xl border border-vg-critical-border bg-vg-critical-bg px-3.5 py-2.5 text-[12px] text-vg-critical">
                {error}
              </div>
            )}

            <Button
              type="submit"
              variant="primary"
              size="md"
              className="h-10 w-full rounded-full"
              disabled={busy}
            >
              {busy
                ? 'Authenticating…'
                : action === 'register'
                  ? 'Create Analyst Account'
                  : 'Sign In'}
              <ArrowRight className="h-4 w-4" />
            </Button>

            <div className="pt-2 text-center">
              <button
                type="button"
                onClick={() => {
                  setAction((a) => (a === 'signin' ? 'register' : 'signin'));
                  setError('');
                }}
                className="cursor-pointer text-[11px] font-mono text-vg-emerald-bright hover:underline"
              >
                {action === 'signin'
                  ? 'Need an account? Register as Analyst'
                  : 'Already have an account? Sign In'}
              </button>
            </div>
          </form>
        </div>
      </main>
    </div>
  );
}
