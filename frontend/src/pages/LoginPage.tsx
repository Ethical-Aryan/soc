import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowLeft, ArrowRight } from 'lucide-react';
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
    <div className="min-h-screen bg-vg-void text-vg-text flex flex-col">
      <header className="px-6 h-16 flex items-center justify-between max-w-5xl w-full mx-auto">
        <Link
          to="/"
          className="inline-flex items-center gap-2 text-[12px] text-vg-text-secondary hover:text-vg-text"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          Back
        </Link>
        <VaultGuardMark />
      </header>

      <main className="flex-1 flex items-center justify-center px-4 pb-14">
        <div className="w-full max-w-[380px] border border-vg-border bg-vg-surface rounded-[2px] p-7 space-y-5">
          <h1 className="text-[20px] font-semibold tracking-tight text-vg-text">
            {action === 'register' ? 'Create account' : 'Sign in'}
          </h1>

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

            {action === 'register' && (
              <>
                <div className="space-y-1.5">
                  <label htmlFor="reg-fullname" className="block text-[12px] text-vg-text-secondary">
                    Full Name
                  </label>
                  <Input
                    id="reg-fullname"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    className="w-full h-10 text-[13px]"
                    required
                  />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="reg-username" className="block text-[12px] text-vg-text-secondary">
                    Username
                  </label>
                  <Input
                    id="reg-username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    className="w-full h-10 font-mono text-[13px]"
                    required
                  />
                </div>
              </>
            )}

            <div className="space-y-1.5">
              <label htmlFor="login-password" className="block text-[12px] text-vg-text-secondary">
                Password
              </label>
              <Input
                id="login-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full h-10 font-mono text-[13px]"
                required
              />
            </div>

            {error && (
              <div className="px-3 py-2 text-[12px] border border-vg-critical-border bg-vg-critical-bg text-vg-critical rounded-[2px]">
                {error}
              </div>
            )}

            <Button type="submit" variant="primary" size="md" className="w-full h-10" disabled={busy}>
              {busy
                ? 'Authenticating…'
                : action === 'register'
                  ? 'Create Analyst Account'
                  : 'Sign In'}
              <ArrowRight className="w-4 h-4" />
            </Button>

            <div className="text-center pt-1">
              <button
                type="button"
                onClick={() => {
                  setAction((a) => (a === 'signin' ? 'register' : 'signin'));
                  setError('');
                }}
                className="text-[11px] font-mono text-vg-emerald hover:underline cursor-pointer"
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
