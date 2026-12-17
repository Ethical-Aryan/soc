import React, { useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bot,
  ChevronLeft,
  ChevronRight,
  Clock,
  FileText,
  FolderSearch,
  LogOut,
  Menu,
  RefreshCw,
  Search,
  Server,
  Settings,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';
import { logoutBackend } from '@/api/client';
import { ToastViewport } from '@/components/feedback/Feedback';
import { useVaultStore } from '@/services/useVaultStore';
import { cn } from '@/utils/cn';

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Overview', icon: Activity },
  { to: '/ingestion', label: 'Log Ingestion', icon: Upload },
  { to: '/detections', label: 'Detections', icon: ShieldAlert },
  { to: '/incidents', label: 'Incidents', icon: FolderSearch },
  { to: '/timeline', label: 'Timeline', icon: Clock },
  { to: '/graph', label: 'Attack Graph', icon: Share2 },
  { to: '/assistant', label: 'AI Assistant', icon: Bot },
  { to: '/vault', label: 'Infra & Vault', icon: Server },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export function VaultGuardMark({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex min-w-0 items-center gap-2.5">
      <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#2dd4bf]/35 bg-gradient-to-br from-[#0d3330] to-[#051414] shadow-[0_0_18px_-4px_rgba(45,212,191,0.4)]">
        <ShieldCheck className="h-4 w-4 text-vg-emerald-bright" strokeWidth={2} />
      </div>
      {!compact && (
        <span className="truncate text-[13px] font-bold tracking-[0.14em] text-vg-text">
          VAULT<span className="text-vg-emerald-bright">GUARD</span>
        </span>
      )}
    </div>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const navigate = useNavigate();

  const apiUser = useVaultStore((s) => s.apiUser);
  const apiToken = useVaultStore((s) => s.apiToken);
  const globalSearch = useVaultStore((s) => s.globalSearch);
  const compactDensity = useVaultStore((s) => s.compactDensity);
  const setGlobalSearch = useVaultStore((s) => s.setGlobalSearch);
  const triggerRefresh = useVaultStore((s) => s.triggerRefresh);
  const logout = useVaultStore((s) => s.logout);

  const handleLogout = () => {
    if (apiToken) {
      void logoutBackend(apiToken).catch(() => undefined);
    }
    logout();
    navigate('/login');
  };

  const renderSidebarContent = (isMobile = false) => {
    const isCompact = !isMobile && collapsed;
    return (
      <div className="flex h-full flex-col border-r border-white/[0.06] bg-[#040c0c]/95 backdrop-blur-xl">
        <div
          className={cn(
            'flex h-16 shrink-0 items-center border-b border-white/[0.06] px-4',
            isCompact ? 'justify-center px-0' : 'justify-between',
          )}
        >
          <button
            type="button"
            onClick={() => navigate('/dashboard')}
            className="cursor-pointer"
            aria-label="Go to dashboard"
          >
            <VaultGuardMark compact={isCompact} />
          </button>
          {isMobile && (
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              className="cursor-pointer rounded-lg p-1 text-vg-text-muted hover:bg-white/[0.05] hover:text-vg-text"
              aria-label="Close navigation"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4" aria-label="Main navigation">
          <ul className="space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              return (
                <li key={item.to}>
                  <NavLink
                    to={item.to}
                    onClick={() => setMobileOpen(false)}
                    title={isCompact ? item.label : undefined}
                    className={({ isActive }) =>
                      cn(
                        'flex items-center gap-3 rounded-xl px-3 py-2.5 text-[13px] transition-all',
                        isCompact && 'justify-center px-0',
                        isActive
                          ? 'border border-[#2dd4bf]/28 bg-gradient-to-r from-[#0d302d]/90 to-[#061414]/60 font-medium text-vg-text shadow-[inset_0_1px_0_rgba(153,246,228,0.16)]'
                          : 'border border-transparent text-vg-text-secondary hover:bg-white/[0.04] hover:text-vg-text',
                      )
                    }
                  >
                    {({ isActive }) => (
                      <>
                        <Icon
                          className={cn(
                            'h-4 w-4 shrink-0',
                            isActive ? 'text-vg-emerald-bright' : 'text-vg-text-muted',
                          )}
                          strokeWidth={1.75}
                        />
                        {!isCompact && <span className="truncate">{item.label}</span>}
                      </>
                    )}
                  </NavLink>
                </li>
              );
            })}
          </ul>
        </nav>

        <div className="shrink-0 space-y-2 border-t border-white/[0.06] p-3">
          {!isCompact ? (
            <div className="flex items-center justify-between gap-2 rounded-xl border border-white/[0.06] bg-white/[0.02] px-2.5 py-2">
              <div className="min-w-0">
                <div className="truncate text-[12px] font-medium text-vg-text">
                  {apiUser?.full_name ?? 'Analyst'}
                </div>
                <div className="text-[10px] capitalize text-vg-text-dim">
                  {(apiUser?.role ?? 'analyst').replace('_', ' ')}
                </div>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                className="cursor-pointer rounded-lg p-1.5 text-vg-text-muted transition-colors hover:bg-vg-critical-bg hover:text-vg-critical"
                title="Sign out"
                aria-label="Sign out"
              >
                <LogOut className="h-3.5 w-3.5" />
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={handleLogout}
              className="flex w-full cursor-pointer justify-center rounded-lg py-1.5 text-vg-text-muted hover:bg-vg-critical-bg hover:text-vg-critical"
              title="Sign out"
              aria-label="Sign out"
            >
              <LogOut className="h-4 w-4" />
            </button>
          )}
          {!isMobile && (
            <button
              type="button"
              onClick={() => setCollapsed((c) => !c)}
              className="flex w-full cursor-pointer items-center justify-center rounded-lg py-1 text-vg-text-dim transition-colors hover:bg-white/[0.04] hover:text-vg-text"
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              {collapsed ? (
                <ChevronRight className="h-4 w-4" />
              ) : (
                <ChevronLeft className="h-4 w-4" />
              )}
            </button>
          )}
        </div>
      </div>
    );
  };

  return (
    <div
      data-density={compactDensity ? 'compact' : 'default'}
      className="print-flow-reset vg-app-ambient flex h-full overflow-hidden text-vg-text"
    >
      <aside
        className={cn(
          'no-print hidden shrink-0 transition-[width] duration-150 lg:block',
          collapsed ? 'w-16' : 'w-60',
        )}
      >
        {renderSidebarContent(false)}
      </aside>

      {mobileOpen && (
        <div className="no-print fixed inset-0 z-50 flex bg-black/75 backdrop-blur-sm lg:hidden">
          <aside className="h-full w-64 shrink-0">{renderSidebarContent(true)}</aside>
          <div className="flex-1" onClick={() => setMobileOpen(false)} aria-hidden="true" />
        </div>
      )}

      <div className="print-flow-reset flex h-full min-w-0 flex-1 flex-col overflow-hidden">
        <header className="no-print flex h-16 shrink-0 items-center justify-between gap-4 border-b border-white/[0.06] bg-[#040a0a]/75 px-4 backdrop-blur-xl sm:px-6">
          <div className="flex min-w-0 max-w-md flex-1 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="cursor-pointer rounded-xl border border-white/[0.09] bg-white/[0.03] p-2 text-vg-text-secondary hover:text-vg-text lg:hidden"
              aria-label="Open menu"
            >
              <Menu className="h-4 w-4" />
            </button>

            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-3.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-vg-text-dim" />
              <input
                type="search"
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder="Search IPs, hosts, users, rules…"
                aria-label="Global search"
                className="h-9 w-full rounded-full border border-white/[0.09] bg-[#061111]/85 pl-9 pr-4 text-[12px] text-vg-text placeholder:text-vg-text-dim transition-colors focus:border-[#2dd4bf]/60 focus:outline-none"
              />
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <span className="hidden items-center gap-1.5 rounded-full border border-[#2dd4bf]/20 bg-[#07201e]/60 px-2.5 py-1 font-mono text-[10px] text-vg-emerald-bright sm:inline-flex">
              <span className="vg-pulse-dot h-1.5 w-1.5 rounded-full bg-vg-emerald" />
              UTC
            </span>
            <button
              type="button"
              onClick={triggerRefresh}
              className="inline-flex h-9 w-9 cursor-pointer items-center justify-center rounded-full border border-white/[0.09] bg-[#061111]/85 text-vg-text-secondary transition-colors hover:border-[#2dd4bf]/35 hover:text-vg-emerald-bright"
              title="Refresh view"
              aria-label="Refresh view"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto px-4 py-6 sm:px-8">
          <div className="mx-auto max-w-[1440px]">{children}</div>
        </main>
      </div>

      <ToastViewport />
    </div>
  );
}
