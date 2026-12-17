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
import { ToastViewport } from '@/components/feedback/Feedback';
import { useVaultStore } from '@/services/useVaultStore';
import type { DateRangePreset } from '@/types/forensics';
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

const RANGE_OPTIONS: DateRangePreset[] = ['24h', '7d', '30d', 'all'];

export function VaultGuardMark({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-2.5 min-w-0">
      <div className="w-7 h-7 bg-vg-emerald-bg border border-vg-emerald-border flex items-center justify-center rounded-[2px] shrink-0">
        <ShieldCheck className="w-4 h-4 text-vg-emerald" strokeWidth={2} />
      </div>
      {!compact && (
        <span className="text-[13px] font-bold tracking-[0.14em] text-vg-text truncate">
          VAULT<span className="text-vg-emerald">GUARD</span>
        </span>
      )}
    </div>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const navigate = useNavigate();

  const currentUser = useVaultStore((s) => s.currentUser);
  const sessionMode = useVaultStore((s) => s.sessionMode);
  const dateRange = useVaultStore((s) => s.dateRange);
  const globalSearch = useVaultStore((s) => s.globalSearch);
  const compactDensity = useVaultStore((s) => s.compactDensity);
  const isSimulatingLoad = useVaultStore((s) => s.isSimulatingLoad);

  const setDateRange = useVaultStore((s) => s.setDateRange);
  const setGlobalSearch = useVaultStore((s) => s.setGlobalSearch);
  const triggerRefresh = useVaultStore((s) => s.triggerSimulatedRefresh);
  const logout = useVaultStore((s) => s.logout);

  const handleLogout = () => {
    logout();
    navigate('/');
  };

  const renderSidebarContent = (isMobile = false) => {
    const isCompact = !isMobile && collapsed;
    return (
      <div className="flex flex-col h-full bg-vg-surface border-r border-vg-border">
        <div
          className={cn(
            'h-14 flex items-center border-b border-vg-border px-4 shrink-0',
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
              className="text-vg-text-muted hover:text-vg-text p-1 cursor-pointer"
              aria-label="Close navigation"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>

        <nav className="flex-1 overflow-y-auto py-4 px-2.5" aria-label="Main navigation">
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
                        'flex items-center gap-3 px-3 py-2 text-[13px] rounded-[2px] transition-colors',
                        isCompact && 'justify-center px-0',
                        isActive
                          ? 'bg-vg-emerald-bg text-vg-text font-medium'
                          : 'text-vg-text-secondary hover:text-vg-text hover:bg-vg-elevated',
                      )
                    }
                  >
                    {({ isActive }) => (
                      <>
                        <Icon
                          className={cn(
                            'w-4 h-4 shrink-0',
                            isActive ? 'text-vg-emerald' : 'text-vg-text-muted',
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

        {/* Single calm session indicator + user footer */}
        <div className="border-t border-vg-border p-3 space-y-2.5 shrink-0">
          {!isCompact ? (
            <div className="px-1.5 space-y-2">
              <div className="flex items-center gap-2 text-[10px] font-mono uppercase tracking-[0.08em]">
                <span
                  className={cn(
                    'w-1.5 h-1.5 rounded-full',
                    sessionMode === 'live' ? 'bg-vg-emerald' : 'bg-vg-amber',
                  )}
                />
                <span className={sessionMode === 'live' ? 'text-vg-emerald-bright' : 'text-vg-amber'}>
                  {sessionMode === 'live' ? 'Live API' : 'Demo Mode'}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-[12px] font-medium text-vg-text truncate">
                    {currentUser.fullName}
                  </div>
                  <div className="text-[10px] text-vg-text-dim capitalize">
                    {currentUser.role.replace('_', ' ')}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleLogout}
                  className="p-1.5 text-vg-text-muted hover:text-vg-critical cursor-pointer"
                  title="Sign out"
                  aria-label="Sign out"
                >
                  <LogOut className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          ) : (
            <button
              type="button"
              onClick={handleLogout}
              className="w-full flex justify-center py-1.5 text-vg-text-muted hover:text-vg-critical cursor-pointer"
              title="Sign out"
              aria-label="Sign out"
            >
              <LogOut className="w-4 h-4" />
            </button>
          )}
          {!isMobile && (
            <button
              type="button"
              onClick={() => setCollapsed((c) => !c)}
              className="w-full flex items-center justify-center py-1 text-vg-text-dim hover:text-vg-text cursor-pointer"
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
            </button>
          )}
        </div>
      </div>
    );
  };

  return (
    <div
      data-density={compactDensity ? 'compact' : 'default'}
      className="print-flow-reset flex h-full bg-vg-void text-vg-text overflow-hidden"
    >
      <aside
        className={cn(
          'no-print hidden lg:block shrink-0 transition-[width] duration-150',
          collapsed ? 'w-14' : 'w-56',
        )}
      >
        {renderSidebarContent(false)}
      </aside>

      {mobileOpen && (
        <div className="no-print fixed inset-0 z-50 flex lg:hidden bg-black/75">
          <aside className="w-60 h-full shrink-0">{renderSidebarContent(true)}</aside>
          <div className="flex-1" onClick={() => setMobileOpen(false)} aria-hidden="true" />
        </div>
      )}

      <div className="print-flow-reset flex-1 flex flex-col min-w-0 h-full overflow-hidden">
        {/* Clean, airy Top Utility Bar */}
        <header className="no-print h-14 shrink-0 flex items-center justify-between gap-4 px-4 sm:px-6 bg-vg-void border-b border-vg-border">
          <div className="flex items-center gap-3 min-w-0 flex-1 max-w-md">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-1.5 text-vg-text-secondary hover:text-vg-text border border-vg-border rounded-[2px] cursor-pointer"
              aria-label="Open menu"
            >
              <Menu className="w-4 h-4" />
            </button>

            <div className="relative flex-1">
              <Search className="w-3.5 h-3.5 text-vg-text-dim absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder="Search IPs, hosts, users, rules…"
                aria-label="Global search"
                className="w-full h-8 pl-9 pr-3 text-[12px] bg-vg-surface border border-vg-border rounded-[2px] text-vg-text placeholder:text-vg-text-dim focus:border-vg-emerald focus:outline-none"
              />
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <div className="hidden sm:flex items-center border border-vg-border rounded-[2px] bg-vg-surface">
              {RANGE_OPTIONS.map((opt) => (
                <button
                  key={opt}
                  type="button"
                  onClick={() => setDateRange(opt)}
                  className={cn(
                    'px-2.5 py-1 text-[11px] font-mono uppercase cursor-pointer border-r border-vg-border last:border-r-0 transition-colors',
                    dateRange === opt
                      ? 'bg-vg-emerald-bg text-vg-emerald-bright'
                      : 'text-vg-text-muted hover:text-vg-text',
                  )}
                >
                  {opt}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={triggerRefresh}
              className="h-8 w-8 inline-flex items-center justify-center border border-vg-border bg-vg-surface hover:bg-vg-elevated text-vg-text-secondary rounded-[2px] cursor-pointer"
              title="Refresh view"
              aria-label="Refresh view"
            >
              <RefreshCw className={cn('w-3.5 h-3.5', isSimulatingLoad && 'animate-spin text-vg-emerald')} />
            </button>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto px-5 sm:px-8 py-6">
          <div className="max-w-[1440px] mx-auto">{children}</div>
        </main>
      </div>

      <ToastViewport />
    </div>
  );
}
