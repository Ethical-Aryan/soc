import React, { useEffect } from 'react';
import { AlertTriangle, CheckCircle2, Info, SearchX, X } from 'lucide-react';
import { Button } from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import { cn } from '@/utils/cn';

/* ----------------------------- MockDataBanner ----------------------------- */
export function MockDataNotice({ compact = false, text }: { compact?: boolean; text?: string }) {
  return (
    <div
      className={cn(
        'no-print flex items-center gap-2 border border-vg-amber-border bg-vg-amber-bg/70 text-vg-amber rounded-[2px]',
        compact ? 'px-2 py-0.5 text-[10px] font-mono uppercase tracking-[0.06em]' : 'px-3 py-2 text-[11px]',
      )}
    >
      <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
      <span className={compact ? 'whitespace-nowrap' : ''}>
        {text ??
          (compact
            ? 'MOCK DATA · NO BACKEND'
            : 'Simulation mode — all telemetry, alerts, SHA-256 baselines, and incident correlations are synthetic mock fixtures. Backend integration is pending.')}
      </span>
    </div>
  );
}

/* ----------------------------- EmptyState ----------------------------- */
interface EmptyStateProps {
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
  icon?: React.ReactNode;
}

export function EmptyState({ title, description, actionLabel, onAction, icon }: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center py-12 px-4 text-center border border-dashed border-vg-border-strong bg-vg-void/60 rounded-[2px]">
      <div className="text-vg-text-dim mb-3">
        {icon ?? <SearchX className="w-7 h-7" strokeWidth={1.5} />}
      </div>
      <h3 className="text-[13px] font-semibold text-vg-text">{title}</h3>
      <p className="text-[12px] text-vg-text-muted mt-1 max-w-md">{description}</p>
      {actionLabel && onAction && (
        <Button variant="secondary" size="sm" onClick={onAction} className="mt-4">
          {actionLabel}
        </Button>
      )}
    </div>
  );
}

/* ----------------------------- Skeletons ----------------------------- */
export function SkeletonBlock({ className }: { className?: string }) {
  return <div className={cn('vg-skeleton rounded-[2px]', className)} />;
}

export function TableSkeleton({ rows = 6 }: { rows?: number }) {
  return (
    <div className="space-y-2 p-4">
      <SkeletonBlock className="h-7 w-full" />
      {Array.from({ length: rows }).map((_, i) => (
        <SkeletonBlock key={i} className="h-9 w-full" />
      ))}
    </div>
  );
}

export function DashboardSkeleton() {
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {Array.from({ length: 4 }).map((_, i) => (
          <SkeletonBlock key={i} className="h-24 w-full" />
        ))}
      </div>
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <SkeletonBlock className="h-72 xl:col-span-2" />
        <SkeletonBlock className="h-72" />
      </div>
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <SkeletonBlock className="h-64" />
        <SkeletonBlock className="h-64 xl:col-span-2" />
      </div>
    </div>
  );
}

/* ----------------------------- DetailDrawer ----------------------------- */
interface DetailDrawerProps {
  open: boolean;
  onClose: () => void;
  eyebrow?: string;
  title: string;
  subtitle?: string;
  widthClass?: string;
  children: React.ReactNode;
}

export function DetailDrawer({
  open,
  onClose,
  eyebrow,
  title,
  subtitle,
  widthClass = 'max-w-xl',
  children,
}: DetailDrawerProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="no-print fixed inset-0 z-50 flex justify-end bg-black/70">
      <div className="flex-1" onClick={onClose} aria-hidden="true" />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className={cn(
          'w-full bg-vg-surface border-l border-vg-border-strong h-full flex flex-col',
          widthClass,
        )}
      >
        <header className="flex items-start justify-between gap-3 px-5 py-4 border-b border-vg-border bg-vg-void shrink-0">
          <div className="min-w-0">
            {eyebrow && (
              <div className="text-[10px] font-mono uppercase tracking-[0.12em] text-vg-emerald mb-1">
                {eyebrow}
              </div>
            )}
            <h2 className="text-[15px] font-semibold text-vg-text break-words">{title}</h2>
            {subtitle && (
              <p className="text-[11px] text-vg-text-muted font-mono mt-0.5 break-all">{subtitle}</p>
            )}
          </div>
          <Button variant="ghost" size="xs" onClick={onClose} aria-label="Close panel">
            <X className="w-4 h-4" />
          </Button>
        </header>
        <div className="flex-1 overflow-y-auto p-5 space-y-5">{children}</div>
      </aside>
    </div>
  );
}

/* ----------------------------- ModalDialog ----------------------------- */
interface ModalDialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: React.ReactNode;
}

export function ModalDialog({ open, onClose, title, subtitle, children }: ModalDialogProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="no-print fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75">
      <div className="w-full max-w-lg bg-vg-surface border border-vg-border-strong rounded-[2px]">
        <header className="flex items-start justify-between gap-3 px-5 py-3.5 border-b border-vg-border bg-vg-void">
          <div>
            <h2 className="text-[14px] font-semibold text-vg-text">{title}</h2>
            {subtitle && <p className="text-[11px] text-vg-text-muted mt-0.5">{subtitle}</p>}
          </div>
          <Button variant="ghost" size="xs" onClick={onClose} aria-label="Close dialog">
            <X className="w-4 h-4" />
          </Button>
        </header>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}

/* ----------------------------- ToastViewport ----------------------------- */
export function ToastViewport() {
  const toasts = useVaultStore((s) => s.toasts);
  const dismiss = useVaultStore((s) => s.dismissToast);

  if (toasts.length === 0) return null;

  return (
    <div className="no-print fixed bottom-4 right-4 z-[60] flex flex-col gap-2 w-80 max-w-[calc(100vw-2rem)]">
      {toasts.map((toast) => (
        <div
          key={toast.id}
          className={cn(
            'flex items-start gap-2.5 p-3 bg-vg-surface border border-l-2 rounded-[2px]',
            toast.tone === 'emerald'
              ? 'border-vg-border-strong border-l-vg-emerald'
              : toast.tone === 'amber'
                ? 'border-vg-amber-border border-l-vg-amber'
                : toast.tone === 'critical'
                  ? 'border-vg-critical-border border-l-vg-critical'
                  : 'border-vg-border-strong border-l-vg-text-muted',
          )}
        >
          {toast.tone === 'emerald' ? (
            <CheckCircle2 className="w-4 h-4 text-vg-emerald shrink-0 mt-0.5" />
          ) : toast.tone === 'amber' || toast.tone === 'critical' ? (
            <AlertTriangle
              className={cn(
                'w-4 h-4 shrink-0 mt-0.5',
                toast.tone === 'critical' ? 'text-vg-critical' : 'text-vg-amber',
              )}
            />
          ) : (
            <Info className="w-4 h-4 text-vg-text-secondary shrink-0 mt-0.5" />
          )}
          <div className="min-w-0 flex-1">
            <div className="text-[12px] font-medium text-vg-text">{toast.title}</div>
            {toast.detail && (
              <div className="text-[11px] text-vg-text-muted mt-0.5">{toast.detail}</div>
            )}
          </div>
          <button
            type="button"
            onClick={() => dismiss(toast.id)}
            className="text-vg-text-muted hover:text-vg-text cursor-pointer"
            aria-label="Dismiss notification"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      ))}
    </div>
  );
}
