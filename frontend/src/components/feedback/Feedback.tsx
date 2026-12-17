import React, { useEffect } from 'react';
import { AlertTriangle, CheckCircle2, Info, SearchX, X } from 'lucide-react';
import { Button } from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import { cn } from '@/utils/cn';

/* ----------------------------- EmptyState ----------------------------- */
interface EmptyStateProps {
  title: string;
  description?: string;
  actionLabel?: string;
  onAction?: () => void;
  icon?: React.ReactNode;
}

export function EmptyState({ title, description, actionLabel, onAction, icon }: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-white/[0.12] bg-[#040b0b]/60 px-4 py-12 text-center">
      <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-2xl border border-white/[0.07] bg-white/[0.02] text-vg-text-dim">
        {icon ?? <SearchX className="h-6 w-6" strokeWidth={1.5} />}
      </div>
      <h3 className="text-[13px] font-semibold text-vg-text">{title}</h3>
      {description && <p className="mt-1 max-w-md text-[12px] text-vg-text-muted">{description}</p>}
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
  return <div className={cn('vg-skeleton rounded-xl', className)} />;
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
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 4 }).map((_, i) => (
          <SkeletonBlock key={i} className="h-28 w-full rounded-2xl" />
        ))}
      </div>
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <SkeletonBlock className="h-72 rounded-2xl xl:col-span-2" />
        <SkeletonBlock className="h-72 rounded-2xl" />
      </div>
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <SkeletonBlock className="h-64 rounded-2xl" />
        <SkeletonBlock className="h-64 rounded-2xl xl:col-span-2" />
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
    <div className="no-print fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm">
      <div className="flex-1" onClick={onClose} aria-hidden="true" />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className={cn(
          'flex h-full w-full flex-col border-l border-[#2dd4bf]/20 bg-[#050d0d]/95 backdrop-blur-xl',
          widthClass,
        )}
      >
        <header className="flex shrink-0 items-start justify-between gap-3 border-b border-white/[0.06] bg-[#030808]/80 px-5 py-4">
          <div className="min-w-0">
            {eyebrow && (
              <div className="mb-1 font-mono text-[10px] uppercase tracking-[0.12em] text-vg-emerald-bright">
                {eyebrow}
              </div>
            )}
            <h2 className="break-words text-[15px] font-semibold text-vg-text">{title}</h2>
            {subtitle && (
              <p className="mt-0.5 break-all font-mono text-[11px] text-vg-text-muted">{subtitle}</p>
            )}
          </div>
          <Button variant="ghost" size="xs" onClick={onClose} aria-label="Close panel">
            <X className="h-4 w-4" />
          </Button>
        </header>
        <div className="flex-1 space-y-5 overflow-y-auto p-5">{children}</div>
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
    <div className="no-print fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div className="vg-glass-card w-full max-w-lg overflow-hidden rounded-2xl">
        <header className="flex items-start justify-between gap-3 border-b border-white/[0.06] bg-[#040a0a]/80 px-5 py-4">
          <div>
            <h2 className="text-[14px] font-semibold text-vg-text">{title}</h2>
            {subtitle && <p className="mt-0.5 text-[11px] text-vg-text-muted">{subtitle}</p>}
          </div>
          <Button variant="ghost" size="xs" onClick={onClose} aria-label="Close dialog">
            <X className="h-4 w-4" />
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
    <div className="no-print pointer-events-none fixed bottom-4 right-4 z-[60] flex w-80 max-w-[calc(100vw-2rem)] flex-col gap-2">
      {toasts.map((toast) => (
        <div
          key={toast.id}
          className={cn(
            'pointer-events-auto flex items-start gap-2.5 rounded-xl border bg-[#061111]/95 p-3 backdrop-blur-xl shadow-xl',
            toast.tone === 'emerald'
              ? 'border-[#2dd4bf]/30'
              : toast.tone === 'amber'
                ? 'border-vg-amber-border'
                : toast.tone === 'critical'
                  ? 'border-vg-critical-border'
                  : 'border-white/[0.12]',
          )}
        >
          {toast.tone === 'emerald' ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-vg-emerald-bright" />
          ) : toast.tone === 'amber' || toast.tone === 'critical' ? (
            <AlertTriangle
              className={cn(
                'mt-0.5 h-4 w-4 shrink-0',
                toast.tone === 'critical' ? 'text-vg-critical' : 'text-vg-amber',
              )}
            />
          ) : (
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-vg-text-secondary" />
          )}
          <div className="min-w-0 flex-1">
            <div className="text-[12px] font-medium text-vg-text">{toast.title}</div>
            {toast.detail && (
              <div className="mt-0.5 text-[11px] text-vg-text-muted">{toast.detail}</div>
            )}
          </div>
          <button
            type="button"
            onClick={() => dismiss(toast.id)}
            className="cursor-pointer text-vg-text-muted hover:text-vg-text"
            aria-label="Dismiss notification"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ))}
    </div>
  );
}
