import React from 'react';
import { cn } from '@/utils/cn';
import type {
  CaseStatus,
  EvidenceStatus,
  IncidentStatus,
  InfrastructureNode,
  Severity,
  TriageStatus,
  UserRole,
} from '@/types/forensics';

/* ----------------------------- Panel ----------------------------- */
interface PanelProps extends Omit<React.HTMLAttributes<HTMLDivElement>, 'title'> {
  title?: React.ReactNode;
  subtitle?: React.ReactNode;
  actions?: React.ReactNode;
  noPadding?: boolean;
  headerClassName?: string;
}

export function Panel({
  title,
  subtitle,
  actions,
  noPadding = false,
  className,
  headerClassName,
  children,
  ...rest
}: PanelProps) {
  return (
    <section
      className={cn(
        'bg-vg-panel border border-vg-border rounded-[2px] flex flex-col min-w-0',
        className,
      )}
      {...rest}
    >
      {(title || actions) && (
        <header
          className={cn(
            'flex items-center justify-between gap-3 px-4 py-2.5 border-b border-vg-border bg-vg-surface/80 shrink-0',
            headerClassName,
          )}
        >
          <div className="min-w-0">
            {title && (
              <h2 className="text-[12px] font-semibold uppercase tracking-[0.06em] text-vg-text truncate">
                {title}
              </h2>
            )}
            {subtitle && (
              <p className="text-[11px] text-vg-text-muted mt-0.5 truncate">{subtitle}</p>
            )}
          </div>
          {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
        </header>
      )}
      <div className={cn('min-w-0 min-h-0 flex-1', !noPadding && 'p-4')}>{children}</div>
    </section>
  );
}

/* ----------------------------- MetricCard ----------------------------- */
interface MetricCardProps {
  label: string;
  value: string | number;
  meta?: string;
  trend?: string;
  tone?: 'emerald' | 'critical' | 'amber' | 'neutral';
  icon?: React.ReactNode;
  onClick?: () => void;
}

const METRIC_ACCENT: Record<NonNullable<MetricCardProps['tone']>, string> = {
  emerald: 'border-t-vg-emerald text-vg-emerald',
  critical: 'border-t-vg-critical text-vg-critical',
  amber: 'border-t-vg-amber text-vg-amber',
  neutral: 'border-t-vg-border-strong text-vg-text-secondary',
};

export function MetricCard({
  label,
  value,
  meta,
  trend,
  tone = 'neutral',
  icon,
  onClick,
}: MetricCardProps) {
  const Component = onClick ? 'button' : 'div';
  return (
    <Component
      type={onClick ? 'button' : undefined}
      onClick={onClick}
      className={cn(
        'text-left w-full bg-vg-panel border border-vg-border border-t-2 rounded-[2px] px-4 py-3.5 transition-colors',
        METRIC_ACCENT[tone].split(' ')[0],
        onClick && 'hover:bg-vg-elevated hover:border-vg-border-strong cursor-pointer',
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[10px] font-semibold uppercase tracking-[0.08em] text-vg-text-muted">
          {label}
        </span>
        {icon && <span className={cn('shrink-0', METRIC_ACCENT[tone].split(' ')[1])}>{icon}</span>}
      </div>
      <div className="mt-2 flex items-baseline justify-between gap-2">
        <span className="text-[26px] leading-none font-semibold tracking-tight text-vg-text tabular-nums font-mono">
          {value}
        </span>
        {trend && (
          <span
            className={cn(
              'text-[11px] font-mono tabular-nums',
              tone === 'critical'
                ? 'text-vg-critical'
                : tone === 'amber'
                  ? 'text-vg-amber'
                  : 'text-vg-emerald',
            )}
          >
            {trend}
          </span>
        )}
      </div>
      {meta && <p className="mt-2 text-[11px] text-vg-text-muted truncate">{meta}</p>}
    </Component>
  );
}

/* ----------------------------- PageHeader ----------------------------- */
interface PageHeaderProps {
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: React.ReactNode;
}

export function PageHeader({ eyebrow, title, description, actions }: PageHeaderProps) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3 pb-4 border-b border-vg-border mb-5">
      <div className="min-w-0">
        {eyebrow && (
          <div className="text-[10px] font-mono uppercase tracking-[0.14em] text-vg-emerald mb-1">
            {eyebrow}
          </div>
        )}
        <h1 className="text-[20px] font-semibold tracking-tight text-vg-text">{title}</h1>
        {description && (
          <p className="text-[12px] text-vg-text-secondary mt-1 max-w-3xl">{description}</p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}

/* ----------------------------- Button ----------------------------- */
interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger' | 'amber';
  size?: 'xs' | 'sm' | 'md';
}

const BUTTON_VARIANTS: Record<NonNullable<ButtonProps['variant']>, string> = {
  primary:
    'bg-vg-emerald text-[#04120d] border border-vg-emerald hover:bg-vg-emerald-bright font-semibold',
  secondary:
    'bg-vg-elevated text-vg-text border border-vg-border-strong hover:bg-vg-hover hover:border-vg-border-focus',
  ghost: 'bg-transparent text-vg-text-secondary border border-transparent hover:bg-vg-elevated hover:text-vg-text',
  danger:
    'bg-vg-critical-bg text-vg-critical border border-vg-critical-border hover:bg-[#321518]',
  amber:
    'bg-vg-amber-bg text-vg-amber border border-vg-amber-border hover:bg-[#33260f]',
};

const BUTTON_SIZES: Record<NonNullable<ButtonProps['size']>, string> = {
  xs: 'px-2 py-1 text-[11px] gap-1',
  sm: 'px-2.5 py-1.5 text-[12px] gap-1.5',
  md: 'px-3.5 py-2 text-[12px] gap-2',
};

export function Button({
  variant = 'secondary',
  size = 'sm',
  className,
  type = 'button',
  ...props
}: ButtonProps) {
  return (
    <button
      type={type}
      className={cn(
        'inline-flex items-center justify-center rounded-[2px] font-medium transition-colors whitespace-nowrap disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer',
        BUTTON_VARIANTS[variant],
        BUTTON_SIZES[size],
        className,
      )}
      {...props}
    />
  );
}

/* ----------------------------- Form Controls ----------------------------- */
export function Input({ className, ...props }: React.InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={cn(
        'h-8 px-2.5 text-[12px] bg-vg-void border border-vg-border-strong rounded-[2px] text-vg-text placeholder:text-vg-text-dim focus:border-vg-emerald focus:outline-none transition-colors',
        className,
      )}
      {...props}
    />
  );
}

export function Select({ className, ...props }: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      className={cn(
        'h-8 px-2.5 pr-7 text-[12px] bg-vg-void border border-vg-border-strong rounded-[2px] text-vg-text focus:border-vg-emerald focus:outline-none transition-colors cursor-pointer',
        className,
      )}
      {...props}
    />
  );
}

export function Textarea({ className, ...props }: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return (
    <textarea
      className={cn(
        'p-2.5 text-[12px] bg-vg-void border border-vg-border-strong rounded-[2px] text-vg-text placeholder:text-vg-text-dim focus:border-vg-emerald focus:outline-none transition-colors',
        className,
      )}
      {...props}
    />
  );
}

/* ----------------------------- Badges ----------------------------- */
const SEVERITY_STYLE: Record<Severity, string> = {
  critical: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',
  high: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  medium: 'bg-[#1a1a12] text-[#e0b84c] border-[#4c421b]',
  low: 'bg-vg-elevated text-vg-text-secondary border-vg-border-strong',
};

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span
      className={cn(
        'print-badge inline-flex items-center gap-1 px-1.5 py-0.5 text-[10px] font-mono font-semibold uppercase tracking-[0.06em] border rounded-[2px] whitespace-nowrap',
        SEVERITY_STYLE[severity],
        className,
      )}
    >
      <span
        className={cn(
          'w-1.5 h-1.5 rounded-[1px]',
          severity === 'critical'
            ? 'bg-vg-critical'
            : severity === 'high'
              ? 'bg-vg-amber'
              : severity === 'medium'
                ? 'bg-[#e0b84c]'
                : 'bg-vg-text-muted',
        )}
      />
      {severity}
    </span>
  );
}

type AnyStatus =
  | CaseStatus
  | IncidentStatus
  | EvidenceStatus
  | TriageStatus
  | InfrastructureNode['status']
  | 'draft'
  | 'finalized'
  | 'success'
  | 'failure'
  | 'unknown'
  | 'denied'
  | 'error'
  | 'active'
  | 'disabled'
  | 'under_investigation'
  | 'benign';

const STATUS_STYLE: Record<string, string> = {
  completed: 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border',
  confirmed: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',
  healthy: 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border',
  finalized: 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border',
  resolved: 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border',
  contained: 'bg-vg-emerald-bg text-vg-emerald border-vg-emerald-border',
  closed: 'bg-vg-elevated text-vg-text-secondary border-vg-border-strong',
  success: 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border',
  active: 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border',

  investigating: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  open: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  parsing: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  validating: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  analyzing: 'bg-vg-emerald-bg text-vg-emerald border-vg-emerald-border',
  queued: 'bg-vg-elevated text-vg-text-secondary border-vg-border-strong',
  degraded: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  new: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  draft: 'bg-vg-elevated text-vg-text-secondary border-vg-border-strong',
  isolated: 'bg-[#1c1f24] text-[#cbd5e1] border-vg-amber-border',

  failed: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',
  compromised: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',
  failure: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',
  denied: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',
  error: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',

  false_positive: 'bg-vg-elevated text-vg-text-muted border-vg-border',
  suppressed: 'bg-vg-elevated text-vg-text-muted border-vg-border',
  unknown: 'bg-vg-elevated text-vg-text-muted border-vg-border',
  disabled: 'bg-vg-elevated text-vg-text-muted border-vg-border',
};

export function StatusBadge({ status, className }: { status: AnyStatus; className?: string }) {
  return (
    <span
      className={cn(
        'print-badge inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono uppercase tracking-[0.05em] border rounded-[2px] whitespace-nowrap',
        STATUS_STYLE[status] ?? 'bg-vg-elevated text-vg-text-secondary border-vg-border',
        className,
      )}
    >
      {status.replaceAll('_', ' ')}
    </span>
  );
}

const ROLE_LABELS: Record<UserRole, string> = {
  admin: 'Admin',
  lead_investigator: 'Lead Investigator',
  analyst: 'Analyst',
  viewer: 'Viewer',
};

export function RoleBadge({ role }: { role: UserRole }) {
  return (
    <span
      className={cn(
        'inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono uppercase tracking-[0.05em] border rounded-[2px] whitespace-nowrap',
        role === 'admin'
          ? 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border'
          : role === 'lead_investigator'
            ? 'bg-vg-elevated text-vg-text border-vg-border-strong'
            : 'bg-vg-surface text-vg-text-secondary border-vg-border',
      )}
    >
      {ROLE_LABELS[role]}
    </span>
  );
}

/* ----------------------------- ProgressBar ----------------------------- */
export function ProgressBar({
  value,
  tone = 'emerald',
  className,
}: {
  value: number;
  tone?: 'emerald' | 'amber' | 'critical';
  className?: string;
}) {
  const clamped = Math.max(0, Math.min(100, value));
  return (
    <div className={cn('h-1.5 w-full bg-vg-void border border-vg-border overflow-hidden', className)}>
      <div
        className={cn(
          'h-full transition-all duration-300',
          tone === 'critical'
            ? 'bg-vg-critical'
            : tone === 'amber'
              ? 'bg-vg-amber'
              : 'bg-vg-emerald',
        )}
        style={{ width: `${clamped}%` }}
      />
    </div>
  );
}
