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
        'vg-glass-card flex min-w-0 flex-col overflow-hidden rounded-2xl',
        className,
      )}
      {...rest}
    >
      {(title || actions) && (
        <header
          className={cn(
            'flex shrink-0 flex-wrap items-center justify-between gap-3 border-b border-white/[0.06] bg-white/[0.015] px-5 py-3.5',
            headerClassName,
          )}
        >
          <div className="min-w-0 flex-1">
            {title && (
              <h2 className="truncate text-[13px] font-semibold tracking-tight text-vg-text">
                {title}
              </h2>
            )}
            {subtitle && (
              <p className="mt-0.5 truncate text-[11px] text-vg-text-muted">{subtitle}</p>
            )}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={cn('min-h-0 min-w-0 flex-1', !noPadding && 'p-5')}>{children}</div>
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

const METRIC_TONE: Record<
  NonNullable<MetricCardProps['tone']>,
  { glow: string; iconWrap: string; accentText: string }
> = {
  emerald: {
    glow: 'hover:border-[#2dd4bf]/35',
    iconWrap: 'border-[#2dd4bf]/28 bg-[#072320] text-vg-emerald-bright',
    accentText: 'text-vg-emerald-bright',
  },
  critical: {
    glow: 'hover:border-vg-critical/45',
    iconWrap: 'border-vg-critical-border bg-vg-critical-bg text-vg-critical',
    accentText: 'text-vg-critical',
  },
  amber: {
    glow: 'hover:border-vg-amber/40',
    iconWrap: 'border-vg-amber-border bg-vg-amber-bg text-vg-amber',
    accentText: 'text-vg-amber',
  },
  neutral: {
    glow: 'hover:border-white/[0.18]',
    iconWrap: 'border-white/[0.1] bg-white/[0.04] text-vg-text-secondary',
    accentText: 'text-vg-text-secondary',
  },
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
  const style = METRIC_TONE[tone];
  return (
    <Component
      type={onClick ? 'button' : undefined}
      onClick={onClick}
      className={cn(
        'vg-glass-card relative w-full overflow-hidden rounded-2xl px-5 py-4 text-left transition-all',
        style.glow,
        onClick && 'cursor-pointer hover:-translate-y-0.5',
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium text-vg-text-muted">{label}</span>
        {icon && (
          <span
            className={cn(
              'flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border',
              style.iconWrap,
            )}
          >
            {icon}
          </span>
        )}
      </div>
      <div className="mt-2.5 flex items-baseline justify-between gap-2">
        <span className="font-mono text-[28px] leading-none font-semibold tracking-tight text-vg-text tabular-nums">
          {value}
        </span>
        {trend && (
          <span className={cn('font-mono text-[11px] tabular-nums', style.accentText)}>
            {trend}
          </span>
        )}
      </div>
      {meta && <p className="mt-2 truncate text-[11px] text-vg-text-muted">{meta}</p>}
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
    <div className="mb-6 flex flex-col justify-between gap-3 border-b border-white/[0.06] pb-4 sm:flex-row sm:items-end">
      <div className="min-w-0">
        {eyebrow && (
          <div className="vg-eyebrow-pill mb-2 text-[10px] uppercase tracking-[0.1em]">
            {eyebrow}
          </div>
        )}
        <h1 className="bg-gradient-to-b from-white to-[#b6d2cf] bg-clip-text text-[22px] font-semibold tracking-tight text-transparent sm:text-[24px]">
          {title}
        </h1>
        {description && (
          <p className="mt-1 max-w-3xl text-[12px] text-vg-text-secondary">{description}</p>
        )}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

/* ----------------------------- Button ----------------------------- */
interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger' | 'amber';
  size?: 'xs' | 'sm' | 'md';
}

const BUTTON_VARIANTS: Record<NonNullable<ButtonProps['variant']>, string> = {
  primary: 'vg-cta-glow font-semibold',
  secondary:
    'bg-[#0a1a19]/90 text-vg-text border border-white/[0.12] hover:bg-[#102625] hover:border-[#2dd4bf]/35',
  ghost:
    'bg-transparent text-vg-text-secondary border border-transparent hover:bg-white/[0.05] hover:text-vg-text',
  danger:
    'bg-vg-critical-bg text-vg-critical border border-vg-critical-border hover:bg-[#321518]',
  amber: 'bg-vg-amber-bg text-vg-amber border border-vg-amber-border hover:bg-[#33260f]',
};

const BUTTON_SIZES: Record<NonNullable<ButtonProps['size']>, string> = {
  xs: 'px-2.5 py-1 text-[11px] gap-1 rounded-lg',
  sm: 'px-3.5 py-1.5 text-[12px] gap-1.5 rounded-xl',
  md: 'px-4 py-2 text-[12px] gap-2 rounded-xl',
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
        'inline-flex cursor-pointer items-center justify-center whitespace-nowrap font-medium transition-all disabled:cursor-not-allowed disabled:opacity-45',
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
        'h-9 rounded-xl border border-white/[0.1] bg-[#040c0c]/90 px-3 text-[12px] text-vg-text placeholder:text-vg-text-dim transition-colors focus:border-[#2dd4bf]/65 focus:outline-none',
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
        'h-9 cursor-pointer rounded-xl border border-white/[0.1] bg-[#040c0c] px-3 pr-7 text-[12px] text-vg-text transition-colors focus:border-[#2dd4bf]/65 focus:outline-none [&>option]:bg-[#061212] [&>option]:text-[#eef7f6]',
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
        'rounded-xl border border-white/[0.1] bg-[#040c0c]/90 p-3 text-[12px] text-vg-text placeholder:text-vg-text-dim transition-colors focus:border-[#2dd4bf]/65 focus:outline-none',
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
  medium: 'bg-[#1c1b0e] text-[#fde047] border-[#4f4818]',
  low: 'bg-white/[0.04] text-vg-text-secondary border-white/[0.1]',
};

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <span
      className={cn(
        'print-badge inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-[0.06em]',
        SEVERITY_STYLE[severity],
        className,
      )}
    >
      <span
        className={cn(
          'h-1.5 w-1.5 rounded-full',
          severity === 'critical'
            ? 'bg-vg-critical'
            : severity === 'high'
              ? 'bg-vg-amber'
              : severity === 'medium'
                ? 'bg-[#fde047]'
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
  closed: 'bg-white/[0.04] text-vg-text-secondary border-white/[0.1]',
  success: 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border',
  active: 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border',

  investigating: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  open: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  parsing: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  validating: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  analyzing: 'bg-vg-emerald-bg text-vg-emerald border-vg-emerald-border',
  queued: 'bg-white/[0.04] text-vg-text-secondary border-white/[0.1]',
  degraded: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  new: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  draft: 'bg-white/[0.04] text-vg-text-secondary border-white/[0.1]',
  isolated: 'bg-[#171d22] text-[#cbd5e1] border-vg-amber-border',

  failed: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',
  compromised: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',
  failure: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',
  denied: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',
  error: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',

  false_positive: 'bg-white/[0.04] text-vg-text-muted border-white/[0.08]',
  suppressed: 'bg-white/[0.04] text-vg-text-muted border-white/[0.08]',
  unknown: 'bg-white/[0.04] text-vg-text-muted border-white/[0.08]',
  disabled: 'bg-white/[0.04] text-vg-text-muted border-white/[0.08]',
};

export function StatusBadge({ status, className }: { status: AnyStatus; className?: string }) {
  return (
    <span
      className={cn(
        'print-badge inline-flex items-center whitespace-nowrap rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase tracking-[0.05em]',
        STATUS_STYLE[status] ?? 'border-white/[0.1] bg-white/[0.04] text-vg-text-secondary',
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
        'inline-flex items-center whitespace-nowrap rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase tracking-[0.05em]',
        role === 'admin'
          ? 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border'
          : role === 'lead_investigator'
            ? 'border-white/[0.14] bg-white/[0.05] text-vg-text'
            : 'border-white/[0.08] bg-white/[0.02] text-vg-text-secondary',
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
    <div
      className={cn(
        'h-1.5 w-full overflow-hidden rounded-full border border-white/[0.06] bg-[#040a0a]',
        className,
      )}
    >
      <div
        className={cn(
          'h-full rounded-full transition-all duration-300',
          tone === 'critical'
            ? 'bg-gradient-to-r from-[#dc2626] to-[#f87171]'
            : tone === 'amber'
              ? 'bg-gradient-to-r from-[#d97706] to-[#fbbf24]'
              : 'bg-gradient-to-r from-[#0d9488] to-[#5eead4]',
        )}
        style={{ width: `${clamped}%` }}
      />
    </div>
  );
}
