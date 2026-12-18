import { Handle, Position, type Node, type NodeProps } from '@xyflow/react';
import {
  AlertTriangle,
  Database,
  FileWarning,
  Globe,
  Laptop,
  Layers,
  Lock,
  Network,
  Server,
  ShieldAlert,
  ShieldCheck,
  User,
} from 'lucide-react';
import type {
  BackendGraphNodeCategory,
  BackendGraphNodeType,
  BackendGraphRisk,
} from '@/api/client';
import { cn } from '@/utils/cn';
import { CATEGORY_LABELS } from './graphTypes';

export interface AttackNodeVisualData extends Record<string, unknown> {
  label: string;
  sublabel: string;
  nodeType: BackendGraphNodeType;
  category: BackendGraphNodeCategory;
  risk: BackendGraphRisk;
  eventCount: number;
  centrality?: number;
  dimmed?: boolean;
  highlighted?: boolean;
  isGroup?: boolean;
}

const CATEGORY_ICONS: Record<BackendGraphNodeCategory, React.ComponentType<{ className?: string }>> = {
  external_ip: Globe,
  internal_ip: Network,
  workstation: Laptop,
  server: Server,
  user_account: User,
  privileged_account: ShieldCheck,
  sensitive_resource: Lock,
  network_service: Database,
  detection: AlertTriangle,
  incident: ShieldAlert,
};

const CATEGORY_ACCENT_SHAPE: Record<BackendGraphNodeCategory, string> = {
  external_ip: 'rounded-full',
  internal_ip: 'rounded-lg',
  workstation: 'rounded-md',
  server: 'rounded-md',
  user_account: 'rounded-full',
  privileged_account: 'rounded-full ring-1 ring-amber-400/50',
  sensitive_resource: 'rounded-none',
  network_service: 'rounded-lg',
  detection: 'rounded-sm rotate-45',
  incident: 'rounded-sm',
};

const RISK_STYLE: Record<
  BackendGraphRisk,
  { border: string; iconBg: string; iconText: string; pill: string }
> = {
  critical: {
    border: 'border-[#f87171]/65 bg-[#12080a]/95',
    iconBg: 'bg-[#f87171]/15 border-[#f87171]/50',
    iconText: 'text-[#f87171]',
    pill: 'bg-[#f87171]/15 text-[#fca5a5]',
  },
  high: {
    border: 'border-[#fbbf24]/60 bg-[#120f07]/95',
    iconBg: 'bg-[#fbbf24]/15 border-[#fbbf24]/45',
    iconText: 'text-[#fbbf24]',
    pill: 'bg-[#fbbf24]/15 text-[#fde68a]',
  },
  medium: {
    border: 'border-[#eab308]/55 bg-[#101007]/95',
    iconBg: 'bg-[#eab308]/15 border-[#eab308]/45',
    iconText: 'text-[#eab308]',
    pill: 'bg-[#eab308]/15 text-[#fef08a]',
  },
  normal: {
    border: 'border-[#2dd4bf]/45 bg-[#061211]/95',
    iconBg: 'bg-[#2dd4bf]/12 border-[#2dd4bf]/40',
    iconText: 'text-[#5eead4]',
    pill: 'bg-[#2dd4bf]/12 text-[#99f6e4]',
  },
  unknown: {
    border: 'border-slate-500/55 border-dashed bg-[#0a1014]/95',
    iconBg: 'bg-slate-500/15 border-slate-500/45',
    iconText: 'text-slate-400',
    pill: 'bg-slate-500/15 text-slate-300',
  },
};

export type VaultAttackNode = Node<AttackNodeVisualData, 'vaultNode'>;

export function AttackNodeCard({
  data,
  selected,
  sourcePosition = Position.Right,
  targetPosition = Position.Left,
}: NodeProps<VaultAttackNode>) {
  const Icon = data.isGroup
    ? Layers
    : (CATEGORY_ICONS[data.category] ?? FileWarning);
  const style = RISK_STYLE[data.risk] ?? RISK_STYLE.normal;
  const iconShape = CATEGORY_ACCENT_SHAPE[data.category] ?? 'rounded-md';
  const catLabel = CATEGORY_LABELS[data.category] ?? data.sublabel;

  return (
    <div
      className={cn(
        'group relative flex w-[192px] items-center gap-2.5 px-2.5 py-2 border transition-all duration-150 select-none',
        data.category === 'user_account' || data.category === 'privileged_account'
          ? 'rounded-2xl'
          : data.category === 'sensitive_resource'
            ? 'rounded-none'
            : 'rounded-lg',
        style.border,
        selected && 'ring-2 ring-[#5eead4] border-[#5eead4]',
        !selected && data.highlighted && 'ring-1 ring-[#f87171]/80',
        data.dimmed ? 'opacity-20' : 'opacity-100 hover:border-[#5eead4]/75',
      )}
      title={`${data.label} (${catLabel} · ${data.risk.toUpperCase()} · ${data.eventCount} evt)`}
    >
      <Handle
        type="target"
        position={targetPosition}
        className="!h-2 !w-2 !border !border-[#2dd4bf]/60 !bg-[#040b0b]"
      />
      <Handle
        type="source"
        position={sourcePosition}
        className="!h-2 !w-2 !border !border-[#2dd4bf]/60 !bg-[#040b0b]"
      />

      <div
        className={cn(
          'flex h-8 w-8 shrink-0 items-center justify-center border',
          iconShape,
          style.iconBg,
        )}
      >
        <Icon
          className={cn(
            'h-3.5 w-3.5',
            data.category === 'detection' && '-rotate-45',
            style.iconText,
          )}
        />
      </div>

      <div className="min-w-0 flex-1">
        <div className="flex items-center justify-between gap-1">
          <span className="truncate font-mono text-[9px] uppercase tracking-[0.08em] text-[#84a6a3]">
            {catLabel}
          </span>
          <span
            className={cn(
              'shrink-0 rounded px-1 py-px font-mono text-[9px] uppercase tabular-nums',
              style.pill,
            )}
          >
            {data.eventCount}
          </span>
        </div>
        <div className="mt-0.5 truncate font-mono text-[11px] font-semibold text-[#e5f3f1]">
          {data.label}
        </div>
        <div className="flex items-center justify-between gap-1 mt-0.5">
          <span className="truncate text-[9.5px] text-[#789693]">{data.sublabel}</span>
          <span className={cn('h-1.5 w-1.5 shrink-0 rounded-full', {
            'bg-[#f87171]': data.risk === 'critical',
            'bg-[#fbbf24]': data.risk === 'high',
            'bg-[#eab308]': data.risk === 'medium',
            'bg-[#2dd4bf]': data.risk === 'normal',
            'bg-slate-400': data.risk === 'unknown',
          })} />
        </div>
      </div>
    </div>
  );
}
