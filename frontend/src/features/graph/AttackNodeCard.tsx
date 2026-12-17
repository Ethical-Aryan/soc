import { Handle, Position, type Node, type NodeProps } from '@xyflow/react';
import {
  Database,
  Globe,
  Laptop,
  Lock,
  Server,
  User,
} from 'lucide-react';
import type { BackendGraphNodeType, BackendGraphRisk } from '@/api/client';
import { cn } from '@/utils/cn';

export interface AttackNodeVisualData extends Record<string, unknown> {
  label: string;
  sublabel: string;
  nodeType: BackendGraphNodeType;
  risk: BackendGraphRisk;
  eventCount: number;
  centrality?: number;
  dimmed?: boolean;
}

const NODE_META: Record<
  BackendGraphNodeType,
  { label: string; icon: React.ComponentType<{ className?: string }> }
> = {
  user_account: { label: 'User Account', icon: User },
  ip_address: { label: 'IP Address', icon: Globe },
  server: { label: 'Server', icon: Server },
  endpoint: { label: 'Endpoint', icon: Laptop },
  database: { label: 'Database', icon: Database },
  protected_resource: { label: 'Protected Resource', icon: Lock },
};

const RISK_CLASSES: Record<BackendGraphRisk, { box: string; icon: string; badge: string }> = {
  critical: {
    box: 'border-l-vg-critical bg-gradient-to-b from-[#201013]/95 to-[#0b0708]/95 shadow-[0_0_24px_-12px_rgba(248,113,113,0.45)]',
    icon: 'text-vg-critical',
    badge: 'text-vg-critical border-vg-critical-border bg-vg-critical-bg',
  },
  high: {
    box: 'border-l-vg-amber bg-gradient-to-b from-[#201908]/95 to-[#0b0905]/95 shadow-[0_0_24px_-12px_rgba(251,191,36,0.35)]',
    icon: 'text-vg-amber',
    badge: 'text-vg-amber border-vg-amber-border bg-vg-amber-bg',
  },
  normal: {
    box: 'border-l-vg-emerald bg-gradient-to-b from-[#0b1f1e]/95 to-[#050c0c]/95',
    icon: 'text-vg-emerald-bright',
    badge: 'text-vg-emerald-bright border-vg-emerald-border bg-vg-emerald-bg',
  },
  unknown: {
    box: 'border-l-slate-500 border-dashed bg-[#070d0d]/95',
    icon: 'text-slate-400',
    badge: 'text-slate-400 border-white/[0.12] bg-white/[0.03]',
  },
};

export type VaultAttackNode = Node<AttackNodeVisualData, 'vaultNode'>;

export function AttackNodeCard({ data, selected }: NodeProps<VaultAttackNode>) {
  const meta = NODE_META[data.nodeType] ?? NODE_META.server;
  const Icon = meta.icon;
  const style = RISK_CLASSES[data.risk] ?? RISK_CLASSES.normal;

  return (
    <div
      className={cn(
        'w-[232px] rounded-xl border border-l-[3px] px-3.5 py-3 backdrop-blur-md transition-all',
        style.box,
        selected
          ? 'border-[#5eead4] shadow-[0_0_28px_-8px_rgba(94,234,212,0.55)]'
          : 'border-white/[0.12]',
        data.dimmed && 'opacity-25',
      )}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !rounded-full !border !border-[#030808] !bg-[#2dd4bf]/70"
      />
      <Handle
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !rounded-full !border !border-[#030808] !bg-[#5eead4]"
      />

      <div className="mb-1.5 flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 font-mono text-[9px] uppercase tracking-[0.09em] text-vg-text-muted">
          <Icon className={cn('h-3 w-3 shrink-0', style.icon)} />
          {meta.label}
        </span>
        <span className="rounded-full border border-white/[0.08] bg-black/40 px-1.5 py-0.5 font-mono text-[9px] text-vg-text-secondary tabular-nums">
          {data.eventCount} evt
        </span>
      </div>

      <div className="truncate font-mono text-[12px] font-semibold text-vg-text" title={data.label}>
        {data.label}
      </div>
      <div className="mt-0.5 truncate text-[10px] text-vg-text-muted">{data.sublabel}</div>

      <div className="mt-2.5 flex items-center justify-between border-t border-white/[0.06] pt-2 font-mono text-[9px] uppercase">
        <span className={cn('rounded-full border px-2 py-0.5', style.badge)}>{data.risk}</span>
        {data.centrality !== undefined && data.centrality > 0 && (
          <span className="text-vg-text-dim tabular-nums">deg {data.centrality.toFixed(2)}</span>
        )}
      </div>
    </div>
  );
}
