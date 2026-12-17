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
    box: 'border-l-vg-critical bg-[#181113]',
    icon: 'text-vg-critical',
    badge: 'text-vg-critical border-vg-critical-border bg-vg-critical-bg',
  },
  high: {
    box: 'border-l-vg-amber bg-[#16140f]',
    icon: 'text-vg-amber',
    badge: 'text-vg-amber border-vg-amber-border bg-vg-amber-bg',
  },
  normal: {
    box: 'border-l-slate-400 bg-[#11161c]',
    icon: 'text-slate-300',
    badge: 'text-slate-300 border-vg-border-strong bg-vg-void',
  },
  unknown: {
    box: 'border-l-slate-600 border-dashed bg-[#0f1216]',
    icon: 'text-slate-500',
    badge: 'text-slate-400 border-slate-700 bg-vg-void',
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
        'w-[232px] border border-l-[3px] rounded-[2px] px-3 py-2.5 transition-opacity',
        style.box,
        selected ? 'border-vg-emerald' : 'border-vg-border-strong',
        data.dimmed && 'opacity-25',
      )}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!w-2 !h-2 !rounded-none !bg-[#3e4d61] !border !border-[#080a0c]"
      />
      <Handle
        type="source"
        position={Position.Right}
        className="!w-2 !h-2 !rounded-none !bg-vg-emerald !border !border-[#080a0c]"
      />

      <div className="flex items-center justify-between gap-2 mb-1.5">
        <span className="inline-flex items-center gap-1.5 text-[9px] font-mono uppercase tracking-[0.09em] text-vg-text-muted">
          <Icon className={cn('w-3 h-3 shrink-0', style.icon)} />
          {meta.label}
        </span>
        <span className="text-[9px] font-mono px-1 py-0.5 border border-vg-border bg-vg-void text-vg-text-secondary tabular-nums">
          {data.eventCount} evt
        </span>
      </div>

      <div className="text-[12px] font-mono font-semibold text-vg-text truncate" title={data.label}>
        {data.label}
      </div>
      <div className="text-[10px] text-vg-text-muted truncate mt-0.5">{data.sublabel}</div>

      <div className="mt-2 pt-1.5 border-t border-vg-border flex items-center justify-between text-[9px] font-mono uppercase">
        <span className={cn('px-1 py-0.2 border rounded-[2px]', style.badge)}>{data.risk}</span>
        {data.centrality !== undefined && data.centrality > 0 && (
          <span className="text-vg-text-dim tabular-nums">
            deg {data.centrality.toFixed(2)}
          </span>
        )}
      </div>
    </div>
  );
}
