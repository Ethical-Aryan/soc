import { Link } from 'react-router-dom';
import {
  AlertCircle,
  ArrowRight,
  Crosshair,
  ExternalLink,
  GitBranch,
  Layers,
  Network,
  Route,
  ShieldAlert,
  X,
} from 'lucide-react';
import type {
  BackendGraphEdge,
  BackendGraphNode,
  BackendGraphNodeCategory,
} from '@/api/client';
import { formatBytes, formatUtcTimestamp, truncateHash } from '@/utils/format';
import { cn } from '@/utils/cn';
import {
  CATEGORY_LABELS,
  type AttackPathResult,
  type GraphIntelligenceSummary,
} from './graphTypes';
import { resolveNodeCategory } from './graphUtils';

export type InspectorTab = 'inspector' | 'path' | 'insights';

interface GraphInspectorPanelProps {
  activeTab: InspectorTab;
  onTabChange: (tab: InspectorTab) => void;
  allNodes: BackendGraphNode[];
  allEdges: BackendGraphEdge[];
  selectedNode: BackendGraphNode | null;
  selectedEdge: BackendGraphEdge | null;
  pathSourceId: string;
  pathTargetId: string;
  attackPath: AttackPathResult | null;
  insights: GraphIntelligenceSummary;
  expandingNodeId: string | null;
  onPathSourceChange: (id: string) => void;
  onPathTargetChange: (id: string) => void;
  onClearPath: () => void;
  onSelectNode: (id: string | null) => void;
  onSelectEdge: (id: string | null) => void;
  onExpandNeighbors: (node: BackendGraphNode) => void;
  onUncollapseGroup: (cat: BackendGraphNodeCategory) => void;
}

export function GraphInspectorPanel({
  activeTab,
  onTabChange,
  allNodes,
  allEdges,
  selectedNode,
  selectedEdge,
  pathSourceId,
  pathTargetId,
  attackPath,
  insights,
  expandingNodeId,
  onPathSourceChange,
  onPathTargetChange,
  onClearPath,
  onSelectNode,
  onSelectEdge,
  onExpandNeighbors,
  onUncollapseGroup,
}: GraphInspectorPanelProps) {
  const nodeMap = new Map(allNodes.map((n) => [n.id, n]));
  const incomingEdges = selectedNode
    ? allEdges.filter((e) => e.target === selectedNode.id)
    : [];
  const outgoingEdges = selectedNode
    ? allEdges.filter((e) => e.source === selectedNode.id)
    : [];

  return (
    <aside className="flex flex-col h-[520px] border border-vg-border bg-[#040d0c]">
      <div className="flex items-center justify-between border-b border-vg-border px-3 py-2 bg-[#061312]">
        <div className="flex items-center gap-1">
          {(
            [
              { id: 'inspector', label: 'Evidence', icon: Crosshair },
              { id: 'path', label: 'Attack Path', icon: Route },
              { id: 'insights', label: 'Insights', icon: Network },
            ] as const
          ).map(({ id, label, icon: TabIcon }) => (
            <button
              key={id}
              type="button"
              onClick={() => onTabChange(id)}
              className={cn(
                'inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono transition-colors cursor-pointer border',
                activeTab === id
                  ? 'border-[#2dd4bf]/50 bg-[#0b2321] text-[#5eead4]'
                  : 'border-transparent text-vg-text-muted hover:text-vg-text',
              )}
            >
              <TabIcon className="w-3 h-3" />
              {label}
            </button>
          ))}
        </div>

        {(selectedNode || selectedEdge) && activeTab === 'inspector' && (
          <button
            type="button"
            onClick={() => {
              onSelectNode(null);
              onSelectEdge(null);
            }}
            className="text-vg-text-muted hover:text-vg-text cursor-pointer p-1"
            aria-label="Clear selection"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        )}
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-4">
        {activeTab === 'inspector' && selectedNode && (
          <>
            <div className="border border-vg-border bg-vg-void p-3 space-y-2">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-[#5eead4]">
                    {CATEGORY_LABELS[resolveNodeCategory(selectedNode)]}
                  </div>
                  <div className="text-[14px] font-mono font-semibold text-vg-text break-all mt-0.5">
                    {selectedNode.label}
                  </div>
                  <div className="text-[11px] text-vg-text-muted">{selectedNode.sublabel}</div>
                </div>
                <span
                  className={cn(
                    'shrink-0 px-2 py-0.5 text-[10px] font-mono uppercase border',
                    selectedNode.risk === 'critical'
                      ? 'border-[#f87171]/60 bg-[#f87171]/15 text-[#fca5a5]'
                      : selectedNode.risk === 'high'
                        ? 'border-[#fbbf24]/60 bg-[#fbbf24]/15 text-[#fde68a]'
                        : selectedNode.risk === 'medium'
                          ? 'border-[#eab308]/50 bg-[#eab308]/15 text-[#fef08a]'
                          : selectedNode.risk === 'normal'
                            ? 'border-[#2dd4bf]/45 bg-[#2dd4bf]/10 text-[#99f6e4]'
                            : 'border-slate-500/50 bg-slate-500/15 text-slate-300',
                  )}
                >
                  {selectedNode.risk}
                </span>
              </div>

              <div className="grid grid-cols-2 gap-2 pt-2 border-t border-vg-border/60 text-[10.5px] font-mono">
                <div>
                  <span className="text-vg-text-dim block text-[9.5px]">FIRST SEEN</span>
                  <span className="text-vg-text">{formatUtcTimestamp(selectedNode.first_seen, false)}</span>
                </div>
                <div>
                  <span className="text-vg-text-dim block text-[9.5px]">LAST SEEN</span>
                  <span className="text-vg-text">{formatUtcTimestamp(selectedNode.last_seen, false)}</span>
                </div>
                <div>
                  <span className="text-vg-text-dim block text-[9.5px]">CENTRALITY</span>
                  <span className="text-[#5eead4] tabular-nums">
                    {selectedNode.centrality_score.toFixed(3)}
                  </span>
                </div>
                <div>
                  <span className="text-vg-text-dim block text-[9.5px]">EVENTS</span>
                  <span className="text-vg-text tabular-nums">{selectedNode.event_count}</span>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 pt-2 border-t border-vg-border/60">
                {selectedNode.metadata?.is_group === 'true' && selectedNode.metadata.group_category ? (
                  <button
                    type="button"
                    onClick={() =>
                      onUncollapseGroup(
                        selectedNode.metadata.group_category as BackendGraphNodeCategory,
                      )
                    }
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono border border-[#2dd4bf]/50 bg-[#0b2624] text-[#5eead4] hover:bg-[#103532] cursor-pointer"
                  >
                    <Layers className="w-3 h-3" />
                    Expand Category Group
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={expandingNodeId === selectedNode.id}
                    onClick={() => onExpandNeighbors(selectedNode)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono border border-[#2dd4bf]/50 bg-[#0b2624] text-[#5eead4] hover:bg-[#103532] disabled:opacity-50 cursor-pointer"
                  >
                    <GitBranch className="w-3 h-3" />
                    {expandingNodeId === selectedNode.id
                      ? 'Expanding...'
                      : 'Investigate Neighbors'}
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => {
                    onPathSourceChange(selectedNode.id);
                    onTabChange('path');
                  }}
                  className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-mono border border-vg-border bg-[#061312] text-vg-text-muted hover:text-vg-text cursor-pointer"
                >
                  <Route className="w-3 h-3" />
                  Set Path Source
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onPathTargetChange(selectedNode.id);
                    onTabChange('path');
                  }}
                  className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-mono border border-vg-border bg-[#061312] text-vg-text-muted hover:text-vg-text cursor-pointer"
                >
                  Set Target
                </button>
              </div>
            </div>

            {((selectedNode.incidents?.length ?? 0) > 0 ||
              (selectedNode.detections?.length ?? 0) > 0) && (
              <div className="space-y-1.5">
                <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted">
                  Linked Incidents & Detections
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {selectedNode.incidents?.map((inc) => (
                    <Link
                      key={inc.id}
                      to={`/incidents?incident=${inc.id}`}
                      className="inline-flex items-center gap-1 px-2 py-1 text-[10.5px] font-mono border border-[#f87171]/40 bg-[#f87171]/10 text-[#fca5a5] hover:bg-[#f87171]/20"
                    >
                      <ShieldAlert className="w-3 h-3" />
                      {inc.code}
                      <ExternalLink className="w-2.5 h-2.5" />
                    </Link>
                  ))}
                  {selectedNode.detections?.map((det) => (
                    <Link
                      key={det.id}
                      to="/detections"
                      className="inline-flex items-center gap-1 px-2 py-1 text-[10.5px] font-mono border border-[#fbbf24]/40 bg-[#fbbf24]/10 text-[#fde68a] hover:bg-[#fbbf24]/20"
                    >
                      {det.code}
                    </Link>
                  ))}
                </div>
              </div>
            )}

            <div className="space-y-2">
              <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted">
                Connected Relationships ({incomingEdges.length + outgoingEdges.length})
              </div>
              {incomingEdges.length === 0 && outgoingEdges.length === 0 ? (
                <div className="text-[11px] text-vg-text-dim font-mono">
                  No direct edges in current filter scope.
                </div>
              ) : (
                <div className="space-y-1">
                  {outgoingEdges.map((e) => (
                    <button
                      key={e.id}
                      type="button"
                      onClick={() => onSelectEdge(e.id)}
                      className="w-full flex items-center justify-between gap-2 px-2 py-1.5 text-left text-[10.5px] font-mono border border-vg-border bg-vg-void hover:border-[#2dd4bf]/45 cursor-pointer"
                    >
                      <span className="truncate text-vg-text">
                        OUT · {e.label} → {nodeMap.get(e.target)?.label ?? e.target}
                      </span>
                      <ArrowRight className="w-3 h-3 shrink-0 text-[#5eead4]" />
                    </button>
                  ))}
                  {incomingEdges.map((e) => (
                    <button
                      key={e.id}
                      type="button"
                      onClick={() => onSelectEdge(e.id)}
                      className="w-full flex items-center justify-between gap-2 px-2 py-1.5 text-left text-[10.5px] font-mono border border-vg-border bg-vg-void hover:border-[#2dd4bf]/45 cursor-pointer"
                    >
                      <span className="truncate text-vg-text">
                        IN · {nodeMap.get(e.source)?.label ?? e.source} → {e.label}
                      </span>
                      <ArrowRight className="w-3 h-3 shrink-0 text-vg-text-muted" />
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted">
                  Forensic Source Evidence ({selectedNode.supporting_events.length})
                </span>
                <Link
                  to="/timeline"
                  className="text-[10px] font-mono text-[#5eead4] hover:underline"
                >
                  Open Timeline
                </Link>
              </div>
              {selectedNode.supporting_events.map((ev) => (
                <div
                  key={ev.event_id}
                  className="p-2.5 bg-[#020707] border border-vg-border text-[10px] font-mono space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2 text-[#5eead4]">
                    <span className="truncate">{ev.event_id}</span>
                    <span className="uppercase shrink-0">{ev.severity}</span>
                  </div>
                  <div className="grid grid-cols-2 gap-x-2 gap-y-0.5 text-vg-text-muted">
                    <span className="truncate">
                      File: {ev.source_file ?? 'Unknown'}
                      {ev.line_number !== undefined ? `:${ev.line_number}` : ''}
                    </span>
                    <span className="truncate text-right">
                      {formatUtcTimestamp(ev.timestamp, false)}
                    </span>
                    <span className="truncate">Src: {ev.source_ip ?? '—'}</span>
                    <span className="truncate text-right">Dst: {ev.destination_ip ?? '—'}</span>
                    <span className="truncate">
                      {ev.action} ({ev.status})
                    </span>
                    <span className="truncate text-right">
                      Hash: {ev.event_hash ? truncateHash(ev.event_hash, 8, 6) : 'Unavailable'}
                    </span>
                  </div>
                  {ev.incident_id && (
                    <div className="pt-0.5">
                      <Link
                        to={`/incidents?incident=${ev.incident_id}`}
                        className="text-[#fca5a5] hover:underline"
                      >
                        Incident: {ev.incident_code ?? ev.incident_id}
                      </Link>
                    </div>
                  )}
                  <pre className="p-1.5 bg-[#040d0c] border border-vg-border/60 text-[#b4e8e1] whitespace-pre-wrap break-all">
                    {ev.raw_log}
                  </pre>
                </div>
              ))}
            </div>
          </>
        )}

        {activeTab === 'inspector' && !selectedNode && selectedEdge && (
          <div className="space-y-3 text-[11px] font-mono">
            <div className="border border-vg-border bg-vg-void p-3 space-y-2">
              <div className="text-[10px] uppercase tracking-[0.1em] text-[#5eead4]">
                Relationship Evidence
              </div>
              <div className="text-[13px] font-semibold text-vg-text">{selectedEdge.label}</div>
              <div className="flex items-center gap-1.5 text-[11px] text-vg-text-muted break-all">
                <span>{nodeMap.get(selectedEdge.source)?.label ?? selectedEdge.source}</span>
                <ArrowRight className="w-3 h-3 shrink-0 text-[#5eead4]" />
                <span>{nodeMap.get(selectedEdge.target)?.label ?? selectedEdge.target}</span>
              </div>

              <div className="grid grid-cols-2 gap-2 pt-2 border-t border-vg-border/60 text-[10.5px]">
                <div>
                  <span className="text-vg-text-dim block text-[9.5px]">TYPE</span>
                  <span className="text-vg-text uppercase">{selectedEdge.edge_type}</span>
                </div>
                <div>
                  <span className="text-vg-text-dim block text-[9.5px]">VERIFICATION</span>
                  <span
                    className={
                      selectedEdge.is_uncertain ? 'text-[#fbbf24]' : 'text-[#5eead4]'
                    }
                  >
                    {selectedEdge.is_uncertain ? 'UNCERTAIN CORRELATION' : 'DIRECT EVIDENCE'}
                  </span>
                </div>
                <div>
                  <span className="text-vg-text-dim block text-[9.5px]">FIRST SEEN</span>
                  <span className="text-vg-text">
                    {formatUtcTimestamp(selectedEdge.first_seen, false)}
                  </span>
                </div>
                <div>
                  <span className="text-vg-text-dim block text-[9.5px]">LAST SEEN</span>
                  <span className="text-vg-text">
                    {formatUtcTimestamp(selectedEdge.last_seen, false)}
                  </span>
                </div>
                <div>
                  <span className="text-vg-text-dim block text-[9.5px]">EVENTS COLLAPSED</span>
                  <span className="text-vg-text tabular-nums">{selectedEdge.weight}</span>
                </div>
                <div>
                  <span className="text-vg-text-dim block text-[9.5px]">BYTES TRANSFERRED</span>
                  <span className="text-vg-text tabular-nums">
                    {formatBytes(selectedEdge.bytes_transferred)}
                  </span>
                </div>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="text-[10px] uppercase tracking-[0.1em] text-vg-text-muted">
                Supporting Event IDs ({selectedEdge.evidence_event_ids.length})
              </div>
              <div className="p-2.5 border border-vg-border bg-[#020707] space-y-1">
                {selectedEdge.evidence_event_ids.map((eid) => (
                  <div key={eid} className="text-[10.5px] text-[#5eead4]">
                    {eid}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'inspector' && !selectedNode && !selectedEdge && (
          <div className="p-4 border border-dashed border-vg-border bg-vg-void/60 text-[12px] text-vg-text-muted space-y-2">
            <div className="font-mono text-[#5eead4] text-[11px] uppercase">
              Interactive Entity & Evidence Inspector
            </div>
            <p>
              Click any node to isolate its 1-hop neighborhood and inspect raw log evidence, or
              double-click any entity to expand connected records from workspace storage.
            </p>
          </div>
        )}

        {activeTab === 'path' && (
          <div className="space-y-3 font-mono text-[11px]">
            <div className="border border-vg-border bg-vg-void p-3 space-y-2.5">
              <div className="text-[10px] uppercase tracking-[0.1em] text-[#5eead4]">
                Attack Path Investigation
              </div>
              <div className="space-y-1">
                <label className="text-[10px] text-vg-text-dim block">
                  Suspected Source / Entry Entity
                </label>
                <select
                  aria-label="Attack path source entity"
                  value={pathSourceId}
                  onChange={(e) => onPathSourceChange(e.target.value)}
                  className="w-full bg-[#040d0c] border border-vg-border px-2 py-1.5 text-[11px] text-vg-text"
                >
                  <option value="">Select source entity...</option>
                  {allNodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      [{CATEGORY_LABELS[resolveNodeCategory(n)]}] {n.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <label className="text-[10px] text-vg-text-dim block">
                  Target System / User / Resource
                </label>
                <select
                  aria-label="Attack path target entity"
                  value={pathTargetId}
                  onChange={(e) => onPathTargetChange(e.target.value)}
                  className="w-full bg-[#040d0c] border border-vg-border px-2 py-1.5 text-[11px] text-vg-text"
                >
                  <option value="">Select target entity...</option>
                  {allNodes.map((n) => (
                    <option key={n.id} value={n.id}>
                      [{CATEGORY_LABELS[resolveNodeCategory(n)]}] {n.label}
                    </option>
                  ))}
                </select>
              </div>
              {(pathSourceId || pathTargetId) && (
                <button
                  type="button"
                  onClick={onClearPath}
                  className="text-[10.5px] text-vg-text-muted hover:text-vg-text underline cursor-pointer"
                >
                  Clear Attack Path Selection
                </button>
              )}
            </div>

            {attackPath && !attackPath.found && (
              <div className="p-3 border border-amber-500/40 bg-amber-500/10 text-amber-200 space-y-1">
                <div className="flex items-center gap-1.5 font-semibold">
                  <AlertCircle className="w-3.5 h-3.5" />
                  No Connected Path Available
                </div>
                <p className="text-[10.5px] text-amber-100/80">{attackPath.reason}</p>
              </div>
            )}

            {attackPath?.found && (
              <div className="space-y-3">
                <div className="p-2.5 border border-[#f87171]/45 bg-[#f87171]/10 text-[#fecaca] text-[10.5px]">
                  {attackPath.steps.length}-hop evidenced sequence ·{' '}
                  {attackPath.supportingEventIds.length} supporting event(s).
                </div>

                <div className="space-y-1.5">
                  {attackPath.steps.map((step, idx) => (
                    <div key={step.node.id} className="space-y-1">
                      {step.viaEdge && (
                        <div className="pl-3 text-[10px] text-[#f87171]">
                          ↓ {step.viaEdge.label}
                          {step.reversedEdge ? ' (shared relation)' : ''}
                        </div>
                      )}
                      <button
                        type="button"
                        onClick={() => onSelectNode(step.node.id)}
                        className="w-full text-left p-2 border border-vg-border bg-vg-void hover:border-[#f87171]/60 cursor-pointer"
                      >
                        <div className="flex items-center justify-between text-[9.5px] text-[#5eead4]">
                          <span>
                            {idx + 1}. {step.stageRole}
                          </span>
                          <span className="uppercase">{step.node.risk}</span>
                        </div>
                        <div className="text-[11.5px] font-semibold text-vg-text mt-0.5">
                          {step.node.label}
                        </div>
                      </button>
                    </div>
                  ))}
                </div>

                <div className="p-2.5 border border-vg-border bg-vg-void space-y-1 text-[10.5px]">
                  <div>
                    <span className="text-vg-text-dim">Accounts: </span>
                    <span className="text-vg-text">
                      {attackPath.accountsInvolved.length
                        ? attackPath.accountsInvolved.join(', ')
                        : 'None observed'}
                    </span>
                  </div>
                  <div>
                    <span className="text-vg-text-dim">Privilege / Modifications: </span>
                    <span className="text-vg-text">
                      {attackPath.privilegeChanges.length
                        ? attackPath.privilegeChanges.join(', ')
                        : 'None observed'}
                    </span>
                  </div>
                  <div>
                    <span className="text-vg-text-dim">Sensitive Targets: </span>
                    <span className="text-vg-text">
                      {attackPath.sensitiveResources.length
                        ? attackPath.sensitiveResources.join(', ')
                        : 'None observed'}
                    </span>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {activeTab === 'insights' && (
          <div className="space-y-3 font-mono text-[11px]">
            <div className="grid grid-cols-2 gap-2">
              <div className="p-2 border border-vg-border bg-vg-void">
                <span className="text-[9.5px] text-vg-text-dim block">ENTITIES / EDGES</span>
                <span className="text-[13px] text-vg-text tabular-nums">
                  {insights.totalEntities} / {insights.totalRelationships}
                </span>
              </div>
              <div className="p-2 border border-vg-border bg-vg-void">
                <span className="text-[9.5px] text-vg-text-dim block">COMPONENTS</span>
                <span className="text-[13px] text-[#5eead4] tabular-nums">
                  {insights.connectedComponents}
                </span>
              </div>
              <div className="p-2 border border-vg-border bg-vg-void">
                <span className="text-[9.5px] text-vg-text-dim block">CRITICAL / HIGH</span>
                <span className="text-[13px] text-[#f87171] tabular-nums">
                  {insights.criticalEntities} / {insights.highRiskEntities}
                </span>
              </div>
              <div className="p-2 border border-vg-border bg-vg-void">
                <span className="text-[9.5px] text-vg-text-dim block">MOST CONNECTED</span>
                <span className="text-[11px] text-vg-text truncate block">
                  {insights.mostConnectedEntity?.label ?? 'None'}
                </span>
              </div>
            </div>

            <div className="space-y-2">
              <div className="text-[10px] uppercase tracking-[0.1em] text-vg-text-muted">
                Evidence-Backed Observations
              </div>
              {insights.observations.length === 0 ? (
                <div className="p-3 border border-dashed border-vg-border text-vg-text-dim">
                  No elevated-risk patterns detected in current graph scope.
                </div>
              ) : (
                insights.observations.map((obs) => (
                  <button
                    key={obs.id}
                    type="button"
                    onClick={() => obs.focusNodeId && onSelectNode(obs.focusNodeId)}
                    className="w-full text-left p-2.5 border border-vg-border bg-vg-void hover:border-[#2dd4bf]/50 space-y-1 cursor-pointer"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-semibold text-vg-text">{obs.title}</span>
                      <span className="text-[9.5px] uppercase text-[#fbbf24]">{obs.severity}</span>
                    </div>
                    <p className="text-[10.5px] text-vg-text-muted leading-snug">{obs.detail}</p>
                  </button>
                ))
              )}
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
