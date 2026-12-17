import { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import dagre from '@dagrejs/dagre';
import {
  Background,
  BackgroundVariant,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  type Edge,
} from '@xyflow/react';
import { ArrowDown, ArrowRight, Download, RefreshCw, SlidersHorizontal, X } from 'lucide-react';
import {
  ApiRequestError,
  fetchBackendGraph,
  listBackendIncidents,
  type BackendGraphEdge,
  type BackendGraphNode,
  type BackendGraphNodeType,
  type BackendGraphResponse,
  type BackendGraphRisk,
  type BackendIncidentBrief,
} from '@/api/client';
import { EmptyState, TableSkeleton } from '@/components/feedback/Feedback';
import {
  Button,
  Input,
  PageHeader,
  Panel,
  Select,
} from '@/components/ui/Primitives';
import { AttackNodeCard, type VaultAttackNode } from '@/features/graph/AttackNodeCard';
import { useVaultStore } from '@/services/useVaultStore';
import { cn } from '@/utils/cn';
import { formatUtcTimestamp, truncateHash } from '@/utils/format';

const NODE_TYPES = { vaultNode: AttackNodeCard };

const NODE_LAYER_OPTIONS: Array<{ key: BackendGraphNodeType; label: string }> = [
  { key: 'user_account', label: 'User Accounts' },
  { key: 'ip_address', label: 'IP Addresses' },
  { key: 'server', label: 'Servers' },
  { key: 'endpoint', label: 'Endpoints' },
  { key: 'database', label: 'Databases' },
  { key: 'protected_resource', label: 'Protected Resources' },
];

const RISK_COLORS: Record<BackendGraphRisk, string> = {
  critical: '#ef4444',
  high: '#f59e0b',
  normal: '#94a3b8',
  unknown: '#475569',
};

const EMPTY_GRAPH: BackendGraphResponse = {
  nodes: [],
  edges: [],
  affected_infrastructure: {
    servers: [],
    databases: [],
    endpoints: [],
    protected_resources: [],
    users: [],
    ips: [],
  },
  metrics: {
    networkx_enabled: false,
    node_count: 0,
    edge_count: 0,
    raw_events_processed: 0,
    connected_components: 0,
    density: 0,
    top_choke_points: [],
    longest_attack_path: [],
  },
  truncated: false,
  export_sha256: '',
};

function layoutWithDagre(
  rawNodes: BackendGraphNode[],
  rawEdges: BackendGraphEdge[],
  direction: 'LR' | 'TB',
  searchTerm: string,
): { nodes: VaultAttackNode[]; edges: Edge[] } {
  const g = new dagre.graphlib.Graph();
  g.setDefaultEdgeLabel(() => ({}));
  g.setGraph({ rankdir: direction, nodesep: 42, ranksep: 96 });

  const nodeW = 232;
  const nodeH = 102;
  rawNodes.forEach((n) => g.setNode(n.id, { width: nodeW, height: nodeH }));
  rawEdges.forEach((e) => g.setEdge(e.source, e.target));
  dagre.layout(g);

  const q = searchTerm.trim().toLowerCase();
  const nodes: VaultAttackNode[] = rawNodes.map((n) => {
    const pos = g.node(n.id);
    const dimmed = Boolean(q) && !n.label.toLowerCase().includes(q) && !n.node_type.includes(q);
    return {
      id: n.id,
      type: 'vaultNode',
      position: { x: (pos?.x ?? 0) - nodeW / 2, y: (pos?.y ?? 0) - nodeH / 2 },
      data: {
        label: n.label,
        sublabel: n.sublabel,
        nodeType: n.node_type,
        risk: n.risk,
        eventCount: n.event_count,
        centrality: n.centrality_score,
        dimmed,
      },
    };
  });

  const edges: Edge[] = rawEdges.map((e) => {
    const color = RISK_COLORS[e.risk] ?? '#94a3b8';
    return {
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.label,
      type: 'smoothstep',
      animated: e.edge_type === 'transferred_data_to',
      style: {
        stroke: color,
        strokeWidth: Math.min(3, 1.3 + Math.log2(Math.max(1, e.weight)) * 0.45),
        strokeDasharray: e.is_uncertain ? '5 4' : undefined,
      },
      labelStyle: { fill: '#cbd5e1', fontSize: 10, fontFamily: 'JetBrains Mono' },
      labelBgStyle: { fill: '#080a0c', fillOpacity: 0.94 },
      labelBgPadding: [4, 2] as [number, number],
      markerEnd: { type: MarkerType.ArrowClosed, color, width: 13, height: 13 },
    };
  });

  return { nodes, edges };
}

export function GraphPage() {
  const [searchParams] = useSearchParams();
  const apiToken = useVaultStore((s) => s.apiToken);
  const refreshTick = useVaultStore((s) => s.refreshTick);

  const [direction, setDirection] = useState<'LR' | 'TB'>('LR');
  const [riskFilter, setRiskFilter] = useState<'all' | BackendGraphRisk>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [showDetails, setShowDetails] = useState(false);
  const [enabledTypes, setEnabledTypes] = useState<Set<BackendGraphNodeType>>(
    () => new Set(NODE_LAYER_OPTIONS.map((o) => o.key)),
  );
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);

  const [liveIncidents, setLiveIncidents] = useState<BackendIncidentBrief[]>([]);
  const [isolatedIncidentId, setIsolatedIncidentId] = useState<string>(
    searchParams.get('incident') ?? '',
  );
  const [severityQuery, setSeverityQuery] = useState<string>('all');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [liveGraph, setLiveGraph] = useState<BackendGraphResponse | null>(null);
  const [liveBusy, setLiveBusy] = useState(false);
  const [liveError, setLiveError] = useState<string | null>(null);

  const loadLiveGraph = useCallback(async (
    token: string,
    opts?: { incidentId?: string; sev?: string; from?: string; to?: string },
  ) => {
    setLiveBusy(true);
    setLiveError(null);
    try {
      const data = await fetchBackendGraph(token, {
        incident_id: opts?.incidentId || undefined,
        severity: opts?.sev && opts.sev !== 'all' ? opts.sev : undefined,
        date_from: opts?.from ? new Date(opts.from).toISOString() : undefined,
        date_to: opts?.to ? new Date(opts.to).toISOString() : undefined,
        max_nodes: 120,
      });
      setLiveGraph(data);
      setSelectedNodeId(data.nodes[0]?.id ?? null);
      setSelectedEdgeId(null);
    } catch (err) {
      setLiveError(
        err instanceof ApiRequestError
          ? `[HTTP ${err.status || 'ERR'}] ${err.message}`
          : 'Failed to load attack graph.',
      );
    } finally {
      setLiveBusy(false);
    }
  }, []);

  useEffect(() => {
    if (!apiToken) {
      setLiveIncidents([]);
      setLiveGraph(null);
      setSelectedNodeId(null);
      setSelectedEdgeId(null);
      return;
    }
    let cancelled = false;
    listBackendIncidents(apiToken)
      .then((incs) => {
        if (!cancelled) setLiveIncidents(incs.items);
      })
      .catch(() => {
        if (!cancelled) setLiveIncidents([]);
      });
    void loadLiveGraph(apiToken, { incidentId: searchParams.get('incident') ?? '' });
    return () => {
      cancelled = true;
    };
  }, [apiToken, refreshTick, searchParams, loadLiveGraph]);

  const activeGraph = liveGraph ?? EMPTY_GRAPH;

  const { nodes, edges } = useMemo(() => {
    const keptNodes = activeGraph.nodes.filter((n) => {
      if (!enabledTypes.has(n.node_type)) return false;
      if (riskFilter !== 'all' && n.risk !== riskFilter) return false;
      return true;
    });
    const keptIds = new Set(keptNodes.map((n) => n.id));
    const keptEdges = activeGraph.edges.filter(
      (e) => keptIds.has(e.source) && keptIds.has(e.target),
    );
    return layoutWithDagre(keptNodes, keptEdges, direction, searchTerm);
  }, [activeGraph, enabledTypes, riskFilter, direction, searchTerm]);

  const selectedNode = activeGraph.nodes.find((n) => n.id === selectedNodeId) ?? null;
  const selectedEdge = activeGraph.edges.find((e) => e.id === selectedEdgeId) ?? null;

  const toggleNodeType = (t: BackendGraphNodeType) => {
    setEnabledTypes((prev) => {
      const next = new Set(prev);
      if (next.has(t)) {
        if (next.size > 1) next.delete(t);
      } else {
        next.add(t);
      }
      return next;
    });
  };

  const handleExportJson = () => {
    const payload = {
      exported_at: new Date().toISOString(),
      ...activeGraph,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'vaultguard_attack_graph.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="Attack Graph"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={isolatedIncidentId}
              onChange={(e) => {
                const val = e.target.value;
                setIsolatedIncidentId(val);
                if (apiToken) {
                  void loadLiveGraph(apiToken, {
                    incidentId: val,
                    sev: severityQuery,
                    from: dateFrom,
                    to: dateTo,
                  });
                }
              }}
              className="h-8 font-mono text-[11px]"
              aria-label="Isolate incident"
            >
              <option value="">All Incidents</option>
              {liveIncidents.map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.incident_code} ({inc.severity})
                </option>
              ))}
            </Select>
            <Select
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value as 'all' | BackendGraphRisk)}
              className="h-8 font-mono text-[11px]"
              aria-label="Risk class"
            >
              <option value="all">All Risk</option>
              <option value="critical">Critical</option>
              <option value="high">High-Risk</option>
              <option value="normal">Normal</option>
              <option value="unknown">Unknown</option>
            </Select>
            <div className="flex border border-vg-border rounded-[2px] bg-vg-surface">
              <button
                type="button"
                onClick={() => setDirection('LR')}
                className={cn(
                  'inline-flex items-center gap-1 px-2 py-1.5 text-[10px] font-mono uppercase cursor-pointer border-r border-vg-border',
                  direction === 'LR' ? 'bg-vg-emerald-bg text-vg-emerald-bright' : 'text-vg-text-secondary',
                )}
              >
                <ArrowRight className="w-3 h-3" /> LR
              </button>
              <button
                type="button"
                onClick={() => setDirection('TB')}
                className={cn(
                  'inline-flex items-center gap-1 px-2 py-1.5 text-[10px] font-mono uppercase cursor-pointer',
                  direction === 'TB' ? 'bg-vg-emerald-bg text-vg-emerald-bright' : 'text-vg-text-secondary',
                )}
              >
                <ArrowDown className="w-3 h-3" /> TB
              </button>
            </div>
            <Button
              variant={showDetails ? 'secondary' : 'ghost'}
              size="sm"
              onClick={() => setShowDetails((v) => !v)}
            >
              <SlidersHorizontal className="w-3.5 h-3.5" />
              Details
            </Button>
            <Button
              variant="secondary"
              size="sm"
              disabled={activeGraph.nodes.length === 0}
              onClick={handleExportJson}
            >
              <Download className="w-3.5 h-3.5" />
              Export
            </Button>
          </div>
        }
      />

      {liveError && (
        <div className="p-2.5 border border-vg-critical-border bg-vg-critical-bg text-[11px] font-mono text-vg-critical rounded-[2px]">
          {liveError}
        </div>
      )}

      {/* Collapsible Infrastructure, NetworkX Analytics, Layer & Time Filters */}
      {showDetails && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
            <Panel
              className="xl:col-span-2"
              title="Affected Infrastructure"
            >
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-[11px] font-mono">
                {[
                  ['Servers', activeGraph.affected_infrastructure.servers],
                  ['Databases', activeGraph.affected_infrastructure.databases],
                  ['Endpoints', activeGraph.affected_infrastructure.endpoints],
                  ['Protected Res.', activeGraph.affected_infrastructure.protected_resources],
                ].map(([label, list]) => (
                  <div key={String(label)} className="p-2.5 border border-vg-border bg-vg-void rounded-[2px]">
                    <div className="text-[10px] uppercase text-vg-text-dim">
                      {label} ({(list as string[]).length})
                    </div>
                    <div className="text-vg-text mt-1 space-y-0.5 max-h-16 overflow-y-auto">
                      {(list as string[]).length === 0 ? (
                        <span className="text-vg-text-dim">none</span>
                      ) : (
                        (list as string[]).map((item) => (
                          <div key={item} className="truncate" title={item}>
                            {item}
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </Panel>

            <Panel
              title="Graph Analytics"
            >
              <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
                <div className="p-2 border border-vg-border bg-vg-void">
                  <div className="text-[10px] text-vg-text-dim">RAW EVENTS</div>
                  <div className="text-vg-emerald font-semibold tabular-nums">
                    {activeGraph.metrics.raw_events_processed}
                  </div>
                </div>
                <div className="p-2 border border-vg-border bg-vg-void">
                  <div className="text-[10px] text-vg-text-dim">COMPONENTS</div>
                  <div className="text-vg-text font-semibold tabular-nums">
                    {activeGraph.metrics.connected_components}
                  </div>
                </div>
                <div className="p-2 border border-vg-border bg-vg-void">
                  <div className="text-[10px] text-vg-text-dim">DENSITY</div>
                  <div className="text-vg-text font-semibold tabular-nums">
                    {activeGraph.metrics.density}
                  </div>
                </div>
                <div className="p-2 border border-vg-border bg-vg-void">
                  <div className="text-[10px] text-vg-text-dim">EXPORT SHA</div>
                  <div className="text-vg-text-muted truncate">
                    {truncateHash(activeGraph.export_sha256 || 'n/a', 8, 4)}
                  </div>
                </div>
              </div>
              {activeGraph.truncated && (
                <div className="mt-2 text-[10px] font-mono text-vg-amber">
                  Pruned to highest-risk nodes for readability.
                </div>
              )}
            </Panel>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 p-3 border border-vg-border bg-vg-surface rounded-[2px]">
            <div className="flex flex-wrap items-center gap-1.5">
              {NODE_LAYER_OPTIONS.map((opt) => (
                <button
                  key={opt.key}
                  type="button"
                  onClick={() => toggleNodeType(opt.key)}
                  className={cn(
                    'px-2 py-1 text-[10px] font-mono uppercase border rounded-[2px] cursor-pointer',
                    enabledTypes.has(opt.key)
                      ? 'border-vg-emerald-border bg-vg-emerald-bg text-vg-emerald-bright'
                      : 'border-vg-border bg-vg-void text-vg-text-dim',
                  )}
                >
                  {opt.label}
                </button>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                type="search"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Highlight node…"
                className="h-7 w-40 font-mono text-[11px]"
              />
              <Select
                value={severityQuery}
                onChange={(e) => setSeverityQuery(e.target.value)}
                className="h-7 font-mono text-[11px]"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </Select>
              <Input
                type="datetime-local"
                value={dateFrom}
                onChange={(e) => setDateFrom(e.target.value)}
                className="h-7 font-mono text-[11px]"
                aria-label="From timestamp"
              />
              <Input
                type="datetime-local"
                value={dateTo}
                onChange={(e) => setDateTo(e.target.value)}
                className="h-7 font-mono text-[11px]"
                aria-label="To timestamp"
              />
              <Button
                variant="primary"
                size="xs"
                disabled={liveBusy || !apiToken}
                onClick={() => {
                  if (apiToken) {
                    void loadLiveGraph(apiToken, {
                      incidentId: isolatedIncidentId,
                      sev: severityQuery,
                      from: dateFrom,
                      to: dateTo,
                    });
                  }
                }}
              >
                <RefreshCw className={cn('w-3 h-3', liveBusy && 'animate-spin')} />
                Apply
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* Main Graph + Supporting Evidence Panel */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        <Panel
          className="xl:col-span-8 h-[600px]"
          title="Relationship Canvas"
          subtitle={`${nodes.length} nodes · ${edges.length} edges`}
          noPadding
          actions={
            <div className="hidden sm:flex items-center gap-3 text-[10px] font-mono text-vg-text-muted">
              <span className="flex items-center gap-1"><span className="w-2 h-2 bg-vg-critical" /> Critical</span>
              <span className="flex items-center gap-1"><span className="w-2 h-2 bg-vg-amber" /> High-Risk</span>
              <span className="flex items-center gap-1"><span className="w-2 h-2 bg-slate-400" /> Normal</span>
              <span className="flex items-center gap-1"><span className="w-2 h-2 bg-slate-600" /> Unknown</span>
            </div>
          }
        >
          {liveBusy && !liveGraph ? (
            <div className="p-6">
              <TableSkeleton rows={6} />
            </div>
          ) : nodes.length === 0 ? (
            <div className="p-6 h-full flex items-center justify-center">
              <EmptyState
                title="No graph entities yet"
                description="Ingest security logs or adjust filters to visualize entity relationships."
              />
            </div>
          ) : (
            <div className="w-full h-full">
              <ReactFlow
                key={`${direction}-${nodes.length}-${edges.length}-${riskFilter}-${searchTerm}`}
                nodes={nodes}
                edges={edges}
                nodeTypes={NODE_TYPES}
                onlyRenderVisibleElements
                fitView
                fitViewOptions={{ padding: 0.18 }}
                minZoom={0.2}
                maxZoom={2}
                onNodeClick={(_, n) => {
                  setSelectedNodeId(n.id);
                  setSelectedEdgeId(null);
                }}
                onEdgeClick={(_, e) => {
                  setSelectedEdgeId(e.id);
                  setSelectedNodeId(null);
                }}
                onPaneClick={() => {
                  setSelectedNodeId(null);
                  setSelectedEdgeId(null);
                }}
              >
                <Background variant={BackgroundVariant.Lines} gap={28} size={1} color="#171f28" />
                <Controls showInteractive={false} />
                <MiniMap
                  pannable
                  zoomable
                  nodeColor={(n) => RISK_COLORS[(n.data as VaultAttackNode['data'])?.risk] ?? '#94a3b8'}
                  maskColor="rgba(8, 10, 12, 0.72)"
                />
              </ReactFlow>
            </div>
          )}
        </Panel>

        <Panel
          className="xl:col-span-4 h-[600px]"
          title="Evidence Inspector"
          subtitle={
            selectedNode
              ? `${selectedNode.node_type.replace('_', ' ')} · ${selectedNode.label}`
              : selectedEdge
                ? `Edge: ${selectedEdge.label}`
                : 'Select any node or edge'
          }
          actions={
            (selectedNode || selectedEdge) && (
              <button
                type="button"
                onClick={() => {
                  setSelectedNodeId(null);
                  setSelectedEdgeId(null);
                }}
                className="text-vg-text-muted hover:text-vg-text cursor-pointer"
                aria-label="Clear selection"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )
          }
        >
          <div className="overflow-y-auto h-full space-y-4 pr-1">
            {selectedNode ? (
              <>
                <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
                  <div className="p-2 border border-vg-border bg-vg-void">
                    <div className="text-[10px] text-vg-text-dim">RISK CLASS</div>
                    <div className="uppercase text-vg-text mt-0.5">{selectedNode.risk}</div>
                  </div>
                  <div className="p-2 border border-vg-border bg-vg-void">
                    <div className="text-[10px] text-vg-text-dim">CENTRALITY</div>
                    <div className="text-vg-emerald mt-0.5 tabular-nums">
                      {selectedNode.centrality_score.toFixed(3)}
                    </div>
                  </div>
                  <div className="p-2 border border-vg-border bg-vg-void">
                    <div className="text-[10px] text-vg-text-dim">FIRST SEEN</div>
                    <div className="text-vg-text mt-0.5">
                      {formatUtcTimestamp(selectedNode.first_seen, false)}
                    </div>
                  </div>
                  <div className="p-2 border border-vg-border bg-vg-void">
                    <div className="text-[10px] text-vg-text-dim">EVENTS</div>
                    <div className="text-vg-text mt-0.5 tabular-nums">
                      {selectedNode.event_count}
                    </div>
                  </div>
                </div>

                <div className="space-y-2">
                  <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted">
                    Supporting Source Events ({selectedNode.supporting_events.length})
                  </div>
                  {selectedNode.supporting_events.map((ev) => (
                    <div
                      key={ev.event_id}
                      className="p-2.5 bg-[#050709] border border-vg-border-strong rounded-[2px] text-[10px] font-mono space-y-1"
                    >
                      <div className="flex justify-between text-vg-emerald">
                        <span>{ev.evidence_reference}</span>
                        <span className="uppercase">{ev.severity}</span>
                      </div>
                      <div className="text-vg-text-muted">
                        {ev.event_type} · {ev.action} · {ev.status}
                        {ev.detection_rule ? ` · ${ev.detection_rule}` : ''}
                      </div>
                      <pre className="text-vg-emerald-bright whitespace-pre-wrap break-all">
                        {ev.raw_log}
                      </pre>
                    </div>
                  ))}
                </div>
              </>
            ) : selectedEdge ? (
              <div className="space-y-3 text-[11px] font-mono">
                <div className="text-[13px] font-semibold text-vg-text">{selectedEdge.label}</div>
                <div className="p-2.5 border border-vg-border bg-vg-void space-y-1.5">
                  <div className="flex justify-between">
                    <span className="text-vg-text-dim">Edge Type</span>
                    <span className="text-vg-emerald uppercase">{selectedEdge.edge_type}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-vg-text-dim">Events Collapsed</span>
                    <span className="text-vg-text tabular-nums">{selectedEdge.weight}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-vg-text-dim">Uncertainty</span>
                    <span className={selectedEdge.is_uncertain ? 'text-vg-amber' : 'text-vg-emerald'}>
                      {selectedEdge.is_uncertain ? 'UNCERTAIN LINK' : 'EVIDENCED'}
                    </span>
                  </div>
                </div>
                <div className="text-[10px] text-vg-text-muted break-all">
                  Event IDs: {selectedEdge.evidence_event_ids.join(', ')}
                </div>
              </div>
            ) : (
              <div className="p-4 border border-dashed border-vg-border-strong bg-vg-void/60 text-[12px] text-vg-text-muted">
                Click any user, IP, server, endpoint, database, protected resource, or edge arrow
                to view backing log records and centrality metrics.
              </div>
            )}
          </div>
        </Panel>
      </div>
    </div>
  );
}
