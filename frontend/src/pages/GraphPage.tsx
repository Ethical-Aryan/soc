import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Background,
  BackgroundVariant,
  Controls,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type OnNodesChange,
} from '@xyflow/react';
import {
  Clock,
  Download,
  Layers,
  Maximize2,
  PanelRightClose,
  PanelRightOpen,
  RefreshCw,
  RotateCcw,
  Route,
  Search,
  ShieldAlert,
} from 'lucide-react';
import {
  API_BASE_URL,
  ApiRequestError,
  fetchBackendGraph,
  fetchBackendGraphNeighbors,
  listBackendIncidents,
  type BackendGraphNode,
  type BackendGraphNodeCategory,
  type BackendGraphResponse,
  type BackendGraphRisk,
  type BackendIncidentBrief,
} from '@/api/client';
import { EmptyState, TableSkeleton } from '@/components/feedback/Feedback';
import { Button, Input, PageHeader, Select } from '@/components/ui/Primitives';
import { AttackNodeCard, type VaultAttackNode } from '@/features/graph/AttackNodeCard';
import { GraphInspectorPanel, type InspectorTab } from '@/features/graph/GraphInspectorPanel';
import { GraphTimelineBar } from '@/features/graph/GraphTimelineBar';
import {
  CATEGORY_LABELS,
  RISK_COLORS,
  type GraphLayoutMode,
} from '@/features/graph/graphTypes';
import {
  buildFilteredAndGroupedGraph,
  buildReactFlowElements,
  computeGraphPositions,
  deriveGraphInsights,
  findAttackPath,
  mergeGraphNeighborhood,
  resolveNodeCategory,
} from '@/features/graph/graphUtils';
import { useVaultStore } from '@/services/useVaultStore';
import { cn } from '@/utils/cn';

const NODE_TYPES = { vaultNode: AttackNodeCard };

const EMPTY_GRAPH: BackendGraphResponse = {
  nodes: [],
  edges: [],
  timeline_events: [],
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

const LAYOUT_OPTIONS: Array<{ value: GraphLayoutMode; label: string }> = [
  { value: 'dagre_lr', label: 'Left-to-Right Flow' },
  { value: 'dagre_tb', label: 'Top-to-Bottom Flow' },
  { value: 'hierarchical', label: 'Attack Stage Layers' },
  { value: 'force', label: 'Force-Directed' },
  { value: 'circular', label: 'Circular Ring' },
];

const EDGE_TYPE_OPTIONS = [
  { value: 'all', label: 'All Relationships' },
  { value: 'login_from', label: 'login_from' },
  { value: 'connected_to', label: 'connected_to' },
  { value: 'accessed', label: 'accessed' },
  { value: 'modified', label: 'modified' },
  { value: 'transferred_data_to', label: 'transferred_data_to' },
  { value: 'related_security_event', label: 'related_security_event' },
  { value: 'triggered_on', label: 'triggered_on' },
  { value: 'correlates_to', label: 'correlates_to' },
];

function GraphWorkspaceInner() {
  const [searchParams] = useSearchParams();
  const apiToken = useVaultStore((s) => s.apiToken);
  const refreshTick = useVaultStore((s) => s.refreshTick);
  const { fitView, setCenter } = useReactFlow();

  const [layoutMode, setLayoutMode] = useState<GraphLayoutMode>('dagre_lr');
  const [includeAlerts, setIncludeAlerts] = useState(true);
  const [isolatedIncidentId, setIsolatedIncidentId] = useState<string>(
    searchParams.get('incident') ?? '',
  );
  const [riskFilter, setRiskFilter] = useState<'all' | BackendGraphRisk>('all');
  const [categoryFilter, setCategoryFilter] = useState<'all' | BackendGraphNodeCategory>('all');
  const [edgeTypeFilter, setEdgeTypeFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [collapsedCategories, setCollapsedCategories] = useState<Set<BackendGraphNodeCategory>>(
    () => new Set(),
  );

  const [showTimeline, setShowTimeline] = useState(true);
  const [showInspector, setShowInspector] = useState(true);
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('inspector');

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [expandingNodeId, setExpandingNodeId] = useState<string | null>(null);
  const [manualPositions, setManualPositions] = useState<Record<string, { x: number; y: number }>>({});

  // Attack path mode state
  const [attackPathMode, setAttackPathMode] = useState(false);
  const [pathSourceId, setPathSourceId] = useState('');
  const [pathTargetId, setPathTargetId] = useState('');

  // Chronological timeline state
  const [timelineActiveMode, setTimelineActiveMode] = useState(false);
  const [timelinePlaying, setTimelinePlaying] = useState(false);
  const [timelineCursor, setTimelineCursor] = useState(0);
  const [timelineSpeed, setTimelineSpeed] = useState<1 | 2 | 4>(1);
  const [timelineEventType, setTimelineEventType] = useState('all');
  const [timelineSeverity, setTimelineSeverity] = useState('all');

  const [liveIncidents, setLiveIncidents] = useState<BackendIncidentBrief[]>([]);
  const [liveGraph, setLiveGraph] = useState<BackendGraphResponse | null>(null);
  const [liveBusy, setLiveBusy] = useState(false);
  const [liveError, setLiveError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadGraph = useCallback(
    async (
      token: string,
      opts?: { incidentId?: string; alerts?: boolean; preserveSelection?: boolean },
    ) => {
      setLiveBusy(true);
      setLiveError(null);
      try {
        const data = await fetchBackendGraph(token, {
          incident_id: opts?.incidentId || undefined,
          max_nodes: 240,
          include_alerts: opts?.alerts ?? includeAlerts,
        });
        setLiveGraph(data);
        setManualPositions({});
        setTimelinePlaying(false);
        setTimelineActiveMode(false);
        setTimelineCursor(0);
        if (!opts?.preserveSelection) {
          setSelectedNodeId(null);
          setSelectedEdgeId(null);
        }
      } catch (err) {
        setLiveError(
          err instanceof ApiRequestError
            ? `[HTTP ${err.status || 'ERR'}] ${err.message}`
            : 'Failed to load attack graph.',
        );
      } finally {
        setLiveBusy(false);
      }
    },
    [includeAlerts],
  );

  useEffect(() => {
    if (!apiToken) {
      setLiveIncidents([]);
      setLiveGraph(null);
      return;
    }
    let cancelled = false;
    listBackendIncidents(apiToken)
      .then((res) => {
        if (!cancelled) setLiveIncidents(res.items);
      })
      .catch(() => {
        if (!cancelled) setLiveIncidents([]);
      });
    void loadGraph(apiToken, {
      incidentId: searchParams.get('incident') ?? '',
      alerts: includeAlerts,
    });
    return () => {
      cancelled = true;
    };
  }, [apiToken, refreshTick, searchParams, includeAlerts, loadGraph]);

  const activeGraph = liveGraph ?? EMPTY_GRAPH;

  const { nodes: filteredNodes, edges: filteredEdges } = useMemo(
    () =>
      buildFilteredAndGroupedGraph(
        activeGraph.nodes,
        activeGraph.edges,
        {
          risk: riskFilter,
          category: categoryFilter,
          edgeType: edgeTypeFilter,
          searchQuery,
        },
        collapsedCategories,
      ),
    [activeGraph.nodes, activeGraph.edges, riskFilter, categoryFilter, edgeTypeFilter, searchQuery, collapsedCategories],
  );

  // Compute layout coordinates ONLY when filtered topology or layout mode changes
  const basePositions = useMemo(
    () => computeGraphPositions(filteredNodes, filteredEdges, layoutMode),
    [filteredNodes, filteredEdges, layoutMode],
  );

  const mergedPositions = useMemo(() => {
    const map = new Map(basePositions);
    for (const [id, pos] of Object.entries(manualPositions)) {
      if (map.has(id)) map.set(id, pos);
    }
    return map;
  }, [basePositions, manualPositions]);

  // Attack Path calculation strictly on filtered real relationships
  const attackPath = useMemo(() => {
    if (!attackPathMode && !pathSourceId && !pathTargetId) return null;
    if (!pathSourceId || !pathTargetId) return null;
    return findAttackPath(filteredNodes, filteredEdges, pathSourceId, pathTargetId);
  }, [attackPathMode, pathSourceId, pathTargetId, filteredNodes, filteredEdges]);

  // Chronological timeline filtering & playback mask
  const rawTimeline = activeGraph.timeline_events ?? [];
  const availableTimelineTypes = useMemo(
    () => Array.from(new Set(rawTimeline.map((e) => e.event_type))).sort(),
    [rawTimeline],
  );
  const filteredTimeline = useMemo(
    () =>
      rawTimeline.filter((e) => {
        if (timelineEventType !== 'all' && e.event_type !== timelineEventType) return false;
        if (timelineSeverity !== 'all' && e.severity.toLowerCase() !== timelineSeverity) return false;
        return true;
      }),
    [rawTimeline, timelineEventType, timelineSeverity],
  );

  useEffect(() => {
    if (!timelinePlaying || filteredTimeline.length === 0) return;
    const stepMs = timelineSpeed === 4 ? 320 : timelineSpeed === 2 ? 650 : 1200;
    const timer = window.setInterval(() => {
      setTimelineCursor((prev) => {
        if (prev >= filteredTimeline.length - 1) {
          setTimelinePlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, stepMs);
    return () => window.clearInterval(timer);
  }, [timelinePlaying, timelineSpeed, filteredTimeline.length]);

  const { revealedNodes, revealedEdges, activeTlNodes, activeTlEdges } = useMemo(() => {
    if (!timelineActiveMode || filteredTimeline.length === 0) {
      return {
        revealedNodes: null,
        revealedEdges: null,
        activeTlNodes: null,
        activeTlEdges: null,
      };
    }
    const maxIdx = Math.min(timelineCursor, filteredTimeline.length - 1);
    const revN = new Set<string>();
    const revE = new Set<string>();
    for (let i = 0; i <= maxIdx; i++) {
      const ev = filteredTimeline[i];
      for (const nid of ev.involved_node_ids) revN.add(nid);
      for (const eid of ev.involved_edge_ids) revE.add(eid);
    }
    const cur = filteredTimeline[maxIdx];
    return {
      revealedNodes: revN,
      revealedEdges: revE,
      activeTlNodes: new Set(cur.involved_node_ids),
      activeTlEdges: new Set(cur.involved_edge_ids),
    };
  }, [timelineActiveMode, timelineCursor, filteredTimeline]);

  const { rfNodes, rfEdges } = useMemo(
    () =>
      buildReactFlowElements({
        nodes: filteredNodes,
        edges: filteredEdges,
        positions: mergedPositions,
        layout: layoutMode,
        selectedNodeId,
        selectedEdgeId,
        attackPath,
        timelineRevealedNodes: revealedNodes,
        timelineRevealedEdges: revealedEdges,
        timelineActiveNodes: activeTlNodes,
        timelineActiveEdges: activeTlEdges,
      }),
    [
      filteredNodes,
      filteredEdges,
      mergedPositions,
      layoutMode,
      selectedNodeId,
      selectedEdgeId,
      attackPath,
      revealedNodes,
      revealedEdges,
      activeTlNodes,
      activeTlEdges,
    ],
  );

  const insights = useMemo(
    () => deriveGraphInsights(filteredNodes, filteredEdges),
    [filteredNodes, filteredEdges],
  );

  const selectedNode = useMemo(
    () => filteredNodes.find((n) => n.id === selectedNodeId) ?? null,
    [filteredNodes, selectedNodeId],
  );
  const selectedEdge = useMemo(
    () => filteredEdges.find((e) => e.id === selectedEdgeId) ?? null,
    [filteredEdges, selectedEdgeId],
  );

  const focusCanvasOnNode = useCallback(
    (nodeId: string) => {
      setSelectedNodeId(nodeId);
      setSelectedEdgeId(null);
      setInspectorTab('inspector');
      setShowInspector(true);
      const pos = mergedPositions.get(nodeId);
      if (pos) {
        void setCenter(pos.x + 96, pos.y + 37, { zoom: 1.15, duration: 350 });
      }
    },
    [mergedPositions, setCenter],
  );

  const expandNeighbors = useCallback(
    async (node: BackendGraphNode) => {
      if (!apiToken || node.metadata?.is_group === 'true') return;
      setExpandingNodeId(node.id);
      setNotice(null);
      try {
        const neighborData = await fetchBackendGraphNeighbors(apiToken, {
          label: node.label,
          node_type: node.node_type,
          include_alerts: includeAlerts,
        });
        setLiveGraph((prev) => {
          const base = prev ?? EMPTY_GRAPH;
          const merged = mergeGraphNeighborhood(
            base.nodes,
            base.edges,
            base.timeline_events ?? [],
            neighborData,
          );
          setNotice(
            merged.addedNodeCount > 0
              ? `Expanded ${node.label}: +${merged.addedNodeCount} connected entity(s).`
              : `${node.label}: all workspace neighbors are already displayed.`,
          );
          return {
            ...base,
            nodes: merged.nodes,
            edges: merged.edges,
            timeline_events: merged.timeline,
            metrics: {
              ...base.metrics,
              node_count: merged.nodes.length,
              edge_count: merged.edges.length,
            },
          };
        });
      } catch (err) {
        setLiveError(
          err instanceof ApiRequestError
            ? `[HTTP ${err.status}] ${err.message}`
            : 'Failed to expand node neighborhood.',
        );
      } finally {
        setExpandingNodeId(null);
      }
    },
    [apiToken, includeAlerts],
  );

  const handleNodesChange: OnNodesChange<VaultAttackNode> = useCallback((changes) => {
    for (const ch of changes) {
      if (ch.type === 'position' && ch.position) {
        const pos = ch.position;
        setManualPositions((prev) => ({ ...prev, [ch.id]: pos }));
      }
    }
  }, []);

  const handleSearchFocus = () => {
    if (!searchQuery.trim() || filteredNodes.length === 0) return;
    focusCanvasOnNode(filteredNodes[0].id);
  };

  const resetWorkspace = () => {
    setRiskFilter('all');
    setCategoryFilter('all');
    setEdgeTypeFilter('all');
    setSearchQuery('');
    setCollapsedCategories(new Set());
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setAttackPathMode(false);
    setPathSourceId('');
    setPathTargetId('');
    setTimelinePlaying(false);
    setTimelineActiveMode(false);
    setTimelineCursor(0);
    setManualPositions({});
    setNotice(null);
    if (apiToken) {
      void loadGraph(apiToken, { incidentId: isolatedIncidentId, alerts: includeAlerts });
    }
  };

  const exportJson = async () => {
    if (!apiToken) return;
    const qs = new URLSearchParams();
    if (isolatedIncidentId) qs.set('incident_id', isolatedIncidentId);
    const res = await fetch(
      `${API_BASE_URL}/graph/export${qs.toString() ? `?${qs.toString()}` : ''}`,
      { headers: { Authorization: `Bearer ${apiToken}` } },
    );
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = isolatedIncidentId
      ? `vaultguard_graph_${isolatedIncidentId.slice(0, 8)}.json`
      : 'vaultguard_graph.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  // Preserve visual scroll/fit on initial graph load and layout switches
  const fitSignatureRef = useRef<string>('');
  useEffect(() => {
    const sig = `${activeGraph.export_sha256}:${layoutMode}`;
    if (rfNodes.length > 0 && sig !== fitSignatureRef.current) {
      fitSignatureRef.current = sig;
      const t = window.setTimeout(() => {
        void fitView({ padding: 0.14, duration: 250 });
      }, 60);
      return () => window.clearTimeout(t);
    }
  }, [rfNodes.length, activeGraph.export_sha256, layoutMode, fitView]);

  const distinctCategoriesInGraph = useMemo(
    () =>
      Array.from(new Set(activeGraph.nodes.map((n) => resolveNodeCategory(n)))).sort(),
    [activeGraph.nodes],
  );

  return (
    <div className="space-y-3 min-w-0">
      <PageHeader
        title="Attack Graph Investigation"
        description="Interactive forensic workspace for entity correlation, attack path tracing, and chronological evidence playback."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void fitView({ padding: 0.16, duration: 300 })}
            >
              <Maximize2 className="w-3.5 h-3.5" />
              Fit View
            </Button>
            <Button variant="secondary" size="sm" onClick={resetWorkspace}>
              <RotateCcw className="w-3.5 h-3.5" />
              Reset Graph
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void exportJson()}
              disabled={!apiToken || activeGraph.nodes.length === 0}
            >
              <Download className="w-3.5 h-3.5" />
              Export JSON
            </Button>
            <Button
              variant="primary"
              size="sm"
              disabled={liveBusy}
              onClick={() =>
                apiToken &&
                void loadGraph(apiToken, { incidentId: isolatedIncidentId, alerts: includeAlerts })
              }
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </Button>
          </div>
        }
      />

      {/* Investigation Summary Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2 font-mono">
        <div className="border border-vg-border bg-[#040d0c] px-3 py-2">
          <div className="text-[9.5px] uppercase text-vg-text-dim">Entities</div>
          <div className="text-[15px] font-semibold text-vg-text tabular-nums">
            {insights.totalEntities}
          </div>
        </div>
        <div className="border border-vg-border bg-[#040d0c] px-3 py-2">
          <div className="text-[9.5px] uppercase text-vg-text-dim">Relationships</div>
          <div className="text-[15px] font-semibold text-vg-text tabular-nums">
            {insights.totalRelationships}
          </div>
        </div>
        <div className="border border-vg-border bg-[#040d0c] px-3 py-2">
          <div className="text-[9.5px] uppercase text-vg-text-dim">Critical / High</div>
          <div className="text-[15px] font-semibold text-[#f87171] tabular-nums">
            {insights.criticalEntities} / {insights.highRiskEntities}
          </div>
        </div>
        <div className="border border-vg-border bg-[#040d0c] px-3 py-2">
          <div className="text-[9.5px] uppercase text-vg-text-dim">Components</div>
          <div className="text-[15px] font-semibold text-[#5eead4] tabular-nums">
            {insights.connectedComponents}
          </div>
        </div>
        <div className="border border-vg-border bg-[#040d0c] px-3 py-2">
          <div className="text-[9.5px] uppercase text-vg-text-dim">Most Connected</div>
          <div className="text-[12px] font-semibold text-vg-text truncate mt-0.5">
            {insights.mostConnectedEntity ? insights.mostConnectedEntity.label : 'None'}
          </div>
        </div>
        <div className="border border-vg-border bg-[#040d0c] px-3 py-2">
          <div className="text-[9.5px] uppercase text-vg-text-dim">Attack Path</div>
          <div className="text-[12px] font-semibold text-[#fbbf24] truncate mt-0.5">
            {attackPath?.found
              ? `${attackPath.steps.length} hops traced`
              : attackPathMode
                ? 'Select src & dst'
                : 'Inactive'}
          </div>
        </div>
      </div>

      {/* Investigation Toolbar */}
      <div className="border border-vg-border bg-[#040d0c] p-2.5 space-y-2">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2">
          <Select
            aria-label="Incident scope selector"
            value={isolatedIncidentId}
            onChange={(e) => {
              const id = e.target.value;
              setIsolatedIncidentId(id);
              if (apiToken) {
                void loadGraph(apiToken, { incidentId: id, alerts: includeAlerts });
              }
            }}
          >
            <option value="">All Workspace Evidence</option>
            {liveIncidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                {inc.incident_code} · {inc.severity.toUpperCase()}
              </option>
            ))}
          </Select>

          <Select
            aria-label="Filter by risk level"
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value as 'all' | BackendGraphRisk)}
          >
            <option value="all">All Risk Levels</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="normal">Normal</option>
            <option value="unknown">Unknown</option>
          </Select>

          <Select
            aria-label="Filter by entity category"
            value={categoryFilter}
            onChange={(e) =>
              setCategoryFilter(e.target.value as 'all' | BackendGraphNodeCategory)
            }
          >
            <option value="all">All Entity Categories</option>
            {(Object.keys(CATEGORY_LABELS) as BackendGraphNodeCategory[]).map((cat) => (
              <option key={cat} value={cat}>
                {CATEGORY_LABELS[cat]}
              </option>
            ))}
          </Select>

          <Select
            aria-label="Filter by relationship type"
            value={edgeTypeFilter}
            onChange={(e) => setEdgeTypeFilter(e.target.value)}
          >
            {EDGE_TYPE_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </Select>

          <Select
            aria-label="Select graph layout"
            value={layoutMode}
            onChange={(e) => {
              setLayoutMode(e.target.value as GraphLayoutMode);
              setManualPositions({});
            }}
          >
            {LAYOUT_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </Select>

          <form
            className="flex gap-1"
            onSubmit={(e) => {
              e.preventDefault();
              handleSearchFocus();
            }}
          >
            <Input
              aria-label="Search graph entities"
              placeholder="Find IP, user, host..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            <Button type="submit" variant="secondary" size="sm" aria-label="Focus search match">
              <Search className="w-3.5 h-3.5" />
            </Button>
          </form>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-1.5 border-t border-vg-border/60">
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => {
                const next = !attackPathMode;
                setAttackPathMode(next);
                if (next) {
                  setInspectorTab('path');
                  setShowInspector(true);
                } else {
                  setPathSourceId('');
                  setPathTargetId('');
                }
              }}
              className={cn(
                'inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono border cursor-pointer',
                attackPathMode
                  ? 'border-[#f87171]/60 bg-[#f87171]/15 text-[#fecaca]'
                  : 'border-vg-border bg-vg-void text-vg-text-muted hover:text-vg-text',
              )}
            >
              <Route className="w-3 h-3" />
              Attack Path Mode
            </button>

            <button
              type="button"
              onClick={() => setIncludeAlerts((prev) => !prev)}
              className={cn(
                'inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono border cursor-pointer',
                includeAlerts
                  ? 'border-[#fbbf24]/50 bg-[#fbbf24]/10 text-[#fde68a]'
                  : 'border-vg-border bg-vg-void text-vg-text-muted hover:text-vg-text',
              )}
            >
              <ShieldAlert className="w-3 h-3" />
              Detections & Incidents
            </button>

            <button
              type="button"
              onClick={() => setShowTimeline((v) => !v)}
              className={cn(
                'inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono border cursor-pointer',
                showTimeline
                  ? 'border-[#2dd4bf]/50 bg-[#0b2321] text-[#5eead4]'
                  : 'border-vg-border bg-vg-void text-vg-text-muted hover:text-vg-text',
              )}
            >
              <Clock className="w-3 h-3" />
              Timeline
            </button>

            <button
              type="button"
              onClick={() => setShowInspector((v) => !v)}
              className={cn(
                'inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono border cursor-pointer',
                showInspector
                  ? 'border-[#2dd4bf]/50 bg-[#0b2321] text-[#5eead4]'
                  : 'border-vg-border bg-vg-void text-vg-text-muted hover:text-vg-text',
              )}
            >
              {showInspector ? (
                <PanelRightClose className="w-3 h-3" />
              ) : (
                <PanelRightOpen className="w-3 h-3" />
              )}
              Inspector
            </button>
          </div>

          {/* Expandable / Collapsible Category Group Chips */}
          {distinctCategoriesInGraph.length > 0 && (
            <div className="flex flex-wrap items-center gap-1 text-[10px] font-mono">
              <span className="inline-flex items-center gap-1 text-vg-text-dim mr-1">
                <Layers className="w-3 h-3" />
                Groups:
              </span>
              {distinctCategoriesInGraph.map((cat) => {
                const collapsed = collapsedCategories.has(cat);
                return (
                  <button
                    key={cat}
                    type="button"
                    onClick={() =>
                      setCollapsedCategories((prev) => {
                        const next = new Set(prev);
                        if (next.has(cat)) next.delete(cat);
                        else next.add(cat);
                        return next;
                      })
                    }
                    className={cn(
                      'px-2 py-0.5 border cursor-pointer',
                      collapsed
                        ? 'border-[#fbbf24]/50 bg-[#fbbf24]/15 text-[#fde68a]'
                        : 'border-vg-border bg-vg-void text-vg-text-muted hover:text-vg-text',
                    )}
                    title={collapsed ? `Expand ${CATEGORY_LABELS[cat]} group` : `Collapse ${CATEGORY_LABELS[cat]} group`}
                  >
                    {collapsed ? '+ ' : '− '}
                    {CATEGORY_LABELS[cat]}
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {liveError && (
        <div className="px-3 py-2 border border-vg-red/50 bg-vg-red/10 text-[12px] font-mono text-vg-red">
          {liveError}
        </div>
      )}
      {notice && (
        <div className="px-3 py-2 border border-[#2dd4bf]/40 bg-[#071f1d] text-[11.5px] font-mono text-[#5eead4]">
          {notice}
        </div>
      )}

      {/* Main Canvas + Structured Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-3">
        <div
          className={cn(
            'relative border border-vg-border bg-[#030909] h-[440px] sm:h-[500px] xl:h-[520px]',
            showInspector ? 'xl:col-span-8' : 'xl:col-span-12',
          )}
        >
          {liveBusy && !liveGraph ? (
            <div className="p-4">
              <TableSkeleton rows={8} />
            </div>
          ) : filteredNodes.length === 0 ? (
            <div className="h-full flex items-center justify-center p-6">
              <EmptyState
                title="No Attack Graph Entities"
                description={
                  activeGraph.nodes.length > 0
                    ? 'Active filters excluded all graph entities. Reset filters to view full workspace topology.'
                    : 'Upload log evidence on Log Ingestion or run Detection & Reconstruction to populate the attack graph.'
                }
              />
            </div>
          ) : (
            <ReactFlow
              nodes={rfNodes}
              edges={rfEdges}
              nodeTypes={NODE_TYPES}
              onNodesChange={handleNodesChange}
              onNodeClick={(_evt, node) => {
                setSelectedNodeId(node.id);
                setSelectedEdgeId(null);
                if (!attackPathMode) {
                  setInspectorTab('inspector');
                } else {
                  if (!pathSourceId) setPathSourceId(node.id);
                  else if (!pathTargetId && node.id !== pathSourceId) setPathTargetId(node.id);
                }
                setShowInspector(true);
              }}
              onNodeDoubleClick={(_evt, flowNode) => {
                const real = filteredNodes.find((n) => n.id === flowNode.id);
                if (real) {
                  if (real.metadata?.is_group === 'true' && real.metadata.group_category) {
                    setCollapsedCategories((prev) => {
                      const next = new Set(prev);
                      next.delete(real.metadata.group_category as BackendGraphNodeCategory);
                      return next;
                    });
                  } else {
                    void expandNeighbors(real);
                  }
                }
              }}
              onEdgeClick={(_evt, edge) => {
                setSelectedEdgeId(edge.id);
                setSelectedNodeId(null);
                setInspectorTab('inspector');
                setShowInspector(true);
              }}
              onPaneClick={() => {
                setSelectedNodeId(null);
                setSelectedEdgeId(null);
              }}
              fitView
              minZoom={0.2}
              maxZoom={2.2}
              proOptions={{ hideAttribution: true }}
            >
              <Background
                variant={BackgroundVariant.Dots}
                gap={24}
                size={1.2}
                color="rgba(45, 212, 191, 0.14)"
              />
              <Controls className="!bg-[#051110] !border-vg-border !text-vg-text" />
              <MiniMap
                className="!bg-[#040c0c] !border-vg-border hidden sm:block"
                nodeColor={(n) =>
                  RISK_COLORS[(n.data as VaultAttackNode['data'])?.risk] ?? '#2dd4bf'
                }
                maskColor="rgba(3, 9, 9, 0.8)"
              />
            </ReactFlow>
          )}
        </div>

        {showInspector && (
          <div className="xl:col-span-4 min-w-0">
            <GraphInspectorPanel
              activeTab={inspectorTab}
              onTabChange={setInspectorTab}
              allNodes={filteredNodes}
              allEdges={filteredEdges}
              selectedNode={selectedNode}
              selectedEdge={selectedEdge}
              pathSourceId={pathSourceId}
              pathTargetId={pathTargetId}
              attackPath={attackPath}
              insights={insights}
              expandingNodeId={expandingNodeId}
              onPathSourceChange={(id) => {
                setPathSourceId(id);
                if (id) setAttackPathMode(true);
              }}
              onPathTargetChange={(id) => {
                setPathTargetId(id);
                if (id) setAttackPathMode(true);
              }}
              onClearPath={() => {
                setPathSourceId('');
                setPathTargetId('');
              }}
              onSelectNode={(id) => {
                if (id) focusCanvasOnNode(id);
                else setSelectedNodeId(null);
              }}
              onSelectEdge={(id) => {
                setSelectedEdgeId(id);
                if (id) {
                  setSelectedNodeId(null);
                  setInspectorTab('inspector');
                }
              }}
              onExpandNeighbors={(node) => void expandNeighbors(node)}
              onUncollapseGroup={(cat) =>
                setCollapsedCategories((prev) => {
                  const next = new Set(prev);
                  next.delete(cat);
                  return next;
                })
              }
            />
          </div>
        )}
      </div>

      {showTimeline && (
        <GraphTimelineBar
          events={filteredTimeline}
          activeMode={timelineActiveMode}
          playing={timelinePlaying}
          cursor={timelineCursor}
          speed={timelineSpeed}
          eventTypeFilter={timelineEventType}
          severityFilter={timelineSeverity}
          availableTypes={availableTimelineTypes}
          onTogglePlay={() => {
            if (!timelineActiveMode) {
              setTimelineActiveMode(true);
              setTimelineCursor(0);
              setTimelinePlaying(true);
            } else {
              if (!timelinePlaying && timelineCursor >= filteredTimeline.length - 1) {
                setTimelineCursor(0);
              }
              setTimelinePlaying((p) => !p);
            }
          }}
          onCursorChange={(idx) => {
            setTimelineActiveMode(true);
            setTimelinePlaying(false);
            setTimelineCursor(idx);
          }}
          onSpeedChange={setTimelineSpeed}
          onEventTypeChange={(val) => {
            setTimelineEventType(val);
            setTimelineCursor(0);
          }}
          onSeverityChange={(val) => {
            setTimelineSeverity(val);
            setTimelineCursor(0);
          }}
          onResetTimeline={() => {
            setTimelinePlaying(false);
            setTimelineActiveMode(false);
            setTimelineCursor(0);
          }}
          onSelectNode={focusCanvasOnNode}
        />
      )}
    </div>
  );
}

export function GraphPage() {
  return (
    <ReactFlowProvider>
      <GraphWorkspaceInner />
    </ReactFlowProvider>
  );
}
