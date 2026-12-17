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
import { EmptyState } from '@/components/feedback/Feedback';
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

/** Synthetic preview matching backend/sample_logs/attack_graph_demo.json strictly */
const DEMO_PREVIEW_GRAPH: BackendGraphResponse = {
  nodes: [
    {
      id: 'ip-ext-77',
      label: '198.51.100.77',
      sublabel: 'External IP · RFC 5737',
      node_type: 'ip_address',
      risk: 'high',
      event_count: 6,
      first_seen: '2026-12-16T03:00:05Z',
      last_seen: '2026-12-16T03:01:02Z',
      centrality_score: 0.14,
      metadata: { scope: 'External IP', ip: '198.51.100.77' },
      supporting_events: [
        {
          event_id: 'DEMO-EVT-001',
          timestamp: '2026-12-16T03:00:05Z',
          event_type: 'authentication',
          action: 'ssh_login',
          severity: 'medium',
          status: 'failure',
          evidence_reference: 'attack_graph_demo.json:line 1',
          detection_rule: 'DET-AUTH-BRUTE-001',
          raw_log: '{"src":"198.51.100.77","user":"k.verma_svc","status":"failure","session_id":"sess-demo-01"}',
        },
        {
          event_id: 'DEMO-EVT-006',
          timestamp: '2026-12-16T03:01:02Z',
          event_type: 'authentication',
          action: 'ssh_login',
          severity: 'high',
          status: 'success',
          evidence_reference: 'attack_graph_demo.json:line 6',
          detection_rule: 'DET-AUTH-BRUTE-001',
          raw_log: '{"src":"198.51.100.77","user":"k.verma_svc","status":"success","session_id":"sess-demo-01"}',
        },
      ],
    },
    {
      id: 'usr-kverma',
      label: 'k.verma_svc',
      sublabel: 'Identity / Account',
      node_type: 'user_account',
      risk: 'critical',
      event_count: 10,
      first_seen: '2026-12-16T03:00:05Z',
      last_seen: '2026-12-16T03:05:22Z',
      centrality_score: 0.57,
      metadata: { account: 'k.verma_svc', session: 'sess-demo-01' },
      supporting_events: [
        {
          event_id: 'DEMO-EVT-008',
          timestamp: '2026-12-16T03:03:09Z',
          event_type: 'web_server',
          action: 'http_get',
          severity: 'critical',
          status: 'success',
          evidence_reference: 'attack_graph_demo.json:line 8',
          detection_rule: 'DET-DATA-ANOM-005',
          raw_log: '{"user":"k.verma_svc","http_path":"/api/v1/export/payroll_archive","bytes_out":157286400}',
        },
      ],
    },
    {
      id: 'srv-app01',
      label: 'app-srv-01',
      sublabel: 'Server Host',
      node_type: 'server',
      risk: 'critical',
      event_count: 8,
      first_seen: '2026-12-16T03:00:05Z',
      last_seen: '2026-12-16T03:04:01Z',
      centrality_score: 0.43,
      metadata: { hostname: 'app-srv-01', protocol: 'SSH/TCP' },
      supporting_events: [
        {
          event_id: 'DEMO-EVT-009',
          timestamp: '2026-12-16T03:04:01Z',
          event_type: 'linux_system',
          action: 'sudo_modify_cron',
          severity: 'critical',
          status: 'success',
          evidence_reference: 'attack_graph_demo.json:line 9',
          detection_rule: 'DET-PRIV-ESC-003',
          raw_log: '{"host":"app-srv-01","action":"sudo_modify_cron","resource":"/etc/cron.d/sync"}',
        },
      ],
    },
    {
      id: 'db-prod02',
      label: 'prod-db-02',
      sublabel: 'Database Host',
      node_type: 'database',
      risk: 'critical',
      event_count: 3,
      first_seen: '2026-12-16T03:02:14Z',
      last_seen: '2026-12-16T03:05:22Z',
      centrality_score: 0.43,
      metadata: { ip: '10.14.8.10', port: '5432' },
      supporting_events: [
        {
          event_id: 'DEMO-EVT-007',
          timestamp: '2026-12-16T03:02:14Z',
          event_type: 'network_firewall',
          action: 'allow',
          severity: 'high',
          status: 'success',
          evidence_reference: 'attack_graph_demo.json:line 7',
          detection_rule: null,
          raw_log: '{"src":"10.14.3.22","dst":"10.14.8.10","dst_port":5432,"protocol":"TCP"}',
        },
      ],
    },
    {
      id: 'res-payroll',
      label: '/api/v1/export/payroll_archive',
      sublabel: 'Sensitive Resource',
      node_type: 'protected_resource',
      risk: 'critical',
      event_count: 1,
      first_seen: '2026-12-16T03:03:09Z',
      last_seen: '2026-12-16T03:03:09Z',
      centrality_score: 0.14,
      metadata: { method: 'GET', bytes_out: '150 MB' },
      supporting_events: [
        {
          event_id: 'DEMO-EVT-008',
          timestamp: '2026-12-16T03:03:09Z',
          event_type: 'web_server',
          action: 'http_get',
          severity: 'critical',
          status: 'success',
          evidence_reference: 'attack_graph_demo.json:line 8',
          detection_rule: 'DET-DATA-ANOM-005',
          raw_log: '{"http_path":"/api/v1/export/payroll_archive","status":200,"bytes_out":157286400}',
        },
      ],
    },
    {
      id: 'res-cron',
      label: '/etc/cron.d/sync',
      sublabel: 'Sensitive Resource',
      node_type: 'protected_resource',
      risk: 'critical',
      event_count: 1,
      first_seen: '2026-12-16T03:04:01Z',
      last_seen: '2026-12-16T03:04:01Z',
      centrality_score: 0.14,
      metadata: { process: 'sudo', action: 'sudo_modify_cron' },
      supporting_events: [
        {
          event_id: 'DEMO-EVT-009',
          timestamp: '2026-12-16T03:04:01Z',
          event_type: 'linux_system',
          action: 'sudo_modify_cron',
          severity: 'critical',
          status: 'success',
          evidence_reference: 'attack_graph_demo.json:line 9',
          detection_rule: 'DET-PRIV-ESC-003',
          raw_log: '{"resource":"/etc/cron.d/sync","action":"sudo_modify_cron","status":"success"}',
        },
      ],
    },
    {
      id: 'ip-ext-210',
      label: '203.0.113.210',
      sublabel: 'External Destination',
      node_type: 'ip_address',
      risk: 'critical',
      event_count: 1,
      first_seen: '2026-12-16T03:05:22Z',
      last_seen: '2026-12-16T03:05:22Z',
      centrality_score: 0.14,
      metadata: { scope: 'External Destination', port: '443', bytes_out: '640 MB' },
      supporting_events: [
        {
          event_id: 'DEMO-EVT-010',
          timestamp: '2026-12-16T03:05:22Z',
          event_type: 'network_firewall',
          action: 'allow',
          severity: 'critical',
          status: 'success',
          evidence_reference: 'attack_graph_demo.json:line 10',
          detection_rule: 'DET-NET-ANOM-006',
          raw_log: '{"src":"10.14.8.10","dst":"203.0.113.210","port":443,"bytes_out":671088640}',
        },
      ],
    },
    {
      id: 'end-wk15',
      label: 'workstation-15',
      sublabel: 'Endpoint Host',
      node_type: 'endpoint',
      risk: 'normal',
      event_count: 1,
      first_seen: '2026-12-16T03:06:00Z',
      last_seen: '2026-12-16T03:06:00Z',
      centrality_score: 0.14,
      metadata: { user: 'svc_monitor', path: '/health' },
      supporting_events: [
        {
          event_id: 'DEMO-EVT-011',
          timestamp: '2026-12-16T03:06:00Z',
          event_type: 'web_server',
          action: 'http_get',
          severity: 'low',
          status: 'success',
          evidence_reference: 'attack_graph_demo.json:line 11',
          detection_rule: null,
          raw_log: '{"host":"workstation-15","http_path":"/health","status":200}',
        },
      ],
    },
    {
      id: 'srv-unk',
      label: 'unverified-relay',
      sublabel: 'Unverified Host',
      node_type: 'server',
      risk: 'unknown',
      event_count: 1,
      first_seen: '2026-12-16T03:07:10Z',
      last_seen: '2026-12-16T03:07:10Z',
      centrality_score: 0.0,
      metadata: { attribution: 'Missing IP and username' },
      supporting_events: [
        {
          event_id: 'DEMO-EVT-012',
          timestamp: '2026-12-16T03:07:10Z',
          event_type: 'linux_system',
          action: 'daemon_notice',
          severity: 'low',
          status: 'unknown',
          evidence_reference: 'attack_graph_demo.json:line 12',
          detection_rule: null,
          raw_log: '{"hostname":"unverified-relay","action":"daemon_notice","status":"unknown"}',
        },
      ],
    },
  ],
  edges: [
    {
      id: 'de-1',
      source: 'ip-ext-77',
      target: 'usr-kverma',
      edge_type: 'login_from',
      label: 'login from (×6)',
      risk: 'high',
      weight: 6,
      bytes_transferred: 0,
      first_seen: '2026-12-16T03:00:05Z',
      last_seen: '2026-12-16T03:01:02Z',
      is_uncertain: false,
      evidence_event_ids: ['DEMO-EVT-001', 'DEMO-EVT-006'],
    },
    {
      id: 'de-2',
      source: 'usr-kverma',
      target: 'srv-app01',
      edge_type: 'connected_to',
      label: 'connected to (×6)',
      risk: 'high',
      weight: 6,
      bytes_transferred: 0,
      first_seen: '2026-12-16T03:00:05Z',
      last_seen: '2026-12-16T03:01:02Z',
      is_uncertain: false,
      evidence_event_ids: ['DEMO-EVT-006'],
    },
    {
      id: 'de-3',
      source: 'srv-app01',
      target: 'db-prod02',
      edge_type: 'connected_to',
      label: 'connected to (:5432)',
      risk: 'high',
      weight: 1,
      bytes_transferred: 0,
      first_seen: '2026-12-16T03:02:14Z',
      last_seen: '2026-12-16T03:02:14Z',
      is_uncertain: false,
      evidence_event_ids: ['DEMO-EVT-007'],
    },
    {
      id: 'de-4',
      source: 'usr-kverma',
      target: 'res-payroll',
      edge_type: 'accessed',
      label: 'accessed (150 MB)',
      risk: 'critical',
      weight: 1,
      bytes_transferred: 157286400,
      first_seen: '2026-12-16T03:03:09Z',
      last_seen: '2026-12-16T03:03:09Z',
      is_uncertain: false,
      evidence_event_ids: ['DEMO-EVT-008'],
    },
    {
      id: 'de-5',
      source: 'usr-kverma',
      target: 'res-cron',
      edge_type: 'modified',
      label: 'modified (sudo)',
      risk: 'critical',
      weight: 1,
      bytes_transferred: 0,
      first_seen: '2026-12-16T03:04:01Z',
      last_seen: '2026-12-16T03:04:01Z',
      is_uncertain: false,
      evidence_event_ids: ['DEMO-EVT-009'],
    },
    {
      id: 'de-6',
      source: 'db-prod02',
      target: 'ip-ext-210',
      edge_type: 'transferred_data_to',
      label: 'transferred data to (640 MB)',
      risk: 'critical',
      weight: 1,
      bytes_transferred: 671088640,
      first_seen: '2026-12-16T03:05:22Z',
      last_seen: '2026-12-16T03:05:22Z',
      is_uncertain: false,
      evidence_event_ids: ['DEMO-EVT-010'],
    },
    {
      id: 'de-7',
      source: 'srv-app01',
      target: 'db-prod02',
      edge_type: 'related_security_event',
      label: 'related security event',
      risk: 'normal',
      weight: 1,
      bytes_transferred: 0,
      first_seen: '2026-12-16T03:02:14Z',
      last_seen: '2026-12-16T03:03:09Z',
      is_uncertain: true,
      evidence_event_ids: ['DEMO-EVT-007', 'DEMO-EVT-008'],
    },
  ],
  affected_infrastructure: {
    servers: ['app-srv-01', 'unverified-relay'],
    databases: ['prod-db-02'],
    endpoints: ['workstation-15'],
    protected_resources: ['/api/v1/export/payroll_archive', '/etc/cron.d/sync'],
    users: ['k.verma_svc'],
    ips: ['198.51.100.77', '203.0.113.210'],
  },
  metrics: {
    networkx_enabled: true,
    node_count: 9,
    edge_count: 7,
    raw_events_processed: 12,
    connected_components: 3,
    density: 0.0972,
    top_choke_points: [
      { id: 'usr-kverma', label: 'k.verma_svc', type: 'user_account', centrality: 0.57 },
      { id: 'srv-app01', label: 'app-srv-01', type: 'server', centrality: 0.43 },
      { id: 'db-prod02', label: 'prod-db-02', type: 'database', centrality: 0.43 },
    ],
    longest_attack_path: ['198.51.100.77', 'k.verma_svc', 'app-srv-01', 'prod-db-02', '203.0.113.210'],
  },
  truncated: false,
  export_sha256: 'preview-synthetic-attack-graph-demo',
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
  const sessionMode = useVaultStore((s) => s.sessionMode);
  const apiToken = useVaultStore((s) => s.apiToken);
  const isLive = sessionMode === 'live' && Boolean(apiToken);

  const [direction, setDirection] = useState<'LR' | 'TB'>('LR');
  const [riskFilter, setRiskFilter] = useState<'all' | BackendGraphRisk>('all');
  const [searchTerm, setSearchTerm] = useState('');
  const [showDetails, setShowDetails] = useState(false);
  const [enabledTypes, setEnabledTypes] = useState<Set<BackendGraphNodeType>>(
    () => new Set(NODE_LAYER_OPTIONS.map((o) => o.key)),
  );
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>('usr-kverma');
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);

  // Live backend state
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
          : 'Failed to load live graph data.',
      );
    } finally {
      setLiveBusy(false);
    }
  }, []);

  useEffect(() => {
    if (!isLive || !apiToken) {
      setLiveIncidents([]);
      setLiveGraph(null);
      setSelectedNodeId('usr-kverma');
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
  }, [isLive, apiToken, searchParams, loadLiveGraph]);

  const activeGraph: BackendGraphResponse =
    !isLive ? DEMO_PREVIEW_GRAPH : liveGraph ?? {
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
    const modeLabel = isLive ? 'live' : 'demo';
    const payload = {
      mode: modeLabel,
      disclaimer:
        !isLive
          ? 'SYNTHETIC DEMO PREVIEW matching backend/sample_logs/attack_graph_demo.json'
          : 'LIVE CORRELATED BACKEND GRAPH EXPORT',
      exported_at: new Date().toISOString(),
      ...activeGraph,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vaultguard_attack_graph_${modeLabel}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      <PageHeader
        eyebrow={isLive ? 'Live Entity Graph' : 'Preview Graph'}
        title="Attack Graph"
        description="Interactive entity links supported directly by correlated source events."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {isLive && apiToken && (
              <Select
                value={isolatedIncidentId}
                onChange={(e) => {
                  const val = e.target.value;
                  setIsolatedIncidentId(val);
                  void loadLiveGraph(apiToken, {
                    incidentId: val,
                    sev: severityQuery,
                    from: dateFrom,
                    to: dateTo,
                  });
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
            )}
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
            <Button variant="secondary" size="sm" onClick={handleExportJson}>
              <Download className="w-3.5 h-3.5" />
              Export
            </Button>
          </div>
        }
      />

      {isLive && liveError && (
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
              subtitle="Entities observed directly in source events"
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
              title="NetworkX Analytics"
              subtitle={activeGraph.metrics.networkx_enabled ? 'Centrality active' : 'Core aggregation'}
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
              {isLive && apiToken && (
                <>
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
                    disabled={liveBusy}
                    onClick={() =>
                      void loadLiveGraph(apiToken, {
                        incidentId: isolatedIncidentId,
                        sev: severityQuery,
                        from: dateFrom,
                        to: dateTo,
                      })
                    }
                  >
                    <RefreshCw className={cn('w-3 h-3', liveBusy && 'animate-spin')} />
                    Apply
                  </Button>
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Main Graph + Supporting Evidence Panel immediately above the fold */}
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
          {nodes.length === 0 ? (
            <div className="p-6 h-full flex items-center justify-center">
              <EmptyState
                title="No graph entities match current filters"
                description="Reset risk/layer filters or ingest & correlate security logs in Live API mode."
              />
            </div>
          ) : (
            <div className="w-full h-full">
              <ReactFlow
                key={`${isLive ? 'live' : 'demo'}-${direction}-${nodes.length}-${edges.length}-${riskFilter}-${searchTerm}`}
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
                to view exact backing log records and NetworkX centrality metrics.
              </div>
            )}
          </div>
        </Panel>
      </div>
    </div>
  );
}
