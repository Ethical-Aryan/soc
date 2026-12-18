import dagre from '@dagrejs/dagre';
import { MarkerType, Position, type Edge } from '@xyflow/react';
import type {
  BackendGraphEdge,
  BackendGraphNode,
  BackendGraphNodeCategory,
  BackendGraphResponse,
  BackendGraphRisk,
  BackendGraphTimelineEvent,
} from '@/api/client';
import type { VaultAttackNode } from './AttackNodeCard';
import {
  CATEGORY_LABELS,
  RISK_COLORS,
  type AttackPathResult,
  type AttackPathStep,
  type GraphFilterState,
  type GraphIntelligenceSummary,
  type GraphLayoutMode,
  type GraphObservation,
} from './graphTypes';

const RISK_ORDER: Record<BackendGraphRisk, number> = {
  unknown: 0,
  normal: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const NODE_W = 192;
const NODE_H = 74;

export function resolveNodeCategory(node: BackendGraphNode): BackendGraphNodeCategory {
  if (node.category) return node.category;
  if (node.node_type === 'ip_address') {
    const sub = node.sublabel.toLowerCase();
    return sub.includes('internal') ? 'internal_ip' : 'external_ip';
  }
  if (node.node_type === 'user_account') {
    const low = node.label.toLowerCase();
    if (/(root|admin|svc|system|sudo|adm_|priv)/.test(low)) return 'privileged_account';
    return 'user_account';
  }
  if (node.node_type === 'endpoint') {
    return /(workstation|laptop|desktop|client-)/.test(node.label.toLowerCase())
      ? 'workstation'
      : 'network_service';
  }
  if (node.node_type === 'database') return 'network_service';
  if (node.node_type === 'protected_resource') return 'sensitive_resource';
  if (node.node_type === 'detection') return 'detection';
  if (node.node_type === 'incident') return 'incident';
  return 'server';
}

export function maxRisk(a: BackendGraphRisk, b: BackendGraphRisk): BackendGraphRisk {
  return RISK_ORDER[a] >= RISK_ORDER[b] ? a : b;
}

/** Merge newly loaded 1-hop neighborhood data into existing canvas graph without duplicates. */
export function mergeGraphNeighborhood(
  existingNodes: BackendGraphNode[],
  existingEdges: BackendGraphEdge[],
  existingTimeline: BackendGraphTimelineEvent[],
  incoming: Pick<BackendGraphResponse, 'nodes' | 'edges' | 'timeline_events'>,
): {
  nodes: BackendGraphNode[];
  edges: BackendGraphEdge[];
  timeline: BackendGraphTimelineEvent[];
  addedNodeCount: number;
} {
  const nodeMap = new Map(existingNodes.map((n) => [n.id, n]));
  let addedNodeCount = 0;

  for (const incNode of incoming.nodes) {
    const cur = nodeMap.get(incNode.id);
    if (!cur) {
      nodeMap.set(incNode.id, incNode);
      addedNodeCount += 1;
    } else {
      const seenEv = new Set(cur.supporting_events.map((e) => e.event_id));
      const mergedEvents = [...cur.supporting_events];
      for (const se of incNode.supporting_events) {
        if (!seenEv.has(se.event_id)) {
          mergedEvents.push(se);
          seenEv.add(se.event_id);
        }
      }
      nodeMap.set(incNode.id, {
        ...cur,
        risk: maxRisk(cur.risk, incNode.risk),
        event_count: Math.max(cur.event_count, incNode.event_count),
        first_seen: cur.first_seen < incNode.first_seen ? cur.first_seen : incNode.first_seen,
        last_seen: cur.last_seen > incNode.last_seen ? cur.last_seen : incNode.last_seen,
        supporting_events: mergedEvents.slice(0, 16),
      });
    }
  }

  const edgeMap = new Map(existingEdges.map((e) => [e.id, e]));
  for (const incEdge of incoming.edges) {
    if (!edgeMap.has(incEdge.id)) {
      edgeMap.set(incEdge.id, incEdge);
    }
  }

  const tlMap = new Map(existingTimeline.map((t) => [t.event_id, t]));
  for (const item of incoming.timeline_events ?? []) {
    if (!tlMap.has(item.event_id)) {
      tlMap.set(item.event_id, item);
    }
  }

  const timeline = Array.from(tlMap.values()).sort((a, b) =>
    a.timestamp.localeCompare(b.timestamp),
  );

  return {
    nodes: Array.from(nodeMap.values()),
    edges: Array.from(edgeMap.values()),
    timeline,
    addedNodeCount,
  };
}

/** Apply toolbar filters and optional category group collapsing cleanly. */
export function buildFilteredAndGroupedGraph(
  rawNodes: BackendGraphNode[],
  rawEdges: BackendGraphEdge[],
  filters: GraphFilterState,
  collapsedCategories: Set<BackendGraphNodeCategory>,
): { nodes: BackendGraphNode[]; edges: BackendGraphEdge[] } {
  const q = filters.searchQuery.trim().toLowerCase();

  let nodes = rawNodes.filter((n) => {
    if (filters.risk !== 'all' && n.risk !== filters.risk) return false;
    const cat = resolveNodeCategory(n);
    if (filters.category !== 'all' && cat !== filters.category) return false;
    if (q) {
      const hay = `${n.label} ${n.sublabel} ${cat} ${n.node_type}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const keptIds = new Set(nodes.map((n) => n.id));
  let edges = rawEdges.filter((e) => {
    if (!keptIds.has(e.source) || !keptIds.has(e.target)) return false;
    if (filters.edgeType !== 'all' && e.edge_type !== filters.edgeType) return false;
    return true;
  });

  if (filters.edgeType !== 'all') {
    const activeNodeIds = new Set<string>();
    for (const e of edges) {
      activeNodeIds.add(e.source);
      activeNodeIds.add(e.target);
    }
    nodes = nodes.filter((n) => activeNodeIds.has(n.id));
  }

  if (collapsedCategories.size === 0) {
    return { nodes, edges };
  }

  const groupMembers = new Map<BackendGraphNodeCategory, BackendGraphNode[]>();
  const keptUncollapsed: BackendGraphNode[] = [];
  const nodeRedirect = new Map<string, string>();

  for (const n of nodes) {
    const cat = resolveNodeCategory(n);
    if (collapsedCategories.has(cat)) {
      const arr = groupMembers.get(cat) ?? [];
      arr.push(n);
      groupMembers.set(cat, arr);
      nodeRedirect.set(n.id, `grp-${cat}`);
    } else {
      keptUncollapsed.push(n);
      nodeRedirect.set(n.id, n.id);
    }
  }

  const groupedNodes: BackendGraphNode[] = [...keptUncollapsed];
  for (const [cat, members] of groupMembers.entries()) {
    if (members.length === 1) {
      keptUncollapsed.push(members[0]);
      nodeRedirect.set(members[0].id, members[0].id);
      continue;
    }
    let aggRisk: BackendGraphRisk = 'unknown';
    let firstSeen = members[0].first_seen;
    let lastSeen = members[0].last_seen;
    let totalEvents = 0;
    for (const m of members) {
      aggRisk = maxRisk(aggRisk, m.risk);
      if (m.first_seen < firstSeen) firstSeen = m.first_seen;
      if (m.last_seen > lastSeen) lastSeen = m.last_seen;
      totalEvents += m.event_count;
    }
    groupedNodes.push({
      id: `grp-${cat}`,
      label: `${CATEGORY_LABELS[cat]} (${members.length})`,
      sublabel: 'Collapsed group · click Expand',
      node_type: members[0].node_type,
      category: cat,
      risk: aggRisk,
      event_count: totalEvents,
      first_seen: firstSeen,
      last_seen: lastSeen,
      centrality_score: Math.max(...members.map((m) => m.centrality_score)),
      metadata: {
        is_group: 'true',
        group_category: cat,
        member_count: String(members.length),
      },
      supporting_events: members.flatMap((m) => m.supporting_events).slice(0, 12),
    });
  }

  const edgeDedup = new Map<string, BackendGraphEdge>();
  for (const e of edges) {
    const s = nodeRedirect.get(e.source) ?? e.source;
    const t = nodeRedirect.get(e.target) ?? e.target;
    if (s === t) continue;
    const k = `${s}|${t}|${e.edge_type}`;
    const existing = edgeDedup.get(k);
    if (!existing) {
      edgeDedup.set(k, { ...e, id: `ge-${k}`, source: s, target: t });
    } else {
      edgeDedup.set(k, {
        ...existing,
        weight: existing.weight + e.weight,
        bytes_transferred: existing.bytes_transferred + e.bytes_transferred,
        risk: maxRisk(existing.risk, e.risk),
        label: `${existing.edge_type.replace(/_/g, ' ')} (×${existing.weight + e.weight})`,
      });
    }
  }

  return { nodes: groupedNodes, edges: Array.from(edgeDedup.values()) };
}

/** Deterministic, memoizable graph layouts supporting up to 1,000+ nodes without browser stalls. */
export function computeGraphPositions(
  nodes: BackendGraphNode[],
  edges: BackendGraphEdge[],
  layout: GraphLayoutMode,
): Map<string, { x: number; y: number }> {
  const positions = new Map<string, { x: number; y: number }>();
  if (nodes.length === 0) return positions;

  if (layout === 'dagre_lr' || layout === 'dagre_tb') {
    const rankdir = layout === 'dagre_lr' ? 'LR' : 'TB';
    const g = new dagre.graphlib.Graph().setDefaultEdgeLabel(() => ({}));
    g.setGraph({
      rankdir,
      nodesep: layout === 'dagre_lr' ? 42 : 52,
      ranksep: layout === 'dagre_lr' ? 120 : 96,
      marginx: 32,
      marginy: 32,
    });
    for (const n of nodes) {
      g.setNode(n.id, { width: NODE_W, height: NODE_H });
    }
    for (const e of edges) {
      g.setEdge(e.source, e.target);
    }
    dagre.layout(g);
    for (const n of nodes) {
      const pos = g.node(n.id);
      positions.set(n.id, { x: (pos?.x ?? 0) - NODE_W / 2, y: (pos?.y ?? 0) - NODE_H / 2 });
    }
    return positions;
  }

  if (layout === 'hierarchical') {
    const tierOrder: Record<BackendGraphNodeCategory, number> = {
      incident: 0,
      external_ip: 0,
      internal_ip: 1,
      user_account: 1,
      privileged_account: 2,
      workstation: 2,
      server: 3,
      network_service: 4,
      sensitive_resource: 4,
      detection: 5,
    };
    const cols = new Map<number, BackendGraphNode[]>();
    for (const n of nodes) {
      const tier = tierOrder[resolveNodeCategory(n)] ?? 3;
      const bucket = cols.get(tier) ?? [];
      bucket.push(n);
      cols.set(tier, bucket);
    }
    const sortedTiers = Array.from(cols.keys()).sort((a, b) => a - b);
    sortedTiers.forEach((tier, colIdx) => {
      const members = (cols.get(tier) ?? []).sort(
        (a, b) => RISK_ORDER[b.risk] - RISK_ORDER[a.risk] || b.event_count - a.event_count,
      );
      const totalH = members.length * (NODE_H + 34);
      members.forEach((m, rowIdx) => {
        positions.set(m.id, {
          x: 60 + colIdx * 260,
          y: rowIdx * (NODE_H + 34) - totalH / 2 + 280,
        });
      });
    });
    return positions;
  }

  if (layout === 'circular') {
    const ordered = [...nodes].sort(
      (a, b) =>
        resolveNodeCategory(a).localeCompare(resolveNodeCategory(b)) ||
        RISK_ORDER[b.risk] - RISK_ORDER[a.risk],
    );
    const radius = Math.max(240, Math.min(1800, ordered.length * 36));
    const cx = radius + 120;
    const cy = radius + 120;
    ordered.forEach((n, idx) => {
      const angle = (2 * Math.PI * idx) / ordered.length - Math.PI / 2;
      positions.set(n.id, {
        x: Math.round(cx + radius * Math.cos(angle) - NODE_W / 2),
        y: Math.round(cy + radius * Math.sin(angle) - NODE_H / 2),
      });
    });
    return positions;
  }

  // Deterministic bounded spring/force simulation (fast grid-bucketed repulsion up to 1,000+ nodes)
  const count = nodes.length;
  const side = Math.max(480, Math.ceil(Math.sqrt(count) * 230));
  const xs = new Float64Array(count);
  const ys = new Float64Array(count);
  const idxMap = new Map<string, number>();

  nodes.forEach((n, i) => {
    idxMap.set(n.id, i);
    const angle = (i * 2.399963229728653) % (2 * Math.PI);
    const r = side * 0.36 * Math.sqrt((i + 1) / count);
    xs[i] = side / 2 + r * Math.cos(angle);
    ys[i] = side / 2 + r * Math.sin(angle);
  });

  const edgeIdx: Array<[number, number]> = [];
  for (const e of edges) {
    const s = idxMap.get(e.source);
    const t = idxMap.get(e.target);
    if (s !== undefined && t !== undefined) edgeIdx.push([s, t]);
  }

  const iters = count > 300 ? 18 : 34;
  const k = Math.max(190, side / Math.max(2, Math.sqrt(count)));
  const dx = new Float64Array(count);
  const dy = new Float64Array(count);

  for (let step = 0; step < iters; step++) {
    dx.fill(0);
    dy.fill(0);

    if (count <= 220) {
      for (let i = 0; i < count; i++) {
        for (let j = i + 1; j < count; j++) {
          const rx = xs[i] - xs[j] || 0.5;
          const ry = ys[i] - ys[j] || 0.5;
          const dist = Math.hypot(rx, ry) || 1;
          const f = (k * k) / Math.max(dist * dist, 1600);
          const fx = (rx / dist) * f * 0.45;
          const fy = (ry / dist) * f * 0.45;
          dx[i] += fx;
          dy[i] += fy;
          dx[j] -= fx;
          dy[j] -= fy;
        }
      }
    } else {
      // Spatial grid bucket repulsion for large graphs (500–1,000+ nodes) keeps O(N) runtime
      const cellSize = 260;
      const grid = new Map<string, number[]>();
      for (let i = 0; i < count; i++) {
        const cx = Math.floor(xs[i] / cellSize);
        const cy = Math.floor(ys[i] / cellSize);
        const key = `${cx},${cy}`;
        const cell = grid.get(key) ?? [];
        cell.push(i);
        grid.set(key, cell);
      }
      for (const bucket of grid.values()) {
        for (let a = 0; a < bucket.length; a++) {
          const i = bucket[a];
          for (let b = a + 1; b < bucket.length; b++) {
            const j = bucket[b];
            const rx = xs[i] - xs[j] || 1;
            const ry = ys[i] - ys[j] || 1;
            const dist = Math.hypot(rx, ry) || 1;
            const push = Math.min(80, 14000 / Math.max(dist, 24));
            dx[i] += (rx / dist) * push;
            dy[i] += (ry / dist) * push;
            dx[j] -= (rx / dist) * push;
            dy[j] -= (ry / dist) * push;
          }
        }
      }
    }

    for (const [s, t] of edgeIdx) {
      const rx = xs[t] - xs[s];
      const ry = ys[t] - ys[s];
      const dist = Math.hypot(rx, ry) || 1;
      const pull = ((dist - 230) / Math.max(dist, 1)) * 0.25;
      dx[s] += rx * pull;
      dy[s] += ry * pull;
      dx[t] -= rx * pull;
      dy[t] -= ry * pull;
    }

    const temp = Math.max(12, 95 * (1 - step / iters));
    for (let i = 0; i < count; i++) {
      // Gentle gravity toward canvas center
      dx[i] += (side / 2 - xs[i]) * 0.03;
      dy[i] += (side / 2 - ys[i]) * 0.03;
      const disp = Math.hypot(dx[i], dy[i]) || 1;
      const clamped = Math.min(disp, temp);
      xs[i] += (dx[i] / disp) * clamped;
      ys[i] += (dy[i] / disp) * clamped;
    }
  }

  nodes.forEach((n, i) => {
    positions.set(n.id, { x: Math.round(xs[i]), y: Math.round(ys[i]) });
  });
  return positions;
}

/** Find shortest evidenced path from sourceId -> targetId using real graph relationships only. */
export function findAttackPath(
  nodes: BackendGraphNode[],
  edges: BackendGraphEdge[],
  sourceId: string,
  targetId: string,
): AttackPathResult {
  const empty = (reason: string): AttackPathResult => ({
    found: false,
    sourceId,
    targetId,
    steps: [],
    edgeIds: new Set(),
    nodeIds: new Set(),
    accountsInvolved: [],
    privilegeChanges: [],
    sensitiveResources: [],
    supportingEventIds: [],
    reason,
  });

  if (!sourceId || !targetId || sourceId === targetId) {
    return empty('Select two distinct entities (source and target) to trace an attack path.');
  }

  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  if (!nodeMap.has(sourceId) || !nodeMap.has(targetId)) {
    return empty('One or both selected entities are excluded by active filters.');
  }

  const outAdj = new Map<string, BackendGraphEdge[]>();
  const undirAdj = new Map<string, Array<{ next: string; edge: BackendGraphEdge; reversed: boolean }>>();
  for (const e of edges) {
    const o = outAdj.get(e.source) ?? [];
    o.push(e);
    outAdj.set(e.source, o);

    const u1 = undirAdj.get(e.source) ?? [];
    u1.push({ next: e.target, edge: e, reversed: false });
    undirAdj.set(e.source, u1);

    const u2 = undirAdj.get(e.target) ?? [];
    u2.push({ next: e.source, edge: e, reversed: true });
    undirAdj.set(e.target, u2);
  }

  // Prefer directed evidence flow first; fall back to bidirectional shared-relationship chain
  const bfsDirected = (): Array<{ nodeId: string; edge: BackendGraphEdge | null; reversed: boolean }> | null => {
    const visited = new Set<string>([sourceId]);
    const parent = new Map<string, { prev: string; edge: BackendGraphEdge }>();
    const queue = [sourceId];
    while (queue.length > 0) {
      const cur = queue.shift()!;
      if (cur === targetId) {
        const chain: Array<{ nodeId: string; edge: BackendGraphEdge | null; reversed: boolean }> = [];
        let walker: string | undefined = targetId;
        while (walker) {
          const p = parent.get(walker);
          chain.unshift({ nodeId: walker, edge: p?.edge ?? null, reversed: false });
          walker = p?.prev;
        }
        return chain;
      }
      for (const edge of outAdj.get(cur) ?? []) {
        if (!visited.has(edge.target)) {
          visited.add(edge.target);
          parent.set(edge.target, { prev: cur, edge });
          queue.push(edge.target);
        }
      }
    }
    return null;
  };

  const bfsUndirected = (): Array<{ nodeId: string; edge: BackendGraphEdge | null; reversed: boolean }> | null => {
    const visited = new Set<string>([sourceId]);
    const parent = new Map<string, { prev: string; edge: BackendGraphEdge; reversed: boolean }>();
    const queue = [sourceId];
    while (queue.length > 0) {
      const cur = queue.shift()!;
      if (cur === targetId) {
        const chain: Array<{ nodeId: string; edge: BackendGraphEdge | null; reversed: boolean }> = [];
        let walker: string | undefined = targetId;
        while (walker) {
          const p = parent.get(walker);
          chain.unshift({ nodeId: walker, edge: p?.edge ?? null, reversed: p?.reversed ?? false });
          walker = p?.prev;
        }
        return chain;
      }
      for (const hop of undirAdj.get(cur) ?? []) {
        if (!visited.has(hop.next)) {
          visited.add(hop.next);
          parent.set(hop.next, { prev: cur, edge: hop.edge, reversed: hop.reversed });
          queue.push(hop.next);
        }
      }
    }
    return null;
  };

  const chain = bfsDirected() ?? bfsUndirected();
  if (!chain) {
    return empty(
      `No evidenced relationship chain connects "${nodeMap.get(sourceId)?.label}" to "${nodeMap.get(targetId)?.label}".`,
    );
  }

  const steps: AttackPathStep[] = [];
  const edgeIds = new Set<string>();
  const nodeIds = new Set<string>();
  const accountsInvolved: string[] = [];
  const privilegeChanges: string[] = [];
  const sensitiveResources: string[] = [];
  const supportingSet = new Set<string>();

  chain.forEach((hop, idx) => {
    const node = nodeMap.get(hop.nodeId)!;
    const cat = resolveNodeCategory(node);
    nodeIds.add(node.id);
    if (hop.edge) {
      edgeIds.add(hop.edge.id);
      for (const eid of hop.edge.evidence_event_ids) supportingSet.add(eid);
    }
    if (cat === 'user_account' || cat === 'privileged_account') {
      if (!accountsInvolved.includes(node.label)) accountsInvolved.push(node.label);
    }
    if (cat === 'privileged_account' || hop.edge?.edge_type === 'modified') {
      const desc = hop.edge ? `${node.label} (${hop.edge.edge_type})` : node.label;
      if (!privilegeChanges.includes(desc)) privilegeChanges.push(desc);
    }
    if (cat === 'sensitive_resource' || cat === 'network_service') {
      if (!sensitiveResources.includes(node.label)) sensitiveResources.push(node.label);
    }

    let stageRole = 'Intermediate Pivot';
    if (idx === 0) stageRole = 'Entry Point / Source';
    else if (idx === chain.length - 1) stageRole = 'Final Destination';
    else if (cat === 'privileged_account') stageRole = 'Privileged Account';
    else if (cat === 'user_account') stageRole = 'Account Context';
    else if (cat === 'sensitive_resource') stageRole = 'Sensitive Resource Access';

    steps.push({
      node,
      viaEdge: hop.edge,
      reversedEdge: hop.reversed,
      stageRole,
    });
  });

  const hasReversed = steps.some((s) => s.reversedEdge);
  return {
    found: true,
    sourceId,
    targetId,
    steps,
    edgeIds,
    nodeIds,
    accountsInvolved,
    privilegeChanges,
    sensitiveResources,
    supportingEventIds: Array.from(supportingSet),
    reason: hasReversed
      ? 'Connected via correlated relationship chain (includes reverse-direction shared events).'
      : 'Direct evidenced path verified from stored relationships.',
  };
}

/** Derive graph-level intelligence observations strictly from visible nodes & edges. */
export function deriveGraphInsights(
  nodes: BackendGraphNode[],
  edges: BackendGraphEdge[],
): GraphIntelligenceSummary {
  const degreeMap = new Map<string, number>();
  for (const n of nodes) degreeMap.set(n.id, 0);
  for (const e of edges) {
    degreeMap.set(e.source, (degreeMap.get(e.source) ?? 0) + 1);
    degreeMap.set(e.target, (degreeMap.get(e.target) ?? 0) + 1);
  }

  // Union-find for connected components
  const parent = new Map<string, string>(nodes.map((n) => [n.id, n.id]));
  const find = (x: string): string => {
    let cur = x;
    while (parent.get(cur) !== cur) {
      cur = parent.get(cur) ?? cur;
    }
    return cur;
  };
  for (const e of edges) {
    const ra = find(e.source);
    const rb = find(e.target);
    if (ra !== rb) parent.set(rb, ra);
  }
  const components = new Set(nodes.map((n) => find(n.id))).size;

  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  let mostConnected: GraphIntelligenceSummary['mostConnectedEntity'] = null;
  for (const n of nodes) {
    const deg = degreeMap.get(n.id) ?? 0;
    if (
      !mostConnected ||
      deg > mostConnected.degree ||
      (deg === mostConnected.degree && n.centrality_score > mostConnected.centrality)
    ) {
      mostConnected = { id: n.id, label: n.label, degree: deg, centrality: n.centrality_score };
    }
  }

  const observations: GraphObservation[] = [];

  if (mostConnected && mostConnected.degree >= 2) {
    observations.push({
      id: 'obs-hub',
      title: 'Highly Connected Hub Entity',
      detail: `${mostConnected.label} connects across ${mostConnected.degree} graph edges (centrality ${mostConnected.centrality.toFixed(3)}).`,
      severity: nodeMap.get(mostConnected.id)?.risk ?? 'high',
      focusNodeId: mostConnected.id,
    });
  }

  for (const n of nodes) {
    const cat = resolveNodeCategory(n);
    if (cat === 'external_ip') {
      const outEdges = edges.filter((e) => e.source === n.id || e.target === n.id);
      if (outEdges.length > 0) {
        observations.push({
          id: `obs-ext-${n.id}`,
          title: 'External-to-Internal Activity',
          detail: `External endpoint ${n.label} participates in ${outEdges.length} internal relationship(s) across ${n.event_count} event(s).`,
          severity: n.risk,
          focusNodeId: n.id,
        });
      }
    }
    if (cat === 'sensitive_resource' && (n.risk === 'critical' || n.risk === 'high')) {
      observations.push({
        id: `obs-res-${n.id}`,
        title: 'Sensitive Resource Exposure',
        detail: `${n.label} linked to ${n.event_count} ${n.risk}-risk access/modification event(s).`,
        severity: n.risk,
        focusNodeId: n.id,
      });
    }
  }

  const egressEdges = edges.filter((e) => e.edge_type === 'transferred_data_to');
  for (const e of egressEdges) {
    const src = nodeMap.get(e.source)?.label ?? e.source;
    const dst = nodeMap.get(e.target)?.label ?? e.target;
    observations.push({
      id: `obs-egress-${e.id}`,
      title: 'Outbound Data Transfer Observed',
      detail: `${src} → ${dst} (${e.label}).`,
      severity: e.risk,
      focusNodeId: e.target,
    });
  }

  const serversTouched = nodes.filter(
    (n) => resolveNodeCategory(n) === 'server' && (n.risk === 'critical' || n.risk === 'high'),
  );
  if (serversTouched.length >= 2) {
    observations.push({
      id: 'obs-lateral',
      title: 'Multi-Host / Potential Lateral Movement',
      detail: `${serversTouched.length} elevated-risk hosts (${serversTouched.map((s) => s.label).slice(0, 3).join(', ')}) appear connected in this investigation.`,
      severity: 'high',
      focusNodeId: serversTouched[0].id,
    });
  }

  return {
    totalEntities: nodes.length,
    totalRelationships: edges.length,
    criticalEntities: nodes.filter((n) => n.risk === 'critical').length,
    highRiskEntities: nodes.filter((n) => n.risk === 'high').length,
    connectedComponents: components,
    mostConnectedEntity: mostConnected,
    observations: observations.slice(0, 8),
  };
}

/** Convert backend DTOs into React Flow nodes and edges with highlighting, path, and timeline masks. */
export function buildReactFlowElements(params: {
  nodes: BackendGraphNode[];
  edges: BackendGraphEdge[];
  positions: Map<string, { x: number; y: number }>;
  layout: GraphLayoutMode;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  attackPath: AttackPathResult | null;
  timelineRevealedNodes: Set<string> | null;
  timelineRevealedEdges: Set<string> | null;
  timelineActiveNodes: Set<string> | null;
  timelineActiveEdges: Set<string> | null;
}): {
  rfNodes: VaultAttackNode[];
  rfEdges: Edge[];
} {
  const {
    nodes,
    edges,
    positions,
    layout,
    selectedNodeId,
    selectedEdgeId,
    attackPath,
    timelineRevealedNodes,
    timelineRevealedEdges,
    timelineActiveNodes,
    timelineActiveEdges,
  } = params;

  const isHorizontal = layout === 'dagre_lr' || layout === 'hierarchical';
  const hasPath = Boolean(attackPath?.found);

  // 1-hop neighborhood around selectedNodeId
  const neighborNodeIds = new Set<string>();
  const neighborEdgeIds = new Set<string>();
  if (selectedNodeId) {
    neighborNodeIds.add(selectedNodeId);
    for (const e of edges) {
      if (e.source === selectedNodeId || e.target === selectedNodeId) {
        neighborEdgeIds.add(e.id);
        neighborNodeIds.add(e.source);
        neighborNodeIds.add(e.target);
      }
    }
  } else if (selectedEdgeId) {
    const selEdge = edges.find((e) => e.id === selectedEdgeId);
    if (selEdge) {
      neighborEdgeIds.add(selEdge.id);
      neighborNodeIds.add(selEdge.source);
      neighborNodeIds.add(selEdge.target);
    }
  }

  const rfNodes: VaultAttackNode[] = nodes.map((n) => {
    const category = resolveNodeCategory(n);
    const inSelection = selectedNodeId || selectedEdgeId ? neighborNodeIds.has(n.id) : true;
    const inPath = hasPath ? attackPath!.nodeIds.has(n.id) : true;
    const revealedByTimeline = timelineRevealedNodes ? timelineRevealedNodes.has(n.id) : true;
    const isTimelineActive = Boolean(timelineActiveNodes?.has(n.id));
    const isGroup = n.metadata?.is_group === 'true';

    const dimmed =
      !revealedByTimeline ||
      (hasPath ? !inPath : Boolean(selectedNodeId || selectedEdgeId) && !inSelection);

    return {
      id: n.id,
      type: 'vaultNode',
      position: positions.get(n.id) ?? { x: 0, y: 0 },
      selected: n.id === selectedNodeId,
      sourcePosition: isHorizontal ? Position.Right : Position.Bottom,
      targetPosition: isHorizontal ? Position.Left : Position.Top,
      data: {
        label: n.label,
        sublabel: n.sublabel,
        nodeType: n.node_type,
        category,
        risk: n.risk,
        eventCount: n.event_count,
        centrality: n.centrality_score,
        dimmed,
        highlighted: isTimelineActive || (hasPath && inPath),
        isGroup,
      },
    };
  });

  const rfEdges: Edge[] = edges.map((e) => {
    const onPath = hasPath && attackPath!.edgeIds.has(e.id);
    const inSelection =
      selectedNodeId || selectedEdgeId ? neighborEdgeIds.has(e.id) : true;
    const revealed = timelineRevealedEdges ? timelineRevealedEdges.has(e.id) : true;
    const timelineActive = Boolean(timelineActiveEdges?.has(e.id));

    const dimmed = !revealed || (hasPath ? !onPath : Boolean(selectedNodeId || selectedEdgeId) && !inSelection);
    const color = onPath
      ? '#f87171'
      : RISK_COLORS[e.risk] ?? '#2dd4bf';

    return {
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.label,
      selected: e.id === selectedEdgeId,
      animated: onPath || timelineActive || e.risk === 'critical' || e.edge_type === 'transferred_data_to',
      markerEnd: {
        type: MarkerType.ArrowClosed,
        color,
        width: 14,
        height: 14,
      },
      style: {
        stroke: color,
        strokeWidth: onPath || timelineActive ? 3 : e.risk === 'critical' ? 2.2 : 1.5,
        strokeDasharray: e.is_uncertain ? '6 4' : undefined,
        opacity: dimmed ? 0.14 : onPath || timelineActive ? 1 : 0.78,
        transition: 'opacity 180ms ease, stroke-width 180ms ease',
      },
      labelStyle: {
        fill: dimmed ? '#475569' : '#d6ebe9',
        fontSize: 10,
        fontFamily: 'JetBrains Mono, monospace',
        opacity: dimmed ? 0.25 : 0.92,
      },
      labelBgStyle: {
        fill: '#040b0b',
        fillOpacity: dimmed ? 0.25 : 0.85,
      },
      labelBgPadding: [5, 2] as [number, number],
      labelBgBorderRadius: 4,
    };
  });

  return { rfNodes, rfEdges };
}
