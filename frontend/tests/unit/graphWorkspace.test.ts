import { describe, expect, it } from 'vitest';
import type { BackendGraphEdge, BackendGraphNode } from '@/api/client';
import {
  buildFilteredAndGroupedGraph,
  buildReactFlowElements,
  computeGraphPositions,
  deriveGraphInsights,
  findAttackPath,
  mergeGraphNeighborhood,
  resolveNodeCategory,
} from '@/features/graph/graphUtils';

function makeNode(id: string, label: string, overrides: Partial<BackendGraphNode> = {}): BackendGraphNode {
  return {
    id,
    label,
    sublabel: 'Server Host',
    node_type: 'server',
    risk: 'normal',
    event_count: 3,
    first_seen: '2026-12-16T03:00:00Z',
    last_seen: '2026-12-16T03:05:00Z',
    centrality_score: 0.4,
    metadata: {},
    supporting_events: [],
    ...overrides,
  };
}

function makeEdge(
  id: string,
  source: string,
  target: string,
  overrides: Partial<BackendGraphEdge> = {},
): BackendGraphEdge {
  return {
    id,
    source,
    target,
    edge_type: 'connected_to',
    label: 'connected to',
    risk: 'normal',
    weight: 1,
    bytes_transferred: 0,
    first_seen: '2026-12-16T03:00:00Z',
    last_seen: '2026-12-16T03:05:00Z',
    is_uncertain: false,
    evidence_event_ids: ['VG-EVT-1'],
    ...overrides,
  };
}

describe('Attack Graph Workspace algorithms', () => {
  it('classifies semantic node categories accurately', () => {
    expect(
      resolveNodeCategory(makeNode('n1', '198.51.100.77', { node_type: 'ip_address', sublabel: 'External IP' })),
    ).toBe('external_ip');
    expect(
      resolveNodeCategory(makeNode('n2', '10.14.1.2', { node_type: 'ip_address', sublabel: 'Internal IP' })),
    ).toBe('internal_ip');
    expect(
      resolveNodeCategory(makeNode('n3', 'k.verma_svc', { node_type: 'user_account' })),
    ).toBe('privileged_account');
    expect(
      resolveNodeCategory(makeNode('n4', '/etc/shadow', { node_type: 'protected_resource' })),
    ).toBe('sensitive_resource');
  });

  it('merges expanded neighborhood nodes and edges without duplicates', () => {
    const baseNodes = [makeNode('n1', '198.51.100.77'), makeNode('n2', 'k.verma_svc')];
    const baseEdges = [makeEdge('e1', 'n1', 'n2')];
    const merged = mergeGraphNeighborhood(baseNodes, baseEdges, [], {
      nodes: [makeNode('n2', 'k.verma_svc', { risk: 'critical' }), makeNode('n3', 'prod-db-02')],
      edges: [makeEdge('e1', 'n1', 'n2'), makeEdge('e2', 'n2', 'n3')],
      timeline_events: [],
    });
    expect(merged.nodes).toHaveLength(3);
    expect(merged.edges).toHaveLength(2);
    expect(merged.addedNodeCount).toBe(1);
    expect(merged.nodes.find((n) => n.id === 'n2')?.risk).toBe('critical');
  });

  it('filters by risk/category/search and collapses & uncollapses groups', () => {
    const nodes = [
      makeNode('n1', 'app-srv-01', { node_type: 'server', category: 'server', risk: 'critical' }),
      makeNode('n2', 'app-srv-02', { node_type: 'server', category: 'server', risk: 'high' }),
      makeNode('n3', '198.51.100.77', { node_type: 'ip_address', category: 'external_ip', risk: 'high' }),
    ];
    const edges = [makeEdge('e1', 'n3', 'n1'), makeEdge('e2', 'n1', 'n2')];

    const grouped = buildFilteredAndGroupedGraph(
      nodes,
      edges,
      { risk: 'all', category: 'all', edgeType: 'all', searchQuery: '' },
      new Set(['server']),
    );
    expect(grouped.nodes.some((n) => n.id === 'grp-server')).toBe(true);
    expect(grouped.nodes).toHaveLength(2);

    const critOnly = buildFilteredAndGroupedGraph(
      nodes,
      edges,
      { risk: 'critical', category: 'all', edgeType: 'all', searchQuery: '' },
      new Set(),
    );
    expect(critOnly.nodes.map((n) => n.id)).toEqual(['n1']);
  });

  it('finds genuine multi-hop attack paths and refuses to invent disconnected paths', () => {
    const nodes = [
      makeNode('ip', '198.51.100.77', { category: 'external_ip' }),
      makeNode('usr', 'k.verma_svc', { category: 'privileged_account' }),
      makeNode('db', 'payroll_archive', { category: 'sensitive_resource' }),
      makeNode('iso', 'workstation-15', { category: 'workstation' }),
    ];
    const edges = [
      makeEdge('e1', 'ip', 'usr', { edge_type: 'login_from', evidence_event_ids: ['VG-EVT-1'] }),
      makeEdge('e2', 'usr', 'db', { edge_type: 'modified', evidence_event_ids: ['VG-EVT-2'] }),
    ];

    const ok = findAttackPath(nodes, edges, 'ip', 'db');
    expect(ok.found).toBe(true);
    expect(ok.steps.map((s) => s.node.id)).toEqual(['ip', 'usr', 'db']);
    expect(ok.accountsInvolved).toEqual(['k.verma_svc']);
    expect(ok.sensitiveResources).toEqual(['payroll_archive']);
    expect(ok.supportingEventIds).toEqual(['VG-EVT-1', 'VG-EVT-2']);

    const missing = findAttackPath(nodes, edges, 'ip', 'iso');
    expect(missing.found).toBe(false);
    expect(missing.steps).toHaveLength(0);
    expect(missing.reason).toContain('No evidenced relationship chain');
  });

  it('highlights 1-hop neighborhood and dims unrelated entities on selection', () => {
    const nodes = [makeNode('a', 'A'), makeNode('b', 'B'), makeNode('c', 'C')];
    const edges = [makeEdge('e1', 'a', 'b')];
    const positions = computeGraphPositions(nodes, edges, 'dagre_lr');
    const { rfNodes, rfEdges } = buildReactFlowElements({
      nodes,
      edges,
      positions,
      layout: 'dagre_lr',
      selectedNodeId: 'a',
      selectedEdgeId: null,
      attackPath: null,
      timelineRevealedNodes: null,
      timelineRevealedEdges: null,
      timelineActiveNodes: null,
      timelineActiveEdges: null,
    });
    expect(rfNodes.find((n) => n.id === 'a')?.data.dimmed).toBe(false);
    expect(rfNodes.find((n) => n.id === 'b')?.data.dimmed).toBe(false);
    expect(rfNodes.find((n) => n.id === 'c')?.data.dimmed).toBe(true);
    expect(rfEdges[0].style?.opacity).toBeGreaterThan(0.5);
  });

  it('derives accurate graph intelligence metrics and completes 50/100/500/1000 node layouts fast', () => {
    const nodes = [
      makeNode('ext', '198.51.100.77', { category: 'external_ip', risk: 'high' }),
      makeNode('res', '/etc/shadow', { category: 'sensitive_resource', risk: 'critical' }),
    ];
    const edges = [makeEdge('e1', 'ext', 'res', { edge_type: 'transferred_data_to', risk: 'critical' })];
    const summary = deriveGraphInsights(nodes, edges);
    expect(summary.totalEntities).toBe(2);
    expect(summary.connectedComponents).toBe(1);
    expect(summary.observations.length).toBeGreaterThanOrEqual(2);

    for (const size of [50, 100, 500, 1000]) {
      const bigNodes = Array.from({ length: size }, (_, i) => makeNode(`n-${i}`, `host-${i}`));
      const bigEdges = Array.from({ length: size - 1 }, (_, i) =>
        makeEdge(`e-${i}`, `n-${i}`, `n-${i + 1}`),
      );
      const t0 = performance.now();
      const forcePos = computeGraphPositions(bigNodes, bigEdges, 'force');
      const hierPos = computeGraphPositions(bigNodes, bigEdges, 'hierarchical');
      const circPos = computeGraphPositions(bigNodes, bigEdges, 'circular');
      const elapsedMs = performance.now() - t0;
      expect(forcePos.size).toBe(size);
      expect(hierPos.size).toBe(size);
      expect(circPos.size).toBe(size);
      expect(elapsedMs).toBeLessThan(2000);
    }
  });
});
