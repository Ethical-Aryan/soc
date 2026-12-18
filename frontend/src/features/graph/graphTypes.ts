import type {
  BackendGraphEdge,
  BackendGraphNode,
  BackendGraphNodeCategory,
  BackendGraphRisk,
} from '@/api/client';

export type GraphLayoutMode =
  | 'dagre_lr'
  | 'dagre_tb'
  | 'hierarchical'
  | 'force'
  | 'circular';

export interface GraphFilterState {
  risk: 'all' | BackendGraphRisk;
  category: 'all' | BackendGraphNodeCategory;
  edgeType: string;
  searchQuery: string;
}

export interface AttackPathStep {
  node: BackendGraphNode;
  viaEdge: BackendGraphEdge | null;
  reversedEdge: boolean;
  stageRole: string;
}

export interface AttackPathResult {
  found: boolean;
  sourceId: string;
  targetId: string;
  steps: AttackPathStep[];
  edgeIds: Set<string>;
  nodeIds: Set<string>;
  accountsInvolved: string[];
  privilegeChanges: string[];
  sensitiveResources: string[];
  supportingEventIds: string[];
  reason: string;
}

export interface GraphObservation {
  id: string;
  title: string;
  detail: string;
  severity: BackendGraphRisk;
  focusNodeId?: string;
}

export interface GraphIntelligenceSummary {
  totalEntities: number;
  totalRelationships: number;
  criticalEntities: number;
  highRiskEntities: number;
  connectedComponents: number;
  mostConnectedEntity: { id: string; label: string; degree: number; centrality: number } | null;
  observations: GraphObservation[];
}

export const CATEGORY_LABELS: Record<BackendGraphNodeCategory, string> = {
  external_ip: 'External IP',
  internal_ip: 'Internal IP',
  workstation: 'Workstation',
  server: 'Server',
  user_account: 'User Account',
  privileged_account: 'Privileged Account',
  sensitive_resource: 'Sensitive Resource',
  network_service: 'Network Service',
  detection: 'Detection',
  incident: 'Incident',
};

export const RISK_COLORS: Record<BackendGraphRisk, string> = {
  critical: '#f87171',
  high: '#fbbf24',
  medium: '#eab308',
  normal: '#2dd4bf',
  unknown: '#64748b',
};
