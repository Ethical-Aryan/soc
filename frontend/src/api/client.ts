/**
 * Typed HTTP client for the VAULTGUARD FastAPI backend.
 * Zero mock fallback: errors from unreachable servers or PostgreSQL outages
 * are surfaced honestly to the UI.
 */

export const API_BASE_URL = (
  import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000/api'
).replace(/\/+$/, '');

export type BackendLogCategory =
  | 'auto'
  | 'authentication'
  | 'linux_system'
  | 'windows_security'
  | 'web_server'
  | 'network_firewall';

export interface BackendHealth {
  status: string;
  service: string;
  version: string;
  database: string;
  timestamp: string;
}

export interface BackendUser {
  id: string;
  email: string;
  username: string;
  full_name: string;
  role: string;
  workspace_id?: string;
  is_active: boolean;
  last_login_at?: string | null;
  created_at?: string;
}

export interface BackendTokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: BackendUser;
}

export interface BackendIngestionError {
  id: string;
  log_file_id: string;
  record_number: number;
  error_code: string;
  error_message: string;
  raw_record: string;
  missing_fields: string[];
  created_at: string;
}

export interface BackendLogFile {
  id: string;
  original_filename: string;
  storage_key: string;
  source_type: string;
  log_category: string;
  format_detected: string;
  mime_type: string;
  size_bytes: number;
  sha256_hash: string;
  status: 'uploaded' | 'validating' | 'parsing' | 'analyzing' | 'completed' | 'partial' | 'failed';
  total_records: number;
  valid_records: number;
  invalid_records: number;
  duplicate_records: number;
  csv_injection_warnings: number;
  parsed_event_count: number;
  failed_line_count: number;
  error_detail: string | null;
  time_range_start: string | null;
  time_range_end: string | null;
  uploaded_at: string;
  processed_at: string | null;
}

export interface BackendLogUploadResponse {
  log_file: BackendLogFile;
  total_records: number;
  valid_records: number;
  invalid_records: number;
  duplicate_records: number;
  csv_injection_warnings: number;
  parsing_errors: BackendIngestionError[];
}

export interface Paginated<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export class ApiRequestError extends Error {
  status: number;
  code: string;
  requestId?: string;

  constructor(message: string, status: number, code = 'API_ERROR', requestId?: string) {
    super(message);
    this.name = 'ApiRequestError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

function extractApiError(payload: unknown, fallbackStatus: number): ApiRequestError {
  if (payload && typeof payload === 'object' && 'error' in payload) {
    const err = (payload as { error: { code?: string; message?: string; request_id?: string } })
      .error;
    return new ApiRequestError(
      err.message ?? `Request failed (${fallbackStatus})`,
      fallbackStatus,
      err.code ?? 'API_ERROR',
      err.request_id,
    );
  }
  return new ApiRequestError(`Request failed with HTTP ${fallbackStatus}.`, fallbackStatus);
}

async function requestJson<T>(
  path: string,
  options: RequestInit & { token?: string } = {},
): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.token) {
    headers.set('Authorization', `Bearer ${options.token}`);
  }
  let res: Response;
  try {
    res = await fetch(`${API_BASE_URL}${path}`, { ...options, headers });
  } catch {
    throw new ApiRequestError(
      `Cannot reach VAULTGUARD API at ${API_BASE_URL}. Ensure FastAPI is running.`,
      0,
      'NETWORK_UNREACHABLE',
    );
  }

  let data: unknown = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }

  if (!res.ok) {
    throw extractApiError(data, res.status);
  }
  return data as T;
}

export async function checkApiHealth(): Promise<{ ok: boolean; status: number; data: BackendHealth }> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE_URL}/health`);
  } catch {
    throw new ApiRequestError(
      `Cannot reach API server at ${API_BASE_URL}.`,
      0,
      'NETWORK_UNREACHABLE',
    );
  }
  const data = (await res.json()) as BackendHealth;
  return { ok: res.ok, status: res.status, data };
}

export function loginBackend(email: string, password: string): Promise<BackendTokenResponse> {
  return requestJson<BackendTokenResponse>('/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
}

export function registerBackend(params: {
  email: string;
  username: string;
  full_name: string;
  password: string;
  workspace_id?: string;
}): Promise<BackendUser> {
  return requestJson<BackendUser>('/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
}

export function logoutBackend(token: string): Promise<{ status: string }> {
  return requestJson<{ status: string }>('/auth/logout', { method: 'POST', token });
}

export interface BackendSecurityEvent {
  id: string;
  event_id: string;
  log_file_id: string;
  line_number: number;
  timestamp: string;
  source_ip: string | null;
  destination_ip: string | null;
  username: string | null;
  hostname: string | null;
  event_type: string;
  action: string;
  status: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  raw_log: string;
  source_file: string;
  source_type: 'server' | 'auth' | 'network' | 'auto';
  missing_fields: string[];
  event_hash: string;
  protocol?: string | null;
  source_port?: number | null;
  destination_port?: number | null;
  process_name?: string | null;
}

export interface BackendDashboardStats {
  total_events_analyzed: number;
  total_log_files: number;
  active_incidents: number;
  critical_alerts: number;
  high_risk_entities: number;
  incident_health_score?: number | null;
  incident_health_label?: string;
  severity_distribution: Array<{ severity: 'critical' | 'high' | 'medium' | 'low'; count: number }>;
  source_type_distribution: Record<string, number>;
  top_source_ips: Array<{ src_ip: string; count: number }>;
  recent_events: BackendSecurityEvent[];
}

export function fetchDashboardStats(token: string): Promise<BackendDashboardStats> {
  return requestJson<BackendDashboardStats>('/dashboard/stats', { token });
}

export function listBackendEvents(
  token: string,
  params: {
    page?: number;
    page_size?: number;
    severity?: string;
    source_type?: string;
    outcome?: string;
    src_ip?: string;
    search?: string;
  } = {},
): Promise<Paginated<BackendSecurityEvent>> {
  const qs = new URLSearchParams();
  qs.set('page', String(params.page ?? 1));
  qs.set('page_size', String(params.page_size ?? 25));
  if (params.severity && params.severity !== 'all') qs.set('severity', params.severity);
  if (params.source_type && params.source_type !== 'all') qs.set('source_type', params.source_type);
  if (params.outcome && params.outcome !== 'all') qs.set('outcome', params.outcome);
  if (params.src_ip) qs.set('src_ip', params.src_ip);
  if (params.search?.trim()) qs.set('search', params.search.trim());
  return requestJson<Paginated<BackendSecurityEvent>>(`/events?${qs.toString()}`, { token });
}

export interface BackendDetectionRule {
  rule_id: string;
  name: string;
  description: string;
  mitre_tactic: string;
  mitre_technique: string;
  default_severity: 'low' | 'medium' | 'high' | 'critical';
}

export interface BackendDetectionDecision {
  id: string;
  analyst_id: string | null;
  previous_status: string;
  new_status: string;
  rationale: string;
  decided_at: string;
}

export interface BackendDetectionSummary {
  id: string;
  detection_id: string;
  detection_source: 'deterministic' | 'ml_isolation_forest' | string;
  anomaly_score: string | number | null;
  rule_code: string;
  rule_name: string;
  mitre_tactic: string;
  mitre_technique: string;
  title: string;
  explanation: string;
  recommended_steps: string[];
  detected_at: string;
  window_start: string;
  window_end: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  confidence: string | number;
  risk_score: string | number;
  risk_breakdown: Record<string, unknown>;
  status: 'new' | 'under_investigation' | 'confirmed' | 'benign' | 'false_positive' | 'suppressed';
  is_weak_indicator: boolean;
  correlation_usernames: string[];
  correlation_source_ips: string[];
  correlation_hostnames: string[];
  event_count: number;
  evidence_event_ids: string[];
  analyst_note: string | null;
  triaged_by_id: string | null;
  triaged_at: string | null;
  created_at: string;
}

export interface BackendDetectionDetail extends BackendDetectionSummary {
  evidence_events: Array<{ role: string; event: BackendSecurityEvent }>;
  decisions: BackendDetectionDecision[];
}

export interface BackendMlModelInfo {
  model_version: string;
  algorithm: string;
  training_policy: string;
  training_samples: number;
  contamination: number;
  feature_names: string[];
  trained_at: string;
}

export function listBackendRules(token: string): Promise<BackendDetectionRule[]> {
  return requestJson<BackendDetectionRule[]>('/detections/rules', { token });
}

export function runBackendDetections(token: string): Promise<{
  events_scanned: number;
  new_detections: number;
  skipped_duplicates: number;
  detections: BackendDetectionSummary[];
}> {
  return requestJson('/detections/run', {
    method: 'POST',
    token,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
}

export function listBackendDetections(
  token: string,
  params: {
    page?: number;
    page_size?: number;
    severity?: string;
    status?: string;
    detection_source?: string;
    search?: string;
  } = {},
): Promise<Paginated<BackendDetectionSummary>> {
  const qs = new URLSearchParams();
  qs.set('page', String(params.page ?? 1));
  qs.set('page_size', String(params.page_size ?? 50));
  if (params.severity && params.severity !== 'all') qs.set('severity', params.severity);
  if (params.status && params.status !== 'all') qs.set('status', params.status);
  if (params.detection_source && params.detection_source !== 'all') {
    qs.set('detection_source', params.detection_source);
  }
  if (params.search?.trim()) qs.set('search', params.search.trim());
  return requestJson<Paginated<BackendDetectionSummary>>(`/detections?${qs.toString()}`, { token });
}

export function getBackendDetectionDetail(
  token: string,
  detectionId: string,
): Promise<BackendDetectionDetail> {
  return requestJson<BackendDetectionDetail>(`/detections/${detectionId}`, { token });
}

export function triageBackendDetection(
  token: string,
  detectionId: string,
  payload: { status: BackendDetectionSummary['status']; rationale: string },
): Promise<BackendDetectionDetail> {
  return requestJson<BackendDetectionDetail>(`/detections/${detectionId}/status`, {
    method: 'PATCH',
    token,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function fetchMlModelInfo(token: string): Promise<BackendMlModelInfo> {
  return requestJson<BackendMlModelInfo>('/ml/model-info', { token });
}

export function runBackendMlAnomalies(
  token: string,
  params: { window_seconds?: number; anomaly_threshold?: number } = {},
): Promise<{
  events_scanned: number;
  windows_evaluated: number;
  new_anomalies: number;
  skipped_duplicates: number;
  model_version: string;
  anomalies: BackendDetectionSummary[];
}> {
  return requestJson('/ml/anomalies/run', {
    method: 'POST',
    token,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
}

export function listBackendLogs(
  token: string,
  params: { page?: number; page_size?: number; status?: string; search?: string } = {},
): Promise<Paginated<BackendLogFile>> {
  const qs = new URLSearchParams();
  qs.set('page', String(params.page ?? 1));
  qs.set('page_size', String(params.page_size ?? 25));
  if (params.status && params.status !== 'all') qs.set('status', params.status);
  if (params.search?.trim()) qs.set('search', params.search.trim());
  return requestJson<Paginated<BackendLogFile>>(`/logs?${qs.toString()}`, { token });
}

export function getBackendLogErrors(
  token: string,
  logFileId: string,
  page = 1,
  pageSize = 100,
): Promise<Paginated<BackendIngestionError>> {
  return requestJson<Paginated<BackendIngestionError>>(
    `/logs/${logFileId}/errors?page=${page}&page_size=${pageSize}`,
    { token },
  );
}

export interface BackendCorrelationEdge {
  id: string;
  source_event_id: string;
  target_event_id: string;
  correlation_type: string;
  shared_key: string;
  confidence: string;
  time_delta_seconds: number;
  is_uncertain: boolean;
  explanation: string;
}

export interface BackendTimelineItem {
  id: string;
  security_event_id: string;
  event_id: string;
  sequence_order: number;
  timestamp: string;
  event_type: string;
  source_ip: string | null;
  destination_ip: string | null;
  username: string | null;
  hostname: string | null;
  resource: string | null;
  detection_rule: string | null;
  mitre_technique: string | null;
  severity: 'low' | 'medium' | 'high' | 'critical';
  status: string;
  evidence_reference: string;
  raw_log: string;
  classification: 'confirmed_observation' | 'suspicious_indicator' | 'analyst_hypothesis';
  attack_stage: string | null;
  role_in_incident: string;
  note: string | null;
  missing_fields: string[];
  related_event_ids: string[];
}

export interface BackendIncidentTimeline {
  incident_id: string;
  incident_code: string;
  title: string;
  summary: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  confidence_score: string;
  first_seen_at: string;
  last_seen_at: string;
  dwell_time_seconds: number;
  observed_stages: string[];
  mitre_mappings: Array<{
    tactic: string;
    technique: string;
    rule_codes: string[];
    evidence_event_ids: string[];
  }>;
  affected_users: string[];
  affected_hosts: string[];
  affected_resources: string[];
  missing_evidence: string[];
  uncertain_links_count: number;
  epistemic_summary: Record<string, number>;
  items: BackendTimelineItem[];
  correlations: BackendCorrelationEdge[];
}

export interface BackendIncidentBrief {
  id: string;
  incident_code: string;
  title: string;
  summary: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  status: 'open' | 'investigating' | 'contained' | 'resolved';
  confidence_score: string | number;
  mitre_tactics: string[];
  observed_stages: string[];
  primary_src_ip: string | null;
  affected_hosts: string[];
  affected_users: string[];
  affected_resources: string[];
  missing_evidence: string[];
  uncertain_links_count: number;
  first_seen_at: string;
  last_seen_at: string;
  dwell_time_seconds: number;
  created_at: string;
}

export interface BackendIncidentNote {
  id: string;
  incident_id: string;
  author_id: string | null;
  author_name: string;
  author_role: string;
  content: string;
  created_at: string;
}

export interface BackendIncidentDetail extends BackendIncidentBrief {
  linked_events: Array<{
    id: string;
    role_in_incident: string;
    sequence_order: number;
    event: BackendSecurityEvent;
  }>;
  notes: BackendIncidentNote[];
}

export function listBackendIncidents(
  token: string,
  params: { status?: string; severity?: string; search?: string } = {},
): Promise<Paginated<BackendIncidentBrief>> {
  const qs = new URLSearchParams({ page: '1', page_size: '50' });
  if (params.status && params.status !== 'all') qs.set('status', params.status);
  if (params.severity && params.severity !== 'all') qs.set('severity', params.severity);
  if (params.search?.trim()) qs.set('search', params.search.trim());
  return requestJson<Paginated<BackendIncidentBrief>>(`/incidents?${qs.toString()}`, { token });
}

export function getBackendIncidentDetail(
  token: string,
  incidentId: string,
): Promise<BackendIncidentDetail> {
  return requestJson<BackendIncidentDetail>(`/incidents/${incidentId}`, { token });
}

export function updateBackendIncidentStatus(
  token: string,
  incidentId: string,
  status: BackendIncidentBrief['status'],
): Promise<BackendIncidentDetail> {
  return requestJson<BackendIncidentDetail>(`/incidents/${incidentId}/status`, {
    method: 'PATCH',
    token,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status }),
  });
}

export function addBackendIncidentNote(
  token: string,
  incidentId: string,
  content: string,
): Promise<BackendIncidentNote> {
  return requestJson<BackendIncidentNote>(`/incidents/${incidentId}/notes`, {
    method: 'POST',
    token,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ content }),
  });
}

export interface BackendVaultAsset {
  id: string;
  hostname: string;
  ip_address: string | null;
  zone: string;
  role: string;
  status: 'compromised' | 'isolated' | 'degraded' | 'healthy';
  risk_score: number;
  evidence_events: number;
  last_seen: string | null;
  integrity_hash: string;
  expected_hash: string;
  integrity_verified: boolean;
}

export interface BackendVaultOverview {
  assets: BackendVaultAsset[];
  total_evidence_files: number;
  verified_files: number;
  hash_mismatches: number;
  custody_entries_count: number;
}

export interface BackendEvidenceRecord {
  id: string;
  log_file_id: string | null;
  incident_id: string | null;
  actor_id: string | null;
  action: string;
  integrity_hash: string;
  details: Record<string, unknown>;
  ip_address: string | null;
  occurred_at: string;
}

export interface BackendAuditLog {
  id: string;
  actor_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: 'success' | 'denied' | 'error';
  request_id: string;
  method: string | null;
  path: string | null;
  status_code: number | null;
  ip_address: string | null;
  details: Record<string, unknown>;
  occurred_at: string;
}

export function fetchVaultOverview(token: string): Promise<BackendVaultOverview> {
  return requestJson<BackendVaultOverview>('/vault/overview', { token });
}

export function fetchVaultCustody(token: string): Promise<Paginated<BackendEvidenceRecord>> {
  return requestJson<Paginated<BackendEvidenceRecord>>('/vault/custody?page=1&page_size=50', { token });
}

export function listAdminUsers(token: string): Promise<BackendUser[]> {
  return requestJson<BackendUser[]>('/admin/users', { token });
}

export function createAdminUser(
  token: string,
  payload: {
    email: string;
    username: string;
    full_name: string;
    password: string;
    role: string;
  },
): Promise<BackendUser> {
  return requestJson<BackendUser>('/admin/users', {
    method: 'POST',
    token,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function updateAdminUser(
  token: string,
  userId: string,
  payload: { role?: string; is_active?: boolean },
): Promise<BackendUser> {
  return requestJson<BackendUser>(`/admin/users/${userId}`, {
    method: 'PATCH',
    token,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function listBackendAuditLogs(
  token: string,
  outcome?: string,
): Promise<Paginated<BackendAuditLog>> {
  const qs = new URLSearchParams({ page: '1', page_size: '50' });
  if (outcome && outcome !== 'all') qs.set('outcome', outcome);
  return requestJson<Paginated<BackendAuditLog>>(`/audit?${qs.toString()}`, { token });
}

export function getBackendIncidentTimeline(
  token: string,
  incidentId: string,
): Promise<BackendIncidentTimeline> {
  return requestJson<BackendIncidentTimeline>(`/incidents/${incidentId}/timeline`, { token });
}

export function triggerBackendReconstruction(
  token: string,
  windowSeconds = 3600,
): Promise<{
  events_evaluated: number;
  active_detections_used: number;
  new_incidents: number;
  skipped_duplicates: number;
}> {
  return requestJson('/reconstruction/run', {
    method: 'POST',
    token,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ correlation_window_seconds: windowSeconds }),
  });
}

export type BackendGraphNodeType =
  | 'user_account'
  | 'ip_address'
  | 'server'
  | 'endpoint'
  | 'database'
  | 'protected_resource'
  | 'detection'
  | 'incident';

export type BackendGraphNodeCategory =
  | 'external_ip'
  | 'internal_ip'
  | 'workstation'
  | 'server'
  | 'user_account'
  | 'privileged_account'
  | 'sensitive_resource'
  | 'network_service'
  | 'detection'
  | 'incident';

export type BackendGraphEdgeType =
  | 'login_from'
  | 'connected_to'
  | 'accessed'
  | 'modified'
  | 'transferred_data_to'
  | 'related_security_event'
  | 'triggered_on'
  | 'correlates_to';

export type BackendGraphRisk = 'critical' | 'high' | 'medium' | 'normal' | 'unknown';

export interface BackendGraphSupportingEvent {
  event_id: string;
  timestamp: string;
  event_type: string;
  action: string;
  severity: string;
  status: string;
  source_file?: string;
  line_number?: number;
  source_ip?: string | null;
  destination_ip?: string | null;
  event_hash?: string | null;
  evidence_reference: string;
  detection_rule: string | null;
  detection_id?: string | null;
  incident_id?: string | null;
  incident_code?: string | null;
  raw_log: string;
}

export interface BackendGraphNode {
  id: string;
  label: string;
  sublabel: string;
  node_type: BackendGraphNodeType;
  category?: BackendGraphNodeCategory;
  risk: BackendGraphRisk;
  event_count: number;
  first_seen: string;
  last_seen: string;
  centrality_score: number;
  metadata: Record<string, string | null>;
  incidents?: Array<{ id: string; code: string }>;
  detections?: Array<{ id: string; code: string }>;
  supporting_events: BackendGraphSupportingEvent[];
}

export interface BackendGraphTimelineEvent {
  event_id: string;
  timestamp: string;
  event_type: string;
  action: string;
  status: string;
  severity: string;
  source_ip: string | null;
  destination_ip: string | null;
  username: string | null;
  hostname: string | null;
  source_file: string;
  line_number: number;
  event_hash: string | null;
  evidence_reference: string;
  detection_rule: string | null;
  incident_id: string | null;
  incident_code: string | null;
  involved_node_ids: string[];
  involved_edge_ids: string[];
}

export interface BackendGraphEdge {
  id: string;
  source: string;
  target: string;
  edge_type: BackendGraphEdgeType;
  label: string;
  risk: BackendGraphRisk;
  weight: number;
  bytes_transferred: number;
  first_seen: string;
  last_seen: string;
  is_uncertain: boolean;
  evidence_event_ids: string[];
}

export interface BackendGraphResponse {
  nodes: BackendGraphNode[];
  edges: BackendGraphEdge[];
  timeline_events?: BackendGraphTimelineEvent[];
  affected_infrastructure: {
    servers: string[];
    databases: string[];
    endpoints: string[];
    protected_resources: string[];
    users: string[];
    ips: string[];
  };
  metrics: {
    networkx_enabled: boolean;
    node_count: number;
    edge_count: number;
    raw_events_processed: number;
    connected_components: number;
    density: number;
    top_choke_points: Array<{ id: string; label: string; type: string; centrality: number }>;
    longest_attack_path: string[];
  };
  truncated: boolean;
  export_sha256: string;
}

export function fetchBackendGraph(
  token: string,
  params: {
    incident_id?: string;
    severity?: string;
    date_from?: string;
    date_to?: string;
    max_nodes?: number;
    include_alerts?: boolean;
  } = {},
): Promise<BackendGraphResponse> {
  const qs = new URLSearchParams();
  if (params.incident_id) qs.set('incident_id', params.incident_id);
  if (params.severity && params.severity !== 'all') qs.set('severity', params.severity);
  if (params.date_from) qs.set('date_from', params.date_from);
  if (params.date_to) qs.set('date_to', params.date_to);
  if (params.max_nodes) qs.set('max_nodes', String(params.max_nodes));
  if (params.include_alerts) qs.set('include_alerts', 'true');
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return requestJson<BackendGraphResponse>(`/graph${suffix}`, { token });
}

export function fetchBackendGraphNeighbors(
  token: string,
  params: { label: string; node_type?: string; include_alerts?: boolean },
): Promise<BackendGraphResponse> {
  const qs = new URLSearchParams({ label: params.label });
  if (params.node_type) qs.set('node_type', params.node_type);
  if (params.include_alerts) qs.set('include_alerts', 'true');
  return requestJson<BackendGraphResponse>(`/graph/neighbors?${qs.toString()}`, { token });
}

export interface BackendAssistantCitation {
  event_id: string;
  timestamp: string;
  evidence_reference: string;
  event_type: string;
  severity: string;
  raw_excerpt: string;
}

export interface BackendAssistantRuleExplanation {
  rule_code: string;
  rule_name: string;
  plain_explanation: string;
  severity: string;
  confidence: number;
}

export interface BackendAssistantResponse {
  question: string;
  answer_summary: string;
  confidence_assessment: 'high' | 'moderate' | 'low' | 'insufficient_evidence';
  key_findings: string[];
  rule_explanations: BackendAssistantRuleExplanation[];
  citations: BackendAssistantCitation[];
  suggested_next_steps: string[];
  missing_information: string[];
  uncertainty_notes: string[];
  security_warnings: string[];
  metadata: {
    provider_used: string;
    model_name: string;
    ai_provider_available: boolean;
    read_only: boolean;
    retrieved_event_count: number;
    retrieved_detection_count: number;
    prompt_injection_flags: string[];
    rejected_citations_count: number;
    incident_id: string | null;
    incident_code: string | null;
    generated_at: string;
  };
}

export interface BackendAssistantStatus {
  ai_provider: string;
  ai_provider_available: boolean;
  model: string;
  fallback_mode: string;
  read_only: boolean;
  prompt_injection_defense: boolean;
  citation_verification: boolean;
}

export function fetchAssistantStatus(token: string): Promise<BackendAssistantStatus> {
  return requestJson<BackendAssistantStatus>('/assistant/status', { token });
}

export function askBackendAssistant(
  token: string,
  params: { question: string; incident_id?: string; max_events?: number },
): Promise<BackendAssistantResponse> {
  return requestJson<BackendAssistantResponse>('/assistant/ask', {
    method: 'POST',
    token,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
}

export interface BackendReportRecord {
  id: string;
  report_code: string;
  incident_id: string | null;
  generated_by_id: string | null;
  title: string;
  report_format: string;
  status: 'draft' | 'finalized';
  executive_summary: string;
  content_snapshot: Record<string, unknown>;
  sha256_hash: string;
  created_at: string;
  finalized_at: string | null;
}

export function listBackendReports(token: string): Promise<Paginated<BackendReportRecord>> {
  return requestJson<Paginated<BackendReportRecord>>('/reports?page=1&page_size=50', { token });
}

export function generateBackendReport(
  token: string,
  payload: { incident_id?: string; title: string; executive_summary?: string },
): Promise<BackendReportRecord> {
  return requestJson<BackendReportRecord>('/reports/generate', {
    method: 'POST',
    token,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...payload, report_format: 'json' }),
  });
}

export function finalizeBackendReport(
  token: string,
  reportId: string,
): Promise<BackendReportRecord> {
  return requestJson<BackendReportRecord>(`/reports/${reportId}/finalize`, {
    method: 'POST',
    token,
  });
}

export async function downloadBackendReportPdf(
  token: string,
  reportId: string,
  filename: string,
): Promise<void> {
  const res = await fetch(`${API_BASE_URL}/reports/${reportId}/download`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) {
    let data: unknown = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    throw extractApiError(data, res.status);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

/**
 * Upload a log file via XMLHttpRequest to expose real byte-level upload progress.
 */
export function uploadLogWithProgress(params: {
  file: File;
  logCategory: BackendLogCategory;
  token: string;
  onProgress: (percent: number, loadedBytes: number, totalBytes: number) => void;
}): Promise<BackendLogUploadResponse> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', `${API_BASE_URL}/logs/upload`);
    xhr.setRequestHeader('Authorization', `Bearer ${params.token}`);

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && event.total > 0) {
        const pct = Math.min(100, Math.round((event.loaded / event.total) * 100));
        params.onProgress(pct, event.loaded, event.total);
      }
    };

    xhr.onerror = () => {
      reject(
        new ApiRequestError(
          `Upload network error while contacting ${API_BASE_URL}/logs/upload.`,
          0,
          'NETWORK_UNREACHABLE',
        ),
      );
    };

    xhr.onload = () => {
      let parsed: unknown = null;
      try {
        parsed = JSON.parse(xhr.responseText);
      } catch {
        parsed = null;
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(parsed as BackendLogUploadResponse);
      } else {
        reject(extractApiError(parsed, xhr.status));
      }
    };

    const formData = new FormData();
    formData.append('file', params.file);
    formData.append('log_category', params.logCategory);
    xhr.send(formData);
  });
}
