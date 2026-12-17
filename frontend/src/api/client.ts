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
  is_active: boolean;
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
}): Promise<BackendUser> {
  return requestJson<BackendUser>('/auth/register', {
    method: 'POST',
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
  severity: 'low' | 'medium' | 'high' | 'critical';
  observed_stages: string[];
}

export function listBackendIncidents(token: string): Promise<Paginated<BackendIncidentBrief>> {
  return requestJson<Paginated<BackendIncidentBrief>>('/incidents?page=1&page_size=50', { token });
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
  | 'protected_resource';

export type BackendGraphEdgeType =
  | 'login_from'
  | 'connected_to'
  | 'accessed'
  | 'modified'
  | 'transferred_data_to'
  | 'related_security_event';

export type BackendGraphRisk = 'critical' | 'high' | 'normal' | 'unknown';

export interface BackendGraphNode {
  id: string;
  label: string;
  sublabel: string;
  node_type: BackendGraphNodeType;
  risk: BackendGraphRisk;
  event_count: number;
  first_seen: string;
  last_seen: string;
  centrality_score: number;
  metadata: Record<string, string | null>;
  supporting_events: Array<{
    event_id: string;
    timestamp: string;
    event_type: string;
    action: string;
    severity: string;
    status: string;
    evidence_reference: string;
    detection_rule: string | null;
    raw_log: string;
  }>;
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
  } = {},
): Promise<BackendGraphResponse> {
  const qs = new URLSearchParams();
  if (params.incident_id) qs.set('incident_id', params.incident_id);
  if (params.severity && params.severity !== 'all') qs.set('severity', params.severity);
  if (params.date_from) qs.set('date_from', params.date_from);
  if (params.date_to) qs.set('date_to', params.date_to);
  if (params.max_nodes) qs.set('max_nodes', String(params.max_nodes));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return requestJson<BackendGraphResponse>(`/graph${suffix}`, { token });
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
