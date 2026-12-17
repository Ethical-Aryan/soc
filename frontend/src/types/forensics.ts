export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type UserRole = 'admin' | 'lead_investigator' | 'analyst' | 'viewer';

export type CaseStatus = 'open' | 'investigating' | 'contained' | 'closed';

export type SourceType = 'server' | 'auth' | 'network';

export type EvidenceStatus =
  | 'queued'
  | 'validating'
  | 'parsing'
  | 'analyzing'
  | 'completed'
  | 'failed';

export type TriageStatus = 'new' | 'confirmed' | 'false_positive' | 'suppressed';

export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved';

export type DateRangePreset = '24h' | '7d' | '30d' | '90d' | 'all';

export type KillChainPhase =
  | 'Reconnaissance'
  | 'Initial Access'
  | 'Credential Access'
  | 'Execution'
  | 'Privilege Escalation'
  | 'Lateral Movement'
  | 'Collection'
  | 'Exfiltration';

export type GraphNodeType =
  | 'attacker_ip'
  | 'host'
  | 'user'
  | 'service'
  | 'detection'
  | 'exfil_target';

export type VaultZoneId = 'dmz' | 'identity' | 'app_tier' | 'data_tier' | 'evidence_vault';

export interface UserAccount {
  id: string;
  username: string;
  fullName: string;
  email: string;
  role: UserRole;
  department: string;
  isActive: boolean;
  mfaEnabled: boolean;
  lastLoginAt: string;
  createdAt: string;
}

export interface ForensicCase {
  id: string;
  caseNumber: string;
  title: string;
  description: string;
  status: CaseStatus;
  severity: Severity;
  leadInvestigator: string;
  createdAt: string;
  updatedAt: string;
  totalEvents: number;
  tags: string[];
}

export interface EvidenceFile {
  id: string;
  caseId: string;
  originalFilename: string;
  storageKey: string;
  sourceType: SourceType | 'auto';
  formatDetected: string;
  sizeBytes: number;
  sha256Hash: string;
  status: EvidenceStatus;
  progress: number;
  parsedEventCount: number;
  failedLineCount: number;
  uploadedBy: string;
  uploadedAt: string;
  timeRangeStart: string | null;
  timeRangeEnd: string | null;
  errorDetail?: string;
}

export interface SecurityEvent {
  id: string;
  caseId: string;
  evidenceFileId: string;
  lineNumber: number;
  timestamp: string;
  sourceType: SourceType;
  category: string;
  action: string;
  outcome: 'success' | 'failure' | 'unknown';
  severity: Severity;
  srcIp: string | null;
  srcPort: number | null;
  dstIp: string | null;
  dstPort: number | null;
  protocol: string | null;
  username: string | null;
  host: string | null;
  processName: string | null;
  httpMethod?: string;
  httpPath?: string;
  httpStatus?: number;
  rawMessage: string;
}

export interface DetectionRule {
  id: string;
  ruleCode: string;
  name: string;
  description: string;
  sourceTypes: SourceType[];
  mitreTactic: KillChainPhase;
  mitreTechnique: string;
  defaultSeverity: Severity;
  thresholdSummary: string;
  windowSeconds: number;
  isEnabled: boolean;
  version: number;
  hitsCount: number;
}

export interface Finding {
  id: string;
  caseId: string;
  ruleId: string;
  ruleCode: string;
  title: string;
  description: string;
  severity: Severity;
  confidenceScore: number; // 0.0 - 1.0
  mitreTactic: KillChainPhase;
  mitreTechnique: string;
  firstSeenAt: string;
  lastSeenAt: string;
  affectedEntities: {
    srcIps: string[];
    dstIps: string[];
    users: string[];
    hosts: string[];
  };
  eventIds: string[];
  triageStatus: TriageStatus;
  triageNote?: string;
  triagedBy?: string;
  triagedAt?: string;
}

export interface AnalystNote {
  id: string;
  author: string;
  authorRole: UserRole;
  createdAt: string;
  content: string;
}

export interface Incident {
  id: string;
  caseId: string;
  incidentCode: string;
  title: string;
  summary: string;
  severity: Severity;
  status: IncidentStatus;
  confidenceScore: number;
  killChainStages: KillChainPhase[];
  startTime: string;
  endTime: string;
  dwellTimeMinutes: number;
  primarySrcIp: string;
  affectedHosts: string[];
  affectedUsers: string[];
  findingIds: string[];
  notes: AnalystNote[];
}

export interface TimelineEntry {
  id: string;
  caseId: string;
  incidentId: string;
  timestamp: string;
  sequenceOrder: number;
  phase: KillChainPhase;
  title: string;
  narrative: string;
  severity: Severity;
  host: string;
  actor: string;
  sourceType: SourceType | 'analyst';
  eventId?: string;
  findingId?: string;
  rawExcerpt?: string;
  isAnalystNote?: boolean;
  isPinned: boolean;
}

export interface AttackGraphNodeData extends Record<string, unknown> {
  label: string;
  sublabel: string;
  nodeType: GraphNodeType;
  risk: Severity;
  phase?: KillChainPhase;
  firstSeen: string;
  lastSeen: string;
  eventCount: number;
  metadata: Record<string, string>;
  evidenceEventIds: string[];
}

export interface AttackGraphEdgeData {
  id: string;
  source: string;
  target: string;
  label: string;
  edgeType:
    | 'recon'
    | 'authenticates'
    | 'exploits'
    | 'escalates'
    | 'lateral'
    | 'exfiltrates'
    | 'triggers';
  weight: number;
  firstSeen: string;
  lastSeen: string;
  evidenceEventIds: string[];
}

export interface InfrastructureNode {
  id: string;
  hostname: string;
  ipAddress: string;
  zone: VaultZoneId;
  role: string;
  os: string;
  status: 'compromised' | 'isolated' | 'degraded' | 'healthy';
  riskScore: number;
  evidenceFilesLinked: number;
  lastHeartbeat: string;
  integrityHash: string;
  expectedHash: string;
}

export interface CustodyLogEntry {
  id: string;
  caseId: string;
  evidenceFilename: string;
  action: 'uploaded' | 'validated' | 'parsed' | 'analyzed' | 'verified' | 'exported' | 'viewed';
  actor: string;
  integrityHash: string;
  ipAddress: string;
  occurredAt: string;
  details: string;
}

export interface ForensicReport {
  id: string;
  caseId: string;
  incidentId: string;
  reportCode: string;
  title: string;
  format: 'html' | 'markdown' | 'json' | 'pdf';
  status: 'draft' | 'finalized';
  generatedBy: string;
  createdAt: string;
  finalizedAt?: string;
  sha256Hash: string;
  sections: {
    executiveSummary: boolean;
    evidenceManifest: boolean;
    attackNarrative: boolean;
    timeline: boolean;
    mitreMapping: boolean;
    remediation: boolean;
    custodyAppendix: boolean;
  };
  executiveSummary: string;
  remediationSteps: string[];
}

export interface AuditLogEntry {
  id: string;
  requestId: string;
  actor: string;
  actorRole: UserRole;
  action: string;
  resource: string;
  outcome: 'success' | 'denied' | 'error';
  ipAddress: string;
  occurredAt: string;
}

export interface EngineSettings {
  correlationWindowSeconds: number;
  maxUploadSizeMb: number;
  maxLogLineLength: number;
  allowedExtensions: string[];
  accessTokenMinutes: number;
  refreshTokenDays: number;
  requireMfaForAdmins: boolean;
  retentionDays: number;
}
