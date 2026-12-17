import { create } from 'zustand';
import type { BackendUser } from '@/api/client';
import {
  MOCK_AUDIT_LOGS,
  MOCK_CASES,
  MOCK_CUSTODY_LOGS,
  MOCK_ENGINE_SETTINGS,
  MOCK_EVIDENCE,
  MOCK_EVENTS,
  MOCK_FINDINGS,
  MOCK_INCIDENTS,
  MOCK_INFRASTRUCTURE,
  MOCK_REPORTS,
  MOCK_RULES,
  MOCK_TIMELINE,
  MOCK_USERS,
} from '@/data/mockDataset';
import type {
  AuditLogEntry,
  CustodyLogEntry,
  DateRangePreset,
  DetectionRule,
  EngineSettings,
  EvidenceFile,
  Finding,
  ForensicCase,
  ForensicReport,
  Incident,
  IncidentStatus,
  InfrastructureNode,
  KillChainPhase,
  SecurityEvent,
  Severity,
  SourceType,
  TimelineEntry,
  TriageStatus,
  UserAccount,
  UserRole,
} from '@/types/forensics';

export interface ToastMessage {
  id: string;
  tone: 'emerald' | 'amber' | 'critical' | 'neutral';
  title: string;
  detail?: string;
}

interface VaultState {
  // Auth / session (supports either live FastAPI JWT or simulated demo preview)
  isAuthenticated: boolean;
  sessionMode: 'live' | 'demo';
  apiToken: string | null;
  apiUser: BackendUser | null;
  currentUser: UserAccount;

  // Global view context
  activeCaseId: string;
  dateRange: DateRangePreset;
  globalSearch: string;
  compactDensity: boolean;
  isSimulatingLoad: boolean;

  // Data collections (mock fixtures)
  cases: ForensicCase[];
  users: UserAccount[];
  evidenceFiles: EvidenceFile[];
  events: SecurityEvent[];
  rules: DetectionRule[];
  findings: Finding[];
  incidents: Incident[];
  timeline: TimelineEntry[];
  infrastructure: InfrastructureNode[];
  custodyLogs: CustodyLogEntry[];
  reports: ForensicReport[];
  auditLogs: AuditLogEntry[];
  engineSettings: EngineSettings;
  toasts: ToastMessage[];

  // Actions
  login: (email: string, roleOverride?: UserRole) => void;
  loginLive: (token: string, user: BackendUser) => void;
  logout: () => void;
  setActiveCase: (caseId: string) => void;
  setDateRange: (range: DateRangePreset) => void;
  setGlobalSearch: (query: string) => void;
  toggleDensity: () => void;
  triggerSimulatedRefresh: () => void;

  pushToast: (toast: Omit<ToastMessage, 'id'>) => void;
  dismissToast: (id: string) => void;

  addEvidenceRecord: (record: EvidenceFile) => void;
  updateEvidenceRecord: (id: string, patch: Partial<EvidenceFile>) => void;

  triageFinding: (id: string, status: TriageStatus, note?: string) => void;
  toggleRule: (id: string) => void;

  updateIncidentStatus: (id: string, status: IncidentStatus) => void;
  addIncidentNote: (incidentId: string, content: string) => void;

  togglePinTimeline: (id: string) => void;
  addTimelineNote: (params: {
    incidentId: string;
    phase: KillChainPhase;
    title: string;
    narrative: string;
    severity: Severity;
  }) => void;

  verifyNodeIntegrity: (id: string) => boolean;
  toggleIsolateNode: (id: string) => void;

  createReport: (params: {
    incidentId: string;
    title: string;
    format: ForensicReport['format'];
    sections: ForensicReport['sections'];
    sha256Hash: string;
    executiveSummary: string;
  }) => ForensicReport;
  finalizeReport: (id: string) => void;
  recordReportExport: (report: ForensicReport) => void;

  addUser: (params: {
    fullName: string;
    username: string;
    email: string;
    role: UserRole;
    department: string;
  }) => void;
  updateUserRole: (id: string, role: UserRole) => void;
  toggleUserActive: (id: string) => void;
  updateEngineSettings: (patch: Partial<EngineSettings>) => void;

  resetDemoData: () => void;
}

function makeId(prefix: string): string {
  return `${prefix}-${Math.random().toString(36).slice(2, 9)}`;
}

function makeAudit(
  actor: UserAccount,
  action: string,
  resource: string,
  outcome: AuditLogEntry['outcome'] = 'success',
): AuditLogEntry {
  return {
    id: makeId('aud'),
    requestId: `sim_${Math.random().toString(16).slice(2, 10)}`,
    actor: actor.fullName,
    actorRole: actor.role,
    action,
    resource,
    outcome,
    ipAddress: '10.14.0.21',
    occurredAt: new Date().toISOString(),
  };
}

function makeCustody(
  caseId: string,
  evidenceFilename: string,
  action: CustodyLogEntry['action'],
  actor: string,
  integrityHash: string,
  details: string,
): CustodyLogEntry {
  return {
    id: makeId('coc'),
    caseId,
    evidenceFilename,
    action,
    actor,
    integrityHash,
    ipAddress: '10.14.0.21',
    occurredAt: new Date().toISOString(),
    details,
  };
}

const DEFAULT_USER = MOCK_USERS[1]; // Arjun Rao (lead_investigator)

export const useVaultStore = create<VaultState>((set, get) => ({
  isAuthenticated: false,
  sessionMode: 'demo',
  apiToken: null,
  apiUser: null,
  currentUser: DEFAULT_USER,

  activeCaseId: 'all',
  dateRange: '24h',
  globalSearch: '',
  compactDensity: false,
  isSimulatingLoad: false,

  cases: structuredClone(MOCK_CASES),
  users: structuredClone(MOCK_USERS),
  evidenceFiles: structuredClone(MOCK_EVIDENCE),
  events: structuredClone(MOCK_EVENTS),
  rules: structuredClone(MOCK_RULES),
  findings: structuredClone(MOCK_FINDINGS),
  incidents: structuredClone(MOCK_INCIDENTS),
  timeline: structuredClone(MOCK_TIMELINE),
  infrastructure: structuredClone(MOCK_INFRASTRUCTURE),
  custodyLogs: structuredClone(MOCK_CUSTODY_LOGS),
  reports: structuredClone(MOCK_REPORTS),
  auditLogs: structuredClone(MOCK_AUDIT_LOGS),
  engineSettings: structuredClone(MOCK_ENGINE_SETTINGS),
  toasts: [],

  login: (email, roleOverride) => {
    const matched =
      get().users.find((u) => u.email.toLowerCase() === email.toLowerCase()) ??
      (roleOverride ? get().users.find((u) => u.role === roleOverride) : undefined) ??
      DEFAULT_USER;
    const effectiveUser = roleOverride ? { ...matched, role: roleOverride } : matched;
    set((state) => ({
      isAuthenticated: true,
      sessionMode: 'demo',
      apiToken: null,
      apiUser: null,
      currentUser: effectiveUser,
      auditLogs: [
        makeAudit(effectiveUser, 'SESSION_LOGIN_SIM', `role:${effectiveUser.role}`),
        ...state.auditLogs,
      ],
    }));
  },

  loginLive: (token, user) => {
    const mappedRole = (['admin', 'lead_investigator', 'analyst', 'viewer'].includes(user.role)
      ? user.role
      : 'analyst') as UserRole;
    const account: UserAccount = {
      id: user.id,
      username: user.username,
      fullName: user.full_name,
      email: user.email,
      role: mappedRole,
      department: 'Live API Session',
      isActive: user.is_active,
      mfaEnabled: false,
      lastLoginAt: new Date().toISOString(),
      createdAt: new Date().toISOString(),
    };
    set((state) => ({
      isAuthenticated: true,
      sessionMode: 'live',
      apiToken: token,
      apiUser: user,
      currentUser: account,
      auditLogs: [
        makeAudit(account, 'SESSION_LOGIN_LIVE', `role:${mappedRole}`),
        ...state.auditLogs,
      ],
    }));
  },

  logout: () => {
    const user = get().currentUser;
    set((state) => ({
      isAuthenticated: false,
      sessionMode: 'demo',
      apiToken: null,
      apiUser: null,
      auditLogs: [makeAudit(user, 'SESSION_LOGOUT', user.username), ...state.auditLogs],
    }));
  },

  setActiveCase: (activeCaseId) => set({ activeCaseId }),
  setDateRange: (dateRange) => set({ dateRange }),
  setGlobalSearch: (globalSearch) => set({ globalSearch }),
  toggleDensity: () => set((state) => ({ compactDensity: !state.compactDensity })),

  triggerSimulatedRefresh: () => {
    set({ isSimulatingLoad: true });
    window.setTimeout(() => set({ isSimulatingLoad: false }), 420);
  },

  pushToast: (toast) => {
    const id = makeId('tst');
    set((state) => ({ toasts: [...state.toasts, { ...toast, id }] }));
    window.setTimeout(() => {
      set((state) => ({ toasts: state.toasts.filter((t) => t.id !== id) }));
    }, 3600);
  },

  dismissToast: (id) =>
    set((state) => ({ toasts: state.toasts.filter((t) => t.id !== id) })),

  addEvidenceRecord: (record) => {
    const actor = get().currentUser;
    set((state) => ({
      evidenceFiles: [record, ...state.evidenceFiles],
      custodyLogs: [
        makeCustody(
          record.caseId,
          record.originalFilename,
          'uploaded',
          actor.fullName,
          record.sha256Hash,
          `Client-side simulation validated (${record.sourceType}); real browser SHA-256 recorded.`,
        ),
        ...state.custodyLogs,
      ],
      auditLogs: [
        makeAudit(actor, 'EVIDENCE_UPLOAD_SIM', record.originalFilename),
        ...state.auditLogs,
      ],
    }));
  },

  updateEvidenceRecord: (id, patch) => {
    set((state) => ({
      evidenceFiles: state.evidenceFiles.map((ev) => (ev.id === id ? { ...ev, ...patch } : ev)),
    }));
  },

  triageFinding: (id, status, note) => {
    const actor = get().currentUser;
    const target = get().findings.find((f) => f.id === id);
    if (!target) return;
    set((state) => ({
      findings: state.findings.map((f) =>
        f.id === id
          ? {
              ...f,
              triageStatus: status,
              triageNote: note !== undefined ? note : f.triageNote,
              triagedBy: actor.fullName,
              triagedAt: new Date().toISOString(),
            }
          : f,
      ),
      auditLogs: [
        makeAudit(actor, 'FINDING_TRIAGE', `${target.ruleCode} → ${status}`),
        ...state.auditLogs,
      ],
    }));
  },

  toggleRule: (id) => {
    const actor = get().currentUser;
    const target = get().rules.find((r) => r.id === id);
    if (!target) return;
    if (actor.role !== 'admin') {
      set((state) => ({
        auditLogs: [
          makeAudit(actor, 'RULE_TOGGLE', target.ruleCode, 'denied'),
          ...state.auditLogs,
        ],
      }));
      get().pushToast({
        tone: 'amber',
        title: 'RBAC restriction (simulated)',
        detail: 'Switch role to Admin on Login or Settings to toggle detection rules.',
      });
      return;
    }
    set((state) => ({
      rules: state.rules.map((r) => (r.id === id ? { ...r, isEnabled: !r.isEnabled } : r)),
      auditLogs: [
        makeAudit(
          actor,
          target.isEnabled ? 'RULE_DISABLED' : 'RULE_ENABLED',
          target.ruleCode,
        ),
        ...state.auditLogs,
      ],
    }));
  },

  updateIncidentStatus: (id, status) => {
    const actor = get().currentUser;
    const target = get().incidents.find((inc) => inc.id === id);
    if (!target) return;
    set((state) => ({
      incidents: state.incidents.map((inc) => (inc.id === id ? { ...inc, status } : inc)),
      auditLogs: [
        makeAudit(actor, 'INCIDENT_STATUS', `${target.incidentCode} → ${status}`),
        ...state.auditLogs,
      ],
    }));
  },

  addIncidentNote: (incidentId, content) => {
    const actor = get().currentUser;
    const trimmed = content.trim();
    if (!trimmed) return;
    set((state) => ({
      incidents: state.incidents.map((inc) =>
        inc.id === incidentId
          ? {
              ...inc,
              notes: [
                {
                  id: makeId('note'),
                  author: actor.fullName,
                  authorRole: actor.role,
                  createdAt: new Date().toISOString(),
                  content: trimmed,
                },
                ...inc.notes,
              ],
            }
          : inc,
      ),
      auditLogs: [makeAudit(actor, 'INCIDENT_NOTE_ADD', incidentId), ...state.auditLogs],
    }));
  },

  togglePinTimeline: (id) => {
    set((state) => ({
      timeline: state.timeline.map((entry) =>
        entry.id === id ? { ...entry, isPinned: !entry.isPinned } : entry,
      ),
    }));
  },

  addTimelineNote: ({ incidentId, phase, title, narrative, severity }) => {
    const actor = get().currentUser;
    const incident = get().incidents.find((i) => i.id === incidentId);
    const caseId = incident?.caseId ?? 'case-01';
    const nextOrder =
      Math.max(0, ...get().timeline.filter((t) => t.incidentId === incidentId).map((t) => t.sequenceOrder)) + 1;
    const entry: TimelineEntry = {
      id: makeId('tl'),
      caseId,
      incidentId,
      timestamp: new Date().toISOString(),
      sequenceOrder: nextOrder,
      phase,
      title: title.trim(),
      narrative: narrative.trim(),
      severity,
      host: incident?.affectedHosts[0] ?? 'analyst-console',
      actor: actor.fullName,
      sourceType: 'analyst',
      isAnalystNote: true,
      isPinned: true,
    };
    set((state) => ({
      timeline: [...state.timeline, entry],
      auditLogs: [makeAudit(actor, 'TIMELINE_NOTE_ADD', entry.title), ...state.auditLogs],
    }));
  },

  verifyNodeIntegrity: (id) => {
    const actor = get().currentUser;
    const node = get().infrastructure.find((n) => n.id === id);
    if (!node) return false;
    const match = node.integrityHash === node.expectedHash;
    set((state) => ({
      custodyLogs: [
        makeCustody(
          'case-01',
          `${node.hostname}_snapshot`,
          'verified',
          actor.fullName,
          node.integrityHash,
          match
            ? 'Integrity verification passed — SHA-256 matches baseline.'
            : 'Integrity mismatch detected — node hash diverges from baseline!',
        ),
        ...state.custodyLogs,
      ],
    }));
    return match;
  },

  toggleIsolateNode: (id) => {
    const actor = get().currentUser;
    const node = get().infrastructure.find((n) => n.id === id);
    if (!node) return;
    const nextStatus = node.status === 'isolated' ? 'degraded' : 'isolated';
    set((state) => ({
      infrastructure: state.infrastructure.map((n) =>
        n.id === id ? { ...n, status: nextStatus } : n,
      ),
      auditLogs: [
        makeAudit(actor, 'NODE_CONTAINMENT_SIM', `${node.hostname} → ${nextStatus}`),
        ...state.auditLogs,
      ],
    }));
  },

  createReport: ({ incidentId, title, format, sections, sha256Hash, executiveSummary }) => {
    const actor = get().currentUser;
    const incident = get().incidents.find((i) => i.id === incidentId);
    const num = 16 + get().reports.length;
    const report: ForensicReport = {
      id: makeId('rep'),
      caseId: incident?.caseId ?? 'case-01',
      incidentId,
      reportCode: `RPT-VG-2026-0${num}`,
      title,
      format,
      status: 'draft',
      generatedBy: actor.fullName,
      createdAt: new Date().toISOString(),
      sha256Hash,
      sections,
      executiveSummary,
      remediationSteps: [
        'Revoke compromised credentials and terminate active remote sessions.',
        'Isolate impacted hosts and collect immutable disk/memory snapshots.',
        'Validate perimeter egress blocklists against correlated IOCs.',
      ],
    };
    set((state) => ({
      reports: [report, ...state.reports],
      custodyLogs: [
        makeCustody(
          report.caseId,
          report.reportCode,
          'exported',
          actor.fullName,
          sha256Hash,
          `Draft forensic report generated (${format.toUpperCase()}, mock dataset).`,
        ),
        ...state.custodyLogs,
      ],
      auditLogs: [makeAudit(actor, 'REPORT_CREATE', report.reportCode), ...state.auditLogs],
    }));
    return report;
  },

  finalizeReport: (id) => {
    const actor = get().currentUser;
    const report = get().reports.find((r) => r.id === id);
    if (!report) return;
    if (actor.role !== 'admin' && actor.role !== 'lead_investigator') {
      set((state) => ({
        auditLogs: [
          makeAudit(actor, 'REPORT_FINALIZE', report.reportCode, 'denied'),
          ...state.auditLogs,
        ],
      }));
      get().pushToast({
        tone: 'amber',
        title: 'RBAC restriction (simulated)',
        detail: 'Only Lead Investigators or Admins can finalize forensic reports.',
      });
      return;
    }
    set((state) => ({
      reports: state.reports.map((r) =>
        r.id === id ? { ...r, status: 'finalized', finalizedAt: new Date().toISOString() } : r,
      ),
      auditLogs: [makeAudit(actor, 'REPORT_FINALIZE', report.reportCode), ...state.auditLogs],
    }));
  },

  recordReportExport: (report) => {
    const actor = get().currentUser;
    set((state) => ({
      custodyLogs: [
        makeCustody(
          report.caseId,
          report.reportCode,
          'exported',
          actor.fullName,
          report.sha256Hash,
          `Downloaded ${report.format.toUpperCase()} snapshot (simulated mock report).`,
        ),
        ...state.custodyLogs,
      ],
    }));
  },

  addUser: ({ fullName, username, email, role, department }) => {
    const actor = get().currentUser;
    const newUser: UserAccount = {
      id: makeId('usr'),
      fullName: fullName.trim(),
      username: username.trim(),
      email: email.trim(),
      role,
      department: department.trim() || 'SOC Operations',
      isActive: true,
      mfaEnabled: false,
      lastLoginAt: new Date().toISOString(),
      createdAt: new Date().toISOString(),
    };
    set((state) => ({
      users: [newUser, ...state.users],
      auditLogs: [makeAudit(actor, 'USER_CREATE_SIM', `${newUser.username} (${role})`), ...state.auditLogs],
    }));
  },

  updateUserRole: (id, role) => {
    const actor = get().currentUser;
    const target = get().users.find((u) => u.id === id);
    if (!target) return;
    set((state) => ({
      users: state.users.map((u) => (u.id === id ? { ...u, role } : u)),
      auditLogs: [makeAudit(actor, 'USER_ROLE_CHANGE', `${target.username} → ${role}`), ...state.auditLogs],
    }));
  },

  toggleUserActive: (id) => {
    const actor = get().currentUser;
    const target = get().users.find((u) => u.id === id);
    if (!target) return;
    set((state) => ({
      users: state.users.map((u) => (u.id === id ? { ...u, isActive: !u.isActive } : u)),
      auditLogs: [
        makeAudit(
          actor,
          target.isActive ? 'USER_DEACTIVATE' : 'USER_REACTIVATE',
          target.username,
        ),
        ...state.auditLogs,
      ],
    }));
  },

  updateEngineSettings: (patch) => {
    const actor = get().currentUser;
    set((state) => ({
      engineSettings: { ...state.engineSettings, ...patch },
      auditLogs: [makeAudit(actor, 'ENGINE_CONFIG_UPDATE', 'simulation-defaults'), ...state.auditLogs],
    }));
  },

  resetDemoData: () => {
    set({
      cases: structuredClone(MOCK_CASES),
      users: structuredClone(MOCK_USERS),
      evidenceFiles: structuredClone(MOCK_EVIDENCE),
      events: structuredClone(MOCK_EVENTS),
      rules: structuredClone(MOCK_RULES),
      findings: structuredClone(MOCK_FINDINGS),
      incidents: structuredClone(MOCK_INCIDENTS),
      timeline: structuredClone(MOCK_TIMELINE),
      infrastructure: structuredClone(MOCK_INFRASTRUCTURE),
      custodyLogs: structuredClone(MOCK_CUSTODY_LOGS),
      reports: structuredClone(MOCK_REPORTS),
      auditLogs: structuredClone(MOCK_AUDIT_LOGS),
      engineSettings: structuredClone(MOCK_ENGINE_SETTINGS),
      activeCaseId: 'all',
      dateRange: '24h',
      globalSearch: '',
    });
    get().pushToast({
      tone: 'emerald',
      title: 'Mock dataset restored',
      detail: 'All simulated incidents, triage states, and uploads were reset.',
    });
  },
}));

/** Helper mapping source types to labels */
export const SOURCE_TYPE_LABELS: Record<SourceType, string> = {
  server: 'Server',
  auth: 'Auth',
  network: 'Network',
};
