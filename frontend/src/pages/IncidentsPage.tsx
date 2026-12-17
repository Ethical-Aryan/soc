import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Clock, FileText, MessageSquarePlus, Share2 } from 'lucide-react';
import { EmptyState } from '@/components/feedback/Feedback';
import {
  Button,
  Input,
  PageHeader,
  Panel,
  RoleBadge,
  Select,
  SeverityBadge,
  StatusBadge,
  Textarea,
} from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import type { IncidentStatus, Severity } from '@/types/forensics';
import { cn } from '@/utils/cn';
import { formatDurationMinutes, formatUtcTimestamp } from '@/utils/format';

export function IncidentsPage() {
  const navigate = useNavigate();
  const activeCaseId = useVaultStore((s) => s.activeCaseId);
  const globalSearch = useVaultStore((s) => s.globalSearch);
  const incidents = useVaultStore((s) => s.incidents);
  const findings = useVaultStore((s) => s.findings);
  const events = useVaultStore((s) => s.events);
  const currentUser = useVaultStore((s) => s.currentUser);
  const updateIncidentStatus = useVaultStore((s) => s.updateIncidentStatus);
  const addIncidentNote = useVaultStore((s) => s.addIncidentNote);
  const pushToast = useVaultStore((s) => s.pushToast);

  const [statusFilter, setStatusFilter] = useState<'all' | IncidentStatus>('all');
  const [sevFilter, setSevFilter] = useState<'all' | Severity>('all');
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string>(incidents[0]?.id ?? '');
  const [detailTab, setDetailTab] = useState<'summary' | 'findings' | 'events' | 'notes'>('summary');
  const [noteInput, setNoteInput] = useState('');

  const filteredIncidents = useMemo(() => {
    const q = (search || globalSearch).trim().toLowerCase();
    return incidents.filter((inc) => {
      if (activeCaseId !== 'all' && inc.caseId !== activeCaseId) return false;
      if (statusFilter !== 'all' && inc.status !== statusFilter) return false;
      if (sevFilter !== 'all' && inc.severity !== sevFilter) return false;
      if (!q) return true;
      return (
        inc.incidentCode.toLowerCase().includes(q) ||
        inc.title.toLowerCase().includes(q) ||
        inc.primarySrcIp.toLowerCase().includes(q) ||
        inc.affectedHosts.some((h) => h.toLowerCase().includes(q))
      );
    });
  }, [incidents, activeCaseId, statusFilter, sevFilter, search, globalSearch]);

  const activeIncident =
    filteredIncidents.find((i) => i.id === selectedId) ?? filteredIncidents[0] ?? null;

  const linkedFindings = useMemo(() => {
    if (!activeIncident) return [];
    return findings.filter((f) => activeIncident.findingIds.includes(f.id));
  }, [activeIncident, findings]);

  const linkedEvents = useMemo(() => {
    const ids = new Set(linkedFindings.flatMap((f) => f.eventIds));
    return events.filter((e) => ids.has(e.id));
  }, [linkedFindings, events]);

  const handleStatusChange = (status: IncidentStatus) => {
    if (!activeIncident) return;
    if (currentUser.role === 'viewer') {
      pushToast({
        tone: 'amber',
        title: 'RBAC restriction (simulated)',
        detail: 'Viewer role cannot update incident status.',
      });
      return;
    }
    updateIncidentStatus(activeIncident.id, status);
    pushToast({ tone: 'emerald', title: `${activeIncident.incidentCode} status → ${status}` });
  };

  const handleAddNote = () => {
    if (!activeIncident || !noteInput.trim()) return;
    if (currentUser.role === 'viewer') {
      pushToast({
        tone: 'amber',
        title: 'RBAC restriction (simulated)',
        detail: 'Viewer role cannot append investigation notes.',
      });
      return;
    }
    addIncidentNote(activeIncident.id, noteInput);
    setNoteInput('');
    pushToast({ tone: 'emerald', title: 'Analyst note appended to incident' });
  };

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Investigations"
        title="Incident Investigation"
        description="Correlated multi-stage attack clusters, linked findings, raw evidence, and investigator notes."
      />

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Left Incident Queue */}
        <Panel
          className="xl:col-span-4"
          title="Incident Queue"
          subtitle={`${filteredIncidents.length} incident(s)`}
          noPadding
        >
          <div className="p-3 border-b border-vg-border bg-vg-void/60 space-y-2">
            <Input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search code, host, or IP…"
              className="w-full h-7 font-mono text-[11px]"
            />
            <div className="grid grid-cols-2 gap-2">
              <Select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value as 'all' | IncidentStatus)}
                className="h-7 text-[11px]"
              >
                <option value="all">All Statuses</option>
                <option value="open">Open</option>
                <option value="investigating">Investigating</option>
                <option value="contained">Contained</option>
                <option value="resolved">Resolved</option>
              </Select>
              <Select
                value={sevFilter}
                onChange={(e) => setSevFilter(e.target.value as 'all' | Severity)}
                className="h-7 text-[11px]"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
              </Select>
            </div>
          </div>

          {filteredIncidents.length === 0 ? (
            <div className="p-4">
              <EmptyState
                title="No matching incidents"
                description="Clear filters to view all correlated incidents."
                actionLabel="Reset"
                onAction={() => {
                  setSearch('');
                  setStatusFilter('all');
                  setSevFilter('all');
                }}
              />
            </div>
          ) : (
            <div className="divide-y divide-vg-border">
              {filteredIncidents.map((inc) => {
                const selected = activeIncident?.id === inc.id;
                return (
                  <button
                    key={inc.id}
                    type="button"
                    onClick={() => {
                      setSelectedId(inc.id);
                      setDetailTab('summary');
                    }}
                    className={cn(
                      'w-full text-left p-3.5 transition-colors border-l-2 cursor-pointer',
                      selected
                        ? 'bg-vg-elevated border-l-vg-emerald'
                        : 'border-l-transparent hover:bg-vg-hover/70',
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] font-semibold text-vg-emerald">
                        {inc.incidentCode}
                      </span>
                      <SeverityBadge severity={inc.severity} />
                    </div>
                    <div className="text-[12px] font-medium text-vg-text mt-1.5 leading-snug">
                      {inc.title}
                    </div>
                    <div className="flex items-center justify-between gap-2 mt-2.5 text-[10px] font-mono text-vg-text-muted">
                      <span>{inc.primarySrcIp}</span>
                      <StatusBadge status={inc.status} />
                    </div>
                    <div className="mt-2 flex items-center justify-between text-[10px] font-mono text-vg-text-dim tabular-nums">
                      <span>{inc.findingIds.length} findings</span>
                      <span>dwell {formatDurationMinutes(inc.dwellTimeMinutes)}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </Panel>

        {/* Right Detail Workspace */}
        <div className="xl:col-span-8 min-w-0">
          {!activeIncident ? (
            <EmptyState
              title="Select an incident to investigate"
              description="Choose any correlated incident from the queue to inspect evidence, timeline, and analyst notes."
            />
          ) : (
            <Panel
              title={
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-vg-emerald">{activeIncident.incidentCode}</span>
                  <SeverityBadge severity={activeIncident.severity} />
                  <StatusBadge status={activeIncident.status} />
                </div>
              }
              actions={
                <div className="flex flex-wrap items-center gap-2">
                  <Select
                    value={activeIncident.status}
                    onChange={(e) => handleStatusChange(e.target.value as IncidentStatus)}
                    aria-label="Update incident status"
                    className="h-7 text-[11px] font-mono"
                  >
                    <option value="open">OPEN</option>
                    <option value="investigating">INVESTIGATING</option>
                    <option value="contained">CONTAINED</option>
                    <option value="resolved">RESOLVED</option>
                  </Select>
                  <Button
                    variant="secondary"
                    size="xs"
                    onClick={() => navigate(`/timeline?incident=${activeIncident.id}`)}
                  >
                    <Clock className="w-3 h-3" />
                    Timeline
                  </Button>
                  <Button
                    variant="secondary"
                    size="xs"
                    onClick={() => navigate(`/graph?incident=${activeIncident.id}`)}
                  >
                    <Share2 className="w-3 h-3" />
                    Graph
                  </Button>
                  <Button
                    variant="primary"
                    size="xs"
                    onClick={() => navigate(`/reports?incident=${activeIncident.id}`)}
                  >
                    <FileText className="w-3 h-3" />
                    Report
                  </Button>
                </div>
              }
              noPadding
            >
              <div className="p-5 border-b border-vg-border">
                <h2 className="text-[18px] font-semibold text-vg-text">{activeIncident.title}</h2>
                <p className="text-[12px] text-vg-text-secondary leading-relaxed mt-2">
                  {activeIncident.summary}
                </p>

                {/* Kill-chain progression strip */}
                <div className="mt-4">
                  <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted mb-2">
                    Reconstructed Kill-Chain Progression
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {activeIncident.killChainStages.map((stage, idx) => (
                      <div key={stage} className="flex items-center gap-1.5">
                        <span className="px-2 py-1 text-[10px] font-mono uppercase bg-vg-void border border-vg-border-strong text-vg-text rounded-[2px]">
                          <span className="text-vg-emerald mr-1">{idx + 1}.</span>
                          {stage}
                        </span>
                        {idx < activeIncident.killChainStages.length - 1 && (
                          <span className="text-vg-text-dim font-mono text-[11px]">→</span>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {/* Detail tabs */}
              <div className="flex border-b border-vg-border bg-vg-void/70 overflow-x-auto">
                {(
                  [
                    ['summary', 'Overview'],
                    ['findings', `Linked Findings (${linkedFindings.length})`],
                    ['events', `Evidence Logs (${linkedEvents.length})`],
                    ['notes', `Analyst Notes (${activeIncident.notes.length})`],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setDetailTab(key)}
                    className={cn(
                      'px-4 py-2.5 text-[11px] font-mono uppercase tracking-[0.06em] border-b-2 transition-colors whitespace-nowrap cursor-pointer',
                      detailTab === key
                        ? 'border-b-vg-emerald text-vg-emerald-bright bg-vg-panel'
                        : 'border-b-transparent text-vg-text-muted hover:text-vg-text',
                    )}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <div className="p-5">
                {detailTab === 'summary' && (
                  <div className="space-y-4">
                    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-[11px] font-mono">
                      {[
                        ['Primary Actor IP', activeIncident.primarySrcIp],
                        ['Confidence', `${Math.round(activeIncident.confidenceScore * 100)}%`],
                        ['Dwell Time', formatDurationMinutes(activeIncident.dwellTimeMinutes)],
                        ['Window Start', formatUtcTimestamp(activeIncident.startTime, false)],
                      ].map(([k, v]) => (
                        <div key={k} className="p-3 border border-vg-border bg-vg-void rounded-[2px]">
                          <div className="text-[10px] uppercase text-vg-text-dim">{k}</div>
                          <div className="text-[13px] text-vg-text mt-1 tabular-nums">{v}</div>
                        </div>
                      ))}
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                      <div className="p-3.5 border border-vg-border bg-vg-void rounded-[2px]">
                        <div className="text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted mb-2">
                          Impacted Hosts ({activeIncident.affectedHosts.length})
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {activeIncident.affectedHosts.map((host) => (
                            <span
                              key={host}
                              className="px-2 py-1 text-[11px] font-mono border border-vg-critical-border bg-vg-critical-bg text-vg-critical rounded-[2px]"
                            >
                              {host}
                            </span>
                          ))}
                        </div>
                      </div>
                      <div className="p-3.5 border border-vg-border bg-vg-void rounded-[2px]">
                        <div className="text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted mb-2">
                          Impacted Identities ({activeIncident.affectedUsers.length})
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {activeIncident.affectedUsers.length > 0 ? (
                            activeIncident.affectedUsers.map((user) => (
                              <span
                                key={user}
                                className="px-2 py-1 text-[11px] font-mono border border-vg-amber-border bg-vg-amber-bg text-vg-amber rounded-[2px]"
                              >
                                {user}
                              </span>
                            ))
                          ) : (
                            <span className="text-[11px] text-vg-text-dim">
                              No authenticated identities affected.
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {detailTab === 'findings' && (
                  <div className="space-y-2.5">
                    {linkedFindings.map((f) => (
                      <div
                        key={f.id}
                        className="p-3.5 border border-vg-border bg-vg-void rounded-[2px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-[11px] text-vg-emerald">{f.ruleCode}</span>
                            <span className="text-[12px] font-semibold text-vg-text">{f.title}</span>
                          </div>
                          <div className="flex items-center gap-2">
                            <SeverityBadge severity={f.severity} />
                            <StatusBadge status={f.triageStatus} />
                          </div>
                        </div>
                        <p className="text-[11px] text-vg-text-secondary mt-1.5">{f.description}</p>
                        <div className="text-[10px] font-mono text-vg-text-dim mt-2">
                          {f.mitreTactic} · {f.mitreTechnique} · First seen{' '}
                          {formatUtcTimestamp(f.firstSeenAt)}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {detailTab === 'events' && (
                  <div className="space-y-2.5">
                    {linkedEvents.map((evt) => (
                      <div
                        key={evt.id}
                        className="p-3 border border-vg-border-strong bg-[#050709] rounded-[2px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-vg-text-muted mb-1.5">
                          <span className="flex items-center gap-2">
                            <SeverityBadge severity={evt.severity} />
                            <span className="uppercase">{evt.sourceType}</span>
                            <span>Line #{evt.lineNumber}</span>
                          </span>
                          <span>{formatUtcTimestamp(evt.timestamp)}</span>
                        </div>
                        <pre className="text-[11px] font-mono text-vg-emerald-bright whitespace-pre-wrap break-all">
                          {evt.rawMessage}
                        </pre>
                      </div>
                    ))}
                  </div>
                )}

                {detailTab === 'notes' && (
                  <div className="space-y-4">
                    <div className="space-y-2">
                      <Textarea
                        rows={3}
                        value={noteInput}
                        onChange={(e) => setNoteInput(e.target.value)}
                        placeholder="Record forensic hypothesis, containment step, or evidence verification note…"
                        className="w-full"
                      />
                      <div className="flex justify-end">
                        <Button
                          variant="primary"
                          size="sm"
                          disabled={!noteInput.trim()}
                          onClick={handleAddNote}
                        >
                          <MessageSquarePlus className="w-3.5 h-3.5" />
                          Append Note
                        </Button>
                      </div>
                    </div>

                    <div className="space-y-2.5 pt-2 border-t border-vg-border">
                      {activeIncident.notes.length === 0 ? (
                        <p className="text-[12px] text-vg-text-muted">
                          No investigation notes recorded yet for this incident.
                        </p>
                      ) : (
                        activeIncident.notes.map((note) => (
                          <div
                            key={note.id}
                            className="p-3.5 border border-vg-border bg-vg-void rounded-[2px]"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2">
                                <span className="text-[12px] font-semibold text-vg-text">
                                  {note.author}
                                </span>
                                <RoleBadge role={note.authorRole} />
                              </div>
                              <span className="text-[10px] font-mono text-vg-text-dim">
                                {formatUtcTimestamp(note.createdAt)}
                              </span>
                            </div>
                            <p className="text-[12px] text-vg-text-secondary mt-2 leading-relaxed">
                              {note.content}
                            </p>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}
              </div>
            </Panel>
          )}
        </div>
      </div>
    </div>
  );
}
