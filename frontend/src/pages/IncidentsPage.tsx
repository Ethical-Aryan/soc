import { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Clock, FileText, GitMerge, MessageSquarePlus, Share2 } from 'lucide-react';
import {
  addBackendIncidentNote,
  getBackendIncidentDetail,
  listBackendIncidents,
  triggerBackendReconstruction,
  updateBackendIncidentStatus,
  type BackendIncidentBrief,
  type BackendIncidentDetail,
} from '@/api/client';
import { EmptyState, TableSkeleton } from '@/components/feedback/Feedback';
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
import type { IncidentStatus, Severity, UserRole } from '@/types/forensics';
import { cn } from '@/utils/cn';
import { formatDurationMinutes, formatUtcTimestamp } from '@/utils/format';

function asNumber(v: string | number | null | undefined): number {
  if (typeof v === 'number') return Number.isFinite(v) ? v : 0;
  if (typeof v === 'string') {
    const parsed = Number.parseFloat(v);
    return Number.isFinite(parsed) ? parsed : 0;
  }
  return 0;
}

export function IncidentsPage() {
  const navigate = useNavigate();
  const apiToken = useVaultStore((s) => s.apiToken);
  const globalSearch = useVaultStore((s) => s.globalSearch);
  const refreshTick = useVaultStore((s) => s.refreshTick);
  const pushToast = useVaultStore((s) => s.pushToast);

  const [statusFilter, setStatusFilter] = useState<'all' | IncidentStatus>('all');
  const [sevFilter, setSevFilter] = useState<'all' | Severity>('all');
  const [search, setSearch] = useState('');
  const [detailTab, setDetailTab] = useState<'summary' | 'events' | 'notes'>('summary');
  const [noteInput, setNoteInput] = useState('');

  const [incidents, setIncidents] = useState<BackendIncidentBrief[]>([]);
  const [selectedId, setSelectedId] = useState<string>('');
  const [detail, setDetail] = useState<BackendIncidentDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reconstructing, setReconstructing] = useState(false);

  const loadIncidents = useCallback(async () => {
    if (!apiToken) return;
    setLoading(true);
    setError(null);
    try {
      const res = await listBackendIncidents(apiToken);
      setIncidents(res.items);
      if (res.items.length > 0) {
        setSelectedId((prev) =>
          prev && res.items.some((i) => i.id === prev) ? prev : res.items[0].id,
        );
      } else {
        setSelectedId('');
        setDetail(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch correlated incidents.');
    } finally {
      setLoading(false);
    }
  }, [apiToken]);

  useEffect(() => {
    void loadIncidents();
  }, [loadIncidents, refreshTick]);

  const filteredIncidents = useMemo(() => {
    const q = (search || globalSearch).trim().toLowerCase();
    return incidents.filter((inc) => {
      if (statusFilter !== 'all' && inc.status !== statusFilter) return false;
      if (sevFilter !== 'all' && inc.severity !== sevFilter) return false;
      if (!q) return true;
      return (
        inc.incident_code.toLowerCase().includes(q) ||
        inc.title.toLowerCase().includes(q) ||
        (inc.primary_src_ip ?? '').toLowerCase().includes(q) ||
        inc.affected_hosts.some((h) => h.toLowerCase().includes(q))
      );
    });
  }, [incidents, statusFilter, sevFilter, search, globalSearch]);

  const activeSummary =
    filteredIncidents.find((i) => i.id === selectedId) ?? filteredIncidents[0] ?? null;

  const activeId = activeSummary?.id ?? null;

  useEffect(() => {
    if (!apiToken || !activeId) {
      if (!activeId) setDetail(null);
      return;
    }
    let cancelled = false;
    void getBackendIncidentDetail(apiToken, activeId)
      .then((res) => {
        if (!cancelled) setDetail(res);
      })
      .catch((err) => {
        if (!cancelled) {
          pushToast({
            tone: 'amber',
            title: 'Failed to fetch incident detail',
            detail: err instanceof Error ? err.message : 'Request failed.',
          });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [apiToken, activeId, pushToast]);

  const handleRunReconstruction = async () => {
    if (!apiToken) return;
    setReconstructing(true);
    try {
      const res = await triggerBackendReconstruction(apiToken);
      pushToast({
        tone: 'emerald',
        title: 'Reconstruction complete',
        detail: `${res.events_evaluated} event(s) evaluated · ${res.new_incidents} new incident(s).`,
      });
      await loadIncidents();
    } catch (err) {
      pushToast({
        tone: 'amber',
        title: 'Reconstruction failed',
        detail: err instanceof Error ? err.message : 'Unable to run attack reconstruction.',
      });
    } finally {
      setReconstructing(false);
    }
  };

  const handleStatusChange = async (status: IncidentStatus) => {
    if (!apiToken || !detail) return;
    try {
      const updated = await updateBackendIncidentStatus(apiToken, detail.id, status);
      setDetail(updated);
      setIncidents((prev) => prev.map((i) => (i.id === updated.id ? updated : i)));
      pushToast({ tone: 'emerald', title: `${updated.incident_code} status → ${status}` });
    } catch (err) {
      pushToast({
        tone: 'amber',
        title: 'Status update denied',
        detail: err instanceof Error ? err.message : 'Unable to update incident status.',
      });
    }
  };

  const handleAddNote = async () => {
    if (!apiToken || !detail || !noteInput.trim()) return;
    try {
      const note = await addBackendIncidentNote(apiToken, detail.id, noteInput.trim());
      setDetail((prev) => (prev ? { ...prev, notes: [note, ...prev.notes] } : prev));
      setNoteInput('');
      pushToast({ tone: 'emerald', title: 'Analyst note saved' });
    } catch (err) {
      pushToast({
        tone: 'amber',
        title: 'Unable to save note',
        detail: err instanceof Error ? err.message : 'Note request failed.',
      });
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Incidents"
        actions={
          <Button
            size="sm"
            variant="primary"
            disabled={reconstructing}
            onClick={() => void handleRunReconstruction()}
          >
            <GitMerge className="w-3.5 h-3.5" />
            {reconstructing ? 'Reconstructing…' : 'Run Reconstruction'}
          </Button>
        }
      />

      {error && (
        <div className="p-3 border border-vg-critical-border bg-vg-critical-bg text-[11px] font-mono text-vg-critical rounded-[2px]">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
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
                <option value="low">Low</option>
              </Select>
            </div>
          </div>

          {loading && incidents.length === 0 ? (
            <div className="p-4">
              <TableSkeleton rows={4} />
            </div>
          ) : filteredIncidents.length === 0 ? (
            <div className="p-4">
              <EmptyState
                title="No incidents reconstructed yet"
                description="Ingest logs, run a scan, and run reconstruction to cluster attack paths."
                actionLabel="Run Reconstruction"
                onAction={() => void handleRunReconstruction()}
              />
            </div>
          ) : (
            <div className="divide-y divide-vg-border">
              {filteredIncidents.map((inc) => {
                const selected = activeSummary?.id === inc.id;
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
                        {inc.incident_code}
                      </span>
                      <SeverityBadge severity={inc.severity} />
                    </div>
                    <div className="text-[12px] font-medium text-vg-text mt-1.5 leading-snug">
                      {inc.title}
                    </div>
                    <div className="flex items-center justify-between gap-2 mt-2.5 text-[10px] font-mono text-vg-text-muted">
                      <span>{inc.primary_src_ip ?? 'No primary IP'}</span>
                      <StatusBadge status={inc.status} />
                    </div>
                    <div className="mt-2 flex items-center justify-between text-[10px] font-mono text-vg-text-dim tabular-nums">
                      <span>{inc.observed_stages.length} stage(s)</span>
                      <span>dwell {formatDurationMinutes(Math.round(inc.dwell_time_seconds / 60))}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </Panel>

        <div className="xl:col-span-8 min-w-0">
          {!detail ? (
            <EmptyState
              title="Select an incident"
              description="Choose a correlated incident from the queue or run reconstruction."
            />
          ) : (
            <Panel
              title={
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-vg-emerald">{detail.incident_code}</span>
                  <SeverityBadge severity={detail.severity} />
                  <StatusBadge status={detail.status} />
                </div>
              }
              actions={
                <div className="flex flex-wrap items-center gap-2">
                  <Select
                    value={detail.status}
                    onChange={(e) => void handleStatusChange(e.target.value as IncidentStatus)}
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
                    onClick={() => navigate(`/timeline?incident=${detail.id}`)}
                  >
                    <Clock className="w-3 h-3" />
                    Timeline
                  </Button>
                  <Button
                    variant="secondary"
                    size="xs"
                    onClick={() => navigate(`/graph?incident=${detail.id}`)}
                  >
                    <Share2 className="w-3 h-3" />
                    Graph
                  </Button>
                  <Button
                    variant="primary"
                    size="xs"
                    onClick={() => navigate(`/reports?incident=${detail.id}`)}
                  >
                    <FileText className="w-3 h-3" />
                    Report
                  </Button>
                </div>
              }
              noPadding
            >
              <div className="p-5 border-b border-vg-border">
                <h2 className="text-[18px] font-semibold text-vg-text">{detail.title}</h2>
                <p className="text-[12px] text-vg-text-secondary leading-relaxed mt-2">
                  {detail.summary}
                </p>

                {detail.observed_stages.length > 0 && (
                  <div className="mt-4">
                    <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted mb-2">
                      Observed Stages
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {detail.observed_stages.map((stage, idx) => (
                        <div key={`${stage}-${idx}`} className="flex items-center gap-1.5">
                          <span className="px-2 py-1 text-[10px] font-mono uppercase bg-vg-void border border-vg-border-strong text-vg-text rounded-[2px]">
                            <span className="text-vg-emerald mr-1">{idx + 1}.</span>
                            {stage}
                          </span>
                          {idx < detail.observed_stages.length - 1 && (
                            <span className="text-vg-text-dim font-mono text-[11px]">→</span>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <div className="flex border-b border-vg-border bg-vg-void/70 overflow-x-auto">
                {(
                  [
                    ['summary', 'Overview'],
                    ['events', `Evidence Logs (${detail.linked_events.length})`],
                    ['notes', `Analyst Notes (${detail.notes.length})`],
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
                        ['Primary Actor IP', detail.primary_src_ip ?? '—'],
                        ['Confidence', `${Math.round(asNumber(detail.confidence_score) * 100)}%`],
                        ['Dwell Time', formatDurationMinutes(Math.round(detail.dwell_time_seconds / 60))],
                        ['Window Start', formatUtcTimestamp(detail.first_seen_at, false)],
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
                          Impacted Hosts ({detail.affected_hosts.length})
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {detail.affected_hosts.length === 0 ? (
                            <span className="text-[11px] text-vg-text-dim">None recorded.</span>
                          ) : (
                            detail.affected_hosts.map((host) => (
                              <span
                                key={host}
                                className="px-2 py-1 text-[11px] font-mono border border-vg-critical-border bg-vg-critical-bg text-vg-critical rounded-[2px]"
                              >
                                {host}
                              </span>
                            ))
                          )}
                        </div>
                      </div>
                      <div className="p-3.5 border border-vg-border bg-vg-void rounded-[2px]">
                        <div className="text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted mb-2">
                          Impacted Identities ({detail.affected_users.length})
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {detail.affected_users.length > 0 ? (
                            detail.affected_users.map((user) => (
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

                    {detail.missing_evidence.length > 0 && (
                      <div className="p-3.5 border border-vg-amber-border bg-vg-amber-bg/30 rounded-[2px]">
                        <div className="text-[10px] font-mono uppercase tracking-[0.08em] text-vg-amber mb-1.5">
                          Telemetry Gaps ({detail.uncertain_links_count} uncertain links)
                        </div>
                        <ul className="list-disc pl-4 space-y-1 text-[11px] text-vg-text-secondary">
                          {detail.missing_evidence.map((gap) => (
                            <li key={gap}>{gap}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}

                {detailTab === 'events' && (
                  <div className="space-y-2.5">
                    {detail.linked_events.map(({ id, role_in_incident, sequence_order, event }) => (
                      <div
                        key={id}
                        className="p-3 border border-vg-border-strong bg-[#050709] rounded-[2px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-vg-text-muted mb-1.5">
                          <span className="flex items-center gap-2">
                            <span className="text-vg-emerald">#{sequence_order}</span>
                            <SeverityBadge severity={event.severity} />
                            <span className="uppercase">{event.source_type}</span>
                            <span>{role_in_incident}</span>
                          </span>
                          <span>{formatUtcTimestamp(event.timestamp)}</span>
                        </div>
                        <pre className="text-[11px] font-mono text-vg-emerald-bright whitespace-pre-wrap break-all">
                          {event.raw_log}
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
                        placeholder="Record investigation note…"
                        className="w-full"
                      />
                      <div className="flex justify-end">
                        <Button
                          variant="primary"
                          size="sm"
                          disabled={!noteInput.trim()}
                          onClick={() => void handleAddNote()}
                        >
                          <MessageSquarePlus className="w-3.5 h-3.5" />
                          Append Note
                        </Button>
                      </div>
                    </div>

                    <div className="space-y-2.5 pt-2 border-t border-vg-border">
                      {detail.notes.length === 0 ? (
                        <p className="text-[12px] text-vg-text-muted">No notes recorded yet.</p>
                      ) : (
                        detail.notes.map((note) => (
                          <div
                            key={note.id}
                            className="p-3.5 border border-vg-border bg-vg-void rounded-[2px]"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2">
                                <span className="text-[12px] font-semibold text-vg-text">
                                  {note.author_name}
                                </span>
                                <RoleBadge role={note.author_role as UserRole} />
                              </div>
                              <span className="text-[10px] font-mono text-vg-text-dim">
                                {formatUtcTimestamp(note.created_at)}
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
