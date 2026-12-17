import { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Link2,
  Pin,
  Plus,
  RefreshCw,
  SlidersHorizontal,
} from 'lucide-react';
import {
  getBackendIncidentTimeline,
  listBackendIncidents,
  triggerBackendReconstruction,
  type BackendCorrelationEdge,
  type BackendIncidentBrief,
  type BackendIncidentTimeline,
} from '@/api/client';
import { EmptyState, ModalDialog } from '@/components/feedback/Feedback';
import {
  Button,
  Input,
  PageHeader,
  Panel,
  Select,
  SeverityBadge,
  Textarea,
} from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import type { KillChainPhase, Severity } from '@/types/forensics';
import { cn } from '@/utils/cn';
import { formatUtcTimestamp } from '@/utils/format';

type EpistemicClass = 'confirmed_observation' | 'suspicious_indicator' | 'analyst_hypothesis';

interface UnifiedTimelineEntry {
  id: string;
  eventRefId: string; // matches correlation edge endpoints
  timestamp: string;
  eventType: string;
  sourceIp: string | null;
  destinationIp: string | null;
  account: string | null;
  hostname: string | null;
  resource: string | null;
  detectionRule: string | null;
  mitreTechnique: string | null;
  severity: Severity;
  evidenceReference: string;
  rawLog: string | null;
  classification: EpistemicClass;
  stage: string | null;
  note: string | null;
  missingFields: string[];
  relatedIds: string[];
  isPinned?: boolean;
  isMock?: boolean;
}

const EPISTEMIC_META: Record<EpistemicClass, { label: string; style: string; dot: string }> = {
  confirmed_observation: {
    label: 'Confirmed Observation',
    style: 'border-vg-emerald-border bg-vg-emerald-bg text-vg-emerald-bright',
    dot: 'bg-vg-emerald',
  },
  suspicious_indicator: {
    label: 'Suspicious Indicator',
    style: 'border-vg-amber-border bg-vg-amber-bg text-vg-amber',
    dot: 'bg-vg-amber',
  },
  analyst_hypothesis: {
    label: 'Analyst Hypothesis',
    style: 'border-vg-border-strong bg-vg-elevated text-vg-text-secondary border-dashed',
    dot: 'bg-vg-text-muted',
  },
};

const MOCK_PHASES: KillChainPhase[] = [
  'Reconnaissance',
  'Initial Access',
  'Credential Access',
  'Execution',
  'Privilege Escalation',
  'Lateral Movement',
  'Collection',
  'Exfiltration',
];

export function TimelinePage() {
  const [searchParams] = useSearchParams();
  const sessionMode = useVaultStore((s) => s.sessionMode);
  const apiToken = useVaultStore((s) => s.apiToken);
  const mockIncidents = useVaultStore((s) => s.incidents);
  const mockTimeline = useVaultStore((s) => s.timeline);
  const currentUser = useVaultStore((s) => s.currentUser);
  const togglePin = useVaultStore((s) => s.togglePinTimeline);
  const addTimelineNote = useVaultStore((s) => s.addTimelineNote);
  const pushToast = useVaultStore((s) => s.pushToast);

  const isLive = sessionMode === 'live' && Boolean(apiToken);
  const [incidentId, setIncidentId] = useState(
    searchParams.get('incident') ?? mockIncidents[0]?.id ?? 'inc-01',
  );

  // Filters (extra strips collapsed by default for immediate timeline focus)
  const [showFilters, setShowFilters] = useState(false);
  const [eventTypeFilter, setEventTypeFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [classFilter, setClassFilter] = useState<'all' | EpistemicClass>('all');
  const [stageFilter, setStageFilter] = useState('all');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [highlightedId, setHighlightedId] = useState<string | null>(null);

  // Mock Add Analyst Note modal
  const [modalOpen, setModalOpen] = useState(false);
  const [notePhase, setNotePhase] = useState<KillChainPhase>('Collection');
  const [noteSeverity, setNoteSeverity] = useState<Severity>('medium');
  const [noteTitle, setNoteTitle] = useState('');
  const [noteBody, setNoteBody] = useState('');

  // Live API reconstruction state
  const [liveError, setLiveError] = useState<string | null>(null);
  const [liveBusy, setLiveBusy] = useState(false);
  const [liveIncidents, setLiveIncidents] = useState<BackendIncidentBrief[]>([]);
  const [liveIncidentId, setLiveIncidentId] = useState<string>('');
  const [liveTimeline, setLiveTimeline] = useState<BackendIncidentTimeline | null>(null);

  const loadLiveIncident = useCallback(async (token: string, id: string) => {
    setLiveBusy(true);
    setLiveError(null);
    try {
      const tl = await getBackendIncidentTimeline(token, id);
      setLiveTimeline(tl);
      setLiveIncidentId(id);
      setHighlightedId(null);
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : 'Failed to load incident timeline.');
    } finally {
      setLiveBusy(false);
    }
  }, []);

  useEffect(() => {
    if (!isLive || !apiToken) {
      setLiveIncidents([]);
      setLiveTimeline(null);
      setLiveIncidentId('');
      return;
    }
    let cancelled = false;
    setLiveBusy(true);
    setLiveError(null);
    listBackendIncidents(apiToken)
      .then(async (incs) => {
        if (cancelled) return;
        setLiveIncidents(incs.items);
        const preferred = searchParams.get('incident');
        const target =
          (preferred && incs.items.find((i) => i.id === preferred)?.id) || incs.items[0]?.id;
        if (target) {
          await loadLiveIncident(apiToken, target);
        } else {
          setLiveBusy(false);
        }
      })
      .catch((err) => {
        if (cancelled) return;
        setLiveError(err instanceof Error ? err.message : 'Failed to load live incidents.');
        setLiveBusy(false);
      });
    return () => {
      cancelled = true;
    };
  }, [isLive, apiToken, searchParams, loadLiveIncident]);

  const handleRunReconstruction = async () => {
    if (!apiToken) return;
    setLiveBusy(true);
    setLiveError(null);
    try {
      const res = await triggerBackendReconstruction(apiToken);
      pushToast({
        tone: 'emerald',
        title: 'Reconstruction completed',
        detail: `${res.new_incidents} new incident(s) from ${res.events_evaluated} event(s).`,
      });
      const incs = await listBackendIncidents(apiToken);
      setLiveIncidents(incs.items);
      if (incs.items.length > 0) {
        await loadLiveIncident(apiToken, incs.items[0].id);
      }
    } catch (err) {
      setLiveError(err instanceof Error ? err.message : 'Reconstruction run failed.');
    } finally {
      setLiveBusy(false);
    }
  };

  // Build unified entries strictly separated by sessionMode
  const mockIncident = mockIncidents.find((i) => i.id === incidentId) ?? mockIncidents[0];
  const { entries, observedStages, missingEvidence, correlations, headerTitle, dwellSec } =
    useMemo(() => {
      if (isLive) {
        if (!liveTimeline) {
          return {
            entries: [] as UnifiedTimelineEntry[],
            observedStages: [] as string[],
            missingEvidence: [] as string[],
            correlations: [] as BackendCorrelationEdge[],
            headerTitle: 'No live reconstructed incident loaded',
            dwellSec: 0,
          };
        }
        return {
          entries: liveTimeline.items.map<UnifiedTimelineEntry>((item) => ({
            id: item.id,
            eventRefId: item.security_event_id,
            timestamp: item.timestamp,
            eventType: item.event_type,
            sourceIp: item.source_ip,
            destinationIp: item.destination_ip,
            account: item.username,
            hostname: item.hostname,
            resource: item.resource,
            detectionRule: item.detection_rule,
            mitreTechnique: item.mitre_technique,
            severity: item.severity,
            evidenceReference: item.evidence_reference,
            rawLog: item.raw_log,
            classification: item.classification,
            stage: item.attack_stage,
            note: item.note,
            missingFields: item.missing_fields,
            relatedIds: item.related_event_ids,
            isMock: false,
          })),
          observedStages: liveTimeline.observed_stages,
          missingEvidence: liveTimeline.missing_evidence,
          correlations: liveTimeline.correlations,
          headerTitle: `${liveTimeline.incident_code} · ${liveTimeline.title}`,
          dwellSec: liveTimeline.dwell_time_seconds,
        };
      }

      const rawMock = mockTimeline
        .filter((t) => t.incidentId === incidentId)
        .sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());

      // Compute deterministic related groups in mock mode (same actor or host)
      const mapped = rawMock.map<UnifiedTimelineEntry>((t) => {
        const cls: EpistemicClass = t.isAnalystNote
          ? 'analyst_hypothesis'
          : t.severity === 'critical'
            ? 'confirmed_observation'
            : 'suspicious_indicator';
        const related = rawMock
          .filter((o) => o.id !== t.id && (o.host === t.host || o.actor === t.actor))
          .map((o) => o.id);
        return {
          id: t.id,
          eventRefId: t.id,
          timestamp: t.timestamp,
          eventType: t.sourceType,
          sourceIp: t.actor.includes('→') ? t.actor.split('→')[0].trim() : null,
          destinationIp: t.host,
          account: t.actor,
          hostname: t.host,
          resource: null,
          detectionRule: t.findingId ? t.findingId.toUpperCase() : null,
          mitreTechnique: null,
          severity: t.severity,
          evidenceReference: t.eventId ? `mock_fixture (${t.eventId})` : 'analyst_note',
          rawLog: t.rawExcerpt ?? null,
          classification: cls,
          stage: t.phase,
          note: t.isAnalystNote ? t.narrative : null,
          missingFields: t.isAnalystNote ? [] : ['session_id'],
          relatedIds: related,
          isPinned: t.isPinned,
          isMock: true,
        };
      });

      const stages = Array.from(new Set(rawMock.map((m) => m.phase)));
      return {
        entries: mapped,
        observedStages: stages,
        missingEvidence: [
          'Mock preview does not include raw session_id correlation tokens.',
          'Switch to Live Backend Mode once PostgreSQL is running to view real reconstructed gaps.',
        ],
        correlations: [] as BackendCorrelationEdge[],
        headerTitle: mockIncident
          ? `${mockIncident.incidentCode} · ${mockIncident.title}`
          : 'Mock Timeline Preview',
        dwellSec: (mockIncident?.dwellTimeMinutes ?? 0) * 60,
      };
    }, [isLive, liveTimeline, mockTimeline, incidentId, mockIncident]);

  const availableEventTypes = useMemo(
    () => Array.from(new Set(entries.map((e) => e.eventType))),
    [entries],
  );
  const availableStages = useMemo(
    () => Array.from(new Set(entries.map((e) => e.stage).filter((s): s is string => Boolean(s)))),
    [entries],
  );

  const filteredEntries = useMemo(
    () =>
      entries.filter((e) => {
        if (eventTypeFilter !== 'all' && e.eventType !== eventTypeFilter) return false;
        if (severityFilter !== 'all' && e.severity !== severityFilter) return false;
        if (classFilter !== 'all' && e.classification !== classFilter) return false;
        if (stageFilter !== 'all' && e.stage !== stageFilter) return false;
        return true;
      }),
    [entries, eventTypeFilter, severityFilter, classFilter, stageFilter],
  );

  const highlightedRelatedSet = useMemo(() => {
    if (!highlightedId) return new Set<string>();
    const target = entries.find((e) => e.eventRefId === highlightedId);
    const s = new Set<string>([highlightedId]);
    target?.relatedIds.forEach((id) => s.add(id));
    return s;
  }, [highlightedId, entries]);

  const highlightedEdges = useMemo(() => {
    if (!highlightedId) return [];
    return correlations.filter(
      (c) => c.source_event_id === highlightedId || c.target_event_id === highlightedId,
    );
  }, [highlightedId, correlations]);

  const handleSaveMockNote = () => {
    if (!noteTitle.trim() || !noteBody.trim()) return;
    if (currentUser.role === 'viewer') {
      pushToast({
        tone: 'amber',
        title: 'RBAC restriction (simulated)',
        detail: 'Viewer role cannot annotate the attack timeline.',
      });
      return;
    }
    addTimelineNote({
      incidentId,
      phase: notePhase,
      title: noteTitle,
      narrative: noteBody,
      severity: noteSeverity,
    });
    setNoteTitle('');
    setNoteBody('');
    setModalOpen(false);
    pushToast({ tone: 'emerald', title: 'Analyst hypothesis pinned to mock timeline' });
  };

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow={isLive ? 'Live Reconstruction' : 'Preview Timeline'}
        title="Attack Timeline"
        description="Evidence-backed chronological event sequence with explicit uncertainty tracking."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {!isLive ? (
              <>
                <Select
                  value={incidentId}
                  onChange={(e) => setIncidentId(e.target.value)}
                  className="font-mono text-[11px]"
                >
                  {mockIncidents.map((inc) => (
                    <option key={inc.id} value={inc.id}>
                      {inc.incidentCode}
                    </option>
                  ))}
                </Select>
                <Select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value as 'all' | Severity)}
                  className="font-mono text-[11px]"
                >
                  <option value="all">All Severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </Select>
                <Button
                  variant={showFilters ? 'secondary' : 'ghost'}
                  size="sm"
                  onClick={() => setShowFilters((v) => !v)}
                >
                  <SlidersHorizontal className="w-3.5 h-3.5" />
                  Gaps &amp; Filters
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => {
                    if (stageFilter !== 'all' && MOCK_PHASES.includes(stageFilter as KillChainPhase)) {
                      setNotePhase(stageFilter as KillChainPhase);
                    }
                    setModalOpen(true);
                  }}
                >
                  <Plus className="w-3.5 h-3.5" />
                  Hypothesis
                </Button>
              </>
            ) : (
              <>
                <Select
                  value={liveIncidentId}
                  onChange={(e) => {
                    if (apiToken) void loadLiveIncident(apiToken, e.target.value);
                  }}
                  className="font-mono text-[11px]"
                >
                  {liveIncidents.length === 0 ? (
                    <option value="">No incidents yet</option>
                  ) : (
                    liveIncidents.map((inc) => (
                      <option key={inc.id} value={inc.id}>
                        {inc.incident_code} ({inc.severity})
                      </option>
                    ))
                  )}
                </Select>
                <Select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value as 'all' | Severity)}
                  className="font-mono text-[11px]"
                >
                  <option value="all">All Severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </Select>
                <Button
                  variant={showFilters ? 'secondary' : 'ghost'}
                  size="sm"
                  onClick={() => setShowFilters((v) => !v)}
                >
                  <SlidersHorizontal className="w-3.5 h-3.5" />
                  Gaps &amp; Filters
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  disabled={liveBusy}
                  onClick={() => void handleRunReconstruction()}
                >
                  <RefreshCw className={cn('w-3.5 h-3.5', liveBusy && 'animate-spin')} />
                  Reconstruct
                </Button>
              </>
            )}
          </div>
        }
      />

      {isLive && liveError && (
        <div className="p-3 border border-vg-critical-border bg-vg-critical-bg text-[11px] font-mono text-vg-critical rounded-[2px]">
          {liveError}
        </div>
      )}

      {/* Collapsible Progression, Epistemic Legend & Missing Evidence */}
      {showFilters && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
          <Panel
            className="xl:col-span-2"
            title="Observed Incident Progression"
            subtitle={`Evidence-backed stages only (dwell ${Math.round(dwellSec / 60)}m)`}
          >
            {observedStages.length === 0 ? (
              <div className="text-[12px] text-vg-text-muted">
                No attack stages classified for the currently selected view.
              </div>
            ) : (
              <div className="flex flex-wrap items-center gap-1.5">
                {observedStages.map((stage, idx) => (
                  <div key={stage} className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => setStageFilter((prev) => (prev === stage ? 'all' : stage))}
                      className={cn(
                        'px-2.5 py-1.5 text-[10px] font-mono uppercase border rounded-[2px] cursor-pointer transition-colors',
                        stageFilter === stage
                          ? 'border-vg-emerald bg-vg-emerald-bg text-vg-emerald-bright'
                          : 'border-vg-border-strong bg-vg-void text-vg-text hover:border-vg-emerald',
                      )}
                    >
                      <span className="text-vg-emerald mr-1">{idx + 1}.</span>
                      {stage}
                    </button>
                    {idx < observedStages.length - 1 && (
                      <span className="text-vg-text-dim font-mono text-[11px]">→</span>
                    )}
                  </div>
                ))}
              </div>
            )}

            <div className="mt-4 pt-3 border-t border-vg-border flex flex-wrap items-center gap-2 text-[10px] font-mono">
              <span className="text-vg-text-dim uppercase mr-1">Legend:</span>
              {(Object.keys(EPISTEMIC_META) as EpistemicClass[]).map((cls) => (
                <button
                  key={cls}
                  type="button"
                  onClick={() => setClassFilter((prev) => (prev === cls ? 'all' : cls))}
                  className={cn(
                    'inline-flex items-center gap-1.5 px-2 py-0.5 border rounded-[2px] cursor-pointer',
                    EPISTEMIC_META[cls].style,
                    classFilter === cls && 'ring-1 ring-vg-emerald',
                  )}
                >
                  <span className={cn('w-1.5 h-1.5 rounded-[1px]', EPISTEMIC_META[cls].dot)} />
                  {EPISTEMIC_META[cls].label}
                </button>
              ))}
            </div>

            <div className="mt-3 pt-3 border-t border-vg-border flex flex-wrap items-center gap-2">
              <Select
                value={eventTypeFilter}
                onChange={(e) => setEventTypeFilter(e.target.value)}
                className="h-7 text-[11px] font-mono"
              >
                <option value="all">All Event Types</option>
                {availableEventTypes.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </Select>
              <Select
                value={stageFilter}
                onChange={(e) => setStageFilter(e.target.value)}
                className="h-7 text-[11px] font-mono"
              >
                <option value="all">All Observed Stages</option>
                {availableStages.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </Select>
            </div>
          </Panel>

          <Panel
            title="Missing Evidence & Gaps"
            subtitle="Explicit uncertainty audit"
            actions={<AlertTriangle className="w-4 h-4 text-vg-amber" />}
          >
            {missingEvidence.length === 0 ? (
              <div className="text-[12px] text-vg-emerald">No missing evidence gaps recorded.</div>
            ) : (
              <ul className="space-y-1.5 text-[11px] text-vg-text-secondary list-disc list-inside">
                {missingEvidence.slice(0, 5).map((gap, i) => (
                  <li key={i} className="leading-snug">
                    {gap}
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
      )}

      {/* Chronological Timeline immediately above the fold */}
      <Panel
        title={headerTitle}
        subtitle={`${filteredEntries.length} of ${entries.length} event(s) · dwell ${Math.round(dwellSec / 60)}m`}
        actions={
          highlightedId ? (
            <Button variant="amber" size="xs" onClick={() => setHighlightedId(null)}>
              Clear Highlight ({highlightedRelatedSet.size})
            </Button>
          ) : undefined
        }
      >
        {filteredEntries.length === 0 ? (
          <EmptyState
            title="No timeline events match active filters"
            description="Reset filters or run deterministic attack reconstruction in Live Backend mode."
            actionLabel="Reset Filters"
            onAction={() => {
              setEventTypeFilter('all');
              setSeverityFilter('all');
              setClassFilter('all');
              setStageFilter('all');
            }}
          />
        ) : (
          <div className="relative pl-6 sm:pl-8 space-y-3">
            <div
              className="absolute left-2 sm:left-3 top-2 bottom-2 w-px bg-vg-border-strong"
              aria-hidden="true"
            />
            {filteredEntries.map((entry) => {
              const isOpen = expandedId === entry.id;
              const isRelated = highlightedId ? highlightedRelatedSet.has(entry.eventRefId) : false;
              const isDimmed = highlightedId !== null && !isRelated;
              const meta = EPISTEMIC_META[entry.classification];

              return (
                <article
                  key={entry.id}
                  className={cn(
                    'relative transition-opacity',
                    isDimmed && 'opacity-35',
                  )}
                >
                  <div
                    className={cn(
                      'absolute -left-[21px] sm:-left-[25px] top-4 w-2.5 h-2.5 rounded-[1px]',
                      meta.dot,
                    )}
                    aria-hidden="true"
                  />

                  <div
                    className={cn(
                      'border rounded-[2px] p-3.5 bg-vg-void transition-colors',
                      isRelated
                        ? 'border-vg-emerald bg-vg-emerald-bg/20'
                        : entry.classification === 'analyst_hypothesis'
                          ? 'border-dashed border-vg-border-strong'
                          : 'border-vg-border',
                    )}
                  >
                    <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[11px] text-vg-emerald tabular-nums">
                          {formatUtcTimestamp(entry.timestamp)}
                        </span>
                        <span className="px-1.5 py-0.5 text-[10px] font-mono uppercase border border-vg-border bg-vg-surface text-vg-text-secondary rounded-[2px]">
                          {entry.eventType}
                        </span>
                        {entry.stage && (
                          <span className="px-1.5 py-0.5 text-[10px] font-mono uppercase border border-vg-border-strong bg-vg-elevated text-vg-text rounded-[2px]">
                            {entry.stage}
                          </span>
                        )}
                        <SeverityBadge severity={entry.severity} />
                        <span
                          className={cn(
                            'px-1.5 py-0.5 text-[10px] font-mono uppercase border rounded-[2px]',
                            meta.style,
                          )}
                        >
                          {meta.label}
                        </span>
                      </div>

                      <div className="flex items-center gap-1.5">
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() =>
                            setHighlightedId((prev) =>
                              prev === entry.eventRefId ? null : entry.eventRefId,
                            )
                          }
                        >
                          <Link2 className="w-3 h-3" />
                          {highlightedId === entry.eventRefId
                            ? 'Highlighted'
                            : `Related (${entry.relatedIds.length})`}
                        </Button>
                        <Button
                          variant="ghost"
                          size="xs"
                          onClick={() => setExpandedId(isOpen ? null : entry.id)}
                        >
                          {isOpen ? (
                            <ChevronUp className="w-3.5 h-3.5" />
                          ) : (
                            <ChevronDown className="w-3.5 h-3.5" />
                          )}
                          Details
                        </Button>
                        {entry.isMock && (
                          <button
                            type="button"
                            onClick={() => togglePin(entry.id)}
                            className={cn(
                              'p-1 border rounded-[2px] cursor-pointer',
                              entry.isPinned
                                ? 'border-vg-emerald bg-vg-emerald-bg text-vg-emerald-bright'
                                : 'border-vg-border bg-vg-surface text-vg-text-muted',
                            )}
                            aria-label="Toggle pin"
                          >
                            <Pin className="w-3 h-3" />
                          </button>
                        )}
                      </div>
                    </div>

                    <div className="mt-2.5 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-2 text-[11px] font-mono">
                      <div>
                        <span className="text-[10px] text-vg-text-dim block">SRC → DST</span>
                        <span className="text-vg-text">
                          {entry.sourceIp ?? '—'} → {entry.destinationIp ?? entry.hostname ?? '—'}
                        </span>
                      </div>
                      <div>
                        <span className="text-[10px] text-vg-text-dim block">ACCOUNT</span>
                        <span className="text-vg-text">{entry.account ?? 'unattributed'}</span>
                      </div>
                      <div>
                        <span className="text-[10px] text-vg-text-dim block">DETECTION RULE</span>
                        <span className="text-vg-emerald">
                          {entry.detectionRule ?? 'none (direct event)'}
                          {entry.mitreTechnique ? ` · ${entry.mitreTechnique}` : ''}
                        </span>
                      </div>
                      <div>
                        <span className="text-[10px] text-vg-text-dim block">EVIDENCE REF</span>
                        <span className="text-vg-text-secondary break-all">
                          {entry.evidenceReference}
                        </span>
                      </div>
                    </div>

                    {isOpen && (
                      <div className="mt-3 pt-3 border-t border-vg-border space-y-2.5">
                        {entry.note && (
                          <div className="text-[11px] text-vg-amber font-mono">{entry.note}</div>
                        )}
                        {entry.resource && (
                          <div className="text-[11px] font-mono text-vg-text-secondary">
                            Resource: <span className="text-vg-text">{entry.resource}</span>
                          </div>
                        )}
                        {entry.missingFields.length > 0 && (
                          <div className="text-[10px] font-mono text-vg-amber">
                            Missing fields: {entry.missingFields.join(', ')}
                          </div>
                        )}
                        {entry.rawLog && (
                          <pre className="p-2.5 bg-[#050709] border border-vg-border-strong text-[11px] font-mono text-vg-emerald-bright whitespace-pre-wrap break-all rounded-[2px]">
                            {entry.rawLog}
                          </pre>
                        )}
                        {highlightedId === entry.eventRefId && highlightedEdges.length > 0 && (
                          <div className="space-y-1">
                            <div className="text-[10px] font-mono uppercase text-vg-text-muted">
                              Persisted Correlation Edges
                            </div>
                            {highlightedEdges.map((edge) => (
                              <div
                                key={edge.id}
                                className="p-2 border border-vg-border bg-vg-surface text-[10px] font-mono flex flex-wrap justify-between gap-2"
                              >
                                <span className="text-vg-text-secondary">
                                  <span className="text-vg-emerald uppercase mr-1.5">
                                    {edge.correlation_type}
                                  </span>
                                  {edge.explanation}
                                </span>
                                <span className={edge.is_uncertain ? 'text-vg-amber' : 'text-vg-emerald'}>
                                  conf {edge.confidence}
                                  {edge.is_uncertain ? ' · UNCERTAIN' : ''}
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </Panel>

      <ModalDialog
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title="Add Analyst Hypothesis (Mock Preview)"
        subtitle="Explicitly labelled as an analyst hypothesis — separate from confirmed observations."
      >
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                Stage
              </label>
              <Select
                value={notePhase}
                onChange={(e) => setNotePhase(e.target.value as KillChainPhase)}
                className="w-full"
              >
                {MOCK_PHASES.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </Select>
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                Severity
              </label>
              <Select
                value={noteSeverity}
                onChange={(e) => setNoteSeverity(e.target.value as Severity)}
                className="w-full"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </Select>
            </div>
          </div>
          <div>
            <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
              Hypothesis Title
            </label>
            <Input
              value={noteTitle}
              onChange={(e) => setNoteTitle(e.target.value)}
              placeholder="e.g., Possible lateral SMB pivot awaiting host logs"
              className="w-full"
            />
          </div>
          <div>
            <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
              Supporting Rationale
            </label>
            <Textarea
              rows={3}
              value={noteBody}
              onChange={(e) => setNoteBody(e.target.value)}
              className="w-full"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setModalOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={!noteTitle.trim() || !noteBody.trim()}
              onClick={handleSaveMockNote}
            >
              Add Hypothesis
            </Button>
          </div>
        </div>
      </ModalDialog>
    </div>
  );
}
