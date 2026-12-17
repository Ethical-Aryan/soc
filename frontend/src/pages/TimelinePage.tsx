import { useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Link2,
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
import { EmptyState, TableSkeleton } from '@/components/feedback/Feedback';
import {
  Button,
  PageHeader,
  Panel,
  Select,
  SeverityBadge,
} from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import type { Severity } from '@/types/forensics';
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

export function TimelinePage() {
  const [searchParams] = useSearchParams();
  const apiToken = useVaultStore((s) => s.apiToken);
  const refreshTick = useVaultStore((s) => s.refreshTick);
  const pushToast = useVaultStore((s) => s.pushToast);

  // Filters (extra strips collapsed by default for immediate timeline focus)
  const [showFilters, setShowFilters] = useState(false);
  const [eventTypeFilter, setEventTypeFilter] = useState('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [classFilter, setClassFilter] = useState<'all' | EpistemicClass>('all');
  const [stageFilter, setStageFilter] = useState('all');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [highlightedId, setHighlightedId] = useState<string | null>(null);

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
    if (!apiToken) {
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
          setLiveTimeline(null);
          setLiveIncidentId('');
          setLiveBusy(false);
        }
      })
      .catch((err) => {
        if (cancelled) return;
        setLiveError(err instanceof Error ? err.message : 'Failed to load incidents.');
        setLiveBusy(false);
      });
    return () => {
      cancelled = true;
    };
  }, [apiToken, refreshTick, searchParams, loadLiveIncident]);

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

  const { entries, observedStages, missingEvidence, correlations, headerTitle, dwellSec } =
    useMemo(() => {
      if (!liveTimeline) {
        return {
          entries: [] as UnifiedTimelineEntry[],
          observedStages: [] as string[],
          missingEvidence: [] as string[],
          correlations: [] as BackendCorrelationEdge[],
          headerTitle: 'Incident Timeline',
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
        })),
        observedStages: liveTimeline.observed_stages,
        missingEvidence: liveTimeline.missing_evidence,
        correlations: liveTimeline.correlations,
        headerTitle: `${liveTimeline.incident_code} · ${liveTimeline.title}`,
        dwellSec: liveTimeline.dwell_time_seconds,
      };
    }, [liveTimeline]);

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

  return (
    <div className="space-y-5">
      <PageHeader
        title="Attack Timeline"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={liveIncidentId}
              onChange={(e) => {
                if (apiToken && e.target.value) void loadLiveIncident(apiToken, e.target.value);
              }}
              className="font-mono text-[11px]"
              aria-label="Select incident"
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
          </div>
        }
      />

      {liveError && (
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
        {liveBusy && !liveTimeline ? (
          <TableSkeleton rows={5} />
        ) : entries.length === 0 ? (
          <EmptyState
            title="No reconstructed timeline yet"
            description="Ingest logs and run reconstruction to inspect correlated chronological events."
            actionLabel="Reconstruct"
            onAction={() => void handleRunReconstruction()}
          />
        ) : filteredEntries.length === 0 ? (
          <EmptyState
            title="No timeline events match active filters"
            description="Reset active filters to display all reconstructed events for this incident."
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
    </div>
  );
}
