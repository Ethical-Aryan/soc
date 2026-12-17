import { useCallback, useEffect, useMemo, useState } from 'react';
import { Activity, BrainCircuit, Check, EyeOff, ShieldAlert } from 'lucide-react';
import {
  fetchMlModelInfo,
  getBackendDetectionDetail,
  listBackendDetections,
  listBackendRules,
  runBackendDetections,
  runBackendMlAnomalies,
  triageBackendDetection,
  type BackendDetectionDetail,
  type BackendDetectionRule,
  type BackendDetectionSummary,
  type BackendMlModelInfo,
} from '@/api/client';
import { DetailDrawer, EmptyState, TableSkeleton } from '@/components/feedback/Feedback';
import {
  Button,
  Input,
  MetricCard,
  PageHeader,
  Panel,
  ProgressBar,
  Select,
  SeverityBadge,
  StatusBadge,
  Textarea,
} from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import type { Severity } from '@/types/forensics';
import { cn } from '@/utils/cn';

interface MlFeatureContribution {
  feature: string;
  value: number;
  z_score: number;
  baseline_mean: number;
}

function asNumber(v: string | number | null | undefined): number {
  if (typeof v === 'number') return Number.isFinite(v) ? v : 0;
  if (typeof v === 'string') {
    const parsed = Number.parseFloat(v);
    return Number.isFinite(parsed) ? parsed : 0;
  }
  return 0;
}

export function DetectionsPage() {
  const apiToken = useVaultStore((s) => s.apiToken);
  const globalSearch = useVaultStore((s) => s.globalSearch);
  const refreshTick = useVaultStore((s) => s.refreshTick);
  const pushToast = useVaultStore((s) => s.pushToast);

  const [tab, setTab] = useState<'findings' | 'ml' | 'rules'>('findings');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [tacticFilter, setTacticFilter] = useState<string>('all');
  const [triageFilter, setTriageFilter] = useState<string>('all');
  const [search, setSearch] = useState('');
  const [triageNote, setTriageNote] = useState('');

  const [detections, setDetections] = useState<BackendDetectionSummary[]>([]);
  const [rules, setRules] = useState<BackendDetectionRule[]>([]);
  const [mlModelInfo, setMlModelInfo] = useState<BackendMlModelInfo | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<BackendDetectionDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [runningScan, setRunningScan] = useState(false);

  const loadData = useCallback(async () => {
    if (!apiToken) return;
    setLoading(true);
    setError(null);
    try {
      const [detRes, rulesRes, modelRes] = await Promise.all([
        listBackendDetections(apiToken, { page_size: 100 }),
        listBackendRules(apiToken),
        fetchMlModelInfo(apiToken).catch(() => null),
      ]);
      setDetections(detRes.items);
      setRules(rulesRes);
      setMlModelInfo(modelRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch detections.');
    } finally {
      setLoading(false);
    }
  }, [apiToken]);

  useEffect(() => {
    void loadData();
  }, [loadData, refreshTick]);

  const deterministicList = useMemo(
    () => detections.filter((d) => d.detection_source !== 'ml_isolation_forest'),
    [detections],
  );
  const mlList = useMemo(
    () => detections.filter((d) => d.detection_source === 'ml_isolation_forest'),
    [detections],
  );

  const scopedDetections = useMemo(() => {
    const sourceList = tab === 'ml' ? mlList : deterministicList;
    const q = (search || globalSearch).trim().toLowerCase();
    return sourceList.filter((d) => {
      if (severityFilter !== 'all' && d.severity !== severityFilter) return false;
      if (tacticFilter !== 'all' && d.mitre_tactic !== tacticFilter) return false;
      if (triageFilter !== 'all' && d.status !== triageFilter) return false;
      if (!q) return true;
      return (
        d.title.toLowerCase().includes(q) ||
        d.rule_code.toLowerCase().includes(q) ||
        d.mitre_technique.toLowerCase().includes(q) ||
        d.correlation_hostnames.some((h) => h.toLowerCase().includes(q)) ||
        d.correlation_source_ips.some((ip) => ip.toLowerCase().includes(q))
      );
    });
  }, [tab, mlList, deterministicList, severityFilter, tacticFilter, triageFilter, search, globalSearch]);

  const tactics = useMemo(
    () => Array.from(new Set(detections.map((d) => d.mitre_tactic))),
    [detections],
  );

  const handleOpenDetection = async (summary: BackendDetectionSummary) => {
    if (!apiToken) return;
    setTriageNote(summary.analyst_note ?? '');
    try {
      const detail = await getBackendDetectionDetail(apiToken, summary.id);
      setSelectedDetail(detail);
    } catch (err) {
      pushToast({
        tone: 'amber',
        title: 'Unable to load detection evidence',
        detail: err instanceof Error ? err.message : 'Request failed.',
      });
    }
  };

  const handleRunCombinedScan = async () => {
    if (!apiToken) return;
    setRunningScan(true);
    try {
      const detRes = await runBackendDetections(apiToken);
      const mlRes = await runBackendMlAnomalies(apiToken);
      pushToast({
        tone: 'emerald',
        title: 'Rules & ML scan complete',
        detail: `Rules: ${detRes.new_detections} new · ML (${mlRes.model_version}): ${mlRes.new_anomalies} new.`,
      });
      await loadData();
    } catch (err) {
      pushToast({
        tone: 'amber',
        title: 'Detection & ML scan failed',
        detail: err instanceof Error ? err.message : 'Check permissions and try again.',
      });
    } finally {
      setRunningScan(false);
    }
  };

  const handleTriage = async (
    det: BackendDetectionDetail,
    status: BackendDetectionSummary['status'],
  ) => {
    if (!apiToken) return;
    try {
      const updated = await triageBackendDetection(apiToken, det.id, {
        status,
        rationale: triageNote.trim() || `Marked ${status} from analyst console`,
      });
      setSelectedDetail(updated);
      setDetections((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      pushToast({
        tone: 'emerald',
        title: `${det.rule_code} marked ${status.replace('_', ' ')}`,
      });
    } catch (err) {
      pushToast({
        tone: 'amber',
        title: 'Triage update denied',
        detail: err instanceof Error ? err.message : 'Unable to update triage status.',
      });
    }
  };

  const openCount = detections.filter((d) => d.status === 'new').length;
  const confirmedCount = detections.filter((d) => d.status === 'confirmed').length;
  const meanConfidencePct = detections.length
    ? Math.round(
        (detections.reduce((s, d) => s + asNumber(d.confidence), 0) / detections.length) * 100,
      )
    : 0;

  const mlContributions = useMemo((): MlFeatureContribution[] => {
    const raw = selectedDetail?.risk_breakdown?.top_contributing_features;
    if (!Array.isArray(raw)) return [];
    return raw.filter(
      (item): item is MlFeatureContribution => typeof item === 'object' && item !== null,
    );
  }, [selectedDetail]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Detection"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="primary"
              disabled={runningScan}
              onClick={() => void handleRunCombinedScan()}
            >
              <BrainCircuit className="w-3.5 h-3.5" />
              {runningScan ? 'Running Rules & ML…' : 'Run Rules & ML Scan'}
            </Button>
            <div className="flex border border-vg-border rounded-[2px] bg-vg-surface">
              <button
                type="button"
                onClick={() => setTab('findings')}
                className={cn(
                  'px-3 py-1.5 text-[11px] font-mono uppercase cursor-pointer border-r border-vg-border',
                  tab === 'findings'
                    ? 'bg-vg-emerald-bg text-vg-emerald-bright'
                    : 'text-vg-text-secondary hover:text-vg-text',
                )}
              >
                Findings ({deterministicList.length})
              </button>
              <button
                type="button"
                onClick={() => setTab('ml')}
                className={cn(
                  'px-3 py-1.5 text-[11px] font-mono uppercase cursor-pointer border-r border-vg-border',
                  tab === 'ml'
                    ? 'bg-vg-emerald-bg text-vg-emerald-bright'
                    : 'text-vg-text-secondary hover:text-vg-text',
                )}
              >
                ML Anomalies ({mlList.length})
              </button>
              <button
                type="button"
                onClick={() => setTab('rules')}
                className={cn(
                  'px-3 py-1.5 text-[11px] font-mono uppercase cursor-pointer',
                  tab === 'rules'
                    ? 'bg-vg-emerald-bg text-vg-emerald-bright'
                    : 'text-vg-text-secondary hover:text-vg-text',
                )}
              >
                Rules ({rules.length})
              </button>
            </div>
          </div>
        }
      />

      {error && (
        <div className="p-3 border border-vg-critical-border bg-vg-critical-bg text-[11px] font-mono text-vg-critical rounded-[2px]">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <MetricCard
          label="Untriaged"
          value={openCount}
          tone={openCount > 0 ? 'amber' : 'emerald'}
          icon={<ShieldAlert className="w-4 h-4" />}
        />
        <MetricCard
          label="Confirmed"
          value={confirmedCount}
          tone="critical"
          icon={<Check className="w-4 h-4" />}
        />
        <MetricCard
          label="ML Anomalies"
          value={mlList.length}
          meta={mlModelInfo ? mlModelInfo.model_version : undefined}
          tone="emerald"
          icon={<BrainCircuit className="w-4 h-4" />}
        />
        <MetricCard
          label="Mean Confidence"
          value={`${meanConfidencePct}%`}
          tone="neutral"
          icon={<Activity className="w-4 h-4" />}
        />
      </div>

      {tab === 'rules' ? (
        <Panel title="Detection Rule Library" noPadding>
          {loading && rules.length === 0 ? (
            <div className="p-4">
              <TableSkeleton rows={5} />
            </div>
          ) : rules.length === 0 ? (
            <div className="p-4">
              <EmptyState title="No rules loaded" description="Detection rules were not returned by the API." />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-vg-border bg-vg-void/70 text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted">
                    <th className="py-2 px-3">Rule ID</th>
                    <th className="py-2 px-3">Name &amp; Logic</th>
                    <th className="py-2 px-3">MITRE ATT&amp;CK</th>
                    <th className="py-2 px-3">Severity</th>
                    <th className="py-2 px-3 text-right">Hits</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-vg-border text-[12px]">
                  {rules.map((rule) => {
                    const hits = deterministicList.filter((d) => d.rule_code === rule.rule_id).length;
                    return (
                      <tr key={rule.rule_id} className="hover:bg-vg-elevated transition-colors">
                        <td className="py-2.5 px-3 font-mono text-[11px] text-vg-emerald whitespace-nowrap">
                          {rule.rule_id}
                        </td>
                        <td className="py-2.5 px-3 min-w-[260px]">
                          <div className="font-medium text-vg-text">{rule.name}</div>
                          <div className="text-[11px] text-vg-text-muted mt-0.5">{rule.description}</div>
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <div className="font-mono text-[11px] text-vg-text">{rule.mitre_technique}</div>
                          <div className="text-[10px] text-vg-text-muted">{rule.mitre_tactic}</div>
                        </td>
                        <td className="py-2.5 px-3">
                          <SeverityBadge severity={rule.default_severity} />
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono text-[11px] tabular-nums text-vg-text">
                          {hits}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      ) : (
        <Panel
          title={tab === 'ml' ? 'ML Behavioral Anomalies' : 'Detection Findings'}
          noPadding
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <Input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Rule, T-code, IP, host…"
                className="h-7 w-44 font-mono text-[11px]"
              />
              <Select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as Severity | 'all')}
                className="h-7 text-[11px]"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </Select>
              <Select
                value={tacticFilter}
                onChange={(e) => setTacticFilter(e.target.value)}
                className="h-7 text-[11px]"
              >
                <option value="all">All Tactics</option>
                {tactics.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </Select>
              <Select
                value={triageFilter}
                onChange={(e) => setTriageFilter(e.target.value)}
                className="h-7 text-[11px]"
              >
                <option value="all">All Triage</option>
                <option value="new">New</option>
                <option value="under_investigation">Investigating</option>
                <option value="confirmed">Confirmed</option>
                <option value="false_positive">False Positive</option>
                <option value="suppressed">Suppressed</option>
              </Select>
            </div>
          }
        >
          {loading && detections.length === 0 ? (
            <div className="p-4">
              <TableSkeleton rows={5} />
            </div>
          ) : scopedDetections.length === 0 ? (
            <div className="p-4">
              <EmptyState
                title={tab === 'ml' ? 'No ML anomalies yet' : 'No detection findings yet'}
                description="Ingest logs and run a rules and ML scan to inspect findings."
                actionLabel="Run Rules & ML Scan"
                onAction={() => void handleRunCombinedScan()}
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-vg-border bg-vg-void/70 text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted">
                    <th className="py-2 px-3">Code</th>
                    <th className="py-2 px-3">Finding</th>
                    <th className="py-2 px-3">Severity</th>
                    {tab === 'ml' ? (
                      <th className="py-2 px-3">Anomaly Score</th>
                    ) : (
                      <th className="py-2 px-3">MITRE ATT&amp;CK</th>
                    )}
                    <th className="py-2 px-3">Confidence</th>
                    <th className="py-2 px-3">Risk</th>
                    <th className="py-2 px-3">Entities</th>
                    <th className="py-2 px-3">Triage</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-vg-border text-[12px]">
                  {scopedDetections.map((d) => {
                    const confPct = Math.round(asNumber(d.confidence) * 100);
                    const anomalyPct = Math.round(asNumber(d.anomaly_score) * 100);
                    const riskScore = Math.round(asNumber(d.risk_score));
                    return (
                      <tr
                        key={d.id}
                        onClick={() => void handleOpenDetection(d)}
                        className="hover:bg-vg-elevated cursor-pointer transition-colors"
                      >
                        <td className="py-2.5 px-3 font-mono text-[11px] text-vg-emerald whitespace-nowrap">
                          {d.rule_code}
                        </td>
                        <td className="py-2.5 px-3 min-w-[230px]">
                          <div className="font-medium text-vg-text">{d.title}</div>
                          <div className="text-[11px] text-vg-text-muted truncate max-w-md">
                            {d.explanation}
                          </div>
                        </td>
                        <td className="py-2.5 px-3">
                          <SeverityBadge severity={d.severity} />
                        </td>
                        {tab === 'ml' ? (
                          <td className="py-2.5 px-3 min-w-[115px]">
                            <div className="text-[10px] font-mono mb-1 tabular-nums text-vg-amber">
                              {anomalyPct}%
                            </div>
                            <ProgressBar
                              value={anomalyPct}
                              tone={anomalyPct >= 80 ? 'critical' : 'amber'}
                            />
                          </td>
                        ) : (
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            <div className="font-mono text-[11px] text-vg-text">{d.mitre_technique}</div>
                            <div className="text-[10px] text-vg-text-muted">{d.mitre_tactic}</div>
                          </td>
                        )}
                        <td className="py-2.5 px-3 min-w-[105px]">
                          <div className="text-[10px] font-mono mb-1 tabular-nums text-vg-text-secondary">
                            {confPct}%
                          </div>
                          <ProgressBar
                            value={confPct}
                            tone={confPct >= 90 ? 'critical' : confPct >= 80 ? 'amber' : 'emerald'}
                          />
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] tabular-nums text-vg-text">
                          {riskScore}/100
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-vg-text-secondary whitespace-nowrap">
                          <div>{d.correlation_hostnames.join(', ') || '—'}</div>
                          <div className="text-[10px] text-vg-text-dim">
                            {d.correlation_source_ips.slice(0, 2).join(', ')}
                          </div>
                        </td>
                        <td className="py-2.5 px-3">
                          <StatusBadge status={d.status} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      <DetailDrawer
        open={selectedDetail !== null}
        onClose={() => setSelectedDetail(null)}
        eyebrow={selectedDetail?.rule_code}
        title={selectedDetail?.title ?? ''}
        subtitle={
          selectedDetail
            ? `${selectedDetail.mitre_tactic} (${selectedDetail.mitre_technique})`
            : undefined
        }
      >
        {selectedDetail && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selectedDetail.severity} />
              <StatusBadge status={selectedDetail.status} />
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] font-mono">
              <div className="p-2 border border-vg-border bg-vg-void rounded-[2px]">
                <div className="text-[10px] uppercase text-vg-text-dim">Confidence</div>
                <div className="text-vg-text mt-0.5 tabular-nums">
                  {Math.round(asNumber(selectedDetail.confidence) * 100)}%
                </div>
              </div>
              <div className="p-2 border border-vg-border bg-vg-void rounded-[2px]">
                <div className="text-[10px] uppercase text-vg-text-dim">Risk Score</div>
                <div className="text-vg-text mt-0.5 tabular-nums">
                  {Math.round(asNumber(selectedDetail.risk_score))}/100
                </div>
              </div>
              <div className="p-2 border border-vg-border bg-vg-void rounded-[2px]">
                <div className="text-[10px] uppercase text-vg-text-dim">Anomaly Score</div>
                <div className="text-vg-amber mt-0.5 tabular-nums">
                  {selectedDetail.anomaly_score !== null
                    ? `${Math.round(asNumber(selectedDetail.anomaly_score) * 100)}%`
                    : 'N/A'}
                </div>
              </div>
              <div className="p-2 border border-vg-border bg-vg-void rounded-[2px]">
                <div className="text-[10px] uppercase text-vg-text-dim">Evidence</div>
                <div className="text-vg-text mt-0.5 tabular-nums">{selectedDetail.event_count} rows</div>
              </div>
            </div>

            <p className="text-[12px] leading-relaxed text-vg-text-secondary">
              {selectedDetail.explanation}
            </p>

            {mlContributions.length > 0 && (
              <div>
                <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted mb-2">
                  Top Contributing Behavioral Features
                </div>
                <div className="space-y-1.5">
                  {mlContributions.map((feat) => (
                    <div
                      key={feat.feature}
                      className="flex items-center justify-between px-2.5 py-1.5 border border-vg-border bg-vg-void rounded-[2px] text-[11px] font-mono"
                    >
                      <span className="text-vg-text">{feat.feature}</span>
                      <span className="text-vg-text-secondary tabular-nums">
                        obs={feat.value} · mean={feat.baseline_mean} ·{' '}
                        <span className="text-vg-amber">z={feat.z_score}</span>
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div>
              <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted mb-2">
                Supporting Evidence ({selectedDetail.evidence_events.length})
              </div>
              <div className="space-y-2">
                {selectedDetail.evidence_events.map(({ role, event }) => (
                  <div
                    key={event.id}
                    className="p-2.5 border border-vg-border-strong bg-[#050709] rounded-[2px]"
                  >
                    <div className="flex items-center justify-between text-[10px] font-mono text-vg-text-muted mb-1">
                      <span>
                        {event.source_type.toUpperCase()} · {event.event_id} · {role}
                      </span>
                      <span>{event.timestamp}</span>
                    </div>
                    <pre className="text-[11px] font-mono text-vg-emerald-bright whitespace-pre-wrap break-all">
                      {event.raw_log}
                    </pre>
                  </div>
                ))}
              </div>
            </div>

            <div className="border-t border-vg-border pt-4 space-y-3">
              <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted">
                Triage Decision
              </div>
              <Textarea
                rows={3}
                value={triageNote}
                onChange={(e) => setTriageNote(e.target.value)}
                placeholder="Document triage rationale…"
                className="w-full"
              />
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => void handleTriage(selectedDetail, 'confirmed')}
                >
                  <Check className="w-3.5 h-3.5" />
                  Confirm Threat
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void handleTriage(selectedDetail, 'false_positive')}
                >
                  False Positive
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => void handleTriage(selectedDetail, 'suppressed')}
                >
                  <EyeOff className="w-3.5 h-3.5" />
                  Suppress
                </Button>
              </div>
            </div>
          </>
        )}
      </DetailDrawer>
    </div>
  );
}
