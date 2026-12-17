import { useMemo, useState } from 'react';
import { Check, EyeOff, ShieldAlert, SlidersHorizontal } from 'lucide-react';
import { DetailDrawer, EmptyState } from '@/components/feedback/Feedback';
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
import type { Finding, KillChainPhase, Severity, TriageStatus } from '@/types/forensics';
import { cn } from '@/utils/cn';
import { formatUtcTimestamp } from '@/utils/format';

export function DetectionsPage() {
  const activeCaseId = useVaultStore((s) => s.activeCaseId);
  const globalSearch = useVaultStore((s) => s.globalSearch);
  const findings = useVaultStore((s) => s.findings);
  const events = useVaultStore((s) => s.events);
  const rules = useVaultStore((s) => s.rules);
  const currentUser = useVaultStore((s) => s.currentUser);
  const triageFinding = useVaultStore((s) => s.triageFinding);
  const toggleRule = useVaultStore((s) => s.toggleRule);
  const pushToast = useVaultStore((s) => s.pushToast);

  const [tab, setTab] = useState<'findings' | 'rules'>('findings');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [tacticFilter, setTacticFilter] = useState<KillChainPhase | 'all'>('all');
  const [triageFilter, setTriageFilter] = useState<TriageStatus | 'all'>('all');
  const [search, setSearch] = useState('');
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [triageNote, setTriageNote] = useState('');

  const scopedFindings = useMemo(() => {
    const q = (search || globalSearch).trim().toLowerCase();
    return findings.filter((f) => {
      if (activeCaseId !== 'all' && f.caseId !== activeCaseId) return false;
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (tacticFilter !== 'all' && f.mitreTactic !== tacticFilter) return false;
      if (triageFilter !== 'all' && f.triageStatus !== triageFilter) return false;
      if (!q) return true;
      return (
        f.title.toLowerCase().includes(q) ||
        f.ruleCode.toLowerCase().includes(q) ||
        f.mitreTechnique.toLowerCase().includes(q) ||
        f.affectedEntities.hosts.some((h) => h.toLowerCase().includes(q)) ||
        f.affectedEntities.srcIps.some((ip) => ip.toLowerCase().includes(q))
      );
    });
  }, [findings, activeCaseId, severityFilter, tacticFilter, triageFilter, search, globalSearch]);

  const tactics = useMemo(
    () => Array.from(new Set(findings.map((f) => f.mitreTactic))),
    [findings],
  );

  const handleTriage = (finding: Finding, status: TriageStatus) => {
    if (currentUser.role === 'viewer') {
      pushToast({
        tone: 'amber',
        title: 'RBAC restriction (simulated)',
        detail: 'Viewer accounts cannot triage detections.',
      });
      return;
    }
    triageFinding(finding.id, status, triageNote || finding.triageNote);
    setSelectedFinding({
      ...finding,
      triageStatus: status,
      triageNote: triageNote || finding.triageNote,
      triagedBy: currentUser.fullName,
    });
    pushToast({
      tone: 'emerald',
      title: `${finding.ruleCode} marked ${status.replace('_', ' ')}`,
    });
  };

  const linkedEvents = useMemo(() => {
    if (!selectedFinding) return [];
    return events.filter((e) => selectedFinding.eventIds.includes(e.id));
  }, [selectedFinding, events]);

  const openCount = findings.filter((f) => f.triageStatus === 'new').length;
  const confirmedCount = findings.filter((f) => f.triageStatus === 'confirmed').length;
  const activeRulesCount = rules.filter((r) => r.isEnabled).length;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Detections"
        title="Threat Detection"
        description="Review suspicious detections mapped to MITRE ATT&CK tactics, inspect evidence, and manage rules."
        actions={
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
              Findings ({scopedFindings.length})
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
              Detection Rules ({rules.length})
            </button>
          </div>
        }
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <MetricCard
          label="Untriaged Findings"
          value={openCount}
          meta="Awaiting analyst confirmation"
          tone={openCount > 0 ? 'amber' : 'emerald'}
          icon={<ShieldAlert className="w-4 h-4" />}
        />
        <MetricCard
          label="Confirmed Threats"
          value={confirmedCount}
          meta="Promoted into correlated incidents"
          tone="critical"
          icon={<Check className="w-4 h-4" />}
        />
        <MetricCard
          label="Enabled Rules"
          value={`${activeRulesCount}/${rules.length}`}
          meta="MITRE ATT&CK declarative library"
          tone="emerald"
          icon={<SlidersHorizontal className="w-4 h-4" />}
        />
        <MetricCard
          label="Mean Confidence"
          value={`${Math.round(
            (findings.reduce((s, f) => s + f.confidenceScore, 0) / Math.max(1, findings.length)) * 100,
          )}%`}
          meta="Across mock detections"
          tone="neutral"
        />
      </div>

      {tab === 'findings' ? (
        <Panel
          title="Correlated Detection Findings"
          subtitle="Click any detection to inspect raw evidence lines and update triage state"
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
                onChange={(e) => setTacticFilter(e.target.value as KillChainPhase | 'all')}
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
                onChange={(e) => setTriageFilter(e.target.value as TriageStatus | 'all')}
                className="h-7 text-[11px]"
              >
                <option value="all">All Triage</option>
                <option value="new">New</option>
                <option value="confirmed">Confirmed</option>
                <option value="false_positive">False Positive</option>
                <option value="suppressed">Suppressed</option>
              </Select>
            </div>
          }
        >
          {scopedFindings.length === 0 ? (
            <div className="p-4">
              <EmptyState
                title="No findings match current filters"
                description="Broaden your severity, MITRE tactic, or triage filter."
                actionLabel="Reset Filters"
                onAction={() => {
                  setSeverityFilter('all');
                  setTacticFilter('all');
                  setTriageFilter('all');
                  setSearch('');
                }}
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-vg-border bg-vg-void/70 text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted">
                    <th className="py-2 px-3">Rule</th>
                    <th className="py-2 px-3">Finding</th>
                    <th className="py-2 px-3">Severity</th>
                    <th className="py-2 px-3">MITRE ATT&amp;CK</th>
                    <th className="py-2 px-3">Confidence</th>
                    <th className="py-2 px-3">Entities</th>
                    <th className="py-2 px-3">Triage</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-vg-border text-[12px]">
                  {scopedFindings.map((f) => (
                    <tr
                      key={f.id}
                      onClick={() => {
                        setSelectedFinding(f);
                        setTriageNote(f.triageNote ?? '');
                      }}
                      className="hover:bg-vg-elevated cursor-pointer transition-colors"
                    >
                      <td className="py-2.5 px-3 font-mono text-[11px] text-vg-emerald whitespace-nowrap">
                        {f.ruleCode}
                      </td>
                      <td className="py-2.5 px-3 min-w-[240px]">
                        <div className="font-medium text-vg-text">{f.title}</div>
                        <div className="text-[11px] text-vg-text-muted truncate max-w-md">
                          {f.description}
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="font-mono text-[11px] text-vg-text">{f.mitreTechnique}</div>
                        <div className="text-[10px] text-vg-text-muted">{f.mitreTactic}</div>
                      </td>
                      <td className="py-2.5 px-3 min-w-[110px]">
                        <div className="flex items-center justify-between text-[10px] font-mono mb-1 tabular-nums">
                          <span className="text-vg-text-secondary">
                            {Math.round(f.confidenceScore * 100)}%
                          </span>
                        </div>
                        <ProgressBar
                          value={f.confidenceScore * 100}
                          tone={
                            f.confidenceScore >= 0.9
                              ? 'critical'
                              : f.confidenceScore >= 0.8
                                ? 'amber'
                                : 'emerald'
                          }
                        />
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-vg-text-secondary whitespace-nowrap">
                        <div>{f.affectedEntities.hosts.join(', ') || '—'}</div>
                        <div className="text-[10px] text-vg-text-dim">
                          {f.affectedEntities.srcIps.slice(0, 2).join(', ')}
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <StatusBadge status={f.triageStatus} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      ) : (
        <Panel
          title="Declarative Detection Rule Library"
          subtitle="Toggle requires Admin role (RBAC simulated — denied actions log to Audit Trail)"
          noPadding
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-vg-border bg-vg-void/70 text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted">
                  <th className="py-2 px-3">Rule ID</th>
                  <th className="py-2 px-3">Name &amp; Logic</th>
                  <th className="py-2 px-3">Sources</th>
                  <th className="py-2 px-3">MITRE</th>
                  <th className="py-2 px-3">Severity</th>
                  <th className="py-2 px-3">Threshold / Window</th>
                  <th className="py-2 px-3 text-right">Mock Hits</th>
                  <th className="py-2 px-3 text-right">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-vg-border text-[12px]">
                {rules.map((rule) => (
                  <tr key={rule.id} className="hover:bg-vg-elevated transition-colors">
                    <td className="py-2.5 px-3 font-mono text-[11px] text-vg-emerald whitespace-nowrap">
                      {rule.ruleCode}
                      <div className="text-[10px] text-vg-text-dim">v{rule.version}</div>
                    </td>
                    <td className="py-2.5 px-3 min-w-[260px]">
                      <div className="font-medium text-vg-text">{rule.name}</div>
                      <div className="text-[11px] text-vg-text-muted mt-0.5">{rule.description}</div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[10px] uppercase text-vg-text-secondary">
                      {rule.sourceTypes.join(', ')}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <div className="font-mono text-[11px] text-vg-text">{rule.mitreTechnique}</div>
                      <div className="text-[10px] text-vg-text-muted">{rule.mitreTactic}</div>
                    </td>
                    <td className="py-2.5 px-3">
                      <SeverityBadge severity={rule.defaultSeverity} />
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-vg-text-secondary whitespace-nowrap">
                      <div>{rule.thresholdSummary}</div>
                      <div className="text-[10px] text-vg-text-dim">window: {rule.windowSeconds}s</div>
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono text-[11px] tabular-nums text-vg-text">
                      {rule.hitsCount}
                    </td>
                    <td className="py-2.5 px-3 text-right">
                      <button
                        type="button"
                        onClick={() => toggleRule(rule.id)}
                        className={cn(
                          'px-2 py-1 text-[10px] font-mono uppercase border rounded-[2px] cursor-pointer transition-colors',
                          rule.isEnabled
                            ? 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border'
                            : 'bg-vg-void text-vg-text-muted border-vg-border-strong',
                        )}
                      >
                        {rule.isEnabled ? 'Enabled' : 'Disabled'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {/* Finding Evidence Drawer */}
      <DetailDrawer
        open={selectedFinding !== null}
        onClose={() => setSelectedFinding(null)}
        eyebrow={`${selectedFinding?.ruleCode ?? ''} · ${selectedFinding?.mitreTechnique ?? ''}`}
        title={selectedFinding?.title ?? ''}
        subtitle={selectedFinding ? `${selectedFinding.mitreTactic} · Confidence ${Math.round(selectedFinding.confidenceScore * 100)}%` : undefined}
      >
        {selectedFinding && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selectedFinding.severity} />
              <StatusBadge status={selectedFinding.triageStatus} />
            </div>

            <p className="text-[12px] leading-relaxed text-vg-text-secondary">
              {selectedFinding.description}
            </p>

            <div className="grid grid-cols-2 gap-3 text-[11px] font-mono">
              <div className="p-2.5 border border-vg-border bg-vg-void rounded-[2px]">
                <div className="text-[10px] uppercase text-vg-text-dim">First Seen</div>
                <div className="text-vg-text mt-0.5 tabular-nums">
                  {formatUtcTimestamp(selectedFinding.firstSeenAt)}
                </div>
              </div>
              <div className="p-2.5 border border-vg-border bg-vg-void rounded-[2px]">
                <div className="text-[10px] uppercase text-vg-text-dim">Last Seen</div>
                <div className="text-vg-text mt-0.5 tabular-nums">
                  {formatUtcTimestamp(selectedFinding.lastSeenAt)}
                </div>
              </div>
            </div>

            <div>
              <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted mb-2">
                Supporting Evidence Logs ({linkedEvents.length})
              </div>
              <div className="space-y-2">
                {linkedEvents.map((evt) => (
                  <div
                    key={evt.id}
                    className="p-2.5 border border-vg-border-strong bg-[#050709] rounded-[2px]"
                  >
                    <div className="flex items-center justify-between text-[10px] font-mono text-vg-text-muted mb-1">
                      <span>
                        {evt.sourceType.toUpperCase()} · Line #{evt.lineNumber}
                      </span>
                      <span>{formatUtcTimestamp(evt.timestamp)}</span>
                    </div>
                    <pre className="text-[11px] font-mono text-vg-emerald-bright whitespace-pre-wrap break-all">
                      {evt.rawMessage}
                    </pre>
                  </div>
                ))}
              </div>
            </div>

            <div className="border-t border-vg-border pt-4 space-y-3">
              <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted">
                Analyst Triage Decision
              </div>
              <Textarea
                rows={3}
                value={triageNote}
                onChange={(e) => setTriageNote(e.target.value)}
                placeholder="Document rationale for confirmation, suppression, or false positive…"
                className="w-full"
              />
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => handleTriage(selectedFinding, 'confirmed')}
                >
                  <Check className="w-3.5 h-3.5" />
                  Confirm Threat
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => handleTriage(selectedFinding, 'false_positive')}
                >
                  False Positive
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => handleTriage(selectedFinding, 'suppressed')}
                >
                  <EyeOff className="w-3.5 h-3.5" />
                  Suppress
                </Button>
              </div>
              {selectedFinding.triagedBy && (
                <div className="text-[10px] font-mono text-vg-text-dim">
                  Last triaged by {selectedFinding.triagedBy}
                  {selectedFinding.triagedAt ? ` · ${formatUtcTimestamp(selectedFinding.triagedAt)}` : ''}
                </div>
              )}
            </div>
          </>
        )}
      </DetailDrawer>
    </div>
  );
}
