import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowUpRight,
  Crosshair,
  FolderSearch,
  ServerCrash,
  ShieldAlert,
  X,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ComposedChart,
  Line,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { SocChartTooltip } from '@/components/charts/SocChartTooltip';
import {
  DashboardSkeleton,
  DetailDrawer,
  EmptyState,
} from '@/components/feedback/Feedback';
import {
  Button,
  MetricCard,
  PageHeader,
  Panel,
  Select,
  SeverityBadge,
  StatusBadge,
} from '@/components/ui/Primitives';
import { MOCK_ACTIVITY_SERIES, MOCK_TOP_SOURCE_IPS } from '@/data/mockDataset';
import { useVaultStore } from '@/services/useVaultStore';
import type { SecurityEvent, Severity, SourceType } from '@/types/forensics';
import { formatNumber, formatShortDate, formatUtcTimestamp } from '@/utils/format';

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: '#ef4444',
  high: '#f59e0b',
  medium: '#c9a227',
  low: '#64748b',
};

export function OverviewPage() {
  const navigate = useNavigate();
  const cases = useVaultStore((s) => s.cases);
  const events = useVaultStore((s) => s.events);
  const findings = useVaultStore((s) => s.findings);
  const incidents = useVaultStore((s) => s.incidents);
  const activeCaseId = useVaultStore((s) => s.activeCaseId);
  const dateRange = useVaultStore((s) => s.dateRange);
  const globalSearch = useVaultStore((s) => s.globalSearch);
  const isSimulatingLoad = useVaultStore((s) => s.isSimulatingLoad);

  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [sourceFilter, setSourceFilter] = useState<SourceType | 'all'>('all');
  const [ipFilter, setIpFilter] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);

  const scopedCases = useMemo(
    () => (activeCaseId === 'all' ? cases : cases.filter((c) => c.id === activeCaseId)),
    [cases, activeCaseId],
  );
  const scopedEvents = useMemo(
    () => (activeCaseId === 'all' ? events : events.filter((e) => e.caseId === activeCaseId)),
    [events, activeCaseId],
  );
  const scopedFindings = useMemo(
    () => (activeCaseId === 'all' ? findings : findings.filter((f) => f.caseId === activeCaseId)),
    [findings, activeCaseId],
  );
  const scopedIncidents = useMemo(
    () => (activeCaseId === 'all' ? incidents : incidents.filter((i) => i.caseId === activeCaseId)),
    [incidents, activeCaseId],
  );

  const totalEventsAnalyzed = scopedCases.reduce((sum, c) => sum + c.totalEvents, 0);
  const activeIncidentsCount = scopedIncidents.filter((i) => i.status !== 'resolved').length;
  const criticalAlertsCount = scopedFindings.filter(
    (f) => f.severity === 'critical' && f.triageStatus !== 'false_positive',
  ).length;
  const highRiskEntitiesCount = useMemo(() => {
    const entities = new Set<string>();
    scopedFindings
      .filter((f) => f.severity === 'critical' || f.severity === 'high')
      .forEach((f) => {
        f.affectedEntities.hosts.forEach((h) => entities.add(h));
        f.affectedEntities.srcIps.forEach((ip) => entities.add(ip));
        f.affectedEntities.users.forEach((u) => entities.add(u));
      });
    return entities.size;
  }, [scopedFindings]);

  const severityDistribution = useMemo(() => {
    const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    scopedEvents.forEach((e) => {
      counts[e.severity] += 1;
    });
    return (['critical', 'high', 'medium', 'low'] as Severity[]).map((sev) => ({
      name: sev.toUpperCase(),
      key: sev,
      value: counts[sev],
      color: SEVERITY_COLORS[sev],
    }));
  }, [scopedEvents]);

  const chartSeries = useMemo(() => {
    const key = dateRange === 'all' ? '90d' : dateRange;
    const multiplier = activeCaseId === 'all' ? 1 : activeCaseId === 'case-01' ? 0.78 : 0.22;
    return MOCK_ACTIVITY_SERIES.filter((b) => b.range === key).map((b) => ({
      ...b,
      events: Math.round(b.events * multiplier),
      alerts: Math.max(1, Math.round(b.alerts * multiplier)),
      critical: Math.round(b.critical * multiplier),
    }));
  }, [dateRange, activeCaseId]);

  const filteredEvents = useMemo(() => {
    const q = globalSearch.trim().toLowerCase();
    return scopedEvents.filter((evt) => {
      if (severityFilter !== 'all' && evt.severity !== severityFilter) return false;
      if (sourceFilter !== 'all' && evt.sourceType !== sourceFilter) return false;
      if (ipFilter && evt.srcIp !== ipFilter && evt.dstIp !== ipFilter) return false;
      if (!q) return true;
      return (
        evt.rawMessage.toLowerCase().includes(q) ||
        (evt.srcIp ?? '').toLowerCase().includes(q) ||
        (evt.dstIp ?? '').toLowerCase().includes(q) ||
        (evt.username ?? '').toLowerCase().includes(q) ||
        (evt.host ?? '').toLowerCase().includes(q) ||
        evt.action.toLowerCase().includes(q)
      );
    });
  }, [scopedEvents, severityFilter, sourceFilter, ipFilter, globalSearch]);

  const clearEventFilters = () => {
    setSeverityFilter('all');
    setSourceFilter('all');
    setIpFilter(null);
  };

  if (isSimulatingLoad) {
    return (
      <div>
        <PageHeader
          eyebrow="SOC Command Overview"
          title="Security Operations Dashboard"
          description="Refreshing simulated forensic telemetry…"
        />
        <DashboardSkeleton />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Overview"
        title="Security Dashboard"
        description="Unified situational awareness across ingested logs, alerts, and active incidents."
        actions={
          <>
            <Button variant="secondary" onClick={() => navigate('/ingestion')}>
              Ingest Logs
            </Button>
            <Button variant="primary" onClick={() => navigate('/graph')}>
              Open Attack Graph
              <ArrowUpRight className="w-3.5 h-3.5" />
            </Button>
          </>
        }
      />

      {/* 4 Primary KPI Metrics */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <MetricCard
          label="Total Events Analyzed"
          value={formatNumber(totalEventsAnalyzed)}
          trend={`+${dateRange.toUpperCase()} window`}
          meta={`${scopedCases.length} active case${scopedCases.length === 1 ? '' : 's'} indexed`}
          tone="emerald"
          icon={<Activity className="w-4 h-4" />}
          onClick={() => navigate('/ingestion')}
        />
        <MetricCard
          label="Active Incidents"
          value={activeIncidentsCount}
          trend={`${scopedIncidents.filter((i) => i.severity === 'critical').length} critical`}
          meta="Correlated multi-stage attack clusters"
          tone={activeIncidentsCount > 0 ? 'amber' : 'emerald'}
          icon={<FolderSearch className="w-4 h-4" />}
          onClick={() => navigate('/incidents')}
        />
        <MetricCard
          label="Critical Alerts"
          value={criticalAlertsCount}
          trend={`${scopedFindings.filter((f) => f.triageStatus === 'new').length} untriaged`}
          meta="MITRE-mapped high-confidence detections"
          tone={criticalAlertsCount > 0 ? 'critical' : 'emerald'}
          icon={<ShieldAlert className="w-4 h-4" />}
          onClick={() => navigate('/detections')}
        />
        <MetricCard
          label="High-Risk Entities"
          value={highRiskEntitiesCount}
          trend="IPs · Hosts · Accounts"
          meta="Unique entities linked to high/critical findings"
          tone="amber"
          icon={<ServerCrash className="w-4 h-4" />}
          onClick={() => navigate('/vault')}
        />
      </div>

      {/* Row 2: Incident Activity Timeline + Threat Severity Distribution */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <Panel
          className="xl:col-span-2"
          title="Incident Activity Timeline"
          subtitle={`Event ingestion volume vs. correlated detections (${dateRange.toUpperCase()} mock window)`}
          actions={
            <div className="hidden sm:flex items-center gap-3 text-[10px] font-mono text-vg-text-muted">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2 bg-vg-emerald/70" />
                Events
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-0.5 bg-vg-amber" />
                Alerts
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-0.5 bg-vg-critical" />
                Critical
              </span>
            </div>
          }
        >
          <div className="h-[270px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart data={chartSeries} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="2 4" vertical={false} />
                <XAxis
                  dataKey="label"
                  tick={{ fill: '#6c798a', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                  axisLine={{ stroke: '#202832' }}
                  tickLine={false}
                />
                <YAxis
                  yAxisId="left"
                  tick={{ fill: '#6c798a', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                  axisLine={false}
                  tickLine={false}
                  tickFormatter={(v: number) => (v >= 1000 ? `${(v / 1000).toFixed(0)}k` : String(v))}
                />
                <YAxis
                  yAxisId="right"
                  orientation="right"
                  tick={{ fill: '#6c798a', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip content={<SocChartTooltip />} />
                <Bar
                  yAxisId="left"
                  dataKey="events"
                  name="Events"
                  fill="#10b981"
                  fillOpacity={0.28}
                  stroke="#10b981"
                  strokeOpacity={0.75}
                  barSize={22}
                />
                <Line
                  yAxisId="right"
                  type="monotone"
                  dataKey="alerts"
                  name="Alerts"
                  stroke="#f59e0b"
                  strokeWidth={2}
                  dot={{ r: 2.5, fill: '#f59e0b', strokeWidth: 0 }}
                  activeDot={{ r: 4 }}
                />
                <Line
                  yAxisId="right"
                  type="monotone"
                  dataKey="critical"
                  name="Critical"
                  stroke="#ef4444"
                  strokeWidth={2}
                  dot={{ r: 2.5, fill: '#ef4444', strokeWidth: 0 }}
                  activeDot={{ r: 4 }}
                />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel
          title="Threat Severity Distribution"
          subtitle="Click a severity band to filter recent events"
          actions={
            severityFilter !== 'all' && (
              <Button variant="ghost" size="xs" onClick={() => setSeverityFilter('all')}>
                Clear
              </Button>
            )
          }
        >
          <div className="h-[195px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={severityDistribution}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={52}
                  outerRadius={78}
                  paddingAngle={2}
                  stroke="#0d1115"
                  strokeWidth={2}
                  onClick={(_, index) => {
                    const item = severityDistribution[index];
                    if (item) {
                      setSeverityFilter((prev) => (prev === item.key ? 'all' : item.key));
                    }
                  }}
                >
                  {severityDistribution.map((entry) => (
                    <Cell
                      key={entry.key}
                      fill={entry.color}
                      cursor="pointer"
                      fillOpacity={severityFilter === 'all' || severityFilter === entry.key ? 0.92 : 0.3}
                    />
                  ))}
                </Pie>
                <Tooltip content={<SocChartTooltip />} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-2 gap-2 pt-2 border-t border-vg-border">
            {severityDistribution.map((entry) => (
              <button
                key={entry.key}
                type="button"
                onClick={() =>
                  setSeverityFilter((prev) => (prev === entry.key ? 'all' : entry.key))
                }
                className="flex items-center justify-between px-2.5 py-1.5 border border-vg-border bg-vg-void hover:bg-vg-elevated rounded-[2px] cursor-pointer text-[11px] font-mono"
              >
                <span className="flex items-center gap-1.5 text-vg-text-secondary">
                  <span className="w-2 h-2 rounded-[1px]" style={{ backgroundColor: entry.color }} />
                  {entry.name}
                </span>
                <span className="text-vg-text font-semibold tabular-nums">{entry.value}</span>
              </button>
            ))}
          </div>
        </Panel>
      </div>

      {/* Row 3: Attack Source IP Visualization + Active Incidents Summary */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <Panel
          title="Top Attack Source IPs"
          subtitle="Click a bar to isolate matching events (RFC 5737 mock IPs)"
          actions={
            ipFilter && (
              <Button variant="ghost" size="xs" onClick={() => setIpFilter(null)}>
                <X className="w-3 h-3" />
                {ipFilter}
              </Button>
            )
          }
        >
          <div className="h-[250px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={MOCK_TOP_SOURCE_IPS}
                layout="vertical"
                margin={{ top: 4, right: 16, left: 10, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="2 4" horizontal={false} />
                <XAxis
                  type="number"
                  tick={{ fill: '#6c798a', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                  axisLine={{ stroke: '#202832' }}
                  tickLine={false}
                />
                <YAxis
                  type="category"
                  dataKey="ip"
                  width={106}
                  tick={{ fill: '#9aa6b5', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip content={<SocChartTooltip />} />
                <Bar
                  dataKey="attempts"
                  name="Suspicious Events"
                  barSize={16}
                  onClick={(_, index) => {
                    const row = MOCK_TOP_SOURCE_IPS[index];
                    if (row) {
                      setIpFilter((prev) => (prev === row.ip ? null : row.ip));
                    }
                  }}
                >
                  {MOCK_TOP_SOURCE_IPS.map((row) => (
                    <Cell
                      key={row.ip}
                      cursor="pointer"
                      fill={
                        row.criticalHits > 0
                          ? '#ef4444'
                          : row.tag === 'External'
                            ? '#f59e0b'
                            : '#10b981'
                      }
                      fillOpacity={!ipFilter || ipFilter === row.ip ? 0.9 : 0.3}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-2 pt-2 border-t border-vg-border flex flex-wrap gap-2 text-[10px] font-mono text-vg-text-muted">
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 bg-vg-critical" /> Critical linked
            </span>
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 bg-vg-amber" /> External probe
            </span>
            <span className="flex items-center gap-1">
              <span className="w-2 h-2 bg-vg-emerald" /> Internal pivot
            </span>
          </div>
        </Panel>

        <Panel
          className="xl:col-span-2"
          title="Recent Security Events"
          subtitle={`Showing ${filteredEvents.length} of ${scopedEvents.length} sampled normalized events`}
          noPadding
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={sourceFilter}
                onChange={(e) => setSourceFilter(e.target.value as SourceType | 'all')}
                aria-label="Filter by source type"
                className="h-7 text-[11px]"
              >
                <option value="all">All Sources</option>
                <option value="auth">Auth</option>
                <option value="network">Network</option>
                <option value="server">Server</option>
              </Select>
              <Select
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value as Severity | 'all')}
                aria-label="Filter by severity"
                className="h-7 text-[11px]"
              >
                <option value="all">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </Select>
              {(severityFilter !== 'all' || sourceFilter !== 'all' || ipFilter) && (
                <Button variant="ghost" size="xs" onClick={clearEventFilters}>
                  Reset
                </Button>
              )}
            </div>
          }
        >
          {filteredEvents.length === 0 ? (
            <div className="p-4">
              <EmptyState
                title="No matching security events"
                description="Try clearing the active severity, source type, IP, or global search filter."
                actionLabel="Clear Filters"
                onAction={clearEventFilters}
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-vg-border bg-vg-void/70 text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted">
                    <th className="py-2 px-3">Timestamp</th>
                    <th className="py-2 px-3">Severity</th>
                    <th className="py-2 px-3">Source</th>
                    <th className="py-2 px-3">Action</th>
                    <th className="py-2 px-3">Src → Dst</th>
                    <th className="py-2 px-3">Host / Actor</th>
                    <th className="py-2 px-3">Outcome</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-vg-border text-[12px]">
                  {filteredEvents.slice(0, 8).map((evt) => (
                    <tr
                      key={evt.id}
                      onClick={() => setSelectedEvent(evt)}
                      className="hover:bg-vg-elevated cursor-pointer transition-colors"
                    >
                      <td className="py-2 px-3 font-mono text-[11px] text-vg-text-secondary whitespace-nowrap tabular-nums">
                        {formatShortDate(evt.timestamp)}
                      </td>
                      <td className="py-2 px-3">
                        <SeverityBadge severity={evt.severity} />
                      </td>
                      <td className="py-2 px-3 font-mono text-[10px] uppercase text-vg-text-muted">
                        {evt.sourceType}
                      </td>
                      <td className="py-2 px-3 font-mono text-[11px] text-vg-text whitespace-nowrap">
                        {evt.action}
                      </td>
                      <td className="py-2 px-3 font-mono text-[11px] text-vg-text-secondary whitespace-nowrap tabular-nums">
                        {evt.srcIp ?? '—'} → {evt.dstIp ?? '—'}
                      </td>
                      <td className="py-2 px-3 font-mono text-[11px] text-vg-text-secondary whitespace-nowrap">
                        {evt.host ?? '—'}
                        {evt.username ? (
                          <span className="text-vg-emerald ml-1">({evt.username})</span>
                        ) : null}
                      </td>
                      <td className="py-2 px-3">
                        <StatusBadge status={evt.outcome} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      </div>

      {/* Event Detail Slide-Over Drawer */}
      <DetailDrawer
        open={selectedEvent !== null}
        onClose={() => setSelectedEvent(null)}
        eyebrow="Normalized Event Evidence (Mock)"
        title={selectedEvent?.action ?? ''}
        subtitle={selectedEvent ? `${selectedEvent.id} · line ${selectedEvent.lineNumber}` : undefined}
      >
        {selectedEvent && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selectedEvent.severity} />
              <StatusBadge status={selectedEvent.outcome} />
              <span className="px-1.5 py-0.5 text-[10px] font-mono uppercase border border-vg-border bg-vg-void text-vg-text-secondary rounded-[2px]">
                {selectedEvent.sourceType}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-3 text-[11px] font-mono">
              {[
                ['Timestamp', formatUtcTimestamp(selectedEvent.timestamp)],
                ['Category', selectedEvent.category],
                ['Source IP', `${selectedEvent.srcIp ?? '—'}${selectedEvent.srcPort ? `:${selectedEvent.srcPort}` : ''}`],
                ['Dest IP', `${selectedEvent.dstIp ?? '—'}${selectedEvent.dstPort ? `:${selectedEvent.dstPort}` : ''}`],
                ['Host', selectedEvent.host ?? '—'],
                ['User / Actor', selectedEvent.username ?? '—'],
                ['Protocol', selectedEvent.protocol ?? '—'],
                ['Process', selectedEvent.processName ?? '—'],
              ].map(([k, v]) => (
                <div key={k} className="p-2.5 border border-vg-border bg-vg-void rounded-[2px]">
                  <div className="text-[10px] uppercase text-vg-text-dim">{k}</div>
                  <div className="text-vg-text mt-0.5 break-all tabular-nums">{v}</div>
                </div>
              ))}
            </div>

            <div>
              <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted mb-1.5">
                Immutable Raw Log Line (Line #{selectedEvent.lineNumber})
              </div>
              <pre className="p-3 bg-[#050709] border border-vg-border-strong text-[11px] font-mono text-vg-emerald-bright whitespace-pre-wrap break-all rounded-[2px]">
                {selectedEvent.rawMessage}
              </pre>
            </div>

            <div className="flex flex-wrap gap-2 pt-2 border-t border-vg-border">
              <Button
                variant="primary"
                size="sm"
                onClick={() => {
                  if (selectedEvent.srcIp) setIpFilter(selectedEvent.srcIp);
                  setSelectedEvent(null);
                }}
              >
                <Crosshair className="w-3.5 h-3.5" />
                Pivot on Source IP
              </Button>
              <Button variant="secondary" size="sm" onClick={() => navigate('/timeline')}>
                View in Timeline
              </Button>
            </div>
          </>
        )}
      </DetailDrawer>
    </div>
  );
}
