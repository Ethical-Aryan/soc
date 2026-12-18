import { useCallback, useEffect, useMemo, useState } from 'react';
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
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  fetchDashboardStats,
  listBackendEvents,
  type BackendDashboardStats,
  type BackendSecurityEvent,
} from '@/api/client';
import { SocChartTooltip } from '@/components/charts/SocChartTooltip';
import {
  DashboardSkeleton,
  DetailDrawer,
  EmptyState,
} from '@/components/feedback/Feedback';
import {
  Button,
  Input,
  MetricCard,
  PageHeader,
  Panel,
  Select,
  SeverityBadge,
  StatusBadge,
} from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import type { SecurityEvent, Severity, SourceType } from '@/types/forensics';
import { cn } from '@/utils/cn';
import { formatNumber, formatShortDate, formatUtcTimestamp } from '@/utils/format';

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: '#f87171',
  high: '#fbbf24',
  medium: '#eab308',
  low: '#4b6b68',
};

function mapBackendEvent(ev: BackendSecurityEvent): SecurityEvent {
  return {
    id: ev.event_id,
    caseId: 'workspace',
    evidenceFileId: ev.log_file_id,
    lineNumber: ev.line_number,
    timestamp: ev.timestamp,
    sourceType: (ev.source_type === 'auth' || ev.source_type === 'network' || ev.source_type === 'server'
      ? ev.source_type
      : 'server') as SourceType,
    category: ev.event_type,
    action: ev.action,
    outcome: (ev.status === 'success' || ev.status === 'failure' ? ev.status : 'unknown') as SecurityEvent['outcome'],
    severity: ev.severity,
    srcIp: ev.source_ip,
    srcPort: ev.source_port ?? null,
    dstIp: ev.destination_ip,
    dstPort: ev.destination_port ?? null,
    protocol: ev.protocol ?? null,
    username: ev.username,
    host: ev.hostname,
    processName: ev.process_name ?? null,
    rawMessage: ev.raw_log,
  };
}

/** Semi-circular posture gauge rendered directly from backend Incident Health Score. */
function IncidentHealthGauge({
  score,
  statusLabel,
  criticalAlerts,
  activeIncidents,
  highRiskEntities,
}: {
  score: number | null;
  statusLabel: string;
  criticalAlerts: number;
  activeIncidents: number;
  highRiskEntities: number;
}) {
  const hasData = score !== null;
  const numericScore = score ?? 0;
  const label = hasData ? statusLabel : 'No Data';
  const labelColor = !hasData
    ? '#67827f'
    : numericScore >= 80
      ? '#5eead4'
      : numericScore >= 55
        ? '#fbbf24'
        : '#f87171';

  // Point along upper semicircle from left (180°) to right (0°)
  const angleRad = Math.PI * (1 - numericScore / 100);
  const cx = 110;
  const cy = 104;
  const r = 82;
  const endX = cx + r * Math.cos(angleRad);
  const endY = cy - r * Math.sin(angleRad);
  const arcPath = `M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${endX.toFixed(1)} ${endY.toFixed(1)}`;

  return (
    <div className="flex h-full flex-col items-center justify-center rounded-xl border border-white/[0.06] bg-[#040b0b]/80 px-3 py-4">
      <svg viewBox="0 0 220 124" className="h-[138px] w-full max-w-[230px]">
        <defs>
          <linearGradient id="liveHealthArcGrad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#ef4444" />
            <stop offset="38%" stopColor="#fbbf24" />
            <stop offset="75%" stopColor="#10b981" />
            <stop offset="100%" stopColor="#5eead4" />
          </linearGradient>
        </defs>
        <path
          d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`}
          fill="none"
          stroke="rgba(255,255,255,0.08)"
          strokeWidth="12"
          strokeLinecap="round"
        />
        {hasData && numericScore > 0 && (
          <path
            d={arcPath}
            fill="none"
            stroke="url(#liveHealthArcGrad)"
            strokeWidth="12"
            strokeLinecap="round"
          />
        )}
        {hasData && (
          <circle cx={endX} cy={endY} r="6" fill={labelColor} stroke="#030808" strokeWidth="3" />
        )}
        <text
          x={cx}
          y="84"
          textAnchor="middle"
          className="fill-[#eef7f6] font-mono text-[32px] font-semibold"
        >
          {hasData ? numericScore : '—'}
          {hasData && (
            <tspan className="fill-[#67827f] text-[13px] font-normal">/100</tspan>
          )}
        </text>
        <text
          x={cx}
          y="104"
          textAnchor="middle"
          fill={labelColor}
          className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em]"
        >
          {label}
        </text>
      </svg>

      <div className="mt-2 grid w-full grid-cols-3 gap-1.5 border-t border-white/[0.06] pt-3 text-center font-mono">
        <div>
          <div className="text-[9px] uppercase text-vg-text-dim">Crit</div>
          <div className="text-[12px] font-semibold text-vg-critical tabular-nums">
            {criticalAlerts}
          </div>
        </div>
        <div>
          <div className="text-[9px] uppercase text-vg-text-dim">Inc</div>
          <div className="text-[12px] font-semibold text-vg-amber tabular-nums">
            {activeIncidents}
          </div>
        </div>
        <div>
          <div className="text-[9px] uppercase text-vg-text-dim">Risk</div>
          <div className="text-[12px] font-semibold text-vg-emerald-bright tabular-nums">
            {highRiskEntities}
          </div>
        </div>
      </div>
    </div>
  );
}

export function OverviewPage() {
  const navigate = useNavigate();
  const apiToken = useVaultStore((s) => s.apiToken);
  const refreshTick = useVaultStore((s) => s.refreshTick);

  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [sourceFilter, setSourceFilter] = useState<SourceType | 'all'>('all');
  const [outcomeFilter, setOutcomeFilter] = useState<'all' | 'success' | 'failure' | 'unknown'>('all');
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [ipFilter, setIpFilter] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);

  const [stats, setStats] = useState<BackendDashboardStats | null>(null);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [eventsTotal, setEventsTotal] = useState(0);
  const [eventsTotalPages, setEventsTotalPages] = useState(1);
  const [loading, setLoading] = useState(false);
  const [eventsLoading, setEventsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
    }, 250);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    setPage(1);
  }, [severityFilter, sourceFilter, outcomeFilter, ipFilter, debouncedSearch]);

  const loadStats = useCallback(async () => {
    if (!apiToken) return;
    setLoading(true);
    setError(null);
    try {
      const statsRes = await fetchDashboardStats(apiToken);
      setStats(statsRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load overview metrics.');
    } finally {
      setLoading(false);
    }
  }, [apiToken]);

  const loadEvents = useCallback(async () => {
    if (!apiToken) return;
    setEventsLoading(true);
    setError(null);
    try {
      const evPage = await listBackendEvents(apiToken, {
        page,
        page_size: 12,
        severity: severityFilter,
        source_type: sourceFilter,
        outcome: outcomeFilter,
        src_ip: ipFilter ?? undefined,
        search: debouncedSearch || undefined,
      });
      setEvents(evPage.items.map(mapBackendEvent));
      setEventsTotal(evPage.total);
      setEventsTotalPages(evPage.total_pages);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load recent events.');
    } finally {
      setEventsLoading(false);
    }
  }, [apiToken, page, severityFilter, sourceFilter, outcomeFilter, ipFilter, debouncedSearch]);

  useEffect(() => {
    void loadStats();
  }, [loadStats, refreshTick]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents, refreshTick]);

  const severityDistribution = useMemo(() => {
    const counts = new Map((stats?.severity_distribution ?? []).map((b) => [b.severity, b.count]));
    return (['critical', 'high', 'medium', 'low'] as Severity[]).map((sev) => ({
      name: sev.toUpperCase(),
      key: sev,
      value: counts.get(sev) ?? 0,
      color: SEVERITY_COLORS[sev],
    }));
  }, [stats]);

  const topSourceIps = useMemo(
    () =>
      (stats?.top_source_ips ?? []).map((row) => ({
        ip: row.src_ip,
        attempts: row.count,
        tag: row.src_ip.startsWith('10.') || row.src_ip.startsWith('192.168.') ? 'Internal' : 'External',
      })),
    [stats],
  );

  const sourceTypeSeries = useMemo(() => {
    const dist = stats?.source_type_distribution ?? {};
    return Object.entries(dist).map(([key, count]) => ({
      key: key as SourceType,
      label: key.toUpperCase(),
      events: count,
    }));
  }, [stats]);

  const hasActiveFilters =
    severityFilter !== 'all' ||
    sourceFilter !== 'all' ||
    outcomeFilter !== 'all' ||
    Boolean(ipFilter) ||
    Boolean(debouncedSearch);

  const clearFilters = () => {
    setSeverityFilter('all');
    setSourceFilter('all');
    setOutcomeFilter('all');
    setSearchInput('');
    setDebouncedSearch('');
    setIpFilter(null);
    setPage(1);
  };

  if (loading && !stats) {
    return (
      <div>
        <PageHeader title="Overview" />
        <DashboardSkeleton />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Security Operations Center"
        title="Overview"
        description="Real-time telemetry posture derived strictly from persisted workspace evidence."
        actions={
          <>
            <Button variant="secondary" onClick={() => navigate('/ingestion')}>
              Ingest Logs
            </Button>
            <Button variant="primary" onClick={() => navigate('/graph')}>
              Attack Graph
              <ArrowUpRight className="h-3.5 w-3.5" />
            </Button>
          </>
        }
      />

      {error && (
        <div className="rounded-xl border border-vg-critical-border bg-vg-critical-bg p-3 font-mono text-[11px] text-vg-critical">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Events Analyzed"
          value={formatNumber(stats?.total_events_analyzed ?? 0)}
          meta={`${stats?.total_log_files ?? 0} file(s)`}
          tone="emerald"
          icon={<Activity className="h-4 w-4" />}
          onClick={() => navigate('/ingestion')}
        />
        <MetricCard
          label="Active Incidents"
          value={stats?.active_incidents ?? 0}
          tone={(stats?.active_incidents ?? 0) > 0 ? 'amber' : 'emerald'}
          icon={<FolderSearch className="h-4 w-4" />}
          onClick={() => navigate('/incidents')}
        />
        <MetricCard
          label="Critical Alerts"
          value={stats?.critical_alerts ?? 0}
          tone={(stats?.critical_alerts ?? 0) > 0 ? 'critical' : 'emerald'}
          icon={<ShieldAlert className="h-4 w-4" />}
          onClick={() => navigate('/detections')}
        />
        <MetricCard
          label="High-Risk Entities"
          value={stats?.high_risk_entities ?? 0}
          tone="amber"
          icon={<ServerCrash className="h-4 w-4" />}
          onClick={() => navigate('/vault')}
        />
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Panel
          className="xl:col-span-5"
          title="Telemetry by Source Type"
          subtitle="Normalized UTC log volume"
        >
          {sourceTypeSeries.length === 0 ? (
            <EmptyState
              title="No telemetry yet"
              description="Upload CSV or JSON security logs to populate workspace metrics."
              actionLabel="Upload Logs"
              onAction={() => navigate('/ingestion')}
            />
          ) : (
            <div className="h-[250px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={sourceTypeSeries} margin={{ top: 8, right: 8, left: -14, bottom: 0 }}>
                  <defs>
                    <linearGradient id="vgBarGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#5eead4" stopOpacity={0.95} />
                      <stop offset="55%" stopColor="#2dd4bf" stopOpacity={0.65} />
                      <stop offset="100%" stopColor="#0d9488" stopOpacity={0.18} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="2 4" vertical={false} />
                  <XAxis
                    dataKey="label"
                    tick={{ fill: '#67827f', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                    axisLine={{ stroke: '#162827' }}
                    tickLine={false}
                  />
                  <YAxis
                    tick={{ fill: '#67827f', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                    axisLine={false}
                    tickLine={false}
                    tickFormatter={(v: number) => (v >= 1000 ? `${(v / 1000).toFixed(0)}k` : String(v))}
                  />
                  <Tooltip content={<SocChartTooltip />} />
                  <Bar
                    dataKey="events"
                    name="Events"
                    fill="url(#vgBarGrad)"
                    stroke="#5eead4"
                    strokeOpacity={0.65}
                    radius={[6, 6, 0, 0]}
                    barSize={30}
                    cursor="pointer"
                    onClick={(_, index) => {
                      const row = sourceTypeSeries[index];
                      if (row && (row.key === 'auth' || row.key === 'network' || row.key === 'server')) {
                        setSourceFilter((prev) => (prev === row.key ? 'all' : row.key));
                      }
                    }}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </Panel>

        <Panel
          className="xl:col-span-3"
          title="Incident Health Score"
          subtitle="Live risk index"
        >
          <IncidentHealthGauge
            score={stats?.incident_health_score ?? null}
            statusLabel={stats?.incident_health_label ?? 'No Data'}
            criticalAlerts={stats?.critical_alerts ?? 0}
            activeIncidents={stats?.active_incidents ?? 0}
            highRiskEntities={stats?.high_risk_entities ?? 0}
          />
        </Panel>

        <Panel
          className="xl:col-span-4"
          title="Severity Distribution"
          subtitle="Click a slice to filter"
          actions={
            severityFilter !== 'all' && (
              <Button variant="ghost" size="xs" onClick={() => setSeverityFilter('all')}>
                Clear
              </Button>
            )
          }
        >
          <div className="h-[174px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={severityDistribution}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={48}
                  outerRadius={72}
                  paddingAngle={3}
                  stroke="#050d0d"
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
                      fillOpacity={severityFilter === 'all' || severityFilter === entry.key ? 0.92 : 0.28}
                    />
                  ))}
                </Pie>
                <Tooltip content={<SocChartTooltip />} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-2 gap-2 border-t border-white/[0.06] pt-3">
            {severityDistribution.map((entry) => {
              const active = severityFilter === entry.key;
              return (
                <button
                  key={entry.key}
                  type="button"
                  onClick={() =>
                    setSeverityFilter((prev) => (prev === entry.key ? 'all' : entry.key))
                  }
                  className={cn(
                    'flex cursor-pointer items-center justify-between rounded-xl border px-2.5 py-1.5 font-mono text-[11px] transition-colors',
                    active
                      ? 'border-[#2dd4bf]/60 bg-[#0b2321]'
                      : 'border-white/[0.08] bg-[#040a0a]/80 hover:border-[#2dd4bf]/30',
                  )}
                >
                  <span className="flex items-center gap-1.5 text-vg-text-secondary">
                    <span
                      className="h-2 w-2 rounded-full"
                      style={{ backgroundColor: entry.color }}
                    />
                    {entry.name}
                  </span>
                  <span className="font-semibold text-vg-text tabular-nums">{entry.value}</span>
                </button>
              );
            })}
          </div>
        </Panel>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Panel
          title="Top Source IPs"
          subtitle="Click a bar to isolate traffic"
          actions={
            ipFilter && (
              <Button variant="ghost" size="xs" onClick={() => setIpFilter(null)}>
                <X className="h-3 w-3" />
                {ipFilter}
              </Button>
            )
          }
        >
          {topSourceIps.length === 0 ? (
            <EmptyState
              title="No source IPs yet"
              description="Ingest logs containing network or authentication records."
            />
          ) : (
            <div className="h-[250px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={topSourceIps}
                  layout="vertical"
                  margin={{ top: 4, right: 16, left: 10, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="2 4" horizontal={false} />
                  <XAxis
                    type="number"
                    tick={{ fill: '#67827f', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                    axisLine={{ stroke: '#162827' }}
                    tickLine={false}
                  />
                  <YAxis
                    type="category"
                    dataKey="ip"
                    width={106}
                    tick={{ fill: '#9bb5b2', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip content={<SocChartTooltip />} />
                  <Bar
                    dataKey="attempts"
                    name="Events"
                    barSize={15}
                    radius={[0, 6, 6, 0]}
                    onClick={(_, index) => {
                      const row = topSourceIps[index];
                      if (row) {
                        setIpFilter((prev) => (prev === row.ip ? null : row.ip));
                      }
                    }}
                  >
                    {topSourceIps.map((row) => (
                      <Cell
                        key={row.ip}
                        cursor="pointer"
                        fill={row.tag === 'External' ? '#fbbf24' : '#2dd4bf'}
                        fillOpacity={!ipFilter || ipFilter === row.ip ? 0.88 : 0.26}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </Panel>

        <Panel
          className="xl:col-span-2"
          title="Recent Events"
          subtitle={
            eventsLoading
              ? 'Filtering events…'
              : `Showing ${events.length} of ${eventsTotal} record(s)`
          }
          noPadding
          actions={
            hasActiveFilters ? (
              <Button variant="ghost" size="xs" onClick={clearFilters}>
                Reset
              </Button>
            ) : undefined
          }
        >
          <div className="flex flex-wrap items-center gap-2 border-b border-white/[0.06] bg-[#040a0a]/50 px-4 py-2.5">
            <Input
              type="search"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search IP, user, host, action…"
              aria-label="Filter events"
              className="h-8 min-w-[180px] flex-1 font-mono text-[11px]"
            />
            <Select
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value as SourceType | 'all')}
              aria-label="Filter by source type"
              className="h-8 text-[11px]"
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
              className="h-8 text-[11px]"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </Select>
            <Select
              value={outcomeFilter}
              onChange={(e) =>
                setOutcomeFilter(e.target.value as 'all' | 'success' | 'failure' | 'unknown')
              }
              aria-label="Filter by outcome"
              className="h-8 text-[11px]"
            >
              <option value="all">All Outcomes</option>
              <option value="success">Success</option>
              <option value="failure">Failure</option>
              <option value="unknown">Unknown</option>
            </Select>
          </div>
          {events.length === 0 ? (
            <div className="p-5">
              <EmptyState
                title={eventsLoading ? 'Loading matching events…' : 'No matching events'}
                description={
                  hasActiveFilters
                    ? 'No records matched the active filters.'
                    : 'Upload CSV or JSON security logs to inspect recent events.'
                }
                actionLabel={hasActiveFilters ? 'Clear Filters' : 'Upload Logs'}
                onAction={hasActiveFilters ? clearFilters : () => navigate('/ingestion')}
              />
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left">
                  <thead>
                    <tr className="border-b border-white/[0.06] bg-[#040a0a]/70 font-mono text-[10px] uppercase tracking-[0.08em] text-vg-text-muted">
                      <th className="px-4 py-2.5">Timestamp</th>
                      <th className="px-3 py-2.5">Severity</th>
                      <th className="px-3 py-2.5">Source</th>
                      <th className="px-3 py-2.5">Action</th>
                      <th className="px-3 py-2.5">Src → Dst</th>
                      <th className="px-3 py-2.5">Host / Actor</th>
                      <th className="px-4 py-2.5">Outcome</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.05] text-[12px]">
                    {events.map((evt) => (
                      <tr
                        key={evt.id}
                        onClick={() => setSelectedEvent(evt)}
                        className="cursor-pointer transition-colors hover:bg-[#2dd4bf]/[0.055]"
                      >
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-[11px] text-vg-text-secondary tabular-nums">
                          {formatShortDate(evt.timestamp)}
                        </td>
                        <td className="px-3 py-2.5">
                          <SeverityBadge severity={evt.severity} />
                        </td>
                        <td className="px-3 py-2.5 font-mono text-[10px] uppercase text-vg-text-muted">
                          {evt.sourceType}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-vg-text">
                          {evt.action}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-vg-text-secondary tabular-nums">
                          {evt.srcIp ?? '—'} → {evt.dstIp ?? '—'}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-vg-text-secondary">
                          {evt.host ?? '—'}
                          {evt.username ? (
                            <span className="ml-1 text-vg-emerald-bright">({evt.username})</span>
                          ) : null}
                        </td>
                        <td className="px-4 py-2.5">
                          <StatusBadge status={evt.outcome} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {eventsTotalPages > 1 && (
                <div className="flex items-center justify-between border-t border-white/[0.06] px-4 py-2.5 font-mono text-[11px] text-vg-text-secondary">
                  <span>
                    Page {page} of {eventsTotalPages}
                  </span>
                  <div className="flex items-center gap-2">
                    <Button
                      variant="secondary"
                      size="xs"
                      disabled={page <= 1 || eventsLoading}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                    >
                      Previous
                    </Button>
                    <Button
                      variant="secondary"
                      size="xs"
                      disabled={page >= eventsTotalPages || eventsLoading}
                      onClick={() => setPage((p) => Math.min(eventsTotalPages, p + 1))}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              )}
            </>
          )}
        </Panel>
      </div>

      <DetailDrawer
        open={selectedEvent !== null}
        onClose={() => setSelectedEvent(null)}
        eyebrow="Event Evidence"
        title={selectedEvent?.action ?? ''}
        subtitle={
          selectedEvent ? `${selectedEvent.id} · line ${selectedEvent.lineNumber}` : undefined
        }
      >
        {selectedEvent && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selectedEvent.severity} />
              <StatusBadge status={selectedEvent.outcome} />
            </div>

            <div className="grid grid-cols-2 gap-3 font-mono text-[11px]">
              {[
                ['Timestamp', formatUtcTimestamp(selectedEvent.timestamp)],
                ['Category', selectedEvent.category],
                [
                  'Source IP',
                  `${selectedEvent.srcIp ?? '—'}${selectedEvent.srcPort ? `:${selectedEvent.srcPort}` : ''}`,
                ],
                [
                  'Dest IP',
                  `${selectedEvent.dstIp ?? '—'}${selectedEvent.dstPort ? `:${selectedEvent.dstPort}` : ''}`,
                ],
                ['Host', selectedEvent.host ?? '—'],
                ['User / Actor', selectedEvent.username ?? '—'],
                ['Protocol', selectedEvent.protocol ?? '—'],
                ['Process', selectedEvent.processName ?? '—'],
              ].map(([k, v]) => (
                <div
                  key={k}
                  className="rounded-xl border border-white/[0.08] bg-[#040a0a]/80 p-3"
                >
                  <div className="text-[10px] uppercase text-vg-text-dim">{k}</div>
                  <div className="mt-0.5 break-all text-vg-text tabular-nums">{v}</div>
                </div>
              ))}
            </div>

            <div>
              <div className="mb-1.5 font-mono text-[10px] uppercase tracking-[0.1em] text-vg-text-muted">
                Raw Log (Line #{selectedEvent.lineNumber})
              </div>
              <pre className="whitespace-pre-wrap break-all rounded-xl border border-[#2dd4bf]/20 bg-[#020606] p-3.5 font-mono text-[11px] text-vg-emerald-bright">
                {selectedEvent.rawMessage}
              </pre>
            </div>

            <div className="flex flex-wrap gap-2 border-t border-white/[0.06] pt-3">
              {selectedEvent.srcIp && (
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => {
                    setIpFilter(selectedEvent.srcIp);
                    setSelectedEvent(null);
                  }}
                >
                  <Crosshair className="h-3.5 w-3.5" />
                  Filter by IP
                </Button>
              )}
              <Button variant="secondary" size="sm" onClick={() => navigate('/timeline')}>
                View Timeline
              </Button>
            </div>
          </>
        )}
      </DetailDrawer>
    </div>
  );
}
