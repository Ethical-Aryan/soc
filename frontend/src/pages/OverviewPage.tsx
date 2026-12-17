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
  MetricCard,
  PageHeader,
  Panel,
  Select,
  SeverityBadge,
  StatusBadge,
} from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import type { SecurityEvent, Severity, SourceType } from '@/types/forensics';
import { formatNumber, formatShortDate, formatUtcTimestamp } from '@/utils/format';

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: '#ef4444',
  high: '#f59e0b',
  medium: '#c9a227',
  low: '#64748b',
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

export function OverviewPage() {
  const navigate = useNavigate();
  const apiToken = useVaultStore((s) => s.apiToken);
  const globalSearch = useVaultStore((s) => s.globalSearch);
  const refreshTick = useVaultStore((s) => s.refreshTick);

  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [sourceFilter, setSourceFilter] = useState<SourceType | 'all'>('all');
  const [ipFilter, setIpFilter] = useState<string | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);

  const [stats, setStats] = useState<BackendDashboardStats | null>(null);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    if (!apiToken) return;
    setLoading(true);
    setError(null);
    try {
      const [statsRes, evPage] = await Promise.all([
        fetchDashboardStats(apiToken),
        listBackendEvents(apiToken, {
          page: 1,
          page_size: 50,
          severity: severityFilter,
          source_type: sourceFilter,
          src_ip: ipFilter ?? undefined,
          search: globalSearch || undefined,
        }),
      ]);
      setStats(statsRes);
      setEvents(evPage.items.map(mapBackendEvent));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load overview metrics.');
    } finally {
      setLoading(false);
    }
  }, [apiToken, severityFilter, sourceFilter, ipFilter, globalSearch]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview, refreshTick]);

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
    return Object.entries(dist).map(([label, count]) => ({
      label: label.toUpperCase(),
      events: count,
    }));
  }, [stats]);

  const clearFilters = () => {
    setSeverityFilter('all');
    setSourceFilter('all');
    setIpFilter(null);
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
        title="Overview"
        actions={
          <>
            <Button variant="secondary" onClick={() => navigate('/ingestion')}>
              Ingest Logs
            </Button>
            <Button variant="primary" onClick={() => navigate('/graph')}>
              Attack Graph
              <ArrowUpRight className="w-3.5 h-3.5" />
            </Button>
          </>
        }
      />

      {error && (
        <div className="p-3 border border-vg-critical-border bg-vg-critical-bg text-[11px] font-mono text-vg-critical rounded-[2px]">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <MetricCard
          label="Events Analyzed"
          value={formatNumber(stats?.total_events_analyzed ?? 0)}
          meta={`${stats?.total_log_files ?? 0} file(s)`}
          tone="emerald"
          icon={<Activity className="w-4 h-4" />}
          onClick={() => navigate('/ingestion')}
        />
        <MetricCard
          label="Active Incidents"
          value={stats?.active_incidents ?? 0}
          tone={(stats?.active_incidents ?? 0) > 0 ? 'amber' : 'emerald'}
          icon={<FolderSearch className="w-4 h-4" />}
          onClick={() => navigate('/incidents')}
        />
        <MetricCard
          label="Critical Alerts"
          value={stats?.critical_alerts ?? 0}
          tone={(stats?.critical_alerts ?? 0) > 0 ? 'critical' : 'emerald'}
          icon={<ShieldAlert className="w-4 h-4" />}
          onClick={() => navigate('/detections')}
        />
        <MetricCard
          label="High-Risk Entities"
          value={stats?.high_risk_entities ?? 0}
          tone="amber"
          icon={<ServerCrash className="w-4 h-4" />}
          onClick={() => navigate('/vault')}
        />
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <Panel className="xl:col-span-2" title="Telemetry by Source Type">
          {sourceTypeSeries.length === 0 ? (
            <EmptyState
              title="No telemetry yet"
              description="Upload CSV or JSON security logs to populate workspace metrics."
              actionLabel="Upload Logs"
              onAction={() => navigate('/ingestion')}
            />
          ) : (
            <div className="h-[260px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={sourceTypeSeries} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="2 4" vertical={false} />
                  <XAxis
                    dataKey="label"
                    tick={{ fill: '#6c798a', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                    axisLine={{ stroke: '#202832' }}
                    tickLine={false}
                  />
                  <YAxis
                    tick={{ fill: '#6c798a', fontSize: 10, fontFamily: 'JetBrains Mono' }}
                    axisLine={false}
                    tickLine={false}
                    tickFormatter={(v: number) => (v >= 1000 ? `${(v / 1000).toFixed(0)}k` : String(v))}
                  />
                  <Tooltip content={<SocChartTooltip />} />
                  <Bar
                    dataKey="events"
                    name="Events"
                    fill="#10b981"
                    fillOpacity={0.3}
                    stroke="#10b981"
                    strokeOpacity={0.8}
                    barSize={28}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </Panel>

        <Panel
          title="Severity Distribution"
          actions={
            severityFilter !== 'all' && (
              <Button variant="ghost" size="xs" onClick={() => setSeverityFilter('all')}>
                Clear
              </Button>
            )
          }
        >
          <div className="h-[190px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={severityDistribution}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={50}
                  outerRadius={76}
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

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <Panel
          title="Top Source IPs"
          actions={
            ipFilter && (
              <Button variant="ghost" size="xs" onClick={() => setIpFilter(null)}>
                <X className="w-3 h-3" />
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
                    name="Events"
                    barSize={16}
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
                        fill={row.tag === 'External' ? '#f59e0b' : '#10b981'}
                        fillOpacity={!ipFilter || ipFilter === row.ip ? 0.9 : 0.3}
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
          subtitle={`${events.length} record(s)`}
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
                <Button variant="ghost" size="xs" onClick={clearFilters}>
                  Reset
                </Button>
              )}
            </div>
          }
        >
          {events.length === 0 ? (
            <div className="p-4">
              <EmptyState
                title="No matching events"
                description="Upload security logs or clear active filters."
                actionLabel={severityFilter !== 'all' || sourceFilter !== 'all' || ipFilter ? 'Clear Filters' : 'Upload Logs'}
                onAction={
                  severityFilter !== 'all' || sourceFilter !== 'all' || ipFilter
                    ? clearFilters
                    : () => navigate('/ingestion')
                }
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
                  {events.slice(0, 12).map((evt) => (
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

      <DetailDrawer
        open={selectedEvent !== null}
        onClose={() => setSelectedEvent(null)}
        eyebrow="Event Evidence"
        title={selectedEvent?.action ?? ''}
        subtitle={selectedEvent ? `${selectedEvent.id} · line ${selectedEvent.lineNumber}` : undefined}
      >
        {selectedEvent && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selectedEvent.severity} />
              <StatusBadge status={selectedEvent.outcome} />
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
                Raw Log (Line #{selectedEvent.lineNumber})
              </div>
              <pre className="p-3 bg-[#050709] border border-vg-border-strong text-[11px] font-mono text-vg-emerald-bright whitespace-pre-wrap break-all rounded-[2px]">
                {selectedEvent.rawMessage}
              </pre>
            </div>

            <div className="flex flex-wrap gap-2 pt-2 border-t border-vg-border">
              {selectedEvent.srcIp && (
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => {
                    setIpFilter(selectedEvent.srcIp);
                    setSelectedEvent(null);
                  }}
                >
                  <Crosshair className="w-3.5 h-3.5" />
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
