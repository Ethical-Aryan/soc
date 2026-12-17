import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  FileCode2,
  RefreshCw,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import {
  ApiRequestError,
  checkApiHealth,
  getBackendLogErrors,
  listBackendLogs,
  uploadLogWithProgress,
  type BackendIngestionError,
  type BackendLogCategory,
  type BackendLogFile,
  type BackendLogUploadResponse,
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
} from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import { cn } from '@/utils/cn';
import {
  formatBytes,
  formatNumber,
  formatUtcTimestamp,
  truncateHash,
} from '@/utils/format';

const LOG_CATEGORY_OPTIONS: Array<{ value: BackendLogCategory; label: string }> = [
  { value: 'auto', label: 'Auto-Detect Category' },
  { value: 'authentication', label: 'Authentication Logs' },
  { value: 'linux_system', label: 'Linux System Logs' },
  { value: 'windows_security', label: 'Windows Security Events' },
  { value: 'web_server', label: 'Web Server Access Logs' },
  { value: 'network_firewall', label: 'Network Firewall Logs' },
];

const LOG_STATUS_STYLES: Record<BackendLogFile['status'], string> = {
  completed: 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border',
  partial: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  failed: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',
  parsing: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  validating: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  analyzing: 'bg-vg-emerald-bg text-vg-emerald border-vg-emerald-border',
  uploaded: 'bg-vg-elevated text-vg-text-secondary border-vg-border-strong',
};

type HealthState = 'checking' | 'connected' | 'degraded' | 'offline';

export function IngestionPage() {
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement>(null);
  const sessionMode = useVaultStore((s) => s.sessionMode);
  const apiToken = useVaultStore((s) => s.apiToken);
  const pushToast = useVaultStore((s) => s.pushToast);
  const isLive = sessionMode === 'live' && Boolean(apiToken);

  // Live backend health status
  const [healthState, setHealthState] = useState<HealthState>('checking');
  const [healthDetail, setHealthDetail] = useState('Checking API…');

  // Upload & real XHR progress state
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [logCategory, setLogCategory] = useState<BackendLogCategory>('auto');
  const [isDragging, setIsDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadPercent, setUploadPercent] = useState(0);
  const [uploadLoaded, setUploadLoaded] = useState(0);
  const [uploadTotal, setUploadTotal] = useState(0);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<BackendLogUploadResponse | null>(null);

  // Live logs registry from PostgreSQL
  const [logs, setLogs] = useState<BackendLogFile[]>([]);
  const [logsTotal, setLogsTotal] = useState(0);
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsError, setLogsError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');

  // Drawer detail + live parsing errors
  const [selectedLog, setSelectedLog] = useState<BackendLogFile | null>(null);
  const [drawerErrors, setDrawerErrors] = useState<BackendIngestionError[]>([]);
  const [drawerErrorsLoading, setDrawerErrorsLoading] = useState(false);

  const probeHealth = useCallback(async () => {
    setHealthState('checking');
    try {
      const res = await checkApiHealth();
      if (res.ok && res.data.database === 'connected') {
        setHealthState('connected');
        setHealthDetail(`API v${res.data.version} · PostgreSQL connected`);
      } else {
        setHealthState('degraded');
        setHealthDetail(`HTTP ${res.status} · Database: ${res.data.database}`);
      }
    } catch (err) {
      setHealthState('offline');
      setHealthDetail(err instanceof Error ? err.message : 'Backend unreachable');
    }
  }, []);

  const fetchLogs = useCallback(async () => {
    if (!apiToken) return;
    setLogsLoading(true);
    setLogsError(null);
    try {
      const res = await listBackendLogs(apiToken, {
        page: 1,
        page_size: 50,
        status: statusFilter,
        search: searchQuery,
      });
      setLogs(res.items);
      setLogsTotal(res.total);
    } catch (err) {
      setLogsError(err instanceof Error ? err.message : 'Failed to load logs from API.');
    } finally {
      setLogsLoading(false);
    }
  }, [apiToken, statusFilter, searchQuery]);

  useEffect(() => {
    void probeHealth();
  }, [probeHealth]);

  useEffect(() => {
    if (isLive && apiToken) {
      void fetchLogs();
    } else {
      setLogs([]);
      setLogsTotal(0);
      setLastResult(null);
      setSelectedLog(null);
    }
  }, [isLive, apiToken, fetchLogs]);

  const handleFilePick = (files: FileList | null) => {
    if (!files || files.length === 0) return;
    setUploadError(null);
    setSelectedFile(files[0]);
    if (inputRef.current) inputRef.current.value = '';
  };

  const handleUpload = async () => {
    if (!selectedFile) return;
    if (!isLive || !apiToken) {
      setUploadError('Sign in with Live API to upload and normalize security logs.');
      return;
    }

    setUploading(true);
    setUploadError(null);
    setUploadPercent(0);
    setUploadLoaded(0);
    setUploadTotal(selectedFile.size);
    setLastResult(null);

    try {
      const result = await uploadLogWithProgress({
        file: selectedFile,
        logCategory,
        token: apiToken,
        onProgress: (pct, loaded, total) => {
          setUploadPercent(pct);
          setUploadLoaded(loaded);
          setUploadTotal(total);
        },
      });
      setLastResult(result);
      setSelectedFile(null);
      pushToast({
        tone:
          result.log_file.status === 'failed'
            ? 'critical'
            : result.invalid_records > 0
              ? 'amber'
              : 'emerald',
        title: `Ingested ${result.log_file.original_filename}`,
        detail: `${result.valid_records} valid · ${result.invalid_records} invalid · ${result.duplicate_records} duplicate`,
      });
      await fetchLogs();
    } catch (err) {
      const msg =
        err instanceof ApiRequestError
          ? `[HTTP ${err.status || 'ERR'} · ${err.code}] ${err.message}`
          : 'Upload failed.';
      setUploadError(msg);
      pushToast({ tone: 'critical', title: 'Upload rejected', detail: msg });
    } finally {
      setUploading(false);
    }
  };

  const openLogDrawer = async (log: BackendLogFile) => {
    setSelectedLog(log);
    setDrawerErrors([]);
    if (!apiToken || log.invalid_records === 0) return;
    setDrawerErrorsLoading(true);
    try {
      const res = await getBackendLogErrors(apiToken, log.id, 1, 100);
      setDrawerErrors(res.items);
    } catch {
      setDrawerErrors([]);
    } finally {
      setDrawerErrorsLoading(false);
    }
  };

  const totals = logs.reduce(
    (acc, item) => ({
      totalRecords: acc.totalRecords + item.total_records,
      validRecords: acc.validRecords + item.valid_records,
      invalidRecords: acc.invalidRecords + item.invalid_records,
      duplicateRecords: acc.duplicateRecords + item.duplicate_records,
    }),
    { totalRecords: 0, validRecords: 0, invalidRecords: 0, duplicateRecords: 0 },
  );

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Ingestion"
        title="Log Ingestion"
        description="Upload CSV and JSON security logs for SHA-256 hashing, UTC normalization, and deduplication."
        actions={
          <div className="flex items-center gap-2">
            <span
              title={healthDetail}
              className={cn(
                'inline-flex items-center gap-1.5 px-2.5 py-1 text-[10px] font-mono uppercase border rounded-[2px]',
                healthState === 'connected'
                  ? 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border'
                  : healthState === 'degraded'
                    ? 'bg-vg-critical-bg text-vg-critical border-vg-critical-border'
                    : 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
              )}
            >
              <Database className="w-3 h-3" />
              {healthState === 'connected'
                ? 'API Ready'
                : healthState === 'degraded'
                  ? 'DB 503'
                  : healthState === 'offline'
                    ? 'Offline'
                    : 'Checking…'}
            </span>
            <Button variant="secondary" size="sm" onClick={() => void probeHealth()}>
              <RefreshCw className={cn('w-3.5 h-3.5', healthState === 'checking' && 'animate-spin')} />
              Refresh
            </Button>
          </div>
        }
      />

      {!isLive && (
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border border-vg-border bg-vg-surface rounded-[2px]">
          <span className="text-[12px] text-vg-text-secondary">
            Live backend uploads require an active API session.
          </span>
          <Button variant="primary" size="xs" onClick={() => navigate('/login')}>
            Sign In with Live API
          </Button>
        </div>
      )}

      {/* Aggregate KPI row from live DB */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <MetricCard
          label="Total Records Seen"
          value={formatNumber(totals.totalRecords)}
          meta={`${logsTotal} log file(s) in PostgreSQL`}
          tone="neutral"
          icon={<FileCode2 className="w-4 h-4" />}
        />
        <MetricCard
          label="Valid Normalized Events"
          value={formatNumber(totals.validRecords)}
          meta="Stored in security_events (UTC)"
          tone="emerald"
          icon={<CheckCircle2 className="w-4 h-4" />}
        />
        <MetricCard
          label="Invalid Records Preserved"
          value={formatNumber(totals.invalidRecords)}
          meta="Saved in ingestion_errors table"
          tone={totals.invalidRecords > 0 ? 'critical' : 'emerald'}
          icon={<ShieldAlert className="w-4 h-4" />}
        />
        <MetricCard
          label="Duplicate Records Skipped"
          value={formatNumber(totals.duplicateRecords)}
          meta="SHA-256 event fingerprint dedupe"
          tone={totals.duplicateRecords > 0 ? 'amber' : 'neutral'}
          icon={<AlertTriangle className="w-4 h-4" />}
        />
      </div>

      {/* Upload Dropzone & Real Byte Progress */}
      <Panel
        title="Upload Structured Security Log"
        subtitle="Accepted formats: .csv, .json, .jsonl, .ndjson · Streaming SHA-256 vault storage"
      >
        <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
          <div className="space-y-3">
            <div>
              <label className="block text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted mb-1">
                Log Category
              </label>
              <Select
                value={logCategory}
                onChange={(e) => setLogCategory(e.target.value as BackendLogCategory)}
                className="w-full text-[12px]"
              >
                {LOG_CATEGORY_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </Select>
            </div>
            <div className="p-2.5 border border-vg-border bg-vg-void text-[10px] font-mono text-vg-text-muted space-y-1">
              <div className="text-vg-emerald">STANDARD EVENT SCHEMA</div>
              <div>event_id · timestamp (UTC)</div>
              <div>source_ip · destination_ip</div>
              <div>username · hostname</div>
              <div>event_type · action · status</div>
              <div>severity · raw_log · source_file</div>
            </div>
          </div>

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setIsDragging(false);
              handleFilePick(e.dataTransfer.files);
            }}
            className={cn(
              'lg:col-span-3 border border-dashed rounded-[2px] flex flex-col items-center justify-center p-7 text-center transition-colors',
              isDragging
                ? 'border-vg-emerald bg-vg-emerald-bg/40'
                : 'border-vg-border-strong bg-vg-void/70',
            )}
          >
            <input
              ref={inputRef}
              type="file"
              accept=".csv,.json,.jsonl,.ndjson"
              onChange={(e) => handleFilePick(e.target.files)}
              className="hidden"
            />
            <Upload className="w-7 h-7 text-vg-emerald mb-2.5" strokeWidth={1.5} />
            {selectedFile ? (
              <div className="space-y-2">
                <div className="text-[13px] font-mono font-semibold text-vg-text">
                  {selectedFile.name}
                </div>
                <div className="text-[11px] font-mono text-vg-text-muted">
                  {formatBytes(selectedFile.size)} · Category: {logCategory}
                </div>
              </div>
            ) : (
              <>
                <h3 className="text-[14px] font-semibold text-vg-text">
                  Drop a CSV or JSON security log file here
                </h3>
                <p className="text-[12px] text-vg-text-muted mt-1 max-w-md">
                  Supports Authentication, Linux System, Windows Security, Web Server, and Network
                  Firewall logs. Invalid records are preserved and reported—never discarded.
                </p>
              </>
            )}

            <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
              <Button variant="secondary" onClick={() => inputRef.current?.click()} disabled={uploading}>
                {selectedFile ? 'Change File' : 'Select CSV / JSON File'}
              </Button>
              {selectedFile && (
                <Button
                  variant="primary"
                  disabled={uploading || !isLive}
                  onClick={() => void handleUpload()}
                >
                  {uploading ? 'Uploading & Parsing…' : 'Upload & Normalize'}
                </Button>
              )}
            </div>

            {!isLive && selectedFile && (
              <div className="mt-2 text-[11px] font-mono text-vg-amber">
                Sign in with Live API to upload this file.
              </div>
            )}

            {uploading && (
              <div className="mt-4 w-full max-w-md space-y-1.5 text-left">
                <div className="flex justify-between text-[10px] font-mono text-vg-text-secondary">
                  <span>
                    {uploadPercent < 100
                      ? 'Streaming bytes to backend…'
                      : 'Validating, hashing & parsing on server…'}
                  </span>
                  <span className="tabular-nums">
                    {uploadPercent}% ({formatBytes(uploadLoaded)} / {formatBytes(uploadTotal)})
                  </span>
                </div>
                <ProgressBar value={uploadPercent} tone="emerald" />
              </div>
            )}

            {uploadError && (
              <div className="mt-4 w-full max-w-xl p-3 border border-vg-critical-border bg-vg-critical-bg text-[11px] font-mono text-vg-critical text-left rounded-[2px]">
                {uploadError}
              </div>
            )}
          </div>
        </div>
      </Panel>

      {/* Latest Upload Real Backend Summary + Parsing Errors */}
      {lastResult && (
        <Panel
          title={`Ingestion Report · ${lastResult.log_file.original_filename}`}
          subtitle={`SHA-256: ${lastResult.log_file.sha256_hash}`}
          actions={
            <span
              className={cn(
                'px-2 py-0.5 text-[10px] font-mono uppercase border rounded-[2px]',
                LOG_STATUS_STYLES[lastResult.log_file.status],
              )}
            >
              {lastResult.log_file.status}
            </span>
          }
        >
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-[11px] font-mono">
            {[
              ['Category', lastResult.log_file.log_category],
              ['File Size', formatBytes(lastResult.log_file.size_bytes)],
              ['Total Records', String(lastResult.total_records)],
              ['Valid Events', String(lastResult.valid_records)],
              ['Invalid Records', String(lastResult.invalid_records)],
              ['Duplicates', String(lastResult.duplicate_records)],
            ].map(([label, val]) => (
              <div key={label} className="p-2.5 border border-vg-border bg-vg-void rounded-[2px]">
                <div className="text-[10px] uppercase text-vg-text-dim">{label}</div>
                <div className="text-[13px] text-vg-text font-semibold mt-0.5 tabular-nums">
                  {val}
                </div>
              </div>
            ))}
          </div>

          {lastResult.csv_injection_warnings > 0 && (
            <div className="mt-3 p-2.5 border border-vg-amber-border bg-vg-amber-bg text-[11px] font-mono text-vg-amber rounded-[2px]">
              CSV formula-injection warning: {lastResult.csv_injection_warnings} record(s) contained
              leading spreadsheet formula characters (=, +, -, @). Raw evidence was preserved
              untouched; export helpers neutralize cells automatically.
            </div>
          )}

          {lastResult.parsing_errors.length > 0 && (
            <div className="mt-4">
              <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-critical mb-2">
                Preserved Parsing Errors ({lastResult.parsing_errors.length} shown of{' '}
                {lastResult.invalid_records})
              </div>
              <div className="overflow-x-auto border border-vg-border">
                <table className="w-full text-left border-collapse text-[11px] font-mono">
                  <thead className="bg-vg-void text-[10px] uppercase text-vg-text-muted border-b border-vg-border">
                    <tr>
                      <th className="py-1.5 px-2.5">Record #</th>
                      <th className="py-1.5 px-2.5">Code</th>
                      <th className="py-1.5 px-2.5">Error Message</th>
                      <th className="py-1.5 px-2.5">Raw Record</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-vg-border">
                    {lastResult.parsing_errors.map((err) => (
                      <tr key={err.id}>
                        <td className="py-1.5 px-2.5 text-vg-text tabular-nums">
                          {err.record_number}
                        </td>
                        <td className="py-1.5 px-2.5 text-vg-critical whitespace-nowrap">
                          {err.error_code}
                        </td>
                        <td className="py-1.5 px-2.5 text-vg-text-secondary">
                          {err.error_message}
                        </td>
                        <td className="py-1.5 px-2.5 text-vg-text-dim max-w-xs truncate">
                          {err.raw_record}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </Panel>
      )}

      {/* Live Logs Registry Table */}
      <Panel
        title="Ingested Files"
        subtitle={
          isLive
            ? `${logsTotal} file(s) stored`
            : 'Requires Live API session'
        }
        noPadding
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search filename or SHA-256…"
              className="h-7 w-48 font-mono text-[11px]"
              disabled={!isLive}
            />
            <Select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="h-7 text-[11px]"
              disabled={!isLive}
            >
              <option value="all">All Statuses</option>
              <option value="completed">Completed</option>
              <option value="partial">Partial</option>
              <option value="failed">Failed</option>
            </Select>
            <Button
              variant="ghost"
              size="xs"
              disabled={!isLive || logsLoading}
              onClick={() => void fetchLogs()}
            >
              <RefreshCw className={cn('w-3.5 h-3.5', logsLoading && 'animate-spin')} />
            </Button>
          </div>
        }
      >
        {!isLive ? (
          <div className="p-4">
            <EmptyState
              title="Live API session required"
              description="Sign in with your backend credentials to upload CSV/JSON logs and browse ingested evidence."
              actionLabel="Sign In"
              onAction={() => navigate('/login')}
            />
          </div>
        ) : logsLoading ? (
          <TableSkeleton rows={5} />
        ) : logsError ? (
          <div className="p-4 text-[12px] font-mono text-vg-critical">{logsError}</div>
        ) : logs.length === 0 ? (
          <div className="p-4">
            <EmptyState
              title="No log files ingested yet"
              description="Upload a CSV or JSON security log above to normalize and store events in PostgreSQL."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-vg-border bg-vg-void/70 text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted">
                  <th className="py-2 px-3">File / Category</th>
                  <th className="py-2 px-3">Size</th>
                  <th className="py-2 px-3">SHA-256</th>
                  <th className="py-2 px-3">Status</th>
                  <th className="py-2 px-3 text-right">Total</th>
                  <th className="py-2 px-3 text-right">Valid</th>
                  <th className="py-2 px-3 text-right">Invalid</th>
                  <th className="py-2 px-3 text-right">Dupes</th>
                  <th className="py-2 px-3">Uploaded</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-vg-border text-[12px]">
                {logs.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => void openLogDrawer(ev)}
                    className="hover:bg-vg-elevated cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 px-3">
                      <div className="font-mono text-[11px] font-medium text-vg-text">
                        {ev.original_filename}
                      </div>
                      <div className="text-[10px] font-mono uppercase text-vg-emerald">
                        {ev.log_category}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-vg-text-secondary tabular-nums">
                      {formatBytes(ev.size_bytes)}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-vg-text-muted">
                      {truncateHash(ev.sha256_hash, 10, 6)}
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={cn(
                          'px-1.5 py-0.5 text-[10px] font-mono uppercase border rounded-[2px]',
                          LOG_STATUS_STYLES[ev.status],
                        )}
                      >
                        {ev.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono text-[11px] tabular-nums text-vg-text">
                      {formatNumber(ev.total_records)}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono text-[11px] tabular-nums text-vg-emerald">
                      {formatNumber(ev.valid_records)}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono text-[11px] tabular-nums text-vg-critical">
                      {formatNumber(ev.invalid_records)}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono text-[11px] tabular-nums text-vg-amber">
                      {formatNumber(ev.duplicate_records)}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[10px] text-vg-text-dim whitespace-nowrap">
                      {formatUtcTimestamp(ev.uploaded_at, false)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {/* Log File Detail & Errors Drawer */}
      <DetailDrawer
        open={selectedLog !== null}
        onClose={() => setSelectedLog(null)}
        eyebrow="Preserved Evidence Artifact"
        title={selectedLog?.original_filename ?? ''}
        subtitle={selectedLog ? `SHA-256: ${selectedLog.sha256_hash}` : undefined}
      >
        {selectedLog && (
          <>
            <div className="grid grid-cols-2 gap-3 text-[11px] font-mono">
              {[
                ['Status', selectedLog.status.toUpperCase()],
                ['Category', selectedLog.log_category],
                ['Format', selectedLog.format_detected],
                ['Size', formatBytes(selectedLog.size_bytes)],
                ['Total Records', String(selectedLog.total_records)],
                ['Valid Events', String(selectedLog.valid_records)],
                ['Invalid Records', String(selectedLog.invalid_records)],
                ['Duplicate Records', String(selectedLog.duplicate_records)],
              ].map(([k, v]) => (
                <div key={k} className="p-2.5 border border-vg-border bg-vg-void rounded-[2px]">
                  <div className="text-[10px] uppercase text-vg-text-dim">{k}</div>
                  <div className="text-vg-text mt-0.5 tabular-nums">{v}</div>
                </div>
              ))}
            </div>

            {selectedLog.error_detail && (
              <div className="p-3 border border-vg-amber-border bg-vg-amber-bg text-[11px] font-mono text-vg-amber rounded-[2px]">
                {selectedLog.error_detail}
              </div>
            )}

            <div>
              <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted mb-2">
                Preserved Parsing Errors ({selectedLog.invalid_records})
              </div>
              {drawerErrorsLoading ? (
                <TableSkeleton rows={3} />
              ) : drawerErrors.length === 0 ? (
                <div className="p-3 border border-vg-border bg-vg-void text-[11px] text-vg-text-muted">
                  Zero schema/parsing errors recorded for this evidence file.
                </div>
              ) : (
                <div className="space-y-2">
                  {drawerErrors.map((err) => (
                    <div
                      key={err.id}
                      className="p-2.5 border border-vg-critical-border bg-vg-critical-bg/40 rounded-[2px] text-[11px] font-mono"
                    >
                      <div className="flex justify-between text-vg-critical">
                        <span>Record #{err.record_number} · {err.error_code}</span>
                      </div>
                      <div className="text-vg-text-secondary mt-1">{err.error_message}</div>
                      <pre className="text-[10px] text-vg-text-dim mt-1 whitespace-pre-wrap break-all">
                        {err.raw_record}
                      </pre>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </DetailDrawer>
    </div>
  );
}
