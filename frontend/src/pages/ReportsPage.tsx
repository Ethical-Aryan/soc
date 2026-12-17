import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Download, FileCheck2, FilePlus2 } from 'lucide-react';
import {
  ApiRequestError,
  downloadBackendReportPdf,
  finalizeBackendReport,
  generateBackendReport,
  listBackendIncidents,
  listBackendReports,
  type BackendIncidentBrief,
  type BackendReportRecord,
} from '@/api/client';
import { EmptyState, TableSkeleton } from '@/components/feedback/Feedback';
import {
  Button,
  Input,
  PageHeader,
  Panel,
  Select,
  StatusBadge,
  Textarea,
} from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import { formatUtcTimestamp, truncateHash } from '@/utils/format';

export function ReportsPage() {
  const [searchParams] = useSearchParams();
  const apiToken = useVaultStore((s) => s.apiToken);
  const refreshTick = useVaultStore((s) => s.refreshTick);
  const pushToast = useVaultStore((s) => s.pushToast);

  const initialInc = searchParams.get('incident') ?? '';
  const [liveError, setLiveError] = useState<string | null>(null);
  const [liveBusy, setLiveBusy] = useState(false);
  const [liveReports, setLiveReports] = useState<BackendReportRecord[]>([]);
  const [liveIncidents, setLiveIncidents] = useState<BackendIncidentBrief[]>([]);
  const [liveIncidentId, setLiveIncidentId] = useState(initialInc);
  const [liveTitle, setLiveTitle] = useState('');
  const [liveSummary, setLiveSummary] = useState('');

  useEffect(() => {
    if (!apiToken) {
      setLiveReports([]);
      setLiveIncidents([]);
      setLiveIncidentId('');
      return;
    }
    let cancelled = false;
    setLiveBusy(true);
    setLiveError(null);
    Promise.all([listBackendReports(apiToken), listBackendIncidents(apiToken)])
      .then(([reps, incs]) => {
        if (cancelled) return;
        setLiveReports(reps.items);
        setLiveIncidents(incs.items);
        setLiveIncidentId((prev) => {
          if (prev && incs.items.some((i) => i.id === prev)) return prev;
          return incs.items[0]?.id ?? '';
        });
      })
      .catch((err) => {
        if (cancelled) return;
        setLiveError(
          err instanceof ApiRequestError
            ? `[HTTP ${err.status || 'ERR'}] ${err.message}`
            : 'Failed to load reports.',
        );
      })
      .finally(() => {
        if (!cancelled) setLiveBusy(false);
      });
    return () => {
      cancelled = true;
    };
  }, [apiToken, refreshTick]);

  const handleGenerateLivePdf = async () => {
    if (!apiToken) return;
    if (liveTitle.trim().length < 4) {
      setLiveError('Report title must be at least 4 characters.');
      return;
    }
    setLiveBusy(true);
    setLiveError(null);
    try {
      const created = await generateBackendReport(apiToken, {
        incident_id: liveIncidentId || undefined,
        title: liveTitle.trim(),
        executive_summary: liveSummary.trim() || undefined,
      });
      setLiveReports((prev) => [created, ...prev]);
      setLiveTitle('');
      setLiveSummary('');
      pushToast({ tone: 'emerald', title: `Generated PDF ${created.report_code}` });
    } catch (err) {
      setLiveError(err instanceof ApiRequestError ? err.message : 'PDF generation failed.');
    } finally {
      setLiveBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader title="Forensic Reports" />

      <Panel title="Generate PDF Report">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <Select
            value={liveIncidentId}
            onChange={(e) => setLiveIncidentId(e.target.value)}
            className="font-mono text-[11px]"
            aria-label="Select incident"
          >
            <option value="">Global / Unscoped</option>
            {liveIncidents.map((i) => (
              <option key={i.id} value={i.id}>
                {i.incident_code} ({i.severity})
              </option>
            ))}
          </Select>
          <Input
            value={liveTitle}
            onChange={(e) => {
              setLiveTitle(e.target.value);
              if (liveError) setLiveError(null);
            }}
            placeholder="Report title (min 4 chars)"
            className="font-mono text-[11px]"
          />
          <Button
            variant="primary"
            disabled={!apiToken || liveBusy}
            onClick={() => void handleGenerateLivePdf()}
          >
            <FilePlus2 className="w-3.5 h-3.5" />
            {liveBusy ? 'Generating…' : 'Generate PDF'}
          </Button>
        </div>
        <Textarea
          rows={2}
          value={liveSummary}
          onChange={(e) => setLiveSummary(e.target.value)}
          placeholder="Optional executive summary…"
          className="w-full mt-3"
        />
        {liveError && <div className="mt-2 text-[11px] font-mono text-vg-critical">{liveError}</div>}
      </Panel>

      <Panel title="Persisted Forensic Reports" subtitle={`${liveReports.length} report(s)`} noPadding>
        {liveBusy && liveReports.length === 0 ? (
          <div className="p-4">
            <TableSkeleton rows={4} />
          </div>
        ) : liveReports.length === 0 ? (
          <div className="p-4">
            <EmptyState
              title="No reports generated yet"
              description="Enter a report title above and click Generate PDF to create a verifiable incident report."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-[11px] font-mono">
              <thead className="bg-vg-void text-[10px] uppercase text-vg-text-muted border-b border-vg-border">
                <tr>
                  <th className="py-2 px-3">Code</th>
                  <th className="py-2 px-3">Title</th>
                  <th className="py-2 px-3">Created</th>
                  <th className="py-2 px-3">Status</th>
                  <th className="py-2 px-3">SHA-256</th>
                  <th className="py-2 px-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-vg-border">
                {liveReports.map((r) => (
                  <tr key={r.id} className="hover:bg-vg-elevated transition-colors">
                    <td className="py-2 px-3 text-vg-emerald whitespace-nowrap">{r.report_code}</td>
                    <td className="py-2 px-3 font-sans text-vg-text">{r.title}</td>
                    <td className="py-2 px-3 text-vg-text-secondary whitespace-nowrap tabular-nums">
                      {formatUtcTimestamp(r.created_at, false)}
                    </td>
                    <td className="py-2 px-3">
                      <StatusBadge status={r.status} />
                    </td>
                    <td className="py-2 px-3 text-vg-text-muted">
                      {truncateHash(r.sha256_hash, 10, 6)}
                    </td>
                    <td className="py-2 px-3 text-right whitespace-nowrap space-x-2">
                      <Button
                        variant="secondary"
                        size="xs"
                        onClick={() =>
                          apiToken &&
                          void downloadBackendReportPdf(apiToken, r.id, `${r.report_code}.pdf`)
                        }
                      >
                        <Download className="w-3 h-3" /> PDF
                      </Button>
                      {r.status === 'draft' && (
                        <Button
                          variant="primary"
                          size="xs"
                          onClick={async () => {
                            if (!apiToken) return;
                            try {
                              const updated = await finalizeBackendReport(apiToken, r.id);
                              setLiveReports((prev) =>
                                prev.map((x) => (x.id === updated.id ? updated : x)),
                              );
                              pushToast({ tone: 'emerald', title: `${updated.report_code} finalized` });
                            } catch (err) {
                              setLiveError(err instanceof Error ? err.message : 'Finalize failed.');
                            }
                          }}
                        >
                          <FileCheck2 className="w-3 h-3" />
                          Finalize
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
