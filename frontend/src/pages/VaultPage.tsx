import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  HardDrive,
  Lock,
  Server,
  ShieldAlert,
} from 'lucide-react';
import {
  fetchVaultCustody,
  fetchVaultOverview,
  type BackendEvidenceRecord,
  type BackendVaultAsset,
  type BackendVaultOverview,
} from '@/api/client';
import { DetailDrawer, EmptyState, TableSkeleton } from '@/components/feedback/Feedback';
import {
  Input,
  MetricCard,
  PageHeader,
  Panel,
  ProgressBar,
  StatusBadge,
} from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import type { VaultZoneId } from '@/types/forensics';
import { cn } from '@/utils/cn';
import { formatUtcTimestamp, truncateHash } from '@/utils/format';

const ZONES: Array<{ id: VaultZoneId; title: string }> = [
  { id: 'dmz', title: 'DMZ Perimeter' },
  { id: 'identity', title: 'Identity Tier' },
  { id: 'app_tier', title: 'Application Tier' },
  { id: 'data_tier', title: 'Data Tier' },
  { id: 'evidence_vault', title: 'Evidence Vault' },
];

export function VaultPage() {
  const apiToken = useVaultStore((s) => s.apiToken);
  const refreshTick = useVaultStore((s) => s.refreshTick);

  const [selectedAsset, setSelectedAsset] = useState<BackendVaultAsset | null>(null);
  const [custodySearch, setCustodySearch] = useState('');
  const [overview, setOverview] = useState<BackendVaultOverview | null>(null);
  const [custody, setCustody] = useState<BackendEvidenceRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadVault = useCallback(async () => {
    if (!apiToken) return;
    setLoading(true);
    setError(null);
    try {
      const [ov, cust] = await Promise.all([
        fetchVaultOverview(apiToken),
        fetchVaultCustody(apiToken),
      ]);
      setOverview(ov);
      setCustody(cust.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load vault overview.');
    } finally {
      setLoading(false);
    }
  }, [apiToken]);

  useEffect(() => {
    void loadVault();
  }, [loadVault, refreshTick]);

  const assets = overview?.assets ?? [];
  const healthyCount = assets.filter((a) => a.status === 'healthy').length;
  const impactedCount = assets.filter(
    (a) => a.status === 'compromised' || a.status === 'isolated',
  ).length;
  const mismatchCount = overview?.hash_mismatches ?? 0;

  const filteredCustody = useMemo(() => {
    const q = custodySearch.trim().toLowerCase();
    if (!q) return custody;
    return custody.filter((c) => {
      const detailsText = JSON.stringify(c.details ?? {}).toLowerCase();
      return (
        c.action.toLowerCase().includes(q) ||
        (c.actor_id ?? '').toLowerCase().includes(q) ||
        (c.log_file_id ?? '').toLowerCase().includes(q) ||
        c.integrity_hash.toLowerCase().includes(q) ||
        detailsText.includes(q)
      );
    });
  }, [custody, custodySearch]);

  return (
    <div className="space-y-6">
      <PageHeader title="Infrastructure & Vault" />

      {error && (
        <div className="p-3 border border-vg-critical-border bg-vg-critical-bg text-[11px] font-mono text-vg-critical rounded-[2px]">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <MetricCard
          label="Observed Assets"
          value={assets.length}
          meta={`${healthyCount} healthy`}
          tone="emerald"
          icon={<Server className="w-4 h-4" />}
        />
        <MetricCard
          label="Impacted Hosts"
          value={impactedCount}
          meta={`${overview?.verified_files ?? 0}/${overview?.total_evidence_files ?? 0} verified`}
          tone={impactedCount > 0 ? 'critical' : 'emerald'}
          icon={<ShieldAlert className="w-4 h-4" />}
        />
        <MetricCard
          label="Hash Mismatches"
          value={mismatchCount}
          tone={mismatchCount > 0 ? 'critical' : 'emerald'}
          icon={<HardDrive className="w-4 h-4" />}
        />
        <MetricCard
          label="Custody Entries"
          value={overview?.custody_entries_count ?? custody.length}
          tone="neutral"
          icon={<Lock className="w-4 h-4" />}
        />
      </div>

      <Panel title="Zone Topology">
        {loading && !overview ? (
          <TableSkeleton rows={4} />
        ) : assets.length === 0 ? (
          <EmptyState
            title="No infrastructure telemetry yet"
            description="Upload log files in Log Ingestion to map hosts and verify SHA-256 artifact digests."
          />
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3">
            {ZONES.map((zone) => {
              const isVault = zone.id === 'evidence_vault';
              const zoneAssets = assets.filter((a) => a.zone === zone.id);
              return (
                <div
                  key={zone.id}
                  className={cn(
                    'border rounded-[2px] flex flex-col min-w-0',
                    isVault
                      ? 'border-vg-emerald-border bg-vg-emerald-bg/20'
                      : 'border-vg-border bg-vg-void/70',
                  )}
                >
                  <div className="px-3 py-2 border-b border-vg-border bg-vg-surface/80 flex items-center justify-between gap-1.5">
                    <span className="text-[11px] font-semibold uppercase tracking-[0.06em] text-vg-text truncate">
                      {zone.title}
                    </span>
                    {isVault && <Lock className="w-3.5 h-3.5 text-vg-emerald shrink-0" />}
                  </div>

                  <div className="p-2.5 space-y-2.5 flex-1">
                    {zoneAssets.length === 0 ? (
                      <div className="text-[11px] text-vg-text-dim p-2">No hosts observed</div>
                    ) : (
                      zoneAssets.map((asset) => {
                        const mismatch = !asset.integrity_verified;
                        return (
                          <button
                            key={asset.id}
                            type="button"
                            onClick={() => setSelectedAsset(asset)}
                            className={cn(
                              'w-full text-left p-2.5 border border-l-2 bg-vg-panel hover:bg-vg-elevated rounded-[2px] transition-colors cursor-pointer',
                              asset.status === 'compromised' || mismatch
                                ? 'border-vg-critical-border border-l-vg-critical'
                                : asset.status === 'isolated' || asset.status === 'degraded'
                                  ? 'border-vg-amber-border border-l-vg-amber'
                                  : 'border-vg-border border-l-vg-emerald',
                            )}
                          >
                            <div className="flex items-center justify-between gap-1">
                              <span className="font-mono text-[11px] font-semibold text-vg-text truncate">
                                {asset.hostname}
                              </span>
                              {mismatch ? (
                                <ShieldAlert className="w-3.5 h-3.5 text-vg-critical shrink-0" />
                              ) : (
                                <CheckCircle2 className="w-3.5 h-3.5 text-vg-emerald shrink-0" />
                              )}
                            </div>
                            <div className="text-[10px] font-mono text-vg-text-muted mt-0.5">
                              {asset.ip_address ?? 'Artifact'}
                            </div>
                            <div className="flex items-center justify-between gap-1.5 mt-2">
                              <StatusBadge status={asset.status} />
                              <span className="text-[10px] font-mono text-vg-text-dim tabular-nums">
                                risk {asset.risk_score}
                              </span>
                            </div>
                            <ProgressBar
                              value={asset.risk_score}
                              tone={
                                asset.risk_score >= 80
                                  ? 'critical'
                                  : asset.risk_score >= 40
                                    ? 'amber'
                                    : 'emerald'
                              }
                              className="mt-2"
                            />
                          </button>
                        );
                      })
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Panel>

      <Panel
        title="Append-Only Chain of Custody Ledger"
        noPadding
        actions={
          <Input
            type="search"
            value={custodySearch}
            onChange={(e) => setCustodySearch(e.target.value)}
            placeholder="Filter artifact, action, hash…"
            className="h-7 w-56 font-mono text-[11px]"
          />
        }
      >
        {loading && custody.length === 0 ? (
          <div className="p-4">
            <TableSkeleton rows={4} />
          </div>
        ) : filteredCustody.length === 0 ? (
          <div className="p-4">
            <EmptyState
              title="No chain-of-custody entries yet"
              description="Custody records are created automatically during ingestion and reporting."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-vg-border bg-vg-void/70 text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted">
                  <th className="py-2 px-3">Timestamp</th>
                  <th className="py-2 px-3">Action</th>
                  <th className="py-2 px-3">Evidence</th>
                  <th className="py-2 px-3">Actor / IP</th>
                  <th className="py-2 px-3">SHA-256</th>
                  <th className="py-2 px-3">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-vg-border text-[12px]">
                {filteredCustody.map((entry) => {
                  const summary =
                    typeof entry.details?.filename === 'string'
                      ? entry.details.filename
                      : entry.log_file_id ?? entry.incident_id ?? 'Workspace artifact';
                  return (
                    <tr key={entry.id} className="hover:bg-vg-elevated transition-colors">
                      <td className="py-2 px-3 font-mono text-[11px] text-vg-text-secondary whitespace-nowrap tabular-nums">
                        {formatUtcTimestamp(entry.occurred_at)}
                      </td>
                      <td className="py-2 px-3">
                        <span className="px-1.5 py-0.5 text-[10px] font-mono uppercase bg-vg-void border border-vg-border-strong text-vg-emerald rounded-[2px]">
                          {entry.action}
                        </span>
                      </td>
                      <td className="py-2 px-3 font-mono text-[11px] text-vg-text whitespace-nowrap">
                        {summary}
                      </td>
                      <td className="py-2 px-3 text-[11px] text-vg-text-secondary whitespace-nowrap">
                        {entry.actor_id ?? 'system'}
                        <span className="block font-mono text-[10px] text-vg-text-dim">
                          {entry.ip_address ?? 'internal'}
                        </span>
                      </td>
                      <td className="py-2 px-3 font-mono text-[11px] text-vg-text-muted whitespace-nowrap">
                        {truncateHash(entry.integrity_hash, 10, 6)}
                      </td>
                      <td className="py-2 px-3 text-[11px] text-vg-text-secondary font-mono">
                        {JSON.stringify(entry.details)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <DetailDrawer
        open={selectedAsset !== null}
        onClose={() => setSelectedAsset(null)}
        eyebrow="Asset & Digest Verification"
        title={selectedAsset?.hostname ?? ''}
        subtitle={
          selectedAsset
            ? `${selectedAsset.ip_address ?? 'Artifact'} · ${selectedAsset.role}`
            : undefined
        }
      >
        {selectedAsset && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge status={selectedAsset.status} />
              <span className="px-1.5 py-0.5 text-[10px] font-mono uppercase bg-vg-void border border-vg-border text-vg-text-secondary rounded-[2px]">
                {selectedAsset.zone.replace('_', ' ')}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-3 text-[11px] font-mono">
              {[
                ['Role', selectedAsset.role],
                ['Risk Score', `${selectedAsset.risk_score} / 100`],
                ['Evidence Events', `${selectedAsset.evidence_events} rows`],
                ['Last Seen', selectedAsset.last_seen ? formatUtcTimestamp(selectedAsset.last_seen, false) : '—'],
              ].map(([k, v]) => (
                <div key={k} className="p-2.5 border border-vg-border bg-vg-void rounded-[2px]">
                  <div className="text-[10px] uppercase text-vg-text-dim">{k}</div>
                  <div className="text-vg-text mt-0.5">{v}</div>
                </div>
              ))}
            </div>

            <div className="space-y-2">
              <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted">
                SHA-256 Digest Verification
              </div>
              <div className="p-3 border border-vg-border bg-vg-void text-[10px] font-mono space-y-2 rounded-[2px]">
                <div>
                  <span className="text-vg-text-dim block">COMPUTED ON DISK</span>
                  <span
                    className={cn(
                      'break-all',
                      selectedAsset.integrity_verified ? 'text-vg-emerald-bright' : 'text-vg-critical',
                    )}
                  >
                    {selectedAsset.integrity_hash}
                  </span>
                </div>
                <div>
                  <span className="text-vg-text-dim block">EXPECTED BASELINE</span>
                  <span className="text-vg-text-secondary break-all">
                    {selectedAsset.expected_hash}
                  </span>
                </div>
              </div>
            </div>
          </>
        )}
      </DetailDrawer>
    </div>
  );
}
