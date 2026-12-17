import { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Database,
  HardDrive,
  Lock,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { DetailDrawer } from '@/components/feedback/Feedback';
import {
  Button,
  Input,
  MetricCard,
  PageHeader,
  Panel,
  ProgressBar,
  StatusBadge,
} from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import type { InfrastructureNode, VaultZoneId } from '@/types/forensics';
import { cn } from '@/utils/cn';
import { formatUtcTimestamp, truncateHash } from '@/utils/format';

const ZONES: Array<{ id: VaultZoneId; title: string; cidr: string; desc: string }> = [
  { id: 'dmz', title: 'DMZ Perimeter', cidr: '10.14.1.0/24', desc: 'Public-facing ingress & jump hosts' },
  { id: 'identity', title: 'Identity Tier', cidr: '10.14.2.0/24', desc: 'Directory services & SSO authority' },
  { id: 'app_tier', title: 'Application Tier', cidr: '10.14.3.0/24', desc: 'Internal business APIs' },
  { id: 'data_tier', title: 'Data Tier', cidr: '10.14.5.0/22', desc: 'Core databases & archive storage' },
  {
    id: 'evidence_vault',
    title: 'Evidence Vault (WORM)',
    cidr: '10.14.99.0/24',
    desc: 'Append-only immutable forensic storage',
  },
];

export function VaultPage() {
  const infrastructure = useVaultStore((s) => s.infrastructure);
  const custodyLogs = useVaultStore((s) => s.custodyLogs);
  const currentUser = useVaultStore((s) => s.currentUser);
  const verifyNodeIntegrity = useVaultStore((s) => s.verifyNodeIntegrity);
  const toggleIsolateNode = useVaultStore((s) => s.toggleIsolateNode);
  const pushToast = useVaultStore((s) => s.pushToast);

  const [selectedNode, setSelectedNode] = useState<InfrastructureNode | null>(null);
  const [custodySearch, setCustodySearch] = useState('');

  const healthyCount = infrastructure.filter((n) => n.status === 'healthy').length;
  const compromisedOrIsolated = infrastructure.filter(
    (n) => n.status === 'compromised' || n.status === 'isolated',
  ).length;
  const hashMismatchCount = infrastructure.filter(
    (n) => n.integrityHash !== n.expectedHash,
  ).length;

  const filteredCustody = useMemo(() => {
    const q = custodySearch.trim().toLowerCase();
    if (!q) return custodyLogs;
    return custodyLogs.filter(
      (c) =>
        c.evidenceFilename.toLowerCase().includes(q) ||
        c.actor.toLowerCase().includes(q) ||
        c.action.toLowerCase().includes(q) ||
        c.integrityHash.toLowerCase().includes(q),
    );
  }, [custodyLogs, custodySearch]);

  const handleVerify = (node: InfrastructureNode) => {
    const ok = verifyNodeIntegrity(node.id);
    pushToast({
      tone: ok ? 'emerald' : 'critical',
      title: ok ? `${node.hostname} integrity verified` : `${node.hostname} hash mismatch`,
      detail: ok
        ? 'Simulated SHA-256 matches baseline snapshot.'
        : 'Divergence detected — inspect quarantined evidence and re-acquire.',
    });
  };

  const handleIsolate = (node: InfrastructureNode) => {
    if (currentUser.role === 'viewer') {
      pushToast({
        tone: 'amber',
        title: 'RBAC restriction (simulated)',
        detail: 'Viewer role cannot toggle host containment.',
      });
      return;
    }
    toggleIsolateNode(node.id);
    const next = node.status === 'isolated' ? 'degraded' : 'isolated';
    setSelectedNode({ ...node, status: next });
    pushToast({
      tone: next === 'isolated' ? 'amber' : 'emerald',
      title: `${node.hostname} marked ${next}`,
      detail: 'Simulated containment action logged to Audit Trail.',
    });
  };

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Evidence Vault"
        title="Infrastructure & Vault"
        description="Monitored infrastructure zones, snapshot SHA-256 verification, and chain-of-custody ledger."
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <MetricCard
          label="Monitored Assets"
          value={infrastructure.length}
          meta={`${healthyCount} healthy across 5 zones`}
          tone="emerald"
          icon={<Server className="w-4 h-4" />}
        />
        <MetricCard
          label="Compromised / Isolated"
          value={compromisedOrIsolated}
          meta="Containment telemetry active"
          tone={compromisedOrIsolated > 0 ? 'critical' : 'emerald'}
          icon={<ShieldAlert className="w-4 h-4" />}
        />
        <MetricCard
          label="Hash Mismatches"
          value={hashMismatchCount}
          meta="Baseline vs. snapshot digest"
          tone={hashMismatchCount > 0 ? 'critical' : 'emerald'}
          icon={<HardDrive className="w-4 h-4" />}
        />
        <MetricCard
          label="Custody Ledger Entries"
          value={custodyLogs.length}
          meta="Append-only immutable audit"
          tone="neutral"
          icon={<Lock className="w-4 h-4" />}
        />
      </div>

      {/* Segmented Zone Architecture Matrix */}
      <Panel
        title="Segmented Network & Vault Topology"
        subtitle="Click any node to inspect baseline SHA-256 verification or simulate containment"
      >
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3">
          {ZONES.map((zone) => {
            const nodes = infrastructure.filter((n) => n.zone === zone.id);
            const isVault = zone.id === 'evidence_vault';
            return (
              <div
                key={zone.id}
                className={cn(
                  'border rounded-[2px] flex flex-col min-w-0',
                  isVault
                    ? 'border-vg-emerald-border bg-vg-emerald-bg/25'
                    : 'border-vg-border bg-vg-void/70',
                )}
              >
                <div className="px-3 py-2.5 border-b border-vg-border bg-vg-surface/80">
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="text-[11px] font-semibold uppercase tracking-[0.06em] text-vg-text truncate">
                      {zone.title}
                    </span>
                    {isVault && <Lock className="w-3.5 h-3.5 text-vg-emerald shrink-0" />}
                  </div>
                  <div className="text-[10px] font-mono text-vg-emerald mt-0.5">{zone.cidr}</div>
                  <div className="text-[10px] text-vg-text-dim mt-0.5 truncate">{zone.desc}</div>
                </div>

                <div className="p-2.5 space-y-2.5 flex-1">
                  {nodes.map((node) => {
                    const mismatch = node.integrityHash !== node.expectedHash;
                    return (
                      <button
                        key={node.id}
                        type="button"
                        onClick={() => setSelectedNode(node)}
                        className={cn(
                          'w-full text-left p-2.5 border border-l-2 bg-vg-panel hover:bg-vg-elevated rounded-[2px] transition-colors cursor-pointer',
                          node.status === 'compromised' || mismatch
                            ? 'border-vg-critical-border border-l-vg-critical'
                            : node.status === 'isolated' || node.status === 'degraded'
                              ? 'border-vg-amber-border border-l-vg-amber'
                              : 'border-vg-border border-l-vg-emerald',
                        )}
                      >
                        <div className="flex items-center justify-between gap-1">
                          <span className="font-mono text-[11px] font-semibold text-vg-text truncate">
                            {node.hostname}
                          </span>
                          {mismatch ? (
                            <ShieldAlert className="w-3.5 h-3.5 text-vg-critical shrink-0" />
                          ) : (
                            <CheckCircle2 className="w-3.5 h-3.5 text-vg-emerald shrink-0" />
                          )}
                        </div>
                        <div className="text-[10px] font-mono text-vg-text-muted mt-0.5">
                          {node.ipAddress}
                        </div>
                        <div className="flex items-center justify-between gap-1.5 mt-2">
                          <StatusBadge status={node.status} />
                          <span className="text-[10px] font-mono text-vg-text-dim tabular-nums">
                            risk {node.riskScore}
                          </span>
                        </div>
                        <ProgressBar
                          value={node.riskScore}
                          tone={
                            node.riskScore >= 80
                              ? 'critical'
                              : node.riskScore >= 40
                                ? 'amber'
                                : 'emerald'
                          }
                          className="mt-2"
                        />
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>
      </Panel>

      {/* Immutable Chain of Custody Ledger */}
      <Panel
        title="Append-Only Chain of Custody Ledger"
        subtitle="Cryptographic access & verification trail across all evidence artifacts"
        noPadding
        actions={
          <Input
            type="search"
            value={custodySearch}
            onChange={(e) => setCustodySearch(e.target.value)}
            placeholder="Filter filename, actor, hash…"
            className="h-7 w-56 font-mono text-[11px]"
          />
        }
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-vg-border bg-vg-void/70 text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted">
                <th className="py-2 px-3">Timestamp</th>
                <th className="py-2 px-3">Action</th>
                <th className="py-2 px-3">Evidence Artifact</th>
                <th className="py-2 px-3">Actor</th>
                <th className="py-2 px-3">SHA-256</th>
                <th className="py-2 px-3">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-vg-border text-[12px]">
              {filteredCustody.map((entry) => (
                <tr key={entry.id} className="hover:bg-vg-elevated transition-colors">
                  <td className="py-2 px-3 font-mono text-[11px] text-vg-text-secondary whitespace-nowrap tabular-nums">
                    {formatUtcTimestamp(entry.occurredAt)}
                  </td>
                  <td className="py-2 px-3">
                    <span className="px-1.5 py-0.5 text-[10px] font-mono uppercase bg-vg-void border border-vg-border-strong text-vg-emerald rounded-[2px]">
                      {entry.action}
                    </span>
                  </td>
                  <td className="py-2 px-3 font-mono text-[11px] text-vg-text whitespace-nowrap">
                    {entry.evidenceFilename}
                  </td>
                  <td className="py-2 px-3 text-[11px] text-vg-text-secondary whitespace-nowrap">
                    {entry.actor}
                    <span className="block font-mono text-[10px] text-vg-text-dim">
                      {entry.ipAddress}
                    </span>
                  </td>
                  <td className="py-2 px-3 font-mono text-[11px] text-vg-text-muted whitespace-nowrap">
                    {truncateHash(entry.integrityHash, 10, 6)}
                  </td>
                  <td className="py-2 px-3 text-[11px] text-vg-text-secondary">{entry.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      {/* Node Inspection Drawer */}
      <DetailDrawer
        open={selectedNode !== null}
        onClose={() => setSelectedNode(null)}
        eyebrow="Infrastructure Asset & Vault Integrity"
        title={selectedNode?.hostname ?? ''}
        subtitle={selectedNode ? `${selectedNode.ipAddress} · ${selectedNode.os}` : undefined}
      >
        {selectedNode && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <StatusBadge status={selectedNode.status} />
              <span className="px-1.5 py-0.5 text-[10px] font-mono uppercase bg-vg-void border border-vg-border text-vg-text-secondary rounded-[2px]">
                {selectedNode.zone.replace('_', ' ')}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-3 text-[11px] font-mono">
              {[
                ['Role', selectedNode.role],
                ['Risk Score', `${selectedNode.riskScore} / 100`],
                ['Linked Evidence', `${selectedNode.evidenceFilesLinked} files`],
                ['Last Heartbeat', formatUtcTimestamp(selectedNode.lastHeartbeat, false)],
              ].map(([k, v]) => (
                <div key={k} className="p-2.5 border border-vg-border bg-vg-void rounded-[2px]">
                  <div className="text-[10px] uppercase text-vg-text-dim">{k}</div>
                  <div className="text-vg-text mt-0.5">{v}</div>
                </div>
              ))}
            </div>

            <div className="space-y-2">
              <div className="text-[10px] font-mono uppercase tracking-[0.1em] text-vg-text-muted">
                Snapshot SHA-256 Verification
              </div>
              <div className="p-3 border border-vg-border bg-vg-void text-[10px] font-mono space-y-2 rounded-[2px]">
                <div>
                  <span className="text-vg-text-dim block">CURRENT SNAPSHOT</span>
                  <span
                    className={cn(
                      'break-all',
                      selectedNode.integrityHash === selectedNode.expectedHash
                        ? 'text-vg-emerald-bright'
                        : 'text-vg-critical',
                    )}
                  >
                    {selectedNode.integrityHash}
                  </span>
                </div>
                <div>
                  <span className="text-vg-text-dim block">BASELINE EXPECTED</span>
                  <span className="text-vg-text-secondary break-all">
                    {selectedNode.expectedHash}
                  </span>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap gap-2 pt-3 border-t border-vg-border">
              <Button variant="primary" size="sm" onClick={() => handleVerify(selectedNode)}>
                <ShieldCheck className="w-3.5 h-3.5" />
                Verify Integrity Hash
              </Button>
              {selectedNode.zone !== 'evidence_vault' && (
                <Button variant="amber" size="sm" onClick={() => handleIsolate(selectedNode)}>
                  <Database className="w-3.5 h-3.5" />
                  {selectedNode.status === 'isolated' ? 'Release Isolation' : 'Simulate Isolation'}
                </Button>
              )}
            </div>
          </>
        )}
      </DetailDrawer>
    </div>
  );
}
