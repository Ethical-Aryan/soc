import { useMemo, useState } from 'react';
import { RotateCcw, Shield, SlidersHorizontal, UserPlus, Users } from 'lucide-react';
import { ModalDialog } from '@/components/feedback/Feedback';
import {
  Button,
  Input,
  PageHeader,
  Panel,
  RoleBadge,
  Select,
  StatusBadge,
} from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import type { UserRole } from '@/types/forensics';
import { cn } from '@/utils/cn';
import { formatUtcTimestamp } from '@/utils/format';

type SettingsTab = 'users' | 'engine' | 'audit' | 'workspace';

export function SettingsPage() {
  const users = useVaultStore((s) => s.users);
  const currentUser = useVaultStore((s) => s.currentUser);
  const auditLogs = useVaultStore((s) => s.auditLogs);
  const engineSettings = useVaultStore((s) => s.engineSettings);
  const compactDensity = useVaultStore((s) => s.compactDensity);

  const login = useVaultStore((s) => s.login);
  const addUser = useVaultStore((s) => s.addUser);
  const updateUserRole = useVaultStore((s) => s.updateUserRole);
  const toggleUserActive = useVaultStore((s) => s.toggleUserActive);
  const updateEngineSettings = useVaultStore((s) => s.updateEngineSettings);
  const toggleDensity = useVaultStore((s) => s.toggleDensity);
  const resetDemoData = useVaultStore((s) => s.resetDemoData);
  const pushToast = useVaultStore((s) => s.pushToast);

  const [tab, setTab] = useState<SettingsTab>('users');
  const [auditOutcomeFilter, setAuditOutcomeFilter] = useState<'all' | 'success' | 'denied' | 'error'>('all');
  const [userModalOpen, setUserModalOpen] = useState(false);

  const [newName, setNewName] = useState('');
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newDept, setNewDept] = useState('SOC Tier 1');
  const [newRole, setNewRole] = useState<UserRole>('analyst');

  const isAdmin = currentUser.role === 'admin';

  const filteredAudit = useMemo(() => {
    if (auditOutcomeFilter === 'all') return auditLogs;
    return auditLogs.filter((a) => a.outcome === auditOutcomeFilter);
  }, [auditLogs, auditOutcomeFilter]);

  const handleAddUser = () => {
    if (!newName.trim() || !newEmail.trim() || !newUsername.trim()) return;
    if (!isAdmin) {
      pushToast({
        tone: 'amber',
        title: 'RBAC restriction (simulated)',
        detail: 'Switch active session role to Admin to provision accounts.',
      });
      return;
    }
    addUser({
      fullName: newName,
      username: newUsername,
      email: newEmail,
      department: newDept,
      role: newRole,
    });
    setNewName('');
    setNewUsername('');
    setNewEmail('');
    setUserModalOpen(false);
    pushToast({ tone: 'emerald', title: `Provisioned mock user ${newUsername}` });
  };

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Administration"
        title="Settings & Users"
        description="Manage RBAC roles, review audit logs, and configure ingestion and detection thresholds."
      />

      {/* Horizontal tab bar */}
      <div className="flex flex-wrap border-b border-vg-border gap-1">
        {(
          [
            ['users', 'Users & RBAC', Users],
            ['engine', 'Detection Engine', SlidersHorizontal],
            ['audit', 'Audit Log', Shield],
            ['workspace', 'Workspace', RotateCcw],
          ] as const
        ).map(([key, label, Icon]) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            className={cn(
              'inline-flex items-center gap-2 px-4 py-2.5 text-[11px] font-mono uppercase tracking-[0.06em] border-b-2 transition-colors cursor-pointer',
              tab === key
                ? 'border-b-vg-emerald text-vg-emerald-bright bg-vg-surface'
                : 'border-b-transparent text-vg-text-muted hover:text-vg-text',
            )}
          >
            <Icon className="w-3.5 h-3.5" />
            {label}
          </button>
        ))}
      </div>

      {tab === 'users' && (
        <div className="space-y-4">
          <Panel
            title="Operator Directory & Role Assignments"
            subtitle={`Current session role: ${currentUser.role.toUpperCase()} (${currentUser.fullName})`}
            noPadding
            actions={
              <div className="flex flex-wrap items-center gap-2">
                <Select
                  value={currentUser.role}
                  onChange={(e) => {
                    const role = e.target.value as UserRole;
                    login(currentUser.email, role);
                    pushToast({
                      tone: 'emerald',
                      title: `Simulated session switched to ${role}`,
                    });
                  }}
                  aria-label="Quick switch demo role"
                  className="h-7 text-[11px] font-mono"
                >
                  <option value="admin">Demo as: Admin</option>
                  <option value="lead_investigator">Demo as: Lead Investigator</option>
                  <option value="analyst">Demo as: Analyst</option>
                  <option value="viewer">Demo as: Viewer</option>
                </Select>
                <Button variant="primary" size="xs" onClick={() => setUserModalOpen(true)}>
                  <UserPlus className="w-3.5 h-3.5" />
                  Provision User
                </Button>
              </div>
            }
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-vg-border bg-vg-void/70 text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted">
                    <th className="py-2 px-3">Operator</th>
                    <th className="py-2 px-3">Department</th>
                    <th className="py-2 px-3">Role</th>
                    <th className="py-2 px-3">MFA</th>
                    <th className="py-2 px-3">Status</th>
                    <th className="py-2 px-3">Last Login</th>
                    <th className="py-2 px-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-vg-border text-[12px]">
                  {users.map((u) => (
                    <tr key={u.id} className="hover:bg-vg-elevated transition-colors">
                      <td className="py-2.5 px-3">
                        <div className="font-medium text-vg-text">{u.fullName}</div>
                        <div className="text-[10px] font-mono text-vg-text-dim">{u.email}</div>
                      </td>
                      <td className="py-2.5 px-3 text-[11px] text-vg-text-secondary">
                        {u.department}
                      </td>
                      <td className="py-2.5 px-3">
                        {isAdmin ? (
                          <Select
                            value={u.role}
                            onChange={(e) => {
                              updateUserRole(u.id, e.target.value as UserRole);
                              pushToast({
                                tone: 'emerald',
                                title: `${u.username} role → ${e.target.value}`,
                              });
                            }}
                            className="h-7 text-[11px] font-mono"
                          >
                            <option value="admin">admin</option>
                            <option value="lead_investigator">lead_investigator</option>
                            <option value="analyst">analyst</option>
                            <option value="viewer">viewer</option>
                          </Select>
                        ) : (
                          <RoleBadge role={u.role} />
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[10px] uppercase">
                        <span className={u.mfaEnabled ? 'text-vg-emerald' : 'text-vg-amber'}>
                          {u.mfaEnabled ? 'Enrolled' : 'Pending'}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <StatusBadge status={u.isActive ? 'active' : 'disabled'} />
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-vg-text-secondary whitespace-nowrap">
                        {formatUtcTimestamp(u.lastLoginAt, false)}
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        <Button
                          variant="ghost"
                          size="xs"
                          disabled={!isAdmin || u.id === currentUser.id}
                          onClick={() => {
                            toggleUserActive(u.id);
                            pushToast({
                              tone: 'neutral',
                              title: `${u.username} ${u.isActive ? 'deactivated' : 'reactivated'}`,
                            });
                          }}
                        >
                          {u.isActive ? 'Disable' : 'Enable'}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>

          <Panel title="RBAC Capability Matrix" subtitle="Planned server-enforced least-privilege matrix">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-[11px] font-mono">
                <thead className="border-b border-vg-border text-[10px] uppercase text-vg-text-muted">
                  <tr>
                    <th className="py-2 px-3">Capability</th>
                    <th className="py-2 px-3 text-center">Viewer</th>
                    <th className="py-2 px-3 text-center">Analyst</th>
                    <th className="py-2 px-3 text-center">Lead Investigator</th>
                    <th className="py-2 px-3 text-center">Admin</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-vg-border">
                  {[
                    ['Read assigned cases, timeline & graphs', true, true, true, true],
                    ['Upload & validate log evidence', false, true, true, true],
                    ['Add notes & draft reports', false, true, true, true],
                    ['Finalize reports & confirm triage', false, false, true, true],
                    ['Modify detection rules & manage users', false, false, false, true],
                  ].map(([cap, v, a, l, ad]) => (
                    <tr key={String(cap)}>
                      <td className="py-2 px-3 font-sans text-vg-text-secondary">{cap}</td>
                      {[v, a, l, ad].map((ok, idx) => (
                        <td
                          key={idx}
                          className={cn(
                            'py-2 px-3 text-center',
                            ok ? 'text-vg-emerald' : 'text-vg-text-dim',
                          )}
                        >
                          {ok ? 'ALLOW' : '—'}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      )}

      {tab === 'engine' && (
        <Panel
          title="Centralized Ingestion, Detection & Session Policy"
          subtitle="Mirrors `.env.example` keys — zero secrets are rendered in the frontend"
        >
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 text-[12px]">
            <div>
              <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                Correlation Window (seconds)
              </label>
              <Input
                type="number"
                value={engineSettings.correlationWindowSeconds}
                disabled={!isAdmin}
                onChange={(e) =>
                  updateEngineSettings({ correlationWindowSeconds: Number(e.target.value) || 3600 })
                }
                className="w-full font-mono"
              />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                Max Evidence Upload Size (MB)
              </label>
              <Input
                type="number"
                value={engineSettings.maxUploadSizeMb}
                disabled={!isAdmin}
                onChange={(e) =>
                  updateEngineSettings({ maxUploadSizeMb: Number(e.target.value) || 50 })
                }
                className="w-full font-mono"
              />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                Max Log Line Length (bytes)
              </label>
              <Input
                type="number"
                value={engineSettings.maxLogLineLength}
                disabled={!isAdmin}
                onChange={(e) =>
                  updateEngineSettings({ maxLogLineLength: Number(e.target.value) || 16384 })
                }
                className="w-full font-mono"
              />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                JWT Access Token TTL (minutes)
              </label>
              <Input
                type="number"
                value={engineSettings.accessTokenMinutes}
                disabled={!isAdmin}
                onChange={(e) =>
                  updateEngineSettings({ accessTokenMinutes: Number(e.target.value) || 15 })
                }
                className="w-full font-mono"
              />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                Refresh Token TTL (days)
              </label>
              <Input
                type="number"
                value={engineSettings.refreshTokenDays}
                disabled={!isAdmin}
                onChange={(e) =>
                  updateEngineSettings({ refreshTokenDays: Number(e.target.value) || 7 })
                }
                className="w-full font-mono"
              />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                Evidence Retention (days)
              </label>
              <Input
                type="number"
                value={engineSettings.retentionDays}
                disabled={!isAdmin}
                onChange={(e) =>
                  updateEngineSettings({ retentionDays: Number(e.target.value) || 365 })
                }
                className="w-full font-mono"
              />
            </div>
          </div>

          <div className="mt-4 pt-4 border-t border-vg-border">
            <div className="text-[10px] font-mono uppercase text-vg-text-muted mb-2">
              Allowed Upload Extensions
            </div>
            <div className="flex flex-wrap gap-1.5">
              {engineSettings.allowedExtensions.map((ext) => (
                <span
                  key={ext}
                  className="px-2 py-1 text-[11px] font-mono border border-vg-emerald-border bg-vg-emerald-bg text-vg-emerald-bright rounded-[2px]"
                >
                  {ext}
                </span>
              ))}
            </div>
          </div>
          {!isAdmin && (
            <div className="mt-4 text-[11px] font-mono text-vg-amber">
              Read-only view — switch demo role to Admin in Users &amp; RBAC to edit parameters.
            </div>
          )}
        </Panel>
      )}

      {tab === 'audit' && (
        <Panel
          title="System Audit Trail"
          subtitle="Tracks RBAC grants, denials, evidence uploads, and report exports"
          noPadding
          actions={
            <Select
              value={auditOutcomeFilter}
              onChange={(e) =>
                setAuditOutcomeFilter(e.target.value as 'all' | 'success' | 'denied' | 'error')
              }
              className="h-7 text-[11px] font-mono"
            >
              <option value="all">All Outcomes</option>
              <option value="success">Success</option>
              <option value="denied">Denied</option>
              <option value="error">Error</option>
            </Select>
          }
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-vg-border bg-vg-void/70 text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted">
                  <th className="py-2 px-3">Timestamp</th>
                  <th className="py-2 px-3">Request ID</th>
                  <th className="py-2 px-3">Actor</th>
                  <th className="py-2 px-3">Action</th>
                  <th className="py-2 px-3">Resource</th>
                  <th className="py-2 px-3">Outcome</th>
                  <th className="py-2 px-3">IP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-vg-border text-[11px] font-mono">
                {filteredAudit.map((entry) => (
                  <tr key={entry.id} className="hover:bg-vg-elevated transition-colors">
                    <td className="py-2 px-3 text-vg-text-secondary whitespace-nowrap tabular-nums">
                      {formatUtcTimestamp(entry.occurredAt)}
                    </td>
                    <td className="py-2 px-3 text-vg-text-dim whitespace-nowrap">
                      {entry.requestId}
                    </td>
                    <td className="py-2 px-3 font-sans text-vg-text whitespace-nowrap">
                      {entry.actor}
                      <span className="ml-2 text-[10px] font-mono text-vg-text-dim uppercase">
                        ({entry.actorRole})
                      </span>
                    </td>
                    <td className="py-2 px-3 text-vg-emerald whitespace-nowrap">{entry.action}</td>
                    <td className="py-2 px-3 text-vg-text-secondary">{entry.resource}</td>
                    <td className="py-2 px-3">
                      <StatusBadge status={entry.outcome} />
                    </td>
                    <td className="py-2 px-3 text-vg-text-dim whitespace-nowrap">
                      {entry.ipAddress}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {tab === 'workspace' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <Panel title="Display Density" subtitle="Configure console table density">
            <div className="flex items-center justify-between gap-3">
              <div>
                <div className="text-[12px] font-medium text-vg-text">Compact Telemetry Rows</div>
                <div className="text-[11px] text-vg-text-muted mt-0.5">
                  Toggle tighter spacing preference for wide SOC displays.
                </div>
              </div>
              <Button variant={compactDensity ? 'primary' : 'secondary'} onClick={toggleDensity}>
                {compactDensity ? 'Compact: On' : 'Compact: Off'}
              </Button>
            </div>
          </Panel>

          <Panel
            title="Reset Simulation Dataset"
            subtitle="Restores default mock cases, evidence, findings, notes, and users"
          >
            <div className="flex items-center justify-between gap-3">
              <div className="text-[11px] text-vg-text-secondary">
                Clears all client-side triage edits, mock uploads, and added notes.
              </div>
              <Button variant="danger" onClick={resetDemoData}>
                <RotateCcw className="w-3.5 h-3.5" />
                Reset Demo Data
              </Button>
            </div>
          </Panel>
        </div>
      )}

      {/* Provision User Modal */}
      <ModalDialog
        open={userModalOpen}
        onClose={() => setUserModalOpen(false)}
        title="Provision Operator Account"
        subtitle="Adds a synthetic RBAC user to the local directory (no real credentials stored)."
      >
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                Full Name
              </label>
              <Input
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="Ananya Joshi"
                className="w-full"
              />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                Username
              </label>
              <Input
                value={newUsername}
                onChange={(e) => setNewUsername(e.target.value)}
                placeholder="a.joshi"
                className="w-full font-mono"
              />
            </div>
          </div>
          <div>
            <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
              Email
            </label>
            <Input
              type="email"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              placeholder="ananya.joshi@vaultguard.local"
              className="w-full font-mono"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                Department
              </label>
              <Input
                value={newDept}
                onChange={(e) => setNewDept(e.target.value)}
                className="w-full"
              />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                Assigned Role
              </label>
              <Select
                value={newRole}
                onChange={(e) => setNewRole(e.target.value as UserRole)}
                className="w-full font-mono"
              >
                <option value="viewer">viewer</option>
                <option value="analyst">analyst</option>
                <option value="lead_investigator">lead_investigator</option>
                <option value="admin">admin</option>
              </Select>
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setUserModalOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={!newName.trim() || !newEmail.trim() || !newUsername.trim()}
              onClick={handleAddUser}
            >
              Provision Account
            </Button>
          </div>
        </div>
      </ModalDialog>
    </div>
  );
}
