import { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Shield, SlidersHorizontal, UserPlus, Users } from 'lucide-react';
import {
  createAdminUser,
  listAdminUsers,
  listBackendAuditLogs,
  updateAdminUser,
  type BackendAuditLog,
  type BackendUser,
} from '@/api/client';
import { EmptyState, ModalDialog, TableSkeleton } from '@/components/feedback/Feedback';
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

type SettingsTab = 'users' | 'audit' | 'workspace';

export function SettingsPage() {
  const apiToken = useVaultStore((s) => s.apiToken);
  const apiUser = useVaultStore((s) => s.apiUser);
  const refreshTick = useVaultStore((s) => s.refreshTick);
  const compactDensity = useVaultStore((s) => s.compactDensity);
  const toggleDensity = useVaultStore((s) => s.toggleDensity);
  const pushToast = useVaultStore((s) => s.pushToast);

  const activeRole = apiUser?.role ?? 'viewer';
  const isAdmin = activeRole === 'admin';

  const [tab, setTab] = useState<SettingsTab>('users');
  const [auditOutcomeFilter, setAuditOutcomeFilter] = useState<'all' | 'success' | 'denied' | 'error'>('all');
  const [userModalOpen, setUserModalOpen] = useState(false);

  const [newName, setNewName] = useState('');
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<UserRole>('analyst');

  const [liveUsers, setLiveUsers] = useState<BackendUser[]>([]);
  const [liveAuditLogs, setLiveAuditLogs] = useState<BackendAuditLog[]>([]);
  const [auditDeniedMsg, setAuditDeniedMsg] = useState<string | null>(null);
  const [loadingLive, setLoadingLive] = useState(false);

  const loadLiveSettings = useCallback(async () => {
    if (!apiToken) return;
    setLoadingLive(true);
    setAuditDeniedMsg(null);

    if (isAdmin) {
      try {
        const usersRes = await listAdminUsers(apiToken);
        setLiveUsers(usersRes);
      } catch (err) {
        pushToast({
          tone: 'amber',
          title: 'Failed to load operator directory',
          detail: err instanceof Error ? err.message : 'Unable to fetch users.',
        });
      }
    }

    if (activeRole === 'admin' || activeRole === 'lead_investigator') {
      try {
        const auditRes = await listBackendAuditLogs(apiToken, auditOutcomeFilter);
        setLiveAuditLogs(auditRes.items);
      } catch (err) {
        setAuditDeniedMsg(err instanceof Error ? err.message : 'Audit trail restricted.');
      }
    } else {
      setAuditDeniedMsg('Audit logs require Admin or Lead Investigator privileges.');
    }

    setLoadingLive(false);
  }, [apiToken, isAdmin, activeRole, auditOutcomeFilter, pushToast]);

  useEffect(() => {
    void loadLiveSettings();
  }, [loadLiveSettings, refreshTick]);

  const handleAddUser = async () => {
    if (!apiToken || !newName.trim() || !newEmail.trim() || !newUsername.trim()) return;
    if (!isAdmin) {
      pushToast({
        tone: 'amber',
        title: 'RBAC restriction',
        detail: 'Admin role is required to provision operator accounts.',
      });
      return;
    }
    if (newPassword.length < 8) {
      pushToast({
        tone: 'amber',
        title: 'Password policy',
        detail: 'Password must be at least 8 characters.',
      });
      return;
    }
    try {
      const created = await createAdminUser(apiToken, {
        email: newEmail.trim(),
        username: newUsername.trim(),
        full_name: newName.trim(),
        password: newPassword,
        role: newRole,
      });
      setLiveUsers((prev) => [...prev, created]);
      setNewName('');
      setNewUsername('');
      setNewEmail('');
      setNewPassword('');
      setUserModalOpen(false);
      pushToast({ tone: 'emerald', title: `Created user ${created.username}` });
    } catch (err) {
      pushToast({
        tone: 'amber',
        title: 'Provisioning failed',
        detail: err instanceof Error ? err.message : 'Could not create user.',
      });
    }
  };

  const displayedUsers = isAdmin ? liveUsers : apiUser ? [apiUser] : [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings & Users"
        actions={
          <Button size="sm" variant="ghost" onClick={() => void loadLiveSettings()}>
            <RefreshCw className={cn('w-3.5 h-3.5', loadingLive && 'animate-spin')} />
          </Button>
        }
      />

      <div className="flex flex-wrap border-b border-vg-border gap-1">
        {(
          [
            ['users', 'Users & RBAC', Users],
            ['audit', 'Audit Log', Shield],
            ['workspace', 'Workspace', SlidersHorizontal],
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
            title="Operator Directory"
            subtitle={
              apiUser
                ? `${apiUser.full_name} · ${apiUser.role.toUpperCase()} · workspace: ${apiUser.workspace_id}`
                : 'Active session operators'
            }
            noPadding
            actions={
              isAdmin ? (
                <Button variant="primary" size="xs" onClick={() => setUserModalOpen(true)}>
                  <UserPlus className="w-3.5 h-3.5" />
                  Provision User
                </Button>
              ) : undefined
            }
          >
            {loadingLive && displayedUsers.length === 0 ? (
              <div className="p-4">
                <TableSkeleton rows={3} />
              </div>
            ) : displayedUsers.length === 0 ? (
              <div className="p-4">
                <EmptyState title="No operators loaded" description="Sign in to view active workspace operators." />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-vg-border bg-vg-void/70 text-[10px] font-mono uppercase tracking-[0.08em] text-vg-text-muted">
                      <th className="py-2 px-3">Operator</th>
                      <th className="py-2 px-3">Workspace</th>
                      <th className="py-2 px-3">Role</th>
                      <th className="py-2 px-3">Status</th>
                      <th className="py-2 px-3">Created</th>
                      <th className="py-2 px-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-vg-border text-[12px]">
                    {displayedUsers.map((u) => (
                      <tr key={u.id} className="hover:bg-vg-elevated transition-colors">
                        <td className="py-2.5 px-3">
                          <div className="font-medium text-vg-text">{u.full_name}</div>
                          <div className="text-[10px] font-mono text-vg-text-dim">{u.email}</div>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-vg-text-secondary">
                          {u.workspace_id}
                        </td>
                        <td className="py-2.5 px-3">
                          {isAdmin ? (
                            <Select
                              value={u.role}
                              onChange={async (e) => {
                                if (!apiToken) return;
                                try {
                                  const updated = await updateAdminUser(apiToken, u.id, {
                                    role: e.target.value,
                                  });
                                  setLiveUsers((prev) =>
                                    prev.map((item) => (item.id === u.id ? updated : item)),
                                  );
                                  pushToast({
                                    tone: 'emerald',
                                    title: `${u.username} role → ${updated.role}`,
                                  });
                                } catch (err) {
                                  pushToast({
                                    tone: 'amber',
                                    title: 'Role update failed',
                                    detail: err instanceof Error ? err.message : 'Request denied.',
                                  });
                                }
                              }}
                              className="h-7 text-[11px] font-mono"
                            >
                              <option value="admin">admin</option>
                              <option value="lead_investigator">lead_investigator</option>
                              <option value="analyst">analyst</option>
                              <option value="viewer">viewer</option>
                            </Select>
                          ) : (
                            <RoleBadge role={u.role as UserRole} />
                          )}
                        </td>
                        <td className="py-2.5 px-3">
                          <StatusBadge status={u.is_active ? 'active' : 'disabled'} />
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-vg-text-secondary whitespace-nowrap">
                          {u.created_at ? formatUtcTimestamp(u.created_at, false) : 'Active'}
                        </td>
                        <td className="py-2.5 px-3 text-right">
                          <Button
                            variant="ghost"
                            size="xs"
                            disabled={!isAdmin || u.id === apiUser?.id}
                            onClick={async () => {
                              if (!apiToken) return;
                              try {
                                const updated = await updateAdminUser(apiToken, u.id, {
                                  is_active: !u.is_active,
                                });
                                setLiveUsers((prev) =>
                                  prev.map((item) => (item.id === u.id ? updated : item)),
                                );
                                pushToast({
                                  tone: 'neutral',
                                  title: `${u.username} ${updated.is_active ? 'reactivated' : 'deactivated'}`,
                                });
                              } catch (err) {
                                pushToast({
                                  tone: 'amber',
                                  title: 'Status update failed',
                                  detail: err instanceof Error ? err.message : 'Request denied.',
                                });
                              }
                            }}
                          >
                            {u.is_active ? 'Disable' : 'Enable'}
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          <Panel title="RBAC Matrix">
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
                    ['Read workspace incidents, timelines & graphs', true, true, true, true],
                    ['Upload logs, run detections & ML anomalies', false, true, true, true],
                    ['Add notes & draft reports', false, true, true, true],
                    ['Finalize reports & confirm triage', false, false, true, true],
                    ['Manage workspace users & RBAC roles', false, false, false, true],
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

      {tab === 'audit' && (
        <Panel
          title="Audit Trail"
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
          {auditDeniedMsg ? (
            <div className="p-6 text-[12px] font-mono text-vg-amber">{auditDeniedMsg}</div>
          ) : loadingLive && liveAuditLogs.length === 0 ? (
            <div className="p-4">
              <TableSkeleton rows={5} />
            </div>
          ) : liveAuditLogs.length === 0 ? (
            <div className="p-4">
              <EmptyState title="No audit log entries match the current filter" />
            </div>
          ) : (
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
                  {liveAuditLogs.map((entry) => (
                    <tr key={entry.id} className="hover:bg-vg-elevated transition-colors">
                      <td className="py-2 px-3 text-vg-text-secondary whitespace-nowrap tabular-nums">
                        {formatUtcTimestamp(entry.occurred_at)}
                      </td>
                      <td className="py-2 px-3 text-vg-text-dim whitespace-nowrap">
                        {entry.request_id.slice(0, 12)}
                      </td>
                      <td className="py-2 px-3 text-vg-text whitespace-nowrap">
                        {entry.actor_id ? entry.actor_id.slice(0, 8) : 'anonymous'}
                      </td>
                      <td className="py-2 px-3 text-vg-emerald whitespace-nowrap">{entry.action}</td>
                      <td className="py-2 px-3 text-vg-text-secondary">
                        {entry.resource_type}
                        {entry.resource_id ? `:${entry.resource_id.slice(0, 8)}` : ''}
                      </td>
                      <td className="py-2 px-3">
                        <StatusBadge status={entry.outcome} />
                      </td>
                      <td className="py-2 px-3 text-vg-text-dim whitespace-nowrap">
                        {entry.ip_address ?? '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      )}

      {tab === 'workspace' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <Panel title="Display Density">
            <div className="flex items-center justify-between gap-3">
              <div className="text-[12px] font-medium text-vg-text">Compact Telemetry Rows</div>
              <Button variant={compactDensity ? 'primary' : 'secondary'} onClick={toggleDensity}>
                {compactDensity ? 'Compact: On' : 'Compact: Off'}
              </Button>
            </div>
          </Panel>

          <Panel title="Workspace">
            <div className="space-y-1.5 text-[11px] font-mono text-vg-text-secondary">
              <div>
                Workspace ID: <span className="text-vg-emerald">{apiUser?.workspace_id ?? 'default'}</span>
              </div>
              <div>
                Operator Role: <span className="text-vg-text">{apiUser?.role ?? 'unknown'}</span>
              </div>
            </div>
          </Panel>
        </div>
      )}

      {/* Provision User Modal */}
      <ModalDialog
        open={userModalOpen}
        onClose={() => setUserModalOpen(false)}
        title="Provision Operator Account"
        subtitle="Creates a persistent RBAC operator within your workspace."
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
                placeholder="Full name"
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
                placeholder="operator.id"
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
              placeholder="analyst@organization.tld"
              className="w-full font-mono"
            />
          </div>
          <div>
            <label className="block text-[10px] font-mono uppercase text-vg-text-muted mb-1">
              Initial Password
            </label>
            <Input
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="Minimum 8 characters"
              className="w-full font-mono"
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
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setUserModalOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={!newName.trim() || !newEmail.trim() || !newUsername.trim() || newPassword.length < 8}
              onClick={() => void handleAddUser()}
            >
              Provision Account
            </Button>
          </div>
        </div>
      </ModalDialog>
    </div>
  );
}
