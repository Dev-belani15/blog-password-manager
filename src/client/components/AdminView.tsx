import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Copy, KeyRound, RefreshCw, ShieldAlert, UserPlus } from 'lucide-react';
import {
  api,
  ApiError,
  type AuditEvent,
  type UserProfile,
  type UserRole
} from '../api/client.js';

interface AdminViewProps {
  currentUserId: string;
  onToast: (msg: string) => void;
}

export function AdminView({ currentUserId, onToast }: AdminViewProps) {
  const [users, setUsers] = useState<UserProfile[]>([]);
  const [auditItems, setAuditItems] = useState<AuditEvent[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditPage, setAuditPage] = useState(1);
  const [auditActionFilter, setAuditActionFilter] = useState('');
  const [vaultStatus, setVaultStatus] = useState<{
    initialized: boolean;
    vaultId?: string;
    keyVersion?: number;
    kdf?: { n: number; r: number; p: number };
  } | null>(null);

  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<UserRole>('reader');
  const [invitePassword, setInvitePassword] = useState('');
  const [generatedTempPass, setGeneratedTempPass] = useState<string | null>(null);

  const [curReadKey, setCurReadKey] = useState('');
  const [curWriteKey, setCurWriteKey] = useState('');
  const [rotatedKeys, setRotatedKeys] = useState<{
    newReadKey: string;
    newWriteKey: string;
  } | null>(null);

  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [uRes, aRes, vRes] = await Promise.all([
        api.listUsers(),
        api.listAudit(auditPage, 25, auditActionFilter),
        api.getVaultStatus()
      ]);
      setUsers(uRes.users);
      setAuditItems(aRes.items);
      setAuditTotal(aRes.total);
      setVaultStatus(vRes);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load admin data');
    }
  }, [auditPage, auditActionFilter]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function handleInvite(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setGeneratedTempPass(null);
    try {
      const res = await api.inviteUser(
        inviteEmail,
        inviteRole,
        invitePassword.trim() || undefined
      );
      setInviteEmail('');
      setInvitePassword('');
      if (res.temporaryPassword) {
        setGeneratedTempPass(res.temporaryPassword);
      }
      onToast(`Invited ${res.user.email} as ${res.user.role}`);
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to invite user');
    }
  }

  async function handleRoleChange(userId: string, role: UserRole) {
    try {
      await api.updateUserRole(userId, role);
      onToast('Role updated');
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update role');
    }
  }

  async function handleToggleActive(user: UserProfile) {
    try {
      if (user.active) {
        await api.disableUser(user.userId);
        onToast(`Disabled ${user.email}`);
      } else {
        await api.enableUser(user.userId);
        onToast(`Enabled ${user.email}`);
      }
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update user status');
    }
  }

  async function handleRotateKeys(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setRotatedKeys(null);
    try {
      const res = await api.rotateKeys(curReadKey, curWriteKey);
      setRotatedKeys({ newReadKey: res.newReadKey, newWriteKey: res.newWriteKey });
      onToast('Vault access keys rotated');
      await loadAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Key rotation failed');
    } finally {
      setCurReadKey('');
      setCurWriteKey('');
    }
  }

  async function copyText(val: string, label: string) {
    await navigator.clipboard.writeText(val);
    onToast(`${label} copied`);
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      {error && <div className="alert alert-error">{error}</div>}

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Invite User</h2>
              <p className="card-subtitle">Create an invite-only account with an explicit role.</p>
            </div>
          </div>

          {generatedTempPass && (
            <div className="alert alert-warn">
              <div style={{ width: '100%' }}>
                <strong>Temporary Password (shown once):</strong>
                <div className="mono-cell" style={{ marginTop: '0.35rem', display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                  <span>{generatedTempPass}</span>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void copyText(generatedTempPass, 'Temporary password')}
                  >
                    <Copy size={12} /> Copy
                  </button>
                </div>
              </div>
            </div>
          )}

          <form onSubmit={handleInvite}>
            <div className="field">
              <label htmlFor="invite-email">Email</label>
              <input
                id="invite-email"
                type="email"
                className="input"
                required
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                placeholder="editor@company.com"
              />
            </div>
            <div className="field">
              <label htmlFor="invite-role">Role</label>
              <select
                id="invite-role"
                className="select"
                value={inviteRole}
                onChange={(e) => setInviteRole(e.target.value as UserRole)}
              >
                <option value="reader">Reader (Fetch only)</option>
                <option value="editor">Editor (Fetch + Add/Edit)</option>
                <option value="admin">Administrator (Full + Users/Audit)</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="invite-pass">Initial Password (optional — auto-generated if blank)</label>
              <input
                id="invite-pass"
                type="password"
                className="input"
                value={invitePassword}
                onChange={(e) => setInvitePassword(e.target.value)}
              />
            </div>
            <button type="submit" className="btn btn-primary">
              <UserPlus size={15} />
              Invite User
            </button>
          </form>
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Vault Status & Routine Key Rotation</h2>
              <p className="card-subtitle">
                {vaultStatus?.initialized
                  ? `Vault ${vaultStatus.vaultId} · Key v${vaultStatus.keyVersion} · scrypt(N=${vaultStatus.kdf?.n})`
                  : 'Vault not initialized'}
              </p>
            </div>
          </div>

          {rotatedKeys && (
            <div className="alert alert-warn">
              <div style={{ width: '100%' }}>
                <strong>Store these new keys offline immediately (shown once):</strong>
                <div className="mono-cell" style={{ marginTop: '0.4rem' }}>
                  Read: {rotatedKeys.newReadKey}{' '}
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void copyText(rotatedKeys.newReadKey, 'New Read Key')}
                  >
                    Copy
                  </button>
                </div>
                <div className="mono-cell" style={{ marginTop: '0.4rem' }}>
                  Write: {rotatedKeys.newWriteKey}{' '}
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void copyText(rotatedKeys.newWriteKey, 'New Write Key')}
                  >
                    Copy
                  </button>
                </div>
              </div>
            </div>
          )}

          <form onSubmit={handleRotateKeys}>
            <div className="field">
              <label htmlFor="rot-read">Current Read Key</label>
              <input
                id="rot-read"
                type="password"
                className="input mono"
                required
                value={curReadKey}
                onChange={(e) => setCurReadKey(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="rot-write">Current Write Key</label>
              <input
                id="rot-write"
                type="password"
                className="input mono"
                required
                value={curWriteKey}
                onChange={(e) => setCurWriteKey(e.target.value)}
              />
            </div>
            <button type="submit" className="btn btn-secondary">
              <KeyRound size={15} />
              Rotate Access Keys (Rewrap)
            </button>
          </form>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Users</h3>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void loadAll()}>
            <RefreshCw size={13} /> Refresh
          </button>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Email</th>
                <th>Role</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.userId}>
                  <td className="mono-cell">{u.email}</td>
                  <td>
                    <select
                      className="select"
                      style={{ width: 'auto', padding: '0.3rem 0.5rem' }}
                      value={u.role}
                      disabled={u.userId === currentUserId}
                      onChange={(e) => void handleRoleChange(u.userId, e.target.value as UserRole)}
                    >
                      <option value="reader">reader</option>
                      <option value="editor">editor</option>
                      <option value="admin">admin</option>
                    </select>
                  </td>
                  <td>
                    <span className={`badge ${u.active ? 'badge-success' : 'badge-danger'}`}>
                      {u.active ? 'Active' : 'Disabled'}
                    </span>
                  </td>
                  <td>
                    <button
                      type="button"
                      className={`btn btn-sm ${u.active ? 'btn-danger' : 'btn-secondary'}`}
                      disabled={u.userId === currentUserId}
                      onClick={() => void handleToggleActive(u)}
                    >
                      {u.active ? 'Disable' : 'Enable'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Sanitized Audit Trail</h3>
            <p className="card-subtitle">Recent sensitive operations (no passwords or keys logged).</p>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <select
              className="select"
              style={{ width: 'auto', padding: '0.35rem 0.6rem', fontSize: '0.82rem' }}
              value={auditActionFilter}
              onChange={(e) => {
                setAuditPage(1);
                setAuditActionFilter(e.target.value);
              }}
              aria-label="Filter audit action"
            >
              <option value="">All actions</option>
              <option value="auth.login">auth.login</option>
              <option value="credentials.fetch">credentials.fetch</option>
              <option value="credentials.create">credentials.create</option>
              <option value="credentials.update">credentials.update</option>
              <option value="admin.user.invite">admin.user.invite</option>
              <option value="admin.user.disable">admin.user.disable</option>
              <option value="admin.vault.rotate_keys">admin.vault.rotate_keys</option>
            </select>
            <ShieldAlert size={18} color="var(--text-muted)" />
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Count</th>
                <th>Result</th>
                <th>HTTP</th>
              </tr>
            </thead>
            <tbody>
              {auditItems.map((ev) => (
                <tr key={ev.id}>
                  <td style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                    {new Date(ev.createdAt).toLocaleString()}
                  </td>
                  <td className="mono-cell">{ev.actorEmail || 'anonymous'}</td>
                  <td className="mono-cell">{ev.action}</td>
                  <td>{ev.targetCount}</td>
                  <td>
                    <span
                      className={`badge ${
                        ev.result === 'success' ? 'badge-success' : 'badge-danger'
                      }`}
                    >
                      {ev.result}
                    </span>
                  </td>
                  <td className="mono-cell">{ev.statusCode}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {auditTotal > 25 && (
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '0.85rem' }}>
            <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
              Page {auditPage} · {auditTotal} events
            </span>
            <div style={{ display: 'flex', gap: '0.4rem' }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={auditPage <= 1}
                onClick={() => setAuditPage((p) => p - 1)}
              >
                Prev
              </button>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={auditPage * 25 >= auditTotal}
                onClick={() => setAuditPage((p) => p + 1)}
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
