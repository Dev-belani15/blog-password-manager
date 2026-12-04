import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Edit3, Eye, EyeOff, Plus, RefreshCw, Search, Sparkles } from 'lucide-react';
import { api, ApiError, type CredentialMetadata } from '../api/client.js';

interface ManageBlogsViewProps {
  onToast: (msg: string) => void;
}

function generateStrongPassword(length = 20): string {
  const charset = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_';
  const bytes = new Uint32Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => charset[b % charset.length]).join('');
}

function getPasswordStrength(pw: string): { label: string; badge: string } | null {
  if (!pw) return null;
  let score = 0;
  if (pw.length >= 12) score++;
  if (pw.length >= 16) score++;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
  if (/\d/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  if (score <= 2) return { label: 'Weak', badge: 'badge-danger' };
  if (score <= 4) return { label: 'Fair', badge: 'badge-admin' };
  return { label: 'Strong', badge: 'badge-success' };
}

export function ManageBlogsView({ onToast }: ManageBlogsViewProps) {
  const [items, setItems] = useState<CredentialMetadata[]>([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Add form modal state
  const [showAdd, setShowAdd] = useState(false);
  const [addDomain, setAddDomain] = useState('');
  const [addLoginUrl, setAddLoginUrl] = useState('');
  const [addUsername, setAddUsername] = useState('');
  const [addPassword, setAddPassword] = useState('');
  const [addWriteKey, setAddWriteKey] = useState('');
  const [showAddSecrets, setShowAddSecrets] = useState(false);
  const [savingAdd, setSavingAdd] = useState(false);
  const [addError, setAddError] = useState<string | null>(null);

  // Edit modal state
  const [editing, setEditing] = useState<CredentialMetadata | null>(null);
  const [editDomain, setEditDomain] = useState('');
  const [editLoginUrl, setEditLoginUrl] = useState('');
  const [editUsername, setEditUsername] = useState('');
  const [editNewPassword, setEditNewPassword] = useState('');
  const [editReadKey, setEditReadKey] = useState('');
  const [editWriteKey, setEditWriteKey] = useState('');
  const [confirmOverwrite, setConfirmOverwrite] = useState(false);
  const [showEditSecrets, setShowEditSecrets] = useState(false);
  const [savingEdit, setSavingEdit] = useState(false);
  const [editError, setEditError] = useState<string | null>(null);

  const loadList = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listCredentials(search, page, 20);
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to load blogs');
    } finally {
      setLoading(false);
    }
  }, [search, page]);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  async function handleAddSubmit(e: FormEvent) {
    e.preventDefault();
    setAddError(null);
    setSavingAdd(true);
    try {
      const created = await api.createCredential({
        domain: addDomain,
        loginUrl: addLoginUrl.trim() || null,
        username: addUsername,
        password: addPassword,
        writeKey: addWriteKey
      });
      onToast(`Saved credential for ${created.domain}`);
      setAddDomain('');
      setAddLoginUrl('');
      setAddUsername('');
      setAddPassword('');
      setAddWriteKey('');
      setShowAdd(false);
      await loadList();
    } catch (err) {
      setAddError(err instanceof ApiError ? err.message : 'Failed to create credential');
      setAddWriteKey('');
    } finally {
      setSavingAdd(false);
    }
  }

  function openEditModal(item: CredentialMetadata) {
    setEditing(item);
    setEditDomain(item.domain);
    setEditLoginUrl(item.loginUrl || '');
    setEditUsername(item.username);
    setEditNewPassword('');
    setEditReadKey('');
    setEditWriteKey('');
    setConfirmOverwrite(false);
    setEditError(null);
  }

  async function handleEditSubmit(e: FormEvent) {
    e.preventDefault();
    if (!editing) return;
    if (!confirmOverwrite) {
      setEditError('Please confirm overwriting the existing record.');
      return;
    }
    setEditError(null);
    setSavingEdit(true);
    try {
      const updated = await api.updateCredential(editing.id, {
        domain: editDomain,
        loginUrl: editLoginUrl.trim() || null,
        username: editUsername,
        ...(editNewPassword ? { newPassword: editNewPassword } : {}),
        ...(editReadKey ? { readKey: editReadKey } : {}),
        writeKey: editWriteKey,
        expectedVersion: editing.version
      });
      onToast(`Updated ${updated.domain} (v${updated.version})`);
      setEditNewPassword('');
      setEditReadKey('');
      setEditWriteKey('');
      setEditing(null);
      await loadList();
    } catch (err) {
      setEditError(err instanceof ApiError ? err.message : 'Failed to update credential');
      setEditNewPassword('');
      setEditReadKey('');
      setEditWriteKey('');
    } finally {
      setSavingEdit(false);
    }
  }

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title">Manage Blog Credentials</h2>
          <p className="card-subtitle">
            Non-secret metadata directory. Existing passwords are never revealed here.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => {
            setAddError(null);
            setShowAdd(true);
          }}
        >
          <Plus size={15} />
          Add Blog Credential
        </button>
      </div>

      {error && (
        <div className="alert alert-error">
          <span>{error}</span>
        </div>
      )}

      <div style={{ display: 'flex', gap: '0.75rem', marginBottom: '1rem', flexWrap: 'wrap' }}>
        <div className="input-group" style={{ flex: '1 1 280px', maxWidth: '420px' }}>
          <input
            type="text"
            className="input"
            placeholder="Search by domain or username..."
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
          />
          <span className="input-addon-btn" style={{ pointerEvents: 'none' }}>
            <Search size={15} />
          </span>
        </div>
        <button type="button" className="btn btn-secondary" onClick={() => void loadList()}>
          <RefreshCw size={14} />
          Refresh
        </button>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Domain</th>
              <th>Login URL</th>
              <th>Username</th>
              <th>Version</th>
              <th>Updated</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {loading && items.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>
                  Loading...
                </td>
              </tr>
            ) : items.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>
                  No blog records found
                </td>
              </tr>
            ) : (
              items.map((item) => (
                <tr key={item.id}>
                  <td className="mono-cell">{item.domain}</td>
                  <td className="mono-cell">{item.loginUrl || '—'}</td>
                  <td className="mono-cell">{item.username}</td>
                  <td>
                    <span className="badge badge-muted">v{item.version}</span>
                  </td>
                  <td style={{ color: 'var(--text-muted)', fontSize: '0.82rem' }}>
                    {new Date(item.updatedAt).toLocaleString()}
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => openEditModal(item)}
                    >
                      <Edit3 size={13} />
                      Edit
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {total > 20 && (
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '1rem' }}>
          <span style={{ fontSize: '0.84rem', color: 'var(--text-muted)' }}>
            Page {page} · {total} total records
          </span>
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={page <= 1}
              onClick={() => setPage((p) => p - 1)}
            >
              Previous
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={page * 20 >= total}
              onClick={() => setPage((p) => p + 1)}
            >
              Next
            </button>
          </div>
        </div>
      )}

      {showAdd && (
        <div className="modal-backdrop" role="dialog" aria-modal="true">
          <div className="card modal-card">
            <div className="card-header">
              <h3 className="card-title">Add Blog Credential</h3>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setShowAdd(false)}
              >
                Close
              </button>
            </div>
            {addError && <div className="alert alert-error">{addError}</div>}
            <form onSubmit={handleAddSubmit}>
              <div className="field">
                <label htmlFor="add-domain">Blog URL / Domain</label>
                <input
                  id="add-domain"
                  className="input mono"
                  required
                  value={addDomain}
                  onChange={(e) => setAddDomain(e.target.value)}
                  placeholder="https://exampleblog.com"
                />
              </div>
              <div className="field">
                <label htmlFor="add-login-url">Login URL (optional)</label>
                <input
                  id="add-login-url"
                  className="input mono"
                  value={addLoginUrl}
                  onChange={(e) => setAddLoginUrl(e.target.value)}
                  placeholder="https://exampleblog.com/wp-login.php"
                />
              </div>
              <div className="field">
                <label htmlFor="add-username">WordPress Username</label>
                <input
                  id="add-username"
                  className="input mono"
                  required
                  value={addUsername}
                  onChange={(e) => setAddUsername(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="add-password">
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}>
                    New Password
                    {getPasswordStrength(addPassword) && (
                      <span className={`badge ${getPasswordStrength(addPassword)!.badge}`}>
                        {getPasswordStrength(addPassword)!.label}
                      </span>
                    )}
                  </span>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => setAddPassword(generateStrongPassword())}
                  >
                    <Sparkles size={12} /> Generate
                  </button>
                </label>
                <div className="input-group">
                  <input
                    id="add-password"
                    type={showAddSecrets ? 'text' : 'password'}
                    className="input mono"
                    autoComplete="new-password"
                    required
                    value={addPassword}
                    onChange={(e) => setAddPassword(e.target.value)}
                  />
                  <button
                    type="button"
                    className="input-addon-btn"
                    onClick={() => setShowAddSecrets((v) => !v)}
                  >
                    {showAddSecrets ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>
              <div className="field">
                <label htmlFor="add-write-key">Write Key</label>
                <input
                  id="add-write-key"
                  type={showAddSecrets ? 'text' : 'password'}
                  className="input mono"
                  autoComplete="off"
                  required
                  value={addWriteKey}
                  onChange={(e) => setAddWriteKey(e.target.value)}
                  placeholder="Paste vault Write Key"
                />
              </div>
              <button type="submit" className="btn btn-primary" disabled={savingAdd}>
                {savingAdd ? 'Encrypting & Signing...' : 'Save Credential'}
              </button>
            </form>
          </div>
        </div>
      )}

      {editing && (
        <div className="modal-backdrop" role="dialog" aria-modal="true">
          <div className="card modal-card">
            <div className="card-header">
              <div>
                <h3 className="card-title">Edit {editing.domain}</h3>
                <p className="card-subtitle">Record version v{editing.version}</p>
              </div>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setEditing(null)}
              >
                Close
              </button>
            </div>
            {editError && <div className="alert alert-error">{editError}</div>}
            <form onSubmit={handleEditSubmit}>
              <div className="field">
                <label htmlFor="edit-domain">Blog Domain</label>
                <input
                  id="edit-domain"
                  className="input mono"
                  required
                  value={editDomain}
                  onChange={(e) => setEditDomain(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="edit-login-url">Login URL (optional)</label>
                <input
                  id="edit-login-url"
                  className="input mono"
                  value={editLoginUrl}
                  onChange={(e) => setEditLoginUrl(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="edit-username">Username</label>
                <input
                  id="edit-username"
                  className="input mono"
                  required
                  value={editUsername}
                  onChange={(e) => setEditUsername(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="edit-password">
                  <span>New Password (leave blank for metadata-only edit with Read Key)</span>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => setEditNewPassword(generateStrongPassword())}
                  >
                    <Sparkles size={12} /> Generate
                  </button>
                </label>
                <div className="input-group">
                  <input
                    id="edit-password"
                    type={showEditSecrets ? 'text' : 'password'}
                    className="input mono"
                    autoComplete="new-password"
                    value={editNewPassword}
                    onChange={(e) => setEditNewPassword(e.target.value)}
                  />
                  <button
                    type="button"
                    className="input-addon-btn"
                    onClick={() => setShowEditSecrets((v) => !v)}
                  >
                    {showEditSecrets ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>
              {!editNewPassword && (
                <div className="field">
                  <label htmlFor="edit-read-key">
                    Read Key (required to re-bind existing password without re-entry)
                  </label>
                  <input
                    id="edit-read-key"
                    type={showEditSecrets ? 'text' : 'password'}
                    className="input mono"
                    autoComplete="off"
                    value={editReadKey}
                    onChange={(e) => setEditReadKey(e.target.value)}
                  />
                </div>
              )}
              <div className="field">
                <label htmlFor="edit-write-key">Write Key</label>
                <input
                  id="edit-write-key"
                  type={showEditSecrets ? 'text' : 'password'}
                  className="input mono"
                  autoComplete="off"
                  required
                  value={editWriteKey}
                  onChange={(e) => setEditWriteKey(e.target.value)}
                />
              </div>

              <label
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.5rem',
                  fontSize: '0.85rem',
                  color: 'var(--text-muted)',
                  marginBottom: '1rem'
                }}
              >
                <input
                  type="checkbox"
                  checked={confirmOverwrite}
                  onChange={(e) => setConfirmOverwrite(e.target.checked)}
                />
                Confirm overwriting record v{editing.version}
              </label>

              <button type="submit" className="btn btn-primary" disabled={savingEdit}>
                {savingEdit ? 'Updating...' : 'Update Credential'}
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
