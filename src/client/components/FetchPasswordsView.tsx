import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { Clock, Copy, Eye, EyeOff, Search, Trash2 } from 'lucide-react';
import { api, ApiError, type FetchResultItem } from '../api/client.js';

interface FetchPasswordsViewProps {
  onToast: (msg: string) => void;
}

const AUTO_CLEAR_SECONDS = 120;

export function FetchPasswordsView({ onToast }: FetchPasswordsViewProps) {
  const [blogsText, setBlogsText] = useState('');
  const [readKey, setReadKey] = useState('');
  const [showReadKey, setShowReadKey] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [results, setResults] = useState<FetchResultItem[]>([]);
  const [invalidEntries, setInvalidEntries] = useState<Array<{ raw: string; reason: string }>>([]);
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const [secondsLeft, setSecondsLeft] = useState<number>(0);
  const [autoClearClipboard, setAutoClearClipboard] = useState(true);

  const lineCount = useMemo(
    () => blogsText.split(/\r?\n/).filter((l) => l.trim().length > 0).length,
    [blogsText]
  );

  useEffect(() => {
    if (results.length === 0) {
      setSecondsLeft(0);
      return;
    }
    const timer = window.setInterval(() => {
      setSecondsLeft((prev) => {
        if (prev <= 1) {
          setResults([]);
          setInvalidEntries([]);
          setRevealedIds({});
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [results.length]);

  function clearResults() {
    setResults([]);
    setInvalidEntries([]);
    setRevealedIds({});
    setSecondsLeft(0);
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const lines = blogsText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);

    if (lines.length === 0) {
      setError('Paste at least one domain or blog URL');
      return;
    }

    setLoading(true);
    try {
      const res = await api.fetchCredentials(lines, readKey);
      setResults(res.results);
      setInvalidEntries(res.invalidEntries);
      setRevealedIds({});
      setSecondsLeft(res.results.length > 0 ? AUTO_CLEAR_SECONDS : 0);
    } catch (err) {
      setResults([]);
      setInvalidEntries([]);
      setSecondsLeft(0);
      setError(err instanceof ApiError ? err.message : 'Failed to fetch credentials');
    } finally {
      setReadKey('');
      setLoading(false);
    }
  }

  async function handleCopy(text: string, label: string) {
    try {
      await navigator.clipboard.writeText(text);
      onToast(
        autoClearClipboard && label === 'Password'
          ? 'Password copied (clears clipboard in 30s)'
          : `${label} copied`
      );
      if (autoClearClipboard && label === 'Password') {
        window.setTimeout(() => {
          navigator.clipboard.writeText('').catch(() => {});
        }, 30_000);
      }
    } catch {
      onToast('Clipboard copy failed');
    }
  }

  function formatCountdown(sec: number): string {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Fetch Passwords</h2>
            <p className="card-subtitle">Up to 100 domains per request · auto-clears in 2 minutes</p>
          </div>
        </div>

        {error && (
          <div className="alert alert-error" role="alert">
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div className="field">
            <label htmlFor="blogs-input">
              <span>Blogs (one per line)</span>
              <span className="badge badge-muted">{lineCount}</span>
            </label>
            <textarea
              id="blogs-input"
              className="textarea mono"
              rows={4}
              value={blogsText}
              onChange={(e) => setBlogsText(e.target.value)}
              onKeyDown={(e) => {
                if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                  e.preventDefault();
                  e.currentTarget.form?.requestSubmit();
                }
              }}
              placeholder={'exampleblog.com\nhttps://www.news.example.org/wp-admin'}
            />
          </div>

          <div className="field" style={{ maxWidth: '400px' }}>
            <label htmlFor="read-key-input">Read Key</label>
            <div className="input-group">
              <input
                id="read-key-input"
                type={showReadKey ? 'text' : 'password'}
                className="input mono"
                autoComplete="off"
                spellCheck={false}
                required
                value={readKey}
                onChange={(e) => setReadKey(e.target.value)}
                placeholder="Paste Read Key"
              />
              <button
                type="button"
                className="input-addon-btn"
                onClick={() => setShowReadKey((v) => !v)}
                aria-label={showReadKey ? 'Hide Read Key' : 'Show Read Key'}
              >
                {showReadKey ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center', flexWrap: 'wrap' }}>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              <Search size={14} />
              {loading ? 'Decrypting...' : 'Fetch Passwords'}
            </button>
            {results.length > 0 && (
              <button type="button" className="btn btn-secondary" onClick={clearResults}>
                <Trash2 size={14} />
                Clear
              </button>
            )}
            <label
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '0.4rem',
                fontSize: '0.8rem',
                color: 'var(--text-muted)',
                cursor: 'pointer'
              }}
            >
              <input
                type="checkbox"
                checked={autoClearClipboard}
                onChange={(e) => setAutoClearClipboard(e.target.checked)}
              />
              Auto-clear clipboard (30s)
            </label>
          </div>
        </form>
      </div>

      {invalidEntries.length > 0 && (
        <div className="alert alert-warn">
          <div>
            <strong>Skipped:</strong>{' '}
            {invalidEntries.map((i) => `${i.raw} (${i.reason})`).join('; ')}
          </div>
        </div>
      )}

      {results.length > 0 && (
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Results</h3>
            <div className="timer-pill">
              <Clock size={13} />
              {formatCountdown(secondsLeft)}
            </div>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Blog URL</th>
                  <th>Login URL</th>
                  <th>Username</th>
                  <th>Password</th>
                  <th>Copy</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {results.map((row) => {
                  const key = row.domain;
                  const revealed = Boolean(revealedIds[key]);
                  return (
                    <tr key={key}>
                      <td className="mono-cell">{row.domain}</td>
                      <td className="mono-cell">
                        {row.loginUrl ? (
                          <a href={row.loginUrl} target="_blank" rel="noreferrer noopener">
                            {row.loginUrl}
                          </a>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="mono-cell">
                        {row.username ? (
                          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                            <span>{row.username}</span>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() => void handleCopy(row.username!, 'Username')}
                              title="Copy username"
                            >
                              <Copy size={12} />
                            </button>
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="mono-cell">
                        {row.status === 'found' && row.password ? (
                          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                            <span>{revealed ? row.password : '••••••••••••'}</span>
                            <button
                              type="button"
                              className="btn btn-secondary btn-sm"
                              onClick={() =>
                                setRevealedIds((prev) => ({ ...prev, [key]: !prev[key] }))
                              }
                              aria-label={revealed ? 'Hide password' : 'Reveal password'}
                            >
                              {revealed ? <EyeOff size={12} /> : <Eye size={12} />}
                            </button>
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td>
                        {row.status === 'found' && row.password ? (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => handleCopy(row.password!, 'Password')}
                          >
                            <Copy size={12} />
                            Copy
                          </button>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td>
                        {row.status === 'found' && <span className="badge badge-success">Found</span>}
                        {row.status === 'not_found' && <span className="badge badge-muted">Not found</span>}
                        {row.status === 'integrity_error' && (
                          <span className="badge badge-danger">Error</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
