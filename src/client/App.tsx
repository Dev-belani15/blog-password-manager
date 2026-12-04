import { useEffect, useState } from 'react';
import { api, type UserProfile } from './api/client.js';
import { AdminView } from './components/AdminView.js';
import { FetchPasswordsView } from './components/FetchPasswordsView.js';
import { Header, type NavTab } from './components/Header.js';
import { LoginScreen } from './components/LoginScreen.js';
import { ManageBlogsView } from './components/ManageBlogsView.js';

export function App() {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [mode, setMode] = useState<string>('sqlite');
  const [vaultInitialized, setVaultInitialized] = useState(true);
  const [checkingAuth, setCheckingAuth] = useState(true);
  const [activeTab, setActiveTab] = useState<NavTab>('fetch');
  const [toast, setToast] = useState<string | null>(null);

  useEffect(() => {
    api
      .me()
      .then((res) => {
        setUser(res.user);
        setMode(res.mode);
        setVaultInitialized(res.vaultInitialized);
      })
      .catch(() => {
        setUser(null);
      })
      .finally(() => setCheckingAuth(false));
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = window.setTimeout(() => setToast(null), 2600);
    return () => window.clearTimeout(t);
  }, [toast]);

  async function handleLogout() {
    try {
      await api.logout();
    } catch {
      // ignore
    }
    setUser(null);
    setActiveTab('fetch');
  }

  if (checkingAuth) {
    return (
      <div className="login-wrap">
        <div style={{ color: 'var(--text-muted)' }}>Checking session...</div>
      </div>
    );
  }

  if (!user) {
    return (
      <LoginScreen
        onSuccess={(loggedInUser, authMode) => {
          setUser(loggedInUser);
          setMode(authMode);
          setActiveTab('fetch');
        }}
      />
    );
  }

  return (
    <div className="app-shell">
      <Header
        user={user}
        mode={mode}
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        onLogout={() => void handleLogout()}
      />

      <main className="main-container">
        {!vaultInitialized && (
          <div className="alert alert-warn">
            <span>
              Vault is not initialized yet. Run <code>npm run vault:setup</code> on the server to generate the RSA-3072 + Ed25519 vault and offline access keys.
            </span>
          </div>
        )}

        {activeTab === 'fetch' && <FetchPasswordsView onToast={setToast} />}
        {activeTab === 'manage' && (user.role === 'editor' || user.role === 'admin') && (
          <ManageBlogsView onToast={setToast} />
        )}
        {activeTab === 'admin' && user.role === 'admin' && (
          <AdminView currentUserId={user.userId} onToast={setToast} />
        )}
      </main>

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
