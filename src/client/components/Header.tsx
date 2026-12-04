import { LogOut, ShieldCheck } from 'lucide-react';
import type { UserProfile } from '../api/client.js';

export type NavTab = 'fetch' | 'manage' | 'admin';

interface HeaderProps {
  user: UserProfile;
  mode: string;
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  onLogout: () => void;
}

export function Header({
  user,
  activeTab,
  onSelectTab,
  onLogout
}: HeaderProps) {
  const canEdit = user.role === 'editor' || user.role === 'admin';
  const isAdmin = user.role === 'admin';

  return (
    <header className="topbar">
      <div className="topbar-inner">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={15} />
          </div>
          <span>Blog Password Manager</span>
        </div>

        <nav className="nav-tabs" aria-label="Primary navigation">
          <button
            type="button"
            className={`nav-btn ${activeTab === 'fetch' ? 'active' : ''}`}
            onClick={() => onSelectTab('fetch')}
          >
            Fetch Passwords
          </button>

          {canEdit && (
            <button
              type="button"
              className={`nav-btn ${activeTab === 'manage' ? 'active' : ''}`}
              onClick={() => onSelectTab('manage')}
            >
              Manage Blogs
            </button>
          )}

          {isAdmin && (
            <button
              type="button"
              className={`nav-btn ${activeTab === 'admin' ? 'active' : ''}`}
              onClick={() => onSelectTab('admin')}
            >
              Admin
            </button>
          )}
        </nav>

        <div className="user-area">
          <span className={`badge badge-${user.role}`}>{user.role}</span>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onLogout}>
            <LogOut size={13} />
            Logout
          </button>
        </div>
      </div>
    </header>
  );
}
