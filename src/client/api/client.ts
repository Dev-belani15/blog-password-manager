export type UserRole = 'reader' | 'editor' | 'admin';

export interface UserProfile {
  userId: string;
  email: string;
  role: UserRole;
  active: boolean;
  createdAt: string;
}

export interface FetchResultItem {
  domain: string;
  status: 'found' | 'not_found' | 'integrity_error';
  id?: string;
  loginUrl?: string | null;
  username?: string;
  password?: string;
  version?: number;
}

export interface CredentialMetadata {
  id: string;
  vaultId: string;
  domain: string;
  loginUrl: string | null;
  username: string;
  keyVersion: number;
  version: number;
  createdAt: string;
  updatedAt: string;
  updatedBy: string;
}

export interface AuditEvent {
  id: string;
  actorId: string | null;
  actorEmail: string | null;
  action: string;
  targetIds: string[];
  targetCount: number;
  result: string;
  statusCode: number;
  requestId: string;
  createdAt: string;
}

function getCookie(name: string): string | undefined {
  const match = document.cookie
    .split('; ')
    .find((row) => row.startsWith(`${name}=`));
  return match ? decodeURIComponent(match.split('=')[1]) : undefined;
}

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly data?: Record<string, unknown>
  ) {
    super(message);
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || 'GET').toUpperCase();
  const headers = new Headers(init.headers);

  if (init.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    const csrf = getCookie('bpm_csrf');
    if (csrf) {
      headers.set('X-CSRF-Token', csrf);
    }
  }

  const res = await fetch(path, {
    ...init,
    headers,
    credentials: 'same-origin',
    cache: 'no-store'
  });

  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    throw new ApiError(
      typeof data.error === 'string' ? data.error : `Request failed (${res.status})`,
      res.status,
      data
    );
  }
  return data as T;
}

export const api = {
  me: () =>
    request<{ user: UserProfile; vaultInitialized: boolean; mode: string }>('/api/auth/me'),
  login: (email: string, password: string) =>
    request<{ user: UserProfile; mode: string }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password })
    }),
  logout: () => request<{ ok: boolean }>('/api/auth/logout', { method: 'POST' }),

  fetchCredentials: (domains: string[], readKey: string) =>
    request<{
      results: FetchResultItem[];
      invalidEntries: Array<{ raw: string; reason: string }>;
    }>('/api/credentials/fetch', {
      method: 'POST',
      body: JSON.stringify({ domains, readKey })
    }),

  listCredentials: (search: string, page = 1, pageSize = 20) =>
    request<{ items: CredentialMetadata[]; total: number; page: number; pageSize: number }>(
      `/api/credentials?search=${encodeURIComponent(search)}&page=${page}&pageSize=${pageSize}`
    ),

  createCredential: (payload: {
    domain: string;
    loginUrl?: string | null;
    username: string;
    password: string;
    writeKey: string;
  }) =>
    request<CredentialMetadata>('/api/credentials', {
      method: 'POST',
      body: JSON.stringify(payload)
    }),

  updateCredential: (
    id: string,
    payload: {
      domain?: string;
      loginUrl?: string | null;
      username?: string;
      newPassword?: string;
      readKey?: string;
      writeKey: string;
      expectedVersion: number;
    }
  ) =>
    request<CredentialMetadata>(`/api/credentials/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload)
    }),

  listAudit: (page = 1, pageSize = 25, action = '') =>
    request<{ items: AuditEvent[]; total: number; page: number; pageSize: number }>(
      `/api/audit?page=${page}&pageSize=${pageSize}${action ? `&action=${encodeURIComponent(action)}` : ''}`
    ),

  listUsers: () => request<{ users: UserProfile[] }>('/api/admin/users'),
  inviteUser: (email: string, role: UserRole, password?: string) =>
    request<{ user: UserProfile; temporaryPassword?: string }>('/api/admin/users', {
      method: 'POST',
      body: JSON.stringify({ email, role, ...(password ? { password } : {}) })
    }),
  updateUserRole: (userId: string, role: UserRole) =>
    request<{ user: UserProfile }>(`/api/admin/users/${encodeURIComponent(userId)}/role`, {
      method: 'PATCH',
      body: JSON.stringify({ role })
    }),
  disableUser: (userId: string) =>
    request<{ user: UserProfile }>(`/api/admin/users/${encodeURIComponent(userId)}/disable`, {
      method: 'POST'
    }),
  enableUser: (userId: string) =>
    request<{ user: UserProfile }>(`/api/admin/users/${encodeURIComponent(userId)}/enable`, {
      method: 'POST'
    }),
  getVaultStatus: () =>
    request<{
      initialized: boolean;
      vaultId?: string;
      keyVersion?: number;
      kdf?: { n: number; r: number; p: number };
    }>('/api/admin/vault'),
  rotateKeys: (currentReadKey: string, currentWriteKey: string) =>
    request<{
      vaultId: string;
      keyVersion: number;
      newReadKey: string;
      newWriteKey: string;
    }>('/api/admin/vault/rotate-keys', {
      method: 'POST',
      body: JSON.stringify({ currentReadKey, currentWriteKey })
    })
};
