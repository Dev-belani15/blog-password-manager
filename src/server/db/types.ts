import type { EncryptedCredentialPayload, VaultConfigRecord } from '../crypto/vault.js';

export type UserRole = 'reader' | 'editor' | 'admin';

export interface UserProfile {
  userId: string;
  email: string;
  role: UserRole;
  active: boolean;
  createdAt: string;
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

export interface CredentialRecord extends EncryptedCredentialPayload {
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

export class ConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConflictError';
  }
}

export interface AuthResult {
  user: UserProfile;
  accessToken?: string;
}

export interface VaultStore {
  readonly mode: 'sqlite' | 'supabase';
  close?(): void;

  // Auth & Users
  authenticateWithPassword(email: string, password: string): Promise<AuthResult | null>;
  verifyAccessToken(token: string): Promise<UserProfile | null>;
  getProfileById(userId: string): Promise<UserProfile | null>;
  inviteUser(params: {
    email: string;
    role: UserRole;
    password?: string;
  }): Promise<{ user: UserProfile; temporaryPassword?: string }>;
  updateUserRole(userId: string, role: UserRole): Promise<UserProfile | null>;
  setUserActive(userId: string, active: boolean): Promise<UserProfile | null>;
  listUsers(): Promise<UserProfile[]>;

  // Vault config
  getVaultConfig(): Promise<VaultConfigRecord | null>;
  saveVaultConfig(vault: VaultConfigRecord): Promise<void>;

  // Credentials
  getCredentialsByDomains(vaultId: string, domains: string[]): Promise<CredentialRecord[]>;
  getCredentialById(id: string): Promise<CredentialRecord | null>;
  getCredentialByDomain(vaultId: string, domain: string): Promise<CredentialRecord | null>;
  listCredentialMetadata(params: {
    search?: string;
    page: number;
    pageSize: number;
  }): Promise<{ items: CredentialMetadata[]; total: number }>;
  insertCredential(record: Omit<CredentialRecord, 'createdAt' | 'updatedAt'>): Promise<CredentialRecord>;
  updateCredentialWithVersion(
    record: Omit<CredentialRecord, 'createdAt' | 'updatedAt'>,
    expectedVersion: number
  ): Promise<CredentialRecord>;
  listAllCredentials(vaultId: string): Promise<CredentialRecord[]>;
  replaceRotatedVaultAndCredentials(
    newVault: VaultConfigRecord,
    rotatedRecords: Array<Omit<CredentialRecord, 'createdAt' | 'updatedAt'>>
  ): Promise<void>;

  // Audit
  appendAuditEvent(event: Omit<AuditEvent, 'id' | 'createdAt'>): Promise<void>;
  listAuditEvents(params: {
    page: number;
    pageSize: number;
    action?: string;
  }): Promise<{ items: AuditEvent[]; total: number }>;
}
