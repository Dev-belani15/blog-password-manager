import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { VaultConfigRecord } from '../crypto/vault.js';
import {
  ConflictError,
  type AuditEvent,
  type AuthResult,
  type CredentialMetadata,
  type CredentialRecord,
  type UserProfile,
  type UserRole,
  type VaultStore
} from './types.js';

function hashPassword(password: string, saltHex?: string): string {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `${salt.toString('hex')}:${derived.toString('hex')}`;
}

function verifyPassword(password: string, stored: string): boolean {
  const [saltHex, hashHex] = stored.split(':');
  if (!saltHex || !hashHex) return false;
  const candidate = hashPassword(password, saltHex);
  const a = Buffer.from(candidate, 'utf8');
  const b = Buffer.from(stored, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export class SqliteVaultStore implements VaultStore {
  readonly mode = 'sqlite' as const;
  private db: DatabaseSync;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.initSchema();
  }

  close(): void {
    this.db.close();
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS profiles (
        user_id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('reader', 'editor', 'admin')),
        active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS vault_config (
        vault_id TEXT PRIMARY KEY,
        key_version INTEGER NOT NULL,
        encryption_public_key TEXT NOT NULL,
        signing_public_key TEXT NOT NULL,
        wrapped_encryption_private_key TEXT NOT NULL,
        encryption_kdf_salt TEXT NOT NULL,
        encryption_wrap_nonce TEXT NOT NULL,
        encryption_wrap_tag TEXT NOT NULL,
        wrapped_signing_private_key TEXT NOT NULL,
        signing_kdf_salt TEXT NOT NULL,
        signing_wrap_nonce TEXT NOT NULL,
        signing_wrap_tag TEXT NOT NULL,
        kdf_n INTEGER NOT NULL,
        kdf_r INTEGER NOT NULL,
        kdf_p INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS blog_credentials (
        id TEXT PRIMARY KEY,
        vault_id TEXT NOT NULL REFERENCES vault_config(vault_id),
        domain TEXT NOT NULL,
        login_url TEXT,
        username TEXT NOT NULL,
        ciphertext TEXT NOT NULL,
        nonce TEXT NOT NULL,
        auth_tag TEXT NOT NULL,
        wrapped_dek TEXT NOT NULL,
        signature TEXT NOT NULL,
        key_version INTEGER NOT NULL,
        version INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        updated_by TEXT NOT NULL REFERENCES profiles(user_id),
        UNIQUE (vault_id, domain)
      );

      CREATE INDEX IF NOT EXISTS idx_blog_credentials_domain ON blog_credentials(domain);

      CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        actor_id TEXT,
        actor_email TEXT,
        action TEXT NOT NULL,
        target_ids TEXT NOT NULL,
        target_count INTEGER NOT NULL,
        result TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        request_id TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_audit_events_created ON audit_events(created_at DESC);
    `);
  }

  private mapProfile(row: Record<string, unknown>): UserProfile {
    return {
      userId: String(row.user_id),
      email: String(row.email),
      role: row.role as UserRole,
      active: Boolean(row.active),
      createdAt: String(row.created_at)
    };
  }

  private mapCredential(row: Record<string, unknown>): CredentialRecord {
    return {
      id: String(row.id),
      vaultId: String(row.vault_id),
      domain: String(row.domain),
      loginUrl: row.login_url ? String(row.login_url) : null,
      username: String(row.username),
      ciphertext: String(row.ciphertext),
      nonce: String(row.nonce),
      authTag: String(row.auth_tag),
      wrappedDek: String(row.wrapped_dek),
      signature: String(row.signature),
      keyVersion: Number(row.key_version),
      version: Number(row.version),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
      updatedBy: String(row.updated_by)
    };
  }

  async authenticateWithPassword(email: string, password: string): Promise<AuthResult | null> {
    const normalizedEmail = email.trim().toLowerCase();
    const row = this.db
      .prepare('SELECT * FROM profiles WHERE email = ?')
      .get(normalizedEmail) as Record<string, unknown> | undefined;

    if (!row) return null;
    if (!verifyPassword(password, String(row.password_hash))) return null;

    const user = this.mapProfile(row);
    if (!user.active) return null;
    return { user };
  }

  async verifyAccessToken(_token: string): Promise<UserProfile | null> {
    // Local mode uses signed HttpOnly session cookies verified in auth middleware
    return null;
  }

  async getProfileById(userId: string): Promise<UserProfile | null> {
    const row = this.db
      .prepare('SELECT user_id, email, role, active, created_at FROM profiles WHERE user_id = ?')
      .get(userId) as Record<string, unknown> | undefined;
    return row ? this.mapProfile(row) : null;
  }

  async inviteUser(params: {
    email: string;
    role: UserRole;
    password?: string;
  }): Promise<{ user: UserProfile; temporaryPassword?: string }> {
    const normalizedEmail = params.email.trim().toLowerCase();
    const existing = this.db
      .prepare('SELECT user_id FROM profiles WHERE email = ?')
      .get(normalizedEmail);
    if (existing) {
      throw new ConflictError('A user with this email already exists');
    }

    const userId = crypto.randomUUID();
    const temporaryPassword =
      params.password || crypto.randomBytes(12).toString('base64url');
    const passwordHash = hashPassword(temporaryPassword);
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO profiles (user_id, email, password_hash, role, active, created_at)
         VALUES (?, ?, ?, ?, 1, ?)`
      )
      .run(userId, normalizedEmail, passwordHash, params.role, now);

    return {
      user: {
        userId,
        email: normalizedEmail,
        role: params.role,
        active: true,
        createdAt: now
      },
      temporaryPassword: params.password ? undefined : temporaryPassword
    };
  }

  async updateUserRole(userId: string, role: UserRole): Promise<UserProfile | null> {
    const res = this.db
      .prepare('UPDATE profiles SET role = ? WHERE user_id = ?')
      .run(role, userId);
    if (res.changes === 0) return null;
    return this.getProfileById(userId);
  }

  async setUserActive(userId: string, active: boolean): Promise<UserProfile | null> {
    const res = this.db
      .prepare('UPDATE profiles SET active = ? WHERE user_id = ?')
      .run(active ? 1 : 0, userId);
    if (res.changes === 0) return null;
    return this.getProfileById(userId);
  }

  async listUsers(): Promise<UserProfile[]> {
    const rows = this.db
      .prepare('SELECT user_id, email, role, active, created_at FROM profiles ORDER BY created_at ASC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapProfile(r));
  }

  async getVaultConfig(): Promise<VaultConfigRecord | null> {
    const row = this.db
      .prepare('SELECT * FROM vault_config LIMIT 1')
      .get() as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      vaultId: String(row.vault_id),
      keyVersion: Number(row.key_version),
      encryptionPublicKey: String(row.encryption_public_key),
      signingPublicKey: String(row.signing_public_key),
      wrappedEncryptionPrivateKey: String(row.wrapped_encryption_private_key),
      encryptionKdfSalt: String(row.encryption_kdf_salt),
      encryptionWrapNonce: String(row.encryption_wrap_nonce),
      encryptionWrapTag: String(row.encryption_wrap_tag),
      wrappedSigningPrivateKey: String(row.wrapped_signing_private_key),
      signingKdfSalt: String(row.signing_kdf_salt),
      signingWrapNonce: String(row.signing_wrap_nonce),
      signingWrapTag: String(row.signing_wrap_tag),
      kdfN: Number(row.kdf_n),
      kdfR: Number(row.kdf_r),
      kdfP: Number(row.kdf_p)
    };
  }

  async saveVaultConfig(vault: VaultConfigRecord): Promise<void> {
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO vault_config (
          vault_id, key_version, encryption_public_key, signing_public_key,
          wrapped_encryption_private_key, encryption_kdf_salt, encryption_wrap_nonce, encryption_wrap_tag,
          wrapped_signing_private_key, signing_kdf_salt, signing_wrap_nonce, signing_wrap_tag,
          kdf_n, kdf_r, kdf_p, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(vault_id) DO UPDATE SET
          key_version = excluded.key_version,
          encryption_public_key = excluded.encryption_public_key,
          signing_public_key = excluded.signing_public_key,
          wrapped_encryption_private_key = excluded.wrapped_encryption_private_key,
          encryption_kdf_salt = excluded.encryption_kdf_salt,
          encryption_wrap_nonce = excluded.encryption_wrap_nonce,
          encryption_wrap_tag = excluded.encryption_wrap_tag,
          wrapped_signing_private_key = excluded.wrapped_signing_private_key,
          signing_kdf_salt = excluded.signing_kdf_salt,
          signing_wrap_nonce = excluded.signing_wrap_nonce,
          signing_wrap_tag = excluded.signing_wrap_tag,
          kdf_n = excluded.kdf_n,
          kdf_r = excluded.kdf_r,
          kdf_p = excluded.kdf_p,
          updated_at = excluded.updated_at`
      )
      .run(
        vault.vaultId,
        vault.keyVersion,
        vault.encryptionPublicKey,
        vault.signingPublicKey,
        vault.wrappedEncryptionPrivateKey,
        vault.encryptionKdfSalt,
        vault.encryptionWrapNonce,
        vault.encryptionWrapTag,
        vault.wrappedSigningPrivateKey,
        vault.signingKdfSalt,
        vault.signingWrapNonce,
        vault.signingWrapTag,
        vault.kdfN,
        vault.kdfR,
        vault.kdfP,
        now,
        now
      );
  }

  async getCredentialsByDomains(vaultId: string, domains: string[]): Promise<CredentialRecord[]> {
    if (domains.length === 0) return [];
    const placeholders = domains.map(() => '?').join(', ');
    const rows = this.db
      .prepare(
        `SELECT * FROM blog_credentials WHERE vault_id = ? AND domain IN (${placeholders})`
      )
      .all(vaultId, ...domains) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapCredential(r));
  }

  async getCredentialById(id: string): Promise<CredentialRecord | null> {
    const row = this.db
      .prepare('SELECT * FROM blog_credentials WHERE id = ?')
      .get(id) as Record<string, unknown> | undefined;
    return row ? this.mapCredential(row) : null;
  }

  async getCredentialByDomain(vaultId: string, domain: string): Promise<CredentialRecord | null> {
    const row = this.db
      .prepare('SELECT * FROM blog_credentials WHERE vault_id = ? AND domain = ?')
      .get(vaultId, domain) as Record<string, unknown> | undefined;
    return row ? this.mapCredential(row) : null;
  }

  async listCredentialMetadata(params: {
    search?: string;
    page: number;
    pageSize: number;
  }): Promise<{ items: CredentialMetadata[]; total: number }> {
    const offset = (params.page - 1) * params.pageSize;
    const term = params.search?.trim().toLowerCase();
    const where = term ? 'WHERE domain LIKE ? OR LOWER(username) LIKE ?' : '';
    const args = term ? [`%${term}%`, `%${term}%`] : [];

    const countRow = this.db
      .prepare(`SELECT COUNT(*) as cnt FROM blog_credentials ${where}`)
      .get(...args) as { cnt: number };

    const rows = this.db
      .prepare(
        `SELECT id, vault_id, domain, login_url, username, key_version, version, created_at, updated_at, updated_by
         FROM blog_credentials ${where}
         ORDER BY updated_at DESC
         LIMIT ? OFFSET ?`
      )
      .all(...args, params.pageSize, offset) as Array<Record<string, unknown>>;

    return {
      total: Number(countRow.cnt),
      items: rows.map((row) => ({
        id: String(row.id),
        vaultId: String(row.vault_id),
        domain: String(row.domain),
        loginUrl: row.login_url ? String(row.login_url) : null,
        username: String(row.username),
        keyVersion: Number(row.key_version),
        version: Number(row.version),
        createdAt: String(row.created_at),
        updatedAt: String(row.updated_at),
        updatedBy: String(row.updated_by)
      }))
    };
  }

  async insertCredential(
    record: Omit<CredentialRecord, 'createdAt' | 'updatedAt'>
  ): Promise<CredentialRecord> {
    const now = new Date().toISOString();
    try {
      this.db
        .prepare(
          `INSERT INTO blog_credentials (
            id, vault_id, domain, login_url, username, ciphertext, nonce, auth_tag,
            wrapped_dek, signature, key_version, version, created_at, updated_at, updated_by
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          record.id,
          record.vaultId,
          record.domain,
          record.loginUrl,
          record.username,
          record.ciphertext,
          record.nonce,
          record.authTag,
          record.wrappedDek,
          record.signature,
          record.keyVersion,
          record.version,
          now,
          now,
          record.updatedBy
        );
    } catch (err) {
      if (err instanceof Error && err.message.includes('UNIQUE')) {
        throw new ConflictError('A credential record for this domain already exists');
      }
      throw err;
    }
    return { ...record, createdAt: now, updatedAt: now };
  }

  async updateCredentialWithVersion(
    record: Omit<CredentialRecord, 'createdAt' | 'updatedAt'>,
    expectedVersion: number
  ): Promise<CredentialRecord> {
    const now = new Date().toISOString();
    const res = this.db
      .prepare(
        `UPDATE blog_credentials
         SET domain = ?, login_url = ?, username = ?, ciphertext = ?, nonce = ?, auth_tag = ?,
             wrapped_dek = ?, signature = ?, key_version = ?, version = ?, updated_at = ?, updated_by = ?
         WHERE id = ? AND version = ?`
      )
      .run(
        record.domain,
        record.loginUrl,
        record.username,
        record.ciphertext,
        record.nonce,
        record.authTag,
        record.wrappedDek,
        record.signature,
        record.keyVersion,
        record.version,
        now,
        record.updatedBy,
        record.id,
        expectedVersion
      );

    if (res.changes === 0) {
      throw new ConflictError('Record was modified concurrently; refresh and retry');
    }

    const updated = await this.getCredentialById(record.id);
    if (!updated) {
      throw new Error('Failed to load updated record');
    }
    return updated;
  }

  async listAllCredentials(vaultId: string): Promise<CredentialRecord[]> {
    const rows = this.db
      .prepare('SELECT * FROM blog_credentials WHERE vault_id = ? ORDER BY domain ASC')
      .all(vaultId) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapCredential(r));
  }

  async replaceRotatedVaultAndCredentials(
    newVault: VaultConfigRecord,
    rotatedRecords: Array<Omit<CredentialRecord, 'createdAt' | 'updatedAt'>>
  ): Promise<void> {
    const now = new Date().toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      await this.saveVaultConfig(newVault);
      const updateStmt = this.db.prepare(
        `UPDATE blog_credentials
         SET ciphertext = ?, nonce = ?, auth_tag = ?, wrapped_dek = ?, signature = ?,
             key_version = ?, version = ?, updated_at = ?, updated_by = ?
         WHERE id = ?`
      );
      for (const rec of rotatedRecords) {
        updateStmt.run(
          rec.ciphertext,
          rec.nonce,
          rec.authTag,
          rec.wrappedDek,
          rec.signature,
          rec.keyVersion,
          rec.version,
          now,
          rec.updatedBy,
          rec.id
        );
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  async appendAuditEvent(event: Omit<AuditEvent, 'id' | 'createdAt'>): Promise<void> {
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO audit_events (
          id, actor_id, actor_email, action, target_ids, target_count, result, status_code, request_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        event.actorId,
        event.actorEmail,
        event.action,
        JSON.stringify(event.targetIds),
        event.targetCount,
        event.result,
        event.statusCode,
        event.requestId,
        now
      );
  }

  async listAuditEvents(params: {
    page: number;
    pageSize: number;
    action?: string;
  }): Promise<{ items: AuditEvent[]; total: number }> {
    const offset = (params.page - 1) * params.pageSize;
    const where = params.action ? 'WHERE action = ?' : '';
    const args = params.action ? [params.action] : [];

    const countRow = this.db
      .prepare(`SELECT COUNT(*) as cnt FROM audit_events ${where}`)
      .get(...args) as { cnt: number };

    const rows = this.db
      .prepare(
        `SELECT * FROM audit_events ${where} ORDER BY created_at DESC LIMIT ? OFFSET ?`
      )
      .all(...args, params.pageSize, offset) as Array<Record<string, unknown>>;

    return {
      total: Number(countRow.cnt),
      items: rows.map((r) => ({
        id: String(r.id),
        actorId: r.actor_id ? String(r.actor_id) : null,
        actorEmail: r.actor_email ? String(r.actor_email) : null,
        action: String(r.action),
        targetIds: JSON.parse(String(r.target_ids || '[]')) as string[],
        targetCount: Number(r.target_count),
        result: String(r.result),
        statusCode: Number(r.status_code),
        requestId: String(r.request_id),
        createdAt: String(r.created_at)
      }))
    };
  }
}
