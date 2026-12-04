import crypto from 'node:crypto';
import { createClient, type SupabaseClient } from '@supabase/supabase-js';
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

export class SupabaseVaultStore implements VaultStore {
  readonly mode = 'supabase' as const;
  private adminClient: SupabaseClient;
  private anonClient: SupabaseClient;

  constructor(url: string, anonKey: string, serviceRoleKey: string) {
    this.adminClient = createClient(url, serviceRoleKey, {
      auth: { autoRefreshToken: false, persistSession: false }
    });
    this.anonClient = createClient(url, anonKey, {
      auth: { autoRefreshToken: false, persistSession: false }
    });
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
    const { data, error } = await this.anonClient.auth.signInWithPassword({
      email: email.trim().toLowerCase(),
      password
    });
    if (error || !data.user || !data.session) return null;

    const profile = await this.getProfileById(data.user.id);
    if (!profile || !profile.active) return null;

    return { user: profile, accessToken: data.session.access_token };
  }

  async verifyAccessToken(token: string): Promise<UserProfile | null> {
    const { data, error } = await this.adminClient.auth.getUser(token);
    if (error || !data.user) return null;
    const profile = await this.getProfileById(data.user.id);
    if (!profile || !profile.active) return null;
    return profile;
  }

  async getProfileById(userId: string): Promise<UserProfile | null> {
    const { data, error } = await this.adminClient
      .from('profiles')
      .select('user_id, email, role, active, created_at')
      .eq('user_id', userId)
      .maybeSingle();
    if (error || !data) return null;
    return this.mapProfile(data as Record<string, unknown>);
  }

  async inviteUser(params: {
    email: string;
    role: UserRole;
    password?: string;
  }): Promise<{ user: UserProfile; temporaryPassword?: string }> {
    const email = params.email.trim().toLowerCase();
    const { data, error } = await this.adminClient.auth.admin.createUser({
      email,
      password: params.password,
      email_confirm: true
    });
    if (error || !data.user) {
      if (error?.message?.toLowerCase().includes('already')) {
        throw new ConflictError('A user with this email already exists');
      }
      throw new Error(error?.message || 'Failed to invite user');
    }

    const { data: profileRow, error: profileErr } = await this.adminClient
      .from('profiles')
      .insert({
        user_id: data.user.id,
        email,
        role: params.role,
        active: true
      })
      .select()
      .single();

    if (profileErr) {
      throw new Error(profileErr.message);
    }

    return { user: this.mapProfile(profileRow as Record<string, unknown>) };
  }

  async updateUserRole(userId: string, role: UserRole): Promise<UserProfile | null> {
    const { data, error } = await this.adminClient
      .from('profiles')
      .update({ role })
      .eq('user_id', userId)
      .select()
      .maybeSingle();
    if (error || !data) return null;
    return this.mapProfile(data as Record<string, unknown>);
  }

  async setUserActive(userId: string, active: boolean): Promise<UserProfile | null> {
    const { data, error } = await this.adminClient
      .from('profiles')
      .update({ active })
      .eq('user_id', userId)
      .select()
      .maybeSingle();
    if (error || !data) return null;
    return this.mapProfile(data as Record<string, unknown>);
  }

  async listUsers(): Promise<UserProfile[]> {
    const { data, error } = await this.adminClient
      .from('profiles')
      .select('user_id, email, role, active, created_at')
      .order('created_at', { ascending: true });
    if (error || !data) return [];
    return data.map((r) => this.mapProfile(r as Record<string, unknown>));
  }

  async getVaultConfig(): Promise<VaultConfigRecord | null> {
    const { data, error } = await this.adminClient
      .from('vault_config')
      .select('*')
      .limit(1)
      .maybeSingle();
    if (error || !data) return null;
    const row = data as Record<string, unknown>;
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
    const { error } = await this.adminClient.from('vault_config').upsert({
      vault_id: vault.vaultId,
      key_version: vault.keyVersion,
      encryption_public_key: vault.encryptionPublicKey,
      signing_public_key: vault.signingPublicKey,
      wrapped_encryption_private_key: vault.wrappedEncryptionPrivateKey,
      encryption_kdf_salt: vault.encryptionKdfSalt,
      encryption_wrap_nonce: vault.encryptionWrapNonce,
      encryption_wrap_tag: vault.encryptionWrapTag,
      wrapped_signing_private_key: vault.wrappedSigningPrivateKey,
      signing_kdf_salt: vault.signingKdfSalt,
      signing_wrap_nonce: vault.signingWrapNonce,
      signing_wrap_tag: vault.signingWrapTag,
      kdf_n: vault.kdfN,
      kdf_r: vault.kdfR,
      kdf_p: vault.kdfP,
      updated_at: new Date().toISOString()
    });
    if (error) throw new Error(error.message);
  }

  async getCredentialsByDomains(vaultId: string, domains: string[]): Promise<CredentialRecord[]> {
    if (domains.length === 0) return [];
    const { data, error } = await this.adminClient
      .from('blog_credentials')
      .select('*')
      .eq('vault_id', vaultId)
      .in('domain', domains);
    if (error || !data) return [];
    return data.map((r) => this.mapCredential(r as Record<string, unknown>));
  }

  async getCredentialById(id: string): Promise<CredentialRecord | null> {
    const { data, error } = await this.adminClient
      .from('blog_credentials')
      .select('*')
      .eq('id', id)
      .maybeSingle();
    if (error || !data) return null;
    return this.mapCredential(data as Record<string, unknown>);
  }

  async getCredentialByDomain(vaultId: string, domain: string): Promise<CredentialRecord | null> {
    const { data, error } = await this.adminClient
      .from('blog_credentials')
      .select('*')
      .eq('vault_id', vaultId)
      .eq('domain', domain)
      .maybeSingle();
    if (error || !data) return null;
    return this.mapCredential(data as Record<string, unknown>);
  }

  async listCredentialMetadata(params: {
    search?: string;
    page: number;
    pageSize: number;
  }): Promise<{ items: CredentialMetadata[]; total: number }> {
    const from = (params.page - 1) * params.pageSize;
    const to = from + params.pageSize - 1;
    let query = this.adminClient
      .from('blog_credentials')
      .select(
        'id, vault_id, domain, login_url, username, key_version, version, created_at, updated_at, updated_by',
        { count: 'exact' }
      );

    if (params.search?.trim()) {
      const term = params.search.trim();
      query = query.or(`domain.ilike.%${term}%,username.ilike.%${term}%`);
    }

    const { data, count, error } = await query
      .order('updated_at', { ascending: false })
      .range(from, to);

    if (error) throw new Error(error.message);
    return {
      total: count ?? 0,
      items: (data ?? []).map((row) => ({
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
    const { data, error } = await this.adminClient
      .from('blog_credentials')
      .insert({
        id: record.id,
        vault_id: record.vaultId,
        domain: record.domain,
        login_url: record.loginUrl,
        username: record.username,
        ciphertext: record.ciphertext,
        nonce: record.nonce,
        auth_tag: record.authTag,
        wrapped_dek: record.wrappedDek,
        signature: record.signature,
        key_version: record.keyVersion,
        version: record.version,
        updated_by: record.updatedBy
      })
      .select()
      .single();

    if (error) {
      if (error.code === '23505') {
        throw new ConflictError('A credential record for this domain already exists');
      }
      throw new Error(error.message);
    }
    return this.mapCredential(data as Record<string, unknown>);
  }

  async updateCredentialWithVersion(
    record: Omit<CredentialRecord, 'createdAt' | 'updatedAt'>,
    expectedVersion: number
  ): Promise<CredentialRecord> {
    const { data, error } = await this.adminClient
      .from('blog_credentials')
      .update({
        domain: record.domain,
        login_url: record.loginUrl,
        username: record.username,
        ciphertext: record.ciphertext,
        nonce: record.nonce,
        auth_tag: record.authTag,
        wrapped_dek: record.wrappedDek,
        signature: record.signature,
        key_version: record.keyVersion,
        version: record.version,
        updated_at: new Date().toISOString(),
        updated_by: record.updatedBy
      })
      .eq('id', record.id)
      .eq('version', expectedVersion)
      .select()
      .maybeSingle();

    if (error) throw new Error(error.message);
    if (!data) {
      throw new ConflictError('Record was modified concurrently; refresh and retry');
    }
    return this.mapCredential(data as Record<string, unknown>);
  }

  async listAllCredentials(vaultId: string): Promise<CredentialRecord[]> {
    const { data, error } = await this.adminClient
      .from('blog_credentials')
      .select('*')
      .eq('vault_id', vaultId)
      .order('domain', { ascending: true });
    if (error || !data) return [];
    return data.map((r) => this.mapCredential(r as Record<string, unknown>));
  }

  async replaceRotatedVaultAndCredentials(
    newVault: VaultConfigRecord,
    rotatedRecords: Array<Omit<CredentialRecord, 'createdAt' | 'updatedAt'>>
  ): Promise<void> {
    await this.saveVaultConfig(newVault);
    for (const rec of rotatedRecords) {
      const { error } = await this.adminClient
        .from('blog_credentials')
        .update({
          ciphertext: rec.ciphertext,
          nonce: rec.nonce,
          auth_tag: rec.authTag,
          wrapped_dek: rec.wrappedDek,
          signature: rec.signature,
          key_version: rec.keyVersion,
          version: rec.version,
          updated_at: new Date().toISOString(),
          updated_by: rec.updatedBy
        })
        .eq('id', rec.id);
      if (error) throw new Error(error.message);
    }
  }

  async appendAuditEvent(event: Omit<AuditEvent, 'id' | 'createdAt'>): Promise<void> {
    await this.adminClient.from('audit_events').insert({
      id: crypto.randomUUID(),
      actor_id: event.actorId,
      actor_email: event.actorEmail,
      action: event.action,
      target_ids: event.targetIds,
      target_count: event.targetCount,
      result: event.result,
      status_code: event.statusCode,
      request_id: event.requestId
    });
  }

  async listAuditEvents(params: {
    page: number;
    pageSize: number;
    action?: string;
  }): Promise<{ items: AuditEvent[]; total: number }> {
    const from = (params.page - 1) * params.pageSize;
    const to = from + params.pageSize - 1;
    let query = this.adminClient
      .from('audit_events')
      .select('*', { count: 'exact' });
    if (params.action) {
      query = query.eq('action', params.action);
    }
    const { data, count, error } = await query
      .order('created_at', { ascending: false })
      .range(from, to);
    if (error) throw new Error(error.message);
    return {
      total: count ?? 0,
      items: (data ?? []).map((r) => ({
        id: String(r.id),
        actorId: r.actor_id ? String(r.actor_id) : null,
        actorEmail: r.actor_email ? String(r.actor_email) : null,
        action: String(r.action),
        targetIds: Array.isArray(r.target_ids) ? r.target_ids.map(String) : [],
        targetCount: Number(r.target_count),
        result: String(r.result),
        statusCode: Number(r.status_code),
        requestId: String(r.request_id),
        createdAt: String(r.created_at)
      }))
    };
  }
}
