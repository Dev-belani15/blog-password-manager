import { config, isSupabaseConfigured } from '../config.js';
import { SqliteVaultStore } from './sqliteStore.js';
import { SupabaseVaultStore } from './supabaseStore.js';
import type { VaultStore } from './types.js';

export function createVaultStore(): VaultStore {
  if (isSupabaseConfigured()) {
    return new SupabaseVaultStore(
      config.supabaseUrl,
      config.supabaseAnonKey,
      config.supabaseServiceRoleKey
    );
  }
  return new SqliteVaultStore(config.localDbPath);
}

export * from './types.js';
