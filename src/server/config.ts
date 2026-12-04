import crypto from 'node:crypto';
import dotenv from 'dotenv';

dotenv.config();

const isProd = process.env.NODE_ENV === 'production';

function getSessionSecret(): string {
  const configured = process.env.SESSION_SECRET?.trim();
  if (configured && configured.length >= 32) {
    return configured;
  }
  if (isProd) {
    throw new Error('SESSION_SECRET must be set to at least 32 characters in production');
  }
  // Ephemeral secret in development/test if none provided
  return crypto.randomBytes(32).toString('hex');
}

export const config = {
  port: Number(process.env.PORT ?? 3001),
  nodeEnv: process.env.NODE_ENV ?? 'development',
  isProd,
  appOrigin: process.env.APP_ORIGIN ?? 'http://localhost:5173',
  sessionSecret: getSessionSecret(),
  localDbPath: process.env.LOCAL_DB_PATH ?? './data/vault.db',
  supabaseUrl: process.env.SUPABASE_URL?.trim() || '',
  supabaseAnonKey: process.env.SUPABASE_ANON_KEY?.trim() || '',
  supabaseServiceRoleKey: process.env.SUPABASE_SERVICE_ROLE_KEY?.trim() || '',
  scryptN: Number(process.env.SCRYPT_N ?? 131072), // 2^17
  scryptR: Number(process.env.SCRYPT_R ?? 8),
  scryptP: Number(process.env.SCRYPT_P ?? 1),
  maxConcurrentKdf: Number(process.env.MAX_CONCURRENT_KDF ?? 4),
  failedKeyMaxAttempts: Number(process.env.FAILED_KEY_MAX_ATTEMPTS ?? 5),
  failedKeyWindowMs: Number(process.env.FAILED_KEY_WINDOW_MS ?? 15 * 60 * 1000),
  maxBulkDomains: 100
};

export function isSupabaseConfigured(): boolean {
  return Boolean(
    config.supabaseUrl &&
      config.supabaseAnonKey &&
      config.supabaseServiceRoleKey
  );
}
