-- Blog Password Manager — Supabase PostgreSQL Schema
-- All tables are server-only: browser/anon/authenticated direct access is denied via grants and RLS.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS public.profiles (
  user_id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('reader', 'editor', 'admin')),
  active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.vault_config (
  vault_id UUID PRIMARY KEY,
  key_version INTEGER NOT NULL DEFAULT 1,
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
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.blog_credentials (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vault_id UUID NOT NULL REFERENCES public.vault_config(vault_id) ON DELETE RESTRICT,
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
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_by UUID NOT NULL REFERENCES public.profiles(user_id),
  UNIQUE (vault_id, domain)
);

CREATE INDEX IF NOT EXISTS idx_blog_credentials_domain ON public.blog_credentials(domain);

CREATE TABLE IF NOT EXISTS public.audit_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  actor_id UUID,
  actor_email TEXT,
  action TEXT NOT NULL,
  target_ids TEXT[] NOT NULL DEFAULT '{}',
  target_count INTEGER NOT NULL DEFAULT 0,
  result TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  request_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_events_created_at ON public.audit_events(created_at DESC);

-- Enable Row Level Security and deny all direct client access
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.vault_config ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.blog_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_events ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.profiles FROM anon, authenticated;
REVOKE ALL ON public.vault_config FROM anon, authenticated;
REVOKE ALL ON public.blog_credentials FROM anon, authenticated;
REVOKE ALL ON public.audit_events FROM anon, authenticated;
