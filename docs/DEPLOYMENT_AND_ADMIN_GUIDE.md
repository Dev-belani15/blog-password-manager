# Deployment, Key Rotation & Admin Guide

## Architecture Summary
- **Backend (`src/server`)**: Node.js + TypeScript + Express. Performs all cryptographic operations (`scrypt`, `RSA-3072 OAEP-SHA256`, `Ed25519`, `AES-256-GCM`), enforces server-side roles (`reader`, `editor`, `admin`), CSRF double-submit protection, `Cache-Control: no-store`, and failed-key rate limiting (`5` attempts / `15` minutes).
- **Database (`src/server/db`)**:
  - **Supabase mode**: Uses `SUPABASE_SERVICE_ROLE_KEY` on the backend only; RLS is enabled and `anon`/`authenticated` grants are revoked on all vault tables.
  - **Local SQLite mode**: Zero-config fallback (`./data/vault.db`) for local development and testing when `SUPABASE_URL` is not configured.

## Key Rotation Runbook

### 1. Routine Access Key Rotation (Rewrap)
Rewraps the existing RSA-3072 and Ed25519 private keys under fresh Read and Write keys without re-encrypting every record.
- **Via UI**: Sign in as `admin` → **Admin & Audit** → **Rotate Access Keys**.
- **Via CLI**:
  ```bash
  npm run vault:rotate -- --mode=rewrap --read-key=<CURRENT_READ_KEY> --write-key=<CURRENT_WRITE_KEY>
  ```

### 2. Compromised Key-Pair Rotation
Generates a brand new RSA-3072 + Ed25519 key pair, increments `key_version`, decrypts every record with the old Read Key, and re-encrypts + re-signs every record atomically under the new key pair:
```bash
npm run vault:rotate -- --mode=compromised --read-key=<OLD_READ_KEY> --write-key=<OLD_WRITE_KEY>
```
> If WordPress password exposure is suspected, rotate the underlying WordPress passwords as well.

## Backup & Restore
- Database backups contain only wrapped private keys and encrypted credential payloads (never plaintext passwords or raw access keys).
- Test restores periodically against a staging database using an authorized Read Key holder.
