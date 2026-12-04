# Blog Password Manager

Internal web application for securely managing WordPress blog credentials using **two-key public-key envelope encryption** (`RSA-3072` + `Ed25519` + `scrypt` + `AES-256-GCM`).

## Quick Start (Local Mode)

1. Install dependencies:
   ```bash
   npm install
   ```
2. Initialize the cryptographic vault and create the first administrator:
   ```bash
   npm run vault:setup -- --admin-email=admin@company.com --admin-password=ChangeMeNow123!
   ```
   Save the printed **Read Key** and **Write Key** in separate offline custodian locations. They are never stored in the database.
3. Start development server (API + React UI):
   ```bash
   npm run dev
   ```
   Open `http://localhost:5173`.

## Production (Supabase Auth + PostgreSQL)

1. Apply `supabase/migrations/001_initial_schema.sql` to your Supabase PostgreSQL database.
2. Disable public signups in Supabase Auth (invite-only) and enable MFA.
3. Set environment variables (see `.env.example`):
   - `SUPABASE_URL`
   - `SUPABASE_ANON_KEY`
   - `SUPABASE_SERVICE_ROLE_KEY`
   - `SESSION_SECRET` (32+ chars)
   - `APP_ORIGIN` (HTTPS origin)
4. Run `npm run vault:setup`, then `npm run build && npm start`.

## Verification

```bash
npm run typecheck
npm test
npm run build
```

See [docs/DEPLOYMENT_AND_ADMIN_GUIDE.md](docs/DEPLOYMENT_AND_ADMIN_GUIDE.md) for key rotation, backup/restore, and security operations.
