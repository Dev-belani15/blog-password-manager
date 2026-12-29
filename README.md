# Blog Password Manager — Encrypted Credential Vault

[![Build and checks](https://github.com/Dev-belani15/blog-password-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/Dev-belani15/blog-password-manager/actions/workflows/ci.yml)

![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white)
![React](https://img.shields.io/badge/React-61DAFB?logo=react&logoColor=black)
![Express](https://img.shields.io/badge/Express-000000?logo=express&logoColor=white)
![Supabase](https://img.shields.io/badge/Supabase-3FCF8E?logo=supabase&logoColor=white)
![Encryption](https://img.shields.io/badge/AES--256--GCM-Encrypted-red)

An internal web application for securely managing WordPress blog credentials with **two-key public-key envelope encryption** (`RSA-3072` + `Ed25519` + `scrypt` + `AES-256-GCM`). The vault is designed to store encrypted credential payloads and reveal them only through the authorized read-key workflow. Review deployment controls before storing production credentials.

## Features

- **Invite-only access** — no public sign-ups; administrators create accounts
- **Role-based access** — `reader`, `editor` and `admin` roles enforced server-side
- **Two-key separation** — a Read Key decrypts, a Write Key encrypts and signs; neither key is stored in the database
- **Bulk lookup** — fetch credentials for up to 100 domains at once
- **Auto-clear** — revealed passwords are cleared from the screen after 2 minutes
- **Audit log** — records who did what, without ever logging passwords or keys
- **Key rotation** — rewrap keys routinely, or rotate the full key pair if compromise is suspected
- **Hardening** — CSRF double-submit protection, `Cache-Control: no-store`, and failed-key rate limiting (5 attempts / 15 minutes)

Out of scope for the MVP: WordPress auto-login, password reset/sync, and export/delete.

## Architecture

- **React client:** invitation-driven UI, role-specific screens and credential lookup workflows.
- **Express API:** request validation, authentication, authorization and audit operations.
- **Vault layer:** envelope encryption and separated read/write keys.
- **Storage:** Supabase PostgreSQL in deployment or local SQLite for development.

## Quick start (local mode)

1. Install dependencies:

   ```bash
   npm ci
   ```

2. Initialise the cryptographic vault and create the first administrator:

   ```bash
   npm run vault:setup -- --admin-email=admin@example.invalid --admin-password=REPLACE_WITH_A_UNIQUE_LOCAL_PASSWORD
   ```

   Save the printed **Read Key** and **Write Key** in separate offline custodian locations. They are never stored in the database.

3. Start the development server (API + React UI):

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

## Scripts

| Command | Purpose |
|---|---|
| `npm run dev` | Run API + React UI in development |
| `npm run build` | Production build (client + server) |
| `npm start` | Start the production server |
| `npm test` | Run the test suite |
| `npm run typecheck` | TypeScript type checking |
| `npm run vault:setup` | Initialise the vault and first admin |
| `npm run vault:rotate` | Rotate access keys or the key pair |

## Tech stack

- **Frontend:** React, TypeScript, Vite, Lucide icons
- **Backend:** Node.js, TypeScript, Express, Helmet, Zod
- **Database & auth:** Supabase (PostgreSQL + Auth), with a zero-config local SQLite fallback for development
- **Crypto:** RSA-3072 OAEP-SHA256, Ed25519, scrypt, AES-256-GCM

## Verification

```bash
npm run typecheck
npm test
npm run build
```

## Documentation

See [docs/DEPLOYMENT_AND_ADMIN_GUIDE.md](docs/DEPLOYMENT_AND_ADMIN_GUIDE.md) for deployment, key rotation, backup/restore, and security operations.

## Security notes

This is an internal application project, not a certification of security. Complete an independent security review before deploying a live credential vault. Keep private credentials, database dumps and key files outside Git. Do not reuse development passwords. Set production secrets through a private runtime configuration.

- Never commit real keys, passwords or `.env` files — `.env.example` contains placeholders only.
- Keep the Read Key and Write Key offline, in separate custodian locations.
- Database backups contain only wrapped private keys and encrypted payloads.

## Author

Built by [Dev Belani](https://github.com/Dev-belani15).

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

## Project guidelines

[Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)
