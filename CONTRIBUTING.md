# Contributing to Blog Password Manager

## Local development

Run `npm ci`, configure a disposable local vault following the README, and use `npm run dev`.

Read the project [README](README.md) for platform-specific instructions and current limitations.

## Validate a change

`npm run typecheck`, `npm test`, `npm run build`

Use synthetic credentials to review key separation, authorization, failed-key handling, and audit log behavior.

Run the relevant checks before submitting a change. Do not claim an untested platform, deployment or integration is verified.

## Change guidelines

- Keep changes focused and explain the user-facing behavior.
- Preserve existing functionality, accessibility and supported platforms.
- Include relevant tests or manual verification steps.
- Update the README when setup, interfaces, or configuration changes.
- Submit small, descriptive commits. Review the diff for unrelated generated files and confidential information.

## Privacy and security

Never commit real WordPress credentials, vault databases, private keys, access keys, service-role keys, `.env` files or decrypted backups.

Use synthetic test fixtures and never test against a production account or data store without explicit authorization. See [SECURITY.md](SECURITY.md) for how to report security issues.

## Licensing

Review any license and asset credits included with the repository before contributing or redistributing work. If a license has not been supplied, seek the maintainer's permission instead of assuming an open-source license.
