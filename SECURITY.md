# Security policy

## Safe use

Never commit real WordPress credentials, vault databases, private keys, access keys, service-role keys, `.env` files or decrypted backups.

Treat this repository as a development project. Configure unique environment-specific credentials, use synthetic local data, and review the deployment and authorization model before using it with real or sensitive information.

## Reporting a security concern

Do not open a public issue containing API keys, passwords, private user data, or exploitation details. If GitHub's private vulnerability reporting is enabled for this repository, use it under the Security tab. Otherwise contact the maintainer privately and share only the minimum non-sensitive information needed to arrange a safe report.

Include the affected version or component, a concise description, and steps to reproduce the issue **using synthetic data**. Avoid testing systems or data without authorization.

## Handling accidental credential exposure

Revoke or rotate the affected credential with its provider, remove it from active code and configuration, and review Git history for residual exposure. Replacing a file in the latest commit does not remove it from earlier revisions.

This document describes responsible development practices; it does not promise a response deadline, guarantee the absence of vulnerabilities, or constitute an independent security audit.
