import crypto from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import { config } from '../config.js';
import {
  normalizeDomain,
  normalizeOptionalLoginUrl,
  parseBulkDomains
} from '../crypto/normalize.js';
import {
  encryptAndSignCredential,
  IntegrityVerificationError,
  InvalidVaultKeyError,
  unwrapReadPrivateKey,
  unwrapWritePrivateKey,
  verifyAndDecryptCredential
} from '../crypto/vault.js';
import { ConflictError, type VaultStore } from '../db/types.js';
import { requireRole } from '../middleware/auth.js';
import { createRateLimitMiddleware, SlidingWindowLimiter } from '../middleware/rateLimit.js';

const fetchSchema = z.object({
  domains: z.array(z.string()).min(1).max(500),
  readKey: z.string().min(1)
});

const createCredentialSchema = z.object({
  domain: z.string().min(1),
  loginUrl: z.string().optional().nullable(),
  username: z.string().min(1).max(255),
  password: z.string().min(1).max(2048),
  writeKey: z.string().min(1)
});

const updateCredentialSchema = z.object({
  domain: z.string().min(1).optional(),
  loginUrl: z.string().optional().nullable(),
  username: z.string().min(1).max(255).optional(),
  newPassword: z.string().min(1).max(2048).optional(),
  readKey: z.string().min(1).optional(),
  writeKey: z.string().min(1),
  expectedVersion: z.number().int().positive()
});

export function createCredentialsRouter(
  store: VaultStore,
  requireAuth: ReturnType<typeof import('../middleware/auth.js').createAuthMiddleware>
): Router {
  const router = Router();
  const failedKeyLimiter = new SlidingWindowLimiter(
    config.failedKeyMaxAttempts,
    config.failedKeyWindowMs
  );
  const requestLimiter = new SlidingWindowLimiter(60, 60 * 1000);

  function checkFailedKeyLimit(userId: string, ip: string | undefined): {
    blocked: boolean;
    retryAfterSec: number;
  } {
    const key = `keyfail:${userId}:${ip || 'unknown'}`;
    return failedKeyLimiter.isBlocked(key);
  }

  function recordFailedKeyAttempt(userId: string, ip: string | undefined): void {
    failedKeyLimiter.recordAttempt(`keyfail:${userId}:${ip || 'unknown'}`);
  }

  function resetFailedKeyAttempts(userId: string, ip: string | undefined): void {
    failedKeyLimiter.reset(`keyfail:${userId}:${ip || 'unknown'}`);
  }

  // POST /api/credentials/fetch (Reader, Editor, Admin)
  router.post(
    '/fetch',
    requireAuth,
    requireRole('reader', 'editor', 'admin'),
    createRateLimitMiddleware(
      requestLimiter,
      (req) => `fetch:${req.user?.userId}:${req.ip}`,
      'Too many fetch requests'
    ),
    async (req, res) => {
      const user = req.user!;
      const limitCheck = checkFailedKeyLimit(user.userId, req.ip);
      if (limitCheck.blocked) {
        res.setHeader('Retry-After', String(limitCheck.retryAfterSec));
        res.status(429).json({
          error: 'Too many failed access key attempts; try again later'
        });
        return;
      }

      const parsed = fetchSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid fetch payload' });
        return;
      }

      let bulkParsed;
      try {
        bulkParsed = parseBulkDomains(parsed.data.domains, config.maxBulkDomains);
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Invalid domains input'
        });
        return;
      }

      if (
        bulkParsed.orderedUniqueDomains.length === 0 &&
        bulkParsed.invalidEntries.length === 0
      ) {
        res.status(400).json({ error: 'At least one domain is required' });
        return;
      }

      const vault = await store.getVaultConfig();
      if (!vault) {
        res.status(503).json({ error: 'Vault is not initialized' });
        return;
      }

      let rsaPrivateKey;
      try {
        rsaPrivateKey = await unwrapReadPrivateKey(vault, parsed.data.readKey);
      } catch (err) {
        if (err instanceof InvalidVaultKeyError) {
          recordFailedKeyAttempt(user.userId, req.ip);
          await store.appendAuditEvent({
            actorId: user.userId,
            actorEmail: user.email,
            action: 'credentials.fetch',
            targetIds: [],
            targetCount: bulkParsed.orderedUniqueDomains.length,
            result: 'invalid_key',
            statusCode: 403,
            requestId: req.requestId
          });
          res.status(403).json({ error: 'Invalid read key' });
          return;
        }
        res.status(500).json({ error: 'Unable to process vault key' });
        return;
      }

      resetFailedKeyAttempts(user.userId, req.ip);

      const records = await store.getCredentialsByDomains(
        vault.vaultId,
        bulkParsed.orderedUniqueDomains
      );
      const recordByDomain = new Map(records.map((r) => [r.domain, r]));

      const results: Array<{
        domain: string;
        status: 'found' | 'not_found' | 'integrity_error';
        id?: string;
        loginUrl?: string | null;
        username?: string;
        password?: string;
        version?: number;
      }> = [];

      const foundIds: string[] = [];

      for (const domain of bulkParsed.orderedUniqueDomains) {
        const record = recordByDomain.get(domain);
        if (!record) {
          results.push({ domain, status: 'not_found' });
          continue;
        }

        try {
          const password = verifyAndDecryptCredential({
            vault,
            encryptionPrivateKey: rsaPrivateKey,
            record
          });
          foundIds.push(record.id);
          results.push({
            domain,
            status: 'found',
            id: record.id,
            loginUrl: record.loginUrl,
            username: record.username,
            password,
            version: record.version
          });
        } catch (err) {
          if (err instanceof IntegrityVerificationError) {
            results.push({ domain, status: 'integrity_error' });
          } else {
            results.push({ domain, status: 'integrity_error' });
          }
        }
      }

      await store.appendAuditEvent({
        actorId: user.userId,
        actorEmail: user.email,
        action: 'credentials.fetch',
        targetIds: foundIds,
        targetCount: bulkParsed.orderedUniqueDomains.length,
        result: 'success',
        statusCode: 200,
        requestId: req.requestId
      });

      res.json({
        results,
        invalidEntries: bulkParsed.invalidEntries
      });
    }
  );

  // GET /api/credentials (Editor, Admin — metadata only, no passwords/ciphertext)
  router.get(
    '/',
    requireAuth,
    requireRole('editor', 'admin'),
    async (req, res) => {
      const search = typeof req.query.search === 'string' ? req.query.search : undefined;
      const page = Math.max(1, Number(req.query.page ?? 1) || 1);
      const pageSize = Math.min(100, Math.max(1, Number(req.query.pageSize ?? 20) || 20));

      const data = await store.listCredentialMetadata({ search, page, pageSize });
      res.json({
        items: data.items,
        total: data.total,
        page,
        pageSize
      });
    }
  );

  // POST /api/credentials (Editor, Admin)
  router.post(
    '/',
    requireAuth,
    requireRole('editor', 'admin'),
    createRateLimitMiddleware(
      requestLimiter,
      (req) => `write:${req.user?.userId}:${req.ip}`,
      'Too many write requests'
    ),
    async (req, res) => {
      const user = req.user!;
      const limitCheck = checkFailedKeyLimit(user.userId, req.ip);
      if (limitCheck.blocked) {
        res.setHeader('Retry-After', String(limitCheck.retryAfterSec));
        res.status(429).json({
          error: 'Too many failed access key attempts; try again later'
        });
        return;
      }

      const parsed = createCredentialSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid credential input' });
        return;
      }

      let normalizedDomain: string;
      let normalizedLoginUrl: string | null;
      try {
        normalizedDomain = normalizeDomain(parsed.data.domain);
        normalizedLoginUrl = normalizeOptionalLoginUrl(parsed.data.loginUrl);
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Invalid domain or login URL'
        });
        return;
      }

      const vault = await store.getVaultConfig();
      if (!vault) {
        res.status(503).json({ error: 'Vault is not initialized' });
        return;
      }

      let signingPrivateKey;
      try {
        signingPrivateKey = await unwrapWritePrivateKey(vault, parsed.data.writeKey);
      } catch (err) {
        if (err instanceof InvalidVaultKeyError) {
          recordFailedKeyAttempt(user.userId, req.ip);
          await store.appendAuditEvent({
            actorId: user.userId,
            actorEmail: user.email,
            action: 'credentials.create',
            targetIds: [],
            targetCount: 0,
            result: 'invalid_key',
            statusCode: 403,
            requestId: req.requestId
          });
          res.status(403).json({ error: 'Invalid write key' });
          return;
        }
        res.status(500).json({ error: 'Unable to process vault key' });
        return;
      }

      resetFailedKeyAttempts(user.userId, req.ip);

      const existing = await store.getCredentialByDomain(vault.vaultId, normalizedDomain);
      if (existing) {
        res.status(409).json({
          error: 'A credential record for this domain already exists',
          existingId: existing.id,
          existingVersion: existing.version
        });
        return;
      }

      const recordId = crypto.randomUUID();
      const encrypted = encryptAndSignCredential({
        vault,
        signingPrivateKey,
        recordId,
        domain: normalizedDomain,
        loginUrl: normalizedLoginUrl,
        username: parsed.data.username.trim(),
        plaintextPassword: parsed.data.password,
        version: 1
      });

      try {
        const saved = await store.insertCredential({
          ...encrypted,
          updatedBy: user.userId
        });

        await store.appendAuditEvent({
          actorId: user.userId,
          actorEmail: user.email,
          action: 'credentials.create',
          targetIds: [saved.id],
          targetCount: 1,
          result: 'success',
          statusCode: 201,
          requestId: req.requestId
        });

        res.status(201).json({
          id: saved.id,
          domain: saved.domain,
          loginUrl: saved.loginUrl,
          username: saved.username,
          version: saved.version,
          keyVersion: saved.keyVersion,
          updatedAt: saved.updatedAt
        });
      } catch (err) {
        if (err instanceof ConflictError) {
          res.status(409).json({ error: err.message });
          return;
        }
        res.status(500).json({ error: 'Failed to save credential' });
      }
    }
  );

  // PATCH /api/credentials/:id (Editor, Admin)
  router.patch(
    '/:id',
    requireAuth,
    requireRole('editor', 'admin'),
    createRateLimitMiddleware(
      requestLimiter,
      (req) => `write:${req.user?.userId}:${req.ip}`,
      'Too many write requests'
    ),
    async (req, res) => {
      const user = req.user!;
      const limitCheck = checkFailedKeyLimit(user.userId, req.ip);
      if (limitCheck.blocked) {
        res.setHeader('Retry-After', String(limitCheck.retryAfterSec));
        res.status(429).json({
          error: 'Too many failed access key attempts; try again later'
        });
        return;
      }

      const parsed = updateCredentialSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid update payload' });
        return;
      }

      const existing = await store.getCredentialById(String(req.params.id));
      if (!existing) {
        res.status(404).json({ error: 'Credential record not found' });
        return;
      }

      if (existing.version !== parsed.data.expectedVersion) {
        res.status(409).json({
          error: 'Record version conflict; refresh and retry',
          currentVersion: existing.version
        });
        return;
      }

      const vault = await store.getVaultConfig();
      if (!vault) {
        res.status(503).json({ error: 'Vault is not initialized' });
        return;
      }

      let signingPrivateKey;
      try {
        signingPrivateKey = await unwrapWritePrivateKey(vault, parsed.data.writeKey);
      } catch (err) {
        if (err instanceof InvalidVaultKeyError) {
          recordFailedKeyAttempt(user.userId, req.ip);
          await store.appendAuditEvent({
            actorId: user.userId,
            actorEmail: user.email,
            action: 'credentials.update',
            targetIds: [existing.id],
            targetCount: 1,
            result: 'invalid_key',
            statusCode: 403,
            requestId: req.requestId
          });
          res.status(403).json({ error: 'Invalid write key' });
          return;
        }
        res.status(500).json({ error: 'Unable to process vault key' });
        return;
      }

      let nextDomain = existing.domain;
      let nextLoginUrl = existing.loginUrl;
      const nextUsername = parsed.data.username ? parsed.data.username.trim() : existing.username;

      try {
        if (parsed.data.domain !== undefined) {
          nextDomain = normalizeDomain(parsed.data.domain);
        }
        if (parsed.data.loginUrl !== undefined) {
          nextLoginUrl = normalizeOptionalLoginUrl(parsed.data.loginUrl);
        }
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Invalid domain or login URL'
        });
        return;
      }

      let plaintextPassword = parsed.data.newPassword;
      if (!plaintextPassword) {
        if (!parsed.data.readKey) {
          res.status(400).json({
            error:
              'Re-enter password or provide readKey so ciphertext can be re-bound to the new record version'
          });
          return;
        }
        try {
          const rsaPriv = await unwrapReadPrivateKey(vault, parsed.data.readKey);
          plaintextPassword = verifyAndDecryptCredential({
            vault,
            encryptionPrivateKey: rsaPriv,
            record: existing
          });
        } catch (err) {
          if (err instanceof InvalidVaultKeyError) {
            recordFailedKeyAttempt(user.userId, req.ip);
            res.status(403).json({ error: 'Invalid read key' });
            return;
          }
          res.status(500).json({ error: 'Unable to re-bind existing ciphertext' });
          return;
        }
      }

      resetFailedKeyAttempts(user.userId, req.ip);

      const nextVersion = existing.version + 1;
      const encrypted = encryptAndSignCredential({
        vault,
        signingPrivateKey,
        recordId: existing.id,
        domain: nextDomain,
        loginUrl: nextLoginUrl,
        username: nextUsername,
        plaintextPassword,
        version: nextVersion
      });

      try {
        const updated = await store.updateCredentialWithVersion(
          {
            ...encrypted,
            updatedBy: user.userId
          },
          parsed.data.expectedVersion
        );

        await store.appendAuditEvent({
          actorId: user.userId,
          actorEmail: user.email,
          action: 'credentials.update',
          targetIds: [updated.id],
          targetCount: 1,
          result: 'success',
          statusCode: 200,
          requestId: req.requestId
        });

        res.json({
          id: updated.id,
          domain: updated.domain,
          loginUrl: updated.loginUrl,
          username: updated.username,
          version: updated.version,
          keyVersion: updated.keyVersion,
          updatedAt: updated.updatedAt
        });
      } catch (err) {
        if (err instanceof ConflictError) {
          res.status(409).json({ error: err.message });
          return;
        }
        res.status(500).json({ error: 'Failed to update credential' });
      }
    }
  );

  return router;
}
