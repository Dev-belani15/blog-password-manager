import { Router } from 'express';
import { z } from 'zod';
import type { VaultStore } from '../db/types.js';
import {
  clearSessionCookies,
  createSessionCookieValue,
  setSessionCookies
} from '../middleware/auth.js';
import { generateCsrfToken } from '../middleware/csrf.js';
import { createRateLimitMiddleware, SlidingWindowLimiter } from '../middleware/rateLimit.js';

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1)
});

export function createAuthRouter(
  store: VaultStore,
  requireAuth: ReturnType<typeof import('../middleware/auth.js').createAuthMiddleware>
): Router {
  const router = Router();
  const loginLimiter = new SlidingWindowLimiter(15, 15 * 60 * 1000);

  router.post(
    '/login',
    createRateLimitMiddleware(
      loginLimiter,
      (req) => `login:${req.ip || 'unknown'}`,
      'Too many login attempts, please try again later'
    ),
    async (req, res) => {
      const parsed = loginSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Valid email and password are required' });
        return;
      }

      const result = await store.authenticateWithPassword(
        parsed.data.email,
        parsed.data.password
      );

      if (!result) {
        await store.appendAuditEvent({
          actorId: null,
          actorEmail: parsed.data.email.trim().toLowerCase(),
          action: 'auth.login',
          targetIds: [],
          targetCount: 0,
          result: 'failure',
          statusCode: 401,
          requestId: req.requestId
        });
        res.status(401).json({ error: 'Invalid credentials or account disabled' });
        return;
      }

      const sessionValue = createSessionCookieValue(
        result.user.userId,
        result.accessToken
      );
      const csrfToken = generateCsrfToken();
      setSessionCookies(res, sessionValue, csrfToken);

      await store.appendAuditEvent({
        actorId: result.user.userId,
        actorEmail: result.user.email,
        action: 'auth.login',
        targetIds: [result.user.userId],
        targetCount: 1,
        result: 'success',
        statusCode: 200,
        requestId: req.requestId
      });

      res.json({
        user: result.user,
        mode: store.mode
      });
    }
  );

  router.post('/logout', requireAuth, async (req, res) => {
    clearSessionCookies(res);
    if (req.user) {
      await store.appendAuditEvent({
        actorId: req.user.userId,
        actorEmail: req.user.email,
        action: 'auth.logout',
        targetIds: [req.user.userId],
        targetCount: 1,
        result: 'success',
        statusCode: 200,
        requestId: req.requestId
      });
    }
    res.json({ ok: true });
  });

  router.get('/me', requireAuth, async (req, res) => {
    const vault = await store.getVaultConfig();
    res.json({
      user: req.user,
      vaultInitialized: Boolean(vault),
      mode: store.mode
    });
  });

  return router;
}
