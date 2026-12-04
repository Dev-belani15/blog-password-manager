import { Router } from 'express';
import type { VaultStore } from '../db/types.js';
import { requireRole } from '../middleware/auth.js';

export function createAuditRouter(
  store: VaultStore,
  requireAuth: ReturnType<typeof import('../middleware/auth.js').createAuthMiddleware>
): Router {
  const router = Router();

  router.get('/', requireAuth, requireRole('admin'), async (req, res) => {
    const page = Math.max(1, Number(req.query.page ?? 1) || 1);
    const pageSize = Math.min(100, Math.max(1, Number(req.query.pageSize ?? 25) || 25));
    const action = typeof req.query.action === 'string' && req.query.action.trim()
      ? req.query.action.trim()
      : undefined;

    const result = await store.listAuditEvents({ page, pageSize, action });
    res.json({
      items: result.items,
      total: result.total,
      page,
      pageSize
    });
  });

  return router;
}
