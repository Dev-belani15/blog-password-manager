import { Router } from 'express';
import { z } from 'zod';
import { InvalidVaultKeyError, rewrapVaultAccessKeys } from '../crypto/vault.js';
import { ConflictError, type VaultStore } from '../db/types.js';
import { requireRole } from '../middleware/auth.js';

const inviteSchema = z.object({
  email: z.string().email(),
  role: z.enum(['reader', 'editor', 'admin']),
  password: z.string().min(8).optional()
});

const roleSchema = z.object({
  role: z.enum(['reader', 'editor', 'admin'])
});

const rotateSchema = z.object({
  currentReadKey: z.string().min(1),
  currentWriteKey: z.string().min(1)
});

export function createAdminRouter(
  store: VaultStore,
  requireAuth: ReturnType<typeof import('../middleware/auth.js').createAuthMiddleware>
): Router {
  const router = Router();

  router.use(requireAuth, requireRole('admin'));

  router.get('/users', async (_req, res) => {
    const users = await store.listUsers();
    res.json({ users });
  });

  router.post('/users', async (req, res) => {
    const parsed = inviteSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Valid email and role are required' });
      return;
    }

    try {
      const invited = await store.inviteUser(parsed.data);
      await store.appendAuditEvent({
        actorId: req.user!.userId,
        actorEmail: req.user!.email,
        action: 'admin.user.invite',
        targetIds: [invited.user.userId],
        targetCount: 1,
        result: 'success',
        statusCode: 201,
        requestId: req.requestId
      });
      res.status(201).json(invited);
    } catch (err) {
      if (err instanceof ConflictError) {
        res.status(409).json({ error: err.message });
        return;
      }
      res.status(500).json({ error: 'Failed to invite user' });
    }
  });

  router.patch('/users/:id/role', async (req, res) => {
    const parsed = roleSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Valid role is required' });
      return;
    }

    const updated = await store.updateUserRole(String(req.params.id), parsed.data.role);
    if (!updated) {
      res.status(404).json({ error: 'User not found' });
      return;
    }

    await store.appendAuditEvent({
      actorId: req.user!.userId,
      actorEmail: req.user!.email,
      action: 'admin.user.role',
      targetIds: [updated.userId],
      targetCount: 1,
      result: 'success',
      statusCode: 200,
      requestId: req.requestId
    });

    res.json({ user: updated });
  });

  router.post('/users/:id/disable', async (req, res) => {
    const targetId = String(req.params.id);
    if (targetId === req.user!.userId) {
      res.status(400).json({ error: 'Cannot disable your own active admin account' });
      return;
    }
    const updated = await store.setUserActive(targetId, false);
    if (!updated) {
      res.status(404).json({ error: 'User not found' });
      return;
    }

    await store.appendAuditEvent({
      actorId: req.user!.userId,
      actorEmail: req.user!.email,
      action: 'admin.user.disable',
      targetIds: [updated.userId],
      targetCount: 1,
      result: 'success',
      statusCode: 200,
      requestId: req.requestId
    });

    res.json({ user: updated });
  });

  router.post('/users/:id/enable', async (req, res) => {
    const updated = await store.setUserActive(String(req.params.id), true);
    if (!updated) {
      res.status(404).json({ error: 'User not found' });
      return;
    }

    await store.appendAuditEvent({
      actorId: req.user!.userId,
      actorEmail: req.user!.email,
      action: 'admin.user.enable',
      targetIds: [updated.userId],
      targetCount: 1,
      result: 'success',
      statusCode: 200,
      requestId: req.requestId
    });

    res.json({ user: updated });
  });

  router.get('/vault', async (_req, res) => {
    const vault = await store.getVaultConfig();
    if (!vault) {
      res.json({ initialized: false });
      return;
    }
    res.json({
      initialized: true,
      vaultId: vault.vaultId,
      keyVersion: vault.keyVersion,
      kdf: { n: vault.kdfN, r: vault.kdfR, p: vault.kdfP }
    });
  });

  router.post('/vault/rotate-keys', async (req, res) => {
    const parsed = rotateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Current readKey and writeKey are required' });
      return;
    }

    const vault = await store.getVaultConfig();
    if (!vault) {
      res.status(503).json({ error: 'Vault is not initialized' });
      return;
    }

    try {
      const rotated = await rewrapVaultAccessKeys({
        vault,
        currentReadKey: parsed.data.currentReadKey,
        currentWriteKey: parsed.data.currentWriteKey
      });
      await store.saveVaultConfig(rotated.updatedVault);

      await store.appendAuditEvent({
        actorId: req.user!.userId,
        actorEmail: req.user!.email,
        action: 'admin.vault.rotate_keys',
        targetIds: [vault.vaultId],
        targetCount: 1,
        result: 'success',
        statusCode: 200,
        requestId: req.requestId
      });

      res.json({
        vaultId: rotated.updatedVault.vaultId,
        keyVersion: rotated.updatedVault.keyVersion,
        newReadKey: rotated.newReadKey,
        newWriteKey: rotated.newWriteKey
      });
    } catch (err) {
      if (err instanceof InvalidVaultKeyError) {
        res.status(403).json({ error: 'Invalid current read or write key' });
        return;
      }
      res.status(500).json({ error: 'Failed to rotate vault access keys' });
    }
  });

  return router;
}
