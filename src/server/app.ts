import fs from 'node:fs';
import path from 'node:path';
import cookieParser from 'cookie-parser';
import express, { type NextFunction, type Request, type Response } from 'express';
import { config } from './config.js';
import type { VaultStore } from './db/types.js';
import { createAuthMiddleware } from './middleware/auth.js';
import { requireCsrf } from './middleware/csrf.js';
import { attachRequestId, noStore, securityHeaders } from './middleware/security.js';
import { createAdminRouter } from './routes/admin.js';
import { createAuditRouter } from './routes/audit.js';
import { createAuthRouter } from './routes/auth.js';
import { createCredentialsRouter } from './routes/credentials.js';

export function createApp(store: VaultStore) {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  app.use(securityHeaders);
  app.use(attachRequestId);
  app.use(cookieParser());
  app.use(express.json({ limit: '128kb' }));

  // Origin allowlist check for API mutations in non-test environments
  app.use('/api', (req, res, next) => {
    const origin = req.headers.origin;
    if (
      origin &&
      config.nodeEnv !== 'test' &&
      origin !== config.appOrigin &&
      origin !== `http://localhost:${config.port}`
    ) {
      res.status(403).json({ error: 'Origin not allowed' });
      return;
    }
    next();
  });

  app.use('/api', noStore);

  const requireAuth = createAuthMiddleware(store);

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, mode: store.mode });
  });

  // Auth routes (/login does not require prior CSRF; /logout does)
  app.use('/api/auth/logout', requireCsrf);
  app.use('/api/auth', createAuthRouter(store, requireAuth));

  // Protected API routes with CSRF check
  app.use('/api/credentials', requireCsrf, createCredentialsRouter(store, requireAuth));
  app.use('/api/audit', requireCsrf, createAuditRouter(store, requireAuth));
  app.use('/api/admin', requireCsrf, createAdminRouter(store, requireAuth));

  // Serve built React frontend if present
  const clientDist = path.resolve(process.cwd(), 'dist/client');
  if (fs.existsSync(clientDist)) {
    app.use(express.static(clientDist));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api')) {
        next();
        return;
      }
      res.sendFile(path.join(clientDist, 'index.html'));
    });
  }

  // Generic error handler — never expose secrets or stack traces
  app.use((_err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    res.status(500).json({ error: 'Internal server error' });
  });

  return app;
}
