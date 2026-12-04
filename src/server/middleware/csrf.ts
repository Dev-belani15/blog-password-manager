import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export function generateCsrfToken(): string {
  return crypto.randomBytes(24).toString('base64url');
}

export function requireCsrf(req: Request, res: Response, next: NextFunction): void {
  if (SAFE_METHODS.has(req.method)) {
    next();
    return;
  }

  // If authenticated via Bearer token (non-cookie), CSRF cookie is not required
  if (req.headers.authorization?.startsWith('Bearer ') && !req.cookies?.bpm_session) {
    next();
    return;
  }

  const cookieToken = req.cookies?.bpm_csrf as string | undefined;
  const headerToken = req.headers['x-csrf-token'] as string | undefined;

  if (!cookieToken || !headerToken) {
    res.status(403).json({ error: 'Missing or invalid CSRF token' });
    return;
  }

  const a = Buffer.from(cookieToken, 'utf8');
  const b = Buffer.from(headerToken, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    res.status(403).json({ error: 'Missing or invalid CSRF token' });
    return;
  }

  next();
}
