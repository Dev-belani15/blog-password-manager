import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { config } from '../config.js';
import type { UserProfile, UserRole, VaultStore } from '../db/types.js';

export const SESSION_COOKIE_NAME = 'bpm_session';

interface SessionPayload {
  userId: string;
  exp: number;
  supabaseToken?: string;
}

function signPayload(dataB64: string): string {
  return crypto
    .createHmac('sha256', config.sessionSecret)
    .update(dataB64)
    .digest('base64url');
}

export function createSessionCookieValue(
  userId: string,
  supabaseToken?: string,
  ttlMs = 8 * 60 * 60 * 1000
): string {
  const payload: SessionPayload = {
    userId,
    exp: Date.now() + ttlMs,
    ...(supabaseToken ? { supabaseToken } : {})
  };
  const dataB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = signPayload(dataB64);
  return `${dataB64}.${sig}`;
}

export function verifySessionCookieValue(token: string): SessionPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [dataB64, sig] = parts;
  if (!dataB64 || !sig) return null;

  const expected = signPayload(dataB64);
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  try {
    const parsed = JSON.parse(
      Buffer.from(dataB64, 'base64url').toString('utf8')
    ) as SessionPayload;
    if (!parsed.userId || typeof parsed.exp !== 'number' || parsed.exp < Date.now()) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function setSessionCookies(
  res: Response,
  sessionValue: string,
  csrfToken: string
): void {
  const cookieOpts = {
    httpOnly: true,
    secure: config.isProd,
    sameSite: 'strict' as const,
    path: '/',
    maxAge: 8 * 60 * 60 * 1000
  };
  res.cookie(SESSION_COOKIE_NAME, sessionValue, cookieOpts);
  res.cookie('bpm_csrf', csrfToken, {
    httpOnly: false,
    secure: config.isProd,
    sameSite: 'strict' as const,
    path: '/',
    maxAge: 8 * 60 * 60 * 1000
  });
}

export function clearSessionCookies(res: Response): void {
  res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
  res.clearCookie('bpm_csrf', { path: '/' });
}

export function createAuthMiddleware(store: VaultStore) {
  return async function requireAuth(
    req: Request,
    res: Response,
    next: NextFunction
  ): Promise<void> {
    try {
      let user: UserProfile | null = null;
      const cookieToken = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;

      if (cookieToken) {
        const session = verifySessionCookieValue(cookieToken);
        if (session) {
          if (store.mode === 'supabase' && session.supabaseToken) {
            user = await store.verifyAccessToken(session.supabaseToken);
          } else {
            const profile = await store.getProfileById(session.userId);
            if (profile && profile.active) {
              user = profile;
            }
          }
        }
      } else if (req.headers.authorization?.startsWith('Bearer ')) {
        const bearer = req.headers.authorization.slice(7).trim();
        if (store.mode === 'supabase') {
          user = await store.verifyAccessToken(bearer);
        }
      }

      if (!user || !user.active) {
        res.status(401).json({ error: 'Authentication required' });
        return;
      }

      req.user = user;
      next();
    } catch {
      res.status(401).json({ error: 'Authentication required' });
    }
  };
}

export function requireRole(...allowedRoles: UserRole[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }
    if (!allowedRoles.includes(req.user.role)) {
      res.status(403).json({ error: 'Insufficient permissions for this action' });
      return;
    }
    next();
  };
}
