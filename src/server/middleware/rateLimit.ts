import type { NextFunction, Request, Response } from 'express';

interface Bucket {
  count: number;
  resetAt: number;
}

export class SlidingWindowLimiter {
  private buckets = new Map<string, Bucket>();

  constructor(
    private readonly maxAttempts: number,
    private readonly windowMs: number
  ) {}

  isBlocked(key: string): { blocked: boolean; retryAfterSec: number } {
    const now = Date.now();
    const bucket = this.buckets.get(key);
    if (!bucket) return { blocked: false, retryAfterSec: 0 };
    if (bucket.resetAt <= now) {
      this.buckets.delete(key);
      return { blocked: false, retryAfterSec: 0 };
    }
    if (bucket.count >= this.maxAttempts) {
      return {
        blocked: true,
        retryAfterSec: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000))
      };
    }
    return { blocked: false, retryAfterSec: 0 };
  }

  recordAttempt(key: string): { blocked: boolean; retryAfterSec: number } {
    const now = Date.now();
    const bucket = this.buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      this.buckets.set(key, { count: 1, resetAt: now + this.windowMs });
      return { blocked: this.maxAttempts <= 1, retryAfterSec: Math.ceil(this.windowMs / 1000) };
    }
    bucket.count += 1;
    if (bucket.count >= this.maxAttempts) {
      return {
        blocked: true,
        retryAfterSec: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000))
      };
    }
    return { blocked: false, retryAfterSec: 0 };
  }

  reset(key: string): void {
    this.buckets.delete(key);
  }
}

export function createRateLimitMiddleware(
  limiter: SlidingWindowLimiter,
  keyFn: (req: Request) => string,
  message = 'Too many requests, please try again later'
) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const key = keyFn(req);
    const check = limiter.isBlocked(key);
    if (check.blocked) {
      res.setHeader('Retry-After', String(check.retryAfterSec));
      res.status(429).json({ error: message });
      return;
    }
    limiter.recordAttempt(key);
    next();
  };
}
