import type { UserProfile } from '../db/types.js';

declare global {
  namespace Express {
    interface Request {
      user?: UserProfile;
      requestId: string;
    }
  }
}
