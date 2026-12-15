import type { NextFunction, Request, Response } from 'express';
import { prisma } from '../db';
import { auditLog } from '../lib/audit';
import { verifyAccessToken } from '../lib/tokens';

export interface AuthUser {
  id: string;
  email: string;
  role: string;
  orgId: string;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: AuthUser;
    }
  }
}

declare module 'express-session' {
  interface SessionData {
    userId?: string;
  }
}

export async function requireAuth(req: Request, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  if (header && header.startsWith('Bearer ')) {
    try {
      const claims = verifyAccessToken(header.slice('Bearer '.length).trim());
      req.user = { id: claims.sub, email: claims.email, role: claims.role, orgId: claims.orgId };
      return next();
    } catch {
      return res.status(401).json({ error: 'invalid_token' });
    }
  }

  if (req.session?.userId) {
    const user = await prisma.user.findUnique({
      where: { id: req.session.userId },
      select: { id: true, email: true, role: true, orgId: true },
    });
    if (user && user.orgId) {
      req.user = { id: user.id, email: user.email, role: user.role, orgId: user.orgId };
      return next();
    }
  }

  return res.status(401).json({ error: 'unauthorized' });
}

function deny(req: Request, res: Response, reason: string) {
  void auditLog.record({
    actor: { userId: req.user?.id },
    orgId: req.user?.orgId,
    action: 'authz.denied',
    resource: { type: 'route', id: `${req.method} ${req.baseUrl}${req.route?.path ?? ''}` },
    outcome: 'denied',
    metadata: { reason },
  });
  return res.status(403).json({ error: 'forbidden' });
}

/** Platform roles (staff tooling). */
export function requireRole(...roles: string[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!req.user) return res.status(401).json({ error: 'unauthorized' });
    if (!roles.includes(req.user.role)) return deny(req, res, 'platform_role');
    next();
  };
}

/** Organization roles for the caller's current organization. */
export function requireOrgRole(...roles: string[]) {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (!req.user) return res.status(401).json({ error: 'unauthorized' });
    const membership = await prisma.membership.findUnique({
      where: { userId_orgId: { userId: req.user.id, orgId: req.user.orgId } },
    });
    if (!membership || !roles.includes(membership.role)) return deny(req, res, 'org_role');
    res.locals.membership = membership;
    next();
  };
}

/** For routes that take an :orgId parameter: the caller must be a member of that organization. */
export async function requireOrgMembership(
  req: Request<{ orgId: string }>,
  res: Response,
  next: NextFunction,
) {
  if (!req.user) return res.status(401).json({ error: 'unauthorized' });
  const membership = await prisma.membership.findUnique({
    where: { userId_orgId: { userId: req.user.id, orgId: req.params.orgId } },
  });
  if (!membership) return deny(req, res, 'not_a_member');
  res.locals.membership = membership;
  next();
}
