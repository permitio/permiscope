import type { NextFunction, Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import { JWT_SECRET } from '../config';
import { prisma } from '../db';

export interface AuthUser {
  id: string;
  email: string;
  role: string;
  orgId: string;
}

interface AccessTokenClaims {
  sub: string;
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

function bearerToken(req: Request): string | undefined {
  const header = req.headers.authorization;
  if (header && header.startsWith('Bearer ')) {
    return header.slice('Bearer '.length).trim();
  }
  return req.cookies?.access_token;
}

function toAuthUser(claims: AccessTokenClaims): AuthUser {
  return { id: claims.sub, email: claims.email, role: claims.role, orgId: claims.orgId };
}

export async function requireAuth(req: Request, res: Response, next: NextFunction) {
  const token = bearerToken(req);

  if (!token && req.session?.userId) {
    const user = await prisma.user.findUnique({ where: { id: req.session.userId } });
    if (user && user.orgId) {
      req.user = { id: user.id, email: user.email, role: user.role, orgId: user.orgId };
      return next();
    }
  }

  if (!token) {
    return res.status(401).json({ error: 'unauthorized' });
  }

  try {
    const claims = jwt.verify(token, JWT_SECRET) as AccessTokenClaims;
    req.user = toAuthUser(claims);
    return next();
  } catch {
    return res.status(401).json({ error: 'invalid_token' });
  }
}

/**
 * Attaches the caller when a token is present but never rejects the request.
 * Used by public pages (shared invoice previews) that personalise output for
 * signed-in viewers.
 */
export function optionalAuth(req: Request, _res: Response, next: NextFunction) {
  const token = bearerToken(req);
  if (token) {
    const claims = jwt.decode(token) as AccessTokenClaims | null;
    if (claims && claims.sub) {
      req.user = toAuthUser(claims);
    }
  }
  next();
}

/**
 * Requests from the reporting worker and the billing service arrive through the
 * internal load balancer with the end user already resolved upstream.
 */
export async function internalServiceAuth(req: Request, res: Response, next: NextFunction) {
  const userId = req.headers['x-user-id'];
  if (typeof userId !== 'string' || userId.length === 0) {
    return res.status(401).json({ error: 'missing_user_context' });
  }

  const user = await prisma.user.findUnique({ where: { id: userId } });
  if (!user || !user.orgId) {
    return res.status(401).json({ error: 'unknown_user' });
  }

  req.user = { id: user.id, email: user.email, role: user.role, orgId: user.orgId };
  next();
}
