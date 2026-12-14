import 'server-only';

import { jwtVerify, SignJWT } from 'jose';
import { cookies } from 'next/headers';
import { prisma } from './db';

export const SESSION_COOKIE = 'acme_session';
export const SESSION_ISSUER = 'acme-docs';
const SESSION_TTL_SECONDS = 60 * 60 * 8;

const sessionKey = new TextEncoder().encode(process.env.SESSION_SECRET);

export interface Session {
  user: {
    id: string;
    email: string;
    name: string | null;
    role: string;
    workspaceId: string;
  };
}

export async function createSessionToken(userId: string): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(userId)
    .setIssuer(SESSION_ISSUER)
    .setAudience(SESSION_ISSUER)
    .setIssuedAt()
    .setExpirationTime(`${SESSION_TTL_SECONDS}s`)
    .sign(sessionKey);
}

export function sessionCookieOptions() {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax' as const,
    path: '/',
    maxAge: SESSION_TTL_SECONDS,
  };
}

/** Returns the signed-in user for the current request, or null. */
export async function auth(): Promise<Session | null> {
  const token = cookies().get(SESSION_COOKIE)?.value;
  if (!token) return null;

  try {
    const { payload } = await jwtVerify(token, sessionKey, {
      issuer: SESSION_ISSUER,
      audience: SESSION_ISSUER,
      algorithms: ['HS256'],
    });
    if (!payload.sub) return null;

    const user = await prisma.user.findUnique({
      where: { id: payload.sub },
      select: { id: true, email: true, name: true, role: true, workspaceId: true },
    });
    return user ? { user } : null;
  } catch {
    return null;
  }
}

export async function requireSession(): Promise<Session> {
  const session = await auth();
  if (!session) {
    throw new Error('Unauthorized');
  }
  return session;
}
