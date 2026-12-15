import 'server-only';

import { jwtVerify, SignJWT } from 'jose';
import { cookies } from 'next/headers';
import { prisma } from './db';
import { SESSION_COOKIE, SESSION_ISSUER, sessionKey } from './session-key';

export { SESSION_COOKIE } from './session-key';

const SESSION_TTL_SECONDS = 60 * 60 * 8;

export interface Session {
  user: {
    id: string;
    email: string;
    name: string | null;
    role: string;
    workspaceId: string;
  };
}

export async function createSessionToken(userId: string, tokenVersion: number): Promise<string> {
  return new SignJWT({ ver: tokenVersion })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(userId)
    .setIssuer(SESSION_ISSUER)
    .setAudience(SESSION_ISSUER)
    .setIssuedAt()
    .setExpirationTime(`${SESSION_TTL_SECONDS}s`)
    .sign(sessionKey());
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

/** Returns the signed-in user for the current request, or null. Call it in every handler and action. */
export async function auth(): Promise<Session | null> {
  const token = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!token) return null;

  const key = sessionKey();
  try {
    const { payload } = await jwtVerify(token, key, {
      issuer: SESSION_ISSUER,
      audience: SESSION_ISSUER,
      algorithms: ['HS256'],
    });
    if (!payload.sub) return null;

    const user = await prisma.user.findUnique({
      where: { id: payload.sub },
      select: { id: true, email: true, name: true, role: true, workspaceId: true, tokenVersion: true },
    });
    if (!user || user.tokenVersion !== payload.ver) return null;

    const { tokenVersion: _tokenVersion, ...profile } = user;
    return { user: profile };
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
