export const SESSION_COOKIE = 'acme_session';
export const SESSION_ISSUER = 'acme-docs';

/** HS256 key for session tokens; shared by middleware (edge) and server code, so it must not import Prisma. */
export function sessionKey(): Uint8Array {
  const secret = process.env.SESSION_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error('SESSION_SECRET must be set to at least 32 random characters');
  }
  return new TextEncoder().encode(secret);
}
