import jwt from 'jsonwebtoken';
import { config } from '../config';

export interface AccessTokenClaims {
  sub: string;
  email: string;
  role: string;
  orgId: string;
}

export interface TokenSubject {
  id: string;
  email: string;
  role: string;
  orgId: string;
}

export function issueAccessToken(
  user: TokenSubject,
  options: { audience?: string; expiresIn?: jwt.SignOptions['expiresIn'] } = {},
): string {
  return jwt.sign({ email: user.email, role: user.role, orgId: user.orgId }, config.jwt.secret, {
    algorithm: 'HS256',
    subject: user.id,
    issuer: config.jwt.issuer,
    audience: options.audience ?? config.jwt.audience,
    expiresIn: options.expiresIn ?? config.jwt.accessTokenTtl,
  });
}

export function verifyAccessToken(token: string): AccessTokenClaims {
  const claims = jwt.verify(token, config.jwt.secret, {
    algorithms: ['HS256'],
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
  });
  if (typeof claims === 'string' || !claims.sub || typeof claims.orgId !== 'string') {
    throw new jwt.JsonWebTokenError('unexpected token claims');
  }
  return claims as AccessTokenClaims;
}
