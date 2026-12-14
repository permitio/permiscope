import jwt from 'jsonwebtoken';
import { JWT_SECRET } from '../config';

export interface TokenSubject {
  id: string;
  email: string;
  role: string;
  orgId: string | null;
}

export function issueAccessToken(user: TokenSubject): string {
  return jwt.sign(
    { sub: user.id, email: user.email, role: user.role, orgId: user.orgId },
    JWT_SECRET,
  );
}
