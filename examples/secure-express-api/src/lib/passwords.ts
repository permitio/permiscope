import argon2 from 'argon2';

// OWASP Password Storage Cheat Sheet baseline for Argon2id.
const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
};

const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_LENGTH = 256;

export function validatePasswordStrength(password: unknown): string | null {
  if (typeof password !== 'string') return 'Password is required';
  if (password.length < MIN_PASSWORD_LENGTH) {
    return `Password must be at least ${MIN_PASSWORD_LENGTH} characters`;
  }
  if (password.length > MAX_PASSWORD_LENGTH) return 'Password is too long';
  return null;
}

export function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, ARGON2_OPTIONS);
}

export function verifyPassword(passwordHash: string, password: string): Promise<boolean> {
  return argon2.verify(passwordHash, password);
}

let dummyHash: Promise<string> | undefined;

/** Spends the same work as a real verification when the account does not exist. */
export async function verifyAgainstDummyHash(password: string): Promise<false> {
  dummyHash ??= argon2.hash('acme-invoices-placeholder-password', ARGON2_OPTIONS);
  await argon2.verify(await dummyHash, password);
  return false;
}
