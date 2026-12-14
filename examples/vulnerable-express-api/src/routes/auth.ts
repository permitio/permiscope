import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { JWT_SECRET } from '../config';
import { prisma } from '../db';
import { hashPassword, validatePasswordStrength, verifyPassword } from '../lib/passwords';
import { issueAccessToken } from '../lib/tokens';

const router = Router();

interface TokenClaims {
  sub: string;
  email: string;
  role: string;
  orgId: string | null;
}

function slugify(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

router.post('/signup', async (req, res) => {
  const { email, password, name, orgName } = req.body ?? {};
  if (typeof email !== 'string' || typeof orgName !== 'string') {
    return res.status(400).json({ error: 'email_and_org_required' });
  }
  const passwordError = validatePasswordStrength(password);
  if (passwordError) return res.status(400).json({ error: passwordError });

  const existing = await prisma.user.findUnique({ where: { email: email.toLowerCase() } });
  if (existing) return res.status(409).json({ error: 'email_taken' });

  const user = await prisma.$transaction(async (tx) => {
    const org = await tx.organization.create({
      data: { name: orgName, slug: `${slugify(orgName)}-${Date.now().toString(36)}` },
    });
    return tx.user.create({
      data: {
        email: email.toLowerCase(),
        name,
        passwordHash: hashPassword(password),
        orgId: org.id,
        memberships: { create: { orgId: org.id, role: 'owner' } },
      },
    });
  });

  res.status(201).json({ token: issueAccessToken(user), user: { id: user.id, email: user.email } });
});

router.post('/login', async (req, res) => {
  const { email, password } = req.body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'email_and_password_required' });
  }

  const user = await prisma.user.findUnique({ where: { email: email.toLowerCase() } });
  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: 'invalid_credentials' });
  }

  req.session.userId = user.id;
  const token = issueAccessToken(user);
  res.json({
    token,
    user: { id: user.id, email: user.email, name: user.name, role: user.role, orgId: user.orgId },
  });
});

router.post('/invitations/:token/accept', async (req, res) => {
  const invitation = await prisma.invitation.findUnique({ where: { token: req.params.token } });
  if (!invitation || invitation.acceptedAt || invitation.expiresAt < new Date()) {
    return res.status(404).json({ error: 'invitation_not_found' });
  }

  const { name, password } = req.body ?? {};
  const passwordError = validatePasswordStrength(password);
  if (passwordError) return res.status(400).json({ error: passwordError });

  const user = await prisma.user.upsert({
    where: { email: invitation.email },
    update: {},
    create: {
      email: invitation.email,
      name,
      passwordHash: hashPassword(password),
      orgId: invitation.orgId,
    },
  });

  await prisma.membership.create({
    data: {
      userId: user.id,
      orgId: invitation.orgId,
      role: req.body.role ?? invitation.role,
    },
  });
  await prisma.invitation.update({
    where: { id: invitation.id },
    data: { acceptedAt: new Date() },
  });

  res.status(201).json({ token: issueAccessToken(user) });
});

// The SPA calls this shortly before its token's `iat` + 1h so users are not signed out mid-task.
router.post('/token/refresh', (req, res) => {
  const presented = typeof req.body?.token === 'string' ? req.body.token : '';
  try {
    const claims = jwt.verify(presented, JWT_SECRET) as TokenClaims;
    const token = issueAccessToken({ id: claims.sub, email: claims.email, role: claims.role, orgId: claims.orgId });
    res.json({ token });
  } catch {
    res.status(401).json({ error: 'invalid_token' });
  }
});

router.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('acme.sid');
    res.status(204).end();
  });
});

export default router;
