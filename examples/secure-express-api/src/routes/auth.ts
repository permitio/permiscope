import type { Request } from 'express';
import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';
import { prisma } from '../db';
import { auditLog } from '../lib/audit';
import {
  hashPassword,
  validatePasswordStrength,
  verifyAgainstDummyHash,
  verifyPassword,
} from '../lib/passwords';
import { issueAccessToken } from '../lib/tokens';

const router = Router();

const credentialLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'too_many_attempts' },
});

const signupLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
});

const loginSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(1).max(256),
});

const signupSchema = z.object({
  email: z.string().email().max(254),
  password: z.string(),
  name: z.string().min(1).max(100),
  orgName: z.string().min(1).max(100),
});

const acceptInvitationSchema = z.object({
  name: z.string().min(1).max(100),
  password: z.string(),
});

function regenerateSession(req: Request): Promise<void> {
  return new Promise((resolve, reject) => {
    req.session.regenerate((err) => (err ? reject(err) : resolve()));
  });
}

function slugify(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

router.post('/login', credentialLimiter, async (req, res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_request' });
  const email = parsed.data.email.toLowerCase();

  const user = await prisma.user.findUnique({ where: { email } });
  const valid = user
    ? await verifyPassword(user.passwordHash, parsed.data.password)
    : await verifyAgainstDummyHash(parsed.data.password);

  if (!user || !valid || !user.orgId) {
    await auditLog.record({
      actor: { userId: user?.id },
      action: 'auth.login',
      outcome: 'denied',
      metadata: { ip: req.ip ?? null },
    });
    return res.status(401).json({ error: 'invalid_credentials' });
  }

  await regenerateSession(req);
  req.session.userId = user.id;

  await auditLog.record({
    actor: { userId: user.id },
    orgId: user.orgId,
    action: 'auth.login',
    outcome: 'success',
    metadata: { ip: req.ip ?? null },
  });

  res.json({
    accessToken: issueAccessToken({ id: user.id, email: user.email, role: user.role, orgId: user.orgId }),
    user: { id: user.id, email: user.email, name: user.name, orgId: user.orgId },
  });
});

router.post('/signup', signupLimiter, async (req, res) => {
  const parsed = signupSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_request' });
  const passwordError = validatePasswordStrength(parsed.data.password);
  if (passwordError) return res.status(400).json({ error: passwordError });

  const email = parsed.data.email.toLowerCase();
  const existing = await prisma.user.findUnique({ where: { email }, select: { id: true } });
  if (existing) return res.status(409).json({ error: 'email_taken' });

  const passwordHash = await hashPassword(parsed.data.password);
  const user = await prisma.$transaction(async (tx) => {
    const org = await tx.organization.create({
      data: { name: parsed.data.orgName, slug: `${slugify(parsed.data.orgName)}-${Date.now().toString(36)}` },
    });
    return tx.user.create({
      data: {
        email,
        name: parsed.data.name,
        passwordHash,
        orgId: org.id,
        memberships: { create: { orgId: org.id, role: 'owner' } },
      },
    });
  });

  await auditLog.record({ actor: { userId: user.id }, orgId: user.orgId ?? undefined, action: 'auth.signup', outcome: 'success' });
  res.status(201).json({ user: { id: user.id, email: user.email } });
});

router.post('/invitations/:token/accept', credentialLimiter, async (req, res) => {
  const parsed = acceptInvitationSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_request' });
  const passwordError = validatePasswordStrength(parsed.data.password);
  if (passwordError) return res.status(400).json({ error: passwordError });

  const invitation = await prisma.invitation.findUnique({ where: { token: req.params.token } });
  if (!invitation || invitation.acceptedAt || invitation.expiresAt < new Date()) {
    return res.status(404).json({ error: 'invitation_not_found' });
  }

  const passwordHash = await hashPassword(parsed.data.password);
  const user = await prisma.$transaction(async (tx) => {
    const created = await tx.user.create({
      data: { email: invitation.email, name: parsed.data.name, passwordHash, orgId: invitation.orgId },
    });
    await tx.membership.create({
      data: { userId: created.id, orgId: invitation.orgId, role: invitation.role },
    });
    await tx.invitation.update({ where: { token: invitation.token }, data: { acceptedAt: new Date() } });
    return created;
  });

  await auditLog.record({
    actor: { userId: user.id },
    orgId: invitation.orgId,
    action: 'membership.create',
    resource: { type: 'invitation', id: invitation.id },
    outcome: 'success',
    metadata: { role: invitation.role },
  });
  res.status(201).json({ user: { id: user.id, email: user.email } });
});

router.post('/logout', (req, res, next) => {
  const userId = req.session.userId;
  req.session.destroy((err) => {
    if (err) return next(err);
    res.clearCookie('__Host-acme.sid', { path: '/', secure: true, httpOnly: true, sameSite: 'lax' });
    if (userId) void auditLog.record({ actor: { userId }, action: 'auth.logout', outcome: 'success' });
    res.status(204).end();
  });
});

export default router;
