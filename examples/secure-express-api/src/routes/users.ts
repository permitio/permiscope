import { Router } from 'express';
import { z } from 'zod';
import { prisma } from '../db';
import { auditLog } from '../lib/audit';
import { requireOrgRole } from '../middleware/auth';

const router = Router();

const PUBLIC_USER_FIELDS = {
  id: true,
  email: true,
  name: true,
  orgId: true,
  createdAt: true,
} as const;

// Only these fields are user-editable; email changes go through a verification flow.
const updateProfileSchema = z
  .object({
    name: z.string().trim().min(1).max(100),
  })
  .strict();

router.get('/me', async (req, res) => {
  const user = await prisma.user.findUnique({
    where: { id: req.user!.id },
    select: PUBLIC_USER_FIELDS,
  });
  res.json(user);
});

router.patch('/me', async (req, res) => {
  const parsed = updateProfileSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_request' });

  const user = await prisma.user.update({
    where: { id: req.user!.id },
    data: { name: parsed.data.name },
    select: PUBLIC_USER_FIELDS,
  });
  await auditLog.record({
    actor: { userId: req.user!.id },
    orgId: req.user!.orgId,
    action: 'user.update_profile',
    resource: { type: 'user', id: req.user!.id },
    outcome: 'success',
  });
  res.json(user);
});

router.get('/', requireOrgRole('owner'), async (req, res) => {
  const users = await prisma.user.findMany({
    where: { memberships: { some: { orgId: req.user!.orgId } } },
    select: PUBLIC_USER_FIELDS,
    orderBy: { createdAt: 'asc' },
    take: 200,
  });
  res.json({ data: users });
});

export default router;
