import { Router } from 'express';
import { z } from 'zod';
import { prisma } from '../db';
import { auditLog } from '../lib/audit';

// Mounted behind requireAuth and requireRole('admin') in app.ts.
const router = Router();

const searchSchema = z.object({ q: z.string().max(100).optional() });
const roleChangeSchema = z.object({ role: z.enum(['member', 'support', 'admin']) }).strict();

router.get('/users', async (req, res) => {
  const parsed = searchSchema.safeParse(req.query);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_query' });
  const users = await prisma.user.findMany({
    where: parsed.data.q ? { email: { contains: parsed.data.q, mode: 'insensitive' } } : undefined,
    select: { id: true, email: true, name: true, role: true, orgId: true, createdAt: true },
    orderBy: { createdAt: 'desc' },
    take: 100,
  });
  res.json({ data: users });
});

router.post('/users/:id/role', async (req, res) => {
  const parsed = roleChangeSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_role' });
  if (req.params.id === req.user!.id) {
    return res.status(409).json({ error: 'cannot_change_own_role' });
  }

  const before = await prisma.user.findUnique({ where: { id: req.params.id }, select: { role: true } });
  if (!before) return res.status(404).json({ error: 'not_found' });

  const user = await prisma.user.update({
    where: { id: req.params.id },
    data: { role: parsed.data.role },
    select: { id: true, email: true, role: true },
  });
  await auditLog.record({
    actor: { userId: req.user!.id },
    action: 'user.role_change',
    resource: { type: 'user', id: user.id },
    outcome: 'success',
    metadata: { from: before.role, to: user.role },
  });
  res.json(user);
});

export default router;
