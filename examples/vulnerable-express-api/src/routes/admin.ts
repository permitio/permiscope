import { Router } from 'express';
import { prisma } from '../db';

const router = Router();

const PLATFORM_ROLES = ['member', 'support', 'admin'];

router.get('/users', async (req, res) => {
  const search = typeof req.query.q === 'string' ? req.query.q : '';
  const users = await prisma.user.findMany({
    where: search ? { email: { contains: search, mode: 'insensitive' } } : undefined,
    select: { id: true, email: true, name: true, role: true, orgId: true, createdAt: true },
    orderBy: { createdAt: 'desc' },
    take: 100,
  });
  res.json({ data: users });
});

router.post('/users/:id/role', async (req, res) => {
  const { role } = req.body ?? {};
  if (!PLATFORM_ROLES.includes(role)) {
    return res.status(400).json({ error: 'invalid_role' });
  }
  const user = await prisma.user.update({
    where: { id: req.params.id },
    data: { role },
    select: { id: true, email: true, role: true },
  });
  res.json(user);
});

export default router;
