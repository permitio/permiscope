import { Router } from 'express';
import { prisma } from '../db';

const router = Router();

const PUBLIC_USER_FIELDS = {
  id: true,
  email: true,
  name: true,
  role: true,
  orgId: true,
  createdAt: true,
} as const;

router.get('/me', async (req, res) => {
  const user = await prisma.user.findUnique({
    where: { id: req.user!.id },
    select: PUBLIC_USER_FIELDS,
  });
  res.json(user);
});

router.patch('/me', async (req, res) => {
  const user = await prisma.user.update({
    where: { id: req.user!.id },
    data: req.body,
    select: PUBLIC_USER_FIELDS,
  });
  res.json(user);
});

router.get('/', async (req, res) => {
  if (req.user!.role !== 'admin' && req.user!.role !== 'support') {
    return res.status(403).json({ error: 'forbidden' });
  }
  const users = await prisma.user.findMany({
    where: { orgId: req.user!.orgId },
    select: PUBLIC_USER_FIELDS,
    orderBy: { createdAt: 'asc' },
    take: 200,
  });
  res.json({ data: users });
});

export default router;
