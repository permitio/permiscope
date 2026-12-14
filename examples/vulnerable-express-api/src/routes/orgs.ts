import { NextFunction, Request, Response, Router } from 'express';
import { prisma } from '../db';

const router = Router();

async function requireMembership(req: Request, res: Response, next: NextFunction) {
  const membership = await prisma.membership.findUnique({
    where: { userId_orgId: { userId: req.user!.id, orgId: req.params.orgId } },
  });
  if (!membership) return res.status(404).json({ error: 'not_found' });
  res.locals.membership = membership;
  next();
}

router.get('/:orgId/projects', async (req, res) => {
  const projects = await prisma.project.findMany({
    where: { orgId: req.params.orgId, archived: false },
    orderBy: { name: 'asc' },
  });
  res.json({ data: projects });
});

router.get('/:orgId/members', requireMembership, async (req, res) => {
  const members = await prisma.membership.findMany({
    where: { orgId: req.params.orgId },
    include: { user: { select: { id: true, name: true, email: true } } },
    orderBy: { createdAt: 'asc' },
  });
  res.json({ data: members });
});

router.delete('/:orgId/members/:userId', requireMembership, async (req, res) => {
  if (res.locals.membership.role !== 'owner') {
    return res.status(403).json({ error: 'forbidden' });
  }
  await prisma.membership.delete({
    where: { userId_orgId: { userId: req.params.userId, orgId: req.params.orgId } },
  });
  res.status(204).end();
});

export default router;
