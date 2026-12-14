import { Router } from 'express';
import type { Membership } from '@prisma/client';
import { prisma } from '../db';
import { requireOrgMembership } from '../middleware/auth';

const router = Router();

router.get('/:orgId/projects', requireOrgMembership, async (req, res) => {
  const membership = res.locals.membership as Membership;
  const projects = await prisma.project.findMany({
    where: { orgId: membership.orgId, archived: false },
    orderBy: { name: 'asc' },
    take: 200,
  });
  res.json({ data: projects });
});

router.get('/:orgId/members', requireOrgMembership, async (req, res) => {
  const membership = res.locals.membership as Membership;
  const members = await prisma.membership.findMany({
    where: { orgId: membership.orgId },
    include: { user: { select: { id: true, name: true, email: true } } },
    orderBy: { createdAt: 'asc' },
    take: 500,
  });
  res.json({ data: members });
});

export default router;
