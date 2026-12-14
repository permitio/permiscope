import { Router } from 'express';
import { prisma } from '../db';
import { auditLog } from '../lib/audit';
import { authorize, filterAuthorized } from '../lib/permissions';
import { requireOrgRole } from '../middleware/auth';

const router = Router();

router.get('/', async (req, res) => {
  const projects = await prisma.project.findMany({
    where: { orgId: req.user!.orgId, archived: false },
    orderBy: { createdAt: 'desc' },
    take: 100,
  });
  const visible = await filterAuthorized(
    req.user!,
    'read',
    projects.map((project) => ({ ...project, type: 'project' as const })),
  );
  res.json({ data: visible.map(({ type: _type, ...project }) => project) });
});

router.get('/:id', async (req, res) => {
  const project = await prisma.project.findFirst({
    where: { id: req.params.id, orgId: req.user!.orgId },
    include: { invoices: { orderBy: { issuedAt: 'desc' }, take: 20 } },
  });
  if (!project) return res.status(404).json({ error: 'not_found' });

  const allowed = await authorize(req.user!, 'read', { type: 'project', id: project.id, orgId: project.orgId });
  if (!allowed) return res.status(403).json({ error: 'forbidden' });
  res.json(project);
});

router.delete('/:id', requireOrgRole('owner'), async (req, res) => {
  const orgId = req.user!.orgId;
  const project = await prisma.project.findFirst({ where: { id: req.params.id, orgId }, select: { id: true } });
  if (!project) return res.status(404).json({ error: 'not_found' });

  const allowed = await authorize(req.user!, 'archive', { type: 'project', id: project.id, orgId });
  if (!allowed) return res.status(403).json({ error: 'forbidden' });

  await prisma.project.update({ where: { id: project.id, orgId }, data: { archived: true } });
  await auditLog.record({
    actor: { userId: req.user!.id },
    orgId,
    action: 'project.archive',
    resource: { type: 'project', id: project.id },
    outcome: 'success',
  });
  res.status(204).end();
});

export default router;
