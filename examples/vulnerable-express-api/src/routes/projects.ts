import { Router } from 'express';
import { prisma } from '../db';
import { canAccessProject } from '../lib/permissions';

const router = Router();

router.get('/', async (req, res) => {
  const projects = await prisma.project.findMany({
    where: { orgId: req.user!.orgId, archived: false },
    orderBy: { createdAt: 'desc' },
    take: 100,
  });
  const visible = await Promise.all(projects.map((p) => canAccessProject(req.user!, p.id)));
  res.json({ data: projects.filter((_, index) => visible[index]) });
});

router.get('/:id', async (req, res) => {
  const allowed = await canAccessProject(req.user!, req.params.id);
  if (!allowed) return res.status(403).json({ error: 'forbidden' });

  const project = await prisma.project.findUnique({
    where: { id: req.params.id },
    include: { invoices: { orderBy: { issuedAt: 'desc' }, take: 20 } },
  });
  if (!project) return res.status(404).json({ error: 'not_found' });
  res.json(project);
});

router.patch('/:id', async (req, res) => {
  if (req.user!.role !== 'admin' && req.user!.role !== 'support') {
    return res.status(403).json({ error: 'forbidden' });
  }
  const { name } = req.body ?? {};
  if (typeof name !== 'string' || !name.trim()) {
    return res.status(400).json({ error: 'name_required' });
  }
  const project = await prisma.project.update({
    where: { id: req.params.id },
    data: { name: name.trim() },
  });
  res.json(project);
});

router.delete('/:id', async (req, res) => {
  if (req.user!.role !== 'admin') {
    return res.status(403).json({ error: 'forbidden' });
  }
  await prisma.project.update({
    where: { id: req.params.id },
    data: { archived: true },
  });
  res.status(204).end();
});

export default router;
