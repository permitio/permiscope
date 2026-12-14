import { Router } from 'express';
import { z } from 'zod';
import { prisma } from '../db';
import { auditLog } from '../lib/audit';
import { authorize } from '../lib/permissions';
import { requireOrgRole } from '../middleware/auth';

const router = Router();

const listQuerySchema = z.object({
  status: z.enum(['draft', 'open', 'paid', 'void', 'refunded']).optional(),
  cursor: z.string().optional(),
  limit: z.coerce.number().int().min(1).max(100).default(25),
});

const createInvoiceSchema = z
  .object({
    customerId: z.string().min(1),
    projectId: z.string().optional(),
    dueAt: z.coerce.date().optional(),
    lineItems: z
      .array(
        z
          .object({
            description: z.string().min(1).max(200),
            quantity: z.number().int().positive(),
            unitCents: z.number().int().nonnegative(),
          })
          .strict(),
      )
      .min(1)
      .max(100),
  })
  .strict();

const exportSchema = z.object({ since: z.coerce.date() }).strict();

router.get('/', async (req, res) => {
  const query = listQuerySchema.safeParse(req.query);
  if (!query.success) return res.status(400).json({ error: 'invalid_query' });
  const { status, cursor, limit } = query.data;

  const invoices = await prisma.invoice.findMany({
    where: { orgId: req.user!.orgId, ...(status ? { status } : {}) },
    orderBy: { issuedAt: 'desc' },
    take: limit,
    ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
    select: {
      id: true,
      number: true,
      status: true,
      amountCents: true,
      currency: true,
      issuedAt: true,
      dueAt: true,
      customer: { select: { id: true, name: true } },
    },
  });
  res.json({ data: invoices, nextCursor: invoices.length === limit ? invoices[invoices.length - 1].id : null });
});

router.get('/:id', async (req, res) => {
  const invoice = await prisma.invoice.findFirst({
    where: { id: req.params.id, orgId: req.user!.orgId },
    include: { lineItems: true, customer: { select: { id: true, name: true, email: true } } },
  });
  if (!invoice) return res.status(404).json({ error: 'not_found' });

  const allowed = await authorize(req.user!, 'read', { type: 'invoice', id: invoice.id, orgId: invoice.orgId });
  if (!allowed) return res.status(403).json({ error: 'forbidden' });
  res.json(invoice);
});

router.post('/', requireOrgRole('owner', 'billing'), async (req, res) => {
  const parsed = createInvoiceSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.flatten() });
  const { customerId, projectId, dueAt, lineItems } = parsed.data;
  const orgId = req.user!.orgId;

  const customer = await prisma.customer.findFirst({ where: { id: customerId, orgId }, select: { id: true } });
  if (!customer) return res.status(404).json({ error: 'customer_not_found' });
  if (projectId) {
    const project = await prisma.project.findFirst({ where: { id: projectId, orgId }, select: { id: true } });
    if (!project) return res.status(404).json({ error: 'project_not_found' });
  }

  const count = await prisma.invoice.count({ where: { orgId } });
  const invoice = await prisma.invoice.create({
    data: {
      number: `INV-${String(count + 1).padStart(5, '0')}`,
      orgId,
      customerId: customer.id,
      projectId,
      dueAt,
      status: 'draft',
      amountCents: lineItems.reduce((sum, item) => sum + item.quantity * item.unitCents, 0),
      lineItems: { create: lineItems },
    },
    include: { lineItems: true },
  });

  await auditLog.record({
    actor: { userId: req.user!.id },
    orgId,
    action: 'invoice.create',
    resource: { type: 'invoice', id: invoice.id },
    outcome: 'success',
  });
  res.status(201).json(invoice);
});

router.post('/export', requireOrgRole('owner', 'billing'), async (req, res) => {
  const parsed = exportSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_request' });
  const orgId = req.user!.orgId;

  const invoices = await prisma.invoice.findMany({
    where: { orgId, status: { in: ['paid', 'refunded'] }, exportedAt: null, paidAt: { gte: parsed.data.since } },
    select: { id: true, number: true, amountCents: true, currency: true, paidAt: true, status: true },
    take: 5_000,
  });
  await prisma.invoice.updateMany({
    where: { orgId, id: { in: invoices.map((invoice) => invoice.id) } },
    data: { exportedAt: new Date() },
  });

  await auditLog.record({
    actor: { userId: req.user!.id },
    orgId,
    action: 'invoice.export',
    outcome: 'success',
    metadata: { count: invoices.length },
  });
  res.json({ exported: invoices.length, invoices });
});

router.post('/:id/void', requireOrgRole('owner', 'billing'), async (req, res) => {
  const orgId = req.user!.orgId;
  const invoice = await prisma.invoice.findFirst({ where: { id: req.params.id, orgId } });
  if (!invoice) return res.status(404).json({ error: 'not_found' });

  const allowed = await authorize(req.user!, 'void', { type: 'invoice', id: invoice.id, orgId: invoice.orgId });
  if (!allowed) return res.status(403).json({ error: 'forbidden' });
  if (invoice.status === 'paid') {
    return res.status(409).json({ error: 'paid_invoices_must_be_refunded' });
  }

  const updated = await prisma.invoice.update({
    where: { id: invoice.id, orgId },
    data: { status: 'void', voidedAt: new Date() },
  });

  await auditLog.record({
    actor: { userId: req.user!.id },
    orgId,
    action: 'invoice.void',
    resource: { type: 'invoice', id: invoice.id },
    outcome: 'success',
  });
  res.json(updated);
});

export default router;
