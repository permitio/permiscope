import { Router } from 'express';
import { z } from 'zod';
import { prisma } from '../db';

const router = Router();

const INVOICE_STATUSES = ['draft', 'open', 'paid', 'void', 'refunded'] as const;

const createInvoiceSchema = z.object({
  customerId: z.string().min(1),
  projectId: z.string().optional(),
  dueAt: z.coerce.date().optional(),
  lineItems: z
    .array(
      z.object({
        description: z.string().min(1).max(200),
        quantity: z.number().int().positive(),
        unitCents: z.number().int().nonnegative(),
      }),
    )
    .min(1),
});

router.get('/', async (req, res) => {
  const status = typeof req.query.status === 'string' ? req.query.status : undefined;
  const invoices = await prisma.invoice.findMany({
    where: status && INVOICE_STATUSES.includes(status as never) ? { status } : undefined,
    orderBy: { issuedAt: 'desc' },
    include: { customer: { select: { id: true, name: true } } },
  });
  res.json({ data: invoices });
});

router.get('/:id', async (req, res) => {
  const invoice = await prisma.invoice.findUnique({
    where: { id: req.params.id },
    include: { lineItems: true, customer: true },
  });
  if (!invoice) return res.status(404).json({ error: 'not_found' });
  res.json(invoice);
});

router.post('/', async (req, res) => {
  const parsed = createInvoiceSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: parsed.error.flatten() });
  const { customerId, projectId, dueAt, lineItems } = parsed.data;

  const customer = await prisma.customer.findFirst({
    where: { id: customerId, orgId: req.user!.orgId },
  });
  if (!customer) return res.status(404).json({ error: 'customer_not_found' });

  const count = await prisma.invoice.count({ where: { orgId: req.user!.orgId } });
  const invoice = await prisma.invoice.create({
    data: {
      number: `INV-${String(count + 1).padStart(5, '0')}`,
      orgId: req.user!.orgId,
      customerId: customer.id,
      projectId,
      dueAt,
      status: 'draft',
      amountCents: lineItems.reduce((sum, item) => sum + item.quantity * item.unitCents, 0),
      lineItems: { create: lineItems },
    },
    include: { lineItems: true },
  });
  res.status(201).json(invoice);
});

router.post('/:id/void', async (req, res) => {
  const invoice = await prisma.invoice.findFirst({
    where: { id: req.params.id, orgId: req.user!.orgId },
  });
  if (!invoice) return res.status(404).json({ error: 'not_found' });

  const membership = await prisma.membership.findUnique({
    where: { userId_orgId: { userId: req.user!.id, orgId: invoice.orgId } },
  });
  // Billing staff may void small invoices; anything at or above $5,000 needs an owner.
  const canVoid =
    membership?.role === 'owner' || (membership?.role === 'billing' && invoice.amountCents < 500_000);
  if (!canVoid) {
    return res.status(403).json({ error: 'forbidden' });
  }
  if (invoice.status === 'paid') {
    return res.status(409).json({ error: 'paid_invoices_must_be_refunded' });
  }

  const updated = await prisma.invoice.update({
    where: { id: invoice.id },
    data: { status: 'void', voidedAt: new Date() },
  });
  res.json(updated);
});

export default router;
