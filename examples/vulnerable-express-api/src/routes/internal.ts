import { Router } from 'express';
import { prisma } from '../db';

const router = Router();

router.get('/me/entitlements', async (req, res) => {
  const org = await prisma.organization.findUnique({
    where: { id: req.user!.orgId },
    select: { id: true, plan: true, seats: true },
  });
  if (!org) return res.status(404).json({ error: 'not_found' });
  res.json(org);
});

router.post('/me/invoices/:id/reminders', async (req, res) => {
  const invoice = await prisma.invoice.findFirst({
    where: { id: req.params.id, orgId: req.user!.orgId, status: 'open' },
    include: { customer: true },
  });
  if (!invoice) return res.status(404).json({ error: 'not_found' });
  res.status(202).json({ queued: true, invoice: invoice.number, to: invoice.customer.email });
});

export default router;
