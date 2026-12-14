import { Router } from 'express';
import { prisma } from '../db';

const router = Router();

router.get('/:token', async (req, res) => {
  const link = await prisma.shareLink.findUnique({
    where: { token: req.params.token },
    include: {
      invoice: {
        include: {
          lineItems: true,
          customer: { select: { name: true } },
          org: { select: { name: true } },
        },
      },
    },
  });
  if (!link || link.expiresAt < new Date()) {
    return res.status(404).json({ error: 'link_expired' });
  }

  const { invoice } = link;
  const viewer = req.user;
  res.json({
    invoice: {
      number: invoice.number,
      issuedAt: invoice.issuedAt,
      dueAt: invoice.dueAt,
      status: invoice.status,
      amountCents: invoice.amountCents,
      currency: invoice.currency,
      customer: invoice.customer.name,
      issuer: invoice.org.name,
      lineItems: invoice.lineItems.map(({ description, quantity, unitCents }) => ({
        description,
        quantity,
        unitCents,
      })),
    },
    viewer: viewer
      ? {
          email: viewer.email,
          canManage: viewer.role === 'admin' || viewer.orgId === invoice.orgId,
          manageUrl: viewer.orgId === invoice.orgId ? `/app/invoices/${invoice.id}` : null,
        }
      : null,
  });
});

export default router;
