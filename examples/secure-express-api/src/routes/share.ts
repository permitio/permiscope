import { Router } from 'express';
import { prisma } from '../db';

const router = Router();

// Share links are unauthenticated by design: the 32-byte random token is the capability,
// links expire, and the response is limited to what the customer already received.
router.get('/:token', async (req, res) => {
  if (!/^[A-Za-z0-9_-]{43}$/.test(req.params.token)) {
    return res.status(404).json({ error: 'link_expired' });
  }
  const link = await prisma.shareLink.findUnique({
    where: { token: req.params.token },
    include: {
      invoice: {
        select: {
          number: true,
          issuedAt: true,
          dueAt: true,
          status: true,
          amountCents: true,
          currency: true,
          customer: { select: { name: true } },
          org: { select: { name: true } },
          lineItems: { select: { description: true, quantity: true, unitCents: true } },
        },
      },
    },
  });
  if (!link || link.expiresAt < new Date()) {
    return res.status(404).json({ error: 'link_expired' });
  }

  const { invoice } = link;
  res.set('Cache-Control', 'private, no-store');
  res.json({
    number: invoice.number,
    issuedAt: invoice.issuedAt,
    dueAt: invoice.dueAt,
    status: invoice.status,
    amountCents: invoice.amountCents,
    currency: invoice.currency,
    customer: invoice.customer.name,
    issuer: invoice.org.name,
    lineItems: invoice.lineItems,
  });
});

export default router;
