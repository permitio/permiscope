import express, { Router } from 'express';
import type Stripe from 'stripe';
import { prisma } from '../db';

const router = Router();

router.post('/stripe', express.json(), async (req, res) => {
  const event = req.body as Stripe.Event;

  switch (event.type) {
    case 'invoice.paid': {
      const stripeInvoice = event.data.object as Stripe.Invoice;
      await prisma.invoice.updateMany({
        where: { stripeInvoiceId: stripeInvoice.id },
        data: { status: 'paid', paidAt: new Date() },
      });
      break;
    }
    case 'charge.refunded': {
      const charge = event.data.object as Stripe.Charge;
      if (typeof charge.payment_intent === 'string') {
        await prisma.invoice.updateMany({
          where: { stripePaymentIntentId: charge.payment_intent },
          data: { status: 'refunded' },
        });
      }
      break;
    }
    default:
      break;
  }

  res.json({ received: true });
});

export default router;
