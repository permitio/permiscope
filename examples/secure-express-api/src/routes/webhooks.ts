import express, { Router } from 'express';
import Stripe from 'stripe';
import { config } from '../config';
import { prisma } from '../db';
import { auditLog } from '../lib/audit';

const router = Router();
const stripe = new Stripe(config.stripe.secretKey, { apiVersion: '2024-06-20' });

router.post('/stripe', express.raw({ type: 'application/json', limit: '512kb' }), async (req, res) => {
  const signature = req.headers['stripe-signature'];
  if (typeof signature !== 'string') {
    return res.status(400).json({ error: 'missing_signature' });
  }

  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(req.body, signature, config.stripe.webhookSecret);
  } catch {
    return res.status(400).json({ error: 'invalid_signature' });
  }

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

  await auditLog.record({
    actor: { clientId: 'stripe' },
    action: `webhook.${event.type}`,
    resource: { type: 'stripe_event', id: event.id },
    outcome: 'success',
  });
  res.json({ received: true });
});

export default router;
