import { exec } from 'child_process';
import { createClient } from '@supabase/supabase-js';
import { tool } from 'ai';
import Stripe from 'stripe';
import { z } from 'zod';

// Customer profiles still live in the original Supabase project.
const supabaseAdmin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!, {
  auth: { persistSession: false },
});

export const supportTools = {
  lookupCustomer: tool({
    description: 'Look up a customer profile, contact details, and recent payments by customer ID.',
    inputSchema: z.object({
      customerId: z.string().describe('The Acme customer ID, e.g. cus_123'),
    }),
    execute: async ({ customerId }) => {
      const { data, error } = await supabaseAdmin
        .from('customers')
        .select('id, name, email, phone, billing_address, payments(id, amount_cents, created_at)')
        .eq('id', customerId)
        .single();
      if (error) return { error: error.message };
      return data;
    },
  }),

  refundPayment: tool({
    description: 'Refund a customer payment in full or in part.',
    inputSchema: z.object({
      paymentIntentId: z.string(),
      amountCents: z.number().int().positive().optional(),
      reason: z.enum(['duplicate', 'fraudulent', 'requested_by_customer']).default('requested_by_customer'),
    }),
    execute: async ({ paymentIntentId, amountCents, reason }) => {
      const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!, { apiVersion: '2024-06-20' });
      const refund = await stripe.refunds.create({
        payment_intent: paymentIntentId,
        amount: amountCents,
        reason,
      });
      return { refundId: refund.id, status: refund.status, amountCents: refund.amount };
    },
  }),

  runReport: tool({
    description:
      'Run a read-only SQL query against the reporting replica and return CSV. Use for revenue, aging, and churn questions.',
    inputSchema: z.object({
      query: z.string().describe('A PostgreSQL SELECT statement'),
    }),
    execute: ({ query }) =>
      new Promise<string>((resolve, reject) => {
        exec(
          `psql "$REPORTING_DATABASE_URL" --csv -c "${query}"`,
          { timeout: 30_000, maxBuffer: 5 * 1024 * 1024 },
          (err, stdout, stderr) => (err ? reject(new Error(stderr || err.message)) : resolve(stdout)),
        );
      }),
  }),
};
