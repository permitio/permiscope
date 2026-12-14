import { tool } from 'ai';
import { z } from 'zod';
import { config } from '../config';
import { prisma } from '../db';
import { auditLog } from '../lib/audit';
import type { DelegatedToken } from '../lib/delegation';
import { authorize } from '../lib/permissions';
import type { AuthUser } from '../middleware/auth';

export interface AgentContext {
  user: AuthUser;
  agentId: string;
  billingToken: DelegatedToken;
}

function monthsAgo(months: number): Date {
  const date = new Date();
  date.setMonth(date.getMonth() - months);
  return date;
}

/** Fixed, parameterised reports. The model picks a report; it never writes queries. */
const REPORTS = {
  revenue_by_currency: (orgId: string, months: number) =>
    prisma.invoice.groupBy({
      by: ['currency'],
      where: { orgId, status: 'paid', paidAt: { gte: monthsAgo(months) } },
      _sum: { amountCents: true },
      _count: { _all: true },
    }),
  overdue: (orgId: string) =>
    prisma.invoice.findMany({
      where: { orgId, status: 'open', dueAt: { lt: new Date() } },
      select: { id: true, number: true, amountCents: true, currency: true, dueAt: true },
      orderBy: { dueAt: 'asc' },
      take: 100,
    }),
  top_customers: (orgId: string, months: number) =>
    prisma.invoice.groupBy({
      by: ['customerId'],
      where: { orgId, status: 'paid', paidAt: { gte: monthsAgo(months) } },
      _sum: { amountCents: true },
      orderBy: { _sum: { amountCents: 'desc' } },
      take: 10,
    }),
} as const;

/** Tools are built per request so every call runs as the signed-in user, never as the platform. */
export function createSupportTools(ctx: AgentContext) {
  const actor = { userId: ctx.user.id, agentId: ctx.agentId };

  return {
    lookupCustomer: tool({
      description: 'Look up a customer in your organization by customer ID.',
      inputSchema: z.object({ customerId: z.string() }),
      execute: async ({ customerId }) => {
        const customer = await prisma.customer.findFirst({
          where: { id: customerId, orgId: ctx.user.orgId },
          select: { id: true, name: true, email: true },
        });
        if (!customer) return { error: 'not_found' };
        const allowed = await authorize(ctx.user, 'read', { type: 'customer', id: customer.id, orgId: ctx.user.orgId });
        return allowed ? customer : { error: 'forbidden' };
      },
    }),

    refundPayment: tool({
      description: 'Refund a paid invoice in full or in part. A staff member must approve each refund.',
      inputSchema: z.object({
        invoiceId: z.string(),
        amountCents: z.number().int().positive().optional(),
        reason: z.enum(['duplicate', 'fraudulent', 'requested_by_customer']).default('requested_by_customer'),
      }),
      needsApproval: true,
      execute: async ({ invoiceId, amountCents, reason }) => {
        const invoice = await prisma.invoice.findFirst({
          where: { id: invoiceId, orgId: ctx.user.orgId, status: 'paid' },
          select: { id: true, orgId: true, amountCents: true, stripePaymentIntentId: true },
        });
        if (!invoice || !invoice.stripePaymentIntentId) return { error: 'not_found' };
        if (amountCents && amountCents > invoice.amountCents) return { error: 'amount_exceeds_invoice' };

        const allowed = await authorize(ctx.user, 'refund', { type: 'invoice', id: invoice.id, orgId: invoice.orgId });
        if (!allowed) {
          await auditLog.record({ actor, orgId: invoice.orgId, action: 'invoice.refund', resource: { type: 'invoice', id: invoice.id }, outcome: 'denied' });
          return { error: 'forbidden' };
        }

        const response = await fetch(`${config.billingApi.url}/v1/refunds`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${ctx.billingToken.accessToken}`,
            'Content-Type': 'application/json',
            'Idempotency-Key': `refund:${invoice.id}:${amountCents ?? 'full'}`,
          },
          body: JSON.stringify({ paymentIntentId: invoice.stripePaymentIntentId, amountCents, reason }),
        });
        const outcome = response.ok ? 'success' : 'error';
        await auditLog.record({
          actor,
          orgId: invoice.orgId,
          action: 'invoice.refund',
          resource: { type: 'invoice', id: invoice.id },
          outcome,
          metadata: { amountCents: amountCents ?? invoice.amountCents, status: response.status },
        });
        return response.ok ? await response.json() : { error: 'refund_failed', status: response.status };
      },
    }),

    runReport: tool({
      description: 'Run a predefined finance report for your organization.',
      inputSchema: z.object({
        report: z.enum(['revenue_by_currency', 'overdue', 'top_customers']),
        months: z.number().int().min(1).max(24).default(6),
      }),
      execute: async ({ report, months }) => {
        const rows = await REPORTS[report](ctx.user.orgId, months);
        await auditLog.record({ actor, orgId: ctx.user.orgId, action: 'report.run', outcome: 'success', metadata: { report } });
        return rows;
      },
    }),
  };
}
