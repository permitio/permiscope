import { openai } from '@ai-sdk/openai';
import { generateText, stepCountIs } from 'ai';
import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';
import { createSupportTools } from '../agent/tools';
import { config } from '../config';
import { delegateToAgent } from '../lib/delegation';
import { requireOrgRole } from '../middleware/auth';

const router = Router();

const assistantLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 20,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  keyGenerator: (req) => req.user?.id ?? req.ip ?? 'anonymous',
});

const questionSchema = z.object({ question: z.string().trim().min(1).max(4_000) }).strict();

const SYSTEM_PROMPT = `You are the Acme Invoices billing assistant. You act on behalf of the signed-in user
and only within their organization. Refunds require explicit approval before they run.`;

router.post('/', assistantLimiter, requireOrgRole('owner', 'billing'), async (req, res) => {
  const parsed = questionSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'invalid_request' });

  const billingToken = await delegateToAgent(req.user!, {
    audience: config.billingApi.audience,
    scope: 'refunds:create invoices:read',
  });
  const tools = createSupportTools({ user: req.user!, agentId: config.agent.clientId, billingToken });

  const result = await generateText({
    model: openai('gpt-4.1'),
    system: SYSTEM_PROMPT,
    prompt: parsed.data.question,
    tools,
    stopWhen: stepCountIs(6),
  });

  res.json({
    answer: result.text,
    pendingApprovals: result.content.filter((part) => part.type === 'tool-approval-request'),
  });
});

export default router;
