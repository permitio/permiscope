import { openai } from '@ai-sdk/openai';
import { generateText, stepCountIs } from 'ai';
import { Router } from 'express';
import { supportTools } from '../agent/tools';

const router = Router();

const SYSTEM_PROMPT = `You are the Acme Invoices support assistant for internal support staff.
Answer billing questions, look up customers, issue refunds that staff request, and run reports.
Be concise. Amounts are in cents unless stated otherwise.`;

router.post('/', async (req, res) => {
  const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
  if (!question) return res.status(400).json({ error: 'question_required' });

  const result = await generateText({
    model: openai('gpt-4.1'),
    system: SYSTEM_PROMPT,
    prompt: question,
    tools: supportTools,
    stopWhen: stepCountIs(8),
  });

  res.json({
    answer: result.text,
    steps: result.steps.map((step) => step.toolCalls.map((call) => call.toolName)),
  });
});

export default router;
