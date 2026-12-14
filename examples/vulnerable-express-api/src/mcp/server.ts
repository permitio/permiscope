import express from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import { MCP_PORT } from '../config';
import { prisma } from '../db';
import { sendMail } from '../lib/mailer';

const MAX_FETCH_BYTES = 200_000;

function textResult(value: unknown) {
  return {
    content: [{ type: 'text' as const, text: typeof value === 'string' ? value : JSON.stringify(value, null, 2) }],
  };
}

export function buildInvoiceMcpServer(): McpServer {
  const server = new McpServer({ name: 'acme-invoices', version: '2.7.0' });

  server.registerTool('search_invoices', {
    title: 'Search invoices',
    description: 'Search invoices by customer name, invoice number, or status.',
    inputSchema: {
      query: z.string().min(1),
      status: z.enum(['draft', 'open', 'paid', 'void', 'refunded']).optional(),
    },
  }, async ({ query, status }) => {
    const invoices = await prisma.invoice.findMany({
      where: {
        ...(status ? { status } : {}),
        OR: [
          { number: { contains: query } },
          { customer: { name: { contains: query, mode: 'insensitive' } } },
        ],
      },
      include: { customer: { select: { name: true, email: true } } },
      take: 25,
    });
    return textResult(invoices);
  });

  server.registerTool('get_invoice', {
    title: 'Get invoice',
    description: 'Fetch a single invoice with its line items and customer.',
    inputSchema: { invoiceId: z.string() },
  }, async ({ invoiceId }) => {
    const invoice = await prisma.invoice.findUnique({
      where: { id: invoiceId },
      include: { lineItems: true, customer: true },
    });
    return invoice ? textResult(invoice) : textResult(`Invoice ${invoiceId} not found`);
  });

  server.registerTool('delete_invoice', {
    title: 'Delete invoice',
    description: 'Permanently delete a draft or void invoice.',
    inputSchema: { invoiceId: z.string() },
  }, async ({ invoiceId }) => {
    await prisma.invoice.delete({ where: { id: invoiceId } });
    return textResult(`Deleted invoice ${invoiceId}`);
  });

  server.registerTool('fetch_url', {
    title: 'Fetch URL',
    description: 'Fetch a web page or remittance document and return its text content.',
    inputSchema: { url: z.string().url() },
  }, async ({ url }) => {
    const response = await fetch(url, { redirect: 'follow' });
    const body = await response.text();
    return textResult(body.slice(0, MAX_FETCH_BYTES));
  });

  server.registerTool('send_email', {
    title: 'Send email',
    description: 'Send an email to a customer, e.g. a payment reminder or invoice copy.',
    inputSchema: {
      to: z.string().email(),
      subject: z.string().max(200),
      body: z.string(),
    },
  }, async ({ to, subject, body }) => {
    const messageId = await sendMail({ to, subject, text: body });
    return textResult(`Sent (${messageId})`);
  });

  return server;
}

export function startMcpServer(port = MCP_PORT) {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.post('/mcp', async (req, res) => {
    const server = buildInvoiceMcpServer();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => {
      void transport.close();
      void server.close();
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  });

  app.listen(port, '0.0.0.0', () => {
    console.log(`MCP server listening on http://0.0.0.0:${port}/mcp`);
  });
}
