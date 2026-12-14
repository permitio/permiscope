import express, { type NextFunction, type Request, type Response } from 'express';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { InsufficientScopeError, InvalidTokenError } from '@modelcontextprotocol/sdk/server/auth/errors.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import type { OAuthTokenVerifier } from '@modelcontextprotocol/sdk/server/auth/provider.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import { config } from '../config';
import { prisma } from '../db';
import { auditLog } from '../lib/audit';
import { authorize } from '../lib/permissions';
import type { AuthUser } from '../middleware/auth';

const jwks = createRemoteJWKSet(new URL(config.mcp.jwksUrl));

const verifier: OAuthTokenVerifier = {
  async verifyAccessToken(token: string): Promise<AuthInfo> {
    try {
      const { payload } = await jwtVerify(token, jwks, {
        issuer: config.authServerUrl,
        audience: config.mcp.resourceUrl,
        algorithms: ['RS256', 'ES256'],
        typ: 'at+jwt',
      });
      return {
        token,
        clientId: String(payload.client_id ?? ''),
        scopes: typeof payload.scope === 'string' ? payload.scope.split(' ') : [],
        expiresAt: payload.exp,
        resource: new URL(config.mcp.resourceUrl),
        extra: { sub: payload.sub },
      };
    } catch {
      throw new InvalidTokenError('Invalid access token');
    }
  },
};

function requireScope(authInfo: AuthInfo | undefined, scope: string): void {
  if (!authInfo || !authInfo.scopes.includes(scope)) {
    throw new InsufficientScopeError(`This tool requires the ${scope} scope`);
  }
}

async function userFromAuthInfo(authInfo: AuthInfo | undefined): Promise<AuthUser> {
  const subject = authInfo?.extra?.sub;
  if (typeof subject !== 'string') throw new InvalidTokenError('Token has no subject');
  const user = await prisma.user.findUnique({
    where: { id: subject },
    select: { id: true, email: true, role: true, orgId: true },
  });
  if (!user || !user.orgId) throw new InvalidTokenError('Unknown user');
  return { id: user.id, email: user.email, role: user.role, orgId: user.orgId };
}

function textResult(value: unknown) {
  return { content: [{ type: 'text' as const, text: JSON.stringify(value, null, 2) }] };
}

export function buildInvoiceMcpServer(): McpServer {
  const server = new McpServer({ name: 'acme-invoices', version: '3.0.0' });

  /** Asks the human in the MCP client to confirm before a destructive action runs. */
  async function requireUserApproval(message: string): Promise<boolean> {
    const answer = await server.server.elicitInput({
      message,
      requestedSchema: {
        type: 'object',
        properties: { confirm: { type: 'boolean', title: 'Approve this action' } },
        required: ['confirm'],
      },
    });
    return answer.action === 'accept' && answer.content?.confirm === true;
  }

  server.registerTool('search_invoices', {
    title: 'Search invoices',
    description: 'Search invoices in your organization by number or customer name.',
    inputSchema: {
      query: z.string().min(1).max(100),
      status: z.enum(['draft', 'open', 'paid', 'void', 'refunded']).optional(),
    },
  }, async ({ query, status }, extra) => {
    requireScope(extra.authInfo, 'invoices:read');
    const user = await userFromAuthInfo(extra.authInfo);
    const invoices = await prisma.invoice.findMany({
      where: {
        orgId: user.orgId,
        ...(status ? { status } : {}),
        OR: [
          { number: { contains: query } },
          { customer: { name: { contains: query, mode: 'insensitive' } } },
        ],
      },
      select: { id: true, number: true, status: true, amountCents: true, currency: true },
      take: 25,
    });
    return textResult(invoices);
  });

  server.registerTool('get_invoice', {
    title: 'Get invoice',
    description: 'Fetch one of your organization\'s invoices with its line items.',
    inputSchema: { invoiceId: z.string() },
  }, async ({ invoiceId }, extra) => {
    requireScope(extra.authInfo, 'invoices:read');
    const user = await userFromAuthInfo(extra.authInfo);
    const invoice = await prisma.invoice.findFirst({
      where: { id: invoiceId, orgId: user.orgId },
      include: { lineItems: true },
    });
    if (!invoice) return textResult({ error: 'not_found' });
    const allowed = await authorize(user, 'read', { type: 'invoice', id: invoice.id, orgId: invoice.orgId });
    return allowed ? textResult(invoice) : textResult({ error: 'forbidden' });
  });

  server.registerTool('void_invoice', {
    title: 'Void invoice',
    description: 'Void an unpaid invoice. The user is asked to confirm first.',
    inputSchema: { invoiceId: z.string() },
    annotations: { destructiveHint: true, idempotentHint: true },
  }, async ({ invoiceId }, extra) => {
    requireScope(extra.authInfo, 'invoices:write');
    const user = await userFromAuthInfo(extra.authInfo);
    const invoice = await prisma.invoice.findFirst({ where: { id: invoiceId, orgId: user.orgId } });
    if (!invoice || invoice.status === 'paid') return textResult({ error: 'not_found_or_paid' });

    const allowed = await authorize(user, 'void', { type: 'invoice', id: invoice.id, orgId: invoice.orgId });
    if (!allowed) return textResult({ error: 'forbidden' });

    const approved = await requireUserApproval(`Void invoice ${invoice.number} for ${invoice.amountCents / 100} ${invoice.currency}?`);
    if (!approved) return textResult({ status: 'cancelled' });

    await prisma.invoice.update({
      where: { id: invoice.id, orgId: user.orgId },
      data: { status: 'void', voidedAt: new Date() },
    });
    await auditLog.record({
      actor: { userId: user.id, clientId: extra.authInfo?.clientId },
      orgId: user.orgId,
      action: 'invoice.void',
      resource: { type: 'invoice', id: invoice.id },
      outcome: 'success',
      metadata: { via: 'mcp' },
    });
    return textResult({ status: 'void', invoice: invoice.number });
  });

  return server;
}

function validateOrigin(req: Request, res: Response, next: NextFunction) {
  const origin = req.headers.origin;
  if (origin && !config.mcp.allowedOrigins.includes(origin)) {
    return res.status(403).json({ error: 'origin_not_allowed' });
  }
  next();
}

const RESOURCE_METADATA_PATH = '/.well-known/oauth-protected-resource/mcp';

export function startMcpServer() {
  const app = express();
  app.use(express.json({ limit: '256kb' }));

  // RFC 9728 protected resource metadata, advertised in WWW-Authenticate on 401.
  app.get(RESOURCE_METADATA_PATH, (_req, res) => {
    res.json({
      resource: config.mcp.resourceUrl,
      authorization_servers: [config.authServerUrl],
      scopes_supported: ['invoices:read', 'invoices:write'],
      bearer_methods_supported: ['header'],
    });
  });

  app.post(
    '/mcp',
    validateOrigin,
    requireBearerAuth({
      verifier,
      requiredScopes: ['invoices:read'],
      resourceMetadataUrl: new URL(RESOURCE_METADATA_PATH, config.mcp.resourceUrl).href,
      expectedResource: new URL(config.mcp.resourceUrl),
    }),
    async (req, res) => {
      const server = buildInvoiceMcpServer();
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableDnsRebindingProtection: true,
        allowedHosts: config.mcp.allowedHosts,
        allowedOrigins: config.mcp.allowedOrigins,
      });
      res.on('close', () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    },
  );

  // Bound to loopback; the TLS-terminating proxy in front of it forwards /mcp only.
  app.listen(config.mcp.port, '127.0.0.1', () => {
    console.log(`MCP server listening on 127.0.0.1:${config.mcp.port}`);
  });
}
