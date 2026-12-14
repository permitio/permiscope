import express from 'express';
import { InvalidTokenError } from '@modelcontextprotocol/sdk/server/auth/errors.js';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import type { OAuthTokenVerifier } from '@modelcontextprotocol/sdk/server/auth/provider.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import { AUTH_SERVER_URL, BILLING_API_URL, BILLING_PROXY_PORT } from '../config';

interface IntrospectionResponse {
  active: boolean;
  client_id?: string;
  scope?: string;
  exp?: number;
}

const verifier: OAuthTokenVerifier = {
  async verifyAccessToken(token: string): Promise<AuthInfo> {
    const response = await fetch(`${AUTH_SERVER_URL}/oauth/introspect`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token }),
    });
    const data = (await response.json()) as IntrospectionResponse;
    if (!data.active) {
      throw new InvalidTokenError('Token is not active');
    }
    return {
      token,
      clientId: data.client_id ?? 'unknown',
      scopes: data.scope ? data.scope.split(' ') : [],
      expiresAt: data.exp,
    };
  },
};

function buildBillingServer(): McpServer {
  const server = new McpServer({ name: 'acme-billing', version: '1.2.0' });

  server.registerTool('get_billing_summary', {
    title: 'Billing summary',
    description: 'Outstanding balance, last payment, and plan for a customer.',
    inputSchema: { customerId: z.string() },
  }, async ({ customerId }, extra) => {
    const response = await fetch(`${BILLING_API_URL}/v1/customers/${encodeURIComponent(customerId)}/summary`, {
      headers: {
        Authorization: `Bearer ${extra.authInfo?.token}`,
        Accept: 'application/json',
      },
    });
    if (!response.ok) {
      return { content: [{ type: 'text' as const, text: `Billing API error ${response.status}` }], isError: true };
    }
    return { content: [{ type: 'text' as const, text: JSON.stringify(await response.json()) }] };
  });

  return server;
}

export function startBillingProxy(port = BILLING_PROXY_PORT) {
  const app = express();
  app.use(express.json());

  const bearerAuth = requireBearerAuth({
    verifier,
    requiredScopes: ['billing:read'],
    resourceMetadataUrl: `${AUTH_SERVER_URL}/.well-known/oauth-protected-resource/billing`,
  });

  app.post('/mcp', bearerAuth, async (req, res) => {
    const server = buildBillingServer();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on('close', () => {
      void transport.close();
      void server.close();
    });
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  });

  app.listen(port, '127.0.0.1', () => {
    console.log(`Billing MCP proxy listening on 127.0.0.1:${port}`);
  });
}
