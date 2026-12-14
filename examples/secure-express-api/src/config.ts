import 'dotenv/config';

function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value || value.trim() === '') {
    throw new Error(`Missing required environment variable ${name}`);
  }
  return value.trim();
}

function requireList(name: string): string[] {
  return requireEnv(name)
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

export const config = {
  env: process.env.NODE_ENV ?? 'development',
  port: Number(process.env.PORT ?? 4000),
  redisUrl: requireEnv('REDIS_URL'),
  allowedOrigins: requireList('CORS_ALLOWED_ORIGINS'),
  sessionSecret: requireEnv('SESSION_SECRET'),
  jwt: {
    secret: requireEnv('JWT_SECRET'),
    issuer: requireEnv('JWT_ISSUER'),
    audience: requireEnv('JWT_AUDIENCE'),
    accessTokenTtl: '15m',
  },
  stripe: {
    secretKey: requireEnv('STRIPE_SECRET_KEY'),
    webhookSecret: requireEnv('STRIPE_WEBHOOK_SECRET'),
  },
  policyServiceUrl: requireEnv('POLICY_SERVICE_URL'),
  authServerUrl: requireEnv('AUTH_SERVER_URL'),
  billingApi: {
    url: requireEnv('BILLING_API_URL'),
    audience: requireEnv('BILLING_API_AUDIENCE'),
  },
  agent: {
    clientId: requireEnv('AGENT_CLIENT_ID'),
    identityTokenFile: requireEnv('AGENT_IDENTITY_TOKEN_FILE'),
  },
  mcp: {
    port: Number(process.env.MCP_PORT ?? 3333),
    resourceUrl: requireEnv('MCP_RESOURCE_URL'),
    jwksUrl: requireEnv('MCP_JWKS_URL'),
    allowedHosts: requireList('MCP_ALLOWED_HOSTS'),
    allowedOrigins: requireList('MCP_ALLOWED_ORIGINS'),
  },
} as const;
