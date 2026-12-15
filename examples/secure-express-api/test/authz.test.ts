import express, { type Express } from 'express';
import session from 'express-session';
import type { Server } from 'http';
import type { AddressInfo } from 'net';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

// Integration tests: run against a disposable database (DATABASE_URL points at the CI Postgres service).
const TEST_ENV: Record<string, string> = {
  REDIS_URL: 'redis://127.0.0.1:6379/15',
  CORS_ALLOWED_ORIGINS: 'http://localhost:5173',
  SESSION_SECRET: 'test-only-session-secret-0f9c2d7e',
  JWT_SECRET: 'test-only-jwt-secret-5b1e8a44',
  JWT_ISSUER: 'https://api.acme-invoices.test',
  JWT_AUDIENCE: 'acme-invoices-api',
  STRIPE_SECRET_KEY: 'sk_test_placeholder',
  STRIPE_WEBHOOK_SECRET: 'whsec_test_placeholder',
  AUTH_SERVER_URL: 'https://auth.acme-invoices.test',
  BILLING_API_URL: 'https://billing.acme-invoices.test',
  BILLING_API_AUDIENCE: 'acme-billing',
  AGENT_CLIENT_ID: 'acme-support-agent',
  AGENT_IDENTITY_TOKEN_FILE: '/dev/null',
  MCP_RESOURCE_URL: 'https://mcp.acme-invoices.test/mcp',
  MCP_JWKS_URL: 'https://auth.acme-invoices.test/.well-known/jwks.json',
  MCP_ALLOWED_HOSTS: 'mcp.acme-invoices.test',
  MCP_ALLOWED_ORIGINS: 'https://app.acme-invoices.test',
};

interface Fixture {
  orgA: string;
  orgB: string;
  alice: { id: string; email: string; role: string; orgId: string };
  mallory: { id: string; email: string; role: string; orgId: string };
  bob: { id: string; email: string; role: string; orgId: string };
  invoiceA: string;
  invoiceB: string;
}

let app: Express;
let policyServer: Server;
let prisma: typeof import('../src/db').prisma;
let fx: Fixture;

/** Policy stub: same-tenant reads are allowed; void/refund need the owner or billing org role. */
function startPolicyStub(): Promise<Server> {
  const stub = express();
  stub.use(express.json());
  const decide = (subject: any, action: any, resource: any) =>
    subject.properties.orgId === resource.properties.orgId &&
    (action.name === 'read' || subject.id === fx.alice.id);
  stub.post('/access/v1/evaluation', (req, res) => {
    res.json({ decision: decide(req.body.subject, req.body.action, req.body.resource) });
  });
  stub.post('/access/v1/evaluations', (req, res) => {
    res.json({
      evaluations: req.body.evaluations.map((e: any) => ({
        decision: decide(req.body.subject, req.body.action, e.resource),
      })),
    });
  });
  return new Promise((resolve) => {
    const server = stub.listen(0, '127.0.0.1', () => resolve(server));
  });
}

function tokenFor(user: Fixture['alice'], overrides: jwt.SignOptions = {}, secret = TEST_ENV.JWT_SECRET) {
  return jwt.sign({ email: user.email, role: user.role, orgId: user.orgId }, secret, {
    algorithm: 'HS256',
    subject: user.id,
    issuer: TEST_ENV.JWT_ISSUER,
    audience: TEST_ENV.JWT_AUDIENCE,
    expiresIn: '5m',
    ...overrides,
  });
}

beforeAll(async () => {
  Object.assign(process.env, TEST_ENV);
  policyServer = await startPolicyStub();
  process.env.POLICY_SERVICE_URL = `http://127.0.0.1:${(policyServer.address() as AddressInfo).port}`;

  ({ prisma } = await import('../src/db'));
  const { createApp } = await import('../src/app');
  const { hashPassword } = await import('../src/lib/passwords');
  app = createApp({ sessionStore: new session.MemoryStore() });

  const suffix = Date.now().toString(36);
  const orgA = await prisma.organization.create({ data: { name: 'Org A', slug: `org-a-${suffix}` } });
  const orgB = await prisma.organization.create({ data: { name: 'Org B', slug: `org-b-${suffix}` } });
  const passwordHash = await hashPassword(`correct-horse-${suffix}`);
  const mkUser = async (name: string, orgId: string, orgRole: string) => {
    const user = await prisma.user.create({
      data: {
        email: `${name}-${suffix}@example.test`,
        name,
        passwordHash,
        orgId,
        memberships: { create: { orgId, role: orgRole } },
      },
    });
    return { id: user.id, email: user.email, role: user.role, orgId };
  };
  const alice = await mkUser('alice', orgA.id, 'owner');
  const mallory = await mkUser('mallory', orgA.id, 'member');
  const bob = await mkUser('bob', orgB.id, 'owner');
  const mkInvoice = async (orgId: string, number: string) => {
    const customer = await prisma.customer.create({ data: { orgId, name: 'Customer', email: 'c@example.test' } });
    const invoice = await prisma.invoice.create({
      data: { orgId, number, customerId: customer.id, amountCents: 12_500, status: 'open' },
    });
    return invoice.id;
  };
  fx = {
    orgA: orgA.id,
    orgB: orgB.id,
    alice,
    mallory,
    bob,
    invoiceA: await mkInvoice(orgA.id, `A-${suffix}`),
    invoiceB: await mkInvoice(orgB.id, `B-${suffix}`),
  };
});

afterAll(async () => {
  if (fx) {
    await prisma.organization.deleteMany({ where: { id: { in: [fx.orgA, fx.orgB] } } });
    await prisma.user.deleteMany({ where: { id: { in: [fx.alice.id, fx.mallory.id, fx.bob.id] } } });
  }
  await prisma?.$disconnect();
  policyServer?.close();
});

describe('authentication', () => {
  it('rejects requests without credentials with 401', async () => {
    await request(app).get('/api/invoices').expect(401);
    await request(app).get(`/api/invoices/${fx.invoiceA}`).expect(401);
    await request(app).post('/api/admin/users/x/role').send({ role: 'admin' }).expect(401);
  });

  it('rejects tokens signed with another key', async () => {
    const forged = tokenFor(fx.alice, {}, 'attacker-controlled-secret');
    await request(app).get('/api/invoices').set('Authorization', `Bearer ${forged}`).expect(401);
  });

  it('rejects tokens for another audience or issuer', async () => {
    const wrongAudience = tokenFor(fx.alice, { audience: 'some-other-api' });
    const wrongIssuer = tokenFor(fx.alice, { issuer: 'https://evil.example' });
    await request(app).get('/api/invoices').set('Authorization', `Bearer ${wrongAudience}`).expect(401);
    await request(app).get('/api/invoices').set('Authorization', `Bearer ${wrongIssuer}`).expect(401);
  });

  it('rejects expired and unsigned tokens', async () => {
    const expired = tokenFor(fx.alice, { expiresIn: -10 });
    const unsigned = `${Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')}.${Buffer.from(
      JSON.stringify({ sub: fx.alice.id, orgId: fx.alice.orgId, role: 'admin', aud: TEST_ENV.JWT_AUDIENCE, iss: TEST_ENV.JWT_ISSUER }),
    ).toString('base64url')}.`;
    await request(app).get('/api/invoices').set('Authorization', `Bearer ${expired}`).expect(401);
    await request(app).get('/api/invoices').set('Authorization', `Bearer ${unsigned}`).expect(401);
  });
});

describe('tenant isolation', () => {
  it('never returns another organization\'s invoice', async () => {
    const res = await request(app)
      .get(`/api/invoices/${fx.invoiceB}`)
      .set('Authorization', `Bearer ${tokenFor(fx.alice)}`);
    // Scoped lookup: cross-tenant IDs are indistinguishable from missing ones.
    expect(res.status).toBe(404);
  });

  it('does not list other tenants\' invoices', async () => {
    const res = await request(app).get('/api/invoices').set('Authorization', `Bearer ${tokenFor(fx.alice)}`).expect(200);
    const ids = res.body.data.map((invoice: { id: string }) => invoice.id);
    expect(ids).toContain(fx.invoiceA);
    expect(ids).not.toContain(fx.invoiceB);
  });

  it('returns 403 for organization routes the caller is not a member of', async () => {
    await request(app)
      .get(`/api/orgs/${fx.orgB}/projects`)
      .set('Authorization', `Bearer ${tokenFor(fx.alice)}`)
      .expect(403);
    await request(app)
      .get(`/api/orgs/${fx.orgB}/members`)
      .set('Authorization', `Bearer ${tokenFor(fx.alice)}`)
      .expect(403);
  });

  it('cannot void another organization\'s invoice', async () => {
    await request(app)
      .post(`/api/invoices/${fx.invoiceB}/void`)
      .set('Authorization', `Bearer ${tokenFor(fx.alice)}`)
      .expect(404);
    const untouched = await prisma.invoice.findUnique({ where: { id: fx.invoiceB } });
    expect(untouched?.status).toBe('open');
  });
});

describe('function-level authorization', () => {
  it('returns 403 when a plain member voids an invoice', async () => {
    await request(app)
      .post(`/api/invoices/${fx.invoiceA}/void`)
      .set('Authorization', `Bearer ${tokenFor(fx.mallory)}`)
      .expect(403);
  });

  it('returns 403 for admin routes without the admin platform role', async () => {
    await request(app).get('/api/admin/users').set('Authorization', `Bearer ${tokenFor(fx.alice)}`).expect(403);
    await request(app)
      .post(`/api/admin/users/${fx.alice.id}/role`)
      .set('Authorization', `Bearer ${tokenFor(fx.alice)}`)
      .send({ role: 'admin' })
      .expect(403);
    const unchanged = await prisma.user.findUnique({ where: { id: fx.alice.id } });
    expect(unchanged?.role).toBe('member');
  });
});

describe('mass assignment', () => {
  it('rejects privileged fields on profile updates', async () => {
    await request(app)
      .patch('/api/users/me')
      .set('Authorization', `Bearer ${tokenFor(fx.mallory)}`)
      .send({ name: 'Mallory', role: 'admin', orgId: fx.orgB })
      .expect(400);
    const user = await prisma.user.findUnique({ where: { id: fx.mallory.id } });
    expect(user?.role).toBe('member');
    expect(user?.orgId).toBe(fx.orgA);
  });
});

describe('webhooks and abuse controls', () => {
  it('answers 500 when a handler fails, and keeps serving', async () => {
    // Postgres rejects a NUL byte in text, so the lookup throws.
    await request(app).get('/api/projects/%00').set('Authorization', `Bearer ${tokenFor(fx.alice)}`).expect(500);
    await request(app).get('/healthz').expect(200);
  });

  it('rejects unsigned Stripe webhooks', async () => {
    await request(app)
      .post('/webhooks/stripe')
      .set('Content-Type', 'application/json')
      .send(JSON.stringify({ type: 'invoice.paid', data: { object: { id: 'in_123' } } }))
      .expect(400);
  });

  it('rate limits repeated login failures', async () => {
    const attempts = Array.from({ length: 10 }, () =>
      request(app).post('/auth/login').send({ email: fx.alice.email, password: 'wrong-password' }),
    );
    for (const res of await Promise.all(attempts)) expect(res.status).toBe(401);
    await request(app).post('/auth/login').send({ email: fx.alice.email, password: 'wrong-password' }).expect(429);
  });

  it('rate limits the API per client address', async () => {
    const guess = () =>
      request(app).get('/api/invoices').set('X-Forwarded-For', '203.0.113.7').set('Authorization', 'Bearer guess');
    for (let i = 0; i < 300; i += 1) expect((await guess()).status).toBe(401);
    await guess().expect(429);
  });
});
