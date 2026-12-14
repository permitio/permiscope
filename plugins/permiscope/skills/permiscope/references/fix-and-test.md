# Fix & Test

Turn a verified finding into a minimal, reviewed patch plus a regression test that fails before the fix and passes after it. Examples cover Express, NestJS, Next.js, FastAPI, and Django/DRF. Adapt them to the repository's own helpers and conventions.

## Contents

1. [Patch hygiene and workflow](#1-patch-hygiene-and-workflow)
2. [Authorization fixes](#2-authorization-fixes)
3. [Authentication and boundary fixes](#3-authentication-and-boundary-fixes)
4. [Agent and MCP fixes](#4-agent-and-mcp-fixes)
5. [403 vs 404](#5-403-vs-404)
6. [Regression tests](#6-regression-tests)
7. [After fixing: CI gates and verification](#7-after-fixing-ci-gates-and-verification)

## 1. Patch hygiene and workflow

- **Ask before editing.** Name the finding ID, the files, and the intended change, and wait for approval.
- **One finding per change.** Fixes may share a helper (one `can()`, one scoped repository), but each finding gets its own test and explanation.
- **Minimal diffs, same behavior for authorized callers.** No reformatting, renames, or drive-by refactors. Keep success responses and pagination. A new dependency (`jose`, `argon2`, `zod`) needs approval; never install one automatically.
- **Never weaken other checks.** Don't remove middleware, broaden CORS, disable CSRF, skip tests, or add `permiscope-ignore` to make a finding disappear.
- **Never auto-apply to production config** (identity provider settings, secrets, deployed policies, Permit/OPA environments); rotating a leaked secret is a human task. Label every patch "Requires developer review".

Workflow for each finding:

1. Write down the attack: the entrypoint, the attacker (another user, another tenant, an unauthenticated caller, an agent), and the request.
2. Write the failing regression test first, as a row of the matrix in §6. Run tests only with permission (design §14).
3. Fix at the right layer: query or data-access layer first, then service, then handler. Middleware alone is optimistic (PSC-AUTHZ-012).
4. Run the new test and the existing suite, re-scan (`python3 <skill-dir>/scripts/permiscope.py scan <target> --format agent`), then show the diff, the test names, and the residual risk: sibling endpoints with the same pattern, gateway or row-level security assumptions, migrations, token rotation.

## 2. Authorization fixes

### BOLA and unscoped lists (PSC-AUTHZ-001, PSC-AUTHZ-002, PSC-AGENT-007)

```ts
// Before (Express + Prisma): prisma.invoice.findUnique({ where: { id: req.params.id } })
const invoice = await prisma.invoice.findFirst({ where: { id: req.params.id, orgId: req.user.orgId, customerId: req.user.customerId } });
if (!invoice) return res.sendStatus(404);
// Before: prisma.document.findMany()
const docs = await prisma.document.findMany({ where: { orgId: req.user.orgId }, take: Math.min(Number(req.query.limit) || 50, 100), orderBy: { id: 'asc' } });
```

```python
# Before (FastAPI + SQLAlchemy): invoice = db.get(Invoice, invoice_id)
invoice = db.scalar(select(Invoice).where(Invoice.id == invoice_id, Invoice.owner_id == user.id))
if invoice is None:
    raise HTTPException(status_code=404)
docs = db.scalars(select(Document).where(Document.org_id == user.org_id).order_by(Document.id).limit(min(limit, 100)))
```

In DRF, replace `queryset = Invoice.objects.all()` with `get_queryset()` returning `Invoice.objects.filter(org__memberships__user=self.request.user)`. `get_object()` uses it, so retrieve, update, delete, and list are all scoped. When access depends on roles or relationships rather than a column, fetch by id plus tenant, then call one instance-level `can(user, 'update', invoice)` backed by your policy ([policy-modeling.md](policy-modeling.md)).

### Function-level authorization (PSC-AUTHZ-003)

```ts
export const requirePermission = (p: string) => (req, res, next) => (can(req.user, p) ? next() : res.sendStatus(403));
app.delete('/admin/users/:id', requireAuth, requirePermission('user:delete'), deleteUser); // Express

// NestJS: @UseGuards(JwtAuthGuard, PermissionsGuard) @Permissions('user:delete'). A route without the decorator is denied.
export const Permissions = (...p: string[]) => SetMetadata('permissions', p);
@Injectable()
export class PermissionsGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}
  canActivate(ctx: ExecutionContext): boolean {
    const required = this.reflector.getAllAndOverride<string[]>('permissions', [ctx.getHandler(), ctx.getClass()]);
    return !!required?.length && required.every((p) => can(ctx.switchToHttp().getRequest().user, p));
  }
}
```

```python
def require_permission(permission: str):  # FastAPI: dependencies=[Depends(require_permission("user:delete"))]
    def dependency(user: User = Depends(current_user)) -> User:
        if not can(user, permission):
            raise HTTPException(status_code=403)
        return user
    return dependency
```

DRF's `DEFAULT_PERMISSION_CLASSES` defaults to `AllowAny`. Set it to `rest_framework.permissions.IsAuthenticated`, and add `BasePermission.has_permission` classes (for example `request.user.has_perm("accounts.delete_user")`) on privileged views.

### Mass assignment (PSC-AUTHZ-004)

```ts
// Before: prisma.user.update({ where: { id: req.user.id }, data: req.body })
const ProfileUpdate = z.object({ name: z.string().max(100), bio: z.string().max(500).optional() }).strict();
await prisma.user.update({ where: { id: req.user.id }, data: ProfileUpdate.parse(req.body) });
```

Equivalents: NestJS `new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true })`; pydantic v2 `model_config = ConfigDict(extra="forbid")` on the input model, which FastAPI turns into a 422; DRF explicit `fields` with `read_only_fields = ["id", "role"]`, never `fields = "__all__"`.

### Tenant and role from the auth context (PSC-AUTHZ-005, PSC-AUTHZ-006, PSC-AUTHN-010)

```ts
// Before: const orgId = req.headers['x-org-id'];  if (req.body.isAdmin) return next();
export async function requireMembership(req, res, next) {
  const m = await prisma.membership.findFirst({ where: { orgId: req.params.orgId, userId: req.user.id } });
  if (!m) return res.sendStatus(404);
  req.tenant = { id: m.orgId, role: m.role };
  next();
}
// Assigning roles: check permission, then allowlist the value
if (!can(req.user, 'member:assign_role', req.tenant)) return res.sendStatus(403);
const role = z.enum(['viewer', 'editor']).parse(req.body.role);
```

In FastAPI, run the same membership check in a `Depends(tenant_member)` dependency that raises 404. Take identity, tenant, and role only from the verified session, the token, or the database. Trust gateway-set headers only when the gateway strips client copies and signs them.

### Fail closed (PSC-AUTHZ-009)

```ts
// Before: try { ok = await pdp.check(q) } catch { return next(); }
let ok = false;
try { ok = await pdp.check(q); } catch (err) { logger.error({ err }, 'authorization check failed'); return res.sendStatus(503); }
return ok ? next() : res.sendStatus(403);
```

Python: `except Exception: logger.exception(...); raise HTTPException(status_code=503)`. Never `return True` from an `except` block.

### Cache keys and N+1 checks (PSC-AUTHZ-010, PSC-AUTHZ-011)

```ts
// Before: `perm:${user.id}:${resourceType}`
const key = ['authz', POLICY_VERSION, tenantId, user.id, action, resource.type, resource.id, delegation?.id ?? '-'].join(':');
await redis.set(key, allowed ? '1' : '0', 'EX', Math.max(1, Math.min(60, secondsUntil(delegation?.expiresAt))));
// Before: for (const d of docs) if (await can(user, 'read', d)) visible.push(d);
const visible = await prisma.document.findMany({ where: { orgId: user.orgId, project: { members: { some: { userId: user.id } } } }, take: 50 });
// Or one batched decision call: await authorizer.evaluateAll(docs.map(toRequest))
```

Invalidate cached decisions when roles, memberships, or delegations change. For batch APIs (AuthZEN `/access/v1/evaluations`, Permit `bulkCheck`/`bulk_check`, OpenFGA BatchCheck), see [permit-patterns.md](permit-patterns.md) and [performance.md](performance.md). For field-level exposure (PSC-AUTHZ-008), select explicit fields (Prisma `select`), declare a FastAPI `response_model`, and list explicit DRF serializer `fields`.

### Next.js: Data Access Layer and Server Actions (PSC-AUTHZ-012, PSC-AUTHN-011)

Middleware (`proxy` in Next 16) is for optimistic redirects only. Authorize in a Data Access Layer close to the data, and upgrade past CVE-2025-29927 (fixed in 12.3.5, 13.5.9, 14.2.25, and 15.2.3). In Route Handlers, return `401` instead of calling `redirect()`.

```ts
// lib/dal.ts
import 'server-only';
import { cache } from 'react';
import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import { decrypt } from '@/lib/session';

export const verifySession = cache(async () => {
  const session = await decrypt((await cookies()).get('session')?.value);
  if (!session?.userId) redirect('/login');
  return { userId: String(session.userId), orgId: String(session.orgId) };
});

// app/documents/actions.ts. Server Actions are public POST endpoints, so re-verify in every one.
'use server';
export async function deleteDocument(id: string) {
  const { userId, orgId } = await verifySession();
  const doc = await db.document.findFirst({ where: { id, orgId, ownerId: userId } });
  if (!doc) throw new Error('Not found');
  await db.document.delete({ where: { id: doc.id } });
}
```

## 3. Authentication and boundary fixes

### JWT verification (PSC-AUTHN-001, PSC-AUTHN-002, PSC-AUTHN-003)

```ts
// Before: jwt.decode(token)   (jsonwebtoken decode() does not verify)
const opts = { algorithms: ['RS256'], audience: 'https://api.example.com', issuer: 'https://auth.example.com/' };
const claims = jwt.verify(token, publicKey, opts);
const { payload } = await jwtVerify(token, createRemoteJWKSet(new URL(JWKS_URL)), opts); // jose
```

```python
claims = jwt.decode(token, public_key, algorithms=["RS256"], audience="https://api.example.com",  # PyJWT
                    issuer="https://auth.example.com/", options={"require": ["exp", "iat", "sub"]})
```

Never pass PyJWT `options={"verify_signature": False}`. python-jose `jwt.decode` without `algorithms=` is unrestricted (CVE-2026-85394, affects ≤ 3.5.0, no fix). Propose migrating to PyJWT; as a stopgap, pass `algorithms=["RS256"]`. Remove `ignoreExpiration: true`, `verify_exp: False`, and `verify_aud: False`.

### Session fixation and cookies (PSC-AUTHN-018, PSC-AUTHN-006)

```ts
req.session.regenerate((err) => {         // express-session, at login
  if (err) return next(err);
  req.session.userId = user.id;
  req.session.save((e) => (e ? next(e) : res.redirect('/')));
});
app.use(session({ secret: process.env.SESSION_SECRET!, store, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, secure: true, sameSite: 'lax', maxAge: 8 * 60 * 60 * 1000 } }));
```

Passport ≥ 0.6.0 regenerates the session in `req.login` (don't pass `keepSessionInfo: true`). Django's `login()` rotates the session key, but custom session code must call `request.session.cycle_key()`; also set `SESSION_COOKIE_SECURE = True` and `CSRF_COOKIE_SECURE = True`. FastAPI: `response.set_cookie("session", v, httponly=True, secure=True, samesite="lax")`.

### CORS allowlists (PSC-AUTHN-019)

```ts
// Before: cors({ origin: true, credentials: true })   (reflects any Origin)
app.use(cors({ origin: ['https://app.example.com'], credentials: true }));
```

In FastAPI, `allow_origins=["*"]` with `allow_credentials=True` reflects any Origin; use `CORSMiddleware(allow_origins=["https://app.example.com"], allow_credentials=True)`. In Django, remove `CORS_ALLOW_ALL_ORIGINS = True` and set `CORS_ALLOWED_ORIGINS`.

### Webhook signatures (PSC-AUTHN-012)

Prefer the provider's verifier (for example, Stripe `stripe.webhooks.constructEvent(rawBody, signature, secret)`). Generic HMAC over the raw body:

```ts
app.post('/webhooks/billing', express.raw({ type: 'application/json' }), (req, res) => {
  const expected = crypto.createHmac('sha256', process.env.BILLING_WEBHOOK_SECRET!).update(req.body).digest();
  const given = Buffer.from(String(req.headers['x-signature'] ?? ''), 'hex');
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return res.sendStatus(401);
  handleEvent(JSON.parse(req.body.toString('utf8')));
  res.sendStatus(204);
});
```

Python: `hmac.compare_digest(hmac.new(SECRET, await request.body(), hashlib.sha256).hexdigest(), signature)`. Also reject stale timestamps and replayed event IDs when the provider signs them.

### Password hashing with rehash-on-login (PSC-AUTHN-009)

Use Argon2id with m=19 MiB, t=2, p=1 (OWASP).

```python
ph = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)  # argon2-cffi

def verify_password(user, password: str) -> bool:
    legacy = not user.password_hash.startswith("$argon2")
    try:
        ok = legacy_verify(user.password_hash, password) if legacy else ph.verify(user.password_hash, password)
    except VerifyMismatchError:
        return False
    if ok and (legacy or ph.check_needs_rehash(user.password_hash)):
        user.password_hash = ph.hash(password)
    return ok
```

Node (`argon2`) follows the same flow with `argon2.verify(hash, pw)`, `argon2.needsRehash(hash, opts)`, and `argon2.hash(pw, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 })`. In Django, put `Argon2PasswordHasher` first in `PASSWORD_HASHERS`; `check_password` then upgrades hashes at login. For accounts that never log in, consider wrapping their legacy hashes inside Argon2id.

## 4. Agent and MCP fixes

### MCP authentication and audience (PSC-MCP-001, PSC-MCP-003, PSC-MCP-005)

```ts
// TS SDK v1; in v2 import from '@modelcontextprotocol/express'
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
app.post('/mcp', requireBearerAuth({
  verifier, requiredScopes: ['mcp:tools'], resourceMetadataUrl: PROTECTED_RESOURCE_METADATA_URL,
  expectedResource: MCP_SERVER_URL, // audience is checked only when this is set
}), handleMcp);
```

```python
# Python mcp v1; v2 renames FastMCP to MCPServer (from mcp.server.mcpserver import MCPServer)
mcp = FastMCP("docs", host="127.0.0.1", token_verifier=JwtTokenVerifier(), auth=AuthSettings(
    issuer_url="https://auth.example.com", resource_server_url="https://mcp.example.com/mcp",
    required_scopes=["mcp:tools"], validate_token_resource=True))
```

`validate_token_resource` defaults to off in `mcp` v1. With standalone `fastmcp`, use `JWTVerifier(jwks_uri=..., issuer=..., audience=...)`. Check the `expectedResource` type (string or URL) against the installed SDK's typings. Bind local servers to `127.0.0.1` and validate `Origin`.

### Per-tool scopes, resource checks, no passthrough (PSC-MCP-004, PSC-MCP-002)

```ts
server.registerTool('delete_document', { description: 'Delete a document', inputSchema: { id: z.string() } },
  async ({ id }, extra) => {
    const auth = extra.authInfo; // v2: ctx.http?.authInfo
    if (!auth?.scopes.includes('documents:delete')) throw new Error('insufficient_scope');
    const doc = await documents.findForUser(id, userIdFrom(auth));
    if (!doc) throw new Error('Not found');
    await documents.delete(doc.id);
    return { content: [{ type: 'text', text: 'Deleted' }] };
  });
```

- **Python:** in the tool body, `token = get_access_token()`; raise unless `token` is set and `"documents:delete" in token.scopes`; then load the document scoped to that token's user. Standalone `fastmcp` offers per-tool `auth=require_scopes("documents:delete")`.
- **Scopes aren't resource checks.** Do both. Over HTTP, step-up is `403` with `error="insufficient_scope"`.
- **No passthrough:** never forward the caller's `authorization` header downstream. Exchange the token for one with the downstream audience (RFC 8693), or use the server's own credential plus a user-scoped authorization check.

### Approvals for high-impact tools (PSC-AGENT-001, PSC-AGENT-006)

```ts
// Vercel AI SDK v6; v7 configures toolApproval on generateText/streamText/ToolLoopAgent
const deleteDocument = tool({
  description: 'Delete one of the current user’s documents', inputSchema: z.object({ id: z.string() }),
  needsApproval: true,
  execute: async ({ id }) => documents.deleteForUser(id, session.userId),
});
```

Other SDKs: OpenAI Agents uses `tool({ needsApproval: true })` in JS and `@function_tool(needs_approval=True)` in Python; LangGraph uses `interrupt()` with a checkpointer; LangChain uses `HumanInTheLoopMiddleware(interrupt_on={...})`. For the Claude Agent SDK, remove `bypassPermissions` and `allowDangerouslySkipPermissions`, and gate tools in `canUseTool`. Bind each approval to the exact tool call and arguments, and record the approver.

### Service-role keys and model-supplied IDs (PSC-AGENT-002, PSC-AGENT-004)

```ts
// Before: one createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY) shared by every tool
export const buildTools = (session: Session) => {
  const db = createClient(SUPABASE_URL, process.env.SUPABASE_ANON_KEY!, { global: { headers: { Authorization: `Bearer ${session.accessToken}` } } });
  return {
    getInvoice: tool({ description: 'Get one of the current user’s invoices', inputSchema: z.object({ invoiceId: z.string() }),
      execute: async ({ invoiceId }) => db.from('invoices').select('*').eq('id', invoiceId).maybeSingle() }),
  };
};
```

The user-scoped client makes row-level security apply to the delegating user. Bind tools to that session, and never accept `userId` or `tenantId` as tool inputs. Prefer short-lived, audience-restricted delegated tokens (RFC 8693, where `act` identifies the agent), and enforce the delegated authorization invariant ([policy-modeling.md](policy-modeling.md#4-evaluation-semantics)).

## 5. 403 vs 404

- **The caller may not know the resource exists** (another user's or tenant's object): return **404** for both "missing" and "denied", with the same body. Use a scoped query rather than fetch-then-compare, so timing matches too.
- **The caller can see the resource but lacks the action** (a viewer deleting): **403** is fine.
- **Function-level denials:** **403** for authenticated callers, and **401** for unauthenticated ones (with `WWW-Authenticate` for bearer APIs).
- **Be consistent across methods.** If `GET /x/:id` returns 404, so must `PUT` and `DELETE`. Mixed answers are an existence oracle.
- **Lists filter silently.** Never 403 because one row is hidden. MCP step-up is `403` with `error="insufficient_scope"`.
- **Assert the exact status the project chose.** Accept `[403, 404]` only while the policy is undecided, and flag that as a follow-up.

## 6. Regression tests

| Case | Expect |
|---|---|
| Owner or member reads own resource | 200 |
| Another user in the same tenant / another tenant | 404 (or 403, per §5) / 404 |
| Unauthenticated | 401 |
| Role escalation (viewer on an admin endpoint; body sets `role`) | 403; 400 or 422 |
| List endpoint | Only the caller's or tenant's rows |
| Denied write | State unchanged afterwards |
| Agent tool with expired, revoked, or out-of-scope delegation | Denied |
| Destructive tool without / with approval | Denied / allowed |
| PDP error | 503 or 403, never allowed |

### Table-driven: supertest + vitest (Express; jest has the same API)

```ts
import request from 'supertest';
import { beforeAll, expect, it } from 'vitest';
import { app } from '../src/app';
import { seed, tokenFor, type Fixture } from './fixtures'; // alice, bob (viewer) in acme; mallory in globex

let f: Fixture;
beforeAll(async () => { f = await seed(); });
const inv = (f: Fixture) => `/api/invoices/${f.aliceInvoice}`;
const cases = [
  { name: 'owner reads own invoice', as: 'alice', method: 'get', path: inv, status: 200 },
  { name: 'same-tenant non-owner', as: 'bob', method: 'get', path: inv, status: 404 },
  { name: 'other tenant delete', as: 'mallory', method: 'delete', path: inv, status: 404 },
  { name: 'unauthenticated', as: null, method: 'get', path: inv, status: 401 },
  { name: 'viewer on admin endpoint', as: 'bob', method: 'delete', path: (f: Fixture) => `/api/admin/users/${f.alice}`, status: 403 },
  { name: 'role in body rejected', as: 'bob', method: 'patch', path: () => '/api/me', body: { role: 'admin' }, status: 400 },
] as const;

it.each(cases)('authz matrix: $name', async ({ as, method, path, status, ...rest }) => {
  let req = request(app)[method](path(f));
  if (as) req = req.set('Authorization', `Bearer ${tokenFor(as)}`);
  expect((await ('body' in rest ? req.send(rest.body) : req)).status).toBe(status);
});
it('list contains only the caller’s tenant', async () => {
  const res = await request(app).get('/api/invoices').set('Authorization', `Bearer ${tokenFor('alice')}`);
  expect(res.body.length > 0 && res.body.every((i: { orgId: string }) => i.orgId === f.acme)).toBe(true);
});
```

Mint real tokens in `tokenFor` so the authentication path runs too. For NestJS, build the app with `Test.createTestingModule({ imports: [AppModule] })`, call `app.init()`, and pass `app.getHttpServer()` to `request()`.

### Next.js Route Handlers and Server Actions

```ts
vi.mock('server-only', () => ({}));
vi.mock('next/headers', () => ({ cookies: async () => ({ get: () => ({ value: 'test-session' }) }) }));
vi.mock('@/lib/session', () => ({ decrypt: vi.fn() }));
import { decrypt } from '@/lib/session';
import { GET } from '@/app/api/documents/[id]/route';
import { deleteDocument } from '@/app/documents/actions';

const as = (userId: string, orgId: string) => vi.mocked(decrypt).mockResolvedValue({ userId, orgId });
const get = (id: string) => GET(new Request(`http://test/api/documents/${id}`), { params: Promise.resolve({ id }) });

it('owner reads', async () => { as('alice', 'acme'); expect((await get('doc-1')).status).toBe(200); });
it('other tenant gets 404', async () => { as('mallory', 'globex'); expect((await get('doc-1')).status).toBe(404); });
it('server action re-verifies', async () => { as('mallory', 'globex'); await expect(deleteDocument('doc-1')).rejects.toThrow(); });
```

### Table-driven: pytest + FastAPI

```python
CASES = [  # (name, who, method, path, body, status)
    ("owner reads own invoice", "alice", "GET", "/invoices/{alice_invoice}", None, 200),
    ("same-tenant non-owner", "bob", "GET", "/invoices/{alice_invoice}", None, 404),
    ("other tenant delete", "mallory", "DELETE", "/invoices/{alice_invoice}", None, 404),
    ("unauthenticated", None, "GET", "/invoices/{alice_invoice}", None, 401),
    ("viewer on admin endpoint", "bob", "DELETE", "/admin/users/{alice_id}", None, 403),
    ("role in body rejected", "bob", "PATCH", "/me", {"role": "admin"}, 422),
]

@pytest.mark.parametrize("name,who,method,path,body,status", CASES, ids=[c[0] for c in CASES])
def test_authz_matrix(seed, token_for, db, name, who, method, path, body, status):
    headers = {"Authorization": f"Bearer {token_for(who)}"} if who else {}
    res = TestClient(app).request(method, path.format(**seed), headers=headers, json=body)
    assert res.status_code == status, res.text
    assert db.get(Invoice, seed["alice_invoice"]) is not None  # denied writes change nothing
```

`app.dependency_overrides[current_user] = lambda: user` is fine in unit tests, but keep at least one real-token case per router. For async apps, use `httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")`.

### DRF APITestCase

```python
class InvoiceAuthzTests(APITestCase):
    @classmethod
    def setUpTestData(cls):
        acme, globex = Org.objects.create(name="acme"), Org.objects.create(name="globex")
        cls.alice, cls.bob, cls.mallory = (User.objects.create_user(n, org=o) for n, o in (("alice", acme), ("bob", acme), ("mallory", globex)))
        cls.invoice = Invoice.objects.create(org=acme, owner=cls.alice, total=10)
        Invoice.objects.create(org=globex, owner=cls.mallory, total=5)

    def test_retrieve_and_list(self):
        for user, status in [(self.alice, 200), (self.bob, 404), (self.mallory, 404), (None, 401)]:
            with self.subTest(user=getattr(user, "username", "anonymous")):
                self.client.force_authenticate(user=user)
                self.assertEqual(self.client.get(f"/api/invoices/{self.invoice.pk}/").status_code, status)
        self.client.force_authenticate(user=self.alice)
        rows = self.client.get("/api/invoices/").json()
        self.assertEqual({r["id"] for r in rows.get("results", rows)}, {self.invoice.pk})
```

DRF returns 403 rather than 401 for unauthenticated requests when the first authentication class sends no `WWW-Authenticate` header (for example, `SessionAuthentication`). Assert what the project actually returns.

### Agent tools: test the guard, not the SDK

```ts
const NOW = new Date('2026-10-29T12:00:00Z');
const valid = { id: 'del-1', delegator: 'alice', agent: 'summarizer', tasks: ['edit_drafts'], expiresAt: new Date('2026-10-29T17:00:00Z') };
it.each([
  { name: 'expired delegation', delegation: { ...valid, expiresAt: new Date('2026-10-28T17:00:00Z') }, tool: 'get_document', approval: undefined, allowed: false },
  { name: 'destructive without approval', delegation: valid, tool: 'delete_document', approval: undefined, allowed: false },
  { name: 'destructive with approval', delegation: valid, tool: 'delete_document', approval: { status: 'granted', approver: 'alice' }, allowed: true },
])('$name', async ({ delegation, tool, approval, allowed }) => {
  const decision = await authorizeToolCall({ agentId: 'summarizer', delegation, approval, now: NOW }, tool, { id: 'doc-1' });
  expect(decision.allowed).toBe(allowed);
});
```

In Python, use the same table with `@pytest.mark.parametrize("delegation,tool,approval,allowed", [...])` over `authorize_tool_call`. When a policy model exists, reuse its `tests.cases` as fixtures ([policy-modeling.md](policy-modeling.md#9-testing-and-verifying-the-model)).

## 7. After fixing: CI gates and verification

Propose these, but don't apply them without approval. Details are in [ci-cd.md](ci-cd.md).

- Add the new regression tests to the default test command so they run on every PR.
- Gate verified regressions only: `permiscope scan --fail-on high --min-confidence high`, with `permiscope baseline` so existing findings don't block, and `permiscope diff --base <ref>` on PRs. Medium- or low-confidence findings become review comments, not build failures.
- If a policy model or policy files exist, run their tests (`opa test`, `cedar validate`, `fga model test`, or `permit test generate e2e --dry-run` in a non-production environment), and diff effective permissions on every policy change.

A fix is complete when four things hold: the new test failed before the patch and passes after it, with the existing suite still passing; a re-scan is clean for the finding and adds nothing new in the touched files; sibling entrypoints with the same pattern are fixed or listed as residual risk; and the positive matrix cases still return 200.
