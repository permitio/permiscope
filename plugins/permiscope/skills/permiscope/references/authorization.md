# Authorization Review Reference

Use this file to decide whether an authenticated caller may perform an action on a resource, field, or tenant. Authentication (who they are) lives in [authentication.md](authentication.md). Enforcement must be **deny by default** at a trusted layer close to the data (ASVS v5.0.0-8.3.1).

**Conventions.** `PSC-…` marks checks the deterministic scanner may surface; treat each hit as a lead until you trace the full path. **Semantic review** means the scanner does not cover the check: trace middleware stacks, shared repositories, ORM scopes, row-level security, API gateways, and policy engines outside the repo before calling something safe. Express residual doubt as confidence, not silence.

**Standards map (authorization).**

| Layer | ASVS 5.0 | OWASP API | CWE |
|---|---|---|---|
| Function-level (roles, admin routes) | 8.2.1 | API5 (BFLA) | 862 |
| Object-level (BOLA, lists) | 8.2.2, 8.4.1 | API1 | 639, 862 |
| Field-level (response shape, mass assignment) | 8.2.3, 15.3.1, 15.3.3 | API3 | 915 |
| Enforcement location / freshness | 8.3.1, 8.3.2 | — | 636, 863 |
| Documented policy | 8.1.1 | — | — |

## Contents

1. [Enforcement architecture](#enforcement-architecture)
2. [BOLA and IDOR (PSC-AUTHZ-001)](#bola-and-idor-psc-authz-001)
3. [Unscoped collections (PSC-AUTHZ-002)](#unscoped-collections-psc-authz-002)
4. [BFLA and privileged operations (PSC-AUTHZ-003)](#bfla-and-privileged-operations-psc-authz-003)
5. [Mass assignment (PSC-AUTHZ-004)](#mass-assignment-psc-authz-004)
6. [Tenant isolation (PSC-AUTHZ-005)](#tenant-isolation-psc-authz-005)
7. [Client-supplied roles (PSC-AUTHZ-006)](#client-supplied-roles-psc-authz-006)
8. [Hardcoded role checks (PSC-AUTHZ-007)](#hardcoded-role-checks-psc-authz-007)
9. [Field-level exposure (PSC-AUTHZ-008)](#field-level-exposure-psc-authz-008)
10. [Fail-open authorization (PSC-AUTHZ-009)](#fail-open-authorization-psc-authz-009)
11. [Authorization caching (PSC-AUTHZ-010)](#authorization-caching-psc-authz-010)
12. [N+1 authorization (PSC-AUTHZ-011)](#n1-authorization-psc-authz-011)
13. [Next.js middleware-only authz (PSC-AUTHZ-012)](#nextjs-middleware-only-authz-psc-authz-012)
14. [Policy quality and granularity (PSC-POLICY-001…007)](#policy-quality-and-granularity-psc-policy-001007)
15. [Authorization review checklist](#authorization-review-checklist)

## Enforcement architecture

**Semantic review.** Map every entrypoint to: `identity source → authn gate → authz decision → data access`. Authorization belongs in route handlers, server actions, service methods, and query layers, not only at the edge. Client headers (`X-User-Id`, `X-Role`, `X-Org-Id`) are never authoritative unless a trusted gateway strips and re-signs them ([PSC-AUTHN-010](authentication.md)).

**What to look for.** One function or module that answers `can(subject, action, resource)` (or equivalent) and is imported everywhere decisions happen. Middleware, Next.js `middleware.ts`, and Nest guards are **optimistic** filters; they must not be the only check on mutating or sensitive reads.

**How to verify.** Pick one resource type and trace create, read, update, delete, and list from HTTP (or RPC/MCP) down to the ORM/SQL. Confirm the same tenant and ownership predicates appear on list and by-ID paths. If a gateway enforces authz, confirm the app is not reachable around it.

## BOLA and IDOR (PSC-AUTHZ-001)

Rule: **PSC-AUTHZ-001** · ASVS v5.0.0-8.2.2 · OWASP API1 · [CWE-639](https://cwe.mitre.org/data/definitions/639.html), [CWE-862](https://cwe.mitre.org/data/definitions/862.html)

**What to look for.** A record loaded or changed by an ID from `params`, `query`, or `body` with no check that the caller may access that instance. ORM helpers (`findUnique`, `get`, `find_by(pk=…)`) keyed only on the ID are the usual pattern.

```js
// vulnerable (Express)
app.get('/invoices/:id', requireAuth, async (req, res) => {
  const inv = await prisma.invoice.findUnique({ where: { id: req.params.id } });
  res.json(inv);
});
// fixed: scope in the query or deny after fetch with an instance check
app.get('/invoices/:id', requireAuth, async (req, res) => {
  const inv = await prisma.invoice.findFirst({
    where: { id: req.params.id, orgId: req.user.orgId },
  });
  if (!inv) return res.sendStatus(404);
  res.json(toPublicInvoice(inv));
});
```

```python
# vulnerable (FastAPI)
@router.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: UUID, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return db.get(Invoice, invoice_id)

# fixed
@router.get("/invoices/{invoice_id}")
def get_invoice(invoice_id: UUID, db: Session = Depends(get_db), user: User = Depends(current_user)):
    inv = db.scalar(
        select(Invoice).where(Invoice.id == invoice_id, Invoice.owner_id == user.id)
    )
    if inv is None:
        raise HTTPException(status_code=404)
    return inv
```

Prefer **404 over 403** on cross-tenant or cross-user IDs when probing must be hard ([fix-and-test.md](fix-and-test.md)). When access depends on relationships, fetch under tenant scope then call `can(user, 'read', inv)`.

**How to verify.** With two test users (or tenants), create resource A as user 1; as user 2, `GET`/`PATCH`/`DELETE` using A's ID. Expect empty body with 404 (or 403 if that is your documented policy). Re-run for every sibling route (`/documents/:id`, GraphQL `node(id)`, MCP tool args). **False positives:** global admin routes with explicit role checks (`PSC-AUTHZ-003`), public read models listed in `.permiscope.json` `public_paths`, or RLS that adds the predicate in the database (**Semantic review**).

## Unscoped collections (PSC-AUTHZ-002)

Rule: **PSC-AUTHZ-002** · ASVS v5.0.0-8.2.2, v5.0.0-8.4.1 · OWASP API1 · CWE-862

**What to look for.** `findMany`, `select *`, or `Model.objects.all()` without `orgId`, `tenant_id`, or ownership filters. Pagination caps matter for agents ([agentic-security.md](agentic-security.md)); unbounded lists plus missing scope are both API1 and data-minimisation issues.

```js
// vulnerable
app.get('/documents', requireAuth, async (req, res) => {
  res.json(await prisma.document.findMany());
});
// fixed
app.get('/documents', requireAuth, async (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 50, 100);
  const docs = await prisma.document.findMany({
    where: { orgId: req.user.orgId },
    take: limit,
    orderBy: { id: 'asc' },
  });
  res.json(docs.map(toPublicDoc));
});
```

```python
# vulnerable: return db.scalars(select(Document))
# fixed
docs = db.scalars(
    select(Document)
    .where(Document.org_id == user.org_id)
    .order_by(Document.id)
    .limit(min(limit, 100))
)
```

**How to verify.** List as tenant A; assert no tenant B rows. Search for duplicate list handlers (admin export, search, "sync") that bypass the scoped repository. **False positives:** enum tables, feature flags, or lists already filtered in a base repository class; follow the import chain.

## BFLA and privileged operations (PSC-AUTHZ-003)

Rule: **PSC-AUTHZ-003** · ASVS v5.0.0-8.2.1 · OWASP API5 · CWE-862

**What to look for.** Routes under `/admin`, role assignment, billing, impersonation, or destructive operations that only call `requireAuth` / `IsAuthenticated` without a permission or role check.

```js
// vulnerable
app.delete('/admin/users/:id', requireAuth, deleteUser);
// fixed
app.delete('/admin/users/:id', requireAuth, requirePermission('user:delete'), deleteUser);
```

```python
# vulnerable
@router.post("/admin/users/{user_id}/promote")
def promote(user_id: UUID, user: User = Depends(current_user)):
    ...

# fixed
@router.post("/admin/users/{user_id}/promote")
def promote(
    user_id: UUID,
    user: User = Depends(current_user),
    _: None = Depends(require_permission("user:promote")),
):
    ...
```

**How to verify.** Authenticate as a non-admin; call each privileged route; expect 403. Inventory `/admin`, `@Roles`, DRF `permission_classes`, and FastAPI routers mounted with `include_router(..., prefix="/admin")`. **False positives:** routes guarded by platform IAP or an API gateway policy you confirmed blocks direct access.

## Mass assignment (PSC-AUTHZ-004)

Rule: **PSC-AUTHZ-004** · ASVS v5.0.0-15.3.3 · OWASP API3 · [CWE-915](https://cwe.mitre.org/data/definitions/915.html)

**What to look for.** Passing `req.body`, `**request.json()`, or `update(**payload)` straight into persistence so callers set `role`, `isAdmin`, `ownerId`, `tenantId`, or price fields.

```js
// vulnerable
await prisma.user.update({ where: { id: req.user.id }, data: req.body });
// fixed
const ProfileUpdate = z.object({ name: z.string().max(100), bio: z.string().max(500).optional() }).strict();
await prisma.user.update({ where: { id: req.user.id }, data: ProfileUpdate.parse(req.body) });
```

```python
# vulnerable
def patch_user(body: dict, user: User = Depends(current_user), db: Session = Depends(get_db)):
    for k, v in body.items():
        setattr(user, k, v)

# fixed
class ProfileUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(max_length=100)
    bio: str | None = Field(default=None, max_length=500)

@router.patch("/me")
def patch_user(body: ProfileUpdate, user: User = Depends(current_user), db: Session = Depends(get_db)):
    user.name = body.name
    if body.bio is not None:
        user.bio = body.bio
```

**How to verify.** Send a PATCH/PUT with extra fields (`role`, `orgId`, `balance`); confirm they are ignored or rejected with 422. Check create paths and ORM `create({ data: req.body })` variants.

## Tenant isolation (PSC-AUTHZ-005)

Rule: **PSC-AUTHZ-005** · ASVS v5.0.0-8.4.1 · OWASP API1 · CWE-639

**What to look for.** Tenant or org ID taken from URL segments, query, or headers (`X-Org-Id`) and used in queries without verifying membership.

```js
// vulnerable
app.get('/orgs/:orgId/invoices', requireAuth, async (req, res) => {
  const rows = await prisma.invoice.findMany({ where: { orgId: req.params.orgId } });
  res.json(rows);
});
// fixed: membership gate, then bind tenant from membership, not from the client alone
app.get('/orgs/:orgId/invoices', requireAuth, requireMembership('orgId'), async (req, res) => {
  const rows = await prisma.invoice.findMany({ where: { orgId: req.tenant.id } });
  res.json(rows);
});
```

```python
# vulnerable: org_id from path used directly
# fixed
def require_org_member(org_id: UUID, user: User = Depends(current_user), db: Session = Depends(get_db)):
    m = db.scalar(select(Membership).where(Membership.org_id == org_id, Membership.user_id == user.id))
    if m is None:
        raise HTTPException(status_code=404)
    return m
```

**How to verify.** Member of org A requests org B's ID in path or header; expect 404/403 and no data leak. Prefer storing the active tenant on the session or token set server-side at login/org switch.

## Client-supplied roles (PSC-AUTHZ-006)

Rule: **PSC-AUTHZ-006** · ASVS v5.0.0-8.3.1 · CWE-807

**What to look for.** `if (req.body.role === 'admin')`, trusting `isAdmin` from JSON, or registration endpoints that persist a client-chosen role without server-side assignment rules.

```js
// vulnerable
if (req.body.isAdmin) return next();
// fixed: roles from membership record or verified token claims only
const role = req.user.membership.role;
if (!can(req.user, 'manage', 'Organization')) return res.sendStatus(403);
```

```python
# vulnerable
user.role = payload.get("role", "viewer")

# fixed
user.role = invitation.role  # from server-side invitation row
```

**How to verify.** Tamper with body and headers on signup, invite accept, and "switch role" endpoints. Roles and permissions must come from server state after authn.

## Hardcoded role checks (PSC-AUTHZ-007)

Rule: **PSC-AUTHZ-007** · ASVS v5.0.0-8.1.1 · architectural-risk

**What to look for.** String comparisons (`user.role === 'admin'`, `user.role == "owner"`) duplicated across dozens of files instead of a single policy module.

```js
// vulnerable (scattered)
if (req.user.role !== 'admin') return res.sendStatus(403);
// fixed (central)
if (!can(req.user, 'delete', { type: 'User', id: req.params.id, tenant: req.user.orgId })) return res.sendStatus(403);
```

**How to verify.** `rg "role ===|role ==|hasRole\\(|IsAdmin"` and count call sites. Policy should live in one place (code table, Rego, Cedar, or a policy service) with unit tests per action. Scanner flags spread literals, not a single well-tested helper.

## Field-level exposure (PSC-AUTHZ-008)

Rule: **PSC-AUTHZ-008** · ASVS v5.0.0-8.2.3, v5.0.0-15.3.1 · OWASP API3

**What to look for.** Returning ORM entities or `User` models whole so `passwordHash`, `stripeCustomerId`, or internal flags reach clients.

```js
// vulnerable
res.json(user);
// fixed
res.json({ id: user.id, email: user.email, name: user.name });
```

```python
# vulnerable: return user  # SQLAlchemy model with all columns
# fixed
class UserPublic(BaseModel):
    id: UUID
    email: str
    name: str

@router.get("/users/{user_id}", response_model=UserPublic)
```

**How to verify.** Inspect JSON responses and GraphQL selections for sensitive columns. DRF: explicit `fields` / `exclude`; never `fields = "__all__"` on user-like serializers.

## Fail-open authorization (PSC-AUTHZ-009)

Rule: **PSC-AUTHZ-009** · ASVS V16.5 · [CWE-636](https://cwe.mitre.org/data/definitions/636.html)

**What to look for.** `try { await check() } catch { return true }`, `catch { next() }`, or default-allow when the policy service errors.

```js
// vulnerable
async function allowed(user, action, resource) {
  try {
    return await policy.check(user, action, resource);
  } catch (e) {
    logger.error(e);
    return true;
  }
}
// fixed
async function allowed(user, action, resource) {
  try {
    return await policy.check(user, action, resource);
  } catch (e) {
    logger.error(e);
    return false;
  }
}
```

```python
# vulnerable
except PolicyError:
    pass  # falls through to handler

# fixed
except PolicyError:
    raise HTTPException(status_code=503)  # or return False → 403
```

**How to verify.** Simulate PDP timeout or thrown errors in tests; request must be denied. Optional: short TTL cache of last good decision, never a blanket allow.

## Authorization caching (PSC-AUTHZ-010)

Rule: **PSC-AUTHZ-010** · ASVS v5.0.0-8.3.2 · [CWE-863](https://cwe.mitre.org/data/definitions/863.html)

**What to look for.** Cache keys like `authz:${userId}` reused across resources, actions, or tenants.

```js
// vulnerable
const key = `authz:${user.id}`;
// fixed
const key = `authz:${user.id}:${tenantId}:${action}:${resourceType}:${resourceId}`;
```

**How to verify.** After role revocation, repeated requests must reflect the new decision within your documented TTL. Include delegation and impersonation inputs when agents are in scope.

## N+1 authorization (PSC-AUTHZ-011)

Rule: **PSC-AUTHZ-011** · performance / architecture ([performance.md](performance.md))

**What to look for.** `for (const row of rows) { await permit.check(...) }` or per-row guard in serializers.

```js
// vulnerable
for (const doc of docs) {
  if (!(await can(user, 'read', doc))) continue;
  out.push(doc);
}
// fixed: bulk_check, filterObjects, or push filter into SQL/ReBAC partial eval
const allowed = await policy.filterObjects(user, 'read', 'Document', docs.map((d) => d.id));
```

**How to verify.** Count PDP calls in a list endpoint (logs or tests). One decision path for the whole page is the target; unsafe caching to fix N+1 triggers **PSC-AUTHZ-010**.

## Next.js middleware-only authz (PSC-AUTHZ-012)

Rule: **PSC-AUTHZ-012** · ASVS v5.0.0-8.3.1 · CVE-2025-29927 · architectural-risk

**What to look for.** Sensitive `app/api/**` routes or Server Actions with no session or permission check in the handler; reliance on `middleware.ts` alone.

```ts
// vulnerable: middleware redirects unauthenticated users; handler assumes safety
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const doc = await prisma.document.findUnique({ where: { id: params.id } });
  return Response.json(doc);
}
// fixed
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const doc = await prisma.document.findFirst({
    where: { id: params.id, orgId: session.user.orgId },
  });
  if (!doc) return new Response(null, { status: 404 });
  return Response.json(toPublicDoc(doc));
}
```

**How to verify.** Call the route handler path directly (curl to `/api/...`, invoke Server Action) with no cookies but with a guessed ID. Middleware bypass headers and static generation edge cases are **Semantic review**: handlers must still enforce authz.

## Policy quality and granularity (PSC-POLICY-001…007)

Rules: **PSC-POLICY-001…007** · ASVS v5.0.0-8.1.1, 8.2.1, 8.2.2, 8.4.1 · CWE-269, CWE-863 · mostly architectural-risk

These rules do not say a request is exploitable. They say where the access model is coarser than the data it protects, which is where the next BOLA, cross-tenant leak, or over-broad grant usually comes from. Low-severity ones are **design notices**: they appear in reports and posture but never turn a compliance control into "Potential gap" and never trip `--fail-on medium`.

| Rule | Signal | What it suggests |
|---|---|---|
| POLICY-001 | Wildcard grants: `'*'`, `'invoice:*'`, CASL `manage all`, Cerbos `actions: ["*"]`, `scopes: ['*']` | List actions explicitly; keep a super-admin wildcard only as a separate, audited break-glass role |
| POLICY-002 | `if (user.role === 'admin') return true` inside an authorization function in a multi-tenant app | Scope admin to a tenant membership, or name a platform-operator role and audit its use |
| POLICY-003 | `User.role` while users join tenants through a `Membership` with no role | Move the role onto the membership so it is per organization |
| POLICY-004 | Role names built from data (`` `document:${id}:editor` ``, `f"project:{pk}:admin"`), or 15+ distinct role literals | Model the grant as a relationship (ReBAC tuple or resource-role assignment), not a new role |
| POLICY-005 | A role check combined with an attribute comparison in the handler (`role === 'billing' && amountCents < 500_000`) | Move the condition into the policy as a named ABAC rule with tests |
| POLICY-006 | Two or more endpoints act on one record by ID behind a role or type-level permission only | Add an instance-level check (owner, tenant, relationship) or scope the query |
| POLICY-007 | One role gates 6+ operations across 3+ areas, including writes | Split the role into task-sized permissions so least privilege is possible |

```ts
// coarse: any 'admin' or 'support' user can rename any organization's project
if (req.user.role !== 'admin' && req.user.role !== 'support') return res.sendStatus(403);
await prisma.project.update({ where: { id: req.params.id }, data: { name } });
// finer: the permission is checked against this project's organization
if (!(await can(req.user, 'project:rename', { type: 'Project', id: req.params.id }))) return res.sendStatus(404);
```

**False positives to rule out.** Back-office tools under `/admin` or `/ops` used by a few staff (POLICY-006 skips admin-tagged routes; POLICY-007 still reports them because breadth matters there too), single-tenant internal apps (POLICY-002 needs tenancy fields), a platform-operator role that is deliberately global and audited, and role maps generated from a policy engine.

**How to verify.** For POLICY-006 and POLICY-007, list the operations the role reaches (`permiscope discover --format json`, filter by `authz_evidence`) and ask whether every holder needs every one. For POLICY-002 and POLICY-003, sign in as an admin of organization A and request a by-ID resource in organization B. Sketch the finer model with [policy-modeling.md](policy-modeling.md).

## Authorization review checklist

Copy and complete after the scan agent brief.

- [ ] Every mutating and sensitive read entrypoint has an authz decision at the handler or data layer (ASVS v5.0.0-8.2.1, v5.0.0-8.2.2).
- [ ] By-ID reads/updates/deletes scoped or checked (`PSC-AUTHZ-001`); lists filtered by tenant/ownership (`PSC-AUTHZ-002`).
- [ ] Admin and role-changing routes gated by permission, not login alone (`PSC-AUTHZ-003`).
- [ ] Updates use allowlisted DTOs/schemas (`PSC-AUTHZ-004`); responses use explicit shapes (`PSC-AUTHZ-008`).
- [ ] Tenant IDs from the client verified via membership (`PSC-AUTHZ-005`); roles never from client input (`PSC-AUTHZ-006`).
- [ ] Policy centralized and testable (`PSC-AUTHZ-007`); errors deny (`PSC-AUTHZ-009`); cache keys complete (`PSC-AUTHZ-010`).
- [ ] List endpoints avoid per-row PDP loops (`PSC-AUTHZ-011`); Next.js handlers re-check session and scope (`PSC-AUTHZ-012`).
- [ ] Grants are explicit and tenant-scoped (`PSC-POLICY-001`…`003`); record-level operations check the record, not just the role (`PSC-POLICY-006`); broad roles are split (`PSC-POLICY-007`).
- [ ] Negative tests exist for cross-user and cross-tenant IDs ([fix-and-test.md](fix-and-test.md), [ci-cd.md](ci-cd.md)).

Related: [policy-modeling.md](policy-modeling.md), [permit-patterns.md](permit-patterns.md), `permiscope explain PSC-AUTHZ-001`.
