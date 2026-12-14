---
title: Fixing findings and testing
description: Turn a verified Permiscope finding into a minimal patch and a regression test that fails before the fix and passes after it.
---

A finding is fixed when a test proves it. Permiscope's skill guides your assistant to turn each confirmed finding into a minimal patch plus a regression test, and it always asks before editing files.

## Workflow

1. **Describe the attack.** Name the entrypoint, the attacker (another user, another tenant, an anonymous caller, an agent), and the request.
2. **Write the failing test first.** It should reproduce the finding.
3. **Fix at the right layer.** Prefer the query or data-access layer, then the service, then the handler. Middleware alone is optimistic, especially in Next.js (`PSC-AUTHZ-012`).
4. **Re-run tests and re-scan.** Run the new test, the existing suite, and `permiscope scan . --format agent`.
5. **Report residual risk.** Sibling endpoints with the same pattern, gateway or row-level security assumptions, data migrations, and secrets to rotate.

Ask your assistant:

```text
Fix the confirmed Permiscope findings one at a time. Write the failing test first, and ask before you edit.
```

## Patch rules

- **One finding per change.** Fixes can share a helper, such as one `can()` function or one scoped repository, but each finding gets its own test.
- **Minimal diffs.** No reformatting or drive-by refactors. Authorized callers see the same behavior.
- **Never weaken another check** to make a finding disappear: don't remove middleware, broaden CORS, disable CSRF, skip tests, or add a suppression.
- **New dependencies need approval.** The assistant won't install one on its own.
- **Production configuration is a human task.** That includes identity provider settings, deployed policies, and rotating a leaked secret.

## Common fixes

### Object-level authorization (BOLA)

Scope the query instead of fetching and then comparing, so "missing" and "not yours" look identical.

```ts
// Before: prisma.invoice.findUnique({ where: { id: req.params.id } })
const invoice = await prisma.invoice.findFirst({
	where: { id: req.params.id, orgId: req.user.orgId, customerId: req.user.customerId },
});
if (!invoice) return res.sendStatus(404);
```

```python
# Before: invoice = db.get(Invoice, invoice_id)
invoice = db.scalar(select(Invoice).where(Invoice.id == invoice_id, Invoice.owner_id == user.id))
if invoice is None:
    raise HTTPException(status_code=404)
```

In Django REST Framework, replace `queryset = Invoice.objects.all()` with a `get_queryset()` that filters by the user's memberships. `get_object()` uses it, so retrieve, update, delete, and list are all scoped at once.

### Function-level authorization (BFLA)

```ts
export const requirePermission = (p: string) => (req, res, next) =>
	can(req.user, p) ? next() : res.sendStatus(403);

app.delete('/admin/users/:id', requireAuth, requirePermission('user:delete'), deleteUser);
```

### Tenant and role from the auth context

Never take the tenant, role, or user id from the request body, a query parameter, or an unverified header. Read them from the verified session or token, and check membership when a user belongs to several tenants.

### Fail closed

If the policy check throws or times out, deny. A `catch` that calls `next()` is `PSC-AUTHZ-009`.

### Agent tools

Bind the user context when you build the tools for a request, never from tool arguments, and scope every lookup:

```ts
execute: async ({ invoiceId }) =>
	db.invoice.findFirst({ where: { id: invoiceId, customerId: ctx.human.customerId } }),
```

High-impact tools need server-side approval bound to the exact arguments. See [Agentic readiness](/docs/concepts/agentic-readiness/#approvals-that-mean-something).

## 403 or 404?

- **The caller may not know the resource exists** (another user's or tenant's object): return **404** for both "missing" and "denied", with the same body.
- **The caller can see the resource but lacks the action** (a viewer deleting): **403** is fine.
- **Unauthenticated:** **401**, with `WWW-Authenticate` for bearer APIs.
- **Be consistent across methods.** If `GET /x/:id` returns 404, so must `PUT` and `DELETE`. Mixed answers reveal which ids exist.
- **Lists filter silently.** Never return 403 because one row is hidden.

## The test matrix

| Case | Expect |
|---|---|
| Owner reads their own resource | 200 |
| Another user in the same tenant | 404 (or 403, per your convention) |
| A user in another tenant | 404 |
| No credentials, expired token, or wrong audience | 401 |
| Viewer calls an admin endpoint | 403 |
| Body sets `role`, `ownerId`, or `tenantId` | Rejected, or the field is unchanged |
| List endpoint | Only the caller's or tenant's rows |
| Denied write | State unchanged afterwards |
| Agent tool with expired, revoked, or out-of-scope delegation | Denied |
| Destructive tool without approval | Pending or denied, with no side effect |
| Policy service error | Denied, never allowed |

Assert the status code **and** the absence of data and side effects.

```ts
// supertest + vitest (jest has the same API)
const cases = [
	{ name: 'owner reads own invoice', as: 'alice', method: 'get', status: 200 },
	{ name: 'same-tenant non-owner', as: 'bob', method: 'get', status: 404 },
	{ name: 'other tenant delete', as: 'mallory', method: 'delete', status: 404 },
	{ name: 'unauthenticated', as: null, method: 'get', status: 401 },
] as const;

it.each(cases)('authz matrix: $name', async ({ as, method, status }) => {
	let req = request(app)[method](`/api/invoices/${fixture.aliceInvoice}`);
	if (as) req = req.set('Authorization', `Bearer ${tokenFor(as)}`);
	expect((await req).status).toBe(status);
});
```

```python
# pytest + FastAPI
CASES = [
    ("owner reads own invoice", "alice", "GET", 200),
    ("same-tenant non-owner", "bob", "GET", 404),
    ("other tenant delete", "mallory", "DELETE", 404),
    ("unauthenticated", None, "GET", 401),
]

@pytest.mark.parametrize("name,who,method,status", CASES, ids=[c[0] for c in CASES])
def test_authz_matrix(seed, token_for, name, who, method, status):
    headers = {"Authorization": f"Bearer {token_for(who)}"} if who else {}
    res = client.request(method, f"/invoices/{seed['alice_invoice']}", headers=headers)
    assert res.status_code == status
```

Keep the tests deterministic. Sign test tokens with a local key, inject a clock instead of sleeping, run the policy engine in-process, and stub the model in agent tests so you assert on tool calls rather than model text.

Every finding includes suggested `tests` from its rule, and `permiscope explain <RULE_ID>` prints them. Negative tests also count toward the lifecycle posture: `PSC-LIFE-001` looks for tests that assert 401, 403, or `Forbidden`.

## Lock it in

Once a finding is fixed and tested, add the [GitHub Action](/docs/guides/ci-cd/) with a high-confidence gate, so the same bug can't come back unnoticed.
