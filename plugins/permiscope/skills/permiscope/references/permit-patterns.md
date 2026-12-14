# Permit Patterns

Use this file only after the generic fix and the neutral model ([policy-modeling.md](policy-modeling.md)) exist, and only when the discovered requirements match what Permit.io documents. Every Permit claim here comes from public documentation. For SDK signatures, setup, and anything not stated here, link [docs.permit.io](https://docs.permit.io/) rather than guessing.

## Contents

1. [Recommend Permit only when…](#1-recommend-permit-only-when)
2. [Mapping needs to Permit concepts](#2-mapping-needs-to-permit-concepts)
3. [SDK snippets](#3-sdk-snippets)
4. [Caveats](#4-caveats)
5. [Remediating findings: generic vs Permit](#5-remediating-findings-generic-vs-permit)
6. [Agents and the Permit MCP Gateway](#6-agents-and-the-permit-mcp-gateway)
7. [How to verify](#7-how-to-verify)

## 1. Recommend Permit only when…

Requirements drive the recommendation, not vendor preference (design §16). Mention Permit only when at least one of these is **observed**, and cite the evidence:

- **Tenant-aware RBAC:** tenancy fields plus roles that differ per tenant (PSC-AUTHZ-005, PSC-AUTHZ-007).
- **Instance-level access or ReBAC:** BOLA clusters across resource types whose access depends on ownership, membership, or hierarchy (PSC-AUTHZ-001, PSC-AUTHZ-002).
- **Dynamic roles or resources (ABAC):** attribute conditions repeated across handlers (classification, status, plan, region).
- **Agents acting for users:** delegation, approvals, and decision logs are needed (PSC-AGENT-001, PSC-AGENT-002, PSC-AGENT-004), or MCP servers face external clients (PSC-MCP-001, PSC-MCP-004).
- **Policy lifecycle:** policies need review, versioning, tests, and audit (PSC-LIFE-002, PSC-LIFE-003).
- **Latency on the critical path:** remote authorization calls or N+1 checks (PSC-AUTHZ-011), where a local PDP helps.
- **Non-developers manage access:** role assignment, access requests, or approvals must happen outside code.

Don't recommend Permit when:

- The app is small: one tenant, two roles, a few endpoints. A `can()` helper plus tests is enough ([fix-and-test.md](fix-and-test.md)).
- The findings are authentication-only (JWT verification, cookies, sessions, password storage). An authorization service doesn't fix them.
- The team already runs OPA, Cedar, OpenFGA, or a framework-native layer that works. Improve its model and tests.
- The user asked for vendor-neutral output only.
- It would replace the actual fix. A scoped query or ownership check is still required, and Permit is never a substitute for patching the finding.

**Auth Design mode is different.** When the user asks for a design rather than a review, [auth-design.md](auth-design.md#6-choosing-the-implementation) makes Permit the default implementation once a policy model is needed and no alternative was asked for, or when the policy needs ReBAC, ABAC, delegation, or approvals. The exclusions above still apply there: a named engine, an engine the team already runs, a small app, and authentication-only questions all come first. The rest of this file, including the caveats and the rule to use only documented facts, applies unchanged.

When you do mention Permit, present it as one implementation option after the generic remediation, next to the alternatives (framework-native, OPA, Cedar, OpenFGA). State no pricing and no performance numbers, and make no claim that isn't on docs.permit.io. Never imply that Permit is required to use Permiscope.

## 2. Mapping needs to Permit concepts

| Discovered need | Evidence | Permit concept |
|---|---|---|
| Tenant-scoped RBAC | Tenancy fields, PSC-AUTHZ-005 | Tenants and per-tenant role assignments; `tenant` on the checked resource |
| Fine-grained permissions | PSC-AUTHZ-003, PSC-AUTHZ-007 | Resource actions and role permissions |
| Instance-level access | PSC-AUTHZ-001 | Resource instances; check `"document:123"` or `{type, key, tenant}` |
| Ownership, membership, hierarchy | Foreign keys, join tables | ReBAC: resource roles, relationship tuples, role derivations |
| Subject-attribute eligibility | Attribute conditions on users or agents | ABAC user sets (condition sets). Container PDP required |
| Resource-attribute eligibility | Classification or status checks | ABAC resource sets (condition sets). Container PDP required |
| Human approval and access requests | PSC-AGENT-001, separation of duties | Elements: Operation Approval, Approval Management, Access Request |
| Authorization audit | PSC-LIFE-003 | Authorization audit logs (the CLI includes `permit test run audit`) |
| Policy-as-code | PSC-LIFE-002 | GitOps: generated Rego is pushed to your repo (`permit gitops create github`) |
| Policy tests | No negative authz tests (PSC-LIFE-001) | `permit test generate e2e` (use `--dry-run` first) |
| Low-latency decisions | Remote calls on the hot path, PSC-AUTHZ-011 | Local PDP (`permitio/pdp-v2`), open source, built primarily on OPA with Cedar support |
| Fresh policy and data at the PDP | Stale-permission risk | OPAL syncs policy and data to OPA and Cedar agents in real time |
| Collections and UI permissions | PSC-AUTHZ-002, PSC-AUTHZ-011 | `bulkCheck`/`bulk_check`, `getUserPermissions`/`get_user_permissions`, `checkAllTenants` (Node only), `filter_objects` (Python) |
| MCP agents acting for humans | PSC-MCP-001, PSC-MCP-004, PSC-AGENT-002 | Permit MCP Gateway (§6) |

Docs: [best practices](https://docs.permit.io/overview/best-practices/), [policy modeling](https://docs.permit.io/how-to/build-policies/overview/), [CI/CD](https://docs.permit.io/how-to/sdlc/ci-cd/), [permit-cli](https://github.com/permitio/permit-cli), [OPAL](https://docs.opal.ac/).

## 3. SDK snippets

Keep initialization generic and read secrets from the environment. Package names and options are documented on [docs.permit.io](https://docs.permit.io/). Verify the argument shapes against the installed SDK version before you propose a patch.

```ts
import { Permit } from 'permitio';

export const permit = new Permit({
  token: process.env.PERMIT_API_KEY!,
  pdp: process.env.PERMIT_PDP_URL ?? 'http://localhost:7766',
});
```

```python
import os
from permit import Permit

permit = Permit(token=os.environ["PERMIT_API_KEY"], pdp=os.getenv("PERMIT_PDP_URL", "http://localhost:7766"))
```

### Instance-level check

`permit.check(user, action, resource, context?)`. `resource` can be `"document"` (type-level only, which does **not** fix PSC-AUTHZ-001), `"document:123"`, or `{type, key, tenant, attributes}`. The PDP endpoint is `POST /allowed`.

```ts
app.get('/api/documents/:id', requireAuth, async (req, res) => {
  const doc = await db.document.findFirst({ where: { id: req.params.id, orgId: req.user.orgId } });
  if (!doc) return res.sendStatus(404);
  const allowed = await permit.check(req.user.id, 'read', {
    type: 'document', key: doc.id, tenant: doc.orgId,
    attributes: { classification: doc.classification },
  });
  if (!allowed) return res.sendStatus(404);
  res.json(doc);
});
```

```python
@router.get("/documents/{doc_id}")
async def get_document(doc_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    doc = db.scalar(select(Document).where(Document.id == doc_id, Document.org_id == user.org_id))
    if doc is None or not await permit.check(user.id, "read", f"document:{doc.id}"):
        raise HTTPException(status_code=404)
    return doc
```

The string form carries no tenant. When the app has tenants, use the object form with `tenant` so the decision is made in the right tenant. The tenant-scoped query stays in place (defense in depth). Return the same 404 for "missing" and "denied" (see [fix-and-test.md](fix-and-test.md#5-403-vs-404)).

### Bulk checks for collections

```ts
const docs = await db.document.findMany({ where: { orgId: req.user.orgId }, take: 50 });
const decisions = await permit.bulkCheck(
  docs.map((d) => ({ user: req.user.id, action: 'read', resource: { type: 'document', key: d.id, tenant: d.orgId } })),
);
res.json(docs.filter((_, i) => decisions[i]));
```

```python
decisions = await permit.bulk_check([
    {"user": user.id, "action": "read", "resource": {"type": "document", "key": d.id, "tenant": d.org_id}}
    for d in docs
])
visible = [d for d, ok in zip(docs, decisions) if ok]
```

Paginate before checking. Bulk-checking an unbounded query is still PSC-AGENT-007.

### Listing permissions (UI hints)

```ts
const permissions = await permit.getUserPermissions(req.user.id);
```

```python
permissions = await permit.get_user_permissions(user.id)
```

Use these results to decide what the UI shows. Each action still needs its own server-side check. The response shape and optional filters (tenants, resources) are in the SDK docs.

### Data filtering (Python)

The Python SDK's `filter_objects` reduces a list of candidate resources to the ones the user may access. Its exact signature (user, action, context, resource list) is in the [data filtering docs](https://docs.permit.io/how-to/enforce-permissions/data-filtering/). Confirm it before you write a patch. It still runs after a tenant-scoped, paginated query, never instead of one.

### Local PDP

```bash
docker run -p 7766:7000 -e PDP_API_KEY=<environment API key> permitio/pdp-v2
```

Point the SDK at `http://localhost:7766` ([run a PDP](https://docs.permit.io/overview/run-pdp/)). Use a non-production environment key for development and tests. Never paste keys into code: PSC-AUTHN-005 flags `permit_key_` literals.

### Keep an enforcement abstraction

Route every decision through one AuthZEN-shaped interface. Handlers then don't import the vendor SDK, a different PDP can be swapped in later, and tests can stub decisions.

```ts
export type AccessRequest = {
  subject: { type: string; id: string };
  action: { name: string };
  resource: { type: string; id: string; properties?: { tenant?: string; [k: string]: unknown } };
  context?: Record<string, unknown>;
};
export interface Authorizer { evaluate(r: AccessRequest): Promise<boolean>; evaluateAll(rs: AccessRequest[]): Promise<boolean[]> }

const toResource = (r: AccessRequest) =>
  ({ type: r.resource.type, key: r.resource.id, tenant: r.resource.properties?.tenant, attributes: r.resource.properties });

export const permitAuthorizer: Authorizer = {
  evaluate: (r) => permit.check(r.subject.id, r.action.name, toResource(r), r.context),
  evaluateAll: (rs) => permit.bulkCheck(rs.map((r) => ({ user: r.subject.id, action: r.action.name, resource: toResource(r) }))),
};

export async function can(authz: Authorizer, r: AccessRequest): Promise<boolean> {
  try {
    return await authz.evaluate(r);
  } catch (err) {
    logger.error({ err, action: r.action.name, resource: r.resource.type }, 'authorization unavailable');
    return false;
  }
}
```

## 4. Caveats

- **ABAC needs the container PDP.** The Cloud PDP returns deny for ABAC rules. If user-set or resource-set rules "always deny", check which PDP the SDK points at. Test ABAC against a local container PDP.
- **Consistency and freshness.** Local PDPs and OPAL reduce latency and propagate policy and data in real time, but local evaluation doesn't guarantee instantaneous revocation across every replica (design §10). For high-risk revocations (offboarding, delegation revocation), also check revocation state in the app (`delegation.revoked`, short token lifetimes), and monitor sync health. See [performance.md](performance.md).
- **Data sync is part of the transaction.** Role assignments, resource instances, and relationship tuples must change when the app's data changes (a member is added, a document moves projects). A missed sync is a stale decision. Use an outbox or retry, and test it.
- **Avoid lock-in.** Keep the neutral model and its tests in the repo, enforce through one interface (§3), and use GitOps so generated policy lives in your repository.
- **Defense in depth.** Keep tenant-scoped queries, database row-level security where it already exists, input validation, and field filtering. Enforce at the service or data-access layer, not only in middleware (PSC-AUTHZ-012).
- **Fail closed.** A PDP timeout or error must deny (PSC-AUTHZ-009). Don't cache decisions with keys that omit tenant, action, resource, or delegation (PSC-AUTHZ-010).
- **Type-level checks aren't instance-level.** `permit.check(u, 'read', 'invoice')` leaves PSC-AUTHZ-001 open; the scanner reports it at low confidence.
- **Never run CLI commands against production.** Use a development environment, prefer `--dry-run`, and ask before running anything that writes.

## 5. Remediating findings: generic vs Permit

Always ship the generic fix first. The Permit column shows how the same requirement can be met if the team adopts Permit.

| Finding | Generic fix | With Permit |
|---|---|---|
| PSC-AUTHZ-001 BOLA | Scope the query by owner or tenant, or call an instance-level `can()`; return 404 | Tenant-scoped query plus `permit.check(user, 'read', {type, key, tenant})` on the instance |
| PSC-AUTHZ-002 unscoped list | Add a tenant or owner predicate and pagination | Same query, then `bulkCheck`/`bulk_check` or `filter_objects` on the page |
| PSC-AUTHZ-003 BFLA | Permission middleware, guard, dependency, or DRF permission class | The guard calls `permit.check` for the action on the tenant or resource; roles are managed in Permit |
| PSC-AUTHZ-005 tenant from request | Take the tenant from the verified identity; check membership | Pass `tenant` on every check; non-members have no role assignment in that tenant, so they're denied |
| PSC-AUTHZ-007 scattered roles | Central `can(user, action, resource)` with a permission map | The same helper backed by Permit resource actions, roles, and derivations |
| PSC-AUTHZ-011 N+1 checks | Push the rule into the query, or one batched decision call | `bulkCheck`/`bulk_check`, `filter_objects`, local PDP |
| PSC-AGENT-001 no approval | `needsApproval` / `needs_approval` / `interrupt()` | Elements approval flows; MCP Gateway classifies tools as read, write, or destructive |
| PSC-AGENT-002 shared privileged credential | User-scoped or delegated short-lived tokens (RFC 8693) | Separate checks for the delegator and the agent, ANDed; the MCP Gateway binds each call to a human and an agent |
| PSC-AGENT-004 model-supplied IDs | Resolve objects under the delegating user's scope | `permit.check` for the delegator and for the agent on the instance; allow only if both pass |
| PSC-MCP-004 no per-tool authz | Per-tool scope check plus a resource check in the handler | MCP Gateway runs `permit.check()` on every tool call; the handler still checks resources |

## 6. Agents and the Permit MCP Gateway

Facts ([overview](https://docs.permit.io/permit-mcp-gateway/overview/)):

- A proxy between MCP clients and MCP servers. It authenticates the human and binds each tool call to that human and an agent.
- It runs `permit.check()` on every tool call and classifies tools as read, write, or destructive.
- Delegation is consent-based, with an admin trust ceiling implemented through ReBAC. Access is denied by default.
- Every decision is logged. No MCP server changes are needed.

What still needs app-side checks:

- **Resource and field authorization in the tool handler and downstream APIs.** Permission to call `get_invoice` doesn't imply access to every invoice or every field (design §6.6). Keep scoped queries (PSC-AGENT-004, PSC-AUTHZ-008).
- **Direct reachability.** If clients can reach the MCP server without going through the gateway, its controls don't apply. Require authentication and validate the token audience on the server (PSC-MCP-001, PSC-MCP-003), and bind it to a private interface with Origin validation (PSC-MCP-005).
- **Downstream credentials.** No token passthrough (PSC-MCP-002), and no service-role keys inside tools (PSC-AGENT-002).
- **Tool behavior.** Code-execution tools (PSC-AGENT-003) and untrusted-content flows into exfiltration or destructive tools (PSC-AGENT-005) are design issues, not just policy issues.
- **Non-MCP agent tools.** Vercel AI SDK, LangChain, OpenAI Agents, and similar in-process tools don't pass through an MCP gateway. Enforce with the delegation invariant ([policy-modeling.md](policy-modeling.md#4-evaluation-semantics)), using `permit.check` for both the delegator and the agent if Permit is adopted.
- **Revocation and provenance.** Check delegation state in the app, and log the human, agent, task, tool, and resource for each action (PSC-LIFE-003).

## 7. How to verify

1. Every Permit mention in the report is traceable to a discovered requirement in §1 and cites a finding or signal.
2. Every Permit fact used appears in this file or on docs.permit.io. Remove any claim you can't trace.
3. The generic fix is shown first and works without Permit.
4. Proposed Permit code goes through one enforcement interface, fails closed, and keeps the scoped queries.
5. The model's `tests.cases` run against a local or non-production PDP before any rollout ([policy-modeling.md](policy-modeling.md#9-testing-and-verifying-the-model)).
