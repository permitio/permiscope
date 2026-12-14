# Authorization Performance Reference

Use this file to assess authorization performance as a security property. Slow or expensive checks get cached unsafely, batched incorrectly, skipped under load, or bypassed on failure. Read it alongside [authorization.md](authorization.md) for decision correctness and [agentic-security.md](agentic-security.md) for agent-driven volume.

**Conventions.** `PSC-…` means the deterministic scanner raises candidates for the check; verify each one. **Semantic review** means the scanner does not cover the check. Performance findings are usually `architectural-risk`; escalate one to `vulnerability` only when you can show a wrong decision, such as a cross-user cache hit, a fail-open path, or a leaked count. Before reporting, rule out other enforcement layers: gateway quotas, global middleware, ORM scopes, and database row-level security (RLS).

## Contents

1. [Why performance is a security topic](#why-performance-is-a-security-topic)
2. [N+1 authorization checks](#n1-authorization-checks)
3. [Data filtering vs post-filtering](#data-filtering-vs-post-filtering)
4. [Expensive relationship lookups](#expensive-relationship-lookups)
5. [Remote vs local PDP](#remote-vs-local-pdp)
6. [Cache correctness](#cache-correctness)
7. [Stale authorization data and revocation](#stale-authorization-data-and-revocation)
8. [Agentic amplification](#agentic-amplification)
9. [Failure behavior](#failure-behavior)
10. [Profiling and load testing](#profiling-and-load-testing)
11. [Performance review checklist](#performance-review-checklist)

## Why performance is a security topic

- **Unsafe caching:** decisions cached under incomplete keys return another user's, tenant's, or resource's answer (`PSC-AUTHZ-010`, [CWE-863](https://cwe.mitre.org/data/definitions/863.html)).
- **Fail-open under load:** PDP timeouts breed `catch → allow` fallbacks and "temporarily disable authz" flags (`PSC-AUTHZ-009`, [CWE-636](https://cwe.mitre.org/data/definitions/636.html)).
- **Post-filtering:** authorizing after pagination leaks counts and existence, and tempts teams to drop the filter.
- **Stale data:** fast paths such as roles embedded in tokens, PDP replicas, and materialized permissions delay revocation (ASVS v5.0.0-8.3.2).
- **Agentic amplification:** agents issue far more calls, list requests, and decisions per task than humans, so per-item checks and unbounded lists become outages or bulk-extraction paths (`PSC-AGENT-007`; OWASP API4, LLM10).
- Report each performance issue with its security consequence, not as tuning advice.

## N+1 authorization checks

Rule: `PSC-AUTHZ-011` flags a permission call inside `for`, `.map`, `.forEach`, `.filter`, a comprehension, or `Promise.all` over a collection. It defaults to `low`; raise it when the loop sits on a list, search, or agent-exposed endpoint.

**What to look for.**
- `check()`, `can()`, `has_perm()`, or `has_object_permission()` called per item.
- `Promise.all(items.map(i => pdp.check(…)))`, which makes N concurrent PDP calls and turns into a self-inflicted load spike.
- GraphQL field resolvers that authorize per node.
- Permission helpers that run DB queries internally, hiding N+1 queries inside "one" check.
```ts
// vulnerable: one PDP round trip per document
const visible = [];
for (const d of docs) if (await pdp.check(user, 'read', { type: 'document', id: d.id })) visible.push(d);
```
```ts
// fixed: one AuthZEN batch call; a missing or malformed result counts as deny
const r = await fetch(`${PDP_URL}/access/v1/evaluations`, { method: 'POST', headers, body: JSON.stringify({
  subject: { type: 'user', id: user.id }, action: { name: 'read' },
  evaluations: docs.map((d) => ({ resource: { type: 'document', id: d.id } })),
  options: { evaluations_semantic: 'execute_all' },
}) });
const { evaluations = [] } = await r.json();
const visible = docs.filter((_, i) => evaluations[i]?.decision === true);
```
```py
# vulnerable (FastAPI): per-item decisions in a comprehension
visible = [d for d in docs if await pdp.check(user, "read", d)]
# fixed (DRF): filter in get_queryset(); list views never call has_object_permission
def get_queryset(self):
    return Document.objects.filter(project__members=self.request.user)
```

**Batch options.** Pick whatever the stack already uses; all are legitimate.
- **[OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0-final.html)** (Final, 2026-01-12): `POST /access/v1/evaluations`, where top-level `subject`/`action`/`resource`/`context` act as defaults for each item. `evaluations_semantic` is `execute_all` (one decision per item, used for filtering), `deny_on_first_deny` (all-or-nothing, e.g. bulk delete), or `permit_on_first_permit` (any-of). `/access/v1/search/{subject,resource,action}` answers "which resources can this subject access?".
- **OpenFGA:** `BatchCheck` for many checks, and `ListObjects` for "objects this user has relation R with". Results are bounded by server limits, so a truncated list looks like missing access.
- **Cerbos:** `CheckResources` evaluates many resources and actions in one request. `PlanResources` returns a query plan (always allowed, always denied, or conditional) to translate into a DB filter.
- **OPA:** batch inputs in one query, or run partial evaluation through the Compile API (`/v1/compile`, with `input.resource` unknown) to produce residual conditions that you translate into SQL.
- **Permit.io:** `bulkCheck` (Node) / `bulk_check` (Python), `getUserPermissions` / `get_user_permissions`, and `filter_objects` (Python) for [data filtering](https://docs.permit.io/how-to/enforce-permissions/data-filtering/).
- **Framework-native:** DRF `get_queryset()` and filter backends, django-guardian `get_objects_for_user`, CASL `accessibleBy`.

**How to verify.** Count decisions per request on a representative list call, using a trace span or log. Confirm that the batch path preserves per-item semantics: the same subject, action, and context, order-aligned results, and deny for a missing result. **Common false positives:** loops over a small constant set (e.g. three actions to render UI buttons) against an in-process engine; loops that execute once per request.

## Data filtering vs post-filtering

**Semantic review.** The scanner flags unscoped collection queries (`PSC-AUTHZ-002`), but not post-filter leaks. When authorization depends on data, filter in the query.

**What to look for.**
- A page fetched first and filtered second, which yields short or empty pages. Clients and agents then page forever, or someone raises the page size.
- `total`/`count` computed over the unfiltered query, which reveals how many hidden records exist.
- Cursors or `next` tokens that encode unauthorized IDs, and search facets or aggregates computed over unauthorized rows.
- `.filter(can)` after `findMany`/`.all()` on endpoints that also return counts.
```py
# vulnerable (SQLAlchemy): page first, authorize second, count everything
rows = db.scalars(select(Doc).order_by(Doc.id).limit(50).offset(off)).all()
items = [d for d in rows if can_read(user, d)]
total = db.scalar(select(func.count()).select_from(Doc))
# fixed: one predicate drives both the page and the count
q = select(Doc).where(Doc.tenant_id == user.tenant_id, readable_by(user))
items = db.scalars(q.order_by(Doc.id).limit(50).offset(off)).all()
total = db.scalar(select(func.count()).select_from(q.subquery()))
```
```ts
// fixed (Prisma): tenant and relationship predicates live in `where`, shared by page and count
const where = { orgId: s.orgId, OR: [{ ownerId: s.userId }, { members: { some: { userId: s.userId } } }] };
const [items, total] = await Promise.all([db.doc.findMany({ where, take: 50, skip }), db.doc.count({ where })]);
```
**Engine-assisted filtering:**
- OPA partial evaluation or Cerbos `PlanResources`, translated into SQL.
- OpenFGA `ListObjects` or AuthZEN resource search, applied as `WHERE id = ANY(:ids)` (bounded).
- Permit `filter_objects`.
- Postgres RLS.

**How to verify (RLS).**
- Every tenant table has `ENABLE ROW LEVEL SECURITY` and a `CREATE POLICY`.
- The app's DB role is not the table owner (owners bypass RLS unless `FORCE ROW LEVEL SECURITY` is set), not a superuser, and not `BYPASSRLS`.
- Tenant context is set per transaction (`SET LOCAL`, or `set_config(…, true)`). Session-level settings leak to the next request on a pooled connection.

**Common false positives.** Post-filtering over a small, fully loaded, already tenant-scoped set with no exposed count; report it as hardening.

## Expensive relationship lookups

**Semantic review.** ReBAC-style checks (folder → parent folder → workspace → org; nested groups; sharing chains) written as recursive application code issue one or more queries per hop, per item.

**What to look for.** Recursive permission functions that `await` DB calls, unbounded depth, no cycle guard, and a recursive CTE executed per item inside a loop.
```ts
// vulnerable: two queries per ancestor, per item, unbounded depth, no cycle guard
async function canRead(userId: string, folderId: string | null): Promise<boolean> {
  if (!folderId) return false;
  if (await db.share.findFirst({ where: { folderId, userId } })) return true;
  const f = await db.folder.findUnique({ where: { id: folderId } });
  return canRead(userId, f?.parentId ?? null);
}
```
```sql
-- fixed: one round trip; UNION (not UNION ALL) discards repeated rows, so cycles terminate
WITH RECURSIVE anc AS (
  SELECT id, parent_id FROM folder WHERE id = :folder_id
  UNION SELECT f.id, f.parent_id FROM folder f JOIN anc ON f.id = anc.parent_id)
SELECT EXISTS (SELECT 1 FROM share s JOIN anc ON s.folder_id = anc.id WHERE s.user_id = :uid);
```
**Remediation, in order of disruption:**
1. Denormalize decision keys (`tenant_id`, `org_id`) onto child rows, so common checks become a column comparison.
2. Model hierarchy with a closure table or materialized path.
3. Materialize computed permissions with event-driven invalidation. This is a cache, so apply [cache correctness](#cache-correctness).
4. Move relationship evaluation to a graph-capable engine (Zanzibar-style, such as OpenFGA or Permit ReBAC) that resolves and batches traversal.

**How to verify.** Check the depth bound, cycle handling, and failure behavior: a failed lookup must deny. Measure worst-case subjects, such as members of many groups or admins of very large orgs, against the latency budget. **Common false positives:** shallow fixed hierarchies (e.g. org → project) resolved with a join.

## Remote vs local PDP

**Semantic review.**

**What to look for.**
- PDP calls on hot paths, sequential `await`s of independent decisions, no connection reuse or keep-alive, and per-call TLS handshakes. Remote-PDP p99 latency compounds with the number of sequential decisions per request.
- Colocated evaluation (sidecar or in-process: an OPA sidecar, Cerbos, Permit's container PDP `permitio/pdp-v2` ([docs](https://docs.permit.io/overview/run-pdp/)), embedded Cedar or Casbin). It removes the network hop but creates replicas that must stay current.

**Freshness tradeoffs.**
- Local evaluation does not guarantee instantaneous revocation across every replica. Policy and data reach replicas asynchronously, either pushed (e.g. [OPAL](https://docs.opal.ac/) streams policy and data updates to OPA and Cedar agents) or polled (OPA bundles).
- Define a freshness SLO ("a revoked role is denied at every PDP within N seconds"), measure it, and alert on replica data age.
- For revocation-critical decisions (account disable, admin demotion, delegation revocation), read the authoritative source, or use consistency tokens or higher-consistency reads where the engine supports them.
- **Feature parity:** confirm the deployment mode evaluates the policy features in use. For example, Permit's cloud PDP returns deny for ABAC rules, which need the container PDP. Unsupported features should deny (verify that they do), but the resulting outages push teams toward unsafe workarounds.
- **Startup:** the service must not accept traffic before its local PDP has loaded policy and data (gate the readiness probe), and an empty policy must deny.

**How to verify.** Read the PDP client config (URL, timeout, retries, keep-alive), the deployment manifests (is there a sidecar? how many replicas?), and the sync mechanism. Record whether a freshness SLO is observed or missing. **Common false positives:** a remote PDP on low-volume admin paths with sound timeouts and fail-closed handling.

## Cache correctness

Rule: `PSC-AUTHZ-010` (a cache key template with no resource, tenant, or action identifier; CWE-863, ASVS v5.0.0-8.3.2). Full key completeness, TTL, and invalidation are **Semantic review**.

**What to look for.** A cached decision is valid only if every input that can change the decision is in the key or bounded by the TTL:
- the subject id **and** type (human, agent, service), plus the acting agent when it differs from the delegator;
- the tenant or org;
- the action;
- the resource type **and** instance id (a type-level key reuses one object's decision for every object);
- decision context: delegation id and expiry, task scope, approval state, and IP/time/risk attributes;
- the policy and data version (policy revision, per-user `authz_version`), so that updates invalidate implicitly.
```ts
cache.set(`perm:${user.id}:${action}`, allowed);   // vulnerable: no tenant, no resource
const canCached = _.memoize(can);                 // vulnerable: lodash keys on the first argument only
await canCached(user, 'read', docA);              // true
await canCached(user, 'delete', docB);            // returns the cached `true`
```
```ts
// fixed: full decision key, versioned; TTL bounded by the freshness SLO and delegation expiry
const key = ['authz', policyRev, tenantId, sub.type, sub.id, delegation?.id ?? '-', action, resource.type, resource.id].join('|');
const ttl = Math.min(FRESHNESS_SLO_S, delegation ? secondsUntil(delegation.expiresAt) : Infinity);
await cache.set(key, allowed, { ttl });
```
```py
@lru_cache(maxsize=10_000)           # vulnerable: process lifetime, never sees revocation, no resource/tenant
def can(user_id: str, action: str) -> bool: ...
def can(request, action, resource):  # fixed: per-request memo (dict created by middleware per request)
    memo, key = request.state.authz_memo, (action, resource.type, resource.id)
    if key not in memo: memo[key] = pdp.check(request.state.principal, action, resource)
    return memo[key]
```
**Per-request memoization is the safe default.** A request-scoped dict, Node `AsyncLocalStorage`, Python `contextvars`, React `cache()` in server components, or a new GraphQL DataLoader per request removes duplicate checks without crossing users or outliving revocation.
- **TTL vs revocation:** a shared-cache TTL is a revocation delay. It must be ≤ the freshness SLO and ≤ the remaining lifetime of any delegation or token the decision relied on. Prefer event-driven invalidation (a role, membership, relationship, or delegation change bumps a version) over long TTLs.
- **Negative caching:** caching denies is safe for confidentiality but delays newly granted access, so keep those TTLs short. Never cache errors or timeouts as decisions of either kind.
- **Response caches:** per-user responses through shared HTTP/CDN caches need `Cache-Control: private` or `no-store`. Framework data caches (e.g. Next.js `unstable_cache` / `'use cache'`) are cross-request, so include subject and tenant in the key or don't cache authorized data. Redis caches shared across tenants need the tenant in every key.

**How to verify.** Find every cache that touches decisions or authorization-filtered data (`cache.set`, `redis.set`, `lru_cache`, `memoize`, `unstable_cache`, CDN config). List the decision inputs from the policy and diff them against the key. Then find the invalidation path for role, membership, relationship, and delegation changes. **Common false positives:** caching policy bundles or JWKS (these are not decisions); per-request caches; keys built from an opaque hash that demonstrably covers every input (read the hash input).

## Stale authorization data and revocation

**Semantic review.** ASVS v5.0.0-8.3.2 requires authorization changes to apply immediately.

**What to look for.** Every place a decision input is copied and can outlive its source:
- roles, permissions, or tenant lists embedded in JWTs or session objects at login;
- decision caches and materialized permission tables;
- PDP replicas and policy/data sync lag;
- long-running jobs, agent tasks, and queued messages that hold tokens or precomputed grants;
- refresh flows that re-mint tokens without re-reading current roles.
```ts
// vulnerable with long-lived tokens: a demoted admin stays admin until `exp`
if (claims.role === 'admin') return next();
// fixed: current roles from the source of truth or the PDP, memoized per request
const principal = await loadPrincipal(claims.sub);
if (await pdp.check(principal, 'manage', { type: 'org', id: principal.orgId })) return next();
```
**Recommend:**
- Short-lived tokens that carry identity, not fine-grained permissions.
- A per-user `authz_version` checked on sensitive operations.
- Push invalidation on role, membership, and delegation changes.
- Revocation regression tests in CI ([ci-cd.md](ci-cd.md)): revoke, then assert the next request is denied within the SLO.

**How to verify.** For each copy, find its lifetime and its invalidation trigger. **Common false positives:** tokens that carry only identity and an issuer-side session id checked on use.

## Agentic amplification

Rule: `PSC-AGENT-007` (unbounded collection endpoint; [CWE-770](https://cwe.mitre.org/data/definitions/770.html), OWASP API4 Unrestricted Resource Consumption, LLM10 Unbounded Consumption). Budgets and rate-limit keys are **Semantic review**. An endpoint that is fine for a human (one page of their own invoices) becomes a bulk-extraction path when an agent loops over it thousands of times and aggregates across tools. Report this as an agentic amplification risk, distinct from an authorization vulnerability.

**What to look for.** `findMany()` / `.all()` / `SELECT` without a limit on list, search, and export endpoints; client-controlled page sizes without a server cap; batch endpoints without a max batch size; rate limits keyed only by IP.
```ts
res.json(await db.invoice.findMany({ where: { customerId: req.user.customerId } }));   // vulnerable: unbounded
const take = Math.min(Number(req.query.limit) || 50, 100);                              // fixed: server-enforced cap
res.json(await db.invoice.findMany({ where: { customerId: req.user.customerId }, take, orderBy: { id: 'asc' } }));
```
```py
@router.get("/invoices")   # fixed (FastAPI): bounded by validation; DRF: DEFAULT_PAGINATION_CLASS + max_page_size
def list_invoices(limit: int = Query(50, ge=1, le=100), user=Depends(current_user)): ...
```
**Controls to recommend:**
- Server-enforced page-size and batch-size caps on every list, search, export, and bulk endpoint.
- Rate limits and quotas keyed by agent id, delegating user, tenant, and task, not only by IP or API key (e.g. DRF `ScopedRateThrottle`, gateway quotas).
- Per-task budgets (max tool calls, items read, decisions, and spend) that stop the task or require approval when exceeded.
- Batch decision APIs for agent tools ([N+1](#n1-authorization-checks)), and resource search or `ListObjects` for discovery instead of probing IDs.
- Monitoring for enumeration signals: sequential IDs, and high 403/404 ratios per agent or task.

See [agentic-security.md](agentic-security.md) for delegation and approvals, and [mcp-security.md](mcp-security.md) for tool-level limits.

**How to verify.** Look for limits at a gateway or API-management layer before reporting. **Common false positives:** endpoints over inherently small, fixed sets (enums, a user's own settings).

## Failure behavior

Rule: `PSC-AUTHZ-009` (authorization fails open on error; CWE-636, ASVS V16.5). Degraded-mode design and SDK error semantics are **Semantic review**.

**What to look for.**
- `catch`/`except` blocks in auth or permission functions that return `true`, call `next()` without an error, or set `allowed = true`.
- `.catch(() => true)`.
- `if (!PDP_URL) return true`, or `AUTHZ_ENABLED=false` as a default.
- Checks skipped when the PDP client is not initialized.
- "Allow unless the response says deny" logic.
- Fallbacks to coarse role claims ("PDP down → allow admins").
- Circuit breakers whose open state skips the check.
```ts
try { allowed = await pdp.check(sub, action, resource); } catch { allowed = true; }  // vulnerable: outage = allow all
const ok = await pdp.check(sub, action, resource).catch(() => true);                // vulnerable
if (decision?.deny !== true) return next();                                          // vulnerable: undefined allows
```
```ts
// fixed (Express): bounded timeout, deny on any error, 503 so the outage is visible
try {
  if ((await pdp.check(sub, action, resource, { signal: AbortSignal.timeout(200) })) !== true) return res.sendStatus(403);
} catch (err) {
  log.warn({ err }, 'authz unavailable'); metrics.increment('authz.error');
  return res.sendStatus(503);
}
next();
```
```py
try:
    allowed = pdp.check(principal, action, resource, timeout=0.2) is True
except PDPError:
    allowed = True   # vulnerable. fixed: log, emit a metric, allowed = False (or return 503)
```
**Required behavior:**
- Explicit client timeouts shorter than the request deadline; bounded retries with jitter, only for idempotent decision calls.
- An open circuit breaker results in deny (403/503), never in a skipped check.
- Degraded modes are pre-declared, narrower than normal policy, and reviewed. For example, serving cached allow decisions younger than the freshness SLO is acceptable for low-risk reads only, never for writes, admin actions, payments, or destructive tools.
- Read the SDK: does `check()` throw, return `false`, or return a default on network errors? Confirm that wrappers do not invert that behavior.

**How to verify.** Trace the error path of each decision call through to the HTTP response, and look for tests that simulate PDP failure and assert deny. **Common false positives:** `catch` blocks that rethrow or return `false`; failover to a second PDP replica that evaluates the same policy.

## Profiling and load testing

**Semantic review.** The scanner cannot measure, so recommend:
- **Budgets:** p50/p99 targets per decision and for total authorization time per request, derived from the endpoint's latency SLO. Track decisions per request and per agent task.
- **Instrumentation:** trace spans around each decision call (e.g. OpenTelemetry), with decision count, cache hit/miss, PDP latency, and data age as attributes. Profile policies with engine tooling (`opa eval --profile`, `opa bench`).
- **Representative decision tests:** use a production-like data shape (relationship depth, group fan-out, roles per user, tenant count, list sizes) and worst-case subjects (super-admins, members of thousands of groups, large orgs). Run with both cold and warm caches.
- **Audit-log replay:** replay recorded decisions against a new policy, engine, or cache layer, then diff the decisions (correctness) and latency (performance). OPA decision logs and Permit's `permit test run audit` are two ways to do this.
- **Failure drills:** make the PDP unavailable, slow, malformed, or stale, and assert deny or 503 with no allow.
- **Revocation timing:** revoke a role or delegation under load, and measure time-to-deny at every replica against the freshness SLO.
- Run these in pre-production, as described in [ci-cd.md](ci-cd.md). Never run them against production without explicit approval.

## Performance review checklist

- [ ] There are no per-item authorization calls in loops on list, search, or agent-exposed paths (`PSC-AUTHZ-011`).
- [ ] Batch decision APIs preserve per-item semantics and treat a missing result as deny.
- [ ] Collections are filtered in the query, and counts, cursors, and facets use the same authorized predicate.
- [ ] DRF list views filter in `get_queryset()`.
- [ ] Where RLS is used, it has `FORCE`, a non-owner role, and per-transaction tenant context.
- [ ] Recursive relationship checks are bounded, cycle-safe, and resolved in one round trip, or delegated to a graph-capable engine.
- [ ] PDP calls are off hot loops with connection reuse, and colocated evaluation was considered where latency matters.
- [ ] A freshness SLO for policy/data propagation is defined and measured.
- [ ] Revocation-critical checks read an authoritative source.
- [ ] Services do not serve traffic before PDP policy and data are loaded, and an empty policy denies.
- [ ] Every decision cache key includes subject and type, tenant, action, resource instance, delegation/task context, and policy/data version (`PSC-AUTHZ-010`).
- [ ] There is no process-lifetime memoization of decisions (`lru_cache`, `memoize`); per-request memoization is used instead.
- [ ] Shared-cache TTL ≤ freshness SLO and ≤ delegation/token expiry, and event-driven invalidation exists.
- [ ] Errors and timeouts are never cached as decisions, and denies are cached briefly if at all.
- [ ] Per-user responses are not cached by shared HTTP, CDN, or framework caches without the subject in the key.
- [ ] Roles and permissions in long-lived tokens or sessions cannot outlive revocation (ASVS v5.0.0-8.3.2).
- [ ] List, search, export, and bulk endpoints enforce server-side caps (`PSC-AGENT-007`).
- [ ] Rate limits and quotas are keyed by agent, delegator, tenant, and task, and per-task budgets exist.
- [ ] Authorization fails closed on errors, timeouts, missing config, and malformed responses (`PSC-AUTHZ-009`).
- [ ] Circuit breakers and degraded modes never broaden access.
- [ ] Pre-production has decision latency budgets, tracing, representative load tests, audit-log replay, and failure drills.
