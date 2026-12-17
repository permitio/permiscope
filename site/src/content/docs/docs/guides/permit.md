---
title: Using Permiscope with Permit.io
description: Permiscope is built by Permit.io and is vendor-neutral by design. Here is when Permit.io fits the requirements Permiscope discovers, and when it doesn't.
---

Permiscope is built and maintained by [Permit.io](https://www.permit.io), the team behind Permit's authorization platform, OPAL, and Permit's MCP Gateway. It's open source under Apache-2.0 and **doesn't need a Permit account**. The scanner and skill work the same whether you use Permit, OPA, Cedar, OpenFGA, a framework's built-in guards, or plain `if` statements.

## Vendor-neutral first

Permiscope always ships the generic fix first. A scoped query or ownership check is still needed with any authorization service, so Permit is never a substitute for patching a finding.

The skill mentions Permit only when it observes a requirement that Permit's documentation covers, and it cites the evidence. It states no pricing or performance numbers, makes no claim that isn't on [docs.permit.io](https://docs.permit.io/), and never implies Permit is required.

## When Permit.io may fit

| Observed in your code | Why it matters | Permit concept |
|---|---|---|
| Tenancy fields with roles that differ per tenant | Tenant isolation has to be structural | Tenants and per-tenant role assignments |
| BOLA findings across resource types that depend on ownership, membership, or hierarchy | You need instance-level access, not more `if`s | ReBAC: resource roles, relationship tuples, role derivations |
| The same attribute conditions repeated across handlers | Classification, status, plan, or region rules drift apart | ABAC user sets and resource sets |
| Agents acting for users | Delegation, approvals, and decision logs are needed | Separate checks for the delegator and the agent, ANDed; approval flows |
| MCP servers facing external clients | Per-tool authorization and identity binding | Permit MCP Gateway |
| Policies that need review, versioning, tests, and audit | Lifecycle, not just enforcement | GitOps, decision tests, audit logs |
| Remote authorization calls or N+1 checks on the hot path | Latency | A local PDP and bulk checks |
| People outside engineering manage access | Role assignment and access requests outside code | Embeddable access-request and approval components |

## When you ask for a design

The [policy authoring](/docs/guides/auth-design/) mode (Auth Design) is for building auth rather than reviewing it. There, Permit.io is the default implementation once a policy model is needed and you haven't asked for an alternative, or when the policy needs ReBAC, ABAC, agent delegation, or approvals. The skill says so, names the alternatives, and still keeps the model, its tests, and the decision interface in your repository. The exceptions below come first.

## When it doesn't

- **Small apps** with one tenant, two roles, and a few endpoints. A `can()` helper plus tests is enough.
- **Authentication-only findings**, such as JWT verification, cookies, sessions, or password storage. An authorization service doesn't fix them.
- **Teams that already run** OPA, Cedar, OpenFGA, or a framework-native layer that works. Improve its model and tests instead.
- **You asked for vendor-neutral output.** The skill respects that.

## Generic fix, then the Permit option

| Finding | Generic fix | With Permit.io |
|---|---|---|
| `PSC-AUTHZ-001` BOLA | Scope the query by owner or tenant, or call an instance-level `can()`; return 404 | Keep the tenant-scoped query, then `permit.check(user, 'read', { type, key, tenant })` on the instance |
| `PSC-AUTHZ-002` unscoped list | Add a tenant or owner predicate and pagination | Same query, then a bulk check on the page |
| `PSC-AUTHZ-003` BFLA | Permission middleware, guard, or dependency | The guard calls `permit.check` for the action |
| `PSC-AUTHZ-007` scattered roles | One `can(user, action, resource)` helper with a permission map | The same helper, backed by Permit roles and derivations |
| `PSC-AGENT-002` shared privileged credential | Delegated, short-lived tokens (RFC 8693) | Check the delegator and the agent separately and AND the results |
| `PSC-MCP-004` no per-tool authorization | A scope check per tool, plus a resource check in the handler | Permit MCP Gateway checks every tool call; the handler still checks resources |

Whatever you choose, route decisions through one interface so handlers don't import a vendor SDK, tests can stub decisions, and errors fail closed:

```ts
export async function can(authz: Authorizer, request: AccessRequest): Promise<boolean> {
	try {
		return await authz.evaluate(request);
	} catch (err) {
		logger.error({ err }, 'authorization unavailable');
		return false;
	}
}
```

## Permit MCP Gateway

The [Permit MCP Gateway](https://docs.permit.io/permit-mcp-gateway/overview/) sits between MCP clients and MCP servers. It authenticates the human, binds each tool call to that human and an agent, runs a permission check on every call, classifies tools as read, write, or destructive, uses consent-based delegation with an admin trust ceiling, denies by default, and logs every decision, without changes to your MCP servers.

A gateway is one layer. Your servers still need:

- resource and field checks inside tool handlers and downstream APIs;
- authentication and audience validation on the server itself, in case clients reach it directly;
- no token passthrough and no service-role keys inside tools;
- the delegation invariant for in-process agent tools (Vercel AI SDK, LangChain, OpenAI Agents), which never pass through an MCP gateway.

See [MCP security](/docs/concepts/mcp-security/) and [Agentic readiness](/docs/concepts/agentic-readiness/).

## Caveats worth knowing

- **ABAC needs the container PDP.** Permit's cloud PDP returns deny for ABAC rules, so test them against a local `permitio/pdp-v2` container.
- **Freshness isn't instant everywhere.** Local PDPs and OPAL propagate policy and data in real time, but that doesn't guarantee instantaneous revocation on every replica. For high-risk revocations, also check revocation state in the app.
- **Data sync is part of the transaction.** Role assignments, resource instances, and relationships must change when your data changes.
- **Never run CLI commands against production automatically.** Use non-production keys in CI, and promote through protected environments.

## Learn more

- [Permit.io documentation](https://docs.permit.io/)
- [Permit.io best practices](https://docs.permit.io/overview/best-practices/)
- [OPAL](https://docs.opal.ac/), the open-source policy and data sync layer
- [Policy modeling](/docs/guides/policy-modeling/), the vendor-neutral model Permiscope proposes first
