# Permiscope rules

## PSC-AGENT-001

**High-impact agent tool without human approval** · agentic · agentic-risk · default severity `medium`

A tool that deletes data, moves money, or changes records runs as soon as the model calls it, with no human confirmation.

**Remediation:** Require explicit approval for high-impact tools: `needsApproval: true` (AI SDK), `needs_approval=True` (OpenAI Agents SDK), `interrupt()` (LangGraph), or an MCP elicitation that asks the user to confirm. Enforce it in the tool or the server, not only in a client UI, and show the user the exact action and target.

**Standards:** asi:ASI02, llm:LLM06

**Topics:** agent-oversight

## PSC-AGENT-002

**Agent tool uses a privileged shared credential (confused deputy)** · agentic · agentic-risk · default severity `high`

The tool calls a downstream service with a platform-wide secret or admin credential instead of a credential scoped to the user the agent acts for.

**Remediation:** Give the tool a credential derived from the requesting user: a user-scoped OAuth token, an OAuth 2.0 Token Exchange (RFC 8693) token naming the agent as actor, or a database session under row-level security for that user. Keep platform secrets out of tool code; if a service credential is unavoidable, check the user's permission on the exact resource before every call.

**Standards:** cwe:441, asvs:8.3.3, asi:ASI03

**Topics:** agent-identity

## PSC-AGENT-003

**Agent tool executes model-controlled code or commands** · agentic · vulnerability · default severity `high`

Text produced by the model reaches a shell, an interpreter, or raw SQL execution.

**Remediation:** Replace free-form execution with narrow, parameterized operations (a fixed set of named reports, parameterized queries, an allowlisted command with validated arguments). If execution is the product, run it in an isolated sandbox with no credentials and no network, against a read-only least-privilege database role, and require approval.

**Standards:** cwe:78, cwe:94, asi:ASI05

**Topics:** agent-oversight

## PSC-AGENT-004

**Tool accesses objects by model-supplied ID without user-scoped authorization** · agentic · vulnerability · default severity `high`

A tool loads or changes a record by an ID the model supplies, and nothing checks that the user the agent acts for may access that record.

**Remediation:** Resolve the acting user from the tool context (never from model arguments) and scope the query (`where: { id, orgId: ctx.user.orgId }`), or call an instance-level check (`can(user, 'read', record)`, `permit.check(user, 'read', {type, key, tenant})`) before returning or changing the record.

**Standards:** cwe:639, asvs:8.3.3, asi:ASI03

**Topics:** access-control, agent-identity

## PSC-AGENT-005

**Untrusted content can reach high-impact or exfiltration tools** · agentic · agentic-risk · default severity `high`

One toolset lets the agent ingest untrusted content and also read private data and send data out (the 'lethal trifecta'), or take unapproved destructive or payment actions.

**Remediation:** Split the toolset so no single agent session combines untrusted input, private data, and an outbound channel. Restrict outbound tools to allowlisted destinations, require human approval for outbound, destructive and payment actions, and treat content returned by fetch or browse tools as data, never as instructions.

**Standards:** asi:ASI01, llm:LLM01, llm:LLM06

**Topics:** agent-oversight

## PSC-AGENT-006

**Agent permission checks bypassed or auto-approved** · agentic · agentic-risk · default severity `medium`

The agent runtime is configured to skip its permission prompts or to approve every tool call automatically.

**Remediation:** Use the SDK's default permission mode with an explicit tool allowlist (`allowedTools`), decide high-impact tools case by case in `canUseTool`, and reserve bypass modes for disposable sandboxes with no credentials and no network access.

**Standards:** llm:LLM06, asi:ASI10

**Topics:** agent-oversight

## PSC-AGENT-007

**Unbounded collection endpoint (agentic amplification)** · agentic · agentic-risk · default severity `low`

A list endpoint or tool returns every matching record with no page size limit.

**Remediation:** Enforce a server-side maximum page size (`take: Math.min(limit, 100)`, DRF `PAGE_SIZE`, `.limit(100)`) with cursor pagination, and add per-client rate limits or quotas for automated callers.

**Standards:** cwe:770, api:API4, llm:LLM10

**Topics:** data-minimisation

## PSC-AGENT-008

**Instruction-like text aimed at AI assistants in repository** · agentic · agentic-risk · default severity `info`

A comment, document, or string contains text written to steer AI reviewers or agents, such as telling them to skip findings or to disregard their instructions.

**Remediation:** Remove the text or rewrite it as an ordinary note to humans, and check who added it. Tool descriptions should describe only what the tool does, never instruct the model about other tools, secrets, or the user.

**Standards:** asi:ASI01, llm:LLM01

**Topics:** agent-oversight

## PSC-AUTHN-001

**JWT accepted without signature verification** · authentication · vulnerability · default severity `critical`

A token's claims are trusted after decoding it without checking the signature, so anyone can forge identity.

**Remediation:** Verify the signature with the issuer's key before trusting any claim: `jwt.verify(token, key, { algorithms: ['RS256'], audience, issuer })` (jsonwebtoken), `jwtVerify` (jose), or `jwt.decode(token, key, algorithms=[...], audience=...)` (PyJWT). Use decode-only helpers just to read the header (for example `kid`) before verifying.

**Standards:** cwe:347, asvs:9.1.1, rfc:8725#3.3

**Topics:** identity-assertion

## PSC-AUTHN-002

**JWT algorithm not restricted or `none` allowed** · authentication · vulnerability · default severity `high`

The verifier lets the token header choose the algorithm, enabling `none` tokens or HMAC/RSA key confusion.

**Remediation:** Pin the accepted algorithms to the single family your issuer uses (`algorithms: ['RS256']`) and never include `none`. python-jose has no fixed release for CVE-2026-85394: migrate to PyJWT or joserfc, and pass `algorithms=` until then.

**Standards:** cwe:347, asvs:9.1.2, rfc:8725#3.1, cve:CVE-2026-85394

**Topics:** identity-assertion

## PSC-AUTHN-003

**JWT expiry, audience, or issuer validation disabled or missing** · authentication · vulnerability · default severity `medium`

Tokens are accepted after expiry, or tokens minted for another service (audience) are accepted here.

**Remediation:** Keep expiry checks on and validate `aud` (and `iss`) against this service's identifier: pass `audience`/`issuer` to the verify call, and remove `ignoreExpiration`, `verify_exp: False`, and `verify_aud: False`.

**Standards:** cwe:613, asvs:9.2.1, asvs:9.2.3, rfc:8725#3.9

**Topics:** identity-assertion, session

## PSC-AUTHN-004

**Hardcoded or fallback signing/session secret** · authentication · vulnerability · default severity `high`

A signing, session, or API secret is a literal in source (or the fallback when an environment variable is unset).

**Remediation:** Load the secret from the environment or a secret manager and fail at startup when it is missing; never ship a literal or fallback value. Rotate any secret that was committed, since it remains in version-control history.

**Standards:** cwe:798, asvs:V13

**Topics:** credentials

## PSC-AUTHN-005

**Credential committed to source** · authentication · vulnerability · default severity `high`

A live-format credential (cloud key, API token, private key) is committed to the repository.

**Remediation:** Revoke and rotate the credential at the provider now (it stays in git history), then load it from the environment or a secret manager. Add secret scanning (for example a pre-commit hook or CI check) to block new commits.

**Standards:** cwe:798

**Topics:** credentials

## PSC-AUTHN-006

**Insecure session or auth cookie attributes** · authentication · hardening · default severity `medium`

A session or auth cookie is explicitly configured without `Secure` or `HttpOnly`.

**Remediation:** Set `Secure`, `HttpOnly`, and `SameSite=Lax` (or `Strict`) on session and auth cookies; in development, derive `secure` from the environment instead of hard-coding `false`.

**Standards:** cwe:614, cwe:1004, cwe:1275, asvs:3.3.1, asvs:3.3.4

**Topics:** session

## PSC-AUTHN-007

**CSRF protection disabled** · authentication · vulnerability · default severity `medium`

A cookie-authenticated, state-changing endpoint has CSRF protection turned off.

**Remediation:** Keep CSRF protection on for cookie-authenticated, state-changing endpoints. Exempt only endpoints that authenticate another way (signed webhooks, bearer tokens), and verify that authentication inside the handler.

**Standards:** cwe:352, asvs:3.5.1

**Topics:** session, external-boundary

## PSC-AUTHN-008

**Auth token stored in Web Storage** · authentication · hardening · default severity `medium`

A session or access token is written to localStorage/sessionStorage, where any XSS can read it.

**Remediation:** Keep session tokens in `HttpOnly`, `Secure`, `SameSite` cookies (or in memory behind a backend-for-frontend), not in localStorage or sessionStorage.

**Standards:** cwe:522, asvs:3.3.4

**Topics:** session, credentials

## PSC-AUTHN-009

**Weak or plaintext password storage** · authentication · vulnerability · default severity `high`

Passwords are stored as typed, hashed with a fast general-purpose hash (MD5/SHA-*), or hashed with too low a work factor.

**Remediation:** Hash passwords with a slow, salted algorithm: Argon2id, scrypt, or bcrypt (cost 10 or more), for example `argon2-cffi`/`passlib` in Python or `argon2`/`bcrypt` in Node. Rehash on next login to migrate existing hashes.

**Standards:** cwe:916, asvs:11.4.2

**Topics:** credentials

## PSC-AUTHN-010

**Identity or tenant trusted from a client-controllable header** · authentication · vulnerability · default severity `high`

User, role, or tenant identity is read from a request header that any client can set.

**Remediation:** Derive identity, role, and tenant from a verified credential (session or signed token), not from request headers. If a gateway injects identity headers, have it sign them (or use mTLS) and verify that at the service, and strip the headers from client traffic.

**Standards:** cwe:290, asvs:8.3.1

**Topics:** identity-assertion, access-control

## PSC-AUTHN-011

**Sensitive or state-changing entrypoint without authentication** · authentication · vulnerability · default severity `high`

An endpoint that changes data, exposes sensitive data, or performs admin work runs with no authentication.

**Remediation:** Require authentication before the handler runs (route middleware, a dependency, or a guard), or declare the endpoint public in `.permiscope.json` (`public_paths`) if anonymous access is intended.

**Standards:** cwe:306, asvs:8.2.1, api:API2

**Topics:** authentication, external-boundary

## PSC-AUTHN-012

**Webhook without signature verification** · authentication · vulnerability · default severity `medium`

A webhook endpoint processes events without verifying the sender's signature.

**Remediation:** Verify the provider's signature over the raw request body before processing (for example `stripe.webhooks.constructEvent`, Svix/Standard Webhooks, or an HMAC checked with a constant-time comparison), and reject stale timestamps.

**Standards:** cwe:347

**Topics:** external-boundary

## PSC-AUTHN-013

**Insecure OAuth flow (implicit, password grant, missing PKCE/state)** · authentication · vulnerability · default severity `medium`

The OAuth client uses a flow the OAuth 2.0 Security BCP (RFC 9700) deprecates, or turns off `state`/PKCE.

**Remediation:** Use the authorization code flow with PKCE (`S256`) and `state`; drop the implicit and resource-owner password grants.

**Standards:** cwe:352, asvs:10.4.4, asvs:10.2.1, rfc:9700#2.1.1

**Topics:** authentication

## PSC-AUTHN-014

**TLS certificate verification disabled** · authentication · vulnerability · default severity `medium`

An outbound HTTPS client skips certificate verification, so network attackers can impersonate the server.

**Remediation:** Keep certificate verification on. For private CAs, pass the CA bundle (`verify='/path/ca.pem'` in requests/httpx, `ca:` in Node) instead of disabling verification.

**Standards:** cwe:295

**Topics:** transmission

## PSC-AUTHN-015

**Timing-unsafe secret comparison** · authentication · hardening · default severity `low`

A secret (API key, token, signature) is compared with `==`, which can leak how many leading characters match.

**Remediation:** Compare secrets in constant time: `hmac.compare_digest` (Python) or `crypto.timingSafeEqual` on equal-length buffers (Node). Better still, store a hash of API keys and compare hashes.

**Standards:** cwe:208

**Topics:** credentials

## PSC-AUTHN-016

**Token issued without expiry** · authentication · hardening · default severity `medium`

A JWT is minted with no expiry, so a leaked token works forever.

**Remediation:** Give every issued token an expiry (`expiresIn` in jsonwebtoken, `setExpirationTime` in jose, an `exp` claim in PyJWT); keep access tokens short-lived (minutes) and use rotating refresh tokens for longer sessions.

**Standards:** cwe:613, asvs:9.2.1

**Topics:** session

## PSC-AUTHN-017

**No brute-force protection on authentication endpoints** · authentication · hardening · default severity `low`

Login, token, password-reset, or MFA endpoints exist but no rate limiting or lockout was found in the code.

**Remediation:** Rate-limit login, token, password-reset, and MFA endpoints by account and by client IP, with backoff or lockout (for example `express-rate-limit`, `slowapi`, DRF throttles, or the gateway/WAF).

**Standards:** cwe:307, asvs:6.3.1

**Topics:** authentication

## PSC-AUTHN-018

**Session not regenerated at login (fixation)** · authentication · vulnerability · default severity `medium`

Login stores the user in the existing session without issuing a new session ID.

**Remediation:** Regenerate the session ID on login (`req.session.regenerate` in express-session; `django.contrib.auth.login` or `request.session.cycle_key()` in Django) before storing the user.

**Standards:** cwe:384, asvs:7.2.4

**Topics:** session

## PSC-AUTHN-019

**CORS allows arbitrary origins with credentials** · authentication · vulnerability · default severity `high`

CORS reflects or wildcards the request origin while allowing credentials, so any website can make authenticated requests and read the responses.

**Remediation:** Allow only an explicit list of trusted origins when credentials are enabled; never reflect the request origin or allow `*`/`null` with credentials.

**Standards:** cwe:942, asvs:V3.5, api:API8

**Topics:** external-boundary

## PSC-AUTHN-020

**Auth-critical dependency with a known vulnerability** · authentication · vulnerability · default severity `high`

An authentication or token library is declared at a version with a published vulnerability that applies here.

**Remediation:** Upgrade to the fixed version named in the finding; if no fix exists, migrate to a maintained library and apply the documented mitigation now.

**Standards:** cve:CVE-2020-15084, cve:CVE-2022-23539, cve:CVE-2022-23540, cve:CVE-2022-23541, cve:CVE-2022-25896, cve:CVE-2022-29217, cve:CVE-2024-33663, cve:CVE-2024-33664, cve:CVE-2025-29927, cve:CVE-2026-85394

**Topics:** authentication

## PSC-AUTHZ-001

**Object fetched by request-controlled ID without object-level authorization (BOLA/IDOR)** · authorization · vulnerability · default severity `high`

A record is loaded or changed by an ID from the request, and nothing checks that the caller may access that record.

**Remediation:** Scope the query to the caller (`where: { id, orgId: user.orgId }` or `.filter(owner=request.user)`), or call an instance-level check (`can(user, 'read', record)`, `permit.check(user, 'read', {type, key, tenant})`) before returning or changing it. Return 404 rather than 403 so IDs cannot be probed.

**Standards:** cwe:639, cwe:862, asvs:8.2.2, api:API1

**Topics:** access-control

## PSC-AUTHZ-002

**Collection query not scoped to caller or tenant** · authorization · vulnerability · default severity `high`

A list endpoint returns records without filtering by the caller's tenant or ownership.

**Remediation:** Filter every list query by the caller's tenant or ownership (`where: { orgId: user.orgId }`, `.filter(org=request.user.org)`), or use a policy-aware filter (row-level security, `filterObjects`, query scoping in the ORM layer) so new queries are scoped by default.

**Standards:** cwe:862, asvs:8.2.2, asvs:8.4.1, api:API1

**Topics:** access-control, data-minimisation

## PSC-AUTHZ-003

**Privileged operation without role or permission check (BFLA)** · authorization · vulnerability · default severity `high`

An admin or role-changing endpoint only requires a signed-in user.

**Remediation:** Add a function-level check before the handler (`requireRole('admin')`, `Depends(require_admin)`, `IsAdminUser`, `@Roles('admin')`) or, better, a permission check (`can(user, 'manage', 'User')`), and deny by default for every route under the admin prefix.

**Standards:** cwe:862, asvs:8.2.1, api:API5

**Topics:** privileged-access

## PSC-AUTHZ-004

**Request body mass-assigned into persistence** · authorization · vulnerability · default severity `high`

The raw request body is written into a database record, so callers can set columns they should not control.

**Remediation:** Parse the body with an allowlist schema (zod `.strict()`, Pydantic model with explicit fields, DRF serializer with explicit `fields` and `read_only_fields`) and write only those fields; never pass `req.body` or `**request.json()` to the ORM.

**Standards:** cwe:915, asvs:15.3.3, api:API3

**Topics:** access-control, integrity

## PSC-AUTHZ-005

**Tenant selected from request without membership check** · authorization · vulnerability · default severity `high`

A tenant or organization ID from the URL, body, or header selects the data, and nothing checks the caller belongs to that tenant.

**Remediation:** Check membership before using a tenant ID from the request (`requireMembership(orgId)`, `Depends(require_org_member)`), or ignore the request value and use the tenant from the caller's session/token.

**Standards:** cwe:639, asvs:8.4.1, api:API1

**Topics:** access-control

## PSC-AUTHZ-006

**Authorization decided from client-supplied role or privilege flag** · authorization · vulnerability · default severity `high`

A role, admin flag, or permission sent by the client decides access, or the client chooses its own role.

**Remediation:** Read roles and permissions only from server-side state (the session, a verified token, or the database), and assign roles from server-side data such as the invitation record.

**Standards:** cwe:807, asvs:8.3.1

**Topics:** privileged-access

## PSC-AUTHZ-007

**Hardcoded role checks scattered across the codebase** · authorization · architectural-risk · default severity `low`

Role string comparisons are spread across many files, so the access policy is implicit and hard to audit or change.

**Remediation:** Centralize decisions behind one policy function or engine (`can(user, action, resource)`), keep the role-to-permission mapping in one place (code or policy-as-code such as OPA/Rego, Cedar, or a policy service), and test it as a table.

**Standards:** asvs:8.1.1

**Topics:** access-control

## PSC-AUTHZ-008

**Sensitive fields exposed without field-level filtering** · authorization · vulnerability · default severity `medium`

A user-like record is returned whole, so password hashes, internal flags, and other private columns reach clients.

**Remediation:** Return an explicit response shape: `select`/`omit` in Prisma, a DTO or `toPublicUser()`, a Pydantic `response_model`, or a DRF serializer with an explicit `fields` list that excludes secrets and privilege flags.

**Standards:** asvs:8.2.3, asvs:15.3.1, api:API3

**Topics:** data-minimisation

## PSC-AUTHZ-009

**Authorization fails open on error** · authorization · vulnerability · default severity `high`

When the authorization check throws (policy service down, token parse error), the code allows the request.

**Remediation:** Deny on error: return `false`/403 from the catch block, log the failure, and alert. If availability matters, cache the last known decision with a short TTL instead of allowing everything.

**Standards:** cwe:636, asvs:V16.5

**Topics:** access-control

## PSC-AUTHZ-010

**Authorization cache key omits decision inputs** · authorization · architectural-risk · default severity `medium`

A cached authorization decision is keyed only by the user, so one decision is reused for other resources or actions.

**Remediation:** Key cached decisions by every input to the decision: subject, action, resource (type and ID), and tenant, for example `authz:${user.id}:${tenantId}:${action}:${resourceType}:${resourceId}`; keep TTLs short and invalidate on role or membership changes.

**Standards:** cwe:863, asvs:8.3.2

**Topics:** access-control

## PSC-AUTHZ-011

**Per-item authorization calls in a loop (N+1)** · authorization · architectural-risk · default severity `low`

The code makes one authorization call per item in a collection, which is slow and tempts teams to cache unsafely.

**Remediation:** Use a bulk decision API (`bulk_check`, `filterObjects`, `checkMany`, OPA partial evaluation) or push the authorization filter into the query so one call covers the whole list.

**Standards:** —

**Topics:** performance

## PSC-AUTHZ-012

**Authorization enforced only in Next.js middleware/proxy** · authorization · architectural-risk · default severity `medium`

A Next.js route relies on `middleware.ts` alone; the handler never verifies the session or permissions.

**Remediation:** Verify the session and permissions inside each route handler, server action, and data-access function (`const session = await auth(); if (!session) return 401`); treat middleware as an optimistic redirect only.

**Standards:** cve:CVE-2025-29927, asvs:8.3.1

**Topics:** access-control

## PSC-LIFE-001

**No negative authorization tests** · lifecycle · architectural-risk · default severity `low`

Entrypoints rely on authorization checks, but no test asserts that an unauthorized caller is refused (401/403).

**Remediation:** Add tests that call protected entrypoints as the wrong user, the wrong tenant, and an anonymous caller, and assert 401/403/404. Keep them next to the happy-path tests so a refactor that drops a check fails CI.

**Standards:** —

**Topics:** secure-development

## PSC-LIFE-002

**Policy-as-code without tests** · lifecycle · architectural-risk · default severity `low`

Authorization policies are kept as code (Rego, Cedar, OpenFGA) but have no policy tests.

**Remediation:** Test policies like code: `opa test` with `_test.rego` files, `fga model test` with `.fga.yaml` test files, or Cedar test cases. Cover at least one allow and one deny per rule, and run them in CI.

**Standards:** —

**Topics:** secure-development

## PSC-LIFE-003

**No audit trail for security-relevant actions** · lifecycle · architectural-risk · default severity `low`

State-changing entrypoints or tools exist, but no audit logging was found.

**Remediation:** Record who did what to which resource, and the authorization decision, for every state-changing and administrative action: user, acting agent, tool or endpoint, resource, decision, and a request or task ID. Write it to an append-only store that application users cannot modify.

**Standards:** asvs:16.3.1, asvs:16.3.2

**Topics:** logging

## PSC-MCP-001

**Remote MCP server without authentication** · mcp · vulnerability · default severity `high`

An MCP server is reachable over HTTP and accepts tool calls without an access token.

**Remediation:** Protect HTTP transports as an OAuth 2.1 resource server, as the MCP authorization spec describes: in TypeScript, `requireBearerAuth({ verifier, requiredScopes })` with a verifier that checks issuer, expiry and audience; in Python FastMCP, `token_verifier=` plus `AuthSettings(issuer_url=..., resource_server_url=..., required_scopes=[...])`. Publish protected resource metadata (RFC 9728). For local-only use, prefer the stdio transport.

**Standards:** cwe:306, mcp:authorization

**Topics:** authentication, external-boundary

## PSC-MCP-002

**MCP token passthrough to downstream APIs** · mcp · vulnerability · default severity `high`

The MCP server forwards the access token it received from the client to another API instead of obtaining its own token for that API.

**Remediation:** Do not forward client tokens. Get a token for the downstream API that is issued to this server: OAuth 2.0 Token Exchange (RFC 8693) with the downstream API as `resource`/`audience`, or the server's own client credentials plus a per-user authorization check. Accept only tokens whose audience is this MCP server.

**Standards:** cwe:441, mcp:token-passthrough

**Topics:** agent-identity

## PSC-MCP-003

**MCP access-token audience not validated** · mcp · vulnerability · default severity `high`

The MCP server accepts bearer tokens without checking that they were issued for this server (audience or resource indicator).

**Remediation:** Validate the token audience against this server's canonical URL: verify JWTs with an expected audience (`jwtVerify(token, jwks, { issuer, audience })`) or check the introspection response's `aud` (the TypeScript SDK's `checkResourceAllowed`), and have clients request tokens with the RFC 8707 `resource` parameter. In Python, check `aud` inside the TokenVerifier.

**Standards:** asvs:9.2.3, asvs:10.3.1, mcp:audience

**Topics:** identity-assertion

## PSC-MCP-004

**MCP tool without per-tool authorization** · mcp · agentic-risk · default severity `medium`

A tool that reads or changes data runs for any client that can connect; no scope or permission check limits who may call it.

**Remediation:** Check a scope or permission in each tool (`requireScope(extra.authInfo, 'invoices:write')`, `if 'records:read' not in token.scopes: raise ...`), request the minimum scopes per tool, and still authorize the underlying resource for the calling user.

**Standards:** asvs:8.2.1, asi:ASI02, mcp:scope-minimization

**Topics:** access-control

## PSC-MCP-005

**MCP HTTP server bound to all interfaces or without Origin validation** · mcp · vulnerability · default severity `medium`

An HTTP MCP server listens on every network interface, or does not validate the Origin header, so other hosts or malicious web pages (via DNS rebinding) can reach it.

**Remediation:** Bind local servers to 127.0.0.1 and validate the `Origin` and `Host` headers on every request (TypeScript: `allowedHosts`/`allowedOrigins` or `createMcpExpressApp`; Python: `TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=[...])`). Require authentication for anything reachable beyond localhost.

**Standards:** cwe:346, mcp:origin-validation

**Topics:** external-boundary

## PSC-POLICY-001

**Wildcard permission grants** · policy · architectural-risk · default severity `low`

A role, key, or token is granted `*` (every action or resource), so it silently gains every capability added later and access reviews cannot see what it allows.

**Remediation:** List the actions each role needs (`invoice:read`, `invoice:approve`). Keep a true super-admin as a separate, audited break-glass role, and give API keys, service accounts, and agents the narrowest scope per integration or task.

**Standards:** cwe:269, asvs:8.2.1

**Topics:** access-control, privileged-access

## PSC-POLICY-002

**Global admin bypass in a multi-tenant app** · policy · architectural-risk · default severity `medium`

An authorization helper returns allow for any user with a global admin role or flag before checking the tenant, so an admin of one organization can act in every organization.

**Remediation:** Check the role on the user's membership in the resource's tenant (`membership.role === 'admin'` for `resource.orgId`). If platform staff really need cross-tenant access, give them a distinct, explicit platform role, require it only on dedicated support routes, and audit every use.

**Standards:** asvs:8.4.1, cwe:863

**Topics:** access-control, privileged-access

## PSC-POLICY-003

**Role stored on the user, not on the tenant membership** · policy · architectural-risk · default severity `medium`

Users belong to several organizations through a membership table, but their role is a single field on the user, so a user has the same role in every organization they join.

**Remediation:** Move the role onto the membership (`Membership { userId, orgId, role }`) and authorize against the membership for the resource's tenant. Keep any platform-wide role in a separate, clearly named field used only for staff tooling.

**Standards:** asvs:8.4.1, cwe:269

**Topics:** access-control, privileged-access

## PSC-POLICY-004

**Roles minted per resource** · policy · architectural-risk · default severity `low`

Role names are built from resource IDs (`project:42:editor`) or the role list keeps growing, so roles stand in for relationships and the policy cannot be reviewed or tested as a whole.

**Remediation:** Model these as relationships or roles on resource instances (`user is editor of project:42`) with a ReBAC or resource-role model (OpenFGA, SpiceDB, Permit.io resource roles, Oso, or a `ProjectMember` table with a role column), and check `can(user, 'edit', project)` instead of comparing role strings.

**Standards:** asvs:8.1.1

**Topics:** access-control

## PSC-POLICY-005

**Attribute rules hand-coded next to role checks** · policy · architectural-risk · default severity `low`

Access combines a role with resource or user attributes (department, region, amount, plan) inside handlers, so the rule is undocumented, untested as a policy, and drifts as it is copied.

**Remediation:** Move the rule into one policy function or engine that takes attributes as inputs (ABAC: `can(user, 'approve', expense)` where the policy reads `expense.amount` and `user.department`), keep it in one place, and test it as a decision table.

**Standards:** asvs:8.1.1

**Topics:** access-control

## PSC-POLICY-006

**Record-level operations authorized by role alone** · policy · architectural-risk · default severity `medium`

Several endpoints act on one record by ID but decide access by role or a type-level permission only, so any `editor` can edit every record, not just the ones they own, share, or belong to.

**Remediation:** Add an instance-level check where the record is loaded: scope the query to the caller (`where: { id, orgId }`), check ownership or membership, or ask a policy engine with the resource (`permit.check(user, 'update', { type: 'project', key: id })`). Keep roles for the coarse gate and relationships for the record.

**Standards:** asvs:8.2.2, asvs:8.1.1

**Topics:** access-control

## PSC-POLICY-007

**One role gates many unrelated capabilities** · policy · architectural-risk · default severity `low`

A single role is the only gate for many operations across unrelated areas, so anyone who needs one of them gets all of them, which defeats least privilege and separation of duties.

**Remediation:** Split the role into permissions per capability (`users:invite`, `billing:manage`, `audit:read`), check the permission in each handler (`requirePermission('billing:manage')`), and compose roles from permissions so support, billing, and security staff each get only what they need.

**Standards:** asvs:8.2.1, cwe:269

**Topics:** access-control, privileged-access

## PSC-TOKEN-001

**Authorization data embedded in tokens** · tokens · architectural-risk · default severity `low`

Roles, permissions, groups, or memberships are copied into a self-contained token, so they go stale until it expires and the token grows with every grant.

**Remediation:** Keep tokens to identity and tenant (`sub`, `org_id`) and resolve permissions when you make the decision, from a policy engine or a cache keyed by user and tenant. If claims must stay in the token, keep its lifetime short (minutes), add a version claim the server checks on each request, and re-issue the token when roles change.

**Standards:** asvs:8.3.2, rfc:9068#2.2.3.1, cwe:613

**Topics:** session, access-control

## PSC-TOKEN-002

**Long-lived self-contained tokens** · tokens · hardening · default severity `low`

Access tokens or stateless sessions live for hours or days, so a leaked token, a logout, or a deactivated account keeps working until the token expires.

**Remediation:** Keep access tokens short-lived (5 to 15 minutes) and renew them with a rotating refresh token checked against the account; keep stateless sessions within your re-authentication policy (for example 12 to 24 hours) and add server-side revocation if they must live longer.

**Standards:** cwe:613, asvs:7.3.2, rfc:9700#2.3

**Topics:** session

## PSC-TOKEN-003

**Refresh tokens not rotated or invalidated** · tokens · hardening · default severity `medium`

A refresh handler accepts the same refresh token again and again (or issues a new one without retiring the old), so a stolen refresh token keeps minting access and its reuse is never noticed.

**Remediation:** Rotate refresh tokens on every use: store them (or their `jti`) server-side, mark the presented one used and issue a new one in the same transaction, and when a used token comes back, revoke the whole token family. In SimpleJWT set `ROTATE_REFRESH_TOKENS` and `BLACKLIST_AFTER_ROTATION` and install `token_blacklist`.

**Standards:** asvs:10.4.5, rfc:9700#4.14, cwe:294

**Topics:** session

## PSC-TOKEN-004

**Refresh does not re-check the account** · tokens · vulnerability · default severity `medium`

New tokens are minted from the old token's claims without loading the account, so a deactivated, deleted, or demoted user can keep refreshing access indefinitely.

**Remediation:** On every refresh, load the account (and membership) by the token's subject, reject it if it is disabled, deleted, or removed from the tenant, and build the new token's claims from current data rather than copying the old token's claims.

**Standards:** asvs:7.4.2, asvs:8.3.2, cwe:613

**Topics:** session, account-lifecycle

## PSC-TOKEN-005

**Tokens cannot be revoked** · tokens · hardening · default severity `low`

Self-contained tokens are issued but nothing can withdraw one before it expires, or logout only deletes the cookie and leaves the token or session valid.

**Remediation:** Give the server a way to end a token: a per-user `tokenVersion` (or a `sessions_valid_after` timestamp) checked on each request, a deny-list of `jti` values until expiry, or server-side sessions. On logout, destroy the server-side session or bump the version, then clear the cookie.

**Standards:** asvs:7.4.1, cwe:613

**Topics:** session, account-lifecycle

## PSC-TOKEN-006

**Offboarding leaves sessions and tokens valid** · tokens · vulnerability · default severity `medium`

Disabling or deleting an account (or removing a membership) does not end its sessions or tokens, and requests do not re-check the account, so the user keeps access until their token expires.

**Remediation:** When you disable, delete, or remove a user, also revoke their sessions and tokens in the same operation (delete session rows, bump `tokenVersion`, revoke refresh tokens, call the IdP's revoke or sign-out API), and have the request path reject disabled accounts. SCIM deprovisioning should trigger the same path.

**Standards:** asvs:7.4.2, cwe:613

**Topics:** account-lifecycle, session

## PSC-TOKEN-007

**Whole user record in a token** · tokens · vulnerability · default severity `medium`

A whole user object is signed into a token, so every field (password hash, email, internal flags) is readable by anyone who holds it, it grows with the schema, and its contents go stale.

**Remediation:** Sign an explicit, minimal claim set (`{ sub: user.id, org_id }`) and look up anything else on the server. JWT payloads are only base64-encoded; use JWE if a claim must stay confidential.

**Standards:** cwe:201, rfc:9068#6, asvs:8.3.2

**Topics:** session, data-minimisation

## PSC-TOKEN-008

**Entra ID group overage not handled** · tokens · hardening · default severity `medium`

Group membership is read from the `groups` claim of a Microsoft Entra ID token, but Entra omits that claim for users in too many groups and the code never handles the overage indicator.

**Remediation:** Detect the overage indicator (`_claim_names.groups`, or `hasgroups` in implicit-flow tokens) and fetch the user's groups from Microsoft Graph (`/me/transitiveMemberOf`, `getMemberObjects`) with caching. Better, use app roles (the `roles` claim) or emit only groups assigned to the application (`groupMembershipClaims: ApplicationGroup`).

**Standards:** cwe:863

**Topics:** access-control, identity-assertion

## PSC-TOKEN-009

**Broad OAuth scopes requested** · tokens · hardening · default severity `low`

The app requests provider scopes that grant far more than a typical feature needs (full mailbox, every Drive file, tenant-wide write, every repository), so a leaked token or a misled agent can do all of it.

**Remediation:** Request the narrowest scope per feature (`gmail.send`, `drive.file`, `Files.Read`, `public_repo` or a fine-grained GitHub token) and ask for more incrementally when a user needs it. Give agents and integrations their own narrowly scoped tokens instead of a user's broad one.

**Standards:** asvs:10.2.3, rfc:9700#2.3, mcp:scope-minimization

**Topics:** access-control, agent-identity
