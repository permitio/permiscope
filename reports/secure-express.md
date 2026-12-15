# Permiscope report

**Tool:** permiscope 0.4.2  
**Root:** `examples/secure-express-api`  
**Scanned at:** 2026-12-15T13:06:24+00:00  

> This report is a static, evidence-backed review of repository contents. It is not a penetration test, compliance audit, or certification. Statuses such as "Potential gap" and "Supported by observed evidence" describe code-level observations only. Permiscope never claims a system is compliant or certified.

## Executive overview

| Area | Rating | Rationale |
|---|---|---|
| authentication | **no-issues-detected** | No open findings in this area at the configured analysis depth. This is not a certification of correctness. |
| authorization | **no-issues-detected** | No open findings in this area at the configured analysis depth. This is not a certification of correctness. |
| policy | **no-issues-detected** | No open findings in this area at the configured analysis depth. This is not a certification of correctness. |
| tokens | **no-issues-detected** | No open findings in this area at the configured analysis depth. This is not a certification of correctness. |
| agentic | **no-issues-detected** | No open findings in this area at the configured analysis depth. This is not a certification of correctness. |
| lifecycle | **no-issues-detected** | No open findings in this area at the configured analysis depth. This is not a certification of correctness. |
| coverage | **good** | Analyzed 29 files and 31 entrypoints with 3 unknown-authn. |



No open findings.

## Authentication

No open authentication findings in this scan.

## Authorization

No open authorization findings in this scan.

## Agentic readiness

| Control | Current | Agentic exposure | Recommendation |
|---|---|---|---|
| Authentication | Argon2, jose, jsonwebtoken, express-session; 17 of 25 endpoints require authentication; 1 of 1 HTTP MCP server require a token | Agents may reuse a person's session or a shared API key, so agent actions look like the user's own. | Give each agent its own verifiable identity (an OAuth client or workload identity) and bind every agent call to the user it acts for. |
| Authorization | resource-level checks on 10 entrypoints; caller-scoped queries on 8 entrypoints; role checks on 2 entrypoints | Tool chains can combine individually allowed calls into actions the task never needed; coarse roles hand the agent everything the user can do. | Evaluate contextual, resource-level permissions on every call for the user, the agent, and the task together, not static roles alone. |
| Credentials | token lifetimes: `expiresIn: '2m'`, `expiresIn: options.expiresIn` | Long-running agents hold credentials for hours, and shared platform keys turn any prompt injection into platform-wide access. | Use short-lived, audience-bound, least-privilege tokens per task, and keep platform secrets out of tools. |
| Delegation | OAuth token exchange (RFC 8693) in use; agent or on-behalf-of identifiers in 7 places | Without explicit delegation, downstream services cannot tell that an agent acts for a user, or limit what it may do on that user's behalf. | Use OAuth 2.0 Token Exchange (RFC 8693) with an `act` claim, and carry user, agent and task identity on every downstream call. |
| Auditing | audit logging calls in 10+ places | Autonomous multi-step execution is hard to reconstruct when logs record only a user and an endpoint. | Log user, agent, tool, resource, decision and task ID for every tool call and authorization decision. |
| Rate limits | express-rate-limit | Agents issue automated bulk calls at machine speed; limits sized for people do not slow them down. | Add per-agent and per-task budgets, server-side page-size limits, and quotas on high-impact tools. |
| Approvals | 2 of 3 high-impact tools require human approval | Sensitive actions that people used to click through can now run without a human in the loop. | Require explicit, server-enforced step-up approval for destructive, payment, and outbound tools. |
| Revocation | revocation or introspection logic in 1 place | A misbehaving agent has to be stoppable mid-task, but long-lived tokens keep working after access is withdrawn. | Combine short token lifetimes with server-side revocation (token versioning, session store, or introspection) for agent credentials. |
| Tool exposure | 6 tools (3 MCP, 3 agent); 1 MCP server (1 over HTTP) | Every exposed tool is an entrypoint the model can be talked into calling. | Expose only the tools a task needs, check a scope or permission per tool, authenticate remote MCP servers, and validate token audience. |

**MCP servers**

- `src/mcp/server.ts:63` sdk=mcp-typescript transport=streamable-http auth=enforced audience_validated=True tools=3

## Findings

No open findings.

## Entrypoint coverage matrix

| Entrypoint | Kind | AuthN | AuthZ | File |
|---|---|---|---|---|
| `TOOL lookupCustomer` | agent-tool | unknown | scoped-query | `src/agent/tools.ts:53` |
| `TOOL refundPayment` | agent-tool | unknown | resource | `src/agent/tools.ts:67` |
| `TOOL runReport` | agent-tool | unknown | none | `src/agent/tools.ts:111` |
| `GET /healthz` | http | none | none | `src/app.ts:58` |
| `TOOL search_invoices` | mcp-tool | enforced | resource | `src/mcp/server.ts:78` |
| `TOOL get_invoice` | mcp-tool | enforced | resource | `src/mcp/server.ts:103` |
| `TOOL void_invoice` | mcp-tool | enforced | resource | `src/mcp/server.ts:119` |
| `GET /.well-known/oauth-protected-resource/mcp` | http | none | none | `src/mcp/server.ts:169` |
| `POST /mcp` | http | enforced | resource | `src/mcp/server.ts:178` |
| `GET /api/admin/users` | http | enforced | role | `src/routes/admin.ts:12` |
| `POST /api/admin/users/:id/role` | http | enforced | role | `src/routes/admin.ts:24` |
| `POST /api/assistant` | http | enforced | resource | `src/routes/assistant.ts:26` |
| `POST /auth/login` | http | none | none | `src/routes/auth.ts:63` |
| `POST /auth/signup` | http | none | none | `src/routes/auth.ts:100` |
| `POST /auth/invitations/:token/accept` | http | none | none | `src/routes/auth.ts:130` |
| `POST /auth/logout` | http | none | none | `src/routes/auth.ts:164` |
| `GET /api/invoices` | http | enforced | scoped-query | `src/routes/invoices.ts:38` |
| `GET /api/invoices/:id` | http | enforced | resource | `src/routes/invoices.ts:62` |
| `POST /api/invoices` | http | enforced | scoped-query | `src/routes/invoices.ts:74` |
| `POST /api/invoices/export` | http | enforced | scoped-query | `src/routes/invoices.ts:112` |
| `POST /api/invoices/:id/void` | http | enforced | resource | `src/routes/invoices.ts:137` |
| `GET /api/orgs/:orgId/projects` | http | enforced | scoped-query | `src/routes/orgs.ts:8` |
| `GET /api/orgs/:orgId/members` | http | enforced | scoped-query | `src/routes/orgs.ts:18` |
| `GET /api/projects` | http | enforced | scoped-query | `src/routes/projects.ts:9` |
| `GET /api/projects/:id` | http | enforced | resource | `src/routes/projects.ts:23` |
| `DELETE /api/projects/:id` | http | enforced | resource | `src/routes/projects.ts:35` |
| `GET /share/:token` | http | none | none | `src/routes/share.ts:8` |
| `GET /api/users/me` | http | enforced | none | `src/routes/users.ts:24` |
| `PATCH /api/users/me` | http | enforced | none | `src/routes/users.ts:32` |
| `GET /api/users` | http | enforced | scoped-query | `src/routes/users.ts:51` |
| `POST /webhooks/stripe` | http | none | none | `src/routes/webhooks.ts:10` |

## Access graph

```mermaid
flowchart LR
  role_admin["admin"]
  resource_user["user"]
  resource_shareLink["shareLink"]
  resource_project["project"]
  resource_organization["organization"]
  resource_membership["membership"]
  resource_invoice["invoice"]
  resource_invitation["invitation"]
  resource_customer["customer"]
  identity_jsonwebtoken["jsonwebtoken"]
  identity_jose["jose"]
  identity_express_session["express-session"]
  identity_argon2["Argon2"]
  entrypoint_mcp_acme_invoices["mcp:acme-invoices"]
  entrypoint_TOOL_void_invoice["TOOL void_invoice"]
  entrypoint_TOOL_search_invoices["TOOL search_invoices"]
  entrypoint_TOOL_runReport["TOOL runReport"]
  entrypoint_TOOL_refundPayment["TOOL refundPayment"]
  entrypoint_TOOL_lookupCustomer["TOOL lookupCustomer"]
  entrypoint_TOOL_get_invoice["TOOL get_invoice"]
  entrypoint_POST__webhooks_stripe["POST /webhooks/stripe"]
  entrypoint_POST__mcp["POST /mcp"]
  entrypoint_POST__auth_signup["POST /auth/signup"]
  entrypoint_POST__auth_logout["POST /auth/logout"]
  entrypoint_POST__auth_login["POST /auth/login"]
  entrypoint_POST__auth_invitations__token_accept["POST /auth/invitations/:token/accept"]
  entrypoint_POST__api_invoices_export["POST /api/invoices/export"]
  entrypoint_POST__api_invoices__id_void["POST /api/invoices/:id/void"]
  entrypoint_POST__api_invoices["POST /api/invoices"]
  entrypoint_POST__api_assistant["POST /api/assistant"]
  entrypoint_POST__api_admin_users__id_role["POST /api/admin/users/:id/role"]
  entrypoint_PATCH__api_users_me["PATCH /api/users/me"]
  entrypoint_GET__share__token["GET /share/:token"]
  entrypoint_GET__healthz["GET /healthz"]
  entrypoint_GET__api_users_me["GET /api/users/me"]
  entrypoint_GET__api_users["GET /api/users"]
  entrypoint_GET__api_projects__id["GET /api/projects/:id"]
  entrypoint_GET__api_projects["GET /api/projects"]
  entrypoint_GET__api_orgs__orgId_projects["GET /api/orgs/:orgId/projects"]
  entrypoint_GET__api_orgs__orgId_members["GET /api/orgs/:orgId/members"]
  entrypoint_GET__api_invoices__id["GET /api/invoices/:id"]
  entrypoint_GET__api_invoices["GET /api/invoices"]
  entrypoint_GET__api_admin_users["GET /api/admin/users"]
  entrypoint_GET___well_known_oauth_protected_resource_mcp["GET /.well-known/oauth-protected-resource/mcp"]
  entrypoint_DELETE__api_projects__id["DELETE /api/projects/:id"]
  enforcement_requireRole["requireRole"]
  enforcement_requireOrgRole["requireOrgRole"]
  enforcement_requireBearerAuth["requireBearerAuth"]
  enforcement_requireAuth["requireAuth"]
  enforcement_mcp_bearer["MCP bearer auth"]
  entrypoint_DELETE__api_projects__id -->|protected by| enforcement_requireAuth
  entrypoint_DELETE__api_projects__id -->|protected by| enforcement_requireOrgRole
  entrypoint_GET__api_admin_users -->|protected by| enforcement_requireAuth
  entrypoint_GET__api_admin_users -->|protected by| enforcement_requireRole
  entrypoint_GET__api_invoices -->|protected by| enforcement_requireAuth
  entrypoint_GET__api_invoices__id -->|protected by| enforcement_requireAuth
  entrypoint_GET__api_orgs__orgId_members -->|protected by| enforcement_requireAuth
  entrypoint_GET__api_orgs__orgId_projects -->|protected by| enforcement_requireAuth
  entrypoint_GET__api_projects -->|protected by| enforcement_requireAuth
  entrypoint_GET__api_projects__id -->|protected by| enforcement_requireAuth
  entrypoint_GET__api_users -->|protected by| enforcement_requireAuth
  entrypoint_GET__api_users -->|protected by| enforcement_requireOrgRole
  entrypoint_GET__api_users_me -->|protected by| enforcement_requireAuth
  entrypoint_PATCH__api_users_me -->|protected by| enforcement_requireAuth
  entrypoint_POST__api_admin_users__id_role -->|protected by| enforcement_requireAuth
  entrypoint_POST__api_admin_users__id_role -->|protected by| enforcement_requireRole
  entrypoint_POST__api_assistant -->|protected by| enforcement_requireAuth
  entrypoint_POST__api_assistant -->|protected by| enforcement_requireOrgRole
  entrypoint_POST__api_invoices -->|protected by| enforcement_requireAuth
  entrypoint_POST__api_invoices -->|protected by| enforcement_requireOrgRole
  entrypoint_POST__api_invoices__id_void -->|protected by| enforcement_requireAuth
  entrypoint_POST__api_invoices__id_void -->|protected by| enforcement_requireOrgRole
  entrypoint_POST__api_invoices_export -->|protected by| enforcement_requireAuth
  entrypoint_POST__api_invoices_export -->|protected by| enforcement_requireOrgRole
  entrypoint_POST__mcp -->|protected by| enforcement_requireBearerAuth
  entrypoint_mcp_acme_invoices -->|protected by| enforcement_mcp_bearer
  enforcement_requireAuth -->|authenticates with| identity_argon2
  enforcement_requireAuth -->|authenticates with| identity_express_session
  enforcement_requireAuth -->|authenticates with| identity_jose
  enforcement_requireAuth -->|authenticates with| identity_jsonwebtoken
  enforcement_requireBearerAuth -->|authenticates with| identity_argon2
  enforcement_requireBearerAuth -->|authenticates with| identity_express_session
  enforcement_requireBearerAuth -->|authenticates with| identity_jose
  enforcement_requireBearerAuth -->|authenticates with| identity_jsonwebtoken
  entrypoint_DELETE__api_projects__id -->|checks role| role_admin
  entrypoint_GET__api_admin_users -->|checks role| role_admin
  entrypoint_GET__api_users -->|checks role| role_admin
  entrypoint_POST__api_admin_users__id_role -->|checks role| role_admin
  entrypoint_POST__api_assistant -->|checks role| role_admin
  entrypoint_POST__api_invoices -->|checks role| role_admin
  note["… 44 more edges omitted"]
```

## Performance and architecture

Rate limiting observed: express-rate-limit, src/routes/assistant.ts:13, src/routes/auth.ts:17, src/routes/auth.ts:25

## Compliance-control relevance

Mapped controls use evidence statuses only. This is not a compliance determination.

| Framework | Control | Status | Findings |
|---|---|---|---|
| CCPA/CPRA | §1798.100(e) | Supported by observed evidence _Applies to CCPA/CPRA-covered businesses. HIPAA-covered PHI is generally carved out; other consumer data may remain in scope._ | — |
| CCPA/CPRA | §1798.150 | Supported by observed evidence _Civil exposure context; repository review is not a legal determination._ | — |
| EU AI Act | Art. 14 | Supported by observed evidence _Scope note: high-risk systems only; applies from 2 Dec 2027 for Annex III and 2 Aug 2028 for Annex I under Reg. (EU) 2026/1744._ | — |
| GDPR | Art. 25 | Supported by observed evidence | — |
| GDPR | Art. 32 | Supported by observed evidence | — |
| GDPR | Art. 5(1)(c) | Supported by observed evidence | — |
| GDPR | Art. 5(1)(e) | Supported by observed evidence _Applicability depends on whether personal data is processed._ | — |
| GDPR | Art. 5(1)(f) | Supported by observed evidence | — |
| GDPR | Art. 9 | Supported by observed evidence _Applies only when special-category data (e.g. health) is processed._ | — |
| HIPAA | 164.308(a)(3) | Supported by observed evidence _Applies only when ePHI is in scope; primarily administrative with technical enforcement._ | — |
| HIPAA | 164.308(a)(3)(ii)(C) | Supported by observed evidence _Addressable implementation specification; applies only when ePHI is in scope._ | — |
| HIPAA | 164.308(a)(4) | Supported by observed evidence _Applies only when ePHI is in scope._ | — |
| HIPAA | 164.312(a)(1) | Supported by observed evidence _Applies only to covered entities/business associates processing ePHI; repository scan cannot determine applicability._ | — |
| HIPAA | 164.312(a)(2)(i) | Supported by observed evidence _Applies only when ePHI is in scope._ | — |
| HIPAA | 164.312(a)(2)(iii) | Supported by observed evidence _Applies only when ePHI is in scope._ | — |
| HIPAA | 164.312(b) | Supported by observed evidence _Applies only when ePHI is in scope._ | — |
| HIPAA | 164.312(c)(1) | Supported by observed evidence _Applies only when ePHI is in scope._ | — |
| HIPAA | 164.312(d) | Supported by observed evidence _Applies only when ePHI is in scope._ | — |
| HIPAA | 164.312(e)(1) | Not verifiable from repository _Applies only when ePHI is in scope._ | — |
| HIPAA | 164.502(b) | Supported by observed evidence _Applies only when PHI/ePHI is in scope. Code-level field filtering is relevant evidence only._ | — |
| HIPAA | 164.514(d) | Supported by observed evidence _Applies only when PHI/ePHI is in scope._ | — |
| ISO/IEC 27001:2022 | 5.15 | Supported by observed evidence | — |
| ISO/IEC 27001:2022 | 5.16 | Supported by observed evidence | — |
| ISO/IEC 27001:2022 | 5.17 | Supported by observed evidence | — |
| ISO/IEC 27001:2022 | 5.18 | Supported by observed evidence | — |
| … | | | 53 more controls |

## CI/CD recommendations

Recommended gates (opt-in; `--fail-on` defaults to `none`):

```bash
permiscope scan . --format sarif -o permiscope.sarif --fail-on high --min-confidence high
permiscope diff --base origin/main --fail-on high --min-confidence high
```

Negative authorization tests observed: **14**.
Add deny-path tests for every privileged and tenant-scoped endpoint.
Upload SARIF to GitHub Code Scanning for reviewable annotations.

## Coverage and limitations

- Files seen/analyzed: 29/29
- Entrypoints: 31 (authn unknown=3, authz unknown=0)
- Skipped: {}
- Unsupported languages: {}
- Parse errors: 0
- Rule errors: 0
- Suppressed: {}
- Note: Goldfish anti-FP: supported=0 contested=0 inconclusive=0 (see `permiscope goldfish` for isolated briefs).

## Methodology

Permiscope reconstructs authentication and authorization from source:

1. Discover repository files (git-aware) and dependency inventory.
2. Extract HTTP routes, server actions, RPC procedures, MCP tools, and agent tools.
3. Classify authentication and authorization evidence on each entrypoint.
4. Run a fixed rule catalog (AuthN, AuthZ, Agentic, MCP, Lifecycle).
5. Build an access graph, compliance-control relevance map, and agentic migration delta.

Confidence reflects how completely the call chain was resolved. Probability is a calibrated estimate that the finding is real, fitted on findings judged by hand in real repositories and the example apps. `unknown` enforcement is never treated as `none`. Findings cite standards for orientation; they do not assert certification.

---

_Generated by [Permiscope](https://github.com/permitio/permiscope) by Permit.io._
