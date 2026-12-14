# Permiscope 0.4 plan: policy quality and token hygiene

**Date:** 2026-11-18
**Starts from:** `main` at 0.3.0 (`c5a9299`)

## Plan status

Tasks 1–17 of [`dev-plan.md`](dev-plan.md) and every acceptance item in [`continuation-plan.md`](continuation-plan.md) shipped in 0.1.0–0.3.0: the full pipeline, six report formats, `diff`, Goldfish, the calibrated probability model, five labelled example pairs at 100% recall and precision, the skill, plugins, the GitHub Action, and the docs site. Two areas the design asks for are still thin:

- **Policy architecture** (design §4.4: "how should access controls evolve to support roles, attributes, relationships"). Today only `PSC-AUTHZ-007` (scattered role checks) says anything about the *quality* of the policy model, and nothing says where it should be finer-grained.
- **Token lifecycle.** `PSC-AUTHN-016` catches tokens with no expiry, and the agentic delta lists lifetimes and revocation signals, but nothing warns when tokens are overloaded with claims, live too long, cannot be revoked, or survive offboarding.

## Scope

Two new rule areas, so they can be filtered (`--rule policy`, `--rule token`), get their own posture rows, and read as features rather than more AUTHZ/AUTHN entries. Existing rule ids stay where they are.

### `PSC-POLICY-*`: policy quality and granularity

| Id | Signal | Why it matters |
|---|---|---|
| 001 | Wildcard grants (`'*'`, `'admin:*'`, CASL `manage all`, Cerbos `actions: ["*"]`) | Explicit permissions are the basis of least privilege (ASVS 8.2.1); a wildcard silently gains every action added later |
| 002 | Authorization function returns allow for a global admin flag or role in a multi-tenant app | Tenant admins become cross-tenant admins (ASVS 8.4.1) |
| 003 | `User` has a role while users join tenants through a membership model with no role | A user's role is the same in every organization they belong to |
| 004 | Roles minted per resource or tenant (`` `project:${id}:editor` ``) | Relationship-based access modelled as roles; role lists grow with data |
| 005 | Role checks combined with resource attributes in handler code | Implicit ABAC that is undocumented and untestable (ASVS 8.1.1) |
| 006 | Several endpoints act on one record by ID behind a role or type-level permission only | The granularity hint: these are the places that need instance-level checks (ASVS 8.2.2) |
| 007 | One role gates many unrelated capabilities | Anyone who needs one admin task gets all of them |

### `PSC-TOKEN-*`: token overload, lifetime, revocation, offboarding

| Id | Signal | Source |
|---|---|---|
| 001 | Roles, permissions, groups, scopes, or memberships embedded in issued tokens | ASVS 8.3.2: authorization changes must apply immediately, or be mitigated, when data lives in self-contained tokens; RFC 9068 §2.2.3.1 |
| 002 | Access token or stateless session lifetime over 1 hour (medium over 24 hours, or never expiring) | NIST SP 800-63B-4: AAL2 reauthentication within 24 hours, 1-hour inactivity; ASVS 7.3.2 |
| 003 | Refresh endpoint that does not rotate and invalidate the presented refresh token | RFC 9700 §2.2.2 and §4.14.2; ASVS 10.4.5 |
| 004 | Refresh mints new tokens from the old token's claims without loading the account | ASVS 7.4.2, 8.3.2 |
| 005 | Self-contained tokens with no server-side revocation, or a logout that only clears the cookie | ASVS 7.4.1 |
| 006 | Deactivating or deleting a user does not end sessions or tokens, and requests do not re-check the account | ASVS 7.4.2; PCI DSS 8.2.5; HIPAA 164.308(a)(3)(ii)(C) |
| 007 | A whole user record signed into a token | RFC 9068 §6; NIST SP 800-63B-4 (session cookies "SHALL NOT contain cleartext personal information") |
| 008 | `groups` claim read without handling Microsoft Entra's group overage (more than 200 groups in a JWT) | Microsoft Entra documentation |
| 009 | Broad provider scopes requested (`https://mail.google.com/`, GitHub `repo`, Graph `*.ReadWrite.All`) | ASVS 10.2.3; MCP scope minimization |

### Reports and mappings

- Posture gains `policy` and `tokens` rows, so every report shows a granularity profile (authorization levels across entrypoints) and a token profile (lifetimes, revocation).
- A new compliance topic, `account-lifecycle`, maps offboarding findings to SOC 2 CC6.2, ISO/IEC 27001 5.18, NIST SP 800-53 AC-2, PCI DSS 8.2.5, and HIPAA 164.308(a)(3)(ii)(C), as relevance only.
- The agentic delta cites the new findings in its Authorization, Credentials, and Revocation rows.

## Acceptance

1. Every new rule has a positive and a near-miss negative test, is planted in a `vulnerable-*` example with a label, and fires on no `secure-*` twin.
2. `make check` passes: lint, unit tests, eval at 100% recall and precision, and fresh site data.
3. `docs/rules.md`, the site data, `CHANGELOG.md`, the skill references, and `compliance-mappings.md` describe the new areas without compliance claims.

## Status (2026-11-18)

All 16 rules shipped with tests and labelled plants: Express 58, FastAPI 40, Flask 26, Next.js 15, and Django 11 labels at 100% recall and precision, with every secure twin clean.

An independent review of 0.3.0 (a zero-context reviewer) proposed capabilities, sharpening for these two areas, and fixes. Adopted in this release:

- **Design notices instead of a new kind.** A low or info finding that is not a vulnerability is a notice: it is reported and shown in posture, but is never a compliance "Potential gap" (`compliance.is_notice`) and never fails `--fail-on medium`. A notice raised to medium (for example roles in a 30-day token) counts.
- **Coverage blind spots.** Coverage is `limited` when web frameworks are inventoried but no request entrypoint was extracted, and `partial` when a framework has no extractor, instead of `good` with no findings.
- **Role inventory.** `requireRole('x')`, `hasRole`, `@Roles(...)`, `roles_required`, and dict-style claims (`"admin" in user["roles"]`, `claims.get("role") ==`) count as role checks.
- **FastAPI dependencies** that decode a JWT with a raising verifier count as enforced authentication.
- **Revocation evidence.** `"BLACKLIST_AFTER_ROTATION": False` and token introspection no longer count as revocation.
- **Screening.** "Authz mechanisms observed" no longer lowers the probability of policy-quality findings, which are about authorization that exists but is coarse.
- **Terminal.** The `--min-probability` hint no longer prints when the flag is set, and truncated severity headers say "N of M".
- The reviewer's "don'ts": no "violates" wording, no numeric granularity or hygiene score, no vendor pitch in remediation, no network lookups.

## Backlog from the review

Ordered by expected value. Each needs its own plant, near-miss test, and secure-twin check before it ships.

1. **GraphQL and tRPC `t.procedure` extraction** (Apollo/Yoga resolver maps, NestJS `@Resolver`, Strawberry/Graphene), so unauthenticated mutations stop scanning clean. NestJS routes with nested-parenthesis guards are also dropped today.
2. **Sibling-drift consistency:** a route or tool with weaker authn/authz than ≥80% of its router or model group.
3. **Policy-as-code content review:** Rego `default allow = true`, unconditioned Cedar `permit`, `USING (true)` RLS policies, tenant tables without RLS, Firebase `if true`. Today policy files only count as counter-evidence.
4. **IdP configuration as code:** Keycloak realm exports, Auth0 `tenant.yaml`, Supabase `config.toml`, Cognito/Okta Terraform (wildcard redirects, implicit grant, non-rotating refresh, long lifetimes).
5. **Auth bypass switches:** `SKIP_AUTH`/`DISABLE_AUTH` or `NODE_ENV` early-allow inside authentication middleware.
6. **Predictable tokens:** `Math.random`, `uuid1`, `Date.now()` behind reset tokens, OTPs, API keys; secrets stored or looked up in plaintext.
7. **JWT key trust:** mixed HS/RS algorithm lists, keys from `jku`/`x5u`/`jwk`, `kid` in a path, JWKS URL from an unverified `iss`.
8. **Open redirects and query tokens in auth flows**, and OAuth callbacks that never compare `state`.
9. **Negative-test matrix:** per entrypoint, the denial cases to write (anonymous, other user, other tenant, insufficient role) for Fix & Test mode.
10. **Re-authentication for sensitive operations:** password, email, MFA, API-key, and deletion changes with no freshness check.
11. **Default assumptions in `RuleMeta`**, merged into every finding; most findings still have none.
12. **Screening scope:** keep `verify-in-module` and project-level signals to the rules they answer; align `ADMIN_ONLY` with `requireRole('admin')`.
13. **Compliance on thin evidence:** require a control-specific signal with `path:line` for "Supported", and fix the `external-boundary` → PCI Req 10, `transmission` → PCI 8.3.1, and `performance` → logging mappings.
14. **Per-library remediation** (jsonwebtoken advice instead of python-jose migration text on Node findings) and `verify` steps for every rule.
15. **Output:** group terminal findings by rule and print each fix once; cluster same-rule findings in the agent brief; SARIF `level` from confidence or probability; a Goldfish budget with a degraded single-agent mode.
16. **AUTHZ-001 and POLICY-006 overlap:** route role-gated by-ID operations to POLICY-006 only.
17. **Config keys** `tenancy: single|multi` and `platform_roles: [...]`, which would answer most POLICY-002 and POLICY-006 false positives.
18. **Refit calibration** with judged POLICY and TOKEN findings from real repositories; until then their probability comes only from the kind, confidence, cluster, and screening coefficients.
19. **More policy and offboarding signals:** three or more boolean privilege flags on a user model (`canExport`, `isBillingAdmin`; not Django's `is_staff`/`is_superuser`/`is_active`), and identity-provider webhooks that handle `user.created` but not `user.deleted`, or no SCIM `active=false` path.
20. **Identity beyond the request:** credentials written to logs (CWE-532), and identity propagation into queue workers and cron jobs.
21. **Developer experience:** probability shown as bands (review first, review, likely noise) with percentages under `-v`; `permiscope init` proposing a `.permiscope.json` from unresolved middleware and probable public paths; `discover --why <entrypoint>`; `explain` with vulnerable and fixed snippets from the example twins; and a hint to add `.permiscope/` to `.gitignore`.
22. **Compliance hygiene:** drop CCPA §1798.150, which is a liability clause rather than a control.
