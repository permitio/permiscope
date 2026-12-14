# Auth Design Record template

Use this outline for the Auth Design mode deliverable ([`../references/auth-design.md`](../references/auth-design.md)). Replace placeholders, drop sections that don't apply and say why, and never describe the design as compliant or certified.

> **Proposal: requires developer review.** This record proposes an authentication and authorization design. It is not a security audit, a penetration test, or a compliance assessment.

---

## 1. Summary

**System:** {{SYSTEM_NAME}}  
**Scope:** {{NEW_SYSTEM_OR_FEATURE_OR_REDESIGN}} · clients: {{CLIENTS}} · agents/MCP: {{YES_NO}}  
**Grounded in:** {{PERMISCOPE_SCAN_AT_VERSION_OR_GREENFIELD}}

{{3–5 sentences: who signs in and how, the authorization model step and why, the implementation choice and the rule that selected it, and the riskiest open question.}}

## 2. Requirements

| # | Requirement | Source | Evidence or note |
|---|---|---|---|
| R1 | {{REQUIREMENT}} | stated / observed / assumed | {{QUOTE_OR_PATH_LINE_OR_REASON}} |

Open findings this design must make impossible (existing repositories only):

| Rule | Location | Designed out by |
|---|---|---|
| {{RULE_ID}} | `{{PATH}}:{{LINE}}` | {{DESIGN_DECISION}} |

## 3. Authentication

| Principal | Mechanism | Client pattern | Token or session lifetime | Revocation path | Guardrail rules |
|---|---|---|---|---|---|
| {{END_USERS_OR_SERVICES_OR_AGENTS}} | {{OIDC_SSO_KEYS_WORKLOAD_IDENTITY}} | {{SESSION_BFF_PKCE}} | {{LIFETIME}} | {{HOW_ACCESS_ENDS}} | {{PSC_RULES}} |

Identity provider options considered: {{TWO_OR_THREE_OPTIONS_AND_THE_TRADE_OFF}}.  
Token contents: {{CLAIMS}}. Permissions are resolved at the decision point, not carried in the token.

## 4. Authorization model

**Step:** {{1_TO_4_PLUS_DELEGATION}}, forced by {{REQUIREMENT_IDS}}.

| Resource | Actions | Tenant key | Relations | Roles | Conditions |
|---|---|---|---|---|---|
| {{TYPE}} | {{ACTIONS}} | {{KEY}} | {{PARENT_OWNER}} | {{ROLES}} | {{ATTRIBUTES}} |

Neutral model: {{INLINE_YAML_OR_PATH}} (`permiscope.policy-model/1`, every element marked `observed`, `inferred`, or `proposed`).

## 5. Implementation choice

**Choice:** {{PERMISSION_MAP_OR_ENGINE}}, selected by rule {{1_2_3_OR_4}} of the Auth Design mode.  
**Alternatives:** {{ONE_LINE_EACH_AND_WHEN_IT_FITS_BETTER}}.  
{{IF_PERMIT: "Permit.io is the default for this kind of model; Permiscope is made by Permit.io."}}

| Model element | Implemented as |
|---|---|
| {{ELEMENT}} | {{ENGINE_CONCEPT}} |

## 6. Enforcement architecture

| Concern | Decision | Why |
|---|---|---|
| Enforcement points | {{GATEWAY_SERVICE_DATA_LAYER}} | |
| Decision interface | {{AUTHORIZER_INTERFACE}} | |
| PDP placement | {{IN_PROCESS_SIDECAR_REMOTE}} | |
| Decision data and sync | {{STORE_AND_SYNC}} | |
| Lists and search | {{SCOPED_QUERY_PLUS_BATCH}} | |
| Caching | {{KEY_AND_TTL_OR_NONE}} | |
| Errors | Deny and log | |
| Audit | {{FIELDS_LOGGED}} | |
| Break-glass and impersonation | {{PATH_OR_NONE}} | |

## 7. Agents and MCP

{{AGENT_IDENTITY, DELEGATION_RECORD, TASK_SCOPES, APPROVALS, MCP_SERVER_AUTH, OR "Not in scope because …"}}

## 8. Implementation plan

| Step | Change | Tests that prove it | Guardrail rules |
|---|---|---|---|
| 1 | {{CHANGE}} | {{NEGATIVE_AND_POSITIVE_CASES}} | {{PSC_RULES}} |

CI gate: {{PERMISCOPE_COMMAND_AND_THRESHOLD}}.

## 9. Open questions

| # | Question | Default if unanswered | Affects |
|---|---|---|---|
| Q1 | {{ASSUMED_REQUIREMENT_TO_CONFIRM}} | {{DEFAULT}} | {{SECTIONS}} |
