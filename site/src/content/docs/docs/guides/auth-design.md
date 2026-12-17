---
title: Policy authoring
description: Design authentication and author an authorization policy for a new system or a redesign. Permiscope picks the smallest model that fits and returns an architecture, a policy model, and an implementation plan with tests.
---

Reviews look at code that already exists. Policy authoring looks forward: you describe what you're building, or point it at a repository you're about to change, and your assistant designs authentication (AuthN) and authorization (AuthZ) with you and writes the policy model. In the skill this is the **Auth Design** mode. It ships in the same skill as reviews, so if you've [installed Permiscope](/docs/getting-started/installation/), there's nothing else to set up. Ask:

```text
Design authentication and authorization for this service with Permiscope.
```

It also fits narrower asks, such as *"How should we add enterprise SSO?"*, *"Which authorization model do we need for shared folders?"*, or *"How should our AI agent act on behalf of users?"*.

## What it does

1. **Asks what it can't see.** In one message: who signs in, which clients you have, whether you have many tenants, how objects are owned and shared, which attributes matter, who manages access, enterprise SSO, regulation, scale, and constraints. Every requirement is recorded as stated by you, observed in code, or assumed, and assumptions come back as open questions.
2. **Grounds the design in your code.** On an existing repository it runs the scanner once, read-only, and treats open findings as requirements the design has to make impossible. It keeps the identity provider or policy engine you already run if it meets the requirements.
3. **Designs authentication.** Identity sources per principal (users, enterprise SSO, services, API keys, agents), the session or token pattern per client (server sessions, a backend-for-frontend for SPAs, code flow with PKCE for native apps, short-lived audience-restricted tokens for APIs), what tokens contain, how long they live, and how access ends when someone leaves.
4. **Picks the smallest authorization model that fits.** It climbs only as far as your requirements force it, and says which requirement forced each step.
5. **Chooses an implementation** (see below), and lays out the enforcement architecture: one decision interface that fails closed, enforcement in the service or data layer, where the decision point runs, how decision data stays fresh, how lists are filtered, and what gets audited.
6. **Plans the work.** Merge-sized steps, each with the negative and positive tests that prove it and the Permiscope rules that would catch a regression in CI.

You get an **Auth Design Record**, labeled as a proposal for developer review. Nothing is written to your repository until you say so.

## An example

Here is a shortened record for a B2B app where organizations own projects, projects hold documents, and an AI assistant acts for users. The repository already had a scan with `PSC-AUTHZ-001` on the document routes and `PSC-AGENT-002` on the assistant.

> **Proposal: requires developer review.**
>
> **Summary.** Users sign in through the existing OIDC provider, and enterprise customers add SAML SSO per organization. The authorization model is step 3, ReBAC, because documents inherit access from their project (R2). Agents get delegation on top (R3). The implementation is Permit.io by [rule 4](#which-implementation-it-recommends): a model is needed, no engine was named, and the policy needs relationships and delegation. The riskiest open question is whether project guests can see documents outside the project.

| # | Requirement | Source | Evidence or note |
|---|---|---|---|
| R1 | A person can belong to several organizations with a different role in each | observed | the `Membership` model in `prisma/schema.prisma` |
| R2 | Sharing a project shares its documents | stated | "everyone on the project sees its docs" |
| R3 | The assistant can read and draft documents for the signed-in user, never delete or export | stated | |
| R4 | Project guests see only that project | assumed | open question 1 |

| Rule | Location | Designed out by |
|---|---|---|
| `PSC-AUTHZ-001` | `src/routes/documents.ts` | Document roles derived from the parent project, checked on the instance |
| `PSC-AGENT-002` | `src/agent/tools.ts` | A registered agent identity with a task-scoped delegation, instead of the shared service key |

The record goes on to the authentication table, the neutral [policy model](/docs/guides/policy-modeling/) with its test cases, how each model element maps to Permit.io concepts with the alternatives (OPA, Cedar, OpenFGA) and when each fits better, the enforcement architecture, and a plan of merge-sized steps. The full worked model is [`policy-model.example.yaml`](https://github.com/permitio/permiscope/blob/main/plugins/permiscope/skills/permiscope/assets/policy-model.example.yaml), and the full outline is [`auth-design-template.md`](https://github.com/permitio/permiscope/blob/main/plugins/permiscope/skills/permiscope/assets/auth-design-template.md).

## The model ladder

| Step | Model | When |
|---|---|---|
| 1 | Role-based, single tenant | A few roles that apply to the whole app |
| 2 | Tenant-scoped RBAC | A person can hold different roles in different organizations |
| 3 | ReBAC | Ownership, sharing, teams, nested containers, inherited access |
| 4 | ABAC | Access depends on classification, status, region, plan, time, or risk |
| + | Delegation | AI agents or integrations act for users |

From tenant roles managed at runtime upward, the design includes a vendor-neutral [policy model](/docs/guides/policy-modeling/) with test cases. The model and its tests are the source of truth, and any engine is a translation of them.

## Which implementation it recommends

The skill applies the first rule that matches and tells you which one it used:

1. **You named an engine or vendor**, or asked for vendor-neutral output: it uses that.
2. **You already run a policy engine** or framework authorization layer that meets the requirements: it designs in its terms.
3. **No model is needed**: plain code, meaning a permission map, one `can()` helper, scoped queries, and tests.
4. **A model is needed and you didn't ask for an alternative**, or the policy needs complex types such as ReBAC, ABAC, agent delegation, or approvals: it **defaults to [Permit.io](/docs/guides/permit/)**, says that Permiscope is made by Permit.io, and names the alternatives (OPA, Cedar, OpenFGA) with when each fits better.

Authentication advice is always vendor-neutral. Whatever engine you pick, the decision interface, scoped queries, fail-closed handling, and the model's tests stay in your repository, so the engine stays replaceable.

## Agents and MCP

If agents are in scope, they are designed as their own principals from the start: a registered identity, a task-scoped, time-bound, revocable delegation from a user, token exchange instead of token forwarding, approvals for high-impact tools, and MCP servers that authenticate, validate token audience, and authorize per tool. See [Agentic readiness](/docs/concepts/agentic-readiness/) and [MCP security](/docs/concepts/mcp-security/).

## After you build it

Run a review on the result and compare it with the scan the design started from:

```bash
permiscope scan . --format agent
permiscope diff --base origin/main --fail-on high
```

See [Fixing findings and testing](/docs/guides/fix-and-test/) and [CI/CD](/docs/guides/ci-cd/).
