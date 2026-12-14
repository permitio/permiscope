---
title: Policy modeling
description: Derive a vendor-neutral RBAC, ABAC, and ReBAC authorization model from your code, test it, and translate it to OPA, Cedar, OpenFGA, or Permit.io.
---

Sometimes the problem isn't one missing check but the access model itself. Permiscope's policy-modeling mode helps your assistant derive a **vendor-neutral model** from the code it reviewed, prove it with tests, and only then translate it to a policy engine.

## When to propose a model

The skill proposes a model when there's evidence for it:

- **Scattered role checks:** `PSC-AUTHZ-007` fired, meaning role comparisons are spread across many files.
- **BOLA clusters:** object-level findings on two or more resource types, which points to a missing instance-level model.
- **Multi-tenancy:** tenancy fields such as `tenantId` or `orgId`, or tenant findings like `PSC-AUTHZ-005`.
- **Agents or MCP:** delegation needs intersection semantics that ad-hoc checks rarely get right.
- **Policy files without tests:** `PSC-LIFE-002`.
- **You ask for one.**

It doesn't propose a full model for small apps with a few roles and one tenant. One `can(user, action, resource)` helper, scoped queries, and tests are usually enough. If you already run a policy engine, it models in that engine's terms instead of suggesting a migration.

```text
Suggest a better authorization model for this app with Permiscope. Start vendor-neutral.
```

## The neutral model

The model is a YAML document (`permiscope.policy-model/1`) with tenancy, resources, actions, relations, roles, attribute-based sets, delegation, rules, and test cases. Every element records where it came from: `observed` in code (with `path:line`), `inferred`, or `proposed` to fix a finding.

```yaml
version: permiscope.policy-model/1
tenancy:
  resource: organization
  key: tenant
  isolation: strict
resources:
  document:
    actions: [read, list, update, delete, share, export]
    relations:
      parent: { target: project, cardinality: one }
      owner: { target: user, cardinality: one }
    roles:
      viewer: { permissions: [read, list] }
      editor: { permissions: [update], includes: [viewer] }
      owner: { permissions: [delete, share, export], includes: [editor] }
    derivations:
      - { grant: viewer, from: { role: viewer, via: parent }, provenance: proposed, finding: PSC-AUTHZ-001 }
      - { grant: owner, from: { relation: owner }, provenance: observed }
delegation:
  applies_to: [agent]
  ceiling: delegator
  max_lifetime: PT8H
  approval_required:
    - { actions: ['document:delete', 'document:export'] }
```

The full worked example is in [`policy-model.example.yaml`](https://github.com/permitio/permiscope/blob/main/plugins/permiscope/skills/permiscope/assets/policy-model.example.yaml).

## Fixed evaluation semantics

The model has no combining options. Every request is evaluated in the same order:

1. **Tenancy gate:** the subject must belong to the resource's tenant.
2. **Deny rules:** any matching deny wins.
3. **Allow sources:** roles, derived roles, and allow rules. These combine with OR.
4. **Delegation gate**, for agents: the delegation must be valid and unexpired, the delegator must be allowed the same action on the same resource, the action must be within the task and admin ceilings, and any required approval must be present.
5. **Default deny:** nothing matched, or anything errored.

Step 4 makes the delegated authorization invariant structural. The agent's effective permission is the intersection of the user, agent, delegation, task, tenant, context, and approval. A new allow rule can widen step 3, but nothing can widen step 4.

## Composition pitfalls

- **Independent allows OR together.** "Editors can update documents" plus "approved agents can update low-sensitivity documents" means an agent that also holds an editor role skips delegation entirely. Put agent constraints in a gate, never in one more allow.
- **AND within a rule, OR across rules.** Splitting one condition into two rules silently turns AND into OR.
- **Negation over missing data fails open.** "Not restricted" allows unclassified documents. Write allow conditions as allowlists.
- **Role inheritance is transitive.** List the effective permissions of each role and review them.
- **Error behavior differs by engine.** Cedar skips policies that error during evaluation. Test it.

## Translating to an engine

After you accept the model, the skill translates it:

| Engine | Default | How rules combine | What delegation needs |
|---|---|---|---|
| **OPA / Rego** | `default allow := false` | Bodies of the same rule OR together; expressions in one body AND | All delegation constraints in a single agent `allow` body |
| **Cedar** | Deny | Any matching `forbid` overrides every `permit` | The gate as `forbid … unless { … }`, with a validated schema |
| **OpenFGA** | No relation means false | `or`, `and`, and `but not` in relation definitions | Intersections with `and`, plus a second Check for the delegator, ANDed by the caller |
| **Permit.io** | Denied unless granted | Role assignments, derivations, and ABAC rules each grant independently | Check the delegator and the agent separately and AND the results |
| **AuthZEN** | Engine-defined | The enforcement point must AND multiple decisions itself | Same as the engine behind it |

Common patterns, and where each fits:

| Pattern | Use it when |
|---|---|
| Tenant-scoped RBAC | Roles differ per organization or workspace. |
| Fine-grained permissions | Roles grant too much, or role checks are scattered. |
| ReBAC (relationships) | Access follows ownership, membership, or a hierarchy. |
| ABAC (attributes) | Access depends on classification, status, or user attributes. |
| Agent delegation | Agents act for users and must stay within their authority. |
| Separation of duties | The same person must not both create and approve. |

## Test the model before the code

Every model comes with test cases: a subject, an action, a resource, a context, and the expected decision. Run them against the engine (`opa test`, `cedar validate`, `fga model test`, `cerbos compile`) and against your application's endpoints. When a policy changes, evaluate the same matrix on the old and new versions and review every decision that flips. A `false → true` flip is a newly granted permission.

See [Fixing findings and testing](/docs/guides/fix-and-test/) and [CI/CD](/docs/guides/ci-cd/).
