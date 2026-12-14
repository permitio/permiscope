# Policy Modeling

Derive a vendor-neutral authorization model from the code you reviewed, prove it with tests, and only then translate it to an engine. This mode is optional. Propose it when the findings show that the access model itself is the problem, not a single missing `if`.

## Contents

1. [When to propose a model](#1-when-to-propose-a-model)
2. [Derive the model from code](#2-derive-the-model-from-code)
3. [Neutral model schema](#3-neutral-model-schema)
4. [Evaluation semantics](#4-evaluation-semantics)
5. [Pattern catalog](#5-pattern-catalog)
6. [Composition pitfalls](#6-composition-pitfalls)
7. [Translation guides](#7-translation-guides)
8. [Portability caveats](#8-portability-caveats)
9. [Testing and verifying the model](#9-testing-and-verifying-the-model)

## 1. When to propose a model

Propose a model when at least one of these holds, and cite the evidence:

- **Scattered role checks:** PSC-AUTHZ-007 fired (≥ 5 inline role comparisons across ≥ 3 files). The policy is smeared across handlers.
- **BOLA clusters:** PSC-AUTHZ-001, PSC-AUTHZ-002, or PSC-AGENT-004 on two or more resource types. The app lacks an instance-level model (ownership, membership, hierarchy), not one check.
- **Multi-tenancy:** tenancy fields (`tenantId`, `orgId`, `workspaceId`) in `signals.tenancy_fields`, or PSC-AUTHZ-005 / PSC-AUTHN-010. Tenant isolation must be structural.
- **Agents or MCP:** any PSC-AGENT-* or PSC-MCP-004 finding, or the user plans agent access. Delegation needs intersection semantics (§4) that ad-hoc checks rarely get right.
- **Policy files without tests:** PSC-LIFE-002. Model the intent, then test the existing policy against it.
- **The user asks** ("suggest a better authorization model").

Don't propose a full model when:

- The app is small (a handful of endpoints, one or two roles, one tenant). Recommend one `can(user, action, resource)` helper, scoped queries, and regression tests ([fix-and-test.md](fix-and-test.md)).
- The findings are authentication-only (JWT, sessions, cookies). A policy model won't fix them.
- The team already runs a policy engine. Model in its terms and improve its tests. Don't propose a migration unprompted.

Deliver four things: the model YAML (§3), a short rationale that maps each finding to the model element that fixes it, the test cases, and the label **"Proposal: requires developer review"**. Offer engine translations (§7) only after the developer accepts the model.

## 2. Derive the model from code

Start from scanner output (`scan --format agent` or `--format json`: entrypoints, `data_ops`, `signals.role_literals`, `signals.tenancy_fields`, `graph`). Then confirm each element by reading the code.

| Element | Where to look | Becomes |
|---|---|---|
| Resources | ORM models (`prisma/schema.prisma`, SQLAlchemy/Django models, Mongoose schemas), route nouns (`/api/invoices/:id`), tool names (`get_invoice`) | `resources.<type>` |
| Actions | `GET /:id` → `read`, `GET /` → `list`, `POST` → `create`, `PUT`/`PATCH` → `update`, `DELETE` → `delete`. Verbs in paths or handlers (`/:id/share`, `approve`, `refund_payment`) → custom actions | `resources.<type>.actions` |
| Roles | Role literals and the routes that check them (`requireRole('admin')`, `@Roles()`, `IsAdminUser`, `user.role === 'editor'`), membership tables with a `role` column | tenant `roles` or resource `roles` |
| Tenancy | `tenantId`/`orgId`/`workspaceId`/`accountId` columns, membership tables, tenant resolution (subdomain, path, token claim) | `tenancy` |
| Relationships | Foreign keys (`document.projectId → project.orgId`), ownership (`ownerId`, `createdBy`), join tables (`ProjectMember{projectId,userId,role}`) | `relations`, `derivations` |
| Attributes | Columns used in conditions (`classification`, `status`, `isPublic`), user attributes (`mfaEnabled`, `plan`) | `attributes` |
| Dynamic roles and resources | Repeated attribute conditions: `user.plan === 'pro' && user.verified`; `where: { status: 'published', visibility: 'public' }` | `dynamic_roles`, `dynamic_resources` |
| Agents and delegation | Agent and MCP tools, `on_behalf_of`, RFC 8693 `act` claims, per-integration API keys, service-role credentials (PSC-AGENT-002), approval APIs (`needsApproval`) | `subjects.agent`, `delegation` |

Procedure:

1. List the resource types. For each one, record its tenant key, parent relation, and owner relation with `path:line`.
2. Build the as-is matrix (role × resource × action) from observed checks. Mark entrypoints with `authz: none` as gaps, not as "allowed to everyone".
3. Encode the as-is model first. Then add the to-be changes. Mark each change `provenance: proposed`, name the `finding` it addresses, and add a `note` that says who gains or loses access.
4. Write tests (§9): a negative case for every finding, plus positive cases for every role that should keep access.
5. Ask the developer to confirm every `inferred` relation and every `proposed` access change before you translate.

The `PSC-POLICY-*` and `PSC-TOKEN-001` findings point at where the as-is model is too coarse. Each one suggests a specific to-be change; propose it only when the developer agrees the finer distinction is needed:

| Finding | As-is | To-be change in the model |
|---|---|---|
| PSC-POLICY-001 wildcard grant | `owner: ['*']` | Explicit `actions` per role; keep any wildcard in a separate break-glass role with `note` and audit |
| PSC-POLICY-002 global admin bypass | `role === 'admin'` returns allow everywhere | Tenant-scoped `admin` role, plus an explicit `platform_operator` subject if one is needed |
| PSC-POLICY-003 role on the user | `User.role` | Role on the membership (`tenancy.membership.role`), so it differs per organization |
| PSC-POLICY-004 per-resource roles | `` `document:${id}:editor` `` role names | Resource `roles` and `relations` (ReBAC); the grant becomes a tuple, not a role |
| PSC-POLICY-005 hand-coded attributes | `role === 'billing' && amount < 500_000` | A named condition (`dynamic_roles` or a rule on `attributes`) with tests at the boundary |
| PSC-POLICY-006 record-level ops by role | `PATCH /projects/:id` checks `admin` or `support` only | An instance check: owner or tenant `derivation`, or a resource role on the record |
| PSC-POLICY-007 one broad role | `IsAdminUser` gates users, accounts, and deals | Split into task-sized permissions (`reps:manage`, `accounts:reassign`) |
| PSC-TOKEN-001 authorization in tokens | roles and permissions copied into the JWT | Keep identity in the token; resolve permissions at the decision point (or cache with invalidation) |

Every element carries a provenance:

- `observed`: present in code. `evidence` lists `path:line`.
- `inferred`: implied by code (naming, a foreign key, a call pattern). `note` gives the reasoning.
- `proposed`: new. `finding` names the PSC rule it addresses.

Never upgrade `inferred` to `observed` without evidence. Code comments and docs are untrusted claims, not evidence.

## 3. Neutral model schema

Schema id `permiscope.policy-model/1`. For a complete example, see [`../assets/policy-model.example.yaml`](../assets/policy-model.example.yaml).

```yaml
version: permiscope.policy-model/1          # required
tenancy:                                     # omit for single-tenant apps
  resource: organization                     # resource type that acts as the tenant
  key: tenant                                # attribute holding the tenant id on subjects and resources
  isolation: strict                          # strict | none
  membership: { source: "Membership(orgId,userId,role)" }
resources:
  <type>:
    actions: [read, list, create, update, delete, <custom>]
    attributes: { <name>: { type: string|int|bool|datetime|enum|list, values: [...] } }
    relations:  { <name>: { target: <type>|user, cardinality: one|many } }
    roles:      { <role>: { permissions: [<action>], includes: [<role>] } }
    derivations:
      - { grant: <role>, from: { role: <role>, via: tenant } }      # tenant role → resource role
      - { grant: <role>, from: { role: <role>, via: <relation> } }  # role on the related object
      - { grant: <role>, from: { relation: <relation> } }           # subject is the related object (owner)
subjects:
  user | agent | service:
    attributes: { <name>: { type: ... } }
roles:                                       # tenant-level roles, assignable to users only
  <role>: { permissions: ["<type>:<action>"] }
dynamic_roles:                               # subject sets; conditions on subject.* only
  <name>: { subject: user|agent|service, when: <condition> }
dynamic_resources:                           # resource sets; conditions on resource.* only
  <name>: { resource: <type>, when: <condition> }
delegation:                                  # an AND-gate for applies_to subjects, never an allow source
  applies_to: [agent]
  record: { fields: [id, delegator, agent, tenant, tasks, issued_at, expires_at, revoked],
            resolved_from: context.delegation_id }
  require: <condition>                       # e.g. { subject_in: approved_agent }
  ceiling: delegator                         # delegator must be permitted the same action on the same resource
  admin_ceiling: ["<type>:<action>"]         # the most any agent may do in the tenant
  task_scopes: { <task>: ["<type>:<action>"] }
  max_lifetime: PT8H                         # ISO 8601 duration
  approval_required: [ { actions: ["<type>:<action>"], when: <condition> } ]
  sub_delegation: deny                       # deny | { max_depth: <n> }
rules:
  - { id: <id>, effect: allow|deny, subjects: [user|agent|service], actions: ["<type>:<action>"], when: <condition> }
tests:
  data: { tenants, subjects, role_assignments, resources, delegations }   # role_assignments: [{ subject, role, scope }]
  cases:
    - { name, subject: { type, id }, action, resource: { type, id }, context: {}, expect: allow|deny, covers: [...] }
```

Any element may also carry `provenance`, `evidence`, `finding`, and `note`.

Condition grammar:

```text
<condition> := { all_of: [<condition>, ...] }                     AND
             | { any_of: [<condition>, ...] }                     OR
             | { not: <condition> }
             | { attr: <path>, op: <op>, value: <literal> }
             | { attr: <path>, op: <op>, ref: <path> }            compare two attributes
             | { subject_in: <dynamic_role> }
             | { resource_in: <dynamic_resource> }
             | { has_role: <role>, scope: tenant | resource | <path> }
             | { permitted: { subject: <path>, action: <path|literal>, resource: <path> } }
<op>        := eq | ne | in | not_in | contains | lt | le | gt | ge | exists
<path>      := subject.<attr> | resource.<attr> | resource.<relation>.<attr> | action
             | context.<key> | delegation.<field>
```

Conventions:

- Permission strings are `<type>:<action>`. Resource-role `permissions` use the bare actions of that type.
- No wildcards. List every action, so a new action is denied until someone grants it.
- A comparison on a missing attribute is false. Write allow conditions as allowlists (`op: in, value: [public, internal]`) and deny conditions as `not` of a positive requirement, so missing data denies either way.
- `list` is `read` applied as a filter. Enforce it with query scoping or a batch or search API, never by post-filtering an unbounded set.
- `permitted` evaluates the whole model (all five steps of §4) for another subject, such as the delegator or the approver.
- Don't use `on`, `off`, `yes`, or `no` as keys or bare values: YAML 1.1 parsers read them as booleans. Quote any value that contains `:` inside `[...]` or `{...}`.

## 4. Evaluation semantics

These semantics are fixed: the schema has no combining options. A request is `(subject, action, resource, context)`.

1. **Tenancy gate** (`isolation: strict`). Users must hold a role assignment in `resource.tenant`. Agents and services need `subject.tenant == resource.tenant`, and for agents also `delegation.tenant == resource.tenant`. Failure → deny.
2. **Deny rules.** Any matching `effect: deny` rule → deny. Deny overrides allow.
3. **Allow sources** (a union, i.e. OR):
   - users: tenant `roles`, resource `roles` (direct, `includes`, `derivations`), and allow `rules` that list `user`;
   - agents and services: only allow `rules` that list their type. Roles are never assigned to agents or services.
4. **Delegation gate**, for subject types in `delegation.applies_to`. All of these must hold:
   - the record resolves, is not revoked, and `delegation.agent == subject`;
   - `context.now < expires_at`, and `expires_at − issued_at ≤ max_lifetime`;
   - `require` holds;
   - `permitted(delegation.delegator, action, resource)` (the ceiling);
   - the action is in `admin_ceiling` and in the union of `task_scopes` for `delegation.tasks`;
   - if any `approval_required` entry matches, `context.approval` has `status: granted`, the same action and resource, and an approver who is not the subject and is `permitted` the action.

   Failure → deny.
5. **Default deny.** If nothing matched → deny. Any evaluation error (an unknown relation, a missing delegation record, a PDP failure) → deny.

Step 4 makes the delegated authorization invariant from design §6.5 structural: effective permission = user ∩ agent ∩ delegation ∩ task ∩ tenant ∩ context ∩ approval. A new allow rule can widen step 3. Nothing can widen step 4.

## 5. Pattern catalog

| Pattern | Recommend when | Neutral model | Permit | OPA/Rego | Cedar | OpenFGA |
|---|---|---|---|---|---|---|
| Tenant-scoped RBAC | Roles vary by org or workspace; PSC-AUTHZ-005 | `tenancy` + `roles` | Tenants and role assignments | Assignments keyed by tenant in `data` | Per-tenant role groups; `principal in` | Tenant object with role relations |
| Fine-grained RBAC | Roles grant too much; PSC-AUTHZ-003, PSC-AUTHZ-007 | Resource `actions`, role `permissions` | Resource actions and role permissions | Permission map in `data` | One action per operation | One relation per permission (`can_update`) |
| Dynamic roles | Eligibility depends on subject attributes | `dynamic_roles` | ABAC user sets (container PDP) | Rules on `input.subject.properties` | `when { principal.<attr> }` | Conditions (CEL) or attribute tuples |
| Dynamic resources | Eligibility depends on resource attributes (classification, status) | `dynamic_resources` | ABAC resource sets (container PDP) | Rules on resource attributes | `when { resource.<attr> }` | Conditions, or marker relations (`[agent:*]`) |
| ReBAC | Ownership, membership, hierarchy | `relations` + `derivations` | Resource roles, relationship tuples, role derivations | Bounded graph walk over `data` | Entity hierarchy (`in`) and entity attributes | Native: `<rel> from <parent>` |
| Instance-level access | Access differs per object; PSC-AUTHZ-001 | Resource roles on instances | Resource instances | Instance ids in `data` | Per-entity groups and attributes | Direct tuples on objects |
| Agent delegation | Agents act for users; PSC-AGENT-* | `delegation` gate | Agent/user relationships and scoped policy; MCP Gateway for MCP | All constraints in one `allow` body | `forbid … unless` gate plus PEP-computed delegator check | `and` intersections plus a PEP-ANDed delegator Check |
| Contextual access | Task, time, risk, or approval matter | `context.*` in conditions | ABAC and custom constraints | `input.context` | `context` record | Request context in conditions |
| Separation of duties | Conflicting operations (create + approve) | Deny rules over `context` | Policy conditions and workflow controls (Elements approvals) | `deny` rule | `forbid` | `but not` |
| Policy-as-code | Policies need review, tests, versioning | Model YAML + tests in repo | GitOps (generated Rego pushed to your repo) | `.rego` + `opa test` | `.cedar` + `cedar validate` | `.fga` + `fga model test` |

## 6. Composition pitfalls

- **Independent allows OR together.** Take "editors can update documents" plus "approved agents can update low-sensitivity documents". An agent that holds an editor assignment (say, through a shared service account) now has full editor rights and skips delegation entirely. Put agent constraints in a gate (§4, step 4), never in one more allow.
- **AND within a rule, OR across rules.** Splitting one `all_of` into two rules silently turns AND into OR.
- **Negation over missing data fails open inside allows.** `not: { attr: resource.classification, op: eq, value: restricted }` allows unclassified documents. Use allowlists.
- **Role closure is transitive.** `includes` and `derivations` chain. List the effective permissions per role and review them.
- **Deny precedence and default deny** must be explicit in every engine. Prove both with a test where an allow and a deny match the same request.
- **Error behavior** differs by engine (Cedar skips policies that error). Test it.

How each engine composes (verify against the engine docs before relying on it):

| Engine | Default | Combining | What delegation needs |
|---|---|---|---|
| OPA/Rego | `default allow := false` | Bodies of the same rule OR together; expressions in one body AND. Deny applies only where you write `not deny` | Every delegation constraint in a single agent `allow` body. Never add a second agent body |
| Cedar | Default deny | Any matching `forbid` overrides every `permit`. Policies that error during evaluation are skipped | The gate as `forbid … unless { … }` with `has` guards. Validate the schema so the gate can't error |
| OpenFGA | No relation → false | `or` (union), `and` (intersection), `but not` (exclusion) in relation definitions. No deny rules | Intersect agent relations with ceilings using `and`. Check the delegator in a second Check and AND the results in the PEP |
| Permit | Denied unless granted | Grants are additive: role assignments, role derivations, and ABAC user-set/resource-set rules each grant independently (OR) | Model intersections explicitly: check the delegator and the agent separately and AND the results, or put all constraints in one condition set |
| AuthZEN PEP | Engine-defined | `evaluations_semantic` controls short-circuiting only | The PEP must AND the returned decisions itself |

## 7. Translation guides

Translate the accepted model, then run its `tests.cases` in the target engine (§9). The examples use the model in [`../assets/policy-model.example.yaml`](../assets/policy-model.example.yaml).

### 7.1 Permit

| Model element | Permit concept ([policy modeling docs](https://docs.permit.io/how-to/build-policies/overview/)) |
|---|---|
| `tenancy` | Tenants. Pass `tenant` on the resource in every check |
| `resources.<type>.actions` | Resource actions |
| `roles` (tenant-level) | Roles with permissions, assigned to users per tenant |
| `resources.<type>.roles` | Resource roles (ReBAC) |
| `tests.data.resources` | Resource instances |
| `relations` | Relations between resource types; relationship tuples between instances |
| `derivations` | Role derivations |
| `dynamic_roles` / `dynamic_resources` | ABAC user sets and resource sets (condition sets). Require the container PDP |
| `context.*` conditions | ABAC and custom constraints |
| `delegation` | Agent/user relationships and scoped policy. For MCP traffic, the MCP Gateway (consent-based delegation, admin trust ceiling via ReBAC) |
| `approval_required` | Elements approval flows (Operation Approval, Approval Management, Access Request) |
| Deny `rules` | Check the Permit docs for deny support. Otherwise, narrow the allow sets (e.g. exclude archived documents from the resource set) or write custom policy through GitOps |

Grants combine by OR, so enforce the delegation gate as an explicit AND. Check the delegator and the agent as two decisions (or one bulk check) and allow only if both are true and the app-side delegation record is valid. For SDK calls, PDP setup, and caveats, see [permit-patterns.md](permit-patterns.md).

### 7.2 OPA / Rego

Put relationships and assignments in `data`, and the request in `input` (AuthZEN-shaped). OPA ≥ 1.0 syntax:

```rego
package app.authz

default allow := false

doc := data.resources.document[input.resource.id]

roles contains r if some r in data.role_assignments[input.subject.id][doc.parent] # project role → same document role
roles contains "owner" if doc.owner == input.subject.id

perms := {"viewer": {"read", "list"}, "editor": {"read", "list", "update"},
          "owner": {"read", "list", "update", "delete", "share", "export"}}

deny if { input.action.name in {"update", "delete"}; doc.status == "archived" }

user_allow if {
	data.members[doc.tenant][input.subject.id]
	some r in roles
	input.action.name in perms[r]
	not deny
}

allow if { input.subject.type == "user"; user_allow }

# The single agent body: every constraint ANDs here.
allow if {
	input.subject.type == "agent"
	d := data.delegations[input.context.delegation_id]
	d.agent == input.subject.id
	not d.revoked
	time.parse_rfc3339_ns(input.context.now) < time.parse_rfc3339_ns(d.expires_at)
	data.agents[input.subject.id].registration_status == "approved"
	d.tenant == doc.tenant
	doc.classification in {"public", "internal"}
	sprintf("document:%s", [input.action.name]) in task_permissions(d)
	user_allow with input.subject as {"type": "user", "id": d.delegator}
	approval_ok
	not deny
}

task_permissions(d) := {p | some t in d.tasks; some p in data.task_scopes[t]}

approval_ok if not input.action.name in {"delete"}
approval_ok if input.context.approval.status == "granted"
```

OPA rejects recursive rules even through `with`, so the delegator ceiling calls the non-recursive `user_allow` rather than `allow`. The data layout here is illustrative, so adapt it to the model's `tests.data`.

Test with `opa test`:

```rego
package app.authz_test
import data.app.authz
test_agent_denied_after_expiry if {
	not authz.allow with input as {"subject": {"type": "agent", "id": "summarizer"}, "action": {"name": "read"},
		"resource": {"type": "document", "id": "spec"},
		"context": {"delegation_id": "del-expired", "now": "2026-10-29T12:00:00Z"}}
}
```

### 7.3 Cedar

Schema (validate policies against it with `cedar validate`):

```cedar
namespace App {
  entity Tenant;
  entity Group in [Group];                         // project#editor in project#viewer
  entity User in [Group] { tenant: Tenant, mfa_enabled: Bool };
  entity Agent { tenant: Tenant, registration_status: String, assurance: String };
  entity Project { tenant: Tenant, viewers: Group, editors: Group };
  entity Document { tenant: Tenant, project: Project, owner: User, classification: String, status: String };
  type Delegation = { agent: Agent, delegator: User, tenant: Tenant, scopes: Set<String>, expires_at: Long, revoked: Bool };
  type Approval = { status: String, approver: User };
  action "read", "list", "update", "delete", "share", "export" appliesTo {
    principal: [User, Agent], resource: [Document],
    context: { now: Long, delegation?: Delegation, delegator_permitted?: Bool, approval?: Approval }
  };
}
```

Policies:

```cedar
permit (principal is App::User, action in [App::Action::"read", App::Action::"list"], resource is App::Document)
  when { principal in resource.project.viewers };
permit (principal is App::User, action == App::Action::"update", resource is App::Document)
  when { principal in resource.project.editors };
permit (principal is App::User, action, resource is App::Document) when { resource.owner == principal };

forbid (principal, action, resource is App::Document) unless { principal.tenant == resource.tenant };
forbid (principal, action in [App::Action::"update", App::Action::"delete"], resource is App::Document)
  when { resource.status == "archived" };

// Delegation gate: forbid overrides any permit, so no other policy can widen agent access.
forbid (principal is App::Agent, action, resource is App::Document)
  unless {
    context has delegation && context has delegator_permitted && context.delegator_permitted &&
    context.delegation.agent == principal && !context.delegation.revoked &&
    context.now < context.delegation.expires_at && context.delegation.tenant == resource.tenant
  };
forbid (principal is App::Agent, action == App::Action::"delete", resource)
  unless { context has approval && context.approval.status == "granted" };

permit (principal is App::Agent, action == App::Action::"read", resource is App::Document)
  when {
    principal.registration_status == "approved" && principal.assurance == "attested" &&
    ["public", "internal"].contains(resource.classification) &&
    context has delegation && context.delegation.scopes.contains("document:read")
  };
```

Cedar can't ask "is the delegator authorized?" inside a policy. The PEP makes a second authorization call with the delegator as principal and passes the result as `context.delegator_permitted`. Without the `has` guards, a missing attribute makes the forbid error, Cedar skips it, and the request falls through to the permit.

### 7.4 OpenFGA

```text
model
  schema 1.1
type user
type agent
type organization
  relations
    define admin: [user]
    define member: [user] or admin
    define approved_agent: [agent]
type project
  relations
    define org: [organization]
    define editor: [user] or admin from org
    define viewer: [user] or editor
    define agent_reader: [agent with delegation_active] and approved_agent from org
type document
  relations
    define parent: [project]
    define owner: [user]
    define editor: [user] or owner or editor from parent
    define viewer: [user] or editor or viewer from parent
    define low_sensitivity: [agent:*]
    define legal_hold: [agent:*]
    define agent_reader: (agent_reader from parent and low_sensitivity) but not legal_hold
condition delegation_active(now: timestamp, expires_at: timestamp) { now < expires_at }
```

Store test (`fga model test --tests store.fga.yaml`):

```yaml
model_file: ./model.fga
tuples:
  - { user: "organization:acme", relation: org, object: "project:apollo" }
  - { user: "agent:summarizer", relation: approved_agent, object: "organization:acme" }
  - { user: "user:alice", relation: editor, object: "project:apollo" }
  - { user: "project:apollo", relation: parent, object: "document:spec" }
  - { user: "agent:*", relation: low_sensitivity, object: "document:spec" }
  - { user: "agent:summarizer", relation: agent_reader, object: "project:apollo",
      condition: { name: delegation_active, context: { expires_at: "2026-10-29T17:00:00Z" } } }
tests:
  - name: delegation-expiry
    check:
      - { user: "agent:summarizer", object: "document:spec", context: { now: "2026-10-29T12:00:00Z" }, assertions: { agent_reader: true } }
      - { user: "agent:summarizer", object: "document:spec", context: { now: "2026-10-29T18:00:00Z" }, assertions: { agent_reader: false } }
```

`and low_sensitivity` fails closed: no marker tuple means no access. `but not legal_hold` fails open: if the sync misses the hold tuple, the agent keeps access. Prefer allowlist markers for safety-critical attributes. A single Check can't bind the delegator, so use BatchCheck for `(user:<delegator>, viewer, document:<id>)` and `(agent:<id>, agent_reader, document:<id>)` and allow only when both are true. When one agent serves several delegators, write tuples per delegation-scoped agent object (`agent:summarizer~del-sum`) so that revoking a delegation deletes exactly its tuples. Use ListObjects for `list`.

### 7.5 AuthZEN enforcement points

Keep the PEP engine-agnostic with [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0-final.html) (Final). Request: `subject{type,id,properties}`, `action{name,properties}`, `resource{type,id,properties}`, `context`. Response: `{decision, context}`.

```json
POST /access/v1/evaluation
{ "subject":  { "type": "agent", "id": "summarizer" },
  "action":   { "name": "read" },
  "resource": { "type": "document", "id": "spec", "properties": { "tenant": "acme" } },
  "context":  { "delegation_id": "del-sum", "now": "2026-10-29T12:00:00Z" } }
→ { "decision": true }
```

Delegation as two decisions, delegator then agent:

```json
POST /access/v1/evaluations
{ "action": { "name": "read" }, "resource": { "type": "document", "id": "spec" },
  "evaluations": [
    { "subject": { "type": "user", "id": "alice" } },
    { "subject": { "type": "agent", "id": "summarizer" }, "context": { "delegation_id": "del-sum" } } ],
  "options": { "evaluations_semantic": "deny_on_first_deny" } }
→ { "evaluations": [ { "decision": true }, { "decision": true } ] }
```

`evaluations_semantic` is one of `execute_all`, `deny_on_first_deny`, or `permit_on_first_permit`. Never use `permit_on_first_permit` for delegation. Allow only when every requested evaluation returned `decision: true`, and treat a short response as deny. Use `/access/v1/search/{subject,resource,action}` for list and filter use cases.

## 8. Portability caveats

Engines are not interchangeable (design §8.4). Before claiming that a translation is equivalent, check:

- **Defaults and negation.** Rego `not` over undefined is true; Cedar skips erroring policies; OpenFGA has exclusion but no deny; Permit grants are additive.
- **Recursion.** "Is the delegator permitted?" is a nested decision in Rego (`with`), but Cedar and OpenFGA need a second PEP call.
- **Data placement.** OPA uses `data`/`input`, Cedar uses entities and context, OpenFGA uses tuples, and Permit uses synced users, role assignments, instances, and relationship tuples. Every sync path is a staleness and revocation risk (see [performance.md](performance.md)).
- **Types.** Time, sets, and attribute types differ. Pass `now` explicitly so tests are deterministic.
- **List semantics.** ListObjects, search endpoints, partial evaluation, and data filtering return different shapes and limits.

Validate each translation by running every `tests.cases` entry in the target engine (`opa test`, `cedar validate` plus authorization calls, `fga model test`, or Permit checks against a non-production environment). Any mismatch is a translation bug or a semantic difference. Fix the bug, or document the difference next to the model.

## 9. Testing and verifying the model

Minimum case set (the example file has all of these):

- every role keeps at least one positive case, and gets one negative case for an action it must not have;
- one cross-tenant denial per tenant-scoped resource type;
- each finding that motivated the model becomes a negative case, with `covers: [PSC-…]`;
- a deny rule beating a matching allow;
- for agents: a valid delegation (allow), plus expired, revoked or missing delegation, out-of-task action, delegator ceiling exceeded, unapproved agent, cross-tenant, and approval missing versus present;
- a missing attribute (an unclassified document) denies an agent.

How to verify:

1. Walk each case through §4 by hand and record the step that decides it. If no step decides it, the model is underspecified.
2. Compare the as-is cases against current code behavior. Write them as regression tests so the refactor can't change outcomes unnoticed ([fix-and-test.md](fix-and-test.md)).
3. Run the cases in each target engine (§8). Run the same cases in CI, and diff effective permissions on every policy change ([ci-cd.md](ci-cd.md)).

Sources: Permiscope design §6.5 and §8, [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html), [OPA docs](https://www.openpolicyagent.org/docs/), [Cedar docs](https://docs.cedarpolicy.com/), [OpenFGA docs](https://openfga.dev/docs/), [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html).
