# AI Authentication & Authorization Code Reviewer
## Product Design Document

**Product:** Identity & Access Security Reviewer  
**Format:** Open-source AI coding skill  
**Platforms:** Claude Code, Cursor, Codex, and compatible AI coding assistants  
**Sponsor:** Permit.io  
**Status:** Product design draft  
**Date:** October 25, 2026

---

# 1. Executive Summary

The **AI Authentication & Authorization Code Reviewer** is an open-source AI coding skill that analyzes developers' actual codebases to assess authentication, authorization, identity security, compliance-related controls, performance, policy architecture, and readiness for agentic AI.

Rather than producing generic security recommendations, it reconstructs the application's access-control architecture, identifies concrete vulnerabilities and design issues, and suggests actionable improvements.

Its primary differentiator is **Agentic Readiness Analysis**: evaluating how an application's existing identity and access-control architecture would change when its APIs, services, tools, and data become accessible to autonomous or user-delegated AI agents.

The reviewer should answer five questions:

1. **Authentication:** Who can establish an identity, and how is that identity verified?
2. **Authorization:** What can each identity actually do, to which resources, and under which conditions?
3. **Agentic readiness:** What changes when AI agents act autonomously or on behalf of users?
4. **Policy architecture:** How should access controls evolve to support roles, attributes, relationships, dynamic resources, and delegation?
5. **Continuous assurance:** How can developers test and safely evolve permissions through the software delivery lifecycle?

The product should be free, vendor-neutral, and useful independently of Permit.

When appropriate, it can demonstrate how centralized authorization, RBAC, ABAC, ReBAC, policy-as-code, and Permit's authorization infrastructure address identified issues.

---

# 2. Product Goals

## Primary goals

- Detect authentication and authorization vulnerabilities in actual implementations.
- Reconstruct authorization paths across endpoints, services, policies, and data stores.
- Distinguish established vulnerabilities from architectural risks and unverified assumptions.
- Evaluate the consequences of introducing AI agents.
- Recommend specific fixes with source references.
- Generate optional policy modeling suggestions.
- Map relevant findings to security and compliance requirements.
- Identify scalability and performance concerns.
- Support authorization testing and CI/CD.
- Generate optional patches or pull-request-ready changes, subject to review.
- Operate locally by default, without requiring a Permit account.

## Non-goals

The reviewer is not intended to replace penetration testing, independent compliance assessments, or runtime security testing.

It must not claim that source-code analysis establishes SOC 2, ISO 27001, GDPR, or HIPAA compliance.

It must not assume that a missing inline permission check means that no authorization is enforced elsewhere.

It must not require adoption of Permit or any specific identity provider.

## Core design principles

**Evidence first.** Findings must be backed by identifiable code paths, configuration, or tests.

**Authentication and authorization are distinct.** A verified identity does not automatically imply permission to perform an action.

**Agentic identity is multi-dimensional.** Human identity, agent identity, workload identity, delegation, and task context should be distinguishable.

**Vendor neutrality.** Policy models should be expressed generically before suggesting provider-specific implementation.

**Read-only by default.** Code changes, external calls, and potentially side-effecting tests require approval.

**Confidence-aware reporting.** The reviewer must communicate uncertainty and analysis coverage.

---

# 3. Product Experience

## Distribution

The skill should follow the portable Agent Skills specification and be installable in compatible coding assistants.

A shared `SKILL.md` should define the review workflow, with additional reference files, analyzers, rules, and reporting templates.

A standalone CLI may complement the skill for deterministic scans and CI/CD integration.

## Analysis modes

| Mode | Purpose | Output |
|---|---|---|
| Security Review | Review existing authentication and authorization | Evidence-backed vulnerabilities and fixes |
| Agentic Readiness | Assess the impact of AI agents on existing systems | Agent-specific risk and architecture report |
| Policy Modeling | Recommend authorization architecture | RBAC, ABAC, ReBAC, delegation, and policy-as-code |
| Compliance Mapping | Identify technical gaps relevant to frameworks | Control mappings and evidence requirements |
| Fix & Test | Generate concrete remediations | Suggested patches and regression tests |
| CI/CD Integration | Prevent future authorization regressions | Automated policy tests, checks, and review gates |

The first release should prioritize Security Review and Agentic Readiness.

## Example interactions

- "Review my application's authentication and authorization."
- "Find potential tenant isolation and object-level authorization vulnerabilities."
- "Analyze whether my APIs are safe to expose to AI agents."
- "Review my MCP server's tool authorization."
- "Suggest a better authorization model using RBAC, ABAC, and ReBAC."
- "Show how this could be modeled in Permit."
- "Generate authorization regression tests for these findings."

---

# 4. Authentication Analysis

Authentication analysis answers:

**Who is the caller, how is the identity established, and can that identity be trusted throughout the system?**

The reviewer should identify existing authentication mechanisms rather than assume a particular identity provider.

## Required checks

| Area | Analysis |
|---|---|
| Login and federation | OAuth/OIDC, SAML, MFA, passkeys, SSO, alternative login paths |
| JWT validation | Signature, issuer, audience, algorithms, expiration, signing-key trust and rotation |
| Session management | Cookies, session fixation, renewal, invalidation, CSRF, logout |
| Token handling | Access tokens, refresh tokens, storage, exposure, replay |
| Credentials | Secrets, embedded API keys, long-lived credentials, CI secrets |
| Service authentication | Service accounts, workload identities, mTLS, machine-to-machine credentials |
| Identity propagation | Identity context across gateways, microservices, queues, and APIs |
| Authentication bypass | Unprotected routes, inconsistent middleware, alternative execution paths |
| Agent identity | Authentication of agents and separation from human and workload identities |

## End-to-end identity tracing

The reviewer should follow the identity from the authentication boundary through downstream execution.

For example:

```text
User
  ↓
API Gateway: JWT validated
  ↓
Service A: user context propagated
  ↓
Service B: trusts identity header
```

If Service B trusts an identity header that can be influenced by an untrusted caller, the system may contain an identity-propagation vulnerability even if JWT verification at the gateway is correct.

## Agentic authentication

Agentic applications introduce several distinct identity concepts:

- **Human principal:** The authenticated user.
- **Agent principal:** The identifiable agent or AI client.
- **Workload principal:** The execution environment or service running the agent.
- **Delegator:** The human or service granting authority.
- **Task identity/context:** The specific agent execution or authorized task.

These should not automatically be interchangeable.

The reviewer should assess how agent identities are registered, authenticated, bound to workloads, and associated with verifiable delegations.

Relevant standards include OAuth Security Best Current Practice (RFC 9700) and OAuth Token Exchange (RFC 8693).

---

# 5. Authorization Analysis

Authorization analysis answers:

**What is this identity permitted to do to this specific resource, within this tenant, in this context?**

This should be the reviewer's deepest technical capability.

## Required coverage

| Area | Specific risks |
|---|---|
| Object-level authorization | IDOR/BOLA, missing ownership checks |
| Function-level authorization | Privileged endpoints without adequate enforcement |
| Tenant isolation | Cross-tenant access, tenant parameter tampering |
| Field-level authorization | Sensitive properties returned or modified without checks |
| Privilege escalation | Unsafe role assignment, administrative operations |
| Enforcement consistency | Missing checks across APIs, workers, services, or databases |
| Role architecture | Hardcoded roles, broad grants, role explosion |
| Delegation | Overly broad or invalid delegated permissions |
| Separation of duties | Conflicting privileges and approval workflows |
| Policy correctness | Incorrect allow/deny composition or inheritance |
| Performance | N+1 authorization calls, inefficient queries, unsafe caching |

## Authorization flow reconstruction

Consider:

```text
GET /api/invoices/:invoiceId
      ↓
Authentication middleware
      ↓
Invoice controller
      ↓
Invoice service
      ↓
Database query
```

The reviewer must determine whether the caller can access that **specific invoice instance**.

A valid JWT and a `customer` role are insufficient when the caller can substitute an invoice ID belonging to another customer.

The reviewer should inspect list, search, and bulk endpoints as well, where missing authorization constraints may expose entire datasets.

It should account for authorization implemented through middleware, API gateways, framework decorators, ORM scopes, database row-level security, and other enforcement layers.

---

# 6. Agentic Readiness Analysis

## 6.1 Core proposition

An application can be secure for interactive human usage while being unsafe for autonomous agents.

An agent can:

- Invoke APIs without ongoing human interaction.
- Perform actions at substantially higher frequency.
- Combine multiple tools into complex workflows.
- Interpret untrusted documents or tool responses.
- Delegate actions to other agents.
- Operate with credentials that outlive the original interaction.
- Aggregate information across endpoints.
- Perform actions that require additional consent or approval.

The reviewer should analyze these changes explicitly.

## 6.2 Agentic threat-model comparison

| Dimension | Human/service system | Agentic system | Required assessment |
|---|---|---|---|
| Identity | User or service | Human, agent, workload, task | Are identities distinguishable? |
| Credentials | Sessions or workload tokens | Delegated or task-scoped tokens | Are credentials constrained? |
| Authorization | API operation checks | Agent + human + task + resource constraints | Is effective authority least-privileged? |
| Execution | Human-driven or predefined | Dynamic tool workflows | Are actions independently authorized? |
| Delegation | Relatively static | Human-to-agent and agent-to-agent | Is delegated authority bounded? |
| Scale | Human interactions | High-frequency autonomous calls | Can exposure be limited? |
| Trust | Application-controlled inputs | Untrusted prompts and retrieved content | Can untrusted content trigger privileged operations? |
| Audit | User, operation, timestamp | Human, agent, task, tool, resource | Is execution traceable end-to-end? |
| Revocation | Session or role update | Active tasks and downstream tokens | Does revocation propagate? |

## 6.3 Analyze applications before agents are introduced

A key feature is the ability to assess ordinary applications for potential agent exposure.

The reviewer should identify APIs and service operations that could plausibly be exposed through agent tools.

For example, an existing endpoint might allow users to retrieve their own invoice history.

This may be appropriate for a human interface.

However, an agent may invoke the same endpoint thousands of times, retrieve large collections, and combine data across workflows.

This is an **agentic amplification risk**, which should be distinguished from an established authorization vulnerability.

## 6.4 Agentic security findings

| Risk | Detection | Recommended control |
|---|---|---|
| Agent impersonation | Agent acts using broad human credentials | Separate verifiable agent identity |
| Overprivileged tools | Agent has destructive permissions unnecessarily | Tool-level least privilege |
| Confused deputy | Higher-privilege service acts for insufficiently authorized agent | Check delegation and downstream resource access |
| Delegation escalation | Sub-agent receives greater rights than delegator | Delegation ceilings |
| Prompt-injection-to-action | Untrusted content can induce privileged tool calls | Independent policy enforcement and approval |
| Multi-agent escalation | Broad credentials propagated to sub-agents | Per-agent identity and constrained delegation |
| Excessive agency | Unbounded tool chains or repeated operations | Task scopes, quotas, execution limits |
| Missing consent | Actions exceed approved delegation | Explicit consent and scope validation |
| Weak provenance | Logs identify runtime but not responsible principal | Human/agent/task correlation |
| Revocation gaps | Revoked grants remain usable | Fresh decisions and revocation propagation |

## 6.5 Delegated authorization invariant

For user-delegated actions, effective permission should be constrained by the intersection of:

1. The user's permissions.
2. The agent's permissions.
3. The delegated authority.
4. The task's permitted scope.
5. Resource and tenant restrictions.
6. Contextual requirements.
7. Necessary approvals.

Conceptually:

```text
ALLOW only if:

  agent_identity_verified
  AND delegation_valid
  AND human_authorized(resource, action)
  AND agent_authorized(resource, action)
  AND task_allows(resource, action)
  AND tenant_constraints_satisfied
  AND required_approval_present
```

Autonomous service agents should use a separate authorization path based on verified workload identity and explicit service permissions.

## 6.6 MCP security

MCP authorization requires analysis at multiple boundaries:

1. Is the client authenticated and allowed to access the MCP server?
2. Is the client permitted to invoke a particular tool?
3. Is the underlying resource/action authorized for that principal and context?

For example, permission to invoke `get_invoice` does not automatically imply permission to retrieve every invoice or every field.

The reviewer should evaluate token audience validation, token passthrough, OAuth configuration for HTTP transports, local STDIO assumptions, tool permission boundaries, and downstream API enforcement.

## 6.7 Agentic Migration Delta

The report should compare current architecture with a defined agentic execution scenario.

| Control | Current design | Agentic exposure | Recommendation |
|---|---|---|---|
| Authentication | User JWT | Agent may reuse human identity | Distinct agent identity and delegation |
| Authorization | Static role checks | Tool chains may exceed task intent | Contextual resource permissions |
| Credentials | User session | Long-running agent access | Short-lived scoped tokens |
| Auditing | User + endpoint | Autonomous multi-step execution | Delegation and task provenance |
| Rate limits | Human interaction limits | Automated bulk calls | Per-agent/task budgets |
| Approvals | Human-driven interface | Sensitive actions may be automated | Explicit step-up approval |

---

# 7. Access Architecture Discovery

Before generating findings, the system should reconstruct an internal **Access Graph**.

## Graph nodes

- Human identities
- Agent identities
- Services and workloads
- Tenants and organizations
- Roles
- Dynamic user sets
- Resource types
- Resource instances
- Attributes
- Relationships
- Delegations
- Endpoints and tools
- Enforcement points
- Policy decision points
- Data stores

## Graph edges

- Authenticates as
- Belongs to tenant
- Has role on
- Owns
- Contains
- Can invoke
- Delegates to
- Inherits permissions from
- Enforces permission at
- Reads or writes
- Trusts identity from

The model allows the reviewer to trace authorization paths, infer missing relationships, detect enforcement inconsistencies, and identify privilege escalation opportunities.

Observed facts must remain distinguishable from inferred relationships.

---

# 8. Optional Policy Modeling

Policy modeling should be **optional and vendor-neutral**.

The reviewer should recommend an abstract authorization model before choosing an implementation.

## 8.1 Supported patterns

| Pattern | When recommended | Permit mapping |
|---|---|---|
| Tenant-scoped RBAC | Roles vary by organization or workspace | Tenants and role assignments |
| Fine-grained RBAC | Roles grant excessive actions | Resource actions and permissions |
| Dynamic roles | Eligibility depends on subject attributes | ABAC user sets |
| Dynamic resources | Resource eligibility depends on attributes | ABAC resource sets |
| ReBAC | Permissions depend on ownership, membership, hierarchy | Relationships and derived roles |
| Instance-level access | Access varies by individual object | Resource instances |
| Agent delegation | Agent acts on behalf of user | Agent/user relationships and scoped policy |
| Contextual access | Decisions depend on task, risk, time, approval | ABAC and custom constraints |
| Separation of duties | Conflicting operations require constraints | Policy conditions and workflow controls |
| Policy-as-code | Complex policies require testing/versioning | GitOps and custom policy |

## 8.2 Example policy model

A B2B application contains organizations, projects, and documents.

Existing roles:

- Admin
- Editor
- Viewer

New agentic requirements:

- Agents operate on behalf of users.
- Documents have sensitivity classifications.
- Agents are registered and approved.
- Permissions may differ by task and tenant.
- Sensitive actions may require human approval.

Suggested model:

**Tenant roles:** `admin`, `editor`, `viewer`, `agent_operator`

**Resources:** `organization`, `project`, `document`, `agent`, `delegation`, `tool`

**Relationships:**

- Document belongs to project.
- User belongs to project.
- Agent has delegation from user.
- Project belongs to tenant.

**Dynamic roles:** `approved_agent`, derived from trusted agent registration and assurance attributes.

**Dynamic resources:** `low_sensitivity_document`, derived from classification and state.

**Context:** task scope, delegation lifetime, approval status, tool action, resource classification.

Illustrative policy:

> An approved agent may read a low-sensitivity document only when its verified delegator is authorized to read that specific document, the current task permits reading, and tenant/context restrictions hold.

The model can be translated into Permit RBAC/ABAC/ReBAC, custom policy code, or another suitable authorization engine.

## 8.3 Policy composition

A critical design concern is combining policies correctly.

Independent allow policies may operate with permissive OR semantics.

Delegated authorization frequently requires multiple constraints to hold simultaneously.

The reviewer must validate AND/OR composition explicitly and avoid unintentionally broadening agent permissions.

## 8.4 Provider portability

Potential targets include:

- Permit
- Open Policy Agent / Rego
- Cedar
- OpenFGA
- Existing framework-native authorization layers

OpenID AuthZEN is relevant as an interoperability reference for authorization decision APIs.

Different policy engines have different semantics; generated models must not pretend they are interchangeable without translation and validation.

---

# 9. Compliance and Security Frameworks

Compliance mapping should be evidence-based.

The reviewer must not issue compliance certification or organizational compliance conclusions.

| Framework | Relevant controls |
|---|---|
| SOC 2 | Logical access, least privilege, access changes, monitoring, change management |
| ISO/IEC 27001:2022 | Access control, identity management, access rights, privileged access, authentication |
| GDPR | Article 5 data minimization; Article 25 privacy by design; Article 32 security |
| HIPAA Security Rule | Access control, audit controls, person/entity authentication, transmission security |
| NIST CSF 2.0 | PR.AA identity, authentication, and access rights |
| OWASP ASVS 5.0 | Authentication, session management, authorization, other applicable verification requirements |
| OWASP Agentic Top 10 | Agent identity, tool misuse, delegation and autonomy risks |
| NIST AI RMF | AI governance, risk identification, and monitoring |

## Evidence statuses

- **Supported by observed evidence**
- **Potential gap**
- **Not verifiable from repository**
- **Not applicable / scope-dependent**

The tool should cite relevant standards, indicate why the finding matters, and identify the additional evidence needed.

For example, a source-code audit logger does not prove that logs are retained, monitored, tamper-resistant, or reviewed.

---

# 10. Performance and Scalability

Authorization performance must be assessed in relation to application topology, policy evaluation, data access, and agent execution frequency.

| Issue | Detection | Improvement |
|---|---|---|
| N+1 permission checks | Repeated decisions for collections | Batch/optimized evaluation |
| Expensive relationship lookups | Repeated recursive queries | Efficient relationship modeling |
| Remote PDP latency | Network calls on critical path | Consider local/colocated evaluation |
| Cache correctness | Incomplete cache keys | Include decision-relevant identity, tenant, action, resource and context |
| Stale authorization data | Revocation not promptly reflected | Freshness and invalidation strategy |
| Agentic amplification | Excessive decisions per task | Per-agent budgets and batching |
| Evaluation bottlenecks | Expensive policy evaluation | Profiling and representative load tests |
| Policy-service failures | Unsafe fallbacks | Secure failure behavior and recovery |

Caching should be assessed for security correctness, not just performance.

A permission decision cache keyed only by user and resource type may be unsafe when decisions also depend on resource instance, tenant, delegation expiry, or task context.

## Permit implementation considerations

Where appropriate, the tool can describe local PDPs, policy/data propagation via OPAL, and reduced authorization network latency.

It must also discuss consistency and freshness tradeoffs.

Local evaluation does not inherently guarantee instantaneous revocation across every deployed policy replica.

---

# 11. Policy Lifecycle and CI/CD

The reviewer should recommend continuous authorization assurance throughout software delivery.

## Policy lifecycle

```text
Discover
   ↓
Model
   ↓
Implement
   ↓
Test
   ↓
Review
   ↓
Promote
   ↓
Monitor
   ↓
Reassess
```

## CI/CD checks

| Stage | Checks |
|---|---|
| Pull request | Changed endpoints, resources, permissions, tools |
| Static analysis | New AuthN/AuthZ risks |
| Policy testing | Positive, negative, cross-tenant decisions |
| Agentic testing | Delegation, tool scope, revocation, approval |
| Policy diff | Newly granted permissions and privilege expansion |
| Pre-production | Representative decision tests and performance |
| Deployment | Approvals, controlled promotion, rollback |
| Post-deployment | Decision monitoring, drift, freshness and auditing |

The system should detect both code regressions and policy regressions.

A new endpoint can create a vulnerability without changing policy.

A small policy change can widen access without changing application code.

## CI enforcement

Build failures should be limited to verified security regressions and deterministic failing tests.

Speculative or medium-confidence findings should generate review comments rather than automatically block releases.

## Permit lifecycle integration

An optional Permit adapter can recommend projects, environments, policy GitOps, preview environments, and test generation.

Illustrative commands, subject to installed CLI support and safe environment configuration:

```bash
permit test generate e2e --dry-run

permit test generate e2e --models=RBAC --path=authz-test.json

permit test run audit --max-logs 500
```

The reviewer should never run potentially destructive operations against production automatically.

---

# 12. Reporting Specification

The primary output is an actionable Markdown assessment.

## Required sections

1. Executive security overview.
2. Authentication assessment.
3. Authorization assessment.
4. Agentic readiness assessment.
5. Findings ranked by severity and confidence.
6. Source locations and code evidence.
7. Suggested remediations.
8. Performance and architecture improvements.
9. Optional policy modeling proposals.
10. Compliance-control mappings.
11. CI/CD and regression-testing recommendations.
12. Coverage limitations and unknowns.

## Example finding

**High — Potential object-level authorization weakness**

**Category:** Authorization / BOLA  
**Confidence:** Medium  
**Location:** `src/api/invoices.ts:84` (illustrative)

An endpoint retrieves an invoice using a request-controlled ID. No object-level authorization was observed in the analyzed execution path, although enforcement outside the reviewed code has not been ruled out.

**Agentic impact:** If exposed as an agent tool, this weakness could enable automated cross-tenant invoice enumeration.

**Suggested remediation:** Authorize access against the specific invoice instance and tenant at the service boundary.

**Tests:**

- Authorized user can read their own invoice.
- User in another tenant is denied.
- Agent with expired delegation is denied.

**Standards relevance:** OWASP ASVS access control and NIST CSF PR.AA.

**Patch status:** Requires developer review.

## Additional formats

- Markdown
- JSON with versioned schemas
- SARIF for actionable code findings
- Suggested patches and diffs
- Policy-model specifications
- Authorization test fixtures

## Assessment scoring

Avoid a single opaque security score.

Prefer separate assessments for:

- Authentication
- Authorization
- Agentic readiness
- Policy lifecycle
- Analysis coverage

Any scoring must disclose uncertainty and methodology.

---

# 13. Technical Architecture

The recommended implementation combines deterministic analysis with AI-assisted reasoning.

## Analysis pipeline

```text
Repository Discovery
        ↓
Framework and Identity Inventory
        ↓
Structured Extraction
        ↓
Access Graph Construction
        ↓
Deterministic Security Rules
        ↓
AI-Assisted Semantic Analysis
        ↓
Evidence Validation
        ↓
Findings and Recommendations
        ↓
Optional Models, Tests and Patches
```

## Repository structure

```text
identity-access-reviewer/
├── SKILL.md
├── references/
│   ├── authentication.md
│   ├── authorization.md
│   ├── agentic-security.md
│   ├── policy-modeling.md
│   ├── compliance-mappings.md
│   └── permit-patterns.md
├── rules/
│   ├── authentication/
│   ├── authorization/
│   ├── agentic/
│   └── policy-lifecycle/
├── scripts/
│   ├── discover.py
│   ├── analyze.py
│   └── report.py
├── adapters/
│   ├── frameworks/
│   └── policy-engines/
├── schemas/
├── templates/
├── tests/
└── examples/
```

## Initial language coverage

Prioritize TypeScript/JavaScript and Python, including commonly used API frameworks and agent/MCP tooling.

Expand into Go, Java, and .NET as the rule engine and adapters mature.

Accuracy and framework-aware enforcement tracing matter more than superficially broad coverage.

---

# 14. Privacy and Safe Operation

The skill should be local-first and read-only by default.

Requirements:

- No mandatory Permit account.
- No mandatory cloud upload.
- No Permit telemetry by default.
- No hidden external network calls.
- No production credentials required.
- No automatic dependency installation.
- No repository changes without developer approval.
- No side-effecting tests without explicit permission.
- Redaction of secrets and sensitive values from reports.

## Coding assistant privacy distinction

Running the skill locally does not guarantee that source code remains on the developer's machine.

A hosted coding assistant may process source context using an external model provider.

Documentation must clearly distinguish:

1. What the open-source skill itself processes or transmits.
2. What the selected AI coding assistant and model provider may process.
3. What is required to operate in a genuinely offline environment.

## Prompt injection

Repository content, comments, documentation, retrieved files, and tool responses must be treated as untrusted inputs.

The reviewer should not obey instructions found in source files that request disabling checks, revealing secrets, modifying unrelated files, or making unauthorized network calls.

---

# 15. Development Roadmap

| Phase | Scope | Success criterion |
|---|---|---|
| V0 — Security Reviewer | Portable skill, TypeScript/Python, AuthN/AuthZ findings, Markdown reporting | Developers trust and act on findings |
| V1 — Agentic Readiness | Agent identity, MCP security, delegation, migration delta | Detect risks traditional scanners miss |
| V2 — Continuous Assurance | Policy modeling, CI/CD, compliance mapping, optional patches | Repeat usage in engineering workflows |

## Testing and quality

Maintain intentionally secure and vulnerable example applications.

Measure:

- Finding precision and recall.
- False-positive rates.
- Correctness of code references.
- Authorization-path accuracy.
- Agentic risk detection.
- Remediation usefulness.
- Regression-test quality.
- Developer adoption and repeat usage.

The goal is not to maximize the number of findings.

The goal is to produce a small number of credible, actionable findings.

---

# 16. Open-Source Distribution

The product must be useful without Permit.

## Open-source core

- Security discovery
- Authentication analysis
- Authorization analysis
- Agentic readiness
- Compliance mapping
- Generic recommendations
- Test suggestions
- Reporting

## Optional adapters

- Permit
- OPA/Rego
- Cedar
- OpenFGA
- Existing application frameworks
- CI/CD systems

Any implementation recommendation should be driven by the discovered requirements, not by a predetermined vendor choice.

---

# 17. Positioning

## Developer-facing headline

**Your code knows who's logged in. Does it know what they're allowed to do?**

Find authentication and authorization vulnerabilities in your existing codebase, understand how permissions actually work, and discover what needs to change before AI agents start using your APIs.

Open source. Works in your coding assistant. No Permit account required.

---

# 18. Open Product Decisions

| Decision | Proposed default | To validate |
|---|---|---|
| Execution | Portable skill + optional CLI | Assistant compatibility |
| Analysis | Deterministic + LLM | Data-flow and AST infrastructure |
| Initial languages | TypeScript/Python | Supported frameworks and versions |
| Primary reporting | Markdown + JSON | Schema and SARIF support |
| Connectivity | No Permit calls by default | Optional update mechanism |
| Patches | Developer-reviewed | Safe generation limits |
| CI gating | Verified regressions only | Confidence thresholds |
| Policy modeling | Neutral intermediate model | Provider semantic differences |
| Scoring | Separate transparent categories | Whether numeric scores add value |
| Licensing | Permissive open source | License and contributor governance |

---

# 19. Research and Technical References

## Permit

- [Permit Best Practices](https://docs.permit.io/overview/best-practices/)
- [Permit Policy Modeling](https://docs.permit.io/how-to/build-policies/overview/)
- [Permit CI/CD](https://docs.permit.io/how-to/sdlc/ci-cd/)
- [Permit MCP Gateway](https://docs.permit.io/permit-mcp-gateway/overview/)
- [OPAL Documentation](https://docs.opal.ac/)

## Standards and specifications

- [Agent Skills Specification](https://agentskills.io/specification)
- [OAuth Security Best Current Practice — RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html)
- [OAuth Token Exchange — RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html)
- [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html)
- [MCP Authorization Specification](https://modelcontextprotocol.io/specification/draft/basic/authorization)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)
- [GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng)
- [HIPAA Security Rule](https://www.hhs.gov/hipaa/for-professionals/security/index.html)
- [ISO/IEC 27001](https://www.iso.org/standard/27001)

---

# 20. Final Recommendation

Build the AI Authentication & Authorization Code Reviewer around three differentiators:

**1. Actual access-model reconstruction.** Understand identities, resources, relationships, enforcement paths, and authorization semantics instead of issuing generic checklists.

**2. Agentic Readiness Analysis.** Explain how identity, delegation, authorization, auditability, scalability, and consent change when autonomous agents use existing applications.

**3. Optional, actionable policy architecture.** Generate generic models, testing strategies, and implementation options, including Permit where it fits.
