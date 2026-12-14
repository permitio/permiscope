# Compliance Mappings

Use this file to relate code-level findings to security and compliance controls, and to write the compliance section of an assessment so that every statement is backed by evidence and nothing is overclaimed. Read it before filling in report section 9 ("Compliance-control relevance"), or when someone asks what a finding means for SOC 2, ISO 27001, HIPAA, PCI DSS, or GDPR.

## Contents

1. [Ground rules](#1-ground-rules)
2. [Evidence statuses](#2-evidence-statuses)
3. [Scope notes](#3-scope-notes)
4. [How the mapping works](#4-how-the-mapping-works)
5. [Topic-to-control mapping](#5-topic-to-control-mapping)
6. [Framework tables](#6-framework-tables): SOC 2, ISO/IEC 27001:2022, NIST CSF 2.0, HIPAA Security Rule, PCI DSS v4.0.1, GDPR, NIST SP 800-63B-4, EU AI Act, NIST AI RMF 1.0
7. [Technical standards cross-walk](#7-technical-standards-cross-walk): OWASP ASVS 5.0, API Security Top 10 2023, Agentic Top 10 2026, LLM Top 10 2025, CWE
8. [Writing the compliance section](#8-writing-the-compliance-section)
9. [Evidence collection checklist](#9-evidence-collection-checklist)

## 1. Ground rules

- **Evidence first.** Every control row cites code evidence (`path:line`), a scan signal, or a finding ID. If nothing was observed, the row says so.
- **Code review does not establish compliance.** Reviewing source code never establishes SOC 2, ISO/IEC 27001, GDPR, HIPAA, or PCI DSS compliance. Those outcomes depend on scope, written policies, how controls operate over time, and an independent assessor. Permiscope reports relevance and evidence, never a conclusion about the organisation.
- **No overclaiming words.** Never write that a system or control is "compliant", that code "meets" or "satisfies" a control, or that it "passes" an audit. Never write anything that reads as a certification or attestation. Use only the four statuses in §2, and add "code-level only" to every positive statement. The skill's tests reject the common overclaim phrases.
- **Capability is not operation.** Code shows that a mechanism exists. It does not show that the mechanism is deployed, configured, operated, or reviewed. The canonical case: **an audit logger in code does not prove that logs are retained, monitored, tamper-resistant, or reviewed.**
- **Absence of findings is not evidence.** "No PSC-AUTHN-005 findings" means only that the high-precision secret patterns did not match; secrets in other formats may still exist. A positive status needs positive evidence.
- **Engine statuses are pre-verification.** `permiscope scan` computes statuses from open findings and signals before anyone verifies them. Recompute after verification (§2).
- **Cite exactly.** Use only the identifiers in this file, and never invent requirement numbers, sub-paragraphs, or titles. ASVS requirements are cited as `v5.0.0-<ch>.<sec>.<req>` and sections as `V8.2`. Never mix in ASVS 4.x IDs.
- **Time-sensitive items** are marked *Time-sensitive*. They were verified on 2026-10-29; re-verify before a release or a customer-facing report.

| Seen in code | Not shown by code (needs evidence beyond the repo) |
|---|---|
| Audit-log calls on login, denial, role change | Retention, monitoring and alerting, tamper resistance, periodic review |
| MFA library or OTP endpoint | MFA enforced for every user, or for all non-console CDE access |
| Role model and role checks | Correct role assignment, periodic access reviews, the joiner/mover/leaver process |
| Deactivation that deletes sessions or bumps a token version | That deprovisioning runs promptly, for every system and every leaver |
| Authorization and policy tests | That CI runs them on every change and that failures block merges |
| TLS verification left enabled in HTTP clients | TLS configuration and certificate management at the edge |
| `CODEOWNERS`, `.permiscope.json` | Branch protection that actually requires code-owner review |
| Session and token lifetime constants | The values deployed in production or configured in the IdP |
| Approval gates on agent tools | That approvers are assigned, competent, and actually review |

## 2. Evidence statuses

Use exactly these four strings, one per control row.

| Status | Meaning | Use when | Always include |
|---|---|---|---|
| **Supported by observed evidence** | The repo contains code-level evidence for the technical part of the control, and no open finding on a mapped topic contradicts it. | A positive signal or verified enforcement exists, for example `signals.audit_logging`, `negative_authz_tests > 0`, approval gates, or scoped queries. | `path:line` evidence, the words "code-level only", and the evidence needed beyond the repo. |
| **Potential gap** | An open finding on a mapped topic suggests the technical part of the control may not hold. | Any open finding (`status=open`) on a mapped topic that verification has not dismissed, other than a design notice. | Rule IDs with severity, confidence, and verification state. Say "potential", because compensating controls such as a gateway, RLS, or IdP policy may exist outside the repo. |
| **Not verifiable from repository** | The control depends on process, configuration, or runtime behaviour, or the repo shows no evidence either way. | Process-heavy controls (access reviews, monitoring, retention), or no signals and no findings. | The evidence that would settle it. |
| **Not applicable / scope-dependent** | Whether the control applies depends on scope facts the repo cannot establish, or the system is confirmed out of scope. | HIPAA without ePHI, PCI DSS without a CDE, the EU AI Act for systems that are not high-risk or before its application dates, ISO controls excluded in the Statement of Applicability, GDPR without personal data, and AI frameworks for systems without AI components. | The scope condition, and the status that would apply if the system is in scope. |

**Engine precedence** (`compliance.assess`):
1. An open finding on a mapped topic gives Potential gap. **Design notices** do not: a finding with low or info severity whose kind is not `vulnerability` (for example a 2-hour access token, or a wildcard grant to the owner role) is listed in the rationale as "Design notices to review (not counted as gaps)" and never makes a row a gap on its own. A notice whose severity was raised to medium (for example a 30-day token carrying roles) counts as a gap.
2. Otherwise, a positive signal gives Supported by observed evidence, with a rationale that says "code-level only".
3. Otherwise, the status is Not verifiable from repository.

HIPAA, PCI DSS, and EU AI Act rows always carry their scope note.

**Reviewer adjustments after verification** (verification states are confirmed, likely, dismissed with a reason, or needs-runtime):
- If every finding behind a gap was dismissed, recompute without those findings and list the dismissed IDs in the rationale.
- If the findings are `needs-runtime`, keep Potential gap and name the runtime check that would decide it.
- If a gap rests only on `info` or low-confidence findings, keep the status, state the confidence, and don't feature it in the executive overview.
- If the team confirms the system is out of scope, use Not applicable / scope-dependent and record who confirmed it.
- Never upgrade a row to Supported just because findings are absent.

## 3. Scope notes

| Framework | Applies when | If scope is unknown |
|---|---|---|
| SOC 2 (TSC 2017, revised 2022) | The organisation undergoes a SOC 2 examination and this system is in the system description. | Map normally, and call it control relevance, not an attestation. |
| ISO/IEC 27001:2022 Annex A | The system is inside the ISMS scope and the control is selected in the Statement of Applicability (SoA). | Map normally, and note that applicability follows the SoA. |
| NIST CSF 2.0 | Always usable: it is a set of voluntary outcomes. | Map normally. |
| HIPAA Security Rule | Only where the system creates, receives, maintains, or transmits ePHI (covered entities and business associates). | Not applicable / scope-dependent, plus the status that would apply if in scope. |
| PCI DSS v4.0.1 | Only for system components in or connected to the cardholder data environment (CDE), or that can affect its security. | Same as HIPAA. |
| GDPR | Only where the system processes personal data within GDPR's scope. Territorial scope is a legal question. | Map if personal data is observed (user, customer, or patient records). Otherwise use Not applicable / scope-dependent. |
| NIST SP 800-63B-4 | Written for US federal agencies; elsewhere it is a technical baseline. | Use it as a reference, not as a status row. |
| EU AI Act Art. 14 | Only for high-risk AI systems, and only from the dates in §6. *Time-sensitive.* | Not applicable / scope-dependent. Permiscope cannot classify a system as high-risk. |
| NIST AI RMF 1.0 | A voluntary framework, relevant only when the system contains AI components (agents, MCP tools, LLM calls). | Not applicable / scope-dependent when no agent-tool or MCP entrypoints exist. |

## 4. How the mapping works

```text
finding (rule) ──declares──▶ topics ──TOPIC_CONTROLS──▶ (framework, control) ──status rules──▶ ControlAssessment
signals + entrypoint classification ──positive evidence──▶ (framework, control)
```

- Each rule declares one or more **topics** (`RuleMeta.topics`, copied to `Finding.topics`). Rules never list compliance controls themselves.
- `compliance.py` owns the mapping in one place:
  - `TOPIC_CONTROLS` maps each topic to its controls.
  - `CONTROLS` maps each control to its title, the evidence needed, and its scope note.
  - Auditors review one table instead of a separate control list on every rule.
- Technical references (CWE, ASVS, OWASP API/Agentic/LLM, RFC, MCP, CVE) stay on each rule and appear in `Finding.standards` (§7).
- Results land in `ScanResult.compliance[]` as `ControlAssessment{framework, control, title, status, rationale, findings, evidence_needed}`. The Markdown report renders them in section 9.
- If this file and the engine output disagree, report the engine output for that run, note the discrepancy, and open an issue.

## 5. Topic-to-control mapping

Abbreviations: ISO = ISO/IEC 27001:2022 Annex A, CSF = NIST CSF 2.0, PCI = PCI DSS v4.0.1, AI RMF = NIST AI RMF 1.0.

| Topic | Rules that declare it | Controls | Why |
|---|---|---|---|
| `access-control` | PSC-AUTHN-010, PSC-AUTHZ-001, PSC-AUTHZ-002, PSC-AUTHZ-004, PSC-AUTHZ-005, PSC-AUTHZ-007, PSC-AUTHZ-009, PSC-AUTHZ-010, PSC-AUTHZ-012, PSC-AGENT-004, PSC-MCP-004, PSC-POLICY-001…007, PSC-TOKEN-001, PSC-TOKEN-008, PSC-TOKEN-009 | SOC 2 CC6.1, CC6.3 · ISO 5.15, 8.3 · CSF PR.AA-05 · HIPAA 164.312(a)(1), 164.308(a)(4) · PCI 7.2.1, 7.2.2 · GDPR Art. 5(1)(f), Art. 25, Art. 32 | Object-, tenant-, and function-level enforcement is how least-privilege access is actually restricted in code. |
| `privileged-access` | PSC-AUTHZ-003, PSC-AUTHZ-006, PSC-POLICY-001, PSC-POLICY-002, PSC-POLICY-003, PSC-POLICY-007 | SOC 2 CC6.1, CC6.2, CC6.3 · ISO 5.3, 5.18, 8.2 · CSF PR.AA-05 · HIPAA 164.312(a)(1), 164.308(a)(4) · PCI 7.2.1, 7.2.2 · GDPR Art. 32 | Unguarded admin functions and client-chosen roles let users gain or use privileges outside the authorised assignment process. |
| `authentication` | PSC-AUTHN-011, PSC-AUTHN-013, PSC-AUTHN-017, PSC-AUTHN-020, PSC-MCP-001 | SOC 2 CC6.1 · ISO 8.5 · CSF PR.AA-03 · HIPAA 164.312(d) · PCI 8.3.1 · GDPR Art. 32 | Unauthenticated entrypoints, weak OAuth flows, and unlimited guessing defeat "authenticate before access". |
| `identity-assertion` | PSC-AUTHN-001, PSC-AUTHN-002, PSC-AUTHN-003, PSC-AUTHN-010, PSC-MCP-003, PSC-TOKEN-008 | SOC 2 CC6.1 · ISO 8.5 · CSF PR.AA-04 · HIPAA 164.312(d) · PCI 8.3.1 · GDPR Art. 32 | Unverified JWTs, open algorithm lists, missing audience checks, and trusted headers mean the asserted identity is never verified (the wording of PR.AA-04). |
| `session` | PSC-AUTHN-003, PSC-AUTHN-006, PSC-AUTHN-007, PSC-AUTHN-008, PSC-AUTHN-016, PSC-AUTHN-018, PSC-TOKEN-001…007 | SOC 2 CC6.1 · ISO 8.5 · CSF PR.AA-04 · HIPAA 164.312(a)(2)(iii) · GDPR Art. 32 | Sessions carry an authenticated identity; fixation, missing expiry, long-lived or unrevocable tokens, and weak cookies let that identity be stolen or outlive its purpose. |
| `account-lifecycle` | PSC-TOKEN-004, PSC-TOKEN-005, PSC-TOKEN-006 | SOC 2 CC6.2, CC6.3 · ISO 5.16, 5.18 · CSF PR.AA-05 · NIST SP 800-53 AC-2, AC-12 · HIPAA 164.308(a)(3)(ii)(C) · PCI 8.2.5 | Removing a user or a role is only effective if the code ends their sessions and tokens or re-checks the account on every request; otherwise a leaver keeps access until their tokens expire. |
| `credentials` | PSC-AUTHN-004, PSC-AUTHN-005, PSC-AUTHN-008, PSC-AUTHN-009, PSC-AUTHN-015 | SOC 2 CC6.1 · ISO 5.17, 8.24 · CSF PR.AA-01 · HIPAA 164.312(d) · PCI 8.6.2 · GDPR Art. 32 | Hardcoded secrets, weak password hashing, and exposed tokens are failures to manage authentication information and keys. |
| `transmission` | PSC-AUTHN-014 | SOC 2 CC6.7 · ISO 8.24 · HIPAA 164.312(e)(1) · PCI 4.2.1 · GDPR Art. 32 | Turning off certificate verification removes server authentication from TLS and enables interception. |
| `external-boundary` | PSC-AUTHN-007, PSC-AUTHN-011, PSC-AUTHN-012, PSC-AUTHN-019, PSC-MCP-001, PSC-MCP-005 | SOC 2 CC6.6 · ISO 8.3 · CSF PR.AA-03 · HIPAA 164.312(d) · GDPR Art. 32 | CORS, CSRF, webhook signatures, and MCP origin and authentication checks keep callers outside the system boundary from acting as insiders. |
| `data-minimisation` | PSC-AUTHZ-002, PSC-AUTHZ-008, PSC-AGENT-007, PSC-TOKEN-007 | SOC 2 CC6.1 · ISO 8.3 · CSF PR.AA-05 · HIPAA 164.308(a)(4) · PCI 7.2.2 · GDPR Art. 5(1)(c), Art. 25 | Unfiltered fields and unscoped or unbounded collections expose more data than the caller needs. |
| `logging` | PSC-LIFE-003 | SOC 2 CC7.2 · ISO 8.15, 8.16 · CSF PR.PS-04 · HIPAA 164.312(b) · PCI Req 10 | Audit events are a precondition for monitoring, but code shows only that they are generated. |
| `secure-development` | PSC-LIFE-001, PSC-LIFE-002 | SOC 2 CC8.1 · ISO 8.25, 8.28, 8.29, 8.32 · CSF PR.PS-06 | Without negative-authorization and policy tests, access changes ship without security testing in the change process. |
| `agent-oversight` | PSC-AGENT-001, PSC-AGENT-003, PSC-AGENT-005, PSC-AGENT-006, PSC-AGENT-008 | EU AI Act Art. 14 · AI RMF GOVERN, MANAGE · CSF PR.AA-05 | Unapproved high-impact tools, model-controlled execution, and bypassed permission modes remove human oversight and least privilege from AI actions. |
| `agent-identity` | PSC-AGENT-002, PSC-AGENT-004, PSC-MCP-002, PSC-TOKEN-009 | SOC 2 CC6.1, CC6.3 · ISO 5.16, 8.2 · CSF PR.AA-01, PR.AA-04 · HIPAA 164.312(a)(2)(i) · PCI 8.2.1 · AI RMF MAP, MANAGE | Shared privileged credentials and token passthrough blur the human, the agent, and the service, which breaks unique identification and least privilege. |
| `integrity` | PSC-AUTHZ-004 | ISO 8.28 · HIPAA 164.312(c)(1) · GDPR Art. 5(1)(f) | Mass assignment lets callers change fields they must not control, such as owner, role, tenant, or price. |
| `performance` | PSC-AUTHZ-011 | None | N+1 authorization calls affect latency and availability, not a mapped control. Report them under performance and architecture. |

AI RMF MEASURE has no topic: support it only with agent-scenario tests you have observed and verified (§6).

**Typical positive evidence by topic.** It comes from `ScanResult.signals` and entrypoint classification, and it is always code-level only:
- `access-control`: entrypoints whose `authz` is `resource` or `scoped-query`, plus `authz_mechanisms`, `rls`, and `policy_files`.
- `privileged-access`: `admin`-tagged entrypoints with `role` or `permission` authz.
- `authentication`: entrypoints with `authn="enforced"`, plus `identity_mechanisms`.
- `external-boundary`, `transmission`, and `performance`: nothing in code supports these, so a control that only they cover is never reported as supported.
- `identity-assertion` and `session`: verifier calls with explicit algorithms, audience, and issuer, plus `token_lifetimes`.
- `logging`: `audit_logging`.
- `account-lifecycle`: `revocation` (token versions, deny-lists, session stores, deletion of sessions or refresh tokens). It shows the code can end access, not that the leaver process uses it.
- `secure-development`: `negative_authz_tests` and `policy_tests`.
- `agent-oversight`: `approvals`.
- `agent-identity`: `agent_identity` and `token_exchange`.
- `credentials`, `transmission`, `data-minimisation`, and `integrity`: usually only the absence of findings. That is not enough for Supported, so report Not verifiable from repository unless you verify positive evidence, such as secret-manager loading or select, DTO, or serializer allowlists.

## 6. Framework tables

The "Title" column uses the short titles from the project's verified research notes. "Related PSC rules" lists rules directly, or names the topics for broad controls (see §5 for the rules behind each topic).

### SOC 2 (Trust Services Criteria 2017, revised 2022)

SOC 2 is an attestation examination: a Type 1 report covers design at a point in time, and a Type 2 report covers operating effectiveness over a period. A repository snapshot gives only design-level technical evidence at one commit.

| Control | Title | Code-level evidence that can support it | Evidence needed beyond the repo | Related PSC rules |
|---|---|---|---|---|
| CC6.1 | Logical access security | Authentication on every non-public entrypoint; central authorization at the service or data layer; verified JWT settings; secrets loaded from env or a secret store | Access-control policy, IdP and SSO configuration, system inventory, auditor testing over the period | Topics `access-control`, `privileged-access`, `authentication`, `identity-assertion`, `session`, `credentials`, `data-minimisation`, `agent-identity` (key: PSC-AUTHZ-001, PSC-AUTHN-011, PSC-AUTHN-001) |
| CC6.2 | Registration, authorization, and removal of users | Role and permission changes only through privileged, checked endpoints; roles never taken from client input | Joiner/mover/leaver records, provisioning and deprovisioning tickets, IdP or SCIM settings | PSC-AUTHZ-003, PSC-AUTHZ-006; topic `account-lifecycle` (PSC-TOKEN-004, PSC-TOKEN-005, PSC-TOKEN-006) |
| CC6.3 | Role-based access, least privilege, and segregation of duties | Explicit role/permission model in code or policy files; admin functions gated; per-agent scoped credentials | Approved role matrix, periodic access reviews, segregation-of-duties conflict matrix | Topics `access-control`, `privileged-access`, `agent-identity` (key: PSC-AUTHZ-003, PSC-AGENT-002) |
| CC6.6 | External threats | Auth on internet-facing routes; restrictive CORS; CSRF protection; webhook signature checks; MCP `Origin` validation and loopback binding | Gateway and WAF configuration, penetration test reports, vulnerability management records | PSC-AUTHN-007, PSC-AUTHN-011, PSC-AUTHN-012, PSC-AUTHN-019, PSC-MCP-001, PSC-MCP-005 |
| CC6.7 | Transmission | TLS certificate verification left enabled in outbound clients | TLS termination and certificate management at the edge | PSC-AUTHN-014 |
| CC7.2 | Anomaly monitoring | Audit events for authentication, authorization denials, and admin actions | SIEM ingestion, alert rules, retention settings, triage and review records | PSC-LIFE-003 |
| CC8.1 | Change management | Authorization and policy tests in the repo; Permiscope gate and `diff` in CI config; `CODEOWNERS` on policy and config | Branch protection settings, PR approval history, deployment and change records | PSC-LIFE-001, PSC-LIFE-002 |

*Time-sensitive:* an AICPA draft from Oct 2026 proposes renumbering the criteria for engagements starting on or after Dec 31, 2027. Keep the IDs above until the revision is final and applies to the engagement, then re-map. CC6.8 (malicious software) is not mapped.

### ISO/IEC 27001:2022 Annex A

Annex A controls apply as selected in the organisation's Statement of Applicability; a control excluded there is "Not applicable / scope-dependent". ISO/IEC 27001 certification covers the whole ISMS, which code review cannot assess.

| Control | Title | Code-level evidence that can support it | Evidence needed beyond the repo | Related PSC rules |
|---|---|---|---|---|
| 5.3 | Segregation of duties | Admin and role-changing functions separated from user functions and checked separately | SoD conflict matrix; approval records | PSC-AUTHZ-003, PSC-AUTHZ-006 |
| 5.15 | Access control | Central, deny-by-default authorization; object- and tenant-level checks | Topic-specific access-control policy and rule owners | Topic `access-control` (key: PSC-AUTHZ-001, PSC-AUTHZ-005) |
| 5.16 | Identity management | Distinct identities for humans, agents, and workloads; no shared service credential behind agent tools | Identity lifecycle procedures and records | PSC-AGENT-002, PSC-AGENT-004, PSC-MCP-002 |
| 5.17 | Authentication information | Secrets from env or a secret store; password KDF (Argon2id, scrypt, bcrypt, PBKDF2); tokens kept out of Web Storage | Secret rotation records, secret-manager policy | PSC-AUTHN-004, PSC-AUTHN-005, PSC-AUTHN-008, PSC-AUTHN-009, PSC-AUTHN-015 |
| 5.18 | Access rights | Role assignment only through authorised, checked code paths; removal ends sessions and tokens | Provisioning, review, and removal records | PSC-AUTHZ-003, PSC-AUTHZ-006; topic `account-lifecycle` |
| 8.2 | Privileged access rights | Admin routes require role or permission checks; agents never hold service-role or admin keys | Privileged account inventory and reviews; break-glass procedure | PSC-AUTHZ-003, PSC-AUTHZ-006, PSC-AGENT-002, PSC-AGENT-004, PSC-MCP-002 |
| 8.3 | Information access restriction | Scoped queries, RLS, field-level filtering, restrictive CORS | Data classification and access policy | Topics `access-control`, `external-boundary`, `data-minimisation` |
| 8.5 | Secure authentication | Verified JWTs (signature, algorithm allowlist, `exp`, `aud`); session regenerated at login; secure cookie attributes; brute-force limits | IdP MFA enforcement; deployed session timeouts | Topics `authentication`, `identity-assertion`, `session` |
| 8.15 | Logging | Audit events emitted for security-relevant actions | Log protection, retention, and review | PSC-LIFE-003 |
| 8.16 | Monitoring activities | The same audit events, which are only a precondition | Monitoring and alerting configuration; response records | PSC-LIFE-003 |
| 8.24 | Use of cryptography | Signing secrets not hardcoded; strong KDF parameters; TLS verification enabled | Key-management procedures, KMS configuration, key rotation | Topics `credentials`, `transmission` |
| 8.25 | Secure development life cycle | Security gates and authorization tests wired into CI | SDLC policy; records that the gates ran | PSC-LIFE-001, PSC-LIFE-002 |
| 8.28 | Secure coding | DTO or schema allowlists before persistence; tests on authorization paths | Secure coding standard; code review records | PSC-LIFE-001, PSC-LIFE-002, PSC-AUTHZ-004 |
| 8.29 | Security testing in development and acceptance | Negative, cross-tenant, and agent authorization tests; policy tests | CI run history; acceptance test records | PSC-LIFE-001, PSC-LIFE-002 |
| 8.32 | Change management | `CODEOWNERS` on policy and config; `permiscope diff` in CI; policy-diff review | Change approvals, branch protection, deployment records | PSC-LIFE-001, PSC-LIFE-002 |

8.4 (Access to source code) and 8.26 (Application security requirements) are relevant in manual review but are not mapped by the engine.

### NIST CSF 2.0

CSF 2.0 states outcomes, not prescriptive requirements. Supported by observed evidence covers only the code-level part of an outcome.

| Control | Title | Code-level evidence that can support it | Evidence needed beyond the repo | Related PSC rules |
|---|---|---|---|---|
| PR.AA-01 | Identities and credentials are managed | Secrets kept out of source; per-agent identities and credentials | Credential inventory, rotation, IdP lifecycle | Topics `credentials`, `agent-identity` |
| PR.AA-02 | Identities are proofed and bound to credentials | None: no topic maps to it | Identity proofing is a process and is never verifiable from code | None |
| PR.AA-03 | Users, services, and hardware are authenticated | Authentication on entrypoints, webhooks, and MCP servers | IdP MFA policy; service-account inventory | Topics `authentication`, `external-boundary` |
| PR.AA-04 | Identity assertions are protected, conveyed, and verified | JWT verification settings; no identity taken from client headers; `Secure`, `HttpOnly`, and `SameSite` cookies | IdP signing-key rotation; gateway header-stripping configuration | Topics `identity-assertion`, `session` |
| PR.AA-05 | Access permissions are defined in policy, managed, enforced, and reviewed, with least privilege and separation of duties | Policy files or central checks; enforcement on every entrypoint and tool; approval gates for high-impact agent tools | Access reviews; policy approvals | Topics `access-control`, `privileged-access`, `data-minimisation`, `agent-oversight`, `agent-identity`, `account-lifecycle` |
| PR.PS-04 | Log records are generated | Audit-log calls on security-relevant events | Proof that the deployed system produces and keeps them | PSC-LIFE-003 |
| PR.PS-06 | Secure software development practices are integrated | Authorization tests, policy tests, and Permiscope in CI | SDLC documentation; CI history | PSC-LIFE-001, PSC-LIFE-002 |

### HIPAA Security Rule (45 CFR 164.312 and 164.308)

These controls apply only to systems that create, receive, maintain, or transmit ePHI, and every row carries that scope note.

| Control | Title | Code-level evidence that can support it | Evidence needed beyond the repo | Related PSC rules |
|---|---|---|---|---|
| 164.312(a)(1) | Access control | Object- and tenant-level checks on record access; admin functions gated | Workforce access procedures; emergency access procedure | Topics `access-control`, `privileged-access` |
| 164.312(a)(2)(i) | Unique user identification | Every actor, agents included, acts under its own identity; no shared credentials | Account provisioning records | PSC-AGENT-002, PSC-AGENT-004, PSC-MCP-002 |
| 164.312(a)(2)(iii) | Automatic logoff | Session and token expiry; idle timeout configured | Deployed timeout values; the documented decision for this addressable specification | Topic `session` (PSC-AUTHN-003, PSC-AUTHN-006, PSC-AUTHN-007, PSC-AUTHN-008, PSC-AUTHN-016, PSC-AUTHN-018, PSC-TOKEN-001…007) |
| 164.312(b) | Audit controls | Audit events on ePHI reads and changes | Retention, review, tamper protection | PSC-LIFE-003 |
| 164.312(c)(1) | Integrity | Allowlisted fields on updates (no mass assignment) | Integrity mechanisms and procedures beyond the app | PSC-AUTHZ-004 |
| 164.312(d) | Person or entity authentication | Authentication on entrypoints; verified tokens; webhook signatures; credential handling | IdP and MFA configuration | Topics `authentication`, `identity-assertion`, `credentials`, `external-boundary` |
| 164.312(e)(1) | Transmission security | TLS verification enabled in clients | TLS at the edge; encryption decisions | PSC-AUTHN-014 |
| 164.308(a)(3)(ii)(C) | Termination procedures (addressable) | Deactivation ends sessions and tokens, or requests re-check the account | Documented termination procedure and records of access removal | Topic `account-lifecycle` |
| 164.308(a)(4) | Information access management | Access rules in code match the documented access rules; minimal fields returned | Access authorization policies and procedures | Topics `access-control`, `privileged-access`, `data-minimisation` |

164.312(a)(2)(iv) (encryption and decryption) is relevant but is not mapped by the engine.
*Time-sensitive:* the NPRM of 2025-01-06 would make MFA mandatory and remove the "addressable" category. It is **not final**; the target date is 07/2027. Don't present it as current law. You may note that MFA gaps would matter more if it becomes final.

### PCI DSS v4.0.1

These controls apply only to system components in or connected to the CDE, and every row carries that scope note.

| Control | Title | Code-level evidence that can support it | Evidence needed beyond the repo | Related PSC rules |
|---|---|---|---|---|
| 4.2.1 | Strong cryptography protects account data in transit over open networks | TLS certificate verification enabled in clients | TLS configuration at the edge; certificate inventory | PSC-AUTHN-014 |
| 7.2.1 | Access control model is defined | Explicit role/permission model covering all entrypoints and tools | Documented, approved access model covering all components | Topics `access-control`, `privileged-access` |
| 7.2.2 | Access assigned by job function with least privilege | Role checks map to job functions; minimal fields and rows returned | Role assignment approvals | Topics `access-control`, `privileged-access`, `data-minimisation` |
| 8.2.1 | Unique IDs | No shared accounts, and no shared service credential behind agent tools | User account inventory | PSC-AGENT-002, PSC-AGENT-004, PSC-MCP-002 |
| 8.2.5 | Access for terminated users is immediately revoked | Deactivation ends sessions and tokens, or requests re-check the account | Termination records showing access removed for every system | Topic `account-lifecycle` |
| 8.3.1 | Authentication | Authentication enforced on all entrypoints; verified tokens | Authentication factor configuration | Topics `authentication`, `identity-assertion` |
| 8.6.2 | No hardcoded passwords for system or application accounts | No credentials or fallback secrets in source | Secret store configuration; scripts and config files outside the repo | Topic `credentials` (most relevant: PSC-AUTHN-004, PSC-AUTHN-005) |
| Req 10 | Log and monitor all access | Audit events on access to cardholder data and on admin actions | The logging, review, retention, and protection activities that Req 10 requires | PSC-LIFE-003 |

8.6.2 concerns passwords and passphrases. If you cite it for API keys or signing secrets, say that you are doing so by analogy. 8.3.6 (passwords at least 12 characters) and 8.4.2 (MFA for all non-console CDE access) are relevant in manual review but are not mapped by the engine.
*Time-sensitive:* the future-dated requirements became mandatory on 2025-03-31. Don't describe any v4.0.1 requirement as "best practice only".

### GDPR

| Control | Title | Code-level evidence that can support it | Evidence needed beyond the repo | Related PSC rules |
|---|---|---|---|---|
| Art. 5(1)(c) | Data minimisation | Field-level filtering (select, DTO, or serializer allowlists); scoped, bounded list endpoints | Purpose definitions and data inventory | PSC-AUTHZ-002, PSC-AUTHZ-008, PSC-AGENT-007 |
| Art. 5(1)(f) | Integrity and confidentiality | Object and tenant isolation; no mass assignment | Organisational security measures; incident handling | Topics `access-control`, `integrity` |
| Art. 25 | Data protection by design and by default | Deny-by-default authorization; minimal default fields; per-user scoping | Design reviews and privacy assessments | Topics `access-control`, `data-minimisation` |
| Art. 32 | Security of processing | Authentication, authorization, session, credential, and transport controls in code | Risk assessment, documented technical and organisational measures, evidence of regular testing | Topics `access-control`, `privileged-access`, `authentication`, `identity-assertion`, `session`, `credentials`, `transmission`, `external-boundary` |

Art. 32 asks for "a level of security appropriate to the risk". The risk assessment that sets that level is outside the repo.

### NIST SP 800-63B-4 (July 2025)

The engine does not map this standard. Use it as the technical baseline for manual review of authentication code. No section numbers are given here, so cite the document and describe the requirement in words.

| Requirement area | Requirement | Code-level evidence | Evidence needed beyond the repo | Related PSC rules |
|---|---|---|---|---|
| Password length | At least 15 characters for single-factor passwords and at least 8 when used only within MFA; allow at least 64 | Validation schema minimum and maximum lengths | IdP password policy when authentication is outsourced | None (manual) |
| Composition and rotation | No composition rules; no forced rotation | No character-class rules; no password-expiry jobs | IdP policy | None (manual) |
| Blocklist | Check passwords against a blocklist | A call to a common or breached password check | Blocklist source and update process | None (manual) |
| Rate limiting | At most 100 consecutive failed attempts | Rate limiter or lockout on login | Gateway or WAF limits | PSC-AUTHN-017 |
| Reauthentication (AAL2) | Overall ≤ 24 h; inactivity ≤ 1 h | Session and token lifetimes; idle timeouts | Deployed values; the AAL determination | PSC-AUTHN-003, PSC-AUTHN-016 |
| Reauthentication (AAL3) | Overall ≤ 12 h; inactivity ≤ 15 min | Same as AAL2 | Same as AAL2 | PSC-AUTHN-003, PSC-AUTHN-016 |

ASVS v5.0.0-6.2.1 (minimum 8 characters, 15 recommended) is looser than 800-63B-4 for single-factor passwords. Say which baseline the team has adopted.

### EU AI Act

| Control | Title | Code-level evidence that can support it | Evidence needed beyond the repo | Related PSC rules |
|---|---|---|---|---|
| Art. 14 | Human oversight | Approval gates on high-impact tools (`needsApproval`, `toolApproval`, `interrupt()`, `HumanInTheLoopMiddleware`, `canUseTool`); no `bypassPermissions`; untrusted content cannot trigger high-impact tools without approval | High-risk classification; oversight measures in the instructions for use; assigned overseers with the necessary competence; operating records | PSC-AGENT-001, PSC-AGENT-003, PSC-AGENT-005, PSC-AGENT-006, PSC-AGENT-008 |

Art. 14 applies to high-risk AI systems only. The default status is Not applicable / scope-dependent unless the team states that the system is high-risk. Art. 15 (accuracy, robustness, and cybersecurity) is also limited to high-risk systems and is not mapped by the engine.
*Time-sensitive:* Reg. (EU) 2026/1744 delays application to 2 Dec 2027 for Annex III systems and 2 Aug 2028 for Annex I systems. Before those dates, cite Art. 14 only as design guidance.

### NIST AI RMF 1.0

The AI RMF is voluntary, and NIST AI 600-1 is its Generative AI Profile. Cite the four functions only; never invent category or subcategory numbers.

| Control | Title | Code-level evidence that can support it | Evidence needed beyond the repo | Related PSC rules |
|---|---|---|---|---|
| GOVERN | Risk-management policies, culture, and accountability | Approval and permission policies encoded in code (tool approval settings, permission modes) | AI risk policies, roles, and accountability | Topic `agent-oversight` |
| MAP | Context established and risks identified | Inventory of agent tools, capabilities, and credentials (`permiscope discover`, the agentic migration delta) | Use-case context and impact assessment | Topic `agent-identity` |
| MEASURE | Risks assessed, analysed, or tracked | Agent-scenario authorization tests (expired delegation, unapproved tool, sub-agent ceiling) | Evaluation and test records | None; Not verifiable from repository unless such tests are observed and verified |
| MANAGE | Risks prioritised and acted on | Approvals, scoped per-agent credentials, and audience-validated tokens in place | Risk-treatment decisions; incident response | Topics `agent-oversight`, `agent-identity` |

## 7. Technical standards cross-walk

Each rule's technical refs are listed in `Finding.standards`. "Declared" means the rule catalog lists that ref on the rule. "Also relevant" is reviewer judgment: cite it only after verifying the finding.

### OWASP ASVS 5.0.0 (May 2025)

Chapters: V1 Encoding and Sanitization · V2 Validation and Business Logic · V3 Web Frontend Security · V4 API and Web Service · V5 File Handling · V6 Authentication · V7 Session Management · V8 Authorization · V9 Self-contained Tokens · V10 OAuth and OIDC · V11 Cryptography · V12 Secure Communication · V13 Configuration · V14 Data Protection · V15 Secure Coding and Architecture · V16 Security Logging and Error Handling · V17 WebRTC.

| Topic | Requirements | Declared on PSC rules | No rule (manual review) |
|---|---|---|---|
| Function-level | v5.0.0-8.1.1 (rules documented), v5.0.0-8.2.1 | PSC-AUTHZ-007 (8.1.1); PSC-AUTHN-011, PSC-AUTHZ-003, PSC-MCP-004 (8.2.1) | — |
| Object-level (BOLA) | v5.0.0-8.2.2 | PSC-AUTHZ-001, PSC-AUTHZ-002 | — |
| Field-level (BOPLA) | v5.0.0-8.2.3, v5.0.0-15.3.1, v5.0.0-15.3.3 | PSC-AUTHZ-008 (8.2.3, 15.3.1); PSC-AUTHZ-004 (15.3.3) | — |
| Enforcement location | v5.0.0-8.3.1, v5.0.0-8.3.2, v5.0.0-8.3.3 | PSC-AUTHN-010, PSC-AUTHZ-006, PSC-AUTHZ-012 (8.3.1); PSC-AUTHZ-010 (8.3.2); PSC-AGENT-002, PSC-AGENT-004 (8.3.3) | — |
| Multi-tenancy | v5.0.0-8.4.1, v5.0.0-8.4.2 | PSC-AUTHZ-002, PSC-AUTHZ-005 (8.4.1) | 8.4.2 (admin interfaces) |
| JWT | v5.0.0-9.1.1, 9.1.2, 9.1.3, 9.2.1, 9.2.2, 9.2.3, 9.2.4, 10.3.1 | PSC-AUTHN-001 (9.1.1); PSC-AUTHN-002 (9.1.2); PSC-AUTHN-003 (9.2.1, 9.2.3); PSC-AUTHN-016 (9.2.1); PSC-MCP-003 (9.2.3, 10.3.1) | 9.1.3, 9.2.2, 9.2.4. ASVS has no dedicated `iss` requirement; cite RFC 8725 §3.8 |
| Cookies | v5.0.0-3.3.1, 3.3.2, 3.3.3, 3.3.4 | PSC-AUTHN-006 (3.3.1, 3.3.4); PSC-AUTHN-008 (3.3.4) | 3.3.2 (`SameSite`, also relevant to PSC-AUTHN-006); 3.3.3 (`__Host-`) |
| Sessions | v5.0.0-7.2.1, 7.2.4, 7.3.1, 7.3.2, 7.4.1, 7.4.2, 7.5.1 | PSC-AUTHN-018 (7.2.4) | 7.2.1, 7.3.1, 7.3.2, 7.4.1, 7.4.2, 7.5.1 |
| CSRF | v5.0.0-3.5.1, 3.5.3, 10.2.1; section V3.5 | PSC-AUTHN-007 (3.5.1); PSC-AUTHN-019 (V3.5); PSC-AUTHN-013 (10.2.1) | 3.5.3. ASVS has no dedicated anti-CSRF-token requirement |
| Passwords | v5.0.0-11.4.2, 6.2.1, 6.2.4, 6.2.5, 6.2.10, 6.2.12 | PSC-AUTHN-009 (11.4.2) | 6.2.1, 6.2.4, 6.2.5, 6.2.10, 6.2.12 |
| Anti-automation | v5.0.0-6.1.1, 6.3.1, 2.4.1 | PSC-AUTHN-017 (6.3.1) | 6.1.1, 2.4.1 |
| OAuth | v5.0.0-10.4.6, 10.2.1, 10.1.2, 10.4.1, 10.4.4 | PSC-AUTHN-013 (10.4.4, 10.2.1) | 10.4.6 (PKCE, no `plain`), 10.1.2, 10.4.1 |
| Logging and errors | v5.0.0-16.3.1, 16.3.2, 16.3.3, 16.2.5; section V16.5 | PSC-LIFE-003 (16.3.1, 16.3.2); PSC-AUTHZ-009 (V16.5) | 16.3.3, 16.2.5 |
| Configuration | Chapter V13 | PSC-AUTHN-004 | — |

### OWASP API Security Top 10 2023

| ID | Name | Declared on PSC rules | Also relevant |
|---|---|---|---|
| API1 | Broken Object Level Authorization | PSC-AUTHZ-001, PSC-AUTHZ-002, PSC-AUTHZ-005 | PSC-AGENT-004 |
| API2 | Broken Authentication | PSC-AUTHN-011 | PSC-AUTHN-001, PSC-AUTHN-002, PSC-AUTHN-003, PSC-AUTHN-017, PSC-MCP-001 |
| API3 | Broken Object Property Level Authorization | PSC-AUTHZ-004, PSC-AUTHZ-008 | — |
| API4 | Unrestricted Resource Consumption | PSC-AGENT-007 | PSC-AUTHN-017 |
| API5 | Broken Function Level Authorization | PSC-AUTHZ-003 | PSC-AUTHZ-006, PSC-MCP-004 |
| API6 | Unrestricted Access to Sensitive Business Flows | — | PSC-AGENT-001, PSC-AGENT-007; review business flows manually |
| API7 | SSRF | — | Outside the rule set; review URL-fetching tools manually |
| API8 | Security Misconfiguration | PSC-AUTHN-019 | PSC-AUTHN-006, PSC-AUTHN-007, PSC-AUTHN-014, PSC-MCP-005 |
| API9 | Improper Inventory Management | — | Inventory from `permiscope discover`; new entrypoints in `permiscope diff` |
| API10 | Unsafe Consumption of APIs | — | PSC-AUTHN-012, PSC-AUTHN-014 |

### OWASP Top 10 for Agentic Applications 2026

| ID | Name | Declared on PSC rules | Also relevant |
|---|---|---|---|
| ASI01 | Agent Goal Hijack | PSC-AGENT-005, PSC-AGENT-008 | — |
| ASI02 | Tool Misuse and Exploitation | PSC-AGENT-001, PSC-MCP-004 | PSC-AGENT-003 |
| ASI03 | Identity and Privilege Abuse | PSC-AGENT-002, PSC-AGENT-004 | PSC-MCP-002, PSC-MCP-003 |
| ASI04 | Agentic Supply Chain Vulnerabilities | — | PSC-AUTHN-020 (auth libraries only); review MCP server and tool provenance manually |
| ASI05 | Unexpected Code Execution | PSC-AGENT-003 | — |
| ASI06 | Memory & Context Poisoning | — | PSC-AGENT-005; review memory and retrieval writes manually |
| ASI07 | Insecure Inter-Agent Communication | — | PSC-MCP-001, PSC-MCP-003, PSC-MCP-005 |
| ASI08 | Cascading Failures | — | PSC-AUTHZ-009, PSC-AGENT-007 |
| ASI09 | Human-Agent Trust Exploitation | — | PSC-AGENT-001, PSC-AGENT-006 (approval prompts must show the real action and parameters) |
| ASI10 | Rogue Agents | PSC-AGENT-006 | PSC-AGENT-002 |

### OWASP Top 10 for LLM Applications 2025

| ID | Name | Declared on PSC rules | Also relevant |
|---|---|---|---|
| LLM01 | Prompt Injection | PSC-AGENT-005, PSC-AGENT-008 | — |
| LLM02 | Sensitive Information Disclosure | — | PSC-AUTHZ-008, PSC-AGENT-004 |
| LLM03 | Supply Chain | — | Manual review |
| LLM04 | Data and Model Poisoning | — | Out of scope |
| LLM05 | Improper Output Handling | — | PSC-AGENT-003 |
| LLM06 | Excessive Agency | PSC-AGENT-001, PSC-AGENT-005, PSC-AGENT-006 | PSC-AGENT-002, PSC-MCP-004 |
| LLM07 | System Prompt Leakage | — | Manual: no secrets in prompts, and no authorization enforced only by a prompt |
| LLM08 | Vector and Embedding Weaknesses | — | Manual: retrieval scoped to the caller and tenant (same reasoning as PSC-AUTHZ-002) |
| LLM09 | Misinformation | — | Out of scope |
| LLM10 | Unbounded Consumption | PSC-AGENT-007 | — |

### CWE (MITRE 4.20)

MITRE discourages mapping to CWE-269, 285, 287, and 345, so use the more specific entries below.

| CWE | Name | PSC rules |
|---|---|---|
| 78, 94 | OS Command Injection; Code Injection | PSC-AGENT-003 |
| 208 | Observable Timing Discrepancy | PSC-AUTHN-015 |
| 290 | Authentication Bypass by Spoofing | PSC-AUTHN-010 |
| 295 | Improper Certificate Validation | PSC-AUTHN-014 |
| 306 | Missing Authentication for Critical Function | PSC-AUTHN-011, PSC-MCP-001 |
| 307 | Improper Restriction of Excessive Authentication Attempts | PSC-AUTHN-017 |
| 346 | Origin Validation Error | PSC-MCP-005 |
| 347 | Improper Verification of Cryptographic Signature | PSC-AUTHN-001, PSC-AUTHN-002, PSC-AUTHN-012 |
| 352 | CSRF | PSC-AUTHN-007, PSC-AUTHN-013 |
| 384 | Session Fixation | PSC-AUTHN-018 |
| 441 | Unintended Proxy or Intermediary ('Confused Deputy') | PSC-AGENT-002, PSC-MCP-002 |
| 522 | Insufficiently Protected Credentials | PSC-AUTHN-008 |
| 613 | Insufficient Session Expiration | PSC-AUTHN-003, PSC-AUTHN-016 |
| 614, 1004, 1275 | Cookie without `Secure`; without `HttpOnly`; improper `SameSite` | PSC-AUTHN-006 |
| 636 | Not Failing Securely ('Failing Open') | PSC-AUTHZ-009 |
| 639 | Authorization Bypass Through User-Controlled Key | PSC-AUTHZ-001, PSC-AUTHZ-005, PSC-AGENT-004 |
| 770 | Allocation of Resources Without Limits or Throttling | PSC-AGENT-007 |
| 798 | Use of Hard-coded Credentials | PSC-AUTHN-004, PSC-AUTHN-005 |
| 807 | Reliance on Untrusted Inputs in a Security Decision | PSC-AUTHZ-006 |
| 862 | Missing Authorization | PSC-AUTHZ-001, PSC-AUTHZ-002, PSC-AUTHZ-003 |
| 863 | Incorrect Authorization | PSC-AUTHZ-010 |
| 915 | Improperly Controlled Modification of Dynamically-Determined Object Attributes | PSC-AUTHZ-004 |
| 916 | Use of Password Hash With Insufficient Computational Effort | PSC-AUTHN-009 |
| 942 | Permissive Cross-domain Security Policy with Untrusted Domains | PSC-AUTHN-019 |

## 8. Writing the compliance section

1. **Open with scope.** Say which frameworks you considered, and which scope facts (ePHI, CDE, personal data, high-risk AI, SoA) are assumed, confirmed, or unknown.
2. **Write one row per (framework, control)**, with the columns Framework | Control | Status | Code-level evidence | Findings | Evidence needed beyond the repo. Merge findings into the row; don't repeat a control for each finding.
3. **Order the rows** Potential gap, then Supported by observed evidence, then Not verifiable from repository, then Not applicable / scope-dependent. Leave out frameworks that are clearly irrelevant, or give each a single scope line.
4. **For each finding, list** its rule ID, severity, confidence, and verification state. Mark every Supported row "code-level only".
5. **Say "potential" for gaps**, and name the compensating controls that could exist outside the repo (gateway, RLS, IdP policy).
6. **Carry the time-sensitive notes** for SOC 2, HIPAA, PCI DSS, and the EU AI Act wherever those rows appear.
7. **Keep the report's fixed disclaimer** (`markdown.DISCLAIMER`). If you write by hand, use: *"This section maps code-level observations to control objectives. It is not an audit, attestation, or compliance determination; policies, runtime configuration, and operating effectiveness were not assessed."*

**Good rows** (paths and lines are illustrative):

| Framework | Control | Status | Code-level evidence | Findings | Evidence needed beyond the repo |
|---|---|---|---|---|---|
| SOC 2 | CC6.1 | Potential gap | `GET /api/invoices/:id` loads an invoice by request ID with no instance-level check (`src/api/invoices.ts:84`) | PSC-AUTHZ-001: high severity, medium confidence, verified as likely | Confirm no gateway or RLS enforcement; access-control policy; auditor testing over the period |
| NIST CSF 2.0 | PR.PS-04 | Supported by observed evidence (code-level only) | `audit.record()` on login, role change, and authorization denial (`src/lib/audit.ts:12`) | — | Deployed log pipeline, retention, tamper protection, and review records |

**Overclaims, rewritten:**

> ✗ "The application meets SOC 2 CC6.1: every route uses `requireAuth`."

Problems: "meets" is a conclusion only an auditor can reach, authentication alone is not logical access security, and operation over time is ignored.

> ✓ "SOC 2 CC6.1: Supported by observed evidence (code-level only). All 42 extracted HTTP entrypoints enforce authentication through `requireAuth` (`src/server.ts:12`) and resource-level checks through `can(user, action, resource)` (`src/authz.ts:30`); no open findings map to CC6.1 topics. Still needed beyond the repo: the access-control policy, IdP configuration, and auditor testing of operating effectiveness."

> ✗ "HIPAA audit controls are satisfied because the app logs every PHI access."

Problems: "satisfied" is a conclusion, scope (ePHI) is assumed, and logging code is treated as a working audit control.

> ✓ "HIPAA 164.312(b): Not applicable / scope-dependent; it applies only if this system processes ePHI. If it does: Supported by observed evidence (code-level only), because `auditLog()` is called on patient-record reads and updates (`src/records/service.ts:51`). Retention, review, and tamper resistance are not verifiable from the repository."

## 9. Evidence collection checklist

Give this to teams that need audit evidence. Each item covers what the repository cannot show.

| Evidence to export or attach | Typical source | Supports |
|---|---|---|
| Permiscope artifacts: scan JSON, SARIF, Markdown report, and `diff` output per PR | CI artifacts ([ci-cd.md](ci-cd.md)) | CC8.1, ISO 8.29/8.32, PR.PS-06 |
| Suppression register: `.permiscope.json` `ignore` entries with reasons, inline `permiscope-ignore` list, periodic `--no-suppress` report, baseline size over time | Repo plus scheduled CI job | CC8.1, ISO 8.32 |
| Access reviews: periodic user and role reviews with sign-off | IdP, HR, or GRC tool | CC6.2, CC6.3, ISO 5.18/8.2, PR.AA-05, HIPAA 164.308(a)(4), PCI 7.2.1/7.2.2 |
| Role/permission matrix and access-control policy | Policy repo or GRC tool | CC6.3, ISO 5.15, PCI 7.2.1 |
| IdP configuration export: MFA enforcement, SSO, session and token lifetimes, password policy, SCIM deprovisioning | IdP admin console or API | CC6.1, CC6.2, ISO 5.16/5.17/8.5, PR.AA-01/03, HIPAA 164.312(d) and (a)(2)(iii), PCI 8.3.1 |
| Secret management: secret-store configuration, rotation logs, CI secret scoping | Secret manager, CI settings | ISO 5.17/8.24, PR.AA-01, PCI 8.6.2 |
| Logging: pipeline configuration, retention policy and settings, immutability or tamper protection, alert rules, review records | SIEM and logging platform | CC7.2, ISO 8.15/8.16, PR.PS-04, HIPAA 164.312(b), PCI Req 10 |
| CI gates: workflow files, branch protection or rulesets (required checks, code-owner review), PR approval history | Git host settings and audit log | CC8.1, ISO 8.25/8.32 |
| Policy tests: `opa test`, `cedar validate`, `fga model test`, or `cerbos compile` output from CI, and policy diffs with security approval | CI history | CC8.1, ISO 8.29, PR.PS-06 |
| Authorization test runs: negative, cross-tenant, and agent scenarios | CI test reports | ISO 8.29, AI RMF MEASURE |
| Edge configuration: TLS termination, certificates, HSTS, WAF, CORS at the gateway | Load balancer, gateway, CDN | CC6.6, CC6.7, HIPAA 164.312(e)(1), ISO 8.24 |
| Scope artifacts: data-flow diagrams marking ePHI, CDE, and personal data; the SoA; the AI system risk classification | Architecture and GRC docs | Every Not applicable / scope-dependent row |
| Agent controls: approval logs for high-impact tools, delegation records, agent identity registry | App or gateway decision logs | EU AI Act Art. 14, AI RMF GOVERN/MANAGE, PR.AA-05 |
| Penetration test or DAST reports covering authorization | Third-party or internal testers | CC6.6, ISO 8.29 |

Sources: [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/), [OWASP API Security](https://owasp.org/API-Security/), [OWASP Agentic Top 10 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), [OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/), [CWE](https://cwe.mitre.org/), [NIST CSF](https://www.nist.gov/cyberframework), [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework), [NIST SP 800-63B-4](https://csrc.nist.gov/pubs/sp/800/63/b/4/final), [ISO/IEC 27001](https://www.iso.org/standard/27001), [HIPAA Security Rule](https://www.hhs.gov/hipaa/for-professionals/security/index.html), [PCI SSC](https://www.pcisecuritystandards.org/), [GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng). See also [authorization.md](authorization.md), [agentic-security.md](agentic-security.md), and [ci-cd.md](ci-cd.md).
