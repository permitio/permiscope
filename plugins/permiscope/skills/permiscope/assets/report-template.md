# Permiscope report template

Use this outline when writing a human-facing assessment. Match section order to the Markdown reporter (`scripts/permiscope/report/markdown.py`). Replace placeholders; do not claim the system passed an audit or holds a certification.

> **Disclaimer.** This report is a static, evidence-backed review of repository contents. It is not a penetration test, compliance audit, or certification. Statuses such as "Potential gap" and "Supported by observed evidence" describe code-level observations only. Permiscope never claims a system is compliant or certified.

---

## 1. Executive overview

**Target:** `{{REPO_ROOT}}`  
**Scope:** {{LANGUAGES}} · {{FRAMEWORKS}} · agents/MCP: {{IN_SCOPE_YES_NO}}  
**Scan:** Permiscope {{VERSION}} at {{SCANNED_AT}}

### Posture summary

| Area | Open findings | Highest severity | Notes |
|---|---|---|---|
| Authentication | {{N}} | {{SEV}} | {{ONE_LINE}} |
| Authorization | {{N}} | {{SEV}} | {{ONE_LINE}} |
| Policy quality | {{N}} | {{SEV}} | {{WHERE_THE_MODEL_IS_TOO_COARSE}} |
| Tokens | {{N}} | {{SEV}} | {{LIFETIMES_REVOCATION_OFFBOARDING}} |
| Agentic / MCP | {{N}} | {{SEV}} | {{ONE_LINE}} |

### Top findings (severity, then probability)

| ID | Rule | Location | Severity | Probability | Verdict | One-line impact |
|---|---|---|---|---|---|---|
| F-001 | {{RULE_ID}} | `{{PATH}}:{{LINE}}` | {{SEV}} | {{PCT}} | {{VERDICT}} | {{SUMMARY}} |
| … | | | | | | |

Probability is the combined value once a verdict is applied, otherwise Permiscope's calibrated estimate. {{N}} open findings fall below the balanced cutoff ({{CUTOFF_PCT}}); they are listed in §5, not here.

**Overall narrative:** {{2–4 sentences: what works, what is broken, what is unknown.}}

---

## 2. Authentication

Summarize identity mechanisms (session, JWT, API keys, SSO, workload identity) and where verification happens.

| Topic | Status | Evidence |
|---|---|---|
| Entrypoints authenticated | Supported / Potential gap / Unknown | {{PATHS_OR_RULES}} |
| JWT / session validation | … | … |
| Token contents, lifetime, revocation, offboarding | … | PSC-TOKEN-001…009 |
| … | … | … |

**Findings in this area:** list `PSC-AUTHN-*` and `PSC-TOKEN-*` with verification status (`confirmed` / `likely` / `dismissed` / `needs-runtime`).

---

## 3. Authorization

Summarize enforcement model: roles vs permissions, tenancy field, policy engine (if any), and primary enforcement layer.

| Topic | Status | Evidence |
|---|---|---|
| Object-level (BOLA) | … | PSC-AUTHZ-001, … |
| Function-level (BFLA) | … | PSC-AUTHZ-003, … |
| Tenant isolation | … | PSC-AUTHZ-005, … |
| Field-level / mass assignment | … | PSC-AUTHZ-004, PSC-AUTHZ-008 |
| Policy granularity | … | PSC-POLICY-001…007 |

**Findings in this area:** list `PSC-AUTHZ-*` with exploit sketch and fix layer (query vs handler vs policy).

**Where the model should be finer-grained:** for each `PSC-POLICY-*` finding, name the coarse grant (a role, a wildcard, a global admin), the records or tenants it spans, and the finer alternative (membership role, relationship, instance check, named condition). See [policy-modeling.md](../references/policy-modeling.md) §2.

---

## 4. Agentic readiness

| Signal | Observation | Rules / topics |
|---|---|---|
| Human vs agent identity | {{TEXT}} | PSC-AGENT-*, PSC-MCP-* |
| Tool scope / delegation | {{TEXT}} | … |
| Approvals and revocation | {{TEXT}} | … |
| Unbounded tool or list blast radius | {{TEXT}} | PSC-AGENT-007, PSC-AUTHZ-002 |

**Migration delta (if scan provided):** {{TABLE_OR_NARRATIVE}}

---

## 5. Findings

Full table of open findings after triage. Rank by severity, then probability. Dismissed and intended findings go last, each with its reason.

| # | Rule | Title | File | Line | Severity | Confidence | Probability | Verdict | Kind | Remediation pointer |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | {{RULE}} | {{TITLE}} | `{{PATH}}` | {{LINE}} | {{SEV}} | {{CONF}} | {{PCT}} | {{VERDICT}} | vulnerability | [fix-and-test.md](../references/fix-and-test.md) §… |

**Suppressed / baselined (counts only):** inline ignores {{N}}, config ignores {{N}}, baseline {{N}} — list in §11.

---

## 6. Entrypoint coverage matrix

| Entrypoint | AuthN | AuthZ | Notes |
|---|---|---|---|
| `GET /api/...` | known / unknown / none | known / unknown / none | {{SNIPPET_OR_RULE}} |
| {{SERVER_ACTION}} | … | … | … |
| {{MCP_TOOL}} | … | … | … |

**Coverage:** {{N}} entrypoints · {{N}} unknown authn · {{N}} unknown authz

---

## 7. Access graph

Paste Mermaid from `permiscope graph --view exposure` (entrypoints with open findings), `--view agents` (MCP servers and agent tools), or `--view access` (the full access graph), or summarize nodes/edges. Say what the diagram leaves out. For an interactive version, attach the HTML report (`--format html -o permiscope-report.html`); see [visualization.md](../references/visualization.md).

```mermaid
{{MERMAID_GRAPH}}
```

**Narrative:** {{how identity flows to resources; call out gaps}}

---

## 8. Performance and architecture

| Item | Finding | Impact |
|---|---|---|
| N+1 authorization | PSC-AUTHZ-011 | {{TEXT}} |
| Authz cache keys | PSC-AUTHZ-010 | {{TEXT}} |
| Hardcoded roles | PSC-AUTHZ-007 | {{TEXT}} |
| Middleware-only Next.js | PSC-AUTHZ-012 | {{TEXT}} |

**Design notices.** Low or info findings that are not vulnerabilities (wildcard grants, roles in tokens, 2-hour access tokens, broad provider scopes). List each with its trade-off; they are not vulnerabilities, not compliance gaps, and not CI failures.

| Rule | Location | Trade-off | Finer-grained alternative |
|---|---|---|---|
| {{RULE_ID}} | `{{PATH}}:{{LINE}}` | {{TEXT}} | {{TEXT}} |

---

## 9. Compliance-control relevance

Map topics to frameworks **for evidence planning only** — not pass/fail. Use [compliance-mappings.md](../references/compliance-mappings.md).

| Topic | Example controls | Representative rules | Evidence still needed |
|---|---|---|---|
| access-control | SOC 2 CC6.1, ISO 5.15 | PSC-AUTHZ-001, … | {{AUDITOR_ARTIFACTS}} |
| … | … | … | … |

---

## 10. CI/CD recommendations

Concrete next steps from [ci-cd.md](../references/ci-cd.md):

- [ ] Add `permiscope scan` + SARIF upload (`assets/github-workflow.yml`)
- [ ] Gate: `--fail-on high --min-confidence high` with optional baseline; add `--min-probability balanced` if the check is noisy
- [ ] PR job: `permiscope diff --base origin/main`
- [ ] Authorization regression matrix for {{TOP_RULES}}
- [ ] Protect `.permiscope.json` and baseline via CODEOWNERS

---

## 11. Coverage and limitations

**Included:** {{languages, paths scanned}}  
**Excluded:** {{exclude globs, max_file_bytes truncations}}  
**Not verified:** runtime behaviour, production config, infra outside repo, penetration testing  
**Unknown middleware / authz:** {{LIST_ENTRYPOINTS}}  
**Suppressions observed:** {{COUNT}} — review with `--no-suppress` on PRs

---

## 12. Methodology

1. Scoped target and languages with the user.
2. Ran `permiscope scan` (read-only static analysis); optional `discover`, `graph`, `diff`.
3. Triaged each scanner candidate (`confirmed` / `likely` / `dismissed` / `intended` / `needs-runtime`) with zero-context Goldfish reviewers, and recorded each verdict and probability by fingerprint.
4. Semantic review per [authentication.md](../references/authentication.md), [authorization.md](../references/authorization.md), and topic references.
5. Mapped controls for auditor handoff without compliance claims.
6. Recommended fixes and tests; patches only with user approval.

**References:** OWASP ASVS 5.0, OWASP API Top 10 (2023), CWE, Permiscope rule catalog (`permiscope rules --format md`).
