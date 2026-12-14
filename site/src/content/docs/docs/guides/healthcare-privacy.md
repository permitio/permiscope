---
title: Healthcare and privacy
description: How Permiscope relates access-control findings to the HIPAA Security Rule, minimum necessary, SMART on FHIR, GDPR, CCPA/CPRA, and NIST controls, without making compliance claims.
---

If your application handles health data, personal data, or special-category data, access-control bugs are privacy incidents. Permiscope's healthcare and privacy mode relates what it finds in code to the controls your privacy and compliance teams track.

:::caution
A code review never establishes HIPAA, GDPR, or CCPA/CPRA compliance. Whether a framework applies depends on facts the repository can't show, such as whether the system handles ePHI. Permiscope keeps a scope note on every row. See [Compliance relevance](/docs/concepts/compliance/).
:::

## HIPAA Security Rule

The technical safeguards apply only to covered entities and business associates that create, receive, maintain, or transmit **ePHI**.

| Citation | Theme | What Permiscope looks for in code |
|---|---|---|
| 164.312(a)(1) | Access control | Authentication on routes that touch patient data; object- and tenant-level checks; no shared logins |
| 164.312(a)(2)(i) | Unique user identification | Stable subject ids; no shared service identity standing in for people or agents |
| 164.312(a)(2)(iii) | Automatic logoff | Session idle timeouts and token lifetimes |
| 164.312(b) | Audit controls | Audit events on reads, writes, and denials |
| 164.312(c)(1) | Integrity | Authenticated writes; no mass assignment into patient records |
| 164.312(d) | Person or entity authentication | Verified JWTs and sessions; no trusted identity headers |
| 164.312(e)(1) | Transmission security | TLS verification left on |
| 164.308(a)(3) | Workforce security | Privileged role grants that are audited |
| 164.308(a)(4) | Information access management | Role and permission assignment paths; documented break-glass access |

HHS proposed updates to the Security Rule in January 2025. Until they're final, Permiscope cites the current regulation text and notes the proposal separately.

## Minimum necessary and healthcare APIs

| Citation | Theme | Signals |
|---|---|---|
| 164.502(b), 164.514(d) | Minimum necessary | Field-level filtering; no `SELECT *` or `fields = "__all__"` on patient models (`PSC-AUTHZ-008`) |
| SMART App Launch | OAuth for FHIR apps | `state` validated, redirect allowlists, audience-bound tokens, TLS-only token delivery |

Patient-directed apps that receive ePHI at the individual's request are often outside the covered entity's ongoing HIPAA obligations. Permiscope doesn't infer business associate agreements from source code.

## GDPR

| Article | Theme | Signals |
|---|---|---|
| Art. 5(1)(c) | Data minimisation | Scoped queries and field filtering |
| Art. 5(1)(e) | Storage limitation | Retention logic, which is often not verifiable from an application repository |
| Art. 5(1)(f) | Integrity and confidentiality | Authorization, transport security, and integrity of writes |
| Art. 9 | Special categories | Extra gates around health or biometric data models |
| Art. 25 | Data protection by design and by default | Deny-by-default authorization and least privilege |
| Art. 32 | Security of processing | Authentication, authorization, logging, and rate limits as technical measures |

## CCPA/CPRA

| Citation | Theme | Notes |
|---|---|---|
| §1798.100(e) | Reasonable security | Technical access control is relevant evidence, not a legal conclusion. |
| §1798.150 | Private right of action after a breach | Tied to a failure of reasonable security. HIPAA-covered PHI is generally carved out. |

## NIST crosswalks

These are technical crosswalks, not certifications:

- **NIST CSF 2.0:** PR.AA-01 to PR.AA-05 for identity, authentication, and least privilege.
- **NIST SP 800-53:** AC-2, AC-3, AC-5, AC-6, IA-2, IA-5, IA-8, AU-2, AU-12, SC-7, and SC-8.
- **NIST SP 800-63B-4:** authenticator assurance levels, as a technical reference.

## Review workflow

1. **Confirm scope out of band.** Whether HIPAA, GDPR, or CCPA applies is a legal and data-inventory question.
2. **Prioritize patient and member resources.** Object-level and field-level checks first, then audit events on break-glass access.
3. **Challenge every potential gap** on a privacy-mapped control with a [Goldfish review](/docs/concepts/goldfish/).
4. **Check FHIR and SMART surfaces** for OAuth `state`, redirect allowlists, and audience-bound tokens.
5. **Recompute control rows** after dismissals, and keep scope notes on HIPAA, PCI DSS, EU AI Act, and CCPA rows.

```text
Use Permiscope to review this app's patient-data access. Map findings to HIPAA and GDPR with evidence statuses.
```
