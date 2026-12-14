# Healthcare & privacy control relevance

Use this when the repo looks like it processes health data, personal data, or special-category data. Reminder: **code review never establishes HIPAA, GDPR, or CCPA/CPRA compliance.**

## Contents

1. [HIPAA Security Rule (technical)](#1-hipaa-security-rule-technical)
2. [Minimum necessary & healthcare APIs](#2-minimum-necessary--healthcare-apis)
3. [GDPR privacy](#3-gdpr-privacy)
4. [CCPA/CPRA](#4-ccpacpra)
5. [NIST bridges](#5-nist-bridges)
6. [How to verify](#6-how-to-verify)

## 1. HIPAA Security Rule (technical)

Applies only to covered entities / business associates that create, receive, maintain, or transmit **ePHI**. Permiscope cannot decide applicability, so always keep the scope note.

| Citation | Theme | Code-level signals |
|---|---|---|
| 164.312(a)(1) | Access control | AuthN on ePHI routes; object/tenant checks; no shared logins |
| 164.312(a)(2)(i) | Unique user ID | Stable subject IDs; no ambient shared service users for humans |
| 164.312(a)(2)(iii) | Automatic logoff | Session idle timeout / token TTL |
| 164.312(b) | Audit controls | Audit events on read/write/deny of ePHI |
| 164.312(c)(1) | Integrity | Tamper-evident updates; authenticated writes |
| 164.312(d) | Person/entity authentication | Verified JWT/session; no forged identity headers |
| 164.312(e)(1) | Transmission security | TLS verification left on; no cleartext tokens |
| 164.308(a)(4) | Information access management | Role/permission assignment paths; break-glass documented in ops (not only code) |
| 164.308(a)(3) | Workforce security | Privileged role grants audited |

*Time-sensitive:* HHS proposed Security Rule updates (Jan 2025 NPRM). Until finalized, cite the current CFR text and note the proposal separately.

## 2. Minimum necessary & healthcare APIs

| Citation | Theme | Code-level signals |
|---|---|---|
| 164.502(b) / 164.514(d) | Minimum necessary | Field-level filtering; no `SELECT *` / `fields="__all__"` on patient models |
| SMART App Launch | FHIR OAuth | `state` validated; TLS-only token delivery; no open redirects; no bearer cookies in cleartext |

Patient-directed apps receiving ePHI at the individual’s request are often **outside** the covered entity’s ongoing HIPAA obligations for the app’s later use. Do not invent BAAs from source alone ([HHS guidance](https://www.hhs.gov/hipaa/for-professionals/privacy/guidance/access-right-health-apps-apis/index.html)).

## 3. GDPR privacy

| Citation | Theme | Code-level signals |
|---|---|---|
| Art. 5(1)(c) | Data minimisation | Scoped queries; field filtering |
| Art. 5(1)(e) | Storage limitation | Retention/TTL logic (often unverifiable in apps) |
| Art. 5(1)(f) | Integrity & confidentiality | AuthZ + crypto + transport |
| Art. 9 | Special categories | Extra gates around health/biometric data models |
| Art. 25 | Data protection by design/default | Deny-by-default authz; least privilege |
| Art. 32 | Security of processing | AuthN/AuthZ/logging/rate limits as technical measures |

Status language: use only Permiscope evidence statuses. Never “GDPR compliant.”

## 4. CCPA/CPRA

| Citation | Theme | Notes |
|---|---|---|
| §1798.100(e) | Reasonable security | Technical access control is relevant evidence, not a legal conclusion |
| §1798.150 | Breach private right of action | Reasonable-security failure + certain PI breaches; HIPAA PHI generally carved out |

## 5. NIST bridges

Useful technical crosswalks (not certifications):

- **NIST CSF 2.0** PR.AA-01…05: identity, authn, least privilege
- **NIST SP 800-53** AC-2/3/5/6, IA-2/5/8, AU-2/12, SC-7/8: account, enforcement, audit, boundary
- **NIST SP 800-63B** (rev in SP 800-63-4 as of 2025-08-01): AAL for authenticator strength

## 6. How to verify

1. Confirm whether the system is in HIPAA / GDPR / CCPA scope (legal + data inventory), out of band.
2. For each Potential gap on healthcare/privacy-mapped topics, run a Goldfish challenge (`references/goldfish-adversary.md`).
3. Prefer object-level + field-level checks on patient/member resources; require audit on break-glass.
4. For FHIR/SMART surfaces, verify OAuth `state`, redirect allowlists, and audience-bound tokens.
5. Recompute compliance rows after dismissals; keep scope notes on HIPAA/PCI/AI Act/CCPA rows.
