"""Map finding topics and project signals to security/compliance control relevance.

Statuses are evidence statuses only. This module never claims a system is compliant or certified.
"""

from __future__ import annotations

import re
from typing import Dict, List, Sequence, Set, Tuple

from .model import ControlAssessment, Entrypoint, Finding, ProjectSignals

STATUS_GAP = "Potential gap"
STATUS_SUPPORTED = "Supported by observed evidence"
STATUS_UNVERIFIABLE = "Not verifiable from repository"
STATUS_NA = "Not applicable / scope-dependent"

# topic -> [(framework, control_id), ...]
TOPIC_CONTROLS: Dict[str, List[Tuple[str, str]]] = {
    "authentication": [
        ("SOC 2", "CC6.1"), ("SOC 2", "CC6.2"),
        ("ISO/IEC 27001:2022", "5.16"), ("ISO/IEC 27001:2022", "5.17"), ("ISO/IEC 27001:2022", "8.5"),
        ("NIST CSF 2.0", "PR.AA-01"), ("NIST CSF 2.0", "PR.AA-03"),
        ("NIST SP 800-53", "IA-2"), ("NIST SP 800-53", "IA-5"), ("NIST SP 800-63B", "AAL2"),
        ("HIPAA", "164.312(d)"), ("HIPAA", "164.308(a)(3)"),
        ("PCI DSS v4.0.1", "8.2.1"), ("PCI DSS v4.0.1", "8.3.1"),
        ("GDPR", "Art. 32"), ("CCPA/CPRA", "§1798.100(e)"), ("NIST AI RMF 1.0", "MEASURE"),
    ],
    "identity-assertion": [
        ("SOC 2", "CC6.1"), ("SOC 2", "CC6.6"),
        ("ISO/IEC 27001:2022", "5.16"), ("ISO/IEC 27001:2022", "8.5"),
        ("NIST CSF 2.0", "PR.AA-01"), ("NIST CSF 2.0", "PR.AA-03"), ("NIST CSF 2.0", "PR.AA-04"),
        ("NIST SP 800-53", "IA-2"), ("NIST SP 800-53", "IA-8"),
        ("HIPAA", "164.312(d)"), ("PCI DSS v4.0.1", "8.2.1"),
        ("GDPR", "Art. 32"), ("CCPA/CPRA", "§1798.100(e)"),
    ],
    "session": [
        ("SOC 2", "CC6.1"), ("ISO/IEC 27001:2022", "8.5"),
        ("NIST CSF 2.0", "PR.AA-03"), ("NIST SP 800-53", "AC-12"), ("NIST SP 800-63B", "AAL2"),
        ("HIPAA", "164.312(a)(2)(iii)"),
        ("PCI DSS v4.0.1", "8.2.1"), ("GDPR", "Art. 32"),
    ],
    "account-lifecycle": [
        ("SOC 2", "CC6.2"), ("SOC 2", "CC6.3"),
        ("ISO/IEC 27001:2022", "5.16"), ("ISO/IEC 27001:2022", "5.18"),
        ("NIST CSF 2.0", "PR.AA-05"), ("NIST SP 800-53", "AC-2"), ("NIST SP 800-53", "AC-12"),
        ("HIPAA", "164.308(a)(3)(ii)(C)"), ("PCI DSS v4.0.1", "8.2.5"),
    ],
    "credentials": [
        ("SOC 2", "CC6.1"), ("SOC 2", "CC6.7"),
        ("ISO/IEC 27001:2022", "5.17"), ("ISO/IEC 27001:2022", "8.24"),
        ("NIST CSF 2.0", "PR.AA-01"), ("NIST SP 800-53", "IA-5"),
        ("HIPAA", "164.312(a)(2)(i)"),
        ("PCI DSS v4.0.1", "8.3.1"), ("PCI DSS v4.0.1", "8.6.2"),
        ("GDPR", "Art. 32"), ("CCPA/CPRA", "§1798.150"),
    ],
    "access-control": [
        ("SOC 2", "CC6.1"), ("SOC 2", "CC6.3"),
        ("ISO/IEC 27001:2022", "5.15"), ("ISO/IEC 27001:2022", "5.18"), ("ISO/IEC 27001:2022", "8.3"),
        ("NIST CSF 2.0", "PR.AA-05"),
        ("NIST SP 800-53", "AC-2"), ("NIST SP 800-53", "AC-3"), ("NIST SP 800-53", "AC-6"),
        ("HIPAA", "164.312(a)(1)"), ("HIPAA", "164.308(a)(4)"), ("HIPAA", "164.502(b)"),
        ("PCI DSS v4.0.1", "7.2.1"), ("PCI DSS v4.0.1", "7.2.2"),
        ("GDPR", "Art. 5(1)(f)"), ("GDPR", "Art. 25"), ("GDPR", "Art. 32"),
        ("CCPA/CPRA", "§1798.100(e)"), ("CCPA/CPRA", "§1798.150"),
        ("NIST AI RMF 1.0", "MANAGE"),
    ],
    "privileged-access": [
        ("SOC 2", "CC6.2"), ("SOC 2", "CC6.3"),
        ("ISO/IEC 27001:2022", "5.15"), ("ISO/IEC 27001:2022", "5.18"), ("ISO/IEC 27001:2022", "8.2"),
        ("NIST CSF 2.0", "PR.AA-05"), ("NIST SP 800-53", "AC-6"), ("NIST SP 800-53", "AC-5"),
        ("HIPAA", "164.308(a)(4)"), ("HIPAA", "164.308(a)(3)"),
        ("PCI DSS v4.0.1", "7.2.2"), ("GDPR", "Art. 32"),
        ("ISO/IEC 27001:2022", "5.3"), ("CCPA/CPRA", "§1798.100(e)"),
    ],
    "data-minimisation": [
        ("SOC 2", "CC6.1"), ("ISO/IEC 27001:2022", "8.2"), ("ISO/IEC 27001:2022", "8.3"),
        ("NIST CSF 2.0", "PR.AA-05"), ("NIST SP 800-53", "AC-6"),
        ("HIPAA", "164.312(a)(1)"), ("HIPAA", "164.502(b)"), ("HIPAA", "164.514(d)"),
        ("PCI DSS v4.0.1", "7.2.1"),
        ("GDPR", "Art. 5(1)(c)"), ("GDPR", "Art. 5(1)(e)"), ("GDPR", "Art. 25"), ("GDPR", "Art. 9"),
        ("CCPA/CPRA", "§1798.100(e)"),
    ],
    "integrity": [
        ("SOC 2", "CC6.1"), ("ISO/IEC 27001:2022", "8.3"), ("NIST SP 800-53", "SI-7"),
        ("HIPAA", "164.312(c)(1)"), ("PCI DSS v4.0.1", "7.2.1"),
        ("GDPR", "Art. 5(1)(f)"), ("GDPR", "Art. 32"),
    ],
    "external-boundary": [
        ("SOC 2", "CC6.6"), ("ISO/IEC 27001:2022", "8.3"),
        ("NIST CSF 2.0", "PR.AA-03"), ("NIST SP 800-53", "AC-17"), ("NIST SP 800-53", "SC-7"),
        ("HIPAA", "164.312(d)"), ("GDPR", "Art. 32"), ("CCPA/CPRA", "§1798.150"),
    ],
    "transmission": [
        ("SOC 2", "CC6.7"), ("ISO/IEC 27001:2022", "8.24"), ("NIST SP 800-53", "SC-8"),
        ("HIPAA", "164.312(e)(1)"), ("PCI DSS v4.0.1", "4.2.1"), ("GDPR", "Art. 32"),
        ("CCPA/CPRA", "§1798.150"),
    ],
    "logging": [
        ("SOC 2", "CC7.2"), ("ISO/IEC 27001:2022", "8.15"), ("ISO/IEC 27001:2022", "8.16"),
        ("NIST CSF 2.0", "PR.PS-04"), ("NIST SP 800-53", "AU-2"), ("NIST SP 800-53", "AU-12"),
        ("HIPAA", "164.312(b)"),
        ("PCI DSS v4.0.1", "Req-10"), ("GDPR", "Art. 32"), ("NIST AI RMF 1.0", "MEASURE"),
    ],
    "secure-development": [
        ("SOC 2", "CC8.1"), ("ISO/IEC 27001:2022", "8.25"), ("ISO/IEC 27001:2022", "8.28"),
        ("ISO/IEC 27001:2022", "8.29"), ("ISO/IEC 27001:2022", "8.32"),
        ("NIST CSF 2.0", "PR.PS-06"), ("NIST SP 800-53", "SA-11"),
        ("NIST AI RMF 1.0", "GOVERN"), ("NIST AI RMF 1.0", "MAP"),
    ],
    "agent-identity": [
        ("SOC 2", "CC6.1"), ("SOC 2", "CC6.3"),
        ("ISO/IEC 27001:2022", "5.16"), ("ISO/IEC 27001:2022", "5.18"),
        ("NIST CSF 2.0", "PR.AA-01"), ("NIST CSF 2.0", "PR.AA-04"), ("NIST SP 800-53", "AC-3"),
        ("EU AI Act", "Art. 14"), ("NIST AI RMF 1.0", "GOVERN"), ("NIST AI RMF 1.0", "MANAGE"),
        ("GDPR", "Art. 25"), ("GDPR", "Art. 32"),
    ],
    "agent-oversight": [
        ("SOC 2", "CC6.3"), ("ISO/IEC 27001:2022", "5.3"),
        ("EU AI Act", "Art. 14"), ("NIST AI RMF 1.0", "GOVERN"), ("NIST AI RMF 1.0", "MANAGE"),
        ("NIST AI RMF 1.0", "MEASURE"), ("GDPR", "Art. 25"), ("NIST SP 800-53", "AC-5"),
    ],
    "performance": [],  # slow authorization is an architecture note; no control covers it
    "privacy": [
        ("GDPR", "Art. 5(1)(c)"), ("GDPR", "Art. 5(1)(e)"), ("GDPR", "Art. 5(1)(f)"),
        ("GDPR", "Art. 9"), ("GDPR", "Art. 25"), ("GDPR", "Art. 32"),
        ("CCPA/CPRA", "§1798.100(e)"), ("CCPA/CPRA", "§1798.150"),
        ("HIPAA", "164.502(b)"), ("HIPAA", "164.514(d)"),
        ("NIST SP 800-53", "AC-6"), ("ISO/IEC 27001:2022", "8.3"),
    ],
    "healthcare": [
        ("HIPAA", "164.312(a)(1)"), ("HIPAA", "164.312(b)"), ("HIPAA", "164.312(d)"),
        ("HIPAA", "164.308(a)(4)"), ("HIPAA", "164.502(b)"), ("HIPAA", "164.514(d)"),
        ("NIST SP 800-53", "AC-3"), ("NIST SP 800-53", "AU-2"), ("GDPR", "Art. 9"),
    ],
}

# (framework, control) -> (title, evidence_needed, scope_note)
CONTROLS: Dict[Tuple[str, str], Tuple[str, str, str]] = {
    ("SOC 2", "CC6.1"): ("Logical and physical access controls", "Documented access policies, identity verification, and authorization enforcement evidence", ""),
    ("SOC 2", "CC6.2"): ("Prior to issuing credentials", "Credential issuance, MFA, and privileged account procedures", ""),
    ("SOC 2", "CC6.3"): ("Role-based / least privilege access", "Role/permission definitions and evidence of least-privilege enforcement", ""),
    ("SOC 2", "CC6.6"): ("External party access / boundaries", "Boundary protections for external interfaces and third-party access", ""),
    ("SOC 2", "CC6.7"): ("Transmission / credential restrictions", "Encryption in transit and secret-handling controls", ""),
    ("SOC 2", "CC7.2"): ("Monitoring of security events", "Security event logging and review procedures", ""),
    ("SOC 2", "CC8.1"): ("Change management", "Secure development, review, and change-control evidence", ""),
    ("ISO/IEC 27001:2022", "5.3"): ("Segregation of duties", "Duty separation and approval workflows", ""),
    ("ISO/IEC 27001:2022", "5.15"): ("Access control", "Access-control policy and enforcement evidence", ""),
    ("ISO/IEC 27001:2022", "5.16"): ("Identity management", "Identity lifecycle and authentication evidence", ""),
    ("ISO/IEC 27001:2022", "5.17"): ("Authentication information", "Credential and authenticator management evidence", ""),
    ("ISO/IEC 27001:2022", "5.18"): ("Access rights", "Access rights review and modification controls", ""),
    ("ISO/IEC 27001:2022", "8.2"): ("Privileged access rights", "Privileged access inventory and controls", ""),
    ("ISO/IEC 27001:2022", "8.3"): ("Information access restriction", "Object/field-level access restrictions", ""),
    ("ISO/IEC 27001:2022", "8.5"): ("Secure authentication", "Authentication mechanism strength and session controls", ""),
    ("ISO/IEC 27001:2022", "8.15"): ("Logging", "Security-relevant audit logs", ""),
    ("ISO/IEC 27001:2022", "8.16"): ("Monitoring activities", "Monitoring of anomalous access", ""),
    ("ISO/IEC 27001:2022", "8.24"): ("Use of cryptography", "Cryptographic controls for secrets and transport", ""),
    ("ISO/IEC 27001:2022", "8.25"): ("Secure development life cycle", "Secure SDLC practices", ""),
    ("ISO/IEC 27001:2022", "8.28"): ("Secure coding", "Secure coding standards and reviews", ""),
    ("ISO/IEC 27001:2022", "8.29"): ("Security testing in development and acceptance", "Negative authorization and security tests", ""),
    ("ISO/IEC 27001:2022", "8.32"): ("Change management", "Controlled promotion of access-policy changes", ""),
    ("NIST CSF 2.0", "PR.AA-01"): ("Identities and credentials managed", "Identity provider and credential management evidence", ""),
    ("NIST CSF 2.0", "PR.AA-02"): ("Identities proofed and bound to credentials", "Identity-proofing procedures and credential issuance records", ""),
    ("NIST CSF 2.0", "PR.AA-03"): ("Users, services, and hardware authenticated", "Authentication configuration for users, services, and devices", ""),
    ("NIST CSF 2.0", "PR.AA-04"): ("Identity assertions protected, conveyed, and verified", "Integrity of identity context across trust boundaries", ""),
    ("NIST CSF 2.0", "PR.AA-05"): ("Access permissions managed and least privilege", "Least-privilege and access reviews", ""),
    ("NIST CSF 2.0", "PR.PS-04"): ("Log records generated", "Proof that the deployed system produces and keeps security logs", ""),
    ("NIST CSF 2.0", "PR.PS-06"): ("Secure software development practices", "Secure development and testing practices", ""),
    ("HIPAA", "164.312(a)(1)"): ("Access control", "Unique user ID, emergency access, automatic logoff, encryption/decryption as applicable",
                                 "Applies only to covered entities/business associates processing ePHI; repository scan cannot determine applicability."),
    ("HIPAA", "164.312(a)(2)(i)"): ("Unique user identification", "Unique IDs for workforce members accessing ePHI",
                                    "Applies only when ePHI is in scope."),
    ("HIPAA", "164.312(a)(2)(iii)"): ("Automatic logoff", "Session timeout for ePHI systems",
                                      "Applies only when ePHI is in scope."),
    ("HIPAA", "164.312(b)"): ("Audit controls", "Record and examine activity in systems with ePHI",
                              "Applies only when ePHI is in scope."),
    ("HIPAA", "164.312(c)(1)"): ("Integrity", "Protect ePHI from improper alteration/destruction",
                                 "Applies only when ePHI is in scope."),
    ("HIPAA", "164.312(d)"): ("Person or entity authentication", "Verify identity before ePHI access",
                              "Applies only when ePHI is in scope."),
    ("HIPAA", "164.312(e)(1)"): ("Transmission security", "Guard against unauthorized ePHI transmission access",
                                 "Applies only when ePHI is in scope."),
    ("HIPAA", "164.308(a)(4)"): ("Information access management", "Authorize access to ePHI consistent with policy",
                                "Applies only when ePHI is in scope."),
    ("HIPAA", "164.308(a)(3)"): ("Workforce security", "Authorize and supervise workforce access to ePHI",
                                "Applies only when ePHI is in scope; primarily administrative with technical enforcement."),
    ("HIPAA", "164.308(a)(3)(ii)(C)"): ("Termination procedures", "Procedures that end ePHI access when a workforce member leaves",
                                       "Addressable implementation specification; applies only when ePHI is in scope."),
    ("HIPAA", "164.502(b)"): ("Minimum necessary", "Limit uses/disclosures/requests of PHI to the minimum necessary",
                              "Applies only when PHI/ePHI is in scope. Code-level field filtering is relevant evidence only."),
    ("HIPAA", "164.514(d)"): ("Minimum necessary requirements", "Implement policies/procedures for minimum necessary access",
                              "Applies only when PHI/ePHI is in scope."),
    ("NIST SP 800-53", "AC-2"): ("Account management", "Manage system accounts, including creation and removal",
                                 "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "AC-3"): ("Access enforcement", "Enforce approved authorizations for logical access",
                                 "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "AC-5"): ("Separation of duties", "Separate duties of individuals to reduce collusion risk",
                                 "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "AC-6"): ("Least privilege", "Employ least privilege for users and processes",
                                 "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "AC-12"): ("Session termination", "Automatically terminate sessions after defined conditions",
                                  "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "AC-17"): ("Remote access", "Authorize, monitor, and control remote access",
                                  "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "AU-2"): ("Event logging", "Identify events to be logged",
                                 "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "AU-12"): ("Audit record generation", "Generate audit records for defined events",
                                  "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "IA-2"): ("Identification and authentication (organizational users)", "Uniquely identify and authenticate users",
                                 "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "IA-5"): ("Authenticator management", "Manage authenticators (passwords, keys, tokens)",
                                 "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "IA-8"): ("Identification and authentication (non-organizational users)", "Authenticate external users",
                                 "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "SA-11"): ("Developer testing and evaluation", "Require developer security testing",
                                  "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "SC-7"): ("Boundary protection", "Monitor and control communications at boundaries",
                                 "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "SC-8"): ("Transmission confidentiality and integrity", "Protect transmitted information",
                                 "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-53", "SI-7"): ("Software, firmware, and information integrity", "Detect unauthorized changes",
                                 "Federal baseline; useful technical reference outside federal systems."),
    ("NIST SP 800-63B", "AAL2"): ("Authenticator Assurance Level 2", "Multi-factor authentication and phishing-resistant options as applicable",
                                  "Written for US federal digital identity; elsewhere a technical baseline only. SP 800-63-4 superseded 800-63-3 as of 2025-08-01."),
    ("GDPR", "Art. 5(1)(e)"): ("Storage limitation", "Personal data kept no longer than necessary",
                               "Applicability depends on whether personal data is processed."),
    ("GDPR", "Art. 9"): ("Processing of special categories of personal data", "Heightened conditions for health/biometric/etc. data",
                         "Applies only when special-category data (e.g. health) is processed."),
    ("CCPA/CPRA", "§1798.100(e)"): ("Reasonable security procedures", "Implement reasonable security appropriate to the personal information",
                                    "Applies to CCPA/CPRA-covered businesses. HIPAA-covered PHI is generally carved out; other consumer data may remain in scope."),
    ("CCPA/CPRA", "§1798.150"): ("Private right of action for certain breaches", "Reasonable security failure linked to breach of nonencrypted/nonredacted PI",
                                 "Civil exposure context; repository review is not a legal determination."),
    ("PCI DSS v4.0.1", "4.2.1"): ("Strong cryptography for data in transit over open networks", "Trusted, valid certificates and TLS configuration",
                                  "Applies only to entities storing, processing, or transmitting account data (or otherwise in PCI scope)."),
    ("PCI DSS v4.0.1", "7.2.1"): ("Access control model", "Defined access-control model for cardholder data environments",
                                  "Applies only to entities storing, processing, or transmitting account data (or otherwise in PCI scope)."),
    ("PCI DSS v4.0.1", "7.2.2"): ("Access assigned based on job function", "Least privilege / need-to-know assignment",
                                  "Applies only within a PCI DSS scoped environment."),
    ("PCI DSS v4.0.1", "8.2.1"): ("Unique IDs for users", "Unique identification of users with access",
                                  "Applies only within a PCI DSS scoped environment."),
    ("PCI DSS v4.0.1", "8.2.5"): ("Access for terminated users is immediately revoked", "Deprovisioning that ends sessions, tokens, and keys",
                                  "Applies only within a PCI DSS scoped environment."),
    ("PCI DSS v4.0.1", "8.3.1"): ("Strong authentication for users and administrators", "Strong authentication factors",
                                  "Applies only within a PCI DSS scoped environment."),
    ("PCI DSS v4.0.1", "8.6.2"): ("Application and system accounts managed", "Hardened application/system account secrets",
                                  "Applies only within a PCI DSS scoped environment."),
    ("PCI DSS v4.0.1", "Req-10"): ("Logging and monitoring", "Audit trails for access to system components",
                                   "Applies only within a PCI DSS scoped environment."),
    ("GDPR", "Art. 5(1)(c)"): ("Data minimisation", "Personal data adequate, relevant, limited to purpose", ""),
    ("GDPR", "Art. 5(1)(f)"): ("Integrity and confidentiality", "Appropriate security of personal data", ""),
    ("GDPR", "Art. 25"): ("Data protection by design and by default", "Technical/organisational measures implementing data-protection principles", ""),
    ("GDPR", "Art. 32"): ("Security of processing", "Appropriate technical and organisational security measures", ""),
    ("EU AI Act", "Art. 14"): ("Human oversight", "Human oversight measures for high-risk AI systems",
                               "Scope note: high-risk systems only; applies from 2 Dec 2027 for Annex III and 2 Aug 2028 for Annex I under Reg. (EU) 2026/1744."),
    ("NIST AI RMF 1.0", "GOVERN"): ("Govern", "Policies and accountability for AI risk", ""),
    ("NIST AI RMF 1.0", "MAP"): ("Map", "Context and risk categorization for AI systems", ""),
    ("NIST AI RMF 1.0", "MEASURE"): ("Measure", "Assessment of AI trustworthiness characteristics", ""),
    ("NIST AI RMF 1.0", "MANAGE"): ("Manage", "Prioritize and respond to AI risks", ""),
}

_HEALTHCARE = re.compile(r"patient|clinical|fhir|hl7|(?<![a-z])(?:e?phi|icd|npi|mrn)(?![a-z])")
# Controls that ask for more than any source code shows, such as a second factor.
_NEVER_SUPPORTED = {("NIST SP 800-63B", "AAL2")}


def _healthcare_context(signals: ProjectSignals, entrypoints: Sequence[Entrypoint]) -> bool:
    blobs = " ".join(signals.tenancy_fields + signals.audit_logging + signals.identity_mechanisms).lower()
    blobs += " " + " ".join(f"{e.path} {e.file}" for e in entrypoints).lower()
    return bool(_HEALTHCARE.search(blobs))


def _privacy_context(signals: ProjectSignals, entrypoints: Sequence[Entrypoint]) -> bool:
    if _healthcare_context(signals, entrypoints):
        return True
    blobs = " ".join(signals.tenancy_fields).lower()
    return bool(signals.tenancy_fields) or any(
        k in blobs for k in ("email", "ssn", "pii", "gdpr", "consent", "personal")
    ) or any(e.kind in ("http", "server-action", "rpc") for e in entrypoints)


_TOPIC_SIGNAL = {
    "authentication": lambda s, e: bool(s.identity_mechanisms) or any(x.authn == "enforced" for x in e),
    "identity-assertion": lambda s, e: bool(s.identity_mechanisms),
    "session": lambda s, e: any("session" in m.lower() or "cookie" in m.lower() for m in s.identity_mechanisms) or bool(s.token_lifetimes),
    "credentials": lambda s, e: bool(s.identity_mechanisms),
    "account-lifecycle": lambda s, e: bool(s.revocation),
    "access-control": lambda s, e: bool(s.authz_mechanisms) or any(x.authz not in ("none", "unknown") for x in e),
    "privileged-access": lambda s, e: any("admin" in x.tags and x.authz in ("role", "permission", "resource") for x in e),
    "data-minimisation": lambda s, e: any(x.authz in ("resource", "scoped-query") for x in e),
    "integrity": lambda s, e: any(x.authz not in ("none", "unknown") for x in e),
    "external-boundary": lambda s, e: False,
    "transmission": lambda s, e: False,
    "logging": lambda s, e: bool(s.audit_logging),
    "secure-development": lambda s, e: s.negative_authz_tests > 0 or bool(s.policy_tests),
    "agent-identity": lambda s, e: bool(s.agent_identity) or s.token_exchange,
    "agent-oversight": lambda s, e: bool(s.approvals),
    "privacy": lambda s, e: _privacy_context(s, e) and (
        any(x.authz in ("resource", "scoped-query", "permission") for x in e) or bool(s.authz_mechanisms)
    ),
    "healthcare": lambda s, e: _healthcare_context(s, e) and (
        any(x.authz not in ("none", "unknown") for x in e) or bool(s.audit_logging)
    ),
}


def is_notice(f: Finding) -> bool:
    """A low-severity design observation (not a vulnerability): reported, but never a control gap."""
    return f.severity in ("low", "info") and f.kind != "vulnerability"


def assess(findings: Sequence[Finding], signals: ProjectSignals,
           entrypoints: Sequence[Entrypoint]) -> List[ControlAssessment]:
    open_by_topic: Dict[str, List[Finding]] = {}
    healthcare = _healthcare_context(signals, entrypoints)
    for f in findings:
        if f.status != "open":
            continue
        topics = list(f.topics)
        # Bridge technical topics into privacy/healthcare control relevance when context fits.
        if "data-minimisation" in topics or "access-control" in topics:
            topics.append("privacy")
        if healthcare and (
                "access-control" in f.topics or "data-minimisation" in f.topics or "logging" in f.topics
                or "authentication" in f.topics):
            topics.append("healthcare")
        for topic in topics:
            open_by_topic.setdefault(topic, []).append(f)

    # Always evaluate every control we know about so reports are complete.
    wanted: Set[Tuple[str, str]] = set(CONTROLS)
    for pairs in TOPIC_CONTROLS.values():
        wanted.update(pairs)

    topic_for_control: Dict[Tuple[str, str], List[str]] = {}
    for topic, pairs in TOPIC_CONTROLS.items():
        for pair in pairs:
            topic_for_control.setdefault(pair, []).append(topic)

    out: List[ControlAssessment] = []
    for key in sorted(wanted, key=lambda k: (k[0], k[1])):
        title, evidence_needed, scope_note = CONTROLS.get(key, (key[1], "Supporting technical evidence", ""))
        topics = topic_for_control.get(key, [])
        gap_findings: List[Finding] = []
        for t in topics:
            gap_findings.extend(open_by_topic.get(t, []))
        # de-dupe preserving order; a rule counts as a gap if any of its findings is more than a design notice
        rule_ids: List[str] = []
        notice_ids: List[str] = []
        for f in gap_findings:
            if is_notice(f):
                if f.rule_id not in notice_ids:
                    notice_ids.append(f.rule_id)
            elif f.rule_id not in rule_ids:
                rule_ids.append(f.rule_id)
        notice_ids = [r for r in notice_ids if r not in rule_ids]

        if rule_ids:
            status = STATUS_GAP
            rationale = (
                f"Open findings on related topics ({', '.join(topics[:4]) or 'mapped topics'}): "
                f"{', '.join(rule_ids[:8])}{'…' if len(rule_ids) > 8 else ''}. "
                "This is a code-level observation only; it does not determine overall control effectiveness."
            )
        else:
            supported_topics = [t for t in topics if key not in _NEVER_SUPPORTED
                                and _TOPIC_SIGNAL.get(t, lambda _s, _e: False)(signals, entrypoints)]
            if supported_topics:
                status = STATUS_SUPPORTED
                bits = []
                if signals.identity_mechanisms and any(t in supported_topics for t in ("authentication", "identity-assertion", "credentials")):
                    bits.append("identity mechanisms: " + ", ".join(signals.identity_mechanisms[:3]))
                if signals.authz_mechanisms and any(t in supported_topics for t in ("access-control", "privileged-access", "data-minimisation", "integrity")):
                    bits.append("authorization: " + "; ".join(signals.authz_mechanisms[:3]))
                if signals.revocation and "account-lifecycle" in supported_topics:
                    bits.append(f"session or token revocation at {len(signals.revocation)} site(s)")
                if signals.audit_logging and "logging" in supported_topics:
                    bits.append(f"audit logging at {len(signals.audit_logging)} site(s)")
                if signals.negative_authz_tests and "secure-development" in supported_topics:
                    bits.append(f"{signals.negative_authz_tests} negative authorization assertion(s)")
                if signals.approvals and "agent-oversight" in supported_topics:
                    bits.append(f"approvals on {len(signals.approvals)} tool(s)")
                if signals.agent_identity and "agent-identity" in supported_topics:
                    bits.append("agent/delegation identity markers observed")
                rationale = (
                    "Code-level evidence only: "
                    + ("; ".join(bits) if bits else f"positive signals for {', '.join(supported_topics)}")
                    + ". Repository analysis cannot establish operating effectiveness."
                )
            else:
                status = STATUS_UNVERIFIABLE
                rationale = (
                    "No open findings mapped to this control, and no supporting code-level signals were observed. "
                    "Absence of findings is not evidence the control is implemented."
                )

        if notice_ids:
            rationale += (f" Design notices to review (not counted as gaps): {', '.join(notice_ids[:6])}"
                          f"{'…' if len(notice_ids) > 6 else ''}.")

        # Scoped frameworks always keep their scope note; never upgrade HIPAA/PCI/AI Act to "supported"
        # without scope — keep status but attach note. If completely out of observed relevance and no
        # findings, still report status as-is with scope note (auditor decides applicability).
        out.append(ControlAssessment(
            framework=key[0],
            control=key[1],
            title=title,
            status=status,
            rationale=rationale,
            findings=rule_ids + notice_ids,
            evidence_needed=evidence_needed,
            scope_note=scope_note,
        ))
    return out
