"""Catalog of standard references cited by rules (CWE, OWASP ASVS/API/LLM/Agentic, RFCs, MCP spec, CVEs).

Rules cite compact refs such as ``"asvs:8.2.2"``; reporters turn them into labels and links. A ref names the
requirement a finding relates to. It is not a claim that the code passes or fails that standard as a whole.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List

from . import catalog


@dataclass(frozen=True)
class StandardRef:
    framework: str
    id: str
    title: str
    url: str


_CWE = {
    "78": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    "94": "Improper Control of Generation of Code ('Code Injection')",
    "201": "Insertion of Sensitive Information Into Sent Data",
    "208": "Observable Timing Discrepancy",
    "269": "Improper Privilege Management",
    "290": "Authentication Bypass by Spoofing",
    "294": "Authentication Bypass by Capture-replay",
    "295": "Improper Certificate Validation",
    "306": "Missing Authentication for Critical Function",
    "307": "Improper Restriction of Excessive Authentication Attempts",
    "346": "Origin Validation Error",
    "347": "Improper Verification of Cryptographic Signature",
    "352": "Cross-Site Request Forgery (CSRF)",
    "384": "Session Fixation",
    "441": "Unintended Proxy or Intermediary ('Confused Deputy')",
    "522": "Insufficiently Protected Credentials",
    "613": "Insufficient Session Expiration",
    "614": "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
    "636": "Not Failing Securely ('Failing Open')",
    "639": "Authorization Bypass Through User-Controlled Key",
    "770": "Allocation of Resources Without Limits or Throttling",
    "798": "Use of Hard-coded Credentials",
    "807": "Reliance on Untrusted Inputs in a Security Decision",
    "862": "Missing Authorization",
    "863": "Incorrect Authorization",
    "915": "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
    "916": "Use of Password Hash With Insufficient Computational Effort",
    "942": "Permissive Cross-domain Policy with Untrusted Domains",
    "1004": "Sensitive Cookie Without 'HttpOnly' Flag",
    "1275": "Sensitive Cookie with Improper SameSite Attribute",
}

_ASVS_CHAPTERS = {
    "1": "Encoding and Sanitization", "2": "Validation and Business Logic", "3": "Web Frontend Security",
    "4": "API and Web Service", "5": "File Handling", "6": "Authentication", "7": "Session Management",
    "8": "Authorization", "9": "Self-contained Tokens", "10": "OAuth and OIDC", "11": "Cryptography",
    "12": "Secure Communication", "13": "Configuration", "14": "Data Protection", "15": "Secure Coding and Architecture",
    "16": "Security Logging and Error Handling", "17": "WebRTC",
}
_ASVS_REFS = (
    "3.3.1", "3.3.4", "3.5.1", "V3.5", "6.3.1", "7.2.4", "7.3.1", "7.3.2", "7.4.1", "7.4.2", "8.1.1", "8.2.1", "8.2.2",
    "8.2.3", "8.3.1", "8.3.2", "8.3.3", "8.4.1", "9.1.1", "9.1.2", "9.2.1", "9.2.3", "10.2.1", "10.2.3", "10.3.1",
    "10.4.4", "10.4.5", "10.4.8", "11.4.2", "V13", "15.3.1", "15.3.3", "16.3.1", "16.3.2", "V16.5",
)
_ASVS_URL = "https://owasp.org/www-project-application-security-verification-standard/"

_API = {
    "API1": "Broken Object Level Authorization",
    "API2": "Broken Authentication",
    "API3": "Broken Object Property Level Authorization",
    "API4": "Unrestricted Resource Consumption",
    "API5": "Broken Function Level Authorization",
    "API8": "Security Misconfiguration",
}
_LLM = {"LLM01": "Prompt Injection", "LLM06": "Excessive Agency", "LLM10": "Unbounded Consumption"}
_ASI = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse and Exploitation",
    "ASI03": "Identity and Privilege Abuse",
    "ASI05": "Unexpected Code Execution",
    "ASI10": "Rogue Agents",
}
_RFC = {
    "8725#3.1": ("JSON Web Token Best Current Practices: Perform Algorithm Verification", "https://www.rfc-editor.org/rfc/rfc8725#section-3.1"),
    "8725#3.3": ("JSON Web Token Best Current Practices: Validate All Cryptographic Operations", "https://www.rfc-editor.org/rfc/rfc8725#section-3.3"),
    "8725#3.9": ("JSON Web Token Best Current Practices: Use and Validate Audience", "https://www.rfc-editor.org/rfc/rfc8725#section-3.9"),
    "9700#2.1.1": ("Best Current Practice for OAuth 2.0 Security: Authorization Code Grant", "https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1"),
    "9700#2.3": ("Best Current Practice for OAuth 2.0 Security: Access Token Privilege Restriction", "https://www.rfc-editor.org/rfc/rfc9700#section-2.3"),
    "9700#4.14": ("Best Current Practice for OAuth 2.0 Security: Refresh Token Protection", "https://www.rfc-editor.org/rfc/rfc9700#section-4.14"),
    "9068#2.2.3.1": ("JWT Profile for OAuth 2.0 Access Tokens: Claims for Authorization Outside of Delegation Scenarios", "https://www.rfc-editor.org/rfc/rfc9068#section-2.2.3.1"),
    "9068#6": ("JWT Profile for OAuth 2.0 Access Tokens: Privacy Considerations", "https://www.rfc-editor.org/rfc/rfc9068#section-6"),
    "8693": ("OAuth 2.0 Token Exchange", "https://www.rfc-editor.org/rfc/rfc8693"),
    "8707": ("Resource Indicators for OAuth 2.0", "https://www.rfc-editor.org/rfc/rfc8707"),
}
_MCP_AUTH = "https://modelcontextprotocol.io/specification/latest/basic/authorization"
_MCP_PRACTICES = "https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices.md"
_MCP = {
    "authorization": ("Authorization", _MCP_AUTH),
    "audience": ("Authorization: token audience binding and validation", _MCP_AUTH),
    "token-passthrough": ("Security best practices: token passthrough", _MCP_PRACTICES),
    "scope-minimization": ("Security best practices: scope minimization", _MCP_PRACTICES),
    "origin-validation": ("Transports: validate the Origin header", "https://modelcontextprotocol.io/specification/latest/basic/transports"),
}


def _build() -> Dict[str, StandardRef]:
    refs: Dict[str, StandardRef] = {}
    for n, title in _CWE.items():
        refs[f"cwe:{n}"] = StandardRef("CWE", f"CWE-{n}", title, f"https://cwe.mitre.org/data/definitions/{n}.html")
    for r in _ASVS_REFS:
        chapter = r.lstrip("V").split(".")[0]
        refs[f"asvs:{r}"] = StandardRef("OWASP ASVS 5.0.0", f"v5.0.0-{r}", f"V{chapter} {_ASVS_CHAPTERS[chapter]}", _ASVS_URL)
    for k, title in _API.items():
        refs[f"api:{k}"] = StandardRef("OWASP API Security Top 10 2023", f"{k}:2023", title,
                                       "https://owasp.org/API-Security/editions/2023/en/0x11-t10/")
    for k, title in _LLM.items():
        refs[f"llm:{k}"] = StandardRef("OWASP Top 10 for LLM Applications 2025", f"{k}:2025", title, "https://genai.owasp.org/llm-top-10/")
    for k, title in _ASI.items():
        refs[f"asi:{k}"] = StandardRef("OWASP Top 10 for Agentic Applications 2026", f"{k}:2026", title,
                                       "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/")
    for k, (title, url) in _RFC.items():
        num, _, sec = k.partition("#")
        refs[f"rfc:{k}"] = StandardRef("IETF RFC", f"RFC {num}" + (f" §{sec}" if sec else ""), title, url)
    for k, (title, url) in _MCP.items():
        refs[f"mcp:{k}"] = StandardRef("Model Context Protocol", f"MCP {k}", title, url)
    for adv in catalog.ADVISORIES:
        for cve in adv.ids:
            refs.setdefault(f"cve:{cve}", StandardRef("CVE", cve, f"{adv.package}: {adv.summary}",
                                                      f"https://nvd.nist.gov/vuln/detail/{cve}"))
    return refs


REFS: Dict[str, StandardRef] = _build()


def label(ref: str) -> str:
    """Short human label: ``"asvs:8.2.2"`` -> ``"OWASP ASVS v5.0.0-8.2.2"``."""
    std = REFS.get(ref)
    if std is None:
        return ref
    kind = ref.split(":", 1)[0]
    if kind == "asvs":
        return f"OWASP ASVS {std.id}"
    if kind in ("api", "llm", "asi"):
        return f"OWASP {std.id}"
    if kind == "mcp":
        return f"MCP spec: {std.title}"
    return std.id


def labels(refs: Iterable[str]) -> List[str]:
    return [label(r) for r in refs]


def url(ref: str) -> str:
    std = REFS.get(ref)
    return std.url if std else ""
