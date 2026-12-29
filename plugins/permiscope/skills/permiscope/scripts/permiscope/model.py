"""Core data model shared by every stage of the scan pipeline."""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("high", "medium", "low")
KINDS = ("vulnerability", "architectural-risk", "agentic-risk", "hardening")
CATEGORIES = ("authentication", "authorization", "policy", "tokens", "agentic", "mcp", "lifecycle")
STATUSES = ("open", "suppressed", "baseline")
VERDICTS = ("confirmed", "likely", "dismissed", "intended", "needs-runtime")
AUTHN_STATES = ("enforced", "public", "none", "unknown")
AUTHZ_STATES = ("resource", "scoped-query", "permission", "role", "none", "unknown")


def severity_rank(sev: str) -> int:
    """Lower is more severe."""
    return SEVERITIES.index(sev) if sev in SEVERITIES else len(SEVERITIES)


def confidence_rank(conf: str) -> int:
    """Lower is more confident."""
    return CONFIDENCES.index(conf) if conf in CONFIDENCES else len(CONFIDENCES)


def _typed(cls: Any, data: Dict[str, Any]) -> Any:
    """``cls(**data)`` after checking the values: a saved scan may come from anywhere, and reports print its numbers."""
    for f in dataclasses.fields(cls):
        if f.name in data and not _fits(data[f.name], str(f.type)):
            raise TypeError(f"{cls.__name__}.{f.name} must be {f.type}, not {type(data[f.name]).__name__}")
    return cls(**data)


def _fits(value: Any, annotation: str) -> bool:
    outer, _, rest = annotation.partition("[")
    inner = rest[:-1]
    if outer == "Optional":
        return value is None or _fits(value, inner)
    if outer == "List":
        return isinstance(value, list) and all(_fits(v, inner) for v in value)
    if outer == "Dict":
        key, _, item = inner.partition(", ")
        return isinstance(value, dict) and all(_fits(k, key) and _fits(v, item) for k, v in value.items())
    expected = {"str": str, "int": int, "float": (int, float), "bool": bool}.get(outer)
    if expected is None:
        return True  # Any, or a nested model that was built, and so checked, first
    return isinstance(value, expected) and isinstance(value, bool) == (outer == "bool")


def _one_of(name: str, value: Any, allowed: Tuple[str, ...]) -> None:
    if value not in allowed:
        raise ValueError(f"{name} must be one of {', '.join(allowed)}, not {str(value)[:40]!r}")


def _share(name: str, value: Any) -> None:
    if value is not None and (not _fits(value, "float") or not 0 <= value <= 1):  # NaN fails the comparison too
        raise ValueError(f"{name} must be a number from 0 to 1, not {str(value)[:40]!r}")


class _Dict:
    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class Location(_Dict):
    path: str
    line: int
    end_line: Optional[int] = None
    snippet: str = ""


@dataclass
class DataOp(_Dict):
    line: int
    model: Optional[str]
    op: str
    text: str
    by_id: bool = False
    scoped: bool = False
    tenant_from_request: bool = False
    unbounded: bool = False
    raw_body: bool = False
    guarded: bool = False
    unguarded_mutation: bool = False
    # Filtered by a value named like the caller's (`ctx.orgId`, the `user` of a wrapped action) whose source is not in the scan.
    scope_unread: bool = False
    # An object named like a message (`QuoteRequest(**data)`) that nothing in the scan is seen to save.
    unsaved: bool = False
    # Set when the operation sits in a helper the handler calls, in another file than the entrypoint.
    file: Optional[str] = None


@dataclass
class Entrypoint(_Dict):
    id: str
    kind: str
    method: str
    path: str
    framework: str
    file: str
    line: int
    end_line: int
    handler: Optional[str] = None
    middleware: List[str] = field(default_factory=list)
    authn: str = "unknown"
    authn_evidence: List[str] = field(default_factory=list)
    authz: str = "unknown"
    authz_evidence: List[str] = field(default_factory=list)
    id_params: List[str] = field(default_factory=list)
    data_ops: List[DataOp] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    capabilities: List[str] = field(default_factory=list)
    approval: bool = False
    credentials: List[str] = field(default_factory=list)
    server: Optional[str] = None

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Entrypoint":
        d = dict(d)
        d["data_ops"] = [_typed(DataOp, op) for op in d.get("data_ops", [])]
        return _typed(cls, d)


@dataclass
class McpServer(_Dict):
    """An MCP server. ``auth``: enforced | none | unknown | not-applicable (stdio).
    ``origin_validation``: enabled | disabled | none | unknown | not-applicable. ``line`` points into ``file``;
    ``transport_line``, ``auth_line`` and ``bind_line`` point into ``transport_file`` (default ``file``)."""

    file: str
    line: int
    sdk: str
    name: Optional[str] = None
    transport: str = "unknown"
    transport_file: Optional[str] = None
    transport_line: Optional[int] = None
    auth: str = "unknown"
    auth_line: Optional[int] = None
    audience_validated: Optional[bool] = None
    bind_all_interfaces: bool = False
    bind_line: Optional[int] = None
    origin_validation: str = "unknown"
    evidence: List[str] = field(default_factory=list)
    tools: List[str] = field(default_factory=list)


@dataclass
class Library(_Dict):
    name: str
    ecosystem: str
    version: Optional[str]
    category: str
    label: str
    manifest: str
    locked: bool = False  # the version comes from a lockfile


@dataclass
class Inventory(_Dict):
    languages: Dict[str, int] = field(default_factory=dict)
    unsupported_languages: Dict[str, int] = field(default_factory=dict)
    libraries: List[Library] = field(default_factory=list)
    frameworks: List[str] = field(default_factory=list)
    manifests: List[str] = field(default_factory=list)

    def has(self, name: str) -> bool:
        return any(lib.name == name for lib in self.libraries)

    def library(self, name: str) -> Optional[Library]:
        for lib in self.libraries:
            if lib.name == name:
                return lib
        return None

    def by_category(self, category: str) -> List[Library]:
        return [lib for lib in self.libraries if lib.category == category]

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Inventory":
        d = dict(d)
        d["libraries"] = [_typed(Library, lib) for lib in d.get("libraries", [])]
        return _typed(cls, d)


@dataclass
class ProjectSignals(_Dict):
    identity_mechanisms: List[str] = field(default_factory=list)
    authz_mechanisms: List[str] = field(default_factory=list)
    rate_limiting: List[str] = field(default_factory=list)
    audit_logging: List[str] = field(default_factory=list)
    agent_identity: List[str] = field(default_factory=list)
    token_exchange: bool = False
    approvals: List[str] = field(default_factory=list)
    negative_authz_tests: int = 0
    policy_files: Dict[str, List[str]] = field(default_factory=dict)
    policy_tests: List[str] = field(default_factory=list)
    rls: List[str] = field(default_factory=list)
    role_literals: Dict[str, int] = field(default_factory=dict)
    tenancy_fields: List[str] = field(default_factory=list)
    token_lifetimes: List[str] = field(default_factory=list)
    revocation: List[str] = field(default_factory=list)
    agent_configs: List[str] = field(default_factory=list)
    app_profile: str = "unknown"
    app_profile_evidence: List[str] = field(default_factory=list)


@dataclass
class Finding(_Dict):
    rule_id: str
    title: str
    category: str
    kind: str
    severity: str
    confidence: str
    message: str
    location: Location
    evidence: List[str] = field(default_factory=list)
    assumptions: List[str] = field(default_factory=list)
    remediation: str = ""
    tests: List[str] = field(default_factory=list)
    standards: List[str] = field(default_factory=list)
    topics: List[str] = field(default_factory=list)
    agentic_impact: Optional[str] = None
    entrypoint: Optional[str] = None
    fingerprint: str = ""
    status: str = "open"
    suppression: Optional[str] = None
    # Calibrated probability that the finding is real (probability.py); None until scored.
    probability: Optional[float] = None
    # Screening signals: {"key", "effect": "against" | "intent", "detail"} (screening.py).
    screening: List[Dict[str, Any]] = field(default_factory=list)
    # A reviewer's verdict: {"verdict", "probability", "combined", "note", "reviewer"} (verdicts.py).
    review: Optional[Dict[str, Any]] = None

    def sort_key(self):
        p = self.review.get("combined") if self.review else None
        p = self.probability if p is None else p
        return (
            0 if self.status == "open" else 1,
            severity_rank(self.severity),
            -(p if p is not None else 0.5),
            confidence_rank(self.confidence),
            self.location.path,
            self.location.line,
            self.rule_id,
        )

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Finding":
        d = dict(d)
        d["location"] = _typed(Location, d["location"])
        finding = _typed(cls, d)
        for name, allowed in (("severity", SEVERITIES), ("confidence", CONFIDENCES), ("kind", KINDS),
                              ("category", CATEGORIES), ("status", STATUSES)):
            _one_of(f"Finding.{name}", getattr(finding, name), allowed)
        _share("Finding.probability", finding.probability)
        for signal in finding.screening:
            # `files` (screening.py's denial-tests signal) lists the test files it saw; every other value is a string.
            files = signal.get("files", [])
            if not (all(isinstance(v, str) for k, v in signal.items() if k != "files")
                    and isinstance(files, list) and all(isinstance(v, str) for v in files)):
                raise TypeError("the values in Finding.screening must be strings, and its files a list of strings")
        if finding.review is not None:
            review = finding.review
            _one_of("Finding.review.verdict", review.get("verdict"), VERDICTS)
            for name in ("probability", "combined"):
                _share(f"Finding.review.{name}", review.get(name))
            if not all(isinstance(review.get(name, ""), str) for name in ("note", "reviewer")):
                raise TypeError("Finding.review.note and Finding.review.reviewer must be strings")
        return finding


@dataclass
class Coverage(_Dict):
    files_seen: int = 0
    files_analyzed: int = 0
    skipped: Dict[str, int] = field(default_factory=dict)
    by_language: Dict[str, int] = field(default_factory=dict)
    unsupported: Dict[str, int] = field(default_factory=dict)
    parse_errors: List[str] = field(default_factory=list)
    rule_errors: List[str] = field(default_factory=list)
    entrypoints_total: int = 0
    authn_unknown: int = 0
    authz_unknown: int = 0
    routes_unread: int = 0  # registrations that were seen and whose endpoint is missing
    suppressed: Dict[str, int] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)


@dataclass
class GraphNode(_Dict):
    id: str
    type: str
    label: str
    provenance: str = "observed"


@dataclass
class GraphEdge(_Dict):
    source: str
    target: str
    type: str
    provenance: str = "observed"


@dataclass
class AccessGraph(_Dict):
    nodes: List[GraphNode] = field(default_factory=list)
    edges: List[GraphEdge] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "AccessGraph":
        return cls(
            nodes=[_typed(GraphNode, n) for n in d.get("nodes", [])],
            edges=[_typed(GraphEdge, e) for e in d.get("edges", [])],
        )


@dataclass
class ControlAssessment(_Dict):
    framework: str
    control: str
    title: str
    status: str
    rationale: str
    findings: List[str] = field(default_factory=list)
    evidence_needed: str = ""
    scope_note: str = ""


@dataclass
class PostureItem(_Dict):
    area: str
    rating: str
    rationale: str


@dataclass
class DeltaRow(_Dict):
    control: str
    current: str
    agentic_exposure: str
    recommendation: str
    evidence: List[str] = field(default_factory=list)


SCHEMA_VERSION = "1.0"


@dataclass
class ScanResult(_Dict):
    tool: Dict[str, str]
    root: str
    scanned_at: str
    inventory: Inventory = field(default_factory=Inventory)
    entrypoints: List[Entrypoint] = field(default_factory=list)
    mcp_servers: List[McpServer] = field(default_factory=list)
    signals: ProjectSignals = field(default_factory=ProjectSignals)
    findings: List[Finding] = field(default_factory=list)
    coverage: Coverage = field(default_factory=Coverage)
    graph: AccessGraph = field(default_factory=AccessGraph)
    compliance: List[ControlAssessment] = field(default_factory=list)
    posture: List[PostureItem] = field(default_factory=list)
    agentic_delta: List[DeltaRow] = field(default_factory=list)
    # The probability model behind Finding.probability: {"cutoff", "fitted"} (probability.py).
    calibration: Dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    def open_findings(self) -> List[Finding]:
        return [f for f in self.findings if f.status == "open"]

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ScanResult":
        return _typed(cls, {
            "tool": d["tool"],
            "root": d["root"],
            "scanned_at": d["scanned_at"],
            "inventory": Inventory.from_dict(d.get("inventory", {})),
            "entrypoints": [Entrypoint.from_dict(e) for e in d.get("entrypoints", [])],
            "mcp_servers": [_typed(McpServer, m) for m in d.get("mcp_servers", [])],
            "signals": _typed(ProjectSignals, d.get("signals", {})),
            "findings": [Finding.from_dict(f) for f in d.get("findings", [])],
            "coverage": _typed(Coverage, d.get("coverage", {})),
            "graph": AccessGraph.from_dict(d.get("graph", {})),
            "compliance": [_typed(ControlAssessment, c) for c in d.get("compliance", [])],
            "posture": [_typed(PostureItem, p) for p in d.get("posture", [])],
            "agentic_delta": [_typed(DeltaRow, r) for r in d.get("agentic_delta", [])],
            "calibration": dict(d.get("calibration") or {}),
            "schema_version": d.get("schema_version", SCHEMA_VERSION),
        })
