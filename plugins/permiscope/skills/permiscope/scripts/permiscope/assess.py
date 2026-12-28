"""Project-level signals and the agentic migration delta.

Signals are repository-wide facts (rate limiting, audit logging, policy files, row-level security, negative
authorization tests, ...) that rules, the posture assessment, and the delta read. List signals hold short evidence
strings (a library name or ``path:line``) so reports can cite where each one came from.
"""

from __future__ import annotations

import ast
import re
from collections import Counter
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from . import lexer, probability
from .config import Config
from .extract_py import parse_source
from .files import FileSet, guard, is_test_path, language_of
from .model import (
    Coverage,
    DeltaRow,
    Entrypoint,
    Finding,
    Inventory,
    McpServer,
    PostureItem,
    ProjectSignals,
)
from .signals import PRIVILEGED_CREDENTIAL, ROLE_COMPARISONS, ROLE_GATES

_MAX = 10  # evidence entries kept per list signal
_CODE = {"javascript", "typescript", "python"}
_IDENTITY_CATEGORIES = ("authn", "oauth-oidc", "jwt", "session")
_TOOL_KINDS = ("mcp-tool", "agent-tool")
_REQUEST_KINDS = ("http", "server-action", "rpc")
_HIGH_IMPACT = {"destructive", "payments", "writes-data", "external-communication", "code-execution"}

_RATE_LIMIT_CODE = re.compile(
    r"\brateLimit\s*\(|\bRateLimiter\w*\s*\(|\bThrottlerModule\b|@Throttle\s*\(|\bRatelimit\s*\(|\blimiter\s*\.\s*limit\s*\("
    r"|\bLimiter\s*\(\s*(?:key_func|get_remote_address)|DEFAULT_THROTTLE_CLASSES|\bthrottle_classes\b|@ratelimit\b"
)
_AUDIT = re.compile(r"(?i)\b\w*audit\w*\b\s*(?:\.\s*\w+\s*)?\(|\bAudit\w*\.objects\.create\s*\(")
_AGENT_IDENTITY = re.compile(
    r"\bagent_?[iI]d\b|\bon_?[bB]ehalf_?[oO]f\b|\bmay_act\b|['\"]act['\"]\s*:|spiffe://|\bactor_?[tT]oken\b"
    r"|\bdelegat(?:ion|ed)_?(?:[tT]oken|[gG]rant|[sS]cope|[cC]redential)s?\b"
)
_TOKEN_EXCHANGE = re.compile(r"urn:ietf:params:oauth:grant-type:token-exchange|\btoken_?exchange\b|\btokenExchange\b", re.I)
_NEGATIVE_TEST = re.compile(
    r"(?i)(?:\bassert\w*|\bexpect\w*|\.to\w*|status_?code|\.status)\b[^\n]*?(?:\b40[13]\b|\bforbidden\b|\bunauthori[sz]ed\b)"
    r"|\braises\s*\(\s*[\w.]*(?:PermissionDenied|Forbidden|Unauthori[sz]ed|NotAuthenticated)"
)
_RLS = re.compile(r"(?i)\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b|\bCREATE\s+POLICY\b")
_TENANCY = re.compile(r"(?i)^(?:org|organi[sz]ation|tenant|workspace|team|account|company)(?:_?id)?$")
_TOKEN_LIFETIME = re.compile(
    r"\bexpiresIn\s*:\s*(?:['\"][^'\"\n]+['\"]|[\w.* ]+)|\bsetExpirationTime\s*\(\s*['\"][^'\"]+['\"]"
    r"|\bexpires_delta\s*=\s*[^,)\n]+\)?|['\"]?(?:ACCESS|REFRESH)_TOKEN_LIFETIME['\"]?\s*[:=]\s*[^,\n]+"
    r"|\b[A-Z_]*TOKEN_EXPIRE\w*\s*[:=]\s*[^\n#]+|\b(?:SESSION_COOKIE_AGE|PERMANENT_SESSION_LIFETIME)\s*=\s*[^\n#]+"
)
_REVOCATION = re.compile(
    r"(?i)\brevoke\w*\s*\(|\btoken_?version\b|\b(?:deny|block|black)_?list\w*\b(?!['\"]?\s*[:=]\s*(?:False|false|0)\b)"
    r"|\bintrospect\w*\s*\(|/introspect\b"
    r"|\bsession\w*\s*\.\s*(?:destroy|invalidate)\s*\(|\binvalidate_?sessions?\b|\btoken_blacklist\b|\bOutstandingToken\b"
)
_POLICY_KINDS = {".rego": "rego", ".cedar": "cedar", ".fga": "openfga"}
_TENANCY_PY_BASES = re.compile(r"Base|Model|SQLModel|DeclarativeBase")


_CLI_IMPORT = re.compile(
    r"(?m)^[ \t]*(?:from|import)[ \t]+(?:argparse|click|typer|fire)\b(?![^\n]*['\"])"
    r"|(?:\bfrom|\bimport|\brequire[ \t]*\()[ \t]*['\"](?:commander|yargs|@oclif/core|cac|minimist|meow|inquirer|@inquirer/prompts|prompts|@clack/prompts)['\"/]"
)
_CLI_MANIFEST_BIN = re.compile(r'"bin"\s*:|\[project\.scripts\]|\[tool\.poetry\.scripts\]|\bconsole_scripts\b')


def _classify_app_profile(
    files: FileSet,
    inventory: Inventory,
    entrypoints: Sequence[Entrypoint],
    mcp_servers: Sequence[McpServer],
    signals: ProjectSignals,
    stripped: Dict[str, str],
) -> Tuple[str, List[str]]:
    """Classify the repository's deployment profile so screening can distinguish single-user local tools from services."""
    req_eps = [e for e in entrypoints if e.kind in _REQUEST_KINDS]
    has_enforced_authn = any(e.authn == "enforced" for e in req_eps)
    has_remote_mcp = any(s.bind_all_interfaces or s.auth == "enforced" or s.transport in ("streamable-http", "sse") for s in mcp_servers)

    if signals.tenancy_fields or signals.rls or signals.policy_files or signals.role_literals or signals.authz_mechanisms:
        ev = []
        if signals.tenancy_fields:
            ev.append(f"tenancy fields ({len(signals.tenancy_fields)})")
        if signals.rls:
            ev.append("row-level security")
        if signals.policy_files:
            ev.append("policy files")
        if signals.role_literals:
            ev.append(f"roles ({len(signals.role_literals)})")
        if signals.authz_mechanisms:
            ev.append("authz mechanisms")
        return "multi-tenant-service", ev

    if signals.identity_mechanisms or has_enforced_authn or has_remote_mcp or len(req_eps) >= 3:
        ev = []
        if signals.identity_mechanisms:
            ev.append(f"identity libraries ({', '.join(signals.identity_mechanisms[:3])})")
        if has_enforced_authn:
            ev.append("enforced route authentication")
        if has_remote_mcp:
            ev.append("MCP server that is reached over HTTP or authenticates its callers")
        if len(req_eps) >= 3:
            ev.append(f"{len(req_eps)} HTTP/RPC entrypoints")
        return "web-service", ev

    if req_eps or inventory.frameworks:
        return "unknown", []  # a service, however small, or one whose routes the scan can't read
    if mcp_servers and all(s.transport == "stdio" for s in mcp_servers):
        return "single-user-mcp", [f"{len(mcp_servers)} MCP server(s), all over stdio, and no route, identity library, or tenant field"]
    if mcp_servers:
        return "unknown", []

    manifest_bin = any(
        _CLI_MANIFEST_BIN.search(files.text(p)[:8000])
        for p in files.paths()
        if p.rsplit("/", 1)[-1] in ("package.json", "pyproject.toml", "setup.py", "setup.cfg")
    )
    ev = ["command declared in a manifest"] if manifest_bin else []
    if any(_CLI_IMPORT.search(t) for t in stripped.values()):
        ev.append("imports a command-line library")
    return ("local-cli", [*ev, "no route and no MCP server"]) if ev else ("unknown", [])


def collect_signals(files: FileSet, inventory: Inventory, entrypoints: Sequence[Entrypoint],
                    config: Optional[Config] = None, errors: Optional[List[str]] = None,
                    mcp_servers: Sequence[McpServer] = ()) -> ProjectSignals:
    errors = [] if errors is None else errors
    s = ProjectSignals()
    s.identity_mechanisms = _labels(lib for c in _IDENTITY_CATEGORIES for lib in inventory.by_category(c))
    s.rate_limiting = [lib.name for lib in inventory.by_category("rate-limit")]
    s.approvals = [f"{e.id} ({e.file}:{e.line})" for e in entrypoints if e.kind in _TOOL_KINDS and e.approval][:_MAX]

    code_paths = [p for p in files.paths(_CODE) if not is_test_path(p)]
    stripped: Dict[str, str] = {p: _strip(p, files.text(p)) for p in code_paths}

    _grep_into(s.rate_limiting, stripped, _RATE_LIMIT_CODE, lambda p, n, m: f"{p}:{n}")
    _grep_into(s.audit_logging, stripped, _AUDIT, lambda p, n, m: f"{p}:{n}")
    _grep_into(s.agent_identity, stripped, _AGENT_IDENTITY, lambda p, n, m: f"{p}:{n}")
    _grep_into(s.token_lifetimes, stripped, _TOKEN_LIFETIME, lambda p, n, m: f"{p}:{n}: `{m.group(0).strip()[:60]}`")
    _grep_into(s.revocation, stripped, _REVOCATION, lambda p, n, m: f"{p}:{n}")
    s.token_exchange = any(_TOKEN_EXCHANGE.search(t) for t in stripped.values())

    roles: Counter = Counter()
    for path, code in stripped.items():
        sites = {}
        for pattern in ROLE_COMPARISONS + (ROLE_GATES,):
            for m in pattern.finditer(code):
                sites.setdefault(m.start(), m.group(1))
        roles.update(sites.values())
    s.role_literals = dict(roles.most_common())

    for path in files.paths():
        name = path.rsplit("/", 1)[-1]
        lower = name.lower()
        ext = "." + lower.rsplit(".", 1)[-1] if "." in lower else ""
        if lower.endswith("_test.rego") or lower.endswith((".fga.yaml", ".fga.yml")) or (
                lower.endswith(".json") and "cedar" in path.lower() and "test" in lower):
            s.policy_tests.append(path)
        elif ext in _POLICY_KINDS:
            s.policy_files.setdefault(_POLICY_KINDS[ext], []).append(path)
        elif lower.endswith(".conf") and "[request_definition]" in files.text(path):
            s.policy_files.setdefault("casbin", []).append(path)
        lang = language_of(path)
        if lang in ("sql", "prisma") or (lang in _CODE and "migration" in path.lower()):
            _grep_into(s.rls, {path: files.text(path)}, _RLS, lambda p, n, m: f"{p}:{n}")
        if lang == "prisma":
            s.tenancy_fields += _prisma_tenancy(files.text(path))
        elif lang == "python" and path in stripped and re.search(r"\b(?:Column|mapped_column|models\.|Field)\b", stripped[path]):
            with guard(errors, path, "tenancy detection"):
                s.tenancy_fields += _python_tenancy(files.text(path))
    s.tenancy_fields = list(dict.fromkeys(s.tenancy_fields))[:_MAX * 3]

    for path in files.paths(_CODE):
        if is_test_path(path):
            s.negative_authz_tests += len(_NEGATIVE_TEST.findall(_strip(path, files.text(path))))

    s.authz_mechanisms = _authz_mechanisms(inventory, s, entrypoints)
    s.app_profile, s.app_profile_evidence = _classify_app_profile(files, inventory, entrypoints, mcp_servers, s, stripped)
    return s


def _labels(libs: Iterable) -> List[str]:
    return list(dict.fromkeys(lib.label if lib.label.lower() == lib.name.lower() else f"{lib.label} ({lib.name})"
                              for lib in libs))


def _strip(path: str, text: str) -> str:
    lang = language_of(path)
    if lang in ("javascript", "typescript"):
        return lexer.strip_comments_js(text)
    if lang == "python":
        return lexer.strip_comments_py(text)
    return text


def _grep_into(out: List[str], texts: Dict[str, str], pattern: "re.Pattern[str]",
               fmt: Callable[[str, int, "re.Match[str]"], str]) -> None:
    for path, text in texts.items():
        if len(out) >= _MAX:
            return
        index: Optional[lexer.LineIndex] = None
        for m in pattern.finditer(text):
            if index is None:
                index = lexer.LineIndex(text)
            item = fmt(path, index.line_of(m.start()), m)
            if item not in out:
                out.append(item)
            if len(out) >= _MAX:
                return


def _prisma_tenancy(text: str) -> List[str]:
    out = []
    for m in re.finditer(r"^\s*model\s+(\w+)\s*\{((?:(?!^\s*model\s).)*?)^\s*\}", text, re.S | re.M):
        for fm in re.finditer(r"^\s*(\w+)\s+\w+", m.group(2), re.M):
            if _TENANCY.match(fm.group(1)) and re.search(r"[iI]d$", fm.group(1)):
                out.append(f"{m.group(1)}.{fm.group(1)}")
    return out


def _python_tenancy(text: str) -> List[str]:
    try:
        tree = parse_source(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []  # extract_py has recorded the parse error
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        bases = " ".join(ast.unparse(b) for b in node.bases)
        if not _TENANCY_PY_BASES.search(bases):
            continue
        for stmt in node.body:
            target = stmt.targets[0] if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 else (
                stmt.target if isinstance(stmt, ast.AnnAssign) else None)
            value = getattr(stmt, "value", None)
            if not (isinstance(target, ast.Name) and _TENANCY.match(target.id) and isinstance(value, ast.Call)):
                continue
            fn = value.func
            if (fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")) in ("relationship", "backref"):
                continue
            out.append(f"{node.name}.{target.id}")
    return out


def _authz_mechanisms(inventory: Inventory, s: ProjectSignals, entrypoints: Sequence[Entrypoint]) -> List[str]:
    out = _labels(inventory.by_category("authz"))
    names = {"rego": "OPA/Rego policies", "cedar": "Cedar policies", "openfga": "OpenFGA model", "casbin": "Casbin model"}
    out += [names[k] for k in sorted(s.policy_files)]
    if s.rls:
        out.append("database row-level security")
    counts = Counter(e.authz for e in entrypoints if e.kind in _REQUEST_KINDS + _TOOL_KINDS)
    for level, label in (("resource", "resource-level checks"), ("scoped-query", "caller-scoped queries"),
                         ("permission", "permission checks"), ("role", "role checks")):
        if counts.get(level):
            out.append(f"{label} on {counts[level]} entrypoint{'s' if counts[level] != 1 else ''}")
    return out


# ---------------------------------------------------------------------------
# Agentic migration delta
# ---------------------------------------------------------------------------

NOT_OBSERVED = "Not observed"

_ROWS = [
    ("Authentication",
     "Agents may reuse a person's session or a shared API key, so agent actions look like the user's own.",
     "Give each agent its own verifiable identity (an OAuth client or workload identity) and bind every agent call to "
     "the user it acts for."),
    ("Authorization",
     "Tool chains can combine individually allowed calls into actions the task never needed; coarse roles hand the "
     "agent everything the user can do.",
     "Evaluate contextual, resource-level permissions on every call for the user, the agent, and the task together, "
     "not static roles alone."),
    ("Credentials",
     "Long-running agents hold credentials for hours, and shared platform keys turn any prompt injection into "
     "platform-wide access.",
     "Use short-lived, audience-bound, least-privilege tokens per task, and keep platform secrets out of tools."),
    ("Delegation",
     "Without explicit delegation, downstream services cannot tell that an agent acts for a user, or limit what it "
     "may do on that user's behalf.",
     "Use OAuth 2.0 Token Exchange (RFC 8693) with an `act` claim, and carry user, agent and task identity on every "
     "downstream call."),
    ("Auditing",
     "Autonomous multi-step execution is hard to reconstruct when logs record only a user and an endpoint.",
     "Log user, agent, tool, resource, decision and task ID for every tool call and authorization decision."),
    ("Rate limits",
     "Agents issue automated bulk calls at machine speed; limits sized for people do not slow them down.",
     "Add per-agent and per-task budgets, server-side page-size limits, and quotas on high-impact tools."),
    ("Approvals",
     "Sensitive actions that people used to click through can now run without a human in the loop.",
     "Require explicit, server-enforced step-up approval for destructive, payment, and outbound tools."),
    ("Revocation",
     "A misbehaving agent has to be stoppable mid-task, but long-lived tokens keep working after access is withdrawn.",
     "Combine short token lifetimes with server-side revocation (token versioning, session store, or introspection) "
     "for agent credentials."),
    ("Tool exposure",
     "Every exposed tool is an entrypoint the model can be talked into calling.",
     "Expose only the tools a task needs, check a scope or permission per tool, authenticate remote MCP servers, and "
     "validate token audience."),
]


def _places(items: Sequence[str]) -> str:
    n = len(items)
    return f"{n}{'+' if n >= _MAX else ''} place{'s' if n != 1 else ''}"


def _plural(n: int, word: str, plural: Optional[str] = None) -> str:
    return f"{n} {word if n == 1 else (plural or word + 's')}"


def agentic_delta(*, signals: ProjectSignals, inventory: Inventory, entrypoints: Sequence[Entrypoint],
                  mcp_servers: Sequence[McpServer], findings: Sequence[Finding]) -> List[DeltaRow]:
    tools = [e for e in entrypoints if e.kind in _TOOL_KINDS]
    requests = [e for e in entrypoints if e.kind in _REQUEST_KINDS]
    by_rule: Dict[str, List[Finding]] = {}
    for f in findings:
        if f.status == "open":
            by_rule.setdefault(f.rule_id, []).append(f)

    def cites(*rule_ids: str) -> List[str]:
        return [f"{f.rule_id} {f.location.path}:{f.location.line}" for r in rule_ids for f in by_rule.get(r, [])][:_MAX]

    current: Dict[str, List[str]] = {name: [] for name, _, _ in _ROWS}
    evidence: Dict[str, List[str]] = {name: [] for name, _, _ in _ROWS}

    if signals.identity_mechanisms:
        current["Authentication"].append(", ".join(signals.identity_mechanisms[:4]))
    if requests:
        enforced = sum(1 for e in requests if e.authn == "enforced")
        current["Authentication"].append(f"{enforced} of {_plural(len(requests), 'endpoint')} require authentication")
    http = [m for m in mcp_servers if m.transport in ("streamable-http", "sse", "http")]
    if http:
        authed = sum(1 for m in http if m.auth == "enforced")
        current["Authentication"].append(f"{authed} of {_plural(len(http), 'HTTP MCP server')} require a token")
    evidence["Authentication"] = cites("PSC-AUTHN-011", "PSC-MCP-001")

    if signals.authz_mechanisms:
        current["Authorization"].append("; ".join(signals.authz_mechanisms[:5]))
    evidence["Authorization"] = cites("PSC-AUTHZ-001", "PSC-AUTHZ-007", "PSC-AGENT-004", "PSC-POLICY-001",
                                      "PSC-POLICY-006", "PSC-TOKEN-001")

    shared = sorted({c for t in tools for c in t.credentials if PRIVILEGED_CREDENTIAL.search(c)})
    if shared:
        current["Credentials"].append(f"tools use shared platform credentials ({', '.join(shared[:4])})")
    if signals.token_lifetimes:
        current["Credentials"].append("token lifetimes: " + ", ".join(t.split(": ", 1)[-1] for t in signals.token_lifetimes[:3]))
    evidence["Credentials"] = cites("PSC-AGENT-002", "PSC-AUTHN-016", "PSC-TOKEN-002", "PSC-TOKEN-009") or \
        signals.token_lifetimes[:_MAX]

    if signals.token_exchange:
        current["Delegation"].append("OAuth token exchange (RFC 8693) in use")
    if signals.agent_identity:
        current["Delegation"].append(f"agent or on-behalf-of identifiers in {_places(signals.agent_identity)}")
    evidence["Delegation"] = cites("PSC-MCP-002") or signals.agent_identity[:_MAX]

    if signals.audit_logging:
        current["Auditing"].append(f"audit logging calls in {_places(signals.audit_logging)}")
        evidence["Auditing"] = signals.audit_logging[:_MAX]

    libraries = [r for r in signals.rate_limiting if ":" not in r]
    if libraries:
        current["Rate limits"].append(", ".join(libraries[:3]))
    elif signals.rate_limiting:
        current["Rate limits"].append(f"rate limiting configured in {_places(signals.rate_limiting)}")
    unbounded = sum(1 for e in entrypoints for op in e.data_ops if op.op == "list" and op.unbounded)
    if unbounded:
        current["Rate limits"].append(f"{_plural(unbounded, 'list query', 'list queries')} without a page-size limit")
    evidence["Rate limits"] = signals.rate_limiting[:_MAX] + cites("PSC-AGENT-007", "PSC-AUTHN-017")

    impactful = [t for t in tools if set(t.capabilities) & _HIGH_IMPACT]
    if impactful:
        approved = sum(1 for t in impactful if t.approval)
        current["Approvals"].append(f"{approved} of {_plural(len(impactful), 'high-impact tool')} require human approval")
    elif signals.approvals:
        current["Approvals"].append(f"approval configured on {_plural(len(signals.approvals), 'tool')}")
    if signals.agent_configs:
        current["Approvals"].append("coding-agent configs: " + "; ".join(signals.agent_configs[:3]))
    evidence["Approvals"] = (cites("PSC-AGENT-001", "PSC-AGENT-006") or signals.approvals[:_MAX]) + signals.agent_configs[:_MAX]
    evidence["Approvals"] = evidence["Approvals"][:_MAX]

    if signals.revocation:
        current["Revocation"].append(f"revocation or introspection logic in {_places(signals.revocation)}")
    gaps = cites("PSC-TOKEN-005", "PSC-TOKEN-006", "PSC-TOKEN-003")
    if gaps:
        current["Revocation"].append(f"{_plural(len(gaps), 'revocation or offboarding gap')} found")
    evidence["Revocation"] = (gaps + signals.revocation)[:_MAX]

    if tools or mcp_servers:
        mcp_tools = sum(1 for t in tools if t.kind == "mcp-tool")
        parts = [f"{_plural(len(tools), 'tool')} ({mcp_tools} MCP, {len(tools) - mcp_tools} agent)"]
        if mcp_servers:
            parts.append(f"{_plural(len(mcp_servers), 'MCP server')} ({len(http)} over HTTP)")
        open_tools = sum(1 for t in tools if t.kind == "mcp-tool" and t.authz == "none")
        if open_tools:
            parts.append(f"{_plural(open_tools, 'MCP tool')} without per-tool authorization")
        current["Tool exposure"].append("; ".join(parts))
    evidence["Tool exposure"] = cites("PSC-MCP-001", "PSC-MCP-004", "PSC-AGENT-005")

    return [
        DeltaRow(control=name, current="; ".join(current[name]) or NOT_OBSERVED, agentic_exposure=exposure,
                 recommendation=recommendation, evidence=evidence[name])
        for name, exposure, recommendation in _ROWS
    ]


# ---------------------------------------------------------------------------
# Posture ratings (no numeric score)
# ---------------------------------------------------------------------------

_AREA_CATEGORIES = {
    "authentication": {"authentication"},
    "authorization": {"authorization"},
    "policy": {"policy"},
    "tokens": {"tokens"},
    "agentic": {"agentic", "mcp"},
    "lifecycle": {"lifecycle"},
}
_REQUEST_OR_TOOL = _REQUEST_KINDS + _TOOL_KINDS
# Web frameworks whose routes the extractors understand; others are inventoried but not assessed.
_ROUTED_FRAMEWORKS = {"express", "koa", "hono", "fastify", "@nestjs/core", "next", "@trpc/server",
                      "fastapi", "flask", "quart", "django", "djangorestframework"}


def _is_notice(f: Finding) -> bool:
    return f.severity in ("low", "info") and f.kind != "vulnerability"


def _likely_real(f: Finding, cutoff: float) -> bool:
    if f.review:
        if f.review.get("verdict") in ("dismissed", "intended"):
            return False
        combined = f.review.get("combined")
        if combined is not None:
            return combined >= cutoff
    if f.probability is not None:
        return f.probability >= cutoff
    return True


def posture(*, findings: Sequence[Finding], entrypoints: Sequence[Entrypoint],
            coverage: Coverage, inventory: Optional[Inventory] = None,
            signals: Optional[ProjectSignals] = None) -> List[PostureItem]:
    """Per-area ratings: at-risk | needs-attention | no-issues-detected | insufficient-evidence;
    coverage: good | partial | limited."""
    open_f = [f for f in findings if f.status == "open"]
    items: List[PostureItem] = []

    for area, cats in _AREA_CATEGORIES.items():
        if area == "tokens" and signals is not None and not signals.token_lifetimes and \
                not signals.identity_mechanisms and not any(f.category in cats for f in open_f):
            items.append(PostureItem(area, "insufficient-evidence",
                                     "No token issuance, session settings, or identity library was observed."))
            continue
        area_eps = [e for e in entrypoints if (
            (area == "agentic" and e.kind in _TOOL_KINDS) or
            (area != "agentic" and e.kind in _REQUEST_KINDS) or
            (area == "lifecycle")
        )]
        if area == "lifecycle":
            area_eps = list(entrypoints)
        area_findings = [f for f in open_f if f.category in cats]
        unknown_ratio = 0.0
        if area in ("authentication", "authorization") and area_eps:
            unknown_field = "authn" if area == "authentication" else "authz"
            unknown_ratio = sum(1 for e in area_eps if getattr(e, unknown_field) == "unknown") / len(area_eps)

        if (area != "lifecycle" and len(area_eps) == 0) or unknown_ratio > 0.5:
            if area == "agentic" and not area_eps and not area_findings:
                if signals is not None and signals.agent_configs:
                    items.append(PostureItem(
                        area, "no-issues-detected",
                        f"Observed {_plural(len(signals.agent_configs), 'coding-agent permission config')} "
                        f"({signals.agent_configs[0]}); no bypass or auto-approve findings."))
                else:
                    items.append(PostureItem(area, "insufficient-evidence",
                                             "No agent tools or MCP entrypoints were observed."))
                continue
            if area != "agentic" or unknown_ratio > 0.5:
                if unknown_ratio > 0.5:
                    items.append(PostureItem(
                        area, "insufficient-evidence",
                        f"More than 50% of relevant entrypoints have unknown {area} enforcement "
                        f"({unknown_ratio:.0%})."))
                    continue
                if area != "lifecycle" and not area_eps and not area_findings:
                    items.append(PostureItem(area, "insufficient-evidence",
                                             "No relevant entrypoints were discovered for this area."))
                    continue

        serious = [f for f in area_findings if f.severity in ("critical", "high") and f.confidence in ("high", "medium")]
        likely_serious = [f for f in serious if _likely_real(f, probability.CUTOFF)]
        if likely_serious:
            top = likely_serious[0]
            items.append(PostureItem(
                area, "at-risk",
                f"{len(likely_serious)} high/critical finding(s); e.g. {top.rule_id} at {top.location.path}:{top.location.line}."))
        elif serious:
            top = serious[0]
            if all(f.review and f.review["verdict"] in ("dismissed", "intended") for f in serious):
                items.append(PostureItem(
                    area, "needs-attention",
                    f"{len(serious)} high/critical finding(s) set aside by a review verdict "
                    f"(e.g. {top.rule_id} at {top.location.path}:{top.location.line})."))
                continue
            items.append(PostureItem(
                area, "needs-attention",
                f"{len(serious)} high/critical candidate(s) scored below the {probability.CUTOFF:.2f} probability cutoff "
                f"after counter-evidence (e.g. {top.rule_id} at {top.location.path}:{top.location.line}); verify before "
                "treating as a risk."))
        elif any(
            (f.severity in ("medium", "high", "critical") and f.confidence in ("high", "medium"))
            or (f.severity == "high" and f.confidence == "low")
            for f in area_findings
        ):
            items.append(PostureItem(
                area, "needs-attention",
                f"{len(area_findings)} open finding(s) in this area warrant review."))
        elif area_findings and all(_is_notice(f) for f in area_findings):
            rules = sorted({f.rule_id for f in area_findings})
            items.append(PostureItem(
                area, "needs-attention",
                f"{len(area_findings)} design notice(s) to review ({', '.join(rules[:4])}"
                f"{'…' if len(rules) > 4 else ''}); none is a vulnerability on its own."))
        elif area_findings:
            items.append(PostureItem(
                area, "needs-attention",
                f"{len(area_findings)} lower-severity finding(s) remain open."))
        else:
            items.append(PostureItem(
                area, "no-issues-detected",
                "No open findings in this area at the configured analysis depth. "
                "This is not a certification of correctness."))

    # Coverage rating
    unsupported = sum((inventory.unsupported_languages if inventory else coverage.unsupported).values()) if (
            inventory or coverage.unsupported) else 0
    analyzed = coverage.files_analyzed or 1
    unsupported_share = unsupported / max(unsupported + analyzed, 1)
    parse_share = len(coverage.parse_errors) / max(coverage.files_analyzed, 1)
    authn_unknown_share = (coverage.authn_unknown / coverage.entrypoints_total
                           if coverage.entrypoints_total else 0.0)
    web = inventory.by_category("web-framework") if inventory else []
    unrouted = list(dict.fromkeys(lib.label for lib in web if lib.name not in _ROUTED_FRAMEWORKS))
    code_files = sum(n for lang, n in coverage.by_language.items() if lang in _CODE)
    failed = dict.fromkeys(error.partition(": ")[0] for error in coverage.parse_errors)
    unread = [path for path in failed if language_of(path) in _CODE and not is_test_path(path)]
    left_out = coverage.skipped.get("excluded", 0) + coverage.skipped.get("too-large", 0)
    has_other_surface = bool(open_f or (signals and (
        signals.agent_configs or signals.policy_files or signals.identity_mechanisms)))
    if not code_files:
        items.append(PostureItem(
            "coverage", "limited",
            f"No JavaScript, TypeScript, or Python file was analyzed ({coverage.files_seen} files seen). Absence of findings "
            "here means nothing was checked, not that nothing is wrong."))
    elif left_out > coverage.files_analyzed:
        items.append(PostureItem(
            "coverage", "limited",
            f"{left_out} files were left out by configuration or size and {coverage.files_analyzed} were analyzed."))
    elif web and not any(e.kind in _REQUEST_KINDS for e in entrypoints):
        items.append(PostureItem(
            "coverage", "limited",
            f"Found {', '.join(dict.fromkeys(lib.label for lib in web))} but extracted no request entrypoints, so no "
            "route was assessed for authentication or authorization. Absence of findings here means nothing was "
            "checked, not that nothing is wrong."))
    elif unsupported_share > 0.3 or parse_share > 0.1:
        items.append(PostureItem(
            "coverage", "limited",
            f"Unsupported-language share {unsupported_share:.0%} and/or parse-error share {parse_share:.0%} "
            "limit confidence in completeness."))
    elif unread:
        items.append(PostureItem(
            "coverage", "partial",
            f"{_plural(len(unread), 'code file')} could not be read completely (e.g. {unread[0]}), so findings there may be missing."))
    elif authn_unknown_share > 0.2:
        items.append(PostureItem(
            "coverage", "partial",
            f"{authn_unknown_share:.0%} of entrypoints have unknown authentication enforcement."))
    elif coverage.routes_unread:
        items.append(PostureItem(
            "coverage", "partial",
            f"{coverage.routes_unread} route or tool registrations could not be read, so they were not assessed."))
    elif unrouted:
        items.append(PostureItem(
            "coverage", "partial",
            f"Routes for {', '.join(unrouted)} are not extracted, so those handlers were not assessed."))
    elif coverage.entrypoints_total == 0 and unsupported > 0 and not has_other_surface:
        items.append(PostureItem(
            "coverage", "partial",
            f"Analyzed {coverage.files_analyzed} files ({code_files} in JS/TS/Python) with 0 entrypoints; "
            f"{unsupported} unsupported-language file(s) were not analyzed."))
    else:
        items.append(PostureItem(
            "coverage", "good",
            f"Analyzed {coverage.files_analyzed} files and {coverage.entrypoints_total} entrypoints "
            f"with {coverage.authn_unknown} unknown-authn."))
    return items
