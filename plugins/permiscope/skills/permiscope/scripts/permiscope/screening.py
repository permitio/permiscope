"""Screening: deterministic cues that a finding is a false positive or deliberate behavior.

Every scan attaches these signals to each finding (``Finding.screening``). They are the deterministic half of a
Goldfish review: a signal tells the reviewer where to look. It never removes a finding and never raises its
probability. It lowers the probability only as far as the model was fitted for it (``calibration.py``); a signal with
no fitted weight leaves the probability alone.

Each signal is ``{"key", "effect", "detail"}`` plus, for some keys, ``files`` (related paths worth reading).
``effect`` is ``against`` (a control the rule may have missed) or ``intent`` (the behavior may be on purpose: a
public endpoint, example or seed code, a placeholder value).
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from .files import FileSet, is_test_path, language_of, nonproduction_dir
from .model import Entrypoint, Finding, ProjectSignals
from .redact import redact_line
from .signals import AUTH_FLOW_PATH, AUTHN_NAME, CLIENT_DIRECTIVE, WEBHOOK_PATH

AGAINST = "against"
INTENT = "intent"
EFFECTS = (AGAINST, INTENT)

OWNER_COMPARE = re.compile(
    r"(?i)(?:owner|user|customer|account|org|tenant|workspace)_?id\s*(?:===?|!==?|==|!=)\s*"
    r"(?:req\.|request\.|ctx\.|current_?user|user\.|session\.)"
    r"|(?:req\.|request\.|ctx\.|current_?user|user\.|session\.)\w*(?:id|Id|_id)\s*(?:===?|!==?|==|!=)\s*"
    r"(?:\w+\.)?(?:owner|user|customer|account|org|tenant|workspace)_?id"
    r"|(?:===?|!==?|\bis(?:\s+not)?)\s*(?:current_?user|currentUser|request\.user)\b"
)
ADMIN_ONLY = re.compile(
    r"(?i)superuser|\bis_?staff\b|IsAdminUser|staff_member_required|get_?admin_?user|admin_?(?:required|only|guard)|"
    r"AdminGuard|require_?admin|is_?admin\b|\brole\W{0,4}(?:==|===|in)?\W{0,4}admin\b"
)
SHARE_ROUTE = re.compile(
    r"(?i)(?:^\^?|/)(?:share|shared|shares|public|invite|invites|invitation|s|p)/(?:[:{<]|\(\?P<)\w*(?:slug|token|code|key|hash)"
)
CAPABILITY_PARAM = re.compile(r"(?i)/(?:[:{<]|\(\?P<)\w*(?:token|secret|signature|nonce|share_?key|magic)\w*")
PARENT_SCOPE = re.compile(
    r"(?i)\b(?:workspace|org|organization|team|tenant|project|account)(?:__slug|__id|_id|Id|Slug)\s*(?:=(?!=)|:)"
)
CLASS_LINE = re.compile(r"^\s*(?:export\s+)?(?:default\s+)?class\s+\w+")
TEST_DOUBLE = re.compile(r"^\s*(?:export\s+)?(?:default\s+)?class\s+(?:Fake|Mock|Dummy|Stub|InMemory|Noop)\w*")
JWT_VERIFY_ANY = re.compile(
    r"\.\s*verify\s*\(|\bjwtVerify\s*\(|\bjwt\s*\.\s*decode\s*\([^)]*\balgorithms\s*=|\bverify_?(?:jwt|token)\w*\s*\(",
    re.I,
)
AUTHZ_CALL = re.compile(
    r"(?i)\b(?:permit\.check|can\(|authorize\(|authori[sz]e\(|checkPermission|hasPermission|"
    r"requirePermission|assertPermission|abilities\.|casl|isAllowed|allowed_to|"
    r"policy\.|policies\.|ensure_|guard\(|Guards\.)"
)
SERVICE_LAYER = re.compile(r"(?i)\b(?:service|repository|dao|usecase|interactor|handler)\b")
TEST_DENY = re.compile(r"(?i)\b(?:403|401|forbidden|unauthori[sz]ed|permission.?denied)\b")
GENERATED = re.compile(r"(?i)auto-?generated|generated (?:by|from|with)|do not (?:edit|modify)|@generated")
PLACEHOLDER = re.compile(
    r"(?i)change[-_ .]?(?:me|this|it)|do[-_ ]?not[-_ ]?use|replace[-_ ]?(?:me|this|with)|your[-_ ]?(?:own[-_ ]?)?"
    r"(?:secret|key|token|password)|placeholder|not[-_ ]?(?:a[-_ ]?)?(?:real|secure)|insecure|dummy|"
    r"<[a-z_ -]+>|\bxxx+\b|super[-_ ]?secret|secret[-_ ]?(?:key[-_ ]?)?here"
)
DEV_GUARD = re.compile(
    r"NODE_ENV\s*(?:===?|!==?)\s*['\"](?:development|dev|test|production)['\"]"
    r"|['\"](?:development|dev|test|production)['\"]\s*(?:===?|!==?)\s*process\.env\.NODE_ENV"
    r"|\b(?:settings\.)?(?:DEBUG|TESTING)\b\s*(?:[:)]|and|or|==|is|$)|\bis_?(?:dev|development|debug|testing)\b"
    r"|\b(?:isDev|isDevelopment|IS_DEV|__DEV__|isTest|IS_TEST)\b|import\.meta\.env\.DEV"
)
CLIENT_PATH = re.compile(r"(?i)(^|/)(?:components|hooks|frontend|client|ui|views|widgets|store|stores)/")
LOCALHOST_BIND = re.compile(
    r"""(?i)(?:\.\s*(?:listen|run|serve)\s*\(|\buvicorn\s*\.\s*run\s*\()[^()\n|?]{0,200}['"](?:127\.0\.0\.1|localhost|::1)['"]"""
    r"""|\bloopbackOriginOnly\b"""
)
_RUN_DIRECTLY = re.compile(r"""(?m)^if[ \t]+__name__[ \t]*==[ \t]*['"]__main__['"]""")
_DEPLOYMENT_FILE = re.compile(r"(?:^|/)(?:Dockerfile|Procfile|(?:docker-)?compose[\w.-]*\.ya?ml)$")
_SETS_HOST = re.compile(r"0\.0\.0\.0|--(?:host|bind)\b")
_FASTMCP_DEFAULT_LOOPBACK = re.compile(
    r"""\.\s*run\s*\([^()\n]*\btransport\s*=\s*['"](?:streamable-http|sse|http)['"]"""
)
_ALL_INTERFACES_HOST = re.compile(r"""['"](?:0\.0\.0\.0|::)['"]""")
_MANUAL_COOKIE = re.compile(
    r"(?i)Set-Cookie|\b(?:req|request)\s*\.\s*(?:headers\s*\.\s*cookie|cookies|session)\b"
    r"|\b(?:res|response)\s*\.\s*cookie\s*\(|\bset_?(?:signed_?)?cookie\s*\(|\bcookies?\b[\s()]{0,6}\.\s*set\s*\("
    r"|\bsession\s*(?:\[|\.\s*(?:get|pop|setdefault)\s*\(\s*['\"]\w+['\"])"
    r"|\bcredentials\s*:\s*['\"]include['\"]|\bwithCredentials\b"
)
DJANGO_DEV_DEBUG = re.compile(r"^[ \t]*DEBUG[ \t]*=[ \t]*True\b", re.M)
DJANGO_STARTPROJECT = re.compile(r"(?i)django-admin\s+startproject|Generated by ['\"]django-admin")
_ACCESS_CATEGORIES = ("authorization", "policy", "agentic", "mcp")
SECRET_RULES = ("PSC-AUTHN-004", "PSC-AUTHN-005")
_CONFIG_RULES = SECRET_RULES + ("PSC-AUTHN-006", "PSC-AUTHN-007", "PSC-AUTHN-014", "PSC-AUTHN-019")
_SERVER_COMPARE_RULES = ("PSC-AUTHN-015",)


def signal(key: str, effect: str, detail: str) -> Dict[str, str]:
    return {"key": key, "effect": effect, "detail": redact_line(detail)}


def screen(findings: Sequence[Finding], *, entrypoints: Sequence[Entrypoint], project: ProjectSignals,
           files: Optional[FileSet] = None) -> None:
    """Attach screening signals to every finding in place."""
    by_id = index_entrypoints(entrypoints)
    test_index = build_test_index(files) if files is not None else []
    for f in findings:
        f.screening = signals_for(f, owning_entrypoint(f, by_id), project, files, test_index)


def index_entrypoints(entrypoints: Sequence[Entrypoint]) -> Dict[str, List[Entrypoint]]:
    out: Dict[str, List[Entrypoint]] = {}
    for e in entrypoints:
        out.setdefault(e.id, []).append(e)
    return out


def owning_entrypoint(f: Finding, by_id: Mapping[str, Sequence[Entrypoint]]) -> Optional[Entrypoint]:
    """The entrypoint ``f`` is about, or None when several share its id and none of them holds the finding.

    Ids are ``METHOD path`` and repeat across services and routers, and another service's checks say nothing
    about this finding.
    """
    candidates = by_id.get(f.entrypoint or "", ())
    if len(candidates) < 2:
        return candidates[0] if candidates else None
    path, line = f.location.path, f.location.line
    around = [e for e in candidates if e.file == path and e.line <= line <= max(e.line, e.end_line)]
    through = [e for e in candidates if any((op.file or e.file) == path and op.line == line for op in e.data_ops)]
    same_file = [e for e in candidates if e.file == path]
    return next(iter(around or through or same_file), None)


def signals_for(f: Finding, ep: Optional[Entrypoint], project: ProjectSignals, files: Optional[FileSet],
                test_index: Sequence[Tuple[str, str]]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []

    # Project-level compensating controls only answer access-control findings; they say nothing about
    # token validation or lifecycle gaps (PSC-LIFE-002 fires *because* policy files exist). Policy-quality
    # findings are about authorization that exists but is coarse, so its mere presence is not counter-evidence.
    if f.category in _ACCESS_CATEGORIES:
        if project.rls:
            out.append(signal("rls", AGAINST, f"RLS/policy signals present: {project.rls[0]}"))
        if project.policy_files:
            kinds = ", ".join(sorted(project.policy_files))
            out.append(signal("policy-files", AGAINST,
                              f"Policy-as-code files observed ({kinds}); enforcement may live outside the handler"))
        if project.authz_mechanisms and f.category != "policy":
            out.append(signal("project-authz", AGAINST,
                              "Authz mechanisms observed: " + "; ".join(project.authz_mechanisms[:3])))

    if ep is not None:
        if f.rule_id.startswith("PSC-AUTHZ-") or f.rule_id in ("PSC-AGENT-004", "PSC-MCP-004"):
            if ep.authz in ("resource", "scoped-query"):
                out.append(signal("authz-classified", AGAINST,
                                  f"Entrypoint authz classified as `{ep.authz}` with evidence: "
                                  + "; ".join(ep.authz_evidence[:3] or ["(classified)"])))
            if any(op.scoped for op in ep.data_ops):
                out.append(signal("scoped-data-op", AGAINST,
                                  "At least one data op on this entrypoint is caller/tenant-scoped"))
            gate = " ".join(ep.authz_evidence + ep.authn_evidence + ep.middleware)
            if ADMIN_ONLY.search(gate):
                out.append(signal("admin-only-route", AGAINST,
                                  "Only administrators reach this entrypoint; in a single-tenant app admins are meant "
                                  "to act on any record: " + "; ".join((ep.authz_evidence or ep.middleware)[:2])))
        if f.category in _ACCESS_CATEGORIES or f.rule_id == "PSC-AUTHN-011":
            if SHARE_ROUTE.search(ep.path or "") or CAPABILITY_PARAM.search(ep.path or ""):
                out.append(signal("capability-url", INTENT,
                                  f"`{ep.path}` is keyed by a share slug or token; holding the link may be the "
                                  "intended permission (confirm the value is long and random)"))
        if f.rule_id == "PSC-AUTHN-011":
            if ep.authn == "enforced":
                out.append(signal("authn-classified", AGAINST, "Entrypoint authn classified as enforced"))
            elif ep.authz in ("resource", "permission", "role", "scoped-query"):
                out.append(signal("authz-implies-authn", AGAINST,
                                  f"Entrypoint makes a `{ep.authz}` authorization decision, which needs an "
                                  "authenticated caller: " + "; ".join(ep.authz_evidence[:2] or ["(classified)"])))
        if "public-intent" in ep.tags:
            out.append(signal("public-intent", INTENT,
                              "Entrypoint tagged public-intent (may be intentionally unauthenticated)"))
        if f.rule_id in ("PSC-AUTHN-011", "PSC-AUTHN-007"):
            if "auth-flow" in ep.tags or AUTH_FLOW_PATH.search(ep.path or ""):
                out.append(signal("auth-flow-route", INTENT,
                                  f"`{ep.path}` is a sign-in, sign-up, token, or password flow route, "
                                  "which is public by design"))
            if "webhook" in ep.tags or WEBHOOK_PATH.search(ep.path or ""):
                out.append(signal("webhook-route", INTENT,
                                  f"`{ep.path}` looks like an inbound webhook, which authenticates by signature "
                                  "rather than by user session"))

    path = f.location.path
    readable = files is not None and bool(path) and files.exists(path)
    if readable:
        window = _window(files, path, f.location.line, radius=25)
        if f.rule_id in ("PSC-AUTHZ-001", "PSC-AUTHZ-002", "PSC-AUTHZ-005", "PSC-AGENT-004"):
            if OWNER_COMPARE.search(window):
                out.append(signal("owner-compare-nearby", AGAINST,
                                  f"Ownership/tenant compare near {path}:{f.location.line} (±25 lines)"))
            if AUTHZ_CALL.search(window):
                out.append(signal("authz-call-nearby", AGAINST,
                                  "Authorization-looking call near finding line (±25 lines)"))
            if PARENT_SCOPE.search(_window(files, path, f.location.line, radius=2)):
                out.append(signal("parent-scoped-lookup", AGAINST,
                                  "The lookup also filters on a workspace/org/project key; if the entrypoint checks "
                                  "membership on that key, the record is already scoped"))
        if f.rule_id == "PSC-AUTHN-001" and _verifies_tokens(files.text(path)):
            out.append(signal("verify-in-module", AGAINST,
                              f"`{path}` also verifies tokens; the decode may only read the header or expiry "
                              "before (or after) a verified call"))
        if f.rule_id == "PSC-AUTHN-011" and AUTHN_NAME.search(window):
            out.append(signal("authn-vocabulary-nearby", AGAINST, "Authn vocabulary present near the flagged line"))
        if SERVICE_LAYER.search(window) and f.category == "authorization":
            out.append(signal("service-layer-nearby", AGAINST,
                              "Service/repository call nearby — authorization may live one layer down "
                              "(confirm by reading the callee; do not assume)"))

    test_hits = _nearby_tests(project, f, test_index)
    if test_hits:
        s = signal("denial-tests", AGAINST,
                   "Negative-looking tests reference related paths/status codes: " + "; ".join(test_hits[:3]))
        s["files"] = [t.split(":")[0] for t in test_hits[:3] if not t.startswith("(project)")]
        out.append(s)

    if f.rule_id == "PSC-AUTHN-010":
        out.append(signal("gateway-caveat", AGAINST,
                          "If a trusted gateway strips/sets this header with cryptographic proof, "
                          "the finding may be a false positive — confirm the trust boundary"))

    if f.rule_id == "PSC-AUTHZ-012" and ep is not None:
        if any("session" in e.lower() or "getServerSession" in e or "auth()" in e for e in ep.authn_evidence):
            out.append(signal("handler-session", AGAINST, "Handler-level session evidence also present"))

    if f.rule_id == "PSC-AUTHN-019" and not project.identity_mechanisms and files is not None and not _uses_cookies(files):
        out.append(signal("no-cookie-auth", INTENT,
                          "No authentication library and no code that sets or reads a cookie or a session was found in this "
                          "repository; verify whether browser credentials are sent to this API"))
    if f.rule_id == "PSC-AUTHN-020" and f.confidence == "medium" and readable:
        line_text = files.lines(path)[f.location.line - 1] if 0 < f.location.line <= len(files.lines(path)) else ""
        if ">=" in line_text and "<" not in line_text:
            out.append(signal("unbounded-range", INTENT,
                              "Unbounded lower-bound version specifier (`>=`) installs the latest patched release "
                              "unless pinned by a lockfile"))
    if f.rule_id in ("PSC-MCP-001", "PSC-AUTHN-011", "PSC-AUTHN-019") and readable and _binds_to_loopback(files, path, f.rule_id == "PSC-MCP-001"):
        out.append(signal("localhost-bind", INTENT,
                          f"`{path}` binds to `127.0.0.1`/`localhost`, limiting exposure to the local machine"))
    if f.rule_id == "PSC-AUTHN-004" and readable and "settings" in path.lower() and path.endswith(".py"):
        file_text = files.text(path)
        line_str = files.lines(path)[f.location.line - 1] if 0 < f.location.line <= len(files.lines(path)) else ""
        if DJANGO_DEV_DEBUG.search(file_text) and ("django-insecure-" in line_str or DJANGO_STARTPROJECT.search(file_text[:1200])):
            out.append(signal("django-dev-settings", INTENT,
                              "Django starter development key inside a settings file with `DEBUG = True`"))

    if f.rule_id in ("PSC-AGENT-002", "PSC-AGENT-004"):
        evidence = "; ".join(project.app_profile_evidence)
        if project.app_profile == "single-user-mcp":
            out.append(signal("single-user-mcp", INTENT, f"Repository looks like a single-user local MCP server ({evidence})"))
        elif project.app_profile == "local-cli":
            out.append(signal("local-cli-app", INTENT,
                              f"Repository looks like a local CLI tool rather than a multi-user network service ({evidence})"))

    out.extend(_intent_signals(f, files if readable else None))
    return out


@lru_cache(maxsize=1)
def _uses_cookies(files: FileSet) -> bool:
    return any(_MANUAL_COOKIE.search(files.text(p)) for p in files.paths())


@lru_cache(maxsize=1)
def _deployment_sets_host(files: FileSet) -> bool:
    return any(_DEPLOYMENT_FILE.search(p) and _SETS_HOST.search(files.text(p)) for p in files.paths())


@lru_cache(maxsize=64)
def _binds_to_loopback(files: FileSet, path: str, is_mcp: bool) -> bool:
    """Whether the server in ``path`` listens on the local machine only, and nothing says that it is deployed in another way."""
    text = files.text(path)
    if _ALL_INTERFACES_HOST.search(text) or _deployment_sets_host(files):
        return False
    if is_mcp and re.search(r"\b(?:FastMCP|mcp)\b", text):
        return bool(LOCALHOST_BIND.search(text) or _FASTMCP_DEFAULT_LOOPBACK.search(text) and not re.search(r"\bhost\s*=", text))
    # `python app.py` is for development when the file guards it: a server command imports the same app in production.
    return bool(LOCALHOST_BIND.search(text)) and not _RUN_DIRECTLY.search(text)


@lru_cache(maxsize=64)
def _verifies_tokens(source: str) -> bool:
    return JWT_VERIFY_ANY.search(source) is not None


def _intent_signals(f: Finding, files: Optional[FileSet]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    path = f.location.path
    if not path or path == "*":
        return out
    where = nonproduction_dir(path)
    if where and f.category != "lifecycle":
        out.append(signal("non-production-path", INTENT,
                          f"`{path}` sits under `{where}`, which usually holds example, fixture, seed, mock, "
                          "story, or docs code rather than the shipped application"))
    if files is None:
        return out
    lines = files.lines(path)
    if any(GENERATED.search(line) for line in lines[:6]):
        out.append(signal("generated-file", INTENT,
                          f"`{path}` says it is generated; fix the generator or its input, not this file"))
    line = lines[f.location.line - 1] if 0 < f.location.line <= len(lines) else ""
    enclosing = next((ln for ln in reversed(lines[max(0, f.location.line - 60):f.location.line]) if CLASS_LINE.match(ln)), "")
    if TEST_DOUBLE.match(enclosing):
        out.append(signal("test-double", INTENT,
                          "The line sits in a Fake/Mock/Stub class, a test double that production code should not use"))
    if f.rule_id in SECRET_RULES and PLACEHOLDER.search(line):
        out.append(signal("placeholder-value", INTENT,
                          "The value reads like a documented placeholder that must be replaced"))
    if f.rule_id in _CONFIG_RULES:
        start = max(0, f.location.line - 7)
        if DEV_GUARD.search("\n".join(lines[start:f.location.line + 1])):
            out.append(signal("dev-guard", INTENT,
                              "A development, debug, or test environment check sits next to this line"))
    if f.rule_id in _SERVER_COMPARE_RULES and language_of(path) in ("javascript", "typescript"):
        if CLIENT_DIRECTIVE.match("\n".join(lines[:8])) or (CLIENT_PATH.search(path) and "/api/" not in path):
            out.append(signal("client-side-code", INTENT,
                              f"`{path}` runs in the browser; a timing difference there leaks nothing "
                              "the user does not already hold"))
    return out


def build_test_index(files: Optional[FileSet]) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    if files is None:
        return out
    for path in files.paths():
        if not is_test_path(path):
            continue
        if language_of(path) not in ("javascript", "typescript", "python"):
            continue
        text = files.text(path)
        if TEST_DENY.search(text):
            out.append((path, text))
    return out


def _nearby_tests(project: ProjectSignals, f: Finding, test_index: Sequence[Tuple[str, str]]) -> List[str]:
    hits = []
    needle = Path(f.location.path).stem.lower() if f.location.path else ""
    for path, text in test_index:
        if needle and needle in path.lower() and TEST_DENY.search(text):
            hits.append(f"{path}: denial assertion")
        if len(hits) >= 5:
            break
    if project.negative_authz_tests and f.category == "authorization":
        hits.append(f"(project) {project.negative_authz_tests} negative authz assertion(s) observed")
    return hits


def _window(files: FileSet, path: str, line: int, *, radius: int) -> str:
    lines = files.lines(path)
    start = max(0, line - 1 - radius)
    end = min(len(lines), line + radius)
    return "\n".join(lines[start:end])
