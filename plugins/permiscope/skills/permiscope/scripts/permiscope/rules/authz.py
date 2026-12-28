"""Authorization rules: PSC-AUTHZ-001 .. PSC-AUTHZ-012."""

from __future__ import annotations

import ast
import re
from bisect import bisect_left
from collections import Counter
from functools import lru_cache
from typing import Any, Dict, FrozenSet, Iterable, Iterator, List, Optional, Set, Tuple

from .. import lexer
from ..extract_py import _call_name
from ..model import DataOp, Entrypoint, Finding
from ..signals import (
    AUTHN_CALL, CLIENT_DIRECTIVE, FORBID, IDENTITY_TOKEN, PERMISSION_CALL, ROLE_COMPARISONS, ROLE_GATES, SENSITIVE_MODEL,
    analyze_body, name_words,
)
from . import RuleMeta, ScanContext, py_function_at, rule
from .common import (
    CODE, MEMBER_QUERY, found_between, imports, is_const, is_stub_handler, js_files, js_function_name, js_scopes, last_named,
    named_between, py_lines_span, py_modules, request_entrypoints,
)

_SKIP_TAGS = {"webhook", "public-intent", "auth-flow"}
_FUNCTION_LEVEL = ("role", "permission")
_IN_MIDDLEWARE = "in middleware (optimistic"


def _role_in_middleware_only(ep: Entrypoint) -> List[str]:
    """The middleware role checks, when they are the only role evidence. One middleware line covers a whole tree of
    routes, so it is no reason to trust an object-level route, and the handler never sees it."""
    own = [e for e in ep.authz_evidence if not e.startswith("via ")]
    found = [e for e in own if _IN_MIDDLEWARE in e]
    return found if ep.authz == "role" and found and len(found) == len(own) else []


def _function_level(ep: Entrypoint) -> bool:
    return ep.authz in _FUNCTION_LEVEL and not _role_in_middleware_only(ep)


def _meta(n: int, title: str, kind: str, severity: str, topics: str, standards: str, summary: str,
          remediation: str, tests: Tuple[str, ...], verify: Tuple[str, ...] = ()) -> RuleMeta:
    return RuleMeta(
        id=f"PSC-AUTHZ-{n:03d}", title=title, category="authorization", kind=kind, severity=severity,
        summary=summary, remediation=remediation, standards=tuple(standards.split()), topics=tuple(topics.split()),
        tests=tests, verify=verify,
    )


def _names(eps: List[Entrypoint]) -> str:
    ids = list(dict.fromkeys(e.id for e in eps))
    return ", ".join(f"`{i}`" for i in ids[:5]) + (f" and {len(ids) - 5} more" if len(ids) > 5 else "")


def _op_evidence(op: DataOp) -> str:
    return f"line {op.line}: `{' '.join(op.text.split())[:90]}`"


_VERBS = {"read": "reads", "list": "lists", "update": "modifies", "delete": "deletes", "create": "creates"}


def _verbs(ops: List[DataOp]) -> str:
    verbs = list(dict.fromkeys(_VERBS.get(op.op, "accesses") for op in ops))
    return verbs[0] if len(verbs) == 1 else ", ".join(verbs[:-1]) + " and " + verbs[-1]


# ---------------------------------------------------------------------------
# PSC-AUTHZ-001 BOLA / IDOR
# ---------------------------------------------------------------------------

M001 = _meta(
    1, "Object fetched by request-controlled ID without object-level authorization (BOLA/IDOR)", "vulnerability",
    "high", "access-control", "cwe:639 cwe:862 asvs:8.2.2 api:API1",
    "A record is loaded or changed by an ID from the request, and nothing checks that the caller may access that record.",
    "Scope the query to the caller (`where: { id, orgId: user.orgId }` or `.filter(owner=request.user)`), or call an "
    "instance-level check (`can(user, 'read', record)`, `permit.check(user, 'read', {type, key, tenant})`) before "
    "returning or changing it. Return 404 rather than 403 so IDs cannot be probed.",
    ("User A requesting user B's record by ID gets 404.", "User A cannot update or delete user B's record by ID."),
)


# A filter that only lets published or public records through decides what anyone may read. An `active` or `live` record
# is only not disabled: its state says nothing about who may read it.
_VISIBLE = re.compile(r"(?i)\b(?:is_?)?(?:published|public|visible|listed)['\"]?\s*[:=]\s*(?:true|1)\b|"
                      r"\b(?:status|visibility|state)['\"]?\s*[:=]\s*['\"](?:published|public|visible|listed)['\"]")
_ASSIGN_VAR = re.compile(r"^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*(?:await\s+)?")
_EARLY_EXIT = re.compile(r"\b(?:throw|return|raise|abort)\b|\bnext\s*\(")
_NEW_BLOCK = re.compile(r"^\s*(?:export\s+)?(?:async\s+)?(?:function|def|class)\b")


def _post_fetch_visibility_guard(ctx: ScanContext, path: str, line: int) -> bool:
    """True when the statements right after a read reject records that are not published/public."""
    lines = ctx.code_lines(path)
    if not (1 <= line <= len(lines)):
        return False
    var: Optional[str] = None
    for idx in (line - 1, line - 2):
        if 0 <= idx < len(lines):
            m = _ASSIGN_VAR.match(lines[idx])
            if m and m.group(1) not in ("return", "await", "if", "const", "let", "var"):
                var = m.group(1)
                break
    if not var:
        return False
    v = re.escape(var)
    neg_vis = re.compile(
        rf"(?i)(?:!\s*{v}\s*[?!]?\.\s*(?:is_?)?(?:published|public|visible|listed)\b"
        rf"|\bnot\s+{v}\.(?:is_?)?(?:published|public|visible|listed)\b"
        rf"|{v}\s*[?!]?\.\s*(?:is_?)?(?:published|public|visible|listed)\s*(?:===?|==)\s*(?:false|0)\b"
        rf"|{v}\s*[?!]?\.\s*(?:status|visibility|state)\s*(?:!==?|!=)\s*['\"](?:published|public|visible|listed)['\"])"
    )
    pos_vis = re.compile(
        rf"(?i)(?:{v}\s*[?!]?\.\s*(?:is_?)?(?:published|public|visible|listed)\s*(?:===?|==)\s*(?:true|1)\b"
        rf"|{v}\s*[?!]?\.\s*(?:status|visibility|state)\s*(?:===?|==)\s*['\"](?:published|public|visible|listed)['\"])"
    )
    window = lines[line:min(len(lines), line + 12)]
    for i, text in enumerate(window):
        if _NEW_BLOCK.match(text):
            break
        if neg_vis.search(text):
            tail = " ".join(window[i:min(len(window), i + 3)])
            if _EARLY_EXIT.search(tail):
                return True
        if pos_vis.search(text) and re.search(r"\bif\b", text):
            tail = " ".join(window[i:min(len(window), i + 4)])
            if re.search(r"\breturn\b", tail):
                return True
    return False


_BOUND_NAME = re.compile(r"^\s*(?:(?:const|let|var)\s+)?(?:\[\s*([A-Za-z_$][\w$]*)\s*\]|([A-Za-z_$][\w$]*))\s*(?::[^=\n]+)?=(?!=)")
_STORED_SECRET_FIELD = r"\w*(?i:secret|token|hash|digest|signature|passcode|api_?key)\w*"  # noqa: S105 (a pattern)


def _post_fetch_secret_guard(ctx: ScanContext, path: str, line: int) -> bool:
    """True when the statements right after a read turn the caller away unless what they sent matches a secret stored
    on the record: ``if (!trigger || !matches(secret, trigger.secretHash)) return 401``. The secret is the capability
    that authorizes access to that one record, as a share link's token does."""
    lines = ctx.code_lines(path)
    var: Optional[str] = None
    for idx in range(line - 1, max(-1, line - 4), -1):
        m = _BOUND_NAME.match(lines[idx]) if 0 <= idx < len(lines) else None
        if m:
            var = m.group(1) or m.group(2)
            break
    if not var:
        return False
    stored = re.compile(rf"(?<![\w$.]){re.escape(var)}\s*[?!]?\.\s*{_STORED_SECRET_FIELD}\b|\b{re.escape(var)}\s*\[\s*['\"]{_STORED_SECRET_FIELD}['\"]\s*\]")
    window = lines[line:min(len(lines), line + 12)]
    for i, text in enumerate(window):
        if _NEW_BLOCK.match(text):
            break
        if stored.search(text) and re.search(r"\bif\b|\bnot\b|!", text):
            tail = " ".join(window[i:min(len(window), i + 3)])
            if _EARLY_EXIT.search(tail) and re.search(r"\b(?:401|403|404)\b|(?i:unauthori[sz]ed|forbidden|denied|not.?found|wrong)", tail):
                return True
    return False


def _reads_public_content(ctx: ScanContext, eps: List[Entrypoint], ops: List[DataOp], owned: Set[str]) -> bool:
    """Anonymous reads of a model that holds no sensitive data and is scoped to nobody elsewhere."""
    return all(e.authn == "none" and e.method in ("GET", "HEAD", "QUERY") for e in eps) and all(
        op.op in ("read", "list") and op.model and op.model not in owned
        and not SENSITIVE_MODEL.search(op.model) and not ctx.schema.is_sensitive(op.model)
        for op in ops
    )


def _reads_unowned_schema_model(ctx: ScanContext, eps: List[Entrypoint], ops: List[DataOp], owned: Set[str]) -> bool:
    """Read-only access to a model explicitly defined in a schema without any user/tenant ownership."""
    return all(e.method in ("GET", "HEAD", "QUERY") for e in eps) and all(
        op.op in ("read", "list") and op.model and op.model not in owned
        and not SENSITIVE_MODEL.search(op.model) and not ctx.schema.is_sensitive(op.model)
        and ctx.schema.is_unowned(op.model)
        for op in ops
    )


_TENANT_PATH_PARAM = re.compile(
    r"(?i)/(?:workspaces?|orgs?|organi[sz]ations?|tenants?|teams?|projects?|accounts?|companies?)/"
    r"(?:[:{<]\s*(?:[\w]+:)?|\(\?P<)([A-Za-z_]\w*)"
)
_TENANT_QUERY_FILTER = re.compile(
    r"(?i)\b(?:workspace|org|organi[sz]ation|tenant|team|project|account|company)"
    r"(?:__(?:slug|id|pk)|_?(?:id|Id|slug|Slug))\s*(?:=(?!=)|:)"
)


def _tenant_route_scoped(ctx: ScanContext, ep: Entrypoint, op: DataOp) -> bool:
    """True when a permission/role-guarded tenant route filters the query by its tenant/workspace/project scope."""
    if ep.authz not in ("permission", "role"):
        return False
    if _TENANT_PATH_PARAM.search(ep.path or "") and _TENANT_QUERY_FILTER.search(op.text):
        return True
    return _route_parent_lookup(ctx, ep, op)


_TENANT_SEGMENT = re.compile(
    r"(?i)/(workspace|org|organi[sz]ation|tenant|team|project|account|compan(?:y|ie))s?/"
    r"(?:[:{<]\s*(?:[\w]+:)?|\(\?P<)([A-Za-z_]\w*)"
)
_EVIDENCE_AT = re.compile(r"\(([^()]*?,\s*)?([\w./\-\[\]@]+\.(?:py|[cm]?[jt]sx?)):(\d+)\)")


def _route_parent_lookup(ctx: ScanContext, ep: Entrypoint, op: DataOp) -> bool:
    """`Project.objects.get(id=project_id)` on `/projects/<project_id>/...`: the record is the route's own tenant
    object, loaded by the route parameter that a guard of this route reads to decide the caller's access."""
    model = "".join(name_words(op.model or ""))
    for m in _TENANT_SEGMENT.finditer(ep.path or ""):
        noun, param = re.sub(r"ie$", "y", m.group(1).lower()), m.group(2)
        if re.sub(r"ies$", "y", model) not in (noun, noun + "s"):
            continue
        value = rf"(?:(?:self\.|view\.)?kwargs\s*(?:\.\s*get\s*\(|\[)\s*['\"]{re.escape(param)}['\"]|(?:req|request)\.params\.{re.escape(param)}\b|{re.escape(param)}\b)"
        if not re.search(rf"(?i)\b(?:id|pk|slug|uuid|key)\w*\s*(?:=(?!=)|:)\s*{value}\s*[,)}}]", op.text):
            continue
        if _guard_reads(ctx, ep, param):
            return True
    return False


def _guard_reads(ctx: ScanContext, ep: Entrypoint, param: str) -> bool:
    """A check that the entrypoint's authorization evidence points at mentions the route parameter."""
    name = re.compile(rf"(?<![\w$]){re.escape(param)}(?![\w$])")
    for evidence in list(ep.authz_evidence) + list(ep.authn_evidence):
        for m in _EVIDENCE_AT.finditer(evidence):
            path, line = m.group(2), int(m.group(3))
            lines = ctx.code_lines(path) if path in ctx.py_modules or path in ctx.js_files else []
            if not lines:
                continue
            mod = ctx.py_modules.get(path)
            fn = py_function_at(mod, line) if mod is not None and mod.tree is not None else None
            end = getattr(fn, "end_lineno", None) or min(len(lines), line + 40)
            if name.search("\n".join(lines[line - 1:end])):
                return True
    return False


_SCOPE_UNREAD = ("The query is filtered by a value that is named like the caller's own, but the scanned code does not show where it "
                 "comes from; this is fine if it comes from the session and not from what the client sends.")


@rule(M001)
def _authz_001(ctx: ScanContext) -> Iterator[Finding]:
    owned = {op.model for ep in request_entrypoints(ctx) for op in ep.data_ops if op.scoped and op.model}
    groups: Dict[Tuple[str, int], List[Tuple[Entrypoint, DataOp]]] = {}
    for ep in request_entrypoints(ctx):
        tags = set(ep.tags)
        if tags & _SKIP_TAGS or ("admin" in tags and _function_level(ep)):
            continue
        for op in ep.data_ops:
            op_file = op.file or ep.file
            if ep.authz == "resource" and not op.unguarded_mutation:
                continue
            if not op.by_id or op.scoped or op.guarded or _tenant_route_scoped(ctx, ep, op):
                continue
            if op.op == "read" and (_VISIBLE.search(op.text) or _post_fetch_visibility_guard(ctx, op_file, op.line)
                                    or _post_fetch_secret_guard(ctx, op_file, op.line)):
                continue
            if any(o.by_id and o.scoped and o.model == op.model for o in ep.data_ops):
                continue  # the same record was already loaded with a caller-scoped query
            groups.setdefault((op_file, op.line), []).append((ep, op))
    for (path, line), items in sorted(groups.items()):
        eps = [ep for ep, _ in items]
        ops = [op for _, op in items]
        ep = eps[0]
        authz = {e.authz for e in eps}
        evidence = [_op_evidence(ops[0])]
        assumptions = []
        if any(_function_level(e) for e in eps):
            confidence = "low"
            evidence.append("function-level check present, not instance-level: " + "; ".join(ep.authz_evidence[:2]))
        elif "unknown" in authz:
            confidence = "low"
            evidence.append("data access is delegated to code that could not be resolved")
        elif any(op.scope_unread for op in ops):
            confidence = "low"
            assumptions.append(_SCOPE_UNREAD)
        elif "scoped-query" in authz:
            confidence = "medium"
        elif ctx.schema.has_rls(ops[0].model):
            confidence = "low"
            assumptions.append(f"PostgreSQL row-level security is enabled on `{ops[0].model}` in SQL migrations; "
                               "verify that the policy covers this operation and database role.")
        elif _reads_public_content(ctx, eps, ops, owned):
            confidence = "low"
            assumptions.append(f"Assumes `{ops[0].model}` records belong to a user or tenant; this is fine if they are "
                               "public content.")
        elif _reads_unowned_schema_model(ctx, eps, ops, owned):
            confidence = "low"
            assumptions.append(f"Schema defines `{ctx.schema.model_name(ops[0].model)}` with no user or tenant ownership "
                               f"field; this is not a BOLA issue if `{ops[0].model}` is shared or catalog content.")
        else:
            confidence = "high" if ep.authn in ("enforced", "none") else "medium"
        who = "anyone" if all(e.authn == "none" for e in eps) else "any signed-in user"
        model = ops[0].model or "record"
        message = (f"{_names(eps)} {_verbs(ops)} `{model}` by a request-supplied ID without checking that the caller may "
                   f"access that record, so {who} can reach other users' or tenants' data by changing the ID.")
        if any(op.op in ("update", "delete") for op in ops):
            message += " This is state-changing: records can be modified or destroyed."
        yield ctx.finding(M001, path, line, message, confidence=confidence, evidence=evidence, assumptions=assumptions,
                          entrypoint=ep.id)


# ---------------------------------------------------------------------------
# PSC-AUTHZ-002 Collection not scoped to caller or tenant
# ---------------------------------------------------------------------------

M002 = _meta(
    2, "Collection query not scoped to caller or tenant", "vulnerability", "high", "access-control data-minimisation",
    "cwe:862 asvs:8.2.2 asvs:8.4.1 api:API1",
    "A list endpoint returns records without filtering by the caller's tenant or ownership.",
    "Filter every list query by the caller's tenant or ownership (`where: { orgId: user.orgId }`, "
    "`.filter(org=request.user.org)`), or use a policy-aware filter (row-level security, `filterObjects`, query "
    "scoping in the ORM layer) so new queries are scoped by default.",
    ("A user in tenant A listing the collection sees no records from tenant B.",),
)


@rule(M002)
def _authz_002(ctx: ScanContext) -> Iterator[Finding]:
    for ep in request_entrypoints(ctx):
        tags = set(ep.tags)
        if ep.method not in ("GET", "ANY", "QUERY") and ep.kind != "server-action":
            continue
        if tags & _SKIP_TAGS or ep.authz in ("resource", "scoped-query") or ("admin" in tags and _function_level(ep)):
            continue
        for op in ep.data_ops:
            if (op.op != "list" or op.scoped or op.guarded or op.tenant_from_request
                    or _tenant_route_scoped(ctx, ep, op)
                    or not (SENSITIVE_MODEL.search(op.model or "") or ctx.schema.is_sensitive(op.model))):
                continue
            rls = ctx.schema.has_rls(op.model)
            assumptions = (
                [f"PostgreSQL row-level security is enabled on `{op.model}` in SQL migrations; "
                 "verify that the policy covers this operation and database role."]
                if rls else [_SCOPE_UNREAD] if op.scope_unread else []
            )
            yield ctx.finding(
                M002, op.file or ep.file, op.line,
                f"`{ep.id}` lists `{op.model}` records without filtering by the caller's tenant or ownership, so every "
                "caller sees every record across all tenants.",
                confidence="low" if rls or op.scope_unread else ("high" if ep.authz == "none" else "low" if _function_level(ep) else "medium"),
                evidence=[_op_evidence(op)], assumptions=assumptions, entrypoint=ep.id,
            )


# ---------------------------------------------------------------------------
# PSC-AUTHZ-003 Privileged operation without a role or permission check (BFLA)
# ---------------------------------------------------------------------------

M003 = _meta(
    3, "Privileged operation without role or permission check (BFLA)", "vulnerability", "high", "privileged-access",
    "cwe:862 asvs:8.2.1 api:API5",
    "An admin or role-changing endpoint only requires a signed-in user.",
    "Add a function-level check before the handler (`requireRole('admin')`, `Depends(require_admin)`, "
    "`IsAdminUser`, `@Roles('admin')`) or, better, a permission check (`can(user, 'manage', 'User')`), and deny by "
    "default for every route under the admin prefix.",
    ("A non-admin user calling the endpoint gets 403.", "A user cannot change their own role."),
)

_ADMIN_SEGMENT = re.compile(r"(?i)(?:^|/)(?:admin|manage|management|staff|superuser|backoffice|sudo)(?:/|$|\b)")
_ROLE_FIELD = re.compile(r"\b(?:role|roles|isAdmin|is_admin|permissions|is_superuser|is_staff|isSuperuser|isStaff)\b")
_ROLE_ASSIGN = re.compile(r"\.\s*(?:role|roles|is_admin|isAdmin|is_superuser|is_staff|permissions)\s*=(?!=)")
# "METHOD /path" of a route that signs the caller in or out. An id in the path makes it an operation on somebody else.
_SIGNS_CALLER_IN_OR_OUT = re.compile(
    r"(?i)^(?!.*/(?:users|members|accounts|customers|all|impersonat\w*)/)(?:(?!PUT|PATCH|DELETE)\w+ [^:{<\[(*]*/(?:log-?in|sign-?in|callback)|"
    r"(?!PUT|PATCH)\w+ [^:{<\[(*]*/(?:log-?out|sign-?out)|POST [^:{<\[(*]*/sessions?)/?$")
# All that a handler is sent: `req.body`, `(await request.json())`, `c.req.valid("json")`, `request.form`.
_SENT = (r"(?:(?<![\w$.])(?:(?:c\s*\.\s*)?req|request|ctx(?:\s*\.\s*request)?|event)\s*[?!]?\s*\.\s*(?:nextUrl\s*\.\s*)?"
         r"(?:body|query\w*|params?|json|get_json|form(?:Data)?|args|values|data|payload|headers?|get|GET|POST|valid|parseBody|searchParams)\b"
         r"|(?<![\w$.])(?:searchParams|readBody\s*\(\s*\w+\s*\)|getQuery\s*\(\s*\w+\s*\)))(?:\s*\(\s*(?:['\"](?:json|form|query)['\"]|\w+\s*=\s*\w+)?\s*\))?")
# What only checks or converts it, before it gets a name: `schema.parse(await req.json())`, `LoginForm(request.POST)`.
_CONVERTED = (r"\s*(?:(?:await\b|new\b)\s*)?(?:(?:[\w$.]{0,80}(?:[pP]arse|[vV]alidate|fromEntries|cast|load|dict)\w{0,20}|[A-Z]\w{0,80})?\s?\(\s*"
              r"(?:\*\*\s*)?(?:await\b\s*)?){0,3}")
_NAMED = re.compile(r"(?m)(?:\b(?:const|let|var)\s+|^[ \t]*)(\{[^;()]{0,400}?\}|[\w$]+)[ \t]*(?::[^=\n]{1,80})?=(?![=>])")
_SENT_PATTERN = re.compile(r"\b(?:body|query|params)\s*:\s*(\{[^{}]*\})[^{}]*\}\s*(?:=\s*(?:req|request|ctx)\b|(?:,[^()]{0,200})?\)[^=;{}]{0,80}=>)")
_NEST_FIELD = re.compile(r"@(?:Body|Query)\(\s*['\"](\w+)['\"]")
_NEST_BODY = re.compile(r"@(?:Body|Query)\([^()'\"]*\)\s*(\w+)")
_PATTERN_KEY = re.compile(r"(?<=[{,\s])(\.\.\.)?['\"]?([\w$-]+)['\"]?\s*(?::\s*([\w$]+)\s*)?(?:=[^,{}]*)?(?=[,:=}])")
# Where a validated body, query, or form is kept: `parsed.data`, `form.cleaned_data`.
_PART = r"(?:data|value|output|body|query|params|cleaned_data|validated_data)"
_HOLDER = rf"(?:{_SENT}|(?<![\w$.])([A-Za-z_$][\w$]*)\b)(?:\s*[?!]?\s*\.\s*{_PART}\b(?!\s*\())?"
_SENT_VALUE = re.compile(_CONVERTED + _HOLDER + r"(?!\s*\()[ \t)]*(?=$|[\n;,]|\|\||\?\?|\bas\b|\bor\b)")
_SENT_FIELD = re.compile(
    _HOLDER + r"\s*\)?\s*(?:(?:[?!]?\s*\.\s*(?:get\w*|pop)\s*\(|(?:\?\.\s*)?\[|\()\s*['\"]([\w-]+)['\"]|[?!]?\s*\.\s*([A-Za-z_$][\w$]*)\b(?!\s*\())")
_HANDED_ON = re.compile(r"[(,]\s*(?:await\s+)?(?:(?:req|request)\s*\.\s*(?:body|json(?:\s*\(\s*\))?)|([A-Za-z_$][\w$]*))(?=\s*[,)])")
_NOT_SENT = re.compile(r"\b(?:Depends|Security|Request|Response|BackgroundTasks|Session|AsyncSession|Cookie)\b")
_ONE_VALUE = re.compile(r"(?:Optional\[)?(?:str|int|float|bool|EmailStr|SecretStr|UUID)\b")
# The fields of a sign-in: what proves who signs in, whom it is about, and the rest, such as where to go next.
_PROOF = re.compile(r"(?i)(?!csrf|xsrf|device|push|fcm)\w*(?:pass(?:word|wd|code|phrase)|pwd|otp|token|secret|credentials?|assertion|samlresponse)|pass|pin|ticket|"
                    r"(?:auth\w*|login|verif\w*|mfa|sms|e?mail|one_?time|security|recovery|backup|access)?_?code")
_PERSON = re.compile(r"(?i)e_?mail(?:_?address)?|login|identifier|(?:user|member|account|customer|employee)(?:_?(?:id|name))?|name|phone(?:_?number)?|mobile|"
                     r"(?:org|organization|tenant|workspace|company|domain|realm)(?:_?(?:id|name|slug))?")
_BESIDE = re.compile(
    r"(?i)[\w-]*(?:redirect|return|callback|next|captcha|csrf|xsrf|remember|error|device)[\w-]*|url|path(?:name)?|from|to|locale|lang(?:uage)?|time_?zone|"
    r"(?:relay_?|session_?)?state|nonce|scope|iss|code_?(?:challenge|verifier)\w*|keep_?\w*|trust_?\w*|provider|client_?id|grant_?type|response_?type|"
    r"method|submit|success|ok|length|x-forwarded-\w+|x-real-ip|x-request-id|user-agent|accept[\w-]*|content-type|origin|referer|host|cookie|authorization")
_EVERYONE = re.compile(r"(?i)every_?(?:body|one)|all_?(?:users|sessions)")
_ALL_OF_THEM = re.compile(r"(?i)\w_?all\s*\(\s*\)")


def _py_handler(ctx: ScanContext, ep: Entrypoint) -> Optional[Any]:
    mod, name = ctx.py_modules.get(ep.file), (ep.handler or "").rpartition(".")[2]
    functions = (py_function_at(mod, line) for line in range(ep.line, ep.end_line + 1)) if mod is not None else ()
    return next((fn for fn in functions if fn is not None and fn.name == name), None)


def _js_functions(ctx: ScanContext, paths: Iterable[Optional[str]], name: str) -> Dict[Tuple[str, int], str]:
    """(file, line) -> code of the functions and methods called ``name`` in some files."""
    files = (ctx.js_files.get(path or "") for path in paths)
    return {(fn.file, fn.line): f.code[fn.start: fn.body_end] for f in files if f is not None
            for key, fn in f.funcs.items() if key.rpartition(".")[2] == name}


def _handler_code(ctx: ScanContext, ep: Entrypoint) -> Optional[str]:
    """The code of a route with that of its handler, or None when the handler stands elsewhere and is not found."""
    code, name = ctx.entrypoint_code(ep), (ep.handler or "").rpartition(".")[2]
    f = ctx.js_files.get(ep.file)
    if f is None:
        return code if _py_handler(ctx, ep) is not None else None
    found = _js_functions(ctx, [ep.file], name)
    if not name or any(ep.line <= line <= ep.end_line for _, line in found):
        return code
    holder, _, method = (ep.handler or "").partition(".")
    target, exported = f.imports.get(holder, (None, name))
    # `auth.start` of `const auth = new AuthController()` is a method in one of the imported files.
    paths = [target] if target or not method else [path for path, _ in f.imports.values()]
    found = found or _js_functions(ctx, paths, name if method else exported)
    return "\n".join([code, *found.values()]) if len(found) == 1 else None


def _py_sent_params(fn: Any) -> Tuple[Set[str], Set[str]]:
    """The parameters of a FastAPI handler that hold one field of the request, and those that hold a model of it."""
    args = fn.args
    given = [*args.posonlyargs, *args.args]
    defaults = dict(zip((a.arg for a in reversed(given)), reversed(args.defaults)))
    defaults.update((a.arg, value) for a, value in zip(args.kwonlyargs, args.kw_defaults) if value is not None)
    fields: Set[str] = set()
    models: Set[str] = set()
    for arg in [*given, *args.kwonlyargs]:
        kind = ast.unparse(arg.annotation) if arg.annotation is not None else ""
        if kind and not _NOT_SENT.search(kind + " " + (ast.unparse(defaults[arg.arg]) if arg.arg in defaults else "")):
            (fields if _ONE_VALUE.match(kind) else models).add(arg.arg)
    return fields, models


def _what_it_is_sent(code: str, fields: Set[str], models: Set[str]) -> Tuple[Set[str], bool]:
    """The fields of the request that a handler reads, and whether it hands on the body as a whole."""
    code = re.sub(r"\s+", lambda m: "\n" if "\n" in m.group() else " ", code)
    named = list(_NAMED.finditer(code))
    # Variables that hold a whole body, query, or form. `({ body }, res) =>` and `form = LoginForm()` don't say where they come from.
    held = {"body", "form"} - {m.group(1) for m in named if m.group(1) != "form"}
    held.update(models, _NEST_BODY.findall(code))
    fields = fields | set(_NEST_FIELD.findall(code))
    patterns, plain = _SENT_PATTERN.findall(code), code
    for _ in range(3):  # `raw = await req.json()`, `parsed = schema.parse(raw)`, `const { email } = parsed.data`
        known = len(held)
        for m in named:
            value = _SENT_VALUE.match(code, m.end())
            if value and (value.group(1) is None or value.group(1) in held):
                (patterns.append if m.group(1).startswith("{") else held.add)(m.group(1))
                plain = plain[:m.start()] + " " * (value.end() - m.start()) + plain[value.end():]
        for spread, key, local in (found for pattern in patterns for found in _PATTERN_KEY.findall(pattern)):
            if spread or re.fullmatch(_PART, key):
                held.add(local or key)
            else:
                fields.add(key)
        if len(held) == known:
            break
    fields |= {a or b for holder, a, b in _SENT_FIELD.findall(plain) if not holder or holder in held}
    return fields, any(not holder or holder in held for holder in _HANDED_ON.findall(plain))


def _signs_caller_in_or_out(ctx: ScanContext, ep: Entrypoint) -> str:
    """Whether a route only signs the one who calls it in or out: "sure", "maybe", or "" when it is about somebody else.

    "maybe" is for a handler that is not found, and for one that takes more from the request than what proves who signs in and
    where to go next, as in ``const { subject } = req.body; tokens.mint(subject)``."""
    if ep.data_ops or not _SIGNS_CALLER_IN_OR_OUT.match(f"{ep.method} {ep.path}"):
        return ""
    code = _handler_code(ctx, ep)
    if code is None:
        return "maybe"
    fn = _py_handler(ctx, ep)
    fields, handed_on = _what_it_is_sent(code, *(_py_sent_params(fn) if fn is not None else (set(), set())))
    proven = any(map(_PROOF.fullmatch, fields))
    if _EVERYONE.search(code) or (any(map(_PERSON.fullmatch, fields)) and not proven) or (
            handed_on and not proven and not re.search(r"(?i)in/?$", ep.path)):  # `login(req.body)` takes a name and a password
        return ""
    others = [x for x in fields if not any(p.fullmatch(x) for p in (_PROOF, _PERSON, _BESIDE))]
    return "maybe" if others or _ALL_OF_THEM.search(code) else "sure"


def _written_text(ctx: ScanContext, ep: Entrypoint, op: DataOp) -> str:
    """Source of the documents an update writes, without its filter and projection."""
    f = ctx.js_files.get(op.file or ep.file)
    spans = _documents(f, op) if f is not None else None
    if spans is None:
        return op.text
    return "\n".join(f.code[a:b] for a, b in spans)


@rule(M003)
def _authz_003(ctx: ScanContext) -> Iterator[Finding]:
    for ep in request_entrypoints(ctx):
        if ep.authn != "enforced" or ep.authz != "none":
            continue
        # A route only a configured server secret opens (a cron job, a deploy hook) has no user to hold a role,
        # and one that signs an administrator in or out has no role to ask for yet.
        admin = "admin" in ep.tags and "service-credential" not in ep.tags and _ADMIN_SEGMENT.search(ep.path)
        signs_in = _signs_caller_in_or_out(ctx, ep) if admin else ""
        admin = admin and signs_in != "sure"
        writes_role = any(op.op == "update" and _ROLE_FIELD.search(_written_text(ctx, ep, op)) for op in ep.data_ops) or bool(
            _ROLE_ASSIGN.search(ctx.entrypoint_code(ep)))
        if not (admin or writes_role):
            continue
        if writes_role:
            message = (f"`{ep.id}` changes roles or privileges but only requires a signed-in user, so any user can grant "
                       "themselves (or anyone) elevated access.")
        else:
            message = (f"`{ep.id}` is an admin operation but only requires a signed-in user; no role or permission check "
                       "runs, so any user can call it.")
        yield ctx.finding(M003, ep.file, ep.line, message,
                          confidence="medium" if not admin else "low" if signs_in and not writes_role else "high",
                          evidence=ep.authn_evidence[:2], entrypoint=ep.id)


# ---------------------------------------------------------------------------
# PSC-AUTHZ-004 Mass assignment
# ---------------------------------------------------------------------------

M004 = _meta(
    4, "Request body mass-assigned into persistence", "vulnerability", "high", "access-control integrity",
    "cwe:915 asvs:15.3.3 api:API3",
    "The raw request body is written into a database record, so callers can set columns they should not control.",
    "Parse the body with an allowlist schema (zod `.strict()`, Pydantic model with explicit fields, DRF serializer "
    "with explicit `fields` and `read_only_fields`) and write only those fields; never pass `req.body` or "
    "`**request.json()` to the ORM.",
    ("Sending `role: 'admin'` (or another tenant's ID) in the body does not change that column.",),
)

_PRIV_MODEL = re.compile(r"(?i)user|account|member|profile|org|tenant|team|customer|employee|staff|role")
_PRIV_FIELDS = re.compile(r"\b(role|roles|isAdmin|is_admin|is_superuser|is_staff|orgId|org_id|tenantId|tenant_id|ownerId|"
                          r"owner_id|authorId|author_id|workspaceId|workspace_id|passwordHash|password_hash|hashed_password)\b")


_JS_BODY = re.compile(
    r"(?:(?:req|request)\s*\.\s*body|ctx\s*\.\s*request\s*\.\s*body|(?:req|request)\s*\.\s*(?:json|formData)\s*\(\s*\)"
    r"|c\s*\.\s*req\s*\.\s*(?:json|parseBody)\s*\(\s*\)|Object\s*\.\s*fromEntries\s*\(\s*(?:await\s+)?[\w$.]*[fF]ormData[\w$.()\s]*\))"
    r"(?:\s*[?!]?\s*\.\s*[A-Za-z_$][\w$]*)*")
_JS_COPIES = re.compile(r"(?:Object\s*\.\s*assign|(?:_|lodash)\s*\.\s*(?:assign|merge|extend|omit|clone\w*)|omit|merge|JSON\s*\.\s*parse"
                        r"|structuredClone)\s*\(")
# Positions of the written document among the arguments of each ORM method.
_DOCUMENT_ARGS = {
    "create": (0,), "createMany": (0,), "createManyAndReturn": (0,), "insert": (0,), "insertOne": (0,), "insertMany": (0,),
    "bulkCreate": (0,), "values": (0,), "set": (0,), "save": (0,), "add": (0,), "upsert": (0, 1), "update": (0, 1),
    "updateMany": (0, 1), "updateOne": (1,), "replaceOne": (1,), "findByIdAndUpdate": (1,), "findOneAndUpdate": (1,),
    "findOneAndReplace": (1,),
}
_DOCUMENT_KEYS = {"data", "values", "set", "defaults", "create", "update", "document", "$set", "$setOnInsert"}
_FILTER_KEYS = {"where", "select", "include", "orderBy", "returning"}
_CHAINED = re.compile(r"\s*[?!]?\s*\.\s*([\w$]+)\s*\(")
_NEW_RECORD = re.compile(r"\bnew\s+([A-Z][\w$]*)\s*\(")
_ASSIGN_RECORD = re.compile(r"\bObject\s*\.\s*assign\s*\(|(?<![\w$.])([A-Za-z_$][\w$]*)\s*\.\s*set\s*\(")


def _statement_end(skel: str, start: int) -> int:
    """End of the expression that starts at ``start``: a ``;``, a comma, or a closing bracket at its own depth."""
    depth, i = 0, start
    while i < len(skel):
        ch = skel[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if depth < 0 or (depth == 0 and ch in ",;"):
            break
        if depth == 0 and ch == "\n" and skel[start:i].strip() and not re.match(r"\s*(?:[.?:&|+=]|as\b)", skel[i:i + 80]):
            break
        i += 1
    return i


def _is_body(f: Any, start: int, end: int, depth: int = 0) -> bool:
    """The expression is the request body, or an object the caller can put any field into."""
    text = f.code[start:end]
    lead = len(text) - len(text.lstrip())
    awaited = re.match(r"\s*(?:await\s+)?", text)
    start += max(lead, awaited.end() if awaited else 0)
    text = re.sub(r"\s+(?:as|satisfies)\s+[\w$<>\[\].| ,]+$|!$", "", f.code[start:end].rstrip()).rstrip()
    if not text or depth > 4:
        return False
    if text.startswith("(") and lexer.find_matching(f.skel, start) == start + len(text) - 1:
        return _is_body(f, start + 1, start + len(text) - 1, depth + 1)
    if _JS_BODY.fullmatch(text):
        return True
    fallback = re.match(r"([\w$.]+)\s*(?:\|\||\?\?)", text)
    if fallback:
        return _is_body(f, start, start + fallback.end(1), depth + 1)
    if text.startswith("{"):
        return any(f.code[a:b].lstrip().startswith("...")
                   and _is_body(f, a + f.code[a:b].index("...") + 3, b, depth + 1)
                   for a, b in lexer.split_args(f.skel, start, start + len(text) - 1))
    copies = _JS_COPIES.match(text)
    if copies:
        open_idx = start + copies.end() - 1
        return any(_is_body(f, a, b, depth + 1) for a, b in lexer.split_args(f.skel, open_idx, lexer.find_matching(f.skel, open_idx)))
    if re.fullmatch(r"[A-Za-z_$][\w$]*", text):
        return _bound_to_body(f, text, start, depth)
    return False


_JS_ASSIGN = re.compile(r"(?<![\w$.])([\w$]+)(?=(\s*(?::[^=;\n]{1,200})?=(?![=>])))")
_JS_DESTRUCTURE = re.compile(r"(?<![\w$.])\{([^{}]*)\}\s*(?::[^=;\n]{1,200})?=(?![=>])")


@lru_cache(maxsize=64)
def _assignments(skel: str) -> Dict[str, List[Tuple[int, int]]]:
    """Each variable's assignments, destructured ones included, as ``(where, end of the equals sign)``."""
    out: Dict[str, List[Tuple[int, int]]] = {}
    for m in _JS_ASSIGN.finditer(skel):
        out.setdefault(m.group(1), []).append((m.start(), m.end(2)))
    for m in _JS_DESTRUCTURE.finditer(skel):
        for piece in m.group(1).split(","):
            name = re.search(r"([\w$]+)\s*(?:=.*)?$", piece, re.S)
            if name:
                out.setdefault(name.group(1), []).append((m.start(), m.end()))
    for found in out.values():
        found.sort()
    return out


def _bound_to_body(f: Any, name: str, offset: int, depth: int) -> bool:
    """The last assignment of ``name`` before ``offset`` takes the body, the rest of it, or one of its properties."""
    found = _assignments(f.skel).get(name, ())
    i = bisect_left(found, (offset, 0)) - 1
    if i < 0 or found[i][0] < js_scopes(f, offset)[-1][0]:
        return False
    return _is_body(f, found[i][1], _statement_end(f.skel, found[i][1]), depth + 1)


def _written_parts(f: Any, start: int, end: int, depth: int = 0) -> List[Tuple[int, int]]:
    """The spans of a document argument that are written: itself, or what it holds under ``data``, ``$set``, and
    similar keys."""
    text = f.code[start:end]
    open_idx = start + len(text) - len(text.lstrip())
    if f.skel[open_idx:open_idx + 1] != "{" or depth > 2:
        return [(start, end)]
    pieces = lexer.split_args(f.skel, open_idx, lexer.find_matching(f.skel, open_idx))
    keys = [re.match(r"\s*['\"]?([\w$]+)['\"]?\s*(:?)", f.code[a:b]) for a, b in pieces]
    containers = [(m, a, b) for m, (a, b) in zip(keys, pieces) if m and m.group(1) in _DOCUMENT_KEYS]
    if containers or any(m and m.group(1) in _FILTER_KEYS for m in keys):
        return [span for m, a, b in containers for span in _written_parts(f, a + m.end() if m.group(2) else a, b, depth + 1)]
    return [(open_idx, end)]


def _documents(f: Any, op: DataOp) -> Optional[List[Tuple[int, int]]]:
    """Spans of the documents the statement behind ``op`` writes; None when the statement is not found."""
    head = op.text[:op.text.find("(") + 1] if "(" in op.text else ""
    call = re.compile(r"\s*".join(re.escape(t) for t in re.findall(r"[\w$]+|[^\w\s$]", head))) if head else None
    start = f.lines.line_start(op.line)
    end = f.skel.find("\n", start)
    m = call.search(f.skel, start, (end if end >= 0 else len(f.skel)) + 2000) if call else None
    if m is None or f.line(m.start()) != op.line:
        return None
    out: List[Tuple[int, int]] = []
    open_idx = m.end() - 1
    method = re.search(r"([\w$]+)\s*\($", m.group(0))
    while method:
        close = lexer.find_matching(f.skel, open_idx)
        if close < 0:
            break
        spans = lexer.split_args(f.skel, open_idx, close)
        for i in _DOCUMENT_ARGS.get(method.group(1), ()):
            if i < len(spans):
                out += _written_parts(f, *spans[i])
        method = _CHAINED.match(f.skel, close + 1)
        open_idx = method.end() - 1 if method else -1
    return out


def _op_writes_body(f: Any, op: DataOp) -> bool:
    spans = _documents(f, op)
    return op.raw_body if spans is None else any(_is_body(f, a, b) for a, b in spans)


def _record_writes(f: Any) -> Iterator[Tuple[int, str]]:
    """``new User(req.body)`` and ``Object.assign(user, req.body)`` followed by a save: ``(offset, record)``."""
    for m, o, c in lexer.iter_calls(f.skel, _NEW_RECORD):
        spans = lexer.split_args(f.skel, o, c)
        if not spans or not _is_body(f, *spans[0]):
            continue
        before, end = f.skel[max(0, m.start() - 120):m.start()], js_scopes(f, m.start())[0][1]
        var = re.search(r"(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]+)?=\s*(?:await\s+)?$", before)
        if re.search(r"(?:save|persist|insert\w*|create)\s*\(\s*$", before) or re.match(r"\s*\)?\s*\.\s*save\s*\(", f.skel[c + 1:c + 40]) or (
                var and _saved(f, var.group(1), c, end)):
            yield m.start(), m.group(1)
    for m, o, c in lexer.iter_calls(f.skel, _ASSIGN_RECORD):
        spans = lexer.split_args(f.skel, o, c)
        if m.group(1):
            record, sources = m.group(1), spans
        else:
            record, sources = (f.code[slice(*spans[0])].strip() if spans else ""), spans[1:]
        if re.fullmatch(r"[A-Za-z_$][\w$]*", record) and any(_is_body(f, *s) for s in sources) and _saved(
                f, record, c, js_scopes(f, m.start())[0][1]):
            yield m.start(), record


_SAVES_ITSELF = re.compile(r"(?<![\w$.])([\w$]+)(?=\s*\.\s*save\s*\()")
_SAVES = re.compile(r"\b(?:save|persist)\s*\(\s*([\w$]+)\b")


def _saved(f: Any, name: str, start: int, end: int) -> bool:
    return any(last_named(pattern, f.skel, name, start, end) for pattern in (_SAVES_ITSELF, _SAVES))


@lru_cache(maxsize=64)
def _privileged_fields(code: str) -> List[str]:
    return sorted(set(_PRIV_FIELDS.findall(code)))[:5]


_SETS_BODY = re.compile(r"\b(?:req|request)\s*\.\s*body\s*=(?!=)\s*(?:await\s+)?")
# Schema calls whose result holds only declared keys: Zod's always, Joi's `value` because unknown keys are an error.
_PARSE_CALL = r"(?<![\w$.])(?!JSON\b)([\w$]+)(?:\s*\.\s*[\w$]+)*\s*\.\s*(parse|parseAsync|safeParse|safeParseAsync|validate\w*)\s*\("
_KEEPS_UNKNOWN = re.compile(r"\.\s*(?:passthrough|catchall|unknown)\s*\(|\blooseObject\s*\(|\ballowUnknown\s*:\s*true"
                            r"|^\s*z\s*\.\s*(?:any|unknown|record)\s*\(")
_STRIPS_UNKNOWN = re.compile(r"\bstripUnknown\s*:\s*true")
_SCHEMA_LIBRARIES = {"z", "zod", "Joi", "joi", "yup", "v"}


def _parsed_body_schema(code: str) -> Optional[str]:
    """The schema that ``code`` parses the request body with before it puts the result back into ``req.body``."""
    if _KEEPS_UNKNOWN.search(code) and not _STRIPS_UNKNOWN.search(code):
        return None
    for m in _SETS_BODY.finditer(code):
        call, joi = re.match(_PARSE_CALL, code[m.end():]), False
        start = m.end()
        if call is None:
            var = re.match(r"[\w$]+", code[m.end():])
            declared = re.search(rf"\b(?:const|let|var)\s+(?:{re.escape(var.group(0))}|(\{{[^{{}}]*\b{re.escape(var.group(0))}\b[^{{}}]*\}}))"
                                 rf"\s*=\s*(?:await\s+)?(?={_PARSE_CALL})", code[:m.start()]) if var else None
            if declared is None:
                continue
            start, call = declared.end(), re.match(_PARSE_CALL, code[declared.end():])
            joi = declared.group(1) is not None or re.match(r"[\w$]+\s*\.\s*value\b", code[m.end():]) is not None
        if call is None or not re.search(r"\breq(?:uest)?\b", code[start + call.end():].split(";", 1)[0]):
            continue
        if not call.group(2).startswith("validate") or joi or _STRIPS_UNKNOWN.search(code):
            return call.group(1)
    return None


def _js_definition(ctx: ScanContext, f: Any, name: str) -> Tuple[Any, str]:
    """The file that defines a name ``f`` uses, and the name there."""
    target = f.imports.get(name)
    return (f, name) if target is None else (ctx.js_files.get(target[0]), target[1])


def _keeps_unknown(ctx: ScanContext, f: Any, names: List[str]) -> Optional[bool]:
    """Whether one of the schemas lets undeclared keys through; None when no definition was found."""
    found = None
    for name in names:
        g, local = _js_definition(ctx, f, name)
        m = re.search(rf"(?<![\w$.])(?:const|let|var)\s+{re.escape(local)}\s*(?::[^=\n]+)?=(?!=)", g.skel) if g is not None else None
        if m:
            found = bool(found) or _KEEPS_UNKNOWN.search(g.code[m.end():_statement_end(g.skel, m.end())]) is not None
    return found


def _body_parsed(ctx: ScanContext, ep: Optional[Entrypoint], path: str, line: int) -> Optional[str]:
    """``"yes"`` when `req.body` holds only what a schema declares by the time ``line`` runs, ``"assumed"`` when that schema
    was not found, None when the body is raw."""
    f = ctx.js_files.get(path)
    if f is None:
        return None
    at = f.lines.line_start(line)
    key = f"sets-body:{path}"
    if key not in ctx.cache:
        ctx.cache[key] = [(m.start(), *js_scopes(f, m.start())[0]) for m in _SETS_BODY.finditer(f.code)]
    here = [start for offset, start, end in ctx.cache[key] if offset < at < end]
    steps = [(f, "", f.code[here[-1]:at])] if here else []
    home = ctx.js_files.get(ep.file) if ep is not None else None
    if ep is not None and home is not None:
        steps += [(home, "", ctx.entrypoint_code(ep))] if "<inline middleware>" in ep.middleware else []
        for text in ep.middleware:
            m = re.match(r"(?:([\w$]+)\s*\.\s*)?([\w$]+)", text)
            g, local = _js_definition(ctx, home, m.group(1) or m.group(2)) if m else (None, "")
            fn = (g.funcs.get(m.group(2) if m.group(1) else local) or g.funcs.get(m.group(2))) if m and g is not None else None
            if fn is not None:
                steps.append((home, text[m.end():], g.code[fn.start:fn.body_end]))
    for owner, arguments, code in steps:
        schema = _parsed_body_schema(code)
        if schema is None or _KEEPS_UNKNOWN.search(arguments.lstrip(" (")):
            continue
        used = re.findall(r"(?<![\w$.'\"])([A-Za-z_$][\w$]*)(?![\w$]|\s*:)", arguments) + [schema]
        if _SCHEMA_LIBRARIES & set(used):
            return "yes"
        loose = _keeps_unknown(ctx, owner, used)
        if not loose:
            return "assumed" if loose is None else "yes"
    return None


@rule(M004)
def _authz_004(ctx: ScanContext) -> Iterator[Finding]:
    def finding(ep: Optional[Entrypoint], path: str, line: int, model: str, where: str, evidence: str, unsaved: bool = False) -> Iterator[Finding]:
        parsed = _body_parsed(ctx, ep, path, line)
        if parsed == "yes":
            return
        assumed = (["Assumes the schema that replaces the body lets undeclared fields through."] if parsed else []) + (
            [f"Assumes that `{model}` is stored: the scan has no database model for it, and nothing here saves it."] if unsaved else [])
        fields = _privileged_fields(ctx.code(ep.file if ep else path))
        privileged = bool(_PRIV_MODEL.search(model) or _PRIV_MODEL.search(where) or fields)
        extra = f" (this code base has fields such as {', '.join(f'`{x}`' for x in fields)})" if fields else ""
        who = f"`{ep.id}` writes" if ep else "This code writes"
        yield ctx.finding(
            M004, path, line,
            f"{who} the raw request body into `{model or 'the record'}`, so callers can set any column, "
            f"including ownership, tenant, and privilege fields{extra}.",
            confidence="low" if assumed else "high", severity=None if privileged else "medium", evidence=[evidence],
            entrypoint=ep.id if ep else None, assumptions=assumed,
        )

    for ep in request_entrypoints(ctx):
        for op in ep.data_ops:
            path = op.file or ep.file
            f = ctx.js_files.get(path)
            if op.op in ("create", "update") and (_op_writes_body(f, op) if f is not None else op.raw_body):
                yield from finding(ep, path, op.line, op.model or "", ep.path, _op_evidence(op), op.unsaved)
    for path, line, view, serializer, columns in ctx.py_settings.get("user_serializer_writes", []):
        yield ctx.finding(
            M004, path, line,
            f"`{view}` accepts writes through `{serializer}`, whose `fields = \"__all__\"` covers the user model, so callers "
            f"can set {', '.join(f'`{c}`' for c in columns)} from the request body.", confidence="high")
    for f in js_files(ctx):
        if not _JS_BODY.search(f.code):
            continue
        for offset, record in _record_writes(f):
            line = f.line(offset)
            ep = _entrypoint_at(ctx, f.path, line)
            yield from finding(ep, f.path, line, record, ep.path if ep else f.path,
                               f"line {line}: `{' '.join(ctx.code_line(f.path, line).split())[:90]}`")


# ---------------------------------------------------------------------------
# PSC-AUTHZ-005 Tenant selected from the request without a membership check
# ---------------------------------------------------------------------------

M005 = _meta(
    5, "Tenant selected from request without membership check", "vulnerability", "high", "access-control",
    "cwe:639 asvs:8.4.1 api:API1",
    "A tenant or organization ID from the URL, body, or header selects the data, and nothing checks the caller belongs "
    "to that tenant.",
    "Check membership before using a tenant ID from the request (`requireMembership(orgId)`, "
    "`Depends(require_org_member)`), or ignore the request value and use the tenant from the caller's session/token.",
    ("A user who is not a member of org B gets 404 for /orgs/B/... routes.",),
)

_MEMBERSHIP = re.compile(r"(?i)member|membership|tenant|\borg|organization|workspace|team")


_TENANT_SLOT = re.compile(r"(?i)\b(?:org|organi[sz]ation|tenant|workspace|team|company|account)(?:_?id|_?slug)?['\"]?\s*(?:[:=]=?\s*([\w$.]+)|(?=\s*[,})]))")
_THROWS = re.compile(r"(?i)OrThrow|OrFail|get_object_or_404")
_DENIES = re.compile(r"\bif\b[^\n]*\n?[^\n]*(?:\breturn\b|\bthrow\b|\braise\b|\babort\b|\bres\s*\.)|\?\?\s*(?:\(\s*\(\s*\)\s*=>|throw)")
_CALLER = re.compile(r"(?i)\buser(?:_?id)?\b|\bsub\b|\bprincipal\b")


def _membership_checked(ctx: ScanContext, ep: Entrypoint, op: DataOp) -> bool:
    """Earlier in the handler the caller's membership in the same tenant is queried, and a miss ends the request."""
    if op.file and op.file != ep.file:
        return False
    slot = _TENANT_SLOT.search(op.text)
    tenant = (slot.group(1) or re.split(r"[^\w]", slot.group(0).strip("'\""))[0]) if slot else ""
    before = "\n".join(ctx.code_lines(ep.file)[max(0, ep.line - 1):op.line - 1])
    for m in MEMBER_QUERY.finditer(before):
        close = lexer.find_matching(before, before.index("(", m.start()))
        args = before[m.start():close + 1] if close > 0 else ""
        if not tenant or not re.search(rf"[{{,(:=]\s*{re.escape(tenant)}\s*[,}})]", args):
            continue
        if (IDENTITY_TOKEN.search(args) or _CALLER.search(args)) and (_THROWS.search(m.group(0)) or _DENIES.search(before[close:])):
            return True
    return False


@rule(M005)
def _authz_005(ctx: ScanContext) -> Iterator[Finding]:
    for ep in request_entrypoints(ctx):
        if ep.authz == "resource" or set(ep.tags) & _SKIP_TAGS:
            continue
        if any(_MEMBERSHIP.search(ev) for ev in ep.authz_evidence):
            continue
        for op in ep.data_ops:
            if not op.tenant_from_request or _membership_checked(ctx, ep, op):
                continue
            yield ctx.finding(
                M005, op.file or ep.file, op.line,
                f"`{ep.id}` selects `{op.model or 'records'}` by a tenant ID taken from the request without checking that "
                "the caller belongs to that tenant, so any user can read another organization's data by changing the ID.",
                confidence="high" if ep.authz == "none" else "medium",
                evidence=[_op_evidence(op)], entrypoint=ep.id,
            )


# ---------------------------------------------------------------------------
# PSC-AUTHZ-006 Authorization decided from a client-supplied role
# ---------------------------------------------------------------------------

M006 = _meta(
    6, "Authorization decided from client-supplied role or privilege flag", "vulnerability", "high",
    "privileged-access", "cwe:807 asvs:8.3.1",
    "A role, admin flag, or permission sent by the client decides access, or the client chooses its own role.",
    "Read roles and permissions only from server-side state (the session, a verified token, or the database), and "
    "assign roles from server-side data such as the invitation record.",
    ("A request with `role: 'admin'` in the body, query, or headers does not gain admin access.",),
)

_PRIV_NAME = r"(?:x-)?(?:role|roles|is_?admin|isAdmin|admin|permissions?|scopes?|privileges?|access_?level|user_?type)"
_JS_REQ_PRIV = re.compile(
    r"\breq\s*\.\s*(?:body|query|headers|params|cookies)\s*(?:\.\s*|\[\s*['\"])" + _PRIV_NAME + r"\b(?!\s*=[^=])", re.I)
_PY_REQ_PRIV = re.compile(
    r"\brequest\s*\.\s*(?:headers|query_params|args|form|json|cookies|GET|POST|data)\b[^\n]{0,30}?['\"]" + _PRIV_NAME + r"['\"]",
    re.I)
_JS_DESTRUCTURED = re.compile(r"\{([^{}=;]*)\}\s*=\s*(?:req|request)\s*\.\s*(?:body|query|headers|params|cookies)\b(?!\s*[.\[(])")
_PRIV_FLAG = re.compile(r"(?i)^(?:x-)?(?:is_?)?(?:admin|superuser|staff)$")
_PRIV_LITERAL = re.compile(r"(?i)admin|owner|super|root|staff|moderator|manager|operator|internal|system|service|\*")
_AFTER_READ = re.compile(r"['\"]?\s*\]|['\"]?\s*(?:,[^)\n]*)?\)")
_EQ_AFTER = re.compile(r"\s*(===?|!==?)\s*(['\"`])([\w:*-]+)\2")
_EQ_BEFORE = re.compile(r"(['\"`])([\w:*-]+)\1\s*(===?|!==?)\s*$")
_HAS_AFTER = re.compile(r"\s*[?!]?\s*\.\s*includes\s*\(\s*(['\"])([\w:*-]+)\1")
_IN_BEFORE = re.compile(r"(!?)\s*\[([^\]\[]*)\]\s*\.\s*includes\s*\(\s*$")
_IN_AFTER = re.compile(r"\s+(not\s+)?in\s*[(\[{]([^)\]}]*)[)\]}]")
_TRUTH_AFTER = re.compile(r"\s*(?:\)|&&|\|\||\?(?!\.)|:|\band\b|\bor\b|$)")
_REJECTS_INPUT = re.compile(r"\b4(?:00|22)\b|BadRequest|ValidationError|(?i:invalid|required|must be)")
_FILTERS = re.compile(r"[\s{]*(?:[\w$]+\s*\.\s*)*(?:where|filter|query|params|conditions?|qs?)\w*\s*(?:[.\[][\w$.'\"\]]*\s*)?(?:=(?!=)|\.\s*(?:where|filter|andWhere))")
_ROLE_KEYS = r"role|roles|isAdmin|is_admin|permissions|is_superuser|is_staff"
_ROLE_FROM_BODY = re.compile(
    r"\b(?:role|roles|isAdmin|is_admin|permissions|is_superuser|is_staff)\s*:\s*req\s*\.\s*(?:body|query)\b|"
    r"\b(?:role|is_admin|is_superuser|is_staff)\s*=\s*(?:payload|body|data|request\.json\(\))\s*(?:\.|\[\s*['\"])(?:role|is_admin)"
)


def _entrypoint_at(ctx: ScanContext, path: str, line: int):
    for ep in ctx.entrypoints:
        if ep.file == path and ep.line <= line <= max(ep.line, ep.end_line):
            return ep
    return None


def _privilege_test(head: str, tail: str, flag: bool) -> Optional[bool]:
    """Whether the code around a client value tests it for a privilege: None when it does not, else True when the
    test is negated."""
    m = _EQ_AFTER.match(tail)
    if m:
        return m.group(1).startswith("!") if _PRIV_LITERAL.search(m.group(3)) else None
    m = _EQ_BEFORE.search(head)
    if m:
        return m.group(3).startswith("!") if _PRIV_LITERAL.search(m.group(2)) else None
    m = _HAS_AFTER.match(tail)
    if m:
        return head.rstrip().endswith("!") if _PRIV_LITERAL.search(m.group(2)) else None
    m = _IN_BEFORE.search(head)
    if m:
        return bool(m.group(1)) if _PRIV_LITERAL.search(m.group(2)) else None
    m = _IN_AFTER.match(tail)
    if m:
        return bool(m.group(1)) if _PRIV_LITERAL.search(m.group(2)) else None
    if flag and _TRUTH_AFTER.match(tail) and re.search(r"(?:\(|!|&&|\|\||\bif|\bnot|\band|\bor|\breturn)\s*$", head):
        return re.search(r"(?:!|\bnot)\s*$", head) is not None
    return None


def _branch(code: str, skel: Optional[str], start: int, line: str) -> Optional[str]:
    """Source that runs when the ``if`` around ``start`` holds; None outside an ``if``."""
    if skel is None:
        head = re.match(r"(\s*)(?:el)?if\b", line)
        if not head:
            return None
        after = code[code.find("\n", start) + 1:].split("\n")[:6]
        body = []
        for text in after:
            if text.strip() and len(text) - len(text.lstrip()) <= len(head.group(1)):
                break
            body.append(text)
        return line.rpartition(":")[2] + "\n" + "\n".join(body)
    for m in reversed(list(re.finditer(r"\bif\s*\(", skel[max(0, start - 300):start]))):
        open_idx = max(0, start - 300) + m.end() - 1
        close = lexer.find_matching(skel, open_idx)
        if not open_idx < start < close:
            continue
        body = close + 1 + len(skel[close + 1:]) - len(skel[close + 1:].lstrip())
        end = lexer.find_matching(skel, body) if skel[body:body + 1] == "{" else _statement_end(skel, body)
        return code[body:min(end if end > 0 else body + 400, body + 400)]
    return None


def _trusts_client_privilege(code: str, skel: Optional[str], start: int, end: int, flag: bool) -> bool:
    """The value read from the request at ``code[start:end]`` decides access: its test grants something, or a failed
    test answers 401/403. Validation (400/422), presence checks, query filters, and refusing to grant a role are not
    decisions."""
    line_start = code.rfind("\n", 0, start) + 1
    line_end = code.find("\n", end)
    line = code[line_start:line_end if line_end >= 0 else len(code)]
    read = _AFTER_READ.match(code, end) if skel is None or code[end:end + 1] in "'\"" else None
    tail = code[read.end() if read else end:line_start + len(line)]
    head = code[line_start:start]
    negated = _privilege_test(head, tail, flag)
    if negated is None:
        return False
    branch = _branch(code, skel, start, line)
    if branch is None:
        return not _IN_BEFORE.search(head) or re.search(r"(?i)(?:admin|allow|authori|grant|privileg)\w*\s*=[^=]", head) is not None
    if FORBID.search(branch):
        return negated
    return not negated and not _REJECTS_INPUT.search(branch) and not _FILTERS.match(branch)


def _client_privilege_reads(ctx: ScanContext, path: str) -> Iterator[Tuple[int, int, bool]]:
    """``(start, end, is a flag)`` for each read of a role, scope, or admin flag sent by the client."""
    code, f = ctx.code(path), ctx.js_files.get(path)
    for pattern in (_JS_REQ_PRIV, _PY_REQ_PRIV):
        for m in pattern.finditer(code):
            name = re.search(_PRIV_NAME + r"['\"]?$", m.group(0), re.I)
            end = m.end() - (1 if pattern is _PY_REQ_PRIV else 0)
            yield m.start(), end, bool(name and _PRIV_FLAG.match(name.group(0).strip("'\"")))
    for var, reads in _destructured(f.code).items() if f is not None else ():
        spans = [(end, js_scopes(f, start)[0][1]) for start, end, name in reads if re.fullmatch(_PRIV_NAME, name, re.I)]
        flag = any(_PRIV_FLAG.match(name) for _, _, name in reads)
        read_to = 0
        for start, end in spans:  # in order, so a use that two of them reach is read once
            for use in named_between(_JS_USE, f.skel, var, max(start, read_to), end):
                yield use.start(), use.end(), flag
            read_to = max(read_to, end)


_JS_USE = re.compile(r"(?<![\w$.])([\w$]+)(?![\w$])(?!:)")


@lru_cache(maxsize=64)
def _destructured(code: str) -> Dict[str, List[Tuple[int, int, str]]]:
    """``const { role: r } = req.body``: each variable, with ``(start, end, name of the property)`` of the statements."""
    out: Dict[str, List[Tuple[int, int, str]]] = {}
    for m in _JS_DESTRUCTURED.finditer(code):
        for piece in m.group(1).split(","):
            name, _, local = (x.strip().strip("'\"") for x in piece.partition(":"))
            out.setdefault(local or name, []).append((m.start(), m.end(), name))
    return out


def _role_from_destructured_body(f: Any, op: DataOp) -> bool:
    """``const { email, role } = req.body`` written as ``{ email, role }``."""
    for a, b in _documents(f, op) or ():
        for m in re.finditer(rf"[{{,]\s*(?:(?:{_ROLE_KEYS})\s*:\s*)?({_ROLE_KEYS})\s*(?=[,}}])", f.skel[a:b]):
            reads = _destructured(f.code).get(m.group(1), ())
            i = bisect_left(reads, (a, 0, "")) - 1
            if i >= 0 and reads[i][0] >= js_scopes(f, a)[0][0]:
                return True
    return False


_CLIENT_FOLDER = re.compile(r"(?i)(?:^|/)(?:components|hooks|frontend|client|ui|views|widgets|store|stores)/")
_READS_REQUEST = re.compile(r"\breq(?:uest)?\s*\.\s*(?:body|query|params|json|formData|headers|cookies)\b")
# `addChat(`, `messages.create(`, `ChatMessage(`: the call that a chat message goes to, with the role its author has in the chat.
_TAKES_A_MESSAGE = re.compile(
    r"(?i)(?:chat|message|msg|prompt)s?(?:\.(?:objects\.)?(?:create|add|append|insert|push|save|send)"
    r"(?:_?(?:message|msg|chat|turn|prompt|reply|response|one|many|all|async)s?)*)?$")
_TAKES_A_PERSON = re.compile(r"(?i)member|participant|invit|user|admin|account|profile|owner|moderator|operator|staff|employee|person|people|"
                             r"collaborator|contact|customer|role|student|teacher|author|patient|doctor")
_OF_A_PERSON = re.compile(r"(?i)e_?mail|password|(?:user|first|last)_?name")
# The table that a chain of calls writes to: `db.update(users).set(`, `supabase.from('users').update(`, `knex('users').insert(`.
_CALL_CHAIN = re.compile(r"(?:[\w$.]|\([^()]*\))+$")
_CHAIN_TABLE = re.compile(r"(?i)(?:from|into|table|collection|model|update|insert|query|knex|db)\(\s*['\"`]?([\w.]+)['\"`]?\s*\)")


@lru_cache(maxsize=256)
def _keys(skel: str, open_idx: int) -> FrozenSet[str]:
    """Names of the properties of an object, or of the arguments of a call, that opens at ``open_idx``."""
    close = lexer.find_matching(skel, open_idx)
    items = lexer.split_args(skel, open_idx, close) if close > 0 else []
    return frozenset(m.group() for m in (re.match(r"[\w$]+(?=\s*(?:[:=]|$))", skel[a:b]) for a, b in items) if m)


def _writes_a_person(code: str, end: int) -> bool:
    """Whether the chain of calls that ends at ``end`` writes to a table of people."""
    chain = _CALL_CHAIN.search(re.sub(r"\s*(\.)\s*|<[\w$.\[\]]{1,60}>(?=\()", r"\1", code[max(0, end - 160):end].rstrip()))
    return chain is not None and any(_TAKES_A_PERSON.search(table) and not _TAKES_A_MESSAGE.search(table)
                                     for table in _CHAIN_TABLE.findall(chain.group()))


def _is_chat_role(code: str, skel: str, start: int) -> bool:
    """Whether the ``role`` that is written at ``start`` belongs to a chat message and not to a person."""
    if skel[max(0, start - 200):start].rstrip()[-1:] not in tuple("({,"):
        return False  # `user.role = data.role`, `const role = body.role`
    message = False
    for at in lexer.openers(skel, start, 5):
        before = skel[max(0, at - 160):at].rstrip()
        if skel[at] == "[":
            message = message or re.search(r"\bmessages\s*[:=]$", before) is not None
            continue
        keys = _keys(skel, at)
        if any(_OF_A_PERSON.search(key) for key in keys):
            return False
        message = message or ("content" in keys and "name" not in keys)  # an author has a name and a content too
        callee = re.search(r"[\w$.]+$", before) if skel[at] == "(" else None
        if callee and callee.group() != "dict":
            return (message or _TAKES_A_MESSAGE.search(callee.group()) is not None) and not (
                _TAKES_A_PERSON.search(callee.group()) or _writes_a_person(code, at))
    return message


@rule(M006)
def _authz_006(ctx: ScanContext) -> Iterator[Finding]:
    chooses = "The caller chooses its own role from the request body, so anyone can grant themselves elevated privileges."

    def may_assign(ep: Optional[Entrypoint]) -> bool:
        return ep is not None and (ep.authz in ("role", "permission", "resource")
                                   or ("admin" in ep.tags and _ADMIN_SEGMENT.search(ep.path) is not None))

    for path in ctx.paths(CODE):
        code = ctx.code(path)
        if CLIENT_DIRECTIVE.match(code):
            continue
        f = ctx.js_files.get(path)
        for start, end, flag in _client_privilege_reads(ctx, path):
            if _trusts_client_privilege(code, f.skel if f is not None else None, start, end, flag):
                yield ctx.finding(M006, path, ctx.line_of(path, start),
                                  "An access decision trusts a role or privilege value sent by the client, so any "
                                  "caller can claim it.", confidence="high")
        roles = list(_ROLE_FROM_BODY.finditer(code))
        skel = f.skel if f is not None else lexer.skeleton_py(code) if roles else ""
        # Only the folder says that this runs in a browser, where nobody can grant himself anything.
        in_browser = bool(roles) and f is not None and _CLIENT_FOLDER.search(path) is not None and not _READS_REQUEST.search(code)
        for m in roles:
            line = ctx.line_of(path, m.start())
            ep = _entrypoint_at(ctx, path, line)
            if not may_assign(ep) and not _is_chat_role(code, skel, m.start()):
                yield ctx.finding(M006, path, line, chooses, confidence="high" if ep is not None else "low" if in_browser else "medium",
                                  entrypoint=ep.id if ep is not None else None)
    for ep in request_entrypoints(ctx):
        for op in ep.data_ops if not may_assign(ep) else ():
            f = ctx.js_files.get(op.file or ep.file)
            if f is not None and op.op in ("create", "update") and _role_from_destructured_body(f, op):
                yield ctx.finding(M006, f.path, op.line, chooses, confidence="high", entrypoint=ep.id)


# ---------------------------------------------------------------------------
# PSC-AUTHZ-007 Hardcoded role checks scattered across the code base
# ---------------------------------------------------------------------------

M007 = _meta(
    7, "Hardcoded role checks scattered across the codebase", "architectural-risk", "low", "access-control",
    "asvs:8.1.1",
    "Role string comparisons are spread across many files, so the access policy is implicit and hard to audit or change.",
    "Centralize decisions behind one policy function or engine (`can(user, action, resource)`), keep the role-to-"
    "permission mapping in one place (code or policy-as-code such as OPA/Rego, Cedar, or a policy service), and test "
    "it as a table.",
    ("A table-driven test covers every role x action pair in the central policy.",),
)

_NON_AUTHZ_ROLE_PATH = re.compile(r"(?i)(?:^|/)(?:migrations?|alembic/versions|seeds?|fixtures?)(?:/|$)")
_NON_AUTHZ_RECEIVER = frozenset({
    "message", "messages", "msg", "msgs", "prompt", "prompts", "turn", "turns", "chunk", "delta", "part", "entry",
    "utterance", "completion", "choice", "chat", "conversation", "dialog", "dialogue", "transcript", "history", "content",
    "el", "elem", "element", "node", "target", "button", "widget", "component", "aria",
    "server", "host", "cluster", "replica", "instance", "peer", "endpoint", "database", "db", "connection", "socket",
    "stream", "channel", "migration", "branch", "container", "pod", "worker", "edge", "link",
})
_LLM_ONLY_ROLES = frozenset({
    "assistant", "tool", "function", "model", "human", "ai", "bot", "chatbot", "tool_call", "tool-call",
    "tool_result", "tool-result", "tool_use", "tool-use", "function_call", "function-call", "thought", "observation",
})
_NON_RBAC_ROLES = _LLM_ONLY_ROLES | frozenset({
    "main", "primary", "secondary", "replica", "standby", "leader", "follower", "source", "target", "origin",
    "destination", "master", "slave", "sender", "receiver", "publisher", "subscriber", "producer", "consumer",
    "client", "server", "upstream", "downstream", "proxy", "gateway", "fallback", "backup", "default", "none",
    "unknown", "other", "auto",
    "button", "dialog", "alert", "checkbox", "combobox", "grid", "heading", "listbox", "menu", "menuitem",
    "navigation", "option", "presentation", "radio", "region", "scrollbar", "searchbox", "separator", "slider",
    "status", "switch", "tab", "table", "tablist", "tabpanel", "textbox", "toolbar", "tooltip", "tree",
})
_LLM_AMBIGUOUS_ROLES = frozenset({"user", "system", "developer"})
_LLM_CHAT_CONTEXT = re.compile(r"(?i)\b(?:messages?|chat|prompt|completion|conversation|openai|anthropic|langchain|llm|assistant)\b")
_ROLE_LIT = re.compile(r"['\"]([\w-]+)['\"]")
_ROLE_RECEIVER_BEFORE = re.compile(r"([A-Za-z_$][\w$]*)\s*[?!]?\.\s*$")
_ROLE_RECEIVER_IN = re.compile(r"([A-Za-z_$][\w$]*)\s*[?!]?\.\s*(?:role|roles|user_?role|userRole)\b")


def _is_non_authz_role_check(code: str, m: re.Match, file_has_llm_roles: bool) -> bool:
    text = m.group(0)
    literals = [lit.lower() for lit in _ROLE_LIT.findall(text)]
    if not literals:
        return False
    if any(lit in _LLM_ONLY_ROLES for lit in literals) or all(lit in _NON_RBAC_ROLES for lit in literals):
        return True
    explicit_user_role = bool(re.search(r"(?i)\buser_?role\b", text))
    recv = ""
    if not explicit_user_role:
        rm = _ROLE_RECEIVER_IN.search(text)
        if rm:
            recv = rm.group(1)
        else:
            bm = _ROLE_RECEIVER_BEFORE.search(code[max(0, m.start() - 40):m.start()])
            if bm:
                recv = bm.group(1)
        if recv:
            words = name_words(recv)
            if words and words[-1] in _NON_AUTHZ_RECEIVER:
                return True
    if all(lit in _LLM_AMBIGUOUS_ROLES for lit in literals):
        if file_has_llm_roles:
            return True
        if not recv or len(recv) <= 2 or recv.lower() in ("item", "row", "obj", "val", "entry"):
            lo = max(0, code.rfind("\n", 0, max(0, m.start() - 120)))
            hi = code.find("\n", min(len(code), m.end() + 120))
            window = code[lo: hi if hi >= 0 else len(code)]
            if _LLM_CHAT_CONTEXT.search(window):
                return True
    return False


@rule(M007)
def _authz_007(ctx: ScanContext) -> Iterator[Finding]:
    sites: Dict[Tuple[str, int], str] = {}
    for path in ctx.paths(CODE):
        if _NON_AUTHZ_ROLE_PATH.search(path):
            continue
        code = ctx.code(path)
        matches = [(m, m.group(1)) for pattern in ROLE_COMPARISONS for m in pattern.finditer(code)]
        if not matches:
            continue
        file_has_llm = any(
            any(lit.lower() in _LLM_ONLY_ROLES for lit in _ROLE_LIT.findall(m.group(0)))
            for m, _ in matches
        )
        for m, role in matches:
            if _is_non_authz_role_check(code, m, file_has_llm):
                continue
            sites.setdefault((path, m.start()), role)
    files = {p for p, _ in sites}
    if len(sites) < 5 or len(files) < 3:
        return
    lines = sorted({(p, ctx.line_of(p, off)) for p, off in sites})
    counts = Counter(sites.values())
    summary = ", ".join(f"'{role}' x{n}" for role, n in counts.most_common(6))
    path, line = lines[0]
    yield ctx.finding(
        M007, path, line,
        f"{len(sites)} hardcoded role checks across {len(files)} files ({summary}); the access policy lives in scattered "
        "string comparisons, so changes and audits must find every one.",
        confidence="high", project_key="*", evidence=[f"{p}:{n}" for p, n in lines[:10]],
    )


# ---------------------------------------------------------------------------
# PSC-AUTHZ-008 Sensitive fields exposed without field-level filtering
# ---------------------------------------------------------------------------

M008 = _meta(
    8, "Sensitive fields exposed without field-level filtering", "vulnerability", "medium", "data-minimisation",
    "asvs:8.2.3 asvs:15.3.1 api:API3",
    "A user-like record is returned whole, so password hashes, internal flags, and other private columns reach clients.",
    "Return an explicit response shape: `select`/`omit` in Prisma, a DTO or `toPublicUser()`, a Pydantic "
    "`response_model`, or a DRF serializer with an explicit `fields` list that excludes secrets and privilege flags.",
    ("The response body never contains password hashes or privilege flags.",),
)

_USERISH_MODEL = re.compile(r"(?i)^(?:\w*user|users|member|members|profile|profiles|employee|employees|staff|patient|"
                            r"patients|person|people|customer|customers|admin|admins)$")
_RELATED_USER = re.compile(r"\binclude\s*:\s*\{[^}]*\b(?:author|owner|user|users|creator|createdBy|members?|assignee)\s*:\s*true")
_SHAPED = re.compile(r"\b(?:select|omit|exclude|projection|attributes)\s*:|\.\s*(?:select|addSelect|project)\s*\(\s*(?!['\"]\+)")
# Mongoose's second argument names the fields to return: `findById(id, 'name email')`, `findOne(filter, { password: 0 })`.
_PROJECTION = re.compile(r"\.\s*(?:findById|findOne|find)\s*\((?:[^(){}]|\{[^{}]*\}|\([^()]*\))*?,\s*(?:['\"][^+]|\{[^{}]*:\s*[01]\b)")
_DTO = re.compile(r"(?i)toDTO|toDto|serializ|toJSON|\bpick\s*\(|\bomit\s*\(|sanitiz|toPublic|PUBLIC_|publicUser|"
                  r"present\w*\(|transform\w*\(")


def _returned(code: str, var: str) -> bool:
    """True when ``var`` itself (not one of its properties) is sent in a response."""
    v = re.escape(var)
    whole = rf"{v}\s*[,)}}]"
    return re.search(
        rf"\b(?:json|send)\s*\(\s*(?:{whole}|\{{\s*{whole}|\{{[^;]*?(?:[{{,]\s*{whole}|:\s*{whole}))"
        rf"|\breturn\s+{v}\s*;?\s*$|\b(?:Response|NextResponse)\s*\.\s*json\s*\(\s*{whole}",
        code, re.M) is not None


_REMOVES_FIELD = re.compile(r"(?<![\w$.])(delete\s+)?([\w$]+)\s*(?:\.\s*([\w$]+)|\[\s*['\"]([\w$]+)['\"]\s*\])(\s*=\s*(?:undefined|null)\b)?")
_PASSWORD_FIELD = re.compile(r"(?i)passw|pwd|hash")
# Reads that give a plain object. `delete` does not take a field out of the JSON of a Mongoose or Sequelize record.
_PLAIN_RECORD = re.compile(r"findUnique|findFirst|findMany|\.\s*(?:lean|toObject)\s*\(|\bselect\s*\(")


def _password_removed(f: Any, op: DataOp, var: str) -> str:
    """The password field that is always taken off the record between the read and the response, if one is."""
    read = f.lines.line_start(op.line)
    end, blocks = js_scopes(f, read)[0][1], lexer.openers(f.skel, read, 12)
    for m in _REMOVES_FIELD.finditer(f.code, read, end):
        field = m.group(3) or m.group(4)
        taken = bool(m.group(5)) or (bool(m.group(1)) and _PLAIN_RECORD.search(op.text) is not None)
        if m.group(2) != var or not taken or not _PASSWORD_FIELD.search(field) or lexer.openers(f.skel, m.start(), 1) != blocks[:1]:
            continue
        line_start = f.code.rfind("\n", 0, m.start()) + 1
        if re.search(r"(?:^|[;{}])\s*$", f.code[line_start:m.start()]) and not _returned(f.code[read:m.start()], var):
            return field
    return ""


@rule(M008)
def _authz_008(ctx: ScanContext) -> Iterator[Finding]:
    for ep in request_entrypoints(ctx):
        if "returns-identity-object" in ep.tags:
            yield ctx.finding(M008, ep.file, ep.line,
                              f"`{ep.id}` returns the ORM user object without a response model, so every column "
                              "(including password hashes and privilege flags) is serialized.",
                              confidence="low", entrypoint=ep.id)
            continue
        if ep.file not in ctx.js_files:
            continue
        code = ctx.entrypoint_code(ep)
        if _DTO.search(code):
            continue
        for op in ep.data_ops:
            if op.op not in ("read", "list"):
                continue
            related = bool(_RELATED_USER.search(op.text))
            if not related and (not _USERISH_MODEL.search(op.model or "") or _SHAPED.search(op.text) or _PROJECTION.search(op.text)):
                continue
            assigned = re.search(r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*(?:await\s+)?$",
                                 ctx.line_text(ep.file, op.line)[: ctx.line_text(ep.file, op.line).find(op.text[:12])])
            direct = re.search(r"\b(?:json|send)\s*\(\s*(?:await\s+)?" + re.escape(op.text[:20]), code)
            if not (direct or (assigned and _returned(code, assigned.group(1)))):
                continue
            removed = _password_removed(ctx.js_files[ep.file], op, assigned.group(1)) if assigned and not direct else ""
            if removed:
                yield ctx.finding(M008, ep.file, op.line,
                                  f"`{ep.id}` returns the full `{op.model}` record after removing `{removed}`, so any other private "
                                  "field, such as a token or a privilege flag, still reaches the client.",
                                  confidence="low", evidence=[_op_evidence(op)], entrypoint=ep.id,
                                  assumptions=["Assumes the record has other fields the client should not see."])
                continue
            what = "a related user record (`include: { …: true }`)" if related else f"the full `{op.model}` record"
            yield ctx.finding(M008, ep.file, op.line,
                              f"`{ep.id}` returns {what} without selecting fields, so password hashes, tokens, and "
                              "privilege flags reach the client.",
                              confidence="medium", evidence=[_op_evidence(op)], entrypoint=ep.id)
    for path, line, model in ctx.py_settings.get("serializers_all_fields", []):
        if _USERISH_MODEL.search(model.split(".")[-1]) or model.endswith("get_user_model"):
            yield ctx.finding(M008, path, line,
                              f"The `{model}` serializer uses `fields = \"__all__\"`, exposing every column (password "
                              "hash, superuser and staff flags, groups) wherever it is used.", confidence="medium")


# ---------------------------------------------------------------------------
# PSC-AUTHZ-009 Authorization fails open
# ---------------------------------------------------------------------------

M009 = _meta(
    9, "Authorization fails open on error", "vulnerability", "high", "access-control", "cwe:636 asvs:V16.5",
    "When the authorization check throws (policy service down, token parse error), the code allows the request.",
    "Deny on error: return `false`/403 from the catch block, log the failure, and alert. If availability matters, "
    "cache the last known decision with a short TTL instead of allowing everything.",
    ("When the policy service is unreachable, the protected endpoint returns 403/503, not 200.",),
)

# Names of functions whose true (or whose `next()`) lets the caller through.
_DECIDES = re.compile(
    r"(?i)(?:^|[._])(?:can|may)(?:[A-Z_]|$)|allow(?:ed|s)?|permi(?:t|ssion)|authori[sz]|authenticat|guard|policy|(?:^|_)acl|"
    r"^auth(?:_?(?:middleware|guard|check|required|user))?$|"
    r"(?:has|check|verify|validate|require|ensure|assert|enforce|is|with|protect)_?\w*?(?:access(?!ib|_?log)|role|scope|session|auth(?!or(?!i))|"
    r"jwt|token|login|admin|owner|member)")
_TRUE_DENIES = re.compile(r"(?i)expired|^(?!.*(?:verif|valid|check|ensure|require)).*expir(?:ing|es)|denied|revoked|blocked|locked|invalid|stale|banned|disabled|suspended|forbidden|missing|"
                          r"limited|(?:^|[._])is_?\w{0,60}required$")
_OPTIONAL = re.compile(r"(?i)optional|maybe|attach|lenient|anonymous")
# Rate limits, robots.txt, liveness and file modes: letting these through on an error gives nobody access to anything.
_NOT_ACCESS = r"RobotFileParser|can_fetch|robots\.txt|rate_?limit|throttl|heartbeat|check_environment_permissions|os\.access|\b[WRX]_OK\b"
_NON_AUTHZ_FAILOPEN = re.compile(rf"(?i){_NOT_ACCESS}")
_NON_AUTHZ_CALL = re.compile(rf"(?i)(?<![\w$.])[\w$.]{{0,80}}?(?:{_NOT_ACCESS})[\w$.]*(?:\s*\()?")
_IDENTIFIES_CALLER = re.compile(
    r"(?i)(?<![\w$])\w{0,60}?(?:verif|auth|token(?!_?bucket)|jwt|session|credential|api_?key|role|permi|admin|owner)\w*\s*\(|"
    r"(?<![\w$])(?:sessions|session_?\w+|tokens|auth\w*|jwt|jose|polic(?:y|ies))\s*\.\s*\w+\s*\(|"
    r"\b(?:req|request|ctx|g|res\s*\.\s*locals)\s*\.\s*(?:user|auth|session)\w*\s*=(?!=)")
# What may be the check beside a rate limit: a call that does more than answer, log, or convert, a look into a table of what is
# allowed, a comparison of two values, or a field of the caller that is tested or returned.
_MAY_CHECK = re.compile(
    r"(?i)(?<![\w$.])(?!(?:if|while|for|switch|return|await|and|or|not|in|next|str|int|float|len|bool|print|number|string|boolean)\s*\(|"
    r"(?:(?:self|this)\s*\.\s*)?_?(?:log|logger|logging|console|metrics?|time|date|datetime|json|math|res|response|reply|nextresponse)\s*\.)"
    r"[\w$][\w$.]*\s*\(|"
    r"\b\w*(?:allow|permi|grant|polic|role|access)\w*\s*\[|"
    r"[\w$)\]]\s*[!=]==?\s*(?!(?:true|false|null|none|undefined)\b)[A-Za-z_$]|"
    r"(?:\b(?:return|if|and|or|not)\b|[!(]|&&|\|\|)\s*(?:(?:req|request|ctx)\s*\.\s*)?(?:user|caller|principal|member|viewer|actor)\s*\??\.")
_NAMES_CALLER = re.compile(r"(?i)(?<![A-Za-z])(?:user|uid|caller|principal|member|viewer|actor)(?![a-z])")
_CHECKS = re.compile(
    r"(?i)verif|check|allow|permi[ts]|authori[sz]|authenticat|polic|enforce|\bcan\w*\s*\(|"
    r"jwt|session|token|role|access|user|owner|member|admin|tenant|principal|scope|claims|decision|\bresult\b|\bresp\b"
)
_CATCH = re.compile(r"\bcatch\s*(?:\(\s*[\w$]*\s*(?::\s*[\w$]+)?\s*\))?\s*\{")
_FAIL_OPEN_JS = re.compile(r"\breturn\s+true\b|(?<![\w$.])next\s*\(\s*\)|\b(?:allowed|authorized|isAllowed|permitted|"
                           r"isAuthorized|hasAccess)\s*=\s*true\b|\bresolve\s*\(\s*true\s*\)")
_CATCH_TRUE = re.compile(r"\.\s*catch\s*\(\s*(?:async\s*)?\(?[\w$\s,:]*\)?\s*=>\s*(?:\{\s*return\s+)?(?:true\b|next\s*\(\s*\))")
_CLEARS_USER = re.compile(r"\b(?:req|request|ctx|res\s*\.\s*locals)\s*\.\s*(?:user|auth|session)\s*=\s*(?:null|undefined)\b"
                          r"|\b(?:req|request|ctx|res\s*\.\s*locals)\s*\.\s*(?:isAuth|isAuthenticated|authenticated|isLoggedIn|loggedIn)"
                          r"\s*=\s*false\b")
_LEAVES = re.compile(r"\breturn\b|\bthrow\b|=\s*false\b|\bnext\s*\(\s*\w|\bres\s*\.|\bprocess\s*\.\s*exit")


def _decides(name: str, *, allow_next: bool = False) -> bool:
    return bool(_DECIDES.search(name)) and (allow_next or not _TRUE_DENIES.search(name)) and not _OPTIONAL.search(name)


def _access_doubt(name: str, try_body: str) -> str:
    """How likely it is that a function which fails open decides something else than access, as a rate limit does.

    Returns "sure" when all that the ``try`` does says so, "maybe" when only a name does or when the body also holds something
    that could be the check, and "" when the ``try`` looks at the caller or nothing speaks of another subject.
    """
    in_name, in_body = _NON_AUTHZ_FAILOPEN.search(name), _NON_AUTHZ_FAILOPEN.search(try_body)
    if not in_name and not in_body:
        return ""
    rest = _NON_AUTHZ_CALL.sub(";", try_body)
    if any(p.search(rest) for p in (PERMISSION_CALL, AUTHN_CALL, ROLE_GATES, _IDENTIFIES_CALLER, *ROLE_COMPARISONS)):
        return ""
    return "sure" if in_body and not _MAY_CHECK.search(rest) else "maybe"


def _js_fails_open(f: Any, name: str, try_body: str, catch: Tuple[int, int]) -> Optional[int]:
    """Offset of the statement in the catch block that lets the request through."""
    has_perm = bool(PERMISSION_CALL.search(try_body))
    hit = _FAIL_OPEN_JS.search(f.code, *catch)
    if hit is None:
        return None
    if not name:  # an inline middleware: only an authorization call says what it decides
        return hit.start() if has_perm else None
    is_next = bool(re.match(r"next\s*\(", hit.group(0)))
    if not _decides(name, allow_next=is_next) or not (_CHECKS.search(try_body) or has_perm):
        return None
    anonymous = _CLEARS_USER.search(f.code, *catch) and not re.match(r"(?i)require|ensure|assert|enforce|protect", name)
    return None if anonymous else hit.start()


_JS_ALLOWED = re.compile(r"\b(?:let|var)\s+([A-Za-z_$][\w$]*)(?=\s*(?::[^=\n]{1,200})?=\s*true\b)")
# Playwright and Puppeteer ask the page of a browser. Flag and policy clients have methods of the same names.
_ON_A_PAGE = re.compile(r"\.\s*(?:evaluate|isDisabled|isVisible|isEnabled|isChecked|waitFor|click|locator)\s*\(")
_PAGE_CALL = re.compile(r"(?<![\w$.])(?:page|frame|locator)\s*" + _ON_A_PAGE.pattern + r"|\.\s*locator\s*\(")
_READS_CALLER = re.compile(r"(?i)(?<![A-Za-z])(?:(?:user|caller|principal|member|viewer|actor)\s*[?!]?\.|session\s*[?!]?\.\s*(?:user|account|member))")


def _js_default_allow(f: Any, try_open: int, try_body: str, catch: Tuple[int, int]) -> Optional[int]:
    """Offset of ``let allowed = true`` when only the try block's authorization call can change it."""
    m = re.search(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?!=)\s*(?:await\s+)?", try_body)
    if m is None or not PERMISSION_CALL.search(try_body[m.end():]) or _LEAVES.search(f.code, *catch):
        return None
    declared = last_named(_JS_ALLOWED, f.skel, m.group(1), js_scopes(f, try_open)[0][0], try_open)
    return declared.start() if declared else None


@rule(M009)
def _authz_009(ctx: ScanContext) -> Iterator[Finding]:
    message = ("The authorization check allows the request when it fails with an error, so an outage or a malformed "
               "input bypasses access control.")
    for f in js_files(ctx):
        for m in _CATCH.finditer(f.skel):
            open_idx = m.end() - 1
            close = lexer.find_matching(f.skel, open_idx)
            end_of_try = f.skel[:m.start()].rstrip()
            outer = lexer.openers(f.skel, len(end_of_try) - 1, 1) if end_of_try.endswith("}") else []
            if close < 0 or not outer:
                continue
            try_body = f.code[outer[0]:m.start()]
            name = js_function_name(f, m.start())
            hit = _js_fails_open(f, name, try_body, (open_idx, close))
            if hit is None:
                hit = _js_default_allow(f, outer[0], try_body, (open_idx, close))
            doubt = _access_doubt(name, try_body) if hit is not None else ""
            if hit is not None and doubt != "sure":
                yield ctx.finding(M009, f.path, f.line(hit), message, confidence="low" if doubt else "high")
        drives_browser = imports(f, "playwright", "playwright-core", "@playwright/test", "puppeteer", "puppeteer-core", "webdriverio")
        for m in _CATCH_TRUE.finditer(f.code):
            statement = f.code[max(0, m.start() - 160):m.start()].rsplit(";", 1)[-1].rsplit("\n\n", 1)[-1]
            has_perm = bool(PERMISSION_CALL.search(statement))
            on_page = (_ON_A_PAGE if drives_browser else _PAGE_CALL).search(statement)
            if on_page and not has_perm and not _READS_CALLER.search(f.skel, m.start() - len(statement), m.start()):
                continue
            is_next = bool(re.search(r"\bnext\s*\(\s*\)", m.group(0)))
            if has_perm or (_decides(js_function_name(f, m.start()), allow_next=is_next) and _CHECKS.search(statement)):
                yield ctx.finding(M009, f.path, f.line(m.start()), message, confidence="high")
    for mod in py_modules(ctx):
        py_lines = ctx.code_lines(mod.path)
        for fn in ast.walk(mod.tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not _decides(fn.name):
                continue
            for node in ast.walk(fn):
                if isinstance(node, ast.Try) and any(isinstance(c, ast.Call) for s in node.body for c in ast.walk(s)):
                    try_start = node.body[0].lineno - 1
                    try_end = max(getattr(s, "end_lineno", s.lineno) or s.lineno for s in node.body)
                    try_src = "\n".join(py_lines[try_start:try_end])
                    doubt = _access_doubt(fn.name, try_src)
                    if not doubt and not any(p.search(text) for text in (fn.name, try_src) for p in (_CHECKS, PERMISSION_CALL, _NAMES_CALLER)):
                        doubt = "sure" if _REACHES.search(fn.name) and _only_reads_an_address(node) else "maybe"
                    for stmt in _py_fails_open(fn, node) if doubt != "sure" else ():
                        yield ctx.finding(M009, mod.path, stmt.lineno, message, confidence="low" if doubt else "high")


_PY_ALLOW = re.compile(r"(?i)allow|authori|permit|access")
_PY_ADDRESS = re.compile(r"(?:^|\.)ip_(?:address|network|interface)$")
# `can_connect`, `_proxy_can_reach`: about a network, unlike `network_guard`.
_REACHES = re.compile(r"(?i)(?:^|_)(?:can|may)(?:_|$)")


def _only_reads_an_address(node: ast.Try) -> bool:
    """``ipaddress.ip_address(host).is_global``: what kind of address it is, without a list that says which are allowed.
    A function that asks for a private one (``is_private``) keeps requests away from the internal network."""
    parts = [n for stmt in node.body for n in ast.walk(stmt)]
    return not any(isinstance(n, ast.Compare) or isinstance(n, ast.Attribute) and n.attr.startswith("is_") and n.attr != "is_global"
                   for n in parts) and all(_PY_ADDRESS.search(_call_name(n)) for n in parts if isinstance(n, ast.Call))


def _py_fails_open(fn: ast.AST, node: ast.Try) -> Iterator[ast.stmt]:
    for handler in node.handlers:
        for stmt in handler.body:
            if (isinstance(stmt, ast.Return) and is_const(stmt.value, True)) or (
                    isinstance(stmt, ast.Assign) and is_const(stmt.value, True)
                    and any(isinstance(t, ast.Name) and _PY_ALLOW.search(t.id) for t in stmt.targets)):
                yield stmt
    # `allowed = True` before a try whose handlers neither leave nor change it
    assigned = {t.id for s in node.body if isinstance(s, ast.Assign) and any(isinstance(c, ast.Call) for c in ast.walk(s.value))
                for t in s.targets if isinstance(t, ast.Name) and _PY_ALLOW.search(t.id)}
    handled = [n for h in node.handlers for s in h.body for n in ast.walk(s)]
    if not assigned or any(isinstance(n, (ast.Return, ast.Raise)) or (
            isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id in assigned) for n in handled):
        return
    for stmt in ast.walk(fn):
        if (isinstance(stmt, ast.Assign) and stmt.lineno < node.lineno and is_const(stmt.value, True)
                and any(isinstance(t, ast.Name) and t.id in assigned for t in stmt.targets)):
            yield stmt


# ---------------------------------------------------------------------------
# PSC-AUTHZ-010 Authorization cache key omits decision inputs
# ---------------------------------------------------------------------------

M010 = _meta(
    10, "Authorization cache key omits decision inputs", "architectural-risk", "medium", "access-control",
    "cwe:863 asvs:8.3.2",
    "A cached authorization decision is keyed only by the user, so one decision is reused for other resources or actions.",
    "Key cached decisions by every input to the decision: subject, action, resource (type and ID), and tenant, for "
    "example `authz:${user.id}:${tenantId}:${action}:${resourceType}:${resourceId}`; keep TTLs short and invalidate on "
    "role or membership changes.",
    ("After user A is allowed on project 1, a request for project 2 still consults the policy.",),
)

_KEY_PREFIX = re.compile(r"(?i)^\s*[\w-]*(?:perm|authz|authorization|acl|access|allowed|allow|decision|policy|can)[\w-]*:")
_SUBJECT_ONLY = re.compile(r"(?i)^\s*(?:[\w$]+\s*[?!]?\.\s*)*(?:user|subject|principal|actor|caller|me|account|sub|uid|"
                           r"userId|user_id|subjectId|principalId)(?:\s*[?!]?\.\s*(?:id|sub|uid|pk|key))?\s*$")
_CACHEISH = re.compile(r"(?i)cache|redis|memo|lru|\bkv\b")
_JS_TEMPLATE = re.compile(r"`([^`]*)`")
_PY_FSTRING = re.compile(r"\bf(['\"])(.*?)\1")


# A user's whole permission set is meant to be cached per user; a single decision is not.
_SET_KEY = re.compile(r"(?i)^\s*(?:[\w-]+:)*[\w-]*(?:permissions|perms|scopes|roles|policies|abilities|grants|entitlements|acls)[\w-]*:")


def _subject_only_key(text: str, interp: "re.Pattern[str]") -> bool:
    static = interp.sub(":", text)
    parts = [m.group(1) for m in interp.finditer(text)]
    return (bool(parts) and bool(_KEY_PREFIX.search(static)) and not _SET_KEY.search(static)
            and all(_SUBJECT_ONLY.match(p) for p in parts))


@rule(M010)
def _authz_010(ctx: ScanContext) -> Iterator[Finding]:
    message = ("The authorization decision cache key only identifies the user, so a decision made for one resource or "
               "action is reused for every other one.")
    for path in ctx.paths(CODE):
        code = ctx.code(path)
        if not _CACHEISH.search(code):
            continue
        pattern, interp, group = (_JS_TEMPLATE, re.compile(r"\$\{([^}]*)\}"), 1) if path in ctx.js_files else (
            _PY_FSTRING, re.compile(r"\{([^}]*)\}"), 2)
        for m in pattern.finditer(code):
            if _subject_only_key(m.group(group), interp):
                yield ctx.finding(M010, path, ctx.line_of(path, m.start()), message, confidence="high")


# ---------------------------------------------------------------------------
# PSC-AUTHZ-011 Per-item authorization calls in a loop
# ---------------------------------------------------------------------------

M011 = _meta(
    11, "Per-item authorization calls in a loop (N+1)", "architectural-risk", "low", "performance", "",
    "The code makes one authorization call per item in a collection, which is slow and tempts teams to cache unsafely.",
    "Use a bulk decision API (`bulk_check`, `filterObjects`, `checkMany`, OPA partial evaluation) or push the "
    "authorization filter into the query so one call covers the whole list.",
    ("Listing 100 items makes a constant number of authorization calls.",),
)

_PERM_CALL = re.compile(
    r"(?<![\w$])(?:(?:permit|authz|authorizer|policy|opa|cerbos|oso|openfga|fga|spicedb|warrant|casbin|enforcer|ability|"
    r"acl|guard)\s*\.\s*(?:check|is_allowed|isAllowed|authorize|enforce|can|allowed|checkPermission|check_permission)|"
    r"can[A-Z]\w*|can_\w+|is_?allowed|isAllowed|is_permitted|authorize\w*|has_?permissions?|hasPermission|hasAccess|"
    r"has_access|checkAccess|check_access|check_permission|checkPermission)\s*\(")
_NETWORKED = re.compile(r"(?i)\bawait\b|Promise\s*\.\s*all|permit|opa|cerbos|openfga|fga|spicedb|warrant|policy")
_POLICY_CLIENT = re.compile(r"(?i)(?<![\w$])(?:permit|opa|cerbos|openfga|fga|spicedb|warrant|oso|authz|authorizer|policy)\s*\.|Promise\s*\.\s*all")
_JS_LOOP_CALL = re.compile(r"\.\s*(?:map|forEach|filter|some|every|flatMap|reduce)\s*\(")
_JS_PREDICATE_LOOP = re.compile(r"\.\s*(?:filter|some|every)\s*\($")
_JS_FOR = re.compile(r"\bfor\s*(?:await\s*)?\(")
_ASYNC = re.compile(r"\bawait\b|\.\s*then\s*\(|Promise\s*\.")
# `can<Verb>` helpers that decide parsing, merging, or rendering rather than access (`URL.canParse`, `canMerge`).
_NOT_AUTHZ_CAN = re.compile(
    r"(?i)(?:^|\.)can_?(?:parse|have|has|be|merge|scrape|handle|transform|encode|decode|match|set|convert|render|display|"
    r"show|fit|load|process|serialize|apply|retry|undo|redo|navigate|scroll|drag|drop|focus|split|compress|play|go|"
    r"hover|select|expand|collapse|resize|preview|cache|batch|stream|reuse|skip|start|stop|pause|resume|send|emit|"
    r"consume|fetch|format|validate|compile|inline)\w*$"
)


def _perm_calls(text: str) -> bool:
    return any(not _NOT_AUTHZ_CAN.search(m.group(0)[:-1].rstrip().split(".")[-1]) for m in _PERM_CALL.finditer(text))


def _awaited_perm_call(body: str) -> bool:
    """A per-item check costs a round trip when the check itself is awaited or goes to a policy client; an `await` on
    some other statement of the loop says nothing about the check."""
    for m in _PERM_CALL.finditer(body):
        if _NOT_AUTHZ_CAN.search(m.group(0)[:-1].rstrip().split(".")[-1]):
            continue
        close = lexer.find_matching(body, m.end() - 1)
        if (re.search(r"\bawait\s+(?:[\w$]+\s*[?!]?\.\s*)*$", body[max(0, m.start() - 80):m.start()])
                or _POLICY_CLIENT.match(m.group(0)) or (close > 0 and re.match(r"\s*\.\s*then\s*\(", body[close + 1:]))):
            return True
    return False


_PY_IO = re.compile(r"\bawait\b|\b(?:requests|httpx|aiohttp|urllib\w*|grpc|socket|redis|memcache\w*|cache|session|db|cursor|conn\w*|"
                    r"client)\s*\.|\.\s*(?:objects|query|execute|has_perm|has_perms)\b")


def _in_memory_callee(ctx: ScanContext, name: str) -> bool:
    """Every definition of the callee in the scan only computes on its arguments: no query, client, or policy call."""
    last = name.split(".")[-1]
    if not last or _POLICY_CLIENT.match(name + "."):
        return False
    if "authz011:defs" not in ctx.cache:
        defs: Dict[str, List[Tuple[Any, ast.AST]]] = {}
        for mod in py_modules(ctx):
            for node in ast.walk(mod.tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    defs.setdefault(node.name, []).append((mod, node))
        ctx.cache["authz011:defs"] = defs
    found = ctx.cache["authz011:defs"].get(last, [])
    if not found:
        return False
    for mod, fn in found:
        if isinstance(fn, ast.AsyncFunctionDef):
            return False
        src = ast.unparse(fn)
        if _PY_IO.search(src) or _POLICY_CLIENT.search(src) or analyze_body(src, "python", id_params=[], identity_vars=[], line_offset=0, config=ctx.config).data_ops:
            return False
        inner = {_call_name(c).split(".")[-1] for c in ast.walk(fn) if isinstance(c, ast.Call)} - {last}
        if any(_PERM_CALL.match(n + "(") for n in inner):
            return False  # hands the decision to another check that was not read
    return True


_PY_LOOPS = (ast.For, ast.AsyncFor, ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
_PY_SCOPES = _PY_LOOPS + (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def _own_loop_calls(roots: List[ast.AST]) -> Tuple[List[ast.Call], Set[int]]:
    """Calls directly owned by this loop (not inside nested loops, comprehensions, functions, or classes)."""
    calls: List[ast.Call] = []
    awaited: Set[int] = set()
    stack = list(roots)
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.Await) and isinstance(cur.value, ast.Call):
            awaited.add(id(cur.value))
        if isinstance(cur, ast.Call):
            calls.append(cur)
        for child in ast.iter_child_nodes(cur):
            if not isinstance(child, _PY_SCOPES):
                stack.append(child)
    return calls, awaited


def _is_fixed_retry_loop(node: ast.AST) -> bool:
    """``for _ in range(N):`` with an unused discard target is a polling/retry loop, not per-item collection authz."""
    if not isinstance(node, (ast.For, ast.AsyncFor)):
        return False
    if not (isinstance(node.target, ast.Name) and node.target.id == "_"):
        return False
    return isinstance(node.iter, ast.Call) and _call_name(node.iter) == "range"


@rule(M011)
def _authz_011(ctx: ScanContext) -> Iterator[Finding]:
    message = ("Authorization is checked once per item inside a loop, one policy call per row; use a bulk check or "
               "filter in the query instead.")
    for f in js_files(ctx):
        for m, o, c in lexer.iter_calls(f.skel, _JS_LOOP_CALL):
            body = f.code[o:c]
            line_text = ctx.code_line(f.path, f.line(m.start()))
            # A synchronous callback cannot do I/O per item, so it is an in-memory check, not N+1 policy calls.
            if not _ASYNC.search(body) and (
                    _JS_PREDICATE_LOOP.search(f.skel[m.start():o + 1]) or not _POLICY_CLIENT.search(body + line_text)):
                continue
            if _perm_calls(body):
                yield ctx.finding(M011, f.path, f.line(m.start()), message,
                                  confidence="medium" if _NETWORKED.search(body + line_text) else "low")
        for m in _JS_FOR.finditer(f.skel):
            close = lexer.find_matching(f.skel, m.end() - 1)
            brace = f.skel.find("{", close)
            if close < 0 or brace < 0 or f.skel[close + 1:brace].strip():
                continue
            end = lexer.find_matching(f.skel, brace)
            body = f.code[brace:end] if end > 0 else ""
            if _ASYNC.search(body) and _awaited_perm_call(body):
                yield ctx.finding(M011, f.path, f.line(m.start()), message,
                                  confidence="medium" if _NETWORKED.search(body) else "low")
    for mod in py_modules(ctx):
        for node in ast.walk(mod.tree):
            if not isinstance(node, _PY_LOOPS) or _is_fixed_retry_loop(node):
                continue
            if isinstance(node, (ast.For, ast.AsyncFor)):
                roots: List[ast.AST] = list(node.body)
            elif isinstance(node, ast.DictComp):
                roots = [node.key, node.value] + [cond for gen in node.generators for cond in gen.ifs]
            else:
                roots = [node.elt] + [cond for gen in node.generators for cond in gen.ifs]
            calls, awaited = _own_loop_calls(roots)
            names = [_call_name(c) for c in calls if id(c) in awaited or not _in_memory_callee(ctx, _call_name(c))]
            if any((_PERM_CALL.match(n.split(".")[-1] + "(") or _PERM_CALL.match(n + "("))
                   and not _NOT_AUTHZ_CAN.search(n.split(".")[-1]) for n in names):
                yield ctx.finding(M011, mod.path, node.lineno, message,
                                  confidence="medium" if found_between(
                                      _NETWORKED, mod.code, *py_lines_span(mod, node.lineno, node.end_lineno or node.lineno)) else "low")


# ---------------------------------------------------------------------------
# PSC-AUTHZ-012 Authorization enforced only in Next.js middleware
# ---------------------------------------------------------------------------

M012 = _meta(
    12, "Authorization enforced only in Next.js middleware/proxy", "architectural-risk", "medium", "access-control",
    "cve:CVE-2025-29927 asvs:8.3.1",
    "A Next.js route relies on `middleware.ts` alone; the handler never verifies the session or permissions.",
    "Verify the session and permissions inside each route handler, server action, and data-access function "
    "(`const session = await auth(); if (!session) return 401`); treat middleware as an optimistic redirect only.",
    ("Calling the route handler with a forged `x-middleware-subrequest` header and no session returns 401.",),
)

_HANDLER_SESSION = re.compile(r"(?i)\b(?:auth|getServerSession|getSession|currentUser|requireSession|requireUser|requireAuth|"
                              r"getUser|verifySession|validateRequest|getToken|withAuth|getAuth|clerkClient)\s*\(")


@rule(M012)
def _authz_012(ctx: ScanContext) -> Iterator[Finding]:
    for ep in request_entrypoints(ctx):
        if "next-middleware (optimistic)" not in ep.authn_evidence or set(ep.tags) & _SKIP_TAGS:
            continue
        if is_stub_handler(ctx, ep):
            continue
        if _HANDLER_SESSION.search(ctx.entrypoint_code(ep)):
            role_in_middleware = _role_in_middleware_only(ep)
            if role_in_middleware:
                where = re.match(r"([^\s:]+):\d+:", role_in_middleware[0])
                yield ctx.finding(
                    M012, ep.file, ep.line,
                    f"`{ep.id}` checks the session in the handler, but the role it needs is checked only in "
                    f"`{where.group(1) if where else 'middleware'}`. Middleware is an optimistic check that has been bypassed "
                    "before (CVE-2025-29927) and is easy to misconfigure with matchers, so check the role in the handler too.",
                    confidence="medium", evidence=role_in_middleware[:1], entrypoint=ep.id,
                    assumptions=["Assumes the middleware's conditions were read correctly for this path."],
                )
            continue
        yield ctx.finding(
            M012, ep.file, ep.line,
            f"`{ep.id}` is protected only by `middleware.ts`; the handler never checks the session itself. Middleware is "
            "an optimistic check that has been bypassed before (CVE-2025-29927) and is easy to misconfigure with matchers.",
            confidence="high", evidence=ep.authn_evidence[:2], entrypoint=ep.id,
        )
