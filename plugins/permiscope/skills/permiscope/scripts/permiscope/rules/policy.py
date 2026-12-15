"""Policy-quality rules: PSC-POLICY-001 .. PSC-POLICY-007.

These rules look at the shape of the access model rather than at one missing check: wildcard grants, global roles in
multi-tenant apps, roles minted per resource, attribute rules scattered through handlers, record-level operations
decided by role alone, and roles that gate too much. Each finding points at where the model should be more
fine-grained.
"""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .. import lexer
from ..model import Finding
from ..signals import AUTHZ_ROLE_NAME, MEMBERSHIP_NAME, ROLE_COMPARISONS, ROLE_GATES
from . import RuleMeta, ScanContext, rule
from .common import CODE, js_files, names, py_modules, request_entrypoints


def _meta(n: int, title: str, kind: str, severity: str, topics: str, standards: str, summary: str,
          remediation: str, tests: Tuple[str, ...], verify: Tuple[str, ...] = ()) -> RuleMeta:
    return RuleMeta(
        id=f"PSC-POLICY-{n:03d}", title=title, category="policy", kind=kind, severity=severity, summary=summary,
        remediation=remediation, standards=tuple(standards.split()), topics=tuple(topics.split()), tests=tests,
        verify=verify,
    )


# ---------------------------------------------------------------------------
# PSC-POLICY-001 Wildcard permission grants
# ---------------------------------------------------------------------------

M001 = _meta(
    1, "Wildcard permission grants", "architectural-risk", "low", "access-control privileged-access", "cwe:269 asvs:8.2.1",
    "A role, key, or token is granted `*` (every action or resource), so it silently gains every capability added "
    "later and access reviews cannot see what it allows.",
    "List the actions each role needs (`invoice:read`, `invoice:approve`). Keep a true super-admin as a separate, "
    "audited break-glass role, and give API keys, service accounts, and agents the narrowest scope per integration "
    "or task.",
    ("A role without `invoice:delete` in its explicit list cannot delete an invoice.",
     "Adding a new action to the app does not grant it to any existing role."),
)

_GRANT_KEY = r"(?:permissions?|perms|scopes?|actions?|abilities|grants?|privileges|rights|allowed_?actions|allowedActions|capabilities|verbs)"
_WILD = re.compile(r"""['"](\*|\*:\*|\*\.\*|[\w-]+[:.]\*|\*[:.][\w-]+)['"]""")
_GRANT = re.compile(
    rf"(?i)(?<![\w$.])['\"]?{_GRANT_KEY}['\"]?\s*[:=]\s*(\[[^\]\n]*\]|\([^)\n]*\)|new\s+Set\s*\(\s*\[[^\]\n]*\]|['\"][^'\"\n]*['\"])")
_GRANT_YAML = re.compile(rf"(?im)^[ \t]*(?:-[ \t]+)?{_GRANT_KEY}[ \t]*:[ \t]*\n((?:[ \t]*-[^\n]*\n?)+)")
_GRANT_YAML_FLOW = re.compile(rf"(?im)^[ \t]*(?:-[ \t]+)?({_GRANT_KEY})[ \t]*:[ \t]*\[([^\]\n]*)\]")
# Keys that name other things too (event actions, HTTP verbs) are grants only next to access vocabulary.
_AMBIGUOUS_KEY = re.compile(r"(?i)^['\"]?(?:actions?|verbs|capabilities|rights)\b")
_ACCESS_CTX = re.compile(r"(?i)role|perm|polic|grant|scope|\bacl\b|rbac|access|admin|effect|allow|principal|subject|resource|api_?key")
_ROLE_MAP = re.compile(r"(?i)(?<![\w$.])\w*(?:role|perm|grant|polic|acl|abilit|scope)\w*\s*(?::[^=\n]+)?=\s*\{")
_MAP_ENTRY = re.compile(r"""(?m)^\s*['"]?([\w:.-]+)['"]?\s*:\s*(\[[^\]\n]*\]|['"][^'"\n]*['"])""")
_CASL_ALL = re.compile(r"\bcan\s*\(\s*['\"]manage['\"]\s*,\s*['\"]all['\"]")
_ADMIN_HOLDER = re.compile(r"(?i)admin|super|root|owner|god|break_?glass|system")
_ADMIN_CTX = re.compile(r"(?i)admin|super_?user|super_?admin|root|break_?glass")
_HOLDER_CTX = re.compile(r"(?i)api_?key|apikey|token|service|agent|bot|integration|client|machine|m2m|default|guest|public|"
                         r"anonymous|member|viewer|editor|partner|support|\buser\b")


def _wildcards(ctx: ScanContext) -> Iterator[Tuple[str, int, str, str]]:
    """``(path, line, wildcard, holder)``: holder names who gets it when a role map shows that, else ""."""
    for path in ctx.paths(CODE):
        code = ctx.code(path)
        js = ctx.js_files.get(path)
        seen = set()
        for m in _ROLE_MAP.finditer(code):
            close = lexer.find_matching(js.skel, m.end() - 1) if js is not None else _py_dict_end(code, m.end() - 1)
            block = code[m.end():close if close > 0 else m.end() + 2000]
            for e in _MAP_ENTRY.finditer(block):
                w = _WILD.search(e.group(2))
                if w:
                    line = ctx.line_of(path, m.end() + e.start(1))
                    seen.add(line)
                    yield path, line, w.group(1), e.group(1)
        for m in _GRANT.finditer(code):
            w = _WILD.search(m.group(1))
            if w:
                line = ctx.line_of(path, m.start())
                around = " ".join(ctx.code_lines(path)[max(0, line - 3):line + 1])
                if _AMBIGUOUS_KEY.match(m.group(0)) and not _ACCESS_CTX.search(around):
                    continue
                if line not in seen:
                    seen.add(line)
                    yield path, line, w.group(1), ""
        for m in _CASL_ALL.finditer(code):
            line = ctx.line_of(path, m.start())
            if line not in seen:
                yield path, line, "manage all", ""
    for path in ctx.paths({"yaml"}):
        text = ctx.code(path)
        for m in _GRANT_YAML.finditer(text):
            for item in re.finditer(r"-\s*['\"]?([^'\"\n]+?)['\"]?\s*$", m.group(1), re.M):
                value = item.group(1).strip()
                if value == "*" or re.fullmatch(r"[\w-]+[:.]\*|\*[:.][\w-]+|\*:\*", value):
                    yield path, ctx.line_of(path, m.start(1) + item.start()), value, ""
                    break


        for m in _GRANT_YAML_FLOW.finditer(text):
            w = _WILD.search(m.group(2))
            around = text[max(0, m.start() - 400):m.end() + 200]
            if w and (not _AMBIGUOUS_KEY.match(m.group(1)) or _ACCESS_CTX.search(around)):
                yield path, ctx.line_of(path, m.start(1)), w.group(1), ""


def _py_dict_end(code: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, min(len(code), open_idx + 20000)):
        ch = code[i]
        if ch in "{[(":
            depth += 1
        elif ch in "}])":
            depth -= 1
            if depth == 0:
                return i
    return -1


@rule(M001)
def _policy_001(ctx: ScanContext) -> Iterator[Finding]:
    for path, line, wild, holder in _wildcards(ctx):
        lines = ctx.lines(path)
        context = holder or " ".join(lines[max(0, line - 3): line])
        everything = "every action on every resource" if wild in ("*", "*:*", "*.*", "manage all") else (
            f"every action on `{wild.split(':')[0].split('.')[0]}`" if wild.endswith("*") else "that action on every resource")
        who = f"`{holder}`" if holder else "whoever holds it"
        admin = _ADMIN_HOLDER.search(holder) if holder else _ADMIN_CTX.search(context) and not _HOLDER_CTX.search(context)
        if admin:
            message = (f"Grants `{wild}` ({everything}) to {who}. If this is a super-admin role, keep it as a separate, "
                       "audited break-glass role; anything else should list its actions, because a wildcard silently "
                       "gains every capability added later.")
            severity, confidence = "low", "medium"
        else:
            message = (f"Grants `{wild}` ({everything}) to {who}. A wildcard silently gains every capability added later, "
                       "and access reviews cannot tell what it allows.")
            severity = "medium" if _HOLDER_CTX.search(context) else "low"
            confidence = "high" if holder else "medium"
        yield ctx.finding(M001, path, line, message, confidence=confidence, severity=severity)


# ---------------------------------------------------------------------------
# PSC-POLICY-002 Global admin bypass in a multi-tenant app
# ---------------------------------------------------------------------------

M002 = _meta(
    2, "Global admin bypass in a multi-tenant app", "architectural-risk", "medium", "access-control privileged-access",
    "asvs:8.4.1 cwe:863",
    "An authorization helper returns allow for any user with a global admin role or flag before checking the tenant, "
    "so an admin of one organization can act in every organization.",
    "Check the role on the user's membership in the resource's tenant (`membership.role === 'admin'` for "
    "`resource.orgId`). If platform staff really need cross-tenant access, give them a distinct, explicit platform "
    "role, require it only on dedicated support routes, and audit every use.",
    ("An organization admin cannot read or change a resource that belongs to another organization.",),
    verify=("Check whether this role is assigned only to platform staff (not to tenant administrators) before dismissing.",),
)

_AUTHZ_FN = re.compile(
    r"(?i)^(?:can\w*|authori[sz]e\w*|check\w*(?:access|permission|policy|role)\w*|has\w*(?:access|permission)\w*|is\w*allowed|"
    r"is_?permitted|ensure\w*access|require\w*access|assert\w*(?:access|can)\w*|enforce\w*|evaluate\w*|policy\w*|permit\w*|"
    r"has_object_permission|has_permission|user_can\w*)$")
_ADMIN_COND = (
    r"(?:(?:[\w$]+\s*[?!]?\.\s*)*(?:isAdmin|is_admin|isSuperAdmin|isGlobalAdmin)\b(?!\s*(?:===?|!==?)\s*false)"
    r"|(?:[\w$]+\s*[?!]?\.\s*)*roles?\s*(?:===?\s*['\"](?:admin|owner|superadmin|super_admin|root)['\"]"
    r"|[?!]?\.\s*includes\s*\(\s*['\"](?:admin|owner|superadmin|super_admin|root)['\"]\s*\))"
    r"|['\"](?:admin|owner|superadmin|super_admin|root)['\"]\s*===?\s*(?:[\w$]+\s*[?!]?\.\s*)*roles?\b)")
_JS_BYPASS = re.compile(
    rf"\bif\s*\(\s*(?P<cond>{_ADMIN_COND})\s*\)\s*\{{?\s*return\s+(?:true|['\"]allow['\"]|\{{\s*allowed\s*:\s*true)"
    rf"|\breturn\s+(?P<cond2>{_ADMIN_COND})\s*\|\|")
_SCOPED_ROLE = re.compile(r"(?i)member|membership|org|tenant|workspace|team|platform|staff|system|internal|project|account")
_PY_ADMIN = re.compile(r"\.is_admin\b|\.role\s*==\s*['\"](?:admin|owner|superadmin|root)['\"]|['\"](?:admin|owner)['\"]\s+in\s+[\w.]*roles")


def _global_role_field(ctx: ScanContext) -> Optional[Tuple[str, int, str, str]]:
    cached = ctx.cache.get("policy-global-role")
    if cached is None:
        cached = ctx.cache["policy-global-role"] = (_prisma_global_role(ctx) or _py_global_role(ctx) or ("",))
    return cached if cached[0] else None


_LEAVES_DENIED = re.compile(r"\breturn\s+(?:false|False|null|None)\b|\bthrow\b|\braise\b|\babort\s*\(|\.\s*status\s*\(\s*40[134]")
_ASSERT_CALL = re.compile(r"^\s*(?:await\s+)?(?:[\w$]+\s*\.\s*)*((?:assert|require|ensure|enforce|verify|check)\w*)\s*\(")


def _tenant_compare(ctx: ScanContext) -> "re.Pattern[str]":
    """A comparison on one of the tenant keys that the schema declares (`Doc.orgId` gives `org`, `orgId`, `org_id`)."""
    stems = sorted({re.sub(r"(?i)_?id$", "", item.split(".")[-1]) for item in ctx.signals.tenancy_fields} - {""})
    key = r"\b(?:" + "|".join(map(re.escape, stems)) + r")(?:_?id|_?slug|_?pk)?\b"
    op = r"(?:!==?|===?|\bis\s+not\b|\bnot\s+in\b|\bin\b)"
    return re.compile(rf"(?i){key}[^\n;]*?{op}|{op}[^\n;]*?{key}")


def _js_tenant_decided(body: str, at: int, compare: "re.Pattern[str]") -> bool:
    """A tenant comparison already turned the caller away, or encloses the statement at ``at``."""
    lines = body[:at].split("\n")
    offset = 0
    for i, text in enumerate(lines[:-1] if len(lines) > 1 else []):
        start, offset = offset, offset + len(text) + 1
        call = _ASSERT_CALL.match(text)
        if call and compare.pattern and re.search(compare.pattern.split(")(?:_?id", 1)[0].replace("(?i)\\b", "(?i)") + ")", call.group(1)):
            return True
        if not compare.search(text):
            continue
        if _LEAVES_DENIED.search(text + "\n" + (lines[i + 1] if i + 1 < len(lines) else "")):
            return True
        rest = body[start + len(text):at]
        if re.match(r"\s*(?:\}\s*else\s+)?if\b", text) and text.rstrip().endswith("{") and rest.count("{") >= rest.count("}"):
            return True
    return False


def _py_tenant_decided(fn: ast.AST, node: ast.AST, compare: "re.Pattern[str]") -> bool:
    for other in ast.walk(fn):
        if not isinstance(other, ast.If) or other is node or not compare.search(ast.unparse(other.test)):
            continue
        if any(inner is node for stmt in other.body for inner in ast.walk(stmt)):
            return True
        first = other.body[0] if other.body else None
        denies = isinstance(first, ast.Raise) or (isinstance(first, ast.Return) and isinstance(first.value, ast.Constant)
                                                  and not first.value.value)
        if other.lineno < node.lineno and denies:  # type: ignore[attr-defined]
            return True
    return False


@rule(M002)
def _policy_002(ctx: ScanContext) -> Iterator[Finding]:
    if not ctx.signals.tenancy_fields:
        return
    compare = _tenant_compare(ctx)
    global_role = _global_role_field(ctx) is not None
    multi_tenant_schema = global_role or ctx.schema.has_membership_model()
    conf = "high" if global_role else ("medium" if multi_tenant_schema else "low")
    assumptions = [] if multi_tenant_schema else [
        "Assumes this role is assigned to tenant administrators rather than solely to instance-wide platform staff."
    ]
    for f in js_files(ctx):
        for fn in f.funcs.values():
            if not _AUTHZ_FN.match(fn.name):
                continue
            body = f.code[fn.body_start:fn.body_end]
            for m in _JS_BYPASS.finditer(body):
                cond = m.group("cond") or m.group("cond2")
                if _SCOPED_ROLE.search(cond):
                    continue
                if _js_tenant_decided(body, m.start(), compare):
                    break
                yield ctx.finding(
                    M002, f.path, f.line(fn.body_start + m.start()),
                    f"`{fn.name}` returns allow when `{cond.strip()}` before any tenant check. In a multi-tenant app a "
                    "global role turns an admin of one organization into an admin of every organization.",
                    confidence=conf,
                    evidence=[f"tenancy fields: {', '.join(ctx.signals.tenancy_fields[:3])}"],
                    assumptions=assumptions,
                )
                break
    for mod in py_modules(ctx):
        for fn in ast.walk(mod.tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not _AUTHZ_FN.match(fn.name):
                continue
            for node in ast.walk(fn):
                cond = None
                if isinstance(node, ast.If) and node.body and isinstance(node.body[0], ast.Return) and \
                        isinstance(node.body[0].value, ast.Constant) and node.body[0].value.value is True:
                    cond = node.test
                elif isinstance(node, ast.Return) and isinstance(node.value, ast.BoolOp) and isinstance(node.value.op, ast.Or):
                    cond = node.value.values[0]
                if cond is None:
                    continue
                text = ast.unparse(cond)
                if _PY_ADMIN.search(text) and not _SCOPED_ROLE.search(text):
                    if _py_tenant_decided(fn, node, compare):
                        break
                    yield ctx.finding(
                        M002, mod.path, node.lineno,
                        f"`{fn.name}` returns allow when `{text[:60]}` before any tenant check. In a multi-tenant app a "
                        "global role turns an admin of one organization into an admin of every organization.",
                        confidence=conf,
                        assumptions=assumptions,
                    )
                    break


# ---------------------------------------------------------------------------
# PSC-POLICY-003 Role stored on the user, not on the tenant membership
# ---------------------------------------------------------------------------

M003 = _meta(
    3, "Role stored on the user, not on the tenant membership", "architectural-risk", "medium",
    "access-control privileged-access", "asvs:8.4.1 cwe:269",
    "Users belong to several organizations through a membership table, but their role is a single field on the user, "
    "so a user has the same role in every organization they join.",
    "Move the role onto the membership (`Membership { userId, orgId, role }`) and authorize against the membership "
    "for the resource's tenant. Keep any platform-wide role in a separate, clearly named field used only for staff "
    "tooling.",
    ("A user who is an admin in organization A and a viewer in organization B cannot change data in B.",),
    verify=("Check whether the user-level role is only a platform-staff flag that tenant decisions never read.",),
)

_PRISMA_MODEL = re.compile(r"(?m)^model\s+(\w+)\s*\{((?:(?!^model\s)[^}])*)\}")
_PRISMA_FIELD = re.compile(r"(?m)^[ \t]*(\w+)[ \t]+(\w+)(\[\])?\??")
_USER_MODEL = re.compile(r"^(?:User|Users|AppUser|CustomUser|Account)$")
_ROLE_FIELD = re.compile(r"(?i)^(?:role|roles|user_?role|is_?admin|access_?level|permission_?level)$")
_ROLE_LIKE = re.compile(r"(?i)role|permission|access_?level|level|is_?admin|admin|owner|scope|privilege")
_TENANT_REF = re.compile(r"(?i)^(?:org|organi[sz]ation|tenant|workspace|team|company|project_?group)(?:_?id)?$")
_TENANT_MODEL = re.compile(r"^(?:Org|Organi[sz]ation|Tenant|Workspace|Team|Company)$")
_MEMBERSHIP_MODEL = re.compile(r"(?i)member|seat|affiliation|enrol|^(?:user|account)_?(?:org|organi[sz]ation|team|workspace|tenant|"
                               r"company)s?$|^(?:org|organi[sz]ation|team|workspace|tenant|company)_?(?:user|account)s?$")


def _prisma_global_role(ctx: ScanContext) -> Optional[Tuple[str, int, str, str]]:
    for path in ctx.paths({"prisma"}):
        text = ctx.text(path)
        models: Dict[str, Tuple[int, List[Tuple[str, str, int]]]] = {}
        for m in _PRISMA_MODEL.finditer(text):
            fields = [(fm.group(1), fm.group(2), ctx.line_of(path, m.start(2) + fm.start()))
                      for fm in _PRISMA_FIELD.finditer(m.group(2)) if not fm.group(1).startswith("@")]
            models[m.group(1)] = (ctx.line_of(path, m.start()), fields)
        user = next((n for n in models if _USER_MODEL.match(n)), None)
        if user is None:
            continue
        role = next(((n, line) for n, _t, line in models[user][1] if _ROLE_FIELD.match(n)), None)
        if role is None:
            continue
        for name, (_line, fields) in models.items():
            if name == user or not _MEMBERSHIP_MODEL.search(name):
                continue
            links_user = any(t == user or n in ("userId", "user_id") for n, t, _ in fields)
            links_tenant = any(_TENANT_REF.match(n) or _TENANT_MODEL.match(t) for n, t, _ in fields)
            if links_user and links_tenant and not any(_ROLE_LIKE.search(n) for n, _t, _ in fields):
                return path, role[1], f"{user}.{role[0]}", name
    return None


def _py_global_role(ctx: ScanContext) -> Optional[Tuple[str, int, str, str]]:
    classes: List[Tuple[Any, ast.ClassDef, Dict[str, Tuple[str, int]]]] = []
    for mod in py_modules(ctx):
        for node in mod.tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            fields: Dict[str, Tuple[str, int]] = {}
            for stmt in node.body:
                target = stmt.targets[0] if isinstance(stmt, ast.Assign) and stmt.targets else getattr(stmt, "target", None)
                if isinstance(target, ast.Name) and isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                    fields[target.id] = (ast.unparse(stmt), stmt.lineno)
            if fields:
                classes.append((mod, node, fields))
    user = next(((mod, c, f) for mod, c, f in classes if _USER_MODEL.match(c.name)), None)
    if user is None:
        return None
    role = next(((n, line) for n, (_s, line) in user[2].items() if _ROLE_FIELD.match(n)), None)
    if role is None:
        return None
    for mod, cls, fields in classes:
        if cls is user[1] or not _MEMBERSHIP_MODEL.search(cls.name):
            continue
        stmts = " ".join(s for s, _ in fields.values())
        links_user = re.search(r"\bForeignKey\s*\(\s*['\"]?(?:users?\.id|User|settings\.AUTH_USER_MODEL)|relationship\s*\(\s*['\"]User|"
                               r"Mapped\[\s*['\"]?User\b|\bget_user_model\s*\(", stmts) or "user_id" in fields or "user" in fields
        links_tenant = any(_TENANT_REF.match(n) for n in fields)
        if links_user and links_tenant and not any(_ROLE_LIKE.search(n) for n in fields):
            return user[0].path, role[1], f"{user[1].name}.{role[0]}", cls.name
    return None


@rule(M003)
def _policy_003(ctx: ScanContext) -> Iterator[Finding]:
    found = _global_role_field(ctx)
    if not found:
        return
    path, line, field_name, membership = found
    yield ctx.finding(
        M003, path, line,
        f"`{field_name}` is one role per user, but users join tenants through `{membership}`, which has no role. A "
        "user's role is therefore the same in every organization they belong to, so an admin in one tenant is an "
        "admin in all of them.",
        confidence="medium",
        assumptions=[f"Assumes `{field_name}` is used for tenant-level decisions, not only for platform staff."],
    )


# ---------------------------------------------------------------------------
# PSC-POLICY-004 Roles minted per resource
# ---------------------------------------------------------------------------

M004 = _meta(
    4, "Roles minted per resource", "architectural-risk", "low", "access-control", "asvs:8.1.1",
    "Role names are built from resource IDs (`project:42:editor`) or the role list keeps growing, so roles stand in "
    "for relationships and the policy cannot be reviewed or tested as a whole.",
    "Model these as relationships or roles on resource instances (`user is editor of project:42`) with a ReBAC or "
    "resource-role model (OpenFGA, SpiceDB, Permit.io resource roles, Oso, or a `ProjectMember` table with a role "
    "column), and check `can(user, 'edit', project)` instead of comparing role strings.",
    ("Granting a user editor on one project does not create a new role name.",
     "Removing a user from a project removes exactly that relationship."),
)

_ROLE_CTX = (r"(?:hasRole|requireRole|checkRole|addRole|assignRole|grantRole|removeRole|isInRole|"
             r"roles?\s*[?!]?\.\s*(?:includes|has|push|add|indexOf)|role\s*===?)")
_JS_DYNAMIC_ROLE = re.compile(
    rf"(?i){_ROLE_CTX}\s*\(?\s*`[^`\n]*\$\{{[^`\n]*`"
    rf"|{_ROLE_CTX}\s*\(?\s*['\"][\w:.-]*[:_.-]['\"]\s*\+"
    rf"|{_ROLE_CTX}\s*\(?\s*[\w$.]+\s*\+\s*['\"][:_.-][\w:.-]*['\"]"
    r"|\brole(?:_?name)?\s*:\s*`(?=[^`\n]*\$\{)[^`\n]*[\w}][:/][^`\n]*`")
_PY_DYNAMIC_ROLE = re.compile(
    r"(?i)(?:has_role|require_role|check_role|add_role|assign_role|grant_role|remove_role|roles\s*\.\s*(?:append|add)|"
    r"role\s*==|in\s+[\w.]*roles)\s*\(?\s*f['\"][^'\"\n]*\{"
    r"|(?:has_role|require_role|check_role|add_role|assign_role|grant_role|remove_role)\s*\(\s*['\"][^'\"\n]*\{\}"
    r"|(?:\brole(?:_name)?\s*=|['\"]role['\"]\s*:)\s*f['\"](?=[^'\"\n]*\{)[^'\"\n]*[\w}][:/][^'\"\n]*['\"]")
# Cloud resource names are assembled from account and project ids too.
_CLOUD_NAME = re.compile(r"""['"`](?:arn:|projects/|organizations/|/subscriptions/)""")
_SPRAWL = 15


@rule(M004)
def _policy_004(ctx: ScanContext) -> Iterator[Finding]:
    shown = 0
    for path in ctx.paths(CODE):
        rx = _PY_DYNAMIC_ROLE if path.endswith(".py") else _JS_DYNAMIC_ROLE
        for m in rx.finditer(ctx.code(path)):
            if _CLOUD_NAME.search(m.group(0)):
                continue
            yield ctx.finding(
                M004, path, ctx.line_of(path, m.start()),
                "A role name is built from data here, so roles are minted per resource and the role list grows with "
                "your data. Each grant is really a relationship stored as a string: it is hard to list who can do "
                "what, and every new resource multiplies the roles.",
                confidence="medium",
            )
            shown += 1
            if shown >= 5:
                return
    roles = ctx.signals.role_literals or {}
    if len(roles) >= _SPRAWL:
        for path in ctx.paths(CODE):
            code = ctx.code(path)
            for rx in ROLE_COMPARISONS + (ROLE_GATES,):
                m = rx.search(code)
                if m:
                    yield ctx.finding(
                        M004, path, ctx.line_of(path, m.start()),
                        f"The code compares against {len(roles)} different role names ({names(list(roles), 6)}). A "
                        "role list this long usually means roles stand in for resources, tenants, or attributes; "
                        "model those as relationships or attributes so the policy stays reviewable.",
                        confidence="low", project_key="*", evidence=[f"{len(roles)} distinct role literals"],
                    )
                    return


# ---------------------------------------------------------------------------
# PSC-POLICY-005 Attribute rules hand-coded next to role checks
# ---------------------------------------------------------------------------

M005 = _meta(
    5, "Attribute rules hand-coded next to role checks", "architectural-risk", "low", "access-control", "asvs:8.1.1",
    "Access combines a role with resource or user attributes (department, region, amount, plan) inside handlers, so "
    "the rule is undocumented, untested as a policy, and drifts as it is copied.",
    "Move the rule into one policy function or engine that takes attributes as inputs (ABAC: `can(user, 'approve', "
    "expense)` where the policy reads `expense.amount` and `user.department`), keep it in one place, and test it as "
    "a decision table.",
    ("The policy's decision table (role by attribute value) has a test per row, including the deny rows.",),
)

_ROLE_PART = re.compile(r"(?i)\.roles?\b|\brole\s*(?:===?|!==?|==|!=|\bin\b)|hasRole|has_role|isAdmin|is_admin|requireRole")
_CONNECT = re.compile(r"&&|\|\||\band\b|\bor\b")
_ATTRIBUTE = re.compile(r"(?i)\b(?:department|dept|region|country|location|plan|tier|clearance|classification|sensitivity|"
                        r"amount\w*|total\w*|budget\w*|spend_?limit|cost_?center|branch|division|seniority|grade|getHours|hour|"
                        r"weekday|business_?hours)\b\s*(?:===?|!==?|==|!=|>=|<=|>|<|\bin\b)")


@rule(M005)
def _policy_005(ctx: ScanContext) -> Iterator[Finding]:
    sites: List[Tuple[str, int]] = []
    for path in ctx.paths(CODE):
        for i, line in enumerate(ctx.code(path).split("\n"), 1):
            if _ROLE_PART.search(line) and _CONNECT.search(line) and _ATTRIBUTE.search(line):
                sites.append((path, i))
    for path, line in sites[:10]:
        others = f" This pattern appears at {len(sites)} places." if len(sites) > 3 else ""
        yield ctx.finding(
            M005, path, line,
            "Access combines a role with an attribute check in the handler. Rules like this are undocumented, "
            f"untested as a policy, and drift as they are copied between routes.{others}",
            confidence="medium",
        )


# ---------------------------------------------------------------------------
# PSC-POLICY-006 Record-level operations authorized by role alone
# ---------------------------------------------------------------------------

M006 = _meta(
    6, "Record-level operations authorized by role alone", "architectural-risk", "medium", "access-control",
    "asvs:8.2.2 asvs:8.1.1",
    "Several endpoints act on one record by ID but decide access by role or a type-level permission only, so any "
    "`editor` can edit every record, not just the ones they own, share, or belong to.",
    "Add an instance-level check where the record is loaded: scope the query to the caller (`where: { id, orgId }`), "
    "check ownership or membership, or ask a policy engine with the resource (`permit.check(user, 'update', "
    "{ type: 'project', key: id })`). Keep roles for the coarse gate and relationships for the record.",
    ("An `editor` in one team gets 403 or 404 when updating a record that belongs to another team.",),
)

_SKIP_TAGS = {"admin", "public-intent", "webhook", "auth-flow"}


def _coarse_by_id(ctx: ScanContext) -> List[Any]:
    out = []
    for ep in request_entrypoints(ctx):
        if ep.authz not in ("role", "permission") or _SKIP_TAGS & set(ep.tags):
            continue
        if ep.authz == "permission" and any(MEMBERSHIP_NAME.search(e) for e in ep.authz_evidence):
            continue
        if any(op.by_id and not op.scoped and op.op in ("read", "update", "delete") for op in ep.data_ops):
            out.append(ep)
    return sorted(out, key=lambda e: (e.file, e.line))


@rule(M006)
def _policy_006(ctx: ScanContext) -> Iterator[Finding]:
    eps = _coarse_by_id(ctx)
    if len(eps) < 2:
        return
    first = eps[0]
    yield ctx.finding(
        M006, first.file, first.line,
        f"{len(eps)} endpoints act on a single record by ID but decide access by role or type-level permission only: "
        f"{names([f'{e.method} {e.path}' for e in eps], 6)}. Any user with the role can reach every record of that "
        "type, so these are the places to add instance-level checks (ownership, membership, or relationships).",
        confidence="medium",
        evidence=[f"{e.method} {e.path} ({e.file}:{e.line}) authz={e.authz}" for e in eps[:6]],
        entrypoint=first.id, project_key="*",
    )


# ---------------------------------------------------------------------------
# PSC-POLICY-007 One role gates many unrelated capabilities
# ---------------------------------------------------------------------------

M007 = _meta(
    7, "One role gates many unrelated capabilities", "architectural-risk", "low", "access-control privileged-access",
    "asvs:8.2.1 cwe:269",
    "A single role is the only gate for many operations across unrelated areas, so anyone who needs one of them gets "
    "all of them, which defeats least privilege and separation of duties.",
    "Split the role into permissions per capability (`users:invite`, `billing:manage`, `audit:read`), check the "
    "permission in each handler (`requirePermission('billing:manage')`), and compose roles from permissions so "
    "support, billing, and security staff each get only what they need.",
    ("A user with only `billing:manage` cannot invite users or read audit logs.",),
)

_ROLE_NAME = re.compile(r"['\"]([\w-]{2,32})['\"]")
_FLAG_ROLE = re.compile(r"(?i)IsAdminUser|is_?admin|isAdmin|requireAdmin|admin_required|is_superuser|is_staff")
_PATH_PREFIX = re.compile(r"(?i)^(?:api|v\d+|rest|admin|internal|manage|management|app|backoffice|staff|ops|sudo|superuser)$")
_MIN_ENDPOINTS, _MIN_AREAS = 6, 3


def _area(ep: Any) -> str:
    for seg in (ep.path or "").strip("/").split("/"):
        if not seg or seg[0] in ":{[<" or _PATH_PREFIX.match(seg):
            continue
        return seg.lower()
    return ep.file.rsplit("/", 1)[-1].split(".")[0].lower()


@rule(M007)
def _policy_007(ctx: ScanContext) -> Iterator[Finding]:
    by_role: Dict[str, List[Any]] = defaultdict(list)
    for ep in request_entrypoints(ctx):
        if ep.authz != "role":
            continue
        roles = set()
        evidence = list(ep.authz_evidence) or [
            m for m in list(ep.middleware) + list(ep.authn_evidence) if AUTHZ_ROLE_NAME.search(m)]
        for ev in evidence:
            roles.update(r for r in _ROLE_NAME.findall(ev) if not r.isdigit())
            if _FLAG_ROLE.search(ev):
                roles.add("admin")
        for r in roles:
            by_role[r].append(ep)
    for role, eps in sorted(by_role.items()):
        areas = sorted({_area(e) for e in eps})
        writes = [e for e in eps if "state-changing" in e.tags]
        if len(eps) < _MIN_ENDPOINTS or len(areas) < _MIN_AREAS or not writes:
            continue
        eps.sort(key=lambda e: (e.file, e.line))
        yield ctx.finding(
            M007, eps[0].file, eps[0].line,
            f"The `{role}` role alone gates {len(eps)} operations across {names(areas, 5)}. Anyone who needs one of "
            "them gets all of them; split the role into per-capability permissions so each job gets only what it needs.",
            confidence="medium", project_key=role,
            evidence=[f"{e.method} {e.path}" for e in eps[:8]],
        )
