"""Token and session rules: PSC-TOKEN-001 .. PSC-TOKEN-009.

A self-contained token (a JWT, a signed session cookie) carries its own validity. What goes into it and how long it
lives decide how fast a role change, a logout, or an offboarding takes effect. These rules find where tokens are
issued, estimate their lifetime, and check what they carry and how access is withdrawn.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from .. import lexer
from ..redact import redact_line
from ..extract_py import _call_name, _kw, _str
from ..model import Finding
from ..signals import name_words
from . import RuleMeta, ScanContext, rule
from .common import (
    CONFIG_LANGS, JS, PY, REQUEST_KINDS, TOOL_KINDS, first_between, found_between, imports, is_const, js_args, js_files,
    js_function_name, js_names, js_scopes, js_set_elsewhere, jsonwebtoken_call, last_named, named_between, names, openers,
    option_present, py_function_at, py_jwt_callee, py_modules,
)


def _meta(n: int, title: str, kind: str, severity: str, topics: str, standards: str, summary: str,
          remediation: str, tests: Tuple[str, ...], verify: Tuple[str, ...] = (),
          agentic_impact: Optional[str] = None) -> RuleMeta:
    return RuleMeta(
        id=f"PSC-TOKEN-{n:03d}", title=title, category="tokens", kind=kind, severity=severity, summary=summary,
        remediation=remediation, standards=tuple(standards.split()), topics=tuple(topics.split()), tests=tests,
        verify=verify, agentic_impact=agentic_impact,
    )


# ---------------------------------------------------------------------------
# Durations
# ---------------------------------------------------------------------------

_HOUR = 3600.0
_DAY = 86400.0
_UNIT = re.compile(r"(?i)^\s*(-?\d*\.?\d+)\s*(milliseconds?|msecs?|ms|seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|"
                   r"days?|d|weeks?|w|years?|yrs?|y)?\s*$")
_ARITH = re.compile(r"[\d_.\s()+\-*/]+")


def _unit_seconds(unit: str) -> float:
    u = unit.lower()
    if u in ("ms", "msec", "msecs") or u.startswith("millisecond"):
        return 0.001
    return {"s": 1.0, "m": 60.0, "h": _HOUR, "d": _DAY, "w": 7 * _DAY, "y": 365.25 * _DAY}[u[0]]


def _duration_string(text: str, bare: Optional[float]) -> Optional[float]:
    """Seconds in an ``ms``-style duration (``'7d'``, ``'15 minutes'``); ``bare`` scales a number with no unit."""
    m = _UNIT.match(text)
    if not m:
        return None
    value = float(m.group(1))
    if m.group(2):
        return value * _unit_seconds(m.group(2))
    return value * bare if bare is not None else None


def _eval_num(node: ast.AST) -> Optional[float]:
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return float(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        v = _eval_num(node.operand)
        return -v if v is not None else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div)):
        a, b = _eval_num(node.left), _eval_num(node.right)
        if a is None or b is None:
            return None
        if isinstance(node.op, ast.Add):
            return a + b
        if isinstance(node.op, ast.Sub):
            return a - b
        if isinstance(node.op, ast.Mult):
            return a * b
        return a / b if b else None
    return None


def _arith(expr: str) -> Optional[float]:
    expr = expr.strip()
    if not expr or not _ARITH.fullmatch(expr) or not re.search(r"\d", expr):
        return None
    try:
        return _eval_num(ast.parse(expr, mode="eval").body)
    except (SyntaxError, ValueError):
        return None


def _human(seconds: float) -> str:
    for size, unit in ((365 * _DAY, "year"), (_DAY, "day"), (_HOUR, "hour"), (60.0, "minute"), (1.0, "second")):
        if seconds >= size:
            n = seconds / size
            text = f"{n:.0f}" if abs(n - round(n)) < 0.05 else f"{n:.1f}"
            return f"{text} {unit}{'' if text == '1' else 's'}"
    return f"{seconds:g} seconds"


# ---------------------------------------------------------------------------
# Resolving JavaScript values
# ---------------------------------------------------------------------------

_TS_TYPES = {"string", "number", "boolean", "any", "unknown", "undefined", "null", "never", "object", "true", "false"}
_JS_STRING = re.compile(r"""^(['"])((?:\\.|(?!\1)[^\\])*)\1$""", re.S)
_JS_TEMPLATE = re.compile(r"^`([^`]*)`$", re.S)
_JS_CHAIN = re.compile(r"^[A-Za-z_$][\w$]*(?:\s*[?!]?\.\s*[A-Za-z_$][\w$]*)*$")
_JS_IDENT = re.compile(r"[A-Za-z_$][\w$]*(?:\s*[?!]?\.\s*[A-Za-z_$][\w$]*)*")
_JS_ENV = re.compile(r"\bprocess\s*\.\s*env\b|\bimport\s*\.\s*meta\s*\.\s*env\b|\bDeno\s*\.\s*env\b")
_JS_NUMBER_CALL = re.compile(r"^(?:Number|parseInt|parseFloat|String)\s*\((.*)\)$", re.S)
_JS_PARAM_ROOT = re.compile(r"^(?:options|opts|params|args|props|input|overrides|o|extra|req|request|body)$")
_JS_OPTION_KEYS = {"expiresIn", "maxAge", "exp", "ttl"}


def _unwrap_js(expr: str) -> str:
    e = expr.strip()
    while True:
        prev = e
        e = re.sub(r"\s+as\s+(?:const|string|number|any|unknown|[A-Z][\w.<>]*)\s*$", "", e).strip()
        e = re.sub(r"!\s*$", "", e).strip()
        if e.startswith("(") and lexer.find_matching(lexer.skeleton_js(e), 0) == len(e) - 1:
            e = e[1:-1].strip()
        if e == prev:
            return e


def _split_fallbacks(expr: str) -> List[str]:
    """``a ?? b || c`` -> ``[a, b, c]`` at bracket depth 0."""
    skel = lexer.skeleton_js(expr)
    parts, depth, start, i = [], 0, 0, 0
    while i < len(skel):
        ch = skel[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and skel[i:i + 2] in ("??", "||"):
            parts.append(expr[start:i])
            start = i + 2
            i += 1
        i += 1
    parts.append(expr[start:])
    return [p.strip() for p in parts if p.strip()]


def _js_values(ctx: ScanContext, f: Any, expr: str, depth: int = 0) -> List[Tuple[Any, str]]:
    """Literal values ``expr`` can take, as ``(value, how)``: value is a float or str, how is ``literal``,
    ``constant``, ``default`` (an environment fallback), or ``config`` (a property defined elsewhere)."""
    e = _unwrap_js(expr)
    if depth > 4 or not e:
        return []
    parts = _split_fallbacks(e)
    if len(parts) > 1:
        env = any(_JS_ENV.search(p) for p in parts)
        out = []
        for p in parts:
            out.extend((v, "default" if env else how) for v, how in _js_values(ctx, f, p, depth + 1))
        return out
    m = _JS_STRING.match(e)
    if m:
        return [(m.group(2), "literal")]
    m = _JS_TEMPLATE.match(e)
    if m:
        body, how = m.group(1), "literal"
        for sub in re.findall(r"\$\{([^}]*)\}", body):
            vals = _js_values(ctx, f, sub, depth + 1)
            if len({v for v, _ in vals}) != 1:
                return []
            v, how = vals[0]
            body = body.replace("${" + sub + "}", f"{v:g}" if isinstance(v, float) else str(v), 1)
        return [(body, how)]
    n = _arith(e)
    if n is not None:
        return [(n, "literal")]
    m = _JS_NUMBER_CALL.match(e)
    if m:
        call = "(" + m.group(1) + ")"
        spans = lexer.split_args(lexer.skeleton_js(call), 0, len(call) - 1)
        if not spans:
            return []
        out = []
        for v, how in _js_values(ctx, f, call[spans[0][0]:spans[0][1]], depth + 1):
            if isinstance(v, str) and _arith(v) is not None:
                v = _arith(v)
            out.append((v, how))
        return out
    if _JS_ENV.search(e):
        return []
    if _JS_CHAIN.match(e):
        chain = re.split(r"\s*[?!]?\.\s*", e)
        if len(chain) > 1 and (_JS_PARAM_ROOT.match(chain[0]) or chain[-1] in _JS_OPTION_KEYS):
            return []
        return _js_lookup(ctx, f, chain[-1], len(chain) > 1, depth)
    if re.fullmatch(r"[\w$.\s()+\-*/]+", e) and _JS_IDENT.search(e):
        how_seen = "literal"
        def sub(m: "re.Match[str]") -> str:
            nonlocal how_seen
            vals = [(v, h) for v, h in _js_values(ctx, f, m.group(0), depth + 1) if isinstance(v, float)]
            if len({v for v, _ in vals}) != 1:
                raise LookupError(m.group(0))
            if vals[0][1] != "literal":
                how_seen = vals[0][1]
            return repr(vals[0][0])
        try:
            replaced = _JS_IDENT.sub(sub, e)
        except LookupError:
            return []
        n = _arith(replaced)
        return [(n, how_seen)] if n is not None else []
    return []


def _js_lookup(ctx: ScanContext, f: Any, name: str, member: bool, depth: int) -> List[Tuple[Any, str]]:
    if name in _TS_TYPES:
        return []
    decl = re.compile(rf"(?<![\w$.])(?:const|let|var)\s+{re.escape(name)}\s*(?::[^=;\n]+)?=\s*([^;\n]+)")
    if not member:
        m = decl.search(f.code)
        if m:
            return [(v, "constant" if how == "literal" else how) for v, how in _js_values(ctx, f, m.group(1), depth + 1)]
    key = ("token-js-lookup", name)
    if key not in ctx.cache:
        ctx.cache[key] = []
        found: List[Tuple[Any, str]] = []
        prop = re.compile(rf"(?<![\w$.?])['\"]?{re.escape(name)}['\"]?\s*:\s*([^,;\n}}]+)")
        for g in js_files(ctx):
            for rx, how in ((decl, "constant"), (prop, "config")):
                for m in rx.finditer(g.code):
                    value = m.group(1).strip()
                    if value in _TS_TYPES or re.match(r"^(?:string|number)\b", value):
                        continue
                    for v, h in _js_values(ctx, g, value, depth + 1):
                        found.append((v, how if h in ("literal", "constant") else h))
        ctx.cache[key] = found if len({v for v, _ in found}) <= 2 else []
    return ctx.cache[key]


def _js_seconds(values: Sequence[Tuple[Any, str]], *, bare: Optional[float], numbers: Optional[float]) -> \
        Tuple[Optional[float], str]:
    """Largest lifetime among resolved values (strings parsed as durations, numbers scaled by ``numbers``)."""
    best: Optional[float] = None
    how = ""
    for v, h in values:
        if isinstance(v, float):
            s = v * numbers if numbers is not None else None
        else:
            s = _duration_string(v, bare)
        if s is not None and (best is None or s > best):
            best, how = s, h
    return best, how


# ---------------------------------------------------------------------------
# JavaScript object literals
# ---------------------------------------------------------------------------

_JS_KEY = re.compile(r"""^\s*(?:(['"])([^'"]+)\1|([A-Za-z_$][\w$]*)|\[\s*(.+?)\s*\])\s*:\s*(.*)$""", re.S)


def _js_items(text: str) -> Optional[List[str]]:
    t = text.strip()
    if not (t.startswith("{") and t.endswith("}")):
        return None
    skel = lexer.skeleton_js(t)
    if lexer.find_matching(skel, 0) != len(t) - 1:
        return None
    return [t[a:b] for a, b in lexer.split_args(skel, 0, len(t) - 1)]


def _js_object(text: str) -> Optional[Tuple[List[Tuple[str, str]], List[str]]]:
    """``(claims, spreads)`` of an object literal: claims are ``(key, value text)``."""
    items = _js_items(text)
    if items is None:
        return None
    claims: List[Tuple[str, str]] = []
    spreads: List[str] = []
    for it in items:
        it = it.strip()
        if it.startswith("..."):
            spreads.append(it[3:].strip())
            continue
        m = _JS_KEY.match(it)
        if m:
            key = m.group(2) or m.group(3)
            if key is None:
                words = re.findall(r"[A-Za-z_][\w-]*", m.group(4))
                key = words[-1] if words else ""
            claims.append((key, m.group(5).strip()))
        elif re.fullmatch(r"[A-Za-z_$][\w$]*", it):
            claims.append((it, it))
    return claims, spreads


def _js_prop(text: str, key: str) -> Optional[str]:
    parsed = _js_object(text)
    if parsed is None:
        return None
    for k, v in parsed[0]:
        if k == key:
            return v
    return None


_JS_OBJECT_DECL = re.compile(r"(?<![\w$.])(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?=\s*(?::[^=;\n]{1,200})?=\s*(\{))")
_JS_DECL = re.compile(r"(?<![\w$.])(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?=\s*(?::[^=;\n]{1,200})?=\s*([^;\n]{1,400}))")
_JS_PROP_SET = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)(?=\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*['\"]([^'\"]+)['\"]\s*\])"
                          r"\s*=(?!=)\s*([^;\n]+))")


def _js_local_object(f: Any, scope: Tuple[int, int], name: str) -> Optional[str]:
    """Text of ``const name = { ... }`` in the scope, if the variable is an object literal."""
    m = last_named(_JS_OBJECT_DECL, f.skel, name, *scope)
    if m is None:
        return None
    open_idx = m.start(2)
    close = lexer.find_matching(f.skel, open_idx)
    return f.code[open_idx:close + 1] if close > 0 else None


# ---------------------------------------------------------------------------
# Issued tokens
# ---------------------------------------------------------------------------

@dataclass
class _Issue:
    path: str
    line: int
    lib: str
    purpose: str
    claims: List[Tuple[str, str]] = field(default_factory=list)
    whole: Optional[str] = None
    whole_conf: str = "medium"
    ttl: Optional[float] = None
    ttl_how: str = ""
    never: bool = False
    no_exp: bool = False
    exp_unknown: bool = False  # nothing here sets an expiry, but code that was not followed may
    encrypted: bool = False
    note: str = ""


_P_OTHER = re.compile(
    r"(?i)invit|reset|recover|verif|confirm|activat|magic|unsubscrib|download|share|signed_?url|upload|csrf|xsrf|"
    r"\bstate\b|oauth_?state|nonce|otp|preview|webhook|ticket|password|one_?time|onboard|subject_?token|exchange|"
    r"impersonat|assertion|client_?secret|service_?token|m2m|machine|internal")
_P_EXPLICIT = ((re.compile(r"(?i)refresh"), "refresh"), (re.compile(r"(?i)(?:^|_|\b)id_?token|idToken"), "id"),
               (re.compile(r"(?i)access"), "access"), (re.compile(r"(?i)session|cookie|remember"), "session"))


def _purpose(target: str, context: str = "") -> str:
    """refresh, id, access, session, or other (single-purpose tokens: invites, resets, links)."""
    for rx, purpose in _P_EXPLICIT:
        if target and rx.search(target):
            return purpose
    if _P_OTHER.search(target) or _P_OTHER.search(context):
        return "other"
    for rx, purpose in _P_EXPLICIT:
        if context and rx.search(context):
            return purpose
    return "access"


def _assign_target(line: str) -> str:
    m = re.search(r"([\w$.\[\]'\"]+)\s*(?::[^=]+)?=(?!=)", line)
    return m.group(1) if m else ""


_SIGNJWT = re.compile(r"\bnew\s+(?:jose\s*\.\s*)?SignJWT\s*\(")
_NEST_SIGN = re.compile(r"(?<![\w$])(?:this\s*\.\s*)?\w*[jJ]wt[sS]ervice\s*\.\s*sign(?:Async)?\s*\(")
_FASTIFY_SIGN = re.compile(r"\.\s*jwtSign\s*\(|(?<![\w$])(?:fastify|app|server|instance|request|req|reply)\s*\.\s*jwt\s*\.\s*sign\s*\(")
_HONO_SIGN = re.compile(r"(?<![\w$.])sign\s*\(")
_AUTH0_CLAIM = re.compile(r"\bapi\s*\.\s*(accessToken|idToken)\s*\.\s*setCustomClaim\s*\(")
_FIREBASE_CLAIMS = re.compile(r"\bsetCustomUserClaims\s*\(")
_EXP_SET = re.compile(r"\bexp\s*[:=]|\bexpiresIn\b|['\"]exp['\"]")
_NEST_MODULE_TTL = re.compile(r"\bsignOptions\s*:\s*\{[^{}]*?\bexpiresIn\s*:\s*([^,}\n]+)")
_RELATIVE_EXP = re.compile(
    r"^(?:Math\s*\.\s*(?:floor|round|trunc)\s*\(\s*Date\s*\.\s*now\s*\(\s*\)\s*/\s*1000\s*\)|"
    r"Date\s*\.\s*now\s*\(\s*\)\s*/\s*1000|[\w$]*(?:now|iat|Now|NOW|seconds|Seconds)[\w$]*)\s*\+\s*(.+)$", re.S)
_RECORD_NAME = re.compile(
    r"(?i)^(?:user|account|member|profile|customer|employee|patient|person|admin|owner|current_?user|db_?user|"
    r"existing_?user|found_?user|user_?record|user_?doc|user_?row)$")
_RECORD_EXPR = re.compile(
    r"(?i)^(?:await\s+)?[\w$.]*\b(?:find\w*|get\w*User\w*|load\w*|fetch\w*|create|upsert|save|findOrCreate)\s*\("
    r"|\.\s*(?:toJSON|toObject|get)\s*\(\s*(?:\{\s*plain\s*:\s*true\s*\})?\s*\)\s*$|^JSON\s*\.\s*parse\s*\(\s*JSON\s*\.\s*stringify\s*\(")
_NEXTAUTH = re.compile(r"\bNextAuth\s*\(|\bauthOptions\b|\bAuthOptions\b|\bNextAuthConfig\b")


def _js_payload(ctx: ScanContext, f: Any, scope: Tuple[int, int], payload: str, issue: _Issue) -> None:
    """Fill claims and the whole-record verdict from a JavaScript payload expression."""
    payload = _unwrap_js(payload)
    parsed = _js_object(payload)
    if parsed is None and re.fullmatch(r"[A-Za-z_$][\w$]*", payload):
        local = _js_local_object(f, scope, payload)
        if local is not None:
            parsed = _js_object(local)
            for m in named_between(_JS_PROP_SET, f.code, payload, *scope) if parsed is not None else ():
                parsed[0].append((m.group(2) or m.group(3), m.group(4).strip()))
        else:
            decl = next(iter(named_between(_JS_DECL, f.code, payload, *scope)), None)
            if decl and _RECORD_EXPR.search(decl.group(2).strip()):
                issue.whole, issue.whole_conf = f"`{payload}`", "high"
            elif decl is None and _RECORD_NAME.match(payload):
                issue.whole, issue.whole_conf = f"`{payload}`", "medium"
            return
    if parsed is None:
        if _RECORD_EXPR.search(payload) and re.search(r"(?i)user|account|member|profile|customer", payload):
            issue.whole, issue.whole_conf = f"`{payload[:60]}`", "high"
        return
    claims, spreads = parsed
    issue.claims.extend(claims)
    for s in spreads:
        base = re.split(r"\s*[?!]?\.\s*", _unwrap_js(s))[0]
        if _RECORD_NAME.match(base) or _RECORD_EXPR.search(s):
            issue.whole, issue.whole_conf = f"`...{s[:40]}`", "high" if _RECORD_EXPR.search(s) else "medium"
    for key, value in claims:
        if key.lower() in ("user", "account", "profile", "member") and (
                _RECORD_EXPR.search(value) or (_RECORD_NAME.match(value) and value == key)):
            issue.whole, issue.whole_conf = f"`{key}`", "medium"


def _js_exp_from_payload(ctx: ScanContext, f: Any, payload_exp: Optional[str]) -> Tuple[Optional[float], str]:
    if payload_exp is None:
        return None, ""
    m = _RELATIVE_EXP.match(_unwrap_js(payload_exp))
    if not m:
        return None, ""
    return _js_seconds(_js_values(ctx, f, m.group(1)), bare=None, numbers=1.0)


_JOSE_SIGN, _JOSE_EXPIRY = re.compile(r"\.sign\("), re.compile(r"\.\s*setExpirationTime\s*\(")


_PLUGIN_TTL = {"nestjs": _NEST_MODULE_TTL, "fastify": re.compile(r"\bsign\s*:\s*\{[^{}]*?\bexpiresIn\s*:\s*([^,}\n]+)")}
_PLUGIN_SIGN_KEY = {"nestjs": "signOptions", "fastify": "sign"}
_REGISTERS = {"nestjs": re.compile(r"\bJwtModule\s*\.\s*register(?:Async)?\s*\("), "fastify": re.compile(r"\.\s*register\s*\(")}
_FASTIFY_PLUGIN = re.compile(r"""(?:require|import)\s*\(\s*['"](?:@fastify/jwt|fastify-jwt)['"]""")
_RETURNED_OBJECT = re.compile(r"=>\s*\(\s*(\{)|\breturn\s*(\{)")


def _registered_options(ctx: ScanContext, lib: str) -> Iterator[Optional[str]]:
    """The options object each registration of the JWT plugin gets; None when it is built elsewhere."""
    for f in js_files(ctx):
        plugin = js_names(f, "@fastify/jwt", "fastify-jwt")[0] if lib == "fastify" else set()
        for _, o, c in lexer.iter_calls(f.skel, _REGISTERS[lib]):
            args = js_args(f, o, c)
            if lib == "fastify":
                if not args or not (args[0].strip() in plugin or _FASTIFY_PLUGIN.search(args[0])):
                    continue
                args = args[1:]
            options = args[0].strip() if args else ""
            if re.fullmatch(r"[A-Za-z_$][\w$]*", options):
                options = _js_local_object(f, (0, len(f.code)), options) or ""
            factory = re.search(r"\buseFactory\b", options)
            if factory or re.search(r"\buse(?:Class|Existing)\b", options):
                made = _RETURNED_OBJECT.search(options, factory.end()) if factory else None
                at = max(made.start(1), made.start(2)) if made else -1
                options = options[at:lexer.find_matching(lexer.skeleton_js(options), at) + 1] if at >= 0 else ""
            yield options if _js_object(options) is not None else None


def _plugin_expiry(ctx: ScanContext, lib: str) -> Tuple[Optional[bool], Optional[float], str]:
    """``(sets an expiry, lifetime, how)`` of the options NestJS or Fastify sign every token with. The first is None when
    the options were not found or are built elsewhere."""
    key = f"token-plugin-expiry:{lib}"
    if key not in ctx.cache:
        found: Tuple[Optional[bool], Optional[float], str] = (None, None, "")
        for f in js_files(ctx):
            m = _PLUGIN_TTL[lib].search(f.code) if lib == "nestjs" or "fastify" in f.code else None
            if m:
                found = (True, *_js_seconds(_js_values(ctx, f, m.group(1)), bare=0.001, numbers=1.0))
                break
        else:
            registered = list(_registered_options(ctx, lib))
            plain = []
            for options in registered:
                sign = _js_prop(options, _PLUGIN_SIGN_KEY[lib]) if options is not None else None
                plain.append(options is not None and "..." not in options and (sign is None or _js_object(sign) is not None))
            if any(o is not None and re.search(r"\bexpiresIn\b", o) for o in registered):
                found = (True, None, "")
            elif plain and all(plain):
                found = (False, None, "")
        ctx.cache[key] = found
    return ctx.cache[key]


def _plugin_issue_expiry(ctx: ScanContext, f: Any, offset: int, args: List[str], options_at: int, issue: _Issue) -> None:
    """The expiry of a NestJS, Fastify or Hono token whose call sets none: a default, a claim, or nothing."""
    default: Optional[bool] = False  # Hono has no default
    if issue.lib != "hono":
        default, issue.ttl, issue.ttl_how = _plugin_expiry(ctx, issue.lib)
    scope, payload = js_scopes(f, offset)[0], _unwrap_js(args[0])
    parsed = _js_object(payload)
    held = parsed[1] if parsed else [payload]
    if default or any(k == "exp" for k, _ in issue.claims) or (held and found_between(_EXP_SET, f.code, *scope)):
        return
    followed = all(_js_local_object(f, scope, _unwrap_js(name)) is not None for name in held)
    issue.exp_unknown = default is None or not followed or js_set_elsewhere(f, offset, args, options_at)
    issue.no_exp = not issue.exp_unknown


def _js_issues(ctx: ScanContext) -> List[_Issue]:
    out: List[_Issue] = []
    for f in js_files(ctx):
        uses_jsonwebtoken = imports(f, "jsonwebtoken")
        calls: List[Tuple[str, Any, int, int, int]] = []
        if uses_jsonwebtoken:
            calls += [("jsonwebtoken", m, o, c, 2) for m, o, c in lexer.iter_calls(f.skel, jsonwebtoken_call(f, "sign"))
                      if f.skel[m.start() - 1:m.start()] != "."]  # `fastify.jwt.sign` is handled below
        if imports(f, "@nestjs/jwt") or _NEST_SIGN.search(f.skel):
            calls += [("nestjs", m, o, c, 1) for m, o, c in lexer.iter_calls(f.skel, _NEST_SIGN)]
        if imports(f, "@fastify/jwt", "fastify-jwt") or ".jwtSign(" in f.skel:
            calls += [("fastify", m, o, c, 1) for m, o, c in lexer.iter_calls(f.skel, _FASTIFY_SIGN)]
        if imports(f, "hono/jwt"):
            calls += [("hono", m, o, c, -1) for m, o, c in lexer.iter_calls(f.skel, _HONO_SIGN)]
        for lib, m, o, c, opt_idx in calls:
            args = js_args(f, o, c)
            if not args:
                continue
            line = f.line(m.start())
            scope = js_scopes(f, m.start())[0]
            issue = _Issue(f.path, line, lib, _purpose(_assign_target(ctx.line_text(f.path, line)),
                                                       js_function_name(f, m.start())))
            _js_payload(ctx, f, scope, args[0], issue)
            opts = args[opt_idx] if 0 <= opt_idx < len(args) else ""
            local_opts = _js_local_object(f, scope, opts.strip()) if re.fullmatch(r"\s*[A-Za-z_$][\w$]*\s*", opts) else None
            expires = _js_prop(local_opts or opts, "expiresIn")
            if expires is None and lib == "fastify":
                inner = _js_prop(opts, "sign")
                expires = _js_prop(inner, "expiresIn") if inner else None
            payload_obj = _js_object(_unwrap_js(args[0]))
            payload_exp = next((v for k, v in payload_obj[0] if k == "exp"), None) if payload_obj else None
            if expires is not None:
                issue.ttl, issue.ttl_how = _js_seconds(_js_values(ctx, f, expires), bare=0.001, numbers=1.0)
            elif payload_exp is not None:
                issue.ttl, issue.ttl_how = _js_exp_from_payload(ctx, f, payload_exp)
            elif lib != "jsonwebtoken":
                _plugin_issue_expiry(ctx, f, m.start(), args, opt_idx, issue)
            elif not option_present(f, args, 2, "expiresIn"):
                issue.no_exp = not (re.fullmatch(r"\s*[\w$]+\s*", args[0]) and found_between(_EXP_SET, f.code, *scope))
            out.append(issue)
        if imports(f, "jose"):
            for m in _SIGNJWT.finditer(f.skel):
                open_idx = f.skel.find("(", m.end() - 1)
                close = lexer.find_matching(f.skel, open_idx)
                end = first_between(_JOSE_SIGN, f.skel, close, len(f.skel))
                chain_end = end if end > 0 else len(f.skel)
                line = f.line(m.start())
                scope = js_scopes(f, m.start())[0]
                issue = _Issue(f.path, line, "jose", _purpose(_assign_target(ctx.line_text(f.path, line)),
                                                              js_function_name(f, m.start())))
                _js_payload(ctx, f, scope, f.code[open_idx + 1:close], issue)
                at = first_between(_JOSE_EXPIRY, f.skel, close, chain_end)
                expiry_open = f.skel.find("(", at)
                expiry_close = lexer.find_matching(f.skel, expiry_open) if at > 0 else -1
                if 0 < expiry_close < chain_end:
                    arg = f.code[expiry_open + 1:expiry_close]
                    issue.ttl, issue.ttl_how = _js_seconds(_js_values(ctx, f, arg), bare=None, numbers=None)
                    if issue.ttl is None:
                        rel = _RELATIVE_EXP.match(_unwrap_js(arg))
                        if rel:
                            issue.ttl, issue.ttl_how = _js_seconds(_js_values(ctx, f, rel.group(1)), bare=None, numbers=1.0)
                else:
                    issue.no_exp = True
                out.append(issue)
        out.extend(_nextauth_issues(ctx, f))
        out.extend(_provider_claim_issues(ctx, f))
    return out


_NEXTAUTH_CLAIM = re.compile(r"(?<![\w$.])token\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*['\"]([^'\"]+)['\"]\s*\])\s*=(?!=)\s*([^;\n]+)")


def _nextauth_issues(ctx: ScanContext, f: Any) -> List[_Issue]:
    if not (imports(f, "next-auth", "@auth/core", "@auth/nextjs") and _NEXTAUTH.search(f.code)):
        return []
    if re.search(r"\badapter\s*:", f.code) and not re.search(r"\bstrategy\s*:\s*['\"]jwt['\"]", f.code):
        return []
    m = re.search(r"\bsession\s*:\s*\{", f.skel)
    session_obj = ""
    if m:
        close = lexer.find_matching(f.skel, m.end() - 1)
        session_obj = f.code[m.end() - 1:close + 1]
    anchor = m.start() if m else _NEXTAUTH.search(f.code).start()
    issue = _Issue(f.path, f.line(anchor), "next-auth", "session")
    max_age = _js_prop(session_obj, "maxAge") if session_obj else None
    if max_age is not None:
        issue.ttl, issue.ttl_how = _js_seconds(_js_values(ctx, f, max_age), bare=None, numbers=1.0)
    else:
        issue.ttl, issue.ttl_how = 30 * _DAY, "default"
        issue.note = "NextAuth's default `session.maxAge`"
    # Auth.js encrypts its session token; a project that replaces `jwt.encode` usually signs a readable one.
    issue.encrypted = re.search(r"\bjwt\s*:\s*\{(?:[^{}]|\{[^{}]*\})*?\bencode\b", f.code) is None
    for cm in _NEXTAUTH_CLAIM.finditer(f.code):
        issue.claims.append((cm.group(1) or cm.group(2), cm.group(3).strip()))
    for rm in re.finditer(r"return\s*(\{)\s*\.\.\.\s*token\s*,", f.skel):
        close = lexer.find_matching(f.skel, rm.start(1))
        parsed = _js_object(f.code[rm.start(1):close + 1]) if close > 0 else None
        if parsed:
            issue.claims.extend(parsed[0])
    return [issue]


def _provider_claim_issues(ctx: ScanContext, f: Any) -> List[_Issue]:
    out: List[_Issue] = []
    by_token: Dict[str, _Issue] = {}
    for m, o, c in lexer.iter_calls(f.skel, _AUTH0_CLAIM):
        args = js_args(f, o, c)
        if len(args) < 2:
            continue
        kind = m.group(1)
        if kind not in by_token:
            by_token[kind] = _Issue(f.path, f.line(m.start()), "auth0-action", "id" if kind == "idToken" else "access")
            out.append(by_token[kind])
        words = re.findall(r"[A-Za-z_][\w-]*", args[0])
        by_token[kind].claims.append((words[-1] if words else args[0], args[1]))
    for m, o, c in lexer.iter_calls(f.skel, _FIREBASE_CLAIMS):
        args = js_args(f, o, c)
        if len(args) < 2:
            continue
        issue = _Issue(f.path, f.line(m.start()), "firebase", "access",
                       note="Firebase rejects custom claims larger than 1,000 bytes")
        scope = js_scopes(f, m.start())[0]
        _js_payload(ctx, f, scope, args[1], issue)
        out.append(issue)
    return out


# ---------------------------------------------------------------------------
# Resolving Python values
# ---------------------------------------------------------------------------

_TIMEDELTA_POS = ("days", "seconds", "microseconds", "milliseconds", "minutes", "hours", "weeks")
_TIMEDELTA_UNIT = {"days": _DAY, "seconds": 1.0, "microseconds": 1e-6, "milliseconds": 0.001, "minutes": 60.0,
                   "hours": _HOUR, "weeks": 7 * _DAY}
_NAME_UNIT = ((re.compile(r"(?i)(?:_|^)(?:ms|millis|milliseconds)$"), 0.001),
              (re.compile(r"(?i)(?:_|^)(?:s|secs?|seconds)$"), 1.0),
              (re.compile(r"(?i)(?:_|^)(?:mins?|minutes)$"), 60.0),
              (re.compile(r"(?i)(?:_|^)(?:h|hrs?|hours)$"), _HOUR),
              (re.compile(r"(?i)(?:_|^)(?:d|days)$"), _DAY),
              (re.compile(r"(?i)(?:_|^)weeks$"), 7 * _DAY))


def _name_unit(name: str) -> Optional[float]:
    for rx, unit in _NAME_UNIT:
        if rx.search(name):
            return unit
    return None


def _py_index(ctx: ScanContext) -> Dict[str, List[Tuple[Any, ast.AST, int]]]:
    """Module- and class-level assignments by target name: ``name -> [(module, value, line)]``."""
    if "token-py-index" not in ctx.cache:
        index: Dict[str, List[Tuple[Any, ast.AST, int]]] = {}
        for mod in py_modules(ctx):
            bodies = [mod.tree.body] + [n.body for n in mod.tree.body if isinstance(n, ast.ClassDef)]
            for body in bodies:
                for node in body:
                    if isinstance(node, ast.Assign):
                        for t in node.targets:
                            if isinstance(t, ast.Name):
                                index.setdefault(t.id, []).append((mod, node.value, node.lineno))
                    elif isinstance(node, ast.AnnAssign) and node.value is not None and isinstance(node.target, ast.Name):
                        index.setdefault(node.target.id, []).append((mod, node.value, node.lineno))
        ctx.cache["token-py-index"] = index
    return ctx.cache["token-py-index"]


def _py_number(ctx: ScanContext, node: Optional[ast.AST], depth: int = 0, used: Optional[Set[str]] = None) -> Optional[float]:
    if node is None or depth > 4:
        return None
    v = _eval_num(node)
    if v is not None:
        return v
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return _arith(node.value)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div)):
        a, b = _py_number(ctx, node.left, depth + 1, used), _py_number(ctx, node.right, depth + 1, used)
        if a is None or b is None:
            return None
        return _eval_num(ast.BinOp(left=ast.Constant(a), op=node.op, right=ast.Constant(b)))
    name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None
    if name:
        values = _py_index(ctx).get(name, [])
        resolved = {_py_number(ctx, value, depth + 1, used) for _, value, _ in values} - {None}
        if len(resolved) == 1:
            if used is not None:
                used.add(name)
            return resolved.pop()
        return None
    if isinstance(node, ast.Call):
        fn = _call_name(node) or ""
        last = fn.split(".")[-1]
        if last in ("int", "float") and node.args:
            return _py_number(ctx, node.args[0], depth + 1, used)
        if last in ("getenv", "get", "config", "env", "int", "Field") or fn.endswith("environ.get"):
            default = _kw(node, "default")
            if default is None and len(node.args) >= 2 and last in ("getenv", "get", "env"):
                default = node.args[1]
            if default is None and last == "Field" and node.args:
                default = node.args[0]
            return _py_number(ctx, default, depth + 1, used)
    return None


def _py_timedelta(ctx: ScanContext, node: Optional[ast.AST], used: Optional[Set[str]] = None) -> Optional[float]:
    if not isinstance(node, ast.Call) or not (_call_name(node) or "").endswith("timedelta"):
        return None
    total = 0.0
    for i, arg in enumerate(node.args[:len(_TIMEDELTA_POS)]):
        v = _py_number(ctx, arg, used=used)
        if v is None:
            return None
        total += v * _TIMEDELTA_UNIT[_TIMEDELTA_POS[i]]
    for kw in node.keywords:
        if kw.arg not in _TIMEDELTA_UNIT:
            return None
        v = _py_number(ctx, kw.value, used=used)
        if v is None:
            return None
        total += v * _TIMEDELTA_UNIT[kw.arg]
    return total


def _py_duration(ctx: ScanContext, node: Optional[ast.AST], name: str = "", depth: int = 0,
                 used: Optional[Set[str]] = None) -> Tuple[Optional[float], bool]:
    """``(seconds, never)`` for a lifetime expression; ``never`` is True for an explicit ``False``/``None`` sentinel."""
    if node is None or depth > 3:
        return None, False
    if isinstance(node, ast.Constant) and node.value is False:
        return None, True
    td = _py_timedelta(ctx, node, used)
    if td is not None:
        return td, False
    ref = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None
    if ref:
        values = _py_index(ctx).get(ref, [])
        if len(values) == 1:
            if used is not None:
                used.add(ref)
            return _py_duration(ctx, values[0][1], ref, depth + 1, used)
    unit = _name_unit(name) if name else None
    if unit is not None:
        n = _py_number(ctx, node, used=used)
        if n is not None:
            return n * unit, False
    return None, False


# ---------------------------------------------------------------------------
# Python issued tokens and lifetime settings
# ---------------------------------------------------------------------------

_PY_RECORD = re.compile(r"(?i)^(?:user|account|member|profile|customer|employee|patient|person|current_user|db_user|"
                        r"existing_user|user_obj|user_record|instance|obj)$")
_PY_WHOLE_CALL = {"vars", "model_to_dict", "jsonable_encoder", "asdict", "dict"}
_PY_WHOLE_METHOD = {"dict", "model_dump", "to_dict", "as_dict", "serialize", "to_json", "json"}


def _py_is_record(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return bool(_PY_RECORD.match(node.id))
    if isinstance(node, ast.Attribute):
        return node.attr in ("user", "account", "member") or _py_is_record(node.value) and node.attr == "user"
    return False


def _py_whole(node: Optional[ast.AST]) -> Optional[ast.AST]:
    """The expression that serializes a whole record into the payload, if any."""
    if node is None:
        return None
    if isinstance(node, ast.Attribute) and node.attr == "__dict__":
        return node
    if isinstance(node, ast.Attribute) and node.attr == "data" and isinstance(node.value, ast.Call) and \
            (_call_name(node.value) or "").endswith("Serializer"):
        return node
    if isinstance(node, ast.Call):
        fn = _call_name(node) or ""
        if fn.split(".")[-1] in _PY_WHOLE_CALL and node.args and _py_is_record(node.args[0]):
            return node
        if isinstance(node.func, ast.Attribute) and node.func.attr in _PY_WHOLE_METHOD and _py_is_record(node.func.value):
            return node
        if isinstance(node.func, ast.Attribute) and node.func.attr == "dump" and node.args and _py_is_record(node.args[0]):
            return node
    if isinstance(node, ast.Dict):
        for k, v in zip(node.keys, node.values):
            inner = _py_whole(v)
            if inner is not None:
                return inner
            if k is None and _py_is_record(v):
                return v
    return None


def _subscript_key(node: ast.Subscript) -> Optional[str]:
    s = node.slice
    if type(s).__name__ == "Index":  # Python 3.8
        s = getattr(s, "value", s)
    return _str(s)


def _py_dict_claims(node: ast.Dict) -> List[Tuple[str, str]]:
    out = []
    for k, v in zip(node.keys, node.values):
        key = _str(k) if k is not None else None
        if key is not None:
            out.append((key, ast.unparse(v)[:120]))
    return out


def _py_payload(fn: Optional[ast.AST], node: Optional[ast.AST], issue: _Issue, line: int) -> None:
    """Fill claims and the whole-record verdict from a payload expression and the assignments that build it."""
    if node is None:
        return
    exprs: List[ast.AST] = [node]
    if isinstance(node, ast.Name) and fn is not None:
        var = node.id
        for sub in ast.walk(fn):
            if getattr(sub, "lineno", line) > line:
                continue
            if isinstance(sub, ast.Assign) and any(isinstance(t, ast.Name) and t.id == var for t in sub.targets):
                exprs.append(sub.value)
            elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name) and sub.target.id == var and sub.value:
                exprs.append(sub.value)
            elif isinstance(sub, ast.Assign) and any(isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name)
                                                     and t.value.id == var for t in sub.targets):
                t = next(t for t in sub.targets if isinstance(t, ast.Subscript))
                key = _subscript_key(t)
                if key:
                    issue.claims.append((key, ast.unparse(sub.value)[:120]))
            elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "update" and \
                    isinstance(sub.func.value, ast.Name) and sub.func.value.id == var:
                for a in sub.args:
                    exprs.append(a)
                for kw in sub.keywords:
                    if kw.arg:
                        issue.claims.append((kw.arg, ast.unparse(kw.value)[:120]))
        if _PY_RECORD.match(var) and len(exprs) == 1:
            issue.whole, issue.whole_conf = f"`{var}`", "medium"
    for e in exprs:
        if isinstance(e, ast.Dict):
            issue.claims.extend(_py_dict_claims(e))
        whole = _py_whole(e)
        if whole is not None:
            issue.whole, issue.whole_conf = f"`{ast.unparse(whole)[:60]}`", "high"


def _py_exp_ttl(ctx: ScanContext, fn: Optional[ast.AST], issue: _Issue, used: Set[str]) -> None:
    """Lifetime from the ``exp`` claim: the largest ``timedelta`` the function adds to the issue time."""
    exp = next((v for k, v in issue.claims if k == "exp"), None)
    if exp is None:
        issue.no_exp = True
        return
    best: Optional[float] = None
    for node in ast.walk(fn) if fn is not None else ():
        td = _py_timedelta(ctx, node, used)
        if td is None and isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = _call_name(node.left) if isinstance(node.left, ast.Call) else ""
            if left and left.split(".")[-1] in ("time", "timestamp"):
                td = _py_number(ctx, node.right, used=used)
            elif isinstance(node.right, (ast.Name, ast.Attribute)):
                td, _ = _py_duration(ctx, node.right, used=used)
        if td is not None and (best is None or td > best):
            best = td
    issue.ttl, issue.ttl_how = best, "literal" if best is not None else ""


_FJE_CREATE = ("create_access_token", "create_refresh_token")


def _py_issues(ctx: ScanContext, used: Set[str]) -> List[_Issue]:
    out: List[_Issue] = []
    for mod in py_modules(ctx):
        fje = any(t.startswith("flask_jwt_extended") for t in mod.imports.values())
        for node in ast.walk(mod.tree):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node) or ""
            fn = py_function_at(mod, node.lineno)
            fn_name = fn.name if fn is not None else ""
            callee = py_jwt_callee(mod, node)
            if callee and callee[1] == "encode":
                payload = node.args[0] if node.args else _kw(node, "payload") or _kw(node, "claims")
                issue = _Issue(mod.path, node.lineno, "pyjwt" if callee[0] == "pyjwt" else "python-jose",
                               _purpose(_assign_target(ctx.line_text(mod.path, node.lineno)), fn_name))
                _py_payload(fn, payload, issue, node.lineno)
                _py_exp_ttl(ctx, fn, issue, used)
                out.append(issue)
            elif fje and name.split(".")[-1] in _FJE_CREATE:
                purpose = "refresh" if name.endswith("refresh_token") else "access"
                issue = _Issue(mod.path, node.lineno, "flask-jwt-extended", purpose)
                claims = _kw(node, "additional_claims")
                if isinstance(claims, ast.Dict):
                    issue.claims.extend(_py_dict_claims(claims))
                identity = _kw(node, "identity") or (node.args[0] if node.args else None)
                if identity is not None and (_py_whole(identity) is not None or
                                             (isinstance(identity, ast.Name) and _PY_RECORD.match(identity.id))):
                    issue.whole, issue.whole_conf = f"`{ast.unparse(identity)[:60]}`", "medium"
                delta = _kw(node, "expires_delta")
                if delta is not None:
                    issue.ttl, issue.never = _py_duration(ctx, delta, used=used)
                    issue.ttl_how = "literal"
                out.append(issue)
        if fje:
            for fn in ast.walk(mod.tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
                        (_call_name(d) if isinstance(d, ast.Call) else ast.unparse(d)).endswith("additional_claims_loader")
                        for d in fn.decorator_list):
                    issue = _Issue(mod.path, fn.lineno, "flask-jwt-extended", "access")
                    for ret in ast.walk(fn):
                        if isinstance(ret, ast.Return) and isinstance(ret.value, ast.Dict):
                            issue.claims.extend(_py_dict_claims(ret.value))
                    out.append(issue)
        for fn in ast.walk(mod.tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            tokens = set()
            for sub in ast.walk(fn):
                if isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Call):
                    callee = _call_name(sub.value) or ""
                    if callee.endswith(("get_token", "for_user")):
                        tokens.update(t.id for t in sub.targets if isinstance(t, ast.Name))
            if not tokens:
                continue
            issue = _Issue(mod.path, fn.lineno, "simplejwt", "access")
            for sub in ast.walk(fn):
                if isinstance(sub, ast.Assign):
                    for t in sub.targets:
                        target = t.value if isinstance(t, ast.Subscript) else None
                        if isinstance(target, ast.Attribute) and target.attr == "access_token":
                            target = target.value
                        if isinstance(target, ast.Name) and target.id in tokens and isinstance(t, ast.Subscript):
                            key = _subscript_key(t)
                            if key:
                                issue.claims.append((key, ast.unparse(sub.value)[:120]))
            if issue.claims:
                out.append(issue)
    return out


_SETTING_KEYS = {
    "ACCESS_TOKEN_LIFETIME": ("simplejwt", "access"), "REFRESH_TOKEN_LIFETIME": ("simplejwt", "refresh"),
    "SLIDING_TOKEN_LIFETIME": ("simplejwt", "session"), "SLIDING_TOKEN_REFRESH_LIFETIME": ("simplejwt", "refresh"),
    "JWT_ACCESS_TOKEN_EXPIRES": ("flask-jwt-extended", "access"),
    "JWT_REFRESH_TOKEN_EXPIRES": ("flask-jwt-extended", "refresh"),
    "JWT_EXPIRATION_DELTA": ("flask-jwt", "access"), "PERMANENT_SESSION_LIFETIME": ("flask", "session"),
}
_LIFETIME_NAME = re.compile(r"(?i)token|jwt|session")
_LIFETIME_WORD = re.compile(r"(?i)expir|lifetime|ttl|max_?age|valid_?for")
_LIFETIME_SKIP = re.compile(r"(?i)cookie|cache|otp|reset|verif|invite|magic|email|password|link|nonce|state|csrf|lock|"
                            r"rate|retry|timeout|interval|leeway|skew|grace|idle|refresh_?before|threshold|warn")


@dataclass
class _Setting:
    path: str
    line: int
    name: str
    lib: str
    purpose: str
    ttl: Optional[float]
    never: bool


def _py_settings(ctx: ScanContext, used: Set[str]) -> List[_Setting]:
    out: List[_Setting] = []
    flask_session = any(re.search(r"\bflask_session\b|\bSESSION_TYPE\b", ctx.code(m.path)) for m in py_modules(ctx))
    for mod in py_modules(ctx):
        top = {id(n) for n in mod.tree.body}
        top.update(id(n) for c in mod.tree.body if isinstance(c, ast.ClassDef) for n in c.body)
        for node in ast.walk(mod.tree):
            pairs: List[Tuple[str, ast.AST, int]] = []
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name) and id(node) in top:
                        pairs.append((t.id, node.value, node.lineno))
                    elif isinstance(t, ast.Subscript) and _subscript_key(t) in _SETTING_KEYS:
                        pairs.append((_subscript_key(t), node.value, node.lineno))
                if any(isinstance(t, ast.Name) and t.id == "SIMPLE_JWT" for t in node.targets) and isinstance(node.value, ast.Dict):
                    for k, v in zip(node.value.keys, node.value.values):
                        key = _str(k) if k is not None else None
                        if key:
                            pairs.append((key, v, getattr(k, "lineno", node.lineno)))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None \
                    and id(node) in top:
                pairs.append((node.target.id, node.value, node.lineno))
            elif isinstance(node, ast.Call) and (_call_name(node) or "").endswith("config.update"):
                pairs.extend((kw.arg, kw.value, kw.value.lineno) for kw in node.keywords if kw.arg)
            for name, value, line in pairs:
                if name in used:
                    continue
                if name in _SETTING_KEYS:
                    lib, purpose = _SETTING_KEYS[name]
                    if lib == "flask" and flask_session:
                        continue
                elif _LIFETIME_NAME.search(name) and _LIFETIME_WORD.search(name) and not _LIFETIME_SKIP.search(name):
                    lib, purpose = "config", _purpose(name, name)
                    if purpose == "other":
                        continue
                else:
                    continue
                ttl, never = _py_duration(ctx, value, name)
                if ttl is None and not never:
                    continue
                out.append(_Setting(mod.path, line, name, lib, purpose, ttl, never))
    uniq: Dict[Tuple[str, int], _Setting] = {}
    for s in out:
        uniq.setdefault((s.path, s.line), s)
    return list(uniq.values())


def _issues(ctx: ScanContext) -> Tuple[List[_Issue], List[_Setting]]:
    if "token-issues" not in ctx.cache:
        used: Set[str] = set()
        issues = _js_issues(ctx) + _py_issues(ctx, used)
        issues.sort(key=lambda i: (i.path, i.line))
        ctx.cache["token-issues"] = (issues, _py_settings(ctx, used))
    return ctx.cache["token-issues"]


def _bearer(issues: Sequence[_Issue]) -> List[_Issue]:
    """Self-contained tokens that authenticate requests (not refresh or single-purpose tokens)."""
    return [i for i in issues if i.purpose in ("access", "session", "id") and i.lib not in ("auth0-action", "firebase")]


def _max_ttl(ctx: ScanContext) -> Tuple[Optional[float], bool]:
    """Longest known lifetime of request-authenticating tokens, and whether any never expires."""
    issues, settings = _issues(ctx)
    ttls = [i.ttl for i in _bearer(issues) if i.ttl is not None]
    ttls += [s.ttl for s in settings if s.purpose in ("access", "session") and s.ttl is not None]
    never = any(i.never or i.no_exp for i in _bearer(issues)) or any(s.never for s in settings if s.purpose != "refresh")
    return (max(ttls) if ttls else None), never


def _expiry_phrase(ttl: Optional[float]) -> str:
    return f"expires (up to {_human(ttl)})" if ttl is not None else "expires"


# ---------------------------------------------------------------------------
# Request authentication profile: does each request re-check the account?
# ---------------------------------------------------------------------------

_JS_VERIFY_ANY = re.compile(
    r"(?<![\w$.])(?:jwt|jsonwebtoken|JWT)\s*\.\s*verify\s*\(|\bjwtVerify\s*\(|\bverifyAsync\s*\(|[jJ]wt[sS]ervice\s*\.\s*verify\w*\s*\("
    r"|\.\s*jwtVerify\s*\(|\bdeserializeUser\s*\(|\bverify\w*Token\s*\(|\bdecode\w*Token\s*\(|\breq\s*\.\s*session\s*[?!]?\.\s*user\w*\b")
_VERIFY_HELPER = re.compile(r"(?i)^(?:verify|decode|validate|parse)\w*$")
_JS_LOOKUP = re.compile(
    r"(?i)\b(?:user|users|account|accounts|member|members|profile|principal)\w*\s*\.\s*(?:findUnique\w*|findFirst\w*|findOne\w*|"
    r"findById\w*|findByPk|findBy\w+|get|getById|load|fetch)\s*\(|\b(?:find|get|load|fetch|lookup)(?:User|Account|Member|Principal)\w*\s*\("
    r"|\bfrom\s*\(\s*['\"](?:users|accounts|profiles|members)['\"]"
    r"|\bfrom\s+(?:[\w.\"`']+\.)?(?:users|accounts|profiles|members|principals)\b"
    r"|include\s*:\s*\{\s*user\s*:\s*true")
_PY_VERIFY_ANY = re.compile(r"\bjwt\s*\.\s*decode\s*\(|\bdecode_\w*token\s*\(|\bverify_\w*token\s*\(|\bget_jwt_identity\s*\(")
_PY_LOADER = re.compile(r"user_lookup_loader|user_loader|request_loader")
_PY_LOOKUP = re.compile(
    r"\b(?:db|session|self\s*\.\s*db|database)\s*\.\s*(?:get|query|scalar|scalars|execute|exec)\s*\(\s*(?:select\s*\(\s*)?(?:User|Account|Member|Profile|Principal)\w*"
    r"|\b(?:User|Account|Member|Profile|Principal)\w*\s*\.\s*(?:objects|query|get|get_or_none|get_by_id|find\w*|select)\b|\bget_user\w*\s*\(|\bload_user\w*\s*\("
    r"|\bfetch_user\w*\s*\(|\bselect\s*\(\s*(?:User|Account|Member|Profile|Principal)\w*"
    r"|(?i:\bfrom\s+(?:[\w.\"`']+\.)?(?:users|accounts|profiles|members|principals)\b)")
_STATUS = re.compile(r"(?i)\b(?:is_?active|active|disabled|is_?disabled|deleted_?at|banned|is_?banned|suspended|is_?suspended|"
                     r"locked|is_?locked|deactivated|deactivated_?at|enabled|is_?enabled)\b|\bstatus\b(?!\s*\()")
_PY_STATUS = re.compile(r"(?i)\b(?:is_active|disabled|deleted_at|banned|suspended|locked)\b|\bstatus\b(?!\s*\()")


_JS_RESULT_TAKEN = re.compile(r"(?:[=(,:]|=>|\breturn|\byield)\s*(?:await\s+)?(?:[\w$]+\s*\.\s*)*$")


def _js_result_used(f: Any, m: Any) -> bool:
    """A verify call whose result is discarded is only a gate (an edge redirect), not where identity comes from."""
    if not m.group(0).rstrip().endswith("("):
        return True
    line_start = f.skel.rfind("\n", 0, m.start()) + 1
    if _JS_RESULT_TAKEN.search(f.skel[line_start:m.start()]):
        return True
    close = lexer.find_matching(f.skel, m.end() - 1)
    return close > 0 and bool(re.search(r"=>|\bfunction\b", f.skel[m.end():close]))


def _auth_profile(ctx: ScanContext) -> Dict[str, bool]:
    """How requests are authenticated, judged on every path that accepts a token or session.

    ``seen``: such a path was found; ``lookup``: every path loads the account after verifying; ``status``: every path
    also reads a status flag (active, disabled, deleted).
    """
    if "token-auth-profile" in ctx.cache:
        return ctx.cache["token-auth-profile"]
    if any(lib.name in ("django", "djangorestframework") for lib in ctx.inventory.libraries) or \
            ctx.py_settings.get("_settings_files") or _installed_apps(ctx):
        prof = {"seen": True, "lookup": True, "status": True}
        ctx.cache["token-auth-profile"] = prof
        return prof
    sign_in: Dict[str, List[Tuple[int, int]]] = {}
    for ep in ctx.entrypoints:
        if "auth-flow" in ep.tags:
            sign_in.setdefault(ep.file, []).append((ep.line, ep.end_line or ep.line))

    def signing_in(path: str, line: int) -> bool:
        return any(a <= line <= b for a, b in sign_in.get(path, ()))

    sites: List[Tuple[bool, bool]] = []
    for f in js_files(ctx):
        for m in _JS_VERIFY_ANY.finditer(f.skel):
            if _VERIFY_HELPER.match(js_function_name(f, m.start())) or not _js_result_used(f, m) or \
                    signing_in(f.path, ctx.line_of(f.path, m.start())):
                continue
            after = (m.start(), js_scopes(f, m.start())[0][1])
            lookup = found_between(_JS_LOOKUP, f.code, *after)
            sites.append((lookup, lookup and found_between(_STATUS, f.code, *after)))
    for mod in py_modules(ctx):
        lines = mod.code.split("\n")
        for fn in ast.walk(mod.tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or _VERIFY_HELPER.match(fn.name) or \
                    signing_in(mod.path, fn.lineno):
                continue
            body = "\n".join(lines[fn.lineno - 1: fn.end_lineno or fn.lineno])
            loader = any(_PY_LOADER.search(ast.unparse(d)) for d in fn.decorator_list)
            if not (loader or _PY_VERIFY_ANY.search(body)):
                continue
            lookup = bool(_PY_LOOKUP.search(body))
            sites.append((lookup, lookup and bool(_PY_STATUS.search(body) or _PY_STATUS.search(mod.code))))
    prof = {"seen": bool(sites), "lookup": bool(sites) and all(s[0] for s in sites),
            "status": bool(sites) and all(s[1] for s in sites)}
    ctx.cache["token-auth-profile"] = prof
    return prof


# ---------------------------------------------------------------------------
# Claim vocabulary
# ---------------------------------------------------------------------------

_LIST_CLAIM = re.compile(r"(?i)^(?:roles|permissions|perms|privileges|groups|entitlements|abilities|grants|acls?|policies|"
                         r"memberships|orgs|organi[sz]ations|teams|workspaces|tenants|projects|rights|capabilities|"
                         r"allowed_?roles|allowedRoles|x-hasura-allowed-roles)$")
_ONE_CLAIM = re.compile(r"(?i)^(?:role|group|permission|is_?admin|admin|is_?superuser|superuser|is_?staff|user_?role|userRole)$")
_SCOPE_CLAIM = re.compile(r"(?i)^(?:scope|scopes|scp)$")
_COLLECTION_VALUE = re.compile(r"\.\s*(?:map|flatMap|filter|join)\s*\(|^\s*\[|Array\s*\.\s*from|\bnew\s+Set\b|\.\s*all\s*\(\s*\)"
                               r"|values_list|\blist\s*\(|\[\s*[\w.]+\s+for\s+|get_all_permissions|get_group_permissions"
                               r"|\.\s*(?:permissions|roles|groups|memberships|scopes)\b")


def _claim_key(key: str) -> str:
    return re.split(r"[/:]", key.rstrip("/"))[-1]


def _authz_claims(issue: _Issue) -> Tuple[List[str], List[str]]:
    """``(list-valued, single-valued)`` authorization claims an issue site puts into the token."""
    many, one = [], []
    for key, value in issue.claims:
        k = _claim_key(key)
        if _LIST_CLAIM.match(k):
            many.append(key)
        elif _SCOPE_CLAIM.match(k):
            if _COLLECTION_VALUE.search(value) and not re.match(r"^\s*['\"]", value) or value.count(" ") >= 8:
                many.append(key)
        elif _ONE_CLAIM.match(k):
            (many if _COLLECTION_VALUE.search(value) else one).append(key)
    return list(dict.fromkeys(many)), list(dict.fromkeys(one))


# ---------------------------------------------------------------------------
# PSC-TOKEN-001 Authorization data embedded in tokens
# ---------------------------------------------------------------------------

M001 = _meta(
    1, "Authorization data embedded in tokens", "architectural-risk", "low", "session access-control",
    "asvs:8.3.2 rfc:9068#2.2.3.1 cwe:613",
    "Roles, permissions, groups, or memberships are copied into a self-contained token, so they go stale until it "
    "expires and the token grows with every grant.",
    "Keep tokens to identity and tenant (`sub`, `org_id`) and resolve permissions when you make the decision, from a "
    "policy engine or a cache keyed by user and tenant. If claims must stay in the token, keep its lifetime short "
    "(minutes), add a version claim the server checks on each request, and re-issue the token when roles change.",
    ("After a user's role is removed, their next request with a token issued before the change is denied.",
     "A user with many roles or groups gets a token under 4 KB (or no authorization claims at all)."),
    verify=("Check whether the server ignores these claims and loads permissions per request; if so, the claims are "
            "only stale data, not stale access.",),
)


@rule(M001)
def _token_001(ctx: ScanContext) -> Iterator[Finding]:
    issues, _ = _issues(ctx)
    for issue in issues:
        if issue.purpose in ("other", "refresh"):
            continue
        many, one = _authz_claims(issue)
        long_lived = issue.never or issue.no_exp or (issue.ttl is not None and issue.ttl > _HOUR)
        if not many and not (one and long_lived):
            continue
        carried = names(many + one)
        until = ("indefinitely, because the token never expires" if issue.never or issue.no_exp else
                 f"until the token expires in {_human(issue.ttl)}" if issue.ttl is not None else "until the token expires")
        parts = [f"This token carries {carried}. Those values are copied in when the token is issued, so a removed "
                 f"role, a revoked permission, or an offboarded user keeps that access {until}."]
        if many:
            parts.append("Every role, group, or permission a user gains makes every token and request bigger (browsers "
                         "drop cookies over 4 KB and many servers reject headers over 8 KB)"
                         + ("." if issue.encrypted else ", and anyone holding the token can read your authorization model."))
        if issue.note:
            parts.append(issue.note + ".")
        severe = bool(many) and (issue.never or issue.no_exp or (issue.ttl is not None and issue.ttl > _DAY))
        yield ctx.finding(
            M001, issue.path, issue.line, " ".join(parts),
            confidence="medium" if issue.lib in ("next-auth", "auth0-action") else "high",
            severity="medium" if severe else None,
            evidence=[f"{issue.lib} token with claims: {', '.join(k for k, _ in issue.claims[:12])}"],
        )


# ---------------------------------------------------------------------------
# PSC-TOKEN-002 Long-lived self-contained tokens
# ---------------------------------------------------------------------------

M002 = _meta(
    2, "Long-lived self-contained tokens", "hardening", "low", "session", "cwe:613 asvs:7.3.2 rfc:9700#2.3",
    "Access tokens or stateless sessions live for hours or days, so a leaked token, a logout, or a deactivated "
    "account keeps working until the token expires.",
    "Keep access tokens short-lived (5 to 15 minutes) and renew them with a rotating refresh token checked against "
    "the account; keep stateless sessions within your re-authentication policy (for example 12 to 24 hours) and add "
    "server-side revocation if they must live longer.",
    ("A token older than the configured lifetime is rejected.",),
    verify=("Check the deployed configuration: environment variables or the identity provider may set a different "
            "lifetime than the default in code.",),
)

_LIMITS = {"access": (_HOUR, _DAY), "id": (_HOUR, _DAY), "session": (_DAY, 7 * _DAY), "refresh": (365 * _DAY, 365 * _DAY)}
_LABEL = {"access": "Access tokens", "id": "ID tokens", "session": "Session tokens", "refresh": "Refresh tokens"}


def _lifetime_finding(ctx: ScanContext, path: str, line: int, purpose: str, ttl: Optional[float], never: bool,
                      how: str, source: str, rechecked: bool, status_checked: bool = False) -> Optional[Finding]:
    notice, warn = _LIMITS.get(purpose, (_HOUR, _DAY))
    if not never and (ttl is None or ttl <= notice):
        return None
    life = "never expire" if never else f"stay valid for {_human(ttl)}"
    message = f"{_LABEL.get(purpose, 'Tokens')} issued here {life}{source}."
    revoked_at = None if purpose == "refresh" else _revocable(ctx)
    evidence = [f"lifetime: {'never' if never else _human(ttl)}"]
    assumptions = ["Assumes this value is not overridden by deployment configuration."] if how in ("default", "config") else []
    if purpose == "refresh":
        message += f" A stolen refresh token can mint new access tokens {'indefinitely' if never else 'for that long'}."
    elif revoked_at:
        ends = ("a reported leak" if _cookie_only_logouts(ctx) else "a logout or a reported leak")
        message += (f" The code appears able to revoke a token before then ({revoked_at[0]}:{revoked_at[1]}), so {ends} "
                    "can end it, but a stolen token that nobody revokes keeps working for that long.")
        evidence.append(f"revocation: {revoked_at[0]}:{revoked_at[1]}: `{revoked_at[2]}`")
        assumptions.append("Assumes that token verification consults this check.")
    elif status_checked:
        message += (" Requests re-check account status on each call, which ends tokens for deactivated accounts, "
                    "but a leaked token or a logged-out session keeps working for that long.")
    elif rechecked:
        message += (" Requests look up the account on each call, which can limit offboarding exposure, "
                    "but a leaked token or a logged-out session keeps working for that long.")
    else:
        message += (" A self-contained token cannot be withdrawn before it expires, so a leaked token, a logout, a role "
                    "change, or a deactivated account keeps working for that long.")
    framework_default = how == "default" and bool(source)
    return ctx.finding(
        M002, path, line, message,
        confidence="low" if framework_default else "medium" if how in ("default", "config") or revoked_at else "high",
        severity="medium" if not framework_default and (never or (ttl is not None and ttl > warn)) else None,
        evidence=evidence, assumptions=assumptions,
    )


@rule(M002)
def _token_002(ctx: ScanContext) -> Iterator[Finding]:
    issues, settings = _issues(ctx)
    prof = _auth_profile(ctx)
    for issue in issues:
        if issue.purpose == "other" or issue.no_exp:
            continue
        found = _lifetime_finding(ctx, issue.path, issue.line, issue.purpose, issue.ttl, issue.never, issue.ttl_how,
                                  f" ({issue.note})" if issue.note else "", prof["lookup"], prof["status"])
        if found:
            yield found
    for s in settings:
        found = _lifetime_finding(ctx, s.path, s.line, s.purpose, s.ttl, s.never, "constant", f" (`{s.name}`)",
                                  prof["lookup"], prof["status"])
        if found:
            yield found


# ---------------------------------------------------------------------------
# Refresh handlers
# ---------------------------------------------------------------------------

_REFRESH_NAME = re.compile(r"(?i)refresh(?!(?:ui|view|page|list|data|cache|table|grid|state|screen|component|interval|"
                           r"timer|feed|quer(?:y|ies)|stats|metrics|status|from_?db)\b)")
_VERIFY_CODE = re.compile(
    r"\.\s*verify\w*\s*\(|\bjwtVerify\s*\(|\bdecode\w*\s*\(|\bverify_\w+\s*\(|\bget_jwt_identity\s*\(|\bget_jwt\s*\("
    r"|(?i:refresh_?tokens?)\w*\s*\.\s*(?:findUnique|findFirst|findOne|get|filter|objects)\b|\bquery\s*\(\s*RefreshToken")
_ISSUE_CODE = re.compile(
    r"\.\s*sign(?:Async)?\s*\(|\bnew\s+SignJWT\b|\.\s*jwtSign\s*\(|\bjwt\s*\.\s*encode\s*\(|\bcreate_\w*token\s*\(|"
    r"\b(?:sign|issue|generate|create|mint)\w*Tokens?\w*\s*\(|\b(?:issue|generate|mint)_\w*token\w*\s*\(|\.access_token\b")
_NEW_REFRESH = re.compile(
    r"(?i)refresh_?token\w*['\"]?\s*[:=]\s*(?:await\s+)?[\w$.]*(?:sign|create|generate|issue|new|random|uuid|"
    r"token_urlsafe|randomBytes|nanoid|mint|encode)|\b(?:generate|issue|create|sign|mint)\w*(?:Tokens|TokenPair|Pair)\s*\("
    r"|\bcreate_refresh_token\s*\(|\bRefreshToken\s*\.\s*for_user\s*\(|\b(?:issue|generate|create)_tokens?\s*\(")
_INVALIDATE = re.compile(
    r"(?i)(?:token|session|refresh|jti|family|grant)\w*\s*(?:[?!]?\.\s*\w+)*\s*\.\s*(?:delete\w*|destroy|remove|update\w*|"
    r"del|srem|hdel|blacklist|revoke)\s*\(|\brevoke\w*\s*\(|\bblacklist\w*\s*\(|\bdeny_?list|\bblock_?list|\binvalidate\w*\s*\("
    r"|\b(?:revoked|used|consumed|replacedBy|replaced_by|revoked_?at|used_?at|rotated_?at)\s*['\"]?\s*[:=]"
    r"|\btoken_?version\b|\btokenVersion\b|\bredis\w*\s*\.\s*(?:del|set|setex|sadd)\s*\(|\.\s*delete\s*\(\s*\w*(?:token|stored|refresh|record)\w*\s*\)")
_COPIES_CLAIMS = re.compile(r"(?:payload|decoded|claims|data|old\w*|verified|existing)\s*[?!]?\.\s*(?:role|roles|permissions|scopes?|"
                            r"email|orgId|org_id|tenantId|tenant_id|groups)\b|\.\.\.\s*(?:payload|decoded|claims)\b|"
                            r"\*\*\s*(?:payload|decoded|claims)\b")


def _refresh_handlers(ctx: ScanContext) -> List[Tuple[str, int, str, str]]:
    """``(path, line, name, code)`` of server functions that accept a refresh token and issue new tokens."""
    if "token-refresh" in ctx.cache:
        return ctx.cache["token-refresh"]
    found: List[Tuple[str, int, str, str]] = []
    spans: List[Tuple[str, int, int]] = []
    for f in js_files(ctx):
        for fn in f.funcs.values():
            if _REFRESH_NAME.search(fn.name):
                code = f.code[fn.start:fn.body_end]
                if _VERIFY_CODE.search(code) and _ISSUE_CODE.search(code):
                    found.append((f.path, fn.line, fn.name, code))
                    spans.append((f.path, fn.line, fn.end_line))
    for mod in py_modules(ctx):
        for fn in ast.walk(mod.tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            refresh_route = any("refresh=True" in ast.unparse(d) for d in fn.decorator_list)
            if not (_REFRESH_NAME.search(fn.name) or refresh_route):
                continue
            code = "\n".join(mod.code.split("\n")[fn.lineno - 1: fn.end_lineno or fn.lineno])
            if (_VERIFY_CODE.search(code) or refresh_route) and _ISSUE_CODE.search(code):
                found.append((mod.path, fn.lineno, fn.name, code))
                spans.append((mod.path, fn.lineno, fn.end_lineno or fn.lineno))
    for ep in ctx.entrypoints:
        if ep.kind not in REQUEST_KINDS or not re.search(r"(?i)refresh", ep.path):
            continue
        if any(p == ep.file and a <= ep.line <= b or p == ep.file and ep.line <= a <= max(ep.line, ep.end_line or ep.line)
               for p, a, b in spans):
            continue
        code = ctx.entrypoint_code(ep)
        if _VERIFY_CODE.search(code) and _ISSUE_CODE.search(code):
            found.append((ep.file, ep.line, f"{ep.method} {ep.path}", code))
    ctx.cache["token-refresh"] = found
    return found


def _installed_apps(ctx: ScanContext) -> List[str]:
    if "token-installed-apps" not in ctx.cache:
        apps: List[str] = []
        for mod in py_modules(ctx):
            for node in mod.tree.body:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AugAssign) else []
                if any(isinstance(t, ast.Name) and t.id == "INSTALLED_APPS" for t in targets):
                    apps.extend(s for s in (_str(e) for e in ast.walk(node.value)) if s)
        ctx.cache["token-installed-apps"] = apps
    return ctx.cache["token-installed-apps"]


def _simplejwt(ctx: ScanContext) -> Optional[Tuple[str, int, Dict[str, Any]]]:
    """``(path, line, settings)`` for djangorestframework-simplejwt, with lifetimes resolved to seconds."""
    apps = _installed_apps(ctx)
    uses = any("rest_framework_simplejwt" in str(a) for a in apps) or any(
        "rest_framework_simplejwt" in t for m in py_modules(ctx) for t in m.imports.values())
    if not uses:
        return None
    values: Dict[str, Any] = {"ROTATE_REFRESH_TOKENS": False, "BLACKLIST_AFTER_ROTATION": False,
                              "REFRESH_TOKEN_LIFETIME": _DAY, "blacklist_app": any("token_blacklist" in str(a) for a in apps)}
    anchor: Optional[Tuple[str, int]] = None
    for mod in py_modules(ctx):
        for node in mod.tree.body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "SIMPLE_JWT" for t in node.targets) \
                    and isinstance(node.value, ast.Dict):
                anchor = (mod.path, node.lineno)
                for k, v in zip(node.value.keys, node.value.values):
                    key = _str(k) if k is not None else None
                    if key in ("ROTATE_REFRESH_TOKENS", "BLACKLIST_AFTER_ROTATION") and isinstance(v, ast.Constant):
                        values[key] = bool(v.value)
                    elif key == "REFRESH_TOKEN_LIFETIME":
                        values[key] = _py_duration(ctx, v)[0] or values[key]
    if anchor is None:
        for path, line, m in ctx.grep(re.compile(r"\bTokenRefreshView\b"), PY):
            anchor = (path, line)
            break
    return (anchor[0], anchor[1], values) if anchor else None


# ---------------------------------------------------------------------------
# PSC-TOKEN-003 Refresh tokens not rotated or invalidated
# ---------------------------------------------------------------------------

M003 = _meta(
    3, "Refresh tokens not rotated or invalidated", "hardening", "medium", "session",
    "asvs:10.4.5 rfc:9700#4.14 cwe:294",
    "A refresh handler accepts the same refresh token again and again (or issues a new one without retiring the old), "
    "so a stolen refresh token keeps minting access and its reuse is never noticed.",
    "Rotate refresh tokens on every use: store them (or their `jti`) server-side, mark the presented one used and "
    "issue a new one in the same transaction, and when a used token comes back, revoke the whole token family. In "
    "SimpleJWT set `ROTATE_REFRESH_TOKENS` and `BLACKLIST_AFTER_ROTATION` and install `token_blacklist`.",
    ("Using the same refresh token twice fails the second time and revokes the newer tokens from that family.",),
    verify=("Check whether the identity provider or an auth gateway issues and rotates these refresh tokens instead.",),
)


@rule(M003)
def _token_003(ctx: ScanContext) -> Iterator[Finding]:
    for path, line, name, code in _refresh_handlers(ctx):
        if _INVALIDATE.search(code):
            continue
        if _NEW_REFRESH.search(code):
            message = (f"`{name}` issues a new refresh token but leaves the presented one valid, so rotation adds "
                       "nothing: a stolen refresh token still works and its reuse is never detected.")
        else:
            message = (f"`{name}` mints new tokens from a refresh token without rotating or invalidating it, so a "
                       "stolen refresh token keeps minting access until it expires and its reuse is never noticed.")
        yield ctx.finding(M003, path, line, message, confidence="medium",
                          evidence=["no delete, revoke, or used-marker for the presented refresh token in the handler"])
    sj = _simplejwt(ctx)
    if sj:
        path, line, v = sj
        if not v["ROTATE_REFRESH_TOKENS"]:
            yield ctx.finding(
                M003, path, line,
                f"SimpleJWT refresh tokens are not rotated (`ROTATE_REFRESH_TOKENS` is off), so each one can mint "
                f"access tokens for its whole lifetime ({_human(v['REFRESH_TOKEN_LIFETIME'])}) and a stolen copy is "
                "never detected.",
                confidence="high", severity="low" if v["REFRESH_TOKEN_LIFETIME"] <= _DAY else None)
        elif not (v["BLACKLIST_AFTER_ROTATION"] and v["blacklist_app"]):
            yield ctx.finding(
                M003, path, line,
                "SimpleJWT rotates refresh tokens but does not blacklist the old ones (`BLACKLIST_AFTER_ROTATION` or "
                "the `token_blacklist` app is missing), so a rotated-out refresh token still works.",
                confidence="high")


# ---------------------------------------------------------------------------
# PSC-TOKEN-004 Refresh does not re-check the account
# ---------------------------------------------------------------------------

M004 = _meta(
    4, "Refresh does not re-check the account", "vulnerability", "medium", "session account-lifecycle",
    "asvs:7.4.2 asvs:8.3.2 cwe:613",
    "New tokens are minted from the old token's claims without loading the account, so a deactivated, deleted, or "
    "demoted user can keep refreshing access indefinitely.",
    "On every refresh, load the account (and membership) by the token's subject, reject it if it is disabled, deleted, "
    "or removed from the tenant, and build the new token's claims from current data rather than copying the old "
    "token's claims.",
    ("Refreshing a token for a deactivated user fails with 401.",
     "After a role change, the refreshed token carries the new role."),
)


@rule(M004)
def _token_004(ctx: ScanContext) -> Iterator[Finding]:
    for path, line, name, code in _refresh_handlers(ctx):
        lookup = _PY_LOOKUP if path.endswith(".py") else _JS_LOOKUP
        if lookup.search(code) or re.search(r"\bcurrent_user\b", code):
            continue
        copies = bool(_COPIES_CLAIMS.search(code))
        yield ctx.finding(
            M004, path, line,
            f"`{name}` issues new tokens without loading the account"
            + (" and copies claims from the old token" if copies else "")
            + ", so a deactivated, deleted, or demoted user can keep refreshing access for as long as refresh works.",
            confidence="high" if copies else "medium",
            evidence=["no user or account lookup in the refresh handler"],
            assumptions=["Assumes no middleware re-checks the account for this route."],
        )


# ---------------------------------------------------------------------------
# PSC-TOKEN-005 Tokens cannot be revoked
# ---------------------------------------------------------------------------

M005 = _meta(
    5, "Tokens cannot be revoked", "hardening", "low", "session account-lifecycle", "asvs:7.4.1 cwe:613",
    "Self-contained tokens are issued but nothing can withdraw one before it expires, or logout only deletes the "
    "cookie and leaves the token or session valid.",
    "Give the server a way to end a token: a per-user `tokenVersion` (or a `sessions_valid_after` timestamp) checked "
    "on each request, a deny-list of `jti` values until expiry, or server-side sessions. On logout, destroy the "
    "server-side session or bump the version, then clear the cookie.",
    ("After logout, replaying the old token or cookie returns 401.",
     "After an administrator revokes a user's sessions, that user's existing tokens are rejected."),
    verify=("Check the gateway or identity provider (token introspection, session management) before dismissing.",),
)

# Code that can end a token before it expires. Each shape names a token, a session, or a `jti`, so that unrelated
# words (`URL.revokeObjectURL(`, an ORM `session.delete(row)`, an IP block-list, a share's `revoked_at`) don't count.
# Every gap is bounded, so a long line (a minified script in a string) costs linear time.
_CUT_OFF = r"\w*(?:changed_?at|valid_?(?:after|since|from)|logged_?out_?at|logout_?at|revoked_?(?:at|before)|issued_?after)"
_DENY = r"\w{0,40}(?:deny|block|black)_?list\w{0,40}"
_TOKENISH = r"(?:\w{0,40}tokens?\w{0,20}|jtis?|jwts?|sid)"
_TOKEN_REVOCATION = re.compile(
    r"(?i)\brevoke_?\w{0,40}?(?:tokens?|sessions?|jtis?|refresh)\w{0,20}\s*\(|"
    # `revoke(req.token)`, `isRevoked(payload.jti)`; `crl.isRevoked(cert.serialNumber)` names no token
    rf"\b(?:revoke|is_?revoked)\s*\(\s*[^()\n]{{0,60}}?\b{_TOKENISH}\b|\btoken_in_blocklist_loader\b|"
    r"\btoken_?version\b|\bsession_?version\b|\b(?:sessions?|tokens?)_?valid_?(?:after|since)\b|"
    r"\b(?:tokens?|jtis?|jwts?|sessions?)_?(?:deny|block|black)_?list\w{0,40}|"
    r"\b(?:deny|block|black)_?list(?:ed)?_?(?:tokens?|jtis?|jwts?|sessions?)\w{0,40}|\bOutstandingToken\b|"
    # `blacklist.has(token)`, `denylist.isDenied(decoded.jti)`, `prisma.blacklist.findFirst({\n where: { token } })`,
    # `db.collection("blacklist").insertOne({ token })`,
    # `redis.get(`blacklist:${token}`)`, `jti in BLOCKLIST`
    rf"\b{_DENY}(?:['\"`]\s*\))?\s*[?!]?\.\s*\w{{1,40}}\s*\(\s*[^()]{{0,120}}?\b{_TOKENISH}\b|"
    rf"\b{_TOKENISH}\b['\"\]]{{0,3}}\s+in\s+{_DENY}|"
    rf"\b(?:get|exists|sismember|has)\s*\(\s*[`'\"]{_DENY}[^\n]{{0,40}}?{_TOKENISH}|"
    # not an item of a list of claims, `["sub", "jti", "iat"].includes(name)`
    r"\bjti\b(?!['\"]\s*[,\]])[^\n]{0,80}?(?:redis|cache|store|exists|find|has|includes|sismember)|"
    r"\b(?:has|exists|sismember|includes|findUnique|findFirst|findOne)\s*\([^\n]{0,80}?\bjti\b(?!['\"]\s*,)|"
    # `Token.deleteOne({ accessToken })`, `refreshTokens.delete(refreshToken)`, `prisma.session.deleteMany({ ... })`;
    # a text tokenizer's `tokens.remove(stop)` takes no record
    rf"\b\w{{0,40}}tokens?\s*\.\s*(?:delete\w{{0,20}}|destroy|remove)\s*\(\s*(?:\{{|[^()\n]{{0,60}}?\b(?:{_TOKENISH}|\w{{0,30}}[iI]d)\b)|"
    r"\b\w{0,40}tokens?\s*\.\s*update\w{0,20}\s*\(\s*\{|"
    r"\b\w{0,40}sessions?\s*\.\s*(?:delete\w{0,20}|update\w{0,20}|destroy)\s*\(\s*\{|"
    # `sessionRepository.delete(id)`, `userSessionModel.deleteOne(...)`, `tokenStore.revoke(...)`
    r"\b\w{0,40}(?:tokens?|sessions?)_?(?:repository|repo|model|store|table|service|dao|collection)s?\s*\.\s*"
    r"(?:delete\w{0,20}|destroy|remove|revoke\w{0,20}|invalidate\w{0,20})\s*\(|"
    r"(?-i:\bSession\.objects\b[^\n]{0,200}?\.delete\s*\(|\bdelete\s*\(\s*\w{0,40}Session\b)|"
    # `revokedTokens.has(payload.jti)`, `session.revokedAt`, `redis.exists(`revoked:${jti}`)`; not the key or value of
    # an error table (`REVOKED_TOKEN: 'revoked_token'`)
    r"(?<!['\"])\brevoked_?(?:tokens?|jtis?|sessions?|refresh\w{0,20})\b(?!['\"]|\s*:(?!:))|"
    r"\b(?:\w{0,40}tokens?|\w{0,40}sessions?|jti)\s*\.\s*(?:is_?)?revoked\w{0,20}|\brevoked[:_-]\$?\{|"
    # `payload.iat * 1000 < user.passwordChangedAt`: tokens issued before a named cut-off are refused
    rf"\biat\b[^\n<>]{{0,80}}(?<!=)[<>][^\n<>]{{0,80}}?\b{_CUT_OFF}\b|"
    rf"\b{_CUT_OFF}\b[^\n<>]{{0,80}}(?<!=)[<>][^\n<>]{{0,80}}?\biat\b")
# Words that may end a token without naming one: `revokeAccess(user.id)`, `blacklist.check(raw)`, `sessions.delete(id)`. They are
# no evidence that a token can be revoked, but enough not to report that nothing can.
_MAY_REVOKE = re.compile(
    r"(?i)(?<!def )(?<!function )\brevoke\(|\brevoke\w{1,60}\s*\(|\b(?:deny|block|black)_?list\w{0,40}\b(?!['\"]?\s*[:=]\s*(?:false|0)\b)|"
    r"\bjti\b[^\n]{0,200}?(?:redis|cache|store|exists|find|has|includes|sismember)|"
    r"tokens?(?!\w{0,40}(?:route|import))\w{0,40}\s*\.\s*(?:delete\w{0,20}|update\w{0,20}|destroy|remove(?!\s*\(\s*[a-z_]\w*\s*\)))\s*\(|"
    r"sessions?\w{0,40}\s*\.\s*(?:delete\w{0,20}|update\w{0,20})\s*\(")
# SQLAlchemy's `session.delete(row)`.
_DELETES_A_ROW = re.compile(r"(?i)session\s*\.\s*delete\s*\(\s*(?!\w*(?:id|token|jti)\b)[a-z_]\w*\s*\)")
# Tokens and sessions of other kinds: an API key, a personal access token, an invitation, a reset link, a chat or a checkout.
_OTHER_TOKEN = re.compile(
    r"(?i)(?:(?:api|personal_?access|pat|invite|invitation|verification|verify|reset|password|csrf|xsrf|device|push|fcm|chat|"
    r"upload|checkout|payment|stripe|google|github|oauth\d*|provider|workout|training|email|magic|share|download|webhook|bot)_?"
    r"(?:tokens?|sessions?|keys?|client)|(?:checkout|portal)\s*\.\s*sessions?)\w{0,20}")
_OTHER_VALUE = re.compile(_OTHER_TOKEN.pattern + r"\b(?!\s*\()")  # a value or a type, not a call such as `verifyToken(...)`
# What else is revoked or put on a deny-list.
_OTHER_THINGS = {"object", "share", "shares", "link", "links", "invite", "invites", "invitation", "permission", "permissions", "role", "roles",
                 "consent", "certificate", "cert", "license", "ip", "ips", "email", "emails", "domain", "domains", "url", "urls", "host", "hosts",
                 "word", "words", "stopword", "stopwords", "phone", "phones", "country", "countries"}


# Browser code can't revoke a server-issued token, and its words (`revokeObjectURL`, a store's `sessionVersion`) mislead.
_BROWSER_PATH = re.compile(r"(?i)\.(?:jsx|tsx|vue|svelte)$|(?:^|/)(?:components|hooks|frontend|client|widgets|stores?)/")
_SERVER_PATH = re.compile(r"(?i)(?:^|/)(?:app/api|pages/api|api|server|routes?)/|(?:^|/)route\.[jt]s$")
_SERVER_ONLY = re.compile(r"""^\s*['"]use server['"]|\bfrom\s+['"](?:jsonwebtoken|jose|server-only|next/headers)['"]|require\s*\(\s*['"]jsonwebtoken['"]""", re.M)
_USE_CLIENT = re.compile(r"""^\s*['"]use client['"]""")


def _browser_code(ctx: ScanContext, path: str) -> bool:
    if path.endswith(".py") or _SERVER_PATH.search(path) or _SERVER_ONLY.search(ctx.code(path)):
        return False
    return bool(_BROWSER_PATH.search(path) or _USE_CLIENT.match(ctx.code(path)))


def _revocable(ctx: ScanContext) -> Optional[Tuple[str, int, str]]:
    """Where server code in the project can revoke a token before it expires: (path, line, text), or None."""
    if "revocable" not in ctx.cache:
        ctx.cache["revocable"] = next(_revocations(ctx, _TOKEN_REVOCATION), None)
    return ctx.cache["revocable"]


def _revocations(ctx: ScanContext, pattern: "re.Pattern[str]") -> Iterator[Tuple[str, int, str]]:
    for path in ctx.paths(JS | PY):
        code = "" if _browser_code(ctx, path) else ctx.code(path)
        for m in pattern.finditer(code):
            if not _about_something_else(code, m) and not ("=>" in m.group() and "iat" in m.group()):
                start, end = code.rfind("\n", 0, m.start()) + 1, code.find("\n", m.end())
                yield path, code.count("\n", 0, m.start()) + 1, redact_line(" ".join(code[start: end if end >= 0 else None].split()))[:90]


def _about_something_else(code: str, m: "re.Match[str]") -> bool:
    """Whether a match is about another kind of token, by its expression (`stripe.checkout.sessions.update`) or, for a bare
    `token`, by the code before it (`(token: ApiToken)`, `for (const token of inviteTokens)`), or about no token at all."""
    chain = re.compile(r"[\w$.]{0,80}$").search(code, max(0, m.start() - 80), m.start())
    names = (chain.group() if chain else "") + m.group()
    following = re.compile(r"[^)\n]{0,80}\)?").match(code, m.end())
    args = following.group() if following else ""
    if _OTHER_TOKEN.search(names) or _OTHER_VALUE.search(names + args, len(names)) or _DELETES_A_ROW.search(names + args):
        return True
    if re.search(r"(?i)token|jwt|jti|session|\bsid\b", names + args):
        names = " ".join(re.findall(r"(?i)\w{0,40}(?:deny|block|black)_?list", names))  # `stopwordBlacklist.has(token)`
        args = ""
    words = set(name_words(args))
    if _OTHER_THINGS & (set(name_words(names)) | (set() if "user" in words else words)):  # `revokeAccess(user.email)` is a user's
        return True
    if m.re is _MAY_REVOKE or not re.match(r"(?i)(?:token|session|t|s)\s*[?!]?\.", m.group()):
        return False
    before = code[max(0, m.start() - 2000): m.end()]
    block = max((line.start() for line in re.finditer(r"^[^\s})\]]", before, re.M)), default=0)
    return bool(_OTHER_VALUE.search(before, block))


_LOGOUT_PATH = re.compile(r"(?i)log-?_?out|sign-?_?out")
_LOGOUT_FN = re.compile(r"(?i)^(?:handle_?)?(?:log_?out|sign_?out)(?:_?user|_?view|_?action|_?handler)?$")
_CLEARS_COOKIE = re.compile(r"\bclearCookie\s*\(|\bdelete_cookie\s*\(|\bcookies\s*\(\s*\)\s*\.\s*delete\s*\(|\bcookies\s*\.\s*delete\s*\(|"
                            r"\bmaxAge\s*:\s*0\b|\bmax_age\s*=\s*0\b|\bexpires\s*:\s*new\s+Date\s*\(\s*0\s*\)|\bdeleteCookie\s*\(")
_SERVER_LOGOUT = re.compile(
    r"(?i)session\w*\s*\.\s*(?:destroy|invalidate|flush|delete|regenerate|clear|pop)\s*\(|\b(?:req|request)\s*\.\s*(?:logout|logOut)\s*\("
    r"|\blogout_user\s*\(|\blogout\s*\(\s*request\b|\brevoke\w*\s*\(|blacklist|deny_?list|block_?list|token_?version|tokenVersion|"
    r"(?:token|session|refresh)\w*\s*\.\s*(?:delete\w*|destroy|remove|update\w*)\s*\("
    r"|\bredis\w*\s*\.\s*(?:(?:del|set)\s*\(|(?:setex|sadd|hset|expire)\s*\([^)\n]{0,80}?(?:token|session|jti|revok|sid))"
    r"|\brevoked\w*\s*:|\.\s*revoked\w*\s*=(?!=)|\b(?:revoked|jti)\w*\s*\.\s*(?:create|insert\w*|add|save|put)\s*\(|\.\s*(?:add|sadd|push)\s*\([^)\n]{0,80}?\bjti\b"
    r"|password_?changed_?at|tokens?_?valid_?(?:after|since)|sessions?_?valid_?(?:after|since)|logged_?out_?at")
# What a logout sends back or writes to a log: `res.json({ revoked: true })` and `"Session revoked"` revoke nothing.
_SAYS = re.compile(r"(?:\b(?:res|response|reply|ctx|c)\s*(?:\.\s*status\s*\([^()]*\))?\s*\.\s*(?:json|send|body)|"
                   r"\b(?:Response|NextResponse)\s*\.\s*json|\bjsonify|\b(?:console|logger|log|logging)\s*\.\s*\w+|\bflash|\bprint)\s*\(")


def _server_logout(code: str) -> bool:
    """Whether a logout ends the token or session on the server. SQL and keys in strings count
    (`UPDATE users SET token_version = ...`); what it only says or logs does not, unless a call in it does the work."""
    skel = lexer.skeleton_js(code)
    kept = list(code)
    for m in _SAYS.finditer(skel):
        close = lexer.find_matching(skel, m.end() - 1)
        if close > 0 and "(" not in skel[m.end():close]:
            kept[m.end():close] = " " * (close - m.end())
    return bool(_SERVER_LOGOUT.search("".join(kept)))


def _cookie_only_logouts(ctx: ScanContext) -> List[Tuple[str, int, str]]:
    """Logouts that only delete the cookie."""
    return [(path, line, code) for path, line, code in _logouts(ctx) if _CLEARS_COOKIE.search(code) and not _server_logout(code)]


def _logouts(ctx: ScanContext) -> List[Tuple[str, int, str]]:
    out: List[Tuple[str, int, str]] = []
    for ep in ctx.entrypoints:
        if ep.kind in REQUEST_KINDS and _LOGOUT_PATH.search(ep.path or ""):
            out.append((ep.file, ep.line, ctx.entrypoint_code(ep)))
    seen = {(p, n) for p, n, _ in out}
    for f in js_files(ctx):
        for fn in f.funcs.values():
            if _LOGOUT_FN.match(fn.name) and (f.path, fn.line) not in seen:
                out.append((f.path, fn.line, f.code[fn.start:fn.body_end]))
    return out


@rule(M005)
def _token_005(ctx: ScanContext) -> Iterator[Finding]:
    issues, settings = _issues(ctx)
    bearer = _bearer(issues)
    ttl, never = _max_ttl(ctx)
    prof = _auth_profile(ctx)
    long_lived = never or (ttl is not None and ttl > _DAY)
    emitted = False
    for path, line, code in _cookie_only_logouts(ctx):
        what = "signed token" if bearer else "session"
        lasts = "never expires" if never else f"stays valid until it {_expiry_phrase(ttl)}"
        yield ctx.finding(
            M005, path, line,
            f"Logout only deletes the cookie. The {what} itself {lasts}, so a copy taken before logout (from another device, a "
            "log, or an attacker) keeps working.",
            confidence="medium", severity="medium" if long_lived else None,
            evidence=["logout clears the cookie with no server-side invalidation"],
        )
        emitted = True
    if emitted or not bearer:
        return
    if ttl is not None and ttl <= 15 * 60 and not never:
        return
    if _revocable(ctx) or next(_revocations(ctx, _MAY_REVOKE), None):
        return
    first = bearer[0]
    others = f" (and at {len(bearer) - 1} other site(s))" if len(bearer) > 1 else ""
    evidence = [f"{len(bearer)} token issuance site(s); no revocation logic found"]
    if prof["status"]:
        message = (
            f"Self-contained tokens are issued here{others} with no per-token revocation (no token version, "
            "deny-list, or session store). Requests re-check account status (so deleting or disabling an account "
            "ends its tokens), but after logout, a password reset, or a leak, nothing can revoke a token "
            + ("that never expires." if never else f"before it {_expiry_phrase(ttl)}.")
        )
        evidence.append("per-request account status lookup observed (mitigates deactivation, not logout or token theft)")
    else:
        message = (
            f"Self-contained tokens are issued here{others} but nothing in the code can revoke one: no token version, "
            "deny-list, or session store. Logout, a password reset, or a compromised account cannot end a token "
            + ("that never expires." if never else f"before it {_expiry_phrase(ttl)}.")
        )
    yield ctx.finding(
        M005, first.path, first.line,
        message,
        confidence="low" if prof["lookup"] else "medium", severity="medium" if long_lived else None, project_key="*",
        evidence=evidence,
        assumptions=["Assumes no gateway or identity provider revokes these tokens."],
    )


# ---------------------------------------------------------------------------
# PSC-TOKEN-006 Offboarding leaves sessions and tokens valid
# ---------------------------------------------------------------------------

M006 = _meta(
    6, "Offboarding leaves sessions and tokens valid", "vulnerability", "medium", "account-lifecycle session",
    "asvs:7.4.2 cwe:613",
    "Disabling or deleting an account (or removing a membership) does not end its sessions or tokens, and requests "
    "do not re-check the account, so the user keeps access until their token expires.",
    "When you disable, delete, or remove a user, also revoke their sessions and tokens in the same operation (delete "
    "session rows, bump `tokenVersion`, revoke refresh tokens, call the IdP's revoke or sign-out API), and have the "
    "request path reject disabled accounts. SCIM deprovisioning should trigger the same path.",
    ("Right after an admin disables a user, that user's existing session or token gets 401.",
     "After a member is removed from an organization, their next request to that organization is denied."),
    verify=("Check middleware, the identity provider, or a background job for session revocation on deactivation.",),
)

_JS_DEACTIVATE = re.compile(
    r"(?<![\w$])(?:is_?[Aa]ctive|active|enabled|isEnabled)\s*:\s*false\b|(?<![\w$])(?:disabled|isDisabled|banned|isBanned|suspended|"
    r"isSuspended|locked|isLocked|deactivated|archived)\s*:\s*true\b|(?<![\w$])(?:deletedAt|deactivatedAt|disabledAt|suspendedAt|"
    r"bannedAt|archivedAt|deleted_at|deactivated_at)\s*:\s*new\s+Date\b|(?<![\w$])status\s*:\s*['\"](?:inactive|disabled|suspended|"
    r"deactivated|banned|deleted|locked|archived|offboarded|terminated|removed)['\"]")
_JS_ACCOUNT_WRITE = re.compile(r"(?i)(?:user|users|account|accounts|member|members|membership|memberships|employee|employees|"
                               r"staff|profile|profiles)\w*\s*\.\s*(?:update\w*|upsert|save|set|findByIdAndUpdate|findOneAndUpdate|"
                               r"patch)\s*$")
_JS_ACCOUNT_DELETE = re.compile(
    r"(?i)(?<![\w$])(?:\w+\s*\.\s*)?(user|users|account|accounts|member|members|membership|memberships|orgMember\w*|teamMember\w*|"
    r"workspaceMember\w*|organizationMember\w*)\s*\.\s*(?:delete|deleteMany|destroy|remove|findByIdAndDelete|deleteOne)\s*\(")
_REVOKES = re.compile(
    r"(?i)(?:session|sessions|refresh_?tokens?|tokens?|api_?keys?|apiKeys?|credentials?|grants?)\w*\s*(?:[?!]?\.\s*\w+)*\s*\.\s*"
    r"(?:delete\w*|destroy|remove|update\w*|revoke\w*)\s*\(|\brevoke\w*\s*\(|\binvalidate\w*\s*\(|\btoken_?version\b|\btokenVersion\b|"
    r"\bsession_?version\b|\bsessions?_?valid_?after\b|\blogout_?all\b|\bsign_?out_?all\b|\bglobalSignOut\b|GlobalSignOut|"
    r"revokeRefreshTokens|\bban_?user\b|\bbanUser\b|\blockUser\b|blacklist|deny_?list|block_?list|OutstandingToken|BlacklistedToken|"
    r"Session\s*\.\s*objects|\bflush\s*\(|supabase\s*\.\s*auth\s*\.\s*admin|\bclerk\w*\s*\.\s*users\b|\bauth0\b|\bkeycloak\b|"
    r"\bokta\b|\bcognito\w*\b|\bworkos\b|\boffboard\w*\s*\(|\bdeprovision\w*\s*\(")
_PY_STATUS_FALSE = {"is_active", "active", "enabled", "is_enabled"}
_PY_STATUS_TRUE = {"disabled", "is_disabled", "banned", "is_banned", "suspended", "is_suspended", "locked", "is_locked",
                   "deactivated", "archived"}
_PY_STATUS_TIME = {"deleted_at", "deactivated_at", "disabled_at", "suspended_at", "banned_at"}
_PY_RECORD_DELETE = re.compile(r"(?i)^(?:user|account|member|membership|target|target_user|employee|profile)$")


# `account` and `profile` also name records a user owns: a bank account, an OAuth account row, a public profile.
_OWNED_RECORD = re.compile(r"(?i)(?:^|[^\w$])(?:accounts?|profiles?)\w*\s*\.\s*\w+\s*\(?\s*$")
_OWNER_FILTER = re.compile(r"(?i)\bwhere\s*:\s*\{[^{}]*\b(?:user|owner|customer)_?id\b|^\s*\(?\s*\{[^{}]*\b(?:user|owner|customer)_?id\b")


def _owned(f: Any, open_idx: int) -> bool:
    """The call deletes or changes a record filtered by its owner, not the principal itself."""
    close = lexer.find_matching(f.skel, open_idx)
    return (_OWNED_RECORD.search(f.skel[max(0, open_idx - 120):open_idx]) is not None
            and _OWNER_FILTER.search(f.code[open_idx:close if close > 0 else open_idx + 200]) is not None)


def _deactivations(ctx: ScanContext) -> List[Tuple[str, int, str, str]]:
    """``(path, line, kind, code of the enclosing function)``; kind is deactivate, delete, or membership."""
    out: List[Tuple[str, int, str, str]] = []
    for f in js_files(ctx):
        for m in _JS_DEACTIVATE.finditer(f.skel):
            for o in openers(f.skel, m.start(), limit=4):
                if f.skel[o] == "(" and _JS_ACCOUNT_WRITE.search(f.skel[max(0, o - 120):o]):
                    if _owned(f, o):
                        break
                    start, end = js_scopes(f, m.start())[0]
                    out.append((f.path, f.line(m.start()), "deactivate", f.code[start:end]))
                    break
        for m in re.finditer(r"(?i)\b\w*(?:user|account|member|employee)\w*\s*\.\s*(?:is_?active|active|enabled)\s*=\s*false\b"
                             r"|\b\w*(?:user|account|member|employee)\w*\s*\.\s*(?:disabled|banned|suspended|deactivated)\s*=\s*true\b",
                             f.skel):
            start, end = js_scopes(f, m.start())[0]
            out.append((f.path, f.line(m.start()), "deactivate", f.code[start:end]))
        for m in _JS_ACCOUNT_DELETE.finditer(f.skel):
            if _owned(f, m.end() - 1):
                continue
            kind = "membership" if re.search(r"(?i)member", m.group(1)) else "delete"
            start, end = js_scopes(f, m.start())[0]
            out.append((f.path, f.line(m.start()), kind, f.code[start:end]))
    for mod in py_modules(ctx):
        for node in ast.walk(mod.tree):
            hit: Optional[Tuple[int, str]] = None
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if not isinstance(t, ast.Attribute):
                        continue
                    v = node.value
                    if (t.attr in _PY_STATUS_FALSE and isinstance(v, ast.Constant) and v.value is False) or \
                            (t.attr in _PY_STATUS_TRUE and isinstance(v, ast.Constant) and v.value is True) or \
                            (t.attr in _PY_STATUS_TIME and isinstance(v, ast.Call)) or \
                            (t.attr == "status" and isinstance(v, ast.Constant) and isinstance(v.value, str)
                             and v.value.lower() in ("inactive", "disabled", "suspended", "deactivated", "banned", "deleted")):
                        hit = (node.lineno, "deactivate")
            elif isinstance(node, ast.Call):
                name = _call_name(node) or ""
                last = name.split(".")[-1]
                if last == "update" and any(kw.arg in _PY_STATUS_FALSE and is_const(kw.value, False) for kw in node.keywords):
                    hit = (node.lineno, "deactivate")
                elif last == "delete" and node.args and isinstance(node.args[0], ast.Name) and \
                        _PY_RECORD_DELETE.match(node.args[0].id):
                    hit = (node.lineno, "membership" if "member" in node.args[0].id else "delete")
                elif last == "delete" and not node.args and isinstance(node.func, ast.Attribute) and \
                        isinstance(node.func.value, ast.Name) and _PY_RECORD_DELETE.match(node.func.value.id):
                    hit = (node.lineno, "membership" if "member" in node.func.value.id else "delete")
            if hit:
                fn = py_function_at(mod, hit[0])
                code = "\n".join(mod.code.split("\n")[fn.lineno - 1: fn.end_lineno or fn.lineno]) if fn else ""
                out.append((mod.path, hit[0], hit[1], code))
    uniq: Dict[Tuple[str, int], Tuple[str, int, str, str]] = {}
    for item in out:
        uniq.setdefault((item[0], item[1]), item)
    return sorted(uniq.values(), key=lambda i: (i[0], i[1]))


_TENANT_CLAIM = re.compile(r"(?i)^(?:org|orgs|org_?id|organi[sz]ation\w*|tenant\w*|workspace\w*|team\w*|role|roles|memberships?)$")


@rule(M006)
def _token_006(ctx: ScanContext) -> Iterator[Finding]:
    sites = _deactivations(ctx)
    if not sites:
        return
    prof = _auth_profile(ctx)
    issues, _ = _issues(ctx)
    bearer = _bearer(issues)
    if not (prof["seen"] or bearer or ctx.signals.identity_mechanisms):
        return
    ttl, never = _max_ttl(ctx)
    tenant_claims = any(_TENANT_CLAIM.match(_claim_key(k)) for i in bearer for k, _ in i.claims)
    until = ("until their session expires" if not bearer else "indefinitely, because their token never expires" if never else
             f"until their token {_expiry_phrase(ttl)}")
    shown = 0
    for path, line, kind, code in sites:
        if _REVOKES.search(code):
            continue
        if kind == "delete" and prof["lookup"]:
            continue
        if kind == "deactivate" and prof["lookup"] and prof["status"]:
            continue
        if kind == "membership" and (not tenant_claims or prof["lookup"] and not bearer):
            continue
        if kind == "membership":
            message = ("Removing the membership here does not touch tokens that already carry the user's organization or "
                       f"role claims, so the removed member keeps access to that organization {until}.")
        else:
            verb = "Deleting" if kind == "delete" else "Disabling"
            check = ("requests trust the token without loading the account" if not prof["lookup"]
                     else "requests load the account but do not check its status")
            message = (f"{verb} the account here does not end its sessions or tokens, and {check}, so the user keeps "
                       f"access {until}. Offboarding then depends on token lifetime instead of the moment you act.")
        yield ctx.finding(
            M006, path, line, message,
            confidence="medium" if prof["seen"] else "low",
            evidence=["no session or token revocation in the same function"],
        )
        shown += 1
        if shown >= 10:
            return


# ---------------------------------------------------------------------------
# PSC-TOKEN-007 Whole user record in a token
# ---------------------------------------------------------------------------

M007 = _meta(
    7, "Whole user record in a token", "vulnerability", "medium", "session data-minimisation",
    "cwe:201 rfc:9068#6 asvs:8.3.2",
    "A whole user object is signed into a token, so every field (password hash, email, internal flags) is readable "
    "by anyone who holds it, it grows with the schema, and its contents go stale.",
    "Sign an explicit, minimal claim set (`{ sub: user.id, org_id }`) and look up anything else on the server. JWT "
    "payloads are only base64-encoded; use JWE if a claim must stay confidential.",
    ("Decoding an issued token shows only the documented claims (no password hash, email, or internal flags).",),
)


@rule(M007)
def _token_007(ctx: ScanContext) -> Iterator[Finding]:
    issues, _ = _issues(ctx)
    for issue in issues:
        if not issue.whole or issue.purpose == "other":
            continue
        yield ctx.finding(
            M007, issue.path, issue.line,
            f"{issue.whole} is signed into the token as a whole. JWT payloads are only base64-encoded, so every field "
            "on the record (password hash, email, internal flags) is readable by anyone who holds the token, the token "
            "grows with the schema, and the copied data goes stale until it expires.",
            confidence=issue.whole_conf,
        )


# ---------------------------------------------------------------------------
# PSC-TOKEN-008 Entra ID group overage not handled
# ---------------------------------------------------------------------------

M008 = _meta(
    8, "Entra ID group overage not handled", "hardening", "medium", "access-control identity-assertion", "cwe:863",
    "Group membership is read from the `groups` claim of a Microsoft Entra ID token, but Entra omits that claim for "
    "users in too many groups and the code never handles the overage indicator.",
    "Detect the overage indicator (`_claim_names.groups`, or `hasgroups` in implicit-flow tokens) and fetch the "
    "user's groups from Microsoft Graph (`/me/transitiveMemberOf`, `getMemberObjects`) with caching. Better, use app "
    "roles (the `roles` claim) or emit only groups assigned to the application (`groupMembershipClaims: "
    "ApplicationGroup`).",
    ("A user in more than 200 groups gets the same access decision as when their groups fit in the token.",),
    verify=("Check the app registration: app roles or `ApplicationGroup` filtering may already keep the claim small.",),
)

_ENTRA = re.compile(r"login\.microsoftonline\.com|@azure/msal|\bmsal\b|passport-azure-ad|AzureAD(?:B2C)?Provider|"
                    r"MicrosoftEntraID|microsoft-entra-id|fastapi_azure_auth|django_auth_adfs|ConfidentialClientApplication|"
                    r"PublicClientApplication|\bsts\.windows\.net\b")
_GROUPS_READ = re.compile(r"\b(?:claims|idTokenClaims|tokenClaims|payload|decoded|profile|account|token|user|jwt|idToken|id_token|"
                          r"info|principal)\s*(?:[?!]?\.\s*groups\b|\[\s*['\"]groups['\"]\s*\])|\.\s*get\s*\(\s*['\"]groups['\"]")
# `request.user.groups.filter(...)`: Django's relation to the app's own groups. In JavaScript `.filter(` reads the claim's array.
_DJANGO_GROUPS = re.compile(r"\s*\.\s*(?:filter|exclude|all|values|values_list|exists|first|order_by|add|remove|set|clear)\s*\(")
_OVERAGE = re.compile(r"_claim_names|_claim_sources|\bhasgroups\b|\boverage\b|getMemberGroups|checkMemberGroups|getMemberObjects|"
                      r"transitiveMemberOf|/memberOf\b|groupMembershipClaims")


@rule(M008)
def _token_008(ctx: ScanContext) -> Iterator[Finding]:
    paths = ctx.paths(JS | PY | CONFIG_LANGS)
    copied = any("django_auth_adfs" in ctx.code(p) for p in paths)
    if not any(_ENTRA.search(ctx.code(p)) for p in paths) and not any(
            "msal" in lib.name or "azure" in lib.name for lib in ctx.inventory.libraries):
        return
    if any(_OVERAGE.search(ctx.code(p)) for p in paths):
        return
    shown = 0
    for path, line, m in ctx.grep(_GROUPS_READ, JS | PY):
        local = path in ctx.py_modules and m.group(0).endswith("groups") and _DJANGO_GROUPS.match(ctx.code(path), m.end()) is not None
        if local and not copied:
            continue
        yield ctx.finding(
            M008, path, line,
            "Group membership is read from the token's `groups` claim. Microsoft Entra ID leaves that claim out when a "
            "user is in more than 200 groups (150 in SAML tokens, 6 in implicit-flow tokens) and sends an overage "
            "pointer instead, so for those users this check sees no groups: they are denied, or allowed if a missing "
            "claim is treated as unrestricted.",
            confidence="medium" if local else "high",
            assumptions=["Assumes django_auth_adfs fills these Django groups from the claim at sign-in."] if local else (),
        )
        shown += 1
        if shown >= 5:
            return


# ---------------------------------------------------------------------------
# PSC-TOKEN-009 Broad OAuth scopes requested
# ---------------------------------------------------------------------------

M009 = _meta(
    9, "Broad OAuth scopes requested", "hardening", "low", "access-control agent-identity",
    "asvs:10.2.3 rfc:9700#2.3 mcp:scope-minimization",
    "The app requests provider scopes that grant far more than a typical feature needs (full mailbox, every Drive "
    "file, tenant-wide write, every repository), so a leaked token or a misled agent can do all of it.",
    "Request the narrowest scope per feature (`gmail.send`, `drive.file`, `Files.Read`, `public_repo` or a "
    "fine-grained GitHub token) and ask for more incrementally when a user needs it. Give agents and integrations "
    "their own narrowly scoped tokens instead of a user's broad one.",
    ("A token issued to the app cannot perform an action outside the feature it was requested for.",),
    agentic_impact="An agent holding a broadly scoped token can be steered by injected instructions into using all "
                   "of it: reading every mail or file, or writing across a tenant.",
)

_BROAD_SCOPES: Tuple[Tuple["re.Pattern[str]", str, str], ...] = (
    (re.compile(r"https://mail\.google\.com/?(?=['\"\s,\]])"),
     "full Gmail access, including permanently deleting mail", "`gmail.readonly`, `gmail.send`, or `gmail.compose`"),
    (re.compile(r"https://www\.googleapis\.com/auth/drive(?=['\"\s,\]])"),
     "every file in the user's Google Drive", "`drive.file` or `drive.readonly`"),
    (re.compile(r"https://www\.googleapis\.com/auth/cloud-platform\b"),
     "every Google Cloud API the user can reach", "the service-specific scope"),
    (re.compile(r"https://www\.googleapis\.com/auth/admin\.directory\.user(?=['\"\s,\]])"),
     "read and write access to every user in the Workspace directory", "`admin.directory.user.readonly`"),
    (re.compile(r"https://www\.googleapis\.com/auth/calendar(?=['\"\s,\]])"),
     "read and write access to every calendar", "`calendar.events` or `calendar.readonly`"),
    (re.compile(r"\b(?:Directory|User|Group|Application|RoleManagement|Mail|Files|Sites|Calendars|Contacts)\.ReadWrite\.All\b"),
     "tenant-wide write access in Microsoft Graph", "a `.Read`, per-user (non-`.All`), or `Sites.Selected` scope"),
    (re.compile(r"\bSites\.FullControl\.All\b|\bfull_access_as_app\b|\bDirectory\.AccessAsUser\.All\b"),
     "full control across the Microsoft 365 tenant", "a resource-specific or `.Selected` scope"),
)
_GITHUB_SCOPES = {
    "repo": ("read and write access to every repository the user can reach, private ones included",
             "`public_repo`, `repo:status`, or a fine-grained token limited to specific repositories"),
    "admin:org": ("full control of the user's organizations, members, and teams", "`read:org`"),
    "delete_repo": ("permission to delete repositories", "no deletion scope"),
    "admin:repo_hook": ("full control of repository webhooks", "`read:repo_hook` or `write:repo_hook`"),
    "admin:org_hook": ("full control of organization webhooks", "a GitHub App with only the events it needs"),
    "admin:enterprise": ("full control of the enterprise", "a narrower enterprise scope"),
}
@rule(M009)
def _token_009(ctx: ScanContext) -> Iterator[Finding]:
    tool_files = {e.file for e in ctx.entrypoints if e.kind in TOOL_KINDS} | {s.file for s in ctx.mcp_servers}
    for path in ctx.paths(JS | PY | CONFIG_LANGS):
        code = ctx.code(path)
        agentic = path in tool_files
        hits: List[Tuple[int, str, str, str]] = []
        for rx, what, narrower in _BROAD_SCOPES:
            for m in rx.finditer(code):
                hits.append((ctx.line_of(path, m.start()), m.group(0).rstrip("/"), what, narrower))
        if re.search(r"(?i)github", code):
            for m in re.finditer(r"(?i)\bscopes?\b[^\n]{0,40}?(?:['\"`]([^'\"`\n]*)['\"`]|\[([^\]\n]*)\])", code):
                tokens = re.findall(r"[\w:]+", m.group(1) or m.group(2) or "")
                for t in tokens:
                    if t in _GITHUB_SCOPES:
                        what, narrower = _GITHUB_SCOPES[t]
                        hits.append((ctx.line_of(path, m.start()), t, what, narrower))
        for line, scope, what, narrower in dict(((h[0], h[1]), h) for h in hits).values():
            yield ctx.finding(
                M009, path, line,
                f"Requests the `{scope}` scope ({what}). Request {narrower} if that covers the feature, and add "
                "broader scopes incrementally only when a user needs them.",
                confidence="high" if scope.startswith("https://") or "." in scope else "medium",
                severity="medium" if agentic else None,
                agentic_impact=M009.agentic_impact if agentic else None,
            )
