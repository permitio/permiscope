"""Entrypoint extraction for JavaScript and TypeScript web frameworks.

Supported: Express, Koa (+ @koa/router), Hono, Fastify, NestJS, Next.js (App
Router route handlers, Pages API routes, Server Actions, middleware/proxy), and
tRPC. Middleware is applied in registration order, routers mounted from other
files inherit the mount prefix and middleware, and handler/service calls are
followed one level deep.
"""

from __future__ import annotations

import posixpath
import re
from bisect import bisect_left
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple

from . import catalog, lexer
from .config import Config
from .files import FileSet, guard, is_test_path, language_of
from .model import Entrypoint
from .signals import (
    AUTHN_CALL,
    IDENTITY_TOKEN,
    ID_NAME,
    OTHER_PURPOSE,
    SENSITIVE_MODEL,
    BodyAnalysis,
    Hit,
    _conditions,
    _names_in_pattern,
    _REJECT,
    _Taint,
    _tokens,
    _value_of,
    analyze_body,
    classify_name,
    classify_names,
    name_words,
    names_one_of,
    path_tags,
    summarize_authz,
    who_chose,
)

JS_LANGS = {"javascript", "typescript"}
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "del", "all", "options", "head")
_GENERICS = r"(?:<[^()]{0,300}?>\s*)?"
# An expression that makes a router, up to the parenthesis of its arguments. `root` ones serve requests themselves.
_ROUTER_CTOR = re.compile(
    r"(?<![\w$.'\"])(?P<new>new\s+)?(?:"
    r"(?P<root>express(?=\s*\(\s*\))|[Ff]astify|polka|require\s*\(\s*['\"](?:express|fastify|koa|polka)['\"]\s*\)(?!\s*\.)|(?P<klass>Koa|Hono|OpenAPIHono|Elysia)\b)"
    r"|(?:express\s*\.\s*)?Router|KoaRouter|PromiseRouter|createRouter|require\s*\(\s*['\"][\w@/.-]+['\"]\s*\)\s*\.\s*Router"
    r")\s*" + _GENERICS + r"\(")
_ASSIGNMENT = re.compile(r"=\s*(?:await\s+)?$")
_ASSIGNED_TO = re.compile(r"([A-Za-z_$][\w$.]*)\s*[?!]?\s*(?::\s*[^=;()\n]{1,200}?)?\s*=\s*(?:await\s+)?$")
_ROUTER_VERBS = HTTP_METHODS + ("use", "route", "register", "addHook", "on", "group", "prefix", "basePath")
_RECEIVER = re.compile(r"(?<![\w$.])((?:this\s*\.\s*)?[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)(?=\s*(?:[?!]?\.|\[))")
_CHAINED_CALL = re.compile(r"\s*(?:[?!]?\.\s*([A-Za-z_$][\w$]*)|\[\s*['\"]( *)['\"]\s*\])\s*" + _GENERICS + r"\(")
_MAX_CHAIN = 200
_ROUTER_PARAM_NAMES = {"app", "router", "fastify", "server", "instance", "api", "routes"}
# Middleware with another job, when the scanned code does not define it.
_NON_ENFORCING = re.compile(
    r"(?i)^(?:passport\s*\.\s*(?:initialize|session)|express\s*\.\s*\w+|bodyParser\s*\.\s*\w+|cookieParser|cors|helmet|morgan|"
    r"compression|session|csrf\w*|csurf|lusca\w*|rateLimit\w*|\w*[Ll]imiter|slowDown|multer|upload\s*\.\s*\w+|validate\w*|"
    r"logger|requestId|clerkMiddleware|json|urlencoded|serveStatic|static)$"
)
# Wrappers that forward errors and otherwise run what they are given.
_TRANSPARENT = re.compile(r"(?i)(?:async_?handler|express_?async_?handler|async_?middleware|async_?wrap(?:per)?|catch_?async|catch_?errors|try_?catch|wrap|wrap_?async)")
_IMPORT_FROM = re.compile(r"\bimport\s+(?:type\s+)?((?:(?!\bimport\b)[^'\";])+?)\s+from\s+['\"]([^'\"]+)['\"]")
_REQUIRE = re.compile(
    r"(?:const|let|var)\s+(\{[^{}]*\}|[A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)(\s*\.\s*[\w$]+)?"
)
_FUNC_DECL = re.compile(
    r"(?:export\s+(?:default\s+)?)?(?:async\s+)?\bfunction\b\s*(?:\*\s*)?(?:([A-Za-z_$][\w$]*)\s*)?" + _GENERICS + r"\(")
_ARROW_DECL = re.compile(
    r"(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]{1,400}?)?=\s*(?:[\w$.]+\s*\(\s*)?(?:async\s+)?(?:function\s*[\w$]*\s*)?"
    + _GENERICS + r"(\(|[A-Za-z_$][\w$]*\s*=>)"
)
_EXPORTS_ASSIGN = re.compile(r"(?<![\w$.])(?:module\s*\.\s*)?exports\s*\.\s*([A-Za-z_$][\w$]*)\s*=(?![=>])\s*")
_CONST_WRAPPER = re.compile(r"=\s*([\w$.]+)\s*\(\s*(?:async\s+)?(?:function\s*[\w$]*\s*)?$")
_MEMBER = re.compile(r"(?:async\s+)?(?:\*\s*)?['\"]?([A-Za-z_$][\w$]*)['\"]?\s*(?:(:)\s*|(?=\())")
_MEMBER_ASSIGN = re.compile(r"^[ \t]*([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*=(?![=>])\s*", re.M)
_CLASS_FIELD = re.compile(
    r"^[ \t]*(?:(?:public|private|protected|static|override|readonly)\s+)*([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{1,300})?=(?![=>])\s*", re.M)
_OBJ_METHOD = re.compile(r"(?:^|[{,]\s*)(?:async\s+)?([A-Za-z_$][\w$]*)\s*(?::\s*(?:async\s+)?(?:function\s*[\w$]*\s*)?)?\(", re.M)
_CLASS_METHOD = re.compile(
    r"^[ \t]*(?:(?:public|private|protected|static|async|override|readonly)\s+)*([A-Za-z_$][\w$]*)\s*(?:<[^>(]{0,300}>)?\s*\(", re.M
)
_NEST_HTTP = re.compile(r"@(Get|Post|Put|Patch|Delete|All|Options|Head|Sse)\s*\(")
_NEST_ROUTE_CALL = re.compile(r"(?<![\w$.])(?:Get|Post|Put|Patch|Delete|All|Options|Head|Sse|RequestMapping)\s*\(")
_APPLY_DECORATORS = re.compile(r"(?<![\w$.])applyDecorators\s*\(")
_DECORATOR_CALL = re.compile(r"@([A-Za-z_$][\w$]*)\s*\(")
_NEXT_ROUTE = re.compile(r"(?:^|/)app/(.*?)/?route\.(?:[cm]?[jt]sx?)$")
_NEXT_PAGES_API = re.compile(r"(?:^|/)pages/(api/.*)\.(?:[cm]?[jt]sx?)$")
_NEXT_MIDDLEWARE = re.compile(r"^((?:.*?/)??)(?:src/)?(?:middleware|proxy)\.[cm]?[jt]s$")
_NEXT_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
SENSITIVE = SENSITIVE_MODEL


@dataclass
class Func:
    name: str
    file: str
    params: List[str]
    start: int
    body_start: int
    body_end: int
    line: int
    end_line: int
    param_specs: List[Tuple[Optional[str], List[Tuple[str, str]]]] = field(default_factory=list)
    wrappers: Tuple[str, ...] = ()  # what its definition passes it to, outermost first: `withAuth(async (req) => ...)`


@dataclass
class JsFile:
    path: str
    src: str
    code: str
    skel: str
    lines: lexer.LineIndex
    imports: Dict[str, Tuple[Optional[str], str]] = field(default_factory=dict)
    packages: Dict[str, str] = field(default_factory=dict)  # local name -> npm package
    funcs: Dict[str, Func] = field(default_factory=dict)
    routers: Dict[str, bool] = field(default_factory=dict)  # name -> is_root
    aliases: Dict[str, str] = field(default_factory=dict)  # another name -> router
    prefixes: Dict[str, str] = field(default_factory=dict)  # router -> prefix it adds to its own routes
    made_at: Dict[int, str] = field(default_factory=dict)  # offset just past a router's constructor -> router
    scopes: List[Tuple[int, int, str, str]] = field(default_factory=list)  # (start, end, parameter, router)
    unscoped: Set[int] = field(default_factory=set)  # where the bodies of functions passed to fastify-plugin start

    def router(self, name: str, offset: int) -> Optional[str]:
        """The router that ``name`` means at ``offset``."""
        name = re.sub(r"\s+", "", name)
        inner = [scope for scope in self.scopes if scope[2] == name and scope[0] <= offset < scope[1]]
        if inner:
            return max(inner)[3]
        name = self.aliases.get(name, name)
        return name if name in self.routers else None

    def parameter_router(self, fn: Func) -> Optional[str]:
        """The router for the parameter of a function that registers routes on it."""
        return next((key for start, end, _, key in self.scopes if (start, end) == (fn.body_start, fn.body_end)), None)
    default_export: Optional[str] = None
    named_exports: Dict[str, str] = field(default_factory=dict)
    reexports: Dict[str, Tuple[Optional[str], str]] = field(default_factory=dict)  # exported name -> (file, name there)
    stars: List[str] = field(default_factory=list)  # files whose exports this one passes on
    fields: Dict[str, str] = field(default_factory=dict)  # property or variable -> class of its value
    malformed: bool = False
    unterminated: Optional[int] = None  # line of a comment, string, or template that runs to the end of the file

    def line(self, offset: int) -> int:
        return self.lines.line_of(offset)

    def text_line(self, offset: int) -> str:
        ln = self.line(offset)
        start = self.lines.line_start(ln)
        end = self.src.find("\n", start)
        return self.src[start: end if end >= 0 else len(self.src)]


@dataclass
class JsResult:
    entrypoints: List[Entrypoint]
    parse_errors: List[str]
    files: Dict[str, JsFile]
    next_middleware: Optional[str] = None
    notes: List[str] = field(default_factory=list)
    unread_routes: int = 0


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------


_BASE_URL = re.compile(r"(?m)^(?!\s*//)[^\n]*?\"baseUrl\"\s*:\s*\"([^\"]*)\"")


def _base_urls(from_path: str, files: FileSet) -> Iterator[str]:
    """The ``baseUrl`` of each tsconfig.json above a file, innermost first: where its bare imports are looked up before packages."""
    parts = from_path.split("/")[:-1]
    for i in range(len(parts), -1, -1):
        top = "/".join(parts[:i])
        for name in ("tsconfig.json", "jsconfig.json"):
            path = posixpath.join(top, name)
            found = _BASE_URL.search(files.text(path)) if files.exists(path) else None
            if found:
                yield posixpath.join(top, found.group(1))


def _resolve_module(from_path: str, spec: str, files: FileSet) -> Optional[str]:
    candidates_roots: List[str] = []
    if spec.startswith("."):
        candidates_roots = [posixpath.normpath(posixpath.join(posixpath.dirname(from_path), spec))]
    elif spec.startswith(("@/", "~/", "src/")):
        # An alias belongs to the nearest package that has the file.
        parts = from_path.split("/")[:-1]
        for i in range(len(parts), -1, -1):
            top = "/".join(parts[:i])
            if i == 0 or any(files.exists(posixpath.join(top, m)) for m in ("package.json", "tsconfig.json", "jsconfig.json")):
                rests = [spec] if spec.startswith("src/") else ["src/" + spec[2:], spec[2:]]
                candidates_roots += [posixpath.join(top, rest) for rest in rests]
    if not spec.startswith((".", "/")):
        candidates_roots += [posixpath.normpath(posixpath.join(base, spec)) for base in _base_urls(from_path, files)]
    for root in candidates_roots:
        root = re.sub(r"\.(?:js|mjs|cjs)$", "", root)
        for cand in (
            root,
            *(root + ext for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts")),
            *(root + "/index" + ext for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs")),
        ):
            if files.exists(cand) and language_of(cand) in JS_LANGS:
                return cand
    return None


def _pattern_pairs(pat: str) -> List[Tuple[str, str]]:
    """``(property_key, local_name)`` pairs from an object destructuring pattern ``{ a, b: c = 1 }``."""
    out: List[Tuple[str, str]] = []
    if not (pat.startswith("{") and pat.endswith("}")):
        return out
    for part in _split_top(pat[1:-1]):
        part = part.strip()
        if not part or part.startswith("..."):
            continue
        m = re.match(r"([A-Za-z_$][\w$]*)\s*(?::\s*([A-Za-z_$][\w$]*))?", part)
        if m:
            out.append((m.group(1), m.group(2) or m.group(1)))
    return out


def _clean_param_piece(piece: str) -> str:
    piece = piece.strip()
    if not piece:
        return ""
    piece = re.sub(r"^@\w+\([^)]*\)\s*", "", piece)
    piece = re.sub(r"^(?:public|private|protected|readonly)\s+", "", piece)
    return piece.lstrip(".")


def _params_of(text: str) -> List[str]:
    out = []
    for piece in _split_top(text):
        piece = _clean_param_piece(piece)
        if not piece:
            continue
        if piece.startswith(("{", "[")):
            close = lexer.find_matching(lexer.skeleton_js(piece), 0)
            pat = piece[:close + 1] if close > 0 else piece
            if pat.startswith("{"):
                out.extend(local for _, local in _pattern_pairs(pat))
            else:
                out.extend(re.findall(r"([A-Za-z_$][\w$]*)\s*(?=[,\]=]|$)", pat))
            continue
        m = re.match(r"([A-Za-z_$][\w$]*)", piece)
        if m:
            out.append(m.group(1))
    return out


def _param_specs(text: str) -> List[Tuple[Optional[str], List[Tuple[str, str]]]]:
    specs: List[Tuple[Optional[str], List[Tuple[str, str]]]] = []
    for piece in _split_top(text):
        piece = _clean_param_piece(piece)
        if not piece:
            continue
        if piece.startswith("{"):
            close = lexer.find_matching(lexer.skeleton_js(piece), 0)
            pat = piece[:close + 1] if close > 0 else piece
            specs.append((None, _pattern_pairs(pat)))
            continue
        if piece.startswith("["):
            specs.append((None, []))
            continue
        m = re.match(r"([A-Za-z_$][\w$]*)", piece)
        if m:
            specs.append((m.group(1), []))
    return specs


def _classify_arg_expr(expr: str, body: BodyAnalysis, request_like: Set[str]) -> str:
    s = expr.strip()
    if not s:
        return ""
    if (IDENTITY_TOKEN.search(s)
            or re.search(r"\b(?:req|request)\s*\.\s*(?:user|auth|session)\b|\b(?:user|session)\b", s)
            or s == "ctx"
            or names_one_of(s, body.identity_names)):
        return "identity"
    if re.search(r"\b(?:req|request|params|input|body|query)\b", s) or (set(re.findall(r"[\w$]+", s)) & request_like):
        return "request"
    return ""


def _object_arg_entries(expr: str) -> Tuple[Dict[str, str], List[str]]:
    s = expr.strip()
    entries: Dict[str, str] = {}
    spreads: List[str] = []
    if not (s.startswith("{") and s.endswith("}")):
        return entries, spreads
    skel = lexer.skeleton_js(s)
    close = lexer.find_matching(skel, 0)
    if close != len(s) - 1:
        return entries, spreads
    for a, b in lexer.split_args(skel, 0, close):
        part = s[a:b].strip()
        if not part:
            continue
        if part.startswith("..."):
            spreads.append(part[3:].strip())
            continue
        m = re.match(r"['\"]?([A-Za-z_$][\w$]*)['\"]?\s*:\s*([\s\S]+)$", part)
        if m:
            entries[m.group(1)] = m.group(2).strip()
        elif re.fullmatch(r"[A-Za-z_$][\w$]*", part):
            entries[part] = part
    return entries, spreads


def _map_call_args(target: Func, arg_list: Sequence[str], body: BodyAnalysis,
                   request_like: Set[str]) -> Tuple[List[str], List[str]]:
    id_like: List[str] = []
    ident_like: List[str] = []
    specs = target.param_specs or [(p, []) for p in target.params]
    for i, (param_name, pairs) in enumerate(specs):
        if i >= len(arg_list):
            break
        a = arg_list[i]
        is_obj = a.startswith("{") and a.endswith("}")
        if is_obj:
            entries, spreads = _object_arg_entries(a)
            if pairs:
                for prop_key, local_name in pairs:
                    if prop_key in entries:
                        kind = _classify_arg_expr(entries[prop_key], body, request_like)
                        if kind == "identity":
                            ident_like.append(local_name)
                        elif kind == "request":
                            id_like.append(local_name)
                    elif spreads:
                        for sp in spreads:
                            kind = _classify_arg_expr(sp, body, request_like)
                            if kind == "identity":
                                ident_like.append(local_name)
                            elif kind == "request":
                                id_like.append(local_name)
            elif param_name:
                for prop_key, val_expr in entries.items():
                    kind = _classify_arg_expr(val_expr, body, request_like)
                    if kind == "identity":
                        ident_like.append(f"{param_name}.{prop_key}")
                    elif kind == "request":
                        id_like.append(param_name)
                for sp in spreads:
                    kind = _classify_arg_expr(sp, body, request_like)
                    if kind == "request":
                        id_like.append(param_name)
        elif pairs:
            for prop_key, local_name in pairs:
                kind = _classify_arg_expr(f"{a}.{prop_key}", body, request_like)
                if kind == "identity":
                    ident_like.append(local_name)
                elif kind == "request":
                    id_like.append(local_name)
        elif param_name:
            kind = _classify_arg_expr(a, body, request_like)
            if kind == "identity":
                ident_like.append(param_name)
            elif kind == "request":
                id_like.append(param_name)
    return id_like, ident_like


def _split_top(text: str) -> List[str]:
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch in "{[(<":
            depth += 1
        elif ch in "}])>":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return parts


_MAX_TYPE = 4000
_TYPE_OPERATORS = {"is", "asserts", "keyof", "typeof", "readonly", "infer", "extends", "new", "unique"}
_TYPE_WORD = re.compile(r"[A-Za-z_$][\w$.]*|\d+|['\"`][^'\"`]*['\"`]")
_FUNCTION_TYPE = re.compile(r"=>\s*[\w$.]+(?:<[^()]{0,200}?>)?(?:\[\s*\])*\s*(?:=>|\{)")


def _angle_close(skel: str, open_idx: int) -> int:
    """Offset of the ``>`` that closes a type argument list, or -1."""
    depth = 0
    k = open_idx
    end = min(len(skel), open_idx + _MAX_TYPE)
    while k < end:
        ch = skel[k]
        if ch in "([{":
            close = lexer.find_matching(skel, k)
            if close < 0:
                return -1
            k = close
        elif ch == "<":
            depth += 1
        elif ch == ">" and skel[k - 1] != "=":
            depth -= 1
            if depth == 0:
                return k
        elif ch in ";)]}":
            return -1
        k += 1
    return -1


def _after_return_type(skel: str, k: int) -> int:
    """Offset of the ``{`` or ``=>`` that follows a parameter list, past an optional return type; -1 if there is neither."""
    n = min(len(skel), k + _MAX_TYPE)
    while k < n and skel[k].isspace():
        k += 1
    if k < n and skel[k] == ":":
        k += 1
        wants_type = True  # a type, rather than an operator or the end, comes next
        grouped = False  # the type so far is one parenthesized group: `(x: string)` may start a function type
        while k < n:
            ch = skel[k]
            word = _TYPE_WORD.match(skel, k)
            if ch.isspace():
                k += 1
            elif ch in "([{":
                if ch == "{" and not wants_type:
                    break
                close = lexer.find_matching(skel, k) if wants_type or ch == "[" else -1
                if close < 0:
                    return -1
                grouped = ch == "(" and wants_type
                wants_type, k = False, close + 1
            elif ch == "<":
                close = _angle_close(skel, k)
                if close < 0:
                    return -1
                wants_type, grouped, k = False, False, close + 1
            elif skel.startswith("=>", k):
                if not (grouped and _FUNCTION_TYPE.match(skel, k)):
                    break
                wants_type, grouped, k = True, False, k + 2
            elif ch in "|&?:,":
                wants_type, grouped, k = True, False, k + 1
            elif word and (wants_type or word.group() in ("is", "extends")):
                wants_type, grouped, k = word.group() in _TYPE_OPERATORS, False, word.end()
            else:
                return -1
    return k if k < n and (skel[k] == "{" or skel.startswith("=>", k)) else -1


def _function_at(f: JsFile, open_paren: int, name: str) -> Optional[Func]:
    """Build a Func from the ``(`` that opens its parameter list (or a bare arrow param)."""
    skel = f.skel
    n = len(skel)
    if open_paren < n and skel[open_paren] == "(":
        close = lexer.find_matching(skel, open_paren)
        if close < 0:
            return None
        raw_param_text = f.code[open_paren + 1: close]
        params = _params_of(raw_param_text)
        specs = _param_specs(raw_param_text)
        k = close + 1
    else:
        m = re.compile(r"([A-Za-z_$][\w$]*)\s*=>").match(skel, open_paren)
        if not m:
            return None
        params = [m.group(1)]
        specs = [(m.group(1), [])]
        k = m.end() - 2
    k = _after_return_type(skel, k)
    arrow = skel.startswith("=>", k) if k >= 0 else False
    if k < 0:
        return None
    if arrow:
        k += 2
        while k < n and skel[k].isspace():
            k += 1
    if k < n and skel[k] == "{":
        end = lexer.find_matching(skel, k)
        if end < 0:
            return None
        body_start, body_end = k, end + 1
    elif arrow:
        # expression-bodied arrow: until the end of the enclosing call or statement
        body_start, body_end = k, _value_end(skel, k, n)
    else:
        return None
    return Func(
        name=name,
        file=f.path,
        params=params,
        start=open_paren,
        body_start=body_start,
        body_end=body_end,
        line=f.line(open_paren),
        end_line=f.line(max(body_start, body_end - 1)),
        param_specs=specs,
    )


def _note_package(f: JsFile, spec: str, names: Sequence[str]) -> None:
    if not spec.startswith((".", "/", "@/", "~", "src/", "#")):
        package = "/".join(spec.split("/")[: 2 if spec.startswith("@") else 1])
        f.packages.update((name, package) for name in names)


_DEFAULT_EXPORT = re.compile(r"(?:export\s+default\s+|module\s*\.\s*exports\s*=\s*)")
_EXPORT_FROM = re.compile(r"\bexport\s+(?:type\s+)?(?:\{([^}]*)\}|\*\s*(?:as\s+([A-Za-z_$][\w$]*)\s*)?)\s*from\s*['\"]([^'\"]+)['\"]")
_EXPORT_ENTRY = re.compile(
    r"\.\.\.\s*require\s*\(\s*['\"](?P<spread>[^'\"]+)['\"]\s*\)"
    r"|['\"]?(?P<key>[A-Za-z_$][\w$]*)['\"]?(?:\s*:\s*(?:require\s*\(\s*['\"](?P<spec>[^'\"]+)['\"]\s*\)(?:\s*\.\s*(?P<member>[\w$]+))?|(?P<value>[A-Za-z_$][\w$]*)))?")
_FIELD_TYPES = (
    re.compile(r"\b(?:(?:private|public|protected|readonly|declare|override)\s+){1,4}([A-Za-z_$][\w$]*)\s*[?!]?\s*:\s*([A-Z][\w$]*)"),
    re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::\s*[A-Z][\w$.]*\s*)?=\s*(?:new\s+|inject\s*(?:<[^<>()]{0,100}>\s*)?\(\s*)([A-Z][\w$]*)"),
)


def _pass_on(files: FileSet, f: JsFile, spec: str, exported: str, orig: str = "*") -> None:
    """Record that ``f`` exports, as ``exported``, what another module calls ``orig``; "*" stands for everything."""
    target = _resolve_module(f.path, spec, files)
    if target is None:
        _note_package(f, spec, [exported])
    if exported == "*":
        f.stars += [target] if target else []
    else:
        f.reexports[exported] = (target, orig)


def _parse_file(files: FileSet, path: str) -> JsFile:
    src = files.text(path)
    code, skel, unterminated = lexer.lex_js(src, jsx=not path.endswith((".ts", ".mts", ".cts")))
    f = JsFile(path=path, src=src, code=code, skel=skel, lines=lexer.LineIndex(src))
    f.unterminated = None if unterminated is None else f.line(unterminated)

    balance = 0
    for ch in skel:
        if ch in "({[":
            balance += 1
        elif ch in ")}]":
            balance -= 1
    f.malformed = balance != 0

    # imports
    for m in _IMPORT_FROM.finditer(code):
        clause, spec = m.group(1).strip(), m.group(2)
        target = _resolve_module(path, spec, files)
        local_names = len(f.imports)
        default = re.match(r"([A-Za-z_$][\w$]*)\s*(?:,|$)", clause)
        if default and not clause.startswith("{"):
            f.imports[default.group(1)] = (target, "default")
        star = re.search(r"\*\s*as\s+([A-Za-z_$][\w$]*)", clause)
        if star:
            f.imports[star.group(1)] = (target, "*")
        named = re.search(r"\{([^}]*)\}", clause)
        if named:
            for part in named.group(1).split(","):
                part = part.strip().replace("type ", "")
                if not part:
                    continue
                if " as " in part:
                    orig, local = [x.strip() for x in part.split(" as ", 1)]
                else:
                    orig = local = part
                f.imports[local] = (target, orig)
        if target is None:
            _note_package(f, spec, list(f.imports)[local_names:])
    for m in _REQUIRE.finditer(code):
        lhs, spec, member = m.group(1), m.group(2), m.group(3)
        target = _resolve_module(path, spec, files)
        local_names = len(f.imports)
        if lhs.startswith("{"):
            for part in lhs[1:-1].split(","):
                part = part.strip()
                if not part:
                    continue
                if ":" in part:
                    orig, local = [x.strip() for x in part.split(":", 1)]
                else:
                    orig = local = part
                f.imports[local] = (target, orig)
        else:
            f.imports[lhs] = (target, member.strip(" .") if member else "default")
        if target is None:
            _note_package(f, spec, list(f.imports)[local_names:])

    # functions
    for m in _FUNC_DECL.finditer(skel):
        name = m.group(1) or ("default" if "default" in m.group(0) else "")
        fn = _function_at(f, m.end() - 1, name)
        if fn and name:
            f.funcs.setdefault(name, fn)
        if fn and "export" in m.group(0) and "default" in m.group(0):
            f.funcs["default"] = fn
    for m in _ARROW_DECL.finditer(skel):
        name = m.group(1)
        start = m.start(2)
        fn = _function_at(f, start, name)
        if fn:
            wrapper = _CONST_WRAPPER.search(skel, m.start(), start)
            fn.wrappers = (wrapper.group(1),) if wrapper else ()
            f.funcs.setdefault(name, fn)
    for m in _EXPORTS_ASSIGN.finditer(skel):
        fn = _wrapped_func(f, (m.end(), _value_end(skel, m.end(), len(skel))), m.group(1))
        if fn:
            f.funcs.setdefault(m.group(1), fn)
            f.named_exports[m.group(1)] = m.group(1)
    for m in _DEFAULT_EXPORT.finditer(skel):  # `module.exports = function (app) {`, `export default (app) => {`
        fn = _wrapped_func(f, (m.end(), _value_end(skel, m.end(), len(skel))), "default")
        if fn is not None:
            f.funcs.setdefault("default", fn)
    for m in re.finditer(r"(?:module\s*\.\s*exports|export\s+default)\s*=?\s*\{", skel):
        open_idx = m.end() - 1
        close = lexer.find_matching(skel, open_idx)
        if close < 0:
            continue
        for a, b in lexer.split_args(skel, open_idx, close):
            entry = _EXPORT_ENTRY.fullmatch(code[a:b])
            if entry and entry.group("spread"):
                _pass_on(files, f, entry.group("spread"), "*")
            elif entry and entry.group("spec"):
                _pass_on(files, f, entry.group("spec"), entry.group("key"), entry.group("member") or "default")
            elif entry:
                f.named_exports[entry.group("key")] = entry.group("value") or entry.group("key")
        for name, fn in _member_funcs(f, open_idx):
            if name not in f.named_exports:
                f.funcs.setdefault(name, fn)
                f.named_exports[name] = name
        for mm in _OBJ_METHOD.finditer(skel, open_idx, close):
            paren = skel.find("(", mm.start(1))
            if paren < 0 or paren >= close:
                continue
            fn = _function_at(f, paren, mm.group(1))
            if fn and fn.body_end <= close + 1:
                f.funcs.setdefault(mm.group(1), fn)
                f.named_exports[mm.group(1)] = mm.group(1)
    for m in re.finditer(r"\bclass\s+([A-Za-z_$][\w$]*)[^{;]{0,500}\{", skel):
        open_idx = m.end() - 1
        close = lexer.find_matching(skel, open_idx)
        if close < 0:
            continue
        depth_ok = _class_member_offsets(skel, open_idx, close)
        for mm in _CLASS_METHOD.finditer(skel, open_idx + 1, close):
            name = mm.group(1)
            if name in ("if", "for", "while", "switch", "catch", "return", "constructor", "super", "function"):
                continue
            if mm.start(1) not in depth_ok:
                continue
            paren = mm.end() - 1
            fn = _function_at(f, paren, name)
            if fn:
                f.funcs.setdefault(f"{m.group(1)}.{name}", fn)
                f.funcs.setdefault(name, fn)
        for mm in _CLASS_FIELD.finditer(skel, open_idx + 1, close):
            fn = _wrapped_func(f, (mm.end(), _value_end(skel, mm.end(), close)), mm.group(1)) if mm.start(1) in depth_ok else None
            if fn:
                f.funcs.setdefault(f"{m.group(1)}.{mm.group(1)}", fn)
                f.funcs.setdefault(mm.group(1), fn)
    constants = _constants(skel)
    for holder, start in constants.items():  # `const controller = { remove: async (req, res) => ... }`
        if skel[start: start + 1] == "{":
            for name, fn in list(_member_funcs(f, start)):
                f.funcs.setdefault(f"{holder}.{name}", fn)
    for m in _MEMBER_ASSIGN.finditer(skel):  # `controller.remove = async (req, res) => ...`
        fn = _wrapped_func(f, (m.end(), _value_end(skel, m.end(), len(skel))), m.group(2)) if m.group(1) in constants else None
        if fn:
            f.funcs.setdefault(f"{m.group(1)}.{m.group(2)}", fn)

    # exports
    dm = re.search(r"(?:export\s+default|module\s*\.\s*exports\s*=)\s*(?:([A-Za-z_$][\w$]*)|new\s+([A-Za-z_$][\w$]*)\s*\([^()\n]*\))\s*;?\s*$", code, re.M)
    if dm:
        f.default_export = dm.group(1) or dm.group(2)
    for m in re.finditer(r"export\s+(?:const|let|var|function|async\s+function|class)\s+([A-Za-z_$][\w$]*)", code):
        f.named_exports[m.group(1)] = m.group(1)
    for m in re.finditer(r"export\s*\{([^}]*)\}(?!\s*from\b)", code):
        for part in m.group(1).split(","):
            part = part.strip()
            if " as " in part:
                orig, alias = [x.strip() for x in part.split(" as ", 1)]
                if alias == "default":
                    f.default_export = orig
                else:
                    f.named_exports[alias] = orig
            elif part:
                f.named_exports[part] = part

    for m in _EXPORT_FROM.finditer(code):
        if m.group(1) is None:
            _pass_on(files, f, m.group(3), m.group(2) or "*", "*")
            continue
        for part in m.group(1).split(","):
            orig, _, alias = part.strip().replace("type ", "").partition(" as ")
            if orig.strip():
                _pass_on(files, f, m.group(3), alias.strip() or orig.strip(), orig.strip())
    for m in re.finditer(r"(?:module\s*\.\s*)?exports\s*(?:\.\s*([A-Za-z_$][\w$]*)\s*)?=\s*require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)(?:\s*\.\s*([\w$]+))?", code):
        _pass_on(files, f, m.group(2), m.group(1) or "default", m.group(3) or "default")
        if m.group(1) is None:
            _pass_on(files, f, m.group(2), "*")
    for m in re.finditer(r"(?:module\s*\.\s*)?exports\s*\.\s*([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*;?\s*$", code, re.M):
        f.named_exports[m.group(1)] = m.group(2)
    for pattern in _FIELD_TYPES:
        for m in pattern.finditer(skel):
            f.fields.setdefault(m.group(1), m.group(2))

    if "fastify-plugin" in f.packages.values():
        _read_fastify_plugins(f)
    _find_routers(f)
    return f


def _member_funcs(f: JsFile, open_idx: int) -> Iterator[Tuple[str, Func]]:
    """The functions that are direct members of the object literal at ``open_idx``, also when they are wrapped or named."""
    close = lexer.find_matching(f.skel, open_idx)
    for a, b in lexer.split_args(f.skel, open_idx, close) if close > 0 else []:
        key = _MEMBER.match(f.code, a, b)
        if not key:
            continue
        if key.group(2):
            fn = _wrapped_func(f, (key.end(), b), key.group(1)) or f.funcs.get(f.code[key.end(): b].strip())
        else:
            fn = _function_at(f, key.end(), key.group(1))
        if fn is not None:
            yield key.group(1), fn


def _read_fastify_plugins(f: JsFile) -> None:
    """Find the functions that are passed to fastify-plugin, and the names that the result goes by."""
    for m, open_idx, close in lexer.iter_calls(f.skel, _PLAIN_CALL):
        spans = lexer.split_args(f.skel, open_idx, close) if f.packages.get(m.group(1)) == "fastify-plugin" else []
        if not spans:
            continue
        name = _arg_text(f, spans[0]).strip()
        fn = _wrapped_func(f, spans[0], name) or f.funcs.get(name)
        if fn is None:
            continue
        f.unscoped.add(fn.body_start)
        before = f.skel[max(0, m.start() - 300): m.start()]
        target = _ASSIGNED_TO.search(before) if _ASSIGNMENT.search(before) else None
        if name in f.funcs and (re.search(r"\bexport\s+default\s+$", before) or target and target.group(1) == "module.exports"):
            f.default_export = name
        elif target and "." not in target.group(1):
            f.funcs.setdefault(target.group(1), fn)


def _find_routers(f: JsFile) -> None:
    code, skel = f.code, f.skel
    for m in _ROUTER_CTOR.finditer(code):
        close = lexer.find_matching(skel, m.end() - 1)
        if close < 0 or (m.group("klass") and not m.group("new")):
            continue
        before = code[max(0, m.start() - 300): m.start()]
        names: List[str] = []
        declared = False
        while True:
            target = _ASSIGNED_TO.search(before) if _ASSIGNMENT.search(before) else None
            if not target:
                break
            names.append(target.group(1))
            before = before[: target.start()]
            declared = declared or bool(re.search(r"\b(?:const|let|var)\s+$", before[-40:]))
        plain = [n for n in names if "." not in n]
        member = re.search(r"([A-Za-z_$][\w$]*)\s*:$", before.rstrip()) if not names and before.rstrip().endswith(":") else None
        holder = re.search(r"([A-Za-z_$][\w$.]*)\s*(?::[^={]{0,100})?=\s*\{[^{}]*$", before) if member else None
        if plain:
            key = plain[0]
        elif names:
            key = names[0] if names[0].startswith("this.") else names[0].rsplit(".", 1)[-1]
        else:
            key = f"{holder.group(1)}.{member.group(1)}" if member and holder else f"<router@{m.start()}>"
        f.routers[key] = bool(m.group("root"))
        f.made_at[close + 1] = key
        if plain and not declared:
            f.aliases[f"this.{key}"] = key  # a class field
        for name in names:
            if name in ("module.exports", "exports"):
                f.default_export = key
            elif name.startswith(("module.exports.", "exports.")):
                f.named_exports[name.rsplit(".", 1)[-1]] = key
        if re.search(r"\bexport\s+default\s+$", before[-40:]):
            f.default_export = key
        prefix = re.search(r"\bprefix\s*:\s*(['\"`])([^'\"`$]*)\1", code[m.end(): close])
        if prefix:
            f.prefixes[key] = prefix.group(2)
    for m in re.finditer(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{1,100})?=\s*([A-Za-z_$][\w$.]*)\s*(?:;|\n|$)", skel):
        if m.group(2) in f.routers:
            f.aliases[m.group(1)] = m.group(2)
    for m in re.finditer(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*[?!]?\s*:\s*(?:express\s*\.\s*)?(?:Express|Application|Router|FastifyInstance)\b", skel):
        if re.search(r"\b(?:private|public|protected|readonly)\s+$", skel[max(0, m.start() - 30): m.start()]):
            f.routers.setdefault(f"this.{m.group(1)}", False)
    for m in re.finditer(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{1,100})?=\s*([A-Za-z_$][\w$.]*)\s*\.\s*basePath\s*\(", skel):
        if m.group(2) in f.routers:
            f.routers[m.group(1)] = False
    functions = {(fn.body_start, fn.body_end): fn for fn in f.funcs.values()}
    for fn in functions.values():
        _add_scope(f, fn)
    for m in re.finditer(r"\.\s*(?:register|group)\s*\(", skel):  # app.register(async (instance) => {...})
        close = lexer.find_matching(skel, m.end() - 1)
        for span in lexer.split_args(skel, m.end() - 1, close) if close > 0 else []:
            fn = _wrapped_func(f, span, "<inline plugin>")
            if fn is not None and (fn.body_start, fn.body_end) not in functions:
                functions[(fn.body_start, fn.body_end)] = fn
                _add_scope(f, fn)


def _add_scope(f: JsFile, fn: Func) -> None:
    """Treat the first parameter of ``fn`` as a router when routes are registered on it."""
    if not fn.params:
        return
    name = re.escape(fn.params[0])
    body = f.skel[fn.body_start: fn.body_end]
    verbs = "|".join(HTTP_METHODS)
    known = fn.params[0] in _ROUTER_PARAM_NAMES and re.search(rf"(?<![\w$.]){name}\s*\.\s*(?:{verbs}|route|use|register|addHook)\s*(?:<|\()", body)
    if known or re.search(rf"(?<![\w$.]){name}\s*\.\s*(?:{verbs})\s*\(\s*['\"`][^'\"`]*['\"`]\s*,\s*(?:async\b|function\b|\(|[A-Za-z_$])", body):
        key = f"{fn.params[0]}@{fn.body_start}"
        f.routers[key] = False
        f.scopes.append((fn.body_start, fn.body_end, fn.params[0], key))


def _class_member_offsets(skel: str, open_idx: int, close: int) -> Set[int]:
    """Offsets inside a class body at brace depth 1 (direct members)."""
    out: Set[int] = set()
    depth = 0
    for i in range(open_idx, close):
        ch = skel[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        elif depth == 1:
            out.add(i)
    return out


# ---------------------------------------------------------------------------
# Express-style registration model
# ---------------------------------------------------------------------------


@dataclass
class Mw:
    prefix: str
    name: str
    file: str
    line: int
    inline: Optional[Func] = None
    path: Optional["_Path"] = None  # when the prefix is not a plain one
    method: str = ""  # the only method it runs for
    condition: str = ""  # why it may not run, when that is so
    shared: bool = False  # runs for a whole application or router, so it is no decision about one route
    undeclared: bool = False  # a guard that wants metadata which the handler does not have


@dataclass(frozen=True)
class _Path:
    """A path argument. ``pattern`` ones are the literal start of a regular expression; ``sure`` is False when the rest is not known."""

    text: str
    pattern: bool = False
    sure: bool = True


@dataclass
class Route:
    obj: str
    method: str
    path: str
    middleware: List[Mw]
    handler: Optional[Func]
    handler_name: Optional[str]
    file: str
    line: int
    end_line: int
    offset: int


@dataclass
class Mount:
    obj: str
    prefix: str
    middleware: List[Mw]
    target: Tuple[Optional[str], Optional[str]]  # (file, router name) or (None, None)
    offset: float
    line: int
    label: str
    shared: bool = False  # the target registers on ``obj`` itself, so what it uses applies here too


@dataclass
class UseMw:
    obj: str
    mw: Mw
    offset: float
    branches: List[Tuple[int, int]] = field(default_factory=list)  # conditional code that the call is in


@dataclass
class Hook:
    obj: str
    mw: Mw


def _arg_text(f: JsFile, span: Tuple[int, int]) -> str:
    return f.code[span[0]: span[1]]


def _is_function_arg(f: JsFile, span: Tuple[int, int]) -> bool:
    text = f.skel[span[0]: span[1]].lstrip()
    return bool(re.match(r"(?:async\s+)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>|\()", text)) and (
        "=>" in text[:200] or text.startswith(("function", "async function"))
    )


def _inline_func(f: JsFile, span: Tuple[int, int], name: str) -> Optional[Func]:
    text = f.skel[span[0]: span[1]]
    m = re.match(r"\s*(?:async\s+)?(?:function\s*[\w$]*\s*)?", text)
    k = span[0] + (m.end() if m else 0)
    return _function_at(f, k, name)


def _wrapped_func(f: JsFile, span: Tuple[int, int], name: str, depth: int = 0) -> Optional[Func]:
    """The function that an expression is, or that it passes to a wrapper: ``asyncHandler(async (req, res) => ...)``."""
    if _is_function_arg(f, span):
        return _inline_func(f, span, name)
    call = _call_args(f, span) if depth < 4 else None
    for arg in call[1] if call else []:
        fn = _wrapped_func(f, arg, name, depth + 1)
        if fn is not None and call:
            fn.wrappers = (call[0], *fn.wrappers)
            return fn
    return None


_BOUND_METHOD = re.compile(r"\s*([A-Za-z_$][\w$.]*)\s*\.\s*bind\s*\(")  # `controller.remove.bind(controller)`
_CALL_HEAD = re.compile(r"\s*(?:await\s+)?([A-Za-z_$][\w$.]*)\s*(?:<[^()]{0,300}?>)?\s*\(")


def _call_args(f: JsFile, span: Tuple[int, int]) -> Optional[Tuple[str, List[Tuple[int, int]]]]:
    """(callee, arguments) of a call such as ``asyncHandler(fn)`` or ``withRole("admin")(fn)``; the last call's arguments count."""
    m = _CALL_HEAD.match(f.skel, span[0], span[1])
    if not m:
        return None
    open_idx = m.end() - 1
    close = lexer.find_matching(f.skel, open_idx)
    while 0 < close < span[1] - 1 and f.skel[close + 1] == "(":
        open_idx, close = close + 1, lexer.find_matching(f.skel, close + 1)
    inner = lexer.split_args(f.skel, open_idx, close) if close > 0 else []
    return (m.group(1), inner) if inner else None


def _leads_to_function(p: "_Project", f: JsFile, span: Tuple[int, int], depth: int = 0) -> bool:
    if _is_function_arg(f, span):
        return True
    text = f.skel[span[0]: span[1]].strip()
    if text.startswith("{"):
        return bool(re.search(r"(?<![\w$.])handler\s*[:(]", text))
    bound = _BOUND_METHOD.match(text)
    if bound or re.fullmatch(r"[A-Za-z_$][\w$.]*", text):
        return p.resolve_func(f, bound.group(1) if bound else text) is not None
    call = _call_args(f, span) if depth < 3 else None
    return call is not None and any(_leads_to_function(p, f, sp, depth + 1) for sp in call[1])


def _join(prefix: str, path: str) -> str:
    if not prefix:
        joined = path
    elif not path or path == "/":
        joined = prefix
    else:
        joined = prefix.rstrip("/") + "/" + path.lstrip("/")
    joined = re.sub(r"/+", "/", joined or "/")
    if not joined.startswith("/") and not joined.startswith("<"):
        joined = "/" + joined
    return joined


def _strip_glob(prefix: str) -> str:
    return re.sub(r"/?\*+$", "", prefix)


def _applies(mw: Mw, path: str) -> Optional[bool]:
    """Whether middleware runs for a path; None when that cannot be known."""
    if mw.path is not None and (mw.path.pattern or not mw.path.sure):
        reached = path.lower().startswith(mw.prefix.lower())
        return False if not reached else (True if mw.path.sure else None)
    wanted = [seg for seg in _strip_glob(mw.prefix).lower().split("/") if seg]
    actual = [seg for seg in path.lower().split("/") if seg]
    return len(wanted) <= len(actual) and all(
        w == a or w.startswith(":") or w in ("*", "(.*)") or re.fullmatch(r"\{[\w$]+\}", w) is not None for w, a in zip(wanted, actual))


_PATH_EXPR = re.compile(r"(?:newURL\(.*\)|[\w$.]+)\.(?:pathname|originalUrl|routerPath)|pathname")
_PATH_OF_REQUEST = re.compile(r"(?:c\.req|ctx|ctx\.request|context\.req|event|req|request|req\.raw|request\.raw)\.(?:path|url)")
_ABOUT_A_PATH = re.compile(r"\b(?:pathname|originalUrl|routerPath)\b|\b(?:req|request|ctx|event|raw)\s*\.\s*(?:path|url)\b")
_PATH_CALL = re.compile(r"(.+?)\s*\??\.\s*(startsWith|endsWith|includes|has|some|match|test)\s*\((.*)\)\s*$", re.S)
_ARROW_OF_ONE = re.compile(r"\s*\(?\s*([A-Za-z_$][\w$]*)\s*(?::[^()=]*)?\)?\s*=>\s*", re.S)
_SITE = re.compile(r"\breturn\b|\bthrow\b|(?<![\w$.])next\s*\(|\b40[13]\b|\bredirect\s*\(|(?<![\w$.])[A-Za-z_$][\w$]*\s*\(")
_REFUSES_REQUEST = re.compile(r"\bredirect\s*\(|\b40[13]\b|(?i:unauthori[sz]ed|unauthenticated|forbidden)|\bthrow\b|(?<![\w$.])next\s*\(\s*[^)\s]")
_FUNCTION_BODY = re.compile(r"(?:\bfunction\b[^(){}]{0,100}\([^(){}]{0,300}\)|(?:\([^(){}]{0,300}\)|(?<![\w$])[A-Za-z_$][\w$]*)\s*=>)\s*\{")
_ANSWERS = re.compile(r"\bnew\s+(?:Next)?Response\b|\b(?:Next)?Response\s*\.\s*json\b|\.\s*(?:json|send|end|text|html|rewrite)\s*\(")


class _PathChecks:
    """Whether middleware that checks the caller does so on one path, as its own conditions on the path tell.

    A condition is True, False, "?" when it is about the path but cannot be read, or None when it is about something else.
    """

    def __init__(self, p: "_Project", path: str, full: str) -> None:
        self.p, self.path, self.full = p, path, full
        self.read: Dict[Tuple[str, int], object] = {}  # (file, where an `if` or `switch` starts) -> what its condition comes to

    def made(self, fn: Func, depth: int = 0) -> Optional[bool]:
        """True or False, or None when it cannot be known. Middleware without conditions on the path checks every one."""
        g = self.p.files[fn.file]
        doubt = refused = False
        done = fn.body_start
        for m in _SITE.finditer(g.skel, fn.body_start, fn.body_end):
            if m.start() < done:
                continue
            word = m.group().rstrip("( \t\n")
            end = _value_end(g.skel, m.start(), fn.body_end)
            text = g.code[m.start(): end]
            called = re.match(r"(?:return\s+)?(?:await\s+)?([A-Za-z_$][\w$]*)\s*\(", text)
            callee = called.group(1) if called and called.group(1) not in ("next", "redirect", "if", "switch", "while", "for") else ""
            helper = self.p.resolve_func(g, callee) if callee and depth < 3 else None
            if helper is not None and not _REFUSES_REQUEST.search(self.p.files[helper.file].code, helper.body_start, helper.body_end):
                helper = None
            if word not in ("return", "throw", "next") and not helper and not _REFUSES_REQUEST.match(text):
                continue
            if not helper and not _REFUSES_REQUEST.search(text) and self._in_a_callback(g, fn, m.start()):
                continue
            done = end if word in ("return", "throw") else m.end()
            holds = self._reached(g, fn, m.start())
            if holds is False:
                refused = refused or bool(helper) or bool(_REFUSES_REQUEST.search(text))
            elif helper is not None:
                refused = True
                inner = self.made(helper, depth + 1)
                if inner and holds != "?":
                    return None if doubt else True
                doubt = doubt or inner is None or holds == "?"
            elif _REFUSES_REQUEST.search(text) or callee and classify_name(callee) != "none":
                refused = True
                if holds != "?":
                    return None if doubt else True
                doubt = True
            elif holds == "?":
                doubt = doubt or not _ANSWERS.search(text)
            elif holds and not _ANSWERS.search(text):
                return None if doubt and refused else False
        return None if doubt else not refused

    @staticmethod
    def _in_a_callback(g: JsFile, fn: Func, at: int) -> bool:
        """Whether a statement belongs to a function inside the middleware that is not middleware itself."""
        callbacks = _layout(g.skel, fn.body_start, fn.body_end).callbacks
        i = bisect_left(callbacks, (at,)) - 1
        return i >= 0 and at < callbacks[i][1]

    def _reached(self, g: JsFile, fn: Func, at: int) -> object:
        """Whether the conditions around a statement hold."""
        found: List[object] = []
        branches = _layout(g.skel, fn.body_start, fn.body_end).branches
        i = bisect_left(branches, (at,)) - 1
        while i >= 0:
            start, close, then_end, end, word, around = branches[i]
            if close < at < end:
                if (g.path, start) not in self.read:
                    tested = g.code[g.skel.index("(", start) + 1: close]
                    self.read[g.path, start] = self.holds(g, fn, tested, start, {}) if word == "if" else (
                        "?" if self._text(g, fn, tested, start, {}) is not None else None)
                value = self.read[g.path, start]
                found.append(value if at < then_end else _not(value))
            i = around
        return _all_of(found) if found else True

    def holds(self, g: JsFile, fn: Optional[Func], expr: str, at: int, env: Dict[str, str], depth: int = 0) -> object:
        """What a condition comes to. ``env`` has the strings that parameters stand for."""
        expr = expr.strip()
        skel = lexer.skeleton_js(expr)
        while skel[:1] == "(" and lexer.find_matching(skel, 0) == len(skel) - 1:
            expr = expr[1:-1].strip()
            skel = lexer.skeleton_js(expr)
        for operator, combine in (("||", _any_of), ("&&", _all_of)):
            parts = _split_operator(expr, skel, operator)
            if len(parts) > 1:
                return combine([self.holds(g, fn, part, at, env, depth) for part in parts])
        if skel[:1] == "!" and skel[1:2] != "=":
            return _not(self.holds(g, fn, expr[1:], at, env, depth))
        if depth > 6:
            return "?"
        known = self._atom(g, fn, expr, skel, at, env, depth)
        if known is not None:
            return known
        if re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
            value = _value_of(g.code, g.skel, expr, at) if fn else ""
            return self.holds(g, fn, value, at, env, depth + 1) if value and value != expr and value not in ("true", "false") else None
        return "?" if _ABOUT_A_PATH.search(skel) or any(re.search(rf"(?<![\w$.]){re.escape(name)}(?![\w$])", skel) for name in env) else None

    def _atom(self, g: JsFile, fn: Optional[Func], expr: str, skel: str, at: int, env: Dict[str, str], depth: int) -> object:
        def text(part: str) -> Optional[str]:
            return self._text(g, fn, part, at, env)

        for operator in ("===", "!==", "==", "!="):
            sides = _split_operator(expr, skel, operator)
            if len(sides) == 2:
                left, right = text(sides[0]), text(sides[1])
                return None if left is None or right is None else (left == right) == (operator[0] == "=")
        call = _PATH_CALL.fullmatch(expr)
        if call:
            receiver, method, args = call.groups()
            subject, argument = text(receiver), text(args)
            if method in ("test", "match"):
                pattern, value = (receiver, argument) if method == "test" else (args, subject)
                return _regex_holds(pattern.strip(), value) if value is not None and pattern.strip()[:1] == "/" else None
            if subject is not None and method in ("startsWith", "endsWith", "includes"):
                return None if argument is None else getattr(subject, {"startsWith": "startswith", "endsWith": "endswith", "includes": "__contains__"}[method])(argument)
            items = self._items(g, fn, receiver.strip(), at) if argument is not None or method == "some" else None
            if items is None:
                return None
            if method in ("includes", "has"):
                return argument in items
            arrow = _ARROW_OF_ONE.match(args) if method == "some" else None
            if arrow:
                return _any_of([self.holds(g, fn, args[arrow.end():], at, {**env, arrow.group(1): item}, depth + 1) for item in items])
            return None
        named = re.fullmatch(r"([A-Za-z_$][\w$]*)\s*\((.*)\)", expr, re.S)
        if not named:
            return None
        if named.group(1) == "Boolean":
            return self.holds(g, fn, named.group(2), at, env, depth + 1)
        helper = self.p.resolve_func(g, named.group(1))
        if helper is None:
            h, local = self.p.imported(g, named.group(1)) or (g, named.group(1))
            made = re.search(rf"\b{re.escape(local)}\s*=\s*createRouteMatcher\s*\(\s*(\[[^\]]*\]|['\"`][^'\"`]*['\"`])", h.code)
            patterns = _string_items(made.group(1)) if made else None
            hits = [_matcher_covers(pattern, self.full) for pattern in patterns or []]
            return (True if True in hits else "?" if None in hits else False) if patterns is not None else None
        h = self.p.files[helper.file]
        body = h.code[helper.body_start: helper.body_end].strip()
        returned = re.fullmatch(r"\{\s*return\b(.*?);?\s*\}", body, re.S) if body[:1] == "{" else re.fullmatch(r"(.*)", body, re.S)
        if returned is None or ";" in lexer.skeleton_js(returned.group(1)):
            return None
        given = {name: value for name, value in zip(helper.params, map(text, _split_top(named.group(2)))) if value is not None}
        return self.holds(h, None, returned.group(1), 0, given, depth + 1)

    def _text(self, g: JsFile, fn: Optional[Func], expr: str, at: int, env: Dict[str, str], depth: int = 0) -> Optional[str]:
        """The string that an expression stands for, with the path itself for ``req.nextUrl.pathname``."""
        expr = re.sub(r"\s*\??\.\s*(?:toLowerCase\s*\(\s*\)|split\s*\(\s*['\"]\?['\"]\s*\)\s*\[\s*0\s*\])\s*$", "", expr.strip())
        literal = lexer.string_literal(expr, 0, len(expr))
        if literal is not None:
            return literal
        if expr in env:
            return env[expr]
        compact = re.sub(r"\s|[?!](?=\.)|^await\b", "", expr)
        if _PATH_EXPR.fullmatch(compact):
            return self.full
        if _PATH_OF_REQUEST.fullmatch(compact):
            return self.path
        template = re.fullmatch(r"`((?:[^`$\\]|\$\{[^{}]*\})*)`", expr)
        pieces = re.split(r"\$\{([^{}]*)\}", template.group(1)) if template else []
        if template or depth > 4:
            values = [piece if i % 2 == 0 else self._text(g, fn, piece, at, env, depth + 1) for i, piece in enumerate(pieces)]
            return "".join(v for v in values if v is not None) if template and None not in values else None
        parts = _split_operator(expr, lexer.skeleton_js(expr), "+")
        if len(parts) > 1:
            values = [self._text(g, fn, part, at, env, depth + 1) for part in parts]
            return "".join(v for v in values if v is not None) if None not in values else None
        if not re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
            return None
        value = _value_of(g.code, g.skel, expr, at) if fn else ""
        if value:
            compact = re.sub(r"\s|[?!](?=\.)", "", value)
            if expr in ("path", "url") and (compact in ("req", "request", "c.req", "ctx") or compact.endswith("nextUrl")):
                return self.path
            return self._text(g, fn, value, at, env, depth + 1) if value != expr else None
        h, local = self.p.imported(g, expr) or (g, expr)
        span = _const_span(h, local)
        return _text_of(self.p, h, span) if span else None

    def _items(self, g: JsFile, fn: Optional[Func], expr: str, at: int) -> Optional[List[str]]:
        """The strings in a list or a ``Set`` that is written out, here or in a constant."""
        if re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
            h, local = self.p.imported(g, expr) or (g, expr)
            span = _const_span(h, local)
            expr = h.code[span[0]: span[1]].strip() if span else ""
        made = re.fullmatch(r"new\s+Set\s*(?:<[^()]*>\s*)?\((.*)\)", expr, re.S)
        expr = re.sub(r"\s+as\s+const\s*$", "", made.group(1) if made else expr).strip()
        return _string_items(expr) if expr[:1] == "[" else None


def _not(value: object) -> object:
    return not value if isinstance(value, bool) else value


def _all_of(values: Sequence[object]) -> object:
    return False if False in values else "?" if "?" in values else None if None in values else True


def _any_of(values: Sequence[object]) -> object:
    return True if True in values else "?" if "?" in values else None if None in values else False


def _regex_holds(pattern: str, path: str) -> object:
    """Whether a regular expression literal matches a path. It belongs to the scanned code, so it is read and never run."""
    start = _regex_path(pattern)
    if start.sure:
        return path.startswith(start.text)
    if start.text and not path.startswith(start.text) or re.match(r"/(?:\(\??:?)?\\\.", pattern) and "." not in path:
        return False
    return "?"


def _split_operator(text: str, skel: str, operator: str) -> List[str]:
    """``text`` cut at an operator that is outside every bracket."""
    out, start, k = [], 0, 0
    while k < len(skel):
        if skel[k] in "([{":
            k = max(k, lexer.find_matching(skel, k))
        elif skel.startswith(operator, k):
            out.append(text[start:k])
            start = k = k + len(operator)
            continue
        k += 1
    return [*out, text[start:]]


def _statement_end(skel: str, at: int, limit: int, known: Optional[Dict[int, int]] = None) -> int:
    """End of the statement that starts at ``at``: a block, an ``if`` with its ``else``, or an expression. ``known`` has the
    end of each ``if`` that was read already."""
    while True:
        while at < limit and skel[at].isspace():
            at += 1
        if known and at in known:
            return known[at]
        if skel[at: at + 1] == "{":
            close = lexer.find_matching(skel, at)
            return close + 1 if close > 0 else limit
        m = re.compile(r"if\s*\(").match(skel, at)
        close = lexer.find_matching(skel, m.end() - 1) if m else -1
        if close < 0:
            end = _value_end(skel, at, limit)
            return end + 1 if skel[end: end + 1] == ";" else end
        end = _statement_end(skel, close + 1, limit, known)
        other = _ELSE.match(skel, end, limit)
        if not other:
            return end
        at = other.end()


_ELSE = re.compile(r"\s*else\b")
_HEADER = re.compile(r"(?<![\w$.])(if|for|while|switch|catch|with)\s*(?:await\s*)?\(")


class _Layout(NamedTuple):
    """The statements of a function that decide whether others run, in order."""
    headers: Dict[int, str]  # closing parenthesis of `if (...)`, `for (...)`, ... -> the word before it
    branches: List[Tuple[int, int, int, int, str, int]]  # an `if` or `switch`: start, end of its condition, of its branch, and of its `else`, the word, and the index of the one around it
    callbacks: List[Tuple[int, int]]  # outermost functions in it that are not middleware themselves


@lru_cache(maxsize=16)
def _layout(skel: str, start: int, end: int) -> _Layout:
    headers: Dict[int, str] = {}
    known: Dict[int, int] = {}
    read: List[Tuple[int, int, int, int, str]] = []
    for m in reversed(list(_HEADER.finditer(skel, start, end))):  # the last one first, so that a chain of `else if` is read once
        close, word = lexer.find_matching(skel, m.end() - 1), m.group(1)
        if not 0 < close < end:
            continue
        headers[close] = word
        if word in ("if", "switch"):
            then_end = _statement_end(skel, close + 1, end, known)
            other = _ELSE.match(skel, then_end, end) if word == "if" else None
            whole = _statement_end(skel, other.end(), end, known) if other else then_end
            read.append((m.start(), close, then_end, whole, word))
            if word == "if":
                known[m.start()] = whole
    branches: List[Tuple[int, int, int, int, str, int]] = []
    around = -1
    for one in reversed(read):
        while around >= 0 and branches[around][3] <= one[0]:
            around = branches[around][5]
        branches.append((*one, around))
        around = len(branches) - 1
    callbacks: List[Tuple[int, int]] = []
    for m in _FUNCTION_BODY.finditer(skel, start + 1, end):
        close = lexer.find_matching(skel, m.end() - 1)
        if close > (callbacks[-1][1] if callbacks else 0) and not re.search(r"\bnext\b", m.group()) and not re.search(
                r"\breturn\s+(?:async\s*)?$", skel[max(start, m.start() - 20): m.start()]):
            callbacks.append((m.end() - 1, close))
    return _Layout(headers, branches, callbacks)


_MAX_REEXPORTS = 8


class _Project:
    def __init__(self, files: FileSet, config: Config) -> None:
        self.fs = files
        self.config = config
        self.files: Dict[str, JsFile] = {}
        self.errors: List[str] = []
        self.notes: List[str] = []
        self.unextracted: List[str] = []  # route-like calls on something that is not known to be a router
        self.unread_handlers: List[str] = []  # NestJS route decorators whose method could not be read
        self.unread_procedures: List[str] = []  # entries of a tRPC router that could not be read
        self.procedures_read: Dict[str, List[int]] = {}  # where the procedures that were read start, by file
        self._procedures: Dict[Tuple[str, str], Optional[_Procedure]] = {}
        self._verdicts: Dict[Tuple[str, str, int], _Verdict] = {}
        self._refusals: Dict[Tuple[str, int, bool, bool], _Refusal] = {}
        self._tenants: Optional[Dict[str, str]] = None
        for path in files.paths(JS_LANGS):
            if is_test_path(path) or path.endswith(".d.ts"):
                continue
            with guard(self.errors, path, "parsing"):
                self.files[path] = _parse_file(files, path)

    # -- lookup helpers --------------------------------------------------------
    def exported(self, g: JsFile, name: str, depth: int = 0) -> Optional[Tuple[JsFile, str]]:
        """The (file, local name) that importing ``name`` from ``g`` leads to, through re-exports."""
        if depth > _MAX_REEXPORTS:
            return None
        if name in g.reexports:
            target, orig = g.reexports[name]
            h = self.files.get(target or "")
            return self.exported(h, orig, depth + 1) if h else None
        local = g.default_export if name == "default" else g.named_exports.get(name)
        if local is not None and local not in g.funcs and local not in g.routers and g.imports.get(local, (None, ""))[0]:
            target, orig = g.imports[local]
            h = self.files.get(target or "")
            return self.exported(h, orig, depth + 1) if h else None
        if local is not None or name in ("default", "*") or name in g.funcs or name in g.routers:
            return g, local or name
        for target in g.stars:
            h = self.files.get(target)
            found = self.exported(h, name, depth + 1) if h else None
            if found:
                return found
        return None

    def imported(self, f: JsFile, name: str) -> Optional[Tuple[JsFile, str]]:
        """Where a name imported by ``f`` is defined."""
        target = f.imports.get(name)
        g = self.files.get(target[0]) if target and target[0] else None
        return self.exported(g, target[1]) if g is not None and target else None

    def _class_method(self, f: JsFile, klass: str, member: str) -> Optional[Func]:
        if f"{klass}.{member}" in f.funcs:
            return f.funcs[f"{klass}.{member}"]
        found = self.imported(f, klass)
        return found[0].funcs.get(f"{found[1]}.{member}") if found else None

    def resolve_func(self, f: JsFile, name: str) -> Optional[Func]:
        name = name.strip()
        if not name:
            return None
        if name.startswith("this."):
            name = name[5:]
        if "." in name:
            obj, member = name.rsplit(".", 1)
            obj = obj.split(".")[-1]
            if obj in f.fields:
                return self._class_method(f, f.fields[obj], member)
            target = f.imports.get(obj)
            if target and target[0] and target[0] in self.files:
                found = self.exported(self.files[target[0]], member if target[1] == "*" else target[1])
                g, local = found if found else (self.files[target[0]], member)
                if target[1] == "*":
                    return g.funcs.get(local)
                if local in g.fields:
                    return self._class_method(g, g.fields[local], member)
                inner = self.exported(g, member)
                return g.funcs.get(f"{local}.{member}") or g.funcs.get(member) or (inner[0].funcs.get(inner[1]) if inner else None)
            wanted = obj.lower()
            for key, fn in f.funcs.items():
                klass, _, method = key.partition(".")
                if method == member and klass.lower().endswith(wanted):
                    return fn
            if obj[:1].isupper() or obj.endswith(("Controller", "controller", "Service", "service")):
                for key, (tf, _) in f.imports.items():
                    if tf and tf in self.files and (key.lower() == wanted or wanted.startswith(key.lower())):
                        fn = self._class_method(f, key, member) or self.files[tf].funcs.get(member)
                        if fn:
                            return fn
            return None
        if name in f.funcs:
            return f.funcs[name]
        found = self.imported(f, name)
        if found is None:
            target = f.imports.get(name)
            made = self.files.get(target[0] or "") if target else None
            return made.funcs.get(f"{made.default_export}.{target[1]}") if made and target else None  # `module.exports = controller`
        g, local = found
        return g.funcs.get(local) or (g.funcs.get("default") if f.imports[name][1] == "default" else None)

    def resolve_router(self, f: JsFile, expr: str, offset: int = -1) -> Tuple[Optional[str], Optional[str]]:
        """(file, router) of an expression that is mounted."""
        expr = re.sub(r"\s+", " ", expr.strip())
        m = re.match(r"([A-Za-z_$][\w$.]*) ?\. ?routes ?\( ?\)", expr)
        if m:
            expr = m.group(1)
        m = re.match(r"require ?\( ?['\"]([^'\"]+)['\"] ?\)(?: ?\. ?([\w$]+))?$", expr) or re.match(r"import ?\( ?['\"]([^'\"]+)['\"] ?\)$", expr)
        if m:
            g = self.files.get(_resolve_module(f.path, m.group(1), self.fs) or "")
            return self._router_export(g, (m.groups() + (None,))[1] or "default") if g else (None, None)
        m = re.match(r"new ([A-Z][\w$]*) ?\([^()]*\) ?\. ?([\w$]+)$", expr)
        if m:
            return self._instance_router(f, m.group(1), m.group(2))
        m = re.match(r"([A-Za-z_$][\w$.]*) ?\([^;]*\)$", expr)
        if m:  # a function that makes and returns a router
            fn = self.resolve_func(f, m.group(1))
            g = self.files[fn.file] if fn else f
            made = re.search(r"\breturn\s+([A-Za-z_$][\w$]*)\s*;?\s*\}$", g.skel[fn.body_start: fn.body_end]) if fn else None
            key = g.router(made.group(1), fn.body_start) if fn and made else None
            return (g.path, key) if key else (None, None)
        if not re.fullmatch(r"[A-Za-z_$][\w$]*(?: ?\. ?[\w$]+){0,2}", expr):
            return None, None
        own = f.router(expr, offset)
        if own:
            return f.path, own
        base, _, member = re.sub(r"\s+", "", expr).partition(".")
        target = f.imports.get(base)
        g = self.files.get(target[0]) if target and target[0] else None
        if g is not None and target:
            if member and target[1] != "*":
                found = self.exported(g, target[1])
                if found and found[1] in found[0].fields:
                    return self._instance_router(found[0], found[0].fields[found[1]], member)
                if found and f"{found[1]}.{member}" in found[0].routers:
                    return found[0].path, f"{found[1]}.{member}"
            return self._router_export(g, member or target[1])
        if member and base in f.fields:
            return self._instance_router(f, f.fields[base], member)
        if base in f.funcs and not member:
            key = f.parameter_router(f.funcs[base])
            return (f.path, key) if key else (None, None)
        return None, None

    def _instance_router(self, f: JsFile, klass: str, member: str) -> Tuple[Optional[str], Optional[str]]:
        """A router that instances of a class keep in a property."""
        g = f if re.search(rf"\bclass\s+{re.escape(klass)}\b", f.skel) else (self.imported(f, klass) or (None, ""))[0]
        key = g.router(f"this.{member}", -1) if g else None
        return (g.path, key) if g and key else (None, None)

    def _router_export(self, g: JsFile, exported: str, strict: bool = False) -> Tuple[Optional[str], Optional[str]]:
        found = self.exported(g, "default" if exported == "*" else exported)
        if found:
            h, local = found
            key = h.router(local, -1)
            fn = None if key else h.funcs.get(local) or (h.funcs.get("default") if local == "default" else None)
            key = key or (h.parameter_router(fn) if fn else None)
            if key:
                return h.path, key
            g = h
        named = [key for key in g.routers if "@" not in key]
        if not strict and len(named) == 1:
            return g.path, named[0]
        if not strict and not named and len(g.routers) == 1:
            return g.path, next(iter(g.routers))
        return None, None

    # -- the tenant on the request context ----------------------------------
    def tenants(self, code: str) -> Dict[str, str]:
        """Who chose each tenant that ``code`` reads from the context: ``caller``, ``client``, or "" when the scan has no source."""
        read = {m.group(1) for m in _TENANT_KEY.finditer(code)} if re.search(r"\bctx\b", code) else set()
        if read and self._tenants is None:
            self._tenants = _context_tenants(self)
        return {key: (self._tenants or {}).get(key, "") for key in sorted(read)}

    # -- middleware classification ----------------------------------------
    def classify_mw(self, f: JsFile, mws: Sequence[Mw]) -> Tuple[str, str, List[str], List[str]]:
        """(authn, authz, evidence, unresolved labels) of a middleware chain."""
        authn, authz = "none", "none"
        evidence: List[str] = []
        unresolved: List[str] = []
        for mw in mws:
            g = self.files.get(mw.file, f)
            v = self._without_declaration(g, mw) if mw.undeclared else self.verdict(g, mw)
            if mw.condition:
                if v.authn in ("enforced", "unknown") or not v.resolved:
                    unresolved.append(f"{mw.name} ({mw.condition}, {mw.file}:{mw.line})")
                continue
            if v.evidence:
                evidence.append(v.evidence)
            if not v.resolved:
                unresolved.append(mw.name)
            if _AUTHN_STRENGTH[v.authn] > _AUTHN_STRENGTH[authn] and not (mw.shared and v.authn == "public"):
                authn = v.authn
            if _AUTHZ_STRENGTH[v.authz] > _AUTHZ_STRENGTH[authz]:
                authz = v.authz
        return authn, authz, evidence, unresolved

    def verdict(self, f: JsFile, mw: Mw) -> "_Verdict":
        key = (f.path, mw.name, mw.inline.start if mw.inline else -1)
        if key not in self._verdicts:
            self._verdicts[key] = _Verdict()  # a definition that refers to itself adds nothing
            self._verdicts[key] = self._classify(f, mw)
        return self._verdicts[key]

    def _classify(self, f: JsFile, mw: Mw) -> "_Verdict":
        bound = _BOUND_METHOD.match(mw.name)
        label = bound.group(1) if bound else mw.name.strip()
        if not label or label[0] in "'\"`/{":
            return _Verdict()  # a path or an options object is not middleware
        if mw.inline:
            return self._body_verdict(mw.inline, "none", label)
        base = re.split(r"[\s(]", label, maxsplit=1)[0]
        authn, authz, evidence = classify_names([label], self.config)
        named = _Verdict(authn, authz, evidence[0] if evidence else "")
        if authn in ("public", "unknown") or any(n.lower() in base.lower() for n in self.config.auth_middleware + self.config.authz_functions):
            return named
        kind = classify_name(base)
        wrapped = re.fullmatch(r"[\w$]+\s*\((.+)\)", label) if _TRANSPARENT.fullmatch(base) and label != f"{base}(…)" else None
        if wrapped:
            return self.verdict(f, Mw("", _split_top(wrapped.group(1))[0].strip(), f.path, mw.line))
        fn = self.resolve_func(f, base) or self._guard_method(f, base)
        if fn is not None:
            return self._body_verdict(fn, kind, label, named)
        if label == "auth(…)":  # the Auth.js wrapper; the handler's own code shows whether it rejects
            return _Verdict(evidence="auth(…) attaches the session without rejecting a request")
        value = self._initializer(f, base)
        if value is not None:
            v = self.verdict(value[0], Mw("", value[1], value[0].path, mw.line))
            if v.resolved:
                return _Verdict(v.authn, v.authz, f"{label}: {v.evidence}" if v.evidence else "")
        if authn == "enforced":
            return named
        words = name_words(base)
        if _NON_ENFORCING.match(base) or set(words) & OTHER_PURPOSE or (words and words[-1] in _ROUTER_WORDS) or (
                self._is_plain_package(f, label)):
            return _Verdict()
        return _Verdict(resolved=False)

    def _guard_method(self, f: JsFile, name: str) -> Optional[Func]:
        """``canActivate`` of a NestJS guard class, or ``use`` of a middleware class."""
        return self._class_method(f, name, "canActivate") or self._class_method(f, name, "use")

    def checks_path(self, f: JsFile, mw: Mw, full: str, relative: bool) -> Optional[bool]:
        """Whether middleware checks the caller on a path; None when its conditions on the path cannot be read."""
        fn = mw.inline or self.resolve_func(f, re.split(r"[\s(]", mw.name, maxsplit=1)[0])
        if fn is None or not _ABOUT_A_PATH.search(self.files[fn.file].skel, fn.body_start, fn.body_end):
            return True
        path = full
        if relative:  # Express takes the mount path off `req.path`
            below = len([seg for seg in _strip_glob(mw.prefix).split("/") if seg])
            path = "/" + "/".join([seg for seg in full.split("/") if seg][below:])
        return _PathChecks(self, path, full).made(fn)

    def _initializer(self, f: JsFile, name: str) -> Optional[Tuple[JsFile, str]]:
        """The call that a constant is set to, as in ``const bearer = requireBearerAuth({...})``."""
        if not re.fullmatch(r"[A-Za-z_$][\w$]*", name):
            return None
        f, name = self.imported(f, name) or (f, name)
        m = re.search(rf"\b(?:const|let|var)\s+{re.escape(name)}\s*(?::[^=\n]+)?=(?![=>])\s*(?:await\s+)?", f.skel)
        if not m:
            return None
        text = re.sub(r"\s+", " ", f.code[m.end(): _value_end(f.skel, m.end(), len(f.skel))]).strip()[:400]
        return (f, text) if re.match(r"[A-Za-z_$][\w$.]*\s*\(", text) else None

    def _without_declaration(self, f: JsFile, mw: Mw) -> "_Verdict":
        """What a guard still does for a handler without the metadata that it looks for: only what precedes that test."""
        fn = self._guard_method(f, mw.name)
        g = self.files[fn.file] if fn else f
        gone = _NOTHING_DECLARED.search(g.skel, fn.body_start, fn.body_end) if fn else None
        before = self._body_verdict(replace(fn, body_end=gone.start()), "none", mw.name) if fn and gone else _Verdict()
        return _Verdict(before.authn, "none", f"{mw.name} lets every caller through, because the handler declares no role or permission for it")

    def _is_plain_package(self, f: JsFile, label: str) -> bool:
        """Whether ``label`` comes from a published package that has nothing to do with authentication."""
        inline = re.match(r"require\s*\(\s*['\"]([^'\"]+)['\"]", label)
        package = inline.group(1) if inline else f.packages.get(re.split(r"[.(\s]", label, maxsplit=1)[0], "")
        if not package or package.startswith("."):
            return False
        if (catalog.lookup("npm", package) or ("",))[0] in _AUTH_CATEGORIES:
            return False
        if package.startswith("@") and package.split("/")[0] not in _PUBLIC_SCOPES:
            return False  # a private scope may hold the project's own checks
        return not set(name_words(package) + name_words(label.split("(")[0])) & _AUTH_VOCABULARY

    def _body_verdict(self, fn: Func, kind: str, label: str, named: Optional["_Verdict"] = None) -> "_Verdict":
        """What a middleware's own code does. A name that promises a check must be able to reject."""
        g = self.files[fn.file]
        body = analyze_body(
            g.code[fn.body_start: fn.body_end], "javascript", id_params=[], identity_vars=[],
            line_offset=g.line(fn.body_start) - 1, config=self.config,
        )
        self.credit_guards(g, fn, body, middleware=True)
        where = f"{fn.file}:{fn.line}"
        decides = fn.name.endswith("canActivate") and re.search(r"\breturn\b(?!\s+true\b)", g.skel[fn.body_start: fn.body_end])
        rejects = body.rejects or bool(decides)
        if rejects and any(h.enforced for h in body.permissions + body.ownership):
            return _Verdict("enforced", "permission", f"{label} (permission check, {where})")
        if rejects and any(h.enforced for h in body.roles):
            return _Verdict("enforced", "role", f"{label} (role check, {where})")
        if named is not None and named.authn == "enforced":
            if rejects or body.authn or any(_may_reject(name, args) for name, _, args in body.calls):
                return named
            return _Verdict(evidence=f"{label} never rejects a request ({where})")
        if body.authn and (rejects or not body.optional):
            return _Verdict("enforced", "none", f"{label} (authentication, {where})")
        if (body.reads_credentials or (fn.name.endswith("canActivate") and re.search(r"\bheaders\b|\bcookies\b|\bauthorization\b", g.code[fn.body_start: fn.body_end]))) and re.search(
                r"\b401\b|UnauthorizedException|\bUNAUTHORIZED\b", g.code[fn.body_start: fn.body_end]):
            return _Verdict("enforced", "none", f"{label} (authentication, {where})")
        if body.optional:
            return _Verdict("public", "none", f"{label} (public / identity optional, {where})")
        return _Verdict(resolved=not body.unread_checks)

    def credit_guards(self, f: JsFile, fn: Func, body: BodyAnalysis, middleware: bool = False) -> List[Tuple[int, BodyAnalysis]]:
        """Credit the checks that other functions make and the function acts on, or that throw, and return them with the
        lines of their calls. Middleware also returns early for other reasons, so there only a 401 or 403 makes a call
        that cannot be read a possible check."""
        credited: List[Tuple[int, BodyAnalysis]] = []
        for use in _guard_uses(f, fn):
            gate = _role_gate(use)
            if gate is not None:
                body.roles.append(gate)
            refusal = self._refusal(f, use.callee, throws=not use.leaves,
                                    unread=not use.leaves and _answer_is_unused(f, fn, use.callee, use.line))
            if refusal.verdict == "enforced" or refusal.identifies and use.denies:
                body.authn.append(Hit(use.line, use.text))
                # Copies: the refusal is kept for other callers, and `analyze_handler` may take back what it credits here.
                roles, permissions, ownership = ([replace(hit) for hit in hits if hit.enforced] for hits in (
                    refusal.roles, refusal.permissions, refusal.ownership))
                checks = BodyAnalysis(roles=roles, permissions=permissions, ownership=ownership)
                body.merge(checks)
                credited.append((use.line, checks))
            elif refusal.verdict == "unknown" and (use.denies or not middleware and (use.own or refusal.delegated)) or (
                    use.denies and _is_given_the_request(fn, use) and self.resolve_func(f, use.callee) is None):
                body.unread_checks.append(Hit(use.line, use.text))
        return credited

    def _refusal(self, f: JsFile, callee: str, throws: bool = False, unread: bool = False, depth: int = 0) -> "_Refusal":
        """Whether a function turns a caller away: by throwing, or (unless ``throws``) by what it returns, which is dropped when ``unread``."""
        fn = self.resolve_func(f, callee)
        if fn is None:
            return _Refusal("unknown" if _may_be_a_check(f, callee) else "none")
        if depth > _MAX_DELEGATION:
            return _Refusal("unknown", delegated=True)
        key = (fn.file, fn.start, throws, unread)
        if key not in self._refusals:
            self._refusals[key] = _Refusal("none")  # what a function that calls itself sees
            self._refusals[key] = self._read_refusal(fn, throws, unread, depth)
        return self._refusals[key]

    def _read_refusal(self, fn: Func, throws: bool, unread: bool, depth: int) -> "_Refusal":
        refusal = self._read_checks(fn, throws, unread, depth)
        gates = [hit for hit in map(_role_gate, _guard_uses(self.files[fn.file], fn)) if hit is not None]
        if gates and refusal.verdict != "none":
            return replace(refusal, roles=refusal.roles + gates)
        return refusal

    def _read_checks(self, fn: Func, throws: bool, unread: bool, depth: int) -> "_Refusal":
        g = self.files[fn.file]
        sub = analyze_body(g.code[fn.body_start: fn.body_end], "javascript", id_params=[], identity_vars=[],
                           line_offset=g.line(fn.body_start) - 1, config=self.config, helper=throws, by_value=not throws,
                           result_unread=unread)
        denial = _denial(g, fn, throws)
        if sub.authn or denial == "401" or (denial == "403" and sub.reads_credentials):
            return _Refusal("enforced", sub.roles, sub.permissions, sub.ownership)
        unknown = bool(denial) and not throws
        uses = [(use.callee, use.leaves, not use.leaves and _answer_is_unused(g, fn, use.callee, use.line)) for use in _guard_uses(g, fn)]
        for callee, by_value, dropped in uses + [(name, True, unread) for name in sorted(_returned_calls(g, fn))]:
            inner = self._refusal(g, callee, throws or not by_value, dropped, depth + 1)
            if inner.verdict == "enforced":
                return inner
            unknown = unknown or (inner.verdict == "unknown" and by_value and not throws)
        return _Refusal("unknown", delegated=True) if unknown else _Refusal("none", identifies=sub.checks_credentials and not throws)


@dataclass(frozen=True)
class _Verdict:
    authn: str = "none"
    authz: str = "none"
    evidence: str = ""
    resolved: bool = True


_ROUTER_WORDS = {"router", "routers", "routes", "logger", "log", "parser"}
_AUTHN_STRENGTH = {"none": 0, "public": 1, "unknown": 2, "enforced": 3}
_AUTHZ_STRENGTH = {"none": 0, "role": 1, "permission": 2}
_AUTH_CATEGORIES = ("authn", "session", "jwt", "oauth-oidc", "authz")
_PUBLIC_SCOPES = {"@nestjs", "@hono", "@fastify", "@koa", "@sentry", "@opentelemetry", "@godaddy", "@elastic", "@types"}
_AUTH_VOCABULARY = {
    "auth", "authn", "authz", "authenticate", "authentication", "authorize", "authorization", "jwt", "bearer", "oauth", "oidc", "sso", "session",
    "token", "login", "passport", "clerk", "guard", "permission", "permissions", "role", "roles", "acl", "rbac", "access", "identity", "user",
    "protect", "security", "iron", "cognito", "okta", "keycloak", "firebase", "supabase", "casl", "casbin", "permit", "cerbos"}


def _may_reject(callee: str, args: str) -> bool:
    """A call that a middleware hands the request to, or that is itself named as a check."""
    return bool(re.search(r"\b(?:next|res|reply|response)\b", args)) and not re.match(
        r"(?:res|reply|response|next|console|logger|log)\b", callee) or classify_name(callee.split(".")[-1]) in ("authn", "role", "permission")


# ---------------------------------------------------------------------------
# Express / Koa / Hono / Fastify
# ---------------------------------------------------------------------------


_MAX_ARRAY_DEPTH = 10
_PATH_WORDS = {"path", "paths", "prefix", "route", "url", "base", "mount", "root", "endpoint", "pattern"}


_CONSTANT = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?=\s*(?::[^=\n]{1,100})?=(?![=>])(\s*))")


@lru_cache(maxsize=16)
def _constants(skel: str) -> Dict[str, int]:
    """Where the value of each constant starts, found in one pass, so that looking up every name of a file stays cheap."""
    starts: Dict[str, int] = {}
    for m in _CONSTANT.finditer(skel):
        starts.setdefault(m.group(1), m.end(2))
    return starts


def _const_span(f: JsFile, name: str) -> Optional[Tuple[int, int]]:
    """Where the value of a constant is written."""
    start = _constants(f.skel).get(name)
    return (start, _value_end(f.skel, start, len(f.skel))) if start is not None else None


def _text_of(p: "_Project", f: JsFile, span: Tuple[int, int], depth: int = 0) -> Optional[str]:
    """The text of a string expression, with ``\\0`` where a part cannot be read. None when it is not a string at all."""
    text = _arg_text(f, span).strip()
    literal = lexer.string_literal(f.code, span[0], span[1])
    if literal is not None:
        return literal
    if depth > 4 or not text:
        return None
    if text.startswith("`") and text.endswith("`"):
        out, at = "", span[0] + len(f.code[span[0]: span[1]]) - len(f.code[span[0]: span[1]].lstrip()) + 1
        end = span[0] + len(f.code[span[0]: span[1]].rstrip()) - 1
        for m in re.compile(r"\$\{").finditer(f.skel, at, end):
            if m.start() < at:
                continue
            close = lexer.find_matching(f.skel, m.end() - 1)
            if close < 0:
                return None
            out += f.code[at: m.start()] + (_text_of(p, f, (m.end(), close), depth + 1) or "\0")
            at = close + 1
        return out + f.code[at:end]
    parts = _plus_parts(f, span)
    if len(parts) > 1:
        texts = [_text_of(p, f, part, depth + 1) for part in parts]
        return "".join(t if t is not None else "\0" for t in texts) if any(t is not None for t in texts) else None
    if re.fullmatch(r"[A-Za-z_$][\w$]*", text):
        g, name = p.imported(f, text) or (f, text)
        const = _const_span(g, name)
        return _text_of(p, g, const, depth + 1) if const else None
    return None


def _object_spans(f: JsFile, span: Tuple[int, int]) -> Dict[str, Tuple[int, int]]:
    """Where the value of each property of an object literal is written."""
    open_idx = span[0]
    close = lexer.find_matching(f.skel, open_idx) if f.skel[open_idx: open_idx + 1] == "{" else -1
    out: Dict[str, Tuple[int, int]] = {}
    for a, b in lexer.split_args(f.skel, open_idx, close) if close > 0 else []:
        key = re.compile(r"['\"]?([A-Za-z_$][\w$]*)['\"]?\s*:\s*").match(f.code, a, b)
        if key:
            out[key.group(1)] = (key.end(), b)
    return out


def _plus_parts(f: JsFile, span: Tuple[int, int]) -> List[Tuple[int, int]]:
    parts, start, k = [], span[0], span[0]
    while k < span[1]:
        ch = f.skel[k]
        if ch in "([{":
            close = lexer.find_matching(f.skel, k)
            if close < 0:
                break
            k = close
        elif ch == "+":
            parts.append((start, k))
            start = k + 1
        k += 1
    return parts + [(start, span[1])]


def _paths(p: "_Project", f: JsFile, span: Tuple[int, int], depth: int = 0) -> Optional[List[_Path]]:
    """The paths that an argument stands for, or None when it is not a path."""
    text = _arg_text(f, span).strip()
    if text.startswith("["):
        open_idx = f.skel.index("[", span[0])
        close = lexer.find_matching(f.skel, open_idx)
        found = [_paths(p, f, sub, depth + 1) for sub in lexer.split_args(f.skel, open_idx, close)] if close > 0 and depth < _MAX_ARRAY_DEPTH else []
        return [path for paths in found for path in paths or []] if found and all(paths for paths in found) else None
    if text.startswith("/") and not text.startswith(("//", "/*")):
        return [_regex_path(text)]
    value = _text_of(p, f, span)
    if value is not None:
        head, dynamic, _ = value.partition("\0")
        return [_Path(head, sure=not dynamic)]
    if re.fullmatch(r"[A-Za-z_$][\w$]*", text):
        g, name = p.imported(f, text) or (f, text)
        const = _const_span(g, name)
        if const and g.code[const[0]: const[0] + 1] in ("[", "/") and depth < 4:
            return _paths(p, g, const, depth + 1)
    if re.fullmatch(r"[A-Za-z_$][\w$.]*", text) and name_words(text.split(".")[-1])[-1:] and name_words(text.split(".")[-1])[-1] in _PATH_WORDS:
        return [_Path("", sure=False)]
    return None


def _regex_path(text: str) -> _Path:
    """The literal start of ``/^\\/api/`` and whether nothing else is required."""
    body = re.match(r"/\^?((?:\\[/.\-]|[\w-])*)(.*)/[a-z]*$", text, re.S)
    if body is None or not text.startswith("/^"):
        return _Path("", pattern=True, sure=False)
    rest = body.group(2)
    return _Path(body.group(1).replace("\\", ""), pattern=True, sure=rest in ("", "(\\/|$)", "(/|$)", "(?:\\/|$)", ".*", "\\/.*", "\\/"))


def _mw_from_span(p: "_Project", f: JsFile, span: Tuple[int, int], prefix: str, idx: int, depth: int = 0) -> List[Mw]:
    text = _arg_text(f, span).strip()
    line = f.line(span[0])
    if text.startswith("[") and depth < _MAX_ARRAY_DEPTH:
        open_idx = f.skel.index("[", span[0])
        close = lexer.find_matching(f.skel, open_idx)
        out: List[Mw] = []
        for sub in lexer.split_args(f.skel, open_idx, close):
            out.extend(_mw_from_span(p, f, sub, prefix, idx, depth + 1))
        return out
    name = re.fullmatch(r"(?:\.\.\.\s*)?([A-Za-z_$][\w$]*)", text)
    const = _const_span(f, name.group(1)) if name else None
    if const and f.skel[const[0]: const[0] + 1] == "[" and depth < _MAX_ARRAY_DEPTH:
        return _mw_from_span(p, f, const, prefix, idx, depth + 1)
    if _is_function_arg(f, span):
        fn = _inline_func(f, span, f"<inline middleware #{idx}>")
        return [Mw(prefix, "<inline middleware>", f.path, line, inline=fn)]
    call = _call_args(f, span)
    if call and (_TRANSPARENT.fullmatch(call[0]) or call[0].endswith(".middleware")) and _is_function_arg(f, call[1][0]):
        return [Mw(prefix, f"{call[0]}(<inline middleware>)", f.path, line, inline=_inline_func(f, call[1][0], "<inline middleware>"))]
    if not text or text[0] in "'\"`/{":
        return []  # a path, a name, or options
    return [Mw(prefix, re.sub(r"\s+", " ", text)[:120], f.path, line)]


def _fastify_options_mw(p: "_Project", f: JsFile, span: Tuple[int, int]) -> List[Mw]:
    out: List[Mw] = []
    for key in ("preHandler", "onRequest", "preValidation", "preParsing", "beforeHandler"):
        m = re.compile(rf"(?<![\w$.]){key}\s*(?::\s*)?").search(f.skel, span[0], span[1])
        if not m:
            continue
        if f.skel[m.end(): m.end() + 1] == "(":  # a method: preHandler(req, reply, done) {...}
            fn = _function_at(f, m.end(), key) if ":" not in m.group() else None
            if fn is not None:
                out.append(Mw("", "<inline middleware>", f.path, f.line(m.start()), inline=fn))
                continue
        out.extend(_mw_from_span(p, f, (m.end(), _value_end(f.skel, m.end(), span[1])), "", 0))
    return out


def _chained_calls(f: JsFile, pos: int) -> Iterator[Tuple[str, int, int, int]]:
    """(name, offset, open, close) of each ``.method(...)`` that follows ``pos``."""
    for _ in range(_MAX_CHAIN):
        m = _CHAINED_CALL.match(f.skel, pos)
        if not m:
            return
        close = lexer.find_matching(f.skel, m.end() - 1)
        if close < 0:
            return
        yield m.group(1) or f.code[m.start(2): m.end(2)], m.start(1) if m.group(1) else m.start(2), m.end() - 1, close
        pos = close + 1


def _branches(skel: str) -> List[Tuple[int, int]]:
    """Spans of code that runs only on a condition: ``if`` and ``else`` bodies, and what follows ``&&``."""
    out: List[Tuple[int, int]] = []

    def body(at: int) -> int:
        while at < len(skel) and skel[at].isspace():
            at += 1
        end = lexer.find_matching(skel, at) + 1 if skel[at: at + 1] == "{" else _value_end(skel, at, len(skel))
        if end > at:
            out.append((at, end))
        return end

    for m in re.finditer(r"(?<![\w$.])if\s*\(", skel):
        close = lexer.find_matching(skel, m.end() - 1)
        if close > 0:
            end = body(close + 1)
            other = re.compile(r"\s*;?\s*else\b(?!\s*if\b)").match(skel, end)
            if other:
                body(other.end())
    for m in re.finditer(r"&&\s*(?=[A-Za-z_$][\w$.]*\s*\.\s*(?:use|register)\s*\()", skel):
        body(m.end())
    return out


class _Registrations:
    """The routes, mounts, and middleware that one file registers."""

    def __init__(self, p: "_Project", f: JsFile) -> None:
        self.p = p
        self.f = f
        self.routes: List[Route] = []
        self.mounts: List[Mount] = []
        self.uses: List[UseMw] = []
        self.hooks: List[Hook] = []
        self.branches = _branches(f.skel)
        self.framework = _framework_of(f)
        for end, key in f.made_at.items():
            self.chain(key, end)
        for m in _RECEIVER.finditer(f.skel):
            key = f.router(m.group(1), m.start())
            if key:
                self.chain(key, m.end(), m.start())
        self.calls()

    def chain(self, obj: str, pos: int, start: int = -1) -> None:
        f = self.f
        route_path: Optional[List[_Path]] = None
        for name, offset, open_idx, close in _chained_calls(f, pos):
            spans = lexer.split_args(f.skel, open_idx, close)
            if name in HTTP_METHODS:
                self.verb(obj, [name], spans, route_path, offset, close)
            elif name == "on" and len(spans) > 1:
                methods = re.findall(r"['\"`](\w+)['\"`]", _arg_text(f, spans[0]))
                if methods and not _is_function_arg(f, spans[1]) and _paths(self.p, f, spans[1]):
                    self.verb(obj, methods, spans[1:], None, offset, close)
            elif name == "route" and spans:
                route_path = self.route(obj, spans, offset, close)
            elif name == "openapi" and len(spans) > 1:
                self.openapi(obj, spans, offset, close)
            elif name in ("use", "addHook", "register", "group") and spans:
                getattr(self, "use" if name == "use" else "hook" if name == "addHook" else "register")(obj, spans, offset)
            elif name in ("prefix", "basePath") and spans:
                path = lexer.string_literal(f.code, *spans[0])
                if path is None:
                    continue
                before = f.code[max(0, start - 300): start] if start >= 0 and name == "basePath" else ""
                declared = _ASSIGNED_TO.search(before) if _ASSIGNMENT.search(before) else None
                if declared and declared.group(1) in f.routers and declared.group(1) != obj:
                    self.mounts.append(Mount(obj, path, [], (f.path, declared.group(1)), offset, f.line(offset), declared.group(1)))
                    obj = declared.group(1)
                else:
                    f.prefixes[obj] = _join(path, f.prefixes[obj]) if name == "prefix" and obj in f.prefixes else _join(f.prefixes.get(obj, ""), path)

    def verb(self, obj: str, methods: Sequence[str], spans: List[Tuple[int, int]], route_path: Optional[List[_Path]], offset: int, close: int) -> None:
        p, f = self.p, self.f
        paths, rest, depth = route_path, spans, 0
        if paths is None:
            if len(spans) < 2:
                return
            if len(spans) > 2 and lexer.string_literal(f.code, *spans[0]) and (lexer.string_literal(f.code, *spans[1]) or "").startswith("/"):
                spans = spans[1:]  # Koa: router.get(name, path, ...handlers)
            paths = [] if _is_function_arg(f, spans[0]) else _paths(p, f, spans[0]) or [_Path("", sure=False)]
            rest = spans[1:]
        while rest and depth < _MAX_ARRAY_DEPTH:  # `app.post('/notes', [requireAuth, create])`
            name = _arg_text(f, rest[-1]).strip()
            held = _const_span(f, name) if re.fullmatch(r"[A-Za-z_$][\w$]*", name) else rest[-1]
            if held is None or f.skel[held[0]: held[0] + 1] != "[":
                break
            rest, depth = rest[:-1] + lexer.split_args(f.skel, held[0], lexer.find_matching(f.skel, held[0])), depth + 1
        if not paths or not rest:
            return
        last = rest[-1]
        if f.skel[last[0]] == "{" and not re.search(r"(?<![\w$.])handler\s*[:(]", f.skel[last[0]: last[1]]):
            earlier = [sp for sp in rest[:-1] if _leads_to_function(p, f, sp)]
            if not earlier:
                return  # options of a client call, not a handler
            last = earlier[-1]  # Elysia: get(path, handler, options)
        if f.skel[last[0]] in "'\"`":
            return
        mws: List[Mw] = []
        for i, sp in enumerate(sp for sp in rest if sp != last):
            mws.extend(_fastify_options_mw(p, f, sp) if f.skel[sp[0]] == "{" else _mw_from_span(p, f, sp, "", i))
        if f.skel[last[0]] == "{":
            mws.extend(_fastify_options_mw(p, f, last))
        line, end_line = f.line(offset), f.line(close)
        for method in methods:
            method = {"DEL": "DELETE"}.get(method.upper(), method.upper())
            for path in paths:
                if (method == "ALL" or "*" in path.text) and self.passes_on(last):
                    for mw in mws + _mw_from_span(p, f, last, "", len(mws)):
                        self.uses.append(UseMw(obj, replace(mw, prefix=path.text, path=path, method="" if method == "ALL" else method), offset, self.inside(offset)))
                    continue
                chain = list(mws)
                handler, name = self.handler(last, chain)
                text = path.text if path.sure and not path.pattern else _join(path.text if path.text.endswith("/") or not path.sure else "", "(dynamic)")
                self.routes.append(Route(obj, method, text, chain, handler, name, f.path, line, end_line, offset))

    def openapi(self, obj: str, spans: List[Tuple[int, int]], offset: int, close: int) -> None:
        """``app.openapi(createRoute({ method: 'get', path: '/notes/{id}' }), handler)`` of @hono/zod-openapi."""
        p, f = self.p, self.f
        g, span = f, spans[0]
        name = re.sub(r"\s+", "", _arg_text(f, span))
        if re.fullmatch(r"[A-Za-z_$][\w$]*", name):
            g, name = p.imported(f, name) or (f, name)
            span = _const_span(g, name) or (0, 0)
        call = _call_args(g, span) if span[1] else None
        options = _object_spans(g, call[1][0]) if call else {}
        methods = re.findall(r"['\"`](\w+)['\"`]", g.code[slice(*options["method"])]) if "method" in options else []
        paths = _paths(p, g, options["path"]) if "path" in options else None
        if not methods or not paths:
            p.unextracted.append(f"{f.path}:{f.line(offset)}")
            return
        mws = _mw_from_span(p, g, options["middleware"], "", 0) if "middleware" in options else []
        for path in paths:
            chain = list(mws)
            handler, handler_name = self.handler(spans[1], chain)
            text = re.sub(r"\{([\w$]+)\}", r":\1", path.text if path.sure else _join(path.text, "(dynamic)"))
            self.routes.append(Route(obj, methods[0].upper(), text, chain, handler, handler_name, f.path, f.line(offset), f.line(close), offset))

    def handler(self, span: Tuple[int, int], mws: List[Mw]) -> Tuple[Optional[Func], Optional[str]]:
        f = self.f
        if f.skel[span[0]] == "{":
            m = re.compile(r"(?<![\w$.])handler\s*(:\s*)?").search(f.skel, span[0], span[1])
            if m and m.group(1):
                return _handler_from_span(self.p, f, (m.end(), _value_end(f.skel, m.end(), span[1])), mws)
            return (_function_at(f, m.end(), "handler"), None) if m else (None, None)
        return _handler_from_span(self.p, f, span, mws)

    def passes_on(self, span: Tuple[int, int]) -> bool:
        """Whether the last handler of a route hands the request on, so that the route is middleware."""
        f = self.f
        if f.skel[span[0]] == "[":
            return False
        fn = _inline_func(f, span, "") if _is_function_arg(f, span) else self.p.resolve_func(f, re.split(r"[\s(]", _arg_text(f, span).strip())[0])
        if fn is not None:
            g = self.p.files[fn.file]
            following = fn.params[-1] if len(fn.params) > 1 else ""
            return bool(following) and bool(re.search(rf"(?<![\w$.]){re.escape(following)}\s*\(", g.skel[fn.body_start: fn.body_end]))
        return classify_names([_arg_text(f, span)], self.p.config)[0] != "none"

    def inside(self, offset: int) -> List[Tuple[int, int]]:
        return [span for span in self.branches if span[0] <= offset < span[1]]

    def route(self, obj: str, spans: List[Tuple[int, int]], offset: int, close: int) -> Optional[List[_Path]]:
        """``route('/x')`` to chain on, Hono's ``route('/api', app)``, or Fastify's ``route({...})``."""
        p, f = self.p, self.f
        if f.skel[spans[0][0]] == "{":
            text = f.code[spans[0][0]: spans[0][1]]
            url = re.search(r"\b(?:url|path)\s*:\s*(['\"`])([^'\"`]*)\1", text)
            method = re.search(r"\bmethod\s*:\s*(\[[^\]]*\]|['\"]\w+['\"])", text)
            if url and method:
                mws = _fastify_options_mw(p, f, spans[0])
                handler, name = self.handler(spans[0], mws)
                for verb in re.findall(r"['\"](\w+)['\"]", method.group(1)):
                    self.routes.append(Route(obj, verb.upper(), url.group(2), mws, handler, name, f.path, f.line(offset), f.line(close), offset))
            return None
        paths = _paths(p, f, spans[0])
        if len(spans) == 2:
            target = p.resolve_router(f, _arg_text(f, spans[1]), offset)
            for path in paths or [_Path("")]:
                self.mounts.append(Mount(obj, path.text, [], target, offset, f.line(offset), _arg_text(f, spans[1]).strip()[:80]))
            return None
        return paths or [_Path("", sure=False)]

    def hook(self, obj: str, spans: List[Tuple[int, int]], offset: int) -> None:
        name = lexer.string_literal(self.f.code, *spans[0])
        if name in ("onRequest", "preHandler", "preValidation", "preParsing") and len(spans) > 1:
            inside = self.inside(offset)
            for mw in _mw_from_span(self.p, self.f, spans[1], "", 0):
                if inside:
                    self.uses.append(UseMw(obj, mw, offset, inside))
                else:
                    self.hooks.append(Hook(obj, mw))

    def register(self, obj: str, spans: List[Tuple[int, int]], offset: int) -> None:
        p, f = self.p, self.f
        prefix = ""
        plugin = spans[0]
        if len(spans) > 1:
            path = lexer.string_literal(f.code, *spans[0])
            found = re.search(r"\bprefix\s*:\s*(['\"`])([^'\"`]*)\1", _arg_text(f, spans[1]))
            prefix = path if path is not None else found.group(2) if found else ""
            plugin = spans[-1] if path is not None else plugin  # Elysia: group('/v1', app => ...)
        fn = _wrapped_func(f, plugin, "")
        key = f.parameter_router(fn) if fn else None
        label = _arg_text(f, plugin).strip()[:80]
        target = (f.path, key) if key else p.resolve_router(f, _arg_text(f, plugin), offset)
        if target[0] is not None:
            g = p.files[target[0]]
            shared = any(start in g.unscoped for start, _, _, router in g.scopes if router == target[1])
            self.mounts.append(Mount(obj, prefix, [], target, offset, f.line(offset), label, shared=shared))
        elif fn is None and self.may_add_a_check(label):
            self.hooks.append(Hook(obj, Mw("", label, f.path, f.line(offset), condition="a plugin that could not be read")))

    def may_add_a_check(self, plugin: str) -> bool:
        """Whether a plugin of the project that could not be read adds hooks, or has a name that promises a check."""
        p, f = self.p, self.f
        required = re.match(r"(?:require|import)\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", plugin)
        name = re.match(r"[\w$]*", plugin)
        if required and not required.group(1).startswith((".", "@/", "~/", "src/")) or name and name.group() in f.packages:
            return False
        path = _resolve_module(f.path, required.group(1), p.fs) if required else f.imports.get(name.group() if name else "", (None, ""))[0]
        if path in p.files:
            return bool(re.search(r"\.\s*addHook\s*\(", p.files[path or ""].skel))
        return bool(set(name_words(plugin)) & _AUTH_VOCABULARY)

    def use(self, obj: str, spans: List[Tuple[int, int]], offset: int) -> None:
        p, f = self.p, self.f
        line = f.line(offset)
        paths = None if _is_function_arg(f, spans[0]) else _paths(p, f, spans[0])
        rest = spans[1:] if paths else spans
        inside = self.inside(offset)
        for path in paths or [_Path("")]:
            pending: List[Mw] = []
            for i, sp in enumerate(rest):
                text = _arg_text(f, sp).strip()
                target = p.resolve_router(f, text, offset) if not _is_function_arg(f, sp) else (None, None)
                if target == (None, None) and (
                        re.fullmatch(r"[A-Za-z_$][\w$]*\s*\.\s*routes\s*\(\s*\)|require\s*\([^)]*\)", text) or (
                            re.fullmatch(r"[A-Za-z_$][\w$]*", text) and text in f.imports and f.imports[text][0] is None
                            and re.search(r"(?i)router|routes", text))):
                    self.mounts.append(Mount(obj, path.text, list(pending), (None, None), offset, line, text[:80]))
                    continue
                if target != (None, None):
                    self.mounts.append(Mount(obj, path.text if path.sure else "", list(pending), target, offset, line, text[:80]))
                    continue
                for mw in _mw_from_span(p, f, sp, path.text, i):
                    mw = replace(mw, path=path)
                    pending.append(mw)
                    self.uses.append(UseMw(obj, mw, offset, inside))

    def calls(self) -> None:
        """``routes(app)`` and ``require('./routes')(app)``: functions that register on the router they are given."""
        p, f = self.p, self.f
        for m in re.finditer(r"(?<![\w$.])(require\s*\(\s*['\"][^'\"]+['\"]\s*\)|[A-Za-z_$][\w$]*)\s*\(\s*((?:this\s*\.\s*)?[A-Za-z_$][\w$]*)\s*(?:,[^)]{0,300})?\)", f.skel):
            callee = f.code[m.start(1): m.end(1)]
            obj = f.router(m.group(2), m.start())
            if obj is None or callee in ("express", "Router", "require", "fastify", "Fastify", "function") or f.router(callee, m.start()):
                continue
            if callee.startswith("require"):
                target = p.resolve_router(f, callee)
            else:
                fn = p.resolve_func(f, callee)
                key = p.files[fn.file].parameter_router(fn) if fn else None
                target = (fn.file, key) if fn and key else (None, None)
            if target != (None, None) and target != (f.path, obj):
                self.mounts.append(Mount(obj, "", [], target, m.start(), f.line(m.start()), callee[:80], shared=True))


def _value_end(skel: str, start: int, limit: int) -> int:
    """End of the expression at ``start``: the comma, semicolon, closing bracket, or line break that ends it."""
    j = start
    while j < limit:
        ch = skel[j]
        if ch in "([{":
            close = lexer.find_matching(skel, j)
            if close < 0:
                return limit
            j = close
        elif ch in ")]},;":
            break
        elif ch == "\n" and _ends_expression(skel, start, j, limit):
            break
        j += 1
    return min(j, limit)


def _ends_expression(skel: str, start: int, newline: int, limit: int) -> bool:
    before = skel[max(start, newline - 200): newline].rstrip()
    if not before or before[-1] in "=>,([{+-*/%&|?:!<.^~":
        return False
    return not re.compile(r"\s*(?:[.?:+\-*/%=,;)\]}&|]|(?:as|satisfies|instanceof|in)\b)").match(skel, newline, min(limit, newline + 400))


_AUTH_OPTION = re.compile(
    r"(?<![\w$.])(auth|authentication|authenticate|requireAuth|requiresAuth|authRequired|isProtected|protected|"
    r"public|isPublic|skipAuth|allowAnonymous)\s*:\s*(['\"`][^'\"`\n]{0,40}['\"`]|true|false|null|undefined)"
)
_NO_AUTH_VALUE = re.compile(r"(?i)^['\"`]?(?:none|public|anonymous|optional|false|null|undefined|)['\"`]?$")


def _wrapper_options(f: JsFile, wrapper: str, span: Tuple[int, int], mws: List[Mw]) -> Optional[Tuple[int, int]]:
    """``withApi({ auth: "session", handler: async (...) => ... })``: record the auth option as middleware and
    return the span of the ``handler`` property, if any."""
    text = f.skel[span[0]: span[1]]
    if not text.lstrip().startswith("{"):
        return None
    code = f.code[span[0]: span[1]]
    for m in _AUTH_OPTION.finditer(text):
        key, value = m.group(1), code[m.start(2): m.end(2)]
        opens_up = key in ("public", "isPublic", "skipAuth", "allowAnonymous")
        if key in ("requireAuth", "requiresAuth", "authRequired", "isProtected", "protected"):
            public = value == "false"
        elif opens_up:
            public = value == "true"
        else:
            public = bool(_NO_AUTH_VALUE.match(value))
        label = f"{'public' if public else 'auth'}: {key} {value} ({wrapper} option)"
        mws.append(Mw("", label, f.path, f.line(span[0] + m.start())))
        break
    hm = re.search(r"(?<![\w$.])handler\s*:\s*", text)
    if not hm:
        return None
    start = span[0] + hm.end()
    return start, _value_end(f.skel, start, span[1])


def _note_wrapper(p: _Project, f: JsFile, wrapper: str, line: int, mws: List[Mw]) -> None:
    """Add what wraps a handler to its middleware, unless it only forwards errors."""
    mw = Mw("", wrapper + "(…)", f.path, line)
    if classify_name(wrapper) == "none" and re.search(r"(?i)async|catch|wrap|handler|try|safe", wrapper) and (
            p.resolve_func(f, wrapper) is None or p.verdict(f, mw) == _Verdict()):
        return
    mws.append(mw)


def _note_wrappers(p: _Project, fn: Optional[Func], mws: List[Mw]) -> Optional[Func]:
    """Add the wrappers in a handler's own definition: ``exports.remove = requireAdmin(async (req, res) => ...)``."""
    if fn is not None:
        for wrapper in fn.wrappers:
            _note_wrapper(p, p.files[fn.file], wrapper, fn.line, mws)
    return fn


def _handler_from_span(p: _Project, f: JsFile, span: Tuple[int, int], mws: List[Mw]) -> Tuple[Optional[Func], Optional[str]]:
    for _ in range(3):
        if _is_function_arg(f, span):
            return _inline_func(f, span, "<inline>"), None
        bound = _BOUND_METHOD.match(f.skel, span[0], span[1])
        if bound:
            span = bound.span(1)
            break
        call = _call_args(f, span)
        if call is None:
            break
        wrapper, args = call
        _note_wrapper(p, f, wrapper, f.line(span[0]), mws)
        span = next((a for a in args if _leads_to_function(p, f, a)), args[-1])
        for arg in args:
            inner = _wrapper_options(f, wrapper, arg, mws)
            if inner is not None and arg == span:
                span = inner
                break
    name = re.sub(r"\s+", "", _arg_text(f, span))
    if not re.fullmatch(r"[A-Za-z_$][\w$.]*", name):
        return None, None
    return _note_wrappers(p, p.resolve_func(f, name), mws), name


# ---------------------------------------------------------------------------
# Building entrypoints
# ---------------------------------------------------------------------------


_MAX_DELEGATION = 4  # functions between a handler and the check that it relies on
_MAX_GUARDS = 12  # calls per function that are looked into
_CALLEE_NAME = r"([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*"
_GUARD_CALL = re.compile(
    r"(?:\b(?:const|let|var)\s+(\{[^{}=;]{0,500}\}|[A-Za-z_$][\w$]*)\s*(?::[^=;\n]{0,200})?=\s*|(?<=[;{}\n])[ \t]{0,200})(?:await\s+)?" + _CALLEE_NAME + r"(?=\()")
_RETURNED_CALL = re.compile(r"\breturn\s+(?:await\s+)?" + _CALLEE_NAME + r"\(")
_OPENING_CALL = re.compile(r"\s*(?:await\s+)?" + _CALLEE_NAME + r"\(")
_NOT_CALLEES = {"if", "for", "while", "switch", "catch", "return", "function", "await", "typeof", "new", "async"}
_DENIAL = re.compile(r"\b(?:401|403)\b|(?i:unauthori[sz]ed|unauthenticated|forbidden)")
_ASKS_A_SERVICE = re.compile(r"(?<![\w$.])(?:fetch|axios|got|ky|superagent)\s*[.(]|\.\s*(?:request|fetch)\s*\(")
_READS_STATUS = re.compile(r"\.\s*(?:ok|status|statusCode)\b(?!\s*\()")
_STATUS_TEST = re.compile(r"\.\s*status(?:Code)?\s*[=!<>]")  # what another service answered
_CALL_INSIDE = re.compile(r"(?<![\w$.])" + _CALLEE_NAME + r"\(")
_LEAVING = re.compile(r"\{?\s*(?:[^;{}]{0,200};\s*)?(?:(?:return|throw)\b\s*(?:await\s+)?([A-Za-z_$][\w$]*)?|" + r"(?=(?:notFound|forbidden|unauthorized|redirect|permanentRedirect)\s*\())")
# Next.js's navigation functions throw, so a bare call ends the request: `if (!admin) notFound();`.
_NAVIGATION_REFUSAL = re.compile(r"\{?\s*(?:[^;{}]{0,200};\s*)?(?:notFound|forbidden|unauthorized)\s*\(")
# A gate named for a role or for administrators: `platformAdminRefusal(ctx)`, `isStaff(user)`, `requireAdmin()`.
# Credited as a role check only when the function acts on its result by leaving.
_ROLE_GATE_WORDS = {"admin", "admins", "superuser", "superadmin", "staff", "role", "roles"}
_NOT_A_GATE = {"get", "load", "find", "fetch", "list", "create", "update", "delete", "remove", "set", "save", "send", "log", "format",
               "render", "parse", "to", "add", "invite", "count", "with"}


def _role_gate(use: "_GuardUse") -> Optional[Hit]:
    """A call named for a role or for administrators whose result the function leaves on: a role check, wherever it is made."""
    words = name_words(use.callee.rpartition(".")[2])
    if not (use.leaves and words and set(words) & _ROLE_GATE_WORDS) or words[0] in _NOT_A_GATE:
        return None
    return Hit(use.line, use.text)
# Data access, parsing, and building a response, by the last part of the name.
_NOT_A_CHECK = re.compile(
    r"(?i)^(?:json|send|status|text|html|redirect|fetch|parse|safeParse\w*|validate|find\w*|get|select|query|load\w*|list\w*|create|update|delete|insert|"
    r"map|filter|then|catch|all|set|add|log|info|warn|error|stringify|String|Number|Boolean|Date|Response|NextResponse)$")
_CONSTANT_CALLS = {"json", "send", "sendStatus", "status", "end", "text", "html", "Response", "NextResponse", "Headers"}
_HAS_EFFECT = re.compile(r"\bawait\b|\bdelete\b|\+\+|--|`|(?<![=!<>])=(?![=>])|\b(?:req|request|ctx|params|context)\s*[.\[]")


@dataclass
class _GuardUse:
    """A call whose result may decide whether a function goes on."""

    callee: str
    line: int
    text: str
    leaves: bool = False  # an early return or a throw depends on the result
    own: bool = False  # what is returned comes from the result
    denies: bool = False  # what is returned says 401 or 403


@dataclass
class _Refusal:
    """Whether a function turns a caller away, and the checks it makes."""

    verdict: str
    roles: List[Hit] = field(default_factory=list)
    permissions: List[Hit] = field(default_factory=list)
    ownership: List[Hit] = field(default_factory=list)
    delegated: bool = False  # in a function outside the scan that it calls
    identifies: bool = False  # returns what it found for the caller's credential, for its own caller to test


_LOGS = re.compile(r"(?<![\w$])(?:console|log|logger)\s*\.\s*\w+\s*\(")


def _answer_is_unused(f: JsFile, fn: Func, name: str, line: int) -> bool:
    """Whether the answer of a helper called at ``line`` is dropped, or only logged. When the use is unclear, it is not."""
    skel = f.skel[fn.body_start: fn.body_end]
    logged = [(m.end() - 1, lexer.find_matching(skel, m.end() - 1)) for m in _LOGS.finditer(skel)]
    calls = [m for m in re.finditer(r"(?<![\w$.])" + re.escape(name) + r"\s*\(", skel) if f.line(fn.body_start + m.start()) == line]

    def only_logged(at: int) -> bool:
        return any(a < at < b for a, b in logged)

    def unused(call: "re.Match[str]") -> bool:
        before = skel[skel.rfind("\n", 0, call.start()) + 1: call.start()]
        if re.fullmatch(r"\s*(?:await\s+)?(?:void\s+)?", before) or only_logged(call.start()):
            return True
        kept = re.search(r"(?:^|[;{}])\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*|\{[^{}]*\})\s*(?::[^=]+)?=\s*(?:await\s+)?$", before)
        close = lexer.find_matching(skel, call.end() - 1)
        if kept is None or close < 0 or not re.match(r"[ \t]*(?:;|\n|$)", skel[close + 1:]):
            return False
        names = [kept.group(1)]
        if names[0].startswith("{"):  # `const { ok } = await adminGate(session)`, `{ ok: allowed = false }`
            names = [re.split(r"\s*=", part.split(":")[-1])[0].strip().lstrip(".") for part in names[0][1:-1].split(",")]
            names = [n for n in names if re.fullmatch(r"[A-Za-z_$][\w$]*", n)]
        # The key in `{ ok: true }` is no use of `ok`.
        rest = re.sub(r"([{,]\s*)([\w$]+)(?=\s*:)", lambda m: m.group(1) + " " * len(m.group(2)), f.code[fn.body_start + close + 1: fn.body_end])
        return all(only_logged(close + 1 + use.start()) for n in names
                   for use in re.finditer(r"(?<![\w$.])" + re.escape(n) + r"(?![\w$])", rest))

    return bool(calls) and all(unused(call) for call in calls)


def _guard_uses(f: JsFile, fn: Func) -> List[_GuardUse]:
    """Calls whose result an ``if`` acts on by leaving, and other calls that may throw."""
    start, end = fn.body_start, fn.body_end
    branches = []
    for m in re.compile(r"\bif\s*\(").finditer(f.skel, start, end):
        close = lexer.find_matching(f.skel, m.end() - 1)
        if not 0 < close < end:
            continue
        then = close + 1
        while then < end and f.skel[then].isspace():
            then += 1
        block = lexer.find_matching(f.skel, then) if f.skel[then: then + 1] == "{" else -1
        stop = block + 1 if block > 0 else _value_end(f.skel, then, end)
        left = _LEAVING.match(f.skel, then, stop)
        if left:
            branches.append((m.end(), close, then, stop, left.group(1) or ""))
    uses: List[_GuardUse] = []
    branches = [branch for branch in branches if not _STATUS_TEST.search(f.skel, branch[0], branch[1])]
    for a, b, then, stop, _ in branches:
        denies = bool(_DENIAL.search(f.code, then, stop))
        for m in _CALL_INSIDE.finditer(f.skel, a, b):
            callee = re.sub(r"\s+", "", m.group(1))
            if callee not in _NOT_CALLEES and (denies or f.skel[a:b].lstrip().startswith("!")):
                uses.append(_GuardUse(callee, f.line(m.start()), re.sub(r"\s+", " ", f.code[a:b])[:120], True, False, denies))
    del uses[_MAX_GUARDS:]
    for m in _GUARD_CALL.finditer(f.skel, start, end):
        callee = re.sub(r"\s+", "", m.group(2))
        close = lexer.find_matching(f.skel, m.end())
        if callee in _NOT_CALLEES or close < 0:
            continue
        use = _GuardUse(callee, f.line(m.start(2)), re.sub(r"\s+", " ", f.code[m.start(2): close + 1])[:120])
        target = m.group(1) or ""
        names = _names_in_pattern(target) if target.startswith("{") else [target] if target else []
        tokens = re.compile(r"(?<![\w$.])(?:" + "|".join(map(re.escape, names)) + r")(?![\w$])") if names else None
        for a, b, then, stop, root in branches:
            if tokens is None or a < close or not tokens.search(f.skel, a, b):
                continue
            own, denies = root in names, bool(_DENIAL.search(f.code, then, stop))
            if own or denies or re.match(r"\s*!", f.skel[a:b]) or re.match(r"\{?\s*throw\b", f.skel[then:stop]) or (
                    _NAVIGATION_REFUSAL.match(f.skel, then, stop)):
                use.leaves, use.own, use.denies = True, use.own or own, use.denies or denies
        uses.append(use)
        if len(uses) >= 2 * _MAX_GUARDS:
            break
    return uses


def _returned_calls(f: JsFile, fn: Func) -> Set[str]:
    """Functions whose result the function returns as it is."""
    calls = {re.sub(r"\s+", "", m.group(1)) for m in _RETURNED_CALL.finditer(f.skel, fn.body_start, fn.body_end)}
    if f.skel[fn.body_start: fn.body_start + 1] != "{":
        m = _OPENING_CALL.match(f.skel, fn.body_start, fn.body_end)
        calls |= {re.sub(r"\s+", "", m.group(1))} if m else set()
    return calls - _NOT_CALLEES


_CURRIED_RETURN = re.compile(r"\breturn\s+(?:await\s+)?" + _CALLEE_NAME + r"\(")
_RETURNS_FUNCTION = re.compile(r"\breturn\s+(?=(?:async\s+)?(?:function\b|\([^()]*\)\s*(?::[^=;{}]{0,200})?=>|[A-Za-z_$][\w$]*\s*=>))")


def _curried_returns(f: JsFile, fn: Func) -> Iterator[Tuple[str, str]]:
    """``return makeHandler(deps)(request)``: (the factory, what the function it makes is given)."""
    for m in _CURRIED_RETURN.finditer(f.skel, fn.body_start, fn.body_end):
        close = lexer.find_matching(f.skel, m.end() - 1)
        k = close + 1
        while 0 < k < fn.body_end and f.skel[k].isspace():
            k += 1
        if close > 0 and f.skel[k: k + 1] == "(":
            end = lexer.find_matching(f.skel, k)
            if end > 0:
                yield re.sub(r"\s+", "", m.group(1)), f.code[k + 1: end]


def _made_function(f: JsFile, fn: Func) -> Optional[Func]:
    """The function a factory returns: ``function route(deps) { return async (request) => { ... }; }``."""
    for m in _RETURNS_FUNCTION.finditer(f.skel, fn.body_start, fn.body_end):
        made = _inline_func(f, (m.end(), fn.body_end), f"{fn.name}<made>")
        if made is not None and made.body_end <= fn.body_end:
            return made
    return None


def _denial(f: JsFile, fn: Func, throws: bool) -> str:
    """What the function's statements throw, or also return: ``401``, ``403``, or another service's (``upstream``)."""
    found = ""
    for m in re.compile(r"\bthrow\b" if throws else r"\b(?:return|throw)\b").finditer(f.skel, fn.body_start, fn.body_end):
        said = _DENIAL.search(f.code, m.end(), _value_end(f.skel, m.end(), fn.body_end))
        if said:
            found = "401" if found == "401" or said.group() not in ("403",) and said.group().lower() != "forbidden" else "403"
    if found and _ASKS_A_SERVICE.search(f.skel, fn.body_start, fn.body_end) and _READS_STATUS.search(f.skel, fn.body_start, fn.body_end):
        return "upstream"
    return found


def _may_be_a_check(f: JsFile, callee: str) -> bool:
    """Whether a function that is not in the scan could turn the request away."""
    root, _, member = callee.partition(".")
    return not _NOT_A_CHECK.search(member or root) and root in f.imports


def _is_given_the_request(fn: Func, use: "_GuardUse") -> bool:
    """Whether a call is handed the request, its headers, or its cookies, so that it can tell who the caller is."""
    if set(name_words(use.callee)) & OTHER_PURPOSE:
        return False
    names = "|".join(re.escape(name) for name in {"req", "request", "ctx", "event", *fn.params[:1]} if re.fullmatch(r"[A-Za-z_$][\w$]*", name))
    return re.search(rf"\(\s*(?:{names})\s*(?:\.\s*(?:raw|headers|cookies)\s*)*[,)]", use.text) is not None


def _hands_over(f: JsFile, fn: Func, callee: str, args: str) -> bool:
    """Whether a returned call is given the request itself, so that it can check the caller."""
    given = {a.strip() for a in _split_top(args)}
    return _may_be_a_check(f, callee) and bool(given & ({"req", "request", "ctx", "event"} | set(fn.params[:1])))


def _returns_a_constant(f: JsFile, fn: Func) -> bool:
    """Whether a function does nothing but return a response that does not depend on anything."""
    skel = f.skel[fn.body_start: fn.body_end]
    if not re.match(r"\{\s*return\b", skel) or skel.count("return") > 1 or _HAS_EFFECT.search(skel):
        return False
    return all(re.sub(r"\s+", "", m.group(1)).rpartition(".")[2] in _CONSTANT_CALLS
               for m in re.finditer(r"(?<![\w$.])([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\(", skel))


# A call that only writes down what was done: the entry is not the data that the handler changes.
_AUDIT_ENTRY = re.compile(r"(?i)(?:^|\.)audit(?:_?(?:logs?|logger|trail|events?))?\.\s*(?:record|log|write|create|add|append|emit|track)\w*$|(?:^|\.)(?:record|log|write|emit)_?audit\w*$")


# `ctx.orgId` is what the project puts there: the caller's own tenant, or whatever the client sent.
_TENANT_KEY = re.compile(r"(?<![\w$])(orgId|tenantId)(?![\w$])")
_CONTEXT_OBJECT = re.compile(
    r"(?:(?<![\w$])(?:ctx|context)\s*:|(?<![\w$])(?:ctx|\w{0,40}[cC]ontext)\s*=|[cC]ontext\w{0,40}\s*\(|\bassign\s*\(\s*(?:ctx|context)\s*,)\s*$")
_ADDS_TO_CONTEXT = re.compile(
    r"(?<![\w$])(?:ctx|context)\s*:\s*(?=\{|(?:[\w$]+\s*\.\s*)?(?:merge\w*|assign|extend|defaults\w*)\s*\()|\bassign\s*\(\s*(?:ctx|context)\s*,\s*|"
    r"(?<![\w$.])(?:ctx|context)\s*\[[^\]\n]{1,80}\]\s*=(?!=)\s*")
_EITHER = re.compile(r"\bOR\s*:|\bor\s*\(")
_TESTS_ABSENCE = re.compile(r"!|\b(?:null|undefined)\b|[\w$]\s*\(|<\s*1\b|==\s*0\b")
_GIVEN_BACK = re.compile(r"(?:\breturn|=>\s*\()\s*$")
_ON_CONTEXT = re.compile(r"(?<![\w$.])ctx\s*\.\s*$")
_TYPE = re.compile(r"(?:string|number|null|undefined|unknown|any|[A-Z][\w$.]*(?:<[^<>]{0,200}>)?)(?:\s*\|\s*(?:string|number|null|undefined))*")
_MAX_TENANT_KEYS = 200
_MAX_BEFORE_TENANT = 20_000


def _context_tenants(p: _Project) -> Dict[str, str]:
    """Who chose the tenant that the project puts on its request context, for each key. A single place that takes it from the
    client decides, then a single one that could not be read."""
    found: Dict[str, Set[str]] = {}
    for f in p.files.values():
        for m in list(_TENANT_KEY.finditer(f.skel))[:_MAX_TENANT_KEYS]:
            value = _context_value(f, m) if "client" not in found.get(m.group(1), ()) else ""
            if value and not _NO_VALUE.fullmatch(value) and not _TYPE.fullmatch(value):
                found.setdefault(m.group(1), set()).add(_who_chose(p, f, value, m.start()))
        for m in list(_ADDS_TO_CONTEXT.finditer(f.skel))[:_MAX_TENANT_KEYS]:
            added = f.code[m.end(): _value_end(f.skel, m.end(), len(f.skel))].strip()
            spreads = _object_arg_entries(added)[1] if added.startswith("{") else [added]
            if any(_who_chose(p, f, spread, m.start()) == "client" for spread in spreads):  # `{ ...ctx, ...input }` may hold either key
                for key in ("orgId", "tenantId"):
                    found.setdefault(key, set()).add("")
    return {key: next(who for who in ("client", "", "caller") if who in chosen) for key, chosen in found.items()}


def _context_value(f: JsFile, m: "re.Match[str]") -> str:
    """What is assigned where a tenant key is a property of the request context; "" when it is something else."""
    if _ON_CONTEXT.search(f.skel, max(0, m.start() - 20), m.start()):
        equals = re.compile(r"\s*(?:\?\?)?=(?![=>])\s*").match(f.skel, m.end())
        return f.code[equals.end(): _value_end(f.skel, equals.end(), len(f.skel))].strip() if equals else ""
    colon = re.compile(r"\s*:\s*").match(f.skel, m.end())
    if not re.search(r"[{,]\s*$", f.skel[max(0, m.start() - 200): m.start()]) or not (colon or re.compile(r"\s*[,}]").match(f.skel, m.end())):
        return ""
    opened = next(iter(lexer.openers(f.skel, m.start(), 1)), 0)
    before = f.skel[max(0, opened - 80): opened]
    if f.skel[opened] != "{" or re.search(r"\b(?:type|interface)\s[^;{}]*$", before) or not (_CONTEXT_OBJECT.search(before) or _GIVEN_BACK.search(before) and any(
            fn.body_start <= opened < fn.body_end and "context" in fn.name.lower() for fn in f.funcs.values())):
        return ""
    return f.code[colon.end(): _value_end(f.skel, colon.end(), len(f.skel))].strip() if colon else m.group(1)


def _who_chose(p: _Project, f: JsFile, expr: str, at: int) -> str:
    """Who a value at ``at`` comes from (see ``who_chose``); what the client names is the caller's once their membership is checked."""
    floor = min((k for k in lexer.openers(f.skel, at, 20) if f.skel[k] == "{" and re.search(r"(?:=>|\))\s*$", f.skel[max(0, k - 80): k])), default=0)
    floor = max(floor, at - _MAX_BEFORE_TENANT)
    code, skel = f.code[floor:at], f.skel[floor:at]
    who = who_chose(code, skel, expr, len(skel))
    return "caller" if who == "client" and _is_checked_for_caller(p, code, expr) else who


def _is_checked_for_caller(p: _Project, code: str, expr: str) -> bool:
    """Whether the code before looks up the caller's membership in the tenant that the client names, and refuses without one."""
    body = analyze_body(code, "javascript", id_params=[], identity_vars=[], line_offset=0, config=p.config, request_vars=["input"])
    wanted = re.compile(rf"(?<![\w$.]){re.escape(expr)}(?![\w$])")
    if any(hit.enforced and wanted.search(hit.text) for hit in body.permissions + body.ownership):
        return True
    lookups = [op.text for op in body.data_ops if op.scoped and wanted.search(op.text) and not _EITHER.search(op.text)]
    if any("OrThrow" in text for text in lookups):
        return True
    skel = lexer.skeleton_js(code)
    for start, end, then, then_end in _conditions(code, skel, False) if lookups else ():
        condition = code[start:end]
        if _REJECT.search(code[then:then_end]) and _TESTS_ABSENCE.search(condition):
            # `if (member && member.role !== "admin")` lets in the one who is no member at all.
            tested = [condition, *(_value_of(code, skel, name, start) for name in _tokens(condition)
                                   if not re.search(rf"(?<![\w$.!]){re.escape(name)}\s*&&", condition))]
            if any(text in " ".join(value.split()) for value in tested for text in lookups):
                return True
    return False


class _Builder:
    def __init__(self, p: _Project) -> None:
        self.p = p
        self.config = p.config
        self.out: List[Entrypoint] = []

    def analyze_handler(self, fn: Optional[Func], *, id_params: Sequence[str], identity_vars: Sequence[str] = (),
                        request_vars: Sequence[str] = (), validated_vars: Sequence[str] = (),
                        credential_vars: Optional[Dict[str, str]] = None, assumed_vars: Sequence[str] = (),
                        depth: int = 0) -> Tuple[BodyAnalysis, List[str], bool]:
        """Analyze a handler, the calls it makes one level deep, and the function whose result it returns.
        ``assumed_vars`` are request variables that may hold the caller. Returns (analysis, evidence, has_unresolved_delegation)."""
        if fn is None:
            return BodyAnalysis(), [], True
        f = self.p.files[fn.file]
        req_vars = list(request_vars)
        code = f.code[fn.body_start: fn.body_end]
        tenants = self.p.tenants(code)
        known = [*identity_vars, *(f"ctx.{key}" for key, who in tenants.items() if who == "caller")]
        assumed = [*assumed_vars, *(f"ctx.{key}" for key, who in tenants.items() if not who)]

        def analyze(callers: Sequence[str]) -> BodyAnalysis:
            return analyze_body(
                code, "javascript", id_params=id_params, identity_vars=callers, line_offset=f.line(fn.body_start) - 1, config=self.config,
                request_vars=[x for x in req_vars if x not in callers], validated_vars=validated_vars, credential_vars=credential_vars,
            )

        body = analyze(known)
        if assumed and body.data_ops:
            scoped = {(op.line, op.op, op.text) for op in analyze([*known, *assumed]).data_ops if op.scoped}
            for op in body.data_ops:
                op.scope_unread = not op.scoped and (op.line, op.op, op.text) in scoped
        evidence: List[str] = []
        unresolved = False
        followed = 0
        request_like = set(id_params) | set(req_vars)
        called_at: Dict[int, int] = {}
        body.changes_nothing = _returns_a_constant(f, fn)
        helpers = self.p.credit_guards(f, fn, body)
        returned = _returned_calls(f, fn)
        for factory, args in _curried_returns(f, fn) if depth < _MAX_DELEGATION else ():
            # The handler hands the request to a function that another one makes: read the function that is made.
            target = self.p.resolve_func(f, factory)
            if target is None:
                continue
            made = _made_function(self.p.files[target.file], target)
            if made is None:
                continue
            arg_list = [a.strip() for a in _split_top(args)]
            id_like, ident_like = _map_call_args(made, arg_list, body, request_like)
            given = {"req", "request", "ctx", "event", *fn.params[:1]}
            req_like = [made.params[i] for i, a in enumerate(arg_list) if a in given and i < len(made.params)]
            sub, sub_evidence, sub_unresolved = self.analyze_handler(
                made, id_params=[x for x in id_like if x not in req_like], identity_vars=ident_like, depth=depth + 1)
            evidence += sub_evidence + [f"via {factory}(…) ({target.file}:{target.line})"]
            unresolved = unresolved or sub_unresolved
            for op in sub.data_ops:
                op.file = op.file or target.file
            body.merge(sub)
            returned.discard(factory)
        for name, line, args in body.calls:
            if followed >= 6:
                break
            carried = set(re.findall(r"(?<![\w$.])[A-Za-z_$][\w$]*", args))
            about_caller = bool(IDENTITY_TOKEN.search(args) or carried & body.identity_names)
            if not (about_caller or carried & body.fetched_names or re.search(
                    r"\b(?:req|request|ctx|params|input|body)\b|" + "|".join(map(re.escape, request_like or {"$^"})), args)):
                continue
            if name.split(".")[-1] in ("json", "send", "status", "log", "error", "warn", "info", "push", "set", "get", "map",
                                       "filter", "includes", "parse", "safeParse", "String", "Number", "Date", "end", "next",
                                       "redirect", "render", "toString", "slice", "trim", "split", "replace", "catch", "then"):
                continue
            if _AUDIT_ENTRY.search(name):
                continue
            target = self.p.resolve_func(f, name)
            if target is None and name in returned and _hands_over(f, fn, name, args):
                body.unread_checks.append(Hit(line, f"{name}({args.strip()})"[:120]))
            if target is None or target is fn:
                if name != "fetch" and re.search(r"(?i)service|repo|store|dao|model|db|api|client|handler|controller|manager|query|get|load|find|fetch|update|delete|remove|create", name):
                    unresolved = True
                continue
            followed += 1
            g = self.p.files[target.file]
            arg_list = [a.strip() for a in _split_top(args)]
            id_like, ident_like = _map_call_args(target, arg_list, body, request_like)
            if name in returned and depth < _MAX_DELEGATION:
                sub, sub_evidence, sub_unresolved = self.analyze_handler(target, id_params=id_like, identity_vars=ident_like, depth=depth + 1)
                evidence += sub_evidence
                unresolved = unresolved or sub_unresolved
            else:
                sub = analyze_body(
                    g.code[target.body_start: target.body_end], "javascript", id_params=id_like, identity_vars=ident_like,
                    line_offset=g.line(target.body_start) - 1, config=self.config, helper=True, result_unread=_answer_is_unused(f, fn, name, line),
                )
                helpers.append((line, sub))
            if sub.data_ops or sub.permissions or sub.ownership or sub.roles or sub.authn or sub.unread_checks:
                evidence.append(f"via {target.name} ({target.file}:{target.line})")
                for op in sub.data_ops:
                    op.file = op.file or target.file
                    called_at[id(op)] = line
                body.merge(sub)
        for op in body.data_ops:
            op.file = op.file or fn.file
        covered = any(hit.enforced and not hit.early for hit in body.ownership + [hit for hit in body.permissions if hit.resource_level])
        for line, sub in helpers:
            # Leaving a helper early guards what the helper does, not what the handler writes after it.
            later = [op for op in body.data_ops if op.op in ("create", "update", "delete", "raw")
                     and called_at.get(id(op), op.line if op.file == fn.file else -1) > line]
            gates = [hit for hit in sub.roles + sub.permissions if hit.early]
            if later and (gates or any(hit.early for hit in sub.ownership)):
                for hit in gates:
                    hit.enforced = False
                for op in later:
                    op.unguarded_mutation = op.unguarded_mutation or not covered
        return body, evidence, unresolved

    def make(self, *, kind: str, method: str, path: str, framework: str, file: str, line: int, end_line: int,
             handler: Optional[str], mws: Sequence[Mw], body: BodyAnalysis, via: List[str], unresolved_calls: bool,
             chain_resolved: bool, id_params: Sequence[str], extra_authn: Tuple[str, List[str]] = ("none", []),
             force_authn: Optional[Tuple[str, List[str]]] = None, ident: Optional[str] = None, extra_authz: str = "none",
             extra_authz_ev: Sequence[str] = (), handler_resolved: bool = True) -> Entrypoint:
        f = self.p.files.get(file)
        for op in body.data_ops:
            op.file = None if op.file == file else op.file
        mw_authn, mw_authz, mw_ev, unresolved_mw = self.p.classify_mw(f, mws) if f else ("none", "none", [], [])
        authn_ev = list(mw_ev)
        authn = mw_authn
        if extra_authn[0] == "enforced" and authn == "none":
            authn = "enforced"
        authn_ev += extra_authn[1]
        if authn in ("none", "public") and body.authn:
            authn = "enforced"
            authn_ev.append(f"line {body.authn[0].line}: `{body.authn[0].text[:70]}`")
        if authn == "none" and (not chain_resolved or unresolved_mw or not handler_resolved or extra_authn[0] == "unknown" or body.unread_checks):
            authn = "unknown"
            authn_ev += [f"line {hit.line}: `{hit.text[:70]}` is not defined in the scanned files" for hit in body.unread_checks[:3]]
            if unresolved_mw:
                authn_ev.append("unresolved middleware: " + ", ".join(unresolved_mw[:3]))
            if not chain_resolved:
                authn_ev.append("router mount not resolved; authentication may be applied elsewhere")
            if not handler_resolved:
                authn_ev.append("the handler could not be resolved")
        if force_authn:
            authn, authn_ev = force_authn[0], force_authn[1] + authn_ev
        rank = {"none": 0, "role": 1, "permission": 2}
        base_authz = mw_authz if rank.get(mw_authz, 0) >= rank.get(extra_authz, 0) else extra_authz
        authz, authz_ev = summarize_authz(body, base_authz)
        authz_ev = [e for e in mw_ev if "check" in e] + list(extra_authz_ev) + authz_ev + via
        if authz == "none" and unresolved_calls and not body.data_ops:
            authz = "unknown"
            authz_ev.append("data access is delegated to code that could not be resolved")
        tags = path_tags(path, method if method != "MUTATION" else "POST", self.config)
        if body.changes_nothing and "state-changing" in tags:
            tags.remove("state-changing")
        if any(op.op in ("create", "update", "delete") for op in body.data_ops) and "state-changing" not in tags:
            tags.append("state-changing")
        if body.exec_from_input:
            tags.append("input-reaches-execution")
        if (authn == "enforced" and mw_authn == "none" and body.checks_credentials and body.credentials
                and not body.identity_refs and not body.identity_names):
            # Only a secret from the server's configuration lets the caller in (`Bearer $CRON_SECRET`): the caller is
            # a service holding that secret, not a signed-in user, so there is no user role to check.
            tags.append("service-credential")
        sensitive = any(op.model and SENSITIVE.search(op.model) for op in body.data_ops) or bool(SENSITIVE.search(path))
        if sensitive and body.data_ops:
            tags.append("sensitive")
        if method in ("ANY",) and any(op.op in ("create", "update", "delete") for op in body.data_ops):
            if "state-changing" not in tags:
                tags.append("state-changing")
        ep_id = ident or f"{method} {path}"
        return Entrypoint(
            id=ep_id,
            kind=kind,
            method=method,
            path=path,
            framework=framework,
            file=file,
            line=line,
            end_line=end_line,
            handler=handler,
            middleware=[m.name for m in mws],
            authn=authn,
            authn_evidence=_dedupe(authn_ev),
            authz=authz,
            authz_evidence=_dedupe(authz_ev),
            id_params=list(id_params),
            data_ops=body.data_ops,
            tags=sorted(set(tags)),
            capabilities=sorted(body.capabilities),
            approval=body.approval,
            credentials=[h.text for h in body.credentials],
        )


def _dedupe(items: Sequence[str]) -> List[str]:
    seen, out = set(), []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


def _route_params(path: str) -> List[str]:
    return re.findall(r"[:{]([A-Za-z_$][\w$]*)\??\}?", path)


def _framework_of(f: JsFile) -> str:
    code = f.code
    if re.search(r"['\"]fastify['\"]|\bfastify\s*\.", code):
        return "fastify"
    if re.search(r"['\"]hono['\"]|new\s+Hono", code):
        return "hono"
    if re.search(r"['\"](?:koa|@koa/router|koa-router)['\"]|new\s+Koa", code):
        return "koa"
    return "express"


_MAX_MOUNTS = 64  # ways to reach one router that are assessed
_ROUTE_LIKE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$.]*)\s*\.\s*(?:get|post|put|patch|delete|all)\s*" + _GENERICS + r"\((?=\s*['\"`][^'\"`]{0,300}['\"`]\s*,)")
_CLIENTS = re.compile(r"(?i)^(?:\$|jquery|axios|https?|rest|msw|nock|mock\w*|superagent|agent|request|ky|got|cy|fetch\w*)$|client$|(?:^|\.)http\w*$")
_REQUEST_PARAMS = {"req", "request", "_req", "ctx", "c", "context", "event"}


def _unextracted_routes(p: _Project, f: JsFile) -> List[int]:
    """Lines of calls that look like route registrations on something that is not known to be a router."""
    out: List[int] = []
    for m, open_idx, close in lexer.iter_calls(f.skel, _ROUTE_LIKE):
        receiver = m.group(1)
        if f.router(receiver, m.start()) or _CLIENTS.search(receiver):
            continue
        spans = lexer.split_args(f.skel, open_idx, close)
        path = lexer.string_literal(f.code, *spans[0]) if len(spans) > 1 else None
        if path is None or not path.startswith("/") or not _is_function_arg(f, spans[-1]):
            continue
        fn = _inline_func(f, spans[-1], "")
        if fn and fn.params and fn.params[0] in _REQUEST_PARAMS:
            out.append(f.line(m.start()))
    return out


def _import_routers(p: _Project) -> List[Tuple[Tuple[str, str], Mount]]:
    """Routers that a file imports and registers routes on: a mount on the router where it was made."""
    out: List[Tuple[Tuple[str, str], Mount]] = []
    for path, f in p.files.items():
        for m in _RECEIVER.finditer(f.skel):
            name = m.group(1)
            if name not in f.imports or name in f.routers or not f.imports[name][0]:
                continue
            called = _CHAINED_CALL.match(f.skel, m.end())
            if not called or called.group(1) not in _ROUTER_VERBS:
                continue
            g = p.files.get(f.imports[name][0] or "")
            target = p._router_export(g, f.imports[name][1], strict=True) if g else (None, None)
            if target[0] and target[1] and target[0] != path:
                f.routers[name] = False
                # The importing module runs after the one that made the router and set it up.
                out.append(((target[0], target[1]), Mount(target[1], "", [], (path, name), float("inf"), 1, name, shared=True)))
    return out


def _express_family(p: _Project, b: _Builder) -> None:
    per_file: Dict[str, _Registrations] = {}
    imported = _import_routers(p)
    for path, f in p.files.items():
        with guard(p.errors, path, "route extraction"):
            missed = _unextracted_routes(p, f)
            p.unextracted += [f"{path}:{line}" for line in missed]
            if f.routers:
                per_file[path] = _Registrations(p, f)
    for (path, _), mount in imported:
        if path in per_file:
            per_file[path].mounts.append(mount)

    mounted = {(mt.target[0], mt.target[1]) for regs in per_file.values() for mt in regs.mounts if mt.target[0] and mt.target[1]}
    emitted: Set[Tuple[str, str, str]] = set()
    visits: Dict[Tuple[str, str], Set[Tuple[str, Tuple[Tuple[str, str, str], ...]]]] = {}

    def uses_of(file: str, obj: str, depth: int = 0) -> List[UseMw]:
        """Middleware of a router, including what functions that were given the router add to it."""
        regs = per_file[file]
        out = [u for u in regs.uses if u.obj == obj]
        for mt in regs.mounts:
            if mt.obj == obj and mt.shared and mt.target[0] in per_file and depth < 4 and mt.offset != float("inf"):
                out += [UseMw(obj, u.mw, mt.offset, u.branches and [(-1, -1)]) for u in uses_of(mt.target[0], mt.target[1] or "", depth + 1)]
        return sorted(out, key=lambda u: u.offset)

    def hooks_of(file: str, obj: str, depth: int = 0) -> List[Mw]:
        """Hooks of a router, including those that a plugin made with fastify-plugin adds to it."""
        regs = per_file[file]
        out = [h.mw for h in regs.hooks if h.obj == obj]
        for mt in regs.mounts:
            if mt.obj == obj and mt.shared and mt.target[0] in per_file and depth < 4 and mt.offset != float("inf"):
                condition = "registered on a condition" if regs.inside(int(mt.offset)) else ""
                out += [replace(mw, condition=condition or mw.condition) for mw in hooks_of(mt.target[0], mt.target[1] or "", depth + 1)]
        return out

    def placed(mw: Mw, base: str, condition: str = "") -> Mw:
        prefix = _join(base, mw.prefix) if mw.prefix else base
        return replace(mw, prefix=prefix, condition=condition or mw.condition, shared=True)

    def walk(file: str, obj: str, base: str, inherited: List[Mw], resolved: bool, depth: int, stack: Set[Tuple[str, str]]) -> None:
        if depth > 8 or (file, obj) in stack or file not in per_file:
            return
        # A router reached again with the same prefix and middleware has nothing new in it.
        seen = visits.setdefault((file, obj), set())
        context = (base, tuple((mw.prefix, mw.name, mw.condition) for mw in inherited))
        if context in seen:
            return
        if len(seen) >= _MAX_MOUNTS:
            note = f"{file}: `{obj}` is mounted in more than {_MAX_MOUNTS} ways; the rest were not assessed."
            if note not in p.notes:
                p.notes.append(note)
            return
        seen.add(context)
        stack = stack | {(file, obj)}
        regs = per_file[file]
        f = p.files[file]
        own = f.prefixes.get(obj, "")
        base = _join(base, own) if own else base
        my_uses = uses_of(file, obj)
        my_hooks = [placed(mw, base) for mw in hooks_of(file, obj)]
        events: List[Tuple[float, object]] = [(r.offset, r) for r in regs.routes if r.obj == obj]
        events += [(mt.offset, mt) for mt in regs.mounts if mt.obj == obj]
        events.sort(key=lambda e: e[0])

        def active(offset: float) -> List[Mw]:
            out = list(inherited) + my_hooks
            for u in my_uses:
                if u.offset < offset:
                    conditional = any(not a <= offset < z for a, z in u.branches)
                    out.append(placed(u.mw, base, "registered on a condition" if conditional else ""))
            return out

        for offset, item in events:
            if isinstance(item, Route):
                full = _join(base, item.path)
                applicable: List[Mw] = []
                for mw in active(offset):
                    runs = _applies(mw, full) if mw.method in ("", item.method) else False
                    checks = p.checks_path(p.files.get(mw.file, f), mw, full, regs.framework == "express") if runs is not False else False
                    if checks is not False:
                        applicable.append(mw if runs and checks else replace(mw, condition=mw.condition or "runs for some paths only"))
                applicable += item.middleware
                later = [u for u in my_uses if u.offset > offset and _applies(placed(u.mw, base), full) and u.mw.method in ("", item.method)]
                key = (item.method, full, item.file + str(item.line))
                if key in emitted:
                    continue
                emitted.add(key)
                params = _route_params(full)
                body, via, unresolved = b.analyze_handler(item.handler, id_params=params)
                ep = b.make(
                    kind="http", method=item.method, path=full, framework=regs.framework, file=item.file, line=item.line,
                    end_line=max(item.end_line, item.handler.end_line if item.handler and item.handler.file == item.file else item.end_line),
                    handler=item.handler_name, mws=applicable, body=body, via=via, unresolved_calls=unresolved,
                    chain_resolved=resolved, id_params=params, handler_resolved=item.handler is not None,
                )
                if ep.authn == "none" and later:
                    if p.classify_mw(f, [u.mw for u in later])[0] == "enforced":
                        ep.authn_evidence.append(
                            f"registered before {obj}.use({later[0].mw.name}) at {later[0].mw.file}:{later[0].mw.line}"
                        )
                b.out.append(ep)
            elif isinstance(item, Mount) and item.target[0] and item.target[1]:
                child_base = _join(base, item.prefix) if item.prefix else base
                chain = active(offset) + [replace(m, prefix=child_base, path=None, shared=True) for m in item.middleware]
                walk(item.target[0], item.target[1], child_base, chain, resolved, depth + 1, stack)

    for path, f in sorted(p.files.items()):
        for obj, is_root in f.routers.items():
            if (path, obj) in mounted:
                continue
            with guard(p.errors, path, "route extraction"):
                walk(path, obj, "", [], is_root, 0, set())
    if p.unextracted:
        p.notes.append(f"{len(p.unextracted)} route-like calls were not extracted, because their path or what they are called on is not known "
                       f"(first: {p.unextracted[0]}).")


# ---------------------------------------------------------------------------
# NestJS
# ---------------------------------------------------------------------------


_MODIFIER = re.compile(r"(?<![\w$.@])(?:export\s{1,8}default|export|abstract|public|private|protected|static|async|readonly|override)$")
_DECORATOR = re.compile(r"@([A-Za-z_$][\w$.]*)\s*$")
_MAX_DECORATOR_CHARS = 200


def _decorators_before(f: JsFile, pos: int) -> List[Tuple[str, str]]:
    """Decorators (name, args) stacked immediately before ``pos``."""
    out: List[Tuple[str, str]] = []
    skel = f.skel
    k = pos
    while True:
        while k > 0 and skel[k - 1].isspace():
            k -= 1
        modifier = _MODIFIER.search(skel, max(0, k - 30), k)
        if modifier:
            k = modifier.start()
            continue
        if k > 0 and skel[k - 1] == ")":
            open_idx = lexer.find_opening(skel, k - 1)
            m = _DECORATOR.search(skel, max(0, open_idx - _MAX_DECORATOR_CHARS), open_idx) if open_idx >= 0 else None
            if not m:
                break
            out.append((m.group(1), f.code[open_idx + 1: k - 1]))
        else:
            m = _DECORATOR.search(skel, max(0, k - _MAX_DECORATOR_CHARS), k)
            if not m:
                break
            out.append((m.group(1), ""))
        k = m.start()
    return list(reversed(out))


_NEST_MARKERS = ("package.json", "nest-cli.json", "tsconfig.app.json", "src/main.ts", "main.ts")
_WORKSPACES = {"apps", "libs", "packages", "services", "projects", "modules"}
_GLOBAL_GUARD = re.compile(r"useGlobalGuards\s*\(|\bprovide\s*:\s*APP_GUARD\b")


@dataclass
class _GlobalGuard:
    mw: Mw
    root: str
    library: bool  # defined outside an application, which may or may not import it


def _nest_root(p: _Project, path: str) -> str:
    """Directory of the application or library that a file belongs to."""
    parts = path.split("/")[:-1]
    for i in range(len(parts), 0, -1):
        top = "/".join(parts[:i])
        if any(p.fs.exists(f"{top}/{marker}") for marker in _NEST_MARKERS) or (i >= 2 and parts[i - 2] in _WORKSPACES):
            return top
    return ""


def _global_guards(p: _Project) -> List[_GlobalGuard]:
    out: List[_GlobalGuard] = []
    for path, f in p.files.items():
        for m in _GLOBAL_GUARD.finditer(f.code):
            if m.group().endswith("("):
                close = lexer.find_matching(f.skel, m.end() - 1)
                text = f.code[m.end(): close] if close > 0 else ""
            else:
                text = f.code[m.end(): _value_end_of_object(f.skel, m.end())]
            root = _nest_root(p, path)
            library = root != "" and not re.search(r"(?:^|/)apps/[^/]+$", root) and not any(
                p.fs.exists(f"{root}/{marker}") for marker in ("src/main.ts", "main.ts"))
            names = [a or c for a, c in re.findall(r"new\s+([A-Za-z_$][\w$.]*)|\buse(?:Class|Existing|Factory|Value)\s*:\s*(?!(?:new|async|function)\b)([A-Za-z_$][\w$.]*)(?![\w$.]|\s*=>)", text)]
            names = names or re.findall(r"[A-Za-z_$][\w$]*Guard\b", text)
            out += [_GlobalGuard(Mw("", name, path, f.line(m.start())), root, library) for name in names]
    return out


@dataclass
class _NestTarget:
    """What ``forRoutes`` or ``exclude`` names: a controller class, or a path and perhaps a method."""

    klass: str = ""
    path: str = ""
    method: str = ""

    def covers(self, klass: str, method: str, path: str, exactly: bool = False) -> bool:
        if self.klass:
            return self.klass == klass
        wanted = re.sub(r"\{\*\w*\}|\(\.\*\)|\*\w*", "*", self.path)
        same = exactly and "*" not in wanted and wanted.count("/") != path.strip("/").count("/")
        return self.method in ("", method) and not same and bool(_applies(Mw(wanted, "", "", 0), path))


@dataclass
class _NestMiddleware:
    mw: Mw
    root: str
    targets: Optional[List[_NestTarget]]  # None: could not be read
    excluded: Optional[List[_NestTarget]]


_APPLIES_MIDDLEWARE = re.compile(r"\.\s*apply\s*\(")
_CHAINED = re.compile(r"\s*\.\s*(exclude|forRoutes)\s*\(")


def _nest_targets(p: _Project, f: JsFile, open_idx: int, close: int) -> Optional[List[_NestTarget]]:
    out: List[_NestTarget] = []
    for span in lexer.split_args(f.skel, open_idx, close):
        text = _arg_text(f, span).strip()
        if re.fullmatch(r"[A-Z][\w$]*", text) and _const_span(f, text) is None:
            out.append(_NestTarget(klass=f.imports.get(text, (None, text))[1] if f.imports.get(text, ("", "*"))[1] not in ("*", "default") else text))
            continue
        options = _object_spans(f, span)
        path = _text_of(p, f, options["path"]) if "path" in options else None if options else _text_of(p, f, span)
        if path is None:
            return None
        method = re.search(r"\.\s*(\w+)\s*$", f.code[slice(*options["method"])]) if "method" in options else None
        out.append(_NestTarget(path=path.strip("/"), method="" if method is None or method.group(1) == "ALL" else method.group(1)))
    return out


def _nest_middleware(p: _Project) -> List[_NestMiddleware]:
    """What modules apply with ``consumer.apply(A, B).exclude(...).forRoutes(...)``."""
    out: List[_NestMiddleware] = []
    for path, f in p.files.items():
        if "MiddlewareConsumer" not in f.code:
            continue
        with guard(p.errors, path, "NestJS extraction"):
            for _, open_idx, close in lexer.iter_calls(f.skel, _APPLIES_MIDDLEWARE):
                targets: Optional[List[_NestTarget]] = []
                excluded: Optional[List[_NestTarget]] = []
                call, end = _CHAINED.match(f.skel, close + 1), close
                while call and end > 0:
                    end = lexer.find_matching(f.skel, call.end() - 1)
                    found = _nest_targets(p, f, call.end() - 1, end) if end > 0 else None
                    if call.group(1) == "exclude":
                        excluded = None if excluded is None or found is None else excluded + found
                    else:
                        targets = found
                    call = _CHAINED.match(f.skel, end + 1)
                for span in lexer.split_args(f.skel, open_idx, close):
                    mw = Mw("", re.sub(r"\s+", " ", _arg_text(f, span)).strip()[:120], path, f.line(span[0]), shared=True)
                    out.append(_NestMiddleware(mw, _nest_root(p, path), targets, excluded))
    return out


def _consumed(middleware: Sequence[_NestMiddleware], klass: str, method: str, path: str) -> Iterator[Mw]:
    """The middleware that a module applies to a handler."""
    for item in middleware:
        if item.excluded is not None and any(t.covers(klass, method, path, exactly=True) for t in item.excluded):
            continue
        if item.targets is None or item.excluded is None:
            yield replace(item.mw, condition="runs for some routes only")
        elif any(t.covers(klass, method, path) for t in item.targets):
            yield item.mw


def _value_end_of_object(skel: str, start: int) -> int:
    """End of the object literal that ``start`` is in."""
    k = start
    while k < len(skel) and skel[k] != "}":
        close = lexer.find_matching(skel, k) if skel[k] in "([{" else -1
        k = close + 1 if close > 0 else k + 1
    return k


def _composed_routes(p: _Project) -> Set[str]:
    """Names of the decorators that declare a route without being Nest's own: those that apply one to what they decorate."""
    names = {"RequestMapping"}
    for path, f in p.files.items():
        if "applyDecorators" not in f.code:
            continue
        with guard(p.errors, path, "NestJS extraction"):
            routes = [m.start() for m in _NEST_ROUTE_CALL.finditer(f.skel)]
            calls = []
            for m in _APPLY_DECORATORS.finditer(f.skel):
                close = lexer.find_matching(f.skel, m.end() - 1)
                if bisect_left(routes, m.end()) < bisect_left(routes, close):
                    calls.append(m.start())
            names.update(name for name, fn in f.funcs.items() if bisect_left(calls, fn.start) < bisect_left(calls, fn.body_end))
    return names


def _nest(p: _Project, b: _Builder) -> None:
    guards = _global_guards(p)
    composed = _composed_routes(p)
    middleware = _nest_middleware(p)
    for path, f in p.files.items():
        if "@Controller" in f.code:
            with guard(p.errors, path, "NestJS extraction"):
                root = _nest_root(p, path)
                applied = [replace(g.mw, shared=True, condition="" if g.root == root else "a global guard of another package")
                           for g in guards if g.root == root or g.library]
                _nest_file(p, b, path, f, applied, composed, [m for m in middleware if m.root == root])
    if p.unread_handlers:
        p.notes.append(f"{len(p.unread_handlers)} NestJS handlers could not be read (first: {p.unread_handlers[0]}).")


_NEST_HANDLER = re.compile(
    r"\s*(?:(?:public|private|protected|static|async|readonly|override)\s+){0,5}(?:\*\s*)?([A-Za-z_$][\w$]*|['\"][^'\"\n]*['\"])\s*" + _GENERICS
    + r"(?:=\s*(?:async\s*)?)?\(")


def _after_decorators(skel: str, pos: int) -> int:
    """Offset just past the decorators that start at ``pos``."""
    while True:
        m = re.compile(r"\s*@[\w$.]+[ \t]*").match(skel, pos)
        if not m:
            return pos
        close = lexer.find_matching(skel, m.end()) if skel[m.end(): m.end() + 1] == "(" else -1
        pos = close + 1 if close > 0 else m.end()


def _nest_paths(p: _Project, f: JsFile, open_idx: int, close: int) -> List[str]:
    """The paths of ``@Get('a')``, ``@Get(['a', 'b'])``, or ``@Controller({ path: 'a' })``."""
    spans = lexer.split_args(f.skel, open_idx, close)
    span = spans[0] if spans else None
    if span and f.skel[span[0]] == "{":
        key = re.compile(r"(?<![\w$.])path\s*:\s*").search(f.skel, span[0], span[1])
        span = (key.end(), _value_end(f.skel, key.end(), span[1])) if key else None
    paths = _paths(p, f, span) if span else None
    if span and not paths:
        return ["(dynamic)"]
    return [path.text if path.sure else _join(path.text, "(dynamic)") for path in paths or [_Path("")]]


# A guard that asks the Reflector what a handler declares, and lets the caller through when that is nothing.
_READS_METADATA = re.compile(r"\breflector\s*\.\s*get\w*\s*(?:<[^()]{0,200}>\s*)?\(\s*(['\"]?)([\w$.-]+)\1")
_NOTHING_DECLARED = re.compile(
    r"\bif\s*\(\s*(?:!\s*[\w$.]+|[\w$.?]+\s*===?\s*(?:undefined|null)|!?\s*[\w$.?]+\s*\.\s*length(?:\s*===?\s*0)?)[^{};]{0,200}\)\s*\{?\s*return\s+true\b|\breturn\s*!\s*[\w$.]+\s*\|\|")
_DECLARING_GUARD = re.compile(r"(?i)^(?:roles?|permissions?|scopes?|acl|abilit(?:y|ies)|polic(?:y|ies))Guard$")
_DECLARES = re.compile(r"(?i)^(?:has|require[sd]?)?_?(?:roles?|permissions?|scopes?)|permission|polic|ability|^acl$")


def _wanted_metadata(p: _Project, f: JsFile, guard_name: str) -> Optional[Set[str]]:
    """The keys of the metadata without which a guard lets everyone through; None when it needs none."""
    fn = p._guard_method(f, guard_name)
    if fn is None:
        return set() if _DECLARING_GUARD.match(guard_name) else None
    g = p.files[fn.file]
    if not _NOTHING_DECLARED.search(g.skel, fn.body_start, fn.body_end):
        return None
    keys = {m.group(2) for m in _READS_METADATA.finditer(g.code, fn.body_start, fn.body_end)}
    for key in sorted(keys):
        found = p.imported(g, key) or (g, key)
        value = _const_span(*found)
        text = lexer.string_literal(found[0].code, *value) if value else None
        keys |= {text} if text else set()
    return keys or None


def _decorator_parts(p: _Project, f: JsFile, name: str, args: str, depth: int = 0) -> List[Tuple[str, str]]:
    """A decorator and those that its definition applies. An argument that it only passes on counts when it was given one."""
    parts = [(name, args)]
    found = p.imported(f, name) or (f, name)
    fn = found[0].funcs.get(found[1])
    if fn is None or depth > 2:
        return parts
    g = p.files[fn.file]
    for m, open_idx, close in lexer.iter_calls(g.skel[: fn.body_end], _PLAIN_CALL, fn.body_start):
        inner = g.code[open_idx + 1: close]
        if m.group(1) == "applyDecorators":
            continue
        if not args.strip() and fn.params and re.search(r"(?<![\w$])(?:" + "|".join(re.escape(name) for name in fn.params) + r")(?![\w$])", inner):
            continue
        parts += _decorator_parts(p, g, m.group(1), inner, depth + 1) if m.group(1) != name else []
    return parts


def _declares(p: _Project, f: JsFile, parts: Sequence[Tuple[str, str]], wanted: Set[str]) -> bool:
    """Whether the decorators of a handler, or of its class, set the metadata that a guard looks for."""
    for name, args in parts:
        key = _split_top(args)[0].strip().strip("'\"`") if name == "SetMetadata" and args.strip() else name
        if key in wanted or not wanted and _DECLARES.search(key):
            return True
        if name != "SetMetadata" and (_DECLARES.search(name) or name == "Auth" and args.strip()) and p.imported(f, name) is None and name not in f.funcs:
            return True  # from a package
    return False


_NEST_CLASS = re.compile(r"\bclass\b[^{;@]{0,500}\{")


def _nest_file(p: _Project, b: _Builder, path: str, f: JsFile, global_guards: Sequence[Mw], composed: Set[str],
               middleware: Sequence[_NestMiddleware]) -> None:
    for cm in re.finditer(r"@Controller\s*\(", f.skel):
        close = lexer.find_matching(f.skel, cm.end() - 1)
        klass = _NEST_CLASS.search(f.skel, close) if close > 0 else None
        body_open = klass.end() - 1 if klass else -1
        body_close = lexer.find_matching(f.skel, body_open) if klass else -1
        if klass is None or body_close < 0:
            following = f.skel.find("@Controller", cm.end())
            p.unread_handlers += [f"{path}:{f.line(m.start())}" for m in _NEST_HTTP.finditer(f.skel, cm.end(), following if following > 0 else len(f.skel))]
            continue
        prefixes = _nest_paths(p, f, cm.end() - 1, close)
        class_decos = _decorators_before(f, klass.start())
        members = _class_member_offsets(f.skel, body_open, body_close)
        p.unread_handlers += [f"{path}:{f.line(m.start())}" for m in _DECORATOR_CALL.finditer(f.skel, body_open, body_close)
                              if m.group(1) in composed and m.start() in members and f.skel[max(body_open, m.start() - _MAX_DECORATOR_CHARS): m.start()].rstrip()[-1:] not in ("(", ",")]
        for hm in _NEST_HTTP.finditer(f.skel, body_open, body_close):
            if hm.start() not in members:
                continue
            method = "GET" if hm.group(1) == "Sse" else hm.group(1).upper()
            o = hm.end() - 1
            c = lexer.find_matching(f.skel, o)
            sig = _NEST_HANDLER.match(f.skel, _after_decorators(f.skel, c + 1)) if c > 0 else None
            fn = _function_at(f, sig.end() - 1, f.code[sig.start(1): sig.end(1)].strip("'\"")) if sig else None
            if sig is None or fn is None:
                p.unread_handlers.append(f"{path}:{f.line(hm.start())}")
                continue
            decos = class_decos + _decorators_before(f, sig.start())
            names: List[str] = []
            public = False
            for name, args in decos:
                if name in ("UseGuards",):
                    names.extend(a.strip() for a in _split_top(args) if a.strip())
                elif name in ("Public", "AllowAnonymous", "SkipAuth", "IsPublic") or (name == "SetMetadata" and re.search(r"(?i)public", args)):
                    public = True
                elif name in ("Roles", "HasRoles", "Role"):
                    names.append(f"Roles({args})")
                elif re.search(r"(?i)permission|polic|ability|scopes|authorize|CheckPolicies|^Acl$", name):
                    names.append(f"RequirePermission({args})" if name.lower() == "acl" else f"{name}({args})")
                elif name == "Auth" or re.search(
                        r"(?i)^(?:Auth|Authenticated|Protected|ApiKeyAuth|RequireAuth(?:entication)?|UserAuth(?:entication)?|LoginRequired|AuthRequired|UseAuth)$",
                        name):
                    names.append(name)
                    if re.search(r"(?i)\b(?:permissions?|scopes?|policies|abilities)\s*:", args):
                        names.append(f"RequirePermission({args})")
                    elif re.search(r"(?i)\badmin\s*:\s*true\b|\broles?\s*:", args):
                        names.append(f"Roles({args})")
            raw_params = f.code[fn.start + 1: lexer.find_matching(f.skel, fn.start)]
            id_params, identity, req_vars, validated = [], [], [], []
            for pm in re.finditer(r"@(\w+)\s*\(\s*(?:['\"](\w+)['\"])?[^)]*\)\s*([A-Za-z_$][\w$]*)\s*(?::\s*([\w$<>\[\]|]+))?", raw_params):
                deco, key, var, typ = pm.groups()
                if deco == "Param":
                    id_params.append(var)
                elif deco in ("Query", "Headers"):
                    req_vars.append(var)
                elif deco == "Body":
                    if typ and typ not in ("any", "object", "Record") and not typ.startswith("Record"):
                        validated.append(var)
                    else:
                        req_vars.append(var)
                elif re.search(r"(?i)user|auth|principal|session|identity|actor", deco):
                    identity.append(var)
            mws = list(global_guards) + [Mw("", n, path, fn.line) for n in names]
            parts = [part for name, args in decos for part in _decorator_parts(p, f, name, args)]
            for i, mw in enumerate(mws):
                wanted = _wanted_metadata(p, p.files.get(mw.file, f), mw.name)
                if wanted is not None and not _declares(p, f, parts, wanted):
                    mws[i] = replace(mw, undeclared=True)
            body, via, unresolved = b.analyze_handler(fn, id_params=id_params, identity_vars=identity,
                                                      request_vars=req_vars, validated_vars=validated)
            class_name = re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)").match(f.skel, klass.start())
            for prefix in prefixes:
                for subpath in _nest_paths(p, f, o, c):
                    route = re.sub(r"/+$", "", _join(prefix, subpath)) or "/"
                    b.out.append(b.make(
                        kind="http", method=method, path=route, framework="nestjs", file=path, line=f.line(hm.start()), end_line=fn.end_line, handler=fn.name,
                        mws=[*_consumed(middleware, class_name.group(1) if class_name else "", method, route), *mws], body=body, via=via, unresolved_calls=unresolved,
                        chain_resolved=True, id_params=id_params, force_authn=("public", ["@Public() decorator"]) if public else None,
                    ))


# ---------------------------------------------------------------------------
# Next.js
# ---------------------------------------------------------------------------


def _next_path(segment_path: str) -> str:
    parts = []
    for seg in segment_path.split("/"):
        if not seg or (seg.startswith("(") and seg.endswith(")")) or seg.startswith("@"):
            continue
        m = re.fullmatch(r"\[\[?\.\.\.(\w+)\]?\]", seg)
        if m:
            parts.append(f":{m.group(1)}*")
            continue
        m = re.fullmatch(r"\[(\w+)\]", seg)
        if m:
            parts.append(f":{m.group(1)}")
            continue
        parts.append(seg)
    return "/" + "/".join(parts)


def _next_roots(path: str) -> List[str]:
    """Directories that may be the Next.js app that serves ``path`` ("" or "apps/web/"), outermost first. A folder called
    ``app`` can also be a package, or a part of a URL."""
    return [re.sub(r"(?:^|(?<=/))src/$", "", path[: m.start()]) for m in re.finditer(r"(?:(?<=/)|^)(?:app|pages)/", path)]


_MAX_WILDCARDS = 4
_MATCHER_TOKEN = re.compile(
    r"(?P<param>/?:[A-Za-z_]\w*)(?P<mod>[*+?]?)|(?P<any>\(\.[*+]\))|\((?:\?:)?(?P<alt>[\w/-]+(?:\|[\w/-]+)*)\)|(?P<text>(?:[\w\-~%@]|/(?!:)|\\?\.)+)")


def _matcher_covers(pattern: str, path: str) -> Optional[bool]:
    """Whether a Next.js (or Clerk) matcher covers ``path``; None when it uses more than their documented syntax.

    The pattern belongs to the scanned code, so it is translated instead of compiled: a foreign regular expression can
    take forever.
    """
    negative = re.fullmatch(r"/\(\(\?!(.*)\)\.[*+]\)", pattern)
    if negative:
        hits = [_lookahead_hit(alt, path[1:]) for alt in _alternatives(negative.group(1))]
        if any(hits):
            return False
        return None if None in hits else True
    out, wildcards, pos = [], 0, 0
    for m in _MATCHER_TOKEN.finditer(pattern):
        if m.start() != pos:
            return None
        pos = m.end()
        if m.group("param"):
            slash = "/" if m.group("param").startswith("/") else ""
            out.append({"*": f"(?:{slash}.*)?", "+": f"{slash}.+", "?": f"(?:{slash}[^/]+)?", "": f"{slash}[^/]+"}[m.group("mod")])
            wildcards += m.group("mod") in ("*", "+")
        elif m.group("any"):
            out.append(".*")
            wildcards += 1
        elif m.group("alt"):
            out.append("(?:" + "|".join(re.escape(a) for a in m.group("alt").split("|")) + ")")
        else:
            out.append(re.escape(m.group("text").replace("\\.", ".")))
    if pos != len(pattern) or wildcards > _MAX_WILDCARDS:
        return None
    return re.fullmatch("".join(out), path) is not None


def _alternatives(text: str) -> List[str]:
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "|" and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    return parts + [text[start:]]


def _lookahead_hit(alternative: str, rest: str) -> Optional[bool]:
    """Whether one alternative of ``(?!a|b)`` excludes ``rest``, the path without its leading slash."""
    if re.match(r"(?:\.[*+]|\[\^[^\]]*\][*+]?)+\\\.", alternative):  # "anything with a file extension"
        return "." in rest and (True if alternative == ".*\\..*" else None)
    literal = re.sub(r"(?:\.\*|\$|\(\?:/\|\$\))$", "", alternative)
    literal = re.sub(r"\\([./-])", r"\1", literal)
    if re.search(r"[\\\[\](){}+?*|^$]", literal):
        return None
    return rest == literal if alternative.endswith("$") else rest.startswith(literal)


@dataclass
class _NextMiddleware:
    file: str
    auth: str  # enforced | unknown | none
    matchers: Optional[List[str]]  # None: every path
    understood: bool = True
    only: Optional[List[str]] = None  # Clerk: routes its protect() call is limited to
    exempt: Optional[List[str]] = None  # Clerk: routes its protect() call leaves out
    checks_path: Optional[Callable[[str], Optional[bool]]] = None  # what its own conditions on the path come to
    role_check: Optional[Callable[[str, str], Tuple[str, List[str]]]] = None  # its role refusals, judged per route

    def covers(self, route_path: str) -> Tuple[str, List[str]]:
        if self.auth == "none":
            return "none", []
        path = re.sub(r":\w+\*", "x/y", re.sub(r":\w+(?!\w*\*)", "x", route_path))

        def any_of(patterns: Sequence[str]) -> Optional[bool]:
            hits = [_matcher_covers(pattern, path) for pattern in patterns]
            return True if True in hits else None if None in hits else False

        covered = any_of(self.matchers) if self.matchers is not None else True
        if covered is not False and self.only is not None:
            limited = any_of(self.only)
            covered = limited if covered or limited is False else None
        if covered is not False and self.exempt is not None:
            left_out = any_of(self.exempt)
            covered = False if left_out else None if left_out is None else covered
        if covered is not False and self.checks_path is not None:
            checked = self.checks_path(path)
            covered = False if checked is False else None if checked is None else covered
        if covered is False:
            return "none", []
        if covered is None or not self.understood or self.auth == "unknown":
            return "unknown", [f"{self.file} may authenticate this path; its matcher or check could not be resolved"]
        return "enforced", ["next-middleware (optimistic)", f"{self.file} matcher covers this path"]


_MW_CHECK = re.compile(
    r"(?i)cookies\s*(?:\(\s*\)\s*)?\.\s*(?:get|has)\s*\(|getSessionCookie\s*\(|getToken\s*\(|jwtVerify\s*\(|\breq(?:uest)?\s*\.\s*auth\b|"
    r"headers\s*\.\s*get\s*\(\s*['\"]authorization|\.\s*auth\s*\.\s*(?:getUser|getSession|getClaims)\s*\(")
_MW_REJECT = re.compile(r"\bredirect\s*\(|\b40[13]\b|(?i:unauthori[sz]ed|forbidden)")
_MW_WRAPPER = re.compile(
    r"\bwithAuth\b|['\"]next-auth/middleware['\"]|\bwithMiddlewareAuthRequired\b|\bauthMiddleware\s*\(|\bwithPageAuth\w*\s*\(")
_MW_PROTECT = re.compile(r"\bauth\s*(?:\(\s*\)\s*)?\.\s*protect\s*\(")
_MW_AUTHJS = re.compile(
    r"export\s*\{\s*auth\s+as\s+(?:middleware|proxy|default)|export\s+default\s+(?:auth\b|NextAuth\s*\()|"
    r"export\s+const\s+(?:middleware|proxy)\s*=\s*auth\b|export\s+const\s*\{[^}]*\bauth\s*:\s*(?:middleware|proxy)")


def _exported_middleware(p: _Project, f: JsFile) -> Tuple[Optional[Func], List[str]]:
    """(function, names): the function a middleware file exports, and what it hands the request to, or is made from, instead."""
    wrappers: List[Mw] = []
    for name in ("middleware", "proxy", "default"):
        if name == "default" and name not in f.reexports:
            start = _DEFAULT_EXPORT.search(f.skel)
            if not start:
                break
            span = (start.end(), _value_end(f.skel, start.end(), len(f.skel)))
            fn, label = f.funcs.get("default"), ""
            if fn is None or fn.wrappers:
                fn, label = _handler_from_span(p, f, span, wrappers)[0], _arg_text(f, span)
        else:
            exported, fn, at = _exported_value(p, f, name, wrappers)
            if not exported:
                continue
            value = re.compile(rf"export\s+(?:const|let|var)\s+{name}\s*(?::[^=]{{0,300}}?)?=\s*").match(f.skel, at)
            label = f.code[value.end(): _value_end(f.skel, value.end(), len(f.skel))] if value else (f.reexports.get(name) or (None, f.named_exports.get(name, name)))[1]
            if name in f.reexports and f.packages.get(name):
                label = f"require('{f.packages[name]}')"
        names = [w.name for w in wrappers]
        if fn is None:
            return None, names + [re.sub(r"\s+", " ", label).strip()[:120]]
        g = p.files[fn.file]
        request = fn.params[0] if fn.params else ""
        for m, open_idx, close in lexer.iter_calls(g.skel[: fn.body_end], _PLAIN_CALL, fn.body_start):
            callee = m.group(1)
            if request and re.search(rf"(?<![\w$.]){re.escape(request)}(?![\w$])", g.skel[open_idx:close]) and p.resolve_func(g, callee) is None and (
                    callee in g.imports or _const_span(g, callee)):
                names.append(callee)
        return fn, names
    return None, []


_PLAIN_CALL = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(")


def _unauthenticated_paths(p: _Project, f: JsFile) -> Optional[List[str]]:
    """The paths that AuthKit's ``unauthenticatedPaths`` leaves open, written in place or in a constant; None when they can't be read."""
    keys = list(re.compile(r"(?<![\w$.])unauthenticatedPaths\s*(?=([:,}]))").finditer(f.skel))
    if len(keys) != 1:
        return None
    key = keys[0]
    span = (key.end() + 1, _value_end(f.skel, key.end() + 1, len(f.skel))) if key.group(1) == ":" else (key.start(), key.end())
    for _ in range(_MAX_REEXPORTS):
        name = f.code[span[0]:span[1]].strip()
        if not re.fullmatch(r"[A-Za-z_$][\w$]*", name):
            break
        const = _const_span(f, name)
        if const is None:
            found = p.imported(f, name)
            const = _const_span(found[0], found[1]) if found else None
            if found is None or const is None:
                return None
            f = found[0]
        span = const
    return _string_items(re.sub(r"(?<!\s)\s+as\s+const\s*\Z", "", f.code[span[0]:span[1]]))


def _next_middleware(p: _Project, f: JsFile) -> _NextMiddleware:
    exported, others = _exported_middleware(p, f)
    called = [exported] + [p.resolve_func(f, name) for name in set(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(", f.skel))]
    code = "\n".join([f.code] + [p.files[fn.file].code[fn.body_start: fn.body_end] for fn in called if fn and fn.file != f.path])
    mw = _NextMiddleware(f.path, "none", *_next_matchers(f))
    if _MW_PROTECT.search(code):
        mw.auth = "enforced"
        condition = re.search(r"if\s*\(\s*(!?)\s*(\w+)\s*\(\s*\w+\s*\)\s*\)\s*\{?\s*(?:return\s+)?(?:await\s+)?" + _MW_PROTECT.pattern, code)
        if condition:
            routes = re.search(rf"\b{condition.group(2)}\s*=\s*createRouteMatcher\s*\(\s*(\[[^\]]*\]|['\"`][^'\"`]*['\"`])", f.code)
            patterns = _string_items(routes.group(1)) if routes else None
            if patterns is None:
                mw.auth = "unknown"
            elif condition.group(1):
                mw.exempt = patterns
            else:
                mw.only = patterns
    elif _MW_WRAPPER.search(code):
        mw.auth = "enforced"
    elif re.search(r"\bauthkitMiddleware\s*\(", code):
        # WorkOS AuthKit only blocks unauthenticated routes when middlewareAuth.enabled is true.
        if re.search(r"\bmiddlewareAuth\s*:\s*\{[^}]{0,400}\benabled\s*:\s*true\b", code, re.S):
            exempt = _unauthenticated_paths(p, f) if "unauthenticatedPaths" in code else []
            mw.auth, mw.exempt = ("enforced", exempt) if exempt is not None else ("unknown", [])
        elif re.search(r"\bmiddlewareAuth\b", code) and not re.search(r"\bmiddlewareAuth\s*:\s*\{[^}]{0,400}\benabled\s*:\s*false\b", code):
            mw.auth = "unknown"
    elif _MW_REJECT.search(code) and (_MW_CHECK.search(code) or AUTHN_CALL.search(code)):
        mw.auth = "enforced"
        mw.checks_path = (lambda path: _PathChecks(p, path, path).made(exported)) if exported else None
    elif _MW_AUTHJS.search(code):
        # Auth.js attaches the session; it rejects only through an `authorized` callback in its configuration.
        configs = [g.code for g in p.files.values() if re.search(r"\bNextAuth\s*\(", g.code)]
        rejects = any(re.search(r"\bauthorized\s*(?:\(|:)", g.code) for g in p.files.values())
        mw.auth = "enforced" if rejects else "none" if configs else "unknown"
    else:
        verdicts = [p.verdict(f, Mw("", name, f.path, 1)) for name in others]
        if any(not v.resolved or v.authn in ("enforced", "unknown") for v in verdicts):
            mw.auth = "unknown"
    if mw.auth == "enforced" and exported is not None:
        mw.role_check = lambda path, method: _RoleChecks(p, exported, path, method).found()
    return mw


# Who middleware turns away for their role: `role !== "admin"`, `!["admin", "owner"].includes(role)`, `!user.roles.includes(...)`,
# `!session.user.isAdmin`. A test that someone *has* a role (`role === "admin"`) refuses nobody without it.
_CHAIN = r"(?:[\w$]{1,60}\s*[?!]?\.\s*){1,8}"
_NEGATIVE_ROLE = re.compile(
    rf"""(?:{_CHAIN}roles?|(?<![\w$.])(?:role|userRole|user_role))\s*!==?\s*(['"])([\w:.-]+)['"]"""
    rf"""|(['"])([\w:.-]+)['"]\s*!==?\s*(?:{_CHAIN})?roles?"""
    rf"""|!\s*\[([^\]]*)\]\s*\.\s*includes\s*\(\s*(?:{_CHAIN})?role\s*\)"""
    rf"""|!\s*{_CHAIN}roles?\s*[?!]?\.\s*(?:includes|has|some)\s*\(([^()]*)\)"""
    rf"""|!\s*{_CHAIN}is_?(?:[Aa]dmin|(?:super|Super)_?[Aa]dmin|[Ss]taff)""")
# Roles that ordinary users don't have. Middleware that only asks for *some* role lets every user through.
_PRIVILEGED_ROLE = re.compile(r"(?i)[\w:.-]*(?:admin|owner|staff|superuser|root|operator)[\w:.-]*")
_NAMES = r"[A-Za-z_$][\w$]*(?:\s*[?!]?\.\s*[A-Za-z_$][\w$]*)*"
_FIRST_VALUE = re.compile(r"(?<![\w$.])" + _NAMES)
_REQUEST_METHOD = re.compile(r"(?:[\w$]+\.)?(?:req|request)\??\.method")
_LOWERED = re.compile(r"\??\.\s*toLowerCase\s*\(\s*\)\s*$")
# Calls that verify a session or a token, when the project does not define them, and what may follow a call or a name.
_VERIFIES = re.compile(r"jwtVerify|jwtDecrypt|verify\w*|unseal\w*|getToken|auth|getAuth|currentUser|getCurrentUser|getUser|getClaims|get\w{0,30}Session")
_VALUE_HEAD = re.compile(r"[\s(]*(?:await\b[\s(]*)?(" + _NAMES + r")\s*(?:" + _GENERICS + r"(\())?")
_MEMBERS = re.compile(r"(?:\s*(?:\)|!(?!\s*\.)|[?!]?\.\s*[A-Za-z_$][\w$]*))*\s*(?:as\s+[\w$.<>\[\]|,\s]{1,200})?")
_NO_VALUE = re.compile(r"""(?:null|undefined|false|\{\s*\}|(['"`])([\w:.-]*)\1)?""")
_USERS_EDIT = re.compile(r"(?i)(?:user|unsafe)_?metadata")  # Supabase's and Clerk's: users can change them themselves
# A value returned by middleware that ends the request. `NextResponse.next()` and other rewrites let it through.
_ENDS_IT = re.compile(
    r"(?:new\s+(?:Next)?Response|(?:Next)?Response\s*\.\s*(?:json|error)|(?:[\w$]+\s*\.\s*){0,4}(?i:redirect|forbid|unauthori[sz]ed|deny|denied|reject|notFound)\w*)"
    r"\s*" + _GENERICS + r"\("
    r"|(?:Next)?Response\s*\.\s*rewrite\s*\((?=\s*(?:new\s+URL\s*\(\s*)?['\"`][^'\"`\n]{0,200}(?i:40[134]|unauthori[sz]ed|forbidden|denied|not-?found))")
_MAX_ROLE_TESTS = 20  # per middleware function
_MAX_VALUES = 6  # assigned to a name, or returned by a function, that are followed


class _RoleChecks(_PathChecks):
    """Whether Next.js middleware turns callers without a privileged role away on one path and method.

    It does with an ``if`` whose condition holds there and tests that the caller, by a role the server set, lacks the
    role, and whose branch only refuses. An exit before it that can let the request through voids it.
    """

    def __init__(self, p: _Project, fn: Func, route_path: str, method: str) -> None:
        path = re.sub(r":\w+\*", "x/y", re.sub(r":\w+(?!\w*\*)", "x", route_path))
        super().__init__(p, path, path)
        self.fn, self.method = fn, method.upper()
        self.trusted: Dict[Tuple[str, int, str], bool] = {}  # (file, function, variable) -> whether the server set it

    def found(self) -> Tuple[str, List[str]]:
        """("role", evidence), or ("none", [])."""
        fn, g = self.fn, self.p.files[self.fn.file]
        let_through = None
        tests = 0
        for start, close, then_end, _, word, _ in _layout(g.skel, fn.body_start, fn.body_end).branches:
            condition = g.code[g.skel.index("(", start) + 1: close]
            if word != "if" or len(condition) > 2000 or not _NEGATIVE_ROLE.search(condition):
                continue
            tests += 1
            let_through = self._let_through() if let_through is None else let_through
            if tests > _MAX_ROLE_TESTS or start > let_through:
                break
            if self._lacks_role(g, condition, start) and self._refuses_only(g, close + 1, then_end) and self._always_run(g, start) \
                    and self._reached(g, fn, start) is True:
                text = " ".join(condition.split())[:80]
                return "role", [f"{g.path}:{g.line(start)}: role check `{text}` in middleware (optimistic; its conditions "
                                "were read as covering this path)"]
        return "none", []

    def _text(self, g: JsFile, fn: Optional[Func], expr: str, at: int, env: Dict[str, str], depth: int = 0) -> Optional[str]:
        if _REQUEST_METHOD.fullmatch(re.sub(r"\s", "", expr)):
            return self.method if self.method != "ANY" else None
        lowered = _LOWERED.search(expr)
        if lowered:
            text = self._text(g, fn, expr[: lowered.start()], at, env, depth)
            return text and text.lower()
        return super()._text(g, fn, expr, at, env, depth)

    def _let_through(self) -> int:
        """Where the first `return` is that can let this request through; the end of the function when there is none."""
        fn, g = self.fn, self.p.files[self.fn.file]
        return next((m.start() for m in re.compile(r"\breturn\b").finditer(g.skel, fn.body_start, fn.body_end)
                     if not self._in_a_callback(g, fn, m.start())
                     and not self._refuses(g, g.code[m.end(): _value_end(g.skel, m.end(), fn.body_end)])
                     and self._reached(g, fn, m.start()) is not False), fn.body_end)

    def _lacks_role(self, g: JsFile, condition: str, at: int) -> bool:
        """Whether a condition holds here for every caller without a privileged role."""
        for disjunct in _split_operator(condition, lexer.skeleton_js(condition), "||"):
            parts = [_bare(part) for part in _split_operator(_bare(disjunct), lexer.skeleton_js(_bare(disjunct)), "&&")]
            roles = [part for part in parts if _NEGATIVE_ROLE.fullmatch(part)]
            if roles and all(self._privileged(g, part) for part in roles) and all(
                    part in roles or self.holds(g, self.fn, part, at, {}) is True for part in parts):
                return True
        return False

    def _privileged(self, g: JsFile, part: str) -> bool:
        """Whether a role test names only privileged roles, and reads the role from where only the server sets it."""
        m = _NEGATIVE_ROLE.fullmatch(part)
        if not m:
            return False
        named: Optional[List[str]] = []
        if m.group(2) or m.group(4):
            named = [m.group(2) or m.group(4)]
        elif m.group(5) is not None:
            named = _string_items(f"[{m.group(5)}]") or None
        elif m.group(6) is not None:
            named = re.findall(r"""['"]([\w:.-]+)['"]""", m.group(6)) or None
        read = _FIRST_VALUE.search(lexer.skeleton_js(part))
        return named is not None and all(_PRIVILEGED_ROLE.fullmatch(name) for name in named) and self._server_set(
            g, self.fn, read.group() if read else "")

    def _server_set(self, g: JsFile, fn: Func, expr: str, depth: int = 0) -> bool:
        """Whether only the server can have set a value: it comes out of a call that verifies a session or a token, or is the
        `auth` that a wrapper put on the request. A variable counts when everything assigned to it does."""
        literal = _NO_VALUE.fullmatch(expr.strip())
        if literal:
            return not _PRIVILEGED_ROLE.fullmatch(literal.group(2) or "")
        skel = lexer.skeleton_js(expr)
        for operator in ("??", "||"):
            parts = _split_operator(expr, skel, operator)
            if len(parts) > 1:
                return all(self._server_set(g, fn, part, depth) for part in parts)
        m = _VALUE_HEAD.match(skel)
        if not m or depth > 4 or len(expr) > 2000 or _USERS_EDIT.search(skel):
            return False
        names = re.split(r"\s*[?!]?\.\s*", m.group(1))
        called = lexer.find_matching(skel, m.end() - 1) if m.group(2) else m.end() - 1
        if called < 0 or not _MEMBERS.fullmatch(skel, called + 1):
            return False
        if m.group(2):
            helper = self.p.resolve_func(g, m.group(1))
            if helper is None:
                return bool(_VERIFIES.fullmatch(names[-1]))
            h = self.p.files[helper.file]
            values = _returned(h, helper)
            return 0 < len(values) <= _MAX_VALUES and all(self._server_set(h, helper, value, depth + 1) for value in values)
        if names[0] in fn.params:
            return fn is self.fn and names[1:2] in (["auth"], ["nextauth"])
        key = (g.path, fn.body_start, names[0])
        if key not in self.trusted:
            self.trusted[key] = False  # a variable set from itself
            assigned = _assigned(g, fn, names[0])
            self.trusted[key] = 0 < len(assigned) <= _MAX_VALUES and all(
                not _USERS_EDIT.search(pattern) and self._server_set(g, fn, value, depth + 1) for pattern, value in assigned)
        return self.trusted[key]

    def _refuses_only(self, g: JsFile, start: int, end: int) -> bool:
        """Whether every way out of a branch refuses the request, and nothing in it decides otherwise."""
        skel = g.skel[start:end]
        exits = list(re.finditer(r"\b(?:return|throw)\b", skel))
        return bool(exits) and not re.search(r"\b(?:if|switch|for|while|try)\b|\bnext\s*\(", skel) and all(
            e.group() == "throw" or self._refuses(g, g.code[start + e.end(): _value_end(g.skel, start + e.end(), end)]) for e in exits)

    def _refuses(self, g: JsFile, expr: str, depth: int = 0) -> bool:
        """Whether a value that middleware returns is itself a response that ends the request."""
        expr = re.sub(r"^\s*(?:await\s+)?", "", expr).rstrip()
        skel = lexer.skeleton_js(expr)
        parts = _split_operator(expr, re.sub(r"\?[.?]", "  ", skel), "?")
        if len(parts) == 2:
            parts = _split_operator(parts[1], lexer.skeleton_js(parts[1]), ":")
            return len(parts) == 2 and all(self._refuses(g, part, depth) for part in parts)
        m = _ENDS_IT.match(expr)
        called = re.match(r"([A-Za-z_$][\w$]*)\s*\(", skel)
        helper = self.p.resolve_func(g, called.group(1)) if called else None
        if called and helper is not None:
            h = self.p.files[helper.file]
            values = _returned(h, helper)
            return depth < 3 and lexer.find_matching(skel, called.end() - 1) == len(skel) - 1 and 0 < len(values) <= _MAX_VALUES and all(
                self._refuses(h, value, depth + 1) for value in values)
        return m is not None and lexer.find_matching(skel, m.end() - 1) == len(skel) - 1

    def _always_run(self, g: JsFile, at: int) -> bool:
        """Whether a statement of the middleware sits only in `if`, `else`, `try`, and bare blocks, and every `catch` around it refuses."""
        headers = _layout(g.skel, self.fn.body_start, self.fn.body_end).headers

        def before(pos: int) -> Tuple[str, str]:
            """What a statement follows: its last characters, and the word of the header when it ends in one."""
            while g.skel[pos - 1].isspace():
                pos -= 1
            return g.skel[max(self.fn.body_start, pos - 5): pos], headers.get(pos - 1, "")

        if before(at)[1] not in ("", "if"):
            return False
        for m in re.compile(r"[\[({]").finditer(g.skel, self.fn.body_start + 1, at):
            close = lexer.find_matching(g.skel, m.start())
            if 0 < close < at:
                continue
            text, word = before(m.start())
            if close < 0 or m.group() != "{" or word != "if" and not re.search(r"(?:\b(?:else|try)|[;{}])$", text):
                return False
            handler = re.compile(r"\s*catch\b[^{]{0,300}\{").match(g.skel, close + 1) if text.endswith("try") else None
            if handler and not self._refuses_only(g, handler.end(), lexer.find_matching(g.skel, handler.end() - 1)):
                return False
        return True


def _bare(part: str) -> str:
    part = part.strip()
    while part[:1] == "(" and lexer.find_matching(lexer.skeleton_js(part), 0) == len(part) - 1:
        part = part[1:-1].strip()
    return part


def _returned(g: JsFile, fn: Func) -> List[str]:
    """What a function returns."""
    body = g.skel[fn.body_start: fn.body_end]
    if not body.lstrip().startswith("{"):
        return [g.code[fn.body_start: fn.body_end]]
    return [g.code[m.end(): _value_end(g.skel, m.end(), fn.body_end)] for m in re.compile(r"\breturn\b").finditer(g.skel, fn.body_start, fn.body_end)
            if not _PathChecks._in_a_callback(g, fn, m.start())]


def _assigned(g: JsFile, fn: Func, name: str) -> List[Tuple[str, str]]:
    """(pattern, value) of everything that a function assigns to a name or to a property of it."""
    typed = r"\s*(?::(?:[^=;(){}\n]|\{[^{}=]{0,200}\}){0,200})?"
    word = rf"(?<![\w$.]){re.escape(name)}(?![\w$])"
    out = []
    for m in re.compile(word + r"(?:\s*[?!]?\.\s*[\w$]+){0,8}" + typed + r"(?:\?\?|\|\||&&)?=(?![=>])").finditer(g.skel, fn.body_start, fn.body_end):
        out.append(("", g.code[m.end(): _value_end(g.skel, m.end(), fn.body_end)]))
    for m in re.compile(r"(?:\b(?:const|let|var)|\()\s*[\[{]").finditer(g.skel, fn.body_start, fn.body_end):
        close = lexer.find_matching(g.skel, m.end() - 1)
        equals = re.compile(typed + r"=(?![=>])").match(g.skel, close + 1, fn.body_end) if close > 0 else None
        if equals and re.search(word, g.skel[m.end(): close]):
            out.append((g.code[m.end(): close], g.code[equals.end(): _value_end(g.skel, equals.end(), fn.body_end)]))
    return out


def _next_matchers(f: JsFile) -> Tuple[Optional[List[str]], bool]:
    """(matchers, understood). No config object means that the middleware runs on every path."""
    m = re.search(r"export\s+const\s+config\b\s*(?::\s*[\w.<>]+\s*)?=\s*\{", f.skel)
    if not m:
        return None, not re.search(r"export\s+const\s+config\b|export\s*\{[^}]*\bconfig\b", f.skel)
    close = lexer.find_matching(f.skel, m.end() - 1)
    key = re.compile(r"(?<![\w$])matcher\s*:\s*").search(f.skel, m.end(), close) if close > 0 else None
    if not key:
        return None, close > 0 and "matcher" not in f.skel[m.end():close]
    span = (key.end(), _value_end(f.skel, key.end(), close))
    name = f.code[span[0]: span[1]].strip()
    if re.fullmatch(r"[A-Za-z_$][\w$]*", name):
        const = re.search(rf"\b(?:const|let|var)\s+{re.escape(name)}\s*(?::[^=\n]+)?=\s*", f.skel)
        if not const:
            return None, False
        span = (const.end(), _value_end(f.skel, const.end(), len(f.skel)))
    patterns = _string_items(f.code[span[0]: span[1]])
    return (patterns, True) if patterns is not None else (None, False)


def _string_items(text: str) -> Optional[List[str]]:
    """The strings in ``'a'``, ``['a', 'b']``, or ``[{ source: 'a' }]``; None when an item is something else."""
    skel = lexer.skeleton_js(text)
    start = len(skel) - len(skel.lstrip())
    if start >= len(skel):
        return None
    if skel[start] == "[":
        close = lexer.find_matching(skel, start)
        spans = lexer.split_args(skel, start, close) if close > 0 else []
    else:
        spans = [(start, len(skel.rstrip().rstrip(";")))]
    out: List[str] = []
    for a, b in spans:
        source = re.compile(r"\{[^}]*?\bsource\s*:\s*").match(skel, a)
        if source:
            a, b = source.end(), _value_end(skel, source.end(), b)
        value = lexer.string_literal(text, a, b)
        if value is None:
            return None
        out.append(value)
    return out


def _next(p: _Project, b: _Builder) -> Optional[str]:
    roots = {root for path in p.files for root in _next_roots(path)}
    middlewares: Dict[str, _NextMiddleware] = {}
    for path, f in sorted(p.files.items()):
        m = _NEXT_MIDDLEWARE.match(path)
        if m and (not m.group(1) or m.group(1) in roots):
            with guard(p.errors, path, "Next.js middleware analysis"):
                middlewares.setdefault(m.group(1), _next_middleware(p, f))
    for path, f in sorted(p.files.items()):
        with guard(p.errors, path, "Next.js extraction"):
            _next_file(p, b, path, f, next((middlewares[root] for root in _next_roots(path) if root in middlewares), None))
    return next((mw.file for _, mw in sorted(middlewares.items()) if mw.auth == "enforced"), None)


def _next_file(p: _Project, b: _Builder, path: str, f: JsFile, middleware: Optional[_NextMiddleware]) -> None:
    route = _NEXT_ROUTE.search(path)
    page = _NEXT_PAGES_API.search(path) if not route else None
    if route and "/pages/" not in "/" + path[: route.start() + 1]:
        _next_route_handlers(p, b, path, f, _next_path(route.group(1)), middleware)
    elif page:
        _next_api_page(p, b, path, f, _next_path(re.sub(r"/index$", "", page.group(1))), middleware)
    _server_actions(p, b, path, f)


def _exported_value(p: _Project, f: JsFile, name: str, mws: List[Mw]) -> Tuple[bool, Optional[Func], int]:
    """How ``f`` exports ``name``: (exported, its function if it can be resolved, offset). Wrappers are added to ``mws``."""
    decl = re.search(rf"export\s+(?:async\s+)?function\s*\*?\s*{name}\s*(?:<[^>(]{{0,300}}>)?\s*\(", f.skel)
    if decl:
        return True, _function_at(f, decl.end() - 1, name), decl.start()
    const = re.search(rf"export\s+(?:const|let|var)\s+{name}\s*(?::[^=]{{0,300}}?)?=(?![=>])\s*", f.skel)
    if const:
        span = (const.end(), _value_end(f.skel, const.end(), len(f.skel)))
        return True, _handler_from_span(p, f, span, mws)[0], const.start()
    local = f.named_exports.get(name)
    if local is None and (name in f.reexports or f.stars):
        found = p.exported(f, name)
        if name in f.reexports or found:
            return True, _note_wrappers(p, found[0].funcs.get(found[1]) if found else None, mws), max(0, f.skel.find("export"))
    if local is None and not re.search(rf"export\s+(?:const|let|var)\s*\{{[^}}]*\b{name}\b[^}}]*\}}\s*=", f.skel):
        return False, None, 0
    at = max(0, f.skel.find("export"))
    if local is None:
        return True, None, at
    fn = _note_wrappers(p, p.resolve_func(f, local), mws)
    if fn is None:
        value = re.search(rf"\b(?:const|let|var)\s+{re.escape(local)}\s*(?::[^=]{{0,300}}?)?=(?![=>])\s*", f.skel)
        if value:
            fn = _handler_from_span(p, f, (value.end(), _value_end(f.skel, value.end(), len(f.skel))), mws)[0]
    return True, fn, at


def _next_route_handlers(p: _Project, b: _Builder, path: str, f: JsFile, route_path: str,
                         middleware: Optional[_NextMiddleware]) -> None:
    params = _route_params(route_path)
    for meth in _NEXT_METHODS:
        wrappers: List[Mw] = []
        exported, fn, offset = _exported_value(p, f, meth, wrappers)
        if not exported:
            continue
        line = f.line(offset) if fn is None or fn.file != path else fn.line
        req_vars = ["params"] + (fn.params[1:2] if fn and len(fn.params) > 1 else [])
        body, via, unresolved = b.analyze_handler(fn, id_params=params, request_vars=req_vars)
        ep = b.make(
            kind="http", method=meth, path=route_path, framework="nextjs", file=path, line=line,
            end_line=fn.end_line if fn and fn.file == path else line, handler=meth, mws=wrappers, body=body, via=via,
            unresolved_calls=unresolved, chain_resolved=True, id_params=params,
            extra_authn=middleware.covers(route_path) if middleware else ("none", []),
            handler_resolved=fn is not None, **_middleware_authz(middleware, route_path, meth),
        )
        if re.search(r"(?i)nextauth|\[\.\.\.(?:nextauth|auth|all)\]|better-auth|toNextJsHandler|handlers", path + f.code[:400]) and "/auth" in route_path:
            ep.tags = sorted(set(ep.tags) | {"auth-flow", "public-intent"})
        b.out.append(ep)


def _middleware_authz(middleware: Optional[_NextMiddleware], route_path: str, method: str) -> Dict[str, Any]:
    authz, evidence = ("none", [])
    if middleware and middleware.role_check and middleware.covers(route_path)[0] == "enforced":
        authz, evidence = middleware.role_check(route_path, method)
    return {"extra_authz": authz, "extra_authz_ev": evidence}


def _next_api_page(p: _Project, b: _Builder, path: str, f: JsFile, route_path: str,
                   middleware: Optional[_NextMiddleware]) -> None:
    params = _route_params(route_path)
    wrappers: List[Mw] = []
    fn = None
    start = 0
    default = _DEFAULT_EXPORT.search(f.skel)
    if default:
        start = default.end()
        declared = re.compile(r"(?:async\s+)?function\s*[\w$]*\s*\(").match(f.skel, start)
        if declared:
            fn = _function_at(f, declared.end() - 1, "handler")
        else:
            fn, _ = _handler_from_span(p, f, (start, _value_end(f.skel, start, len(f.skel))), wrappers)
    elif f.default_export:
        fn = p.resolve_func(f, f.default_export)
    body, via, unresolved = b.analyze_handler(fn, id_params=params)
    here = fn is not None and fn.file == path
    ep = b.make(
        kind="http", method="ANY", path=route_path, framework="nextjs", file=path, line=fn.line if here else f.line(start),
        end_line=fn.end_line if here else f.line(start), handler=fn.name if fn else None, mws=wrappers, body=body, via=via,
        unresolved_calls=unresolved, chain_resolved=True, id_params=params,
        extra_authn=middleware.covers(route_path) if middleware else ("none", []),
        handler_resolved=fn is not None, **_middleware_authz(middleware, route_path, "ANY"),
    )
    if re.search(r"req\s*\.\s*method\s*[!=]==?\s*['\"](?:POST|PUT|PATCH|DELETE)", f.code) and "state-changing" not in ep.tags:
        ep.tags = sorted(set(ep.tags) | {"state-changing"})
    b.out.append(ep)


_CALLER_PARAM = re.compile(r"(?i)(?:current_?)?(?:user|session|auth|actor|principal|caller|viewer|identity)")
_WRAPPER_CHECKS_A_USER = re.compile(r"(?i)with_?(?:current_?)?user|with_?auth|auth(?:enticated)?_?action|require_?auth|require_?user")
_CALLBACK_NAME = re.compile(r"(?i)\w*(?:action|handler|callback|function)|fn|func|cb|run|next")


def _caller_params(p: _Project, fn: Func, wrappers: Sequence[Mw]) -> Tuple[List[str], List[str]]:
    """The parameters of a wrapped action that hold the caller, and those that may: ``withUser(async (input, user) => ...)``.

    The wrapper's own code tells which arguments come from the session. When that cannot be read, the last parameter may be the
    caller if the wrapper is named for a check of the user: a name alone doesn't show what it passes on."""
    wrapper = wrappers[-1] if wrappers else None
    if wrapper is None:
        return [], []
    name = wrapper.name.partition("(")[0]
    g = p.files[wrapper.file]
    target = p.resolve_func(g, name)
    chosen = _arguments_by_origin(p, target, fn) if target is not None else None
    if chosen is not None:
        return chosen
    last = fn.params[-1] if len(fn.params) > 1 else ""
    if not _CALLER_PARAM.fullmatch(last) or any(re.fullmatch(r"(?i)session|ctx|context|auth", x) for x in fn.params[:-1]):
        return [], []
    return [], [last] if _WRAPPER_CHECKS_A_USER.search(name) else []


def _functions_made(f: JsFile, fn: Func) -> List[Func]:
    """A function, the function that it returns, and so on: ``(role) => (action) => async (input) => ...``."""
    out = [fn]
    while len(out) < _MAX_DELEGATION:
        fn = out[-1]
        span = (fn.body_start, fn.body_end)
        made = _made_function(f, fn) if f.skel[fn.body_start: fn.body_start + 1] == "{" else _inline_func(f, span, fn.name) if _is_function_arg(f, span) else None
        if made is None:
            break
        out.append(made)
    return out


def _arguments_by_origin(p: _Project, wrapper: Func, action: Func) -> Optional[Tuple[List[str], List[str]]]:
    """What a wrapper gives the parameters of the action that it calls: (from the session, not known). None when no call is found."""
    f = p.files[wrapper.file]
    made = _functions_made(f, wrapper)
    names = {name for one in made for name in one.params if re.fullmatch(r"[\w$]+", name)}
    called = [(m.group(1), m.end() - 1) for m in _PLAIN_CALL.finditer(f.skel, wrapper.body_start, wrapper.body_end) if m.group(1) in names]
    called += [(m.group(1), m.end() - 1) for m in re.compile(r"(?<![\w$.])([\w$]+)\s*\.\s*(?:handler|action)\s*\(").finditer(
        f.skel, wrapper.body_start, wrapper.body_end) if m.group(1) in names]
    if len({name for name, _ in called}) > 1:
        called = [one for one in called if _CALLBACK_NAME.fullmatch(one[0])]
    if len({name for name, _ in called}) != 1:
        return None
    sent = _Taint(request=set(made[-1].params) - {called[0][0]}, raw_body=set(), validated=set(), identity=set(), fetched=set())
    origins: Dict[str, Set[str]] = {}
    for _, open_idx in called:
        close = lexer.find_matching(f.skel, open_idx)
        spans = lexer.split_args(f.skel, open_idx, close) if close > 0 else []
        for i, (param, parts) in enumerate(action.param_specs or [(x, []) for x in action.params]):
            for name, given in _given_to(f, spans, i, param, parts):
                start = max(wrapper.start, open_idx - _MAX_BEFORE_TENANT)
                origins.setdefault(name, set()).add(who_chose(f.code[start:open_idx], f.skel[start:open_idx], given, open_idx - start, sent) if given else "client")
    return [x for x, who in origins.items() if who == {"caller"}], [x for x, who in origins.items() if "client" not in who and "" in who]


def _given_to(f: JsFile, spans: Sequence[Tuple[int, int]], index: int, param: Optional[str], parts: Sequence[Tuple[str, str]]) -> List[Tuple[str, str]]:
    """(name in the action, the expression it is given) for one parameter; "" for what a spread or nothing gives."""
    given = f.code[spans[index][0]: spans[index][1]].strip() if index < len(spans) else ""
    if any(f.skel[a:b].lstrip().startswith("...") for a, b in spans[: index + 1]):
        given = ""
    if param:
        return [(param, given)]
    entries, _ = _object_arg_entries(given)
    return [(alias, entries.get(key, "") if given.startswith("{") else given) for key, alias in parts]


def _server_actions(p: _Project, b: _Builder, path: str, f: JsFile) -> None:
    candidates: List[Tuple[str, Func, List[Mw]]] = []
    if re.match(r"\s*['\"]use server['\"]", f.code):
        exported = re.findall(r"export\s+(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)", f.skel)
        exported += re.findall(r"export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)", f.skel) + list(f.named_exports)
        for name in dict.fromkeys(name for name in exported if re.fullmatch(r"[\w$]+", name)):
            wrappers: List[Mw] = []
            _, fn, _ = _exported_value(p, f, name, wrappers)
            fn = fn or f.funcs.get(name)
            if fn is not None and fn.file == path:
                candidates.append((name, fn, wrappers))
    else:
        for fn in f.funcs.values():
            if re.match(r"['\"]use server['\"]", f.code[fn.body_start + 1: fn.body_start + 80].lstrip()):
                candidates.append((fn.name, fn, []))
    seen: Set[str] = set()
    for name, fn, wrappers in candidates:
        if name in seen:
            continue
        seen.add(name)
        callers, maybe = _caller_params(p, fn, wrappers)
        req_vars = [x for x in fn.params if x not in callers]
        ids = [x for x in req_vars if ID_NAME.match(x)]
        body, via, unresolved = b.analyze_handler(fn, id_params=ids, identity_vars=callers, request_vars=req_vars, assumed_vars=maybe)
        ep = b.make(
            kind="server-action", method="POST", path=name, framework="nextjs", file=path, line=fn.line,
            end_line=fn.end_line, handler=name, mws=wrappers, body=body, via=via, unresolved_calls=unresolved,
            chain_resolved=True, id_params=ids, ident=f"action:{name}",
        )
        if "state-changing" not in ep.tags:
            ep.tags = sorted(set(ep.tags) | {"state-changing"})
        b.out.append(ep)


# ---------------------------------------------------------------------------
# tRPC
# ---------------------------------------------------------------------------

_TRPC_ROUTER_FN = r"(createTRPCRouter|createRouter|router|[A-Za-z_$][\w$]*\s*\.\s*router)"
_TRPC_ROUTER = re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*" + _TRPC_ROUTER_FN + r"\s*\(")
_TRPC_ROUTER_CALL = re.compile(r"(?<![\w$.])" + _TRPC_ROUTER_FN + r"\s*\(\s*(?=\{)")
_TRPC_ROUTER_OF = re.compile(r"(?<![\w$.])" + _TRPC_ROUTER_FN + r"\s*\(\s*([A-Za-z_$][\w$]*)\s*\)")
_TRPC_MERGE = re.compile(r"(?<![\w$])mergeRouters\s*(?=\()")
_TRPC_CHAIN = re.compile(r"(?i)(?<![\w$])router\s*" + _GENERICS + r"\(\s*\)|(?<![\w$.])create[A-Za-z]{0,40}router\s*" + _GENERICS + r"\(\s*\)")
_TRPC_HEAD = r"((?:[A-Za-z_$][\w$]*\s*\.\s*){0,3}procedure\b(?!\s*\()|[A-Za-z_$][\w$]*)(?=\s*\.)"
_TRPC_PROC = re.compile(
    r"(?<![\w$.])(?:(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{1,200})?=(?![=>])|([A-Za-z_$][\w$]*|['\"][^'\"\n]{1,200}['\"])\s*:)\s*" + _TRPC_HEAD)
_TRPC_KEY = re.compile(r"(?:[A-Za-z_$][\w$]*|['\"][^'\"\n]{0,200}['\"]|\[[^\[\]]{0,200}\])\s*:\s*")
_TRPC_REFERENCE = re.compile(r"(?:\.\.\.\s*)?([A-Za-z_$][\w$]*)")
_TRPC_TERMINALS = ("query", "mutation", "subscription")
_TRPC_TERMINAL = re.compile(r"\.\s*(?:query|mutation|subscription)\s*\(")
_TRPC_FILE = re.compile(r"(?i)trpc|procedure")
_PROCEDURE_START = re.compile(r"\s*(?:[A-Za-z_$][\w$]*\s*\.\s*){0,3}procedure\b(?!\s*\()|\s*[A-Za-z_$][\w$]*")
_DESTRUCTURED = re.compile(r"(?<![\w$.])(?:const|let|var)\s*\{([^{}]{0,1000})\}\s*=")
_LAZY_IMPORT = re.compile(r"\bimport\s*\(\s*['\"]([^'\"\n]{1,300})['\"]\s*\)")
_MAX_PROCEDURE_DEPTH = 20
_MAX_ROUTER_DEPTH = 20
_MAX_USES = 50


@dataclass
class _Procedure:
    """The middleware a tRPC procedure is built with. ``name`` is set when its definition is not in the scan."""

    uses: List[Mw] = field(default_factory=list)
    name: str = ""


@lru_cache(maxsize=16)
def _destructured(skel: str) -> Dict[str, str]:
    """The property that each name of a ``const { property: name } = ...`` reads."""
    properties: Dict[str, str] = {}
    for m in _DESTRUCTURED.finditer(skel):
        for part in m.group(1).split(","):
            key, _, alias = part.partition("=")[0].partition(":")
            properties.setdefault((alias or key).strip(), key.strip())
    return properties


def _procedure(p: _Project, f: JsFile, head: str, depth: int = 0) -> Optional[_Procedure]:
    """What ``head`` is built with, when it is a procedure: ``t.procedure``, a constant built on one, or an import."""
    head = re.sub(r"\s+", "", head)
    named = _Procedure(name=head) if re.search(r"(?i)procedure$", head) else None
    if depth > _MAX_PROCEDURE_DEPTH:
        return named
    key = (f.path, head)
    if key not in p._procedures:
        p._procedures[key] = named  # what a definition that leads back to itself sees
        p._procedures[key] = _read_procedure(p, f, head, depth) or named
    return p._procedures[key]


def _read_procedure(p: _Project, f: JsFile, head: str, depth: int) -> Optional[_Procedure]:
    if head.endswith(".procedure"):
        return _Procedure()
    const = _const_span(f, head)
    if const is None:
        if _destructured(f.skel).get(head) == "procedure":
            return _Procedure()
        found = p.imported(f, head)
        return _procedure(p, found[0], found[1], depth + 1) if found and (found[0].path, found[1]) != (f.path, head) else None
    start = _PROCEDURE_START.match(f.skel, const[0], const[1])
    base = _procedure(p, f, start.group(), depth + 1) if start else None
    if base is None or start is None:
        return None
    uses = list(base.uses)
    for call, _, open_idx, close in _chained_calls(f, start.end()):
        if call in _TRPC_TERMINALS or close >= const[1]:
            break
        uses += _procedure_uses(p, f, call, open_idx, close, depth)
    return _Procedure(uses[:_MAX_USES], base.name)


def _procedure_uses(p: _Project, f: JsFile, call: str, open_idx: int, close: int, depth: int = 0) -> List[Mw]:
    """The middleware that one call in a procedure's chain adds."""
    spans = lexer.split_args(f.skel, open_idx, close)
    if call == "use":
        return [mw for i, span in enumerate(spans) for mw in _mw_from_span(p, f, span, "", i)]
    if call in ("concat", "unstable_concat") and spans:
        text = re.sub(r"\s+", " ", _arg_text(f, spans[0]))[:120]
        other = _procedure(p, f, text, depth + 1)
        return other.uses if other and not other.name else [Mw("", text, f.path, f.line(open_idx))]
    return []


def _trpc(p: _Project, b: _Builder) -> None:
    sources = {path for path, f in p.files.items() if "rocedure" in f.code}
    candidates = [(path, f) for path, f in sorted(p.files.items())
                  if _TRPC_FILE.search(f.code) or any(target in sources for target, _ in f.imports.values())]
    for path, f in candidates:
        if _TRPC_TERMINAL.search(f.skel):
            with guard(p.errors, path, "tRPC extraction"):
                _trpc_file(p, b, path, f)
    for path, f in candidates:
        with guard(p.errors, path, "tRPC extraction"):
            p.unread_procedures += [f"{path}:{f.line(at)}" for at in _unread_procedures(p, f)]
    if p.unread_procedures:
        p.notes.append(f"{len(p.unread_procedures)} tRPC procedures or routers could not be read (first: {p.unread_procedures[0]}).")


def _trpc_file(p: _Project, b: _Builder, path: str, f: JsFile) -> None:
    routers = [(m.start(), lexer.find_matching(f.skel, m.end() - 1), m.group(1)) for m in _TRPC_ROUTER.finditer(f.skel)]
    read = p.procedures_read.setdefault(path, [])
    enclosing: List[int] = []
    for m in _TRPC_PROC.finditer(f.skel):
        constant, member, head = m.groups()
        terminal = None
        chain: List[Tuple[str, int, int]] = []
        for call, _, open_idx, close in _chained_calls(f, m.end()):
            if call in _TRPC_TERMINALS:
                terminal = (call, open_idx, close)
                break
            chain.append((call, open_idx, close))
        procedure = _procedure(p, f, head) if terminal else None
        enclosing = [end for end in enclosing if end > m.start()]
        if terminal is None or procedure is None or len(enclosing) >= _MAX_ROUTER_DEPTH:
            continue
        enclosing.append(terminal[2])
        spans = lexer.split_args(f.skel, terminal[1], terminal[2])
        if not spans or not _may_resolve(p, f, spans[-1]):
            continue
        read.append(m.start(3))
        handler, _ = _handler_from_span(p, f, spans[-1], [])
        name, line = constant or f.code[m.start(2): m.end(2)].strip("'\""), f.line(m.start())
        router = next((name for start, close, name in reversed(routers) if start < m.start() < close), "")
        rname = re.sub(r"(?i)router$", "", router) or posixpath.splitext(posixpath.basename(path))[0]
        low = procedure.name.lower()
        mws = list(procedure.uses)
        if low and (classify_name(procedure.name) not in ("none", "public") or "user" in low):
            mws.append(Mw("", procedure.name, path, line))
        if "admin" in low:
            mws.append(Mw("", "requireRole(admin)", path, line))
        for call, open_idx, close in chain:
            mws += _procedure_uses(p, f, call, open_idx, close)
        body, via, unresolved = b.analyze_handler(handler, id_params=[], request_vars=["input"])
        method = terminal[0].upper()
        ep = b.make(
            kind="rpc", method=method, path=f"{rname}.{name}", framework="trpc", file=path, line=line,
            end_line=f.line(terminal[2]), handler=name, mws=mws, body=body, via=via, unresolved_calls=unresolved,
            chain_resolved=True, id_params=["input"],
        )
        if method == "MUTATION" and "state-changing" not in ep.tags:
            ep.tags = sorted(set(ep.tags) | {"state-changing"})
        base = re.sub(r"\s+", "", head)
        if ep.authn == "none" and "." not in base:
            ep.authn_evidence.append(f"{base} (no authentication middleware)")
        b.out.append(ep)


def _unread_procedures(p: _Project, f: JsFile) -> Iterator[int]:
    """Where a router has an entry whose endpoints this scan did not find."""
    enclosing: List[int] = []
    for m in _TRPC_ROUTER_CALL.finditer(f.skel):
        close = lexer.find_matching(f.skel, m.end())
        enclosing = [end for end in enclosing if end > m.start()]
        if close > 0 and len(enclosing) < _MAX_ROUTER_DEPTH:
            enclosing.append(close)
            yield from _unread_entries(p, f, m.end(), close, _makes_trpc_router(f, m.group(1)))
    for m in _TRPC_MERGE.finditer(f.skel):
        close = lexer.find_matching(f.skel, m.end())
        yield from (start for start, end in (lexer.split_args(f.skel, m.end(), close) if close > 0 else []) if not _traced(p, f, start, end, True))
    for m in _TRPC_CHAIN.finditer(f.skel):
        for call, at, open_idx, close in _chained_calls(f, m.end()):
            spans = lexer.split_args(f.skel, open_idx, close) if call in _TRPC_TERMINALS else []
            if len(spans) > 1 and f.skel[spans[0][0]] in "'\"`" and f.skel[spans[1][0]] == "{":
                yield at


def _makes_trpc_router(f: JsFile, callee: str) -> bool:
    """Whether a function called ``router`` can only be tRPC's: ``createTRPCRouter``, ``t.router``, or one the project defines."""
    return "." in callee or callee == "createTRPCRouter" or callee not in f.packages


def _unread_entries(p: _Project, f: JsFile, open_idx: int, close: int, sure: bool, depth: int = 0) -> Iterator[int]:
    for start, end in lexer.split_args(f.skel, open_idx, close):
        key = _TRPC_KEY.match(f.skel, start, end)
        value = key.end() if key else start
        nested = lexer.find_matching(f.skel, value) if f.skel[value] == "{" and depth < _MAX_ROUTER_DEPTH else -1
        if nested > 0:
            yield from _unread_entries(p, f, value, nested, sure, depth + 1)
        elif not _traced(p, f, value, end, sure):
            yield start


def _traced(p: _Project, f: JsFile, start: int, end: int, sure: bool, depth: int = 0) -> bool:
    """Whether part of a router leads to procedures that were read, or to another router, whose own entries are looked at."""
    read = p.procedures_read.get(f.path, [])
    if bisect_left(read, start) < bisect_left(read, end) or _TRPC_ROUTER_CALL.search(f.skel, start, end) or _TRPC_MERGE.search(f.skel, start, end):
        return True
    if any(_may_resolve(p, f, spans[-1]) for spans in _terminal_args(f, start, end)):
        return False
    if not sure:
        return True  # some other function called `router`, and nothing here looks like a procedure
    lazy = _LAZY_IMPORT.search(f.code, start, end)
    if lazy:
        return _resolve_module(f.path, lazy.group(1), p.fs) in p.files
    made = _TRPC_ROUTER_OF.match(f.skel, start, end)
    reference = _TRPC_REFERENCE.match(f.skel, made.start(2) if made else start, end)
    if reference is None or depth > _MAX_PROCEDURE_DEPTH:
        return False
    found = (f, reference.group(1))
    if reference.group(1) not in f.funcs and _const_span(*found) is None:
        imported = p.imported(*found)
        if imported is None:
            return False
        found = imported
    const = _const_span(*found)
    return const is None or _traced(p, found[0], const[0], const[1], True, depth + 1)


def _terminal_args(f: JsFile, start: int, end: int) -> Iterator[List[Tuple[int, int]]]:
    """The arguments of each ``query``, ``mutation``, or ``subscription`` call in part of a file."""
    for m in _TRPC_TERMINAL.finditer(f.skel, start, end):
        close = lexer.find_matching(f.skel, m.end() - 1)
        spans = lexer.split_args(f.skel, m.end() - 1, close) if close > 0 else []
        if spans:
            yield spans


def _may_resolve(p: _Project, f: JsFile, span: Tuple[int, int]) -> bool:
    """Whether an argument can be a procedure's resolver: a function, or an expression that may lead to one."""
    return _leads_to_function(p, f, span) or bool(re.match(r"(?!(?:true|false|null|undefined)\b)[A-Za-z_$]", f.skel[span[0]: span[1]]))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def parse_js(files: FileSet, config: Config) -> _Project:
    """Parse every JS and TS source once. The result is read-only, so HTTP and agent extraction can share it."""
    return _Project(files, config)


def extract_js(files: FileSet, config: Config, project: Optional[_Project] = None) -> JsResult:
    p = project if project is not None else _Project(files, config)
    b = _Builder(p)
    _express_family(p, b)
    _nest(p, b)
    next_mw = _next(p, b)
    _trpc(p, b)
    errors = list(p.errors)
    for path, f in sorted(p.files.items()):
        if f.unterminated is not None:
            errors.append(f"{path}: a comment, string, or template on line {f.unterminated} has no end; nothing after it was assessed")
        elif f.malformed and not path.endswith((".jsx", ".tsx")):
            errors.append(f"{path}: unbalanced brackets; results for this file may be incomplete")
    eps = _dedupe_entrypoints(b.out)
    eps.sort(key=lambda e: (e.file, e.line, e.id))
    return JsResult(entrypoints=eps, parse_errors=errors, files=p.files, next_middleware=next_mw, notes=list(p.notes),
                    unread_routes=len(p.unextracted) + len(p.unread_handlers) + len(p.unread_procedures))


def _dedupe_entrypoints(eps: List[Entrypoint]) -> List[Entrypoint]:
    seen: Dict[str, int] = {}
    out: List[Entrypoint] = []
    for ep in eps:
        key = f"{ep.id}@{ep.file}:{ep.line}"
        if key in seen:
            continue
        seen[key] = 1
        out.append(ep)
    return out
