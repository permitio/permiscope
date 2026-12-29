"""Helpers shared by rule modules: language sets, parsed-file iteration, and scope lookup."""

from __future__ import annotations

import ast
import re
from bisect import bisect_left, bisect_right, insort
from functools import lru_cache
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from .. import lexer
from ..extract_py import _call_name, _str
from ..model import Entrypoint
from . import ScanContext, py_function_at

JS = {"javascript", "typescript"}
PY = {"python"}
CODE = JS | PY
CONFIG_LANGS = {"json", "yaml", "toml", "dotenv", "ini"}
REQUEST_KINDS = ("http", "server-action", "rpc")
TOOL_KINDS = ("mcp-tool", "agent-tool")
WRITE_OPS = ("create", "update", "delete")
HTTP_TRANSPORTS = ("streamable-http", "sse", "http")
# A query on a membership-like model, in JavaScript or Python ORMs.
MEMBER_QUERY = re.compile(r"(?i)(?<![\w$])[\w$]*(?:member|workspace|organi[sz]ation|tenant|team|org)\w*\s*(?:\.\s*(?:objects|query)\s*)?"
                           r"\.\s*(find\w*|count|get\w*|filter\w*|exists|aggregate)\s*\(|\bget_object_or_404\s*\(\s*\w*Member\w*")


_LINE_END = re.compile(r"\n")


@lru_cache(maxsize=128)
def _starts(pattern: "re.Pattern[str]", text: str) -> List[int]:
    return [m.start() for m in pattern.finditer(text)]


def first_between(pattern: "re.Pattern[str]", text: str, start: int, end: int) -> int:
    """Where the first match that starts in ``text[start:end]`` is, or -1. The text is read once per pattern, so a rule
    can ask at every call site of a file."""
    at = _starts(pattern, text)
    i = bisect_left(at, start)
    return at[i] if i < len(at) and at[i] < end else -1


def found_between(pattern: "re.Pattern[str]", text: str, start: int, end: int) -> bool:
    return first_between(pattern, text, start, end) >= 0


@lru_cache(maxsize=128)
def _by_name(pattern: "re.Pattern[str]", text: str) -> Dict[str, Tuple[List[int], List["re.Match[str]"]]]:
    out: Dict[str, Tuple[List[int], List["re.Match[str]"]]] = {}
    for m in pattern.finditer(text):
        at, found = out.setdefault(m.group(1), ([], []))
        at.append(m.start())
        found.append(m)
    return out


def named_between(pattern: "re.Pattern[str]", text: str, name: str, start: int, end: int) -> List["re.Match[str]"]:
    """Matches that start in ``text[start:end]`` and whose first group is ``name``. The text is read once for every name."""
    at, found = _by_name(pattern, text).get(name, ([], []))
    return found[bisect_left(at, start):bisect_left(at, end)]


def last_named(pattern: "re.Pattern[str]", text: str, name: str, start: int, end: int) -> Optional["re.Match[str]"]:
    at, found = _by_name(pattern, text).get(name, ([], []))
    i = bisect_left(at, end) - 1
    return found[i] if i >= 0 and at[i] >= start else None


def js_files(ctx: ScanContext) -> Iterator[Any]:
    for path in ctx.paths(JS):
        f = ctx.js_files.get(path)
        if f is not None:
            yield f


def py_modules(ctx: ScanContext) -> Iterator[Any]:
    for path in ctx.paths(PY):
        mod = ctx.py_modules.get(path)
        if mod is not None and mod.tree is not None:
            yield mod


def request_entrypoints(ctx: ScanContext) -> Iterator[Any]:
    return (e for e in ctx.entrypoints if e.kind in REQUEST_KINDS)


def tool_entrypoints(ctx: ScanContext) -> Iterator[Any]:
    return (e for e in ctx.entrypoints if e.kind in TOOL_KINDS)


def names(items: List[str], limit: int = 5) -> str:
    """``a``, ``b`` and 3 more."""
    uniq = list(dict.fromkeys(items))
    shown = ", ".join(f"`{i}`" for i in uniq[:limit])
    return shown + (f" and {len(uniq) - limit} more" if len(uniq) > limit else "")


def imports(f: Any, *modules: str) -> bool:
    names = "|".join(re.escape(m) for m in modules)
    return re.search(rf"(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*)['\"](?:{names})(?:/[^'\"]*)?['\"]", f.code) is not None


def js_names(f: Any, *modules: str) -> Tuple[Set[str], Dict[str, Set[str]]]:
    """Local names of a package: names bound to the whole package, and for each exported function its local names."""
    return _js_names(f.code, modules)


@lru_cache(maxsize=256)
def _js_names(code: str, modules: Tuple[str, ...]) -> Tuple[Set[str], Dict[str, Set[str]]]:
    mods = "|".join(re.escape(m) for m in modules)
    whole: Set[str] = set()
    parts: Dict[str, Set[str]] = {}

    def named(inner: str, sep: str) -> None:
        for piece in inner.split(","):
            orig, _, local = (x.strip() for x in piece.replace("type ", "").partition(sep))
            if orig:
                parts.setdefault(orig, set()).add(local or orig)

    # A clause ends at the next `import` and is bounded, so an unfinished one is not read again for every keyword.
    for m in re.finditer(rf"\bimport(?=[\s{{*])((?:(?!\bimport\b)[^'\";]){{1,2000}}?)\bfrom\s*['\"](?:{mods})['\"]", code):
        clause = re.sub(r"^type\s+", "", m.group(1).strip())
        whole.update(re.findall(r"^([A-Za-z_$][\w$]*)|\*\s*as\s+([A-Za-z_$][\w$]*)", clause)[0]
                     if not clause.startswith("{") else ())
        braces = re.search(r"\{([^}]*)\}", clause)
        if braces:
            named(braces.group(1), " as ")
    for m in re.finditer(rf"\b(?:const|let|var)\s+(\{{[^{{}}]{{0,2000}}\}}|[\w$]+)\s*=\s*(?:await\s+import|require)\s*\(\s*"
                         rf"['\"](?:{mods})['\"]\s*\)(?:\s*\.\s*([\w$]+))?", code):
        lhs, member = m.groups()
        if lhs.startswith("{"):
            named(lhs[1:-1], ":")
        elif member and member != "default":
            parts.setdefault(member, set()).add(lhs)
        else:
            whole.add(lhs)
    whole.discard("")
    return whole, parts


def js_call(f: Any, member: str, *modules: str, usual: Sequence[str] = ()) -> "re.Pattern[str]":
    """Matches a call of ``member`` from a package, under the names ``f`` gives the package and the ``usual`` ones."""
    whole, parts = js_names(f, *modules)
    spaces = "|".join(sorted(re.escape(n) for n in whole | set(usual)))
    local = "|".join(sorted(re.escape(n) for n in parts.get(member, ()))) or r"(?!)"
    return re.compile(rf"(?<![\w$])(?:{spaces or r'(?!)'})\s*\.\s*{member}\s*\(|(?<![\w$.])(?:{local})\s*\(")


JWT_NAMES = ("jwt", "jsonwebtoken", "JWT")


def jsonwebtoken_call(f: Any, member: str) -> "re.Pattern[str]":
    return js_call(f, member, "jsonwebtoken", usual=JWT_NAMES)


_FN_OPEN = re.compile(r"=>\s*\{|\bfunction\b(?:(?!\bfunction\b)[^{;]){0,1000}?\)\s*(?::[^{;=]{1,200})?\{")


@lru_cache(maxsize=64)
def _function_bodies(skel: str) -> Tuple[Tuple[int, int, int], ...]:
    """``(start, opening brace, end)`` of every function with a body, in order."""
    found = ((m.start(), m.end() - 1, lexer.find_matching(skel, m.end() - 1)) for m in _FN_OPEN.finditer(skel))
    return tuple((start, brace, close + 1) for start, brace, close in found if close >= 0)


@lru_cache(maxsize=64)
def _body_braces(skel: str) -> List[int]:
    return [brace for _, brace, _ in _function_bodies(skel)]


def js_body_start(f: Any, start: int, end: int) -> int:
    """Where the body of the first function that opens in ``code[start:end]`` begins, or -1."""
    braces = _body_braces(f.skel)
    i = bisect_left(braces, start)
    return braces[i] + 1 if i < len(braces) and braces[i] < end else -1


class _Around:
    """Which of many spans ``(first, end, size, what)`` is the smallest and which the largest around an offset."""

    def __init__(self, spans: Iterable[Tuple[int, int, int, Any]]) -> None:
        spans = list(spans)
        opening: Dict[int, List[Tuple[int, int]]] = {}
        closing: Dict[int, List[Tuple[int, int]]] = {}
        for i, (first, end, size, _) in enumerate(spans):
            if first < end:
                opening.setdefault(first, []).append((size, i))
                closing.setdefault(end, []).append((size, i))
        self.places = sorted({*opening, *closing})
        self.around: List[Optional[Tuple[Any, Any]]] = []
        active: List[Tuple[int, int]] = []
        for place in self.places:
            for span in closing.get(place, ()):
                del active[bisect_left(active, span)]
            for span in opening.get(place, ()):
                insort(active, span)
            self.around.append((spans[active[0][1]][3], spans[active[-1][1]][3]) if active else None)

    def at(self, offset: int) -> Optional[Tuple[Any, Any]]:
        i = bisect_right(self.places, offset) - 1
        return self.around[i] if i >= 0 else None


def _js_around(f: Any) -> Tuple[_Around, _Around, _Around]:
    """The functions of a file; its functions and arrow expressions; and the names of its functions."""
    found = f.__dict__.get("_around")
    if found is None:
        named = [(fn.start, fn.body_end, fn.body_end - fn.start, fn) for fn in f.funcs.values()]
        functions = [(a, b, size, (a, b)) for a, b, size, _ in named]
        functions += [(brace, end, end - start, (start, end)) for start, brace, end in _function_bodies(f.skel)]
        arrows = [(a, b, b - a, (a, b)) for a, b in _arrow_expressions(f.skel)]
        found = f.__dict__["_around"] = (
            _Around(functions), _Around(functions + arrows), _Around([(a, b, size, fn.name) for a, b, size, fn in named]))
    return found


def js_scopes(f: Any, offset: int) -> Tuple[Tuple[int, int], Tuple[int, int]]:
    """The innermost and the outermost function around ``offset``; the whole file if there is none."""
    whole = (0, len(f.code))
    return _js_around(f)[0].at(offset) or (whole, whole)


_CONTINUES = re.compile(r"\s*[.?:&|+*/%=)\],}]")


@lru_cache(maxsize=256)
def _arrow_expressions(skel: str) -> Tuple[Tuple[int, int], ...]:
    """Spans of arrow functions without braces, ``(x) => f(x)``."""
    out = []
    for m in re.finditer(r"=>\s*(?=[^\s{])", skel):
        depth, i, stop = 0, m.end(), min(len(skel), m.end() + 4000)
        while i < stop:
            ch = skel[i]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            if depth < 0 or (depth == 0 and ch in ",;"):
                break
            if depth == 0 and ch == "\n" and not _CONTINUES.match(skel, i):
                break
            i += 1
        out.append((m.start(), i))
    return tuple(out)


def _js_flow(f: Any, offset: int) -> Tuple[int, int]:
    around = _js_around(f)[1].at(offset)
    return around[0] if around else (0, len(f.code))


def js_same_flow(f: Any, offset: int, others: Sequence[int]) -> bool:
    """The innermost function of ``offset`` contains one of ``others``, or the other way around: a callback and its caller,
    not two sibling routes. ``others`` is in order, and the same list for every call site that asks."""
    start, end = _js_flow(f, offset)
    i = bisect_left(others, start)
    if i < len(others) and others[i] < end:
        return True
    flows = f.__dict__.setdefault("_flows", {})
    if id(others) not in flows:  # kept with the list itself, so that its id stays taken
        flows[id(others)] = (others, _Around([(a, b, b - a, True) for a, b in {_js_flow(f, at) for at in others}]))
    return flows[id(others)][1].at(offset) is not None


def js_function_name(f: Any, offset: int) -> str:
    """Name of the innermost named function containing ``offset`` ("" if none)."""
    around = _js_around(f)[2].at(offset)
    return around[0] if around else ""


def js_args(f: Any, open_idx: int, close_idx: int) -> List[str]:
    return [f.code[a:b] for a, b in lexer.split_args(f.skel, open_idx, close_idx)]


def option_present(f: Any, args: List[str], idx: int, key: str) -> bool:
    """True when the options argument mentions ``key`` (or is a variable and the file mentions it)."""
    if len(args) <= idx:
        return False
    text = args[idx]
    if re.search(rf"\b{key}\b", text):
        return True
    return bool(re.fullmatch(r"\s*[\w$.]+\s*", text)) and found_between(re.compile(rf"\b{key}\b"), f.code, 0, len(f.code))


_JS_ASSIGNED = re.compile(r"(?<![\w$.])([\w$]+)(?=\s*(?::[^=\n]{1,200})?=(?![=>])\s*(?:await\s+)?([^\s])([\w$.]*\s*\(?))")
_JS_OBJECT = re.compile(r"\b(?:const|let|var)\s+([\w$]+)(?=\s*(?::[^=\n]{1,200})?=\s*\{)")


def js_set_elsewhere(f: Any, offset: int, args: List[str], options_at: int = 2) -> bool:
    """A token's payload or options are built by a call, or the options are declared in another file."""
    payload = args[0].strip() if args else ""
    options = args[options_at].strip() if 0 <= options_at < len(args) else ""
    if re.match(r"(?:await\s+)?[\w$.]+\s*\(", payload):
        return True
    if "..." in payload and re.search(r"\.\.\.\s*(?:await\s+)?[\w$.]+\s*\(", payload):
        return True
    if re.fullmatch(r"[\w$]+", payload):
        assigned = last_named(_JS_ASSIGNED, f.skel, payload, js_scopes(f, offset)[-1][0], offset)
        if assigned and assigned.group(2) != "{" and assigned.group(3).endswith("("):
            return True
    if "..." in options:
        return True
    name = re.match(r"[A-Za-z_$][\w$]*", options)
    return name is not None and last_named(_JS_OBJECT, f.skel, name.group(0), 0, len(f.skel)) is None


def py_assigned(mod: Any, scope: ast.AST) -> Dict[str, List[ast.AST]]:
    """The values assigned to each variable of a function or module, read once per scope."""
    memo = mod.__dict__.setdefault("_assigned", {})
    if scope not in memo:
        values: Dict[str, List[ast.AST]] = {}
        for n in ast.walk(scope):
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                    if isinstance(t, ast.Name):
                        values.setdefault(t.id, []).append(n.value)
        memo[scope] = values
    return memo[scope]


def is_const(node: Optional[ast.AST], value: Any) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


_PY_JWT = (("jose.jwt", "jose"), ("jwt", "pyjwt"))


def py_jwt_callee(mod: Any, call: ast.Call) -> Optional[Tuple[str, str]]:
    """``(library, function)`` when the call is a PyJWT or python-jose function, under any import name."""
    head, _, rest = (_call_name(call) or "").partition(".")
    target = mod.imports.get(head)
    if not target:
        return None
    full = f"{target}.{rest}" if rest else target
    for module, lib in _PY_JWT:
        if full.startswith(module + ".") and "." not in full[len(module) + 1:]:
            return lib, full[len(module) + 1:]
    return None


def py_lines_span(mod: Any, first: int, last: int) -> Tuple[int, int]:
    """Where the lines ``first`` to ``last`` of a module start and end in its ``code``."""
    ends = _starts(_LINE_END, mod.code)
    start = ends[first - 2] + 1 if 2 <= first <= len(ends) + 1 else 0
    return start, ends[last - 1] if last <= len(ends) else len(mod.code)


def py_func_span(mod: Any, line: int) -> Tuple[int, int]:
    """Where the function around ``line`` starts and ends in ``mod.code``; the whole module if there is none."""
    fn = py_function_at(mod, line)
    return (0, len(mod.code)) if fn is None else py_lines_span(mod, fn.lineno, fn.end_lineno or fn.lineno)


def py_func_code(mod: Any, line: int) -> str:
    return mod.code[slice(*py_func_span(mod, line))]


_STUB_EFFECT = re.compile(r"\b(?:await|delete|if|for|while|switch|try|req|request|params|body|query)\b|\+\+|--|`|(?<![=!<>])=(?![=>])")
_STUB_JS_CALLS = frozenset({
    "Response", "NextResponse", "Headers", "json", "send", "sendStatus", "status", "code", "end",
    "text", "body", "html", "NotFoundException", "MethodNotAllowedException", "GoneException",
    "NotImplementedException",
})
_STUB_JS_STATUS_ALL = re.compile(
    r"\b(?:404|405|410|501)\b|NotFoundException|MethodNotAllowedException|GoneException|NotImplementedException"
)
_STUB_JS_STATUS_READ = re.compile(r"\b204\b")
_STUB_PY_RESP = frozenset({
    "Response", "PlainTextResponse", "JSONResponse", "HttpResponse", "HttpResponseNotAllowed",
    "HttpResponseNotFound", "HttpResponseGone", "make_response", "jsonify",
})
_STUB_PY_STOPS = frozenset({"abort", "HTTPException", "Http404", "NotImplementedError"})
_STUB_PY_NAMED = frozenset({"HttpResponseNotAllowed", "HttpResponseNotFound", "HttpResponseGone"})
_STUB_PY_STATUSES_ALL = frozenset({404, 405, 410, 501})


def _py_has_stub_status(node: ast.AST, allow_204: bool) -> bool:
    statuses = _STUB_PY_STATUSES_ALL | ({204} if allow_204 else set())
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, int) and not isinstance(sub.value, bool) and sub.value in statuses:
            return True
        if isinstance(sub, ast.Call):
            leaf = (_call_name(sub) or "").split(".")[-1]
            if leaf in _STUB_PY_NAMED:
                return True
    return False


def _outer_bodies(f: Any, start: int, end: int) -> List[Tuple[int, int]]:
    """The bodies, without their braces, of the functions in ``code[start:end]`` that are not inside another one."""
    bodies = [(brace + 1, close - 1) for _, brace, close in _function_bodies(f.skel)]
    bodies += [(arrow + 2, close) for arrow, close in _arrow_expressions(f.skel)]
    bodies += [(fn.body_start + 1, fn.body_end - 1) for fn in f.funcs.values() if f.skel[fn.body_start] == "{"]
    out: List[Tuple[int, int]] = []
    for body in sorted(b for b in bodies if start <= b[0] < end):
        if not out or body[0] >= out[-1][1]:
            out.append(body)
    return out


_STATIC_PAGE_CALLS = {"HTMLResponse", "FileResponse", "send_file", "render_template"}
_STATIC_JS_PAGE = re.compile(r"(?:return\s+)?(?:await\s+)?[\w$]+\s*(?:\.\s*(?:status|type|set|header)\s*\([^()\n]{0,100}\)\s*){0,3}"
                             r"\.\s*sendFile\s*\(\s*(['\"])[^'\"()\n]{0,200}\.html\1\s*\)")


def is_static_page(ctx: ScanContext, ep: Entrypoint) -> bool:
    """Whether all that ``ep`` does is to send one page that the code names or spells out, so there is nothing to protect."""
    if ep.method != "GET" or ep.data_ops:
        return False
    f, mod = ctx.js_files.get(ep.file), ctx.py_modules.get(ep.file)
    if f is not None:
        start = f.lines.line_start(ep.line)
        bodies = [f.code[a:b].strip().rstrip(";").strip() for a, b in _outer_bodies(f, start, start + len(ctx.entrypoint_code(ep)))]
        return bool(bodies) and all(_STATIC_JS_PAGE.fullmatch(body) for body in bodies)
    fn = py_function_at(mod, ep.end_line) if mod is not None else None
    if fn is None or fn.name != (ep.handler or "").split(".")[-1]:
        return False
    page = [s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))]
    call = page[0].value if len(page) == 1 and isinstance(page[0], ast.Return) else None
    if not isinstance(call, ast.Call) or call.keywords or len(call.args) != 1 or (
            _call_name(call) or "").split(".")[-1] not in _STATIC_PAGE_CALLS:
        return False
    page_text = _str(call.args[0]) or ""
    return page_text.endswith(".html") or page_text.lstrip().startswith("<")


def is_stub_handler(ctx: ScanContext, ep: Entrypoint) -> bool:
    """Whether ``ep`` is a single-statement no-op stub returning/throwing a static 404/405/410/501 (or read-only 204)."""
    if ep.data_ops or ep.capabilities:
        return False
    allow_204 = ep.method in ("GET", "HEAD", "OPTIONS")
    f = ctx.js_files.get(ep.file)
    if f is not None:
        start_off = f.lines.line_start(ep.line)
        end_off = start_off + len(ctx.entrypoint_code(ep))
        codes = []
        for body, end in _outer_bodies(f, start_off, end_off):
            code, skel = (text[body:end].strip().rstrip(";").strip() for text in (f.code, f.skel))
            calls = (m.group(1).split(".")[-1] for m in re.finditer(r"([\w$.]+)\s*\(", skel))
            if ";" in skel or _STUB_EFFECT.search(skel) or any(c not in _STUB_JS_CALLS for c in calls):
                return False
            codes.append(code)
        return any(_STUB_JS_STATUS_ALL.search(c) or (allow_204 and _STUB_JS_STATUS_READ.search(c)) for c in codes)
    mod = ctx.py_modules.get(ep.file)
    if mod is not None:
        fn = py_function_at(mod, ep.end_line)  # ``ep.line`` can be the line of a decorator
        if fn is None or fn.name != (ep.handler or "").split(".")[-1]:
            return False
        stmts = [s for s in fn.body if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))]
        if len(stmts) != 1:
            return False
        stmt = stmts[0]
        if any(isinstance(sub, ast.Name) and sub.id in ("request", "req") for sub in ast.walk(stmt)):
            return False
        calls = {(_call_name(sub) or "").split(".")[-1] for sub in ast.walk(stmt) if isinstance(sub, ast.Call)}
        if calls - _STUB_PY_RESP - _STUB_PY_STOPS:
            return False
        if isinstance(stmt, ast.Return) and stmt.value is not None:
            return _py_has_stub_status(stmt.value, allow_204)
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            if (_call_name(stmt.value) or "").split(".")[-1] == "abort":
                return _py_has_stub_status(stmt.value, allow_204)
        if isinstance(stmt, ast.Raise) and isinstance(stmt.exc, ast.Call):
            leaf = (_call_name(stmt.exc) or "").split(".")[-1]
            if leaf in ("Http404", "NotImplementedError"):
                return True
            if leaf == "HTTPException":
                return _py_has_stub_status(stmt.exc, allow_204)
    return False
