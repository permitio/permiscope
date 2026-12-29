"""Authentication rules: PSC-AUTHN-001 .. PSC-AUTHN-020."""

from __future__ import annotations

import ast
import base64
import json
import re
from bisect import bisect_left
from collections import Counter
from functools import lru_cache
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from .. import catalog, discover, lexer
from ..extract_py import _call_name, _kw, _str
from ..model import Entrypoint, Finding, Library
from ..redact import SECRET_PATTERNS
from ..signals import CAPABILITY_URL, CLIENT_DIRECTIVE, IDENTITY_TOKEN, WEBHOOK_VERIFY, name_words
from . import RuleMeta, ScanContext, rule
from .common import (
    CONFIG_LANGS, JS, MEMBER_QUERY, PY, REQUEST_KINDS, first_between, found_between, imports, is_const, is_static_page,
    is_stub_handler, js_args, js_body_start, js_files, js_function_name, js_names, js_same_flow, js_scopes, js_set_elsewhere,
    jsonwebtoken_call, last_named, named_between, option_present, py_assigned, py_func_span, py_function_at, py_jwt_callee, py_modules,
)
from .tokens import _issues


def _meta(n: int, title: str, kind: str, severity: str, topics: str, standards: str, summary: str,
          remediation: str, tests: Tuple[str, ...], verify: Tuple[str, ...] = ()) -> RuleMeta:
    return RuleMeta(
        id=f"PSC-AUTHN-{n:03d}", title=title, category="authentication", kind=kind, severity=severity,
        summary=summary, remediation=remediation, standards=tuple(standards.split()), topics=tuple(topics.split()),
        tests=tests, verify=verify,
    )


# ---------------------------------------------------------------------------
# JWT helpers
# ---------------------------------------------------------------------------

def _py_jwt_calls(ctx: ScanContext, attr: str) -> Iterator[Tuple[Any, str, ast.Call]]:
    for mod in py_modules(ctx):
        for node in ast.walk(mod.tree):
            if isinstance(node, ast.Call):
                callee = py_jwt_callee(mod, node)
                if callee and callee[1] == attr:
                    yield mod, callee[0], node


def _py_options(mod: Any, call: ast.Call) -> Dict[str, Tuple[ast.AST, ast.AST]]:
    """The ``options`` dict of a decode call, followed through a variable of the function or module."""
    opt = _kw(call, "options")
    if isinstance(opt, ast.Name):
        fn = py_function_at(mod, call.lineno)
        for scope in (fn, mod.tree):
            assigned = py_assigned(mod, scope).get(opt.id) if scope is not None else None
            if assigned:
                opt = assigned[-1]
                break
    out: Dict[str, Tuple[ast.AST, ast.AST]] = {}
    if isinstance(opt, ast.Dict):
        for k, v in zip(opt.keys, opt.values):
            s = _str(k)
            if s is not None and k is not None:
                out[s] = (k, v)
    return out


_AUTH_COOKIE_NAME = re.compile(r"(?i)sess|auth|token|jwt|\bsid\b|refresh|access|remember|login|user|identity|csrf|xsrf")


# ---------------------------------------------------------------------------
# PSC-AUTHN-001 JWT accepted without signature verification
# ---------------------------------------------------------------------------

M001 = _meta(
    1, "JWT accepted without signature verification", "vulnerability", "critical", "identity-assertion",
    "cwe:347 asvs:9.1.1 rfc:8725#3.3",
    "A token's claims are trusted after decoding it without checking the signature, so anyone can forge identity.",
    "Verify the signature with the issuer's key before trusting any claim: `jwt.verify(token, key, { algorithms: "
    "['RS256'], audience, issuer })` (jsonwebtoken), `jwtVerify` (jose), or `jwt.decode(token, key, algorithms=[...], "
    "audience=...)` (PyJWT). Use decode-only helpers just to read the header (for example `kid`) before verifying.",
    ("A token signed with a different key is rejected with 401.", "A token with `alg: none` is rejected with 401."),
)

_JS_DECODE_JWT = re.compile(r"(?<![\w$])(?:jwt|jose)\s*\.\s*decodeJwt\s*\(|(?<![\w$.])decodeJwt\s*\(")
_JS_VERIFIER = re.compile(r"(?i)(?<![\w$])[\w$]*(?:verif|validat)[\w$]*\s*\(")
_MINTS = r"[^;\n]{0,300}?(?<![\w$])[\w$]*(?i:sign|issue|generate|create|mint)[\w$]*\s*\("
_HEADER_ONLY = re.compile(r"\s*(?:as\s+[\w<>\[\].| ]+)?\)?\s*[?!]?\s*\.\s*header\b")
_IDENTITY_SINK = re.compile(r"req\s*\.\s*user|res\s*\.\s*locals|ctx\s*\.\s*state|\breturn\b|\buser\b|\bsession\b|\bclaims\b")
_REQUEST_IDENTITY = (r"(?:\breq(?:uest)?\s*\.\s*(?:user|auth|session\s*\.\s*\w+)|\bres\s*\.\s*locals\s*\.\s*\w+"
                     r"|\bctx\s*\.\s*(?:state\s*\.\s*)?(?:user|auth))\s*=\s*(?:await\s+)?")


@lru_cache(maxsize=64)
def _js_verifier_calls(skel: str, code: str) -> Tuple[Tuple[int, str], ...]:
    """Every verify or validate call, with its arguments without white space."""
    return tuple((m.start(), re.sub(r"\s+", "", code[o:c])) for m, o, c in lexer.iter_calls(skel, _JS_VERIFIER))


@lru_cache(maxsize=64)
def _js_verified_names(skel: str, code: str) -> Dict[str, List[int]]:
    """Each variable that a verify or validate call takes, with where those calls are."""
    out: Dict[str, List[int]] = {}
    for at, args in _js_verifier_calls(skel, code):
        for name in set(re.findall(r"(?<![\w$.])[\w$]+", args)):
            out.setdefault(name, []).append(at)
    return out


@lru_cache(maxsize=256)
def _js_verifies_text(skel: str, code: str, token: str) -> List[int]:
    return [at for at, args in _js_verifier_calls(skel, code) if token in args]


_JS_MINTED = re.compile(rf"(?<![\w$.])([\w$]+)(?=\s*(?::[^=\n]{{1,200}})?=(?!=)\s*{_MINTS})")


def _js_verifies_elsewhere(f: Any, offset: int, token: str) -> bool:
    """A verify or validate call in the same flow takes the same token, or this code just minted the token."""
    wanted = re.sub(r"\s+", "", token)
    if not re.fullmatch(r"[\w$]+", wanted):
        return js_same_flow(f, offset, _js_verifies_text(f.skel, f.code, wanted))
    if last_named(_JS_MINTED, f.skel, wanted, js_scopes(f, offset)[0][0], offset):
        return True
    return js_same_flow(f, offset, _js_verified_names(f.skel, f.code).get(wanted, _NOWHERE))


_NOWHERE: List[int] = []
_JS_NAME = re.compile(r"(?<![\w$.])([\w$]+)")
_READS_HEADER = re.compile(r"\s*[?!]?\s*\.\s*header\b")
_HARMLESS_USE = re.compile(r"\s*(?:[?!]?\s*\.\s*header\b|&&|[!=]==?\s*null\b)")


@lru_cache(maxsize=256)
def _js_uses(skel: str, name: str) -> Tuple[List[int], List[int], List[int]]:
    """Where a variable is used, and up to each use how many do more than read the token header, and how many read it."""
    at, more, header = [], [0], [0]
    for m in named_between(_JS_NAME, skel, name, 0, len(skel)):
        at.append(m.start())
        more.append(more[-1] + (_HARMLESS_USE.match(skel, m.end()) is None and skel[m.start() - 1:m.start()] != "!"))
        header.append(header[-1] + (_READS_HEADER.match(skel, m.end()) is not None))
    return at, more, header


def _js_reads_header_only(f: Any, offset: int, close: int) -> bool:
    """Only the token header is used, to choose the key (``kid``) before verifying."""
    if _HEADER_ONLY.match(f.skel, close + 1):
        return True
    before = f.skel[max(0, offset - 200):offset]
    if re.search(r"\{\s*header\s*(?::[^}=]*)?\}\s*=\s*\(?$", before):
        return True
    var = re.search(r"(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]+)?=\s*\(?$", before)
    if not var:
        return False
    at, more, header = _js_uses(f.skel, var.group(1))
    i, j = bisect_left(at, close), bisect_left(at, js_scopes(f, offset)[0][1])
    return more[i] == more[j] and header[i] < header[j]


_JS_ROUTING_USE = re.compile(r"\s*[?!]?\s*\.\s*(iss|aud|azp)\b(?:\s*[!=]==?|\s*[?!]?\s*\.\s*(?:startsWith|endsWith|includes)\s*\()"
                             r"|\s*(?:&&|\)|[!=]==?\s*null\b)")
_JS_RETURN = re.compile(r"\breturn\b\s*([^;\n}]*)")
_JS_TRUTH = re.compile(r"\s*(?:true|false)\s*$|[^;\n]*(?:[!=]==?|\.\s*(?:startsWith|endsWith|includes)\s*\()")


def _js_only_routes(f: Any, offset: int, close: int) -> bool:
    """A predicate that compares the issuer or audience and returns a boolean, to choose who verifies the token."""
    start, end = js_scopes(f, offset)[0]
    var = re.search(r"(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]+)?=\s*\(?$", f.skel[max(0, offset - 200):offset])
    if not var or _PROVES.search(js_function_name(f, offset)):
        return False
    compared = False
    for use in named_between(_JS_NAME, f.skel, var.group(1), close, end):
        routes = _JS_ROUTING_USE.match(f.skel, use.end())
        if routes is None and f.skel[use.start() - 1:use.start()] != "!":
            return False
        compared = compared or (routes is not None and routes.group(1) is not None)
    return compared and all(_JS_TRUTH.match(r) for r in _JS_RETURN.findall(f.skel, start, end))


_JS_READS_TIME = re.compile(r"\s*(?:as\s+[\w<>\[\].| ]+\)\s*)?[?!]?\s*\.\s*(?:exp|iat|nbf)\b(?!\s*=(?!=))")
# The decoded value itself is tested, not one of its claims: `!claims`, `if (claims)`, `typeof claims`, `claims && ...`.
_JS_PRESENCE_BEFORE = re.compile(r"(?:!|\btypeof\s|\bif\s*\()\s*$")
_JS_PRESENCE_AFTER = re.compile(r"\s*(?:&&|[!=]==?\s*(?:null|undefined)\b)")


def _js_tests_presence(skel: str, use: "re.Match[str]") -> bool:
    return _JS_PRESENCE_AFTER.match(skel, use.end()) is not None or (
        _JS_PRESENCE_BEFORE.search(skel[max(0, use.start() - 20):use.start()]) is not None
        and re.match(r"\s*[?!]?\s*[.\[]", skel[use.end():use.end() + 20]) is None)


def _js_only_times(f: Any, offset: int, close: int) -> bool:
    """Only the token's times are read, which is how a client decides when to renew a token it holds."""
    if _PROVES.search(js_function_name(f, offset)):
        return False
    if _JS_READS_TIME.match(f.skel, close + 1):
        return True
    before = f.skel[max(0, offset - 200):offset]
    picked = re.search(r"\{([^{}]*)\}\s*(?::[^=\n]+)?=\s*\(?$", before)
    if picked:
        return {part.split(":")[0].split("=")[0].strip() for part in picked.group(1).split(",") if part.strip()} <= _TIME_CLAIMS
    var = re.search(r"(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]+)?=\s*\(?$", before)
    reads = False
    for use in named_between(_JS_NAME, f.skel, var.group(1), close, js_scopes(f, offset)[0][1]) if var else ():
        if _JS_READS_TIME.match(f.skel, use.end()):
            reads = True
        elif not _js_tests_presence(f.skel, use):
            return False
    return reads


def _js_decodes(f: Any) -> Iterator[Tuple[int, int, List[str]]]:
    """Calls that read a JWT's claims without checking its signature: ``(offset, closing bracket, arguments)``."""
    for m, o, c in lexer.iter_calls(f.skel, jsonwebtoken_call(f, "decode")):
        yield m.start(), c, js_args(f, o, c)
    if imports(f, "jose"):
        for m, o, c in lexer.iter_calls(f.skel, _JS_DECODE_JWT):
            yield m.start(), c, js_args(f, o, c)


_JS_IDENTITY_FROM = re.compile(_REQUEST_IDENTITY + r"([\w$]+)\b")


def _js_decode_library(f: Any) -> Iterator[Tuple[int, int, List[str]]]:
    """``jwt-decode`` calls whose result becomes the request's identity; in a browser decoding alone is fine."""
    whole, parts = js_names(f, "jwt-decode")
    local = whole | parts.get("jwtDecode", set()) | parts.get("default", set())
    if not local or CLIENT_DIRECTIVE.match(f.code):
        return
    call = re.compile(rf"(?<![\w$.])(?:{'|'.join(sorted(map(re.escape, local)))})\s*(?:<[^>(]*>)?\s*\(")
    for m, o, c in lexer.iter_calls(f.skel, call):
        before = f.skel[max(0, m.start() - 120):m.start()]
        var = re.search(r"(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]+)?=\s*$", before)
        end = js_scopes(f, m.start())[0][1]
        if re.search(_REQUEST_IDENTITY + r"$", before) or (
                var and last_named(_JS_IDENTITY_FROM, f.skel, var.group(1), c, end)):
            yield m.start(), c, js_args(f, o, c)


def _py_unverified(mod: Any, call: ast.Call) -> bool:
    opts = _py_options(mod, call)
    return ("verify_signature" in opts and is_const(opts["verify_signature"][1], False)) or is_const(_kw(call, "verify"), False)


def _py_verified_decode_nearby(mod: Any, node: ast.Call) -> bool:
    """A second, keyed decode in the same function: the unverified one only peeks (issuer, kid) to pick the key."""
    fn = py_function_at(mod, node.lineno)
    return fn is not None and any(c is not node for c in _py_keyed_decodes(mod, fn))


def _py_keyed_decodes(mod: Any, fn: ast.AST) -> List[ast.Call]:
    """The first two decodes in a function that check the signature."""
    memo = mod.__dict__.setdefault("_keyed_decodes", {})
    if fn not in memo:
        memo[fn] = [c for c in ast.walk(fn) if isinstance(c, ast.Call) and (py_jwt_callee(mod, c) or ("", ""))[1] == "decode"
                    and not _py_unverified(mod, c) and (_kw(c, "algorithms") is not None or len(c.args) >= 3)][:2]
    return memo[fn]


# Claims that say who issued a token and for whom. Read unverified, they can choose the verifier.
_ROUTING_CLAIMS = {"iss", "aud", "azp", "kid", "alg", "typ"}
# Claims that say how long a token lasts. A client reads them from a token it holds to know when to renew it.
_TIME_CLAIMS = {"exp", "iat", "nbf"}
# A function of such a name gives its answer as proof, so what it reads unverified is not only routing.
_PROVES = re.compile(r"(?i)verif|valid|authenti|authori[sz]|allow|permit|trust|log_?in|signed")
_VERIFIES = re.compile(r"(?i)^(?!.*(?:unverif|skip|disable|format|schema|syntax|length))"
                       r".*(?:verify|verifier|(?:get|decode)_?verified|(?:validat|authenticat)(?:e(?!d)|or))")
# A call of such a name makes someone out of the claims.
_IDENTITY_CALL = re.compile(r"(?i)user|account|identity|principal|session|profile|log_?in|member|subject|customer|role|permission")
_TRUTH_METHODS = {"startswith", "endswith", "__contains__", "isdisjoint", "issubset", "issuperset"}
_SAME_VALUE = {"str", "list", "set", "tuple", "dict", "sorted", "cast"}


class _Body:
    """What the rules ask about one Python function, read once: each node's parent, the uses of each name, the values it
    returns, and the calls in its own body that verify something, with the text of their arguments."""

    def __init__(self, mod: Any, fn: ast.AST) -> None:
        self.parents: Dict[ast.AST, ast.AST] = {}
        self.uses: Dict[str, List[ast.AST]] = {}
        self.returns: List[Optional[ast.AST]] = []
        self.verifies: List[Tuple[Tuple[int, int], Set[str]]] = []
        self.flows: Dict[Tuple[str, str], Tuple[Set[Tuple[str, str]], Set[Tuple[str, str]]]] = {}
        pending: List[Tuple[ast.AST, bool]] = [(fn, True)]
        while pending:
            node, runs = pending.pop()
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node
                pending.append((child, runs and not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))))
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                self.uses.setdefault(node.id, []).append(node)
            elif isinstance(node, ast.Return):
                self.returns.append(node.value)
            elif runs and isinstance(node, ast.Call):
                inputs = self._inputs(mod, fn, node)
                if self._verifies(mod, node, len(inputs)):
                    self.verifies.append(((node.lineno, node.col_offset), {
                        ast.unparse(n) for value in inputs for n in ast.walk(value) if isinstance(n, (ast.Name, ast.Attribute, ast.Subscript))}))

    @staticmethod
    def _inputs(mod: Any, fn: ast.AST, call: ast.Call) -> List[ast.AST]:
        """What a call takes, also from a dictionary: ``kwargs = {"token": token, "key": key}; decode(**kwargs)``."""
        inputs: List[ast.AST] = list(call.args)
        for kw in call.keywords:
            held = py_assigned(mod, fn).get(kw.value.id, []) if kw.arg is None and isinstance(kw.value, ast.Name) else []
            spread = [value for one in held if isinstance(one, ast.Dict) for value in one.values]
            inputs += spread or [kw.value]
        return inputs

    @staticmethod
    def _verifies(mod: Any, call: ast.Call, inputs: int) -> bool:
        """A call named for verifying, or another library's decode that also takes a key."""
        name = (_call_name(call) or "").split(".")[-1]
        return _VERIFIES.search(name) is not None or (
            name.lstrip("_").startswith("decode") and inputs > 1 and py_jwt_callee(mod, call) is None)


def _py_body(mod: Any, fn: ast.AST) -> _Body:
    memo = mod.__dict__.setdefault("_bodies", {})
    if fn not in memo:
        memo[fn] = _Body(mod, fn)
    return memo[fn]


def _claim_step(body: _Body, node: ast.AST, claim: str) -> Tuple[Set[Tuple[str, str]], Set[Tuple[str, str]]]:
    """Where one use of decoded claims goes: ``(how, claim)``, or the variables it is assigned to as ``(name, claim)``."""
    flows: Set[Tuple[str, str]] = set()
    names: Set[Tuple[str, str]] = set()
    while True:
        up = body.parents.get(node)
        if isinstance(up, ast.keyword):
            node, up = up, body.parents.get(up)
        if isinstance(up, ast.Subscript) and up.value is node:
            node, claim = up, claim or _str(up.slice) or ""
        elif isinstance(up, ast.Attribute):
            method = body.parents.get(up)
            if not (isinstance(method, ast.Call) and method.func is up):
                node, claim = up, claim or up.attr
            elif up.attr in _TRUTH_METHODS:
                return flows | {("compared", claim)}, names
            else:
                node, claim = method, claim or (_str(method.args[0]) or "" if up.attr == "get" and method.args else "")
        elif isinstance(up, ast.Compare):
            return flows | {("compared", claim)}, names
        elif isinstance(up, ast.Call):
            name = _call_name(up) or ""
            if name not in _SAME_VALUE:
                identity = claim not in _ROUTING_CLAIMS and (claim or _IDENTITY_CALL.search(name))
                kind = "identity" if identity else "passed"
                return flows if name in ("isinstance", "bool", "len") else flows | {(kind, claim)}, names
            node = up
        elif isinstance(up, ast.Subscript):
            return flows | {("passed", claim)}, names
        elif isinstance(up, (ast.Return, ast.Yield, ast.YieldFrom)):
            return flows | {("returned", claim)}, names
        elif isinstance(up, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr, ast.For, ast.comprehension)):
            targets = up.targets if isinstance(up, ast.Assign) else [up.target]
            for target in [leaf for t in targets for leaf in (t.elts if isinstance(t, (ast.Tuple, ast.List)) else [t])]:
                if isinstance(target, ast.Name):
                    names.add((target.id, claim))
                else:
                    flows.add(("stored", claim))
            if not isinstance(up, ast.NamedExpr):
                return flows, names
            node = up
        elif isinstance(up, (ast.BoolOp, ast.IfExp, ast.Await, ast.Starred, ast.FormattedValue, ast.JoinedStr, ast.List,
                             ast.Tuple, ast.Set, ast.Dict, ast.BinOp)):
            node = up
        else:
            return flows, names


def _claim_flows(mod: Any, fn: ast.AST, call: ast.Call) -> Set[Tuple[str, str]]:
    """What becomes of the claims a call decodes, as ``(how, claim)``: compared, passed to a call, made into an identity,
    returned, or stored. The claim is "" for all of them."""
    body = _py_body(mod, fn)
    flows, pending = _claim_step(body, call, "")
    seen: Set[Tuple[str, str]] = set()
    while pending:
        key = pending.pop()
        if key in seen:
            continue
        seen.add(key)
        if key not in body.flows:
            steps = [_claim_step(body, use, key[1]) for use in body.uses.get(key[0], ())]
            body.flows[key] = ({f for step in steps for f in step[0]}, {n for step in steps for n in step[1]})
        flows |= body.flows[key][0]
        pending |= body.flows[key][1]
    return flows


def _is_truth(mod: Any, fn: ast.AST, node: Optional[ast.AST]) -> bool:
    if isinstance(node, ast.Name):
        return all(not isinstance(v, ast.Name) and _is_truth(mod, fn, v) for v in py_assigned(mod, fn).get(node.id, [node]))
    if isinstance(node, ast.BoolOp):
        return all(_is_truth(mod, fn, v) for v in node.values)
    if isinstance(node, ast.Call):
        return (_call_name(node) or "").split(".")[-1] in _TRUTH_METHODS | {"bool", "isinstance", "any", "all"}
    return node is None or isinstance(node, ast.Compare) or (isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not)) or (
        isinstance(node, ast.Constant) and node.value in (True, False, None))


def _py_only_routes(mod: Any, call: ast.Call) -> bool:
    """A predicate that compares the issuer or audience and says yes or no, to choose who verifies the token."""
    fn = py_function_at(mod, call.lineno)
    if fn is None or _PROVES.search(fn.name):
        return False
    returns = _py_body(mod, fn).returns
    declared = fn.returns is not None and ast.unparse(fn.returns).strip("'\"") == "bool"
    if not declared and not (returns and all(_is_truth(mod, fn, v) for v in returns)):
        return False
    flows = _claim_flows(mod, fn, call)
    return bool(flows) and all(how == "compared" and claim in _ROUTING_CLAIMS for how, claim in flows)


def _py_only_times(mod: Any, call: ast.Call) -> bool:
    """Only the token's times are read, which is how a client decides when to renew a token it holds."""
    fn = py_function_at(mod, call.lineno)
    if fn is None or _PROVES.search(fn.name):
        return False
    flows = _claim_flows(mod, fn, call)
    return bool(flows) and all(claim in _TIME_CLAIMS for _, claim in flows)


def _py_verified_after(mod: Any, call: ast.Call) -> bool:
    """The claims choose a key or an environment, and then something verifies the same token."""
    fn = py_function_at(mod, call.lineno)
    token = call.args[0] if call.args else _kw(call, "token") or _kw(call, "jwt")
    while isinstance(token, ast.Call) and isinstance(token.func, ast.Attribute):
        token = token.func.value
    if fn is None or token is None:
        return False
    wanted, here = ast.unparse(token), (call.lineno, call.col_offset)
    verified = any(at > here and wanted in inputs for at, inputs in _py_body(mod, fn).verifies)
    return verified and all(claim in _ROUTING_CLAIMS or how in ("compared", "passed") for how, claim in _claim_flows(mod, fn, call))


_JS_SERVER_IMPORT = re.compile(r"(?i)\b(?:express|fastify|koa|hono|@nestjs|next/server|http|https|puppeteer|playwright|jsdom)\b")
_JS_SERVER_CODE = re.compile(
    r"""['"]use server['"]|['"](?:next/headers|server-only|@remix-run/node|async_hooks|node-localstorage|node:[\w/]+)['"]"""
    r"""|\b(?:getServerSideProps|getInitialProps|createServerFn)\b"""
    r"""|\bexport\s+(?:async\s+)?(?:function|const|let|var)\s+(?:loader|action)\b"""
    r"""|\b(?:req|request|ctx|event)\s*\.\s*(?:raw\s*\.\s*)?(?:headers|cookies)\b|\b(?:req|request|ctx)\s*\.\s*(?:get|header)\s*\("""
    r"""|\b(?:await\s+)?cookies\s*\(\s*\)\s*\.\s*get\b|\bprisma\s*\.|\b(?:db|pool)\s*\.\s*(?:select|query|insert|execute)\b"""
)
# What only a browser has. `document.title` and `window.start` may as well read a record and a span of time.
_JS_BROWSER_CODE = re.compile(
    r"\b(?:localStorage|sessionStorage)\s*\.\s*(?:get|set|remove)Item\s*\("
    r"|(?<![\w$.])(?:React\s*\.\s*)?use(?:State|Effect|LayoutEffect|Memo|Ref|Callback|Context|Reducer)(?:\s*<[^>(\n]{0,80}>)?\s*\("
    r"|(?<![\w$.])window\s*\.\s*(?:location|localStorage|sessionStorage|addEventListener|document|history|navigator)\b"
    r"|(?<![\w$.])document\s*\.\s*(?:getElementById|querySelector(?:All)?|createElement|addEventListener|cookie)\b")
_JSX_CHILD_OPENS = re.compile(r"(?<!=)>\s*\{\s*$")
_JSX_CHILD_ENDS = re.compile(r"(?:\s*[?!]?\.\s*[\w$]+){0,4}\s*\}")
_PY_OPT_IN_UNSECURED = re.compile(r"(?i)allow_?unsecured|unsecured_?jwt")
_PY_CLIENT_INPUT = {"request", "req", "body", "data", "payload", "params", "args", "headers", "query", "form", "cookies"}
# `is_jwt`, `looks_like_jwt`, `jwt_format`: names that promise nothing about who signed the token.
_PY_FORMAT_CHECK_NAME = re.compile(
    r"(?i)^_*(?!has|require|guard|ensure|valid)(?:(?:is|looks_?like|seems(?:_?like)?)_?(?:an?_)?(?:jwt|jws)(?:_?(?:token|string|like|shaped))?$"
    r"|\w*?(?:_format|well_?formed|decodable|pars(?:e)?able))")
_PY_REFUSES = re.compile(r"(?m)\braise\b|\bassert\b|\babort\s*\(|\bredirect\s*\(|\b40[13]\b|\breturn(?:\s+(?:False|None))?\s*$|"
                         r"(?i:unauthori|forbidden|denied)")
_PY_ASKS_ISSUER = re.compile(r"^(?:post|fetch_token|fetch_access_token|authorize_access_token|acquire_token_by_\w+)$")
_PY_RESPONSE_NAME = re.compile(r"(?i)(?:^|_)res(?:p|ponse)?$")
_CONFIDENCE = ("low", "medium", "high")


_JS_ASKS_FOR_KEY = re.compile(r"(?i)\breturn\s+(?:await\s+)?(?:provider|secretProvider|getSecret|keyProvider)\s*\(")


def _js_key_lookup_helper(f: Any, offset: int, close: int) -> bool:
    """A helper that only hands the decoded token, with its header, to the provider of the key."""
    var = re.search(r"(?:const|let|var)\s+([\w$]+)\s*=[^;\n]*$", f.skel[max(0, offset - 200):offset])
    asks = _JS_ASKS_FOR_KEY.search(f.skel, close, min(js_scopes(f, offset)[0][1], close + 400)) if var else None
    if var is None or asks is None:
        return False
    given = range(asks.end(), lexer.find_matching(f.skel, asks.end() - 1))
    header = False
    for use in named_between(_JS_NAME, f.skel, var.group(1), close, js_scopes(f, offset)[0][1]):
        reads_header = _READS_HEADER.match(f.skel, use.end()) is not None
        header = header or (reads_header and use.start() in given)
        if not reads_header and use.start() not in given and not _js_tests_presence(f.skel, use):
            return False
    return header


def _js_runs_in_browser(f: Any) -> str:
    """Whether a file runs in a browser, where nobody can check a signature: "yes" by its code, "maybe" by its name."""
    if _JS_SERVER_CODE.search(f.code) or "/api/" in f.path or _JS_SERVER_IMPORT.search(f.code[:1500]):
        return ""
    if CLIENT_DIRECTIVE.match(f.code) or _JS_BROWSER_CODE.search(f.skel):
        return "yes"
    # Without the directive, what lies under `app/` is a server component.
    return "maybe" if re.search(r"\.[jt]sx$", f.path) and not re.search(r"(?:^|/)app/", f.path) else ""


def _js_only_rendered(f: Any, offset: int, close: int) -> bool:
    """``<p>{decode(token)?.name}</p>``: a claim that is shown to the one who holds the token."""
    return (_JSX_CHILD_OPENS.search(f.skel[max(0, offset - 200):offset]) is not None
            and _JSX_CHILD_ENDS.match(f.skel, close + 1) is not None)


_PY_UNVERIFIED_HELPER_NAME = re.compile(r"(?i)^_?(?:get|log|debug|inspect)_unverified_(?:claims|header|payload|token)")


def _py_explicit_unverified_helper(mod: Any, call: ast.Call) -> bool:
    """Explicitly named auth-library unverified-claim inspector or verification-failure logger."""
    fn = py_function_at(mod, call.lineno)
    if fn is None:
        return False
    return bool(_PY_UNVERIFIED_HELPER_NAME.match(fn.name))


def _py_references(mod: Any) -> Dict[str, List[ast.AST]]:
    """Where a module uses each function, by the function's own name."""
    if "_references" not in mod.__dict__:
        found: Dict[str, List[ast.AST]] = {}
        for node in ast.walk(mod.tree):
            name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else ""
            if name and isinstance(node.ctx, ast.Load):  # type: ignore[attr-defined]
                found.setdefault(mod.imports.get(name, name).rsplit(".", 1)[-1], []).append(node)
        mod.__dict__["_references"] = found
    return mod.__dict__["_references"]


def _py_refuses(mod: Any, fn: ast.AST) -> bool:
    memo = mod.__dict__.setdefault("_refusals", {})
    if fn not in memo:
        memo[fn] = _PY_REFUSES.search(mod.seg(fn)) is not None
    return memo[fn]


_PY_LOGS = re.compile(r"(?i)^(?:print|(?:self\.)?_?log(?:ger|ging)?\.\w+)$")


_NAMES_A_RIGHT = re.compile(
    r"(?i)(?:super[_ -]?)?(?:admin|administrator|owner|root|superuser|staff|member|editor)|"
    r"authenticated|authori[sz]ed|(?:signed|logged)[_ -]?in|allow(?:ed)?|grant(?:ed)?|trusted|verified")


def _py_only_describes(ctx: ScanContext, mod: Any, fn: ast.AST, call: ast.Call, is_word: bool, seen: Set[str]) -> bool:
    """The answer of a predicate only picks one of two words, or a line for the log: ``'jwt' if is_jwt(token) else 'opaque'``.

    With ``is_word`` the call answers such a word. A word that is compared later is the predicate's answer again, and
    one that names a right, such as ``'admin'``, describes no token."""
    def word(node: Optional[ast.AST]) -> bool:
        return isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value != "" and not _NAMES_A_RIGHT.fullmatch(node.value)

    def harmless(step: ast.AST) -> bool:
        if isinstance(step, (ast.Return, ast.Assign)):
            return word(step.value) and all(isinstance(t, ast.Name) for t in getattr(step, "targets", ()))
        if isinstance(step, ast.If):
            return all(harmless(one) for one in [*step.body, *step.orelse])
        return isinstance(step, ast.Pass) or (
            isinstance(step, ast.Expr) and isinstance(step.value, ast.Call) and _PY_LOGS.match(_call_name(step.value) or "") is not None)

    body = _py_body(mod, fn)
    pending: List[Tuple[ast.AST, bool]] = [(call, is_word)]
    followed: Set[Tuple[str, bool]] = set()

    def follow(targets: Sequence[ast.AST], holds_word: bool) -> None:
        names = {(t.id, holds_word) for t in targets if isinstance(t, ast.Name)} - followed
        followed.update(names)
        pending.extend((use, holds_word) for name, _ in names for use in body.uses.get(name, ()))

    while pending:
        node, holds_word = pending.pop()
        up = body.parents.get(node)
        if holds_word:
            while isinstance(up, ast.expr) and not isinstance(up, (ast.Compare, ast.Call)):
                if isinstance(up, ast.Subscript) and up.slice is node:
                    return False  # `HANDLERS[kind]`
                if isinstance(up, ast.NamedExpr):
                    follow([up.target], True)
                node, up = up, body.parents.get(up)
            if isinstance(up, ast.Compare):
                pending.append((up, False))
            elif isinstance(up, (ast.Assign, ast.AnnAssign)):
                follow(up.targets if isinstance(up, ast.Assign) else [up.target], True)
            elif type(up).__name__ == "Match" or isinstance(up, ast.Return) and _py_answer_admits(ctx, fn.name, True, seen):
                return False
            continue
        while isinstance(up, (ast.BoolOp, ast.UnaryOp, ast.Await, ast.Compare)) or (isinstance(up, ast.Call) and _call_name(up) == "bool"):
            up = body.parents.get(up)
        if isinstance(up, ast.Assign) and all(isinstance(t, ast.Name) for t in up.targets):
            follow(up.targets, False)
        elif isinstance(up, ast.If) and all(harmless(step) for step in [*up.body, *up.orelse]):
            pending.extend((n.value, True) for step in [*up.body, *up.orelse] for n in ast.walk(step) if isinstance(n, (ast.Return, ast.Assign)))
        elif isinstance(up, ast.IfExp) and word(up.body) and word(up.orelse):
            pending.append((up, True))
        elif not (isinstance(up, ast.Call) and _PY_LOGS.match(_call_name(up) or "")):
            return False
    return True


def _py_answer_admits(ctx: ScanContext, name: str, is_word: bool, seen: Set[str]) -> bool:
    """Whether code that verifies nothing itself may let a request in by what the function ``name`` answers."""
    if name in seen:
        return False
    seen.add(name)
    for mod in py_modules(ctx):
        for node in _py_references(mod).get(name, ()):
            fn = py_function_at(mod, node.lineno)
            if fn is None:
                if is_word:
                    continue
                return True  # `Depends(is_jwt)`, `before_request(is_jwt)`
            body = _py_body(mod, fn)
            call = body.parents.get(node)
            called = isinstance(call, ast.Call) and call.func is node
            if fn.name == name or body.verifies or _py_keyed_decodes(mod, fn) or (is_word and not called):
                continue
            if not called or (not is_word and _py_refuses(mod, fn)) or not _py_only_describes(ctx, mod, fn, call, is_word, seen):
                return True
    return False


def _py_format_check_only(ctx: ScanContext, mod: Any, call: ast.Call) -> bool:
    """A predicate named for the format of a token, which nobody takes for a proof of who sent it."""
    fn = py_function_at(mod, call.lineno)
    if fn is None or _PROVES.search(fn.name) or not _PY_FORMAT_CHECK_NAME.search(fn.name):
        return False
    body = _py_body(mod, fn)
    if not isinstance(body.parents.get(call), ast.Expr):
        return False
    declared = fn.returns is not None and ast.unparse(fn.returns).strip("'\"") == "bool"
    if not declared and not (body.returns and all(_is_truth(mod, fn, v) for v in body.returns)):
        return False
    memo = ctx.cache.setdefault("answers_that_admit", {})
    if fn.name not in memo:
        memo[fn.name] = _py_answer_admits(ctx, fn.name, False, set())
    return not memo[fn.name]


def _off_unless_configured(test: ast.AST) -> bool:
    """``settings.get("ALLOW_UNSECURED_JWT", False)``, alone or with ``and``: false until somebody turns it on."""
    if isinstance(test, ast.BoolOp):
        return isinstance(test.op, ast.And) and any(_off_unless_configured(v) for v in test.values)
    if not isinstance(test, ast.Call) or not test.args or _PY_CLIENT_INPUT & set((_call_name(test) or "").lower().split(".")):
        return False
    default = _kw(test, "default") or (test.args[1] if len(test.args) == 2 else None)
    return is_const(default, False) and _PY_OPT_IN_UNSECURED.search(_str(test.args[0]) or "") is not None


def _py_opt_in_unsecured(mod: Any, call: ast.Call) -> bool:
    """Behind a setting that is off by default (`OIDC_ALLOW_UNSECURED_JWT`), in a function that verifies otherwise."""
    fn = py_function_at(mod, call.lineno)
    if fn is None:
        return False
    body = _py_body(mod, fn)
    node, up = call, body.parents.get(call)
    while body.verifies and up is not None:
        if isinstance(up, ast.If) and node in up.body and _off_unless_configured(up.test):
            return True
        node, up = up, body.parents.get(up)
    return False


def _py_from_client(bound: Dict[str, List[Optional[ast.AST]]], value: Optional[ast.AST]) -> bool:
    """A value that reads what the client sent, such as ``request.args["token_url"]``, directly or through variables."""
    pending, seen = [value], set()
    while pending:
        node = pending.pop()
        for name in {n.id for n in ast.walk(node) if isinstance(n, ast.Name)} - seen if node is not None else ():
            if name.lower() in _PY_CLIENT_INPUT:
                return True
            seen.add(name)
            pending.extend(bound.get(name, ()))
    return False


def _py_oidc_backchannel(mod: Any, call: ast.Call) -> bool:
    """The token comes from the response to a call that this code makes to the token endpoint (OIDC Core 1.0 §3.1.3.7)."""
    fn = py_function_at(mod, call.lineno)
    token = call.args[0] if call.args else _kw(call, "token") or _kw(call, "jwt")
    if fn is None or token is None:
        return False
    bound = _py_bound(mod, fn)
    asked, seen = False, set()
    pending: List[Optional[ast.AST]] = [token]
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Call):
            path = (_call_name(node) or "").split(".")
            owner = node.func.value if isinstance(node.func, ast.Attribute) else None
            if path[-1] == "loads" and node.args:
                pending.append(node.args[0])
            elif path[-1] == "json" and isinstance(owner, ast.Name) and _PY_RESPONSE_NAME.search(owner.id) and bound.get(owner.id) == [None]:
                asked = True  # a response that the caller of this function hands over
            elif path[-1] in ("json", "get", "read") and owner is not None:
                pending.append(owner)
            elif _PY_ASKS_ISSUER.match(path[-1]) and not _PY_CLIENT_INPUT & set(path):
                url = _kw(node, "url") or (node.args[0] if node.args and path[-1] in ("post", "fetch_token", "fetch_access_token") else None)
                if _py_from_client(bound, url):
                    return False
                asked = True
            else:
                return False
        elif isinstance(node, (ast.Await, ast.Subscript, ast.Attribute)):
            pending.append(node.value)
        elif isinstance(node, (ast.BoolOp, ast.IfExp)):
            pending.extend(node.values if isinstance(node, ast.BoolOp) else (node.body, node.orelse))
        elif isinstance(node, ast.Name):
            pending.extend(() if node.id in seen else bound.get(node.id, [None]))
            seen.add(node.id)
        elif not isinstance(node, ast.Constant):
            return False
    return asked


def _py_bound(mod: Any, fn: ast.AST) -> Dict[str, List[Optional[ast.AST]]]:
    """Every value that each variable of a function gets; ``None`` for one that is not plain to read, such as a parameter."""
    memo = mod.__dict__.setdefault("_bound", {})
    if fn not in memo:
        memo[fn] = bound = {name: list(values) for name, values in py_assigned(mod, fn).items()}
        times: Counter = Counter()
        for node in ast.walk(fn):
            if isinstance(node, ast.withitem) and isinstance(node.optional_vars, ast.Name):
                bound.setdefault(node.optional_vars.id, []).append(node.context_expr)
            elif isinstance(node, ast.arg):
                bound.setdefault(node.arg, []).append(None)
                times[node.arg] += 1
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                times[node.id] += 1
        for name, count in times.items():
            if count > len(bound.setdefault(name, [])):
                bound[name].append(None)
    return memo[fn]


@rule(M001)
def _authn_001(ctx: ScanContext) -> Iterator[Finding]:
    def peek(path: str, line: int, times: bool) -> Finding:
        read = ("to read when it expires. That can tell a client when to renew a token it holds" if times else
                "to compare its issuer or audience. That can choose who verifies it")
        return ctx.finding(M001, path, line, f"The token is decoded without verification {read}, but it proves nothing about "
                           "the caller.", confidence="low", severity="low",
                           assumptions=["Assumes the token is verified before anything trusts it."])

    for f in js_files(ctx):
        decodes = list(_js_decodes(f)) if imports(f, "jsonwebtoken", "jose") else []
        all_decodes = decodes + list(_js_decode_library(f))
        if not all_decodes:
            continue
        in_browser = _js_runs_in_browser(f)
        for offset, close, args in all_decodes:
            if (_js_reads_header_only(f, offset, close)
                    or _js_verifies_elsewhere(f, offset, args[0] if args else "")
                    or _js_key_lookup_helper(f, offset, close)):
                continue
            line = f.line(offset)
            times = _js_only_times(f, offset, close)
            if times or _js_only_routes(f, offset, close):
                yield peek(f.path, line, times)
                continue
            if in_browser == "yes" or (in_browser and _js_only_rendered(f, offset, close)):
                yield ctx.finding(
                    M001, f.path, line,
                    "JWT is decoded without signature verification in client-side code; safe for UI display only if the backend verifies every request.",
                    confidence="low", severity="low",
                    assumptions=["Client-side browser code cannot hold signing secrets; confirm the server verifies the token."],
                )
                continue
            yield ctx.finding(
                M001, f.path, line,
                "JWT is decoded without verifying its signature, so any client can forge its claims (user, roles, tenant).",
                confidence=_CONFIDENCE[1 + (_IDENTITY_SINK.search(ctx.code_line(f.path, line)) is not None) - (in_browser == "maybe")],
                evidence=["no call in this function verifies the same token"],
                assumptions=["Assumes this component also renders on a server; in a browser the claims are only shown."] if in_browser else [],
            )
    for mod, _lib, node in [*_py_jwt_calls(ctx, "decode"), *_py_jwt_calls(ctx, "get_unverified_claims")]:
        opts = _py_options(mod, node)
        off = opts.get("verify_signature")
        if off is not None and is_const(off[1], False):
            # Options held in a variable can serve several calls, and each call is its own finding.
            line = off[0].lineno if node.lineno <= off[0].lineno <= (node.end_lineno or node.lineno) else node.lineno
            message, confidence = "The JWT is decoded with `verify_signature: False`", "high"
        elif is_const(_kw(node, "verify"), False):
            line, message, confidence = node.lineno, "The JWT is decoded with `verify=False`", "high"
        elif (py_jwt_callee(mod, node) or ("", ""))[1] == "get_unverified_claims":
            line, message, confidence = node.lineno, "", "medium"
        else:
            continue
        if (_py_verified_decode_nearby(mod, node) or _py_verified_after(mod, node)
                or _py_format_check_only(ctx, mod, node) or _py_opt_in_unsecured(mod, node)):
            continue
        if _py_explicit_unverified_helper(mod, node):
            confidence = "medium"
        times = _py_only_times(mod, node)
        if times or _py_only_routes(mod, node):
            yield peek(mod.path, line, times)
            continue
        if _py_oidc_backchannel(mod, node):
            yield ctx.finding(
                M001, mod.path, line,
                "The JWT is decoded without signature verification after a back-channel token exchange; verify TLS and issuer checks on the token endpoint.",
                confidence="low", severity="low",
                assumptions=["OIDC Core 1.0 §3.1.3.7 permits skipping signature verification on tokens received directly over TLS from the IdP token endpoint."],
            )
            continue
        yield ctx.finding(M001, mod.path, line, f"{message}, so any client can forge the token's claims." if message else
                          "Claims are read with `get_unverified_claims` and no verified decode follows in this function.",
                          confidence=confidence)


# ---------------------------------------------------------------------------
# PSC-AUTHN-002 JWT algorithm not restricted or `none` allowed
# ---------------------------------------------------------------------------

M002 = _meta(
    2, "JWT algorithm not restricted or `none` allowed", "vulnerability", "high", "identity-assertion",
    "cwe:347 asvs:9.1.2 rfc:8725#3.1 cve:CVE-2026-85394",
    "The verifier lets the token header choose the algorithm, enabling `none` tokens or HMAC/RSA key confusion.",
    "Pin the accepted algorithms to the single family your issuer uses (`algorithms: ['RS256']`) and never include "
    "`none`. python-jose has no fixed release for CVE-2026-85394: migrate to PyJWT or joserfc, and pass "
    "`algorithms=` until then.",
    ("An HS256 token signed with the RS256 public key as the HMAC secret is rejected.",
     "A token with `alg: none` is rejected."),
)

_NONE_ALG = re.compile(r"(?i)\balgorithms?['\"]?\s*[:=]\s*(?:[\[(][^\])]*)?['\"]none['\"]")


def _jose_unrestricted(ctx: ScanContext) -> List[Tuple[Any, ast.Call]]:
    if "jose_unrestricted" not in ctx.cache:
        out = []
        for mod, lib, node in _py_jwt_calls(ctx, "decode"):
            if lib != "jose":
                continue
            alg = node.args[2] if len(node.args) >= 3 else _kw(node, "algorithms")
            if alg is None or is_const(alg, None):
                out.append((mod, node))
        ctx.cache["jose_unrestricted"] = out
    return ctx.cache["jose_unrestricted"]


def _jwt_verify_calls(ctx: ScanContext) -> Iterator[Tuple[Any, int, List[str]]]:
    for f in js_files(ctx):
        if not imports(f, "jsonwebtoken"):
            continue
        for m, o, c in lexer.iter_calls(f.skel, jsonwebtoken_call(f, "verify")):
            yield f, m.start(), js_args(f, o, c)


@rule(M002)
def _authn_002(ctx: ScanContext) -> Iterator[Finding]:
    for path, line, m in ctx.grep(_NONE_ALG, JS | PY):
        yield ctx.finding(M002, path, line, "The accepted algorithms include `none`, so unsigned tokens are accepted.",
                          confidence="high")
    for mod, node in _jose_unrestricted(ctx):
        yield ctx.finding(
            M002, mod.path, node.lineno,
            "python-jose `jwt.decode` is called without `algorithms=`, so the token header picks the algorithm; an "
            "attacker can sign an HS256 token with the public key (CVE-2026-85394, no fixed release).",
            confidence="high", evidence=["python-jose applies no algorithm restriction when algorithms is omitted"],
        )
    for f, off, args in _jwt_verify_calls(ctx):
        if option_present(f, args, 2, "algorithms"):
            continue
        yield ctx.finding(
            M002, f.path, f.line(off),
            "jsonwebtoken `verify` does not pin `algorithms`, so the token header chooses among every algorithm the key "
            "type allows (before jsonwebtoken 9 this accepted unsigned tokens when the key was missing, CVE-2022-23540, "
            "and allowed RSA/HMAC key confusion, CVE-2022-23541).",
            confidence="medium", severity="low",
        )


# ---------------------------------------------------------------------------
# PSC-AUTHN-003 JWT expiry / audience / issuer validation disabled or missing
# ---------------------------------------------------------------------------

M003 = _meta(
    3, "JWT expiry, audience, or issuer validation disabled or missing", "vulnerability", "medium",
    "identity-assertion session", "cwe:613 asvs:9.2.1 asvs:9.2.3 rfc:8725#3.9",
    "Tokens are accepted after expiry, or tokens minted for another service (audience) are accepted here.",
    "Keep expiry checks on and validate `aud` (and `iss`) against this service's identifier: pass `audience`/`issuer` "
    "to the verify call, and remove `ignoreExpiration`, `verify_exp: False`, and `verify_aud: False`.",
    ("An expired token is rejected.", "A valid token minted for another audience is rejected."),
)

_IGNORE_EXP = re.compile(r"\bignoreExpiration\s*:\s*true\b")
_JOSE_VERIFY_CALL = re.compile(r"(?<![\w$.])jwtVerify\s*\(|\bjose\s*\.\s*jwtVerify\s*\(")
_PY_DISABLED = {
    "verify_exp": ("high", "`verify_exp: False` accepts expired tokens indefinitely."),
    "verify_aud": ("medium", "`verify_aud: False` accepts tokens minted for any audience, including other services."),
    "verify_iss": ("medium", "`verify_iss: False` accepts tokens from any issuer that shares the key."),
}


_JOSE_SIGN, _JOSE_EXPIRY = re.compile(r"\.sign\("), re.compile("setExpirationTime")
_SIGNJWT = re.compile(r"\bnew\s+(?:jose\s*\.\s*)?SignJWT\s*\(")
_AUD_SET = re.compile(r"\baudience\b|['\"]aud['\"]|\baud\s*:|setAudience\s*\(")
_SELF_ISSUED_NOTE = ("This app mints its own tokens and never sets an audience, so the check only matters if another "
                     "service shares the signing key.")


_NO_AUD_NOTE = "Assumes the issuer, or another service that shares its key, also signs tokens without an audience."


def _self_issued_without_aud(ctx: ScanContext) -> bool:
    """The project signs JWTs itself and none of its sign calls set an audience."""
    if "self_issued" not in ctx.cache:
        signs, aud = False, False
        for f in js_files(ctx):
            if not imports(f, "jsonwebtoken", "jose"):
                continue
            spans = {js_scopes(f, m.start())[-1] for pattern in (jsonwebtoken_call(f, "sign"), _SIGNJWT)
                     for m in pattern.finditer(f.skel)}
            signs = signs or bool(spans)
            aud = aud or any(_AUD_SET.search(f.code, start, end) for start, end in spans)
        for mod, lib, node in _py_jwt_calls(ctx, "encode"):
            signs = True
            aud = aud or found_between(_AUD_SET, mod.code, *py_func_span(mod, node.lineno))
        ctx.cache["self_issued"] = signs and not aud
    return ctx.cache["self_issued"]


_MANUAL_AUD_CHECK = re.compile(
    r"""(?:\.\s*aud\b|\[\s*['"]aud['"]\s*\]|\.get\(\s*['"]aud['"]\s*\))[^\n]{0,80}(?:===?|!==?|\bin\b|\.includes\s*\()"""
    r"""|(?:===?|!==?)\s*[\w$.]+(?:\.\s*aud\b|\[\s*['"]aud['"]\s*\])"""
)
_FORWARDED_OPTS = "Verification options are forwarded from callers; audience enforcement could not be verified here."


@rule(M003)
def _authn_003(ctx: ScanContext) -> Iterator[Finding]:
    for path, line, m in ctx.grep(_IGNORE_EXP, JS):
        yield ctx.finding(M003, path, line, "`ignoreExpiration: true` accepts expired tokens indefinitely.",
                          confidence="high", severity="high")
    own = _self_issued_without_aud(ctx)
    missing = {"confidence": "low" if own else "medium", "assumptions": [_SELF_ISSUED_NOTE] if own else ()}
    for f, off, args in _jwt_verify_calls(ctx):
        if not option_present(f, args, 2, "audience"):
            if found_between(_MANUAL_AUD_CHECK, f.code, *js_scopes(f, off)[0]):
                continue
            spread = len(args) > 2 and "..." in args[2]
            opts = {"confidence": "low", "assumptions": [_FORWARDED_OPTS]} if spread else missing
            yield ctx.finding(
                M003, f.path, f.line(off),
                "Token verification does not check the audience (`aud`), so a valid token issued for another service "
                "that shares this key is accepted here.",
                **opts,
            )
    for f in js_files(ctx):
        if not imports(f, "jose"):
            continue
        for m, o, c in lexer.iter_calls(f.skel, _JOSE_VERIFY_CALL):
            args = js_args(f, o, c)
            if not option_present(f, args, 2, "audience"):
                if found_between(_MANUAL_AUD_CHECK, f.code, *js_scopes(f, m.start())[0]):
                    continue
                spread = len(args) > 2 and "..." in args[2]
                opts = {"confidence": "low", "assumptions": [_FORWARDED_OPTS]} if spread else missing
                yield ctx.finding(M003, f.path, f.line(m.start()),
                                  "`jwtVerify` is called without `audience`, so tokens minted for other services are accepted.",
                                  **opts)
    for mod, lib, node in _py_jwt_calls(ctx, "decode"):
        opts = _py_options(mod, node)
        if "verify_signature" in opts and is_const(opts["verify_signature"][1], False):
            continue
        reported = False
        for key, (severity, message) in _PY_DISABLED.items():
            if key in opts and is_const(opts[key][1], False):
                reported = True
                yield ctx.finding(M003, mod.path, opts[key][0].lineno, message, confidence="high", severity=severity)
        if not reported and _kw(node, "audience") is None and "verify_aud" not in opts:
            if found_between(_MANUAL_AUD_CHECK, mod.code, *py_func_span(mod, node.lineno)):
                continue
            forwarded = any(kw.arg is None for kw in node.keywords)
            note = [_FORWARDED_OPTS] if forwarded else [_SELF_ISSUED_NOTE] if own else [_NO_AUD_NOTE]
            meta = {"confidence": "low", "assumptions": note}
            yield ctx.finding(
                M003, mod.path, node.lineno,
                "`jwt.decode` is called without `audience=`. The library refuses a token that names an audience, but a token "
                "without an `aud` claim is accepted from any issuer that shares this key.",
                **meta,
            )


# ---------------------------------------------------------------------------
# PSC-AUTHN-004 Hardcoded or fallback signing/session secret
# ---------------------------------------------------------------------------

# A key given as bytes: what matters is the literal inside.
_JS_KEY_BYTES = re.compile(r"\s*(?:Buffer\s*\.\s*from|(?:crypto\s*\.\s*)?createSecretKey|new\s+TextEncoder\(\s*\)\s*\.\s*encode)\s*\(")
M004 = _meta(
    4, "Hardcoded or fallback signing/session secret", "vulnerability", "high", "credentials", "cwe:798 asvs:V13",
    "A signing, session, or API secret is a literal in source (or the fallback when an environment variable is unset).",
    "Load the secret from the environment or a secret manager and fail at startup when it is missing; never ship a "
    "literal or fallback value. Rotate any secret that was committed, since it remains in version-control history.",
    ("Starting the app without the secret variable fails fast.",
     "A token signed with the old (committed) secret is rejected after rotation."),
)

_STRONG_SECRET = re.compile(r"(?i)secret|signing|private_?key|hmac|jwt_?key|session_?key|encryption_?key|cookie_?key")
_WEAK_SECRET = re.compile(r"(?i)api_?key|apikey|token|password|passwd")
_NOT_SECRET_NAME = re.compile(
    r"(?i)ttl|expir|lifetime|seconds|minutes|hours|days|max_?age|timeout|algorithm|_alg$|url|uri|issuer|audience|name|"
    r"header|prefix|length|bytes|size|type|enabled|path|file|samesite|domain|version|region|endpoint|public|rounds|"
    r"limit|count|secure|httponly|store|_id$|^id$|arn|field|param|query|kid|location|mode|env$|template|message|label|"
    r"help|error|pattern|regex|format|cache|backend|class|engine|hasher|validator|storage|scheme|policy|provider|"
    r"(?:secret|key|token)_?(?:id|ref)s?$|"
    r"manager|service|client_?id|var$|key_?id|placeholder|description|title|dir$|_dirs?$|directory|folder|mask|sentinel|"
    r"required|characters|chars$|strength|complexity|regenerate|rotate|hash"
)
# `secrets_volume`, `EOS_TOKEN`: the name of a place, a text, or a mark in one, unless the value looks like a secret.
_DESCRIBES_SECRETS = re.compile(
    r"(?i)(?:volume|mount|bucket|namespace|cluster|guardrail|prompt)s?$|"
    r"(?:^|_)(?:bos|eos|pad|unk|sep|cls|mask|eot|fim|start|end|stop|special|im_start|im_end)_?tokens?$"
)
_JS_ENV_FALLBACK = re.compile(
    r"(?:process\.env|import\.meta\.env)\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*['\"]([^'\"]+)['\"]\s*\])\s*"
    r"(?:\|\||\?\?)\s*(['\"`])([^'\"`\n]*)\3"
)
_JS_SECRET_PROP = re.compile(r"(?<![\w$])['\"]?([A-Za-z_$][\w$]*)['\"]?\s*:\s*(['\"`])([^'\"`\n]*)\2(?!\s*[|+])")
_JS_SECRET_ASSIGN = re.compile(
    r"(?:\b(?:const|let|var|public|private|protected|static|readonly)\s+|\b(?:this|exports)\s*\.\s*)([A-Za-z_$][\w$]*)\s*"
    r"(?::\s*[\w<>\[\]]+\s*)?=\s*(['\"`])([^'\"`\n]*)\2(?!\s*[|+])")
# The literal is the key itself when it sits in the options of one of these, whatever it looks like.
_SECRET_SINK = re.compile(r"(?i)(?:session|jwt|register(?:Async)?|super|auth|csrf|csurf|strategy|cookieParser)\s*$")
_SECRET_OPTIONS = re.compile(r"\b(?:resave|saveUninitialized|signOptions|jwtFromRequest|cookieName)\b")
# The application's own signing secret, as opposed to a field that holds some secret.
_APP_SECRET = re.compile(r"(?i)(?:jwt|session|cookie|hmac|auth|access|refresh|signing|token|app)_?(?:token_?)?secret")
# `my-app-session`, `auth_token_v2`: the name of something, such as a storage key.
_IDENTIFIER = re.compile(r"[A-Za-z]+(?:[_.:-][A-Za-z]+)*(?:[_.:-]?v?\d{1,2})?")
# The key that signs the application's own data, whatever it is prefixed with. `secret_key` is a weak value for one.
_OWN_KEY = re.compile(_APP_SECRET.pattern + r"|(?:secret|signing|hmac|jwt|encryption|cookie)_?key")
_LABEL_PREFIXES = {"conf", "attr", "param", "field", "opt"}
_TYPE_WORDS = {"string", "text", "varchar", "char", "json", "jsonb", "uuid", "boolean", "number", "integer", "bytea",
               "binary", "blob", "bigint"}
_STATUS_WORDS = {"invalid", "missing", "required", "expired", "wrong", "incorrect", "reset", "forgot", "change", "update",
                 "confirm", "new", "current", "old", "enter", "your", "the", "a", "v"}
_JS_COOKIE_PARSER = re.compile(r"\bcookieParser\s*\(\s*(['\"`])([^'\"`\n]+)\1")
_PY_ENV_FALLBACK = re.compile(
    r"\b(?:os\s*\.\s*getenv|os\s*\.\s*environ\s*\.\s*get|environ\s*\.\s*get|getenv|config|env(?:\s*\.\s*str)?)\s*\(\s*"
    r"(['\"])([^'\"]+)\1\s*,\s*(?:default\s*=\s*)?(['\"])([^'\"\n]*)\3"
)
_PY_ASSIGN = re.compile(r"^[ \t]*([A-Za-z_]\w*)[ \t]*(?::[^=\n]+)?=[ \t]*(['\"])([^'\"\n]*)\2[ \t]*$", re.M)
_PY_ITEM = re.compile(r"(?:\.\s*(secret_key)|\[\s*['\"]([A-Za-z_]\w*)['\"]\s*\])\s*=\s*(['\"])([^'\"\n]*)\3")


def _secret_strength(name: str, value: str) -> Optional[str]:
    if _NOT_SECRET_NAME.search(name) or (
            _DESCRIBES_SECRETS.search(name) and (_IDENTIFIER.fullmatch(value.strip()) or re.search(r"[\s<>\[\]|]", value))):
        return None
    if _STRONG_SECRET.search(name):
        return "strong"
    if _WEAK_SECRET.search(name):
        return "weak"
    return None


def _is_supabase_anon_jwt(value: str) -> bool:
    """Supabase intentionally publishes its client-side `role: "anon"` JWT in browser code."""
    if not value.startswith("eyJ") or value.count(".") != 2:
        return False
    try:
        payload_b64 = value.split(".")[1]
        payload_b64 += "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8"))
        return isinstance(payload, dict) and payload.get("role") == "anon" and (
            payload.get("iss") == "supabase" or "ref" in payload
        )
    except Exception:
        return False


def _secret_value(value: str, strength: str) -> bool:
    v = value.strip()
    if len(v) < 3 or "${" in v or "{{" in v or v.lower() in ("true", "false", "none", "null", "undefined"):
        return False
    if _is_supabase_anon_jwt(v):
        return False
    if re.fullmatch(r"[\d.]+", v) or re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", v):
        return False
    # Key prefixes (`fbocs_`), filesystem paths, URLs, LLM special tokens, call expressions, and stored password hashes.
    if ((len(v) <= 12 and v[-1] in "_-") or v.startswith("/") or "://" in v
            or re.match(r"\$2[aby]?\$|\$argon2|pbkdf2_", v)
            or re.fullmatch(r"<\|[^|\n]{1,40}\|>", v)
            or re.fullmatch(r"[A-Za-z_$][\w$]*(?:\.[\w$]+)+\(\)", v)):
        return False
    # Names of entries in a secret store.
    if v.startswith("arn:") or re.fullmatch(r"[a-z0-9._-]+(?:/[a-z0-9._-]+)+", v):
        return False
    if strength == "weak":
        return len(v) >= 8 and not re.search(r"[\s/%{]", v) and bool(re.search(r"\d", v)) and bool(re.search(r"[A-Za-z]", v))
    return True


def _words(text: str) -> List[str]:
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", text)]


def _names_itself(name: str, value: str) -> bool:
    """The value only spells out its own name: a parameter name, a label, or a column (`clientSecret: 'client_secret'`)."""
    words, own = _words(value), _words(name)
    if name == name.upper() or _APP_SECRET.search(name):
        # `CONF_CLIENT_SECRET = 'client_secret'`
        prefixed = len(words) > 1 and own[-len(words):] == words and (own[0] in _LABEL_PREFIXES or not _OWN_KEY.search(name))
        return words == own or prefixed
    return bool(words) and set(words) <= set(own) | _STATUS_WORDS


def _credential_shape(name: str, value: str) -> bool:
    """A value written next to a secret-like name outside a known sink looks like a credential, not like a label, a
    type, an error code, a storage key, or a reference to a secret."""
    v = value.strip()
    if _names_itself(name, v) or v.lower() in _TYPE_WORDS:
        return False
    if "secret" not in name.lower() and (re.search(r"\s", v) or _IDENTIFIER.fullmatch(v)):
        return False
    if _APP_SECRET.search(name):
        return True
    plain_word = re.fullmatch(r"[A-Z]?[a-z]+", v) is not None
    return len(v) >= 8 and (not plain_word or len(v) >= 16)


def _py_label(name: str, value: str) -> bool:
    """A Python constant that holds the name of something: a session entry (`CART_SESSION_KEY = "cart"`), or a key
    spelled like the constant itself (`CLIENT_SECRET_POST = "client_secret_post"`)."""
    v = value.strip().lstrip("_")
    if re.search(r"(?i)session_?key$", name):
        return _IDENTIFIER.fullmatch(v) is not None and not re.search(r"(?i)secret|change", v)
    words = _words(v)
    if len(words) < 2 or (_OWN_KEY.search(name) and _words(name.upper())[0] not in _LABEL_PREFIXES):
        return False
    return _names_itself(name.upper(), v)


def _in_secret_sink(f: Any, offset: int) -> bool:
    ops = lexer.openers(f.skel, offset, 2)
    if not ops or f.skel[ops[0]] != "{":
        return False
    close = lexer.find_matching(f.skel, ops[0])
    if _SECRET_OPTIONS.search(f.skel, ops[0], close if close > 0 else len(f.skel)):
        return True
    return len(ops) > 1 and f.skel[ops[1]] == "(" and bool(_SECRET_SINK.search(f.skel[max(0, ops[1] - 40):ops[1]]))


def _py_string_lines(mod: Any) -> set:
    """Lines inside bare string statements (docstrings and example blocks), which never execute."""
    lines = set()
    for node in ast.walk(mod.tree):
        if (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
                and node.end_lineno and node.end_lineno > node.lineno):
            lines.update(range(node.lineno, node.end_lineno + 1))
    return lines


@rule(M004)
def _authn_004(ctx: ScanContext) -> Iterator[Finding]:
    def found(path: str, line: int, name: str, strength: str, value: str, *, fallback: bool = False) -> Finding:
        if fallback:
            msg = (f"`{name}` falls back to a hardcoded value when the environment variable is unset; a deployment that "
                   "misses it signs sessions or tokens with a value anyone with the code knows.")
        else:
            msg = f"`{name}` is a hardcoded secret in source; anyone with the code or git history can forge what it protects."
        sample = not fallback and bool(_PLACEHOLDER.search(value))
        return ctx.finding(M004, path, line, msg, secret=value,
                           confidence="high" if strength == "strong" and not sample else "medium",
                           assumptions=["The value looks like a documentation/example value; confirm it was never live."]
                           if sample else ())

    for f in js_files(ctx):
        for m in _JS_ENV_FALLBACK.finditer(f.code):
            name = m.group(1) or m.group(2)
            strength = _secret_strength(name, m.group(4))
            if strength and _secret_value(m.group(4), "strong"):
                yield found(f.path, f.line(m.start()), name, strength, m.group(4), fallback=True)
        for m in _JS_SECRET_PROP.finditer(f.code):
            name, value = m.group(1), m.group(3)
            strength = _secret_strength(name, value)
            if not strength or not _secret_value(value, strength):
                continue
            if _in_secret_sink(f, m.start()):
                yield found(f.path, f.line(m.start()), name, strength, value)
            elif not re.search(r"\s", value.strip()) and _credential_shape(name, value):
                plain = re.fullmatch(r"[a-z]+", value) is not None
                yield found(f.path, f.line(m.start()), name, "weak" if plain else strength, value)
        for m in _JS_SECRET_ASSIGN.finditer(f.code):
            name, value = m.group(1), m.group(3)
            strength = _secret_strength(name, value)
            if strength and _secret_value(value, strength) and _credential_shape(name, value):
                yield found(f.path, f.line(m.start()), name, strength, value)
        if imports(f, "jsonwebtoken"):
            keys = set()
            for m, o, c in [x for member in ("sign", "verify") for x in lexer.iter_calls(f.skel, jsonwebtoken_call(f, member))]:
                spans = lexer.split_args(f.skel, o, c)
                if len(spans) < 2:
                    continue
                value = lexer.string_literal(f.code, *spans[1])
                as_bytes = _JS_KEY_BYTES.match(f.skel, *spans[1]) if value is None else None
                if as_bytes:
                    args = lexer.split_args(f.skel, as_bytes.end() - 1, lexer.find_matching(f.skel, as_bytes.end() - 1))
                    value = lexer.string_literal(f.code, *args[0]) if args else None
                if value is not None and _secret_value(value, "strong"):
                    yield found(f.path, f.line(m.start()), "JWT signing key", "strong", value)
                keys.add(f.code[spans[1][0]:spans[1][1]].strip())
            for d in _JS_SECRET_ASSIGN.finditer(f.code) if keys else ():
                if d.group(1) in keys and _secret_value(d.group(3), "strong"):
                    yield found(f.path, f.line(d.start()), d.group(1), "strong", d.group(3))
        for m in _JS_COOKIE_PARSER.finditer(f.code):
            if _secret_value(m.group(2), "strong"):
                yield found(f.path, f.line(m.start()), "cookie-parser secret", "strong", m.group(2))
    for mod in py_modules(ctx):
        code = ctx.code(mod.path)
        docs = _py_string_lines(mod)
        for pattern, name_groups, value_group, fallback in (
                (_PY_ENV_FALLBACK, (2,), 4, True), (_PY_ASSIGN, (1,), 3, False), (_PY_ITEM, (1, 2), 4, False)):
            for m in pattern.finditer(code):
                name, value = next(g for i in name_groups for g in [m.group(i)] if g), m.group(value_group)
                strength = _secret_strength(name, value)
                line = ctx.line_of(mod.path, m.start(1) if pattern is _PY_ASSIGN else m.start())
                if strength and _secret_value(value, "strong" if fallback else strength) and line not in docs and (
                        fallback or not _py_label(name, value)):
                    yield found(mod.path, line, name, strength, value, fallback=fallback)
        for line, name, value in _py_keyword_secrets(mod):
            strength = _secret_strength(name, value)
            if strength and _secret_value(value, strength) and not _py_label(name, value):
                yield found(mod.path, line, name, strength, value)
        for node in ast.walk(mod.tree):
            if isinstance(node, ast.Call) and len(node.args) >= 2 and _str(node.args[1]) is not None:
                callee = py_jwt_callee(mod, node)
                if callee and callee[1] in ("encode", "decode") and _secret_value(_str(node.args[1]) or "", "strong"):
                    yield ctx.finding(M004, mod.path, node.lineno,
                                      "The JWT key is a string literal in source; anyone with the code can mint valid tokens.",
                                      confidence="high", secret=_str(node.args[1]))


def _py_keyword_secrets(mod: Any) -> Iterator[Tuple[int, str, str]]:
    """Literals in ``app.config.from_mapping(SECRET_KEY=...)`` and ``secret_key: str = Field(default=...)``."""
    for node in ast.walk(mod.tree):
        if isinstance(node, ast.Call) and (_call_name(node) or "").endswith(("config.from_mapping", "config.update")):
            for kw in node.keywords:
                if kw.arg and _str(kw.value) is not None:
                    yield kw.value.lineno, kw.arg, _str(kw.value) or ""
        elif (isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and isinstance(node.value, ast.Call)
              and (_call_name(node.value) or "").split(".")[-1] == "Field"):
            default = _kw(node.value, "default") or (node.value.args[0] if node.value.args else None)
            if _str(default) is not None:
                yield node.lineno, node.target.id, _str(default) or ""


# ---------------------------------------------------------------------------
# PSC-AUTHN-005 Credential committed to source
# ---------------------------------------------------------------------------

M005 = _meta(
    5, "Credential committed to source", "vulnerability", "high", "credentials", "cwe:798",
    "A live-format credential (cloud key, API token, private key) is committed to the repository.",
    "Revoke and rotate the credential at the provider now (it stays in git history), then load it from the environment "
    "or a secret manager. Add secret scanning (for example a pre-commit hook or CI check) to block new commits.",
    ("Secret scanning in CI fails on a committed credential.",),
)

_LOCKFILE = re.compile(r"(?:^|/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|"
                       r"Pipfile\.lock|uv\.lock|composer\.lock|Cargo\.lock)$")
_SKIP_SECRET_LABELS = {"Stripe test key", "JSON Web Token"}
_PLACEHOLDER = re.compile(r"(?i)example|dummy|fake|sample|placeholder|xxxx|your[_-]")
_ENV_TEMPLATE_FILE = re.compile(r"(?i)(?:^|/)\.env[.-](?:example|sample|template|dist)(?:\.[\w.-]+)?$")
_SYNTHETIC_CRED = re.compile(r"(?i)^AKIAIOSFODNN7EXAMPLE$|your[_-]|placeholder|example|dummy|fake|xxxx|00000000|12345678")
_SYNTHETIC_ANYWHERE = re.compile(
    r"(?i)sk-(?:ant-|proj-|live-|test-)?(?:your[-_]|placeholder|dummy|fake|example|must[-_]not[-_]echo)"
    r"|YOUR_[A-Z0-9_]{0,60}KEY"
)
_PEM_HEADER_END = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
_PEM_BREAK = re.compile(r"\\+[nrt]|%0[ADad]|&#(?:10|13|x0?[aAdD]);")
# `Proc-Type: 4,ENCRYPTED` and its like (RFC 1421) stand between the first line and the key.
_PEM_FIELD = re.compile(r"Proc-Type:\s*\d\s*,\s*[A-Z-]+|DEK-Info:\s*[\w-]+\s*,\s*[0-9A-Fa-f]+"
                        r"|(?m:^)[\s'\"`+,-]*(?:Comment|Subject|[A-Za-z]+(?:-[A-Za-z0-9]+)+):.*")
_PEM_FILLER = re.compile(r"(?m:^)[ \t]*(?:[-#*]|//)[ \t]|<br\s*/?>|&nbsp;|['\"`\s+,;|\\]+")
# How the encoded forms of a private key begin: RSA and PKCS#8, EC, Ed25519, encrypted PKCS#8, and OpenSSH.
_KEY_BODY = re.compile(r"(?<![A-Za-z0-9+/])(?:MII[\w+/]{3}IBA|MI[GH][\w+/]AgE[AB]|MHcCAQEE|MC4CAQAw|MII[\w+/]{5,8}BgkqhkiG9w0BBQ"
                       r"|b3BlbnNzaC1rZXkt)[A-Za-z0-9+/]{24}")


@lru_cache(maxsize=4)
def _holds_key_body(text: str) -> bool:
    return _KEY_BODY.search(text) is not None


def _is_real_private_key(text: str, header_end: int) -> bool:
    """Whether a key follows its first line, or stands elsewhere in the file; a constant with only that line is no secret."""
    after = _PEM_FIELD.sub("", _PEM_BREAK.sub("\n", text[header_end:header_end + 600]))
    return re.match(r"[A-Za-z0-9+/=]{24,}", _PEM_FILLER.sub("", after)) is not None or _holds_key_body(text)


_PRESIGNED_AWS_PREFIX = re.compile(r"(?i)X-Amz-Credential=$")
_BROWSER_GOOGLE_KEY = re.compile(
    r"(?i)chromeuxreport\.googleapis\.com|maps\.googleapis\.com|googleMap|firebaseConfig|"
    r"\b(?:EXPO_PUBLIC|NEXT_PUBLIC|VITE|REACT_APP)_[\w]*GOOGLE"
)


def _is_synthetic_secret(label: str, matched: str, path: str, text: str, start: int) -> bool:
    if label == "private key":
        header = _PEM_HEADER_END.match(text, start)
        if header and not _is_real_private_key(text, header.end()):
            return True
    if label == "AWS access key ID" and _PRESIGNED_AWS_PREFIX.search(text[max(0, start - 40):start]):
        return True
    if _SYNTHETIC_ANYWHERE.search(matched):
        return True
    if _ENV_TEMPLATE_FILE.search(path) and _SYNTHETIC_CRED.search(matched):
        return True
    return False


@rule(M005)
def _authn_005(ctx: ScanContext) -> Iterator[Finding]:
    for path in ctx.paths(JS | PY | CONFIG_LANGS):
        if _LOCKFILE.search(path):
            continue
        text = ctx.text(path)
        seen = set()
        for label, pat in SECRET_PATTERNS:
            if label in _SKIP_SECRET_LABELS:
                continue
            for m in pat.finditer(text):
                line = ctx.line_of(path, m.start())
                if line in seen:
                    continue
                line_text = ctx.code_line(path, line)
                if _is_synthetic_secret(label, m.group(0), path, text, m.start()):
                    continue
                seen.add(line)
                placeholder = _PLACEHOLDER.search(m.group(0)) or _PLACEHOLDER.search(path)
                browser_google = (
                    label == "Google API key"
                    and "/api/" not in path
                    and bool(_BROWSER_GOOGLE_KEY.search(line_text) or _BROWSER_GOOGLE_KEY.search(path))
                )
                confidence = "low" if browser_google else ("medium" if placeholder else "high")
                assumptions = (
                    ["Google Maps, Firebase, and CrUX API keys are often intentionally public client keys restricted by HTTP referrer; confirm no unrestricted server APIs are enabled."]
                    if browser_google else
                    (["The value looks like a documentation/example key; confirm it was never live."] if placeholder else ())
                )
                yield ctx.finding(
                    M005, path, line,
                    f"{label} committed to source. Treat it as compromised: revoke it at the provider and rotate it.",
                    confidence=confidence, secret=f"{label}:{m.group(0)}",
                    severity="critical" if label == "Stripe live key" else None,
                    assumptions=assumptions,
                )


# ---------------------------------------------------------------------------
# PSC-AUTHN-006 Insecure session/auth cookie attributes
# ---------------------------------------------------------------------------

M006 = _meta(
    6, "Insecure session or auth cookie attributes", "hardening", "medium", "session",
    "cwe:614 cwe:1004 cwe:1275 asvs:3.3.1 asvs:3.3.4",
    "A session or auth cookie is explicitly configured without `Secure` or `HttpOnly`.",
    "Set `Secure`, `HttpOnly`, and `SameSite=Lax` (or `Strict`) on session and auth cookies; in development, derive "
    "`secure` from the environment instead of hard-coding `false`.",
    ("The login response's Set-Cookie header includes Secure, HttpOnly, and SameSite.",),
)

_JS_COOKIE_FLAG = re.compile(r"(?<![\w$])(secure|httpOnly|httponly)\s*:\s*false\b")
_COOKIE_OBJ_KEY = re.compile(r"(?i)cookie\w*['\"]?\s*:\s*$")
_COOKIE_CALL = re.compile(r"(?i)(?:\bcookie|\bcookies\s*\.\s*set|\bsetCookie|\bserialize|\bsession|\bcookieSession)\s*$")
_COOKIE_NAMED_CALL = re.compile(r"(?i)(?:\bcookie|\bcookies\s*\.\s*set|\bsetCookie|\bserialize)\s*$")
_PY_COOKIE_SETTING = re.compile(
    r"\b(SESSION_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|CSRF_COOKIE_SECURE|REMEMBER_COOKIE_SECURE|REMEMBER_COOKIE_HTTPONLY|"
    r"JWT_COOKIE_SECURE)['\"]?\s*\]?\s*=\s*False\b"
)
_PY_HTTPS_ONLY = re.compile(r"\bhttps_only\s*=\s*False\b")


_ENVIRONMENT_WORDS = {"test": "test", "tests": "test", "testing": "test", "dev": "dev", "develop": "dev", "development": "dev",
                      "local": "dev"}


def _py_environment(mod: Any, line: int) -> Tuple[str, str]:
    """``("test" or "dev", what says so)`` when the class around a setting, or its file, is named for that environment."""
    def kind(name: str) -> str:
        return next((_ENVIRONMENT_WORDS[w] for w in _words(name) if w in _ENVIRONMENT_WORDS), "")

    for node in ast.walk(mod.tree):
        if isinstance(node, ast.ClassDef) and node.lineno <= line <= (node.end_lineno or node.lineno) and kind(node.name):
            return kind(node.name), f"`{node.name}`"
    parts = mod.path.split("/")
    stem = parts[-2] if parts[-1] == "__init__.py" and len(parts) > 1 else parts[-1][:-len(".py")]
    return kind(stem), f"`{mod.path}`"


def _py_setting_certainty(mod: Any, line: int) -> Dict[str, Any]:
    """How sure a setting reaches production."""
    environment, where = _py_environment(mod, line)
    if not environment:
        return {"confidence": "high"}
    return {"confidence": "low", "assumptions": [f"Assumes a deployment could load {where}, which is named for tests or development."]}


# Double-submit CSRF cookies are read by the page's own script, so they cannot be HttpOnly.
_CSRF_COOKIE = re.compile(r"(?i)csrf|xsrf")


def _cookie_message(flag: str) -> str:
    if flag.lower() == "secure" or "SECURE" in flag or flag == "https_only":
        return "The auth cookie is not marked `Secure`, so it is also sent over plain HTTP where network attackers can read it."
    return "The auth cookie is not marked `HttpOnly`, so any XSS can read and exfiltrate it."


@rule(M006)
def _authn_006(ctx: ScanContext) -> Iterator[Finding]:
    for f in js_files(ctx):
        for m in _JS_COOKIE_FLAG.finditer(f.skel):
            ops = lexer.openers(f.skel, m.start())
            if not ops or f.skel[ops[0]] != "{":
                continue
            brace = ops[0]
            confidence = None
            readable = m.group(1).lower() == "httponly"
            if readable and len(ops) > 1 and _CSRF_COOKIE.search(f.skel[max(0, ops[1] - 40):ops[1]]):
                continue
            if readable and len(ops) > 2 and _CSRF_COOKIE.search(re.split(r"[\n;]", f.skel[max(0, ops[2] - 40):ops[2]])[-1]):
                continue
            if _COOKIE_OBJ_KEY.search(f.skel[max(0, brace - 40):brace]):
                confidence = "high"
            elif len(ops) > 1 and f.skel[ops[1]] == "(" and _COOKIE_CALL.search(f.skel[max(0, ops[1] - 40):ops[1]]):
                confidence = "high"
                if _COOKIE_NAMED_CALL.search(f.skel[max(0, ops[1] - 40):ops[1]]):
                    close = lexer.find_matching(f.skel, ops[1])
                    spans = lexer.split_args(f.skel, ops[1], close) if close > 0 else []
                    name = lexer.string_literal(f.code, *spans[0]) if spans else None
                    if name is not None and (not _AUTH_COOKIE_NAME.search(name) or (readable and _CSRF_COOKIE.search(name))):
                        continue
                    if name is None:
                        confidence = "medium"
            if confidence:
                yield ctx.finding(M006, f.path, f.line(m.start()), _cookie_message(m.group(1)), confidence=confidence)
    for mod in py_modules(ctx):
        code = ctx.code(mod.path)
        for m in _PY_COOKIE_SETTING.finditer(code):
            line = ctx.line_of(mod.path, m.start())
            yield ctx.finding(M006, mod.path, line, f"`{m.group(1)} = False`: " + _cookie_message(m.group(1)),
                              **_py_setting_certainty(mod, line))
        for m in _PY_HTTPS_ONLY.finditer(code):
            line = ctx.line_of(mod.path, m.start())
            yield ctx.finding(M006, mod.path, line, "`SessionMiddleware(https_only=False)`: " + _cookie_message("https_only"),
                              **_py_setting_certainty(mod, line))
        for node in ast.walk(mod.tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "set_cookie"):
                continue
            name = _str(node.args[0]) if node.args else _str(_kw(node, "key"))
            if name is not None and not _AUTH_COOKIE_NAME.search(name):
                continue
            for flag in ("secure", "httponly"):
                value = _kw(node, flag)
                if flag == "httponly" and name is not None and _CSRF_COOKIE.search(name):
                    continue
                if is_const(value, False):
                    yield ctx.finding(M006, mod.path, value.lineno, _cookie_message(flag),
                                      confidence="high" if name else "medium")


# ---------------------------------------------------------------------------
# PSC-AUTHN-007 CSRF protection disabled
# ---------------------------------------------------------------------------

M007 = _meta(
    7, "CSRF protection disabled", "vulnerability", "medium", "session external-boundary", "cwe:352 asvs:3.5.1",
    "A cookie-authenticated, state-changing endpoint has CSRF protection turned off.",
    "Keep CSRF protection on for cookie-authenticated, state-changing endpoints. Exempt only endpoints that "
    "authenticate another way (signed webhooks, bearer tokens), and verify that authentication inside the handler.",
    ("A cross-site POST without a CSRF token is rejected with 403.",),
)

_STATE_CHANGE_PY = re.compile(
    r"\.(?:save|update|delete|create|bulk_create|update_or_create|get_or_create|set|remove|add)\s*\(|request\.(?:POST|body|data)\b"
)
_HOOKISH = re.compile(r"(?i)webhook|callback|hook\b|_hook|stripe|github|slack|twilio")
_TOKEN_AUTH = re.compile(r"(?i)HTTP_AUTHORIZATION|headers\s*\.\s*get\(\s*['\"]authorization|Bearer")
# CSRF rides on ambient browser credentials; a view that never touches the session or logged-in user has none to abuse.
_SESSION_USE = re.compile(
    r"request\s*\.\s*(?:user|session|COOKIES)\b|\blogin_required\b|\bpermission_required\b|\bstaff_member_required\b|"
    r"\buser_passes_test\b|\bLoginRequired|\bSessionAuthentication\b|\bget_user\s*\(|\bauth\s*\.\s*login\b|\blogin\s*\(\s*request"
)
_WTF_OFF = re.compile(r"\bWTF_CSRF_ENABLED['\"]?\s*\]?\s*=\s*False\b")
_ENFORCE_CSRF_NOOP = re.compile(r"\bdef\s+enforce_csrf\s*\([^)]*\)\s*(?:->\s*\w+\s*)?:\s*\n?\s*(?:return(?:\s+None)?|pass)\s*$", re.M)


def _decorator_name(dec: ast.AST) -> str:
    if isinstance(dec, ast.Call):
        inner = " ".join(_call_name(a) for a in dec.args)
        return f"{_call_name(dec)}({inner})"
    return _call_name(dec)


def _csrf_exempt_risk(mod: Any, node: ast.AST, login_everywhere: bool) -> Optional[str]:
    """Confidence that an exempted view relies on the browser session; None when it does not."""
    body = "\n".join(mod.code.split("\n")[node.lineno - 1: node.end_lineno or node.lineno])
    if _HOOKISH.search(node.name) or WEBHOOK_VERIFY.search(body) or _TOKEN_AUTH.search(body):
        return None
    decorators = " ".join(_decorator_name(d) for d in node.decorator_list)
    if not (login_everywhere or _SESSION_USE.search(body) or _SESSION_USE.search(decorators)):
        return None
    return "high" if _STATE_CHANGE_PY.search(body) else "medium"


def _exempted_views(ctx: ScanContext, mod: Any) -> Iterator[Tuple[int, Any, ast.AST]]:
    """``csrf_exempt(views.transfer)`` in a URL configuration: ``(line, module, view)``."""
    for call in ast.walk(mod.tree):
        if not (isinstance(call, ast.Call) and (_call_name(call) or "").split(".")[-1] == "csrf_exempt" and len(call.args) == 1):
            continue
        view = call.args[0]
        if isinstance(view, ast.Call) and isinstance(view.func, ast.Attribute) and view.func.attr == "as_view":
            view = view.func.value
        name = ast.unparse(view).split(".")[-1]
        owner = mod.imports.get(ast.unparse(view).split(".")[0], "")
        for other in py_modules(ctx):
            node = other.funcs.get(name) or other.classes.get(name)
            if node is not None and (other is mod or (owner and f".{other.dotted}".endswith("." + owner.lstrip("."))) or (
                    owner and f".{other.dotted}".endswith("." + owner.lstrip(".").rpartition(".")[0]))):
                yield call.lineno, other, node
                break


@rule(M007)
def _authn_007(ctx: ScanContext) -> Iterator[Finding]:
    middleware = ctx.py_settings.get("MIDDLEWARE")
    login_everywhere = middleware is not None and "LoginRequiredMiddleware" in str(middleware.value)
    exempt = ("`{}` is exempt from CSRF protection, so another site can make a logged-in user's browser submit this request.")
    for mod in py_modules(ctx):
        for line, other, view in _exempted_views(ctx, mod) if "csrf_exempt" in mod.code else ():
            confidence = _csrf_exempt_risk(other, view, login_everywhere)
            if confidence:
                yield ctx.finding(M007, mod.path, line, exempt.format(view.name), confidence=confidence)
        for node in ast.walk(mod.tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            for dec in node.decorator_list:
                name = _decorator_name(dec)
                if not re.search(r"(?:^|\.|\()csrf_exempt\b|\bcsrf\s*\.\s*exempt\b", name):
                    continue
                confidence = _csrf_exempt_risk(mod, node, login_everywhere)
                if confidence:
                    yield ctx.finding(M007, mod.path, dec.lineno, exempt.format(node.name), confidence=confidence)
        code = ctx.code(mod.path)
        for m in _WTF_OFF.finditer(code):
            line = ctx.line_of(mod.path, m.start())
            environment, where = _py_environment(mod, line)
            if environment != "test":  # form tests need it off
                yield ctx.finding(M007, mod.path, line, "Flask-WTF CSRF protection is disabled for the whole app"
                                  + (f" when it runs with {where}." if environment else "."), **_py_setting_certainty(mod, line))
        for m in _ENFORCE_CSRF_NOOP.finditer(code):
            yield ctx.finding(M007, mod.path, ctx.line_of(mod.path, m.start()),
                              "`enforce_csrf` is overridden to do nothing, disabling CSRF checks for session-authenticated API calls.",
                              confidence="high")
    if middleware is not None and isinstance(middleware.value, (list, tuple)) and middleware.value:
        names = [str(v) for v in middleware.value]
        if not any("CsrfViewMiddleware" in n for n in names) and any("SessionMiddleware" in n for n in names):
            yield ctx.finding(M007, middleware.path, middleware.line,
                              "`CsrfViewMiddleware` is missing from MIDDLEWARE while sessions are enabled, so no view is "
                              "protected against CSRF.", confidence="high")


# ---------------------------------------------------------------------------
# PSC-AUTHN-008 Auth token stored in Web Storage
# ---------------------------------------------------------------------------

M008 = _meta(
    8, "Auth token stored in Web Storage", "hardening", "medium", "session credentials", "cwe:522 asvs:3.3.4",
    "A session or access token is written to localStorage/sessionStorage, where any XSS can read it.",
    "Keep session tokens in `HttpOnly`, `Secure`, `SameSite` cookies (or in memory behind a backend-for-frontend), not "
    "in localStorage or sessionStorage.",
    ("After login, no token-like value exists in window.localStorage or sessionStorage.",),
)

_STORAGE_SET = re.compile(r"\b(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*(?:(['\"`])([^'\"`\n]+)\1|([\w$.]+))")
_STORAGE_ASSIGN = re.compile(r"\b(?:localStorage|sessionStorage)\s*(?:\.\s*([\w$]+)|\[\s*['\"]([^'\"]+)['\"]\s*\])\s*=(?!=)")
_TOKEN_WORDS = {"token", "jwt", "bearer", "credential", "credentials", "password", "secret"}
_NOT_AUTH_TOKEN = {"csrf", "xsrf", "page", "next", "prev", "cursor", "push", "fcm", "design", "theme", "color"}
_SESSION_KEYS = ({"auth"}, {"session"}, {"session", "id"}, {"sid"})


def _token_key(key: str) -> Optional[str]:
    """How sure the storage key names a credential: ``strong``, ``weak``, or None."""
    words = set(_words(key))
    if words & _NOT_AUTH_TOKEN:
        return None
    if words & _TOKEN_WORDS or {"api", "key"} <= words or ("tokens" in words and words & {"auth", "access", "refresh", "user", "session"}):
        return "strong"
    return "weak" if words in _SESSION_KEYS else None


@rule(M008)
def _authn_008(ctx: ScanContext) -> Iterator[Finding]:
    for f in js_files(ctx):
        for m in list(_STORAGE_SET.finditer(f.code)) + list(_STORAGE_ASSIGN.finditer(f.code)):
            if m.re is _STORAGE_SET:
                key, literal = (m.group(2), True) if m.group(2) else (m.group(3), False)
            else:
                key, literal = m.group(1) or m.group(2), True
            kind = _token_key(key)
            if kind:
                yield ctx.finding(M008, f.path, f.line(m.start()),
                                  f"`{key}` is stored in Web Storage, where any script on the origin (including injected "
                                  "XSS) can read it.", confidence="high" if kind == "strong" and literal else "medium")


# ---------------------------------------------------------------------------
# PSC-AUTHN-009 Weak or plaintext password storage
# ---------------------------------------------------------------------------

M009 = _meta(
    9, "Weak or plaintext password storage", "vulnerability", "high", "credentials", "cwe:916 asvs:11.4.2",
    "Passwords are stored as typed, hashed with a fast general-purpose hash (MD5/SHA-*), or hashed with too low a work "
    "factor.",
    "Hash passwords with a slow, salted algorithm: Argon2id, scrypt, or bcrypt (cost 10 or more), for example "
    "`argon2-cffi`/`passlib` in Python or `argon2`/`bcrypt` in Node. Rehash on next login to migrate existing hashes.",
    ("Stored password hashes use the Argon2id/bcrypt format and differ for the same password.",),
)

_PASSWORDISH = re.compile(r"(?i)passw(?:or)?d|passphrase|\bpwd\b|\bpass\b")
_JS_FAST_HASH = re.compile(r"(?i)createHash\s*\(\s*['\"](md5|sha1|sha224|sha256|sha384|sha512|sha3-\d+)['\"]\s*\)\s*\.\s*update\s*\(\s*([^)]*)\)")
_PY_FAST_HASH = re.compile(r"\bhashlib\s*\.\s*(md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+|blake2[bs])\s*\(\s*([^)\n]*)")
_PY_HASHLIB_NEW = re.compile(r"\bhashlib\s*\.\s*new\s*\(\s*['\"](\w+)['\"]\s*,\s*([^)\n]*)")
_BCRYPT_COST = re.compile(r"\bbcrypt\w*\s*\.\s*(?:hash|hashSync|genSalt|genSaltSync|gensalt)\s*\(([^()]*)\)")


_HASHES_PASSWORDS = re.compile(r"(?i)(?:hash|encrypt|digest)_?pass(?:word|wd)?|pass(?:word|wd)?_?(?:hash|digest)")
_HASH_WORD = re.compile(r"(?i)hash|bcrypt|argon|scrypt|pbkdf2|encrypt|digest|derive|crypt\s*\(")
# Hashing done where the model is saved or assigned, away from the code that creates the record.
_JS_HASH_HOOK = re.compile(r"(?:pre\s*\(\s*['\"]save|(?i:before)(?:Create|Save|Insert|Update)|\bset\s*\(|\$extends|\$use)"
                           r"[\s\S]{0,600}?(?i:bcrypt|argon2|scrypt|hash)")
_PY_HASH_HOOK = re.compile(r"@password\.setter|@validates\s*\(\s*['\"]password|@hybrid_property\s+def\s+password")
_BREACH_CHECK = re.compile(r"(?i)pwned|hibp|haveibeenpwned|\$apr1\$|apache_?md5")
# The function is the check: `create_user_after_breach_check` does something else with the hash.
_IS_BREACH_CHECK = re.compile(r"(?i)^(?!.*(?:_and_|_then_|save|store|creat|updat|_set))_*(?:(?:is|has|run|do)_?)?(?:password_?|pwd_?)?(?:k_?anonymity|breach_?check)")
_SYMMETRIC_CRYPTO = re.compile(r"(?i)fernet|\baes\b|cipher|decipher|decrypt|encrypt_?file|filecrypto")
_MODULE_SLOW_KDF = re.compile(r"(?i)\b(?:pbkdf2\w*|scrypt\w*|argon2\w*|bcrypt\w*)\b")
_PWD = r"(?:password|passwd|pwd)"
_JS_RECORD_CALL = re.compile(
    r"\bnew\s+(?P<ctor>[A-Z][\w$]*)\s*\(|(?<![\w$.])(?:[A-Z][\w$]*|(?:prisma|db|tx)\s*\.\s*\w+|\w*[rR]epo(?:sitory)?|\w*Model)\s*\.\s*"
    r"(?P<write>create\w*|insert\w*|save)?(?P<read>find\w*|where|get)?\s*\(")
_JS_PWD_FIELD = re.compile(rf"[{{,]\s*{_PWD}\s*(?::\s*(?P<body>(?:req|request)\s*\.\s*body\s*\.\s*{_PWD})|:\s*(?P<var>{_PWD}))?\s*(?=[,}}])")
_SQL_PWD_FILTER = re.compile(rf"(?i)\bselect\b[^;'\"`]*\bwhere\b[^;`]{{0,120}}?\b{_PWD}\s*=\s*(?:\?|\$\d|%s|:\w+|['\"]*\s*\+|['\"]?\$\{{)")
_REQUEST_ROOT = {"req", "request", "body", "form", "values", "input", "data", "state", "props", "fields", "payload", "dto",
                 "credentials", "creds", "params", "query", "args", "info", "event", "e"}
_CONFIG_ROOT = {"process", "settings", "config", "env", "os", "app", "current_app"}


def _plaintext_compare(left: str, right: str) -> bool:
    """A stored record's password is compared with the one from the request, so it is stored as typed."""
    def root(operand: str) -> str:
        return re.split(r"[.\[]", operand, maxsplit=1)[0]

    def is_password(operand: str) -> bool:
        seg = _last_segment(operand)
        return re.search(rf"(?i){_PWD}$", seg) is not None and not _HASH_WORD.search(seg)

    if not (is_password(left) and is_password(right)) or _CONFIRM.search(left) or _CONFIRM.search(right):
        return False
    for stored, given in ((left, right), (right, left)):
        if (re.search(r"[.\[]", stored) and root(stored).lower() not in _REQUEST_ROOT | _CONFIG_ROOT
                and (not re.search(r"[.\[]", given) or root(given).lower() in _REQUEST_ROOT)):
            return True
    return False


_JS_SAVES = re.compile(r"\.\s*save\s*\(|\b(?:save|persist)\s*\(")


def _js_password_source(name: str) -> "re.Pattern[str]":
    return re.compile(rf"\{{[^{{}}=;]*\b{name}\b[^{{}}=;]*\}}\s*=\s*(?:(?:req|request)\s*\.\s*body|await\s+\w+\s*\.\s*json)"
                      rf"|\b{name}\s*=\s*(?:req|request)\s*\.\s*body\s*\.")


def _plaintext_js(f: Any, hooked: bool) -> Iterator[Tuple[int, str]]:
    """``(offset, what happens)`` where a request's password reaches a record or a query unhashed."""
    for m, o, c in lexer.iter_calls(f.skel, _JS_RECORD_CALL):
        field = _JS_PWD_FIELD.search(f.code, o, c)
        start, end = js_scopes(f, m.start())[0]
        if not field or not (m.group("ctor") or m.group("write") or m.group("read")) or found_between(_HASH_WORD, f.code, start, end):
            continue
        name = field.group("var") or re.sub(r"\W", "", field.group(0))
        if not field.group("body") and not found_between(_js_password_source(name), f.code, start, m.start()):
            continue
        if m.group("read"):
            yield m.start(), "looked up by password"
        elif not hooked and (m.group("write") or found_between(_JS_SAVES, f.skel, c, end)):
            yield m.start(), "written to the database"


_PY_SAVES = re.compile(r"\.add\s*\(|\.save\s*\(")


def _plaintext_py(mod: Any, hooked: bool) -> Iterator[Tuple[int, str]]:
    for node in ast.walk(mod.tree):
        if not isinstance(node, ast.Call):
            continue
        kw = next((k for k in node.keywords if k.arg and re.fullmatch(_PWD, k.arg)), None)
        if kw is None or not isinstance(kw.value, (ast.Attribute, ast.Subscript)):
            continue
        source = ast.unparse(kw.value)
        if re.split(r"[.\[]", source, maxsplit=1)[0].lower() not in _REQUEST_ROOT or found_between(_HASH_WORD, mod.code, *py_func_span(mod, node.lineno)):
            continue
        name = _call_name(node) or ""
        if re.search(r"(?:filter_by|objects\.(?:get|filter))$", name):
            yield node.lineno, "looked up by password"
        elif not hooked and (name.endswith("objects.create") or (
                re.fullmatch(r"(?:\w+\.)*[A-Z]\w*", name) and found_between(_PY_SAVES, mod.code, *py_func_span(mod, node.lineno)))):
            yield node.lineno, "written to the database"


# `password_reset_token`: what is hashed is random already, so a fast hash is enough.
_RANDOM_VALUES = {"token", "code", "otp", "link"}


def _names_password(pattern: "re.Pattern[str]", text: str) -> bool:
    return any(pattern.search(name) and (_words(name) or [""])[-1] not in _RANDOM_VALUES for name in re.findall(r"[\w$]+", text))


_SLOW_HASH = r"(?i:bcrypt|argon2|scrypt|pbkdf2)"
_PY_SLOW_HASH = re.compile(rf"{_SLOW_HASH}|(?i:pwd_context|password_?hasher)|(?:^|\.)(?:hashpw|checkpw|ph\.hash|ph\.verify)$")


def _py_hash_flow(mod: Any, scope: ast.AST) -> Tuple[Set[ast.AST], Set[ast.AST]]:
    """The nodes of a function or module whose value goes into a slow password hash, and those it returns, directly or
    through variables. Read once per scope."""
    memo = mod.__dict__.setdefault("_hash_flow", {})
    if scope not in memo:
        assigned = py_assigned(mod, scope)
        slow: List[ast.AST] = []
        returned: List[ast.AST] = []
        for n in ast.walk(scope):
            if isinstance(n, ast.Call) and _PY_SLOW_HASH.search(ast.unparse(n.func)):
                slow += [*n.args, *(k.value for k in n.keywords)]
            elif isinstance(n, ast.Return) and n.value is not None:
                returned.append(n.value)
        flows: List[Set[ast.AST]] = []
        for values in (slow, returned):
            reached: Set[ast.AST] = set()
            followed: Set[str] = set()
            while values:
                for n in ast.walk(values.pop()):
                    reached.add(n)
                    if isinstance(n, ast.Name) and n.id not in followed:
                        followed.add(n.id)
                        values += assigned.get(n.id, [])
            flows.append(reached)
        memo[scope] = (flows[0], flows[1])
    return memo[scope]


def _py_calls_by_name(mod: Any) -> Dict[str, List[ast.Call]]:
    if "_calls_by_name" not in mod.__dict__:
        calls: Dict[str, List[ast.Call]] = {}
        for c in ast.walk(mod.tree):
            if isinstance(c, ast.Call):
                calls.setdefault((_call_name(c) or "").split(".")[-1], []).append(c)
        mod.__dict__["_calls_by_name"] = calls
    return mod.__dict__["_calls_by_name"]


def _py_feeds_slow_hash(mod: Any, node: ast.AST, follow: bool = True) -> bool:
    """The value goes into bcrypt, scrypt, Argon2 or PBKDF2: directly, through variables, or as the result of a helper
    whose every call does so."""
    fn = py_function_at(mod, node.lineno)
    slow, returned = _py_hash_flow(mod, fn if fn is not None else mod.tree)
    if node in slow:
        return True
    if not follow or fn is None or node not in returned:
        return False
    calls = _py_calls_by_name(mod).get(fn.name, [])
    return bool(calls) and all(_py_feeds_slow_hash(mod, c, follow=False) for c in calls)


def _js_slow_hashes(ctx: ScanContext, f: Any) -> List[Tuple[int, int, int]]:
    """``(start, open, close)`` of each call to a slow password hash."""
    key = f"js-slow-hashes:{f.path}"
    if key in ctx.cache:
        return ctx.cache[key]
    _, parts = js_names(f, "bcrypt", "bcryptjs", "argon2", "@node-rs/argon2", "@node-rs/bcrypt")
    local = "|".join(sorted(re.escape(n) for names in parts.values() for n in names)) or r"(?!)"
    slow = re.compile(rf"(?<![\w$])(?:[\w$]*{_SLOW_HASH}[\w$]*(?:\s*\.\s*[\w$]+)*|{local})\s*\(")
    ctx.cache[key] = [(m.start(), o, c) for m, o, c in lexer.iter_calls(f.skel, slow)]
    return ctx.cache[key]


def _js_feeds_slow_hash(ctx: ScanContext, f: Any, offset: int, follow: bool = True) -> bool:
    """As ``_py_feeds_slow_hash``, for one variable."""
    slow = _js_slow_hashes(ctx, f)
    if not slow:
        return False
    around = set(lexer.openers(f.skel, offset, 4))
    if any(o in around for _, o, _ in slow):
        return True
    before = f.skel[max(0, offset - 200):offset]
    var = re.search(r"(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]+)?=(?:(?!=>)[^;\n])*$", before)
    if var:
        used, end = re.compile(rf"(?<![\w$.]){re.escape(var.group(1))}(?![\w$])"), js_scopes(f, offset)[0][1]
        return any(offset < start < end and used.search(f.skel, o, c) for start, o, c in slow)
    if not follow or not re.search(r"(?:\breturn\s|=>)[^;\n]*$", before):
        return False
    arrow = re.search(r"(?:const|let|var)\s+([\w$]+)\s*(?::[^=\n]+)?=[^;\n]*=>[^;\n]*$", before)
    name = arrow.group(1) if arrow else js_function_name(f, offset)
    calls = [m.start() for m in re.finditer(rf"(?<![\w$.]){re.escape(name)}\s*\(", f.skel)
             if not f.skel[:m.start()].endswith("function ")] if name else []
    return bool(calls) and all(_js_feeds_slow_hash(ctx, f, at, follow=False) for at in calls)


@rule(M009)
def _authn_009(ctx: ScanContext) -> Iterator[Finding]:
    def fast(path: str, line: int, alg: str) -> Finding:
        return ctx.finding(M009, path, line,
                           f"Passwords are hashed with {alg.upper()}, a fast hash: a leaked table can be brute-forced "
                           "offline at billions of guesses per second.", confidence="high")

    def plaintext(path: str, line: int, what: str, confidence: str = "high") -> Finding:
        return ctx.finding(M009, path, line,
                           f"A password from the request is {what} without hashing, so passwords are stored in plaintext: "
                           "anyone who reads the database can sign in as every user.", confidence=confidence)

    for f in js_files(ctx):
        for m in _JS_FAST_HASH.finditer(f.code):
            start, end = js_scopes(f, m.start())[0]
            name = js_function_name(f, m.start())
            if (_names_password(_PASSWORDISH, m.group(2)) or _names_password(_HASHES_PASSWORDS, name)) and not (
                    _IS_BREACH_CHECK.search(name) or found_between(_BREACH_CHECK, f.code, start, end)
                    or _js_feeds_slow_hash(ctx, f, m.start())):
                yield fast(f.path, f.line(m.start()), m.group(1))
    for mod in py_modules(ctx):
        code = ctx.code(mod.path)
        for pattern in (_PY_FAST_HASH, _PY_HASHLIB_NEW):
            for m in pattern.finditer(code):
                line = ctx.line_of(mod.path, m.start())
                fn = py_function_at(mod, line)
                if (pattern is _PY_HASHLIB_NEW and m.group(1).lower().startswith(("scrypt", "argon"))) or (
                        fn is not None and _IS_BREACH_CHECK.search(fn.name)) or found_between(
                        _BREACH_CHECK, mod.code, *py_func_span(mod, line)):
                    continue
                if not _names_password(_PASSWORDISH, m.group(2)) and (fn is None or not _names_password(_HASHES_PASSWORDS, fn.name)):
                    continue
                digests = [c for c in _py_calls_by_name(mod).get(m.group(1) if pattern is _PY_FAST_HASH else "new", ())
                           if c.lineno == line and (_call_name(c) or "").startswith("hashlib.")]
                if (fn is not None and digests and re.search(r"(?i)key", fn.name)
                        and found_between(_SYMMETRIC_CRYPTO, mod.code, *py_func_span(mod, line))
                        and _MODULE_SLOW_KDF.search(mod.code) and _py_hash_flow(mod, fn)[1].issuperset(digests)):
                    continue  # the function gives back a cipher, or its key
                if not digests or not all(_py_feeds_slow_hash(mod, n) for n in digests):
                    yield fast(mod.path, line, m.group(1))
    for path, line, m in ctx.grep(_BCRYPT_COST, JS | PY):
        cost = re.search(r"(?:^|,|rounds\s*=)\s*(\d+)\s*$", m.group(1))
        if cost and int(cost.group(1)) < 10:
            yield ctx.finding(M009, path, line,
                              f"bcrypt cost factor {cost.group(1)} is below the recommended minimum of 10.",
                              confidence="high", severity="medium")
    js_hooked = any(_JS_HASH_HOOK.search(f.code) for f in js_files(ctx))
    for f in js_files(ctx):
        for offset, what in _plaintext_js(f, js_hooked):
            yield plaintext(f.path, f.line(offset), what)
    py_hooked = any(_PY_HASH_HOOK.search(ctx.code(mod.path)) for mod in py_modules(ctx))
    for mod in py_modules(ctx):
        for line, what in _plaintext_py(mod, py_hooked):
            yield plaintext(mod.path, line, what)
    for path, line, left, right in _comparisons(ctx):
        if _plaintext_compare(left, right) and not _HASH_WORD.search(_function_code(ctx, path, line)):
            yield plaintext(path, line, "compared with the stored one")
    for path, line, m in ctx.grep(_SQL_PWD_FILTER, JS | PY):
        if not _HASH_WORD.search(_function_code(ctx, path, line)):
            yield plaintext(path, line, "looked up by password", confidence="medium")


def _function_code(ctx: ScanContext, path: str, line: int) -> str:
    start, end = ctx.enclosing_function(path, ctx.offset_of(path, line))
    return ctx.code(path)[start:end]


# ---------------------------------------------------------------------------
# PSC-AUTHN-010 Identity or tenant trusted from a client-controllable header
# ---------------------------------------------------------------------------

M010 = _meta(
    10, "Identity or tenant trusted from a client-controllable header", "vulnerability", "high",
    "identity-assertion access-control", "cwe:290 asvs:8.3.1",
    "User, role, or tenant identity is read from a request header that any client can set.",
    "Derive identity, role, and tenant from a verified credential (session or signed token), not from request headers. "
    "If a gateway injects identity headers, have it sign them (or use mTLS) and verify that at the service, and strip "
    "the headers from client traffic.",
    ("A request with a forged X-User-Id header and no credential is rejected with 401.",),
)

_ID_HEADERS = ("x-user-id", "x-user", "x-userid", "x-user-email", "x-forwarded-user", "x-auth-user",
               "x-authenticated-user", "x-remote-user", "remote-user", "x-role", "x-user-role", "x-tenant-id",
               "x-org-id", "x-account-id")
_GATEWAY_HEADERS = {
    "x-consumer-id": "Kong sets this after its own authentication plugin",
    "x-goog-authenticated-user-email": "Google IAP sets this; verify the signed x-goog-iap-jwt-assertion instead",
    "x-amzn-oidc-data": "AWS ALB sets this; verify its ES256 signature with the regional ALB public key",
    "x-ms-client-principal": "Azure App Service authentication sets this",
}
_ALL_HEADERS = sorted(_ID_HEADERS + tuple(_GATEWAY_HEADERS), key=len, reverse=True)
_HEADER_ALT = "|".join(re.escape(h) for h in _ALL_HEADERS)
_HDR_READ = re.compile(
    r"(?i)(?:\[\s*|\b(?:get|header|getHeader|get_header)\s*\(\s*)(['\"`])(" + _HEADER_ALT + r")\1(?!\s*\]\s*=[^=])"
)
_META_READ = re.compile(r"\bHTTP_(" + "|".join(h.upper().replace("-", "_") for h in _ALL_HEADERS) + r")\b")
_PY_HDR_PARAM = re.compile(
    r"(?i)\b(" + "|".join(h.replace("-", "_") for h in _ALL_HEADERS) + r")\s*:[^=\n]*=\s*Header\s*\(|"
    r"\balias\s*=\s*['\"](" + _HEADER_ALT + r")['\"]"
)


_TENANT_HEADERS = ("x-tenant-id", "x-org-id", "x-account-id")
_STRIPPED = re.compile(r"\b(?:delete|del)\s+[\w$.]*$")


_LIST_BEFORE = re.compile(r"(?:^|[^\w$)\].])$|(?<![\w$.])(?:return|yield|in|of|case|await|typeof)\s*$")
_HEADER_OWNER = re.compile(r"(?<![\w$])([\w$]+)\s*[?!]?\s*(?:\.\s*headers\s*[?!]?\s*)?\.?\s*$")
_RESPONSE_NAME = re.compile(r"(?i)^(?:res|resp|\w*response)$|\w(?:Res|_res|Resp|_resp)$")
_TAKES_RESPONSE = re.compile(r"(?<![\w$.])([\w$]+)\s*(?::[^=\n]+)?=\s*(?:await\s+)?(?:fetch|got|ky|axios|requests|httpx|urlopen)\b[\w$.]*\s*\(")


def _header_of_response(ctx: ScanContext, path: str, line: int, before: str) -> bool:
    """The header belongs to a response this code received or sends, not to the request it serves."""
    owner = _HEADER_OWNER.search(before)
    if owner is None:
        return False
    name = owner.group(1)
    if _RESPONSE_NAME.search(name):
        return True
    key = f"takes-response:{path}"
    if key not in ctx.cache:
        ctx.cache[key] = [(m.start(), m.group(1)) for m in _TAKES_RESPONSE.finditer(ctx.code(path))]
    if not ctx.cache[key]:
        return False
    start, end = ctx.enclosing_function(path, ctx.offset_of(path, line))
    return any(start <= at < end and taken == name for at, taken in ctx.cache[key])


def _tenant_header_checked(ctx: ScanContext, path: str, line: int) -> bool:
    """A tenant from a header may be checked against the caller: a membership query here, or the entrypoint's authorization."""
    code = _function_code(ctx, path, line)
    member = MEMBER_QUERY.search(code)
    if member and (IDENTITY_TOKEN.search(code[member.start():]) or re.search(r"(?i)\buser_?id\b", code[member.start():])):
        return True
    return any(e.file == path and e.line <= line <= max(e.line, e.end_line) and e.authz in ("resource", "permission")
               for e in ctx.entrypoints)


@rule(M010)
def _authn_010(ctx: ScanContext) -> Iterator[Finding]:
    for path in ctx.paths(JS | PY):
        code = ctx.code(path)
        hits: Dict[int, str] = {}
        for m in _HDR_READ.finditer(code):
            line = ctx.line_of(path, m.start())
            text = ctx.line_text(path, line)
            before = code[max(0, m.start() - 80):m.start()]
            # A subscript follows the value it reads; any other bracket opens a list of header names.
            if m.group(0).startswith("[") and (not re.search(r"(?i)header|META", text + before)
                                               or _LIST_BEFORE.search(re.sub(r"\s+$|\s*\?\.\s*$", "", before))):
                continue
            if _header_of_response(ctx, path, line, before):
                continue
            if _STRIPPED.search(code[code.rfind("\n", 0, m.start()) + 1:m.start()]):
                continue
            hits.setdefault(line, m.group(2).lower())
        for m in list(_META_READ.finditer(code)) + list(_PY_HDR_PARAM.finditer(code)):
            name = next(g for g in m.groups() if g)
            hits.setdefault(ctx.line_of(path, m.start()), name.lower().replace("_", "-"))
        for line, header in sorted(hits.items()):
            gateway = _GATEWAY_HEADERS.get(header)
            assumptions = []
            if gateway:
                assumptions.append(f"Safe only if every request passes through the gateway and it strips client-sent copies: {gateway}.")
            elif header in _TENANT_HEADERS and _tenant_header_checked(ctx, path, line):
                assumptions.append("Assumes the membership or permission check here covers the tenant in this header.")
            yield ctx.finding(
                M010, path, line,
                f"Identity is taken from the `{header}` request header, which any client can set to impersonate another "
                "user, role, or tenant.",
                confidence="low" if assumptions else "high", assumptions=assumptions,
            )


# ---------------------------------------------------------------------------
# PSC-AUTHN-011 Sensitive or state-changing entrypoint without authentication
# ---------------------------------------------------------------------------

M011 = _meta(
    11, "Sensitive or state-changing entrypoint without authentication", "vulnerability", "high",
    "authentication external-boundary", "cwe:306 asvs:8.2.1 api:API2",
    "An endpoint that changes data, exposes sensitive data, or performs admin work runs with no authentication.",
    "Require authentication before the handler runs (route middleware, a dependency, or a guard), or declare the "
    "endpoint public in `.permiscope.json` (`public_paths`) if anonymous access is intended.",
    ("An anonymous request to the endpoint is rejected with 401.",),
    verify=("Confirm no upstream gateway authenticates this route before trusting the finding.",),
)

# Contact, newsletter, and sign-up-interest forms are public by design when all they do is record the submission.
_INTAKE_PATH = re.compile(r"(?i)(?:^|/)(?:contact(?:-?us|-?form)?|newsletter|subscribe|unsubscribe|feedback|waitlist|wait-list|leads?|"
                          r"(?:request-?)?demo|demo-?request|inquir(?:y|ies)|enquir(?:y|ies))(?:/|$)")


_JS_FIRST_CALL = re.compile(r"\s*(?:(?:const|let|var)\s+[^=;\n]{1,80}=\s*)?(?:await\s+)?([A-Za-z_$][\w$.]*)\s*\(\s*"
                            r"(?:req|request|ctx|context|c|event)\b(?!\s*\.)")
_REQUEST_ARGS = {"request", "req", "ctx", "context", "info", "event", "self"}
# What a handler commonly does first with the request that is not a check.
_NOT_A_GUARD = re.compile(r"(?i)log|trace|metric|track|parse|body|json|form|valid|schema|rate|limit|throttle|connect|db\b|cors|cache|"
                          r"param|query|pag(?:e|inat)|locale|render|send|header|start|init|time")


def _first_call(ctx: ScanContext, ep: Entrypoint) -> str:
    """The call a handler makes first, if it gets the request and could be a guard that the engine did not recognize."""
    name = ""
    f, mod = ctx.js_files.get(ep.file), ctx.py_modules.get(ep.file)
    if f is not None:
        start = f.lines.line_start(ep.line)
        body = js_body_start(f, start, start + len(ctx.entrypoint_code(ep)))
        m = _JS_FIRST_CALL.match(f.code, body) if body >= 0 else None
        name = m.group(1) if m else ""
    elif mod is not None and ep.handler in mod.funcs:
        first = next((s for s in mod.funcs[ep.handler].body
                      if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))), None)
        call = first.items[0].context_expr if isinstance(first, (ast.With, ast.AsyncWith)) else getattr(first, "value", None)
        call = call.value if isinstance(call, ast.Await) else call
        if isinstance(call, ast.Call) and any(ast.unparse(a).split(".")[-1] in _REQUEST_ARGS for a in call.args):
            name = _call_name(call) or ""
    return "" if _NOT_A_GUARD.search(name.split(".")[-1]) else name


_TRPC_MOUNT = re.compile(r"/api/trpc/(?:\[|:|\*)")
_TRPC_ADAPTER = re.compile(r"\b(?:fetchRequestHandler|createNextApiHandler|createExpressMiddleware|createHTTPHandler|awsLambdaRequestHandler)\b")
_AUTH_LIBRARY = re.compile(r"\b(?:toNodeHandler|toNextJsHandler|auth\.handler|NextAuth)\s*\(")
_SIGN_OUT_ACTION = re.compile(r"(?i)(?:handle_?|on_?|do_?)?(?:sign_?out|log_?out)(?:_?action)?")
# Where the caller goes next is all that such a parameter can choose.
_GOES_TO = re.compile(r"(?i)(?:redirect|return|callback|next)_?(?:to|url|path)?|path(?:name)?|locale")
_SOMEONES_ID = re.compile(r"(?i)(?:user|member|account|customer|employee)_?(?:id|name|email)\b")
_NAMES_A_ROW = re.compile(r"\{\s*[\w$.'\"]|\beq\s*\(")
_READS_HEADER_VALUE = re.compile(r"\bheaders\s*\(\s*\)\s*\)?\s*\.\s*get\s*\(\s*['\"](?!(?i:x-forwarded|x-real|user-agent|refer|host|origin|accept))")
_MCP_SESSION = re.compile(r"(?i)mcp[-_]?session")


def _hands_over_to_library(ctx: ScanContext, ep: Entrypoint) -> bool:
    """The mount of tRPC, whose procedures are entrypoints of their own, or of an authentication library, that writes nothing itself."""
    path = (ep.path or "").lower()
    if ep.file not in ctx.js_files or any(op.op not in ("read", "list") for op in ep.data_ops):
        return False
    if _TRPC_MOUNT.search(path):
        return _TRPC_ADAPTER.search(ctx.entrypoint_code(ep)) is not None
    return "/auth" in path and _AUTH_LIBRARY.search(ctx.entrypoint_code(ep)) is not None


def _signs_caller_out(ctx: ScanContext, ep: Entrypoint) -> bool:
    """An action that ends the session of the one who calls. With an id or other input, it may end somebody else's."""
    f = ctx.js_files.get(ep.file)
    fn = f.funcs.get(ep.handler or "") if f is not None and ep.kind == "server-action" else None
    if fn is None or not _SIGN_OUT_ACTION.fullmatch(fn.name) or _SOMEONES_ID.search(ctx.entrypoint_code(ep)):
        return False
    used = set(_JS_NAME.findall(f.skel, fn.body_start, fn.body_end))
    if any(param in used and not _GOES_TO.fullmatch(param) for param in fn.params):
        return False
    ended = [op.text for op in ep.data_ops if op.op in ("update", "delete")]
    return not ended or not _READS_HEADER_VALUE.search(f.code, fn.body_start, fn.body_end) and all(
        _NAMES_A_ROW.search(text) and not set(fn.params) & set(_JS_NAME.findall(text)) for text in ended)


@rule(M011)
def _authn_011(ctx: ScanContext) -> Iterator[Finding]:
    eps = [e for e in ctx.entrypoints if e.kind in REQUEST_KINDS]
    enforced = sum(e.authn == "enforced" for e in eps)
    unresolved = sum(e.authn == "unknown" for e in eps)
    first_calls = Counter(_first_call(ctx, e) for e in eps if e.authn == "none")
    transports = [(s.transport_file, s.transport_line) for s in ctx.mcp_servers if s.transport_file and s.transport_line]
    # An open MCP route is reported by the MCP rules; the other methods of its path only end or resume a session of the protocol.
    open_mcp_paths = {
        (e.file, (e.path or "").rstrip("/").lower())
        for e in eps
        if e.authn == "none" and any(tf == e.file and e.line <= tl <= max(e.line, e.end_line) for tf, tl in transports)
    }
    groups: Dict[Tuple[str, int], List[Entrypoint]] = {}
    for ep in eps:
        tags = set(ep.tags)
        if ep.authn != "none" or tags & {"public-intent", "webhook", "auth-flow"}:
            continue
        if not tags & {"state-changing", "sensitive", "admin"}:
            continue
        if any(tf == ep.file and ep.line <= tl <= max(ep.line, ep.end_line) for tf, tl in transports):
            continue
        if (ep.file, (ep.path or "").rstrip("/").lower()) in open_mcp_paths and all(
                op.op in ("read", "list") or _MCP_SESSION.search(op.text) for op in ep.data_ops):
            continue
        if _hands_over_to_library(ctx, ep) or _signs_caller_out(ctx, ep) or is_stub_handler(ctx, ep) or (
                "admin" in tags and is_static_page(ctx, ep)):
            continue
        groups.setdefault((ep.file, ep.line), []).append(ep)
    for (path, line), group in sorted(groups.items()):
        ep = group[0]
        admin = any("admin" in e.tags for e in group)
        if admin:
            what = "performs admin operations"
        elif any("state-changing" in e.tags for e in group):
            what = "changes data"
        else:
            what = "returns sensitive data"
        names = ", ".join(f"`{e.id}`" for e in group[:5]) + (f" and {len(group) - 5} more" if len(group) > 5 else "")
        evidence = list(dict.fromkeys(ev for e in group for ev in e.authn_evidence))[:3]
        evidence += [f"{op.op} {op.model or ''} at line {op.line}".replace("  ", " ") for op in ep.data_ops[:3]]
        intake = not admin and all(e.method in ("POST", "ACTION") and _INTAKE_PATH.search(e.path)
                                   and all(op.op == "create" for op in e.data_ops) for e in group)
        shared = next((call for call in (_first_call(ctx, e) for e in group) if call), None)
        if intake:
            assumptions = ["Reads like a public form that only records what is submitted; if so, rate-limit it and list it in "
                           "`public_paths`."]
        elif not enforced:
            assumptions = ["No authentication was detected anywhere in this app; if a gateway authenticates requests, record "
                           "it in config."]
        elif first_calls[shared] >= 3:
            assumptions = [f"Assumes `{shared}(...)`, which {first_calls[shared]} open routes call first, lets anonymous callers "
                           "through. If it rejects them, list it under `auth_middleware` in config."]
        elif unresolved > enforced:
            assumptions = [f"The authentication of {unresolved} of {len(eps)} routes could not be resolved, so a guard in the same "
                           "form may protect this one."]
        else:
            assumptions = []
        yield ctx.finding(
            M011, path, line,
            f"{names} {what} but no authentication runs before the handler; anyone who can reach the service can call it.",
            confidence="low" if intake else "medium" if assumptions else "high",
            severity="critical" if admin else None,
            evidence=evidence, assumptions=assumptions, entrypoint=ep.id,
        )


# ---------------------------------------------------------------------------
# PSC-AUTHN-012 Webhook without signature verification
# ---------------------------------------------------------------------------

M012 = _meta(
    12, "Webhook without signature verification", "vulnerability", "medium", "external-boundary", "cwe:347",
    "A webhook endpoint processes events without verifying the sender's signature.",
    "Verify the provider's signature over the raw request body before processing (for example "
    "`stripe.webhooks.constructEvent`, Svix/Standard Webhooks, or an HMAC checked with a constant-time comparison), "
    "and reject stale timestamps.",
    ("A webhook with a missing or invalid signature is rejected with 400/401.",),
)

_CALLED = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(")
_DELIVERY_METHODS = {"POST", "ANY", "ALL", "*", ""}


def _verified_in_callees(ctx: ScanContext, ep: Entrypoint, code: str) -> bool:
    names = set(_CALLED.findall(code))
    f = ctx.js_files.get(ep.file)
    if f is not None:
        for name in names:
            fn = f.funcs.get(name)
            target = f
            if fn is None and name in f.imports and f.imports[name][0] in ctx.js_files:
                target = ctx.js_files[f.imports[name][0]]
                fn = target.funcs.get(f.imports[name][1]) or target.funcs.get(name)
            if fn is not None and WEBHOOK_VERIFY.search(target.code[fn.start:fn.body_end]):
                return True
    mod = ctx.py_modules.get(ep.file)
    if mod is not None:
        for name in names:
            node = mod.funcs.get(name)
            if node is not None and WEBHOOK_VERIFY.search(mod.seg(node)):
                return True
    return False


@rule(M012)
def _authn_012(ctx: ScanContext) -> Iterator[Finding]:
    for ep in ctx.entrypoints:
        if ep.kind != "http" or "webhook" not in ep.tags:
            continue
        # Providers deliver with POST and cannot hold a user session, so other verbs and user-authenticated routes
        # manage webhook configuration; a secret token in the path is itself the sender check.
        if (ep.method or "").upper() not in _DELIVERY_METHODS or ep.authn == "enforced" or CAPABILITY_URL.search(ep.path or ""):
            continue
        code = ctx.entrypoint_code(ep)
        if WEBHOOK_VERIFY.search(code) or any(re.search(r"(?i)verif|signature|hmac", m) for m in ep.middleware):
            continue
        if _verified_in_callees(ctx, ep, code):
            continue
        writes = [op for op in ep.data_ops if op.op not in ("read", "list")]
        yield ctx.finding(
            M012, ep.file, ep.line,
            f"`{ep.id}` accepts webhook events without verifying the provider's signature, so anyone can post forged "
            "events" + (" that change data." if writes else "."),
            confidence="medium" if WEBHOOK_VERIFY.search(ctx.code(ep.file)) else "high",
            entrypoint=ep.id,
        )


# ---------------------------------------------------------------------------
# PSC-AUTHN-013 Insecure OAuth flow
# ---------------------------------------------------------------------------

M013 = _meta(
    13, "Insecure OAuth flow (implicit, password grant, missing PKCE/state)", "vulnerability", "medium",
    "authentication", "cwe:352 asvs:10.4.4 asvs:10.2.1 rfc:9700#2.1.1",
    "The OAuth client uses a flow the OAuth 2.0 Security BCP (RFC 9700) deprecates, or turns off `state`/PKCE.",
    "Use the authorization code flow with PKCE (`S256`) and `state`; drop the implicit and resource-owner password grants.",
    ("The authorization request includes code_challenge with S256 and state, and a callback with a mismatched state "
     "is rejected.",),
)

_OAUTH_PATTERNS = (
    (re.compile(r"(?i)\bresponse_type['\"]?\s*[=:]\s*['\"]?(?:id_token(?:\s|\+|%20)+)?token\b"),
     "OAuth implicit flow (`response_type=token`) returns access tokens in the URL fragment, where they leak through "
     "browser history, redirects, and injected scripts."),
    (re.compile(r"(?i)\bgrant_type['\"]?\s*[=:]\s*['\"]?password\b"),
     "The OAuth resource-owner password grant hands the user's password to the client and cannot support MFA or "
     "phishing-resistant login."),
    (re.compile(r"(?i)\bcode_challenge_method['\"]?\s*[=:]\s*['\"]?plain\b"),
     "PKCE `plain` sends the verifier itself as the challenge, so an intercepted authorization request reveals it; use `S256`."),
)
_OAUTH_CALL = re.compile(r"(?i)(?:Strategy|authenticate|authorize\w*|oauth\w*|openid\w*|oidc\w*)\s*$")
_OAUTH_OPTION = re.compile(r"\b(?:client_?[iI][dD]|client_?[sS]ecret|authorization_?URL|tokenURL|callbackURL|redirect_?[uU]ri|response_type)\b")
_NO_STATE = re.compile(r"(?<![\w$])(state|pkce)\s*:\s*false\b")


@rule(M013)
def _authn_013(ctx: ScanContext) -> Iterator[Finding]:
    for pattern, message in _OAUTH_PATTERNS:
        for path, line, m in ctx.grep(pattern, JS | PY):
            yield ctx.finding(M013, path, line, message, confidence="high")
    for f in js_files(ctx):
        for m in _NO_STATE.finditer(f.skel):
            ops = lexer.openers(f.skel, m.start(), 2)
            if not ops or f.skel[ops[0]] != "{":
                continue
            close = lexer.find_matching(f.skel, ops[0])
            in_call = len(ops) > 1 and f.skel[ops[1]] == "(" and _OAUTH_CALL.search(f.skel[max(0, ops[1] - 60):ops[1]])
            if in_call or _OAUTH_OPTION.search(f.code, ops[0], close if close > 0 else len(f.code)):
                yield ctx.finding(M013, f.path, f.line(m.start()),
                                  f"OAuth `{m.group(1)}` is disabled, so the callback cannot detect login CSRF or injected "
                                  "authorization codes.", confidence="high")


# ---------------------------------------------------------------------------
# PSC-AUTHN-014 TLS certificate verification disabled
# ---------------------------------------------------------------------------

M014 = _meta(
    14, "TLS certificate verification disabled", "vulnerability", "medium", "transmission", "cwe:295",
    "An outbound HTTPS client skips certificate verification, so network attackers can impersonate the server.",
    "Keep certificate verification on. For private CAs, pass the CA bundle (`verify='/path/ca.pem'` in requests/httpx, "
    "`ca:` in Node) instead of disabling verification.",
    ("A request to a server with an untrusted certificate fails.",),
)

_TLS_OFF_PY = re.compile(r"\bssl\s*\.\s*_create_unverified_context\b|\bCERT_NONE\b|\bcheck_hostname\s*=\s*False\b")
_TLS_OFF_JS = re.compile(r"\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED['\"]?\s*\]?\s*=\s*['\"`]?0|\bstrictSSL\s*:\s*false\b")
# Calls that take `verify=` for TLS: HTTP verbs on a client, and client constructors.
_HTTP_CALL = re.compile(r"(?i)(?:^|\.)(?:get|post|put|patch|delete|head|options|request|send|stream|fetch|urlopen|partial)$"
                        r"|(?:client|session|resource|pool_?manager|adapter|connection)$")


def _py_tls_off(mod: Any) -> Iterator[int]:
    for node in ast.walk(mod.tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "verify" and is_const(kw.value, False) and _HTTP_CALL.search(_call_name(node) or ""):
                    yield kw.value.lineno
        elif isinstance(node, ast.Assign) and is_const(node.value, False):
            if any(isinstance(t, ast.Attribute) and t.attr == "verify" for t in node.targets):
                yield node.lineno


@rule(M014)
def _authn_014(ctx: ScanContext) -> Iterator[Finding]:
    message = ("TLS certificate verification is disabled, so anyone on the network path can impersonate the server and "
               "read or alter the traffic, including any credentials it carries.")
    for path, line, m in ctx.grep(_TLS_OFF_PY, PY):
        yield ctx.finding(M014, path, line, message, confidence="high")
    for mod in py_modules(ctx):
        for line in _py_tls_off(mod):
            yield ctx.finding(M014, mod.path, line, message, confidence="high")
    for path, line, m in ctx.grep(_TLS_OFF_JS, JS):
        yield ctx.finding(M014, path, line, message, confidence="high")


# ---------------------------------------------------------------------------
# PSC-AUTHN-015 Timing-unsafe secret comparison
# ---------------------------------------------------------------------------

M015 = _meta(
    15, "Timing-unsafe secret comparison", "hardening", "low", "credentials", "cwe:208",
    "A secret (API key, token, signature) is compared with `==`, which can leak how many leading characters match.",
    "Compare secrets in constant time: `hmac.compare_digest` (Python) or `crypto.timingSafeEqual` on equal-length "
    "buffers (Node). Better still, store a hash of API keys and compare hashes.",
    ("API-key validation uses a constant-time comparison (unit test the helper).",),
)

_CMP_OP = re.compile(r"(?<![=!<>])(===|!==|==|!=)(?!=)")
_OPERAND_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$.[]'\"-")
_CMP_SKIP_LINE = re.compile(r"compare_digest|timingSafeEqual|safe_str_cmp|constant_time|\.where\(|\.filter\(|filter_by\(|\bfind\w*\(|\.length\b|\blen\(|typeof\b")
_LITERAL = re.compile(r"""^(?:[bBrRuU]{0,2}['"`].*|\d[\d.]*|None|null|undefined|True|False|true|false|NaN)$""")
# Enum members, type tags, and public sentinels: `AuthProviderEnum.Password`, `x.type === T.SECRET`, `*_MASK`.
_DISCRIMINATOR = re.compile(r"(?:Enum|Type|Types|Kind|Scheme|Provider|Status|Mode)\.[\w$]+$|(?i:sentinel|_mask)\w*$")
_DISCRIMINATOR_FIELD = {"type", "kind", "scheme", "provider", "name", "mode", "status", "category", "role"}
_CONFIRM = re.compile(r"(?i)confirm|repeat|again|retype|password_?2")
# A capitalized class attribute in Python is an ORM column, so `Model.col == x` builds a SQL predicate.
_PY_COLUMN = re.compile(r"^[A-Z][A-Za-z0-9]*\.[a-z_]\w*$")


# What a name's last word says about the value: a property of a credential (never the credential), a value that
# stands for "no credential", or something that carries one only when the name also says which.
_DESCRIBES = {"alias", "name", "id", "prefix", "suffix", "placeholder", "mask", "type", "kind", "label", "length", "format",
              "version", "hint"}
_STANDS_FOR_NONE = {"empty", "masked", "redacted", "placeholder", "dummy", "unset", "missing", "blank"}
_CARRIES = {"header", "method", "strategy", "scheme", "mode", "source", "location", "option", "field", "param", "parameter"}
_SECRET_WORD = {"key", "apikey", "secret", "signature", "sig", "hmac", "digest", "otp", "token", "password", "passwd"}
_PUBLIC_LITERAL_PY = (type(None), bool)
_JS_CONST = re.compile(r"(?m)^[ \t]*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*([^\n;]*);?[ \t]*$")
_JS_ENUM = re.compile(r"(?m)^[ \t]*(?:export\s+)?(?:declare\s+)?(?:const\s+)?enum\s+([A-Za-z_$][\w$]*)\s*\{")


def _public_name(operand: str) -> bool:
    words = name_words(_last_segment(operand))
    if not words:
        return False
    if words[-1] in _DESCRIBES or set(words) & _STANDS_FOR_NONE:
        return True
    return words[-1] in _CARRIES and not set(words) & _SECRET_WORD


def _label_value(name: str, value: object) -> bool:
    """A constant whose value is nothing, a mask, or its own name is a label, whatever it is called."""
    if value is None or isinstance(value, bool) or value == "":
        return True
    if not isinstance(value, str):
        return False
    if len(set(value)) == 1 and value[0] in "*xX\u2022-":
        return True
    return "".join(name_words(value)) == "".join(name_words(name))


def _public_constants(ctx: ScanContext) -> Tuple[Set[str], Set[str]]:
    """(names bound only to label values anywhere in the project, enum type names)."""
    if "authn015:public" not in ctx.cache:
        seen: Dict[str, bool] = {}
        enums: Set[str] = set()

        def bind(name: str, public: bool) -> None:
            seen[name] = seen.get(name, True) and public

        for mod in py_modules(ctx):
            for node in ast.walk(mod.tree):
                if isinstance(node, ast.ClassDef) and any("Enum" in ast.unparse(b) or "Flag" in ast.unparse(b) for b in node.bases):
                    enums.add(node.name)
                if not isinstance(node, (ast.Module, ast.ClassDef)):
                    continue
                for stmt in node.body:
                    target = stmt.targets[0] if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 else (
                        stmt.target if isinstance(stmt, ast.AnnAssign) else None)
                    value = getattr(stmt, "value", None)
                    if not isinstance(target, ast.Name) or value is None:
                        continue
                    sentinel = isinstance(value, ast.Call) and _call_name(value) == "object" and not value.args
                    bind(target.id, sentinel or (isinstance(value, ast.Constant) and _label_value(target.id, value.value)))
        for path, f in ctx.js_files.items():
            for m in _JS_ENUM.finditer(f.skel):
                enums.add(m.group(1))
            for m in _JS_CONST.finditer(f.code):
                text = m.group(2).strip()
                lit = re.fullmatch(r"(['\"`])([^'\"`$]*)\1(?:\s+as\s+const)?", text)
                bind(m.group(1), text in ("null", "undefined", "Symbol()") or (lit is not None and _label_value(m.group(1), lit.group(2))))
        ctx.cache["authn015:public"] = ({n for n, public in seen.items() if public}, enums)
    return ctx.cache["authn015:public"]


def _public_operand(ctx: ScanContext, operand: str) -> bool:
    """The operand is known not to be a secret: its name says so, it is a label constant, or it is an enum member."""
    if _public_name(operand):
        return True
    constants, enums = _public_constants(ctx)
    parts = [p for p in re.split(r"[.\[\]'\"]+", operand) if p]
    if len(parts) == 1 or (len(parts) == 2 and parts[0] in ("self", "cls", "this")):
        return parts[-1] in constants
    return len(parts) == 2 and parts[0] in enums


_INPUT_SUB = frozenset({"body", "query", "params", "form", "data", "json", "post", "get", "args", "values", "payload", "input", "fields"})
_REQ_OUTER = frozenset({"req", "request", "event", "e"})
_NEW_PWD = re.compile(r"(?i)^(?:new|next|updated|desired|proposed)_?pass(?:word|wd)$")
_OLD_PWD = re.compile(r"(?i)^(?:old|curr(?:ent)?|prev(?:ious)?|existing|orig(?:inal)?)?_?pass(?:word|wd)$")


def _input_container(operand: str) -> Optional[Tuple[str, ...]]:
    parts = [p.lower() for p in re.split(r"[.\[\]'\"]+", operand) if p]
    if len(parts) < 2 or parts[0] not in _REQUEST_ROOT:
        return None
    if parts[0] in _REQ_OUTER:
        return (parts[0], parts[1]) if len(parts) >= 3 and parts[1] in _INPUT_SUB else None
    return (parts[0],)


def _is_server_secret(operand: str) -> bool:
    parts = [p for p in re.split(r"[.\[\]'\"]+", operand) if p]
    if not parts:
        return False
    return (parts[0].lower() in _CONFIG_ROOT
            or re.fullmatch(r"[A-Z][A-Z0-9_]+", parts[-1]) is not None
            or (len(parts) > 1 and _SECRET_ROOT.match(parts[0]) is not None)
            or _EXPECTED.match(parts[-1]) is not None)


def _same_input_validation(left: str, right: str) -> bool:
    lc, rc = _input_container(left), _input_container(right)
    if lc is not None and lc == rc:
        return True
    ln, rn = _last_segment(left), _last_segment(right)
    for a, b, sa, sb in ((ln, rn, left, right), (rn, ln, right, left)):
        if _NEW_PWD.match(a) and _OLD_PWD.match(b) and not (_is_server_secret(sa) or _is_server_secret(sb)):
            return True
    return False


def _not_secret_compare(path: str, left: str, right: str) -> bool:
    if _DISCRIMINATOR.search(left) or _DISCRIMINATOR.search(right):
        return True
    if _last_segment(left) in _DISCRIMINATOR_FIELD or _last_segment(right) in _DISCRIMINATOR_FIELD:
        return True
    if _CONFIRM.search(left) or _CONFIRM.search(right):
        return True
    if _same_input_validation(left, right):
        return True
    return path.endswith(".py") and bool(_PY_COLUMN.match(left))


def _operand(text: str, i: int, step: int) -> str:
    while 0 <= i < len(text) and text[i] in " \t":
        i += step
    j = i
    while 0 <= j < len(text) and text[j] in _OPERAND_CHARS:
        j += step
    return text[j + 1:i + 1] if step < 0 else text[i:j]


def _last_segment(operand: str) -> str:
    parts = [p for p in re.split(r"[.\[\]'\"]+", operand) if p]
    return parts[-1].replace("-", "_") if parts else ""


# Pagination cursors and lexer tokens share the word with credentials.
_PLAIN_TOKEN = re.compile(r"(?i)^(?:prev(?:ious)?|next|end|start|cursor|page|eof|eos|bos|pad|sep|mask|unk|cancel|stop|first|last|"
                          r"current|lookahead|delim|open|close|other)_?token$")
_SECRET_ROOT = re.compile(r"(?i)^(?:user|account|invit\w*|record|row|session|member|reset|verification|customer|admin|api_?key|doc|entry|"
                          r"stored|found|existing|link|share|device|cookies?|headers?)\w*$")
_EXPECTED = re.compile(r"(?i)^(?:expected|stored|valid|real|correct|server|secret|admin|service|internal|shared|master)_?")


def _holds_secret(operand: str) -> bool:
    """One side of a ``token`` or ``password`` comparison comes from a request, the configuration, or a stored record."""
    parts = [p for p in re.split(r"[.\[\]'\"]+", operand) if p]
    if not parts:
        return False
    return (parts[0].lower() in (_REQUEST_ROOT | _CONFIG_ROOT) - {"e", "state", "data", "props"} or re.fullmatch(r"[A-Z][A-Z0-9_]+", parts[-1]) is not None
            or (len(parts) > 1 and _SECRET_ROOT.match(parts[0]) is not None) or _EXPECTED.match(parts[-1]) is not None)


def _compares_secret(left: str, right: str) -> bool:
    names = [_last_segment(left), _last_segment(right)]
    if any(_PLAIN_TOKEN.match(n) for n in names):
        return False
    if any(re.search(r"(?i)(?:^|_)(?:api_?key|apikey|secret|signature|sig|hmac|digest|otp)$", n) for n in names):
        return True
    return any(re.search(r"(?i)(?:token|password|passwd)$", n) for n in names) and (_holds_secret(left) or _holds_secret(right))


def _comparisons(ctx: ScanContext) -> Iterator[Tuple[str, int, str, str]]:
    """Every ``==``-like comparison of two names in server code: ``(path, line, left, right)``."""
    for path in ctx.paths(JS | PY):
        f = ctx.js_files.get(path)
        code = ctx.code(path)
        if f is not None and CLIENT_DIRECTIVE.match(f.code):
            continue
        for m in _CMP_OP.finditer(f.skel if f is not None else code):
            left, right = _operand(code, m.start() - 1, -1), _operand(code, m.end(), 1)
            if left and right and not _LITERAL.match(left) and not _LITERAL.match(right):
                yield path, ctx.line_of(path, m.start()), left, right


# `header === \`Bearer ${process.env.CRON_SECRET}\``: the secret is spliced into the value it is compared with.
_SCHEME_TEMPLATE = r"`(?:Bearer|Basic|Token|Bot)\s+\$\{\s*[A-Za-z_$][\w$.]*\s*\}`"
_TEMPLATE_COMPARE = re.compile(rf"(?<![=!<>])[!=]==?\s*{_SCHEME_TEMPLATE}|{_SCHEME_TEMPLATE}\s*[!=]==?(?!=)")


def _template_comparisons(ctx: ScanContext) -> Iterator[Tuple[str, int]]:
    for path, f in ctx.js_files.items():
        if CLIENT_DIRECTIVE.match(f.code) or "${" not in f.code:
            continue
        for m in _TEMPLATE_COMPARE.finditer(f.code):
            if f.skel[m.start()] == f.code[m.start()]:  # not inside a comment or another string
                yield path, ctx.line_of(path, m.start())


@rule(M015)
def _authn_015(ctx: ScanContext) -> Iterator[Finding]:
    for path, line in _template_comparisons(ctx):
        if not _CMP_SKIP_LINE.search(ctx.code_line(path, line)):
            yield ctx.finding(M015, path, line,
                              "A credential is compared with a regular equality operator against a value built from a "
                              "secret, which returns as soon as a character differs and can leak the secret through "
                              "response timing.",
                              confidence="medium")
    for path, line, left, right in _comparisons(ctx):
        if _CMP_SKIP_LINE.search(ctx.code_line(path, line)) or _not_secret_compare(path, left, right) or _plaintext_compare(left, right):
            continue
        if _public_operand(ctx, left) or _public_operand(ctx, right):
            continue
        if _compares_secret(left, right):
            yield ctx.finding(M015, path, line,
                              "A secret is compared with a regular equality operator, which returns as soon as a "
                              "character differs and can leak the value through response timing.",
                              confidence="medium")


# ---------------------------------------------------------------------------
# PSC-AUTHN-016 Token issued without expiry
# ---------------------------------------------------------------------------

M016 = _meta(
    16, "Token issued without expiry", "hardening", "medium", "session", "cwe:613 asvs:9.2.1",
    "A JWT is minted with no expiry, so a leaked token works forever.",
    "Give every issued token an expiry (`expiresIn` in jsonwebtoken, `setExpirationTime` in jose, an `exp` claim in "
    "PyJWT); keep access tokens short-lived (minutes) and use rotating refresh tokens for longer sessions.",
    ("A token used after its expiry is rejected.",),
)

_EXP_SET = re.compile(r"\bexp\s*[:=]|\bexpiresIn\b|['\"]exp['\"]")


_ELSEWHERE = "The payload or options come from code that was not followed; it may set an expiry."
_INLINE_EXP = re.compile(r"""['"]exp['"]\s*:|\bexp\s*(?::|[,}\s])""")


@rule(M016)
def _authn_016(ctx: ScanContext) -> Iterator[Finding]:
    def finding(path: str, line: int, confidence: str, elsewhere: bool = False) -> Finding:
        return ctx.finding(M016, path, line,
                           "The token is signed without an expiry, so a leaked or stolen token stays valid indefinitely.",
                           confidence="low" if elsewhere else confidence, assumptions=[_ELSEWHERE] if elsewhere else ())

    for f in js_files(ctx):
        if imports(f, "jsonwebtoken"):
            for m, o, c in lexer.iter_calls(f.skel, jsonwebtoken_call(f, "sign")):
                args = js_args(f, o, c)
                if option_present(f, args, 2, "expiresIn") or (args and _INLINE_EXP.search(args[0])):
                    continue
                if args and (re.fullmatch(r"\s*[\w$.]+\s*", args[0]) or "..." in args[0]):
                    if found_between(_EXP_SET, f.code, *js_scopes(f, m.start())[0]):
                        continue
                yield finding(f.path, f.line(m.start()), "high" if len(args) < 3 else "medium", js_set_elsewhere(f, m.start(), args))
        if imports(f, "jose"):
            for m in _SIGNJWT.finditer(f.skel):
                end = first_between(_JOSE_SIGN, f.skel, m.end(), len(f.skel))
                if found_between(_JOSE_EXPIRY, f.skel, m.start(), end if end > 0 else len(f.skel)):
                    continue
                open_idx = m.end() - 1
                close = lexer.find_matching(f.skel, open_idx)
                args = js_args(f, open_idx, close) if close > open_idx else []
                if args and _INLINE_EXP.search(args[0]):
                    continue
                if args and (re.fullmatch(r"\s*[\w$.]+\s*", args[0]) or "..." in args[0]):
                    if found_between(_EXP_SET, f.code, *js_scopes(f, m.start())[0]):
                        continue
                yield finding(f.path, f.line(m.start()), "high", js_set_elsewhere(f, m.start(), args))
    for issue in _issues(ctx)[0]:
        if issue.lib in ("nestjs", "fastify", "hono") and (issue.no_exp or issue.exp_unknown):
            yield finding(issue.path, issue.line, "high", issue.exp_unknown)
    for mod, lib, node in _py_jwt_calls(ctx, "encode"):
        payload = node.args[0] if node.args else _kw(node, "payload") or _kw(node, "claims")
        has_unpack = isinstance(payload, ast.Dict) and any(k is None for k in payload.keys)
        if isinstance(payload, ast.Dict) and any(_str(k) == "exp" for k in payload.keys):
            continue
        if (not isinstance(payload, ast.Dict) or has_unpack) and found_between(_EXP_SET, mod.code, *py_func_span(mod, node.lineno)):
            continue
        fn = py_function_at(mod, node.lineno)
        if isinstance(payload, ast.Name) and fn is not None:
            payload = py_assigned(mod, fn).get(payload.id, [payload])[-1]
        unpacked_call = has_unpack and any(isinstance(v, (ast.Call, ast.Name)) for k, v in zip(payload.keys, payload.values) if k is None)
        yield finding(mod.path, node.lineno, "high", isinstance(payload, ast.Call) or unpacked_call)


# ---------------------------------------------------------------------------
# PSC-AUTHN-017 No brute-force protection on authentication endpoints
# ---------------------------------------------------------------------------

M017 = _meta(
    17, "No brute-force protection on authentication endpoints", "hardening", "low", "authentication",
    "cwe:307 asvs:6.3.1",
    "Login, token, password-reset, or MFA endpoints exist but no rate limiting or lockout was found in the code.",
    "Rate-limit login, token, password-reset, and MFA endpoints by account and by client IP, with backoff or lockout "
    "(for example `express-rate-limit`, `slowapi`, DRF throttles, or the gateway/WAF).",
    ("The 11th failed login within a minute for one account returns 429.",),
    verify=("Check whether a gateway, WAF, or identity provider already rate-limits these routes.",),
)

_CREDENTIAL_PATH = re.compile(
    r"(?i)(?:^|[/._-])(?:log-?in|sign-?in|token|password|forgot(?:-?password)?|reset(?:-?password)?|"
    r"otp|mfa|2fa|totp|verify(?:-?(?:otp|code|mfa|2fa|email|token))?|magic(?:-?link)?|sign-?up|register)(?=$|[/._-])"
)
_NON_CREDENTIAL_PATH = re.compile(
    r"(?i)(?:^|/)(?:callback|oauth\d?|oidc|saml|sso|revoke|invalidate|introspect|logout|sign-?out|log-?out|jwks|"
    r"session/(?:check|status|verify|read|info))(?:/|$)"
)
_RATE_LIMIT_CODE = re.compile(
    r"(?i)rate[_-]?limit|slowapi|brute|lock_?out|failed_?(?:login_?)?attempts|login_?attempts|max_?login_?attempts|"
    r"django_axes|\baxes\b|throttle_classes|throttle_scope|(?:Anon|User|Scoped|Simple|Base)RateThrottle|BaseThrottle|"
    r"ThrottlerGuard|ThrottlerModule|ThrottlerException|@Throttle\s*\(|TooManyRequestsException|HTTP_429_TOO_MANY_REQUESTS|"
    r"(?:\.status|sendStatus)\s*\(\s*429\s*\)|status_?code\s*=\s*429|\bstatus\s*:\s*429\b"
)
# Words that also describe scrolling and retries, so they count only where credential endpoints live.
_RATE_LIMIT_WORD = re.compile(r"(?i)limiter|throttl|max_?attempts")


@rule(M017)
def _authn_017(ctx: ScanContext) -> Iterator[Finding]:
    endpoints = [e for e in ctx.entrypoints
                 if e.kind in REQUEST_KINDS and "auth-flow" in e.tags and e.method in ("POST", "PUT", "ANY", "ACTION")
                 and _CREDENTIAL_PATH.search(e.path) and not _NON_CREDENTIAL_PATH.search(e.path)]
    if not endpoints:
        return
    if any(lib.category == "rate-limit" for lib in ctx.inventory.libraries) or ctx.signals.rate_limiting:
        return
    throttles = ctx.py_settings.get("DEFAULT_THROTTLE_CLASSES")
    if throttles:
        return
    nearby = {e.file for e in endpoints}
    for path in ctx.paths(JS | PY):
        code = ctx.code(path)
        if CLIENT_DIRECTIVE.match(code):
            continue
        if _RATE_LIMIT_CODE.search(code) or (path in nearby and _RATE_LIMIT_WORD.search(code)):
            return
    endpoints.sort(key=lambda e: (e.file, e.line))
    first = endpoints[0]
    names = ", ".join(f"`{e.id}`" for e in endpoints[:5]) + (f" and {len(endpoints) - 5} more" if len(endpoints) > 5 else "")
    yield ctx.finding(
        M017, first.file, first.line,
        f"No rate limiting or lockout was found for credential endpoints ({names}), so passwords and one-time codes "
        "can be guessed at full speed.",
        confidence="medium", entrypoint=first.id, project_key="*",
        assumptions=["A gateway, WAF, or hosted identity provider may already rate-limit these routes."],
    )


# ---------------------------------------------------------------------------
# PSC-AUTHN-018 Session not regenerated at login
# ---------------------------------------------------------------------------

M018 = _meta(
    18, "Session not regenerated at login (fixation)", "vulnerability", "medium", "session", "cwe:384 asvs:7.2.4",
    "Login stores the user in the existing session without issuing a new session ID.",
    "Regenerate the session ID on login (`req.session.regenerate` in express-session; `django.contrib.auth.login` or "
    "`request.session.cycle_key()` in Django) before storing the user.",
    ("The session cookie value changes after a successful login.",),
)

_JS_SESSION_LOGIN = re.compile(
    r"\breq\s*\.\s*session\s*\.\s*(?i:user\w*|uid|account\w*|auth\w*|isAuthenticated|loggedIn|isLoggedIn|passport)\s*=(?!=)"
)
_PY_SESSION_LOGIN = re.compile(
    r"\brequest\s*\.\s*session\s*\[\s*['\"](?:user_id|user|uid|account_id|_auth_user_id|user_pk)['\"]\s*\]\s*=(?!=)"
)
_NEW_SESSION = re.compile(r"(?i)regenerat\w*\s*\(|rotate\w*session\w*\s*\(|\breq\s*\.\s*login\s*\(")
_PY_NEW_SESSION = re.compile(r"cycle_key\s*\(|\.flush\s*\(|(?<![\w.])login\s*\(\s*request")
_LOGINISH = re.compile(r"(?i)password|login|signin|sign_in|authenticate|verify")


# The whole session is in the cookie: there is no ID to plant, and a copy of the cookie from before login stays logged out.
_COOKIE_SESSIONS = ("cookie-session", "iron-session", "next-iron-session", "client-sessions", "@fastify/secure-session")
_SERVER_SESSIONS = ("express-session", "@fastify/session", "fastify-session", "koa-session")


def _js_sessions_in_cookies(ctx: ScanContext) -> bool:
    files = list(js_files(ctx))
    return any(imports(f, *_COOKIE_SESSIONS) for f in files) and not any(
        imports(f, *_SERVER_SESSIONS) for f in files) and not any(lib.name in _SERVER_SESSIONS for lib in ctx.inventory.libraries)


def _py_sessions_in_cookies(ctx: ScanContext) -> bool:
    """Starlette's own middleware is the only one; `starsessions` and Django keep the session on the server."""
    targets = {t for mod in py_modules(ctx) for t in mod.imports.values()}
    return any(t.startswith("starlette.middleware.sessions") for t in targets) and not any(
        re.match(r"django\b|\w*sessions?\b", t) for t in targets)


@rule(M018)
def _authn_018(ctx: ScanContext) -> Iterator[Finding]:
    message = ("Login stores the user in the existing session without regenerating the session ID, so an attacker who "
               "planted a session ID before login (session fixation) ends up logged in as the victim.")
    for f in js_files(ctx) if not _js_sessions_in_cookies(ctx) else ():
        renewals = [r.start() for r in _NEW_SESSION.finditer(f.code)]
        sign_in = [(e.line, e.end_line) for e in ctx.entrypoints if e.file == f.path and "auth-flow" in e.tags]
        for m in _JS_SESSION_LOGIN.finditer(f.skel):
            if js_same_flow(f, m.start(), renewals):
                continue
            line = f.line(m.start())
            in_auth_route = any(first <= line <= last for first, last in sign_in)
            if not (in_auth_route or found_between(_LOGINISH, f.code, *js_scopes(f, m.start())[-1])):
                continue
            yield ctx.finding(M018, f.path, line, message, confidence="high" if in_auth_route else "medium")
    for mod in py_modules(ctx) if not _py_sessions_in_cookies(ctx) else ():
        for m in _PY_SESSION_LOGIN.finditer(ctx.code(mod.path)):
            line = ctx.line_of(mod.path, m.start())
            span = py_func_span(mod, line)
            if found_between(_PY_NEW_SESSION, mod.code, *span) or not found_between(_LOGINISH, mod.code, *span):
                continue
            yield ctx.finding(M018, mod.path, line, message, confidence="medium")


# ---------------------------------------------------------------------------
# PSC-AUTHN-019 CORS allows arbitrary origins with credentials
# ---------------------------------------------------------------------------

M019 = _meta(
    19, "CORS allows arbitrary origins with credentials", "vulnerability", "high", "external-boundary",
    "cwe:942 asvs:V3.5 api:API8",
    "CORS reflects or wildcards the request origin while allowing credentials, so any website can make authenticated "
    "requests and read the responses.",
    "Allow only an explicit list of trusted origins when credentials are enabled; never reflect the request origin or "
    "allow `*`/`null` with credentials.",
    ("A credentialed request from https://evil.example gets no Access-Control-Allow-Origin header.",),
)

_ORIGIN_KEY = re.compile(r"(?<![\w$])origin\s*:\s*")
_CREDENTIALS_TRUE = re.compile(r"\bcredentials\s*:\s*true\b")
_ALLOWLIST_CHECK = re.compile(r"includes\s*\(|indexOf\s*\(|\.has\s*\(|\.test\s*\(|\.match\s*\(|===|==|endsWith|startsWith|allow")
_ACAO_REFLECT = re.compile(
    r"(?i)Access-Control-Allow-Origin['\"]\s*(?:,|\]\s*=)\s*(?:req\s*\.\s*headers\s*\.\s*origin|req\s*\.\s*(?:header|get)\s*\(\s*['\"]origin['\"]"
    r"|request\s*\.\s*headers\s*\.\s*get\s*\(\s*['\"]origin['\"]|request\s*\.\s*headers\s*\[\s*['\"]origin['\"]|origin\b)"
)
_ACAC_TRUE = re.compile(r"(?i)Access-Control-Allow-Credentials['\"]\s*(?:,|\]\s*=)\s*['\"]?true")
_REFLECT_MSG = ("CORS reflects any request origin while allowing credentials, so any website can make authenticated "
                "requests as the logged-in user and read the responses.")


def _origin_allowlisted(code: str, offset: int) -> bool:
    """The reflected origin was tested first: in an ``if`` around the line, or by an early return above it."""
    def tests_origin(condition: str) -> bool:
        return re.search(r"(?i)origin", condition) is not None and (
            _ALLOWLIST_CHECK.search(condition) is not None or re.search(r"\bin\b", condition) is not None)

    lines = code[:offset].split("\n")
    here, indent = lines[-1], len(lines[-1]) - len(lines[-1].lstrip())
    if re.search(r"\bif\b", here) and tests_origin(here):
        return True
    for line in reversed(lines[:-1]):
        text, depth = line.strip(), len(line) - len(line.lstrip())
        if not text:
            continue
        if re.match(r"(?:(?:async\s+)?def|(?:export\s+)?(?:async\s+)?function)\b", text) or re.search(r"=>\s*\{$", text):
            break
        if re.match(r"\}?\s*(?:else\s+)?(?:el)?if\b", text) and tests_origin(text):
            leaves = re.search(r"\breturn\b|\babort\b|\braise\b|\bthrow\b", text) is not None
            if depth < indent or leaves:
                return True
    return False


def _py_list_values(mod: Any, node: Optional[ast.AST]) -> List[Optional[str]]:
    """Strings of a list or tuple, followed through a module-level name."""
    if isinstance(node, ast.Name):
        values = [n.value for n in mod.tree.body if isinstance(n, ast.Assign)
                  and any(isinstance(t, ast.Name) and t.id == node.id for t in n.targets)]
        node = values[-1] if values else None
    return [_str(e) for e in node.elts] if isinstance(node, (ast.List, ast.Tuple)) else []


def _flask_cors_origins(node: ast.Call) -> List[Optional[ast.AST]]:
    """The ``origins`` a Flask-CORS call sets, at the top level or per resource; empty when it sets none."""
    origins = _kw(node, "origins")
    if origins is not None:
        return [origins]
    resources = _kw(node, "resources")
    if not isinstance(resources, ast.Dict):
        return [resources] if resources is not None else []
    return [v for options in resources.values if isinstance(options, ast.Dict)
            for k, v in zip(options.keys, options.values) if _str(k) == "origins"]


@rule(M019)
def _authn_019(ctx: ScanContext) -> Iterator[Finding]:
    for f in js_files(ctx):
        if not re.search(r"(?i)cors|Access-Control", f.code):
            continue
        for m in _ORIGIN_KEY.finditer(f.skel):
            ops = lexer.openers(f.skel, m.start(), 1)
            if not ops or f.skel[ops[0]] != "{":
                continue
            close = lexer.find_matching(f.skel, ops[0])
            obj = f.code[ops[0]:close if close > 0 else len(f.code)]
            if not _CREDENTIALS_TRUE.search(obj):
                continue
            value = f.code[m.end(): m.end() + 200]
            line = f.line(m.start())
            if re.match(r"true\b", value):
                yield ctx.finding(M019, f.path, line, _REFLECT_MSG, confidence="high")
            elif re.match(r"['\"]null['\"]", value):
                yield ctx.finding(M019, f.path, line, "CORS allows the `null` origin with credentials; sandboxed iframes "
                                  "and local files send `null`, so any page can make authenticated requests.",
                                  confidence="high")
            elif re.match(r"['\"]\*['\"]", value):
                yield ctx.finding(M019, f.path, line,
                                  "CORS combines `origin: '*'` with `credentials: true`; browsers refuse this pairing, so "
                                  "credentialed requests fail, and a later \"fix\" that reflects the origin would expose "
                                  "every user.", confidence="high", severity="low")
            elif re.match(r"(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[\w$]+\s*=>)", value):
                end = next((b for a, b in lexer.split_args(f.skel, ops[0], close) if a <= m.start() < b), m.end() + 200)
                body = f.code[m.end():end]
                param = re.match(r"(?:async\s+)?(?:function\b[^(]*)?\(?\s*([\w$]+)", value)
                echo = rf"|\b(?:callback|cb|done)\s*\(\s*null\s*,\s*{re.escape(param.group(1))}\s*\)" if param else ""
                if re.search(r"\b(?:callback|cb|done)\s*\(\s*null\s*,\s*true\s*\)|return\s+true\b" + echo, body) and not _ALLOWLIST_CHECK.search(body):
                    yield ctx.finding(M019, f.path, line, _REFLECT_MSG, confidence="medium")
    for path in ctx.paths(JS | PY):
        code = ctx.code(path)
        if _ACAC_TRUE.search(code):
            for m in _ACAO_REFLECT.finditer(code):
                if _origin_allowlisted(code, m.start()):
                    continue
                yield ctx.finding(M019, path, ctx.line_of(path, m.start()), _REFLECT_MSG, confidence="high")
    for mod in py_modules(ctx):
        for node in ast.walk(mod.tree):
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node)
            is_cors = name.endswith("CORSMiddleware") or (
                name.endswith("add_middleware") and node.args and _call_name(node.args[0]).endswith("CORSMiddleware"))
            if is_cors and is_const(_kw(node, "allow_credentials"), True):
                origins = _kw(node, "allow_origins")
                regex = _str(_kw(node, "allow_origin_regex"))
                wildcard = "*" in _py_list_values(mod, origins)
                if wildcard or regex in (".*", ".+", "https?://.*", "https://.*"):
                    target = origins if wildcard else _kw(node, "allow_origin_regex")
                    yield ctx.finding(M019, mod.path, target.lineno,
                                      "CORSMiddleware allows every origin with `allow_credentials=True`; Starlette then "
                                      "reflects the caller's origin, so any website can make authenticated requests.",
                                      confidence="high")
            elif name in ("CORS", "flask_cors.CORS") and is_const(_kw(node, "supports_credentials"), True):
                origins = _flask_cors_origins(node)
                if not origins or any(_str(o) == "*" or "*" in _py_list_values(mod, o) for o in origins):
                    yield ctx.finding(M019, mod.path, node.lineno,
                                      "Flask-CORS allows every origin with `supports_credentials=True`, so any website "
                                      "can make authenticated requests.", confidence="medium")
    allow_all = ctx.py_settings.get("CORS_ALLOW_ALL_ORIGINS") or ctx.py_settings.get("CORS_ORIGIN_ALLOW_ALL")
    creds = ctx.py_settings.get("CORS_ALLOW_CREDENTIALS")
    if allow_all is not None and allow_all.value is True and creds is not None and creds.value is True:
        yield ctx.finding(M019, allow_all.path, allow_all.line,
                          "django-cors-headers allows all origins with `CORS_ALLOW_CREDENTIALS = True`, so any website "
                          "can make authenticated requests and read the responses.", confidence="high")


# ---------------------------------------------------------------------------
# PSC-AUTHN-020 Auth-critical dependency with a known vulnerability
# ---------------------------------------------------------------------------

M020 = _meta(
    20, "Auth-critical dependency with a known vulnerability", "vulnerability", "high", "authentication",
    " ".join(sorted({f"cve:{i}" for a in catalog.ADVISORIES for i in a.ids})),
    "An authentication or token library is declared at a version with a published vulnerability that applies here.",
    "Upgrade to the fixed version named in the finding; if no fix exists, migrate to a maintained library and apply "
    "the documented mitigation now.",
    ("The dependency audit (npm audit / pip-audit) reports no advisories for authentication libraries.",),
)

_NEXT_AUTH_VOCAB = re.compile(r"(?i)auth|session|token|jwt|cookie|login|signin|redirect")


_NEXT_MIDDLEWARE = re.compile(r"(?:src/)?(?:middleware|proxy)\.[cm]?[jt]s")


def _next_middleware_files(ctx: ScanContext) -> List[str]:
    """Middleware files at the root or ``src/`` of each package that depends on Next.js."""
    folders = [m[:-len("package.json")] for m in ctx.inventory.manifests
               if m.endswith("package.json") and re.search(r"\"next\"\s*:", ctx.text(m))]
    return [p for p in ctx.paths(JS) for folder in folders
            if p.startswith(folder) and _NEXT_MIDDLEWARE.fullmatch(p, len(folder))]


def _condition_met(ctx: ScanContext, condition: Optional[str]) -> bool:
    if condition is None:
        return True
    if condition == "nextjs-middleware-auth":
        return any(_NEXT_AUTH_VOCAB.search(ctx.code(p)) for p in _next_middleware_files(ctx))
    if condition == "jose-unrestricted-alg":
        return bool(_jose_unrestricted(ctx))
    return False


def _declarations(ctx: ScanContext, manifest: str, name: str) -> Iterator[Tuple[int, str]]:
    """The lines of a manifest that declare a dependency, and the version range each gives."""
    json_key = re.compile(rf'"{re.escape(name)}"\s*:\s*"([^"]*)"')
    spelled = r"[-_.]+".join(re.escape(part) for part in re.split(r"[-_.]+", name))
    # A requirement at the start of a line or in quotes (`"pyjwt[crypto] >=2"`), or the key of a TOML table.
    requirement = re.compile(rf"""(?i)(?:^\s*|['"])\s*{spelled}\s*(?:\[[^\]]*\]\s*)?(?=[<>=!~;,@(*'"\s]|$)(.*)""")
    for i, text in enumerate(ctx.lines(manifest), 1):
        if manifest.endswith(".json"):
            m = json_key.search(text)
            if m:
                yield i, m.group(1).strip()
            continue
        m = None if text.lstrip().startswith("#") else requirement.search(text)
        if m:
            value = re.match(r"['\"]?\s*=(?!=)\s*(.*)", m.group(1))
            if value is None:
                yield i, re.match(r"[^'\"#;]*", m.group(1)).group(0).strip()
                continue
            table = value.group(1).startswith("{")
            given = re.search(r"\bversion\s*=\s*['\"]([^'\"]*)" if table else r"^['\"]([^'\"]*)", value.group(1))
            yield i, given.group(1).strip() if given else ""


def _declaration(ctx: ScanContext, lib: Library) -> Tuple[int, str]:
    """The declaration that the version of a library was read from, or else the first; ``(1, "")`` if none was found."""
    found = list(_declarations(ctx, lib.manifest, lib.name))
    version = re.compile(rf"(?<![\d.]){re.escape(lib.version or '')}(?!\.?\d)")
    return next((d for d in found if lib.version and version.search(d[1])), found[0] if found else (1, ""))


def _is_exact(spec: str) -> bool:
    return re.fullmatch(r"(?:={1,3}|v)?\s*\d+\.\d+\.\d[\w.+-]*", spec.strip()) is not None


def _range_reaches(spec: str, fixed: str) -> bool:
    """A declared range can install the fixed version (its lower bound is known to be affected)."""
    target = catalog.parse_version(fixed)
    if target is None:
        return False
    if "||" in spec:
        return any(_range_reaches(part, fixed) for part in spec.split("||"))
    upper = re.search(r"<\s*(=?)\s*([\d.]+)", spec)
    if upper:
        bound = catalog.parse_version(upper.group(2)) or ()
        return target <= bound if upper.group(1) else target < bound
    low = catalog.parse_version(spec)
    if low is None or re.match(r"\s*(?:>=?|\*|latest)", spec):
        return True
    given = [n for n in re.split(r"\.", re.sub(r"[^\d.]", "", spec)) if n]
    if re.search(r"\^", spec):
        keep = 1 if low[0] else 2
    elif "~=" in spec:
        keep = max(1, len(given) - 1)
    elif "~" in spec:
        keep = min(2, len(given))
    elif re.search(r"\d\.[xX*]|^\d+(?:\.\d+)?$", spec.strip()):
        keep = len(given)
    else:
        return False
    return target[:keep] == low[:keep]


def _advisories(some: List[catalog.Advisory]) -> str:
    fixes = [f"fixed in {a.fixed}" if a.fixed else "no fixed release" for a in some]
    return "; ".join(f"{', '.join(a.ids)}: {a.summary} ({fix})" for a, fix in zip(some, fixes))


@rule(M020)
def _authn_020(ctx: ScanContext) -> Iterator[Finding]:
    by_lib: Dict[Tuple[str, str], List[catalog.Advisory]] = {}
    libs = {}
    for lib, adv in discover.advisories(ctx.inventory):
        if _condition_met(ctx, adv.condition):
            by_lib.setdefault((lib.manifest, lib.name), []).append(adv)
            libs[(lib.manifest, lib.name)] = lib
    for key, advs in sorted(by_lib.items()):
        lib = libs[key]
        ids = [i for a in advs for i in a.ids]
        line, spec = _declaration(ctx, lib)
        avoidable: List[catalog.Advisory] = []
        if lib.locked or _is_exact(spec):
            message = f"{lib.name} {lib.version} is affected by {_advisories(advs)}"
        else:
            avoidable = [a for a in advs if a.fixed and _range_reaches(spec, a.fixed)]
            certain = [a for a in advs if a not in avoidable]
            declared = f"the declared range `{spec}` of {lib.name}" if spec else f"the declaration of {lib.name}"
            allows = f"allows {lib.version}, which is affected by {_advisories(avoidable)}"
            if certain:
                message = f"No fixed version is within {declared}: {_advisories(certain)}"
                message += f". It also {allows}" if avoidable else ""
            else:
                message = f"{declared[0].upper()}{declared[1:]} {allows}"
        only_possible = bool(avoidable) and len(avoidable) == len(advs)
        f = ctx.finding(
            M020, lib.manifest, line, message,
            confidence="medium" if only_possible else "high",
            severity="critical" if any(a.condition == "nextjs-middleware-auth" for a in advs) else None,
            assumptions=["The declared range also allows a fixed version; check the one that is installed."] if only_possible else (),
        )
        f.standards = [f"cve:{i}" for i in ids]
        yield f
