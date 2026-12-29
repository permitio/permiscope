"""Entrypoint extraction for Python web frameworks: FastAPI, Flask, Django, and Django REST Framework."""

from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from . import lexer
from .config import Config
from .files import FileSet, guard, is_test_path
from .model import DataOp, Entrypoint
from .signals import (
    FORBID,
    ID_NAME,
    IDENTITY_TOKEN,
    OTHER_PURPOSE,
    SENSITIVE_MODEL,
    BodyAnalysis,
    analyze_body,
    classify_name,
    classify_names,
    name_words,
    path_tags,
    short,
    summarize_authz,
)

_HTTP = ("get", "post", "put", "patch", "delete", "options", "head")
_FASTAPI_CTORS = ("FastAPI", "APIRouter")
_FLASK_CTORS = ("Flask", "Blueprint", "Quart", "APIBlueprint")
_BLUEPRINTS = ("Blueprint", "APIBlueprint")
_FLASK_API_CTORS = ("Api", "Namespace")  # Flask-RESTful and Flask-RESTX
_BUILTIN_TYPES = {
    "int", "str", "float", "bool", "bytes", "dict", "list", "Any", "Request", "Response", "Session", "AsyncSession",
    "UploadFile", "BackgroundTasks", "WebSocket", "Optional", "Union", "None", "UUID", "uuid", "datetime", "date",
    "Decimal", "HTTPConnection", "JSONResponse", "Dict", "List", "Path",
}
_USER_LIKE = re.compile(r"(?i)\b(?:user|account|member|profile|customer|patient|employee|admin)s?\b")
_VIEWSET_ACTIONS = {
    "list": ("GET", False, "list"),
    "create": ("POST", False, "create"),
    "retrieve": ("GET", True, "read"),
    "update": ("PUT", True, "update"),
    "partial_update": ("PATCH", True, "update"),
    "destroy": ("DELETE", True, "delete"),
}
_GENERIC_ACTIONS = {
    "ModelViewSet": ["list", "create", "retrieve", "update", "partial_update", "destroy"],
    "ReadOnlyModelViewSet": ["list", "retrieve"],
    "ListModelMixin": ["list"],
    "CreateModelMixin": ["create"],
    "RetrieveModelMixin": ["retrieve"],
    "UpdateModelMixin": ["update", "partial_update"],
    "DestroyModelMixin": ["destroy"],
}
_GENERIC_VIEWS = {
    "ListAPIView": ["list"],
    "CreateAPIView": ["create"],
    "RetrieveAPIView": ["retrieve"],
    "DestroyAPIView": ["destroy"],
    "UpdateAPIView": ["update", "partial_update"],
    "ListCreateAPIView": ["list", "create"],
    "RetrieveUpdateAPIView": ["retrieve", "update", "partial_update"],
    "RetrieveDestroyAPIView": ["retrieve", "destroy"],
    "RetrieveUpdateDestroyAPIView": ["retrieve", "update", "partial_update", "destroy"],
}
_DJANGO_GENERIC = {  # method, data operation, whether one object is fetched
    "DetailView": ("get", "read", True),
    "ListView": ("get", "list", False),
    "CreateView": ("post", "create", False),
    "UpdateView": ("post", "update", True),
    "DeleteView": ("post", "delete", True),
    "FormView": ("post", "custom", False),
    "TemplateView": ("get", "custom", False),
}
_DRF_PERMS = {  # authentication, authorization, and what safe methods need when that differs
    "AllowAny": ("public", "none", ""),
    "IsAuthenticated": ("enforced", "none", ""),
    "IsAuthenticatedOrReadOnly": ("enforced", "none", "public"),
    "IsAdminUser": ("enforced", "role", ""),
    "DjangoModelPermissions": ("enforced", "permission", "enforced"),
    "DjangoModelPermissionsOrAnonReadOnly": ("enforced", "permission", "public"),
    "DjangoObjectPermissions": ("enforced", "resource", ""),
    "TokenHasScope": ("enforced", "permission", ""),
    "TokenHasReadWriteScope": ("enforced", "permission", ""),
}
_SETTINGS_KEYS = (
    "SECRET_KEY", "DEBUG", "ALLOWED_HOSTS", "SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY", "SESSION_COOKIE_SAMESITE",
    "CSRF_COOKIE_SECURE", "CSRF_COOKIE_HTTPONLY", "CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL", "CORS_ALLOW_CREDENTIALS",
    "CORS_ALLOWED_ORIGIN_REGEXES", "PASSWORD_HASHERS", "AUTH_PASSWORD_VALIDATORS", "MIDDLEWARE", "SECURE_SSL_REDIRECT",
    "SESSION_ENGINE", "SIMPLE_JWT", "REST_FRAMEWORK",
)


@dataclass
class Setting:
    value: Any
    line: int
    path: str
    text: str = ""
    known: Any = None  # the value with unreadable entries marked, when `value` is None because of them


@dataclass
class PyResult:
    entrypoints: List[Entrypoint]
    parse_errors: List[str]
    settings: Dict[str, Any]
    modules: Dict[str, "PyModule"] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    unread_routes: int = 0


@dataclass
class PyModule:
    path: str
    dotted: str
    src: str
    code: str
    lines: List[str]
    tree: Optional[ast.Module]
    imports: Dict[str, str] = field(default_factory=dict)  # local name -> dotted target
    funcs: Dict[str, ast.AST] = field(default_factory=dict)
    classes: Dict[str, ast.ClassDef] = field(default_factory=dict)
    objects: Dict[str, Tuple[str, ast.Call]] = field(default_factory=dict)  # var -> (ctor, call)
    aliases: Dict[str, ast.AST] = field(default_factory=dict)  # Annotated aliases
    values: Dict[str, ast.AST] = field(default_factory=dict)  # module-level assignments

    def seg(self, node: ast.AST) -> str:
        """``ast.get_source_segment``, which reads the whole source on every call in Python 3.9. Offsets are UTF-8 bytes."""
        first, last = getattr(node, "lineno", None), getattr(node, "end_lineno", None)
        if first is None or last is None:
            return ""
        lines = [line.encode() for line in self.lines[first - 1: last]]
        if not lines:
            return ""
        lines[-1] = lines[-1][: node.end_col_offset]  # type: ignore[attr-defined]
        lines[0] = lines[0][node.col_offset:]  # type: ignore[attr-defined]
        return b"\n".join(lines).decode("utf-8", "replace")

    def line_text(self, line: int) -> str:
        return self.lines[line - 1] if 1 <= line <= len(self.lines) else ""


def _dotted(path: str) -> str:
    mod = path[:-3] if path.endswith(".py") else path
    if mod.endswith("/__init__"):
        mod = mod[: -len("/__init__")]
    return mod.replace("/", ".")


def _call_name(node: ast.AST) -> str:
    """Dotted name of a name, attribute, or call; calls inside the chain are skipped, as in ``a.f().g`` -> ``a.f.g``."""
    parts: List[str] = []
    while True:
        if isinstance(node, ast.Call):
            node = node.func
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
            continue
        if isinstance(node, ast.Name):
            parts.append(node.id)
        return ".".join(reversed(parts))


def _str(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _kw(call: ast.Call, name: str) -> Optional[ast.AST]:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _literal(node: Optional[ast.AST]) -> Any:
    if node is None:
        return None
    try:
        return ast.literal_eval(node)
    except Exception:
        return None


_MAX_IMPORT_DEPTH = 6


class _PyProject:
    def __init__(self, files: FileSet, config: Config) -> None:
        self.fs = files
        self.config = config
        self.modules: Dict[str, PyModule] = {}
        self.by_dotted: Dict[str, List[PyModule]] = {}
        self.errors: List[str] = []
        self.notes: List[str] = []
        self.unread_routes = 0
        self.user_serializer_writes: Set[Tuple[str, int, str, str, Tuple[str, ...]]] = set()
        for path in files.paths({"python"}):
            if is_test_path(path) or "/migrations/" in "/" + path:
                continue
            src = files.text(path)
            code = lexer.strip_comments_py(src)
            tree: Optional[ast.Module]
            try:
                tree = parse_source(src)
            except SyntaxError as exc:
                self.errors.append(f"{path}: {exc.msg} (line {exc.lineno})")
                tree = None
            except (ValueError, RecursionError, MemoryError) as exc:
                self.errors.append(f"{path}: cannot parse ({type(exc).__name__})")
                tree = None
            mod = PyModule(path, _dotted(path), src, code, src.split("\n"), tree)
            self.modules[path] = mod
            for d in self._dotted_variants(mod.dotted):
                self.by_dotted.setdefault(d, []).append(mod)
            if tree is not None:
                with guard(self.errors, path, "indexing"):
                    self._index(mod)

    @staticmethod
    def _dotted_variants(dotted: str) -> List[str]:
        parts = dotted.split(".")
        return [".".join(parts[i:]) for i in range(len(parts))]

    @staticmethod
    def _imported(pkg: str, node: ast.AST) -> List[Tuple[str, str]]:
        if isinstance(node, ast.Import):
            return [(a.asname or a.name.split(".")[0], a.name if a.asname else a.name.split(".")[0]) for a in node.names]
        if isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parts = pkg.split(".") if pkg else []
                parts = parts[: len(parts) - (node.level - 1)] if node.level > 1 else parts
                base = ".".join(p for p in parts + ([base] if base else []) if p)
            return [(a.asname or a.name, f"{base}.{a.name}" if base else a.name) for a in node.names]
        return []

    def _index(self, mod: PyModule) -> None:
        pkg = mod.dotted if mod.path.endswith("__init__.py") else mod.dotted.rsplit(".", 1)[0] if "." in mod.dotted else ""
        for node in mod.tree.body:  # type: ignore[union-attr]
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                mod.imports.update(self._imported(pkg, node))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                mod.funcs[node.name] = node
            elif isinstance(node, ast.ClassDef):
                mod.classes[node.name] = node
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        mod.funcs[f"{node.name}.{item.name}"] = item
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                value = node.value
                for t in targets:
                    if not isinstance(t, ast.Name) or value is None:
                        continue
                    mod.values[t.id] = value
                    if isinstance(value, ast.Call):
                        ctor = _call_name(value).split(".")[-1]
                        mod.objects[t.id] = (ctor, value)
                    if isinstance(value, ast.Subscript) and _call_name(value.value).endswith("Annotated"):
                        mod.aliases[t.id] = value
            elif type(node).__name__ == "TypeAlias":  # `type CurrentUser = Annotated[...]`, Python 3.12
                mod.aliases[node.name.id] = node.value  # type: ignore[attr-defined]
        for node in ast.walk(mod.tree):  # type: ignore[arg-type]
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and isinstance(node.targets[0], ast.Attribute):
                name, ctor = _call_name(node.targets[0]), _call_name(node.value).split(".")[-1]
                if name.startswith("self.") and ctor in _FASTAPI_CTORS + _FLASK_CTORS:
                    two = name in mod.objects  # two classes: which prefix and dependencies apply is not known
                    mod.objects[name] = (ctor, ast.Call(func=node.value.func, args=[], keywords=[]) if two else node.value)
        # Application factories (`def create_app(): app = Flask(...); from .views import bp; app.register_blueprint(bp)`)
        # keep the app and the blueprint imports inside a function; module-level names still win.
        for fn in mod.tree.body:  # type: ignore[union-attr]
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(fn):
                for name, target in self._imported(pkg, node):
                    mod.imports.setdefault(name, target)
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                    ctor = _call_name(node.value).split(".")[-1]
                    if ctor in _FASTAPI_CTORS + _FLASK_CTORS:
                        for t in node.targets:
                            if isinstance(t, ast.Name):
                                mod.objects.setdefault(t.id, (ctor, node.value))

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    # -- resolution ---------------------------------------------------------
    def module(self, dotted: str, importer: Optional[PyModule] = None) -> Optional[PyModule]:
        """The module that ``importer`` means by ``dotted``: the one nearest to it when several could be meant."""
        found = self.by_dotted.get(dotted, [])
        if len(found) > 1 and importer is not None:
            def shared(mod: PyModule) -> int:
                parts = zip(importer.path.split("/")[:-1], mod.path.split("/")[:-1])
                return next((i for i, (a, b) in enumerate(parts) if a != b), min(importer.path.count("/"), mod.path.count("/")))

            best = max(shared(m) for m in found)
            exact = [m for m in found if m.dotted == dotted]
            found = exact if len(exact) == 1 and best == 0 else [m for m in found if shared(m) == best]
        return found[0] if len(found) == 1 or (found and importer is None) else None

    def resolve_symbol(self, mod: PyModule, name: str, depth: int = 0) -> Tuple[Optional[PyModule], Optional[str]]:
        """Resolve ``name`` or ``alias.attr`` to (module, local name), through re-exports."""
        first, _, rest = name.partition(".")
        if first in mod.funcs or first in mod.classes or first in mod.objects or first in mod.aliases or first in mod.values:
            return mod, name
        target = mod.imports.get(first)
        if not target or depth > _MAX_IMPORT_DEPTH:
            return None, None
        m = self.module(target, mod)
        if m:
            if not rest:
                return m, None
            found = self.resolve_symbol(m, rest, depth + 1) if m is not mod else (None, None)
            return found if found[0] else (m, rest)
        parent, _, attr = target.rpartition(".")
        m = self.module(parent, mod) if parent else None
        if m:
            local = f"{attr}.{rest}" if rest else attr
            found = self.resolve_symbol(m, local, depth + 1) if (m, local) != (mod, name) else (None, None)
            return found if found[0] else (m, local)
        return None, None

    def resolve_func(self, mod: PyModule, name: str) -> Tuple[Optional[PyModule], Optional[ast.AST]]:
        m, local = self.resolve_symbol(mod, name)
        if m and local and local in m.funcs:
            return m, m.funcs[local]
        return None, None

    def resolve_callable(self, mod: PyModule, name: str) -> Tuple[Optional[PyModule], Optional[ast.AST]]:
        """Like ``resolve_func``, and also ``Class``, ``instance``, and ``instance.method`` of project classes."""
        m, fn = self.resolve_func(mod, name)
        if fn is not None:
            return m, fn
        m, local = self.resolve_symbol(mod, name)
        if not m or not local:
            return None, None
        first, _, method = local.partition(".")
        owner = first
        if first in m.objects:
            owner = _call_name(m.objects[first][1])
        cm, klass = self.resolve_symbol(m, owner)
        if cm and klass in cm.classes:
            for attr in ([method] if method else ["__call__", "__init__"]):
                if f"{klass}.{attr}" in cm.funcs:
                    return cm, cm.funcs[f"{klass}.{attr}"]
        return None, None

    def is_external(self, mod: PyModule, name: str) -> bool:
        """Whether ``name`` is imported from a package outside the scanned code."""
        target = mod.imports.get(name.split(".")[0])
        return bool(target) and not any(self.by_dotted.get(d) for d in (target, target.rpartition(".")[0]) if d)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


_BARE_EXCEPT_TUPLE = re.compile(r"^(\s*except\*?\s+)(?!\()([\w.]+(?:\s*,\s*[\w.]+)+)(\s*:)", re.M)


def parse_source(src: str) -> ast.Module:
    """Parse with this interpreter; Python 3.14 code may use ``except A, B:`` (PEP 758), so retry with the
    exception list parenthesized, which keeps every line where it was."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # a compiler warning prints the source line, unredacted
        try:
            return ast.parse(src)
        except SyntaxError:
            fixed = _BARE_EXCEPT_TUPLE.sub(r"\1(\2)\3", src)
            if fixed == src:
                raise
            return ast.parse(fixed)


def _body_code(mod: PyModule, fn: ast.AST) -> Tuple[str, int]:
    body = getattr(fn, "body", [])
    if not body:
        return "", getattr(fn, "lineno", 1)
    first = body[0]
    if isinstance(first, ast.Expr) and isinstance(getattr(first, "value", None), ast.Constant) and isinstance(first.value.value, str) and len(body) > 1:
        first = body[1]
    start = first.lineno
    end = getattr(fn, "end_lineno", start) or start
    code_lines = mod.code.split("\n")[start - 1: end]
    return "\n".join(code_lines), start - 1


def _dep_target(node: Optional[ast.AST]) -> Optional[Tuple[str, Optional[ast.Call]]]:
    """``Depends(fn)`` / ``Security(fn, scopes=...)`` -> (fn source text, call)."""
    if isinstance(node, ast.Call) and _call_name(node).split(".")[-1] in ("Depends", "Security"):
        if node.args:
            return ast.unparse(node.args[0]), node
        return "", node
    return None


_Dep = Tuple[str, PyModule]  # a dependency's source text and the module that wrote it


def _dep_list(project: "_PyProject", mod: PyModule, node: Optional[ast.AST], depth: int = 0) -> List[_Dep]:
    """The dependencies in ``[Depends(a), Depends(b)]``, a module-level list, or a sum of lists."""
    if node is None or depth > 4:
        return []
    if isinstance(node, (ast.List, ast.Tuple)):
        out: List[_Dep] = []
        for e in node.elts:
            if isinstance(e, ast.Starred):
                out += _dep_list(project, mod, e.value, depth + 1)
                continue
            dt = _dep_target(e)
            if dt and dt[0]:
                out.append((dt[0], mod))
            elif isinstance(e, (ast.Name, ast.Attribute)):  # `AUTH = Depends(get_current_user)`
                m, local = project.resolve_symbol(mod, _call_name(e))
                dt = _dep_target(m.values.get(local)) if m and local else None
                out.append((dt[0], m) if dt and dt[0] and m else (_call_name(e), mod))
        return out
    if isinstance(node, ast.BinOp):
        return _dep_list(project, mod, node.left, depth + 1) + _dep_list(project, mod, node.right, depth + 1)
    if isinstance(node, (ast.Name, ast.Attribute)):
        m, local = project.resolve_symbol(mod, _call_name(node))
        if m and local in m.values:
            return _dep_list(project, m, m.values[local], depth + 1)
        return [(_call_name(node), mod)]
    return []


def _annotated_deps(mod: PyModule, project: "_PyProject", ann: Optional[ast.AST], depth: int = 0) -> List[_Dep]:
    if ann is None or depth > 4:
        return []
    if isinstance(ann, (ast.Name, ast.Attribute)):
        alias_mod, local = project.resolve_symbol(mod, _call_name(ann))
        if alias_mod and local in alias_mod.aliases:
            return _annotated_deps(alias_mod, project, alias_mod.aliases[local], depth + 1)
        return []
    if isinstance(ann, ast.Subscript) and _call_name(ann.value).endswith("Annotated"):
        sl = ann.slice
        elts = sl.elts if isinstance(sl, ast.Tuple) else [sl]
        return [(dep[0], mod) for dep in (_dep_target(e) for e in elts[1:]) if dep and dep[0]]
    return []


def _parameters(fn: ast.AST) -> List[Tuple[ast.arg, Optional[ast.AST]]]:
    """A function's named parameters and their defaults."""
    args = fn.args  # type: ignore[attr-defined]
    positional = list(args.posonlyargs) + list(args.args)
    none: List[Optional[ast.AST]] = [None] * (len(positional) - len(args.defaults))
    return list(zip(positional, none + list(args.defaults))) + list(zip(args.kwonlyargs, args.kw_defaults))


def _declared_deps(project: "_PyProject", mod: PyModule, arg: ast.arg, default: Optional[ast.AST]) -> List[_Dep]:
    """The dependencies of one parameter, as its default or an ``Annotated`` type."""
    dep = _dep_target(default)
    return ([(dep[0], mod)] if dep and dep[0] else []) + _annotated_deps(mod, project, arg.annotation)


def _ann_name(ann: Optional[ast.AST]) -> str:
    if ann is None:
        return ""
    if isinstance(ann, ast.Name):
        return ann.id
    if isinstance(ann, ast.Attribute):
        return ann.attr
    if isinstance(ann, ast.Subscript):
        return _ann_name(ann.value)
    if isinstance(ann, ast.BinOp):
        return _ann_name(ann.left)
    if isinstance(ann, ast.Constant) and isinstance(ann.value, str):
        return ann.value.split("[")[0].split("|")[0].strip()
    return ""


def _methods(mod: PyModule, node: Optional[ast.AST], default: str) -> List[str]:
    """HTTP methods of a ``methods=`` argument; ``ANY`` when they are given but cannot be read."""
    if node is None:
        return [default]
    if isinstance(node, ast.Name):
        node = mod.values.get(node.id, node)
    value = _literal(node)
    items = [value] if isinstance(value, str) else value if isinstance(value, (list, tuple, set)) else []
    return [m.upper() for m in items if isinstance(m, str)] or ["ANY"]


class _DepInfo:
    def __init__(self) -> None:
        self.names: List[str] = []
        self.evidence: List[str] = []
        self.authn = "none"
        self.authz = "none"


_SECURITY_SCHEMES = {
    "HTTPBearer", "HTTPBasic", "HTTPDigest", "OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer", "OAuth2", "OpenIdConnect",
    "APIKeyHeader", "APIKeyCookie", "APIKeyQuery"}
_DEP_STRENGTH = {"none": 0, "public": 1, "unknown": 2, "enforced": 3}
_AUTHZ_RANK = {"none": 0, "role": 1, "permission": 2, "scoped-query": 3, "resource": 4}
# Verification calls that raise on a bad token, so a dependency built on them fails closed without an explicit 401.
_RAISING_VERIFY = re.compile(r"\bjwt\s*\.\s*decode\s*\(|\bverify_\w*token\s*\(|\bdecode_\w*token\s*\(|\bverify_id_token\s*\(")


# Words that make an unresolved dependency a possible check, and words that make it a resource.
_CHECK_WORDS = {
    "auth", "authn", "authz", "authenticate", "authorize", "authorization", "permission", "permissions", "role", "roles", "login", "guard", "gate",
    "protect", "verify", "require", "check", "validate", "access", "admin", "scope", "scopes"}
_RESOURCE_WORDS = {
    "db", "session", "engine", "conn", "connection", "redis", "cache", "client", "settings", "config", "logger", "pool", "queue", "storage",
    "service", "repo", "repository", "pagination", "params"}


def _is_stub(fn: ast.AST) -> bool:
    """A body of only ``...``, ``pass``, or a docstring, as in a protocol or an example."""
    return all(isinstance(n, ast.Pass) or (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)) for n in getattr(fn, "body", []))


def _classify_dep(project: _PyProject, mod: PyModule, name: str, depth: int = 0, *,
                  decorator: bool = False) -> Tuple[str, str, List[str]]:
    """(authn, authz, evidence) of a dependency or decorator. Its definition decides; its name is the fallback."""
    base = re.split(r"[(\[]", name, maxsplit=1)[0].strip()
    m, local = project.resolve_symbol(mod, base)
    scheme = ""
    if "(" not in name:
        if m and local in m.objects and m.objects[local][0] in _SECURITY_SCHEMES:
            scheme = re.sub(r"\s+", " ", m.seg(m.objects[local][1]))
    elif m is None and base.split(".")[-1] in _SECURITY_SCHEMES:
        scheme = re.sub(r"\s+", " ", name)
    if scheme:
        optional = re.search(r"\bauto_error\s*=\s*False\b", scheme)
        label = short(scheme if "(" in name else f"{base} = {scheme}")
        return "public" if optional else "enforced", "none", [
            f"{label} (public / identity optional)" if optional else f"{label} (authentication: a credential must be sent)"]
    authn, authz, ev = classify_names([name], project.config, "python")
    config = project.config
    if authn in ("public", "unknown") or any(n.lower() in base.lower() for n in config.auth_middleware + config.authz_functions):
        return authn, authz, ev
    if depth > 3:
        return authn, authz, ev
    fmod, fn = project.resolve_callable(mod, base)
    if fmod is not None and fn is not None and not _is_stub(fn):
        return _classify_definition(project, fmod, fn, name, (authn, authz, ev), depth, decorator)
    if authn == "enforced":
        return authn, authz, ev
    words = set(name_words(base))
    origin = set(name_words(mod.imports.get(base.split(".")[0], "")))
    named_as_check = bool((words | origin) & _CHECK_WORDS) and classify_name(base, "python") != "public"
    opaque = not decorator and not project.is_external(mod, base) and (
        (m is None and "." in base) or bool(m and local and local.split(".")[0] in m.objects))
    if (named_as_check or opaque) and not words & (_RESOURCE_WORDS | OTHER_PURPOSE):
        return "unknown", "none", [f"{base} could not be resolved"]
    return "none", "none", []


_MEMBERSHIP_MODEL = re.compile(r"(?i)member|collaborator|participant|enrol|seat|(?:role|permission|access)_?(?:assignment|grant|binding)")


def _header_parameter(arg: ast.arg, default: Optional[ast.AST]) -> Optional[str]:
    """What ``x_token: str = Header()`` holds without a valid credential, when its name says that it is one."""
    marked = [n for n in (default, arg.annotation) if n is not None and re.search(r"\b(?:Header|Cookie)\s*\(", ast.unparse(n))]
    if not marked or _NOT_CREDENTIAL.search(arg.arg) or not (
            _CREDENTIAL_NAME.search(arg.arg) or any(_CREDENTIAL_NAME.search(ast.unparse(n)) for n in marked)):
        return None
    if isinstance(default, ast.Call):
        first = default.args[0] if default.args else _kw(default, "default")
        return "absent" if first is not None and not (isinstance(first, ast.Constant) and first.value is ...) else "invalid"
    return "invalid" if default is None else "absent"


def _classify_definition(project: _PyProject, fmod: PyModule, fn: ast.AST, name: str, named: Tuple[str, str, List[str]],
                         depth: int, decorator: bool = False) -> Tuple[str, str, List[str]]:
    base = re.split(r"[(\[]", name, maxsplit=1)[0].strip()
    code, off = _body_code(fmod, fn)
    body = analyze_body(code, "python", id_params=[], identity_vars=[], line_offset=off, config=project.config)
    where = f"{fmod.path}:{fn.lineno}"  # type: ignore[attr-defined]
    a, z, out = "none", "none", []
    if body.authn or (_RAISING_VERIFY.search(code) and body.rejects):
        a = "enforced"
        out.append(f"{base} (authentication, {where})")
    missing: Dict[str, Optional[str]] = {}  # what the parameters hold without a valid credential
    identified = False  # a dependency has already turned away requests without a user
    for arg, default in _parameters(fn):
        header = _header_parameter(arg, default)
        if header:
            missing[arg.arg] = header
        for dep, dmod in _declared_deps(project, fmod, arg, default):
            sa, sz, sev = _classify_dep(project, dmod, dep, depth + 1)
            raw = bool(_CREDENTIAL_NAME.search(f"{arg.arg} {dep}")) and not set(name_words(f"{arg.arg} {dep}")) & {"user", "principal"}
            missing[arg.arg] = "absent" if sa == "public" else "invalid" if raw and sa == "enforced" else None
            identified = identified or (sa == "enforced" and not raw)
            if _DEP_STRENGTH[sa] > _DEP_STRENGTH[a]:
                a = sa
            if sa != "none":
                out += sev
            if _AUTHZ_RANK[sz] > _AUTHZ_RANK[z]:
                z = sz
    if decorator:
        if a != "enforced" and _turns_anonymous_away(project, fmod, fn):
            a = "enforced"
            out.append(f"{base} (authentication, {where})")
    else:
        run = _NoCredential(project, fmod, fn, missing)
        if run.lets_through is not None and z == "none" and not identified and (a != "none" or named[0] == "enforced" or run.tested):
            return "public", "none", [f"{base} {_LETS_THROUGH} ({fmod.path}:{run.lets_through.lineno})"]  # type: ignore[attr-defined]
        if a != "enforced" and (run.rejected is not None or _answers_401(project, fmod, fn, returns=False)):
            a = "enforced"
            out.append(f"{base} (authentication, {where})")
    if body.rejects and any(h.enforced for h in body.roles):
        z = "role" if z == "none" else z
        out.append(f"{base} (role check, {where})")
    if body.rejects and any(h.enforced for h in body.permissions + body.ownership):
        z = "permission"
        out.append(f"{base} (permission check, {where})")
    if body.rejects and z == "none" and any(op.scoped and op.model and _MEMBERSHIP_MODEL.search(op.model) for op in body.data_ops):
        # `Member.objects.filter(member=request.user, project_id=kwargs["project_id"]).exists()` or 403: the caller's
        # own membership row decides, which is a permission check on the route's tenant.
        z = "permission"
        out.append(f"{base} (membership check, {where})")
    if z != "none":
        a = "enforced"
    if a == "enforced":
        # A name that says more than the code shows, such as require_admin, keeps its level when the code can reject.
        return (a, named[1], out + named[2]) if body.rejects and _AUTHZ_RANK[named[1]] > _AUTHZ_RANK[z] else (a, z, out)
    if named[0] == "enforced":
        if body.rejects or any(classify_name(c.split(".")[-1], "python") in ("authn", "role", "permission") for c, _, _ in body.calls):
            return named
        if body.identity_refs:
            return "unknown", "none", [f"{base} reads an identity that is set elsewhere ({where})"]
        return a, "none", out + [f"{base} never rejects a request ({where})"]
    return a, z, out


# ---------------------------------------------------------------------------
# What a function does with a request that carries no valid credential
# ---------------------------------------------------------------------------

_CREDENTIAL_NAME = re.compile(r"(?i)auth|token|secret|api[-_ ]?key|(?:^|[-_])key$|credential|signature|session|jwt|bearer")
_NOT_CREDENTIAL = re.compile(r"(?i)csrf|xsrf|idempoten|author(?!i)|page|cursor")
_DENIED = re.compile(FORBID.pattern + r"|\b\w*(?i:redirect)\w*\s*\([^)]*(?i:login|log-in|signin|sign-in)")
_ANSWER = re.compile(r"(?i)response|redirect|jsonify|render")  # a call that only builds what is sent back
_LETS_THROUGH = "lets a request without a valid credential through"
_UNAUTHENTICATED = re.compile(r"\b401\b|HTTP_401|(?i:unauthori[sz]ed|unauthenticated|not_?authenticated)")
_NOT_A_REFUSAL = re.compile(r"\b(?:429|5\d\d)\b|HTTP_(?:429|5\d\d)")
_REFUSING_CALL = re.compile(r"(?i)^(?:abort|deny|reject|unauthori[sz]ed|forbidden|raise_\w+)$")
_RAISES_ON_BAD_TOKEN = re.compile(r"(?:^|\.)jwt\.decode$|(?:^|\.)(?:verify_id_token|verify_oauth2_token|verify_jwt_in_request|decode_jwt_token)$")
_TEXT_CHANGES = {"split", "rsplit", "strip", "lstrip", "rstrip", "lower", "upper", "replace", "removeprefix", "removesuffix", "partition", "rpartition",
                 "encode", "decode", "get_secret_value"}
# What a local holds when the request has no valid credential. `absent` and `none` are missing, `invalid` is there and
# wrong, `lookup` is the outcome of looking one up, and `maybe` comes from a call that was handed the whole request.
_MISSING = ("absent", "none", "lookup", "maybe")


class _NoCredential:
    """Follow a request without a valid credential through a function body, taking only the branches it would take."""

    def __init__(self, p: _PyProject, mod: PyModule, fn: ast.AST, env: Optional[Dict[str, Optional[str]]] = None,
                 users: Iterable[str] = ()) -> None:
        self.p, self.mod = p, mod
        self.users = set(users)  # parameters that hold the user, or nothing when there is none
        self.env: Dict[str, Optional[str]] = dict(env or {})
        self.lets_through: Optional[ast.AST] = None  # an explicit "no user" answer: `return None`
        self.rejected: Optional[ast.AST] = None  # the statement that turns the request away
        self.denied = False  # with a 401, a 403, or a redirect to the login page, or for want of one of ``users``
        self.certain = True  # False when the only sign of a credential is a call that was handed the whole request
        self.callers: Set[str] = set()  # locals whose absence turns the request away
        self._maybe = False
        self.tested = False  # a credential decided which branch was taken
        self._assigned: Dict[str, str] = {}
        self._run(getattr(fn, "body", []), True)

    def _source(self, node: ast.AST) -> bool:
        """``request.headers["x-token"]``, ``request.cookies.get("sid")``, ``request.user``, ``session["user_id"]``."""
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("get", "getlist") and node.args:
            container, key = _call_name(node.func.value), node.args[0]
        elif isinstance(node, ast.Subscript):
            container, key = _call_name(node.value), node.slice
        else:
            return isinstance(node, (ast.Name, ast.Attribute)) and (
                _call_name(node) == "request.authorization" or bool(IDENTITY_TOKEN.fullmatch(_call_name(node))))
        held = container.split(".")[-1].lower()
        name = _str(key) or (_call_name(key) if isinstance(key, (ast.Name, ast.Attribute)) else "")
        if isinstance(key, ast.Constant) and isinstance(key.value, bytes):  # ASGI scope headers
            name = key.value.decode("latin-1")
        if not name or _NOT_CREDENTIAL.search(name):
            return False
        return held == "cookies" or (held == "session" and _str(key) is not None) or (
            held in ("headers", "meta") and bool(_CREDENTIAL_NAME.search(name)))

    def _state(self, node: Optional[ast.AST], depth: int = 0) -> Optional[str]:
        if node is None or depth > 8:
            return None
        if isinstance(node, (ast.Await, ast.NamedExpr)):
            state = self._state(node.value, depth + 1)
            if isinstance(node, ast.NamedExpr):
                self.env[node.target.id] = state
            return state
        if isinstance(node, ast.Constant):
            return "none" if node.value is None or node.value is False or node.value == "" else None
        if isinstance(node, (ast.Dict, ast.List, ast.Tuple)):
            return "none" if not (node.keys if isinstance(node, ast.Dict) else node.elts) else None
        if isinstance(node, ast.Name) and node.id in self.env:
            return self.env[node.id]
        if _call_name(node).split(".")[0] not in self.env and self._source(node):
            return "absent"
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            return self._state(node.value, depth + 1)
        if isinstance(node, ast.BoolOp):
            states = [self._state(v, depth + 1) for v in node.values]
            return next((s for s in states if s != "none"), "none") if all(states) else states[0] if isinstance(node.op, ast.And) else None
        if isinstance(node, ast.IfExp):
            test = _truth(node.test, self._atom, {})
            return None if test is None else self._state(node.body if test else node.orelse, depth + 1)
        return self._call_state(node, depth) if isinstance(node, ast.Call) else None

    def _call_state(self, node: ast.Call, depth: int) -> Optional[str]:
        if isinstance(node.func, ast.Attribute):
            held = self._state(node.func.value, depth + 1)
            if held:
                return held if node.func.attr in _TEXT_CHANGES or held != "invalid" else "lookup"
        args = list(node.args) + [k.value for k in node.keywords]
        parts = [n for a in args for n in ast.walk(a) if isinstance(n, (ast.Name, ast.Attribute, ast.Subscript, ast.Call))]
        if any(self._state(n, depth + 1) not in (None, "none") for n in parts):
            return "lookup"
        whole_request = any(isinstance(a, ast.Name) and a.id == "request" for a in args)
        if whole_request or not args:
            m, fn = self.p.resolve_callable(self.mod, _call_name(node))
            if m is not None and fn is not None and any(
                    isinstance(n, (ast.Call, ast.Subscript, ast.Attribute)) and self._source(n) for n in ast.walk(fn)):
                return "lookup"
        return "maybe" if whole_request else None

    def _atom(self, node: ast.AST, _env: _Env) -> Optional[bool]:
        if isinstance(node, ast.Await):
            return _truth(node.value, self._atom, {})
        if isinstance(node, ast.Compare):
            if len(node.ops) != 1:
                return None
            op, sides = node.ops[0], [node.left, node.comparators[0]]
            states = [None if isinstance(s, ast.Constant) else self._state(s) for s in sides]
            if not any(states) or all(states):
                return None
            state, other = (states[0], sides[1]) if states[0] else (states[1], sides[0])
            self._maybe = self._maybe or state == "maybe"
            equal = isinstance(op, (ast.Eq, ast.Is, ast.In))
            if not equal and not isinstance(op, (ast.NotEq, ast.IsNot, ast.NotIn)):
                return None
            if isinstance(other, ast.Constant) and not other.value:  # `is None`, `== ""`
                return (state in _MISSING) == equal
            return not equal
        if isinstance(node, (ast.BoolOp, ast.UnaryOp, ast.Constant)):
            return None
        state = self._state(node)
        if state is None:
            return None
        self._maybe = self._maybe or state == "maybe"
        if isinstance(node, ast.Attribute) and node.attr == "is_anonymous":
            return True
        return state not in _MISSING

    def _refuses(self, stmts: Sequence[ast.stmt], leaves: bool = False) -> Optional[str]:
        """The statement that turns a request away in this block. With ``leaves``, answering early is enough."""
        for s in stmts:
            text = ""
            if isinstance(s, ast.Raise):
                text = ast.unparse(s)
                if isinstance(s.exc, ast.Name):
                    text += " " + self._assigned.get(s.exc.id, "") + " " + self._module_value(s.exc.id)
            elif isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and _REFUSING_CALL.search(_call_name(s.value).split(".")[-1]):
                text = ast.unparse(s)
            elif isinstance(s, ast.Return) and s.value is not None and (_DENIED.search(ast.unparse(s)) or leaves):
                calls = [n for n in ast.walk(s.value) if isinstance(n, ast.Call)]
                if _DENIED.search(ast.unparse(s)) or all(_ANSWER.search(_call_name(n)) for n in calls):
                    text = ast.unparse(s)
            if text:
                return None if _NOT_A_REFUSAL.search(text) else text
        return None

    def _module_value(self, name: str) -> str:
        m, local = self.p.resolve_symbol(self.mod, name)
        value = m.values.get(local) if m and local else None
        return ast.unparse(value) if value is not None else ""

    def _turned_away(self, stmts: Sequence[ast.stmt], where: ast.AST, test: Optional[ast.AST]) -> None:
        callers = {n.id for n in ast.walk(test) if isinstance(n, ast.Name) and self.env.get(n.id)} if test is not None else set()
        no_user = bool(callers & self.users)
        text = self._refuses(stmts, leaves=no_user)
        if text is None or self.rejected is not None:
            return
        self.rejected, self.denied, self.certain = where, no_user or bool(_DENIED.search(text)), not self._maybe
        self.callers = callers

    def _run(self, stmts: Sequence[ast.stmt], decided: bool, depth: int = 0) -> bool:
        """Whether the request gets to the end of ``stmts``. ``decided`` is False where that depends on something else."""
        for s in stmts:
            if decided and self.tested:
                self._turned_away([s], s, None)
            if isinstance(s, ast.Return):
                if decided and (s.value is None or self._state(s.value) == "none"):
                    self.lets_through = self.lets_through or s
                return False
            if isinstance(s, ast.Raise) or depth > 12:
                return False
            if isinstance(s, (ast.Assign, ast.AnnAssign, ast.Expr)) and s.value is not None:
                if any(isinstance(n, ast.Call) and _RAISES_ON_BAD_TOKEN.search(_call_name(n)) for n in ast.walk(s.value)):
                    return False
                if isinstance(s, ast.Expr):
                    if isinstance(s.value, ast.Call) and _REFUSING_CALL.search(_call_name(s.value).split(".")[-1]):
                        return False
                    continue
                state = self._state(s.value)
                for t in s.targets if isinstance(s, ast.Assign) else [s.target]:
                    for n in ast.walk(t):
                        if isinstance(n, ast.Name):
                            self.env[n.id] = state
                            self._assigned[n.id] = ast.unparse(s.value)
            elif isinstance(s, ast.If):
                if not self._branch(s, decided, depth):
                    return False
            elif isinstance(s, ast.Try):
                if not self._try(s, decided, depth):
                    return False
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                if not self._run(s.body, decided, depth + 1):
                    return False
            elif isinstance(s, (ast.For, ast.AsyncFor, ast.While)):
                self._run(s.body, False, depth + 1)
        return True

    def _branch(self, s: ast.If, decided: bool, depth: int) -> bool:
        self._maybe = False
        test = _truth(s.test, self._atom, {})
        if test is None:
            before = dict(self.env)
            ends = [self._run(s.body, False, depth + 1)]
            after, self.env = self.env, before
            ends.append(self._run(s.orelse, False, depth + 1))
            for name, state in after.items():
                if self.env.get(name, state) != state:
                    self.env[name] = None
                self.env.setdefault(name, state)
            return any(ends)
        taken = s.body if test else s.orelse
        if decided:
            self.tested = True
            self._turned_away(taken, s, s.test)
        return self._run(taken, decided, depth + 1)

    def _try(self, s: ast.Try, decided: bool, depth: int) -> bool:
        reads = any(isinstance(n, (ast.Name, ast.Attribute, ast.Subscript, ast.Call)) and self._state(n) not in (None, "none")
                    for part in s.body for n in ast.walk(part))
        reached = self._run(s.body, decided, depth + 1)
        if reached:
            reached = self._run(s.orelse, decided, depth + 1)
        for h in s.handlers:
            self._maybe = False
            if decided and reads:
                self._turned_away(h.body, h, None)
            reached = self._run(h.body, decided and reads, depth + 1) or reached
        return self._run(s.finalbody, decided, depth + 1) and reached


def _answers_401(p: _PyProject, mod: PyModule, fn: ast.AST, *, returns: bool) -> bool:
    """Whether some condition in ``fn`` ends in a 401 of its own. With ``returns``, a returned response counts too."""
    run = _NoCredential(p, mod, fn)
    for n in ast.walk(fn):
        if not isinstance(n, (ast.If, ast.ExceptHandler)):
            continue
        if isinstance(n, ast.If) and re.search(r"status_code|\b401\b", ast.unparse(n.test)):
            continue  # another service's answer, passed on
        for block in (n.body, getattr(n, "orelse", [])):
            stmts = [s for s in block if returns or not isinstance(s, ast.Return)]
            if _UNAUTHENTICATED.search(run._refuses(stmts) or ""):
                return True
    return False


def _turns_anonymous_away(p: _PyProject, mod: PyModule, fn: ast.AST) -> bool:
    """Whether a decorator, or the function it returns, denies a request without a valid credential."""
    inner = [n for n in ast.walk(fn) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    runs = [_NoCredential(p, mod, n) for n in inner]
    return any(r.rejected is not None and r.denied for r in runs) or _answers_401(p, mod, fn, returns=True)


def _merge_dep(info: _DepInfo, a: str, z: str, ev: List[str]) -> None:
    if _DEP_STRENGTH[a] > _DEP_STRENGTH[info.authn]:
        info.authn = a
    if _AUTHZ_RANK.get(z, 0) > _AUTHZ_RANK.get(info.authz, 0):
        info.authz = z
    info.evidence += ev


def _id_params_from_path(path: str) -> List[str]:
    return re.findall(r"\{(\w+)(?::[^}]*)?\}|<(?:\w+:)?(\w+)>|\(\?P<(\w+)>", path) and [
        a or b or c for a, b, c in re.findall(r"\{(\w+)(?::[^}]*)?\}|<(?:\w+:)?(\w+)>|\(\?P<(\w+)>", path)
    ]


def _join(prefix: str, path: str) -> str:
    if not prefix:
        out = path
    elif not path:
        out = prefix
    else:
        out = prefix.rstrip("/") + "/" + path.lstrip("/")
    out = re.sub(r"/+", "/", out or "/")
    return out if out.startswith("/") else "/" + out


_MESSAGE_NAME = re.compile(r"(?:Request|Response|Schema|Input|Output|Params|Payload|DTO|Dto|Args|Headers)$")
_SAVES = re.compile(r"(?i)^(?:add|add_all|merge|(?:save|insert|create|persist|store|upsert|bulk)(?:_?\w+)?|put(?:_item)?|replace_one)$")
_READS_ITSELF = re.compile(r"(?i)^(?!.*_(?:save|insert|create|store|persist|submit|update|db|database)(?:_|$))(?:dict|json|as_?dict|copy|validate\w*|items|keys|values|encode|(?:to|from|is|has|get|model|dump|parse|format|serialize)(?:_\w*)?)$")
_STORE = re.compile(r"(?i)(?:repo|repository|repositories|dao|crud|store|storage|table|collection)$")
_DECLARED_FIELDS_ONLY = {"BaseModel", "RootModel", "GenericModel", "SQLModel", "Struct"}
_ANY_FIELDS = {"TypedDict", "Schema"}
_RECORD_BASE = re.compile(r"(?:Base|Model|Document|Entity|User)$")
_KEEPS_EXTRA = re.compile(r"\bextra\s*=\s*(?:['\"]allow|Extra\s*\.\s*allow)|['\"]extra['\"]\s*:\s*['\"]allow")
_OWNER_FIELDS = re.compile(r"(?m)^[ \t]+(?:(?:user|author|org|organization|workspace|account)_?id|(?:owner|tenant)(?:_?id)?|created_by)\s*:")
_RIGHTS_FIELDS = re.compile(r"(?m)^[ \t]+(?:roles?|is_(?:admin|superuser|staff|approved)|approved(?:_by)?|approver(?:_?id)?)\s*:")
_COLUMNS = re.compile(r"__tablename__|\b(?:Column|mapped_column|relationship|ForeignKey|models\s*\.\s*\w+Field)\s*\(")


def _message_class(p: _PyProject, mod: PyModule, name: str) -> str:
    """What a class is: ``record`` for a database model, ``message`` for one that takes its declared fields only, ``open`` for one
    that lets others through or declares who owns a record, "" when it is not in the scan, says none of that, or declares a right."""
    cmod, local = p.resolve_symbol(mod, name)
    klass = cmod.classes.get(local) if cmod is not None and local else None
    if cmod is None or klass is None:
        return ""
    chain = _class_chain(p, cmod, klass)
    bases = {base for m, k in chain for base in _class_bases(m, k)} - {k.name for _, k in chain}
    source = "\n".join(m.seg(k) for m, k in chain)
    table = any(kw.arg == "table" for _, k in chain for kw in k.keywords)
    if table or _COLUMNS.search(source) or any(_RECORD_BASE.search(base) for base in bases - _DECLARED_FIELDS_ONLY):
        return "record"
    if bases & _DECLARED_FIELDS_ONLY or any(_call_name(d.func if isinstance(d, ast.Call) else d).split(".")[-1] == "dataclass" for d in klass.decorator_list):
        if _KEEPS_EXTRA.search(source) or _RIGHTS_FIELDS.search(source):
            return ""
        return "open" if _OWNER_FIELDS.search(source) else "message"
    return "open" if bases & _ANY_FIELDS else ""


class _Objects:
    """What a function does with the objects it makes."""

    def __init__(self, fn: ast.AST) -> None:
        self.parents = {id(child): node for node in ast.walk(fn) for child in ast.iter_child_nodes(node)}
        self.reads: Dict[str, List[ast.Name]] = {}
        self.calls: Dict[Tuple[int, str], ast.Call] = {}
        for n in ast.walk(fn):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                self.reads.setdefault(n.id, []).append(n)
            elif isinstance(n, ast.Call):
                self.calls.setdefault((n.lineno, _call_name(n.func)), n)
        self.commits = any(name.rpartition(".")[2] in ("commit", "flush") for _, name in self.calls)

    def use(self, made: ast.AST) -> str:
        """``saved``, ``passed`` to other code, or ``returned`` when the function only returns the object or reads its fields."""
        found: Set[str] = set()
        held: Set[str] = set()
        todo = [made]
        while todo:
            node = todo.pop()
            reached, targets = self._end(node)
            found.add(reached)
            for target in targets:
                if isinstance(target, ast.Attribute):
                    found.add("passed")
                for name in {n.id for n in ast.walk(target) if isinstance(n, ast.Name)} - held:
                    held.add(name)
                    todo += self.reads.get(name, [])
        return next((use for use in ("saved", "passed") if use in found), "returned")

    def _end(self, node: ast.AST) -> Tuple[str, List[ast.AST]]:
        """What becomes of an expression that holds the object, and what else holds it afterwards."""
        reached = ""
        targets: List[ast.AST] = []
        parent = self.parents.get(id(node))
        while parent is not None and not isinstance(parent, (ast.stmt, ast.comprehension)):
            if isinstance(parent, ast.Attribute):
                call = self.parents.get(id(parent))
                if not isinstance(call, ast.Call) or call.func is not parent:  # one of its fields; `row.owner = user` before a commit stores it
                    return "passed" if self.commits and isinstance(parent.ctx, ast.Store) else reached, targets
                if _SAVES.match(parent.attr):
                    return "saved", targets
                if not _READS_ITSELF.match(parent.attr):
                    reached = "passed"  # to its own method: `LeaveRequest(**data).submit()`
                node, parent = call, self.parents.get(id(call))
                continue
            if isinstance(parent, ast.Call) and node is not parent.func:
                receiver, _, method = _call_name(parent.func).rpartition(".")
                if _SAVES.match(method) or _STORE.search(receiver):
                    return "saved", targets
                if method == "append" and isinstance(parent.func, ast.Attribute):
                    return reached, [*targets, parent.func.value]
                return "passed", targets
            if isinstance(parent, ast.NamedExpr):
                targets.append(parent.target)
            node, parent = parent, self.parents.get(id(parent))
        if isinstance(parent, ast.Assign):
            targets += parent.targets
        elif isinstance(parent, (ast.AnnAssign, ast.AugAssign, ast.For, ast.AsyncFor, ast.comprehension)):
            targets.append(parent.target)
        return reached, targets


_MAX_MESSAGES = 50


def _judge_messages(p: _PyProject, mod: PyModule, fn: ast.AST, ops: List[DataOp]) -> List[DataOp]:
    """Without the objects that only carry a request or an answer (`CreateNoteRequest(**data)`), judged by their class and by what
    the handler does with them."""
    named = [op for op in ops if op.op == "create" and _MESSAGE_NAME.search(op.model or "")][:_MAX_MESSAGES]
    if not named:
        return ops
    objects = _Objects(fn)
    messages = []
    for op in named:
        made = next((call for (line, name), call in objects.calls.items() if line == op.line and name.split(".")[-1] == op.model), None)
        if made is None or not any(kw.arg is None for kw in made.keywords):
            continue
        kind, use = _message_class(p, mod, _call_name(made.func)), objects.use(made)
        if kind == "message" or kind != "record" and use != "saved" and (kind == "open" or use == "returned"):
            messages.append(id(op))
        op.unsaved = kind != "record" and use != "saved"
    return [op for op in ops if id(op) not in messages]


class _PyBuilder:
    def __init__(self, project: _PyProject) -> None:
        self.p = project
        self.config = project.config
        self.out: List[Entrypoint] = []

    def analyze(self, mod: PyModule, fn: ast.AST, *, id_params: Sequence[str], identity_vars: Sequence[str],
                request_vars: Sequence[str] = (), validated_vars: Sequence[str] = (),
                credential_vars: Optional[Dict[str, str]] = None) -> Tuple[BodyAnalysis, List[str], bool]:
        code, off = _body_code(mod, fn)
        body = analyze_body(code, "python", id_params=id_params, identity_vars=identity_vars, line_offset=off,
                            config=self.config, request_vars=request_vars, validated_vars=validated_vars,
                            credential_vars=credential_vars)
        body.data_ops = _judge_messages(self.p, mod, fn, body.data_ops)
        via: List[str] = []
        unresolved = False
        req_like = set(id_params) | set(request_vars) | set(validated_vars)
        callers = set(identity_vars) | body.identity_names

        def about_caller(text: str) -> bool:
            return bool(callers & set(re.findall(r"[A-Za-z_]\w*", text)) or IDENTITY_TOKEN.search(text))

        given_request, given_record, given_caller = [], [], []
        for name, line, args in body.calls:
            toks = set(re.findall(r"[A-Za-z_]\w*", args))
            if toks & req_like or "request" in toks:
                given_request.append((name, line, args, True))
            elif toks & body.fetched_names:
                given_record.append((name, line, args, False))
            elif about_caller(args) and classify_name(name) != "none":  # `require_admin(user)`: a gate given only the caller
                given_caller.append((name, line, args, False))
        given_record.sort(key=lambda call: not about_caller(call[2]))  # `ensure_owner(order, user)` before `serialize(order)`
        followed = {True: 0, False: 0}
        only_caller = {id(call) for call in given_caller}
        writes = [op.line for op in body.data_ops if op.op in _WRITES] + _write_calls(fn)  # lines of this function
        for call in given_request + given_record + given_caller:
            name, line, args, from_request = call
            if followed[from_request] >= 6:
                continue
            fmod, target = self.p.resolve_func(mod, name)
            if target is None or target is fn:
                if from_request and re.search(r"(?i)crud|service|repo|store|dao|get_|load_|find_|fetch_|update_|delete_|remove_", name):
                    unresolved = True
                continue
            followed[from_request] += 1
            params = [a.arg for a in target.args.args if a.arg not in ("self", "cls")]  # type: ignore[attr-defined]
            arg_list = [a.strip() for a in _split(args)]
            pos = [a for a in arg_list if not re.match(r"\w+\s*=", a)]
            kw = {m.group(1): m.group(2) for a in arg_list for m in [re.match(r"(\w+)\s*=\s*(.+)", a)] if m}
            sub_ids, sub_ident, records = [], [], []
            for i, pname in enumerate(params):
                a = kw.get(pname, pos[i] if i < len(pos) else "")
                if not a:
                    continue
                atoks = set(re.findall(r"[A-Za-z_]\w*", a))
                if about_caller(a):
                    sub_ident.append(pname)
                elif atoks & req_like or re.search(r"\brequest\b", a):
                    sub_ids.append(pname)
                elif atoks & body.fetched_names:
                    records.append(pname)
            scode, soff = _body_code(fmod, target)
            if id(call) in only_caller and len(scode) > _MAX_GATE:
                writes.append(line)  # it may write, so no later gate counts
                continue
            unread = not _result_decides(fn, name, line)
            sub = analyze_body(scode, "python", id_params=sub_ids, identity_vars=sub_ident, line_offset=soff, config=self.config,
                               request_vars=records, helper=True, result_unread=unread)
            if unread and not _ENDS_REQUEST.search(scode):
                for hit in sub.roles + sub.ownership + sub.permissions:
                    hit.enforced = hit.enforced and not re.match(r"(?:el)?if\b|return\b", hit.text)
            written = any(op.op in _WRITES for op in sub.data_ops) or bool(_write_calls(target))
            if not from_request:  # the handler loaded the record itself; what the helper does with it is judged there
                sub.data_ops = []
            if id(call) in only_caller:
                # A gate given only the caller can't be about the handler's record, and its roles count only when it
                # refuses by itself, or the handler refuses on its answer, before anything is written.
                sub.ownership = []
                if not _gate_guards(fn, target, name, line, min([*writes, fn.end_lineno])):  # type: ignore[attr-defined]
                    sub.roles, sub.permissions = [], []
            if written:
                writes.append(line)
            if sub.data_ops or sub.permissions or sub.ownership or sub.roles:
                via.append(f"via {getattr(target, 'name', name)} ({fmod.path}:{target.lineno})")
                if fmod.path != mod.path:
                    for op in sub.data_ops:
                        op.file = op.file or fmod.path
                body.merge(sub)
        return body, via, unresolved

    def make(self, *, kind: str = "http", method: str, path: str, framework: str, mod: PyModule, fn: Optional[ast.AST],
             line: int, handler: str, deps: _DepInfo, body: BodyAnalysis, via: List[str], unresolved: bool,
             chain_resolved: bool, id_params: Sequence[str], extra_tags: Sequence[str] = (), force_authn: Optional[Tuple[str, str]] = None,
             end_line: Optional[int] = None, run: Optional[_NoCredential] = None) -> Entrypoint:
        authn = deps.authn
        authn_ev = list(deps.evidence)
        if authn in ("none", "unknown") and body.authn:
            authn = "enforced"
            authn_ev.append(f"line {body.authn[0].line}: `{body.authn[0].text[:70]}`")
        run = run or (_NoCredential(self.p, mod, fn) if fn is not None else None)
        if authn != "enforced" and run is not None and run.rejected is not None and run.denied:
            authn = "enforced" if run.certain else "unknown"
            refusal = run.rejected.lineno  # type: ignore[attr-defined]
            authn_ev.append(f"line {refusal}: `{mod.line_text(refusal).strip()[:70]}`" + ("" if run.certain else " may authenticate"))
        if authn == "public" and not any("identity optional)" in e for e in authn_ev) and any(_LETS_THROUGH in e for e in authn_ev):
            authn = "none"  # nothing declares the user optional, and nothing asks for one either
        if force_authn:
            authn = force_authn[0]
            authn_ev.insert(0, force_authn[1])
        if authn == "none" and not chain_resolved:
            authn = "unknown"
            authn_ev.append("route registration not resolved; authentication may be applied elsewhere")
        authz, authz_ev = summarize_authz(body, deps.authz)
        authz_ev = [e for e in deps.evidence if "check" in e] + authz_ev + via
        if authz == "none" and unresolved and not body.data_ops:
            authz = "unknown"
            authz_ev.append("data access is delegated to code that could not be resolved")
        tags = path_tags(path, method if method != "ANY" else "GET", self.config) + list(extra_tags)
        if any(op.op in ("create", "update", "delete") for op in body.data_ops):
            tags.append("state-changing")
        if body.exec_from_input:
            tags.append("input-reaches-execution")
        if body.data_ops and (any(op.model and SENSITIVE_MODEL.search(op.model) for op in body.data_ops) or SENSITIVE_MODEL.search(path)):
            tags.append("sensitive")
        return Entrypoint(
            id=f"{method} {path}",
            kind=kind,
            method=method,
            path=path,
            framework=framework,
            file=mod.path,
            line=line,
            end_line=end_line or (getattr(fn, "end_lineno", line) if fn is not None else line) or line,
            handler=handler,
            middleware=list(deps.names),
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


_MAX_GATE = 10_000  # characters in a helper that is given only the caller; a longer one is not read as a gate
_ENDS_REQUEST = re.compile(r"\braise\b|\babort\s*\(|\bassert\b")
_ONLY_SHOWS = re.compile(r"(?i)^(?:print|pprint|str|repr|jsonify|dumps)$|^(?:\w*log\w*|logging|sentry_sdk|metrics|span)\.")


def _calls_at(fn: ast.AST, callee: str, line: int) -> List[ast.Call]:
    return [n for n in ast.walk(fn) if isinstance(n, ast.Call) and n.lineno == line and _call_name(n) == callee]


_ROLE_WORDS = re.compile(r"(?i)\b\w*(?:role|admin|staff|superuser|owner|permission|perm|scope|privilege)\w*\b")
# What says that someone has a role: `user.is_staff`, `has_role(user, "admin")`. `user.role` alone says only that there is one.
_HAS_ROLE = re.compile(
    r"(?i)\b(?:is|has|can|check)_?\w*(?:role|admin|staff|superuser|owner|permission|perm|scope|privilege)\w*|\b(?:admin|superuser|staff)\b")
_WRITES = ("create", "update", "delete", "raw")
# Writes that `body.data_ops` doesn't list: `db.payouts.insert(...)`, SQLAlchemy's `db.add(row)`, `db.delete(row)`, `db.commit()`,
# and a request that sends something: `requests.post(...)`.
_WRITE_CALL = re.compile(r"\.(?:insert\w*|add(?:_all)?|delete\w*|save|commit|flush|create\w*|bulk_\w+|upsert\w*|post|put|patch)$")
_ANSWER_CALL = re.compile(r"(?:^|\.)(?:\w*Response\w*|jsonify|make_response|redirect|render\w*|abort|url_for)$")


def _write_calls(fn: ast.AST) -> List[int]:
    """Lines of the calls in the body of a function that write, by their names; its decorator ``@app.post(...)`` does not."""
    body = ast.Module(body=fn.body, type_ignores=[])  # type: ignore[attr-defined]
    return [n.lineno for n in ast.walk(body) if isinstance(n, ast.Call) and _WRITE_CALL.search(_call_name(n))]


def _refuses(stmts: Sequence[ast.stmt], by_value: bool = False) -> bool:
    """Whether a branch raises or aborts at its own level or, ``by_value``, returns a constant or a response."""
    return any(isinstance(b, ast.Raise)
               or isinstance(b, ast.Expr) and isinstance(b.value, ast.Call) and _call_name(b.value).split(".")[-1] == "abort"
               or by_value and isinstance(b, ast.Return) and all(
                   _ANSWER_CALL.search(_call_name(n)) for n in ast.walk(b) if isinstance(n, ast.Call)) for b in stmts)


def _without_role(test: ast.AST, outcome: bool) -> bool:
    """Whether a test comes to ``outcome`` for everyone who lacks a role: True for ``user.role != "admin"`` and
    ``not user.is_staff``, False for ``user.role == "admin"``. A test for no role at all, for a role that is kept out
    (``user.role == "banned"``), or for something else as well (``STRICT and ...``) is neither, and so is one that is
    nested too deep to read."""
    while isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        test, outcome = test.operand, not outcome
    if isinstance(test, ast.BoolOp):
        return (any if isinstance(test.op, ast.Or) == outcome else all)(_without_role(v, outcome) for v in test.values)
    try:
        text = ast.unparse(test)
    except RecursionError:
        return False
    if isinstance(test, ast.Compare):
        return (len(test.ops) == 1 and isinstance(test.ops[0], (ast.NotEq, ast.NotIn) if outcome else (ast.Eq, ast.In))
                and bool(_ROLE_WORDS.search(text)) and not re.search(r"\b(?:None|True|False)\b|''", text))
    return not outcome and bool(_HAS_ROLE.search(text))


def _refuses_on_role(target: ast.AST) -> bool:
    """Whether a helper raises for everyone who lacks a role, whatever else holds: ``if user.role != "admin": raise ...``
    or ``assert user.is_staff`` among its own statements, with nothing before it that returns, except to who has a role."""
    for n in target.body:  # type: ignore[attr-defined]
        while isinstance(n, ast.If):
            if _without_role(n.test, True) and _refuses(n.body) or _without_role(n.test, False) and _refuses(n.orelse):
                return True
            if not (_refuses(n.body) and len(n.orelse) == 1):
                break
            n = n.orelse[0]  # `if not user: raise ... elif user.role != "admin": raise ...`
        if isinstance(n, ast.Assert) and _without_role(n.test, False):
            return True
        if any(isinstance(inner, ast.Return) for inner in ast.walk(n)) and not (isinstance(n, ast.If) and _without_role(n.test, False)):
            return False
    return False


def _gate_guards(fn: ast.AST, target: ast.AST, callee: str, line: int, first_write: int) -> bool:
    """Whether a helper that is given only the caller stops the handler before it writes: it raises for whoever lacks a
    role, or the handler refuses on its answer (``if not is_admin(user): raise ...``, or ``assert`` on it), while
    ``if is_admin(user): return ...`` sends the others on to the work. The call, and the test of its answer, have to run
    whatever the request says."""
    parents = {id(child): node for node in ast.walk(fn) for child in ast.iter_child_nodes(node)}
    calls = _calls_at(fn, callee, line)
    ids = {id(call) for call in calls}
    names = {t.id for n in ast.walk(fn) if isinstance(n, ast.Assign) and (
             id(n.value) in ids or isinstance(n.value, ast.Await) and id(n.value.value) in ids) for t in n.targets if isinstance(t, ast.Name)}

    def about(test: ast.AST) -> bool:
        return any(id(n) in ids or isinstance(n, ast.Name) and n.id in names for n in ast.walk(test))

    def negated(test: ast.AST) -> bool:
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return about(test.operand) and not isinstance(test.operand, ast.BoolOp)
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and about(test):
            other = test.comparators[0]
            false = isinstance(other, ast.Constant) and other.value in (False, None)
            return isinstance(test.ops[0], (ast.Is, ast.Eq)) and false or isinstance(test.ops[0], (ast.IsNot, ast.NotEq)) and not false
        return isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or) and any(negated(v) for v in test.values)

    def always_runs(child: ast.AST) -> bool:
        if child.lineno > first_write:  # type: ignore[attr-defined]
            return False
        while child is not fn:
            node = parents[id(child)]
            if isinstance(node, (ast.If, ast.Assert)):
                runs = child is node.test
            elif isinstance(node, ast.BoolOp):
                runs = child is node.values[0]
            elif isinstance(node, ast.Try):
                runs = child in node.body and all(_refuses(h.body, by_value=True) for h in node.handlers)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                runs = not any(isinstance(item.context_expr, ast.Call) and _call_name(item.context_expr).split(".")[-1] == "suppress"
                               for item in node.items)
            else:
                runs = node is fn or isinstance(node, (ast.Expr, ast.Assign, ast.AnnAssign, ast.NamedExpr, ast.Await, ast.UnaryOp,
                                                       ast.Compare, ast.Subscript, ast.Attribute))
            if not runs:
                return False
            child = node
        return True

    if not calls or not all(always_runs(call) and (
            not isinstance(target, ast.AsyncFunctionDef) or isinstance(parents.get(id(call)), ast.Await)) for call in calls):
        return False
    return _refuses_on_role(target) or any(
        (isinstance(n, ast.Assert) and negated(ast.UnaryOp(ast.Not(), n.test))
         or isinstance(n, ast.If) and negated(n.test) and _refuses(n.body, by_value=True)) and always_runs(n) for n in ast.walk(fn))


def _result_decides(fn: ast.AST, callee: str, line: int) -> bool:
    """Whether the answer of a helper called at ``line`` may change what happens. It does not when it is dropped, or only
    printed, logged, or sent back as data; when the use is unclear, it is taken to."""
    parents = {id(child): node for node in ast.walk(fn) for child in ast.iter_child_nodes(node)}

    def decides(node: ast.AST, seen: Tuple[str, ...]) -> bool:
        child, parent = node, parents.get(id(node))
        while parent is not None:
            if isinstance(parent, ast.Expr):  # dropped, unless another call was given it
                return isinstance(child, ast.Call) and child is not node
            if isinstance(parent, ast.Call) and child is not parent.func and _ONLY_SHOWS.search(_call_name(parent)):
                return False
            if isinstance(parent, ast.JoinedStr) or (isinstance(parent, ast.Dict) and child in parent.values):
                return False
            if isinstance(parent, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
                names = [t.id for t in targets if isinstance(t, ast.Name)]
                if len(names) != len(targets):
                    return True
                read = any(decides(n, seen + (n.id,)) for n in ast.walk(fn)
                           if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in names and n.id not in seen)
                if read or not isinstance(parent, ast.NamedExpr):
                    return read
            if isinstance(parent, ast.stmt):
                return True
            child, parent = parent, parents.get(id(parent))
        return True

    found = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and n.lineno == line and _call_name(n) == callee]
    return not found or any(decides(n, ()) for n in found)


def _split(text: str) -> List[str]:
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return [p for p in parts if p.strip()]


def _dedupe(items: Sequence[str]) -> List[str]:
    seen, out = set(), []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


def _decorator_label(mod: PyModule, d: ast.AST) -> str:
    return re.sub(r"\s+", " ", mod.seg(d))[:100]


# ---------------------------------------------------------------------------
# FastAPI and Flask
# ---------------------------------------------------------------------------


def _router_kind(p: _PyProject, mod: PyModule, var: str) -> Optional[str]:
    """``fastapi`` or ``flask`` for a router. What it was made with decides, in this file or where it is imported from;
    its name is the fallback."""
    m, local = (mod, var) if var in mod.objects else p.resolve_symbol(mod, var)
    obj = m.objects.get(local) if m and local else None
    if m is not None and obj:
        if obj[0] in _FASTAPI_CTORS:
            return "fastapi"
        if obj[0] in _FLASK_CTORS or (obj[0] in _FLASK_API_CTORS + ("namespace",) and "flask" in m.src.lower()):
            return "flask"
    uses_flask = "flask" in mod.src.lower()
    target = mod.imports.get(var)
    if "from fastapi" in mod.src or "import fastapi" in mod.src:
        if var in ("app", "router", "api", "api_router", "self.router", "self.app") or (target and var.endswith("router")):
            return "fastapi"
    if uses_flask:
        if var in ("app", "bp", "blueprint", "api", "ns") or var.endswith(("_bp", "_blueprint", "_ns", "_api")):
            return "flask"
    return None


def _route_text(p: _PyProject, mod: PyModule, node: Optional[ast.AST], depth: int = 0) -> str:
    """The text of a route; parts that cannot be read become ``(dynamic)``."""
    if depth > 20:
        return "(dynamic)"
    if isinstance(node, ast.Constant):
        return str(node.value)
    if isinstance(node, ast.JoinedStr):
        return "".join(_route_text(p, mod, v.value if isinstance(v, ast.FormattedValue) else v, depth + 1) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _route_text(p, mod, node.left, depth + 1) + _route_text(p, mod, node.right, depth + 1)
    if isinstance(node, ast.Call) and len(node.args) == 1 and _call_name(node).split(".")[-1] not in ("getenv", "get"):  # gettext_lazy("about/")
        return _route_text(p, mod, node.args[0], depth + 1)
    if isinstance(node, (ast.Name, ast.Attribute)):
        m, local = p.resolve_symbol(mod, _call_name(node))
        value = m.values.get(local) if m and local else None
        readable = isinstance(value, (ast.JoinedStr, ast.BinOp, ast.Name, ast.Attribute))
        if m is not None and (readable or (isinstance(value, ast.Constant) and isinstance(value.value, (str, int)))):
            return _route_text(p, m, value, depth + 1)
    return "(dynamic)"


def _prefix(p: _PyProject, mod: PyModule, call: ast.Call, *names: str) -> Optional[str]:
    """The mount prefix that one of these keywords gives, or ``None`` when there is none."""
    for name in names:
        node = _kw(call, name)
        if node is not None and not (isinstance(node, ast.Constant) and node.value is None):
            return _route_text(p, mod, node)
    return None


_MAX_MOUNTS = 64  # ways to reach one router that are assessed
_Router = Tuple[str, str]  # (module path, variable)


@dataclass
class _Web:
    """The FastAPI and Flask applications of a project, and how their routers are mounted."""

    p: _PyProject
    b: "_PyBuilder"
    edges: Dict[_Router, List[Tuple[_Router, str, List[_Dep]]]] = field(default_factory=dict)
    contexts: Dict[_Router, List[Tuple[str, List[_Dep], bool]]] = field(default_factory=dict)
    included: Set[_Router] = field(default_factory=set)
    apps: Dict[_Router, Set[_Router]] = field(default_factory=dict)  # the applications that serve a router
    hooks: "_Hooks" = field(default_factory=lambda: _Hooks())
    unread: List[str] = field(default_factory=list)
    unread_routers: List[str] = field(default_factory=list)

    def mount(self, parent: _Router, child: _Router, prefix: str, deps: List[_Dep]) -> None:
        self.edges.setdefault(parent, []).append((child, prefix, deps))
        self.included.add(child)

    def own(self, router: _Router) -> Tuple[str, List[_Dep]]:
        """Prefix and dependencies a router was created with. A mounted blueprint's prefix is part of its mount."""
        mod = self.p.modules.get(router[0])
        obj = mod.objects.get(router[1]) if mod else None
        if mod is None or not obj:
            return "", []
        prefix = _prefix(self.p, mod, obj[1], "prefix", "url_prefix") or ""
        if obj[0] in _BLUEPRINTS and router in self.included:
            prefix = ""
        return prefix, _dep_list(self.p, mod, _kw(obj[1], "dependencies"))

    def expand(self, node: _Router, prefix: str, deps: List[_Dep], path: Tuple[_Router, ...]) -> None:
        if len(path) > 6 or node in path:
            return
        found = self.contexts.setdefault(node, [])
        if any((prefix, [d[0] for d in deps]) == (known, [d[0] for d in kdeps]) for known, kdeps, _ in found):
            return
        if len(found) >= _MAX_MOUNTS:
            self.p.note(f"{node[0]}: `{node[1]}` is mounted in more than {_MAX_MOUNTS} ways; the rest were not assessed.")
            return
        found.append((prefix, deps, True))
        self.apps.setdefault(node, set()).add(path[0] if path else node)
        own_prefix, own_deps = self.own(node)
        for child, eprefix, edeps in self.edges.get(node, ()):
            self.expand(child, "".join(x.rstrip("/") for x in (prefix, own_prefix, eprefix)), deps + own_deps + edeps, path + (node,))


def _resolve_router(p: _PyProject, mod: PyModule, name: str) -> Optional[_Router]:
    """The router that ``name`` stands for: a module-level object, or ``instance.router`` of a project class."""
    cmod, local = p.resolve_symbol(mod, name)
    if cmod is None:
        return None
    if local is None:
        local = "router" if "router" in cmod.objects else ("bp" if "bp" in cmod.objects else next(iter(cmod.objects), None))
        return (cmod.path, local) if local else None
    if local not in cmod.objects:
        owner, _, attr = local.partition(".")
        klass = _call_name(cmod.objects[owner][1]) if owner in cmod.objects else owner
        kmod, kname = p.resolve_symbol(cmod, klass)
        if attr and kmod is not None and kname in kmod.classes and f"self.{attr}" in kmod.objects:
            return kmod.path, f"self.{attr}"
        for var, (ctor, _) in cmod.objects.items():
            if ctor in _FASTAPI_CTORS + _FLASK_CTORS and len(cmod.objects) == 1:
                local = var
    return cmod.path, local


def _web_mounts(web: _Web, mod: PyModule) -> None:
    """Record how routers, blueprints, APIs, and namespaces are mounted."""
    p = web.p
    for var, (ctor, call) in mod.objects.items():
        if ctor in _FLASK_API_CTORS and call.args and "flask" in mod.src.lower():  # api = Api(app)
            parent = _resolve_router(p, mod, _call_name(call.args[0])) if ctor == "Api" else None
            if parent:
                web.mount(parent, (mod.path, var), "", [])
        elif ctor == "namespace" and isinstance(call.func, ast.Attribute):  # ns = api.namespace("users", path="/users")
            parent = _resolve_router(p, mod, _call_name(call.func.value))
            if parent:
                web.mount(parent, (mod.path, var), _namespace_path(p, mod, call), [])
    for node in ast.walk(mod.tree):  # type: ignore[arg-type]
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or not node.args:
            continue
        receiver = _call_name(node.func.value)
        if node.func.attr in ("include_router", "register_blueprint", "add_namespace"):
            child = _resolve_router(p, mod, _call_name(node.args[0]))
            if child is None:
                continue
            prefix = _prefix(p, mod, node, "prefix", "url_prefix")
            cmod = p.modules[child[0]]
            ctor, call = cmod.objects.get(child[1], ("", None))
            if node.func.attr == "add_namespace":
                prefix = _prefix(p, mod, node, "path") or (_route_text(p, mod, node.args[1]) if len(node.args) > 1 else None) or (
                    _namespace_path(p, cmod, call) if call else "")
            elif prefix is None and ctor in _BLUEPRINTS and call is not None:
                prefix = _prefix(p, cmod, call, "url_prefix")
            parent = _resolve_router(p, mod, receiver) if receiver not in mod.objects else None
            web.mount(parent or (mod.path, receiver), child, prefix or "", _dep_list(p, mod, _kw(node, "dependencies")))
        elif node.func.attr == "init_app" and mod.objects.get(receiver, ("",))[0] == "Api":
            parent = _resolve_router(p, mod, _call_name(node.args[0]))
            if parent:
                web.mount(parent, (mod.path, receiver), "", [])


def _namespace_path(p: _PyProject, mod: PyModule, call: ast.Call) -> str:
    """Flask-RESTX serves a namespace under its name unless it has a path."""
    path = _prefix(p, mod, call, "path")
    if path is not None:
        return path
    name = _str(call.args[0]) if call.args else None
    return f"/{name}" if name else ""


def _web_routes(p: _PyProject, b: "_PyBuilder") -> None:
    web = _Web(p, b)
    modules = [m for m in sorted(p.modules.values(), key=lambda m: m.path) if m.tree is not None]
    for mod in modules:
        with guard(p.errors, mod.path, "router extraction"):
            _web_mounts(web, mod)
    for mod in modules:
        with guard(p.errors, mod.path, "hook extraction"):
            _module_hooks(p, mod, web.hooks)
    for mod in modules:
        for var, (ctor, _) in mod.objects.items():
            if ctor in ("FastAPI", "Flask", "Quart") and (mod.path, var) not in web.included:
                web.expand((mod.path, var), "", [], ())
    for mod in modules:
        with guard(p.errors, mod.path, "route extraction"):
            for reg in _registrations(web, mod):
                _emit_routes(web, reg)
    p.unread_routes += len(web.unread) + len(web.unread_routers)
    if web.unread_routers:
        p.note(f"{len(web.unread_routers)} routes are declared on an application or router that could not be found; they were not assessed "
               f"(first: {web.unread_routers[0]}).")
    if web.unread:
        p.note(f"{len(web.unread)} route registrations point at handlers that could not be read; their endpoints were not assessed "
               f"(first: {web.unread[0]}).")


@dataclass
class _Hooks:
    """What runs before every request of an application (``app``) or of one blueprint (``own``)."""

    app: Dict[_Router, List["_Hook"]] = field(default_factory=dict)
    own: Dict[_Router, List["_Hook"]] = field(default_factory=dict)
    middleware: Dict[_Router, List[str]] = field(default_factory=dict)  # evidence that HTTP middleware may authenticate


@dataclass
class _Hook:
    """A function registered with ``before_request``, and the decorators that wrapped it before that."""

    mod: PyModule
    fn: Optional[ast.AST]
    decorators: List[Tuple[PyModule, ast.AST]] = field(default_factory=list)


def _module_hooks(p: _PyProject, mod: PyModule, hooks: _Hooks) -> None:
    def add(call: str, hook: _Hook) -> None:
        var, _, kind = call.rpartition(".")
        m, local = p.resolve_symbol(mod, var)
        key = (m.path, local) if m and local else (mod.path, var)
        ctor = m.objects.get(local, ("",))[0] if m and local else ""
        # `current_app` hooks and unknown receivers belong to the application of this module.
        target = hooks.app if kind == "before_app_request" or ctor in ("Flask", "Quart") or var == "app" else hooks.own
        target.setdefault(key, []).append(hook)

    for node in ast.walk(mod.tree):  # type: ignore[arg-type]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for i, d in enumerate(node.decorator_list):
                name = _call_name(d)
                if name.endswith((".before_request", ".before_app_request")):
                    add(name, _Hook(mod, node, [(mod, below) for below in node.decorator_list[i + 1:]]))
                elif name.endswith(".middleware") and isinstance(d, ast.Call) and d.args and _str(d.args[0]) == "http":
                    code, off = _body_code(mod, node)
                    body = analyze_body(code, "python", id_params=[], identity_vars=[], line_offset=off, config=p.config)
                    if body.authn or body.forbids:
                        hooks.middleware.setdefault((mod.path, name.rpartition(".")[0]), []).append(
                            f"HTTP middleware {node.name} may authenticate ({mod.path}:{node.lineno})")
        elif isinstance(node, ast.Call) and node.args:
            name = _call_name(node)
            if name.endswith((".before_request", ".before_app_request")):
                wrappers, target = _unwrap(mod, node.args[0])
                fmod, fn = p.resolve_func(mod, _call_name(target))
                if fmod is not None and fn is not None:
                    add(name, _Hook(fmod, fn, wrappers + [(fmod, d) for d in fn.decorator_list]))  # type: ignore[attr-defined]
                elif wrappers:
                    add(name, _Hook(mod, None, wrappers))
            elif name.endswith(".add_middleware"):
                klass = _call_name(node.args[0])
                if set(name_words(klass)) & {"auth", "authentication", "jwt", "bearer", "oauth", "login", "token"}:
                    hooks.middleware.setdefault((mod.path, name.rpartition(".")[0]), []).append(
                        f"HTTP middleware {klass} may authenticate ({mod.path}:{node.lineno})")


def _unwrap(mod: PyModule, node: ast.AST) -> Tuple[List[Tuple[PyModule, ast.AST]], ast.AST]:
    """The decorators applied as calls in ``login_required(limit(5)(view))``, and what they wrap."""
    wrappers: List[Tuple[PyModule, ast.AST]] = []
    while isinstance(node, ast.Call) and not _call_name(node).endswith(".as_view") and node.args:
        wrappers.append((mod, node.func))
        node = node.args[0]
    return wrappers, node


@dataclass
class _Registration:
    """One ``@router.get(...)``, ``add_api_route(...)``, ``add_url_rule(...)``, or ``add_resource(...)``."""

    mod: PyModule  # where it is written
    call: ast.Call
    router: str
    kind: str
    path: str
    methods: List[str]
    fn_mod: PyModule
    fn: ast.AST
    applied: List[Tuple[PyModule, ast.AST]] = field(default_factory=list)  # decorators applied in another way


def _registrations(web: _Web, mod: PyModule) -> Iterator[_Registration]:
    for node in ast.walk(mod.tree):  # type: ignore[arg-type]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for d in node.decorator_list:
                if not isinstance(d, ast.Call) or not isinstance(d.func, ast.Attribute):
                    continue
                var, verb = _call_name(d.func.value), d.func.attr
                kind = _router_kind(web.p, mod, var) if verb in _HTTP + ("route", "api_route", "websocket") else None
                target = d.args[0] if d.args else _kw(d, "path") or _kw(d, "rule")
                if kind is None and verb in _HTTP + ("route", "api_route") and _unknown_router(web.p, mod, var, target):
                    web.unread_routers.append(f"{mod.path}:{d.lineno}")
                if kind is None or target is None:
                    continue
                path = _route_text(web.p, mod, target)
                if isinstance(node, ast.ClassDef):
                    if verb == "route":
                        yield from _class_registrations(web, mod, d, var, [path], mod, node, [])
                    continue
                methods = _methods(mod, _kw(d, "methods"), "GET") if verb in ("route", "api_route") else [verb.upper()]
                yield _Registration(mod, d, var, kind, path, methods, mod, node)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            with guard(web.p.errors, f"{mod.path}:{node.lineno}", "route extraction"):
                yield from _call_registrations(web, mod, node, _call_name(node.func.value), node.func.attr)


def _unknown_router(p: _PyProject, mod: PyModule, var: str, target: Optional[ast.AST]) -> bool:
    """Whether a decorator looks like a route on an object that the scan has no definition of, as in ``@server.get("/x")``."""
    if not (_str(target) or "").startswith("/"):
        return False
    m, local = p.resolve_symbol(mod, var)
    if m is None or not local:
        return True
    made_by = m.objects.get(local)
    return made_by is not None and p.resolve_func(m, _call_name(made_by[1]))[1] is not None


def _call_registrations(web: _Web, mod: PyModule, call: ast.Call, var: str, verb: str) -> Iterator[_Registration]:
    if verb not in ("add_api_route", "add_url_rule", "add_resource"):
        return
    kind = _router_kind(web.p, mod, var) or ("fastapi" if verb == "add_api_route" else "flask")
    if verb == "add_resource":
        view: Optional[ast.AST] = call.args[0] if call.args else None
        paths = [_route_text(web.p, mod, a) for a in call.args[1:]]
    else:
        target = call.args[0] if call.args else _kw(call, "path") or _kw(call, "rule")
        paths = [_route_text(web.p, mod, target)] if target is not None else []
        at = 1 if verb == "add_api_route" else 2
        view = _kw(call, "endpoint" if verb == "add_api_route" else "view_func") or (call.args[at] if len(call.args) > at else None)
    if view is None or not paths:
        return
    applied, view = _unwrap(mod, view)
    name = _call_name(view)
    name = name[: -len(".as_view")] if name.endswith(".as_view") else name
    cmod, local = web.p.resolve_symbol(mod, name)
    if cmod is not None and local in cmod.classes:
        yield from _class_registrations(web, mod, call, var, paths, cmod, cmod.classes[local], applied)
        return
    fmod, fn = web.p.resolve_func(mod, name)
    if fn is None and name.startswith("self."):
        found = [f for key, f in mod.funcs.items() if key.endswith(name[len("self"):])]
        fmod, fn = (mod, found[0]) if len(found) == 1 else (None, None)
    if fmod is None or fn is None:
        if not web.p.is_external(mod, name):
            web.unread.append(f"{mod.path}:{call.lineno}")
        return
    for path in paths:
        yield _Registration(mod, call, var, kind, path, _methods(mod, _kw(call, "methods"), "GET"), fmod, fn, applied)


def _class_registrations(web: _Web, mod: PyModule, call: ast.Call, var: str, paths: Sequence[str], cmod: PyModule, klass: ast.ClassDef,
                         applied: List[Tuple[PyModule, ast.AST]]) -> Iterator[_Registration]:
    """The methods of a Flask ``MethodView`` or an API ``Resource``."""
    view = _view_class(web.p, cmod, klass)
    shared = list(applied)
    per_verb: Dict[str, List[Tuple[PyModule, ast.AST]]] = {}
    for attr in ("decorators", "method_decorators"):
        where, value = _chain_attr(view.chain, attr)
        if where is None:
            continue
        if isinstance(value, (ast.List, ast.Tuple)):
            shared = shared + [(where, e) for e in value.elts]
        elif attr == "method_decorators" and isinstance(value, ast.Dict):
            for k, v in zip(value.keys, value.values):
                key = _str(k)
                if key and isinstance(v, (ast.List, ast.Tuple)):
                    per_verb.setdefault(key.lower(), []).extend((where, e) for e in v.elts)
    only = _methods(mod, _kw(call, "methods"), "") if _kw(call, "methods") is not None else []
    for verb in _HTTP:
        if verb in view.methods and (not only or verb.upper() in only or "ANY" in only):
            verb_applied = shared + per_verb.get(verb, [])
            for path in paths:
                yield _Registration(mod, call, var, "flask", path, [verb.upper()], view.owners[verb], view.methods[verb], verb_applied)


def _emit_routes(web: _Web, reg: _Registration) -> None:
    """One entrypoint per method and per way the router is mounted."""
    router = _resolve_router(web.p, reg.mod, reg.router) if reg.router not in reg.mod.objects else (reg.mod.path, reg.router)
    if router is None or router[1] not in web.p.modules[router[0]].objects:
        router = (reg.mod.path, reg.router)
    own_prefix, own_deps = web.own(router)
    ctor = web.p.modules[router[0]].objects.get(router[1], ("", None))[0]
    ctxs = web.contexts.get(router) or [("", [], ctor in ("FastAPI", "Flask", "Quart"))]
    served_by = web.apps.get(router) or {router}
    hooks = web.hooks
    before = list(hooks.own.get(router, []))
    for app in served_by:
        before += hooks.app.get(app, [])
        for other, app_hooks in hooks.app.items():  # `bp.before_app_request` runs for every request of the application
            if other != app and app in (web.apps.get(other) or ()):
                before += app_hooks
    if not any(app in hooks.app for app in served_by):
        before += hooks.app.get((reg.mod.path, "app"), [])
    maybe = [ev for app in served_by | {router} for ev in hooks.middleware.get(app, [])]
    for prefix, inherited, resolved in ctxs:
        path = _join(prefix.rstrip("/") + own_prefix, reg.path)
        for method in reg.methods:
            with guard(web.p.errors, f"{reg.mod.path}:{reg.call.lineno}", "route extraction"):
                _emit_web(web, reg, method, path, inherited + own_deps, before, resolved, maybe)


def _emit_web(web: _Web, reg: _Registration, method: str, path: str, router_deps: List[_Dep], hooks: List[_Hook],
              resolved: bool, maybe: Sequence[str]) -> None:
    p, b, mod, fn, deco, kind = web.p, web.b, reg.fn_mod, reg.fn, reg.call, reg.kind
    info = _DepInfo()
    for dep, dmod in router_deps + _dep_list(p, reg.mod, _kw(deco, "dependencies")):
        info.names.append(dep)
        a, z, ev = _classify_dep(p, dmod, dep)
        _merge_dep(info, a, z, ev)
    decorators = fn.decorator_list  # type: ignore[attr-defined]
    registered = decorators.index(deco) if deco in decorators else -1
    for i, d in enumerate(decorators):
        name = _call_name(d)
        if d is deco or name.endswith((".route", ".get", ".post", ".put", ".patch", ".delete", ".api_route")):
            continue
        label = _decorator_label(mod, d)
        a, z, ev = _classify_dep(p, mod, label, decorator=True)
        if i < registered:
            # Decorators apply from the bottom up, so the route was registered before this one wrapped the function.
            if a != "none" or z != "none":
                info.evidence.append(f"{label} is above the route decorator and has no effect")
            continue
        info.names.append(label)
        _merge_dep(info, a, z, ev)
    for dmod, d in reg.applied:
        label = _decorator_label(dmod, d)
        info.names.append(label)
        _merge_dep(info, *_classify_dep(p, dmod, label, decorator=True))
    for hook in hooks:
        label = f"before_request {getattr(hook.fn, 'name', '(lambda)')}"
        for verdict in _body_checks(p, hook.mod, hook.fn, label) if hook.fn is not None else []:
            _merge_dep(info, *verdict)
        for dmod, d in hook.decorators:
            a, z, ev = _classify_dep(p, dmod, _decorator_label(dmod, d), decorator=True)
            _merge_dep(info, a, z, [f"{label}: {e}" for e in ev])
    for evidence in maybe:
        _merge_dep(info, "unknown", "none", [evidence])

    ids = _id_params_from_path(path)
    identity: List[str] = []
    request_vars: List[str] = []
    validated: List[str] = []
    missing: Dict[str, Optional[str]] = {}
    for a, dflt in _parameters(fn):
        if a.arg in ("self", "cls"):
            continue
        header = _header_parameter(a, dflt)
        if header:
            missing[a.arg] = header
        declared = _declared_deps(p, mod, a, dflt)
        if declared:
            for dn, dmod in declared:
                info.names.append(dn)
                da, dz, dev = _classify_dep(p, dmod, dn)
                _merge_dep(info, da, dz, dev)
                missing[a.arg] = "absent" if da == "public" else None
                # What an authentication dependency returns is the caller; a connection or service object is not.
                if da in ("enforced", "public") or (da == "unknown" and set(name_words(dn)) & {"user", "principal", "identity"}):
                    identity.append(a.arg)
            continue
        if a.arg in ids:
            continue
        ann = _ann_name(a.annotation)
        if isinstance(dflt, ast.Call) and _call_name(dflt).split(".")[-1] in ("Query", "Header", "Cookie", "Form", "File"):
            request_vars.append(a.arg)
        elif isinstance(dflt, ast.Call) and _call_name(dflt).split(".")[-1] == "Body":
            (validated if ann and ann not in _BUILTIN_TYPES else request_vars).append(a.arg)
        elif ann and ann[:1].isupper() and ann not in _BUILTIN_TYPES:
            validated.append(a.arg)
        elif ann in ("dict", "Dict", "Any") or (not ann and kind == "fastapi"):
            request_vars.append(a.arg)
    if kind == "flask":
        identity.append("current_user")
    run = _NoCredential(p, mod, fn, missing, users=[name for name, state in missing.items() if state == "absent" and name in identity])
    if run.denied and run.certain:
        identity += sorted(name for name in run.callers if name not in identity and not _CREDENTIAL_NAME.search(name))
    body, via, unresolved = b.analyze(mod, fn, id_params=ids, identity_vars=identity, request_vars=request_vars, validated_vars=validated)
    tags: List[str] = []
    if kind == "fastapi" and _kw(deco, "response_model") is None and getattr(fn, "returns", None) is None:
        code, _ = _body_code(mod, fn)
        rets = re.findall(r"^\s*return\s+(\w+)\s*$", code, re.M)
        user_vars = set(identity) | {op_var for op_var in re.findall(r"^\s*(\w+)\s*=\s*.*\b(?:User|Account|Member|Profile)\b", code, re.M)}
        if any(r in user_vars for r in rets):
            tags.append("returns-identity-object")
    elif kind == "fastapi" and _kw(deco, "response_model") is None and _USER_LIKE.search(_ann_name(getattr(fn, "returns", None)) or ""):
        code, _ = _body_code(mod, fn)
        if re.search(r"^\s*return\s+\w+\s*$", code, re.M):
            tags.append("returns-identity-object")
    ep = b.make(
        method=method, path=path, framework=kind, mod=mod, fn=fn,
        line=deco.lineno if deco in decorators else fn.lineno, handler=fn.name,  # type: ignore[attr-defined]
        deps=info, body=body, via=via, unresolved=unresolved, chain_resolved=resolved, id_params=ids, extra_tags=tags, run=run,
    )
    b.out.append(ep)


# ---------------------------------------------------------------------------
# Django and DRF
# ---------------------------------------------------------------------------


_COMPUTED = "(computed)"  # a setting or list entry whose value the scan cannot read


def _known(node: Optional[ast.AST]) -> Any:
    """Like ``_literal``, element by element: entries that cannot be read become ``_COMPUTED``."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [_known(e) for e in node.elts]
    if isinstance(node, ast.Dict):
        out = {_literal(k): _known(v) for k, v in zip(node.keys, node.values) if k is not None}
        if any(k is None for k in node.keys):
            out.setdefault("DEFAULT_PERMISSION_CLASSES", _COMPUTED)
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _known(node.left), _known(node.right)
        return (left if isinstance(left, list) else [_COMPUTED]) + (right if isinstance(right, list) else [_COMPUTED])
    if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(getattr(node, "ctx", None), ast.Load):
        return _call_name(node) if _call_name(node).rsplit(".", 1)[-1] in _DRF_PERMS else _COMPUTED
    return _COMPUTED


def _settings_rank(path: str) -> int:
    """Test and development settings give way to the base settings, and those to production's."""
    name = path.rsplit("/", 1)[-1].lower()
    return 0 if re.search(r"test|local|dev|debug|example|sample|\bci\b", name) else 2 if re.search(r"prod|live|deploy", name) else 1


def _settings(p: _PyProject, modules: Optional[Sequence[PyModule]] = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    serializers: List[Tuple[str, int, str]] = []
    for mod in sorted(p.modules.values() if modules is None else modules, key=lambda m: (_settings_rank(m.path), m.path)):
        if mod.tree is not None:
            with guard(p.errors, mod.path, "settings extraction"):
                _module_settings(mod, out, serializers)
    rest = out.get("REST_FRAMEWORK")
    if rest is not None:
        known = rest.known if isinstance(rest.known, dict) else {"DEFAULT_PERMISSION_CLASSES": _COMPUTED}
        for key in ("DEFAULT_PERMISSION_CLASSES", "DEFAULT_THROTTLE_CLASSES", "DEFAULT_PAGINATION_CLASS", "DEFAULT_AUTHENTICATION_CLASSES"):
            out[key] = known.get(key)
    out["serializers_all_fields"] = sorted(serializers)
    return out


def _holds_settings(mod: PyModule) -> bool:
    return mod.path.endswith("settings.py") or "/settings/" in "/" + mod.path or "INSTALLED_APPS" in mod.src


def _nearest(path: str, roots: Iterable[str]) -> Optional[str]:
    """The innermost of ``roots`` that holds ``path``."""
    return max((r for r in roots if not r or path.startswith(r + "/")), key=len, default=None)


def _django_projects(p: _PyProject) -> Dict[str, Dict[str, Any]]:
    """Settings by project directory when the scan holds several Django projects, and nothing otherwise. A project is
    the directory of its ``manage.py``, or the one that its ``ROOT_URLCONF`` is relative to."""
    manage = [path.rpartition("/")[0] for path in p.modules if path.rpartition("/")[2] == "manage.py"]
    held = [m for m in p.modules.values() if m.tree is not None and _holds_settings(m)]
    roots: Set[str] = set()
    for mod in held:
        if not {"INSTALLED_APPS", "ROOT_URLCONF"} & set(mod.values):
            continue
        root = _nearest(mod.path, manage)
        urlconf = _str(mod.values.get("ROOT_URLCONF"))
        urls = p.module(urlconf, mod) if root is None and urlconf else None
        if urls is not None and urlconf is not None and urls.dotted.endswith(urlconf):
            root = urls.dotted[: -len(urlconf)].rstrip(".").replace(".", "/")
        if root is not None:
            roots.add(root)
    if len(roots) < 2:
        return {}
    return {root: _settings(p, [m for m in held if _nearest(m.path, roots) in (root, None)]) for root in sorted(roots)}


def _module_settings(mod: PyModule, out: Dict[str, Any], serializers: List[Tuple[str, int, str]]) -> None:
    if _holds_settings(mod):
        for node in mod.tree.body:  # type: ignore[union-attr]
            if not isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) or node.value is None:
                continue
            for t in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if not isinstance(t, ast.Name) or t.id not in _SETTINGS_KEYS:
                    continue
                value, known = _literal(node.value), _known(node.value)
                if isinstance(node, ast.AugAssign):
                    before = out.get(t.id)
                    value = None
                    known = (before.known if before and isinstance(before.known, list) else [_COMPUTED]) + (known if isinstance(known, list) else [_COMPUTED])
                out[t.id] = Setting(value, node.lineno, mod.path, mod.line_text(node.lineno).strip(), known)
        out.setdefault("_settings_files", []).append(mod.path)
    if "serializers" not in mod.src:
        return
    for node in ast.walk(mod.tree):  # type: ignore[arg-type]
        if not isinstance(node, ast.ClassDef) or node.name != "Meta":
            continue
        model = None
        all_line = None
        for item in node.body:
            if isinstance(item, ast.Assign) and isinstance(item.targets[0], ast.Name):
                if item.targets[0].id == "model":
                    model = _call_name(item.value) or None
                if item.targets[0].id == "fields" and _str(item.value) == "__all__":
                    all_line = item.lineno
        if all_line:
            serializers.append((mod.path, all_line, model or "?"))


# What a condition or a function returns, in three values: True, False, or None when the scan cannot tell.
_Atom = Callable[[ast.AST, Dict[str, List[ast.AST]]], Optional[bool]]
_Env = Dict[str, List[ast.AST]]


def _truth(node: Optional[ast.AST], atom: _Atom, env: _Env, depth: int = 0) -> Optional[bool]:
    if node is None:
        return False
    known = atom(node, env) if depth < 12 else None
    if known is not None or depth >= 12:
        return known
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        inner = _truth(node.operand, atom, env, depth + 1)
        return None if inner is None else not inner
    if isinstance(node, ast.BoolOp):
        values = [_truth(v, atom, env, depth + 1) for v in node.values]
        decisive = isinstance(node.op, ast.Or)
        return decisive if decisive in values else None if None in values else not decisive
    if isinstance(node, ast.Call) and _call_name(node) == "bool" and len(node.args) == 1:
        return _truth(node.args[0], atom, env, depth + 1)
    if isinstance(node, ast.IfExp):
        test = _truth(node.test, atom, env, depth + 1)
        if test is None:
            yes, no = _truth(node.body, atom, env, depth + 1), _truth(node.orelse, atom, env, depth + 1)
            return yes if yes is no else None
        return _truth(node.body if test else node.orelse, atom, env, depth + 1)
    if isinstance(node, ast.Name) and env.get(node.id):
        values = [_truth(v, atom, {**env, node.id: []}, depth + 1) for v in env[node.id]]
        return values[0] if all(v is values[0] for v in values) else None
    return None


def _returns(stmts: Sequence[ast.stmt], atom: _Atom, env: _Env, depth: int = 0) -> Tuple[List[Tuple[Optional[ast.AST], _Env]], bool]:
    """(what these statements may return, whether they can run to their end), following only branches that may be taken."""
    out: List[Tuple[Optional[ast.AST], _Env]] = []
    for s in stmts:
        if isinstance(s, ast.Return):
            return out + [(s.value, dict(env))], False
        if isinstance(s, ast.Raise):
            return out, False
        if isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None:
            for t in s.targets if isinstance(s, ast.Assign) else [s.target]:
                if isinstance(t, ast.Name):
                    env[t.id] = [s.value]
        elif isinstance(s, ast.If) and depth < 12:
            test = _truth(s.test, atom, env)
            branches = [s.body] if test else [s.orelse] if test is False else [s.body, s.orelse]
            after: List[_Env] = []
            for branch in branches:
                inner = dict(env)
                found, reaches_end = _returns(branch, atom, inner, depth + 1)
                out += found
                if reaches_end:
                    after.append(inner)
            if not after:
                return out, False
            for name in set().union(*after):
                env[name] = [v for e in after for v in e.get(name, [])]
        elif depth < 12 and not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            parts = [getattr(s, block, []) for block in ("body", "orelse", "finalbody")]
            parts += [h.body for h in getattr(s, "handlers", []) + getattr(s, "cases", [])]
            inner_returns = [_returns(part, atom, dict(env), depth + 1) for part in parts if isinstance(part, list) and part]
            for found, _ in inner_returns:
                out += found
            if isinstance(s, (ast.With, ast.AsyncWith, ast.Try)) and inner_returns and not any(end for _, end in inner_returns):
                return out, False
    return out, True


@dataclass
class _Perm:
    """What DRF permission classes require for one HTTP method, and in addition for the object a view fetches."""

    authn: str = "none"
    authz: str = "none"
    obj_authn: str = "none"
    obj_authz: str = "none"
    evidence: List[str] = field(default_factory=list)

    def both(self, other: "_Perm") -> "_Perm":
        return self._combine(other, max)

    def either(self, other: "_Perm") -> "_Perm":
        return self._combine(other, min)

    def _combine(self, other: "_Perm", pick: Callable[..., str]) -> "_Perm":
        return _Perm(
            pick(self.authn, other.authn, key=_DEP_STRENGTH.__getitem__), pick(self.authz, other.authz, key=_AUTHZ_RANK.__getitem__),
            pick(self.obj_authn, other.obj_authn, key=_DEP_STRENGTH.__getitem__), pick(self.obj_authz, other.obj_authz, key=_AUTHZ_RANK.__getitem__),
            self.evidence + other.evidence)


_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
_READS_CALLER = re.compile(r"\brequest\s*\.\s*(?:user|auth|META|headers|COOKIES|session|GET|query_params|data)\b|\(\s*request\b|,\s*request\b")
_ONLY_SIGNED_IN = re.compile(r"is_authenticated|is_anonymous")
_SAYS_MORE = re.compile(r"is_staff|is_superuser|role|group|has_perm|perm|owner|admin|member|tenant|scope|==|\bin\b")


@dataclass
class _Request:
    """The request a permission is evaluated for."""

    method: str
    action: Optional[str] = None


def _compared(node: ast.Compare, value: str) -> Optional[bool]:
    """Whether ``value`` satisfies ``x == 'a'``, ``x in ('a', 'b')``, or ``x in SAFE_METHODS``."""
    if len(node.ops) != 1:
        return None
    right, op = node.comparators[0], node.ops[0]
    if isinstance(right, (ast.Name, ast.Attribute)) and _call_name(right).endswith("SAFE_METHODS"):
        options: Any = _SAFE_METHODS
    else:
        options = _literal(right)
    if isinstance(options, str):
        options = (options,) if isinstance(op, (ast.Eq, ast.NotEq)) else None
    if not isinstance(options, (list, tuple, set, frozenset)):
        return None
    if isinstance(op, (ast.Eq, ast.In)):
        return value in options
    return value not in options if isinstance(op, (ast.NotEq, ast.NotIn)) else None


def _dotted_in(node: ast.AST, env: _Env) -> str:
    """Dotted name of ``node`` with a local alias such as ``user = request.user`` replaced."""
    name = _call_name(node)
    root, _, rest = name.partition(".")
    values = env.get(root) or []
    if len(values) == 1 and isinstance(values[0], (ast.Name, ast.Attribute)):
        name = ".".join(x for x in (_call_name(values[0]), rest) if x)
    return name[len("self."):] if name.startswith("self.request") else name


def _request_atom(request: _Request, anonymous: bool = False, inherited: Optional[_Perm] = None) -> _Atom:
    """Conditions known for ``request``. With ``anonymous``, also what a caller who is not signed in satisfies."""

    def atom(node: ast.AST, env: _Env) -> Optional[bool]:
        if isinstance(node, ast.Compare):
            left = _dotted_in(node.left, env)
            if left == "request.method":
                return _compared(node, request.method)
            if left in ("self.action", "view.action") and request.action:
                return _compared(node, request.action)
            sides = [left] + [_dotted_in(c, env) for c in node.comparators]
            if anonymous and any(s.startswith("request.user") for s in sides) and isinstance(node.ops[0], (ast.Eq, ast.In, ast.Is)):
                return False if not any(isinstance(c, ast.Constant) and c.value is None for c in node.comparators) else None
            return None
        if not anonymous or not isinstance(node, (ast.Attribute, ast.Call)):
            return None
        name = _dotted_in(node, env)
        if name.endswith("super.has_permission") or name.endswith("super.has_object_permission"):
            return inherited is None or inherited.authn in ("none", "public")
        if name == "request.user.is_anonymous":
            return True
        if name.startswith("request.user.") or (name == "request.auth" and isinstance(node, ast.Attribute)):
            return False
        return None

    return atom


def _allows_anonymous(fn: ast.AST, request: _Request, inherited: _Perm) -> Optional[bool]:
    atom = _request_atom(request, anonymous=True, inherited=inherited)
    found, reaches_end = _returns(fn.body, atom, {})  # type: ignore[attr-defined]
    results = [_truth(value, atom, env) for value, env in found] + ([False] if reaches_end else [])
    return results[0] if results and all(r is results[0] for r in results) else None if results else False


def _drf_perm(name: str, request: _Request) -> Optional[_Perm]:
    """A permission class that ships with DRF or a common package."""
    entry = _DRF_PERMS.get(name)
    if entry is None:
        return None
    authn, authz, reads = entry
    if reads and request.method in _SAFE_METHODS:
        authn, authz = reads, "none"
    out = _Perm(authn, authz if authz != "resource" else "none", "none", authz if authz == "resource" else "none", [f"{name} (DRF permission class)"])
    return out


def _perm_class(p: _PyProject, mod: PyModule, name: str, request: _Request, depth: int = 0) -> _Perm:
    name = name.strip()
    last = name.split(".")[-1]
    cmod, local = p.resolve_symbol(mod, name)
    if cmod is None and "." in name:  # a dotted path in settings
        parent = p.module(name.rpartition(".")[0], mod)
        cmod, local = (parent, last) if parent else (None, None)
    klass = cmod.classes.get(local) if cmod and local else None
    if klass is None or depth > 4:
        shipped = _drf_perm(last, request)
        if shipped is not None:
            return shipped
        if cmod and local in cmod.values and depth <= 4:  # `IsStaffOrOwner = IsAdminUser | IsOwner`
            return _perm_list(p, cmod, cmod.values[local], request, depth=depth + 1)
        authn, authz, ev = classify_names([last], p.config, "python")
        if authn == "none" and authz == "none" and last:
            authn, authz, ev = "enforced", "permission", [f"{last} (permission class)"]
        return _Perm(authn, authz, evidence=ev)
    inherited = _Perm()
    own: Dict[str, Tuple[PyModule, ast.AST]] = {}
    for bmod, k in reversed(_class_chain(p, cmod, klass)):
        for base in k.bases:
            shipped = _drf_perm(_call_name(base).split(".")[-1], request)
            if shipped is not None:
                inherited = inherited.both(shipped)
        for item in k.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                own[item.name] = (bmod, item)
    out = _Perm(inherited.authn, inherited.authz, inherited.obj_authn, inherited.obj_authz, list(inherited.evidence))
    if "has_permission" in own:
        out.authn, out.authz, ev = _perm_method(p, *own["has_permission"], request, inherited, last)
        out.evidence = ev
    if "has_object_permission" in own:
        out.obj_authn, level, ev = _perm_method(p, *own["has_object_permission"], request, inherited, last)
        out.obj_authz = "resource" if level != "none" or out.obj_authn == "enforced" else "none"
        out.evidence += ev
    return out


def _perm_method(p: _PyProject, mod: PyModule, fn: ast.AST, request: _Request, inherited: _Perm, name: str) -> Tuple[str, str, List[str]]:
    code, _ = _body_code(mod, fn)
    method = fn.name  # type: ignore[attr-defined]
    where = f"{mod.path}:{fn.lineno}"  # type: ignore[attr-defined]
    allowed = _allows_anonymous(fn, request, inherited)
    if allowed:
        conditional = re.search(r"\brequest\.method\b|\bSAFE_METHODS\b|\bview\.action\b", code)
        return ("public", "none", [f"{name}.{method} lets anyone {request.method} ({where})"]) if conditional else (
            "none", "none", [f"{name}.{method} allows every request ({where})"])
    if allowed is None and not _READS_CALLER.search(code) and "super()" not in code:
        return "unknown", "none", [f"{name}.{method} does not look at the caller ({where})"]
    signed_in_only = _ONLY_SIGNED_IN.search(code) and not _SAYS_MORE.search(_ONLY_SIGNED_IN.sub("", code))
    return "enforced", "none" if signed_in_only and allowed is False else "permission", [f"{name}.{method} ({where})"]


def _perm_list(p: _PyProject, mod: PyModule, node: Optional[ast.AST], request: _Request, attr: Optional[Callable[[], _Perm]] = None,
               env: Optional[_Env] = None, depth: int = 0) -> _Perm:
    """What a ``permission_classes`` value, or an expression that a ``get_permissions`` returns, requires."""
    unknown = _Perm("unknown", "none", evidence=["permission classes are computed"])
    if node is None or depth > 8:
        return unknown

    def again(inner: Optional[ast.AST], where: PyModule = mod) -> _Perm:
        return _perm_list(p, where, inner, request, attr, env, depth + 1)

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        out = _Perm()
        for e in node.elts:
            out = out.both(again(e.value if isinstance(e, ast.Starred) else e))
        return out
    if isinstance(node, ast.BinOp):
        left, right = again(node.left), again(node.right)
        if isinstance(node.op, ast.BitOr):
            return left.either(right)
        return left.both(right) if isinstance(node.op, (ast.Add, ast.BitAnd)) else unknown
    if isinstance(node, (ast.ListComp, ast.GeneratorExp)) and isinstance(node.elt, (ast.Call, ast.Name)):
        return again(node.generators[0].iter)
    if isinstance(node, ast.IfExp):
        test = _truth(node.test, _request_atom(request), env or {})
        if test is None:
            return _undecided([again(node.body), again(node.orelse)])
        return again(node.body if test else node.orelse)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return _perm_class(p, mod, node.value, request, depth)
    name = _call_name(node)
    if attr is not None and name in ("self.permission_classes", "super.get_permissions", "super.permission_classes"):
        return attr()
    if isinstance(node, ast.Name) and env and env.get(node.id):
        return _undecided([_perm_list(p, mod, v, request, attr, {**env, node.id: []}, depth + 1) for v in env[node.id]])
    if isinstance(node, (ast.Name, ast.Attribute)):
        m, local = p.resolve_symbol(mod, name)
        owner, _, member = (local or "").partition(".")
        if m and isinstance(m.values.get(owner), (ast.List, ast.Tuple, ast.BinOp)) and not member:
            return again(m.values[owner], m)
        if m and member == "permission_classes" and owner in m.classes:
            cmod, value = _chain_attr(_class_chain(p, m, m.classes[owner]), "permission_classes")
            return again(value, cmod) if cmod is not None else unknown
        if name.startswith("self."):
            return unknown
        return _perm_class(p, mod, name, request, depth) if name[:1].isupper() or name.split(".")[-1][:1].isupper() else unknown
    if isinstance(node, ast.Call):
        if name in ("list", "tuple") and len(node.args) == 1:
            return again(node.args[0])
        return _perm_class(p, mod, name, request, depth) if name.split(".")[-1][:1].isupper() else unknown
    return unknown


def _undecided(options: Sequence[_Perm]) -> _Perm:
    """One of ``options`` applies and the scan cannot tell which."""
    out = options[0]
    for option in options[1:]:
        out = out.either(option)
    if len({o.authn for o in options}) > 1:
        out.authn, out.authz = "unknown", "none"
    return out


def _drf_default(p: _PyProject, mod: PyModule, default_perms: Any, uses_drf: bool, request: _Request) -> _Perm:
    if default_perms is None:
        return _Perm(evidence=["DRF default AllowAny (DEFAULT_PERMISSION_CLASSES not set)"] if uses_drf else [])
    names = [str(x) for x in default_perms] if isinstance(default_perms, (list, tuple)) else [str(default_perms)]
    out = _Perm()
    for name in names:
        out = out.both(_Perm("unknown") if name == _COMPUTED else _perm_class(p, mod, name, request))
    if out.authn == "public":  # open by default is not a decision about this endpoint
        out.authn = "none"
    out.evidence = [f"DRF DEFAULT_PERMISSION_CLASSES = {', '.join(n.split('.')[-1] for n in names) or '[]'}"]
    return out


@dataclass
class _UrlEntry:
    path: str
    view: ast.AST
    mod: PyModule
    line: int
    kind: str  # "view" | "router"
    wrappers: List[ast.AST] = field(default_factory=list)
    call: Optional[ast.Call] = None  # the as_view() call


class _Urls:
    """URL patterns of the whole project, followed from ``urlpatterns`` through lists, includes, and routers."""

    def __init__(self, p: _PyProject) -> None:
        self.p = p
        self.routers: Dict[_Router, List[Tuple[str, ast.AST, int, PyModule]]] = {}
        self.extends: Dict[_Router, List[_Router]] = {}
        self.included: Set[str] = set()
        self.seen: Set[int] = set()
        self.unresolved: List[str] = []

    def router(self, mod: PyModule, var: str) -> Optional[_Router]:
        m, local = self.p.resolve_symbol(mod, var)
        if m and local:
            return (m.path, local)
        return (mod.path, var) if (mod.path, var) in self.routers else None

    def index(self, mod: PyModule) -> None:
        for node in ast.walk(mod.tree):  # type: ignore[arg-type]
            if not isinstance(node, ast.Call):
                continue
            name = _call_name(node)
            if isinstance(node.func, ast.Attribute) and node.func.attr == "register" and len(node.args) >= 2:
                prefix = _str(node.args[0])
                if prefix is not None:
                    key = self.router(mod, _call_name(node.func.value)) or (mod.path, _call_name(node.func.value))
                    self.routers.setdefault(key, []).append((prefix, node.args[1], node.lineno, mod))
            elif name.endswith(".registry.extend") and node.args and _call_name(node.args[0]).endswith(".registry"):
                into = self.router(mod, name[: -len(".registry.extend")]) or (mod.path, name[: -len(".registry.extend")])
                other = self.router(mod, _call_name(node.args[0])[: -len(".registry")])
                if other:
                    self.extends.setdefault(into, []).append(other)
            elif name.split(".")[-1] == "include" and node.args:
                child = self.included_module(mod, node)
                if child:
                    self.included.add(child.path)

    def included_module(self, mod: PyModule, call: ast.Call) -> Optional[PyModule]:
        target = call.args[0]
        if isinstance(target, ast.Tuple) and target.elts:
            target = target.elts[0]
        if _str(target):
            return self.p.module(_str(target) or "", mod)
        if isinstance(target, (ast.Name, ast.Attribute)):
            m, local = self.p.resolve_symbol(mod, _call_name(target))
            if m is not None and local is None:
                return m
            return self.p.module(_call_name(target), mod) if m is None and "." in _call_name(target) else None
        return None

    def patterns(self, mod: PyModule, node: Optional[ast.AST], prefix: str, parents: Tuple[str, ...], depth: int = 0) -> Iterator[_UrlEntry]:
        """Entries of a list of patterns, or of one pattern."""
        if node is None or depth > 12:
            return
        if isinstance(node, (ast.List, ast.Tuple)):
            for e in node.elts:
                yield from self.patterns(mod, e, prefix, parents, depth + 1)
        elif isinstance(node, ast.Starred):
            yield from self.patterns(mod, node.value, prefix, parents, depth + 1)
        elif isinstance(node, ast.BinOp):
            yield from self.patterns(mod, node.left, prefix, parents, depth + 1)
            yield from self.patterns(mod, node.right, prefix, parents, depth + 1)
        elif isinstance(node, (ast.Name, ast.Attribute)):
            name = _call_name(node)
            if name.endswith(".urls"):
                yield from self.registered(self.router(mod, name[: -len(".urls")]), prefix, 0)
            elif name != "urlpatterns":
                m, local = self.p.resolve_symbol(mod, name)
                if m and local in m.values:
                    yield from self.patterns(m, m.values[local], prefix, parents, depth + 1)
        elif isinstance(node, ast.Call):
            kind = _call_name(node).split(".")[-1]
            if kind in ("path", "re_path", "url") and len(node.args) >= 2:
                yield from self.pattern(mod, node, kind, prefix, parents, depth)
            elif kind in ("i18n_patterns", "format_suffix_patterns", "list", "tuple"):
                for arg in node.args:
                    yield from self.patterns(mod, arg, prefix, parents, depth + 1)

    def pattern(self, mod: PyModule, node: ast.Call, kind: str, prefix: str, parents: Tuple[str, ...], depth: int) -> Iterator[_UrlEntry]:
        self.seen.add(id(node))
        route = _route_text(self.p, mod, node.args[0])
        if kind in ("re_path", "url"):
            route = route.lstrip("^").rstrip("$")
        full = _join(prefix, route)
        target = node.args[1]
        if isinstance(target, ast.Call) and _call_name(target).split(".")[-1] == "include" and target.args:
            child = self.included_module(mod, target)
            if child is not None:
                yield from self.module(child, full, parents)
                return
            inner = target.args[0]
            if isinstance(inner, ast.Tuple) and len(inner.elts) == 2 and _str(inner.elts[1]) is not None:
                inner = inner.elts[0]
            yield from self.patterns(mod, inner, full, parents, depth + 1)
            return
        wrappers: List[ast.AST] = []
        while isinstance(target, ast.Call) and not _call_name(target).endswith(".as_view") and target.args:
            wrappers.append(target.func)
            target = target.args[0]
        call = target if isinstance(target, ast.Call) else None
        view = call.func.value if call is not None and isinstance(call.func, ast.Attribute) else target
        yield _UrlEntry(full, view, mod, node.lineno, "view", wrappers, call)

    def registered(self, router: Optional[_Router], prefix: str, depth: int) -> Iterator[_UrlEntry]:
        if router is None or depth > 6:
            return
        for route, view, line, mod in self.routers.get(router, []):
            yield _UrlEntry(_join(prefix, route), view, mod, line, "router")
        for other in self.extends.get(router, []):
            yield from self.registered(other, prefix, depth + 1)

    def module(self, mod: PyModule, prefix: str, parents: Tuple[str, ...]) -> Iterator[_UrlEntry]:
        if mod.tree is None or len(parents) > 6 or mod.path in parents:
            return
        visits = self.visits.setdefault(mod.path, set())
        if prefix in visits:
            return
        if len(visits) >= _MAX_MOUNTS:
            self.p.note(f"{mod.path}: these URLs are mounted in more than {_MAX_MOUNTS} ways; the rest were not assessed.")
            return
        visits.add(prefix)
        for node in ast.walk(mod.tree):
            value: Optional[ast.AST] = None
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "urlpatterns" for t in node.targets):
                value = node.value
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and isinstance(node.target, ast.Name) and node.target.id == "urlpatterns":
                value = node.value
            elif isinstance(node, ast.Call) and _call_name(node) in ("urlpatterns.append", "urlpatterns.extend", "urlpatterns.insert") and node.args:
                value = node.args[-1]
            if value is not None:
                with guard(self.p.errors, f"{mod.path}:{node.lineno}", "URL extraction"):
                    yield from self.patterns(mod, value, prefix, parents + (mod.path,))

    def entries(self) -> List[_UrlEntry]:
        self.visits: Dict[str, Set[str]] = {}
        out: List[_UrlEntry] = []
        for mod in self.p.modules.values():
            if mod.tree is not None and ("register" in mod.src or "include" in mod.src):
                with guard(self.p.errors, mod.path, "URL extraction"):
                    self.index(mod)
        url_mods = [m for m in self.p.modules.values() if m.tree is not None and "urlpatterns" in m.src]
        for mod in url_mods:
            if mod.path not in self.included:
                out += self.module(mod, "", ())
        for mod in url_mods:  # patterns put together in a way that was not followed
            for node in ast.walk(mod.tree):  # type: ignore[arg-type]
                if isinstance(node, ast.Call) and id(node) not in self.seen and len(node.args) >= 2:
                    kind = _call_name(node).split(".")[-1]
                    if kind in ("path", "re_path", "url"):
                        with guard(self.p.errors, f"{mod.path}:{node.lineno}", "URL extraction"):
                            out += self.pattern(mod, node, kind, "", (mod.path,), 0)
        return out


@dataclass
class _Django:
    """Project-wide facts that every Django view is judged by."""

    default_perms: Any
    uses_drf: bool
    login_middleware: str  # "", "django" (which DRF views are exempt from), or "project"
    paginated: bool


def _django_facts(p: _PyProject, settings: Dict[str, Any]) -> _Django:
    middleware = settings.get("MIDDLEWARE")
    names = [str(x) for x in middleware.known] if middleware and isinstance(middleware.known, list) else []
    login = [n for n in names if n.endswith("LoginRequiredMiddleware")]
    return _Django(
        settings.get("DEFAULT_PERMISSION_CLASSES"), any("rest_framework" in m.src for m in p.modules.values()),
        "project" if any(not n.startswith("django.") for n in login) else "django" if login else "", bool(settings.get("DEFAULT_PAGINATION_CLASS")))


def _django(p: _PyProject, b: _PyBuilder, settings: Dict[str, Any]) -> None:
    facts = _django_facts(p, settings)
    projects = {root: _django_facts(p, own) for root, own in _django_projects(p).items()}
    agreed = all(own == next(iter(projects.values())) for own in projects.values())
    shared = next(iter(projects.values())) if projects and agreed else _Django(_COMPUTED, facts.uses_drf, "", False) if projects else facts
    urls = _Urls(p)
    for entry in urls.entries():
        with guard(p.errors, f"{entry.mod.path}:{entry.line}", "view extraction"):
            root = _nearest(entry.mod.path, projects)
            if root is None and not agreed:
                p.note(f"{entry.mod.path} is outside the {len(projects)} Django projects of this scan, whose settings differ, so what "
                       "protects its views by default is not known.")
            _django_entry(p, b, entry, shared if root is None else projects[root], urls)
    p.unread_routes += len(urls.unresolved)
    if urls.unresolved:
        p.note(f"{len(urls.unresolved)} URL patterns point at views that could not be read; their endpoints were not assessed "
               f"(first: {urls.unresolved[0]}).")


def _django_entry(p: _PyProject, b: _PyBuilder, entry: _UrlEntry, facts: _Django, urls: _Urls) -> None:
    name = _call_name(entry.view)
    vmod, local = p.resolve_symbol(entry.mod, name)
    if vmod is not None and local in vmod.funcs and "." not in (local or ""):
        _django_function_view(p, b, vmod, vmod.funcs[local], entry, facts)
    elif vmod is not None and local in vmod.classes:
        _django_class_view(p, b, vmod, vmod.classes[local], entry, facts)
    elif not name.endswith("site.urls") and not p.is_external(entry.mod, name):
        urls.unresolved.append(f"{entry.mod.path}:{entry.line}")


_BODY_HOOKS = ("dispatch", "initial", "check_permissions")


def _body_checks(p: _PyProject, mod: PyModule, fn: ast.AST, label: str) -> List[Tuple[str, str, List[str]]]:
    """What code that runs before a handler enforces."""
    code, off = _body_code(mod, fn)
    body = analyze_body(code, "python", id_params=[], identity_vars=[], line_offset=off, config=p.config)
    where = f"{mod.path}:{fn.lineno}"  # type: ignore[attr-defined]
    out: List[Tuple[str, str, List[str]]] = []
    run = _NoCredential(p, mod, fn)
    if body.authn or (run.rejected is not None and run.denied and run.certain):
        out.append(("enforced", "none", [f"{label} (authentication, {where})"]))
    elif (run.rejected is not None and run.denied) or _answers_401(p, mod, fn, returns=True):
        out.append(("unknown", "none", [f"{label} may authenticate ({where})"]))
    if body.rejects and any(h.enforced for h in body.roles):
        out.append(("enforced", "role", [f"{label} (role check, {where})"]))
    if body.rejects and any(h.enforced for h in body.permissions + body.ownership):
        out.append(("enforced", "permission", [f"{label} (permission check, {where})"]))
    return out


def _django_decorator(p: _PyProject, mod: PyModule, d: ast.AST) -> Tuple[str, str, List[str]]:
    name = _call_name(d).split(".")[-1]
    label = _decorator_label(mod, d)
    if name == "login_not_required":
        return "public", "none", [label]
    if name == "user_passes_test" and "is_authenticated" in label and not re.search(r"staff|superuser|group|perm|role", label):
        return "enforced", "none", [label]
    if name in ("user_passes_test", "staff_member_required", "superuser_required"):
        return "enforced", "role", [f"{label} (role check)"]
    if name == "permission_required":
        return "enforced", "permission", [f"{label} (permission check)"]
    return _classify_dep(p, mod, label, decorator=True)


_NOT_CHECKS = {"csrf_exempt", "action", "permission_classes", "authentication_classes", "throttle_classes", "schema", "extend_schema",
               "extend_schema_view", "swagger_auto_schema", "property", "staticmethod", "classmethod", "override"}


def _method_decorators(p: _PyProject, mod: PyModule, node: ast.AST) -> Iterator[Tuple[str, str, Tuple[str, str, List[str]]]]:
    """(method name, label, verdict) of each decorator that ``method_decorator`` applies to a class or to a method."""
    on_class = isinstance(node, ast.ClassDef)
    own = "dispatch" if on_class else node.name  # type: ignore[attr-defined]
    for d in node.decorator_list:  # type: ignore[attr-defined]
        name = _call_name(d).split(".")[-1]
        if name == "method_decorator" and isinstance(d, ast.Call) and d.args:
            target = _str(_kw(d, "name")) or own
            inner = d.args[0]
            if isinstance(inner, ast.Name) and isinstance(mod.values.get(inner.id), (ast.List, ast.Tuple)):
                inner = mod.values[inner.id]
            for e in inner.elts if isinstance(inner, (ast.List, ast.Tuple)) else [inner]:
                if _call_name(e).split(".")[-1] not in _NOT_CHECKS:
                    yield target, _decorator_label(mod, e), _django_decorator(p, mod, e)
        elif not on_class and name not in _NOT_CHECKS:
            yield own, _decorator_label(mod, d), _django_decorator(p, mod, d)


def _django_function_view(p: _PyProject, b: _PyBuilder, mod: PyModule, fn: ast.AST, entry: _UrlEntry, facts: _Django) -> None:
    info = _DepInfo()
    methods = ["ANY"]
    tags: List[str] = []
    decorators = fn.decorator_list  # type: ignore[attr-defined]
    api_view = next((i for i, d in enumerate(decorators) if _call_name(d).split(".")[-1] == "api_view"), None)
    perms: Optional[ast.AST] = None
    for i, d in enumerate(decorators):
        name = _call_name(d).split(".")[-1]
        label = _decorator_label(mod, d)
        if name == "api_view":
            methods = _methods(mod, d.args[0] if isinstance(d, ast.Call) and d.args else None, "GET")
        elif name in ("require_GET", "require_safe"):
            methods = ["GET"]
        elif name == "require_POST":
            methods = ["POST"]
        elif name == "require_http_methods" and isinstance(d, ast.Call) and d.args:
            methods = _methods(mod, d.args[0], "ANY")
        elif name == "csrf_exempt":
            tags.append("csrf-exempt")
        elif name == "permission_classes" and isinstance(d, ast.Call) and d.args:
            if api_view is not None and i < api_view:
                info.evidence.append(f"{label} is above @api_view and has no effect")
            else:
                perms = d.args[0]
                info.names.append(label)
        else:
            if name != "login_not_required":
                info.names.append(label)
            _merge_dep(info, *_django_decorator(p, mod, d))
    for d in entry.wrappers:
        if _call_name(d).split(".")[-1] == "csrf_exempt":
            tags.append("csrf-exempt")
            continue
        info.names.append(_decorator_label(entry.mod, d))
        _merge_dep(info, *_django_decorator(p, entry.mod, d))
    path = entry.path
    ids = _id_params_from_path(path) or [a.arg for a in fn.args.args[1:] if ID_NAME.match(a.arg)]  # type: ignore[attr-defined]
    for method in methods:
        deps = _DepInfo()
        deps.names, deps.evidence, deps.authn, deps.authz = list(info.names), list(info.evidence), info.authn, info.authz
        if perms is not None or (api_view is not None and info.authn == "none"):
            request = _Request(method)
            found = _perm_list(p, mod, perms, request) if perms is not None else _drf_default(p, mod, facts.default_perms, facts.uses_drf, request)
            _merge_dep(deps, found.authn, found.authz, found.evidence)
        if deps.authn == "none" and (facts.login_middleware == "project" or (facts.login_middleware and api_view is None)):
            _merge_dep(deps, "enforced", "none", ["LoginRequiredMiddleware"])
        body, via, unresolved = b.analyze(mod, fn, id_params=ids, identity_vars=[])
        code, _ = _body_code(mod, fn)
        extra = list(tags)
        if method == "ANY" and re.search(r"request\.method\s*(?:==|!=|in)\s*[\[(]?['\"](?:POST|PUT|PATCH|DELETE)", code):
            extra.append("state-changing")
        ep = b.make(method=method, path=path, framework="drf" if api_view is not None else "django", mod=mod, fn=fn,
                    line=fn.lineno, handler=fn.name, deps=deps, body=body, via=via, unresolved=unresolved,  # type: ignore[attr-defined]
                    chain_resolved=True, id_params=ids, extra_tags=extra)
        if decorators:
            ep.line = decorators[0].lineno
        b.out.append(ep)


def _class_bases(mod: PyModule, klass: ast.ClassDef) -> List[str]:
    out: List[str] = []
    for base in klass.bases:
        raw = _call_name(base)
        if not raw:
            continue
        head, _, rest = raw.partition(".")
        target = mod.imports.get(head)
        full = f"{target}.{rest}" if target and rest else (target or raw)
        out.append(full.split(".")[-1])
    return out


def _class_attr(klass: ast.ClassDef, name: str) -> Optional[ast.AST]:
    """The last statement that assigns ``name`` in a class body (matching Python's class-body execution)."""
    for item in reversed(klass.body):
        if isinstance(item, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in item.targets):
            return item
        if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name) and item.target.id == name and item.value is not None:
            return item
    return None


def _c3_merge(seqs: List[List[Tuple[PyModule, ast.ClassDef]]]) -> Optional[List[Tuple[PyModule, ast.ClassDef]]]:
    out: List[Tuple[PyModule, ast.ClassDef]] = []
    rem = [list(s) for s in seqs if s]
    while rem:
        candidate = None
        for seq in rem:
            head = seq[0]
            if not any(any(id(k) == id(head[1]) for _, k in other[1:]) for other in rem):
                candidate = head
                break
        if candidate is None:
            return None
        out.append(candidate)
        rem = [[item for item in seq if id(item[1]) != id(candidate[1])] for seq in rem]
        rem = [s for s in rem if s]
    return out


def _class_chain(p: _PyProject, mod: PyModule, klass: ast.ClassDef, depth: int = 0,
                 active: Optional[Set[int]] = None) -> List[Tuple[PyModule, ast.ClassDef]]:
    """``klass`` followed by the base classes defined in the project, in Python C3 MRO order."""
    active = set() if active is None else active
    if id(klass) in active:
        return []
    active = active | {id(klass)}
    if depth >= 5:
        return [(mod, klass)]
    parents: List[Tuple[PyModule, ast.ClassDef]] = []
    parent_mros: List[List[Tuple[PyModule, ast.ClassDef]]] = []
    for base in klass.bases:
        cmod, local = p.resolve_symbol(mod, _call_name(base))
        parent = cmod.classes.get(local) if cmod and local else None
        if parent is not None and id(parent) not in active:
            parents.append((cmod, parent))
            parent_mros.append(_class_chain(p, cmod, parent, depth + 1, active))
    if not parents:
        return [(mod, klass)]
    merged = _c3_merge(parent_mros + [parents])
    if merged is not None:
        return [(mod, klass)] + merged
    seen = {id(klass)}
    fallback = [(mod, klass)]
    for seq in parent_mros:
        for item in seq:
            if id(item[1]) not in seen:
                seen.add(id(item[1]))
                fallback.append(item)
    return fallback


def _chain_attr(chain: Sequence[Tuple[PyModule, ast.ClassDef]], name: str) -> Tuple[Optional[PyModule], Optional[ast.AST]]:
    """(module, value) of the nearest class attribute ``name``."""
    for cmod, k in chain:
        attr = _class_attr(k, name)
        if attr is not None:
            return cmod, attr.value  # type: ignore[attr-defined]
    return None, None


_MIXIN_CHECKS = {"LoginRequiredMixin": ("none", ""), "PermissionRequiredMixin": ("permission", " (permission check)"),
                 "StaffRequiredMixin": ("role", " (role check)"), "SuperuserRequiredMixin": ("role", " (role check)")}


@dataclass
class _ViewClass:
    """A class-based view with its project base classes, nearest definition first."""

    mod: PyModule
    node: ast.ClassDef
    chain: List[Tuple[PyModule, ast.ClassDef]]
    bases: List[str]
    methods: Dict[str, ast.AST] = field(default_factory=dict)
    owners: Dict[str, PyModule] = field(default_factory=dict)

    def located(self, src: PyModule, line: int) -> Tuple[int, str]:
        """Inherited code in another file is reported at this class, where the route lives."""
        own = src is self.mod
        line = line if own else self.node.lineno
        return line, self.mod.line_text(line).strip()


def _view_class(p: _PyProject, mod: PyModule, klass: ast.ClassDef) -> _ViewClass:
    chain = _class_chain(p, mod, klass)
    out = _ViewClass(mod, klass, chain, [base for cmod, k in chain for base in _class_bases(cmod, k)])
    for cmod, k in reversed(chain):
        for item in k.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out.methods[item.name], out.owners[item.name] = item, cmod
    return out


def _class_checks(p: _PyProject, view: _ViewClass, entry: _UrlEntry) -> Dict[str, _DepInfo]:
    """Checks outside DRF permissions, by the method they apply to; ``dispatch`` covers every method."""
    out: Dict[str, _DepInfo] = {"dispatch": _DepInfo()}
    every = out["dispatch"]
    for base in view.bases:
        if base in _MIXIN_CHECKS:
            authz, label = _MIXIN_CHECKS[base]
            _merge_dep(every, "enforced", authz, [base + label])
        elif base == "UserPassesTestMixin":
            authz = "role"
            if "test_func" in view.methods:
                code, _ = _body_code(view.owners["test_func"], view.methods["test_func"])
                if re.search(r"self\s*\.\s*(?:get_object|kwargs)\b", code) and re.search(r"request\s*\.\s*user\b", code):
                    authz = "resource"
            _merge_dep(every, "enforced", authz, [f"{base} ({'resource' if authz == 'resource' else 'role'} check)"])
    for cmod, k in view.chain:
        for target, label, verdict in _method_decorators(p, cmod, k):
            _merge_dep(out.setdefault(target, _DepInfo()), *verdict)
    for name, fn in view.methods.items():
        for target, label, verdict in _method_decorators(p, view.owners[name], fn):
            _merge_dep(out.setdefault(target, _DepInfo()), *verdict)
        if name in _BODY_HOOKS:
            for verdict in _body_checks(p, view.owners[name], fn, f"{view.node.name}.{name}"):
                _merge_dep(every, *verdict)
    for d in entry.wrappers:
        if _call_name(d).split(".")[-1] not in _NOT_CHECKS:
            every.names.append(_decorator_label(entry.mod, d))
            _merge_dep(every, *_django_decorator(p, entry.mod, d))
    return out


def _view_perms(p: _PyProject, view: _ViewClass, entry: _UrlEntry, facts: _Django, request: _Request, override: Optional[ast.AST],
                override_mod: PyModule) -> _Perm:
    """The DRF permissions of one action: ``get_permissions``, or ``permission_classes``, or the project's default."""

    def attribute() -> _Perm:
        value, where = override, override_mod
        if value is None:
            value = _kw(entry.call, "permission_classes") if entry.call is not None else None
            where = entry.mod
        if value is None:
            found, value = _chain_attr(view.chain, "permission_classes")
            where = found or view.mod
        if value is None:
            return _drf_default(p, view.mod, facts.default_perms, facts.uses_drf, request)
        return _perm_list(p, where, value, request)

    fn = view.methods.get("get_permissions")
    if fn is None:
        return attribute()
    mod = view.owners["get_permissions"]
    found, reaches_end = _returns(fn.body, _request_atom(request), {})  # type: ignore[attr-defined]
    options = [_perm_list(p, mod, value, request, attribute, env) for value, env in found]
    return _undecided(options) if options and not reaches_end else _Perm("unknown", evidence=["get_permissions could not be read"])


def _queryset_ops(p: _PyProject, view: _ViewClass, paginated: bool) -> Callable[[str, bool], List[DataOp]]:
    """Data access that a generic view performs through its queryset."""
    methods, owners = view.methods, view.owners
    qs_mod, qs_value = _chain_attr(view.chain, "queryset")
    _, model_value = _chain_attr(view.chain, "model")
    model, line, text, scoped = None, view.node.lineno, "", False
    if "get_queryset" in methods:
        fn, fmod = methods["get_queryset"], owners["get_queryset"]
        code, off = _body_code(fmod, fn)
        body = analyze_body(code, "python", id_params=[], identity_vars=[], line_offset=off, config=p.config)
        scoped = any(op.scoped for op in body.data_ops) or bool(re.search(r"self\s*\.\s*request\s*\.\s*user", code))
        model = body.data_ops[0].model if body.data_ops else None
        line, text = view.located(fmod, fn.lineno)  # type: ignore[attr-defined]
    elif qs_value is not None and qs_mod is not None:
        line, text = view.located(qs_mod, qs_value.lineno)  # type: ignore[attr-defined]
        found = re.match(r"\s*(?:\w+\s*\.\s*){0,3}?([A-Z]\w*)\s*\.\s*objects", qs_mod.seg(qs_value))
        model = found.group(1) if found else None
    elif model_value is not None:
        model = _call_name(model_value).split(".")[-1] or None

    def ops(verb: str, detail: bool) -> List[DataOp]:
        if not (model or text):
            return []
        return [DataOp(line=line, model=model, op=verb, text=(text or view.mod.line_text(line).strip())[:160], by_id=detail and verb != "create",
                       scoped=scoped, unbounded=verb == "list" and not paginated)]

    return ops


@dataclass
class _ViewRoute:
    method: str
    path: str
    op: str  # a data operation, or "custom"
    fn: Optional[ast.AST]
    detail: bool
    action: Optional[str] = None
    perms: Optional[ast.AST] = None


def _view_routes(view: _ViewClass, entry: _UrlEntry) -> List[_ViewRoute]:
    """The HTTP methods a class answers."""
    methods, out = view.methods, []
    actions: List[str] = []
    for base in view.bases:
        actions += [a for a in _GENERIC_ACTIONS.get(base, []) + _GENERIC_VIEWS.get(base, []) if a not in actions]
    actions += [a for a in _VIEWSET_ACTIONS if a in methods and a not in actions]
    mapping = _literal(entry.call.args[0]) if entry.call is not None and entry.call.args else None
    has_id = bool(_id_params_from_path(entry.path))
    if isinstance(mapping, dict):  # ViewSet.as_view({'get': 'list'})
        for verb, action in mapping.items():
            if not isinstance(verb, str) or not isinstance(action, str):
                continue
            _, detail, op = _VIEWSET_ACTIONS.get(action, ("", has_id, "custom"))
            out.append(_ViewRoute(verb.upper(), entry.path, op, methods.get(action), detail, action, _action_perms(methods.get(action))))
        return out
    router = entry.kind == "router"
    for action in actions:
        method, detail, op = _VIEWSET_ACTIONS[action]
        path = _join(entry.path, "{pk}") if detail and router else entry.path
        out.append(_ViewRoute(method, path, op, methods.get(action), detail, action))
    for name, fn in methods.items():
        for d in fn.decorator_list:  # type: ignore[attr-defined]
            if _call_name(d).split(".")[-1] == "action" and isinstance(d, ast.Call):
                detail = bool(_literal(_kw(d, "detail")))
                path = _join(_join(entry.path, "{pk}") if detail else entry.path, _str(_kw(d, "url_path")) or name)
                for method in _methods(view.owners.get(name, view.mod), _kw(d, "methods"), "GET"):
                    out.append(_ViewRoute(method, path, "custom", fn, detail, name, _action_perms(fn)))
    if actions:
        return out
    answered = [m for m in _HTTP if m in methods]
    for base in view.bases:
        if base in _DJANGO_GENERIC:
            method, op, detail = _DJANGO_GENERIC[base]
            handler = next((methods[n] for n in (method, "delete" if op == "delete" else "", "get_context_data" if method == "get" else "form_valid")
                            if n in methods), None)
            answered = [m for m in answered if m != method and not (op == "delete" and m == "delete")]
            out.append(_ViewRoute(method.upper(), entry.path, op, handler, detail and has_id))
            break
    out += [_ViewRoute(m.upper(), entry.path, "custom", methods[m], has_id) for m in answered]
    return out


def _action_perms(fn: Optional[ast.AST]) -> Optional[ast.AST]:
    """``permission_classes`` given to ``@action``."""
    for d in getattr(fn, "decorator_list", []):
        if _call_name(d).split(".")[-1] == "action" and isinstance(d, ast.Call):
            return _kw(d, "permission_classes")
    return None


@dataclass
class _Getter:
    """A view's own ``get_object``."""

    body: BodyAnalysis
    where: str
    checks_object: bool  # runs the object permissions, itself or through the framework's method
    extends: bool  # calls the framework's method, which reads the queryset
    scoped: bool


def _own_get_object(b: _PyBuilder, view: _ViewClass) -> Optional[_Getter]:
    fn = view.methods.get("get_object")
    if fn is None:
        return None
    mod = view.owners["get_object"]
    code, _ = _body_code(mod, fn)
    given = [a.arg for a, _ in _parameters(fn) if a.arg != "self"]
    body, _, _ = b.analyze(mod, fn, id_params=given + ["pk", "kwargs"], identity_vars=[])
    body.permissions = [h for h in body.permissions if "check_object_permissions" not in h.text]  # the permission classes say what it checks
    for op in body.data_ops:
        op.line, _ = view.located(mod, op.line)
    extends = bool(re.search(r"super\s*\([^()]*\)\s*\.\s*get_object\s*\(", code))
    by_caller = any(op.scoped for op in body.data_ops) if body.data_ops else bool(re.search(r"self\s*\.\s*request\s*\.\s*user\b", code)) and not extends
    return _Getter(body, f"{mod.path}:{fn.lineno}", extends or "check_object_permissions" in code, extends, by_caller)  # type: ignore[attr-defined]


_DJANGO_USER_BASES = {"AbstractUser", "PermissionsMixin"}
_PRIVILEGE_COLUMNS = ("is_superuser", "is_staff", "groups", "user_permissions")


def _is_django_user(p: _PyProject, mod: PyModule, name: str) -> bool:
    """``name`` is a user model with Django's privilege columns."""
    cmod, local = p.resolve_symbol(mod, name)
    if cmod is not None and local in cmod.classes:
        return any(base in _DJANGO_USER_BASES for m, k in _class_chain(p, cmod, cmod.classes[local]) for base in _class_bases(m, k))
    value = cmod.values.get(local) if cmod is not None and local else None
    made_by = _call_name(value).split(".")[-1] if isinstance(value, ast.Call) else ""
    return "get_user_model" in (made_by, name.split(".")[-1]) or (cmod or mod).imports.get(local or name) == "django.contrib.auth.models.User"


def _writable_privileges(p: _PyProject, mod: PyModule, name: str) -> Tuple[str, ...]:
    """Privilege columns that clients can set through a user serializer with ``fields = "__all__"``."""
    cmod, local = p.resolve_symbol(mod, name)
    klass = cmod.classes.get(local) if cmod is not None and local else None
    if cmod is None or klass is None:
        return ()
    chain = _class_chain(p, cmod, klass)
    found = next(((m, item) for m, k in chain for item in k.body if isinstance(item, ast.ClassDef) and item.name == "Meta"), None)
    if found is None:
        return ()
    meta = {key: getattr(_class_attr(found[1], key), "value", None) for key in ("model", "fields", "read_only_fields", "extra_kwargs")}
    if _str(meta["fields"]) != "__all__" or not _is_django_user(p, found[0], _call_name(meta["model"])):
        return ()
    read_only, extra = _literal(meta["read_only_fields"]), _literal(meta["extra_kwargs"])
    if (meta["read_only_fields"] is not None and not isinstance(read_only, (list, tuple, set))) or (
            meta["extra_kwargs"] is not None and not isinstance(extra, dict)):
        return ()
    fixed = set(read_only or ()) | {c for c, kw in (extra or {}).items() if isinstance(kw, dict) and kw.get("read_only")}
    # A field declared on the serializer replaces the model's; only its own arguments say whether it can be written.
    fixed |= {c for c in _PRIVILEGE_COLUMNS if _chain_attr(chain, c)[1] is not None}
    return tuple(c for c in _PRIVILEGE_COLUMNS if c not in fixed)


def _note_user_writes(p: _PyProject, view: _ViewClass, route: _ViewRoute, perm: _Perm) -> None:
    """Record a generic create or update that lets clients set a user's privilege columns."""
    smod, serializer = _chain_attr(view.chain, "serializer_class")
    verbs = _literal(_chain_attr(view.chain, "http_method_names")[1])
    if route.op not in ("create", "update") or route.fn is not None or smod is None or "get_serializer_class" in view.methods:
        return
    if (isinstance(verbs, (list, tuple)) and route.method.lower() not in verbs) or re.search(r"(?i)super_?user", " ".join(perm.evidence)):
        return
    name = _call_name(serializer)
    columns = _writable_privileges(p, smod, name)
    if columns:
        p.user_serializer_writes.add((view.mod.path, view.node.lineno, view.node.name, name, columns))


def _django_class_view(p: _PyProject, b: _PyBuilder, mod: PyModule, klass: ast.ClassDef, entry: _UrlEntry, facts: _Django) -> None:
    view = _view_class(p, mod, klass)
    is_drf = any(re.search(r"APIView|ViewSet", base) for base in view.bases)
    checks = _class_checks(p, view, entry)
    paginated = facts.paginated or _chain_attr(view.chain, "pagination_class")[1] is not None or _chain_attr(view.chain, "paginate_by")[1] is not None
    queryset_ops = _queryset_ops(p, view, paginated)
    _, perm_value = _chain_attr(view.chain, "permission_classes")
    getter = _own_get_object(b, view)

    def loaded(op: str, detail: bool) -> List[DataOp]:
        """The queryset access of an action, as narrowed by the view's own ``get_object``."""
        ops = queryset_ops(op, detail)
        if getter is None or not detail:
            return ops
        for data_op in ops:
            data_op.scoped = data_op.scoped or getter.scoped
        own = [replace(data_op) for data_op in getter.body.data_ops]
        return (own or ops) if op == "read" and not getter.extends else (ops or own)

    for route in _view_routes(view, entry):
        ids = _id_params_from_path(route.path) or (["pk"] if route.detail else [])
        fn = route.fn
        fetches = route.detail and route.op != "custom"
        if fn is not None:
            fmod = view.owners.get(getattr(fn, "name", ""), mod)
            body, via, unresolved = b.analyze(fmod, fn, id_params=ids + ["pk", "kwargs"], identity_vars=[])
            if fmod is not mod:
                for data_op in body.data_ops:
                    data_op.line = klass.lineno
            own_code = _body_code(fmod, fn)[0]
            if getattr(fn, "name", "") in ("get_context_data", "form_valid"):  # runs around what the generic view does
                body.data_ops = (loaded(route.op, route.detail) if route.op != "custom" else []) + body.data_ops
            elif route.op != "custom":
                body.data_ops = body.data_ops or loaded(route.op, route.detail)
            if re.search(r"self\s*\.\s*get_object\s*\(", own_code):
                body.data_ops = body.data_ops or loaded("read", True)
            elif not re.search(r"super\s*\(\s*\)|self\s*\.\s*check_object_permissions\s*\(", own_code) and getattr(fn, "name", "") != "form_valid":
                fetches = False
            if re.search(r"self\s*\.\s*(?:get_object|check_object_permissions)\s*\(", own_code):
                fetches = True
        else:
            body, via, unresolved = BodyAnalysis(), [], False
            body.data_ops = loaded(route.op, route.detail)
        runs_getter = getter is not None and (fetches or (fn is None and route.detail))
        if getter is not None and runs_getter:
            data_ops = body.data_ops
            body.merge(getter.body)
            body.data_ops = data_ops
        unchecked = getter is not None and runs_getter and not getter.checks_object and not (
            fn is not None and "check_object_permissions" in _body_code(view.owners.get(getattr(fn, "name", ""), mod), fn)[0])
        deps = _DepInfo()
        for key in ("dispatch", getattr(fn, "name", "") or route.method.lower(), route.method.lower()):
            found = checks.get(key)
            if found is not None:
                deps.names += found.names
                _merge_dep(deps, found.authn, found.authz, [e for e in found.evidence if e not in deps.evidence])
        if is_drf:
            perm = _view_perms(p, view, entry, facts, _Request(route.method, route.action), route.perms, view.owners.get(getattr(fn, "name", ""), mod))
            if perm_value is not None:
                deps.names.append(f"permission_classes = {_chain_attr(view.chain, 'permission_classes')[0].seg(perm_value)}")  # type: ignore[union-attr]
            _note_user_writes(p, view, route, perm)
            if fetches and getter is not None and unchecked and perm.obj_authz == "resource":
                perm.evidence = [e for e in perm.evidence if "has_object_permission" not in e] + [
                    f"get_object never calls check_object_permissions, so the object permissions do not run ({getter.where})"]
            elif fetches:
                perm = _Perm(perm.obj_authn, perm.obj_authz).both(_Perm(perm.authn, perm.authz, evidence=perm.evidence))
            elif perm.obj_authz == "resource":
                perm.evidence = [e for e in perm.evidence if "has_object_permission" not in e]
            if perm.authn != "none" or deps.authn == "none":
                _merge_dep(deps, perm.authn, perm.authz, perm.evidence)
        if deps.authn == "none" and (facts.login_middleware == "project" or (facts.login_middleware and not is_drf)):
            _merge_dep(deps, "enforced", "none", ["LoginRequiredMiddleware"])
        if any(o.op in ("read", "list") for o in body.data_ops):
            body.capabilities.add("reads-data")
        handler = route.op if route.op != "custom" else getattr(fn, "name", route.method.lower())
        b.out.append(b.make(
            method=route.method, path=route.path, framework="drf" if is_drf else "django", mod=mod, fn=fn, line=klass.lineno,
            handler=f"{klass.name}.{handler}", deps=deps, body=body, via=via, unresolved=unresolved, chain_resolved=True, id_params=ids,
            end_line=getattr(klass, "end_lineno", klass.lineno)))


# ---------------------------------------------------------------------------
# Fallback for files that do not parse
# ---------------------------------------------------------------------------

_FALLBACK = re.compile(r"^\s*@(\w+)\s*\.\s*(get|post|put|patch|delete|route|api_route)\s*\(\s*['\"]([^'\"]*)['\"]", re.M)


def _fallback(p: _PyProject, b: _PyBuilder) -> None:
    for mod in p.modules.values():
        if mod.tree is not None:
            continue
        for m in _FALLBACK.finditer(mod.src):
            method = m.group(2).upper() if m.group(2) not in ("route", "api_route") else "ANY"
            line = mod.src.count("\n", 0, m.start()) + 1
            path = m.group(3)
            b.out.append(Entrypoint(
                id=f"{method} {path}", kind="http", method=method, path=path, framework="python", file=mod.path, line=line,
                end_line=line, handler=None, authn="unknown", authn_evidence=["file could not be parsed"], authz="unknown",
                authz_evidence=["file could not be parsed"], tags=sorted(set(path_tags(path, method, p.config))),
            ))


def extract_py(files: FileSet, config: Config) -> PyResult:
    p = _PyProject(files, config)
    b = _PyBuilder(p)
    settings = _settings(p)
    _web_routes(p, b)
    _django(p, b, settings)
    _fallback(p, b)
    settings["user_serializer_writes"] = sorted(p.user_serializer_writes)
    seen: Set[str] = set()
    eps: List[Entrypoint] = []
    for ep in b.out:
        key = f"{ep.id}@{ep.file}:{ep.line}"
        if key in seen:
            continue
        seen.add(key)
        eps.append(ep)
    eps.sort(key=lambda e: (e.file, e.line, e.id))
    return PyResult(entrypoints=eps, parse_errors=list(p.errors), settings=settings, modules=p.modules, notes=list(p.notes),
                    unread_routes=p.unread_routes)

