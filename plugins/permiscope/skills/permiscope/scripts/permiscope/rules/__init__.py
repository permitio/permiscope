"""Rule framework: metadata, registry, scan context, and the runner.

Each rule is a function ``fn(ctx) -> Iterable[Finding]`` registered with ``@rule(RuleMeta(...))``. Rules read the
extracted model (entrypoints, MCP servers, settings) first and fall back to targeted source searches. A rule that
raises is recorded in ``coverage.rule_errors`` and never stops the scan.
"""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from .. import lexer
from ..config import Config
from ..files import FileSet, is_test_path, language_of
from ..model import Coverage, Entrypoint, Finding, Inventory, Location, McpServer, ProjectSignals
from ..redact import redact_line
from ..schema import SchemaIndex


@dataclass(frozen=True)
class RuleMeta:
    id: str
    title: str
    category: str
    kind: str  # vulnerability | hardening | architectural-risk | agentic-risk
    severity: str
    summary: str
    remediation: str
    standards: Tuple[str, ...] = ()
    topics: Tuple[str, ...] = ()
    tests: Tuple[str, ...] = ()
    verify: Tuple[str, ...] = ()
    references: Tuple[str, ...] = ()
    agentic_impact: Optional[str] = None


RuleFn = Callable[["ScanContext"], Iterable[Finding]]
REGISTRY: Dict[str, Tuple[RuleMeta, RuleFn]] = {}


def rule(meta: RuleMeta) -> Callable[[RuleFn], RuleFn]:
    def register(fn: RuleFn) -> RuleFn:
        if meta.id in REGISTRY:
            raise ValueError(f"duplicate rule id {meta.id}")
        REGISTRY[meta.id] = (meta, fn)
        return fn

    return register


@dataclass
class ScanContext:
    root: Path
    files: FileSet
    config: Config
    inventory: Inventory
    entrypoints: List[Entrypoint]
    mcp_servers: List[McpServer]
    signals: ProjectSignals
    py_settings: Dict[str, Any]
    permission_modes: List[Location]
    coverage: Coverage
    js_files: Dict[str, Any] = field(default_factory=dict)
    py_modules: Dict[str, Any] = field(default_factory=dict)
    next_middleware: Optional[str] = None
    schema: SchemaIndex = field(default_factory=SchemaIndex)
    _code: Dict[str, str] = field(default_factory=dict, repr=False)
    _lines: Dict[str, List[str]] = field(default_factory=dict, repr=False)
    _code_lines: Dict[str, List[str]] = field(default_factory=dict, repr=False)
    _index: Dict[str, lexer.LineIndex] = field(default_factory=dict, repr=False)
    cache: Dict[str, Any] = field(default_factory=dict, repr=False)

    # -- source access -------------------------------------------------------
    def text(self, path: str) -> str:
        return self.files.text(path)

    def code(self, path: str) -> str:
        """Comment-stripped source with the same offsets as ``text``."""
        if path not in self._code:
            src = self.files.text(path)
            lang = language_of(path)
            if lang in ("javascript", "typescript"):
                src = lexer.strip_comments_js(src)
            elif lang == "python":
                src = lexer.strip_comments_py(src)
            self._code[path] = src
        return self._code[path]

    def lines(self, path: str) -> List[str]:
        if path not in self._lines:
            self._lines[path] = self.files.text(path).split("\n")
        return self._lines[path]

    def line_text(self, path: str, line: int) -> str:
        lines = self.lines(path)
        return lines[line - 1] if 0 < line <= len(lines) else ""

    def code_lines(self, path: str) -> List[str]:
        """Lines of comment-stripped source."""
        if path not in self._code_lines:
            self._code_lines[path] = self.code(path).split("\n")
        return self._code_lines[path]

    def code_line(self, path: str, line: int) -> str:
        lines = self.code_lines(path)
        return lines[line - 1] if 0 < line <= len(lines) else ""

    def _line_index(self, path: str) -> lexer.LineIndex:
        if path not in self._index:
            self._index[path] = lexer.LineIndex(self.files.text(path))
        return self._index[path]

    def line_of(self, path: str, offset: int) -> int:
        return self._line_index(path).line_of(offset)

    def offset_of(self, path: str, line: int) -> int:
        """Offset of the start of a line."""
        return self._line_index(path).line_start(line)

    def paths(self, languages: Optional[Set[str]] = None, *, include_tests: bool = False) -> List[str]:
        return [p for p in self.files.paths(languages) if include_tests or not is_test_path(p)]

    def grep(self, pattern: "re.Pattern[str]", languages: Optional[Set[str]] = None, *,
             include_tests: bool = False) -> Iterator[Tuple[str, int, "re.Match[str]"]]:
        """Yield ``(path, line, match)`` for each match in comment-stripped source."""
        for path in self.paths(languages, include_tests=include_tests):
            code = self.code(path)
            for m in pattern.finditer(code):
                yield path, self.line_of(path, m.start()), m

    def enclosing_function(self, path: str, offset: int) -> Tuple[int, int]:
        """Offsets of the innermost function containing ``offset`` (whole file if none is known)."""
        code = self.code(path)
        lang = language_of(path)
        if lang in ("javascript", "typescript"):
            f = self.js_files.get(path)
            best = None
            if f is not None:
                for fn in f.funcs.values():
                    if fn.start <= offset < fn.body_end and (best is None or fn.body_end - fn.start < best[1] - best[0]):
                        best = (fn.start, fn.body_end)
            if best is None:
                best = _innermost_arrow(lexer.skeleton_js(code) if f is None else f.skel, offset)
            return best or (0, len(code))
        if lang == "python":
            mod = self.py_modules.get(path)
            line = self.line_of(path, offset)
            fn = py_function_at(mod, line) if mod is not None and mod.tree is not None else None
            if fn is not None:
                start = self.offset_of(path, fn.lineno)
                end = code.find("\n", self.offset_of(path, fn.end_lineno or fn.lineno))
                return start, end if end >= 0 else len(code)
        return 0, len(code)

    def entrypoint_code(self, ep: Entrypoint) -> str:
        """The entrypoint's comment-stripped source."""
        return "\n".join(self.code_lines(ep.file)[max(0, ep.line - 1): max(ep.line, ep.end_line)])

    # -- findings ------------------------------------------------------------
    def finding(self, meta: RuleMeta, path: str, line: int, message: str, *, confidence: str,
                severity: Optional[str] = None, evidence: Sequence[str] = (), assumptions: Sequence[str] = (),
                entrypoint: Optional[str] = None, agentic_impact: Optional[str] = None,
                end_line: Optional[int] = None, project_key: Optional[str] = None,
                secret: Optional[str] = None) -> Finding:
        """Build a finding with everything printable redacted.

        ``project_key`` marks a project-level finding whose location is only a representative line: the fingerprint
        then depends on the rule and this key. ``secret`` is the raw credential of a secret finding: a short digest of
        it enters the fingerprint, so a replaced credential is a new finding.
        """
        snippet = redact_line(self.line_text(path, line).strip())[:240] if path and line else ""
        # ``run_rules`` replaces this placeholder with the fingerprint.
        identity = ""
        if project_key is not None:
            identity = f"project:{project_key}"
        elif secret is not None:
            identity = f"secret:{_secret_digest(secret)}"
        return Finding(
            rule_id=meta.id,
            title=meta.title,
            category=meta.category,
            kind=meta.kind,
            severity=severity or meta.severity,
            confidence=confidence,
            message=redact_line(message),
            location=Location(path=path, line=line, end_line=end_line, snippet=snippet),
            evidence=[redact_line(e) for e in evidence],
            assumptions=list(assumptions),
            remediation=meta.remediation,
            tests=list(meta.tests),
            standards=list(meta.standards),
            topics=list(meta.topics),
            agentic_impact=agentic_impact or meta.agentic_impact,
            entrypoint=entrypoint,
            fingerprint=identity,
        )


def py_function_at(mod: Any, line: int) -> Optional[Any]:
    """The innermost Python function holding a line. Every lookup in a module shares one index of its functions."""
    index = mod.__dict__.get("_function_by_line")
    if index is None:
        functions = [n for n in ast.walk(mod.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        functions.sort(key=lambda n: (n.lineno, -(n.end_lineno or n.lineno)))
        index = mod.__dict__["_function_by_line"] = {}
        for fn in functions:
            index.update(dict.fromkeys(range(fn.lineno, (fn.end_lineno or fn.lineno) + 1), fn))
    return index.get(line)


def _innermost_arrow(skel: str, offset: int) -> Optional[Tuple[int, int]]:
    """Innermost ``{ ... }`` block opened right after ``=>`` or a ``function (...)`` header that contains ``offset``."""
    best = None
    for m in re.finditer(r"=>\s*\{|\bfunction\b[^{;]*?\)\s*(?::[^{;]+)?\{", skel):
        open_idx = m.end() - 1
        if open_idx > offset:
            break
        close = lexer.find_matching(skel, open_idx)
        if close >= offset and (best is None or open_idx > best[0]):
            best = (m.start(), close + 1)
    return best


# Adding or editing a suppression on a line must not turn its finding into a different one.
_IGNORE_COMMENT = re.compile(r"\s*(?:\{\s*)?(?://|#|/\*|<!--)[\s*]*permiscope-ignore(?![\w-]).*$")


def _normalize(snippet: str) -> str:
    return re.sub(r"\s+", " ", _IGNORE_COMMENT.sub("", snippet)).strip()


def _secret_digest(value: str) -> str:
    """Enough of a hash to tell two credentials apart, too little to confirm a guess at one."""
    return hashlib.sha256(value.encode("utf-8", "backslashreplace")).hexdigest()[:3]


def fingerprint(f: Finding, occurrence: int = 0, identity: str = "") -> str:
    place = [f.location.path, _normalize(f.location.snippet), f.entrypoint or ""]
    if identity.startswith("project:"):
        place = []
    parts = [f.rule_id, *place, str(occurrence or "")] + ([identity] if identity else [])
    return hashlib.sha256("|".join(parts).encode("utf-8", "backslashreplace")).hexdigest()[:16]


def run_rules(ctx: ScanContext, only: Optional[Sequence[str]] = None) -> List[Finding]:
    findings: List[Finding] = []
    for rule_id in sorted(REGISTRY):
        if only and rule_id not in only:
            continue
        meta, fn = REGISTRY[rule_id]
        try:
            findings.extend(fn(ctx) or ())
        except Exception as exc:  # isolate rule failures; recorded in coverage
            ctx.coverage.rule_errors.append(redact_line(f"{rule_id}: {type(exc).__name__}: {exc}"))
    unique: Dict[Tuple[str, str, int, str], Finding] = {}
    for f in findings:
        unique.setdefault((f.rule_id, f.location.path, f.location.line, f.entrypoint or ""), f)
    out = sorted(unique.values(), key=lambda f: (f.location.path, f.location.line, f.rule_id))
    seen: Dict[str, int] = {}
    for f in out:
        identity = f.fingerprint
        fp = fingerprint(f, identity=identity)
        n = seen.get(fp, 0)
        seen[fp] = n + 1
        f.fingerprint = fp if n == 0 else fingerprint(f, n, identity)
    out.sort(key=lambda f: f.sort_key())
    return out


from . import agentic, authn, authz, lifecycle, mcp, policy, tokens  # noqa: E402,F401  (registers rules)
