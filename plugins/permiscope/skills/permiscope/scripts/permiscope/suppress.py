"""Suppressions: inline comments, config ignores, and baselines.

Suppressed findings are never dropped. They stay in the result with ``status`` ``suppressed`` or ``baseline`` and a
``suppression`` reason, every report states how many were suppressed, and ``--no-suppress`` reveals them, so a
suppression slipped into a pull request stays visible to reviewers.

Inline syntax, as the first words of a ``//``, ``#``, ``/* */``, ``{/* */}`` or ``<!-- -->`` comment on the finding's
line, or of a comment alone on the line above (JSON has no comments, so use a config ignore there)::

    permiscope-ignore                                  (any rule)
    permiscope-ignore PSC-AUTHZ-001                    (one rule; the PSC- prefix is optional)
    permiscope-ignore: PSC-AUTHZ-001, AUTHN-004 -- reason
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import lexer
from .config import Config, IgnoreEntry
from .files import FileSet, language_of, path_matches
from .model import Finding
from .outfile import replace_text
from .redact import redact_line

BASELINE_SCHEMA = "permiscope.baseline/1"
DEFAULT_BASELINE = ".permiscope-baseline.json"

_MARKER = re.compile(r"permiscope-ignore(?![\w-])(?P<rest>[^\n]*)")
_SHOWN = 5  # malformed markers named in the report notes
_RULE_ID = re.compile(r"^(?:PSC-)?[A-Z]+-\d{3}$", re.I)
# What may stand between the start of a comment and the marker, by language.
_OPENERS = {
    "code": re.compile(r"(?://+|/\*+)[\s*!]*$"),
    "python": re.compile(r"#+\s*$"),
    "hash": re.compile(r"(?:^|(?<=\s))#+\s*$"),
    "markup": re.compile(r"<!--\s*$"),
    "any": re.compile(r"(?:^|(?<=\s))(?:#+|//+|/\*+|<!--)[\s*!]*$"),
}
_OPENER_KIND = {"javascript": "code", "typescript": "code", "python": "python", "yaml": "hash", "toml": "hash",
                "dotenv": "hash", "ini": "hash", "rego": "hash", "html": "markup", "markdown": "markup"}
_OPEN_QUOTE = re.compile(r"""(?:^|[\s:=\[{(,])(?:"(?:[^"\\]|\\.)*"|'[^']*')|(?:^|[\s:=\[{(,])(?P<open>["'])""")

@dataclass
class SuppressionStats:
    inline: int = 0
    config: int = 0
    baseline: int = 0
    malformed: List[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        return self.inline + self.config + self.baseline

    def as_dict(self) -> Dict[str, int]:
        return {k: v for k, v in (("inline", self.inline), ("config", self.config), ("baseline", self.baseline)) if v}

    def notes(self) -> List[str]:
        out = []
        if self.total:
            parts = ", ".join(f"{v} {k}" for k, v in self.as_dict().items())
            out.append(f"{self.total} finding{'s' if self.total != 1 else ''} suppressed ({parts}); run with "
                       "--no-suppress to see them.")
        out += [f"Ignored a malformed permiscope-ignore comment at {loc}." for loc in self.malformed[:_SHOWN]]
        if len(self.malformed) > _SHOWN:
            out.append(f"Ignored {len(self.malformed) - _SHOWN} more malformed permiscope-ignore comments.")
        return out


@dataclass(frozen=True)
class _Marker:
    rules: Optional[Tuple[str, ...]]  # None: any rule
    reason: str
    standalone: bool = False  # the comment is alone on its line, so it also covers the next line


def _normalize_rule(rule_id: str) -> str:
    rule_id = rule_id.upper()
    return rule_id if rule_id.startswith("PSC-") else "PSC-" + rule_id


def _parse(rest: str) -> Optional[_Marker]:
    rest = rest.split("*/")[0].split("-->")[0].strip()
    if rest.startswith(":"):
        rest = rest[1:].strip()
    rules_part, _, reason = rest.partition("--")
    tokens = [t for t in re.split(r"[\s,]+", rules_part.strip()) if t]
    if not tokens:
        return _Marker(None, reason.strip())
    if not all(_RULE_ID.match(t) for t in tokens):
        return None
    return _Marker(tuple(_normalize_rule(t) for t in tokens), reason.strip())


def _comment_start(prefix: str, kind: str) -> Optional[int]:
    """Offset in ``prefix`` where the comment that holds the marker starts, or None when the marker is not its first
    word."""
    m = _OPENERS[kind].search(prefix)
    if m is None:
        return None
    if kind in ("hash", "any") and any(q.group("open") for q in _OPEN_QUOTE.finditer(prefix[:m.start()])):
        return None  # the comment character sits in a quoted value
    return m.start()


def _after_comment(opener: str, rest: str) -> str:
    """Source on the marker's line after its comment ends ("" for a comment that runs to the end of the line)."""
    if opener.startswith(("//", "#")):
        return ""
    return rest.partition("-->" if opener.startswith("<!--") else "*/")[2]


def _markers(files: FileSet, path: str, stats: SuppressionStats) -> Dict[int, List[_Marker]]:
    text = files.text(path)
    lang = language_of(path)
    if "permiscope-ignore" not in text or lang == "json":
        return {}
    kind = _OPENER_KIND.get(lang or "", "any")
    code: Optional[str] = None
    if kind == "code":
        code = lexer.strip_comments_js(text)
    elif kind == "python":
        code = lexer.strip_comments_py(text)
    index = lexer.LineIndex(text)
    out: Dict[int, List[_Marker]] = {}
    for m in _MARKER.finditer(text):
        prefix = text[text.rfind("\n", 0, m.start()) + 1: m.start()]
        if code is not None and code[m.start(): m.start() + len("permiscope-ignore")].strip():
            continue  # in code or a string literal, not a comment
        start = _comment_start(prefix, kind)
        if start is None:
            if kind != "code" or prefix.strip(" \t*"):
                continue
            start = 0  # a line of its own inside a block comment
        line = index.line_of(m.start())
        marker = _parse(m.group("rest"))
        if marker is None:
            stats.malformed.append(f"{path}:{line}")
            continue
        # JSX wraps a comment in braces.
        alone = not prefix[:start].strip(" \t{") and not _after_comment(prefix[start:], m.group("rest")).strip(" \t\r}")
        out.setdefault(line, []).append(_Marker(marker.rules, marker.reason, alone))
    return out


def _config_match(f: Finding, entries: Sequence[IgnoreEntry]) -> Optional[IgnoreEntry]:
    for entry in entries:
        if entry.rule and not re.fullmatch(_glob_to_regex(entry.rule.upper()), f.rule_id):
            continue
        if entry.path and not (f.location.path and path_matches(f.location.path, entry.path)):
            continue
        return entry
    return None


def _glob_to_regex(pattern: str) -> str:
    return ".*".join(re.escape(part) for part in pattern.split("*"))


def apply(findings: Sequence[Finding], files: FileSet, config: Config, *, baseline: Optional[Set[str]],
          enabled: bool) -> SuppressionStats:
    """Set ``status``/``suppression`` on each finding. Precedence: inline, then config, then baseline."""
    stats = SuppressionStats()
    cache: Dict[str, Dict[int, List[_Marker]]] = {}
    for f in findings:
        f.status, f.suppression = "open", None
        if enabled:
            path, line = f.location.path, f.location.line
            if path and line:
                if path not in cache:
                    cache[path] = _markers(files, path, stats)
                candidates = list(cache[path].get(line, ())) + [mk for mk in cache[path].get(line - 1, ()) if mk.standalone]
                marker = next((mk for mk in candidates if mk.rules is None or f.rule_id in mk.rules), None)
                if marker is not None:
                    f.status, f.suppression = "suppressed", f"inline: {redact_line(marker.reason) or 'no reason given'}"
                    stats.inline += 1
                    continue
            entry = _config_match(f, config.ignore)
            if entry is not None:
                f.status, f.suppression = "suppressed", f"config: {redact_line(entry.reason)}"
                stats.config += 1
                continue
        if baseline and f.fingerprint in baseline:
            f.status, f.suppression = "baseline", "baseline"
            stats.baseline += 1
    return stats


def load_baseline(path: Path) -> Set[str]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"{path}: cannot read baseline file: {exc}") from exc
    fps = data.get("fingerprints") if isinstance(data, dict) else None
    if not isinstance(fps, list) or not all(isinstance(x, str) for x in fps):
        raise ValueError(f"{path}: not a Permiscope baseline file (expected schema {BASELINE_SCHEMA} with a "
                         "'fingerprints' list); create one with `permiscope baseline`.")
    return set(fps)


def write_baseline(findings: Sequence[Finding], path: Path) -> int:
    """Record every finding that is not suppressed inline or by config. Returns the number recorded."""
    kept = sorted((f for f in findings if f.status in ("open", "baseline")), key=lambda f: f.fingerprint)
    data = {
        "schema": BASELINE_SCHEMA,
        "fingerprints": sorted({f.fingerprint for f in kept}),
        "findings": [{"fingerprint": f.fingerprint, "rule": f.rule_id, "path": f.location.path} for f in kept],
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    replace_text(path, json.dumps(data, indent=2) + "\n")
    return len(data["fingerprints"])
