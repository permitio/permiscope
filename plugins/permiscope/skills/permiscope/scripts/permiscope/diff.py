"""Compare two scan results for PR / policy regression review."""

from __future__ import annotations

import json
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Collection, Deque, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from . import probability
from .model import Entrypoint, Finding, ScanResult
from .report.markdown import code, prose
from .screening import SECRET_RULES


_AUTHN_RANK = {s: i for i, s in enumerate(("enforced", "public", "unknown", "none"))}
_AUTHZ_RANK = {s: i for i, s in enumerate(("resource", "scoped-query", "permission", "role", "unknown", "none"))}
_SHOWN = 10
_NOT_ANALYZED = ("{} file(s) or step(s) could not be analyzed, so findings in them are counted neither as new nor as "
                 "resolved:")
_HIGH_IMPACT = {"destructive", "payments", "writes-data", "code-execution", "external-communication"}


@dataclass
class DiffResult:
    new_findings: List[Finding] = field(default_factory=list)
    resolved_findings: List[Finding] = field(default_factory=list)
    # Suppressed (inline, config, or baseline) in head but not in base, whether or not the finding itself is new.
    newly_suppressed: List[Finding] = field(default_factory=list)
    suppressed: int = 0
    new_entrypoints: List[Entrypoint] = field(default_factory=list)
    removed_entrypoints: List[Entrypoint] = field(default_factory=list)
    weakened_entrypoints: List[Dict[str, str]] = field(default_factory=list)
    new_roles: List[str] = field(default_factory=list)
    new_high_impact_tools: List[Entrypoint] = field(default_factory=list)
    # Files and steps that failed in head. Findings of the base in such a file are not counted as resolved.
    not_analyzed: List[str] = field(default_factory=list)
    # Set by --min-probability: the threshold and how many new findings fell below it.
    min_probability: Optional[float] = None
    below_minimum: int = 0

    def filter_new(self, minimum: Optional[float]) -> None:
        if minimum is None:
            return
        kept = [f for f in self.new_findings if probability.meets(f, minimum)]
        self.min_probability = minimum
        self.below_minimum = len(self.new_findings) - len(kept)
        self.new_findings = kept

    def to_dict(self) -> Dict:
        return {
            "min_probability": self.min_probability,
            "below_minimum": self.below_minimum,
            "new_findings": [f.to_dict() for f in self.new_findings],
            "resolved_findings": [f.to_dict() for f in self.resolved_findings],
            "newly_suppressed": [f.to_dict() for f in self.newly_suppressed],
            "suppressed": self.suppressed,
            "new_entrypoints": [e.to_dict() for e in self.new_entrypoints],
            "removed_entrypoints": [e.to_dict() for e in self.removed_entrypoints],
            "weakened_entrypoints": list(self.weakened_entrypoints),
            "new_roles": list(self.new_roles),
            "new_high_impact_tools": [e.to_dict() for e in self.new_high_impact_tools],
            "not_analyzed": list(self.not_analyzed),
        }


def compare(base: ScanResult, head: ScanResult, *, renamed: Optional[Mapping[str, str]] = None,
            unchanged: Collection[str] = ()) -> DiffResult:
    """``renamed`` maps base paths to head paths; ``unchanged`` names the renamed base files with the same content."""
    new_paths: Dict[str, str] = dict(renamed or {})
    base_open = {f.fingerprint for f in base.open_findings()}
    base_suppressed = {f.fingerprint for f in base.findings} - base_open
    suppressed = [f for f in head.findings if f.status != "open"]
    pairs, new_eps, removed = _pair_entrypoints(base.entrypoints, head.entrypoints)
    moved = _moved_findings(base, head, {(b.id, b.file): h.file for b, h in pairs}, new_paths, unchanged)

    def known_as(f: Finding) -> str:
        return moved.get(f.fingerprint, f.fingerprint)

    head_all = {known_as(f) for f in head.findings}
    not_analyzed = head.coverage.parse_errors + head.coverage.rule_errors
    failed = tuple(e.partition(": ")[0] for e in not_analyzed)

    weakened = []
    for be, he in pairs:
        reasons = []
        if _AUTHN_RANK.get(he.authn, 0) > _AUTHN_RANK.get(be.authn, 0):
            reasons.append(f"authn {be.authn}→{he.authn}")
        if _AUTHZ_RANK.get(he.authz, 0) > _AUTHZ_RANK.get(be.authz, 0):
            reasons.append(f"authz {be.authz}→{he.authz}")
        if reasons:
            weakened.append({"id": he.id, "file": he.file, "change": ", ".join(reasons)})

    return DiffResult(
        new_findings=_sorted(f for f in head.open_findings() if known_as(f) not in base_open),
        # A finding that is only suppressed in head is still there.
        resolved_findings=_sorted(f for f in base.open_findings() if f.fingerprint not in head_all and not
                                  {f.rule_id, f.location.path, new_paths.get(f.location.path)}.intersection(failed)),
        newly_suppressed=_sorted(f for f in suppressed if known_as(f) not in base_suppressed),
        suppressed=len(suppressed),
        new_entrypoints=new_eps,
        removed_entrypoints=removed,
        weakened_entrypoints=weakened,
        new_roles=sorted(set(head.signals.role_literals) - set(base.signals.role_literals)),
        new_high_impact_tools=[e for e in new_eps
                               if e.kind in ("mcp-tool", "agent-tool") and set(e.capabilities) & _HIGH_IMPACT],
        not_analyzed=not_analyzed,
    )


def _moved_findings(base: ScanResult, head: ScanResult, moved_routes: Mapping[Tuple[str, str], str],
                    renamed: Mapping[str, str], unchanged: Collection[str]) -> Dict[str, str]:
    """Head fingerprint to base fingerprint of the findings whose file moved: a fingerprint includes the path.

    The snippet of a secret is masked, so another secret would look the same. One is paired only when its file did not
    change."""
    same = {f.fingerprint for f in base.findings} & {f.fingerprint for f in head.findings}
    pool: Dict[object, Deque[Finding]] = defaultdict(deque)
    for f in sorted(base.findings, key=lambda f: f.location.line):
        path = f.location.path
        target = renamed.get(path)
        if f.rule_id in SECRET_RULES:
            target = target if path in unchanged else None
        elif target is None:
            target = moved_routes.get((f.entrypoint or "", path))
        if f.fingerprint not in same and target not in (None, path):
            pool[f.rule_id, target, f.location.snippet, f.entrypoint].append(f)
    out = {}
    for f in sorted(head.findings, key=lambda f: f.location.line):
        candidates = pool[f.rule_id, f.location.path, f.location.snippet, f.entrypoint]
        if f.fingerprint not in same and candidates:
            out[f.fingerprint] = candidates.popleft().fingerprint
    return out


def _sorted(findings: Iterable[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: f.sort_key())


def _pair_entrypoints(
    base: Sequence[Entrypoint], head: Sequence[Entrypoint],
) -> Tuple[List[Tuple[Entrypoint, Entrypoint]], List[Entrypoint], List[Entrypoint]]:
    """``(base, head)`` pairs, then the entrypoints only in head and only in base.

    Ids are ``METHOD path`` and repeat across services, so the same id in the same file is the same entrypoint; an id
    left over on both sides moved to another file.
    """
    pairs: List[Tuple[Entrypoint, Entrypoint]] = []
    left, unpaired = list(base), list(head)
    for key in (lambda e: (e.id, e.file), lambda e: e.id):
        pool: Dict[object, Deque[Entrypoint]] = defaultdict(deque)
        for e in left:
            pool[key(e)].append(e)
        rest = []
        for e in unpaired:
            if pool[key(e)]:
                pairs.append((pool[key(e)].popleft(), e))
            else:
                rest.append(e)
        paired = {id(b) for b, _ in pairs}
        left, unpaired = [e for e in left if id(e) not in paired], rest
    return pairs, unpaired, left


def render(diff: DiffResult, fmt: str) -> str:
    fmt = (fmt or "terminal").lower()
    if fmt == "json":
        return json.dumps(diff.to_dict(), indent=2) + "\n"
    if fmt == "md":
        return _md(diff)
    return _terminal(diff)


def _terminal(diff: DiffResult) -> str:
    lines = [
        f"New findings: {len(diff.new_findings)}",
        f"Resolved findings: {len(diff.resolved_findings)}",
        f"Newly suppressed findings: {len(diff.newly_suppressed)} ({diff.suppressed} suppressed in total)",
        f"New entrypoints: {len(diff.new_entrypoints)}",
        f"Removed entrypoints: {len(diff.removed_entrypoints)}",
        f"Weakened entrypoints: {len(diff.weakened_entrypoints)}",
        f"New roles: {', '.join(diff.new_roles) or '—'}",
        f"New high-impact tools: {len(diff.new_high_impact_tools)}",
        "",
    ]
    if diff.not_analyzed:
        lines += [_NOT_ANALYZED.format(len(diff.not_analyzed)), *(f"  {e}" for e in diff.not_analyzed[:_SHOWN]), ""]
    if diff.below_minimum:
        lines += [_below(diff), ""]
    if diff.new_findings:
        lines.append("New findings (probability that each is real in parentheses):")
        for f in diff.new_findings:
            lines.append(f"  {f.severity.upper()} {f.rule_id} {f.location.path}:{f.location.line} {f.title} "
                         f"({probability.percent(probability.effective(f))})")
        lines.append("")
    if diff.newly_suppressed:
        lines.append("Newly suppressed findings (not counted as new or resolved):")
        for f in diff.newly_suppressed:
            lines.append(f"  {f.severity.upper()} {f.rule_id} {f.location.path}:{f.location.line} {f.title} "
                         f"[{f.suppression}]")
        lines.append("")
    if diff.weakened_entrypoints:
        lines.append("Weakened entrypoints:")
        for w in diff.weakened_entrypoints:
            lines.append(f"  {w['id']} ({w['file']}): {w['change']}")
        lines.append("")
    if diff.new_entrypoints:
        lines.append("New entrypoints:")
        for e in diff.new_entrypoints[:30]:
            lines.append(f"  {e.id} authn={e.authn} authz={e.authz} ({e.file}:{e.line})")
    return "\n".join(lines).rstrip() + "\n"


def _md(diff: DiffResult) -> str:
    lines = [
        "# Permiscope diff",
        "",
        f"- New findings: **{len(diff.new_findings)}**",
        f"- Resolved: **{len(diff.resolved_findings)}**",
        f"- Newly suppressed: **{len(diff.newly_suppressed)}** ({diff.suppressed} in total)",
        f"- Weakened entrypoints: **{len(diff.weakened_entrypoints)}**",
        f"- New roles: {', '.join(code(r) for r in diff.new_roles) or '—'}",
        "",
        *([_NOT_ANALYZED.format(len(diff.not_analyzed)), "", *(f"- {code(e)}" for e in diff.not_analyzed[:_SHOWN]), ""]
          if diff.not_analyzed else []),
        "## New findings",
        "",
    ]
    if diff.below_minimum:
        lines += [_below(diff), ""]
    if not diff.new_findings:
        lines.append("_None_")
    for f in diff.new_findings:
        lines.append(f"- `{f.rule_id}` **{f.severity}** {code(f'{f.location.path}:{f.location.line}')} — {f.title} "
                     f"(probability {probability.percent(probability.effective(f))})")
    if diff.newly_suppressed:
        lines += ["", "## Newly suppressed findings", ""]
        for f in diff.newly_suppressed:
            lines.append(f"- `{f.rule_id}` **{f.severity}** {code(f'{f.location.path}:{f.location.line}')} — {f.title} "
                         f"({prose(f.suppression or '')})")
    if diff.weakened_entrypoints:
        lines += ["", "## Weakened entrypoints", ""]
        for w in diff.weakened_entrypoints:
            lines.append(f"- {code(w['id'])} — {prose(w['change'])}")
    return "\n".join(lines) + "\n"


def _below(diff: DiffResult) -> str:
    return (f"{diff.below_minimum} new finding(s) below the {probability.percent(diff.min_probability)} "
            "minimum probability are hidden (--min-probability).")
