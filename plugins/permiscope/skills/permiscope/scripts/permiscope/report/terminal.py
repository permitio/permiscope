"""Human-friendly terminal summary with optional ANSI color."""

from __future__ import annotations

import shlex
from collections import Counter
from typing import List, Optional

from .. import probability
from ..model import SEVERITIES, Finding, ScanResult

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_COLORS = {
    "critical": "\033[95m",
    "high": "\033[91m",
    "medium": "\033[93m",
    "low": "\033[94m",
    "info": "\033[90m",
}


def render(result: ScanResult, *, color: bool = False, verbose: bool = False,
           limit: Optional[int] = None, command: str = "permiscope") -> str:
    c = _paint if color else (lambda text, *_a, **_k: text)
    lines: List[str] = []
    open_f = result.open_findings()
    if limit is not None:
        shown = open_f[:limit]
    else:
        shown = open_f

    lines.append(c(f"Permiscope {result.tool.get('version', '')} — authN/authZ review", "bold"))
    lines.append(f"Root: {result.root}")
    fw = ", ".join(result.inventory.frameworks) or "unknown stack"
    langs = ", ".join(f"{k}:{v}" for k, v in sorted(result.inventory.languages.items())[:6]) or "—"
    lines.append(f"Inventory: {fw} · languages {langs} · "
                 f"{result.coverage.files_analyzed}/{result.coverage.files_seen} files analyzed")

    authn = Counter(e.authn for e in result.entrypoints)
    authz = Counter(e.authz for e in result.entrypoints)
    lines.append(
        f"Entrypoints: {result.coverage.entrypoints_total} "
        f"(authn enforced={authn.get('enforced', 0)} none={authn.get('none', 0)} "
        f"unknown={authn.get('unknown', 0)}; "
        f"authz resource={authz.get('resource', 0)} none={authz.get('none', 0)} "
        f"unknown={authz.get('unknown', 0)})"
    )
    gap = next((p for p in result.posture if p.area == "coverage" and p.rating != "good"), None)
    if gap:
        lines.append(c(f"Coverage {gap.rating}: {gap.rationale}", "medium"))
    failed = result.coverage.parse_errors + result.coverage.rule_errors
    if failed:
        what = "file or step" if len(failed) == 1 else "files or steps"
        lines.append(c(f"{len(failed)} {what} could not be analyzed, so findings there may be missing:", "medium"))
        lines += [f"  {e}" for e in (failed if verbose else failed[:5])]
        if len(failed) > 5 and not verbose:
            lines.append(f"  and {len(failed) - 5} more; -v lists them")
    lines.append("")

    if not shown:
        limited = gap is not None and gap.rating == "limited"
        lines.append(c("No open findings, but coverage is limited (see above)." if limited else "No open findings.", "bold"))
    else:
        above = probability.above_cutoff(open_f)
        if any(f.probability is not None for f in open_f) and above < len(open_f):
            cut = probability.percent(probability.CUTOFF)
            lines.append(f"{above} of {len(open_f)} open findings are at or above the "
                         f"{cut} balanced cutoff; below it most are false positives or deliberate. "
                         "Hide those with --min-probability balanced.")
            lines.append("")
        by_sev = {s: [f for f in shown if f.severity == s] for s in SEVERITIES}
        totals = Counter(f.severity for f in open_f)
        for sev in SEVERITIES:
            group = by_sev[sev]
            if not group:
                continue
            count = f"{len(group)} of {totals[sev]}" if len(group) < totals[sev] else str(len(group))
            lines.append(c(f"{sev.upper()} ({count})", sev))
            for f in group:
                lines.append(_finding_block(f, c, verbose=verbose))
            lines.append("")

    suppressed = sum(result.coverage.suppressed.values()) if result.coverage.suppressed else 0
    if suppressed or result.coverage.notes:
        lines.append(f"Suppressed: {suppressed}" + (
            f" ({', '.join(f'{v} {k}' for k, v in result.coverage.suppressed.items())})"
            if result.coverage.suppressed else ""))
        for note in result.coverage.notes:
            lines.append(c(f"  note: {note}", "dim"))

    if result.posture:
        posture_line = " · ".join(f"{p.area}={p.rating}" for p in result.posture)
        lines.append(f"Posture: {posture_line}")

    lines.append("")
    root = shlex.quote(result.root)
    lines.append(c("Next steps", "bold"))
    lines.append(f"  · {command} explain <RULE_ID>    details, verification steps, and fix guidance")
    lines.append(f"  · {command} scan {root} --format html -o .permiscope/report.html")
    lines.append(f"  · {command} scan {root} --format md -o .permiscope/report.md")
    lines.append(f"  · {command} scan {root} --format sarif -o permiscope.sarif")
    lines.append("  · Ask your coding assistant: \"Review authentication and authorization with Permiscope\"")
    if limit is not None and len(open_f) > limit:
        lines.append(f"  · Showing {limit} of {len(open_f)} open findings; omit --limit for all.")
    return "\n".join(lines).rstrip() + "\n"


def _finding_block(f: Finding, c, *, verbose: bool) -> str:
    p = probability.effective(f)
    odds = "" if p is None else f", {probability.percent(p)} {probability.label(p)}"
    if f.review:
        odds += f", reviewed: {f.review['verdict']}"
    head = (f"  {c(f.severity.upper(), f.severity)} {f.rule_id} {f.title} "
            f"({f.confidence} confidence{odds})")
    loc = f"    {f.location.path}:{f.location.line}"
    if f.entrypoint:
        loc += f"  {f.entrypoint}"
    parts = [head, loc, f"    {f.message}"]
    if f.location.snippet:
        parts.append(c(f"    | {f.location.snippet}", "dim"))
    if f.remediation:
        parts.append(f"    → {f.remediation}")
    if verbose and f.evidence:
        for ev in f.evidence[:5]:
            parts.append(c(f"      evidence: {ev}", "dim"))
    if verbose and f.screening:
        for s in f.screening[:5]:
            parts.append(c(f"      counter-evidence: {s.get('detail', '')}", "dim"))
    return "\n".join(parts)


def _paint(text: str, kind: str = "") -> str:
    if kind == "bold":
        return f"{_BOLD}{text}{_RESET}"
    if kind == "dim":
        return f"{_DIM}{text}{_RESET}"
    color = _COLORS.get(kind, "")
    if color:
        return f"{color}{text}{_RESET}"
    return text
