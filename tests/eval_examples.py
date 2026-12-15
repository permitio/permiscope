#!/usr/bin/env python3
"""Evaluate Permiscope recall/precision against labelled example apps."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "plugins" / "permiscope" / "skills" / "permiscope" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from permiscope import engine  # noqa: E402
from permiscope.model import severity_rank, confidence_rank  # noqa: E402


@dataclass
class EvalResult:
    app: str
    tp: int = 0
    fn: int = 0
    fp: int = 0
    recall: float = 0.0
    precision: float = 0.0
    details: List[str] = field(default_factory=list)


def _line_window(files: Dict[str, List[str]], path: str, line: int, radius: int = 2) -> str:
    lines = files.get(path) or []
    start = max(0, line - 1 - radius)
    end = min(len(lines), line + radius)
    return "\n".join(lines[start:end])


def counts_as_false_positive(finding) -> bool:
    """An unlabelled open finding a reviewer would have to triage: medium+ confidence, low+ severity."""
    return (
        finding.status == "open"
        and confidence_rank(finding.confidence) <= confidence_rank("medium")
        and severity_rank(finding.severity) <= severity_rank("low")
    )


def match_expected(app_dir: Path, result, expected: List[dict]) -> Dict[int, int]:
    """Map each matched expectation (by index) to the index of the finding that satisfies it."""
    file_lines: Dict[str, List[str]] = {}
    for f in result.findings:
        path = f.location.path
        if path not in file_lines:
            try:
                file_lines[path] = (app_dir / path).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                file_lines[path] = []

    matched_findings: Set[int] = set()
    out: Dict[int, int] = {}
    for n, exp in enumerate(expected):
        rule = exp["rule"]
        path = exp["file"]
        contains = exp.get("contains") or ""
        hit = None
        for i, f in enumerate(result.findings):
            if i in matched_findings:
                continue
            if f.rule_id != rule:
                continue
            # Project-level expectations use file="*"
            if path != "*" and f.location.path != path:
                continue
            if path == "*" or not contains:
                hit = i
                break
            window = _line_window(file_lines, f.location.path, f.location.line)
            snippet = f.location.snippet or ""
            if contains in window or contains in snippet:
                hit = i
                break
        if hit is not None:
            matched_findings.add(hit)
            out[n] = hit
    return out


def match_labels(app_dir: Path, result) -> Tuple[Dict[int, int], Set[int], List[dict]]:
    """``(finding per label, findings that an allowance covers, allowances that cover none)``.

    ``allowed_extra`` lists accurate findings that are not planted bugs, one entry per finding.
    """
    data = json.loads((app_dir / "expected.json").read_text(encoding="utf-8"))
    expected, allowed = data.get("expected", []), data.get("allowed_extra", [])
    matches = match_expected(app_dir, result, expected + allowed)
    labels = {n: i for n, i in matches.items() if n < len(expected)}
    extra = {i for n, i in matches.items() if n >= len(expected)}
    return labels, extra, [a for n, a in enumerate(allowed, len(expected)) if n not in matches]


def unexplained(app_dir: Path) -> Tuple[list, List[dict]]:
    """Open findings that no label and no allowance covers, and allowances that cover no finding."""
    result = engine.scan(app_dir)
    labels, extra, stale = match_labels(app_dir, result)
    known = set(labels.values()) | extra
    return [f for i, f in enumerate(result.findings) if f.status == "open" and i not in known], stale


def evaluate(app_dir: Path) -> EvalResult:
    data = json.loads((app_dir / "expected.json").read_text(encoding="utf-8"))
    expected = data.get("expected", [])
    result = engine.scan(app_dir)
    matches, allowed, _ = match_labels(app_dir, result)
    matched_findings = set(matches.values()) | allowed
    tp = len(matches)
    fn = len(expected) - tp
    details: List[str] = []
    for n, exp in enumerate(expected):
        if n in matches:
            f = result.findings[matches[n]]
            details.append(f"TP {exp['rule']} {f.location.path}:{f.location.line}")
        else:
            details.append(f"FN {exp['rule']} {exp['file']} :: {exp.get('contains') or ''!r}")

    fp = 0
    for i, f in enumerate(result.findings):
        if i in matched_findings or not counts_as_false_positive(f):
            continue
        fp += 1
        details.append(f"FP {f.rule_id} {f.location.path}:{f.location.line} {f.title}")

    recall = tp / len(expected) if expected else 1.0
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    return EvalResult(
        app=data.get("app", app_dir.name),
        tp=tp, fn=fn, fp=fp, recall=recall, precision=precision,
        details=details,
    )


def secure_findings(app_dir: Path) -> list:
    """Findings in a secure twin, at any confidence; every one of them is a false positive."""
    return engine.scan(app_dir).open_findings()


MIN_RECALL = 0.9
MIN_PRECISION = 0.8


def main() -> int:
    failures: List[str] = []
    print(f"{'app':28} {'tp':>3} {'fn':>3} {'fp':>3} {'recall':>7} {'prec':>7}")
    apps = sorted((ROOT / "examples").glob("*/expected.json"))
    twins = sorted(d for d in (ROOT / "examples").glob("secure-*") if d.is_dir())
    if not apps or not twins:
        failures.append("examples/ has no labelled apps or no secure twins, so nothing was measured")
    for expected in apps:
        ev = evaluate(expected.parent)
        print(f"{ev.app:28} {ev.tp:3} {ev.fn:3} {ev.fp:3} {ev.recall:7.2%} {ev.precision:7.2%}")
        for d in ev.details:
            if d.startswith("FN") or d.startswith("FP"):
                print(f"  {d}")
        if ev.recall < MIN_RECALL:
            failures.append(f"{ev.app}: recall {ev.recall:.2%} is below {MIN_RECALL:.0%}")
        if ev.precision < MIN_PRECISION:
            failures.append(f"{ev.app}: precision {ev.precision:.2%} is below {MIN_PRECISION:.0%}")
    for secure in twins:
        found = secure_findings(secure)
        print(f"{secure.name:28} {'':3} {'':3} {len(found):3} {'':7} {'clean' if not found else 'NOT CLEAN':>7}")
        for f in found:
            print(f"  FP {f.rule_id} {f.location.path}:{f.location.line} {f.title}")
        if found:
            failures.append(f"{secure.name}: {len(found)} finding(s) in a secure app")
    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
