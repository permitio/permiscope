#!/usr/bin/env python3
"""Report known vulnerabilities in what the repository locks: the docs site (npm) and the developer tools (uv).

The published package has no dependencies. A high or critical npm vulnerability that has a fix fails the audit. The rest
are warnings: those without a fix, and those in the tools, because uv reports no severity.

Environment:
    GATE  "false" turns failures into warnings, for scheduled runs

Exit codes: 0 nothing to fix, 1 a vulnerability to fix, 2 an audit did not complete.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, List, Tuple

ROOT = Path(__file__).resolve().parents[2]
BLOCKING = ("high", "critical")
# The preview features by name, so that uv does not warn about them.
UV_AUDIT = ["uv", "audit", "--locked", "--output-format", "json", "--preview-features", "audit-command,json-output"]

Finding = Tuple[bool, str]  # whether it fails the audit, and its description


class Incomplete(Exception):
    """An audit that did not look at any package."""


def npm_findings(report: Any) -> List[Finding]:
    try:
        if report["metadata"]["dependencies"]["total"] < 1:
            raise Incomplete("npm audited no packages")
        out = []
        for name, data in sorted(report["vulnerabilities"].items()):
            fixable = bool(data["fixAvailable"])
            titles = sorted({v["title"] for v in data["via"] if isinstance(v, dict)})
            note = "fix available" if fixable else "no fix yet"
            out.append((fixable and data["severity"] in BLOCKING,
                        f"site: {name} {data['range']} ({data['severity']}, {note}) {'; '.join(titles)}".rstrip()))
        return out
    except (KeyError, TypeError) as exc:
        raise Incomplete(f"npm audit returned no report: {exc!r}") from exc


def uv_findings(report: Any) -> List[Finding]:
    try:
        if report["summary"]["audited_packages"] < 1:
            raise Incomplete("uv audited no packages")
        return [(False, f"tools: {v['dependency']['name']} {v['dependency']['version']} {v['id']} "
                        f"(fixed in {', '.join(v['fix_versions']) or 'no release yet'}) {v['summary']}")
                for v in report["vulnerabilities"]]
    except (KeyError, TypeError) as exc:
        raise Incomplete(f"uv audit returned no report: {exc!r}") from exc


def run_json(command: List[str], directory: Path) -> Any:
    """The JSON a command prints. Audits exit non-zero on findings, so the exit code says nothing here."""
    run = subprocess.run(command, cwd=directory, stdout=subprocess.PIPE, text=True, check=False)
    try:
        return json.loads(run.stdout)
    except ValueError as exc:
        raise Incomplete(f"{' '.join(command)} exited {run.returncode} without a report") from exc


def main() -> int:
    gate = os.environ.get("GATE") != "false"
    try:
        findings = npm_findings(run_json(["npm", "audit", "--json"], ROOT / "site"))
        findings += uv_findings(run_json(UV_AUDIT, ROOT))
    except (Incomplete, OSError) as exc:
        print(f"::error title=Dependency audit::Did not complete: {exc}")
        return 2
    for blocking, text in findings:
        print(f"::{'error' if blocking and gate else 'warning'} title=Dependency audit::{' '.join(text.split())}")
    blocked = sum(blocking for blocking, _ in findings)
    print(f"{len(findings)} known vulnerabilities, {blocked} to fix now")
    return 1 if blocked and gate else 0


if __name__ == "__main__":
    sys.exit(main())
