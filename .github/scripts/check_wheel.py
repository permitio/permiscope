#!/usr/bin/env python3
"""Check an installed permiscope outside the repository: check_wheel.py <permiscope command>

It must report this version, find what is wrong in a vulnerable example, write its reports, and pass the secure twin.

Exit codes: 0 it works, 1 it does not, 2 wrong usage.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parents[2]
VULNERABLE = str(ROOT / "examples" / "vulnerable-fastapi")
SECURE = str(ROOT / "examples" / "secure-fastapi")


def problems(command: List[str], directory: Path) -> List[str]:
    """Run the command in an empty directory and return what did not go as expected."""
    out = []

    def run(expected: int, *args: str) -> str:
        done = subprocess.run([*command, *args], cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, encoding="utf-8", errors="replace", check=False)
        if done.returncode != expected:
            out.append(f"permiscope {' '.join(args)} exited {done.returncode}, expected {expected}. "
                       f"{' '.join(done.stderr.split())[-500:]}".rstrip())
        return done.stdout

    version = re.search(r'^version = "(.*)"$', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    if version is None or run(0, "--version").strip() != f"permiscope {version.group(1)}":
        out.append("permiscope --version is not the version in pyproject.toml")
    run(1, "scan", VULNERABLE, "--fail-on", "critical", "-q")
    run(0, "scan", VULNERABLE, "--format", "html", "-o", "report.html")
    run(0, "goldfish", VULNERABLE, "--min-severity", "high", "--briefs-dir", "briefs", "-q")
    run(0, "scan", SECURE, "--fail-on", "low", "--min-confidence", "medium", "-q")
    out.extend(f"no {pattern}" for pattern in ("report.html", "briefs/*.md") if not list(directory.glob(pattern)))
    return out


def main(argv: List[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        found = problems([str(Path(argv[0]).absolute())], Path(tmp))
    for problem in found:
        print(f"::error title=Installed wheel::{problem}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
