#!/usr/bin/env python3
"""Check what action.yml did in the action job, which runs it on a vulnerable example and on its secure twin.

Environment:
    OUTCOME, OPEN, SARIF  the vulnerable run's step outcome, and its open-findings and sarif outputs
    SECURE_OPEN           the secure run's open-findings output

Exit codes: 0 as expected, 1 not.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import List, Mapping

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = "examples/vulnerable-express-api/"


def problems(env: Mapping[str, str], root: Path) -> List[str]:
    """Return what did not go as expected. Code scanning resolves SARIF paths from the root of the repository."""
    out = []
    if env["OUTCOME"] != "failure":
        out.append(f"the gate did not fail the vulnerable run, whose outcome is {env['OUTCOME']!r}")
    if not env["OPEN"].isdigit() or int(env["OPEN"]) == 0:
        out.append(f"the vulnerable run has {env['OPEN']!r} open findings")
    if env["SECURE_OPEN"] != "0":
        out.append(f"the secure run has {env['SECURE_OPEN']!r} open findings")
    try:
        sarif = json.loads(Path(env["SARIF"]).read_text(encoding="utf-8"))
        uris = {location["physicalLocation"]["artifactLocation"]["uri"]
                for result in sarif["runs"][0]["results"] for location in result["locations"]}
    except (OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        return [*out, f"the SARIF file cannot be read: {exc!r}"]
    if not uris:
        out.append("the SARIF file has no locations")
    out.extend(f"the SARIF path {uri} is not a file of the example" for uri in sorted(uris)
               if not uri.startswith(EXAMPLE) or not (root / uri).is_file())
    return out


def main() -> int:
    found = problems(os.environ, ROOT)
    for problem in found:
        print(f"::error title=Action::{problem}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
