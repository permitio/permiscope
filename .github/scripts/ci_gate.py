#!/usr/bin/env python3
"""Fail unless every job that CI needs succeeded.

Environment:
    NEEDS     `toJSON(needs)` of the calling job
    MAY_SKIP  space-separated jobs that may be skipped on this event

Exit codes: 0 every job passed, 1 a job failed, was cancelled, or was skipped when it should have run, 2 the
results could not be read.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Dict, List, Set


def problems(needs: Dict[str, Dict[str, str]], may_skip: Set[str]) -> List[str]:
    """Return one line for each job that did not do what it had to."""
    bad = []
    for job, data in sorted(needs.items()):
        result = data["result"]
        if result == "success" or (result == "skipped" and job in may_skip):
            continue
        bad.append(f"{job}: {result}")
    return bad


def main() -> int:
    try:
        needs = json.loads(os.environ["NEEDS"])
        bad = problems(needs, set(os.environ.get("MAY_SKIP", "").split()))
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        print(f"::error title=CI::Could not read the job results: {exc!r}")
        return 2
    if not needs:
        print("::error title=CI::No job results; CI must need every other job.")
        return 2
    for job, data in sorted(needs.items()):
        print(f"{job}: {data['result']}")
    if bad:
        print(f"::error title=CI::Jobs that did not succeed: {', '.join(bad)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
