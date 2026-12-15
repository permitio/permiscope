#!/usr/bin/env python3
"""Run the unit tests, and fail when too few ran or one was skipped.

`python -m unittest` passes when tests are skipped and, before Python 3.12, when it finds none. Only Windows may skip
tests, those that need symlinks, a POSIX shell, or POSIX permissions.

Exit codes: 0 every test passed, 1 a test failed or was skipped, 2 too few tests ran.
"""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MIN_TESTS = 1000  # a little below the number there are


def outcome(result: unittest.TestResult, may_skip: bool) -> int:
    """This script's exit code for a finished run."""
    if not result.wasSuccessful():
        return 1
    if result.testsRun < MIN_TESTS:
        print(f"::error title=Unit tests::{result.testsRun} tests ran, fewer than {MIN_TESTS}.")
        return 2
    if result.skipped and not may_skip:
        for test, reason in result.skipped:
            print(f"::error title=Unit tests::{test.id()} was skipped: {reason}")
        return 1
    return 0


def main() -> int:
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
    return outcome(unittest.TextTestRunner().run(suite), may_skip=os.name == "nt")


if __name__ == "__main__":
    sys.exit(main())
