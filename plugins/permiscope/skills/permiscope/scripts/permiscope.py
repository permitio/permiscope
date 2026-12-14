#!/usr/bin/env python3
"""Run the Permiscope scanner without installing it: ``python3 permiscope.py scan .``"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from permiscope.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
