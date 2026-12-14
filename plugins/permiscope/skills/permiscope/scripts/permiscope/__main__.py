import os
import sys

# `python -m` puts the current directory first on sys.path. That is usually the repository under review, and its
# modules must not stand in for the standard library. os is already loaded by the time this runs.
if sys.path and sys.path[0] in ("", os.getcwd()):
    del sys.path[0]

from .cli import main  # noqa: E402

sys.exit(main())
