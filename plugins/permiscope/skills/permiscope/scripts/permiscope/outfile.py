"""Write the files a user asked for without following links planted in the scanned repository."""

from __future__ import annotations

import errno
import os
import secrets
from pathlib import Path


def replace_text(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` by renaming a new file over it.

    Readers never see a half-written file, and a symbolic link at ``path`` is replaced instead of followed.
    """
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    try:
        # Mode "x" refuses an existing name, links included.
        with open(tmp, "x", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def refuse_links(path: Path, root: Path) -> None:
    """Raise ``OSError`` when ``path`` lies under ``root`` and a symbolic link on the way leads elsewhere.

    A repository can commit a link named like a working directory, so a write that looks local would land outside it.
    """
    path, real_root = Path(os.path.abspath(path)), os.path.realpath(root)
    base = next((p for p in (path, *path.parents) if os.path.realpath(p) == real_root and not p.is_symlink()), None)
    if base is None:
        return
    here = base
    for part in path.relative_to(base).parts:
        here = here / part
        if here.is_symlink():
            raise OSError(errno.ELOOP, f"{here} is a symbolic link inside the scanned repository; remove it or write "
                                       "somewhere else")
