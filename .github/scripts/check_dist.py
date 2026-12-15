#!/usr/bin/env python3
"""Check what a release would publish: check_dist.py <dist directory> <plugin archive directory>

The sdist holds the engine and its documents, the wheel holds the engine alone and needs no other package, and the
plugin archives hold the same files, with the manifest and the skill at their root.

Exit codes: 0 as expected, 1 something is missing or extra, 2 wrong usage.
"""

from __future__ import annotations

import re
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import List

ENGINE = "plugins/permiscope/skills/permiscope/scripts/permiscope/"
SDIST_DOCUMENTS = {"README.md", "LICENSE", "CHANGELOG.md", "pyproject.toml", "PKG-INFO", ".gitignore"}
PLUGIN_ARCHIVES = ["darwin.permiscope.tar.gz", "linux.permiscope.tar.gz", "win32.permiscope.zip"]
PLUGIN_ROOT_FILES = {"gemini-extension.json", "plugin.json", "skills/permiscope/SKILL.md"}
# The skill alone, for upload in the Claude apps: one folder named like the skill, holding SKILL.md.
SKILL_ARCHIVE = "permiscope-skill.zip"


def tar_files(path: Path) -> List[str]:
    with tarfile.open(path) as tar:
        return [m.name for m in tar.getmembers() if m.isfile()]


def zip_files(path: Path) -> List[str]:
    with zipfile.ZipFile(path) as archive:
        return [name for name in archive.namelist() if not name.endswith("/")]


def sdist_problems(path: Path) -> List[str]:
    files = [name.split("/", 1)[1] for name in tar_files(path)]
    out = [f"{path.name}: unexpected {f}" for f in files if not f.startswith(ENGINE) and f not in SDIST_DOCUMENTS]
    if f"{ENGINE}cli.py" not in files:
        out.append(f"{path.name}: no engine")
    return out


def wheel_problems(path: Path) -> List[str]:
    files = zip_files(path)
    out = [f"{path.name}: unexpected {f}" for f in files if not re.match(r"permiscope/|permit_permiscope-[\w.]+\.dist-info/", f)]
    if "permiscope/cli.py" not in files:
        out.append(f"{path.name}: no engine")
    with zipfile.ZipFile(path) as archive:
        for name in files:
            if name.endswith(".dist-info/METADATA") and b"\nRequires-Dist:" in archive.read(name):
                out.append(f"{path.name}: depends on another package")
    return out


def plugin_problems(directory: Path) -> List[str]:
    out, contents = [], []
    for name in PLUGIN_ARCHIVES:
        path = directory / name
        if not path.is_file():
            out.append(f"{name}: missing")
            continue
        files = set(zip_files(path) if name.endswith(".zip") else tar_files(path))
        contents.append(files)
        out += [f"{name}: no {f} at its root" for f in sorted(PLUGIN_ROOT_FILES - files)]
    if any(files != contents[0] for files in contents):
        out.append("the plugin archives differ")
    return out


def skill_problems(directory: Path) -> List[str]:
    path = directory / SKILL_ARCHIVE
    if not path.is_file():
        return [f"{SKILL_ARCHIVE}: missing"]
    files = zip_files(path)
    out = [f"{SKILL_ARCHIVE}: {f} is outside permiscope/" for f in files if not f.startswith("permiscope/")]
    if "permiscope/SKILL.md" not in files:
        out.append(f"{SKILL_ARCHIVE}: no permiscope/SKILL.md")
    return out


def problems(dist: Path, plugin: Path) -> List[str]:
    sdists, wheels = sorted(dist.glob("*.tar.gz")), sorted(dist.glob("*.whl"))
    if len(sdists) != 1 or len(wheels) != 1 or len(list(dist.iterdir())) != 2:
        return [f"{dist} must hold one sdist and one wheel, not {sorted(p.name for p in dist.iterdir())}"]
    return sdist_problems(sdists[0]) + wheel_problems(wheels[0]) + plugin_problems(plugin) + skill_problems(plugin)


def main(argv: List[str]) -> int:
    if len(argv) != 2 or not all(Path(a).is_dir() for a in argv):
        print(__doc__)
        return 2
    found = problems(Path(argv[0]), Path(argv[1]))
    for line in found:
        print(f"::error title=Release contents::{line}")
    if not found:
        print("The sdist, the wheel, and the plugin archives hold what they should.")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
