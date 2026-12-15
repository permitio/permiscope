#!/usr/bin/env python3
"""Set Permiscope's version everywhere it is written down, or read a release's notes.

    python3 scripts/set_version.py 0.3.1           # bump, pin the docs to v0.3.1, date the Unreleased changelog
    python3 scripts/set_version.py --notes 0.3.1   # print that release's CHANGELOG.md section
    python3 scripts/set_version.py --check v0.3.1  # exit 1 unless the tag matches the code and the changelog

After a bump, run `make docs` to regenerate the site data, then `make check`.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

ROOT = Path(__file__).resolve().parent.parent
VERSION = r"\d+\.\d+\.\d+"

# Each pattern's single group is the version to replace.
FIELDS = [
    ("pyproject.toml", r'^version = "({v})"'),
    ("uv.lock", r'^name = "permit-permiscope"\nversion = "({v})"'),
    ("plugins/permiscope/skills/permiscope/scripts/permiscope/__init__.py", r'^__version__ = "({v})"'),
    ("plugins/permiscope/skills/permiscope/SKILL.md", r'^  version: "({v})"'),
    ("plugins/permiscope/plugin.json", r'^  "version": "({v})"'),
    ("plugins/permiscope/.claude-plugin/plugin.json", r'^  "version": "({v})"'),
    ("plugins/permiscope/.cursor-plugin/plugin.json", r'^  "version": "({v})"'),
    ("plugins/permiscope/.codex-plugin/plugin.json", r'^  "version": "({v})"'),
    ("plugins/permiscope/gemini-extension.json", r'^  "version": "({v})"'),
    ("site/package.json", r'^  "version": "({v})"'),
    (".github/ISSUE_TEMPLATE/bug-report.yml", r'placeholder: "({v})"'),
    (".github/ISSUE_TEMPLATE/false-positive.yml", r'placeholder: "({v})"'),
    (".github/ISSUE_TEMPLATE/missed-finding.yml", r'placeholder: "({v})"'),
    ("README.md", r"^Permiscope ({v}) — authN/authZ review$"),
]
# Release pins in docs, such as permitio/permiscope@v0.3.0, pre-commit's rev: v0.3.0, and permit-permiscope==0.3.0.
PIN = re.compile(
    rf"(permitio/permiscope@v)({VERSION})\b|(^\s*rev: v)({VERSION})\b|(permit-permiscope==)({VERSION})\b", re.M
)
PIN_SKIP = ("CHANGELOG.md", "RELEASING.md", "docs/design/", "reports/", "examples/", "site/src/content/docs/docs/project/changelog.md")


def _write(path: Path, text: str) -> None:
    path.write_bytes(text.encode("utf-8"))  # LF on every OS; write_text would emit CRLF on Windows


def current() -> str:
    text = (ROOT / "plugins/permiscope/skills/permiscope/scripts/permiscope/__init__.py").read_text(encoding="utf-8")
    return re.search(r'^__version__ = "([^"]+)"', text, re.M).group(1)


def pinned_files() -> List[Path]:
    names = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True, check=True).stdout
    out = []
    for name in names.splitlines():
        if name.startswith(PIN_SKIP) or not name.endswith((".md", ".mdx", ".yml", ".yaml", ".astro")):
            continue
        path = ROOT / name
        if PIN.search(path.read_text(encoding="utf-8")):
            out.append(path)
    return out


def pins(text: str) -> List[str]:
    return [m.group(2) or m.group(4) or m.group(6) for m in PIN.finditer(text)]


def notes(version: str) -> Optional[str]:
    """The body of ``## <version> — <date>`` in CHANGELOG.md, or None."""
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    m = re.search(rf"^## {re.escape(version)} — \d{{4}}-\d\d-\d\d\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    return m.group(1).strip() + "\n" if m else None


def bump(new: str, date: str) -> List[str]:
    old = current()
    changed = []
    for rel, pattern in FIELDS:
        path = ROOT / rel
        text = path.read_text(encoding="utf-8")
        regex = re.compile(pattern.format(v=VERSION), re.M)
        if not regex.search(text):
            raise SystemExit(f"{rel}: no version matching {pattern!r}")
        text = regex.sub(lambda m: m.group(0).replace(m.group(1), new), text)
        _write(path, text)
        changed.append(rel)

    lock = ROOT / "site/package-lock.json"
    data = json.loads(lock.read_text(encoding="utf-8"))
    data["version"] = data["packages"][""]["version"] = new
    _write(lock, json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    changed.append("site/package-lock.json")

    changed += _pin_docs(new)

    changelog = ROOT / "CHANGELOG.md"
    text, n = re.subn(r"^## Unreleased$", f"## {new} — {date}", changelog.read_text(encoding="utf-8"), count=1,
                      flags=re.M)
    if n:
        _write(changelog, text)
        changed.append("CHANGELOG.md")
    elif new != old and notes(new) is None:
        raise SystemExit("CHANGELOG.md: no '## Unreleased' section to release")
    return changed


def _pin_docs(new: str) -> List[str]:
    changed = []
    for path in pinned_files():
        text = PIN.sub(lambda m: (m.group(1) or m.group(3) or m.group(5)) + new, path.read_text(encoding="utf-8"))
        _write(path, text)
        changed.append(str(path.relative_to(ROOT)))

    security = ROOT / "SECURITY.md"
    major_minor = ".".join(new.split(".")[:2])
    text, n = re.subn(r"^\| \d+\.\d+\.x \| Yes \|\n\| < \d+\.\d+ \| No \|$",
                      f"| {major_minor}.x | Yes |\n| < {major_minor} | No |", security.read_text(encoding="utf-8"),
                      flags=re.M)
    if n != 1:
        raise SystemExit("SECURITY.md: supported-versions table not found")
    _write(security, text)
    changed.append("SECURITY.md")
    return changed


def check(tag: str) -> List[str]:
    """Problems that should stop a release of ``tag``."""
    version = current()
    problems = []
    if tag != f"v{version}":
        problems.append(f"tag {tag} does not match the code's version {version} (expected v{version})")
    if notes(version) is None:
        problems.append(f"CHANGELOG.md has no '## {version} — YYYY-MM-DD' section")
    for path in pinned_files():
        stale = sorted(set(pins(path.read_text(encoding="utf-8"))) - {version})
        if stale:
            problems.append(f"{path.relative_to(ROOT)} pins {', '.join(stale)}")
    return problems


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("version", nargs="?", help="new version, such as 0.3.1")
    group.add_argument("--notes", metavar="VERSION", help="print the CHANGELOG.md section for VERSION")
    group.add_argument("--check", metavar="TAG", help="exit 1 unless TAG (v0.3.1) is ready to release")
    parser.add_argument("--date", default=datetime.date.today().isoformat(), help="release date (default: today)")
    args = parser.parse_args(argv)

    if args.notes:
        text = notes(args.notes)
        if text is None:
            print(f"CHANGELOG.md has no section for {args.notes}", file=sys.stderr)
            return 1
        sys.stdout.write(text)
        return 0
    if args.check:
        problems = check(args.check)
        for problem in problems:
            print(f"not ready: {problem}", file=sys.stderr)
        return 1 if problems else 0
    if not re.fullmatch(VERSION, args.version):
        parser.error(f"{args.version!r} is not a MAJOR.MINOR.PATCH version such as 0.3.1")
    for rel in bump(args.version, args.date):
        print(f"updated {rel}")
    print("Next: make docs && make check, then commit, tag v" + args.version + ", and push the tag.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
