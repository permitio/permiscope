#!/usr/bin/env python3
"""Scan commits for secrets with a gitleaks whose checksum is verified.

Environment:
    BASE_SHA, HEAD_SHA  the commits of a pull request; without both, every commit reachable from HEAD is scanned
    RUNNER_TEMP         where gitleaks is installed

Exit codes: 0 clean, 1 secrets found (redacted in the log), 2 the scan did not complete.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import secrets
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path
from typing import Mapping

# The version of the gitleaks hook in .pre-commit-config.yaml, and its linux_x64 line in the release's checksums.txt.
VERSION = "8.30.1"
SHA256 = "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
URL = f"https://github.com/gitleaks/gitleaks/releases/download/v{VERSION}/gitleaks_{VERSION}_linux_x64.tar.gz"
LEAKS_FOUND = 3  # gitleaks exits 1 on an error too, so findings get a code of their own


def install(archive: bytes, directory: Path) -> Path:
    """Extract gitleaks from a release archive that matches SHA256."""
    digest = hashlib.sha256(archive).hexdigest()
    if digest != SHA256:
        raise ValueError(f"{URL} has SHA-256 {digest}, expected {SHA256}")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        member = tar.extractfile("gitleaks")
        if member is None:
            raise ValueError(f"{URL} has no gitleaks binary")
        binary = directory / "gitleaks"
        binary.write_bytes(member.read())
    binary.chmod(0o755)
    return binary


def log_opts(env: Mapping[str, str]) -> str:
    """The git log arguments for the commits to scan."""
    base, head = env.get("BASE_SHA", ""), env.get("HEAD_SHA", "")
    for sha in (base, head):
        if sha and not re.fullmatch(r"[0-9a-f]{40}", sha):
            raise ValueError(f"not a commit SHA: {sha!r}")
    return f"{base}..{head}" if base and head else "HEAD"


def git(*args: str) -> str:
    return subprocess.run(["git", *args], stdout=subprocess.PIPE, text=True, check=True).stdout.strip()


def require_commits(commits: str) -> None:
    """Fail unless the checkout holds the commits: gitleaks passes when it finds nothing to scan."""
    if git("rev-parse", "--is-shallow-repository") != "false":
        raise ValueError("the checkout is shallow; fetch the whole history")
    if git("rev-list", "--count", commits) == "0":
        raise ValueError(f"no commits in {commits}")


def outcome(returncode: int, output: str) -> int:
    """This script's exit code for a gitleaks run, which exits 0 even when git failed under it."""
    if returncode == LEAKS_FOUND:
        return 1
    if returncode != 0 or " ERR " in output or "commits scanned" not in output:
        return 2
    return 0


def main() -> int:
    try:
        commits = log_opts(os.environ)
        require_commits(commits)
        with urllib.request.urlopen(URL, timeout=60) as response:
            gitleaks = install(response.read(), Path(os.environ["RUNNER_TEMP"]))
        run = subprocess.run(
            [str(gitleaks), "git", "--no-banner", "--no-color", "--redact", "--verbose",
             "--exit-code", str(LEAKS_FOUND), f"--log-opts={commits}", "."],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False,
        )
    except (KeyError, OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as exc:
        print(f"::error title=Secret scan::The scan did not run: {exc!r}")
        return 2
    # The output quotes commits, which must not be read as workflow commands.
    token = secrets.token_hex(16)
    print(f"::stop-commands::{token}\n{run.stdout}\n::{token}::")
    code = outcome(run.returncode, run.stdout)
    if code == 1:
        print("::error title=Secret scan::Secrets found. Revoke them first, then remove them.")
    elif code == 2:
        print(f"::error title=Secret scan::The scan of {commits} did not complete.")
    return code


if __name__ == "__main__":
    sys.exit(main())
