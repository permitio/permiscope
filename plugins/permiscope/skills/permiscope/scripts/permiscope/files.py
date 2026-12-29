"""Repository file discovery with safe, bounded reading."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import stat
import subprocess
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

from .config import Config
from .redact import redact_name

_LANGUAGES = {
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".py": "python",
    ".json": "json",
    ".toml": "toml",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".rego": "rego",
    ".cedar": "cedar",
    ".fga": "fga",
    ".sql": "sql",
    ".prisma": "prisma",
    ".md": "markdown",
    ".txt": "text",
    ".cfg": "ini",
    ".ini": "ini",
    ".conf": "ini",
    ".env": "dotenv",
    ".html": "html",
}
UNSUPPORTED_LANGUAGES = {
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".rs": "rust",
    ".scala": "scala",
    ".ex": "elixir",
    ".exs": "elixir",
    ".swift": "swift",
    ".vue": "vue",
    ".svelte": "svelte",
    ".astro": "astro",
    ".ipynb": "notebook",
    ".lua": "lua",
    ".c": "c",
    ".cc": "c++",
    ".cpp": "c++",
    ".dart": "dart",
    ".pl": "perl",
    ".groovy": "groovy",
    ".clj": "clojure",
    ".hs": "haskell",
    ".fs": "f#",
    ".r": "r",
    ".jl": "julia",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ps1": "powershell",
}
CODE_LANGUAGES = {"javascript", "typescript", "python"}

_EXCLUDED_DIRS = {
    "node_modules",
    ".git",
    ".hg",
    ".svn",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    ".vercel",
    "venv",
    ".venv",
    "__pycache__",
    ".tox",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "site-packages",
    ".permiscope",
    ".idea",
    ".vscode",
    "bower_components",
}
# Ordinary words that also name build output and vendored code. Routes live in directories named after their URL, so
# these are excluded only where a tool would put them: at the scan root, next to a manifest, or among static files.
_OUTPUT_DIRS = {"dist", "build", "out", "coverage", "vendor", "env"}
_MANIFEST = re.compile(
    r"(?:package\.json|pyproject\.toml|setup\.(?:py|cfg)|requirements[\w.-]*\.txt|Pipfile|go\.mod|composer\.json|"
    r"Cargo\.toml|Gemfile|pom\.xml|build\.gradle)")
_STATIC_DIRS = {"static", "assets", "public", "wwwroot", "third_party", "third-party"}
# A Django app or a routes package at the root is source code whatever it is called.
_APP_FILES = ("apps.py", "urls.py", "views.py", "models.py", "routes.py")
_EXCLUDED_SUFFIXES = (".min.js", ".min.mjs", ".bundle.js", ".map", ".lock", ".snap")
_LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock"}
_MAX_LOCKFILE_BYTES = 20_000_000
_MAX_TOTAL_BYTES = 1_000_000_000
_TEST_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|e2e|cypress|playwright)/"
    r"|(^|/)test_[^/]*\.py$|_test\.py$|_tests\.py$|(^|/)tests?\.py$"
    r"|\.(test|spec)\.[cm]?[jt]sx?$|(^|/)conftest\.py$"
    r"|(^|/)(?i:(?:vitest|jest)[._-]?setup[\w.-]*|setup-?tests?)\.[cm]?[jt]sx?$"
    # A test runner's own configuration: `playwright.config.ts` sets the throwaway secrets its test server runs with.
    r"|(^|/)(?:playwright|cypress|vitest|jest|wdio|karma|ava|mocha)(?:\.[\w-]+)?\.config(?:\.[\w-]+)?\.[cm]?[jt]s$"
)
_NEXT_ROUTE_FILE = re.compile(r"(?:^|/)app/(?:.*/)?route\.[cm]?[jt]sx?$")
# Code that ships with a repository but does not run in its production deployment.
_NONPROD_RE = re.compile(
    r"(?i)^(?:sim|challenges|evaluations?|tutorials?)/"
    r"|(^|/)(examples?|example[-_]?project|samples?|sample[-_]?project|demos?|demo[-_]?project|_demo(?:\([^/]*\))?|"
    r"fixtures?|__fixtures__|__mocks__|mock\w*|stubs?|seeds?|seeders?|[\w-]*-seeders?|storybook|\.storybook|stories|"
    r"playground|benchmarks?|testproj(?:ect)?|test[-_]?project|testapp|test-?utils|test-?helpers|test_?data|"
    r"adapter[-_]?tests?|e2e[-_]?compat|evals?|dev-?scripts|docs?|codefixes|\{\{cookiecutter[^/]*\}\})/"
    r"|\.stories\.[cm]?[jt]sx?$|(^|/)seed[\w.-]*\.(?:[cm]?[jt]s|py)$|(^|/)[\w-]*fixtures?\.(?:[cm]?[jt]s|py|json)$"
    r"|(^|/)test[-_]?helpers?\.(?:[cm]?[jt]sx?|py)$"
    r"|(^|/)mock[-_](?:server|backend|data|api|handlers?)(?:\.[\w.-]+)?\.(?:[cm]?[jt]sx?|py)$"
    r"|(^|/)[\w.-]+[-_]mock\.(?:[cm]?[jt]sx?|py)$"
    r"|(^|/)\.env[.-](?:example|sample|template|dist)(?:\.[\w.-]+)?$"
)


def language_of(path: str) -> Optional[str]:
    name = path.rsplit("/", 1)[-1]
    if name.startswith(".env"):
        return "dotenv"
    suffix = os.path.splitext(name)[1].lower()
    return _LANGUAGES.get(suffix)


def unsupported_language_of(path: str) -> Optional[str]:
    return UNSUPPORTED_LANGUAGES.get(os.path.splitext(path)[1].lower())


def is_test_path(path: str) -> bool:
    m = _TEST_RE.search(path.replace("\\", "/"))
    # A Next.js route is named after its URL, so `app/api/tests/route.ts` serves /api/tests.
    return bool(m) and not (_NEXT_ROUTE_FILE.search(path) and m.group().strip("/") in ("test", "tests", "spec", "specs", "e2e"))


def in_test_directory(path: str) -> bool:
    """Test code because of the directory it is in, not because of its own name."""
    return is_test_path(path) and not is_test_path(path.rsplit("/", 1)[-1])


def nonproduction_dir(path: str) -> Optional[str]:
    """The path part that marks example, fixture, seed, mock, story, or docs code, or None for shipped code."""
    m = _NONPROD_RE.search(path.replace("\\", "/"))
    return m.group(0).strip("/") if m else None


def path_matches(path: str, pattern: str) -> bool:
    """Config path glob. ``*`` also crosses ``/`` (fnmatch); ``dir/`` and ``dir/**`` match everything under ``dir``."""
    pattern = pattern.strip()
    if pattern.startswith("./"):
        pattern = pattern[2:]
    if pattern.endswith("/"):
        pattern += "**"
    return path == pattern or fnmatch.fnmatch(path, pattern) or (
        pattern.endswith("/**") and path.startswith(pattern[:-2]))


def _some(names: Sequence[str], limit: int = 5) -> str:
    more = f" and {len(names) - limit} more" if len(names) > limit else ""
    return ", ".join(names[:limit]) + more


def _is_lockfile(rel: str) -> bool:
    return rel.rsplit("/", 1)[-1] in _LOCKFILES


class _DefaultExcludes:
    """Finds the directory that keeps a file out of every scan."""

    def __init__(self, paths: Sequence[str]) -> None:
        split = [p.rpartition("/") for p in paths]
        self._paths = frozenset(paths)
        self._packages = {parent for parent, _, name in split if _MANIFEST.fullmatch(name)}

    def directory(self, path: str) -> Optional[str]:
        parts = path.split("/")[:-1]
        for i, part in enumerate(parts):
            if part in _EXCLUDED_DIRS or (part in _OUTPUT_DIRS and self._is_output(parts[:i], part)):
                return "/".join(parts[: i + 1])
        return None

    def _is_output(self, parents: Sequence[str], name: str) -> bool:
        parent = "/".join(parents)
        here = "/".join((*parents, name))
        if f"{here}/pyvenv.cfg" in self._paths:
            return True
        if any(f"{here}/{f}" in self._paths for f in _APP_FILES):
            return False
        return not parents or parent in self._packages or (name == "vendor" and parents[-1] in _STATIC_DIRS)


def _looks_minified(rel: str, data: bytes) -> bool:
    name = rel.rsplit("/", 1)[-1]
    if name.endswith(_EXCLUDED_SUFFIXES[:3]):
        return True
    if len(data) < 2048 or language_of(rel) not in ("javascript", "typescript"):
        return False
    lines = data.count(b"\n") + 1
    return len(data) / lines > 300


def _display_path(raw: str) -> str:
    """``raw`` as reports show it. Each part is redacted on its own and keeps its extension, which picks the language."""
    if os.sep == "\\":
        raw = raw.replace("\\", "/")
    parts = [os.path.splitext(part) for part in raw.split("/")]
    return "/".join(redact_name(stem) + redact_name(ext) for stem, ext in parts)


def _with_suffix(path: str, suffix: str) -> str:
    stem, ext = os.path.splitext(path)
    return stem + suffix + ext


@contextmanager
def guard(errors: List[str], path: str, step: str) -> Iterator[None]:
    """Record that ``step`` failed on one file, in the scan's parse errors, instead of letting it stop the scan."""
    try:
        yield
    except Exception as exc:
        errors.append(f"{path}: {step} failed ({type(exc).__name__}), so its results are incomplete")


class _Skip(Exception):
    """Raised by a reader to leave a file out, with the reason recorded in the scan's coverage."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _read_inside(root: Path, rel: str, max_bytes: int) -> Optional[bytes]:
    """Bytes of ``root/rel`` when it is a regular file that resolves inside ``root``.

    A scanned repository is untrusted: a committed symlink must not pull files from elsewhere on the
    machine into reports, and a link to a device or FIFO must not hang the scan.
    """
    path = root / rel
    try:
        if not path.resolve().is_relative_to(root):
            raise _Skip("outside-root")
        st = path.stat()
        if not stat.S_ISREG(st.st_mode):
            raise _Skip("not-a-regular-file")
        if _is_lockfile(rel):
            max_bytes = max(max_bytes, _MAX_LOCKFILE_BYTES)
        if st.st_size > max_bytes:
            raise _Skip("too-large")
        with open(path, "rb") as fh:
            return fh.read(max_bytes + 1)
    except (OSError, RuntimeError):  # RuntimeError: a symlink loop, before Python 3.13
        return None


class _BlobReader:
    """Blob contents from one ``git cat-file --batch``.

    Each request is answered in full before the next is sent, so neither pipe fills up, and a blob nobody asks for is
    never read. A stuck git is killed after ``_GIT_TIMEOUT``.
    """

    def __init__(self, root: Path) -> None:
        self._proc = subprocess.Popen(
            git_command(root, "cat-file", "--batch"), env=_git_env(),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        self._watchdog = threading.Timer(_GIT_TIMEOUT, self._proc.kill)
        self._watchdog.daemon = True
        self._watchdog.start()

    def __enter__(self) -> "_BlobReader":
        return self

    def __exit__(self, *_exc: object) -> None:
        self._watchdog.cancel()
        self._proc.kill()
        self._proc.communicate()

    def __call__(self, sha: str) -> bytes:
        assert self._proc.stdin and self._proc.stdout
        self._proc.stdin.write(f"{sha}\n".encode("ascii"))
        self._proc.stdin.flush()
        header = self._proc.stdout.readline().split()  # <sha> blob <size>
        if len(header) != 3 or header[1] != b"blob":
            raise ValueError(f"git cat-file could not read {sha}")
        data = self._proc.stdout.read(int(header[2]))
        self._proc.stdout.read(1)  # trailing newline
        return data


class FileSet:
    """A filtered, cached view over a repository's text files."""

    def __init__(
        self,
        root: Path,
        paths: List[str],
        reader: Callable[[str], Optional[bytes]],
        stats: Dict[str, object],
        raw_paths: Optional[Dict[str, str]] = None,
    ) -> None:
        self.root = root
        # A lockfile without a language is read for the versions in it and is not scanned.
        self._paths = sorted(p for p in paths if language_of(p) or not _is_lockfile(p))
        self._raw_paths = raw_paths or {}
        self._path_set = frozenset(paths)
        self._reader = reader
        self._cache: Dict[str, str] = {}
        self._lines: Dict[str, List[str]] = {}
        self.stats = stats

    # -- construction -----------------------------------------------------
    @classmethod
    def from_directory(cls, root: Path, config: Config) -> "FileSet":
        root = root.resolve()
        listing = _git_ls_files(root)
        source = "git"
        if listing is None:
            listing = _walk(root)
            source = "walk"

        return cls._build(root, listing.files, lambda rel: _read_inside(root, rel, config.max_file_bytes),
                          config, source, listing)

    @classmethod
    def from_mapping(cls, root: Path, files: Dict[str, bytes], config: Config, source: str) -> "FileSet":
        return cls._build(root, list(files), lambda rel: files.get(rel), config, source)

    @classmethod
    def from_git_revision(cls, root: Path, rev: str, config: Config) -> "FileSet":
        """Read a tree from ``rev`` via ``git ls-tree`` + ``git cat-file --batch`` (no checkout, no fetch).

        Raises ValueError when the revision, or a file in it that would be analyzed, is not in the local clone.
        """
        root = root.resolve()
        listing = run_git(root, "ls-tree", "-r", "-l", "-z", rev)
        if listing.returncode != 0:
            err = listing.stderr.decode("utf-8", errors="replace").strip()
            raise ValueError(err or f"git ls-tree failed for {rev!r}")
        blobs: Dict[str, Tuple[str, int]] = {}
        for entry in listing.stdout.split(b"\x00"):
            # mode SP type SP sha SP size TAB name; the size is "BAD" when a partial clone lacks the blob.
            meta, _, name = entry.partition(b"\t")
            fields = meta.split()
            # A symlink's blob is its target path, not source code.
            if len(fields) != 4 or fields[1] != b"blob" or fields[0] == b"120000":
                continue
            blobs[os.fsdecode(name)] = (fields[2].decode("ascii"), int(fields[3]) if fields[3].isdigit() else -1)

        missing: List[str] = []
        with _BlobReader(root) as blob:
            def read(rel: str) -> Optional[bytes]:
                sha, size = blobs[rel]
                if size < 0:
                    missing.append(rel)
                    return None
                if size > (max(config.max_file_bytes, _MAX_LOCKFILE_BYTES) if _is_lockfile(rel) else config.max_file_bytes):
                    raise _Skip("too-large")
                return blob(sha)

            files = cls._build(root, list(blobs), read, config, f"git:{rev}")
        if missing:
            raise ValueError(
                f"{len(missing)} file(s) at {rev} are not in this clone, for example {missing[0]}. Permiscope never "
                "fetches; get them first with `git fetch --refetch --no-filter`, or clone without --filter")
        return files

    @classmethod
    def _build(
        cls,
        root: Path,
        candidates: Iterable[str],
        read: Callable[[str], Optional[bytes]],
        config: Config,
        source: str,
        listing: Optional["_Listing"] = None,
    ) -> "FileSet":
        skipped: Dict[str, int] = dict(listing.skipped) if listing else {}
        notes: List[str] = list(listing.notes) if listing else []
        unsupported: Dict[str, int] = {}
        excluded_code: Dict[str, int] = {}
        total = 0
        kept: List[str] = []
        raw_paths: Dict[str, str] = {}
        content: Dict[str, bytes] = {}
        seen = 0

        def skip(reason: str) -> None:
            skipped[reason] = skipped.get(reason, 0) + 1

        display = sorted((raw, _display_path(raw)) for raw in candidates)
        default_excludes = _DefaultExcludes([rel for _, rel in display])
        for raw, rel in display:
            while rel in content:
                rel = _with_suffix(rel, "~")
            seen += 1
            excluded_dir = default_excludes.directory(rel)
            if excluded_dir:
                skip("default-excluded-dir")
                if language_of(rel) in CODE_LANGUAGES:
                    excluded_code[excluded_dir] = excluded_code.get(excluded_dir, 0) + 1
                continue
            if any(path_matches(rel, pat) for pat in config.exclude):
                skip("excluded")
                continue
            ulang = unsupported_language_of(rel)
            if ulang:
                unsupported[ulang] = unsupported.get(ulang, 0) + 1
                continue
            name = rel.rsplit("/", 1)[-1]
            if not _is_lockfile(rel) and ((language_of(rel) is None and name not in ("Pipfile", "Dockerfile", "Procfile")) or name.endswith(_EXCLUDED_SUFFIXES[3:])):
                continue
            try:
                data = read(raw)
            except _Skip as exc:
                skip(exc.reason)
                continue
            if data is None:
                skip("unreadable")
                continue
            if len(data) > config.max_file_bytes and not _is_lockfile(rel):
                skip("too-large")
                continue
            if total + len(data) > _MAX_TOTAL_BYTES:
                skip("total-size-limit")
                continue
            total += len(data)
            if b"\x00" in data[:8192]:
                skip("binary")
                continue
            if _looks_minified(rel, data):
                skip("minified")
                continue
            kept.append(rel)
            content[rel] = data
            if rel != raw:
                raw_paths[rel] = raw

        if excluded_code:
            notes.append(f"Not analyzed, because of the directory name: {sum(excluded_code.values())} code file(s) under "
                         f"{_some(sorted(excluded_code))}.")
        if "total-size-limit" in skipped:
            notes.append(f"{skipped['total-size-limit']} file(s) were not analyzed because the scan reached "
                         f"{_MAX_TOTAL_BYTES // 1_000_000} MB; scan subdirectories separately.")
        stats: Dict[str, object] = {
            "source": source,
            "seen": seen,
            "analyzed": len(kept),
            "skipped": skipped,
            "unsupported": unsupported,
            "notes": notes,
        }
        # text() caches what it decodes, so the bytes are not kept as well.
        return cls(root, kept, lambda rel: content.pop(rel, None), stats, raw_paths)

    # -- access ------------------------------------------------------------
    def paths(self, languages: Optional[Set[str]] = None) -> List[str]:
        if languages is None:
            return list(self._paths)
        return [p for p in self._paths if language_of(p) in languages]

    def code_paths(self) -> List[str]:
        return self.paths(CODE_LANGUAGES)

    def exists(self, path: str) -> bool:
        return path in self._path_set

    def raw_path(self, path: str) -> str:
        """The name on disk of a file whose name had to be changed to be printed."""
        return self._raw_paths.get(path, path)

    def text(self, path: str) -> str:
        cached = self._cache.get(path)
        if cached is not None:
            return cached
        data = self._reader(path)
        if data is None:
            text = ""
        else:
            text = data.decode("utf-8", errors="replace")
            if "\r" in text:
                text = text.replace("\r\n", "\n").replace("\r", "\n")
            if text.startswith("\ufeff"):
                text = text[1:]
        self._cache[path] = text
        return text

    def lines(self, path: str) -> List[str]:
        cached = self._lines.get(path)
        if cached is None:
            cached = self.text(path).split("\n")
            self._lines[path] = cached
        return cached

    def line(self, path: str, lineno: int) -> str:
        lines = self.lines(path)
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1]
        return ""


# A repository's own .git/config can start programs and open connections, and a scanned repository is untrusted, so
# every git call overrides those settings. A committed directory laid out as a bare repository is refused, and objects
# missing from a partial clone stay missing.
_GIT_OPTIONS = ("--no-pager", "-c", "core.fsmonitor=", "-c", f"core.hooksPath={os.devnull}",
                "-c", "safe.bareRepository=explicit")
_GIT_ENV = {"GIT_ALLOW_PROTOCOL": "none", "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}
_GIT_TIMEOUT = 120
_MAX_HASHED_BYTES = 20_000_000


def find_git(root: Path) -> Optional[str]:
    """git from an absolute PATH entry outside ``root``.

    Windows looks for programs in the current directory before PATH, where a repository can plant its own git.
    """
    name = "git.exe" if os.name == "nt" else "git"
    inside = root.resolve()
    for entry in os.environ.get("PATH", os.defpath).split(os.pathsep):
        candidate = Path(entry.strip('"')) / name
        if candidate.is_absolute() and candidate.is_file() and os.access(candidate, os.X_OK) \
                and not candidate.resolve().is_relative_to(inside):
            return str(candidate)
    return None


def git_command(root: Path, *args: str) -> List[str]:
    git = find_git(root)
    if git is None:
        raise FileNotFoundError("git was not found on PATH")
    return [git, *_GIT_OPTIONS, "-C", str(root), *args]


def _git_env() -> Dict[str, str]:
    return {**os.environ, **_GIT_ENV}


def run_git(root: Path, *args: str) -> "subprocess.CompletedProcess[bytes]":
    """The only way Permiscope runs git. Raises OSError or SubprocessError when git is missing or does not finish."""
    return subprocess.run(git_command(root, *args), env=_git_env(), stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=_GIT_TIMEOUT, check=False)


def in_git_work_tree(root: Path) -> bool:
    try:
        proc = run_git(root, "rev-parse", "--is-inside-work-tree")
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and proc.stdout.strip() == b"true"


def file_at_revision(root: Path, rev: str, rel: str) -> Optional[bytes]:
    """``root/rel`` as of ``rev``, or None when it is not there. Raises OSError or SubprocessError when git fails."""
    proc = run_git(root, "cat-file", "blob", f"{rev}:./{rel}")
    return proc.stdout if proc.returncode == 0 else None


def changed_files(root: Path, ref: str) -> Optional[Set[str]]:
    """Files under ``root`` that differ from the merge base of ``ref`` and HEAD, with uncommitted and untracked ones.

    None when ``ref`` cannot be resolved. Edited files are found by hashing them here, because git would run the
    repository's own clean filters to compare them.
    """
    names = ("-r", "-z", "--name-only", "--no-renames", "--relative")
    changed: Set[str] = set()
    try:
        base = run_git(root, "merge-base", ref, "HEAD")
        if base.returncode != 0:
            return None
        for args in (("diff-tree", *names, base.stdout.decode("ascii").strip(), "HEAD"),
                     ("diff-index", "--cached", *names, "HEAD"),
                     ("ls-files", "-o", "--exclude-standard", "-z")):
            proc = run_git(root, *args)
            if proc.returncode != 0:
                return None
            changed.update(os.fsdecode(name) for name in proc.stdout.split(b"\x00") if name)
        index = run_git(root, "ls-files", "-s", "-z")
    except (OSError, subprocess.SubprocessError):
        return None
    for entry in index.stdout.split(b"\x00"):
        meta, _, name = entry.partition(b"\t")  # mode SP sha SP stage TAB name
        rel = os.fsdecode(name)
        if meta.startswith(b"100") and language_of(rel) and not _is_blob(root, rel, meta.split()[1].decode("ascii")):
            changed.add(rel)
    return changed


def _is_blob(root: Path, rel: str, sha: str) -> bool:
    """Whether ``root/rel`` still holds the blob ``sha``, allowing for a CRLF checkout."""
    try:
        data = _read_inside(root.resolve(), rel, _MAX_HASHED_BYTES)
    except _Skip:
        return False
    if data is None:
        return False
    digest = hashlib.sha256 if len(sha) == 64 else hashlib.sha1
    return any(digest(b"blob %d\x00" % len(text) + text, usedforsecurity=False).hexdigest() == sha
               for text in (data, data.replace(b"\r\n", b"\n")))


@dataclass
class _Listing:
    files: List[str]
    skipped: Dict[str, int] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)


def _git_ls_files(root: Path) -> Optional[_Listing]:
    """Tracked and unignored files, or None when ``root`` is better walked: no git, or git ignores ``root`` itself."""
    if not in_git_work_tree(root):
        return None
    try:
        # --no-index: a directory stays ignored when a file in it was added by force.
        ignored = run_git(root, "check-ignore", "-q", "--no-index", ".")
        proc = run_git(root, "ls-files", "-co", "--exclude-standard", "-z")
    except (OSError, subprocess.SubprocessError):
        return None
    if ignored.returncode == 0 or proc.returncode != 0:
        return None
    listing = _Listing([])
    nested: List[str] = []
    # During a merge conflict git lists a path once per stage.
    for name in dict.fromkeys(proc.stdout.split(b"\x00")):
        rel = os.fsdecode(name)
        path = os.path.join(root, rel)
        if not rel or os.path.islink(path.rstrip("/")) and os.path.isdir(path):
            continue
        if os.path.isdir(path):
            nested.append(redact_name(rel.rstrip("/")))
        elif os.path.isfile(path):
            listing.files.append(rel)
    if nested:
        listing.skipped["nested-repository"] = len(nested)
        listing.notes.append(f"Not analyzed, because it is a separate git repository or submodule: {_some(nested)}. Scan it by "
                             "its own path.")
    return listing if listing.files or nested else None


def _walk(root: Path) -> _Listing:
    listing = _Listing([])

    def unreadable(_exc: OSError) -> None:
        listing.skipped["unreadable-dir"] = listing.skipped.get("unreadable-dir", 0) + 1

    for dirpath, dirnames, filenames in os.walk(root, onerror=unreadable):
        dirnames[:] = [d for d in dirnames if d not in _EXCLUDED_DIRS]
        rel_dir = os.path.relpath(dirpath, root)
        for name in filenames:
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            listing.files.append(rel.replace(os.sep, "/"))
    return listing
