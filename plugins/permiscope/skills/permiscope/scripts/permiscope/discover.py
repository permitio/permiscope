"""Inventory: languages, manifests, and auth-relevant libraries."""

from __future__ import annotations

import json
import posixpath
import re
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from . import catalog
from .files import CODE_LANGUAGES, FileSet, guard, language_of
from .model import Inventory, Library

_PY_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
_PY_VERSION = re.compile(r"(?:===|==|~=|>=|>|\^|~)?\s*v?(\d+(?:\.\d+)*)")


def normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _min_version(spec: str) -> Tuple[Optional[str], bool]:
    """Return (version, exact) for a dependency spec like '^8.5.0', '==3.3.0', '>=4.2'."""
    spec = spec.strip().strip('"').strip("'")
    if not spec or spec in ("*", "latest"):
        return None, False
    first = spec.split(",")[0].split("||")[0].strip()
    match = _PY_VERSION.match(first)
    if not match:
        return None, False
    exact = first.startswith(("==", "===")) or bool(re.fullmatch(r"v?\d+(\.\d+){2}", first))
    return match.group(1), exact


_NPM_LOCKS = ("npm-shrinkwrap.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock")
_PYTHON_LOCKS = ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock")
_DEPENDENCY_SECTIONS = {"dependencies", "devDependencies", "optionalDependencies"}
_YARN_HEADER = re.compile(r"(?m)^(?!#|[ \t])([^\n]{1,2000}):[ \t]*\n(?:[ \t]+(?!version)[^\n]*\n){0,20}?[ \t]+version:?[ \t]+\"?([^\"\s]+)")
_YARN_RANGE = re.compile(r"\"?((?:@[^@/\s\",]+/)?[^@/\s\",]+)@(?:npm:)?([^\",]*)")
_BUN_PACKAGE = re.compile(r"\"((?:@[^\"/]+/)?[^\"/@]+)\"\s*:\s*\[\s*\"\1@([^\"@]+)\"")
_TOML_PACKAGE = re.compile(r"(?m)^\[\[package\]\][ \t]*\nname[ \t]*=[ \t]*\"([^\"\n]+)\"[ \t]*\nversion[ \t]*=[ \t]*\"([^\"\n]+)\"")
_YAML_ENTRY = re.compile(r"( *)(?:'([^'\n]+)'|\"([^\"\n]+)\"|([^\s'\":#][^:\n]*)):(?: +(\S.*))?$")


class _Locks:
    """Installed versions, from the lockfile of a manifest's directory or of the nearest one above it."""

    def __init__(self, files: FileSet) -> None:
        self.files = files
        self._parsed: Dict[str, object] = {}

    def npm(self, manifest: str, name: str, spec: str) -> Optional[str]:
        for path, directory in self._above(manifest, _NPM_LOCKS):
            found = self._npm_version(path, posixpath.relpath(posixpath.dirname(manifest) or ".", directory or "."), name, spec)
            if found:
                return found
        return None

    def python(self, manifest: str, name: str) -> Optional[str]:
        for path, _ in self._above(manifest, _PYTHON_LOCKS):
            versions = self._parse(path, _pipfile_lock if path.endswith("Pipfile.lock") else _toml_lock)
            if versions.get(name):
                return min(versions[name], key=lambda v: catalog.parse_version(v) or ())
        return None

    def _above(self, manifest: str, names: Tuple[str, ...]) -> Iterator[Tuple[str, str]]:
        directory = posixpath.dirname(manifest)
        while True:
            for name in names:
                path = posixpath.join(directory, name)
                if self.files.exists(path):
                    yield path, directory
            if not directory:
                return
            directory = posixpath.dirname(directory)

    def _parse(self, path: str, parser: Callable[[str], Dict[str, List[str]]]) -> Dict[str, List[str]]:
        if path not in self._parsed:
            try:
                self._parsed[path] = parser(self.files.text(path))
            except (ValueError, RecursionError):  # the declared range is used instead
                self._parsed[path] = {}
        return self._parsed[path]  # type: ignore[return-value]

    def _npm_version(self, path: str, importer: str, name: str, spec: str) -> Optional[str]:
        if path.endswith(".json"):
            versions = self._parse(path, _package_lock)
            keys = [f"{importer}/node_modules/{name}", f"node_modules/{name}", name]
        elif path.endswith(".yaml"):
            versions = self._parse(path, _pnpm_lock)
            keys = [f"{importer}\0{name}"]
        elif path.endswith("yarn.lock"):
            versions = self._parse(path, _yarn_lock)
            keys = [f"{name}@{spec.replace('npm:', '', 1)}", name]
        else:
            versions = self._parse(path, lambda text: {m.group(1): [m.group(2)] for m in _BUN_PACKAGE.finditer(text)})
            keys = [name]
        found = next((versions[k] for k in keys if versions.get(k)), [])
        return found[0] if len(set(found)) == 1 else None


def _package_lock(text: str) -> Dict[str, List[str]]:
    data = json.loads(text)
    out: Dict[str, List[str]] = {}
    for section in ("packages", "dependencies"):
        for key, meta in _items(data, section):
            if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                out.setdefault(key, [meta["version"]])
    return out


def _pnpm_lock(text: str) -> Dict[str, List[str]]:
    """Versions by importer and name, from the ``importers`` section or, in older files, the sections of the root."""
    out: Dict[str, List[str]] = {}
    path: List[Tuple[int, str]] = []
    for line in text.split("\n"):
        m = _YAML_ENTRY.match(line)
        if not m:
            continue
        indent = len(m.group(1))
        while path and path[-1][0] >= indent:
            path.pop()
        path.append((indent, (m.group(2) or m.group(3) or m.group(4)).strip()))
        keys = [key for _, key in path]
        importer = "."
        if keys[0] == "importers":
            if len(keys) < 2:
                continue
            importer, keys = keys[1], keys[2:]
        elif keys[0] in ("packages", "snapshots"):
            break
        if m.group(5) and keys and keys[0] in _DEPENDENCY_SECTIONS and (len(keys) == 2 or (len(keys) == 3 and keys[2] == "version")):
            out.setdefault(f"{importer}\0{keys[1]}", []).append(re.split(r"[(_]", m.group(5).strip("'\""))[0])
    return out


def _yarn_lock(text: str) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for m in _YARN_HEADER.finditer(text):
        for name, spec in _YARN_RANGE.findall(m.group(1)):
            out[f"{name}@{spec.strip()}"] = [m.group(2)]
            out.setdefault(name, []).append(m.group(2))
    return out


def _toml_lock(text: str) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for name, version in _TOML_PACKAGE.findall(text):
        out.setdefault(normalize_pypi(name), []).append(version)
    return out


def _pipfile_lock(text: str) -> Dict[str, List[str]]:
    data = json.loads(text)
    out: Dict[str, List[str]] = {}
    for section in ("default", "develop"):
        for name, meta in _items(data, section):
            if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                out.setdefault(normalize_pypi(name), []).append(meta["version"].lstrip("="))
    return out


def _items(data: object, section: str) -> Iterable[Tuple[str, object]]:
    value = data.get(section) if isinstance(data, dict) else None
    return value.items() if isinstance(value, dict) else ()


def _npm_libraries(files: FileSet, manifest: str, locks: _Locks) -> Iterable[Library]:
    try:
        data = json.loads(files.text(manifest))
    except (ValueError, RecursionError):
        return []
    out = []
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        for name, spec in _items(data, section):
            known = catalog.lookup("npm", name)
            if not known:
                continue
            locked = locks.npm(manifest, name, str(spec))
            out.append(Library(name, "npm", locked or _min_version(str(spec))[0], known[0], known[1], manifest, locked is not None))
    return out


def _python_requirement(line: str) -> Optional[Tuple[str, Optional[str]]]:
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith(("-", "git+", "http:", "https:", ".")):
        return None
    line = line.split(";", 1)[0]
    match = _PY_REQ.match(line)
    if not match:
        return None
    version, _ = _min_version(match.group(3))
    return normalize_pypi(match.group(1)), version


_TOML_TABLE_OR_ARRAY = re.compile(
    r"(?m)^[ \t]*(?:\[\[?[ \t]*([^\[\]\n]{1,200}?)[ \t]*\]\]?[ \t]*(?:#[^\n]*)?$|[\"']?([\w.-]{1,200})[\"']?[ \t]*=[ \t]*(?=\[))")
_TOML_TOKEN = re.compile(r"\"((?:\\.|[^\"\\\n])*)\"|'([^'\n]*)'|#[^\n]*|\]")
_REQUIREMENT_TABLES = {"project.optional-dependencies", "dependency-groups", "tool.pdm.dev-dependencies"}
_REQUIREMENT_KEYS = {"dependencies", "requires", "dev-dependencies"}


def _toml_strings(text: str, start: int) -> Tuple[List[str], int]:
    """The strings in the TOML array that opens at ``start``, and where the array ends."""
    out: List[str] = []
    for m in _TOML_TOKEN.finditer(text, start + 1):
        item = m.group()
        if item == "]":
            return out, m.end()
        if not item.startswith("#"):
            out.append(m.group(1) if m.group(1) is not None else m.group(2))
    return [], len(text)


def _pyproject_requirements(text: str) -> Iterable[Tuple[str, Optional[str]]]:
    table, done = "", 0
    for m in _TOML_TABLE_OR_ARRAY.finditer(text):
        if m.start() < done:
            continue
        if m.group(1):
            table = m.group(1).replace('"', "").replace(" ", "")
            continue
        items, done = _toml_strings(text, m.end())
        key = m.group(2)
        if table in _REQUIREMENT_TABLES or key in _REQUIREMENT_KEYS or key.startswith("optional-dependencies."):
            yield from filter(None, (_python_requirement(item) for item in items))
    for section in re.finditer(
        r"(?ms)^\[tool\.poetry\.(?:group\.[\w-]+\.)?(?:dev-)?dependencies\]\s*\n(.*?)(?=^\[|\Z)", text
    ):
        for match in re.finditer(r"(?m)^[ \t]*([A-Za-z0-9][\w.-]*)[ \t]*=[ \t]*(.+)$", section.group(1)):
            name = normalize_pypi(match.group(1))
            if name == "python":
                continue
            raw = match.group(2)
            ver = re.search(r"version\s*=\s*[\"']([^\"']+)", raw)
            version, _ = _min_version(ver.group(1) if ver else raw)
            yield name, version


def _pipfile_requirements(text: str) -> Iterable[Tuple[str, Optional[str]]]:
    for section in re.finditer(r"(?ms)^\[(?:dev-)?packages\]\s*\n(.*?)(?=^\[|\Z)", text):
        for match in re.finditer(r"(?m)^[ \t]*\"?([A-Za-z0-9][\w.-]*)\"?[ \t]*=[ \t]*(.+)$", section.group(1)):
            version, _ = _min_version(match.group(2))
            yield normalize_pypi(match.group(1)), version


def _setup_cfg_requirements(text: str) -> Iterable[Tuple[str, Optional[str]]]:
    match = re.search(r"(?ms)^install_requires\s*=\s*\n((?:[ \t]+.+\n?)+)", text)
    if not match:
        return
    for line in match.group(1).splitlines():
        req = _python_requirement(line)
        if req:
            yield req


def _is_python_manifest(path: str) -> Optional[str]:
    name = path.rsplit("/", 1)[-1]
    if re.fullmatch(r"requirements[\w.-]*\.(txt|in)", name) or re.search(r"(?:^|/)requirements/[\w.-]+\.txt$", path):
        return "requirements"
    if name in ("pyproject.toml", "Pipfile", "setup.cfg"):
        return name
    return None


def _requirements_txt(text: str) -> Iterable[Tuple[str, Optional[str]]]:
    return filter(None, (_python_requirement(line) for line in text.splitlines()))


_REQUIREMENTS = {
    "requirements": _requirements_txt,
    "pyproject.toml": _pyproject_requirements,
    "Pipfile": _pipfile_requirements,
    "setup.cfg": _setup_cfg_requirements,
}


def discover(files: FileSet, errors: Optional[List[str]] = None) -> Inventory:
    errors = [] if errors is None else errors
    inv = Inventory()
    for path in files.paths():
        lang = language_of(path)
        if lang in CODE_LANGUAGES:
            inv.languages[lang] = inv.languages.get(lang, 0) + 1
    inv.languages = dict(sorted(inv.languages.items()))
    inv.unsupported_languages = dict(sorted(dict(files.stats.get("unsupported", {})).items()))

    libs: Dict[Tuple[str, str], Library] = {}
    locks = _Locks(files)

    def add(lib: Library) -> None:
        key = (lib.ecosystem, lib.name)
        if key not in libs or (libs[key].version is None and lib.version):
            libs[key] = lib

    for path in files.paths():
        name = path.rsplit("/", 1)[-1]
        if name == "package.json":
            inv.manifests.append(path)
            with guard(errors, path, "manifest parsing"):
                for lib in _npm_libraries(files, path, locks):
                    add(lib)
            continue
        kind = _is_python_manifest(path)
        if not kind:
            continue
        with guard(errors, path, "manifest parsing"):
            reqs = list(_REQUIREMENTS[kind](files.text(path)))
            for pkg, version in reqs:
                known = catalog.lookup("pypi", pkg)
                if known:
                    locked = locks.python(path, pkg) if kind in ("pyproject.toml", "Pipfile") else None
                    add(Library(pkg, "pypi", locked or version, known[0], known[1], path, locked is not None))
            if reqs:
                inv.manifests.append(path)

    inv.libraries = sorted(libs.values(), key=lambda lib: (lib.ecosystem, lib.category, lib.name))
    inv.frameworks = sorted({lib.label for lib in inv.libraries if lib.category == "web-framework"})
    inv.manifests = sorted(set(inv.manifests))
    return inv


def advisories(inv: Inventory) -> List[Tuple[Library, catalog.Advisory]]:
    out = []
    for lib in inv.libraries:
        for adv in catalog.advisories_for(lib.ecosystem, lib.name, lib.version):
            out.append((lib, adv))
    return out
