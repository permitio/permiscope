"""Optional project configuration loaded from ``.permiscope.json``."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

CONFIG_FILENAME = ".permiscope.json"
_KNOWN_KEYS = {
    "$schema",
    "exclude",
    "ignore",
    "public_paths",
    "auth_middleware",
    "authz_functions",
    "max_file_bytes",
}
_IGNORE_KEYS = {"rule", "path", "reason"}
# Settings that decide what is found. A finding they hide is never created, unlike one that `ignore` suppresses.
_ANALYSIS_KEYS = ("exclude", "public_paths", "auth_middleware", "authz_functions", "max_file_bytes")
_MAX_CONFIG_BYTES = 1_000_000
_RULE_GLOB = re.compile(r"[Pp][Ss][Cc]-[A-Za-z*?]+(?:-[0-9*?]+)?")


class ConfigError(Exception):
    """Raised for unreadable or invalid configuration; the CLI maps it to exit code 2."""


@dataclass
class IgnoreEntry:
    reason: str
    rule: Optional[str] = None
    path: Optional[str] = None


@dataclass
class Config:
    exclude: List[str] = field(default_factory=list)
    ignore: List[IgnoreEntry] = field(default_factory=list)
    public_paths: List[str] = field(default_factory=list)
    auth_middleware: List[str] = field(default_factory=list)
    authz_functions: List[str] = field(default_factory=list)
    max_file_bytes: int = 1_000_000
    source: Optional[str] = None
    discovered: bool = False  # read from the scanned directory rather than named by the user

    def analysis_settings(self) -> Dict[str, str]:
        """The non-default settings that decide what is found, each with a short rendering of its value."""
        default = Config()
        out = {}
        for key in _ANALYSIS_KEYS:
            value = getattr(self, key)
            if value != getattr(default, key):
                out[key] = _names(value) if isinstance(value, list) else str(value)
        return out

    def without_project_settings(self) -> "Config":
        """Defaults in place of a discovered file, whose author may be the author of the code under review."""
        return Config(source=self.source, discovered=True) if self.discovered else self


def _str_list(data: dict, key: str, where: str) -> List[str]:
    value = data.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}: '{key}' must be a list of strings")
    return list(value)


def _names(keys: List[str], limit: int = 5) -> str:
    """Strings from the file for a message. The file is untrusted, so each is escaped and cut."""
    shown = ", ".join(ascii(k if len(k) <= 40 else k[:40] + "...")[1:-1] for k in keys[:limit])
    return shown + (f" and {len(keys) - limit} more" if len(keys) > limit else "")


def load_config(root: Path, explicit: Optional[Path] = None) -> Config:
    path = explicit if explicit is not None else root / CONFIG_FILENAME
    if not path.exists():
        if explicit is not None:
            raise ConfigError(f"{path}: config file not found")
        return Config()
    where = str(path)
    if not path.is_file():
        raise ConfigError(f"{where}: config must be a regular file")
    if explicit is None and not path.resolve().is_relative_to(root.resolve()):
        raise ConfigError(f"{where}: links to a file outside the scanned directory; copy it in, or name it with --config")
    if path.stat().st_size > _MAX_CONFIG_BYTES:
        raise ConfigError(f"{where}: config is larger than {_MAX_CONFIG_BYTES // 1000} KB")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"{where}: cannot read config ({exc})") from exc
    return parse_config(raw, where, discovered=explicit is None)


def parse_config(raw: bytes, where: str, *, discovered: bool) -> Config:
    try:
        data = json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{where}: cannot read config ({exc})") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{where}: invalid JSON at line {exc.lineno}: {exc.msg}") from exc
    except RecursionError as exc:
        raise ConfigError(f"{where}: JSON is nested too deeply") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{where}: top level must be a JSON object")
    unknown = sorted(set(data) - _KNOWN_KEYS)
    if unknown:
        raise ConfigError(
            f"{where}: unknown key(s) {_names(unknown)}; allowed: {', '.join(sorted(_KNOWN_KEYS - {'$schema'}))}"
        )

    if not isinstance(data.get("$schema", ""), str):
        raise ConfigError(f"{where}: '$schema' must be a string")

    ignores: List[IgnoreEntry] = []
    raw_ignores = data.get("ignore", [])
    if not isinstance(raw_ignores, list):
        raise ConfigError(f"{where}: 'ignore' must be a list")
    for i, item in enumerate(raw_ignores):
        if not isinstance(item, dict):
            raise ConfigError(f"{where}: ignore[{i}] must be an object")
        # A misspelled 'path' would otherwise widen the suppression to the whole repository.
        extra = sorted(set(item) - _IGNORE_KEYS)
        if extra:
            raise ConfigError(f"{where}: ignore[{i}] has unknown key(s) {_names(extra)}; "
                              f"allowed: {', '.join(sorted(_IGNORE_KEYS))}")
        reason = item.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise ConfigError(f"{where}: ignore[{i}] needs a non-empty 'reason' so suppressions stay reviewable")
        for key in ("rule", "path"):
            if key in item and not (isinstance(item[key], str) and item[key].strip()):
                raise ConfigError(f"{where}: ignore[{i}].{key} must be a non-empty string")
        if "rule" in item and not _RULE_GLOB.fullmatch(item["rule"]):
            raise ConfigError(f"{where}: ignore[{i}].rule '{_names([item['rule']])}' is not a rule ID or glob "
                              "(for example PSC-AUTHZ-001 or PSC-AUTHN-*)")
        if not item.get("rule") and not item.get("path"):
            raise ConfigError(f"{where}: ignore[{i}] needs 'rule', 'path', or both")
        ignores.append(IgnoreEntry(reason=reason.strip(), rule=item.get("rule"), path=item.get("path")))

    max_bytes = data.get("max_file_bytes", 1_000_000)
    if isinstance(max_bytes, float) and max_bytes.is_integer():  # JSON Schema, and so editors, count 1.0 as an integer
        max_bytes = int(max_bytes)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ConfigError(f"{where}: 'max_file_bytes' must be a positive integer")

    return Config(
        exclude=_str_list(data, "exclude", where),
        ignore=ignores,
        public_paths=_str_list(data, "public_paths", where),
        auth_middleware=_str_list(data, "auth_middleware", where),
        authz_functions=_str_list(data, "authz_functions", where),
        max_file_bytes=max_bytes,
        source=where,
        discovered=discovered,
    )
