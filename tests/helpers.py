from __future__ import annotations

import atexit
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
from typing import Dict

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "plugins" / "permiscope" / "skills" / "permiscope" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))


def temp_dir(prefix: str = "psc-") -> pathlib.Path:
    """A fresh directory removed when the test process exits (tests read source lines from ``result.root``)."""
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=prefix))
    atexit.register(shutil.rmtree, tmp, True)
    return tmp


def write_tree(tmp: pathlib.Path, files: Dict[str, str], *, newline: str = "\n") -> pathlib.Path:
    for rel, content in files.items():
        path = tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline=newline) as fh:
            fh.write(content)
    return tmp


def git_init(path: pathlib.Path) -> None:
    """A repository that ignores the developer's signing, hooks, template, and line-ending settings."""
    subprocess.run(["git", "init", "-q", "--template=", str(path)], check=True)
    for key, value in (("user.email", "t@example.com"), ("user.name", "t"), ("commit.gpgsign", "false"),
                       ("core.hooksPath", os.devnull), ("core.autocrlf", "false")):
        subprocess.run(["git", "-C", str(path), "config", key, value], check=True)


def git_commit_all(path: pathlib.Path, message: str = "c") -> None:
    subprocess.run(["git", "-C", str(path), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-qm", message], check=True)


def scan_files(files: Dict[str, str], **kwargs):
    """Write ``files`` into a fresh temp dir and run a full scan over it."""
    from permiscope import engine

    tmp = temp_dir()
    write_tree(tmp, files)
    return engine.scan(tmp, **kwargs)


def hits(result, rule_id: str):
    return [f for f in result.findings if f.rule_id == rule_id]


def schema_errors(value, schema, where="$"):
    """The subset of JSON Schema that the scan-result, config, and verdicts schemas use."""
    import re

    kinds = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}
    errors = []
    expected = schema.get("type")
    if expected == "integer":
        # JSON Schema counts 1.0 as an integer.
        ok = isinstance(value, int) and not isinstance(value, bool) or isinstance(value, float) and value.is_integer()
    elif expected == "number":
        ok = isinstance(value, (int, float)) and not isinstance(value, bool)
    else:
        ok = expected is None or isinstance(value, kinds[expected])
    if not ok:
        return [f"{where}: expected {expected}, got {type(value).__name__}"]
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{where}: not one of {schema['enum']}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{where}: shorter than {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{where}: does not match {schema['pattern']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{where}: below {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{where}: above {schema['maximum']}")
    if "anyOf" in schema and all(schema_errors(value, sub, where) for sub in schema["anyOf"]):
        errors.append(f"{where}: matches none of anyOf")
    if isinstance(value, dict):
        errors += [f"{where}: missing {key!r}" for key in schema.get("required", []) if key not in value]
        props = schema.get("properties", {})
        for key, sub in props.items():
            if key in value:
                errors += schema_errors(value[key], sub, f"{where}.{key}")
        if schema.get("additionalProperties") is False:
            errors += [f"{where}: unexpected {key!r}" for key in value if key not in props]
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value):
            errors += schema_errors(item, schema["items"], f"{where}[{i}]")
    return errors
