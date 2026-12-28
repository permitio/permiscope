"""Scan pipeline: files -> inventory -> entrypoints/tools/MCP servers -> rules -> result."""

from __future__ import annotations

import dataclasses
import datetime
import re
import sys
from pathlib import Path
from typing import Any, Iterator, List, Optional, Sequence, Set

from . import __version__, probability, screening
from .assess import agentic_delta, collect_signals, posture
from .compliance import assess as assess_compliance
from .config import CONFIG_FILENAME, Config, load_config
from .discover import discover
from .extract_agents import AgentResult, extract_agents
from .extract_js import JsResult, extract_js, parse_js
from .extract_py import PyResult, extract_py
from .files import FileSet, guard, in_test_directory, language_of
from .graph import build_graph
from .model import Coverage, Entrypoint, Finding, Inventory, McpServer, ProjectSignals, ScanResult
from .redact import redact_line, redact_literals, redact_name
from .rules import ScanContext, run_rules
from .schema import SchemaIndex, build_schema_index
from .suppress import apply as apply_suppressions


def scan(root, *, config: Optional[Config] = None, config_path: Optional[Path] = None,
         fileset: Optional[FileSet] = None, only_rules: Optional[Sequence[str]] = None,
         baseline: Optional[Set[str]] = None, suppress: bool = True) -> ScanResult:
    """Scan ``root``. ``suppress=False`` (``--no-suppress``) ignores inline and config suppressions and the settings in a
    discovered config file; findings matching ``baseline`` fingerprints are marked ``baseline`` either way."""
    given = Path(root)
    root = given.resolve()
    if config is None:
        config = load_config(root, config_path)
        if not suppress:
            config = config.without_project_settings()
    files = fileset or FileSet.from_directory(root, config)

    errors: List[str] = []
    inventory, js, py, agents = Inventory(), JsResult([], [], {}), PyResult([], [], {}), AgentResult()
    js_project = None
    with guard(errors, "inventory", "this step"):
        inventory = discover(files, errors)
    with guard(errors, "JavaScript and TypeScript extraction", "this step"):
        js_project = parse_js(files, config)
        js = extract_js(files, config, js_project)
    with guard(errors, "Python extraction", "this step"):
        py = extract_py(files, config)
    with guard(errors, "agent and MCP extraction", "this step"):
        agents = extract_agents(files, config, js_project, js.entrypoints)
    entrypoints = sorted(js.entrypoints + py.entrypoints + agents.tools, key=lambda e: (e.file, e.line, e.id))
    _redact_names(entrypoints, agents.mcp_servers)

    coverage = _coverage(files)
    coverage.notes.extend(_settings_notes(config, coverage))
    coverage.notes.extend(files.stats.get("notes", ()))
    coverage.notes.extend(_test_directory_notes(files))
    coverage.notes.extend(_unparsed_python_notes(py))
    coverage.notes.extend(js.notes + py.notes + agents.notes)
    coverage.routes_unread = js.unread_routes + py.unread_routes + agents.unread_tools
    if given.is_symlink():
        coverage.notes.append(f"The scanned path {given.name} is a symbolic link; {root} was scanned.")
    coverage.entrypoints_total = len(entrypoints)
    coverage.authn_unknown = sum(1 for e in entrypoints if e.authn == "unknown")
    coverage.authz_unknown = sum(1 for e in entrypoints if e.authz == "unknown")

    signals = ProjectSignals()
    with guard(errors, "project signals", "this step"):
        signals = collect_signals(files, inventory, entrypoints, config, errors, mcp_servers=agents.mcp_servers)
    signals.agent_configs = list(agents.agent_configs)
    schema_index = SchemaIndex()
    with guard(errors, "schema indexing", "this step"):
        schema_index = build_schema_index(files, errors)
    coverage.parse_errors = sorted(set(errors + js.parse_errors + py.parse_errors + agents.parse_errors))
    ctx = ScanContext(
        root=root,
        files=files,
        config=config,
        inventory=inventory,
        entrypoints=entrypoints,
        mcp_servers=agents.mcp_servers,
        signals=signals,
        py_settings=py.settings,
        permission_modes=agents.permission_modes,
        coverage=coverage,
        js_files=js.files,
        py_modules=py.modules,
        next_middleware=js.next_middleware,
        schema=schema_index,
    )
    findings = run_rules(ctx, only_rules)
    screening.screen(findings, entrypoints=entrypoints, project=signals, files=files)
    probability.annotate(findings, files=coverage.files_analyzed)
    stats = apply_suppressions(findings, files, config, baseline=baseline, enabled=suppress)
    findings.sort(key=lambda f: f.sort_key())
    coverage.suppressed = stats.as_dict()
    coverage.notes.extend(stats.notes())
    if not suppress:
        coverage.notes.append("Inline and config suppressions are disabled (--no-suppress)"
                              + (f", and the settings in {CONFIG_FILENAME} are ignored." if config.discovered else "."))

    evidence_blobs = [ev for f in findings for ev in f.evidence] + [
        " ".join(e.authn_evidence + e.authz_evidence) for e in entrypoints
    ]
    graph = build_graph(
        inventory=inventory,
        entrypoints=entrypoints,
        mcp_servers=agents.mcp_servers,
        signals=signals,
        findings_evidence=evidence_blobs,
    )
    compliance = assess_compliance(findings, signals, entrypoints)
    posture_items = posture(findings=findings, entrypoints=entrypoints, coverage=coverage, inventory=inventory,
                            signals=signals)

    _redact_secret_findings(findings)
    return printable(ScanResult(
        tool={"name": "permiscope", "version": __version__},
        root=str(root),
        scanned_at=datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat(),
        inventory=inventory,
        entrypoints=entrypoints,
        mcp_servers=agents.mcp_servers,
        signals=signals,
        findings=findings,
        coverage=coverage,
        graph=graph,
        compliance=compliance,
        posture=posture_items,
        agentic_delta=agentic_delta(signals=signals, inventory=inventory, entrypoints=entrypoints,
                                    mcp_servers=agents.mcp_servers, findings=findings),
        calibration=probability.model_info(),
    ))


def _redact_names(entrypoints: Sequence[Entrypoint], mcp_servers: Sequence[McpServer]) -> None:
    """Names the repository chose go into every message and report, so they are made printable before the rules run."""
    for e in entrypoints:
        e.id, e.path = redact_name(e.id), redact_name(e.path)
        e.handler = e.handler and redact_name(e.handler)
        e.server = e.server and redact_name(e.server)
    for m in mcp_servers:
        m.name = m.name and redact_name(m.name)
        m.tools = [redact_name(t) for t in m.tools]


# These findings point at a line because it holds a secret, in forms that redaction by name may not know.
_SECRET_RULES = ("PSC-AUTHN-004", "PSC-AUTHN-005")
# These point into a JWT call, whose key may be a literal on that line while the call starts on another one.
_JWT_CALL_RULES = ("PSC-AUTHN-001", "PSC-AUTHN-002", "PSC-AUTHN-003", "PSC-AUTHN-016")


def _redact_secret_findings(findings: Sequence[Finding]) -> None:
    """Fingerprints have been computed, so baselines keep matching."""
    for f in findings:
        if f.rule_id in _SECRET_RULES:
            f.location.snippet = redact_literals(f.location.snippet)
        elif f.rule_id in _JWT_CALL_RULES:
            f.location.snippet = redact_literals(f.location.snippet, keep_names=True)


def printable(value: Any) -> Any:
    """Redact every string in a finished scan, in place. Rules have run on the raw text; from here it is only reported."""
    if isinstance(value, str):
        return redact_line(value)
    if isinstance(value, (list, tuple)):
        return [printable(v) for v in value]
    if isinstance(value, dict):
        return {printable(k): printable(v) for k, v in value.items()}
    if dataclasses.is_dataclass(value):
        for f in dataclasses.fields(value):
            setattr(value, f.name, printable(getattr(value, f.name)))
    return value


def _settings_notes(config: Config, coverage: Coverage) -> Iterator[str]:
    """The file may be part of the change under review, so every report says what it changes."""
    settings = config.analysis_settings()
    if settings:
        yield (f"Settings in {CONFIG_FILENAME if config.discovered else config.source or 'the configuration'} change what is "
               "found: " + "; ".join(f"{k} = {v}" for k, v in settings.items()) + ".")
    for key, reason in (("exclude", "excluded"), ("max_file_bytes", "too-large")):
        if key in settings and coverage.skipped.get(reason):
            yield f"{coverage.skipped[reason]} file(s) were not analyzed because of {key}."


_ROUTE_DEFINITION = re.compile(
    r"(?:@|\b)(?:\w*app|\w*router|\w*bp|api)\.(?:get|post|put|patch|delete|route)\(\s*['\"]/|@Controller\(|"
    r"\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b")


def _test_directory_notes(files: FileSet) -> Iterator[str]:
    """Test code is not extracted, so a directory called `spec` must not hide routes without a word."""
    paths = [p for p in files.code_paths() if in_test_directory(p) and _ROUTE_DEFINITION.search(files.text(p))]
    if paths:
        yield (f"{len(paths)} file(s) under test directories define routes and were not checked: "
               f"{', '.join(paths[:3])}{' and others' if len(paths) > 3 else ''}.")


def _unparsed_python_notes(py: PyResult) -> Iterator[str]:
    """Python code is parsed by the interpreter that runs the scan, so an older one cannot read newer syntax."""
    paths = [path for path, mod in py.modules.items() if mod.tree is None]
    if paths:
        yield (f"Python {sys.version_info[0]}.{sys.version_info[1]} ran this scan and could not parse {len(paths)} Python file(s), so "
               f"their code was not checked: {', '.join(paths[:3])}{' and others' if len(paths) > 3 else ''}. If they use "
               "newer syntax, run Permiscope with a newer Python.")


def _coverage(files: FileSet) -> Coverage:
    stats = files.stats
    by_language = {}
    for path in files.paths():
        lang = language_of(path)
        if lang:
            by_language[lang] = by_language.get(lang, 0) + 1
    return Coverage(
        files_seen=int(stats.get("seen", 0)),
        files_analyzed=int(stats.get("analyzed", 0)),
        skipped=dict(stats.get("skipped", {})),
        by_language=by_language,
        unsupported=dict(stats.get("unsupported", {})),
    )
