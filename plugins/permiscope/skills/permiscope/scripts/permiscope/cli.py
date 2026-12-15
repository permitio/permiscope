"""Command-line interface. Data goes to stdout, diagnostics to stderr.

Exit codes: 0 success, 1 ``--fail-on`` gate tripped, 2 usage/config error, 3 internal error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set

from . import __version__, outfile
from .config import CONFIG_FILENAME, Config, ConfigError, load_config, parse_config
from .model import CONFIDENCES, SEVERITIES, ScanResult, confidence_rank, severity_rank
from .views import VIEWS

EXIT_OK = 0
EXIT_GATE = 1
EXIT_USAGE = 2
EXIT_INTERNAL = 3

ISSUES_URL = "https://github.com/permitio/permiscope/issues"


class OutputError(Exception):
    """A file the user asked for (``-o``, ``--briefs-dir``, ``baseline``) could not be written."""

    def __init__(self, path: Path, exc: OSError):
        super().__init__(f"cannot write {path}: {exc.strerror or exc}")

_AREA_ALIASES = {
    "AUTHENTICATION": "AUTHN", "AUTHORIZATION": "AUTHZ", "AGENTIC": "AGENT", "AGENTS": "AGENT",
    "LIFECYCLE": "LIFE", "POLICIES": "POLICY", "TOKENS": "TOKEN", "SESSION": "TOKEN", "SESSIONS": "TOKEN",
}

_EPILOG = """\
examples:
  permiscope scan .                          human summary of auth risks
  permiscope scan . --format md -o .permiscope/report.md
                                             full Markdown report; scans skip .permiscope/
  permiscope scan . --format html -o .permiscope/report.html
                                             visual report: one offline file to open or share
  permiscope scan . --format agent           compact output for AI assistants
  permiscope scan . --format sarif -o permiscope.sarif --fail-on high
  permiscope scan . --rule authz --min-severity high   only high+ authorization findings
  permiscope scan . --goldfish               lower confidence where counter-evidence exists
  permiscope goldfish . --briefs-dir .permiscope/goldfish
                                             one brief file per finding for zero-context subagents
  permiscope diff --base origin/main         only findings introduced by this branch
  permiscope graph . --view agents           Mermaid: MCP servers and agent tools, what they reach
  permiscope explain PSC-AUTHZ-001           what a rule checks and how to fix it

Read-only: Permiscope never executes project code, installs packages, or
makes network calls. It writes files only for -o, --briefs-dir, and 'baseline'.
"""


def _git_ref(value: str) -> str:
    # git would parse a leading '-' as an option (for example --output=FILE) rather than a revision.
    if not value.strip() or value.startswith("-"):
        raise argparse.ArgumentTypeError(f"{value!r} is not a git ref; use a branch, tag, or commit such as origin/main")
    return value


def _limit_arg(text: str) -> int:
    if not text.isdecimal() or int(text) < 1:
        raise argparse.ArgumentTypeError(f"{text!r} is not a whole number of 1 or more; omit --limit to show everything")
    return int(text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="permiscope",
        description="Review authentication, authorization, and agent/MCP access risks in a codebase.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"permiscope {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    scan = sub.add_parser("scan", help="scan a repository and report findings")
    _add_path(scan)
    _add_format(scan, default="terminal")
    _add_output(scan)
    _add_config(scan)
    _add_gate(scan)
    scan.add_argument("--baseline", metavar="FILE", help="baseline fingerprints file")
    scan.add_argument("--changed-since", metavar="REF", type=_git_ref, help="only findings in files changed since git REF")
    _add_no_suppress(scan)
    _add_filters(scan)
    scan.add_argument("--limit", type=_limit_arg, metavar="N", help="max findings to display")
    scan.add_argument("--goldfish", action="store_true",
                      help="run Goldfish anti-FP challenge and lower confidence on contested findings")
    _add_review_options(scan)
    _add_verbosity(scan)

    disc = sub.add_parser("discover", help="list detected stack, auth libraries, entrypoints, agents and MCP servers")
    _add_path(disc)
    disc.add_argument("--format", choices=["terminal", "json"], default="terminal")
    _add_config(disc)
    _add_verbosity(disc)

    graph = sub.add_parser("graph", help="print the access graph or another view of the scan (Mermaid or JSON)")
    _add_path(graph)
    graph.add_argument("--format", choices=["mermaid", "json"], default="mermaid")
    graph.add_argument("--view", choices=list(VIEWS), default="access",
                       help="Mermaid view: access (identity, enforcement, entrypoints, data; default), "
                            "agents (MCP servers and agent tools with what they can reach), "
                            "exposure (only entrypoints with open findings, grouped by authentication)")
    _add_config(graph)
    _add_verbosity(graph)

    rules = sub.add_parser("rules", help="list all rules")
    rules.add_argument("--format", choices=["terminal", "md", "json"], default="terminal")

    explain = sub.add_parser("explain", help="explain one rule")
    explain.add_argument("rule_id", help="rule id such as PSC-AUTHZ-001 (authz-1 also works)")

    report = sub.add_parser("report", help="render a saved JSON scan in another format")
    report.add_argument("scan_json", help="path to permiscope JSON output")
    _add_format(report, default="terminal")
    _add_output(report)
    _add_gate(report)
    _add_filters(report)
    report.add_argument("--limit", type=_limit_arg, metavar="N")
    _add_review_options(report)
    _add_verbosity(report)

    baseline = sub.add_parser("baseline", help="record current findings so future scans only show new ones")
    _add_path(baseline)
    baseline.add_argument("-o", "--output", default=".permiscope-baseline.json",
                          help="baseline output path (default .permiscope-baseline.json)")
    _add_config(baseline)
    _add_verbosity(baseline)

    diff = sub.add_parser("diff", help="show findings introduced relative to a git ref")
    _add_path(diff)
    diff.add_argument("--base", required=True, metavar="REF", type=_git_ref, help="git ref to compare against, from where HEAD branched off it (the merge base)")
    diff.add_argument("--format", choices=["terminal", "md", "json"], default="terminal")
    _add_gate(diff)
    _add_min_probability(diff, "new findings")
    _add_no_suppress(diff)
    _add_config(diff)
    _add_verbosity(diff)

    gold = sub.add_parser(
        "goldfish",
        help="challenge findings with counter-evidence and write isolated briefs for "
             "zero-context reviewer subagents (Elephant–Goldfish)",
    )
    _add_path(gold)
    gold.add_argument("--format", choices=["md", "json"], default="md")
    gold.add_argument("-o", "--output", metavar="FILE", help="write Goldfish report to FILE")
    gold.add_argument("--briefs-dir", metavar="DIR",
                      help="write one self-contained brief per finding into DIR (plus index.md) "
                           "and print only the index")
    # Verdicts always report confidence before/after; `scan --goldfish` applies it to a scan report.
    gold.add_argument("--apply", action="store_true", help=argparse.SUPPRESS)
    gold.add_argument("--scan-json", metavar="FILE", help="reuse a saved scan JSON instead of re-scanning")
    gold.add_argument("--limit", type=_limit_arg, metavar="N", help="max findings to challenge")
    gold.add_argument("--min-severity", choices=["critical", "high", "medium", "low", "info"], default="low",
                      help="lowest severity to challenge (default: low)")
    gold.add_argument("--rule", action="append", metavar="ID", dest="rules",
                      help="only challenge this rule id or area prefix (PSC-AUTHZ-001, authz, mcp); repeatable")
    gold.add_argument("--fail-on-contested", type=int, metavar="N", default=0,
                      help="exit 1 unless at least N findings are contested (checks that challenges ran)")
    _add_min_probability(gold, "findings to challenge")
    _add_config(gold)
    _add_verbosity(gold)
    return parser


def _add_path(p: argparse.ArgumentParser) -> None:
    p.add_argument("path", nargs="?", default=".", help="repository path (default: .)")


def _add_format(p: argparse.ArgumentParser, *, default: str) -> None:
    p.add_argument("--format", choices=["terminal", "md", "json", "sarif", "agent", "html"], default=default)


def _add_review_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--verdicts", metavar="FILE",
                   help="review verdicts by fingerprint (confirmed, likely, dismissed, intended, needs-runtime, "
                        "each with an optional probability) to show on each finding and combine with Permiscope's "
                        "probability; schema in assets/verdicts.schema.json")
    _add_min_probability(p, "findings")
    p.add_argument("--source-url", metavar="TEMPLATE",
                   help="with --format html: link locations to source, e.g. "
                        "https://github.com/OWNER/REPO/blob/COMMIT/{path}#L{line}")


def _add_min_probability(p: argparse.ArgumentParser, what: str) -> None:
    p.add_argument("--min-probability", metavar="P", type=_probability_arg,
                   help=f"only {what} whose probability of being real is at least P (0 to 1, or a percentage), "
                        "or 'balanced' for the calibrated cutoff; a review verdict's combined probability counts "
                        "when given, and --fail-on counts only what remains")


def _probability_arg(text: str) -> float:
    from .probability import parse_minimum

    try:
        return parse_minimum(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _add_output(p: argparse.ArgumentParser) -> None:
    p.add_argument("-o", "--output", metavar="FILE", help="write report to FILE instead of stdout")


def _add_no_suppress(p: argparse.ArgumentParser) -> None:
    p.add_argument("--no-suppress", action="store_true", help="ignore inline and config suppressions, and the project's .permiscope.json settings")


def _add_config(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", metavar="FILE", help="path to .permiscope.json")


def _add_gate(p: argparse.ArgumentParser) -> None:
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], default="none",
                   help="exit 1 when an open finding meets this severity (default: none)")
    p.add_argument("--min-confidence", choices=list(CONFIDENCES), default="low",
                   help="minimum confidence counted by --fail-on (default: low)")


def _add_filters(p: argparse.ArgumentParser) -> None:
    p.add_argument("--rule", action="append", metavar="ID", dest="rules",
                   help="only findings for this rule id or area prefix (PSC-AUTHZ-001, authz, mcp); repeatable")
    p.add_argument("--min-severity", choices=list(SEVERITIES), metavar="SEV",
                   help="only findings at or above this severity (critical, high, medium, low, info)")


def _add_verbosity(p: argparse.ArgumentParser) -> None:
    p.add_argument("-v", "--verbose", action="store_true", help="show evidence; re-raise internal errors")
    p.add_argument("-q", "--quiet", action="store_true", help="suppress progress messages on stderr")
    p.add_argument("--no-color", action="store_true")


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # a console that cannot show a character gets an escape, not a crash
            stream.reconfigure(errors="backslashreplace")

    try:
        if args.command == "scan":
            return cmd_scan(args)
        if args.command == "discover":
            return cmd_discover(args)
        if args.command == "graph":
            return cmd_graph(args)
        if args.command == "rules":
            return cmd_rules(args)
        if args.command == "explain":
            return cmd_explain(args)
        if args.command == "report":
            return cmd_report(args)
        if args.command == "baseline":
            return cmd_baseline(args)
        if args.command == "diff":
            return cmd_diff(args)
        if args.command == "goldfish":
            return cmd_goldfish(args)
        _error(f"unknown command {args.command!r}")
        return EXIT_USAGE
    except (ConfigError, OutputError) as exc:
        _error(str(exc))
        return EXIT_USAGE
    except Exception as exc:  # noqa: BLE001 — surface as exit 3
        if getattr(args, "verbose", False):
            raise
        _error(f"internal error: {type(exc).__name__}: {exc}\n"
               f"Rerun with -v for a traceback, and report it at {ISSUES_URL}")
        return EXIT_INTERNAL


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_scan(args: argparse.Namespace) -> int:
    from . import engine, goldfish
    from .files import FileSet, changed_files
    from .suppress import load_baseline

    root = _scan_root(args.path)
    if root is None:
        return EXIT_USAGE
    selectors = _rule_selectors(args.rules)
    if selectors is None:
        return EXIT_USAGE
    html_opts = _html_options(args)
    if html_opts is None:
        return EXIT_USAGE
    verdicts = _load_review(args)
    if verdicts is None:
        return EXIT_USAGE
    try:
        baseline = load_baseline(Path(args.baseline)) if args.baseline else None
    except ValueError as exc:
        _error(f"{exc} Create it with `{_invocation()} baseline {shlex.quote(args.path)} -o {shlex.quote(args.baseline)}`.")
        return EXIT_USAGE
    config = load_config(root, Path(args.config) if args.config else None)
    if args.no_suppress:
        config = config.without_project_settings()
    files = FileSet.from_directory(root, config)
    result = engine.scan(root, config=config, fileset=files, baseline=baseline, suppress=not args.no_suppress)
    _apply_review(result, verdicts, args)
    if args.changed_since:
        changed = changed_files(root, args.changed_since)
        if changed is None:
            _error(f"could not resolve --changed-since {args.changed_since} (is it a git ref in {root}?)")
            return EXIT_USAGE
        result.findings = [f for f in result.findings if files.raw_path(f.location.path) in changed]
        result.coverage.notes.append(
            f"Filtered to {len(changed)} file(s) changed since {args.changed_since}." if changed
            else f"No file under the scanned directory changed since {args.changed_since}."
        )
    _apply_filters(result, selectors, args.min_severity)
    if getattr(args, "goldfish", False):
        g = goldfish.review(result, files, limit=args.limit, apply=True)
        result.coverage.notes.append(
            f"Goldfish anti-FP: supported={g.summary.get('supported', 0)} "
            f"contested={g.summary.get('contested', 0)} "
            f"inconclusive={g.summary.get('inconclusive', 0)} "
            "(see `permiscope goldfish` for isolated briefs)."
        )
    _apply_min_probability(result, args.min_probability)
    _deliver(result, args, html_opts)
    _warn_unchecked(result, args.fail_on)
    return _gate(result.open_findings(), args.fail_on, args.min_confidence)


def cmd_discover(args: argparse.Namespace) -> int:
    from . import engine

    root = _scan_root(args.path)
    if root is None:
        return EXIT_USAGE
    result = engine.scan(root, config=load_config(root, Path(args.config) if args.config else None))
    if args.format == "json":
        payload = {
            "frameworks": result.inventory.frameworks,
            "libraries": [lib.to_dict() for lib in result.inventory.libraries],
            "entrypoints": [e.to_dict() for e in result.entrypoints],
            "mcp_servers": [m.to_dict() for m in result.mcp_servers],
            "signals": result.signals.to_dict(),
        }
        _emit(json.dumps(payload, indent=2) + "\n", None)
        return EXIT_OK
    lines = [
        f"Frameworks: {', '.join(result.inventory.frameworks) or '—'}",
        f"Libraries ({len(result.inventory.libraries)}):",
    ]
    for lib in result.inventory.libraries[:40]:
        lines.append(f"  - {lib.name}@{lib.version or '?'} [{lib.category}]")
    lines.append(f"Entrypoints ({len(result.entrypoints)}):")
    for e in result.entrypoints[:60]:
        lines.append(f"  - {e.id} authn={e.authn} authz={e.authz} ({e.file}:{e.line})")
    lines.append(f"MCP servers ({len(result.mcp_servers)}):")
    for m in result.mcp_servers:
        lines.append(f"  - {m.file}:{m.line} {m.transport} auth={m.auth}")
    _emit("\n".join(lines) + "\n", None)
    return EXIT_OK


def cmd_graph(args: argparse.Namespace) -> int:
    from . import engine, views

    root = _scan_root(args.path)
    if root is None:
        return EXIT_USAGE
    if args.format == "json" and args.view != "access":
        _error("--view applies to --format mermaid; --format json prints the whole access graph. "
               f"For agents and exposure data, use `{_invocation()} scan {shlex.quote(args.path)} --format json`.")
        return EXIT_USAGE
    result = engine.scan(root, config=load_config(root, Path(args.config) if args.config else None))
    if args.format == "json":
        _emit(json.dumps(result.graph.to_dict(), indent=2) + "\n", None)
    else:
        _emit(views.mermaid(result, args.view), None)
    return EXIT_OK


def cmd_rules(args: argparse.Namespace) -> int:
    from .rules import REGISTRY

    metas = [REGISTRY[rid][0] for rid in sorted(REGISTRY)]
    if args.format == "json":
        payload = [
            {
                "id": m.id, "title": m.title, "category": m.category, "kind": m.kind,
                "severity": m.severity, "summary": m.summary, "remediation": m.remediation,
                "standards": list(m.standards), "topics": list(m.topics),
            }
            for m in metas
        ]
        _emit(json.dumps(payload, indent=2) + "\n", None)
        return EXIT_OK
    if args.format == "md":
        lines = ["# Permiscope rules", ""]
        for m in metas:
            lines += [
                f"## {m.id}",
                "",
                f"**{m.title}** · {m.category} · {m.kind} · default severity `{m.severity}`",
                "",
                m.summary,
                "",
                f"**Remediation:** {m.remediation}",
                "",
                f"**Standards:** {', '.join(m.standards) or '—'}",
                "",
                f"**Topics:** {', '.join(m.topics) or '—'}",
                "",
            ]
        _emit("\n".join(lines), None)
        return EXIT_OK
    _emit("".join(f"{m.id:16} {m.severity:8} {m.category:14} {m.title}\n" for m in metas), None)
    return EXIT_OK


def cmd_explain(args: argparse.Namespace) -> int:
    from .rules import REGISTRY

    rid = _normalize_rule_id(args.rule_id)
    if rid not in REGISTRY:
        suggestion = _suggest_rule(rid)
        msg = f"unknown rule {args.rule_id!r}"
        if suggestion:
            msg += f"; did you mean {suggestion}?"
        _error(msg + f" List all rules with `{_invocation()} rules`.")
        return EXIT_USAGE
    meta, _ = REGISTRY[rid]
    lines = [
        f"{meta.id} — {meta.title}",
        f"Category: {meta.category} · Kind: {meta.kind} · Default severity: {meta.severity}",
        "",
        meta.summary,
        "",
        f"Remediation: {meta.remediation}",
        "",
        "Standards: " + (", ".join(meta.standards) or "—"),
        "Topics: " + (", ".join(meta.topics) or "—"),
    ]
    if meta.verify:
        lines += ["", "How to verify:"]
        lines.extend(f"  - {v}" for v in meta.verify)
    if meta.tests:
        lines += ["", "Suggested tests:"]
        lines.extend(f"  - {t}" for t in meta.tests)
    if meta.agentic_impact:
        lines += ["", f"Agentic impact: {meta.agentic_impact}"]
    if meta.references:
        lines += ["", "References:"]
        lines.extend(f"  - {r}" for r in meta.references)
    _emit("\n".join(lines) + "\n", None)
    return EXIT_OK


def cmd_report(args: argparse.Namespace) -> int:
    selectors = _rule_selectors(args.rules)
    if selectors is None:
        return EXIT_USAGE
    html_opts = _html_options(args)
    if html_opts is None:
        return EXIT_USAGE
    verdicts = _load_review(args)
    if verdicts is None:
        return EXIT_USAGE
    result = _load_scan_json(args.scan_json)
    if result is None:
        return EXIT_USAGE
    _apply_review(result, verdicts, args)
    _apply_filters(result, selectors, args.min_severity)
    _apply_min_probability(result, args.min_probability)
    _deliver(result, args, html_opts)
    _warn_unchecked(result, args.fail_on)
    return _gate(result.open_findings(), args.fail_on, args.min_confidence)


def cmd_baseline(args: argparse.Namespace) -> int:
    from . import engine
    from .suppress import write_baseline

    root = _scan_root(args.path)
    if root is None:
        return EXIT_USAGE
    result = engine.scan(root, config=load_config(root, Path(args.config) if args.config else None))
    out = Path(args.output)
    try:
        outfile.refuse_links(out, root)
        recorded = write_baseline(result.findings, out)
    except OSError as exc:
        raise OutputError(out, exc) from exc
    _info(args, f"Wrote {recorded} fingerprint(s) to {out}")
    return EXIT_OK


def cmd_goldfish(args: argparse.Namespace) -> int:
    from . import engine, goldfish
    from .files import FileSet

    root = _scan_root(args.path)
    if root is None:
        return EXIT_USAGE
    selectors = _rule_selectors(args.rules)
    if selectors is None:
        return EXIT_USAGE
    root = root.resolve()
    config = load_config(root, Path(args.config) if args.config else None)
    files = FileSet.from_directory(root, config)
    if args.scan_json:
        result = _load_scan_json(args.scan_json)
        if result is None:
            return EXIT_USAGE
    else:
        result = engine.scan(root, config=config, fileset=files)
    _apply_review(result, {}, args)
    _apply_filters(result, selectors, None)
    _apply_min_probability(result, args.min_probability)

    report = goldfish.review(
        result, files, limit=args.limit, min_severity=args.min_severity, apply=args.apply,
    )
    if args.briefs_dir:
        try:
            index = goldfish.write_briefs(report, Path(args.briefs_dir))
        except OSError as exc:
            raise OutputError(Path(args.briefs_dir), exc) from exc
        _info(args, f"Wrote {report.summary.get('reviewed', 0)} brief(s) and index.md to {args.briefs_dir}")
        if args.output:
            _emit(goldfish.render_briefs(report, fmt=args.format), args.output, quiet=args.quiet, root=root)
        else:
            _print(index)
    else:
        _emit(goldfish.render_briefs(report, fmt=args.format), args.output, quiet=args.quiet, root=root)
    contested = report.summary.get("contested", 0)
    _info(
        args,
        f"Goldfish: reviewed={report.summary.get('reviewed', 0)} "
        f"supported={report.summary.get('supported', 0)} "
        f"contested={contested} "
        f"inconclusive={report.summary.get('inconclusive', 0)}",
    )
    _info(args, "Spawn each brief in a fresh subagent with no prior chat context "
                "(Elephant–Goldfish). Same-context review is not a Goldfish review.")
    if args.fail_on_contested and contested < args.fail_on_contested:
        return EXIT_GATE
    return EXIT_OK


def cmd_diff(args: argparse.Namespace) -> int:
    from . import diff as diffmod
    from . import engine
    from .files import FileSet, file_at_revision, in_git_work_tree, run_git

    root = _scan_root(args.path)
    if root is None:
        return EXIT_USAGE
    root = root.resolve()
    if not in_git_work_tree(root):
        _error(f"diff requires a git repository; {root} is not inside one. "
               "Use `scan --changed-since REF` or `scan --baseline FILE` instead.")
        return EXIT_USAGE
    config = load_config(root, Path(args.config) if args.config else None)
    base_config = config
    rev, compared = args.base, args.base
    try:
        # What the ref gained after HEAD branched off is not something HEAD took away.
        merge_base = run_git(root, "merge-base", args.base, "HEAD")
        if merge_base.returncode == 0:
            rev, compared = merge_base.stdout.decode("ascii").strip(), f"the merge base with {args.base}"
        if not args.config:
            # The change under review may edit its own settings, so the base revision's decide what both sides find.
            raw = file_at_revision(root, rev, CONFIG_FILENAME)
            base_config = parse_config(raw, f"{args.base}:{CONFIG_FILENAME}", discovered=True) if raw else Config()
        if args.no_suppress:
            config, base_config = config.without_project_settings(), base_config.without_project_settings()
        base_files = FileSet.from_git_revision(root, rev, base_config)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        _error(f"could not read base ref {args.base!r}: {exc} "
               "(in CI, fetch it first: git fetch origin main, or actions/checkout with fetch-depth: 0)")
        return EXIT_USAGE
    if compared == args.base:
        _info(args, f"note: found no merge base of {args.base} and HEAD, so this diff compares with {args.base} itself and can "
                    "count its newer commits. A shallow clone needs more history (actions/checkout with fetch-depth: 0).")
    suppress = not args.no_suppress
    base_result = engine.scan(root, config=base_config, fileset=base_files, suppress=suppress)
    head_config = replace(base_config, ignore=config.ignore)
    head_files = FileSet.from_directory(root, head_config)
    head_result = engine.scan(root, config=head_config, fileset=head_files, suppress=suppress)
    renamed = _renamed_files(root, rev)
    comparison = diffmod.compare(base_result, head_result, renamed=renamed, unchanged={
        old for old, new in renamed.items()
        if base_files.exists(old) and head_files.exists(new) and base_files.text(old) == head_files.text(new)})
    changed = {k: v for k, v in config.analysis_settings().items() if base_config.analysis_settings().get(k) != v}
    if changed:
        settings = "; ".join(f"{k} = {v}" for k, v in changed.items())
        comparison.weakened_entrypoints.append({
            "id": CONFIG_FILENAME, "file": CONFIG_FILENAME,
            "change": f"settings changed ({settings}); this diff uses the settings at {compared}"})
    comparison.filter_new(args.min_probability)
    _emit(diffmod.render(comparison, args.format), None)
    _warn_unchecked(head_result, args.fail_on)
    return _gate(comparison.new_findings, args.fail_on, args.min_confidence)


def _renamed_files(root: Path, rev: str) -> Dict[str, str]:
    """Files under ``root`` that git sees as renamed between ``rev`` and the index: old path to new path."""
    from .files import run_git

    proc = run_git(root, "diff-index", "--cached", "-r", "-z", "-M", "--diff-filter=R", "--name-status", "--relative", rev)
    if proc.returncode != 0:
        return {}
    fields = [os.fsdecode(name) for name in proc.stdout.split(b"\x00")]  # status, old path, new path, and again
    return dict(zip(fields[1::3], fields[2::3]))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _emit(text: str, output: Optional[str], *, quiet: bool = False, root: Optional[Path] = None) -> None:
    """Print ``text``, or write it to ``output``. ``root`` is the scanned directory, whose links are not followed."""
    if output:
        _write_file(Path(output), text, root)
        if not quiet:
            _stderr(f"Wrote {output}")
    else:
        _print(text if text.startswith(("{", "[")) else _without_workflow_commands(text))


def _print(text: str) -> None:
    """Write to stdout. A reader that stops early, such as ``| head``, must not decide the exit code: the gate does."""
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        # What is still buffered would raise again when Python flushes it at exit.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def _stderr(message: str) -> None:
    try:
        print(message, file=sys.stderr)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stderr.fileno())


# GitHub Actions runs a log line that starts with "::" (after indentation), and "##[" anywhere in a line.
_WORKFLOW_COMMAND = re.compile(r"^(\s*):(?=:)|##(?=\[)", re.M)


def _without_workflow_commands(text: str) -> str:
    return _WORKFLOW_COMMAND.sub(lambda m: f"{m.group(1)}\\:" if m.group(1) is not None else "##\\", text)


def _write_file(path: Path, text: str, root: Optional[Path]) -> None:
    try:
        if root is not None:
            outfile.refuse_links(path, root)
        path.parent.mkdir(parents=True, exist_ok=True)
        outfile.replace_text(path, text)
    except OSError as exc:
        raise OutputError(path, exc) from exc


def _html_options(args: argparse.Namespace) -> Optional[dict]:
    """``--source-url`` as a render keyword argument, or None after reporting an error."""
    if args.format != "html":
        if args.source_url:
            _error("--source-url only applies to --format html")
            return None
        return {}
    opts: dict = {}
    if args.source_url:
        if not re.match(r"https?://[^\s/]+", args.source_url) or "{path}" not in args.source_url:
            _error("--source-url must be an http(s) URL containing {path}, and usually {line}, for example "
                   "https://github.com/OWNER/REPO/blob/COMMIT/{path}#L{line}")
            return None
        opts["source_url"] = args.source_url
    return opts


def _load_review(args: argparse.Namespace) -> Optional[dict]:
    """``--verdicts`` by fingerprint, ``{}`` when unset, or None after reporting an error."""
    from .verdicts import VerdictsError, load_verdicts

    if not args.verdicts:
        return {}
    try:
        return load_verdicts(Path(args.verdicts))
    except VerdictsError as exc:
        _error(f"{exc}. The format is described in assets/verdicts.schema.json.")
        return None


def _apply_review(result: ScanResult, verdicts: dict, args: argparse.Namespace) -> None:
    """Score findings from older scan JSON, then attach review verdicts and rate the areas they cover again. Runs before
    any filter, because the posture reflects every finding."""
    from . import probability
    from .verdicts import apply_verdicts

    if any(f.probability is None for f in result.findings):
        probability.annotate(result.findings, files=result.coverage.files_analyzed)
    if not result.calibration:
        result.calibration = probability.model_info()
    if verdicts:
        apply_verdicts(result.findings, verdicts)
        result.findings.sort(key=lambda f: f.sort_key())
        stray = sorted(set(verdicts) - {f.fingerprint for f in result.findings})
        if stray:
            _info(args, f"note: {len(stray)} verdict(s) match no finding in this scan (fixed, filtered out, or "
                        f"from another scan): {', '.join(stray[:3])}{' …' if len(stray) > 3 else ''}")
        _rate_again(result, {"agentic" if f.category == "mcp" else f.category
                             for f in result.findings if f.fingerprint in verdicts})


def _rate_again(result: ScanResult, areas: Set[str]) -> None:
    """Only these areas: a saved scan may have been filtered, and then knows too little about the others."""
    from .assess import posture

    rated = {p.area: p for p in posture(findings=result.findings, entrypoints=result.entrypoints, coverage=result.coverage,
                                        inventory=result.inventory, signals=result.signals)}
    result.posture = [rated.get(p.area, p) if p.area in areas else p for p in result.posture]


def _apply_min_probability(result: ScanResult, minimum: Optional[float]) -> None:
    from . import probability

    if minimum is None:
        return
    kept = [f for f in result.findings if f.status != "open" or probability.meets(f, minimum)]
    hidden = len(result.findings) - len(kept)
    result.findings = kept
    which = " (the balanced cutoff)" if minimum == probability.CUTOFF else ""
    result.coverage.notes.append(f"Filtered to findings with probability {probability.percent(minimum)} or higher"
                                 f"{which}; {hidden} below it hidden. Posture reflects every finding.")


def _deliver(result: ScanResult, args: argparse.Namespace, html_opts: dict) -> None:
    from .report import html as html_report
    from .report import render

    text = render(result, args.format, color=_want_color(args), verbose=args.verbose, limit=args.limit,
                  command=_invocation(), **html_opts)
    if args.format != "html":
        _emit(text, args.output, quiet=args.quiet, root=Path(result.root))
        return
    reviewed = sum(1 for f in result.open_findings() if f.review)
    cards = html_report.card_count(result, args.limit)
    problems = html_report.check(text, findings=cards)
    if problems:
        raise RuntimeError("the HTML report failed its delivery check: " + "; ".join(problems[:5]))
    if not args.output:
        _print(text)
        _info(args, "Tip: save the report with -o .permiscope/report.html and open the file in a browser.")
        return
    path = Path(args.output)
    _write_file(path, text, Path(result.root))
    open_f = result.open_findings()
    shown = f"{cards} of {len(open_f)}" if cards < len(open_f) else str(len(open_f))
    _info(args, f"Wrote {args.output} ({max(1, round(len(text.encode('utf-8')) / 1024))} KB): {shown} open finding(s), "
                f"{len(result.entrypoints)} entrypoint(s), {len(result.mcp_servers)} MCP server(s)"
                + (f", {reviewed} review verdict(s)" if reviewed else "") + ".")
    _info(args, "Checked: balanced markup, style and script pinned by a Content-Security-Policy, "
                "no external requests, in-page links resolve, one card per finding.")
    _info(args, f"Open {path.resolve().as_uri()} in a browser, or attach the file; it works offline.")


def _info(args: argparse.Namespace, message: str) -> None:
    if not getattr(args, "quiet", False):
        _stderr(message)


def _error(message: str) -> None:
    _stderr(f"permiscope: {message}")


def _invocation() -> str:
    """How Permiscope was started, so printed follow-up commands can be pasted as-is."""
    argv0 = sys.argv[0] if sys.argv else ""
    name = os.path.basename(argv0)
    python = "python" if os.name == "nt" else "python3"
    if name == "permiscope.py":
        return f"{python} {shlex.quote(argv0)}"
    if name == "__main__.py" and os.path.basename(os.path.dirname(os.path.abspath(argv0))) == "permiscope":
        return f"{python} -m permiscope"
    return "permiscope"


def _scan_root(path: str) -> Optional[Path]:
    root = Path(path)
    if not root.exists():
        _error(f"path not found: {root}")
        return None
    if not root.is_dir():
        _error(f"{root} is a file; pass the repository directory. "
               "To narrow results, use --rule, --min-severity, or --changed-since.")
        return None
    return root


def _load_scan_json(path_text: str) -> Optional[ScanResult]:
    from .engine import printable

    path = Path(path_text)
    if not path.is_file():
        _error(f"scan JSON not found: {path}")
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        data.pop("$schema", None)
        return printable(ScanResult.from_dict(data))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        _error(f"{path} is not a Permiscope scan JSON ({type(exc).__name__}: {exc}). "
               f"Create one with `{_invocation()} scan <path> --format json -o .permiscope/scan.json`.")
        return None


def _normalize_rule_id(text: str) -> str:
    """``authz-1``, ``AUTHZ001``, and ``psc-authz-001`` all become ``PSC-AUTHZ-001``."""
    t = text.strip().upper().replace("_", "-").replace(" ", "-")
    m = re.match(r"^(?:PSC-?)?([A-Z]+)-?(\d*)$", t)
    if not m:
        return t
    area = _AREA_ALIASES.get(m.group(1), m.group(1))
    return f"PSC-{area}-{int(m.group(2)):03d}" if m.group(2) else f"PSC-{area}"


def _rule_selectors(values: Optional[Sequence[str]]) -> Optional[List[str]]:
    """Normalized ``--rule`` values, ``[]`` when unset, or None (after an error) for unknown ids."""
    from .rules import REGISTRY

    selectors: List[str] = []
    for value in values or ():
        sel = _normalize_rule_id(value)
        if not any(rid == sel or rid.startswith(sel + "-") for rid in REGISTRY):
            areas = sorted({rid.rsplit("-", 1)[0] for rid in REGISTRY})
            _error(f"--rule {value!r} matches no rule; use a rule id or one of: {', '.join(areas)}")
            return None
        selectors.append(sel)
    return selectors


def _apply_filters(result: ScanResult, selectors: Sequence[str], min_severity: Optional[str]) -> None:
    if selectors:
        result.findings = [f for f in result.findings
                           if any(f.rule_id == s or f.rule_id.startswith(s + "-") for s in selectors)]
        result.coverage.notes.append(f"Filtered to rule(s) {', '.join(selectors)}; posture reflects every rule.")
    if min_severity:
        threshold = severity_rank(min_severity)
        result.findings = [f for f in result.findings if severity_rank(f.severity) <= threshold]
        result.coverage.notes.append(f"Filtered to {min_severity} severity and above; posture reflects every finding.")


def _want_color(args: argparse.Namespace) -> bool:
    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR"):
        return False
    if getattr(args, "format", "terminal") != "terminal":
        return False
    return sys.stdout.isatty()


def _gate(findings: Sequence, fail_on: str, min_confidence: str) -> int:
    if fail_on == "none":
        return EXIT_OK
    threshold = severity_rank(fail_on)
    conf = confidence_rank(min_confidence)
    for f in findings:
        status = getattr(f, "status", "open")
        if status != "open":
            continue
        if severity_rank(f.severity) <= threshold and confidence_rank(f.confidence) <= conf:
            return EXIT_GATE
    return EXIT_OK


def _warn_unchecked(result: ScanResult, fail_on: str) -> None:
    """A gate that passes says nothing about a file that could not be read, so that is said even with ``--quiet``."""
    failed = result.coverage.parse_errors + result.coverage.rule_errors
    if fail_on != "none" and failed:
        _stderr(f"permiscope: warning: --fail-on did not check {len(failed)} {'file or step' if len(failed) == 1 else 'files or steps'}"
                f" that could not be analyzed: {'; '.join(failed[:3])}{' and others' if len(failed) > 3 else ''}")


def _suggest_rule(rid: str) -> Optional[str]:
    from .rules import REGISTRY

    rid_u = rid.upper()
    if rid_u in REGISTRY:
        return rid_u
    area, _, number = rid_u.rpartition("-")
    same_area = sorted(c for c in REGISTRY if c.rsplit("-", 1)[0] == area)
    if same_area:
        if number.isdigit():
            return min(same_area, key=lambda c: abs(int(c.rsplit("-", 1)[1]) - int(number)))
        return same_area[0]
    best, best_score = None, 0
    for c in sorted(REGISTRY):
        score = sum(1 for a, b in zip(c, rid_u) if a == b)
        if score > best_score:
            best, best_score = c, score
    return best if best_score >= 6 else None
