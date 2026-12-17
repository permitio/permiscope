#!/usr/bin/env python3
"""Export Permiscope engine metadata used by the website.

Writes JSON under ``site/src/data/`` so the site never hand-copies rule text, CLI flags,
library coverage, or sample output. Run ``npm run sync`` after changing the engine, or
``npm run sync:check`` (CI) to fail when the committed data is stale.

Use Python 3.12, as CI does: ``cli.json`` embeds argparse help, whose layout changes between versions.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
from collections import defaultdict
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any, Dict, List

SITE = Path(__file__).resolve().parents[1]
REPO = SITE.parent
DATA = SITE / "src" / "data"
sys.path.insert(0, str(REPO / "plugins" / "permiscope" / "skills" / "permiscope" / "scripts"))

os.environ["COLUMNS"] = "88"  # deterministic argparse wrapping

from permiscope import __version__, catalog, compliance  # noqa: E402
from permiscope.cli import build_parser, main as cli_main  # noqa: E402
from permiscope.rules import REGISTRY  # noqa: E402

AREAS = {
    "authentication": ("authn", "Authentication"),
    "authorization": ("authz", "Authorization"),
    "policy": ("policy", "Policy quality"),
    "tokens": ("token", "Tokens"),
    "agentic": ("agentic", "Agentic"),
    "mcp": ("mcp", "MCP"),
    "lifecycle": ("lifecycle", "Lifecycle"),
}

# HTTP routes, server actions, RPC procedures, MCP tools, and agent tools Permiscope extracts as entrypoints.
# Keep in sync with the extract_* module docstrings; the library inventory below is broader.
EXTRACTION = {
    "http_js": ["Express", "Koa (+ @koa/router)", "Hono", "Fastify", "NestJS",
                "Next.js (route handlers, Pages API, Server Actions, middleware)", "tRPC"],
    "http_py": ["FastAPI", "Flask / Quart", "Django", "Django REST Framework"],
    "agent_js": ["Vercel AI SDK", "OpenAI Agents SDK", "LangChain", "Claude Agent SDK", "Mastra"],
    "agent_py": ["OpenAI Agents SDK", "LangChain", "CrewAI", "Claude Agent SDK", "Pydantic AI", "Strands", "smolagents"],
    "mcp": ["MCP TypeScript SDK (v1 and v2)", "mcp-handler / Vercel MCP adapter", "MCP Python SDK", "FastMCP"],
}

CATEGORY_LABELS = {
    "web-framework": "Web frameworks",
    "authn": "Authentication",
    "jwt": "JWT",
    "oauth-oidc": "OAuth / OIDC",
    "session": "Sessions",
    "authz": "Authorization engines",
    "agent-framework": "Agent frameworks",
    "mcp": "MCP SDKs",
    "orm": "ORMs and data access",
    "rate-limit": "Rate limiting",
    "validation": "Validation",
    "web-security": "Web security",
}

# Published example fixture reports. Per-target findings are committed only for in-repo fixtures;
# real-world projects are kept strictly anonymized and aggregated in reports/real-world.json.
TARGETS = {
    "vulnerable-express": ("Vulnerable Express (fixture)", "fixture", "examples/vulnerable-express-api"),
    "secure-express": ("Secure Express (fixture)", "fixture", "examples/secure-express-api"),
}


def _cli(argv: List[str]) -> str:
    buf = io.StringIO()
    with redirect_stdout(buf), redirect_stderr(io.StringIO()):
        try:
            cli_main(argv)
        except SystemExit:
            pass
    return buf.getvalue()


def rules() -> Dict[str, Any]:
    items = []
    for rid in sorted(REGISTRY):
        m = REGISTRY[rid][0]
        slug, label = AREAS[m.category]
        items.append({
            "id": m.id, "title": m.title, "area": slug, "areaLabel": label, "kind": m.kind,
            "severity": m.severity, "summary": m.summary, "remediation": m.remediation,
            "standards": list(m.standards), "topics": list(m.topics),
        })
    counts: Dict[str, int] = defaultdict(int)
    for r in items:
        counts[r["area"]] += 1
    return {"version": __version__, "total": len(items), "counts": dict(counts), "rules": items}


def cli() -> Dict[str, Any]:
    parser = build_parser()
    sub = next(a for a in parser._actions if getattr(a, "dest", None) == "command")
    commands = []
    for name, sp in sub.choices.items():
        summary = next((c.help for c in sub._choices_actions if c.dest == name), "") or ""
        commands.append({"name": name, "summary": summary, "help": sp.format_help().rstrip()})
    return {"version": __version__, "description": parser.description, "commands": commands}


def stacks() -> Dict[str, Any]:
    grouped: Dict[str, Dict[str, set]] = defaultdict(lambda: defaultdict(set))
    for (eco, _name), (cat, label) in catalog.LIBRARIES.items():
        grouped[cat][eco].add(label)
    inventory = []
    for cat, label in CATEGORY_LABELS.items():
        if cat in grouped:
            inventory.append({
                "category": cat, "label": label,
                "npm": sorted(grouped[cat].get("npm", set()), key=str.lower),
                "pypi": sorted(grouped[cat].get("pypi", set()), key=str.lower),
            })
    return {"extraction": EXTRACTION, "inventory": inventory, "advisories": len(catalog.ADVISORIES)}


def compliance_data() -> Dict[str, Any]:
    frameworks: Dict[str, set] = defaultdict(set)
    for fw, ctrl in compliance.CONTROLS:
        frameworks[fw].add(ctrl)
    return {
        "statuses": [compliance.STATUS_GAP, compliance.STATUS_SUPPORTED,
                     compliance.STATUS_UNVERIFIABLE, compliance.STATUS_NA],
        "frameworks": [{"name": fw, "controls": len(c)} for fw, c in sorted(frameworks.items())],
    }


def _normalize(text: str) -> str:
    return text.replace(str(REPO) + os.sep, "./")


def samples() -> Dict[str, Any]:
    vuln = REPO / "examples" / "vulnerable-express-api"
    secure = REPO / "examples" / "secure-express-api"
    scan = json.loads(_cli(["scan", str(vuln), "--format", "json"]))
    delta = [{k: row[k][:1].upper() + row[k][1:] for k in ("control", "current", "agentic_exposure", "recommendation")}
             for row in scan.get("agentic_delta", [])]
    gold = json.loads(_cli(["goldfish", str(vuln), "--format", "json", "--min-severity", "high"]))
    brief = next(v["brief"] for v in gold["verdicts"] if v["rule_id"] == "PSC-AUTHZ-001")
    return {
        "goldfishBrief": _normalize(brief).rstrip(),
        "agenticDelta": delta,
        "terminalVulnerable": _normalize(_cli(["scan", str(vuln), "--no-color", "--limit", "4"])).rstrip(),
        "terminalSecure": _normalize(_cli(["scan", str(secure), "--no-color"])).rstrip(),
        "agentBrief": _normalize(_cli(["scan", str(REPO / "examples" / "vulnerable-fastapi"), "--format", "agent",
                                       "--limit", "2"])).rstrip(),
        "mermaidExposure": _cli(["graph", str(vuln), "--view", "exposure"]).rstrip(),
        "mermaidAgents": _cli(["graph", str(vuln), "--view", "agents"]).rstrip(),
    }


SAMPLE_REPORT = SITE / "public" / "samples" / "permiscope-report.html"


def sample_report() -> Dict[Path, str]:
    """The HTML report for the vulnerable Express example, served as-is from the site.

    The scan date is the latest release date so the committed file only changes with the engine or the example.
    """
    from permiscope import engine
    from permiscope.report import html

    example = "examples/vulnerable-express-api"
    result = engine.scan(REPO / example)
    result.root = f"./{example}"
    release = re.search(r"^## \S+ — (\d{4}-\d{2}-\d{2})", (REPO / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)
    result.scanned_at = release.group(1) if release else ""
    page = html.render(result, source_url=f"https://github.com/permitio/permiscope/blob/main/{example}/{{path}}#L{{line}}")
    problems = html.check(page, findings=html.card_count(result))
    if problems:
        raise SystemExit(f"the sample report failed its delivery check: {'; '.join(problems)}")
    return {SAMPLE_REPORT: _normalize(page)}


RULE_PAGES = SITE / "src" / "content" / "docs" / "docs" / "reference" / "rules"
AREA_PAGES = {
    "authn": ("authentication", "Authentication rules",
              "JWT verification, sessions and cookies, OAuth and OIDC, credentials, identity headers, and vulnerable auth dependencies."),
    "authz": ("authorization", "Authorization rules",
              "Object- and function-level authorization, tenant isolation, mass assignment, fail-open checks, caching, and enforcement placement."),
    "policy": ("policy", "Policy quality rules",
               "Where the authorization model should be finer-grained: wildcard grants, global admin bypasses, global "
               "roles in multi-tenant data, per-resource roles, hand-coded attribute rules, and role-only record access."),
    "token": ("tokens", "Token rules",
              "Token overload and offboarding: claims baked into tokens, long lifetimes, refresh rotation, revocation, "
              "deactivated users who keep access, whole records in tokens, group overage, and broad provider scopes."),
    "agentic": ("agentic", "Agentic rules",
                "Agent tools: human approval, delegated credentials, code execution, model-supplied IDs, the lethal trifecta, and amplification."),
    "mcp": ("mcp", "MCP rules",
            "MCP servers: transport authentication, token passthrough, audience validation, per-tool authorization, and Origin checks."),
    "lifecycle": ("lifecycle", "Lifecycle rules",
                  "Continuous assurance: negative authorization tests, policy-as-code tests, and authorization audit trails."),
}
KIND_LABELS = {"vulnerability": "Vulnerability", "architectural-risk": "Architectural risk",
               "agentic-risk": "Agentic risk", "hardening": "Hardening"}
GENERATED = "<!-- Generated by site/scripts/export_data.py from the rule registry. Edit the engine, then run `npm run sync`. -->"


def _fm(key: str, value: str) -> str:
    """One YAML frontmatter line; a JSON string is a valid double-quoted YAML scalar."""
    return f"{key}: {json.dumps(value, ensure_ascii=False)}"


def _slug(text: str) -> str:
    """Match github-slugger (used by Astro for heading ids) for ASCII text."""
    text = text.replace("`", "").lower()
    return re.sub(r"[^a-z0-9 _-]", "", text).replace(" ", "-")


def _standard(tag: str) -> str:
    kind, _, value = tag.partition(":")
    if kind == "cwe":
        return f"[CWE-{value}](https://cwe.mitre.org/data/definitions/{value}.html)"
    if kind == "cve":
        return f"[{value}](https://www.cve.org/CVERecord?id={value})"
    if kind == "asvs":
        return f"[ASVS 5.0 {value}](https://owasp.org/www-project-application-security-verification-standard/)"
    if kind == "api":
        return f"[OWASP {value}:2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)"
    if kind == "asi":
        return f"[OWASP Agentic {value}](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)"
    if kind == "llm":
        return f"[OWASP {value}:2025](https://genai.owasp.org/llm-top-10/)"
    if kind == "mcp":
        return f"[MCP spec: {value}](https://modelcontextprotocol.io/specification/latest/basic/authorization)"
    if kind == "rfc":
        num, _, section = value.partition("#")
        anchor = f"#section-{section}" if section else ""
        label = f"RFC {num}" + (f" §{section}" if section else "")
        return f"[{label}](https://www.rfc-editor.org/rfc/rfc{num}{anchor})"
    return f"`{tag}`"


def _sev(severity: str) -> str:
    return f'<span class="ps-sev ps-sev--{severity}">{severity}</span>'


def rule_pages(data: Dict[str, Any]) -> Dict[Path, str]:
    pages: Dict[Path, str] = {}
    by_area: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in data["rules"]:
        by_area[r["area"]].append(r)

    overview = [
        "---",
        _fm("title", "Rule catalog"),
        _fm("description", f"All {data['total']} Permiscope rules by area, severity, and kind."),
        "---",
        "",
        GENERATED,
        "",
        f"The rule catalog has **{data['total']} rules**. Every rule has a permanent id "
        "(`PSC-<AREA>-NNN`), a default severity, a kind, and remediation guidance. "
        "Run `permiscope explain <RULE_ID>` to read the same text in your terminal, or "
        "`permiscope rules --format json` to export the catalog.",
        "",
        "Severity shown here is the default. A finding's severity and confidence can change with context, "
        "for example when enforcement is only partly resolved. See [Findings and confidence](/docs/concepts/findings/).",
        "",
        "| Area | Rules | Covers |",
        "|---|---|---|",
    ]
    for area, (slug, title, blurb) in AREA_PAGES.items():
        overview.append(f"| [{title.replace(' rules', '')}](/docs/reference/rules/{slug}/) | {len(by_area[area])} | {blurb} |")
    for area, (slug, title, _blurb) in AREA_PAGES.items():
        overview += ["", f"## {title}", "", "| Rule | Title | Default severity | Kind |", "|---|---|---|---|"]
        for r in by_area[area]:
            anchor = _slug(f"{r['id']} {r['title']}")
            overview.append(f"| [`{r['id']}`](/docs/reference/rules/{slug}/#{anchor}) | {r['title']} | "
                            f"{_sev(r['severity'])} | {KIND_LABELS.get(r['kind'], r['kind'])} |")
    pages[RULE_PAGES / "index.md"] = "\n".join(overview) + "\n"

    for area, (slug, title, blurb) in AREA_PAGES.items():
        rules_ = by_area[area]
        lines = [
            "---",
            _fm("title", title),
            _fm("description", f"{len(rules_)} Permiscope rules. {blurb}"),
            "---",
            "",
            GENERATED,
            "",
            f"{blurb} {len(rules_)} rules. Back to the [rule catalog](/docs/reference/rules/).",
        ]
        for r in rules_:
            lines += [
                "",
                f"## {r['id']} {r['title']}",
                "",
                f"{_sev(r['severity'])} &nbsp;{KIND_LABELS.get(r['kind'], r['kind'])}",
                "",
                r["summary"],
                "",
                f"**Fix.** {r['remediation']}",
            ]
            if r["standards"]:
                lines += ["", "**Standards.** " + " · ".join(_standard(s) for s in r["standards"])]
            if r["topics"]:
                lines += ["", "**Compliance topics.** " + ", ".join(f"`{t}`" for t in r["topics"])]
        pages[RULE_PAGES / f"{slug}.md"] = "\n".join(lines) + "\n"
    return pages


def changelog_page() -> Dict[Path, str]:
    body = re.sub(r"\A# Changelog\s*\n", "", (REPO / "CHANGELOG.md").read_text(encoding="utf-8")).strip()
    page = "\n".join([
        "---",
        _fm("title", "Changelog"),
        _fm("description", "Release notes for Permiscope by Permit.io."),
        "---",
        "",
        "<!-- Generated from the repository CHANGELOG.md by site/scripts/export_data.py. -->",
        "",
        body,
    ])
    return {SITE / "src" / "content" / "docs" / "docs" / "project" / "changelog.md": page + "\n"}


def _load(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def fixtures() -> List[Dict[str, Any]]:
    """Labelled-fixture results from tests/eval_examples.py (planted bugs and clean twins)."""
    sys.path.insert(0, str(REPO / "tests"))
    import eval_examples  # noqa: E402

    rows: List[Dict[str, Any]] = []
    for expected in sorted((REPO / "examples").glob("*/expected.json")):
        ev = eval_examples.evaluate(expected.parent)
        rows.append({"app": expected.parent.name, "kind": "vulnerable", "expected": ev.tp + ev.fn,
                     "found": ev.tp, "unexpected": ev.fp, "recall": round(ev.recall, 4),
                     "precision": round(ev.precision, 4)})
    for secure in sorted((REPO / "examples").glob("secure-*")):
        if secure.is_dir():
            rows.append({"app": secure.name, "kind": "secure",
                         "unexpected": len(eval_examples.secure_findings(secure))})
    return rows


def _ecosystem_scan(eco: Dict[str, Any]) -> Dict[str, Any]:
    status = eco["status_counts"]
    top_rules = []
    for item in eco["top_rules_above"]:
        rid = item["rule_id"]
        meta = REGISTRY[rid][0]
        area_slug = AREA_PAGES[AREAS[meta.category][0]][0]
        anchor = _slug(f"{meta.id} {meta.title}")
        top_rules.append({
            "ruleId": rid,
            "title": meta.title,
            "href": f"/docs/reference/rules/{area_slug}/#{anchor}",
            "aboveCutoff": item["above_cutoff"],
            "repos": item["repos"],
            "openTotal": item["open_total"],
        })
    return {
        "version": eco["version"],
        "generated": eco["generated"],
        "cutoff": eco["cutoff"],
        "totalRepos": eco["total_repos"],
        "completed": eco["completed"],
        "scanTimeouts": status["scan_timeout"],
        "cloneErrors": status["clone_error"] + status["clone_timeout"],
        "ruleErrors": eco["rule_errors"],
        "files": eco["files_analyzed"],
        "entrypoints": eco["entrypoints"],
        "mcpServers": eco["mcp_servers"],
        "openFindings": eco["open_findings"],
        "aboveCutoff": eco["above_cutoff"],
        "criticalHighAbove": eco["critical_high_above"],
        "reposWithAbove": eco["repos_with_above"],
        "reposWithHiCritAbove": eco["repos_with_hi_crit_above"],
        "slices": [
            {
                "slice": s["slice"],
                "label": s["label"],
                "total": s["total"],
                "completed": s["completed"],
                "files": s["files_analyzed"],
                "entrypoints": s["entrypoints"],
                "mcpServers": s["mcp_servers"],
                "openFindings": s["open_findings"],
                "aboveCutoff": s["above_cutoff"],
                "criticalHighAbove": s["critical_high_above"],
                "reposWithAbove": s["repos_with_above"],
                "reposWithHiCritAbove": s["repos_with_hi_crit_above"],
            }
            for s in eco["slices"]
        ],
        "starTiers": [
            {
                "tier": t["tier"],
                "completed": t["completed"],
                "reposWithHiCritAbove": t["repos_with_hi_crit_above"],
                "criticalHighAbove": t["critical_high_above"],
                "aboveCutoff": t["above_cutoff"],
            }
            for t in eco["star_tiers"]
        ],
        "topRules": top_rules,
    }


def benchmarks() -> Dict[str, Any]:
    reports = REPO / "reports"
    published = []
    for name, (label, kind, source) in TARGETS.items():
        if kind == "real-world":
            continue
        d = _load(reports / f"{name}.json")
        cov = d.get("coverage") or {}
        open_f = [f for f in d.get("findings", []) if f.get("status", "open") == "open"]
        sev: Dict[str, int] = defaultdict(int)
        for f in open_f:
            sev[f.get("severity", "info")] += 1
        published.append({
            "name": label, "kind": kind, "source": source, "report": f"reports/{name}.md",
            "files": cov.get("files_analyzed", 0), "entrypoints": cov.get("entrypoints_total", 0),
            "findings": len(open_f), "critical": sev["critical"], "high": sev["high"],
            "posture": {p["area"]: p["rating"] for p in d.get("posture", [])},
        })
    # Third-party projects are published as anonymized aggregates only; see reports/README.md.
    real = _load(reports / "real-world.json")
    real_world = [
        {"id": t["id"], "files": t["files_analyzed"], "entrypoints": t["entrypoints"], "seconds": t["seconds"]}
        for t in real["targets"]
    ]
    # The site calls these open-source codebases, so this repository's own examples stay out of them.
    totals = {k: real["totals"][k] for k in ("targets", "files", "entrypoints", "findings")}
    goldfish = {**real["goldfish"], "targets": totals["targets"]}
    # The dogfood reports may predate the current version; the fixture results are always current.
    return {"version": real["version"], "totals": totals, "published": published, "realWorld": real_world,
            "goldfish": goldfish, "ecosystemScan": _ecosystem_scan(real["ecosystem_scan"]),
            "fixtures": fixtures(), "calibration": calibration()}


def calibration() -> Dict[str, Any]:
    """Aggregate probability-calibration results; the judged findings behind them stay private."""
    c = _load(REPO / "reports" / "calibration.json")
    r = c["reviews"]

    def rates(m: Dict[str, float]) -> Dict[str, float]:
        return {k: m[k] for k in ("precision", "recall", "f1", "kept_share")}

    return {
        "fitted": c["fitted"], "judged": c["judged_findings"], "repositories": c["repositories"],
        "real": c["real_findings"], "baseRate": c["population_base_rate"], "cutoff": c["cutoff"],
        "auc": c["held_out"]["auc_prior"], "aucWithScreening": c["held_out"]["auc_with_screening"],
        "atCutoff": rates(c["at_cutoff"]), "exampleRecall": c["examples"]["recall_at_cutoff"],
        "exampleFindings": c["examples"]["expected_findings"],
        "secureTwinAboveCutoff": c["examples"]["secure_twin_findings_above_cutoff"],
        "byCategory": c["by_category"],
        "reviews": {"reviewed": r["reviewed_findings"], "real": r["real_findings"], "repositories": r["repositories"],
                    "verdicts": r["verdicts"], "auc": {k: r[f"auc_{k}"] for k in ("engine", "reviewer", "combined")},
                    "atCutoff": {k: rates(r[f"at_cutoff_{k}"]) for k in ("engine", "reviewer", "combined")}},
    }


def build() -> Dict[str, Any]:
    return {
        "rules.json": rules(),
        "cli.json": cli(),
        "stacks.json": stacks(),
        "compliance.json": compliance_data(),
        "samples.json": samples(),
        "benchmarks.json": benchmarks(),
        "meta.json": {"version": __version__, "repo": "https://github.com/permitio/permiscope"},
    }


def render(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


SYNC_PYTHON = (3, 12)


def _python_mismatch() -> str:
    if sys.version_info[:2] == SYNC_PYTHON:
        return ""
    want = "%d.%d" % SYNC_PYTHON
    return (f"this is Python {sys.version_info[0]}.{sys.version_info[1]}, but the committed data is generated with "
            f"Python {want} (src/data/cli.json embeds argparse help, whose layout varies by version). "
            f"Run `python{want} scripts/export_data.py` from site/ instead.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="exit 1 if committed data differs")
    args = ap.parse_args()
    mismatch = _python_mismatch()
    if mismatch and not args.check:
        print(f"warning: {mismatch}", file=sys.stderr)
    stale = []
    data = build()
    files: Dict[Path, str] = {DATA / name: render(obj) for name, obj in data.items()}
    files.update(rule_pages(data["rules.json"]))
    files.update(changelog_page())
    files.update(sample_report())
    for path, text in files.items():
        if args.check:
            if not path.is_file() or path.read_text(encoding="utf-8") != text:
                stale.append(str(path.relative_to(SITE)))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    if stale:
        print(f"site data is stale: {', '.join(stale)}. Run `npm run sync` in site/.", file=sys.stderr)
        if mismatch:
            print(f"note: {mismatch}", file=sys.stderr)
        return 1
    if not args.check:
        print(f"wrote {len(files)} files under {SITE.relative_to(REPO)}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
