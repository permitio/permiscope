"""Properties every scan must have, checked on the example apps rather than on hand-picked snippets."""

import io
import json
import os
import re
import shutil
import unittest
from contextlib import redirect_stderr, redirect_stdout
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

from tests.helpers import ROOT, schema_errors, temp_dir, write_tree

from permiscope import cli, engine
from permiscope.model import CONFIDENCES, SEVERITIES, ScanResult
from permiscope.redact import redact_line
from permiscope.report import render
from permiscope.rules import REGISTRY

EXAMPLES = ROOT / "examples"
APPS = sorted(p for p in EXAMPLES.iterdir() if p.is_dir())
VULNERABLE = [p for p in APPS if p.name.startswith("vulnerable-")]
FORMATS = ("terminal", "md", "json", "sarif", "agent", "html")
SCHEMA = json.loads((ROOT / "plugins" / "permiscope" / "skills" / "permiscope" / "assets" / "scan-result.schema.json").read_text(encoding="utf-8"))
SOURCE_COMMENT = {".py": "# ", ".ts": "// ", ".tsx": "// ", ".js": "// ", ".mjs": "// "}


@lru_cache(maxsize=None)
def scan_json(app: Path) -> str:
    """One scan per app for the read-only checks; tests that mutate a result rescan."""
    return render(engine.scan(app), "json")


def scanned(app: Path) -> ScanResult:
    data = json.loads(scan_json(app))
    data.pop("$schema", None)
    return ScanResult.from_dict(data)


def comparable(result: ScanResult) -> dict:
    data = result.to_dict()
    data.pop("scanned_at")
    data.pop("root")
    return data


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(args))
    return code, out.getvalue(), err.getvalue()


class Subprocesses(unittest.TestCase):
    def test_every_git_call_goes_through_the_hardened_helper(self):
        engine_dir = Path(engine.__file__).parent
        users = [p.name for p in sorted(engine_dir.rglob("*.py"))
                 if re.search(r"subprocess\.(?:run|Popen|call|check_)|os\.(?:system|popen|exec|spawn)", p.read_text(encoding="utf-8"))]
        self.assertEqual(["files.py"], users)
        launches = re.findall(r"subprocess\.(?:run|Popen)\(\s*(\w+)", (engine_dir / "files.py").read_text(encoding="utf-8"))
        self.assertEqual({"git_command"}, set(launches))


class Determinism(unittest.TestCase):
    def test_scanning_twice_gives_the_same_result(self):
        for app in VULNERABLE:
            with self.subTest(app=app.name):
                self.assertEqual(comparable(engine.scan(app)), comparable(engine.scan(app)))

    def test_relative_and_absolute_roots_give_the_same_result(self):
        cwd = os.getcwd()
        try:
            os.chdir(EXAMPLES)
            for app in VULNERABLE:
                with self.subTest(app=app.name):
                    self.assertEqual(comparable(engine.scan(Path(app.name))), comparable(engine.scan(app.resolve())))
        finally:
            os.chdir(cwd)

    def test_finding_paths_are_relative_posix_paths_inside_the_root(self):
        for app in APPS:
            for f in scanned(app).findings:
                with self.subTest(app=app.name, path=f.location.path):
                    self.assertFalse(f.location.path.startswith("/") or "\\" in f.location.path or ".." in f.location.path.split("/"))
                    self.assertTrue((app / f.location.path).is_file())


class Fingerprints(unittest.TestCase):
    def test_fingerprints_are_unique_within_a_scan(self):
        for app in APPS:
            with self.subTest(app=app.name):
                fps = [f.fingerprint for f in scanned(app).findings]
                self.assertEqual(len(fps), len(set(fps)))
                self.assertTrue(all(re.fullmatch(r"[0-9a-f]{16}", fp) for fp in fps))

    def test_fingerprints_survive_a_line_added_above_every_finding(self):
        """Baselines and suppressions key on fingerprints, so editing above a finding must not resurface it."""
        for app in VULNERABLE:
            with self.subTest(app=app.name):
                copy = temp_dir("psc-shift-") / app.name
                shutil.copytree(app, copy, ignore=shutil.ignore_patterns("node_modules"))
                shifted_files = set()
                for path in copy.rglob("*"):
                    prefix = SOURCE_COMMENT.get(path.suffix)
                    if prefix and path.is_file():
                        path.write_text(f"{prefix}Copyright Acme Inc.\n" + path.read_text(encoding="utf-8"), encoding="utf-8")
                        shifted_files.add(path.relative_to(copy).as_posix())
                before = {f.fingerprint: f for f in scanned(app).findings}
                after = {f.fingerprint: f for f in engine.scan(copy).findings}
                self.assertEqual(sorted(before), sorted(after))
                for fp, f in before.items():
                    moved = 1 if f.location.path in shifted_files else 0
                    self.assertEqual(f.location.line + moved, after[fp].location.line, f"{f.rule_id} {f.location.path}")


    def test_adding_a_route_file_that_sorts_first_keeps_project_level_fingerprints(self):
        """Project-level findings point at a representative line; the line may move, the finding is the same."""
        project = {"PSC-LIFE-001", "PSC-LIFE-003", "PSC-AUTHN-017", "PSC-AUTHZ-007", "PSC-TOKEN-005",
                   "PSC-POLICY-006", "PSC-POLICY-007"}
        seen = set()
        for app, name, route in (
            ("vulnerable-express-api", "src/routes/aaa.ts",
             "import { Router } from 'express';\nimport { requireAuth, requireRole } from '../middleware/auth';\n"
             "export const aaa = Router();\n"
             "aaa.post('/aaa/login', (req, res) => { if (req.user.role === 'admin') res.end(); });\n"
             "aaa.post('/aaa', requireAuth, async (req, res) => { await prisma.note.create({ data: { t: 1 } }); });\n"),
            ("vulnerable-flask", "aaa.py",
             "from flask import Blueprint\nfrom flask_login import current_user, login_required\n"
             "bp = Blueprint('aaa', __name__)\n@bp.post('/aaa/login')\n@login_required\ndef aaa_login():\n"
             "    if current_user.role == 'admin':\n        return 'x'\n"),
        ):
            copy = temp_dir("psc-anchor-") / app
            shutil.copytree(EXAMPLES / app, copy, ignore=shutil.ignore_patterns("node_modules"))
            before = {f.rule_id: f.fingerprint for f in engine.scan(copy).findings if f.rule_id in project}
            write_tree(copy, {name: route})
            after = {f.rule_id: f.fingerprint for f in engine.scan(copy).findings if f.rule_id in project}
            with self.subTest(app=app):
                self.assertEqual(before, {k: v for k, v in after.items() if k in before})
            seen |= set(before)
        self.assertGreaterEqual(len(seen), 4, seen)


class FindingShape(unittest.TestCase):
    def test_findings_carry_their_rule_metadata(self):
        for app in APPS:
            for f in scanned(app).findings:
                with self.subTest(app=app.name, rule=f.rule_id, path=f.location.path, line=f.location.line):
                    self.assertIn(f.rule_id, REGISTRY)
                    meta = REGISTRY[f.rule_id][0]
                    self.assertEqual((meta.title, meta.category, meta.kind), (f.title, f.category, f.kind))
                    self.assertEqual(meta.remediation, f.remediation)
                    self.assertEqual(list(meta.tests), f.tests)
                    # A finding may cite only the references that apply to it (AUTHN-020 lists the CVEs for the installed version).
                    self.assertLessEqual(set(f.standards), set(meta.standards))
                    self.assertIn(f.severity, SEVERITIES)
                    self.assertIn(f.confidence, CONFIDENCES)
                    self.assertIn(f.status, ("open", "suppressed", "baseline"))
                    self.assertTrue(f.message.strip())

    def test_locations_point_at_real_lines_and_snippets_match_them(self):
        for app in APPS:
            for f in scanned(app).findings:
                with self.subTest(app=app.name, rule=f.rule_id, path=f.location.path, line=f.location.line):
                    lines = (app / f.location.path).read_text(encoding="utf-8").splitlines()
                    self.assertGreaterEqual(f.location.line, 1)
                    self.assertLessEqual(f.location.line, max(1, len(lines)))
                    if f.location.end_line is not None:
                        self.assertGreaterEqual(f.location.end_line, f.location.line)
                    if lines:
                        self.assertEqual(redact_line(lines[f.location.line - 1].strip())[:240], f.location.snippet)

    def test_findings_name_entrypoints_that_exist(self):
        for app in APPS:
            result = scanned(app)
            ids = {e.id for e in result.entrypoints}
            for f in result.findings:
                if f.entrypoint:
                    with self.subTest(app=app.name, rule=f.rule_id, entrypoint=f.entrypoint):
                        self.assertIn(f.entrypoint, ids)

    def test_coverage_counts_match_the_entrypoints(self):
        for app in APPS:
            with self.subTest(app=app.name):
                result = scanned(app)
                self.assertEqual(len(result.entrypoints), result.coverage.entrypoints_total)
                self.assertEqual(sum(e.authn == "unknown" for e in result.entrypoints), result.coverage.authn_unknown)
                self.assertEqual(sum(e.authz == "unknown" for e in result.entrypoints), result.coverage.authz_unknown)
                self.assertEqual([], result.coverage.rule_errors)


class Reports(unittest.TestCase):
    def test_every_format_renders_every_example(self):
        for app in APPS:
            result = scanned(app)
            for fmt in FORMATS:
                with self.subTest(app=app.name, fmt=fmt):
                    out = render(result, fmt)
                    self.assertTrue(out.strip())
                    if fmt in ("json", "sarif"):
                        json.loads(out)

    def test_sarif_results_use_declared_rules_and_real_locations(self):
        for app in VULNERABLE:
            with self.subTest(app=app.name):
                result = scanned(app)
                run = json.loads(render(result, "sarif"))["runs"][0]
                declared = {r["id"] for r in run["tool"]["driver"]["rules"]}
                self.assertEqual(set(REGISTRY), declared)
                self.assertEqual(len(result.findings), len(run["results"]))
                for item in run["results"]:
                    self.assertIn(item["ruleId"], declared)
                    loc = item["locations"][0]["physicalLocation"]
                    self.assertTrue((app / unquote(loc["artifactLocation"]["uri"])).is_file())
                    self.assertGreaterEqual(loc["region"]["startLine"], 1)
                    self.assertTrue(item["partialFingerprints"]["permiscope/v1"])

    def test_json_output_conforms_to_the_published_schema(self):
        for app in APPS:
            with self.subTest(app=app.name):
                self.assertEqual([], schema_errors(json.loads(scan_json(app)), SCHEMA))

    def test_committed_reports_conform_to_the_published_schema(self):
        for path in sorted((ROOT / "reports").glob("*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            if "findings" not in data or "coverage" not in data:
                continue
            with self.subTest(report=path.name):
                self.assertEqual([], schema_errors(data, SCHEMA))

    def test_json_survives_a_round_trip_through_report(self):
        for app in VULNERABLE:
            with self.subTest(app=app.name):
                saved = temp_dir("psc-rt-") / "scan.json"
                saved.write_text(scan_json(app), encoding="utf-8")
                code, out, err = run_cli("report", str(saved), "--format", "json")
                self.assertEqual(0, code, err)
                self.assertEqual(json.loads(scan_json(app)), json.loads(out))

    def test_rendered_reports_match_from_a_saved_scan(self):
        app = EXAMPLES / "vulnerable-flask"
        saved = temp_dir("psc-rt-") / "scan.json"
        saved.write_text(scan_json(app), encoding="utf-8")
        for fmt in ("md", "sarif", "agent", "html"):
            with self.subTest(fmt=fmt):
                _, out, _ = run_cli("report", str(saved), "--format", fmt)
                self.assertEqual(render(scanned(app), fmt), out)


SECRETS = {
    "stripe": "sk_live_" + "51HxQ2bLkdIwHu7ixInvariant00",
    "aws": "AKIA" + "IOSFODNN7INVRNT0",
    "github": "ghp_" + "invariant0123456789abcdefghijklmnopqr",
    "openai": "sk-proj-" + "InvariantTestabcdefghijklmnopq",
    "signing": "positional-jwt-signing-key-in-source",
    "fallback": "fallback-session-secret-in-source",
    "django": "django-secret-key-committed-to-git",
    "url": "Pa55w0rdInDatabaseUrl",
    "hmac": "webhook-hmac-key-in-source",
}
LEAKY_APP = {
    "package.json": '{"dependencies":{"express":"4.18.2","jsonwebtoken":"9.0.2","stripe":"16.0.0"}}',
    "src/app.js": (
        "const express = require('express');\n"
        "const jwt = require('jsonwebtoken');\n"
        "const crypto = require('crypto');\n"
        f"const stripe = require('stripe')('{SECRETS['stripe']}');\n"
        f"const AWS_ACCESS_KEY_ID = '{SECRETS['aws']}';\n"
        f"const SESSION_SECRET = process.env.SESSION_SECRET || '{SECRETS['fallback']}';\n"
        f"const db = connect('postgres://app:{SECRETS['url']}@db.internal:5432/app');\n"
        "const app = express();\n"
        "app.get('/invoices/:id', async (req, res) => {\n"
        f"  const user = jwt.verify(req.headers.authorization, '{SECRETS['signing']}');\n"
        f"  const inv = await prisma.invoice.findUnique({{ where: {{ id: req.params.id }}, token: '{SECRETS['github']}' }});\n"
        "  res.json(inv);\n"
        "});\n"
        "app.post('/webhooks/billing', (req, res) => {\n"
        f"  const sig = crypto.createHmac('sha256', '{SECRETS['hmac']}').update(req.body).digest('hex');\n"
        "  res.sendStatus(204);\n"
        "});\n"
        "app.delete('/admin/users/:id', async (req, res) => {\n"
        f"  await prisma.user.delete({{ where: {{ id: req.params.id }}, apiKey: '{SECRETS['openai']}' }});\n"
        "  res.sendStatus(204);\n"
        "});\n"
    ),
    "settings.py": f"import os\nSECRET_KEY = os.environ.get('SECRET_KEY', '{SECRETS['django']}')\n",
}


class NoSecretLeaks(unittest.TestCase):
    """Constraint 3 in AGENTS.md: nothing Permiscope prints or writes contains a secret from the scanned code."""

    @classmethod
    def setUpClass(cls):
        cls.root = write_tree(temp_dir("psc-leak-"), LEAKY_APP)

    def assert_clean(self, name, text):
        leaked = sorted(k for k, v in SECRETS.items() if v in text)
        self.assertEqual([], leaked, f"{name} printed secrets")

    def test_the_fixture_produces_findings(self):
        code, out, _ = run_cli("scan", str(self.root), "--format", "json")
        self.assertGreaterEqual(len(json.loads(out)["findings"]), 5)

    def test_scan_reports(self):
        for fmt in FORMATS:
            for extra in ((), ("-v",), ("--goldfish",)):
                with self.subTest(fmt=fmt, flags=extra):
                    code, out, err = run_cli("scan", str(self.root), "--format", fmt, *extra)
                    self.assert_clean(f"scan --format {fmt}", out + err)

    def test_discover_and_graph(self):
        for args in (("discover",), ("discover", "--format", "json"), ("graph",), ("graph", "--format", "json"),
                     ("graph", "--view", "agents"), ("graph", "--view", "exposure")):
            with self.subTest(args=args):
                code, out, err = run_cli(args[0], str(self.root), *args[1:])
                self.assertEqual(0, code, err)
                self.assert_clean(" ".join(args), out + err)

    def test_goldfish_reports_and_briefs(self):
        for fmt in ("md", "json"):
            with self.subTest(fmt=fmt):
                _, out, err = run_cli("goldfish", str(self.root), "--format", fmt)
                self.assert_clean(f"goldfish --format {fmt}", out + err)
        briefs = temp_dir("psc-briefs-")
        code, out, err = run_cli("goldfish", str(self.root), "--briefs-dir", str(briefs))
        self.assertEqual(0, code, err)
        written = [p for p in briefs.rglob("*") if p.is_file()]
        self.assertTrue(written)
        for path in written:
            with self.subTest(brief=path.name):
                self.assert_clean(path.name, path.read_text(encoding="utf-8"))

    def test_baseline_file(self):
        out = temp_dir("psc-leak-") / "baseline.json"
        run_cli("baseline", str(self.root), "-o", str(out), "-q")
        self.assert_clean("baseline", out.read_text(encoding="utf-8"))

    def test_html_report_file_with_review_notes(self):
        _, out, _ = run_cli("scan", str(self.root), "--format", "json")
        findings = json.loads(out)["findings"]
        quoted = [line.strip() for text in LEAKY_APP.values() for line in text.splitlines()
                  if any(s in line for s in SECRETS.values())]
        self.assertLessEqual(len(quoted), len(findings))
        tmp = temp_dir("psc-leak-")
        verdicts = tmp / "verdicts.json"
        verdicts.write_text(json.dumps({"verdicts": [
            {"fingerprint": f["fingerprint"], "verdict": "confirmed", "note": f"Reached from `{line}`."}
            for f, line in zip(findings, quoted)]}), encoding="utf-8")
        report = tmp / "report.html"
        code, out, err = run_cli("scan", str(self.root), "--format", "html", "-o", str(report),
                                 "--verdicts", str(verdicts), "--source-url", "https://git.example/blob/c/{path}#L{line}")
        self.assertEqual(0, code, err)
        self.assert_clean("scan --format html -o", report.read_text(encoding="utf-8") + out + err)


if __name__ == "__main__":
    unittest.main()
