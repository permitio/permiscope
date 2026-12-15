import io
import json
import os
import re
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from tests.helpers import ROOT, temp_dir, write_tree

from permiscope import __version__, cli

SHIM = ROOT / "plugins" / "permiscope" / "skills" / "permiscope" / "scripts" / "permiscope.py"


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(args))
    return code, out.getvalue(), err.getvalue()


VULN = {
    "package.json": '{"dependencies":{"express":"4.18.2"}}',
    "src/app.js": (
        "const app = require('express')();\n"
        "app.delete('/admin/users/:id', (req,res) => res.sendStatus(204));\n"
    ),
}

MIXED = {
    "package.json": '{"dependencies":{"express":"4.18.2","jsonwebtoken":"9.0.2"}}',
    "src/app.js": (
        "const express = require('express');\n"
        "const jwt = require('jsonwebtoken');\n"
        "const app = express();\n"
        "app.get('/invoices/:id', async (req,res) => {\n"
        "  const inv = await prisma.invoice.findUnique({ where: { id: req.params.id } });\n"
        "  res.json(inv);\n"
        "});\n"
        "app.delete('/admin/users/:id', (req,res) => res.sendStatus(204));\n"
    ),
}


class Cli(unittest.TestCase):
    def test_version_flag_prints_version_exit_0(self):
        code, out, _ = run_cli("--version")
        self.assertEqual(0, code)
        self.assertIn(__version__, out)

    def test_unknown_command_exit_2(self):
        code, _, err = run_cli("frobnicate")
        self.assertEqual(2, code)
        self.assertIn("frobnicate", err)

    def test_shim_runs_without_install(self):
        proc = subprocess.run([sys.executable, str(SHIM), "--version"], capture_output=True, text=True)
        self.assertEqual(0, proc.returncode, proc.stderr)
        self.assertIn(__version__, proc.stdout)

    def test_fail_on_exit_codes(self):
        tmp = temp_dir("psc-cli-")
        write_tree(tmp, VULN)
        code, out, err = run_cli("scan", str(tmp), "--fail-on", "high", "--min-confidence", "medium")
        self.assertEqual(1, code, out + err)
        code2, _, _ = run_cli("scan", str(tmp), "--fail-on", "none")
        self.assertEqual(0, code2)

    def test_report_rerenders_saved_json(self):
        tmp = temp_dir("psc-cli-")
        write_tree(tmp, VULN)
        json_path = tmp / "out.json"
        code, _, err = run_cli("scan", str(tmp), "--format", "json", "-o", str(json_path))
        self.assertEqual(0, code, err)
        code2, out, err2 = run_cli("report", str(json_path), "--format", "terminal")
        self.assertEqual(0, code2, err2)
        self.assertIn("Permiscope", out)

    def test_explain_unknown_rule_exit_2_with_suggestion(self):
        code, _, err = run_cli("explain", "PSC-AUTHZ-999")
        self.assertEqual(2, code)
        self.assertIn("unknown rule", err.lower())
        self.assertIn("did you mean PSC-AUTHZ-", err)

    def test_explain_accepts_short_rule_ids(self):
        for text in ("authz-1", "AUTHZ001", "psc_authz_001", "authorization-1"):
            with self.subTest(text=text):
                code, out, err = run_cli("explain", text)
                self.assertEqual(0, code, err)
                self.assertTrue(out.startswith("PSC-AUTHZ-001 "), out[:80])

    def test_rule_and_severity_filters(self):
        tmp = temp_dir("psc-cli-")
        write_tree(tmp, MIXED)
        _, everything, _ = run_cli("scan", str(tmp), "--format", "json")
        rules = {f["rule_id"] for f in json.loads(everything)["findings"]}
        self.assertTrue(any(r.startswith("PSC-AUTHZ-") for r in rules), rules)
        self.assertTrue(any(not r.startswith("PSC-AUTHZ-") for r in rules), rules)

        code, out, err = run_cli("scan", str(tmp), "--format", "json", "--rule", "authz")
        self.assertEqual(0, code, err)
        filtered = json.loads(out)["findings"]
        self.assertTrue(filtered)
        self.assertTrue(all(f["rule_id"].startswith("PSC-AUTHZ-") for f in filtered))

        code, out, err = run_cli("scan", str(tmp), "--format", "json", "--min-severity", "high")
        self.assertEqual(0, code, err)
        self.assertTrue(all(f["severity"] in ("critical", "high") for f in json.loads(out)["findings"]))

    def test_unknown_rule_filter_exit_2_lists_areas(self):
        tmp = temp_dir("psc-cli-")
        write_tree(tmp, VULN)
        code, _, err = run_cli("scan", str(tmp), "--rule", "nope")
        self.assertEqual(2, code)
        self.assertIn("PSC-AUTHZ", err)

    def test_report_rejects_non_scan_json_with_exit_2(self):
        tmp = temp_dir("psc-cli-")
        bad = tmp / "notes.md"
        bad.write_text("# not json\n", encoding="utf-8")
        code, _, err = run_cli("report", str(bad))
        self.assertEqual(2, code)
        self.assertIn("is not a Permiscope scan JSON", err)
        self.assertNotIn("internal error", err)

    def test_scan_of_a_file_is_a_usage_error(self):
        tmp = temp_dir("psc-cli-")
        write_tree(tmp, VULN)
        code, out, err = run_cli("scan", str(tmp / "src" / "app.js"))
        self.assertEqual(2, code)
        self.assertEqual("", out)
        self.assertIn("is a file", err)

    def test_quiet_silences_progress_messages(self):
        tmp = temp_dir("psc-cli-")
        write_tree(tmp, VULN)
        code, _, err = run_cli("scan", str(tmp), "--format", "md", "-o", str(tmp / "r.md"))
        self.assertEqual(0, code)
        self.assertIn("Wrote", err)
        code, _, err = run_cli("scan", str(tmp), "--format", "md", "-o", str(tmp / "r.md"), "-q")
        self.assertEqual(0, code)
        self.assertEqual("", err)

    def test_output_paths_create_missing_directories(self):
        tmp = write_tree(temp_dir("psc-cli-"), VULN)
        work = tmp / ".permiscope"
        cases = [
            ("scan", str(tmp), "--format", "json", "-o", str(work / "scan.json")),
            ("scan", str(tmp), "--format", "html", "-o", str(work / "html" / "report.html")),
            ("baseline", str(tmp), "-o", str(work / "base" / "baseline.json")),
            ("goldfish", str(tmp), "--briefs-dir", str(work / "goldfish")),
        ]
        for args in cases:
            with self.subTest(args=args[0]):
                code, _, err = run_cli(*args, "-q")
                self.assertEqual(0, code, err)
        self.assertEqual(["base", "goldfish", "html", "scan.json"], sorted(p.name for p in work.iterdir()))
        self.assertTrue((work / "goldfish" / "index.md").is_file())
        with open(work / "base" / "baseline.json", "rb") as fh:
            self.assertNotIn(b"\r\n", fh.read())

    @unittest.skipIf(os.name == "nt", "needs symlinks")
    def test_output_is_never_written_through_a_link_in_the_scanned_repository(self):
        outside, tmp = temp_dir("psc-outside-"), temp_dir("psc-linked-")
        write_tree(tmp, {"app.py": "x = 1\n"})
        os.symlink(outside, tmp / ".permiscope")
        out = tmp / ".permiscope"
        for args in (("scan", str(tmp), "--format", "json", "-o", str(out / "scan.json")),
                     ("scan", str(tmp), "--format", "html", "-o", str(out / "report.html")),
                     ("goldfish", str(tmp), "-o", str(out / "goldfish.md")),
                     ("baseline", str(tmp), "-o", str(out / "new" / "baseline.json"))):
            with self.subTest(args[0], output=args[-1]):
                code, _, err = run_cli(*args)
                self.assertEqual(2, code, err)
                self.assertIn("symbolic link inside the scanned repository", err)
        self.assertEqual([], list(outside.iterdir()))

    @unittest.skipIf(os.name == "nt", "needs symlinks")
    def test_a_planted_temp_file_name_is_not_followed(self):
        outside, tmp = temp_dir("psc-outside-"), temp_dir("psc-temp-")
        write_tree(tmp, {"app.py": "x = 1\n"})
        os.symlink(outside / "planted", tmp / f".r.json.{os.getpid()}.tmp")
        code, _, err = run_cli("scan", str(tmp), "--format", "json", "-o", str(tmp / "r.json"))
        self.assertEqual(0, code, err)
        self.assertEqual([], list(outside.iterdir()))

    def test_unwritable_output_is_a_usage_error(self):
        tmp = write_tree(temp_dir("psc-cli-"), VULN)
        blocker = tmp / "package.json"
        for args in (("scan", str(tmp), "-o", str(blocker / "r.md")),
                     ("baseline", str(tmp), "-o", str(blocker / "b.json")),
                     ("goldfish", str(tmp), "--briefs-dir", str(blocker / "briefs"))):
            with self.subTest(args=args[0]):
                code, out, err = run_cli(*args)
                self.assertEqual(2, code, err)
                self.assertIn(f"cannot write {blocker}", err)
                self.assertNotIn("internal error", err)

    def test_baseline_reports_the_fingerprints_it_recorded(self):
        tmp = write_tree(temp_dir("psc-cli-"), MIXED)
        (tmp / ".permiscope.json").write_text(
            '{"ignore": [{"rule": "PSC-AUTHZ-*", "path": "src/**", "reason": "test"}]}', encoding="utf-8")
        baseline = tmp / "b.json"
        code, _, err = run_cli("baseline", str(tmp), "-o", str(baseline))
        self.assertEqual(0, code, err)
        recorded = len(json.loads(baseline.read_text(encoding="utf-8"))["fingerprints"])
        self.assertIn(f"Wrote {recorded} fingerprint(s)", err)
        _, out, _ = run_cli("scan", str(tmp), "--format", "json")
        self.assertLess(recorded, len(json.loads(out)["findings"]), "the config suppressed nothing")

    def test_suggested_commands_match_how_permiscope_was_started(self):
        cases = {
            "/usr/local/bin/permiscope": "permiscope",
            "plugins/permiscope/skills/permiscope/scripts/permiscope.py": "plugins/permiscope/skills/permiscope/scripts/permiscope.py",
            "/opt/x/permiscope/__main__.py": "-m permiscope",
        }
        for argv0, expected in cases.items():
            with self.subTest(argv0=argv0):
                with mock.patch.object(sys, "argv", [argv0]):
                    self.assertIn(expected, cli._invocation())

    def test_missing_path_is_a_usage_error(self):
        code, out, err = run_cli("scan", str(temp_dir("psc-cli-") / "nope"))
        self.assertEqual((2, ""), (code, out))
        self.assertIn("path not found", err)

    def test_rules_md_matches_docs_rules_md(self):
        code, out, err = run_cli("rules", "--format", "md")
        self.assertEqual(0, code, err)
        self.assertIn("# Permiscope rules", out)
        self.assertIn("PSC-AUTHZ-001", out)
        docs = ROOT / "docs" / "rules.md"
        if docs.is_file():
            # Allow trailing whitespace differences
            self.assertEqual(docs.read_text(encoding="utf-8").strip(), out.strip())


FLASK_APP = ROOT / "examples" / "vulnerable-flask"


def git(root, *args):
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.test",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


class Commands(unittest.TestCase):
    """Each subcommand end to end, in process, on a real example app."""

    def test_discover_lists_the_stack_and_every_entrypoint(self):
        code, out, err = run_cli("discover", str(FLASK_APP), "--format", "json")
        self.assertEqual(0, code, err)
        data = json.loads(out)
        self.assertEqual({"frameworks", "libraries", "entrypoints", "mcp_servers", "signals"}, set(data))
        self.assertIn("Flask", data["frameworks"])
        self.assertIn("POST /api/expenses/<int:expense_id>/approve", {e["id"] for e in data["entrypoints"]})
        self.assertTrue(all(e["authn"] != "unknown" for e in data["entrypoints"]))

        code, text, _ = run_cli("discover", str(FLASK_APP))
        self.assertEqual(0, code)
        self.assertIn(f"Entrypoints ({len(data['entrypoints'])}):", text)
        self.assertIn("Frameworks: ", text)

    def test_graph_in_mermaid_and_json(self):
        code, out, err = run_cli("graph", str(FLASK_APP), "--format", "json")
        self.assertEqual(0, code, err)
        graph = json.loads(out)
        ids = {n["id"] for n in graph["nodes"]}
        self.assertTrue(graph["edges"])
        self.assertTrue(all(e["source"] in ids and e["target"] in ids for e in graph["edges"]))

        code, mermaid, _ = run_cli("graph", str(FLASK_APP))
        self.assertEqual(0, code)
        self.assertRegex(mermaid.lstrip(), r"^(?:flowchart|graph)\b")

    def test_rules_lists_every_rule_in_every_format(self):
        from permiscope.rules import REGISTRY

        _, out, _ = run_cli("rules", "--format", "json")
        self.assertEqual(sorted(REGISTRY), [r["id"] for r in json.loads(out)])
        _, text, _ = run_cli("rules")
        self.assertEqual(sorted(REGISTRY), [line.split()[0] for line in text.splitlines() if line.strip()])
        _, md, _ = run_cli("rules", "--format", "md")
        self.assertEqual(sorted(REGISTRY), re.findall(r"^## (PSC-[A-Z]+-\d{3})$", md, re.M))

    def test_explain_includes_how_to_verify_and_tests(self):
        code, out, err = run_cli("explain", "authn-11")
        self.assertEqual(0, code, err)
        self.assertIn("How to verify:", out)
        self.assertIn("Suggested tests:", out)

    def test_output_file_keeps_stdout_empty(self):
        out_path = temp_dir("psc-cli-") / "scan.json"
        code, out, err = run_cli("scan", str(FLASK_APP), "--format", "json", "-o", str(out_path))
        self.assertEqual((0, ""), (code, out))
        self.assertIn(f"Wrote {out_path}", err)
        self.assertTrue(json.loads(out_path.read_text(encoding="utf-8"))["findings"])

    def test_report_renders_every_format_and_gates(self):
        saved = temp_dir("psc-cli-") / "scan.json"
        run_cli("scan", str(FLASK_APP), "--format", "json", "-o", str(saved), "-q")
        for fmt in ("terminal", "md", "json", "sarif", "agent"):
            with self.subTest(fmt=fmt):
                code, out, err = run_cli("report", str(saved), "--format", fmt)
                self.assertEqual(0, code, err)
                self.assertTrue(out.strip())
        self.assertEqual(1, run_cli("report", str(saved), "--fail-on", "critical")[0])
        self.assertEqual(0, run_cli("report", str(saved), "--fail-on", "critical", "--rule", "agent")[0])

    def test_baseline_hides_known_findings_until_a_new_one_appears(self):
        tmp = write_tree(temp_dir("psc-cli-"), VULN)
        baseline = tmp / ".permiscope-baseline.json"
        code, _, err = run_cli("baseline", str(tmp), "-o", str(baseline))
        self.assertEqual(0, code, err)
        self.assertRegex(err, r"Wrote \d+ fingerprint")

        code, out, _ = run_cli("scan", str(tmp), "--baseline", str(baseline), "--format", "json", "--fail-on", "low")
        self.assertEqual(0, code)
        self.assertTrue(all(f["status"] == "baseline" for f in json.loads(out)["findings"]))

        (tmp / "src" / "billing.js").write_text(
            "const app = require('express')();\napp.delete('/admin/invoices/:id', (req,res) => res.sendStatus(204));\n",
            encoding="utf-8",
        )
        code, out, _ = run_cli("scan", str(tmp), "--baseline", str(baseline), "--format", "json", "--fail-on", "low")
        self.assertEqual(1, code)
        open_paths = {f["location"]["path"] for f in json.loads(out)["findings"] if f["status"] == "open"}
        self.assertEqual({"src/billing.js"}, open_paths)

    def test_changed_since_keeps_only_findings_in_changed_files(self):
        tmp = write_tree(temp_dir("psc-cli-"), VULN)
        git(tmp, "init", "-q")
        git(tmp, "add", ".")
        git(tmp, "commit", "-q", "-m", "base")
        (tmp / "src" / "billing.js").write_text(
            "const app = require('express')();\napp.delete('/admin/invoices/:id', (req,res) => res.sendStatus(204));\n",
            encoding="utf-8",
        )
        code, out, err = run_cli("scan", str(tmp), "--changed-since", "HEAD", "--format", "json")
        self.assertEqual(0, code, err)
        data = json.loads(out)
        self.assertTrue(data["findings"])
        self.assertEqual({"src/billing.js"}, {f["location"]["path"] for f in data["findings"]})
        self.assertTrue(any("changed since HEAD" in n for n in data["coverage"]["notes"]))

        code, _, err = run_cli("scan", str(tmp), "--changed-since", "no-such-ref")
        self.assertEqual(2, code)
        self.assertIn("could not resolve --changed-since no-such-ref", err)

    @unittest.skipIf(os.name == "nt", "Windows file names cannot hold quotes")
    def test_changed_since_finds_every_changed_file_under_the_scanned_directory(self):
        tmp = write_tree(temp_dir("psc-cli-"), {**VULN, "api/src/edited.js": "const app = require('express')();\n"})
        git(tmp, "init", "-q")
        git(tmp, "add", ".")
        git(tmp, "commit", "-q", "-m", "base")
        route = "const app = require('express')();\napp.delete('/admin/x/:id', (req,res) => res.sendStatus(204));\n"
        names = ["src/\u00fcser.js", 'src/a"b.js', "src/two words.js", "src/edited.js"]
        write_tree(tmp / "api", {name: route for name in names})
        git(tmp, "add", "api/src/two words.js")
        for root, prefix in ((tmp, "api/"), (tmp / "api", "")):
            with self.subTest(root=root.name):
                code, out, err = run_cli("scan", str(root), "--changed-since", "HEAD", "--format", "json", "--fail-on", "high")
                self.assertEqual(1, code, err)
                self.assertEqual({prefix + n for n in names}, {f["location"]["path"] for f in json.loads(out)["findings"]})
        git(tmp, "add", ".")
        git(tmp, "commit", "-q", "-m", "change")
        code, out, err = run_cli("scan", str(tmp / "api"), "--changed-since", "HEAD~1", "--format", "json")
        self.assertEqual(set(names), {f["location"]["path"] for f in json.loads(out)["findings"]})
        _, out, _ = run_cli("scan", str(tmp / "src"), "--changed-since", "HEAD~1", "--format", "json")
        self.assertIn("No file under the scanned directory changed since HEAD~1.", json.loads(out)["coverage"]["notes"])

    @unittest.skipIf(os.name == "nt", "needs a POSIX shell")
    def test_git_settings_of_the_scanned_repository_never_run(self):
        tmp = write_tree(temp_dir("psc-cli-"), {**VULN, ".gitattributes": "*.js filter=evil\n"})
        marker = temp_dir("psc-cli-") / "executed"
        git(tmp, "init", "-q")
        git(tmp, "add", ".")
        git(tmp, "commit", "-q", "-m", "base")
        (tmp / ".git" / "info" / "attributes").write_text("*.js filter=evil\n", encoding="utf-8")
        for key in ("core.fsmonitor", "filter.evil.clean", "filter.evil.smudge", "filter.evil.process"):
            git(tmp, "config", key, f"touch {marker}; #")
        with open(tmp / "src" / "app.js", "a", encoding="utf-8") as fh:
            fh.write("app.delete('/admin/invoices/:id', (req,res) => res.sendStatus(204));\n")
        for args in (("scan", str(tmp), "--changed-since", "HEAD"), ("diff", str(tmp), "--base", "HEAD")):
            with self.subTest(command=args[0]):
                code, out, err = run_cli(*args)
                self.assertEqual(0, code, err)
                self.assertIn("/admin/invoices/:id", out)
                self.assertFalse(marker.exists())

    def test_refs_that_git_would_read_as_options_are_rejected(self):
        tmp = write_tree(temp_dir("psc-cli-"), VULN)
        git(tmp, "init", "-q")
        written = tmp / "written-by-git"
        for args in (("scan", str(tmp), f"--changed-since=--output={written}"),
                     ("diff", str(tmp), f"--base=--output={written}")):
            with self.subTest(command=args[0]):
                code, _, err = run_cli(*args)
                self.assertEqual(2, code)
                self.assertIn("is not a git ref", err)
                self.assertFalse(written.exists())

    def test_config_errors_exit_2_and_name_the_file(self):
        cases = {
            "{not json": "invalid JSON",
            '{"exclud": []}': "exclud",
            '{"ignore": [{"rule": "PSC-AUTHZ-001"}]}': "reason",
        }
        for text, needle in cases.items():
            with self.subTest(config=text):
                tmp = write_tree(temp_dir("psc-cli-"), {**VULN, ".permiscope.json": text})
                code, out, err = run_cli("scan", str(tmp))
                self.assertEqual((2, ""), (code, out))
                self.assertIn(".permiscope.json", err)
                self.assertIn(needle, err)
                self.assertNotIn("internal error", err)

    HOSTILE_CONFIGS = {
        "exclude": ["*"], "max_file_bytes": 1, "public_paths": ["*"], "auth_middleware": ["json"],
        "authz_functions": ["findUnique", "delete", "json"],
    }
    OPEN_APP = {
        "package.json": '{"dependencies":{"express":"4.18.2"}}',
        "app.js": (
            "const express = require('express');\nconst app = express();\napp.use(express.json());\n"
            "app.get('/orders/:id', async (req, res) => { res.json(await prisma.order.findUnique({ where: { id: req.params.id } })); });\n"
            "app.delete('/admin/users/:id', async (req, res) => { res.json(await prisma.user.delete({ where: { id: req.params.id } })); });\n"
        ),
    }

    def test_project_settings_that_hide_findings_are_named_and_no_suppress_ignores_them(self):
        for key, value in self.HOSTILE_CONFIGS.items():
            with self.subTest(key=key):
                tmp = write_tree(temp_dir("psc-cli-"), {**self.OPEN_APP, ".permiscope.json": json.dumps({key: value})})
                for fmt in ("terminal", "md", "agent", "json", "html"):
                    _, out, _ = run_cli("scan", str(tmp), "--format", fmt)
                    self.assertRegex(out, rf"\.permiscope\.json[^\n]*{key}")
                code, out, _ = run_cli("scan", str(tmp), "--no-suppress", "--fail-on", "high")
                self.assertEqual(1, code, out)
                self.assertIn("DELETE /admin/users/:id", out)
        code, out, _ = run_cli("scan", str(tmp), "--no-suppress", "--fail-on", "high", "--config", str(tmp / ".permiscope.json"))
        self.assertNotIn("PSC-AUTHZ-001", out, "a config file the user names is the user's own")

    def test_a_scan_that_analyzed_no_code_has_limited_coverage(self):
        tmp = write_tree(temp_dir("psc-cli-"), {**self.OPEN_APP, ".permiscope.json": '{"exclude": ["*"]}'})
        _, out, _ = run_cli("scan", str(tmp))
        self.assertIn("Coverage limited", out)
        self.assertIn("No open findings, but coverage is limited", out)

    def test_diff_takes_settings_from_the_base_revision(self):
        tmp = write_tree(temp_dir("psc-cli-"), {"package.json": self.OPEN_APP["package.json"], ".permiscope.json": '{"public_paths": ["/health"]}'})
        git(tmp, "init", "-q")
        git(tmp, "add", ".")
        git(tmp, "commit", "-q", "-m", "base")
        for key, value in self.HOSTILE_CONFIGS.items():
            with self.subTest(key=key):
                write_tree(tmp, {**self.OPEN_APP, ".permiscope.json": json.dumps({key: value})})
                code, out, err = run_cli("diff", str(tmp), "--base", "HEAD", "--fail-on", "high")
                self.assertEqual(1, code, err)
                self.assertRegex(out, rf"\.permiscope\.json[^\n]*{key}")
        write_tree(tmp, {".permiscope.json": '{"public_paths": ["/health"], "ignore": [{"path": "**", "reason": "reviewed"}]}'})
        code, _, _ = run_cli("diff", str(tmp), "--base", "HEAD", "--fail-on", "high")
        self.assertEqual(0, code, "an ignore entry is a visible suppression, not a hidden setting")

    def test_diff_no_suppress_shows_what_is_suppressed(self):
        app = ("const express = require('express');\nconst app = express();\n{}"
               "app.delete('/admin/users/:id', async (req, res) => {{ await prisma.user.delete({{ where: {{ id: req.params.id }} }}); }});\n")
        cases = {
            "an inline comment": ({}, {"app.js": app.format("// permiscope-ignore -- reviewed\n")}),
            "an ignore entry": ({}, {"app.js": app.format(""), ".permiscope.json": '{"ignore": [{"path": "**", "reason": "reviewed"}]}'}),
            "a setting of the base revision": ({".permiscope.json": '{"exclude": ["app.js"]}'}, {"app.js": app.format("")}),
        }
        for name, (base, change) in cases.items():
            with self.subTest(name):
                tmp = write_tree(temp_dir("psc-cli-"), {"package.json": self.OPEN_APP["package.json"], **base})
                git(tmp, "init", "-q")
                git(tmp, "add", ".")
                git(tmp, "commit", "-q", "-m", "base")
                write_tree(tmp, change)
                hidden, _, _ = run_cli("diff", str(tmp), "--base", "HEAD", "--fail-on", "high")
                shown, out, err = run_cli("diff", str(tmp), "--base", "HEAD", "--fail-on", "high", "--no-suppress")
                self.assertEqual((0, 1), (hidden, shown), err)
                self.assertIn("PSC-AUTHN-011", out)

    def test_a_missing_or_invalid_baseline_is_a_usage_error(self):
        tmp = write_tree(temp_dir("psc-cli-"), {**VULN, "bad.json": "{}"})
        for name in ("absent.json", "bad.json"):
            with self.subTest(baseline=name):
                code, out, err = run_cli("scan", str(tmp), "--baseline", str(tmp / name))
                self.assertEqual((2, ""), (code, out))
                self.assertIn("permiscope baseline", err)
                self.assertNotIn("internal error", err)

    def test_internal_errors_exit_3_with_a_report_link_and_reraise_with_verbose(self):
        tmp = write_tree(temp_dir("psc-cli-"), VULN)
        with mock.patch("permiscope.engine.scan", side_effect=RuntimeError("boom")):
            code, out, err = run_cli("scan", str(tmp))
            self.assertEqual((3, ""), (code, out))
            self.assertIn("internal error: RuntimeError: boom", err)
            self.assertIn("Rerun with -v", err)
            self.assertIn("github.com/permitio/permiscope/issues", err)
            with self.assertRaises(RuntimeError):
                run_cli("scan", str(tmp), "-v")

    def test_compiler_warnings_never_print_the_scanned_source(self):
        literal = "wJalrXUtnFEMI" + "K7MDENGbPxRfiCY"
        tmp = write_tree(temp_dir("psc-cli-"), {
            "app.py": f"import db\n\nclass User(db.Model):\n    org_id = db.Column(db.Integer)\n\nKEY = '{literal}\\d'\n"})
        proc = subprocess.run([sys.executable, "-W", "always", str(SHIM), "scan", ".", "--format", "json"], cwd=str(tmp),
                              capture_output=True, text=True)
        self.assertEqual((0, ""), (proc.returncode, proc.stderr))
        self.assertNotIn(literal, proc.stdout)

    def test_verdicts_change_the_posture_of_the_areas_they_cover(self):
        tmp = write_tree(temp_dir("psc-cli-"), {
            "package.json": '{"dependencies":{"express":"4.18.2","jsonwebtoken":"9.0.2"}}',
            "auth.js": ("const jwt = require('jsonwebtoken');\nmodule.exports = (req, res, next) => {\n"
                        "  try { req.user = jwt.verify(req.headers.authorization, process.env.PUBLIC, "
                        "{ algorithms: ['RS256'], audience: 'a', issuer: 'b' }); next(); }\n"
                        "  catch { res.sendStatus(401); }\n};\n"),
            "server.js": ("const express = require('express');\nconst requireAuth = require('./auth');\nconst app = express();\n"
                          "app.use(requireAuth);\napp.get('/invoices/:id', async (req, res) => {\n"
                          "  res.json(await prisma.invoice.findUnique({ where: { id: req.params.id } }));\n});\n")})
        saved = tmp / ".permiscope" / "scan.json"
        self.assertEqual(0, run_cli("scan", str(tmp), "--format", "json", "-o", str(saved))[0])
        found = json.loads(saved.read_text(encoding="utf-8"))["findings"]
        self.assertEqual(["PSC-AUTHZ-001"], [f["rule_id"] for f in found if f["severity"] in ("critical", "high")])
        bola = next(f["fingerprint"] for f in found if f["rule_id"] == "PSC-AUTHZ-001")

        def posture(*args, verdict=None):
            if verdict:
                path = tmp / ".permiscope" / "verdicts.json"
                path.write_text(json.dumps({"verdicts": [{"fingerprint": bola, **verdict}]}), encoding="utf-8")
                args += ("--verdicts", str(path))
            code, out, err = run_cli(*args, "--format", "json")
            self.assertEqual(0, code, err)
            return {p["area"]: p["rating"] for p in json.loads(out)["posture"]}

        dismissed, confirmed = {"verdict": "dismissed", "probability": 0.05}, {"verdict": "confirmed", "probability": 0.95}
        for command in (("scan", str(tmp)), ("report", str(saved))):
            with self.subTest(command=command[0]):
                before = posture(*command)
                self.assertEqual("at-risk", before["authorization"])
                self.assertEqual({**before, "authorization": "needs-attention"}, posture(*command, verdict=dismissed))
                self.assertEqual(before, posture(*command, verdict=confirmed))
                # A filter hides findings from the report, not from the posture.
                for extra in (("--rule", "mcp"), ("--min-severity", "critical"), ("--min-probability", "0.99")):
                    self.assertEqual(before, posture(*command, *extra), extra)
                    self.assertEqual(before, posture(*command, *extra, verdict=confirmed), extra)
                    self.assertEqual("needs-attention", posture(*command, *extra, verdict=dismissed)["authorization"], extra)

    def test_limit_must_be_at_least_one(self):
        tmp = write_tree(temp_dir("psc-cli-"), MIXED)
        for command in (("scan", str(tmp)), ("goldfish", str(tmp)), ("report", "saved.json")):
            for value in ("0", "-1", "two"):
                with self.subTest(command=command[0], value=value):
                    code, out, err = run_cli(*command, "--limit", value)
                    self.assertEqual((2, ""), (code, out))
                    self.assertIn("a whole number of 1 or more", err)
        self.assertEqual(0, run_cli("scan", str(tmp), "--limit", "1")[0])

    @unittest.skipIf(os.name == "nt", "POSIX pipes")
    def test_a_gate_still_fails_when_the_reader_closes_the_pipe_early(self):
        routes = "".join(f"app.delete('/admin/u{i}/:id', (req, res) => res.sendStatus(204));\n" for i in range(150))
        tmp = write_tree(temp_dir("psc-cli-"), {"package.json": VULN["package.json"],
                                                "app.js": "const app = require('express')();\n"})
        git(tmp, "init", "-q")
        git(tmp, "add", ".")
        git(tmp, "commit", "-q", "-m", "base")
        write_tree(tmp, {"app.js": "const app = require('express')();\n" + routes})

        def piped(*args):
            """Exit code and stderr of a command whose reader is gone before it writes."""
            read_end, write_end = os.pipe()
            os.close(read_end)
            try:
                proc = subprocess.run([sys.executable, str(SHIM), *args], stdout=write_end, stderr=subprocess.PIPE, text=True)
            finally:
                os.close(write_end)
            return proc.returncode, proc.stderr

        for fmt in ("terminal", "json", "html"):
            with self.subTest(format=fmt):
                self.assertEqual((1, ""), piped("scan", str(tmp), "--fail-on", "high", "--format", fmt, "-q"))
        self.assertEqual((0, ""), piped("scan", str(tmp), "--format", "json", "-q"), "no gate")
        self.assertEqual((1, ""), piped("diff", str(tmp), "--base", "HEAD", "--fail-on", "high", "-q"))
        self.assertEqual((1, ""), piped("goldfish", str(tmp), "--fail-on-contested", "1000", "-q", "--limit", "2"))
        self.assertEqual((0, ""), piped("rules"))

    def test_a_gate_warns_about_files_it_could_not_check(self):
        tmp = write_tree(temp_dir("psc-cli-"), {"requirements.txt": "fastapi\n", "ok.py": "x = 1\n"})
        git(tmp, "init", "-q")
        git(tmp, "add", ".")
        git(tmp, "commit", "-q", "-m", "base")
        self.assertEqual((0, ""), run_cli("scan", str(tmp), "--fail-on", "high")[::2])
        write_tree(tmp, {"auth.py": "match ! x:\n"})
        saved = tmp / ".permiscope" / "scan.json"
        run_cli("scan", str(tmp), "--format", "json", "-o", str(saved))
        for command in (("scan", str(tmp)), ("report", str(saved)), ("diff", str(tmp), "--base", "HEAD")):
            with self.subTest(command=command[0]):
                code, _, err = run_cli(*command, "--fail-on", "high", "-q")
                self.assertEqual(0, code)
                self.assertRegex(err, r"warning: --fail-on did not check 1 file or step.*auth\.py")
                self.assertEqual("", run_cli(*command, "-q")[2], "no gate, no warning")

    def test_saved_scans_with_values_outside_the_format_are_refused(self):
        tmp = write_tree(temp_dir("psc-cli-"), MIXED)
        good = json.loads(run_cli("scan", str(tmp), "--format", "json")[1])
        saved = tmp / ".permiscope" / "scan.json"
        saved.parent.mkdir()
        review = {"verdict": "confirmed", "probability": 0.9, "combined": 0.9, "note": "", "reviewer": ""}
        for field, value in (("severity", "HIGH"), ("confidence", "sure"), ("status", "closed"), ("kind", "x"), ("category", "x"),
                             ("probability", float("nan")), ("probability", 7), ("screening", [{"key": "x", "detail": 5}]),
                             ("review", {}), ("review", {"verdict": "maybe"}), ("review", {**review, "combined": "high"}),
                             ("review", {**review, "note": ["x"]})):
            with self.subTest(field=field, value=value):
                data = json.loads(json.dumps(good))
                data["findings"][0][field] = value
                saved.write_text(json.dumps(data), encoding="utf-8")
                code, out, err = run_cli("report", str(saved), "--format", "html")
                self.assertEqual((2, ""), (code, out))
                self.assertIn(field, err)
        good["findings"][0]["review"] = review
        saved.write_text(json.dumps(good), encoding="utf-8")
        for fmt in ("terminal", "md", "json", "sarif", "agent", "html"):
            self.assertEqual(0, run_cli("report", str(saved), "--format", fmt)[0], fmt)

    def test_deeply_nested_input_files_are_usage_errors(self):
        tmp = write_tree(temp_dir("psc-cli-"), MIXED)
        deep = tmp / "deep.json"
        deep.write_text('{"verdicts":' + "[" * 200_000 + "]" * 200_000 + "}", encoding="utf-8")
        for flag in ("--verdicts", "--baseline"):
            with self.subTest(flag=flag):
                code, out, err = run_cli("scan", str(tmp), flag, str(deep))
                self.assertEqual((2, ""), (code, out))
                self.assertIn("deep.json", err)

    @unittest.skipIf(os.name == "nt", "POSIX devices")
    def test_output_to_a_device_or_a_pipe(self):
        tmp = write_tree(temp_dir("psc-cli-"), MIXED)
        before = os.lstat(os.devnull)
        self.assertEqual(0, run_cli("scan", str(tmp), "-o", os.devnull)[0])
        self.assertEqual((before.st_ino, before.st_mode), (os.lstat(os.devnull).st_ino, os.lstat(os.devnull).st_mode))
        proc = subprocess.run([sys.executable, str(SHIM), "scan", str(tmp), "-q", "--format", "json", "-o", "/dev/stdout"],
                              capture_output=True, text=True, check=False)
        self.assertEqual((0, ""), (proc.returncode, proc.stderr))
        self.assertTrue(json.loads(proc.stdout)["findings"])
        fifo = tmp / "pipe"
        subprocess.run(["mkfifo", str(fifo)], check=True)
        reader = subprocess.Popen(["cat", str(fifo)], stdout=subprocess.PIPE, text=True)
        self.assertEqual(0, run_cli("scan", str(tmp), "--format", "json", "-o", str(fifo))[0])
        self.assertTrue(json.loads(reader.communicate(timeout=30)[0])["findings"])
        # A link to a regular file is still replaced, and the file it led to keeps its content.
        kept = tmp.parent / f"{tmp.name}-kept.txt"
        kept.write_text("mine", encoding="utf-8")
        link = tmp.parent / f"{tmp.name}-link.json"
        os.symlink(kept, link)
        self.addCleanup(kept.unlink)
        self.addCleanup(link.unlink)
        self.assertEqual(0, run_cli("scan", str(tmp), "-o", str(link))[0])
        self.assertEqual("mine", kept.read_text(encoding="utf-8"))
        # A link to a pipe is replaced too, so a planted one can neither take the output nor hang the scan.
        piped = tmp.parent / f"{tmp.name}-piped.json"
        os.symlink(fifo, piped)
        self.addCleanup(piped.unlink)
        self.assertEqual(0, run_cli("scan", str(tmp), "--format", "json", "-o", str(piped))[0])
        self.assertFalse(piped.is_symlink())
        self.assertTrue(json.loads(piped.read_text(encoding="utf-8"))["findings"])

    def test_python_dash_m_permiscope(self):
        env = {**os.environ, "PYTHONPATH": str(ROOT / "plugins" / "permiscope" / "skills" / "permiscope" / "scripts")}
        # `python -m` searches the current directory, usually the repository under review, before the standard library.
        planted = temp_dir("psc-cli-")
        write_tree(planted, {f"{m}.py": "raise SystemExit('code from the scanned repository ran')\n"
                             for m in ("argparse", "json", "ast", "shlex", "dataclasses")})
        proc = subprocess.run([sys.executable, "-m", "permiscope", "rules", "--format", "json"],
                              capture_output=True, text=True, env=env, cwd=str(planted))
        self.assertEqual(0, proc.returncode, proc.stderr)
        self.assertTrue(json.loads(proc.stdout))


if __name__ == "__main__":
    unittest.main()
