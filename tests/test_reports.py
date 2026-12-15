import argparse
import json
import os
import re
import sys
import unittest
from collections import Counter
from unittest import mock

from tests.helpers import ROOT, scan_files, temp_dir, write_tree

from permiscope.report import markdown as mdmod
from permiscope.report import render, terminal


SECRET_APP = {
    "package.json": '{"dependencies":{"express":"4.18.2"}}',
    "src/app.js": (
        "const app = require('express')();\n"
        "const SECRET = 'sk_live_EXAMPLESECRETVALUE123456';\n"
        "app.get('/invoices/:id', async (req, res) => {\n"
        "  const inv = await prisma.invoice.findUnique({ where: { id: req.params.id } }); // permiscope-ignore PSC-AUTHZ-001\n"
        "  res.json(inv);\n"
        "});\n"
        "app.delete('/admin/users/:id', (req, res) => res.sendStatus(204));\n"
    ),
}


INVOICES_APP = {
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


class Formats(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan_files(INVOICES_APP)

    def test_each_format_renders_nonempty(self):
        for fmt in ("terminal", "md", "json", "sarif", "agent", "html"):
            with self.subTest(fmt=fmt):
                out = render(self.result, fmt)
                self.assertTrue(out.strip())

    def test_sarif_valid_shape(self):
        data = json.loads(render(self.result, "sarif"))
        self.assertEqual("2.1.0", data["version"])
        rules = data["runs"][0]["tool"]["driver"]["rules"]
        self.assertTrue(rules)
        self.assertTrue(all("id" in r for r in rules))
        results = data["runs"][0]["results"]
        self.assertTrue(results)
        self.assertTrue(all("partialFingerprints" in r for r in results))

    def test_sarif_meets_the_schema_rules_that_code_scanning_rejects_a_file_for(self):
        app = {**INVOICES_APP, "src/app.js": INVOICES_APP["src/app.js"].replace(
            "app.get('/inv", "// permiscope-ignore PSC-AUTHZ-001 -- reviewed\napp.get('/inv").replace(
            "{ id: req.params.id } });", "{ id: req.params.id } }); // permiscope-ignore PSC-AUTHZ-001 -- reviewed")}
        run = json.loads(render(scan_files(app), "sarif"))["runs"][0]
        for rule in run["tool"]["driver"]["rules"]:
            tags = rule["properties"]["tags"]
            self.assertEqual(len(set(tags)), len(tags), f"{rule['id']}: tags must be unique")
        suppressions = [s for r in run["results"] for s in r.get("suppressions", ())]
        self.assertEqual([{"kind": "inSource", "status": "accepted", "justification": "inline: reviewed"}], suppressions)

    def test_sarif_locations_are_uri_references(self):
        route = ("import { prisma } from '@/lib/prisma';\n"
                 "export async function GET(req: Request, { params }: { params: { id: string } }) {\n"
                 "  return Response.json(await prisma.order.findUnique({ where: { id: params.id } }));\n}\n")
        result = scan_files({"package.json": '{"dependencies":{"next":"14"}}', "app/api/c#/[id]/route.ts": route,
                             "app/api/100% é/[id]/route.ts": route, "app/api/plain-1_a/~x/route.ts": route})
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                for r in json.loads(render(result, "sarif"))["runs"][0]["results"]}
        self.assertEqual({"app/api/c%23/%5Bid%5D/route.ts", "app/api/100%25%20%C3%A9/%5Bid%5D/route.ts",
                          "app/api/plain-1_a/~x/route.ts"}, uris)

    def test_every_format_names_the_files_that_could_not_be_parsed(self):
        result = scan_files({"requirements.txt": "fastapi\n", "app.py": "from fastapi import FastAPI\napp = FastAPI()\n",
                             "auth.py": "match ! x:\n"})
        version = "Python {}.{}".format(*sys.version_info)
        for fmt in ("terminal", "md", "json", "sarif", "agent", "html"):
            with self.subTest(fmt=fmt):
                out = render(result, fmt)
                self.assertIn("auth.py", out)
                self.assertIn(version, out, "which interpreter read the code")
        self.assertIn("1 file or step could not be analyzed", render(result, "terminal"))
        notes = json.loads(render(result, "sarif"))["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        self.assertEqual(1, sum(n["level"] == "warning" and "auth.py: " in n["message"]["text"] for n in notes))
        result.coverage.rule_errors.append("PSC-AUTHN-001: ValueError: x")
        self.assertIn("PSC-AUTHN-001: ValueError: x", render(result, "terminal"))
        self.assertIn("PSC-AUTHN-001: ValueError: x", render(result, "sarif"))
        self.assertNotIn("could not be analyzed", render(scan_files(INVOICES_APP), "terminal"))

    def test_agent_limit_keeps_instructions_and_explains_omission(self):
        self.assertGreater(len(self.result.open_findings()), 1)
        out = render(self.result, "agent", limit=1)
        self.assertIn(f"showing 1 of {len(self.result.open_findings())}", out)
        self.assertIn("## How to use this brief", out)
        self.assertIn("were left out by the limit of 1", out)
        self.assertTrue(out.rstrip().splitlines()[-1].startswith("- Full report for the user"))

    def test_agent_commands_use_the_given_invocation(self):
        out = render(self.result, "agent", command="python3 /opt/skill/scripts/permiscope.py")
        self.assertIn("`python3 /opt/skill/scripts/permiscope.py goldfish ", out)
        self.assertIn(" --format html -o .permiscope/report.html`", out)
        self.assertIn(" --view exposure`", out)
        self.assertNotIn("`permiscope ", out)


class AgentBudget(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from permiscope import engine

        cls.result = engine.scan(ROOT / "examples" / "vulnerable-express-api")

    def test_large_scan_fits_budget_without_cutting_findings(self):
        from permiscope.report.agent import MAX_CHARS

        out = render(self.result, "agent")
        self.assertLessEqual(len(out), MAX_CHARS)
        shown = out.count("\n### [F")
        self.assertGreater(shown, 10)
        self.assertEqual(shown, out.count("\n- fingerprint: `"), "a finding block was cut short")
        for section in ("## How to use this brief", "## Coverage limits", "## Rule guidance", "## Next commands"):
            self.assertIn(section, out)
        if shown < len(self.result.open_findings()):
            self.assertIn("did not fit in the brief", out)

    def test_repository_text_cannot_push_findings_or_instructions_out(self):
        from permiscope.report.agent import MAX_CHARS

        def route(i, extra=""):
            return f"@app.get('/x{i}/{{id}}{extra}')\ndef x{i}(id: str):\n    return db.query(X).get(id)\n"

        app = "from fastapi import FastAPI\napp = FastAPI()\n"
        routes = "".join(route(i) for i in range(1, 5))
        ignores = "".join(f"# permiscope-ignore: not a rule {i}\n" for i in range(700))
        cases = {"long path": {"app.py": app + route(0, "/" + "A" * 31000) + routes},
                 "malformed comments": {"app.py": app + routes + ignores},
                 "many settings": {"app.py": app + routes, ".permiscope.json": json.dumps({"exclude": [f"d{i}" * 50 for i in range(900)]})},
                 "long file name": {("d" * 200 + "/") * 3 + "app.py": app + routes}}
        for name, files in cases.items():
            with self.subTest(case=name):
                out = render(scan_files(files), "agent")
                self.assertLessEqual(len(out), MAX_CHARS)
                self.assertGreaterEqual(out.count("\n### [F"), 4)
                for section in ("## How to use this brief", "## Coverage limits", "## Candidates to verify", "## Rule guidance",
                                "## Next commands"):
                    self.assertIn(section, out)
        self.assertIn("permiscope-ignore", render(scan_files(cases["malformed comments"]), "agent"))

    def test_rule_guidance_printed_once_per_rule(self):
        out = render(self.result, "agent")
        guidance = out.split("## Rule guidance", 1)[1].split("\n## ", 1)[0]
        headings = [line.split(" · ", 1)[0] for line in guidance.splitlines() if line.startswith("### PSC-")]
        self.assertEqual(len(headings), len(set(headings)))
        findings = out.split("## Candidates to verify", 1)[1].split("## Rule guidance", 1)[0]
        cited = {line.split()[2] for line in findings.splitlines() if line.startswith("### [F")}
        self.assertEqual(cited, {h[4:] for h in headings})

    def test_markdown_has_all_sections(self):
        out = render(self.result, "md")
        for heading in mdmod.SECTION_HEADINGS:
            self.assertIn(f"## {heading}", out)


_ANSI = re.compile(r"\033\[\d+m")


class Terminal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan_files(INVOICES_APP)
        cls.open = cls.result.open_findings()

    def test_plain_output_has_no_escape_codes(self):
        self.assertNotIn("\033[", render(self.result, "terminal"))

    def test_color_only_adds_escape_codes(self):
        plain = render(self.result, "terminal")
        colored = render(self.result, "terminal", color=True)
        self.assertNotEqual(plain, colored)
        self.assertEqual(plain, _ANSI.sub("", colored))
        self.assertTrue(colored.startswith("\033[1mPermiscope "), "the header is bold")
        top = self.open[0].severity
        heading = f"{top.upper()} ({sum(1 for f in self.open if f.severity == top)})"
        self.assertIn(f"{terminal._COLORS[top]}{heading}{terminal._RESET}", colored)
        self.assertIn(f"{terminal._DIM}    | {self.open[0].location.snippet}{terminal._RESET}", colored)

    def test_limit_shows_the_first_findings_and_says_how_many_are_hidden(self):
        out = render(self.result, "terminal", limit=1)
        self.assertEqual(1, out.count("\n    → "))
        self.assertIn(f"  {self.open[0].severity.upper()} {self.open[0].rule_id} ", out)
        self.assertIn(f"Showing 1 of {len(self.open)} open findings; omit --limit for all.", out)
        self.assertNotIn("Showing", render(self.result, "terminal", limit=len(self.open)))
        self.assertEqual(len(self.open), render(self.result, "terminal").count("\n    → "))

    def test_limited_severity_headings_count_every_open_finding(self):
        counts = Counter(f.severity for f in self.open)
        sev = next(s for s in counts if counts[s] > 1)
        first = next(i for i, f in enumerate(self.open) if f.severity == sev)
        out = render(self.result, "terminal", limit=first + 1)
        self.assertIn(f"{sev.upper()} (1 of {counts[sev]})", out)

    def test_verbose_adds_evidence_lines(self):
        with_evidence = [f for f in self.open if f.evidence]
        self.assertTrue(with_evidence)
        self.assertNotIn("evidence:", render(self.result, "terminal"))
        out = render(self.result, "terminal", verbose=True)
        self.assertIn(f"      evidence: {with_evidence[0].evidence[0]}", out)

    def test_suggested_commands_write_where_the_scan_does_not_read(self):
        tmp = write_tree(temp_dir("psc-out-"), {"app.js": "console.log(1);\n"})
        from permiscope import cli, engine
        result = engine.scan(tmp)
        for fmt in ("terminal", "agent", "md", "html"):
            for target in re.findall(r" -o ([^ `<]+\.(?:html|md|json))", render(result, fmt, command="permiscope")):
                self.assertTrue(target.startswith(".permiscope/"), (fmt, target))
        for target in re.findall(r" -o (\S+\.(?:html|md|json))", cli._EPILOG):
            self.assertTrue(target.startswith(".permiscope/"), target)
        self.assertNotIn("--min-probability", render(result, "md").split("Recommended gates")[1][:600])
        self.assertEqual(2, render(result, "md").count("--fail-on high --min-confidence high"))

    def test_empty_scan_and_next_steps(self):
        tmp = temp_dir("psc term ")
        write_tree(tmp, {"README.md": "# nothing to see\n", "util.py": "x = 1\n"})
        from permiscope import engine
        out = render(engine.scan(tmp), "terminal", command="python3 permiscope.py")
        self.assertIn("No open findings.", out)
        self.assertIn("Entrypoints: 0 ", out)
        self.assertIn(f"  · python3 permiscope.py scan '{tmp.resolve()}' --format md -o .permiscope/report.md", out,
                      "a root with spaces is shell-quoted so the command can be pasted")
        self.assertIn(f"  · python3 permiscope.py scan '{tmp.resolve()}' --format html -o .permiscope/report.html", out)
        self.assertIn("  · python3 permiscope.py explain <RULE_ID>", out)
        self.assertNotIn("Coverage ", out)

    def test_blind_spot_is_not_reported_as_clean(self):
        tmp = temp_dir("psc blind ")
        write_tree(tmp, {"package.json": '{"dependencies": {"@apollo/server": "^4.0.0"}}',
                         "src/server.ts": "import { ApolloServer } from '@apollo/server';\n"
                                          "export const server = new ApolloServer({ typeDefs: '', resolvers: {} });\n"})
        from permiscope import engine
        out = render(engine.scan(tmp), "terminal")
        self.assertIn("Coverage limited: Found Apollo Server but extracted no request entrypoints", out)
        self.assertIn("No open findings, but coverage is limited (see above).", out)

    def test_cli_colors_only_an_interactive_terminal_report(self):
        from permiscope.cli import _want_color

        cases = [
            ("terminal", False, None, True, True),
            ("terminal", False, None, False, False),
            ("terminal", True, None, True, False),
            ("terminal", False, "1", True, False),
            ("md", False, None, True, False),
        ]
        for fmt, no_color, env_no_color, isatty, expected in cases:
            with self.subTest(fmt=fmt, no_color=no_color, NO_COLOR=env_no_color, isatty=isatty):
                env = {k: v for k, v in os.environ.items() if k != "NO_COLOR"}
                if env_no_color:
                    env["NO_COLOR"] = env_no_color
                with mock.patch.dict(os.environ, env, clear=True), \
                        mock.patch("sys.stdout.isatty", return_value=isatty):
                    self.assertEqual(expected, _want_color(argparse.Namespace(format=fmt, no_color=no_color)))


class Redaction(unittest.TestCase):
    def test_all_formats_redact_secret_on_bola_line(self):
        # Put a live-looking secret on the same file; redact_line should scrub snippets
        result = scan_files(SECRET_APP)
        for fmt in ("terminal", "md", "json", "sarif", "agent", "html"):
            with self.subTest(fmt=fmt):
                out = render(result, fmt)
                self.assertNotIn("sk_live_EXAMPLESECRETVALUE123456", out)


class Visibility(unittest.TestCase):
    def test_suppressed_count_in_reports_and_no_suppress_flag(self):
        from permiscope import engine

        tmp = temp_dir()
        write_tree(tmp, SECRET_APP)
        suppressed = engine.scan(tmp, suppress=True)
        revealed = engine.scan(tmp, suppress=False)
        self.assertGreater(sum(suppressed.coverage.suppressed.values()), 0)
        term = render(suppressed, "terminal")
        self.assertIn("Suppressed", term)
        # --no-suppress reveals more open findings
        self.assertGreaterEqual(len(revealed.open_findings()), len(suppressed.open_findings()))


if __name__ == "__main__":
    unittest.main()
