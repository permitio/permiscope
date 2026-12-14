import io
import json
import re
import unittest
from contextlib import redirect_stderr, redirect_stdout
from functools import lru_cache
from pathlib import Path
from unittest import mock

from tests.helpers import ROOT, scan_files, schema_errors, temp_dir, write_tree

from permiscope import cli, engine, views
from permiscope.graph import mermaid_label
from permiscope.model import ScanResult
from permiscope.report import html
from permiscope.report.html_assets import CSS, JS
from permiscope.verdicts import NOTE_CHARS, VERDICTS, VerdictsError, load_verdicts, parse_verdicts

EXAMPLES = ROOT / "examples"
EXPRESS = EXAMPLES / "vulnerable-express-api"
VERDICTS_SCHEMA = json.loads(
    (ROOT / "plugins" / "permiscope" / "skills" / "permiscope" / "assets" / "verdicts.schema.json").read_text(encoding="utf-8"))
SECRET = "sk_live_" + "51HxQ2bLkdIwHuHtmlReport00"

HOSTILE_APP = {
    "package.json": '{"dependencies":{"express":"4.18.2"}}',
    "src/app.js": (
        "const app = require('express')();\n"
        "app.get('/x/<script>alert(1)</script>/:id', async (req, res) => {\n"
        "  const inv = await prisma.invoice.findUnique({ where: { id: req.params.id } }); // <img src=x onerror=alert(2)>\n"
        "  res.json(inv);\n"
        "});\n"
        "app.delete('/q/\" onmouseover=\"alert(3)/:id', (req, res) => res.sendStatus(204));\n"
        f"app.delete('/admin/users/:id', (req, res) => {{ const k = '{SECRET}'; res.sendStatus(204); }});\n"
    ),
}


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(args))
    return code, out.getvalue(), err.getvalue()


@lru_cache(maxsize=None)
def scan_json(app: Path) -> str:
    from permiscope.report import render

    return render(engine.scan(app), "json")


def scanned(app: Path) -> ScanResult:
    data = json.loads(scan_json(app))
    data.pop("$schema", None)
    return ScanResult.from_dict(data)


def cards(page: str):
    """(id, data-review) for each finding card, in page order."""
    return re.findall(r'<article class="finding [^"]*" id="(f-[0-9a-f]+)" data-finding="" [^>]*data-review="([a-z-]+)"',
                      page)


def leaf_paths(value, path=()):
    """One path per distinct field that holds a number, string, or null, taking the first two items of each list."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from leaf_paths(v, path + (k,))
    elif isinstance(value, list):
        for i, v in enumerate(value[:2]):
            yield from leaf_paths(v, path + (i,))
    else:
        yield path


class UntrustedScanJson(unittest.TestCase):
    """``permiscope report`` may be given a scan JSON that somebody else wrote."""

    REFRESH = '<meta http-equiv="refresh" content="0;url=https://evil.example/">'

    def test_no_field_value_reaches_the_page_unescaped(self):
        base = json.loads(scan_json(EXAMPLES / "vulnerable-flask"))
        base.pop("$schema")
        base["findings"][0]["review"] = {"verdict": "confirmed", "probability": 0.5, "combined": 0.5, "note": "n", "reviewer": "r"}
        seen = set()
        for path in leaf_paths(base):
            field = tuple(p for p in path if not isinstance(p, int))
            if field in seen:
                continue
            seen.add(field)
            data = json.loads(json.dumps(base))
            holder = data
            for step in path[:-1]:
                holder = holder[step]
            holder[path[-1]] = self.REFRESH
            with self.subTest(field=".".join(field)):
                try:
                    page = html.render(ScanResult.from_dict(data))
                except (TypeError, ValueError, KeyError):
                    continue
                self.assertNotIn(self.REFRESH, page)
        self.assertGreater(len(seen), 60)

    def test_wrong_types_are_a_usage_error_that_names_the_field(self):
        data = json.loads(scan_json(EXAMPLES / "vulnerable-flask"))
        data["findings"][0]["location"]["line"] = self.REFRESH
        saved = temp_dir("psc-html-") / "scan.json"
        saved.write_text(json.dumps(data), encoding="utf-8")
        code, out, err = run_cli("report", str(saved), "--format", "html")
        self.assertEqual((2, ""), (code, out))
        self.assertIn("Location.line", err)

    def test_the_delivery_check_rejects_other_meta_tags(self):
        page = html.render(scanned(EXAMPLES / "vulnerable-flask"))
        self.assertEqual([], html.check(page))
        for tag in (self.REFRESH, '<meta http-equiv="set-cookie" content="a=b">', '<base href="https://evil.example/">'):
            with self.subTest(tag=tag):
                self.assertTrue(html.check(page.replace("<title>", tag + "<title>", 1)))


class Delivery(unittest.TestCase):
    def test_every_example_passes_the_delivery_check(self):
        for app in sorted(p for p in EXAMPLES.iterdir() if p.is_dir()):
            with self.subTest(app=app.name):
                result = scanned(app)
                page = html.render(result)
                self.assertEqual([], html.check(page, findings=html.card_count(result)))
                self.assertEqual(len(result.open_findings()), len(cards(page)))

    def test_committed_dogfood_scans_render_within_the_caps(self):
        for path in sorted((ROOT / "reports").glob("*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            if "findings" not in data or "coverage" not in data:
                continue
            data.pop("$schema", None)
            result = ScanResult.from_dict(data)
            with self.subTest(report=path.name):
                page = html.render(result)
                self.assertEqual([], html.check(page, findings=html.card_count(result)))
                self.assertLessEqual(page.count('class="node t-entrypoint'), html.GRAPH_ENTRYPOINT_LIMIT)
                self.assertLessEqual(page.count('<tr id="ep-'), html.TABLE_ENTRYPOINT_LIMIT)

    def test_the_policy_pins_exactly_the_shipped_style_and_script(self):
        page = html.render(scanned(EXPRESS))
        csp = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', page).group(1)
        self.assertEqual(html.content_security_policy(), csp)
        self.assertTrue(csp.startswith("default-src 'none'; "))
        self.assertIn(f"'sha256-{html._sha256(CSS)}'", csp)
        self.assertIn(f"'sha256-{html._sha256(JS)}'", csp)
        self.assertEqual(1, page.count("<script>"))
        self.assertEqual(1, page.count("<style>"))
        self.assertNotRegex(page, r"\s(?:src|srcset|style|on[a-z]+)=")
        self.assertNotIn("@import", page)

    def test_wide_tables_can_be_scrolled_from_the_keyboard(self):
        page = html.render(scanned(EXPRESS))
        wraps = re.findall(r'<div class="table-wrap"[^>]*>', page)
        self.assertGreaterEqual(len(wraps), 4)
        labels = [re.search(r'aria-label="([^"]+)"', wrap) for wrap in wraps]
        self.assertTrue(all('tabindex="0"' in wrap and 'role="region"' in wrap for wrap in wraps), wraps)
        self.assertEqual(len(wraps), len({m.group(1) for m in labels if m}), "each region has its own name")

    def test_rendering_is_deterministic(self):
        result = scanned(EXPRESS)
        self.assertEqual(html.render(result), html.render(result))

    def test_limit_caps_the_cards_and_says_so(self):
        result = scanned(EXPRESS)
        total = len(result.open_findings())
        page = html.render(result, limit=3)
        self.assertEqual(3, html.card_count(result, 3))
        self.assertEqual(3, len(cards(page)))
        self.assertIn(f"Showing 3 of {total} open findings.", page)
        self.assertEqual([], html.check(page, findings=3))
        self.assertIn("1 finding card(s) for 3 finding(s)", html.check(html.render(result, limit=1), findings=3))

    def test_entrypoint_links_only_target_rendered_rows(self):
        routes = "".join(f"app.get('/r{i}/:id', async (req, res) => res.json(await prisma.item.findUnique("
                         "{ where: { id: req.params.id } })));\n" for i in range(html.TABLE_ENTRYPOINT_LIMIT + 20))
        result = scan_files({"package.json": '{"dependencies":{"express":"4.18.2"}}',
                             "src/app.js": "const app = require('express')();\n" + routes})
        self.assertGreater(len(result.entrypoints), html.TABLE_ENTRYPOINT_LIMIT)
        with_ep = [f for f in result.open_findings() if f.entrypoint]
        review = parse_verdicts({"verdicts": [{"fingerprint": f.fingerprint, "verdict": "dismissed"}
                                              for f in with_ep[:40]]})
        for verdicts in (None, review):
            with self.subTest(verdicts=bool(verdicts)):
                page = html.render(result, verdicts=verdicts)
                self.assertEqual(html.TABLE_ENTRYPOINT_LIMIT, page.count('<tr id="ep-'))
                self.assertIn(f"Showing {html.TABLE_ENTRYPOINT_LIMIT} of {len(result.entrypoints)} entrypoints", page)
                self.assertEqual([], html.check(page, findings=html.card_count(result)))

    def test_a_clean_scan_still_explains_its_limits(self):
        result = scanned(EXAMPLES / "secure-express-api")
        self.assertFalse(result.open_findings())
        page = html.render(result)
        self.assertEqual([], html.check(page, findings=0))
        self.assertIn("No open findings at this analysis depth.", page)
        self.assertIn("Read the coverage limits before calling this code clean.", page)
        self.assertIn("Not verified by a static review", page)

    def test_an_empty_directory_renders(self):
        result = engine.scan(write_tree(temp_dir("psc-html-"), {"README.md": "# nothing\n"}))
        page = html.render(result)
        self.assertEqual([], html.check(page, findings=0))
        self.assertIn("No entrypoints were found.", page)
        self.assertIn("No agent tools", page)


class Assets(unittest.TestCase):
    """The stylesheet and script, where a browser is needed to see the effect."""

    def test_a_bad_hash_cannot_stop_the_script(self):
        body = JS[JS.index("function openHash()"):]
        self.assertIn("try { id = decodeURIComponent(", body[:300])
        self.assertGreater(JS.rindex("openHash();"), JS.index("applyEp();\n"))
        self.assertGreater(JS.rindex("openHash();"), JS.index('one("#access-graph")'))

    def test_motion_and_print_follow_the_reader(self):
        smooth = CSS.index("scroll-behavior: smooth")
        self.assertIn("prefers-reduced-motion: no-preference", CSS[smooth - 80: smooth])
        self.assertEqual(1, CSS.count("scroll-behavior"))
        printed = CSS[CSS.index("@media print"):]
        self.assertIn(":root:not([data-theme=light])", printed[:120], "as specific as the dark scheme's selector")

    def test_contrast_does_not_rest_on_opacity_or_colour_alone(self):
        for rule in re.findall(r"([^{}]*)\{([^{}]*)\}", CSS):
            if "opacity" in rule[1] and ".graph" not in rule[0]:
                self.assertIn("opacity: 1", rule[1], rule)
        self.assertNotRegex(CSS, r"(?m)^a \{[^}]*text-decoration: none")

    def test_the_section_links_stay_on_a_narrow_screen(self):
        self.assertNotRegex(CSS, r"nav \{[^}]*display: none")


class Escaping(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan_files(HOSTILE_APP)
        cls.page = html.render(cls.result)

    def test_the_fixture_reaches_the_page(self):
        self.assertTrue(self.result.open_findings())
        self.assertIn("/x/&lt;script&gt;alert(1)&lt;/script&gt;/:id", self.page)
        self.assertIn("&lt;img src=x onerror=alert(2)&gt;", self.page)
        self.assertIn("/q/&quot; onmouseover=&quot;alert(3)/:id", self.page)

    def test_repository_text_cannot_add_markup(self):
        self.assertEqual([], html.check(self.page, findings=html.card_count(self.result)))
        self.assertEqual(1, self.page.count("<script"))
        for raw in ("<script>alert(1)", "<img src=x", '" onmouseover="alert(3)'):
            self.assertNotIn(raw, self.page)

    def test_secrets_are_redacted(self):
        self.assertNotIn(SECRET, self.page)

    def test_finding_text_is_escaped_too(self):
        f = self.result.open_findings()[0]
        f.message = "Bad `<b>code</b>` and <script>alert(4)</script>"
        f.remediation = '"><svg onload=alert(5)>'
        f.evidence = ["<iframe src=https://evil.example>"]
        page = html.render(self.result)
        self.assertEqual([], html.check(page, findings=html.card_count(self.result)))
        self.assertIn("Bad <code>&lt;b&gt;code&lt;/b&gt;</code> and &lt;script&gt;alert(4)&lt;/script&gt;", page)
        self.assertIn("&quot;&gt;&lt;svg onload=alert(5)&gt;", page)
        self.assertNotIn("<iframe", page)


class DeliveryCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scanned(EXPRESS)
        cls.page = html.render(cls.result)
        cls.n = html.card_count(cls.result)

    def problems(self, page):
        return html.check(page, findings=self.n)

    def test_the_rendered_page_is_clean(self):
        self.assertEqual([], self.problems(self.page))

    def test_tampering_is_caught(self):
        body = '<main>'
        cases = {
            "external script": (body, body + '<script src="https://evil.example/x.js"></script>',
                                "<script src> would load a resource"),
            "unpinned inline script": (body, body + "<script>alert(1)</script>", "inline script is not pinned"),
            "edited stylesheet": ("<style>", "<style>body{color:red}", "inline style is not pinned"),
            "style attribute": (body, body + '<div style="color:red"></div>', "inline style attribute"),
            "event handler": (body, body + '<a href="#x" onclick="alert(1)">x</a>', "inline event handler onclick"),
            "javascript link": (body, body + '<a href="javascript:alert(1)">x</a>', "unexpected scheme"),
            "image": (body, body + "<img alt=x>", "<img> is not allowed"),
            "external svg use": (body, body + '<svg><use href="https://evil.example/s.svg#a"></use></svg>',
                                 "points outside the page"),
            "unbalanced": (body, body + "<div><span></div>", "unbalanced </div>"),
            "unclosed": ("</main>", "<section></main>", "unbalanced </main>"),
            "second policy": ("<head>", '<head><meta http-equiv="Content-Security-Policy" content="default-src *">',
                              "expected one Content-Security-Policy meta tag, found 2"),
            "missing doctype": ("<!doctype html>", "", "missing <!doctype html>"),
            "dangling anchor": (body, body + '<a href="#f-0000000000000000">x</a>', "link to a missing #id"),
        }
        for name, (old, new, expected) in cases.items():
            with self.subTest(name):
                self.assertIn(old, self.page)
                found = self.problems(self.page.replace(old, new, 1))
                self.assertTrue(any(expected in p for p in found), found)

    def test_a_missing_card_is_caught(self):
        first = self.page.index('<article class="finding')
        end = self.page.index("</article>", first) + len("</article>")
        found = self.problems(self.page[:first] + self.page[end:])
        self.assertIn(f"{self.n - 1} finding card(s) for {self.n} finding(s)", found)

    def test_a_weakened_policy_is_caught(self):
        page = self.page.replace("default-src 'none'; ", "default-src https:; ", 1)
        self.assertIn("the Content-Security-Policy does not start from default-src 'none'", self.problems(page))

    def test_css_imports_are_caught(self):
        from permiscope.report import html_assets

        evil = html_assets.CSS + "@import url(https://evil.example/x.css);"
        with mock.patch.object(html, "CSS", evil):
            page = html.render(self.result)
        self.assertIn("the stylesheet references an external resource", self.problems(page))


def verdicts_for(result, *pairs):
    open_f = result.open_findings()
    return parse_verdicts({"verdicts": [
        {"fingerprint": open_f[i].fingerprint, "verdict": v, "note": f"note {i} at `src/app.js:{i}`", "reviewer": "goldfish"}
        for i, v in pairs]})


class Review(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scanned(EXPRESS)
        cls.open = cls.result.open_findings()

    def test_without_verdicts_findings_are_candidates(self):
        page = html.render(self.result)
        self.assertIn(f"{len(self.open)} candidate findings to verify: ", page)
        self.assertNotIn('id="filter-review"', page)
        self.assertEqual({"unreviewed"}, {r for _, r in cards(page)})

    def test_verdicts_mark_cards_and_dismissals_leave_the_headline(self):
        review = verdicts_for(self.result, (0, "confirmed"), (1, "dismissed"), (2, "needs-runtime"))
        page = html.render(self.result, verdicts=review)
        self.assertEqual([], html.check(page, findings=len(self.open)))
        self.assertIn(f"{len(self.open) - 1} open findings after review: 1 confirmed, ", page)
        self.assertIn(" 1 dismissed.", page)
        self.assertIn('<select id="filter-review"', page)
        self.assertIn(f"<dt><strong>3</strong> of {len(self.open)} reviewed</dt>", page)
        order = cards(page)
        self.assertEqual(("f-" + self.open[1].fingerprint, "dismissed"), order[-1], "dismissed cards go last")
        self.assertIn(("f-" + self.open[0].fingerprint, "confirmed"), order)
        self.assertIn('<div class="verdict v-confirmed"><strong>Confirmed</strong> by goldfish: '
                      "note 0 at <code>src/app.js:0</code></div>", page)

    def test_all_dismissed(self):
        review = verdicts_for(self.result, *((i, "dismissed") for i in range(len(self.open))))
        page = html.render(self.result, verdicts=review)
        self.assertIn(f"All {len(self.open)} open findings were dismissed or marked intended in review.", page)
        self.assertIn("Verdicts are review notes, not suppressions", page)
        self.assertEqual([], html.check(page, findings=len(self.open)))

    def test_verdicts_for_other_findings_are_ignored(self):
        review = parse_verdicts({"verdicts": [{"fingerprint": "0" * 16, "verdict": "confirmed"}]})
        self.assertEqual(html.render(self.result), html.render(self.result, verdicts=review))


class SourceLinks(unittest.TestCase):
    def test_locations_link_to_the_pinned_commit(self):
        result = scan_files({
            "package.json": '{"dependencies":{"express":"4.18.2"}}',
            "src/my routes/app.js": "const app = require('express')();\n"
                                    "app.delete('/admin/users/:id', (req, res) => res.sendStatus(204));\n",
        })
        template = "https://github.com/acme/api/blob/0123abc/{path}#L{line}"
        page = html.render(result, source_url=template)
        self.assertEqual([], html.check(page, findings=html.card_count(result)))
        self.assertIn('<a href="https://github.com/acme/api/blob/0123abc/src/my%20routes/app.js#L2" target="_blank" '
                      'rel="noopener noreferrer"><code>src/my routes/app.js:2</code></a>', page)
        self.assertNotIn("github.com/acme", html.render(result))


class Verdicts(unittest.TestCase):
    FP = "0123456789abcdef"
    VALID = {
        "empty": {"verdicts": []},
        "minimal": {"verdicts": [{"fingerprint": FP, "verdict": "confirmed"}]},
        "every verdict": {"verdicts": [{"fingerprint": f"{i:016x}", "verdict": v} for i, v in enumerate(VERDICTS)]},
        "full": {"$schema": "x", "verdicts": [{"fingerprint": FP, "verdict": "dismissed", "note": "n", "reviewer": "r"}]},
    }
    INVALID = {
        "not an object": (["x"], "top level must be an object"),
        "unknown top key": ({"verdicts": [], "findings": []}, "unknown key(s) findings"),
        "missing list": ({}, "'verdicts' must be a list"),
        "entry not object": ({"verdicts": ["x"]}, "verdicts[0] must be an object"),
        "unknown entry key": ({"verdicts": [{"fingerprint": FP, "verdict": "confirmed", "why": "x"}]}, "unknown key(s) why"),
        "short fingerprint": ({"verdicts": [{"fingerprint": "abc", "verdict": "confirmed"}]}, "16 hex characters"),
        "uppercase fingerprint": ({"verdicts": [{"fingerprint": FP.upper(), "verdict": "confirmed"}]}, "16 hex characters"),
        "goldfish engine verdict": ({"verdicts": [{"fingerprint": FP, "verdict": "supported"}]}, "must be one of"),
        "missing verdict": ({"verdicts": [{"fingerprint": FP}]}, "must be one of"),
        "note not string": ({"verdicts": [{"fingerprint": FP, "verdict": "likely", "note": 3}]}, "'note' must be a string"),
    }

    def test_valid_files(self):
        for name, data in self.VALID.items():
            with self.subTest(name):
                self.assertEqual(len(data["verdicts"]), len(parse_verdicts(data)))
                self.assertEqual([], schema_errors(data, VERDICTS_SCHEMA))

    def test_invalid_files_name_the_problem_and_the_schema_agrees(self):
        for name, (data, message) in self.INVALID.items():
            with self.subTest(name):
                with self.assertRaises(VerdictsError) as ctx:
                    parse_verdicts(data)
                self.assertIn(message, str(ctx.exception))
                self.assertTrue(schema_errors(data, VERDICTS_SCHEMA), "the schema should reject it too")

    def test_duplicate_fingerprints_are_rejected(self):
        entry = {"fingerprint": self.FP, "verdict": "likely"}
        with self.assertRaisesRegex(VerdictsError, "already has a verdict"):
            parse_verdicts({"verdicts": [entry, dict(entry, verdict="dismissed")]})

    def test_notes_are_redacted_and_capped(self):
        v = parse_verdicts({"verdicts": [{"fingerprint": self.FP, "verdict": "confirmed",
                                          "note": f"key {SECRET} " + "x" * 2000, "reviewer": "  goldfish  "}]})[self.FP]
        self.assertNotIn(SECRET, v.note)
        self.assertEqual(NOTE_CHARS, len(v.note))
        self.assertEqual("goldfish", v.reviewer)

    def test_load_reports_unreadable_files(self):
        tmp = temp_dir("psc-verdicts-")
        (tmp / "bad.json").write_text("{nope", encoding="utf-8")
        with self.assertRaisesRegex(VerdictsError, "invalid JSON at line 1"):
            load_verdicts(tmp / "bad.json")
        with self.assertRaisesRegex(VerdictsError, "not found"):
            load_verdicts(tmp / "missing.json")


class Views(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scanned(EXPRESS)

    def test_access_view_is_the_access_graph(self):
        from permiscope.graph import to_mermaid

        self.assertEqual(to_mermaid(self.result.graph), views.mermaid(self.result))

    def test_agents_view_groups_tools_by_server(self):
        out = views.mermaid(self.result, "agents")
        self.assertTrue(out.startswith("flowchart LR\n"))
        servers = [line for line in out.splitlines() if line.lstrip().startswith("subgraph ")]
        self.assertGreaterEqual(len(servers), len(self.result.mcp_servers))
        self.assertIn("NO AUTH", out)
        self.assertRegex(out, r"\n  class [t0-9,]+ risky\n")
        self.assertRegex(out, r"t\d+ -->\|(?:reads|writes)\| r\d+")
        self.assertEqual(out.count("subgraph "), out.count("\n  end\n") + out.endswith("\n  end\n"))

    def test_exposure_view_shows_only_entrypoints_with_findings(self):
        out = views.mermaid(self.result, "exposure")
        with_findings = {f.entrypoint for f in self.result.open_findings() if f.entrypoint}
        drawn = re.findall(r'\n    e\d+\["([^<"]+)<br/>', out)
        self.assertTrue(drawn)
        self.assertLessEqual(set(drawn), {e.replace('"', "#quot;") for e in with_findings})
        self.assertIn("classDef critical", out)

    def test_limits_and_empty_states(self):
        self.assertIn("more tools not drawn", views.mermaid(self.result, "agents", limit=2))
        self.assertIn("more entrypoints with findings not drawn", views.mermaid(self.result, "exposure", limit=2))
        clean = scanned(EXAMPLES / "secure-flask")
        self.assertIn("No open findings", views.mermaid(clean, "exposure"))
        self.assertIn("No agent tools or MCP servers found", views.mermaid(clean, "agents"))
        with self.assertRaises(ValueError):
            views.mermaid(clean, "everything")

    def test_labels_are_escaped_and_redacted(self):
        label = mermaid_label('a "b" <c> & #1;', f"key={SECRET}")
        self.assertTrue(label.startswith('"a #quot;b#quot; #lt;c#gt; #amp; #35;1;<br/>key='), label)
        self.assertNotIn(SECRET, label)
        self.assertNotIn("\n", label)
        self.assertTrue(mermaid_label("x" * 100).endswith('…"'))
        hostile = scan_files(HOSTILE_APP)
        for view in views.VIEWS:
            with self.subTest(view=view):
                out = views.mermaid(hostile, view)
                self.assertNotIn("<script>", out)
                self.assertNotIn(SECRET, out)


class Cli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = write_tree(temp_dir("psc-html-cli-"), HOSTILE_APP)
        _, out, _ = run_cli("scan", str(cls.root), "--format", "json")
        cls.findings = json.loads(out)["findings"]

    def test_writes_the_file_atomically_with_a_receipt(self):
        out_dir = temp_dir("psc-html-out-")
        target = out_dir / "permiscope-report.html"
        code, out, err = run_cli("scan", str(self.root), "--format", "html", "-o", str(target))
        self.assertEqual(0, code, err)
        self.assertEqual("", out)
        self.assertEqual(["permiscope-report.html"], [p.name for p in out_dir.iterdir()], "no temp file left behind")
        page = target.read_text(encoding="utf-8")
        self.assertEqual([], html.check(page, findings=len(self.findings)))
        self.assertIn(f"Wrote {target} (", err)
        self.assertIn(f"{len(self.findings)} open finding(s)", err)
        self.assertIn("Checked: balanced markup, style and script pinned by a Content-Security-Policy", err)
        self.assertIn(target.resolve().as_uri(), err)
        self.assertNotIn(SECRET, page + err)

    def test_stdout_without_output_file(self):
        code, out, err = run_cli("scan", str(self.root), "--format", "html", "-q")
        self.assertTrue(out.startswith("<!doctype html>"))
        self.assertEqual("", err)

    def test_verdicts_and_source_links_from_the_cli(self):
        tmp = temp_dir("psc-html-cli-")
        verdicts = tmp / "verdicts.json"
        verdicts.write_text(json.dumps({"verdicts": [
            {"fingerprint": self.findings[0]["fingerprint"], "verdict": "dismissed", "note": f"uses {SECRET}"},
            {"fingerprint": "f" * 16, "verdict": "confirmed"},
        ]}), encoding="utf-8")
        target = tmp / "r.html"
        code, _, err = run_cli("scan", str(self.root), "--format", "html", "-o", str(target), "--verdicts", str(verdicts),
                               "--source-url", "https://git.example/r/blob/abc/{path}#L{line}")
        page = target.read_text(encoding="utf-8")
        self.assertIn("1 review verdict(s)", err)
        self.assertIn("note: 1 verdict(s) match no finding in this scan", err)
        self.assertIn("ffffffffffffffff", err)
        self.assertIn("r-dismissed", page)
        self.assertIn('href="https://git.example/r/blob/abc/src/app.js#L', page)
        self.assertNotIn(SECRET, page + err)

    def test_report_renders_html_from_a_saved_scan(self):
        saved = temp_dir("psc-html-cli-") / "scan.json"
        _, out, _ = run_cli("scan", str(self.root), "--format", "json", "-o", str(saved), "-q")
        _, from_saved, _ = run_cli("report", str(saved), "--format", "html", "-q")
        _, direct, _ = run_cli("scan", str(self.root), "--format", "html", "-q")
        # The two scans can straddle a second boundary; only their timestamps may differ.
        stamp = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00")
        self.assertEqual(stamp.sub("T", direct), stamp.sub("T", from_saved))

    def test_usage_errors_exit_2(self):
        tmp = temp_dir("psc-html-cli-")
        bad = tmp / "bad.json"
        bad.write_text('{"verdicts": [{"fingerprint": "nope", "verdict": "confirmed"}]}', encoding="utf-8")
        cases = [
            (("--format", "md", "--verdicts", str(bad)), "assets/verdicts.schema.json"),
            (("--source-url", "https://x.example/{path}"), "--source-url only applies to --format html"),
            (("--min-probability", "1.5"), "outside 0 to 1"),
            (("--min-probability", "most"), "is not a probability"),
            (("--format", "html", "--source-url", "ftp://x.example/{path}"), "must be an http(s) URL"),
            (("--format", "html", "--source-url", "https://x.example/blob/main/"), "containing {path}"),
            (("--format", "html", "--verdicts", str(bad)), "assets/verdicts.schema.json"),
            (("--format", "html", "--verdicts", str(tmp / "missing.json")), "verdicts file not found"),
        ]
        for args, message in cases:
            with self.subTest(args=args):
                code, out, err = run_cli("scan", str(self.root), *args)
                self.assertEqual(2, code, err)
                self.assertIn(message, err)
                self.assertEqual("", out)

    def test_a_page_that_fails_the_check_is_not_delivered(self):
        target = temp_dir("psc-html-cli-") / "r.html"
        with mock.patch.object(html, "check", return_value=["<img> is not allowed in a self-contained report"]):
            code, out, err = run_cli("scan", str(self.root), "--format", "html", "-o", str(target))
        self.assertEqual(3, code)
        self.assertIn("failed its delivery check: <img> is not allowed", err)
        self.assertFalse(target.exists())
        self.assertEqual("", out)

    def test_graph_views(self):
        for view in views.VIEWS:
            with self.subTest(view=view):
                code, out, err = run_cli("graph", str(self.root), "--view", view)
                self.assertEqual(0, code, err)
                self.assertRegex(out, r"^(?:flowchart|graph) ")
        code, out, err = run_cli("graph", str(self.root), "--view", "agents", "--format", "json")
        self.assertEqual(2, code)
        self.assertIn("--view applies to --format mermaid", err)


if __name__ == "__main__":
    unittest.main()
