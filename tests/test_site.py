import json
import re
import unittest

from tests.helpers import ROOT

SITE = ROOT / "site"
DOCS = SITE / "src" / "content" / "docs"


def _marketing_text():
    paths = list(DOCS.rglob("*.md")) + list(DOCS.rglob("*.mdx")) + list((SITE / "src" / "pages").rglob("*.astro"))
    paths += [ROOT / "README.md", SITE / "README.md"]
    return [(p, p.read_text(encoding="utf-8")) for p in paths]


class Site(unittest.TestCase):
    def test_sidebar_slugs_have_pages(self):
        config = (SITE / "astro.config.mjs").read_text(encoding="utf-8")
        slugs = re.findall(r"slug:\s*'([^']+)'", config)
        self.assertTrue(slugs)
        for slug in slugs:
            with self.subTest(slug=slug):
                candidates = [DOCS / f"{slug}{ext}" for ext in (".md", ".mdx")]
                candidates += [DOCS / slug / f"index{ext}" for ext in (".md", ".mdx")]
                self.assertTrue(any(c.is_file() for c in candidates), f"no page for sidebar slug {slug!r}")

    def test_every_rule_area_is_in_the_sidebar(self):
        config = (SITE / "astro.config.mjs").read_text(encoding="utf-8")
        for page in (DOCS / "docs" / "reference" / "rules").glob("*.md*"):
            slug = "docs/reference/rules" + ("" if page.stem == "index" else f"/{page.stem}")
            with self.subTest(slug=slug):
                self.assertIn(f"slug: '{slug}'", config)

    def test_every_install_guide_gives_the_same_commands(self):
        table = (ROOT / "README.md").read_text(encoding="utf-8").split("### In your coding assistant", 1)[1].split("###", 1)[0]
        rows = {m.group(1): re.findall(r"`([^`]+)`", m.group(2)) for m in re.finditer(r"(?m)^\| \*\*([^*]+)\*\* \| (.+) \|$", table)}
        self.assertGreater(len(rows), 4)
        for page in (DOCS / "docs" / "getting-started" / "quickstart.mdx", DOCS / "docs" / "getting-started" / "installation.mdx",
                     SITE / "src" / "components" / "landing" / "InstallTabs.astro"):
            text = page.read_text(encoding="utf-8").replace("${REPO}", "https://github.com/permitio/permiscope")
            for assistant, commands in rows.items():
                if assistant != "Manual":
                    with self.subTest(page=page.name, assistant=assistant):
                        self.assertEqual([], [c for c in commands if c not in text])

    def test_no_compliance_overclaims_in_site_or_readme(self):
        negations = ("never", "not ", "n't", "no ", "without", "doesn't")
        for path, text in _marketing_text():
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertNotRegex(text.lower(), r"guarantees? compliance|makes you compliant")
                for m in re.finditer(r"(?i).{0,60}\b(?:is|are|be|become|stay) (?:compliant|certified)\b.{0,40}", text):
                    window = m.group(0).lower()
                    self.assertTrue(any(n in window for n in negations), f"overclaim: {m.group(0)!r}")

    def test_real_world_results_stay_aggregate(self):
        """Per-target findings are published only for in-repo fixtures; real-world projects stay
        anonymized with no project names, repository URLs, commit SHAs, or file/line identifiers."""
        bench = json.loads((SITE / "src" / "data" / "benchmarks.json").read_text(encoding="utf-8"))
        self.assertEqual({"fixture"}, {p["kind"] for p in bench["published"]})
        coverage_only = {"id", "files", "entrypoints", "seconds"}
        self.assertTrue(all(set(r) == coverage_only for r in bench["realWorld"]))

        reports = ROOT / "reports"
        real_text = (reports / "real-world.json").read_text(encoding="utf-8")
        real = json.loads(real_text)
        target_keys = {"id", "files_analyzed", "entrypoints", "mcp_servers", "seconds"}
        self.assertTrue(all(set(t) == target_keys for t in real["targets"]))
        self.assertNotRegex(real_text, r"https?://")
        self.assertNotRegex(real_text, r'"(?:name|repository|commit|scan_root)"')
        published = {p["report"].rsplit("/", 1)[-1][:-3] for p in bench["published"]}
        for path in reports.rglob("*.*"):
            if path.name not in ("real-world.json", "calibration.json", "README.md", ".DS_Store"):
                self.assertIn(path.stem, published, f"{path.relative_to(ROOT)} is not a published target")
        self.assertNotRegex((reports / "README.md").read_text(encoding="utf-8"), r"\.(?:py|[jt]sx?):\d")

        calibration = (reports / "calibration.json").read_text(encoding="utf-8")
        self.assertNotRegex(calibration, r'"(?:fingerprint|file|line|repo|repository|target)"')

    def test_the_landing_page_cites_only_planted_bugs(self):
        """Every finding the landing page shows as real output is a labelled bug in an example app."""
        text = (SITE / "src" / "pages" / "index.astro").read_text(encoding="utf-8")
        cites = re.findall(
            r"<code>\{?(PSC-[A-Z]+-\d{3})\}?</code> at <code>([^<:]+):(\d+)</code>.*?<code>(examples/[\w-]+)</code>", text, re.S)
        rows = re.findall(r"rule: '(PSC-[A-Z]+-\d{3})',\n\s+at: '([^':]+):(\d+)'", text)
        cites += [(rule, path, line, "examples/vulnerable-express-api") for rule, path, line in rows]
        self.assertGreaterEqual(len(cites), 5)
        for rule, path, line, app in cites:
            with self.subTest(rule=rule, at=f"{path}:{line}"):
                source = (ROOT / app / path).read_text(encoding="utf-8").splitlines()[int(line) - 1]
                labels = json.loads((ROOT / app / "expected.json").read_text(encoding="utf-8"))["expected"]
                self.assertTrue(any(e["rule"] == rule and e["file"] == path and e["contains"] in source for e in labels), source)


if __name__ == "__main__":
    unittest.main()
