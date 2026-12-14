import json
import os
import pathlib
import shutil
import tempfile
import textwrap
import unittest

from tests.helpers import hits, scan_files, write_tree

from permiscope import suppress
from permiscope.config import Config, IgnoreEntry
from permiscope.files import FileSet
from permiscope.model import Finding, Location

SRC = """
import jwt from 'jsonwebtoken';
// permiscope-ignore PSC-AUTHN-004 -- fixture key, never deployed
const a = jwt.sign({}, KEY_A);
const b = jwt.sign({}, KEY_B); // permiscope-ignore
const c = jwt.sign({}, KEY_C); // permiscope-ignore: PSC-AUTHZ-001, PSC-AUTHZ-002
const d = jwt.sign({}, KEY_D); /* permiscope-ignore AUTHN-004 */
const f = jwt.sign({}, KEY_F);
"""

PY = """
import jwt
# permiscope-ignore: PSC-AUTHN-004 -- documented test vector
token = jwt.encode({}, "k")
"""


def _finding(rule: str, path: str, line: int, fp: str = "") -> Finding:
    return Finding(rule_id=rule, title="t", category="c", kind="vulnerability", severity="high", confidence="high",
                   message="m", location=Location(path=path, line=line), fingerprint=fp or f"{rule}:{path}:{line}")


def _line(src: str, needle: str) -> int:
    for i, text in enumerate(textwrap.dedent(src).split("\n"), 1):
        if needle in text:
            return i
    raise AssertionError(needle)


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="psc-sup-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        write_tree(self.tmp, {"src/app.ts": textwrap.dedent(SRC), "app/tokens.py": textwrap.dedent(PY),
                              "src/legacy/old.ts": "export const x = 1;\n"})
        self.files = FileSet.from_directory(self.tmp, Config())


class Inline(_Base):
    def test_same_line_and_previous_line(self):
        a = _finding("PSC-AUTHN-004", "src/app.ts", _line(SRC, "const a"))
        b = _finding("PSC-AUTHN-004", "src/app.ts", _line(SRC, "const b"))
        py = _finding("PSC-AUTHN-004", "app/tokens.py", _line(PY, "token ="))
        stats = suppress.apply([a, b, py], self.files, Config(), baseline=None, enabled=True)
        self.assertEqual(("suppressed", "suppressed", "suppressed"), (a.status, b.status, py.status))
        self.assertEqual("inline: fixture key, never deployed", a.suppression)
        self.assertEqual("inline: no reason given", b.suppression)
        self.assertEqual(3, stats.inline)

    def test_rule_specific_does_not_suppress_other_rule(self):
        other = _finding("PSC-AUTHN-016", "src/app.ts", _line(SRC, "const a"))
        c = _finding("PSC-AUTHN-004", "src/app.ts", _line(SRC, "const c"))
        suppress.apply([other, c], self.files, Config(), baseline=None, enabled=True)
        self.assertEqual("open", other.status)
        self.assertEqual("open", c.status)

    def test_block_comment_and_short_rule_id(self):
        d = _finding("PSC-AUTHN-004", "src/app.ts", _line(SRC, "const d"))
        suppress.apply([d], self.files, Config(), baseline=None, enabled=True)
        self.assertEqual("suppressed", d.status)

    def test_disabled_reveals_everything(self):
        a = _finding("PSC-AUTHN-004", "src/app.ts", _line(SRC, "const a"))
        stats = suppress.apply([a], self.files, Config(), baseline=None, enabled=False)
        self.assertEqual("open", a.status)
        self.assertEqual(0, stats.total)


class MarkerPlacement(unittest.TestCase):
    """A marker counts only as the first word of a comment. Lines listed are the suppressed ones."""

    CASES = (
        ("trailing comment", "a.ts", "f(1); // permiscope-ignore\nf(2);\n", [1]),
        ("a line comment ends with the line", "a.ts", "// permiscope-ignore -- see a */ b --> c\nf(1);\n", [1, 2]),
        ("no space before the comment", "a.ts", "f(x)// permiscope-ignore\n", [1]),
        ("comment alone on the line above", "a.ts", "// permiscope-ignore\nf(1);\nf(2);\n", [1, 2]),
        ("block comment alone on its line", "a.ts", "/* permiscope-ignore */\nf(1);\n", [1, 2]),
        ("block comment before code covers its own line", "a.ts", "/* permiscope-ignore -- header */ f(1);\nf(2);\n", [1]),
        ("inside a block comment", "a.ts", "/*\n * permiscope-ignore\n */ f(1);\n", [2, 3]),
        ("JSX comment above", "a.jsx", "<p>\n  {/* permiscope-ignore PSC-AUTHN-004 -- demo */}\n  {f(1)}\n</p>\n", [2, 3]),
        ("JSX comment before code", "a.jsx", "<p>\n  {/* permiscope-ignore */} {f(1)}\n  {f(2)}\n</p>\n", [2]),
        ("after another pragma", "a.py", "f(1)  # noqa: S105  # permiscope-ignore\n", [1]),
        ("prose after the opener", "a.ts", "f(1); // do not add permiscope-ignore\n", []),
        ("prose on the line above", "a.ts", "// TODO: remove the old permiscope-ignore\nf(1);\n", []),
        ("string on the same line", "a.ts", 'const e = "permiscope-ignore"; f(1);\n', []),
        ("JavaScript string that looks like a comment", "a.ts", "const e = '// permiscope-ignore -- ok'; f(1);\n", []),
        ("HTML comment before code", "p.html", "<!-- permiscope-ignore --> <p>a</p>\n<p>b</p>\n", [1]),
        ("HTML comment alone on its line", "p.html", "<!-- permiscope-ignore -- see */ -->\n<p>b</p>\n", [1, 2]),
        ("string that looks like a comment", "a.py", "x = '# permiscope-ignore -- ok'; f(1)\n", []),
        ("yaml comment", "c.yaml", "a: 1  # permiscope-ignore\nb: 2\n", [1]),
        ("yaml text", "c.yaml", "a: permiscope-ignore\n", []),
        ("yaml URL", "c.yaml", "a: https://x/y?z=permiscope-ignore\n", []),
        ("yaml URL fragment", "c.yaml", "a: https://x/#permiscope-ignore\n", []),
        ("yaml quoted value", "c.yaml", 'a: "b # permiscope-ignore -- ok"\n', []),
        ("yaml apostrophe before a comment", "c.yaml", "a: it's  # permiscope-ignore\n", [1]),
        ("dotenv comment", ".env", "# permiscope-ignore\nA=1\n", [1, 2]),
        ("dotenv slashes", ".env", "A=1 // permiscope-ignore\n", []),
        ("json has no comments", "c.json", '{"a": "// permiscope-ignore"} // permiscope-ignore\n', []),
        ("html comment", "p.html", "<p>a</p> <!-- permiscope-ignore -->\n<p>b</p>\n", [1]),
    )

    def test_table(self):
        for name, path, text, expected in self.CASES:
            with self.subTest(name):
                files = FileSet.from_mapping(pathlib.Path("/repo"), {path: text.encode()}, Config(), "test")
                found = [_finding("PSC-AUTHN-004", path, n) for n in range(1, text.count("\n") + 1)]
                suppress.apply(found, files, Config(), baseline=None, enabled=True)
                self.assertEqual(expected, [f.location.line for f in found if f.status == "suppressed"])

    def test_a_marker_with_anything_but_rule_ids_is_reported_and_ignored(self):
        text = "f(1); // permiscope-ignore PSC-AUTHN-004 (header peek)\nf(2); // permiscope-ignore PSC-AUTHN-04\n"
        files = FileSet.from_mapping(pathlib.Path("/repo"), {"a.ts": text.encode()}, Config(), "test")
        found = [_finding("PSC-AUTHN-004", "a.ts", n) for n in (1, 2)]
        stats = suppress.apply(found, files, Config(), baseline=None, enabled=True)
        self.assertEqual(["open", "open"], [f.status for f in found])
        self.assertEqual(["Ignored a malformed permiscope-ignore comment at a.ts:1.",
                          "Ignored a malformed permiscope-ignore comment at a.ts:2."], stats.notes())

    def test_many_malformed_markers_do_not_flood_the_report(self):
        stats = suppress.SuppressionStats(malformed=[f"a.ts:{n}" for n in range(1, 451)])
        self.assertEqual(6, len(stats.notes()))
        self.assertIn("445 more", stats.notes()[-1])

    def test_a_secret_in_the_reason_is_redacted(self):
        text = "f(1); // permiscope-ignore -- was ghp_" + "a1" * 18 + "\n"
        files = FileSet.from_mapping(pathlib.Path("/repo"), {"a.ts": text.encode()}, Config(), "test")
        f = _finding("PSC-AUTHN-004", "a.ts", 1)
        suppress.apply([f], files, Config(), baseline=None, enabled=True)
        self.assertEqual("suppressed", f.status)
        self.assertNotIn("a1a1", f.suppression)


class ConfigIgnores(_Base):
    def test_path_glob_ignore_with_reason(self):
        cfg = Config(ignore=[IgnoreEntry(rule="PSC-AUTHN-*", path="src/legacy/**", reason="legacy, tracked in SEC-12")])
        legacy = _finding("PSC-AUTHN-004", "src/legacy/old.ts", 1)
        other_rule = _finding("PSC-AUTHZ-001", "src/legacy/old.ts", 1)
        elsewhere = _finding("PSC-AUTHN-004", "src/app.ts", _line(SRC, "const f"))
        stats = suppress.apply([legacy, other_rule, elsewhere], self.files, cfg, baseline=None, enabled=True)
        self.assertEqual(("suppressed", "open", "open"), (legacy.status, other_rule.status, elsewhere.status))
        self.assertEqual("config: legacy, tracked in SEC-12", legacy.suppression)
        self.assertEqual(1, stats.config)

    def test_rule_only_ignore_matches_any_path(self):
        cfg = Config(ignore=[IgnoreEntry(rule="PSC-LIFE-003", path=None, reason="audit lives in the gateway")])
        f = _finding("PSC-LIFE-003", "src/app.ts", 2)
        suppress.apply([f], self.files, cfg, baseline=None, enabled=True)
        self.assertEqual("suppressed", f.status)


class Baseline(_Base):
    def test_roundtrip_and_status_baseline(self):
        old = [_finding("PSC-AUTHN-004", "src/app.ts", 9, fp="aaaa"), _finding("PSC-AUTHZ-001", "src/x.ts", 3, fp="bbbb")]
        path = self.tmp / ".permiscope-baseline.json"
        suppress.write_baseline(old, path)
        data = json.loads(path.read_text())
        self.assertEqual("permiscope.baseline/1", data["schema"])
        self.assertEqual({"aaaa", "bbbb"}, suppress.load_baseline(path))

        known = _finding("PSC-AUTHN-004", "src/app.ts", 12, fp="aaaa")
        new = _finding("PSC-AUTHZ-002", "src/y.ts", 1, fp="cccc")
        stats = suppress.apply([known, new], self.files, Config(), baseline=suppress.load_baseline(path), enabled=True)
        self.assertEqual(("baseline", "open"), (known.status, new.status))
        self.assertEqual(1, stats.baseline)

    @unittest.skipIf(os.name == "nt", "needs symlinks")
    def test_writing_replaces_a_link_instead_of_following_it(self):
        victim = self.tmp / "victim.txt"
        victim.write_text("precious")
        for name, target in (("existing", victim), ("dangling", self.tmp / "absent.txt")):
            path = self.tmp / name / ".permiscope-baseline.json"
            path.parent.mkdir()
            os.symlink(target, path)
            suppress.write_baseline([_finding("PSC-AUTHN-004", "a.ts", 1, fp="aaaa")], path)
            self.assertFalse(path.is_symlink())
            self.assertEqual({"aaaa"}, suppress.load_baseline(path))
            self.assertEqual([path], list(path.parent.iterdir()), "no temporary file is left behind")
        self.assertEqual("precious", victim.read_text())
        self.assertFalse((self.tmp / "absent.txt").exists())

    def test_invalid_baseline_is_a_clear_error(self):
        path = self.tmp / "bad.json"
        path.write_text('{"fingerprints": "nope"}')
        with self.assertRaises(ValueError) as cm:
            suppress.load_baseline(path)
        self.assertIn("baseline", str(cm.exception))


class Visibility(unittest.TestCase):
    FILES = {
        "src/auth.ts": """
            import jwt from 'jsonwebtoken';
            export const sign = (u) => jwt.sign({ sub: u.id }, 'a-hardcoded-signing-secret', { expiresIn: '15m' }); // permiscope-ignore PSC-AUTHN-004 -- demo
        """,
    }

    def test_suppressed_count_in_reports_and_no_suppress_flag(self):
        files = {k: textwrap.dedent(v) for k, v in self.FILES.items()}
        result = scan_files(files)
        self.addCleanup(shutil.rmtree, result.root, True)
        found = hits(result, "PSC-AUTHN-004")
        self.assertEqual(["suppressed"], [f.status for f in found])
        self.assertEqual(1, result.coverage.suppressed.get("inline"))
        self.assertTrue(any("1 finding suppressed" in n and "--no-suppress" in n for n in result.coverage.notes),
                        result.coverage.notes)
        self.assertNotIn(found[0], result.open_findings())

        revealed = scan_files(files, suppress=False)
        self.addCleanup(shutil.rmtree, revealed.root, True)
        self.assertEqual(["open"], [f.status for f in hits(revealed, "PSC-AUTHN-004")])
        self.assertEqual({}, revealed.coverage.suppressed)


if __name__ == "__main__":
    unittest.main()
