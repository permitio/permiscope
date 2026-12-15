import json
import os
import subprocess
import unittest
from unittest import mock

from tests.helpers import git_commit_all, git_init, scan_files, temp_dir, write_tree

from permiscope import engine
from permiscope import probability
from permiscope.config import load_config
from permiscope.diff import DiffResult, compare, render
from permiscope.files import FileSet


BASE_APP = {
    "package.json": '{"dependencies":{"express":"4.18.2"}}',
    "src/app.js": (
        "const app = require('express')();\n"
        "function requireAuth(req,res,next){ if (!req.user) return res.sendStatus(401); next() }\n"
        "app.use(requireAuth);\n"
        "app.get('/items/:id', async (req,res) => {\n"
        "  const item = await prisma.item.findUnique({ where: { id: req.params.id, ownerId: req.user.id } });\n"
        "  res.json(item);\n"
        "});\n"
    ),
}

HEAD_APP = {
    "package.json": '{"dependencies":{"express":"4.18.2"}}',
    "src/app.js": (
        "const app = require('express')();\n"
        "function requireAuth(req,res,next){ if (!req.user) return res.sendStatus(401); next() }\n"
        "app.get('/items/:id', async (req,res) => {\n"
        "  const item = await prisma.item.findUnique({ where: { id: req.params.id } });\n"
        "  res.json(item);\n"
        "});\n"
        "app.delete('/admin/purge', (req,res) => {\n"
        "  if (req.body.role === 'admin') return res.sendStatus(204);\n"
        "  res.sendStatus(204);\n"
        "});\n"
    ),
}

_MCP_HEADER = (
    "from mcp.server.fastmcp import FastMCP\n"
    "mcp = FastMCP('notes')\n"
    "@mcp.tool()\n"
    "def list_notes() -> list:\n"
    "    return []\n"
)
_MCP_FOOTER = "if __name__ == '__main__':\n    mcp.run()\n"

TOOLS_BASE = {"requirements.txt": "mcp==1.9.0\n", "server.py": _MCP_HEADER + _MCP_FOOTER}
TOOLS_HEAD = {
    "requirements.txt": "mcp==1.9.0\n",
    "server.py": (
        _MCP_HEADER
        + "@mcp.tool()\n"
        "def delete_note(note_id: str) -> str:\n"
        "    db.notes.delete_one({'_id': note_id})\n"
        "    return 'ok'\n"
        "@mcp.tool()\n"
        "def summarize(text: str) -> str:\n"
        "    return text[:100]\n"
        + _MCP_FOOTER
    ),
}


def rules(findings):
    return sorted(f.rule_id for f in findings)


class Compare(unittest.TestCase):
    """``compare`` on two in-memory scans; no git involved."""

    @classmethod
    def setUpClass(cls):
        cls.base = scan_files(BASE_APP)
        cls.head = scan_files(HEAD_APP)

    def test_regression_reports_new_findings_entrypoints_and_roles(self):
        diff = compare(self.base, self.head)
        self.assertEqual([], self.base.open_findings())
        self.assertEqual(["PSC-AUTHN-011", "PSC-AUTHZ-001", "PSC-AUTHZ-006"], rules(diff.new_findings))
        self.assertEqual([], diff.resolved_findings)
        self.assertEqual(["DELETE /admin/purge"], [e.id for e in diff.new_entrypoints])
        self.assertEqual([], diff.removed_entrypoints)
        self.assertEqual(["admin"], diff.new_roles)
        self.assertEqual([], diff.new_high_impact_tools)

    def test_dropped_middleware_and_scope_mark_the_entrypoint_weakened(self):
        diff = compare(self.base, self.head)
        self.assertEqual(
            [{"id": "GET /items/:id", "file": "src/app.js", "change": "authn enforced→none, authz scoped-query→none"}],
            diff.weakened_entrypoints,
        )

    def test_fix_reports_resolved_findings_and_removed_entrypoints(self):
        diff = compare(self.head, self.base)
        self.assertEqual([], diff.new_findings)
        self.assertEqual(["PSC-AUTHN-011", "PSC-AUTHZ-001", "PSC-AUTHZ-006"], rules(diff.resolved_findings))
        self.assertEqual(["DELETE /admin/purge"], [e.id for e in diff.removed_entrypoints])
        self.assertEqual([], diff.weakened_entrypoints, "a stronger entrypoint is not weakened")
        self.assertEqual([], diff.new_roles)

    def test_identical_scans_have_an_empty_diff(self):
        diff = compare(self.head, scan_files(HEAD_APP))
        self.assertEqual(DiffResult().to_dict(), diff.to_dict())

    def test_findings_that_only_moved_down_the_file_are_not_new(self):
        shifted = {k: ("// header\n// more header\n" + v if k.endswith(".js") else v) for k, v in HEAD_APP.items()}
        moved = scan_files(shifted)
        self.assertEqual(
            [f.location.line + 2 for f in self.head.open_findings()],
            [f.location.line for f in moved.open_findings()],
        )
        diff = compare(self.head, moved)
        self.assertEqual([], diff.new_findings)
        self.assertEqual([], diff.resolved_findings)

    def test_a_second_copy_of_a_known_finding_is_new(self):
        line = "  req.user = jwt.decode(req.token);\n"
        jwt_app = {"package.json": '{"dependencies":{"jsonwebtoken":"9.0.2"}}',
                   "a.js": "const jwt = require('jsonwebtoken');\nfunction auth(req, res, next) {\n" + line + "  next();\n}\n"}
        twice = {**jwt_app, "a.js": jwt_app["a.js"] + "function auth2(req, res, next) {\n" + line + "  next();\n}\n"}
        diff = compare(scan_files(jwt_app), scan_files(twice))
        self.assertEqual([("PSC-AUTHN-001", 7)], [(f.rule_id, f.location.line) for f in diff.new_findings])
        self.assertEqual([], diff.resolved_findings)
        self.assertEqual(["PSC-AUTHN-001"], rules(compare(scan_files(twice), scan_files(jwt_app)).resolved_findings))

    def test_findings_whose_lines_share_a_long_prefix_are_told_apart(self):
        read = "  const r = await prisma.invoiceWithAVeryLongModelNameForThisTest.findUnique({ where: { id: req.params."
        def app(*lines):
            return {**HEAD_APP, "src/app.js": HEAD_APP["src/app.js"] + "app.get('/long/:id', async (req, res) => {\n"
                    + "".join(read + x + " } });\n" for x in lines) + "});\n"}
        diff = compare(scan_files(app("id")), scan_files(app("id", "id2")))
        self.assertEqual(["PSC-AUTHZ-001"], rules(diff.new_findings))

    def test_a_finding_suppressed_by_the_branch_is_listed_not_resolved(self):
        def marked(reason):
            return {**HEAD_APP, "src/app.js": HEAD_APP["src/app.js"].replace(
                "where: { id: req.params.id } });", "where: { id: req.params.id } }); // permiscope-ignore" + reason)}
        head = scan_files(marked(" PSC-AUTHZ-001 -- accepted"))
        existing = compare(self.head, head)
        self.assertEqual(["PSC-AUTHZ-001"], rules(existing.newly_suppressed))
        self.assertEqual([], existing.resolved_findings)
        self.assertEqual([], existing.new_findings)
        added = compare(self.base, head)
        self.assertEqual(["PSC-AUTHZ-001"], rules(added.newly_suppressed), "new and suppressed at once")
        self.assertNotIn("PSC-AUTHZ-001", rules(added.new_findings))
        self.assertEqual([], compare(head, scan_files(marked(" PSC-AUTHZ-001 -- reworded"))).newly_suppressed,
                         "a suppression that was already there")
        self.assertEqual(1, existing.suppressed)

    def test_entrypoints_are_paired_by_file_when_services_share_a_route(self):
        safe, open_route = BASE_APP["src/app.js"], HEAD_APP["src/app.js"].split("app.delete")[0]
        pair = {"package.json": BASE_APP["package.json"], "svc-a/app.js": safe, "svc-b/app.js": safe}
        base = scan_files(pair)
        diff = compare(base, scan_files({**pair, "svc-a/app.js": open_route}))
        self.assertEqual([("GET /items/:id", "svc-a/app.js")], [(w["id"], w["file"]) for w in diff.weakened_entrypoints])
        diff = compare(base, scan_files({**pair, "svc-c/app.js": safe}))
        self.assertEqual([("GET /items/:id", "svc-c/app.js")], [(e.id, e.file) for e in diff.new_entrypoints])
        moved = compare(scan_files(BASE_APP), scan_files({"package.json": BASE_APP["package.json"], "lib/app.js": open_route}))
        self.assertEqual(["lib/app.js"], [w["file"] for w in moved.weakened_entrypoints], "a moved route keeps its history")
        self.assertEqual(([], []), (moved.new_entrypoints, moved.removed_entrypoints))

    def test_a_moved_route_keeps_its_findings_but_not_a_secret(self):
        pkg = {"package.json": self.PKG}
        key = "const jwt = require('jsonwebtoken');\njwt.sign({{ a: 1 }}, '{}', {{ expiresIn: '1h' }});\n"
        route = HEAD_APP["src/app.js"]
        base = scan_files({**pkg, "a.js": route + key.format("made-up-key-1")})
        moved = compare(base, scan_files({**pkg, "b.js": route + key.format("made-up-key-2")}))
        # PSC-AUTHZ-006 names no entrypoint here, so without a rename from git nothing ties the two findings together.
        self.assertEqual(["PSC-AUTHN-004", "PSC-AUTHZ-006"], rules(moved.new_findings))
        self.assertEqual(["PSC-AUTHN-004", "PSC-AUTHZ-006"], rules(moved.resolved_findings))
        rewritten = compare(base, scan_files({**pkg, "b.js": route.replace("{ id: req.params.id }", "{ id: req.params.id, x: 1 }")}))
        self.assertIn("PSC-AUTHZ-001", rules(rewritten.new_findings), "another query is another finding")

    PKG = '{"dependencies":{"express":"4.18.2","jsonwebtoken":"9.0.2"}}'

    def test_findings_in_a_file_that_head_cannot_parse_are_not_resolved(self):
        app = ("import jwt\n\n\ndef user(token):\n    return jwt.decode(token, options={'verify_signature': False})\n")
        base = scan_files({"requirements.txt": "pyjwt==2.9.0\n", "auth.py": app, "other.py": app})
        head = scan_files({"requirements.txt": "pyjwt==2.9.0\n", "auth.py": app + "match ! x:\n", "other.py": "x = 1\n"})
        self.assertEqual({"auth.py", "other.py"}, {f.location.path for f in base.open_findings()})
        diff = compare(base, head)
        self.assertEqual({"other.py"}, {f.location.path for f in diff.resolved_findings})
        self.assertEqual(1, len(diff.not_analyzed))
        for fmt in ("terminal", "md", "json"):
            with self.subTest(fmt=fmt):
                self.assertIn("auth.py: ", render(diff, fmt))
        self.assertNotIn("ould not be", render(compare(base, base), "terminal"))

    def test_new_destructive_tool_is_high_impact_but_a_read_only_tool_is_not(self):
        base, head = scan_files(TOOLS_BASE), scan_files(TOOLS_HEAD)
        diff = compare(base, head)
        self.assertEqual(["TOOL delete_note", "TOOL summarize"], sorted(e.id for e in diff.new_entrypoints))
        self.assertEqual(["TOOL delete_note"], [e.id for e in diff.new_high_impact_tools])
        self.assertIn("destructive", diff.new_high_impact_tools[0].capabilities)
        self.assertEqual([], compare(head, scan_files(TOOLS_HEAD)).new_high_impact_tools)


class Render(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.diff = compare(scan_files(BASE_APP), scan_files(HEAD_APP))

    def test_json_round_trips_to_dict(self):
        data = json.loads(render(self.diff, "json"))
        self.assertEqual(self.diff.to_dict(), data)
        self.assertEqual(
            {"min_probability", "below_minimum", "new_findings", "resolved_findings", "newly_suppressed", "suppressed",
             "new_entrypoints", "removed_entrypoints", "weakened_entrypoints", "new_roles", "new_high_impact_tools",
             "not_analyzed"},
            set(data),
        )
        self.assertEqual("role", data["new_entrypoints"][0]["authz"])

    def test_markdown_lists_new_findings_and_weakened_entrypoints(self):
        md = render(self.diff, "md")
        self.assertTrue(md.startswith("# Permiscope diff\n"))
        self.assertIn("- New findings: **3**", md)
        self.assertIn("- Resolved: **0**", md)
        self.assertIn("- Weakened entrypoints: **1**", md)
        self.assertIn("- New roles: `admin`", md)
        self.assertIn("## Weakened entrypoints", md)
        self.assertIn("- `GET /items/:id` — authn enforced→none, authz scoped-query→none", md)
        for f in self.diff.new_findings:
            self.assertIn(f"- `{f.rule_id}` **{f.severity}** `{f.location.path}:{f.location.line}` — {f.title}", md)
        self.assertNotIn("_None_", md)

    def test_terminal_has_counts_and_detail_sections(self):
        out = render(self.diff, "terminal")
        for line in ("New findings: 3", "Resolved findings: 0", "New entrypoints: 1", "Removed entrypoints: 0",
                     "Weakened entrypoints: 1", "New roles: admin", "New high-impact tools: 0"):
            self.assertIn(line + "\n", out)
        self.assertIn("  GET /items/:id (src/app.js): authn enforced→none, authz scoped-query→none", out)
        self.assertIn("  DELETE /admin/purge authn=none authz=role (src/app.js:", out)
        authz = next(f for f in self.diff.new_findings if f.rule_id == "PSC-AUTHZ-001")
        self.assertIn(f"  {authz.severity.upper()} PSC-AUTHZ-001 src/app.js:{authz.location.line} {authz.title}", out)
        self.assertEqual(out, render(self.diff, None), "terminal is the default format")
        self.assertEqual(out, render(self.diff, "TERMINAL"))

    def test_every_format_lists_newly_suppressed_findings_with_their_reason(self):
        files = {**HEAD_APP, "src/app.js": HEAD_APP["src/app.js"].replace(
            "where: { id: req.params.id } });", "where: { id: req.params.id } }); // permiscope-ignore PSC-AUTHZ-001 -- ok'd")}
        diff = compare(scan_files(HEAD_APP), scan_files(files))
        out = render(diff, "terminal")
        self.assertIn("Newly suppressed findings: 1 (1 suppressed in total)\n", out)
        self.assertIn("  HIGH PSC-AUTHZ-001 src/app.js:4 ", out)
        self.assertIn("inline: ok'd", out)
        md = render(diff, "md")
        self.assertIn("- Newly suppressed: **1** (1 in total)", md)
        self.assertIn("## Newly suppressed findings", md)
        self.assertIn("inline: ok'd", md)
        data = json.loads(render(diff, "json"))
        self.assertEqual([("PSC-AUTHZ-001", "suppressed")],
                         [(f["rule_id"], f["status"]) for f in data["newly_suppressed"]])
        self.assertEqual(1, data["suppressed"])

    def test_findings_hidden_by_a_minimum_probability_are_counted(self):
        diff = compare(scan_files(BASE_APP), scan_files(HEAD_APP))
        diff.filter_new(None)
        self.assertEqual((0, 3), (diff.below_minimum, len(diff.new_findings)))
        self.assertNotIn("new finding(s) below", render(diff, "terminal") + render(diff, "md"))
        low, high = min(diff.new_findings, key=probability.effective), max(diff.new_findings, key=probability.effective)
        diff.filter_new(probability.effective(low) + 0.001)
        self.assertEqual((1, 2), (diff.below_minimum, len(diff.new_findings)))
        self.assertIn(high, diff.new_findings)
        self.assertNotIn(low, diff.new_findings)
        for fmt in ("terminal", "md"):
            self.assertIn("1 new finding(s) below the", render(diff, fmt))

    def test_a_finding_that_was_suppressed_at_the_base_is_new_when_it_opens(self):
        suppressed = {**HEAD_APP, "src/app.js": HEAD_APP["src/app.js"].replace(
            "where: { id: req.params.id } });", "where: { id: req.params.id } }); // permiscope-ignore PSC-AUTHZ-001 -- later")}
        diff = compare(scan_files(suppressed), scan_files(HEAD_APP))
        self.assertEqual(["PSC-AUTHZ-001"], [f.rule_id for f in diff.new_findings])
        self.assertEqual([], diff.resolved_findings)

    def test_empty_diff_renders_placeholders(self):
        md = render(DiffResult(), "md")
        self.assertIn("_None_", md)
        self.assertIn("- New roles: —", md)
        self.assertNotIn("## Weakened entrypoints", md)
        out = render(DiffResult(), "terminal")
        self.assertIn("New roles: —", out)
        self.assertNotIn("New findings:\n", out)
        self.assertTrue(out.endswith("New high-impact tools: 0\n"))


def _commit_pair(first, second):
    tmp = temp_dir("psc-diff-")
    write_tree(tmp, first)
    git_init(tmp)
    git_commit_all(tmp, "first")
    sha = subprocess.run(
        ["git", "-C", str(tmp), "rev-parse", "HEAD"], capture_output=True, text=True, check=True,
    ).stdout.strip()
    (tmp / "src" / "app.js").unlink()
    write_tree(tmp, second)
    git_commit_all(tmp, "second")
    return tmp, sha


class DiffAgainstGit(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "needs an executable hook")
    def test_the_developers_git_settings_do_not_reach_test_repositories(self):
        tmp = temp_dir("psc-gitcfg-")
        hook = tmp / "hooks" / "pre-commit"
        hook.parent.mkdir()
        hook.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        hook.chmod(0o755)
        (tmp / "gitconfig").write_text(f"[commit]\n\tgpgsign = true\n[gpg]\n\tprogram = /usr/bin/false\n"
                                       f"[core]\n\thooksPath = {hook.parent}\n", encoding="utf-8")
        with mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": str(tmp / "gitconfig")}):
            repo, sha = _commit_pair(BASE_APP, HEAD_APP)
        self.assertEqual(40, len(sha))

    def test_base_read_from_git_revision_matches_a_directory_scan(self):
        tmp, base_sha = _commit_pair(BASE_APP, HEAD_APP)
        config = load_config(tmp, None)
        base_result = engine.scan(tmp, config=config, fileset=FileSet.from_git_revision(tmp, base_sha, config))
        head_result = engine.scan(tmp, config=config)
        self.assertEqual(
            compare(scan_files(BASE_APP), scan_files(HEAD_APP)).to_dict(),
            compare(base_result, head_result).to_dict(),
        )

    def test_cli_gates_on_new_findings_only(self):
        from tests.test_cli import run_cli
        tmp, base_sha = _commit_pair(BASE_APP, HEAD_APP)
        code, out, err = run_cli("diff", str(tmp), "--base", base_sha, "--fail-on", "high")
        self.assertEqual(1, code, err)
        self.assertIn("New findings: 3", out)
        code, out, _ = run_cli("diff", str(tmp), "--base", "HEAD", "--fail-on", "low", "--min-confidence", "low")
        self.assertEqual(0, code, "nothing is new relative to HEAD itself")
        self.assertIn("New findings: 0", out)

        fixed, vuln_sha = _commit_pair(HEAD_APP, BASE_APP)
        code, out, err = run_cli("diff", str(fixed), "--base", vuln_sha, "--fail-on", "low", "--format", "json")
        self.assertEqual(0, code, err)
        data = json.loads(out)
        self.assertEqual([], data["new_findings"])
        self.assertEqual(3, len(data["resolved_findings"]))

    def test_cli_drops_new_findings_below_a_minimum_probability(self):
        from tests.test_cli import run_cli
        tmp, base_sha = _commit_pair(BASE_APP, HEAD_APP)
        found = sorted(probability.effective(f) for f in compare(scan_files(BASE_APP), scan_files(HEAD_APP)).new_findings)
        code, out, err = run_cli("diff", str(tmp), "--base", base_sha, "--format", "json", "--min-probability", f"{found[0] + 0.001:.4f}")
        self.assertEqual(0, code, err)
        data = json.loads(out)
        self.assertEqual((1, 2), (data["below_minimum"], len(data["new_findings"])))

    def test_cli_compares_with_the_merge_base_of_a_branch_that_is_behind(self):
        from tests.test_cli import git, run_cli
        tmp = write_tree(temp_dir("psc-diff-"), {**HEAD_APP, ".permiscope.json": '{"public_paths": ["/health"]}'})
        git(tmp, "init", "-q", "-b", "trunk")
        git(tmp, "add", ".")
        git(tmp, "commit", "-q", "-m", "base")
        git(tmp, "switch", "-q", "-c", "feature")
        write_tree(tmp, {"README.md": "hi\n"})
        git(tmp, "add", ".")
        git(tmp, "commit", "-q", "-m", "docs")
        git(tmp, "switch", "-q", "trunk")
        write_tree(tmp, {**BASE_APP, ".permiscope.json": "{}"})
        git(tmp, "commit", "-q", "-am", "fix the routes and drop a setting")
        git(tmp, "switch", "-q", "feature")
        code, out, err = run_cli("diff", str(tmp), "--base", "trunk", "--fail-on", "low")
        self.assertEqual((0, ""), (code, err), out)
        self.assertIn("New findings: 0\n", out)
        self.assertIn("Weakened entrypoints: 0\n", out, "the settings come from the merge base too")
        write_tree(tmp, {"src/more.js": HEAD_APP["src/app.js"]})
        self.assertEqual(1, run_cli("diff", str(tmp), "--base", "trunk", "--fail-on", "high")[0],
                         "what the branch itself adds is still new")

    def test_cli_compares_with_the_ref_itself_when_there_is_no_merge_base(self):
        from tests.test_cli import git, run_cli
        tmp = write_tree(temp_dir("psc-diff-"), BASE_APP)
        git(tmp, "init", "-q", "-b", "trunk")
        git(tmp, "add", ".")
        git(tmp, "commit", "-q", "-m", "base")
        git(tmp, "switch", "-q", "--orphan", "other")
        write_tree(tmp, HEAD_APP)
        git(tmp, "add", ".")
        git(tmp, "commit", "-q", "-m", "unrelated history")
        code, out, err = run_cli("diff", str(tmp), "--base", "trunk", "--fail-on", "high")
        self.assertEqual(1, code)
        self.assertIn("New findings: 3", out)
        self.assertIn("no merge base of trunk and HEAD", err)
        self.assertEqual("", run_cli("diff", str(tmp), "--base", "trunk", "-q")[2])

    MOVED_APP = {
        "package.json": '{"dependencies":{"express":"4.18.2","jsonwebtoken":"9.0.2"}}',
        "src/app.js": HEAD_APP["src/app.js"] + "const jwt = require('jsonwebtoken');\njwt.sign({ a: 1 }, 'made-up-key-1', { expiresIn: '1h' });\n",
    }

    def test_cli_does_not_report_the_findings_of_a_renamed_file_as_new(self):
        from tests.test_cli import git, run_cli
        app = self.MOVED_APP["src/app.js"]
        tmp, _ = _commit_pair(BASE_APP, self.MOVED_APP)

        def diff():
            code, out, err = run_cli("diff", str(tmp), "--base", "HEAD", "--format", "json", "--fail-on", "low")
            data = json.loads(out)
            self.assertEqual(code, 1 if data["new_findings"] else 0, err)
            return ([(f["rule_id"], f["location"]["path"]) for f in data["new_findings"]],
                    [f["rule_id"] for f in data["resolved_findings"]])

        git(tmp, "mv", "src/app.js", "src/server.js")
        self.assertEqual(([], []), diff(), "staged")
        self.assertEqual(([], []), self.renamed_and_committed(tmp, run_cli), "committed")
        # A renamed file that also changed: its old findings stay known, and what it adds is new.
        added = "app.get('/orders/:id', async (req, res) => {\n  res.json(await prisma.order.findUnique({ where: { id: req.params.id } }));\n});\n"
        git(tmp, "mv", "src/server.js", "src/main.js")
        write_tree(tmp, {"src/main.js": app + added})
        git(tmp, "add", ".")
        new, resolved = diff()
        self.assertEqual({("PSC-AUTHZ-001", "src/main.js"), ("PSC-AUTHN-011", "src/main.js")},
                         {n for n in new if n[0] != "PSC-AUTHN-004"})
        self.assertLessEqual(set(resolved), {"PSC-AUTHN-004"})
        # Another key under the same masked snippet is another finding.
        write_tree(tmp, {"src/main.js": app.replace("made-up-key-1", "made-up-key-2")})
        git(tmp, "add", ".")
        self.assertEqual(([("PSC-AUTHN-004", "src/main.js")], ["PSC-AUTHN-004"]), diff())

    def renamed_and_committed(self, tmp, run_cli):
        git_commit_all(tmp, "rename")
        data = json.loads(run_cli("diff", str(tmp), "--base", "HEAD~1", "--format", "json")[1])
        return data["new_findings"], data["resolved_findings"]

    def test_cli_reports_a_copied_or_replaced_file(self):
        from tests.test_cli import run_cli
        tmp, _ = _commit_pair(BASE_APP, HEAD_APP)
        write_tree(tmp, {"src/copy.js": HEAD_APP["src/app.js"]})
        code, out, _ = run_cli("diff", str(tmp), "--base", "HEAD", "--fail-on", "high")
        self.assertEqual(1, code, "the original is still there, so the copy adds findings")
        self.assertIn("New findings: 3", out)

    def test_unknown_base_ref_is_a_usage_error(self):
        from tests.test_cli import run_cli
        tmp, _ = _commit_pair(BASE_APP, HEAD_APP)
        code, out, err = run_cli("diff", str(tmp), "--base", "no-such-ref")
        self.assertEqual(2, code)
        self.assertEqual("", out)
        self.assertIn("no-such-ref", err)

    def test_not_git_repo_errors_exit_2(self):
        from tests.test_cli import run_cli
        tmp = temp_dir("psc-nongit-")
        write_tree(tmp, BASE_APP)
        code, _, err = run_cli("diff", str(tmp), "--base", "HEAD")
        self.assertEqual(2, code)
        self.assertIn("git", err.lower())


if __name__ == "__main__":
    unittest.main()
