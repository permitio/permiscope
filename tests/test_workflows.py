"""Facts about .github/ that the required checks and releases depend on."""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from tests.helpers import ROOT, SCRIPTS

WORKFLOWS = ROOT / ".github" / "workflows"
# The branch rules on main name these checks. Renaming one blocks every pull request until the rules change too.
REQUIRED_CHECKS = {
    "CI", "action", "build", "dogfood-examples", "lint", "package", "test (macos-latest, 3.14)",
    "test (ubuntu-24.04, 3.9)", "test (ubuntu-latest, 3.14)", "test (windows-latest, 3.14)",
}


def _script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / ".github" / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _jobs(path):
    """Job id to the text of its block, for a workflow indented by two spaces."""
    text = path.read_text(encoding="utf-8")
    body = text[re.search(r"^jobs:\n", text, re.M).end():]
    parts = re.split(r"^  ([a-z][a-z0-9-]*):\n", body, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def _workflows():
    return sorted(WORKFLOWS.glob("*.yml"))


class Workflows(unittest.TestCase):
    def test_ci_needs_every_other_job(self):
        jobs = _jobs(WORKFLOWS / "ci.yml")
        needs = re.search(r"^    needs: \[(.*)\]$", jobs["ci"], re.M).group(1).split(", ")
        self.assertEqual(sorted(set(jobs) - {"ci"}), sorted(needs))
        self.assertIn("    if: always()\n", jobs["ci"])

    def test_required_check_names_are_kept(self):
        names = set()
        for block in _jobs(WORKFLOWS / "ci.yml").values():
            name = re.search(r"^    name: (.*)$", block, re.M).group(1)
            legs = re.findall(r"- \{ label: ([\w.-]+), os: [\w.-]+, python-version: \"([\d.]+)\" \}", block)
            names.update(f"test ({label}, {python})" for label, python in legs) if legs else names.add(name)
        self.assertLessEqual(REQUIRED_CHECKS, names)

    def test_every_job_has_a_timeout_its_own_permissions_and_a_pinned_image(self):
        for path in _workflows():
            self.assertIn("\npermissions: {}\n", path.read_text(encoding="utf-8"), path.name)
            for job, block in _jobs(path).items():
                with self.subTest(workflow=path.name, job=job):
                    self.assertRegex(block, r"(?m)^    permissions:")
                    if re.search(r"(?m)^    uses: \./", block):
                        continue  # the called workflow's jobs set these
                    self.assertRegex(block, r"(?m)^    timeout-minutes: \d+$")
                    images = re.findall(r"(?m)^    runs-on: (\S.*)$", block) + re.findall(r"\bos: ([\w.-]+)", block)
                    self.assertTrue(images)
                    self.assertFalse([i for i in images if i.endswith("-latest")], images)

    def test_every_step_stops_at_the_first_error(self):
        """A job's `defaults: run:` replaces the workflow's, so a job that has one must name the shell again."""
        shell = "shell: bash --noprofile --norc -euo pipefail {0}\n"
        for path in _workflows():
            self.assertIn(f"\ndefaults:\n  run:\n    {shell}", path.read_text(encoding="utf-8"), path.name)
            for job, block in _jobs(path).items():
                if "\n    defaults:\n" in block:
                    with self.subTest(workflow=path.name, job=job):
                        self.assertIn(f"\n        {shell}", block)

    def test_a_pull_request_gets_one_run_from_its_tip_whatever_its_base(self):
        text = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("\non:\n  push:\n    branches: [main]\n  pull_request:\n  workflow_dispatch:\n", text)
        self.assertIn(
            "\nconcurrency:\n"
            "  group: ${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref || github.sha }}\n"
            "  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n", text)
        for path in _workflows():
            text = path.read_text(encoding="utf-8")
            with self.subTest(workflow=path.name):
                if path.name != "ci.yml":
                    self.assertNotRegex(text, r"(?m)^  pull_request:")
                if re.search(r"(?m)^  workflow_call:", text):
                    # A called workflow has its caller's name, so the same group would cancel the run that called it.
                    self.assertNotIn("\nconcurrency:", text)
                # A cancelled run stops, except for the gate, which must fail instead of being skipped.
                always = [job for job, block in _jobs(path).items() if re.search(r"(?m)^ +if: .*always\(\)", block)]
                self.assertEqual(["ci"] if path.name == "ci.yml" else [], always)

    def test_a_release_waits_for_ci_and_the_security_scans(self):
        jobs = _jobs(WORKFLOWS / "release.yml")
        self.assertIn("    uses: ./.github/workflows/security.yml", jobs["security"])
        self.assertIn("    needs: [build, security]\n", jobs["attest"])
        self.assertIn("    needs: attest\n", jobs["github-release"])
        self.assertIn('gh run list --workflow ci.yml --branch main --commit "$commit" --status success', jobs["build"])
        self.assertIn("sbom-path: sbom/permiscope.cdx.json", jobs["attest"])

    def test_a_caller_grants_what_the_called_workflow_needs(self):
        """GitHub refuses the whole run when a called job asks for a permission its caller does not grant."""
        def grants(block):
            found = re.search(r"(?m)^    permissions:\n((?:      .*\n)+)", block)
            return set(re.findall(r"(?m)^      ([\w-]+: \w+)", found.group(1))) if found else set()

        calls = 0
        for path in _workflows():
            for job, block in _jobs(path).items():
                called = re.search(r"(?m)^    uses: \./(\S+)", block)
                if called:
                    calls += 1
                    needed = set().union(*(grants(b) for b in _jobs(ROOT / called.group(1)).values()))
                    self.assertTrue(needed)
                    self.assertLessEqual(needed, grants(block), f"{path.name}: {job}")
        self.assertTrue(calls)

    def test_remote_actions_are_pinned_and_each_has_one_pin(self):
        pins = {}
        for path in [*_workflows(), ROOT / "action.yml"]:
            for action in re.findall(r"uses: (.*)", path.read_text(encoding="utf-8")):
                if action.startswith("./"):
                    continue
                with self.subTest(file=path.name, action=action):
                    self.assertRegex(action, r"^[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$")
                name, _, ref = action.partition("@")
                pins.setdefault(name, set()).add(ref)
        self.assertTrue(pins)
        self.assertEqual({}, {name: refs for name, refs in pins.items() if len(refs) > 1})

    def test_developer_tool_pins_agree(self):
        """Dependabot leaves uv alone, because its version is also the checksum of the release build's uv."""
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        locked = dict(re.findall(r'^name = "([\w-]+)"\nversion = "([\w.]+)"', (ROOT / "uv.lock").read_text(encoding="utf-8"),
                                 re.M))
        tools = dict(re.findall(r'^  "([\w-]+)==([\w.]+)",$', pyproject, re.M))
        self.assertIn("uv", tools)
        self.assertEqual(tools, {name: locked.get(name) for name in tools})
        hooks = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
        for rev in re.findall(r"^    rev: (.*)$", hooks, re.M):
            self.assertRegex(rev, r"^[0-9a-f]{40} # frozen: v\d+\.\d+\.\d+$")
        gitleaks = re.search(r"gitleaks/gitleaks\n    rev: \S+ # frozen: v([\d.]+)", hooks).group(1)
        self.assertEqual(gitleaks, _script("scan_secrets").VERSION)
        release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        self.assertEqual([tools["uv"]], re.findall(r"checksum: [0-9a-f]{64} # uv ([\d.]+),", release))

    def test_pull_request_runs_have_no_privileged_trigger(self):
        for path in _workflows():
            self.assertNotRegex(path.read_text(encoding="utf-8"), r"(?m)^  (pull_request_target|workflow_run|issue_comment):")


class CiGate(unittest.TestCase):
    def run_gate(self, needs, may_skip=""):
        env = {"NEEDS": needs if isinstance(needs, str) else json.dumps(needs), "MAY_SKIP": may_skip}
        out = io.StringIO()
        with mock.patch.dict(os.environ, env), contextlib.redirect_stdout(out):
            code = _script("ci_gate").main()
        return code, out.getvalue()

    def test_passes_only_when_every_job_succeeded(self):
        self.assertEqual(0, self.run_gate({"lint": {"result": "success"}, "test": {"result": "success"}})[0])
        for result in ("failure", "cancelled", "skipped", "", "neutral"):
            with self.subTest(result=result):
                code, out = self.run_gate({"lint": {"result": "success"}, "test": {"result": result}})
                self.assertEqual(1, code)
                self.assertIn(f"test: {result}", out)

    def test_only_a_listed_job_may_be_skipped(self):
        needs = {"lint": {"result": "success"}, "dependency-review": {"result": "skipped"}}
        self.assertEqual(0, self.run_gate(needs, "dependency-review")[0])
        self.assertEqual(1, self.run_gate(needs, "lint")[0])
        needs["dependency-review"]["result"] = "failure"
        self.assertEqual(1, self.run_gate(needs, "dependency-review")[0])

    def test_unreadable_or_empty_results_do_not_pass(self):
        for needs in ("", "[]", "null", "not json", '{"lint": {}}', "{}"):
            with self.subTest(needs=needs):
                self.assertEqual(2, self.run_gate(needs)[0])


class RunTests(unittest.TestCase):
    def outcome(self, body, may_skip=False, minimum=1):
        """The exit code and the output for a run of one test that calls `body`, with the real runner."""
        script = _script("run_tests")
        suite = unittest.TestSuite([unittest.FunctionTestCase(body)] if body else [])
        result = unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        out = io.StringIO()
        with mock.patch.object(script, "MIN_TESTS", minimum), contextlib.redirect_stdout(out):
            return script.outcome(result, may_skip), out.getvalue()

    def test_passes_when_enough_tests_passed(self):
        self.assertEqual((0, ""), self.outcome(lambda: None))

    def test_a_failed_test_fails(self):
        self.assertEqual(1, self.outcome(lambda: self.fail("planted"))[0])

    def test_a_skipped_test_fails_unless_skips_are_allowed(self):
        code, out = self.outcome(lambda: self.skipTest("no bash"))
        self.assertEqual(1, code)
        self.assertIn("was skipped: no bash", out)
        self.assertEqual(0, self.outcome(lambda: self.skipTest("no bash"), may_skip=True)[0])

    def test_too_few_tests_do_not_pass(self):
        self.assertEqual(2, self.outcome(None)[0])
        self.assertEqual(2, self.outcome(lambda: None, minimum=2)[0])


class ScanSecrets(unittest.TestCase):
    def setUp(self):
        self.scan = _script("scan_secrets")

    def test_scans_the_pull_request_or_the_whole_history(self):
        base, head = "a" * 40, "b" * 40
        self.assertEqual(f"{base}..{head}", self.scan.log_opts({"BASE_SHA": base, "HEAD_SHA": head}))
        self.assertEqual("HEAD", self.scan.log_opts({"BASE_SHA": "", "HEAD_SHA": ""}))
        self.assertEqual("HEAD", self.scan.log_opts({}))
        for bad in ("main", "--all", "a" * 39, "A" * 40):
            with self.subTest(sha=bad), self.assertRaises(ValueError):
                self.scan.log_opts({"BASE_SHA": base, "HEAD_SHA": bad})

    def test_a_scan_that_found_nothing_to_look_at_does_not_pass(self):
        ok = "6:45PM INF 5 commits scanned.\n6:45PM INF no leaks found\n"
        self.assertEqual(0, self.scan.outcome(0, ok))
        self.assertEqual(1, self.scan.outcome(self.scan.LEAKS_FOUND, ok))
        self.assertEqual(2, self.scan.outcome(1, ok))
        self.assertEqual(2, self.scan.outcome(0, ""))
        self.assertEqual(2, self.scan.outcome(0, "6:45PM ERR [git] fatal: ambiguous argument\n" + ok))

    def test_a_range_without_commits_is_refused(self):
        for shallow, count in (("true", "5"), ("false", "0")):
            with self.subTest(shallow=shallow), mock.patch.object(self.scan, "git", side_effect=[shallow, count]):
                with self.assertRaises(ValueError):
                    self.scan.require_commits("HEAD")
        with mock.patch.object(self.scan, "git", side_effect=["false", "1"]):
            self.scan.require_commits("HEAD")

    def test_only_the_pinned_archive_is_installed(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            info = tarfile.TarInfo("gitleaks")
            info.size = 2
            tar.addfile(info, io.BytesIO(b"ok"))
        archive = buffer.getvalue()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                self.scan.install(archive, Path(tmp))
            with mock.patch.object(self.scan, "SHA256", hashlib.sha256(archive).hexdigest()):
                self.assertEqual(b"ok", self.scan.install(archive, Path(tmp)).read_bytes())

    def test_a_scan_that_cannot_start_exits_2(self):
        with mock.patch.object(self.scan, "git", side_effect=subprocess.CalledProcessError(128, "git")), \
                mock.patch.dict(os.environ, {"BASE_SHA": "", "HEAD_SHA": ""}), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(2, self.scan.main())


class AuditDependencies(unittest.TestCase):
    NPM_OK = {"metadata": {"dependencies": {"total": 3}}, "vulnerabilities": {}}
    UV_OK = {"summary": {"audited_packages": 3}, "vulnerabilities": []}

    def setUp(self):
        self.audit = _script("audit_dependencies")

    def npm(self, severity, fix):
        via = [{"title": "Reads\nfiles"}, "other"]
        return {**self.NPM_OK, "vulnerabilities": {
            "pkg": {"severity": severity, "fixAvailable": fix, "range": "<2", "via": via}}}

    def run_audit(self, npm, uv=None, gate="true"):
        out = io.StringIO()
        with mock.patch.object(self.audit, "run_json", side_effect=[npm, self.UV_OK if uv is None else uv]), \
                mock.patch.dict(os.environ, {"GATE": gate}), contextlib.redirect_stdout(out):
            return self.audit.main(), out.getvalue()

    def test_a_fixable_high_or_critical_vulnerability_fails(self):
        for severity in ("high", "critical"):
            code, out = self.run_audit(self.npm(severity, {"name": "pkg", "version": "2.0.0"}))
            self.assertEqual(1, code)
            self.assertIn("::error title=Dependency audit::site: pkg <2", out)
            self.assertIn("Reads files", out)

    def test_the_rest_are_warnings(self):
        for severity, fix in (("high", False), ("moderate", True), ("low", False)):
            code, out = self.run_audit(self.npm(severity, fix))
            self.assertEqual(0, code)
            self.assertIn("::warning", out)
        tool = {"dependency": {"name": "t", "version": "1"}, "id": "GHSA-x", "fix_versions": ["2"], "summary": "bad"}
        code, out = self.run_audit(self.NPM_OK, {**self.UV_OK, "vulnerabilities": [tool]})
        self.assertEqual((0, True), (code, "::warning title=Dependency audit::tools: t 1 GHSA-x (fixed in 2) bad" in out))

    def test_a_scheduled_run_warns_but_still_fails_when_incomplete(self):
        self.assertEqual(0, self.run_audit(self.npm("critical", True), gate="false")[0])
        self.assertEqual(2, self.run_audit({"message": "no network", "error": {}}, gate="false")[0])

    def test_an_audit_of_nothing_does_not_pass(self):
        for npm in ({}, [], None, {"metadata": {"dependencies": {"total": 0}}, "vulnerabilities": {}}):
            self.assertEqual(2, self.run_audit(npm)[0])
        for uv in ({}, [], {"summary": {"audited_packages": 0}, "vulnerabilities": []}):
            self.assertEqual(2, self.run_audit(self.NPM_OK, uv)[0])

    def test_output_that_is_not_a_report_does_not_pass(self):
        done = subprocess.CompletedProcess(["npm"], 1, stdout="npm error code ECONNREFUSED")
        with mock.patch.object(self.audit.subprocess, "run", return_value=done), self.assertRaises(self.audit.Incomplete):
            self.audit.run_json(["npm", "audit", "--json"], ROOT)


class CheckDist(unittest.TestCase):
    ENGINE = "plugins/permiscope/skills/permiscope/scripts/permiscope/"

    def setUp(self):
        self.check = _script("check_dist")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dist, self.plugin = Path(tmp.name, "dist"), Path(tmp.name, "plugin")
        self.dist.mkdir()
        self.plugin.mkdir()
        self.sdist(["LICENSE", f"{self.ENGINE}cli.py"])
        self.wheel(["permiscope/cli.py"])
        for name in self.check.PLUGIN_ARCHIVES:
            self.archive(self.plugin / name, sorted(self.check.PLUGIN_ROOT_FILES))
        self.archive(self.plugin / self.check.SKILL_ARCHIVE, ["permiscope/SKILL.md", "permiscope/scripts/permiscope.py"])

    def archive(self, path, names, data=b""):
        if path.suffix in (".zip", ".whl"):
            with zipfile.ZipFile(path, "w") as archive:
                for name in names:
                    archive.writestr(name, data)
            return
        with tarfile.open(path, "w:gz") as tar:
            for name in names:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))

    def sdist(self, names):
        self.archive(self.dist / "permit_permiscope-1.0.0.tar.gz", [f"permit_permiscope-1.0.0/{n}" for n in names])

    def wheel(self, names, metadata=b"Name: permit-permiscope\n"):
        self.archive(self.dist / "permit_permiscope-1.0.0-py3-none-any.whl",
                     [*names, "permit_permiscope-1.0.0.dist-info/METADATA"], metadata)

    def problems(self):
        return self.check.problems(self.dist, self.plugin)

    def test_the_expected_contents_pass(self):
        self.assertEqual([], self.problems())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(0, self.check.main([str(self.dist), str(self.plugin)]))
            self.assertEqual(2, self.check.main([str(self.dist)]))

    def test_an_extra_or_missing_file_fails(self):
        self.sdist(["LICENSE", f"{self.ENGINE}cli.py", "examples/app.py"])
        self.assertEqual(["permit_permiscope-1.0.0.tar.gz: unexpected examples/app.py"], self.problems())
        self.sdist(["LICENSE"])
        self.assertEqual(["permit_permiscope-1.0.0.tar.gz: no engine"], self.problems())
        self.sdist([f"{self.ENGINE}cli.py"])
        self.wheel(["permiscope/cli.py", "tests/test_x.py"])
        self.assertEqual(["permit_permiscope-1.0.0-py3-none-any.whl: unexpected tests/test_x.py"], self.problems())

    def test_a_dependency_fails(self):
        self.wheel(["permiscope/cli.py"], b"Name: permit-permiscope\nRequires-Dist: requests\n")
        self.assertEqual(["permit_permiscope-1.0.0-py3-none-any.whl: depends on another package"], self.problems())

    def test_a_wrong_set_of_distributions_fails(self):
        (self.dist / "stray.txt").write_text("x", encoding="utf-8")
        self.assertEqual(1, len(self.problems()))

    def test_a_plugin_archive_without_its_root_files_fails(self):
        self.archive(self.plugin / "linux.permiscope.tar.gz", ["permiscope/plugin.json"])
        found = self.problems()
        self.assertIn("linux.permiscope.tar.gz: no plugin.json at its root", found)
        self.assertIn("the plugin archives differ", found)

    def test_a_skill_archive_without_its_folder_fails(self):
        self.archive(self.plugin / "permiscope-skill.zip", ["SKILL.md"])
        self.assertEqual(["permiscope-skill.zip: SKILL.md is outside permiscope/",
                          "permiscope-skill.zip: no permiscope/SKILL.md"], self.problems())
        (self.plugin / "permiscope-skill.zip").unlink()
        self.assertEqual(["permiscope-skill.zip: missing"], self.problems())


class CheckWheel(unittest.TestCase):
    def setUp(self):
        self.check = _script("check_wheel")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def problems(self, code=None):
        """What is wrong with the engine in this checkout, or with a command that only runs `code`."""
        command = [sys.executable, "-c", code] if code else [sys.executable, str(SCRIPTS / "permiscope.py")]
        return self.check.problems(command, self.tmp)

    def test_the_engine_passes(self):
        self.assertEqual([], self.problems())

    def test_a_command_that_does_nothing_fails(self):
        found = self.problems("pass")
        self.assertIn("permiscope --version is not the version in pyproject.toml", found)
        self.assertIn(f"permiscope scan {self.check.VULNERABLE} --fail-on critical -q exited 0, expected 1.", found)
        self.assertEqual(["no report.html", "no briefs/*.md"], found[-2:])

    def test_a_command_that_always_fails_does_not_pass_the_secure_twin(self):
        self.assertIn(f"permiscope scan {self.check.SECURE} --fail-on low --min-confidence medium -q exited 1, expected 0.",
                      self.problems("raise SystemExit(1)"))

    def test_wrong_usage_exits_2(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(2, self.check.main([]))


class CheckAction(unittest.TestCase):
    APP = "examples/vulnerable-express-api/package.json"

    def problems(self, uris=(APP,), **env):
        with tempfile.TemporaryDirectory() as tmp:
            sarif = Path(tmp, "permiscope.sarif")
            locations = [{"physicalLocation": {"artifactLocation": {"uri": uri}}} for uri in uris]
            sarif.write_text(json.dumps({"runs": [{"results": [{"locations": locations}]}]}), encoding="utf-8")
            return _script("check_action").problems(
                {"OUTCOME": "failure", "OPEN": "3", "SECURE_OPEN": "0", "SARIF": str(sarif), **env}, ROOT)

    def test_the_expected_results_pass(self):
        self.assertEqual([], self.problems())

    def test_each_wrong_result_fails(self):
        for env in ({"OUTCOME": "success"}, {"OPEN": "0"}, {"OPEN": ""}, {"SECURE_OPEN": "1"}, {"SECURE_OPEN": ""},
                    {"SARIF": ""}, {"uris": ()}, {"uris": ("package.json",)},
                    {"uris": (self.APP, "examples/vulnerable-express-api/gone.js")}):
            with self.subTest(**env):
                self.assertEqual(1, len(self.problems(**env)))


if __name__ == "__main__":
    unittest.main()
