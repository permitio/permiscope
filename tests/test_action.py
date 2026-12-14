"""Run the composite action's shell steps the way a runner does: in the checkout, which a pull request controls."""

import json
import os
import re
import shutil
import subprocess
import textwrap
import unittest

from tests.helpers import ROOT, SCRIPTS, temp_dir, write_tree

ACTION = (ROOT / "action.yml").read_text(encoding="utf-8")
APP = (
    "const app = require('express')();\n"
    "app.delete('/admin/users/:id', (req,res) => res.sendStatus(204));\n"
)


def step_script(name):
    block = re.search(rf"    - name: {name}\n(.*?)(?=\n    - name: |\Z)", ACTION, re.S).group(1)
    return textwrap.dedent(re.search(r"      run: \|\n(.*)", block, re.S).group(1))


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "needs bash")
class ScanStep(unittest.TestCase):
    def setUp(self):
        self.tmp = temp_dir("psc-action-").resolve()
        self.workspace = write_tree(self.tmp / "ws", {"package.json": '{"dependencies":{"express":"4.18.2"}}',
                                                      "src/app.js": APP, "svc/app.js": APP})
        (self.tmp / "rt").mkdir()

    def run_step(self, name="Scan", **env):
        self.output = self.tmp / "output"
        self.output.write_text("", encoding="utf-8")
        proc = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step_script(name)], cwd=self.workspace,
            capture_output=True, text=True, timeout=120,
            env={**os.environ, "GITHUB_WORKSPACE": str(self.workspace), "RUNNER_TEMP": str(self.tmp / "rt"),
                 "GITHUB_OUTPUT": str(self.output), "GITHUB_STEP_SUMMARY": str(self.tmp / "summary.md"),
                 "PERMISCOPE": str(SCRIPTS / "permiscope.py"), "SCAN_PATH": ".", "BASELINE": "", "MIN_PROBABILITY": "",
                 **env})
        outputs = dict(line.split("=", 1) for line in self.output.read_text(encoding="utf-8").splitlines())
        return proc, outputs

    def test_modules_planted_in_the_checkout_are_never_imported(self):
        marker = self.tmp / "executed"
        planted = f"open({str(marker)!r}, 'w').close()\n"
        write_tree(self.workspace, {f"{name}.py": planted for name in ("json", "posixpath", "os", "argparse", "permiscope")})
        proc, outputs = self.run_step()
        self.assertEqual(0, proc.returncode, proc.stderr)
        self.assertEqual({"json", "sarif", "open-findings", "category"}, set(outputs))
        gate, _ = self.run_step("Gate", SCAN_JSON=outputs["json"], FAIL_ON="high", MIN_CONFIDENCE="low")
        self.assertEqual(1, gate.returncode, gate.stderr)
        self.assertFalse(marker.exists())

    def test_every_interpreter_call_is_isolated(self):
        calls = re.findall(r'^.*"\$PY"(?! \]).*$', ACTION, re.M)
        self.assertGreaterEqual(len(calls), 5)
        for call in calls:
            with self.subTest(call=call.strip()[:60]):
                self.assertIn('"$PY" -I ', call)

    def test_a_subdirectory_prefixes_sarif_paths_and_the_category(self):
        proc, outputs = self.run_step(SCAN_PATH="./src/../svc/")
        self.assertEqual(0, proc.returncode, proc.stderr)
        self.assertEqual("permiscope/svc", outputs["category"])
        with open(outputs["sarif"], encoding="utf-8") as fh:
            results = json.load(fh)["runs"][0]["results"]
        self.assertTrue(results)
        self.assertEqual({"svc/app.js"}, {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results})

    def test_paths_that_leave_the_workspace_or_hold_control_characters_are_rejected(self):
        write_tree(self.tmp, {"outside/app.js": APP, "outside/baseline.json": "{}"})
        os.symlink("../outside", self.workspace / "link")
        os.makedirs(self.workspace / "odd\njson=x")
        os.symlink("odd\njson=x", self.workspace / "odd-link")
        for env in ({"SCAN_PATH": "../outside"}, {"SCAN_PATH": "link"}, {"SCAN_PATH": "svc\njson=/tmp/x"},
                    {"SCAN_PATH": "odd-link"}, {"BASELINE": "../outside/baseline.json"}, {"BASELINE": "b\nx"}):
            with self.subTest(**env):
                proc, outputs = self.run_step(**env)
                self.assertEqual(2, proc.returncode, proc.stderr)
                self.assertEqual({}, outputs)
                self.assertRegex(proc.stdout + proc.stderr, r"::error title=Permiscope::[^\n]*(?:path|baseline) input")
                self.assertNotIn("\njson=", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
