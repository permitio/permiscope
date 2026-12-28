"""A crafted line in a scanned project must not make a pattern backtrack until the scan hangs."""

import subprocess
import sys
import unittest

from tests.helpers import SCRIPTS, temp_dir, write_tree

PACKAGE = '{"dependencies":{"express":"4.18.2","jsonwebtoken":"9.0.2","pg":"8.0.0"}}'
ESCAPES = r"\a" * 40
CASES = {
    "long pre-release version": "const password = '1.0-rc" + "9" * 40 + "!';\n",
    "escapes in a token lifetime": (
        "const jwt = require('jsonwebtoken');\n"
        "app.post('/login', (req, res) => {\n"
        "  res.json(jwt.sign({ id: 1 }, process.env.KEY, { expiresIn: '" + ESCAPES + "' + unit }));\n"
        "});\n"),
    "escapes in a query argument": (
        "const pool = new (require('pg').Pool)();\n"
        "app.get('/q', async (req, res) => {\n"
        "  res.json(await pool.query('select ' + req.query.c + String(/[\"" + ESCAPES + "]/)));\n"
        "});\n"),
    "long line before fastmcp run": (
        "const mcp = 'FastMCP' + '.run(' .repeat(2000) + 'x';\n"
        "app.post('/admin/items', async (req, res) => { res.json({ ok: true }); });\n"),
}


class CraftedInput(unittest.TestCase):
    def test_scan_finishes(self):
        for name, code in CASES.items():
            with self.subTest(name):
                root = write_tree(temp_dir(), {
                    "package.json": PACKAGE, "app.js": "const app = require('express')();\n" + code})
                # A subprocess, because a backtracking match cannot be interrupted from Python.
                try:
                    run = subprocess.run(
                        [sys.executable, str(SCRIPTS / "permiscope.py"), "scan", str(root), "-q"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30, check=False)
                except subprocess.TimeoutExpired:
                    self.fail("the scan did not finish in 30 seconds")
                self.assertEqual(0, run.returncode, run.stderr)


if __name__ == "__main__":
    unittest.main()
