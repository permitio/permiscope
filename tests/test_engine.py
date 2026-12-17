import json
import os
import unittest

from tests.helpers import scan_files, temp_dir, write_tree

from permiscope import engine
from permiscope.model import ScanResult


EXPRESS = {
    "package.json": '{"name":"demo","dependencies":{"express":"4.18.2","jsonwebtoken":"9.0.2"}}',
    "src/app.js": """
const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
function requireAuth(req, res, next) {
  const token = req.headers.authorization?.slice(7);
  req.user = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'], audience: 'api' });
  next();
}
app.use(requireAuth);
app.get('/invoices/:id', async (req, res) => {
  const inv = await prisma.invoice.findUnique({ where: { id: req.params.id, ownerId: req.user.id } });
  if (!inv) return res.sendStatus(404);
  res.json(inv);
});
app.post('/invoices', async (req, res) => {
  const inv = await prisma.invoice.create({ data: { ...req.body, ownerId: req.user.id } });
  res.status(201).json(inv);
});
module.exports = app;
""",
}


class Engine(unittest.TestCase):
    def test_end_to_end_small_express_app(self):
        result = scan_files(EXPRESS)
        self.assertGreater(result.coverage.files_analyzed, 0)
        self.assertGreater(len(result.entrypoints), 0)
        self.assertIsNotNone(result.inventory)
        self.assertTrue(result.posture)
        self.assertTrue(result.compliance)
        self.assertTrue(result.agentic_delta)
        # graph may be sparse but should exist
        self.assertIsNotNone(result.graph)
        areas = {p.area for p in result.posture}
        self.assertIn("authentication", areas)
        self.assertIn("authorization", areas)
        self.assertIn("coverage", areas)

    def test_scan_result_json_roundtrip(self):
        result = scan_files(EXPRESS)
        data = result.to_dict()
        text = json.dumps(data)
        restored = ScanResult.from_dict(json.loads(text))
        self.assertEqual(result.root, restored.root)
        self.assertEqual(len(result.findings), len(restored.findings))
        self.assertEqual(len(result.entrypoints), len(restored.entrypoints))
        self.assertEqual(len(result.compliance), len(restored.compliance))
        self.assertEqual([p.area for p in result.posture], [p.area for p in restored.posture])

    def test_a_scan_with_denial_tests_reads_back(self):
        """The denial-tests signal carries a list of files; `permiscope report` must accept the scan that wrote it."""
        files = dict(EXPRESS)
        files["tests/orders.test.js"] = "it('refuses', async () => { expect((await get('/orders/1')).status).toBe(403); });\n"
        result = scan_files(files)
        listed = [s for f in result.findings for s in f.screening if "files" in s]
        self.assertTrue(listed, "the fixture should produce a denial-tests signal with its files")
        restored = ScanResult.from_dict(json.loads(json.dumps(result.to_dict())))
        self.assertEqual([f.screening for f in result.findings], [f.screening for f in restored.findings])

    @unittest.skipUnless(hasattr(os, "symlink"), "needs symlinks")
    def test_a_symlinked_scan_path_is_noted(self):
        tmp = write_tree(temp_dir(), {"outside/app.py": "x = 1\n"})
        os.symlink("outside", tmp / "svc")
        notes = engine.scan(tmp / "svc").coverage.notes
        self.assertEqual([f"The scanned path svc is a symbolic link; {(tmp / 'outside').resolve()} was scanned."], notes)
        self.assertEqual([], engine.scan(tmp / "outside").coverage.notes)

    def test_routes_under_a_test_directory_are_noted(self):
        route = "const app = require('express')();\napp.delete('/x/:id', (req, res) => res.send(''));\n"
        result = scan_files({"src/spec/x.controller.js": route, "tests/test_api.py": "x = 1\n", "src/a.test.js": route, "src/app.js": "x;\n"})
        self.assertEqual(["1 file(s) under test directories define routes and were not checked: src/spec/x.controller.js."],
                         result.coverage.notes)


if __name__ == "__main__":
    unittest.main()
