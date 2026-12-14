import shutil
import textwrap
import unittest

from tests.helpers import hits, scan_files


APP = """
import express from 'express';
import { requireAuth, requireRole } from './auth';
const app = express();
app.use('/api', requireAuth);
app.post('/api/projects', requireRole('admin'), async (req, res) => {
  res.json(await prisma.project.create({ data: { name: req.body.name, orgId: req.user.orgId } }));
});
app.patch('/api/projects/:id', requireRole('admin'), async (req, res) => {
  res.json(await prisma.project.update({ where: { id: req.params.id, orgId: req.user.orgId }, data: { name: req.body.name } }));
});
app.delete('/api/projects/:id', requireRole('admin'), async (req, res) => {
  res.json(await prisma.project.delete({ where: { id: req.params.id, orgId: req.user.orgId } }));
});
"""
AUTH = """
export function requireAuth(req, res, next) { req.user = verifySession(req); if (!req.user) return res.sendStatus(401); next(); }
export function requireRole(role) { return (req, res, next) => (req.user.role === role ? next() : res.sendStatus(403)); }
"""
NEGATIVE_TEST = """
it('denies members', async () => {
  const res = await request(app).delete('/api/projects/p1').set('Cookie', member);
  expect(res.status).toBe(403);
});
"""


class _Base(unittest.TestCase):
    def scan(self, files):
        result = scan_files({k: textwrap.dedent(v) for k, v in files.items()})
        self.addCleanup(shutil.rmtree, result.root, True)
        self.assertEqual([], result.coverage.rule_errors)
        return result


class NegativeTests(_Base):
    def test_authz_without_negative_tests(self):
        result = self.scan({"src/app.ts": APP, "src/auth.ts": AUTH})
        found = hits(result, "PSC-LIFE-001")
        self.assertEqual(1, len(found))
        self.assertEqual("src/app.ts", found[0].location.path)
        self.assertIn("3 entrypoints", found[0].message)

    def test_negative_tests_present(self):
        result = self.scan({"src/app.ts": APP, "src/auth.ts": AUTH, "tests/projects.test.ts": NEGATIVE_TEST})
        self.assertEqual([], hits(result, "PSC-LIFE-001"))


class PolicyTests(_Base):
    def test_rego_without_tests(self):
        result = self.scan({"policy/authz.rego": "package authz\ndefault allow := false\n",
                            "policy/billing.rego": "package billing\ndefault allow := false\n"})
        found = hits(result, "PSC-LIFE-002")
        self.assertEqual(1, len(found))
        self.assertEqual("policy/authz.rego", found[0].location.path)
        self.assertIn("2 Rego policy files", found[0].message)

    def test_rego_with_tests(self):
        result = self.scan({"policy/authz.rego": "package authz\ndefault allow := false\n",
                            "policy/authz_test.rego": "package authz\ntest_deny if { not allow }\n"})
        self.assertEqual([], hits(result, "PSC-LIFE-002"))


class AuditTrail(_Base):
    def test_state_changes_without_audit(self):
        result = self.scan({"src/app.ts": APP, "src/auth.ts": AUTH})
        found = hits(result, "PSC-LIFE-003")
        self.assertEqual(1, len(found))
        self.assertEqual("low", found[0].confidence)

    def test_audit_logging_present(self):
        app = APP.replace("res.json(await prisma.project.delete(",
                          "await auditLog.record({ actor: req.user.id, action: 'project.delete' });\n  res.json(await prisma.project.delete(")
        result = self.scan({"src/app.ts": app, "src/auth.ts": AUTH})
        self.assertEqual([], hits(result, "PSC-LIFE-003"))


if __name__ == "__main__":
    unittest.main()
