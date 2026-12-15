import shutil
import textwrap
import unittest

from tests.helpers import scan_files

from permiscope import assess
from permiscope.model import Entrypoint, Inventory, ProjectSignals

DELTA_CONTROLS = [
    "Authentication", "Authorization", "Credentials", "Delegation", "Auditing",
    "Rate limits", "Approvals", "Revocation", "Tool exposure",
]

PROJECT = {
    "package.json": '{"dependencies": {"express": "4.21.0", "express-rate-limit": "7.4.0", "jsonwebtoken": "9.0.2"}}',
    "src/app.ts": """
        import express from 'express';
        import rateLimit from 'express-rate-limit';
        import jwt from 'jsonwebtoken';
        const app = express();
        app.use(rateLimit({ windowMs: 60_000, limit: 100 }));
        export function issue(user) {
          return jwt.sign({ sub: user.id }, process.env.JWT_SECRET, { expiresIn: '15m', audience: 'api' });
        }
        export function requireAdmin(req, res, next) {
          if (req.user.role !== 'admin') return res.sendStatus(403);
          next();
        }
        export function canEdit(user) {
          return user.role === 'admin' || user.role === 'editor';
        }
        export async function exchange(subjectToken) {
          return fetch(TOKEN_URL, { method: 'POST', body: new URLSearchParams({
            grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', subject_token: subjectToken }) });
        }
        export async function logDecision(entry) {
          await auditLog.write({ actor: entry.userId, onBehalfOf: entry.agentId, action: entry.action });
        }
        export async function revokeAll(userId) {
          await prisma.user.update({ where: { id: userId }, data: { tokenVersion: { increment: 1 } } });
        }
    """,
    "prisma/schema.prisma": """
        model Project {
          id    String @id
          orgId String
          name  String
        }
    """,
    "db/migrations/001_rls.sql": """
        ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
        CREATE POLICY tenant_isolation ON projects USING (org_id = current_setting('app.org_id')::uuid);
    """,
    "policy/authz.rego": "package authz\ndefault allow := false\n",
    "policy/authz_test.rego": "package authz\ntest_deny { not allow }\n",
    "policy/model.fga": "model\n  schema 1.1\ntype user\n",
    "tests/projects.test.ts": """
        it('rejects other tenants', async () => {
          const res = await request(app).get('/api/projects/other').set('Authorization', bob);
          expect(res.status).toBe(403);
        });
        it('requires login', async () => {
          expect((await request(app).get('/api/projects')).status).toBe(401);
        });
    """,
    "tests/test_api.py": """
        def test_forbidden(client):
            assert client.get("/admin").status_code == 403
    """,
}


class CollectSignals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan_files({k: textwrap.dedent(v) for k, v in PROJECT.items()})
        cls.s = cls.result.signals

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.result.root, ignore_errors=True)

    def test_rate_limiting_from_library(self):
        self.assertTrue(any("express-rate-limit" in r for r in self.s.rate_limiting), self.s.rate_limiting)

    def test_identity_mechanisms_from_inventory(self):
        self.assertTrue(any("jsonwebtoken" in m.lower() for m in self.s.identity_mechanisms), self.s.identity_mechanisms)

    def test_audit_agent_identity_and_token_exchange(self):
        self.assertTrue(self.s.audit_logging)
        self.assertTrue(self.s.agent_identity)
        self.assertTrue(self.s.token_exchange)

    def test_negative_authz_tests_counted(self):
        self.assertEqual(3, self.s.negative_authz_tests)

    def test_policy_files_and_tests(self):
        self.assertEqual(["policy/authz.rego"], self.s.policy_files.get("rego"))
        self.assertEqual(["policy/model.fga"], self.s.policy_files.get("openfga"))
        self.assertEqual(["policy/authz_test.rego"], self.s.policy_tests)

    def test_rls(self):
        self.assertEqual(2, len(self.s.rls), self.s.rls)

    def test_role_literals(self):
        self.assertEqual({"admin": 2, "editor": 1}, self.s.role_literals)

    def test_tenancy_fields(self):
        self.assertIn("Project.orgId", self.s.tenancy_fields)

    def test_token_lifetimes_and_revocation(self):
        self.assertTrue(any("15m" in t for t in self.s.token_lifetimes), self.s.token_lifetimes)
        self.assertTrue(self.s.revocation)

    def test_delta_uses_evidence(self):
        rows = {r.control: r for r in self.result.agentic_delta}
        self.assertEqual(DELTA_CONTROLS, [r.control for r in self.result.agentic_delta])
        self.assertIn("express-rate-limit", rows["Rate limits"].current)
        self.assertIn("token exchange", rows["Delegation"].current.lower())
        self.assertTrue(rows["Rate limits"].evidence)


class EmptyProject(unittest.TestCase):
    def test_no_signals_on_empty_project(self):
        result = scan_files({"README.md": "# Nothing here\n"})
        self.addCleanup(shutil.rmtree, result.root, True)
        self.assertEqual(ProjectSignals(), result.signals)


class RoleSignals(unittest.TestCase):
    def test_role_gates_join_the_inventory(self):
        result = scan_files({"src/routes.ts": textwrap.dedent("""
            router.delete('/projects/:id', requireRole('editor'), handler);
            router.get('/reports', requireRole('admin'), handler);
            @Roles('auditor')
            export class AuditController {}
            """)})
        self.addCleanup(shutil.rmtree, result.root, True)
        self.assertEqual({"editor": 1, "admin": 1, "auditor": 1}, result.signals.role_literals)

    def test_dict_style_role_claims_are_role_checks(self):
        from permiscope.signals import ROLE_CHECK
        for text in ('if "admin" not in claims["roles"]:', 'if claims.get("role") == "admin":',
                     'if (payload["roles"].includes("admin"))'):
            with self.subTest(text=text):
                self.assertTrue(ROLE_CHECK.search(text))
        self.assertIsNone(ROLE_CHECK.search('request.headers.get("X-Role") == "admin"'))


class Posture(unittest.TestCase):
    def ratings(self, files):
        result = scan_files({k: textwrap.dedent(v) for k, v in files.items()})
        self.addCleanup(shutil.rmtree, result.root, True)
        return {p.area: p for p in result.posture}

    def test_policy_and_token_areas(self):
        rows = self.ratings({"README.md": "# Nothing here\n"})
        self.assertIn("policy", rows)
        self.assertEqual("insufficient-evidence", rows["tokens"].rating)

    def test_framework_without_extracted_routes_limits_coverage(self):
        rows = self.ratings({
            "package.json": '{"dependencies": {"@apollo/server": "4.11.0", "graphql": "16.9.0"}}',
            "src/server.ts": "const resolvers = { Mutation: { deleteUser: (_, { id }) => db.user.delete({ where: { id } }) } };\n",
        })
        self.assertEqual("limited", rows["coverage"].rating)
        self.assertIn("Apollo Server", rows["coverage"].rationale)

    def test_unsupported_framework_next_to_a_supported_one(self):
        rows = self.ratings({
            "package.json": '{"dependencies": {"express": "4.21.0", "@apollo/server": "4.11.0"}}',
            "src/app.ts": "import express from 'express';\nconst app = express();\napp.get('/health', (req, res) => res.json({}));\n",
        })
        self.assertEqual("partial", rows["coverage"].rating)
        self.assertIn("Apollo Server", rows["coverage"].rationale)


    def test_routes_that_were_not_extracted_lower_coverage(self):
        served = "import express from 'express';\nconst app = express();\napp.get('/health', (req, res) => res.json({}));\n"
        missed = "const s = makeServer();\ns.delete('/users/:id', async (req, res) => { res.json({}); });\n"
        for files in ({"src/app.ts": served, "src/other.ts": missed},
                      {"app.py": "from flask import Flask\napp = Flask(__name__)\n@app.get('/health')\ndef health():\n    return ''\napp.add_url_rule('/x', view_func=missing)\n"}):
            with self.subTest(files=list(files)):
                rows = self.ratings(files)
                self.assertEqual("partial", rows["coverage"].rating)
                self.assertIn("1 route or tool registrations", rows["coverage"].rationale)
        self.assertEqual("good", self.ratings({"src/app.ts": served})["coverage"].rating)

    def test_shell_scripts_counted_as_unsupported_and_lower_coverage(self):
        rows = self.ratings({
            "src/index.ts": "export const ok = true;\n",
            "scripts/a.sh": "#!/bin/sh\necho hi\n",
            "scripts/b.sh": "#!/bin/sh\necho hi\n",
        })
        self.assertEqual("limited", rows["coverage"].rating)
        self.assertIn("Unsupported-language share 67%", rows["coverage"].rationale)

        partial = self.ratings({
            "src/index.ts": "export const ok = true;\n",
            "docs/a.md": "a\n",
            "docs/b.md": "b\n",
            "docs/c.md": "c\n",
            "scripts/deploy.sh": "#!/bin/sh\necho hi\n",
        })
        self.assertEqual("partial", partial["coverage"].rating)
        self.assertIn("0 entrypoints", partial["coverage"].rationale)

    def test_low_probability_high_severity_finding_rates_needs_attention(self):
        from permiscope.model import Coverage, Finding, Location
        low_p = Finding(
            rule_id="PSC-AUTHZ-001", title="BOLA", category="authorization", kind="vulnerability",
            severity="high", confidence="low", location=Location("a.ts", 1, ""),
            message="msg", remediation="fix", probability=0.10,
        )
        high_p = Finding(
            rule_id="PSC-AUTHZ-001", title="BOLA", category="authorization", kind="vulnerability",
            severity="high", confidence="high", location=Location("a.ts", 1, ""),
            message="msg", remediation="fix", probability=0.80,
        )
        dismissed = Finding(
            rule_id="PSC-AUTHZ-001", title="BOLA", category="authorization", kind="vulnerability",
            severity="high", confidence="high", location=Location("a.ts", 1, ""),
            message="msg", remediation="fix", probability=0.80, review={"verdict": "dismissed"},
        )
        ep = Entrypoint(id="GET /a/:id", kind="http", method="GET", path="/a/:id", framework="express",
                        file="a.ts", line=1, end_line=2, authn="verified", authz="none")
        cov = Coverage(files_analyzed=5, entrypoints_total=1)
        def by_area(fs):
            return {p.area: p for p in assess.posture(
                findings=fs, entrypoints=[ep], coverage=cov, signals=ProjectSignals(), inventory=Inventory(),
            )}
        self.assertEqual("needs-attention", by_area([low_p])["authorization"].rating)
        self.assertEqual("needs-attention", by_area([dismissed])["authorization"].rating)
        self.assertEqual("at-risk", by_area([high_p])["authorization"].rating)
        self.assertIn("set aside by a review verdict", by_area([dismissed])["authorization"].rationale)
        low_p.confidence = "high"
        self.assertIn("probability cutoff", by_area([low_p, dismissed])["authorization"].rationale)

    def test_code_that_could_not_be_parsed_lowers_coverage(self):
        files = {f"m{i}.py": "x = 1\n" for i in range(30)}
        files["app.py"] = "from flask import Flask, request, abort\napp = Flask(__name__)\n@app.get('/')\ndef home():\n    return 'ok'\n"
        for broken, expected in ((None, "good"), ("tests/test_a.py", "good"), ("auth.py", "partial")):
            with self.subTest(broken=broken):
                result = scan_files({**files, **({broken: "def (:\n"} if broken else {})})
                coverage = next(p for p in result.posture if p.area == "coverage")
                self.assertEqual(expected, coverage.rating, coverage.rationale)

    def test_agent_configs_detected_and_reflected_in_posture_and_delta(self):
        result = scan_files({
            "kit/hooks/settings.json": textwrap.dedent("""
                {
                  "$schema": "https://json.schemastore.org/claude-code-settings.json",
                  "permissions": { "allow": ["Read"], "deny": ["Bash(rm -rf *)"] },
                  "hooks": { "PreToolUse": [{ "matcher": "Bash" }] }
                }
                """),
            ".cursor/cli.json": '{"permissions": {"allow": ["Read"], "deny": ["Shell(rm *)"]}}\n',
        })
        self.addCleanup(shutil.rmtree, result.root, True)
        self.assertEqual(2, len(result.signals.agent_configs))
        self.assertTrue(any("claude-code: kit/hooks/settings.json" in c for c in result.signals.agent_configs))
        self.assertTrue(any("cursor: .cursor/cli.json" in c for c in result.signals.agent_configs))
        posture = {p.area: p for p in result.posture}
        self.assertEqual("no-issues-detected", posture["agentic"].rating)
        delta = {r.control: r for r in result.agentic_delta}
        self.assertIn("coding-agent configs:", delta["Approvals"].current)


class Delta(unittest.TestCase):
    def test_delta_rows_present_and_not_observed_default(self):
        rows = assess.agentic_delta(signals=ProjectSignals(), inventory=Inventory(), entrypoints=[], mcp_servers=[],
                                    findings=[])
        self.assertEqual(DELTA_CONTROLS, [r.control for r in rows])
        for r in rows:
            with self.subTest(control=r.control):
                self.assertEqual("Not observed", r.current)
                self.assertTrue(r.agentic_exposure and r.recommendation)

    def test_tool_exposure_row_counts_tools(self):
        tools = [
            Entrypoint(id="TOOL a", kind="mcp-tool", method="TOOL", path="a", framework="mcp-typescript", file="m.ts",
                       line=1, end_line=2, authn="none", authz="none", capabilities=["destructive"]),
            Entrypoint(id="TOOL b", kind="agent-tool", method="TOOL", path="b", framework="vercel-ai", file="t.ts",
                       line=1, end_line=2, approval=True, capabilities=["payments"]),
        ]
        rows = {r.control: r for r in assess.agentic_delta(signals=ProjectSignals(), inventory=Inventory(),
                                                           entrypoints=tools, mcp_servers=[], findings=[])}
        self.assertIn("2 tools", rows["Tool exposure"].current)
        self.assertIn("1 of 2 high-impact tools", rows["Approvals"].current)


if __name__ == "__main__":
    unittest.main()
