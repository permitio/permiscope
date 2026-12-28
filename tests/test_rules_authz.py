import pathlib
import shutil
import sys
import textwrap
import unittest

from tests.helpers import hits, scan_files

AUTH_TS = """
import jwt from 'jsonwebtoken';
export function requireAuth(req, res, next) {
  req.user = jwt.verify(req.cookies.token, process.env.JWT_SECRET, { algorithms: ['HS256'], audience: 'api' });
  next();
}
export function requireRole(role) {
  return (req, res, next) => (req.user.role === role ? next() : res.sendStatus(403));
}
export async function requireMembership(req, res, next) {
  const m = await prisma.membership.findUnique({ where: { userId_orgId: { userId: req.user.id, orgId: req.params.orgId } } });
  return m ? next() : res.sendStatus(403);
}
"""

APP_HEAD = """
import express from 'express';
import { requireAuth, requireRole, requireMembership } from './auth';
import { prisma } from './db';
const app = express();
app.use('/api', requireAuth);
"""

PY_DEPS = """
from fastapi import Depends, HTTPException, Request
def get_db():
    yield SessionLocal()
def get_current_user(request: Request, db=Depends(get_db)):
    user = db.get(User, decode_token(request.headers["authorization"])["sub"])
    if user is None:
        raise HTTPException(status_code=401)
    return user
"""


def express(body: str) -> dict:
    return {"src/auth.ts": AUTH_TS, "src/app.ts": APP_HEAD + textwrap.dedent(body)}


def fastapi(body: str) -> dict:
    head = "from fastapi import APIRouter, Depends, Request\nfrom app.deps import get_current_user, get_db\nrouter = APIRouter()\n"
    return {"app/deps.py": PY_DEPS, "app/routers/items.py": head + textwrap.dedent(body)}


DRF_URLS = """
from django.urls import include, path
from rest_framework.routers import DefaultRouter
from . import views
router = DefaultRouter()
router.register("deals", views.DealViewSet, basename="deal")
urlpatterns = [path("", include(router.urls))]
"""

CASES = [
    # (rule, files, expect_hit, source line must contain)
    ("PSC-AUTHZ-001", express("""
        app.get('/api/invoices/:id', async (req, res) => {
          res.json(await prisma.invoice.findUnique({ where: { id: req.params.id } }));
        });
        """), True, "prisma.invoice.findUnique("),
    ("PSC-AUTHZ-001", fastapi("""
        @router.get("/records/{record_id}")
        def get_record(record_id: int, db=Depends(get_db), user=Depends(get_current_user)):
            return db.get(Record, record_id)
        """), True, "db.get(Record, record_id)"),
    ("PSC-AUTHZ-001", express("""
        app.post('/webhooks/stripe', async (req, res) => {
          const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], SECRET);
          await prisma.invoice.update({ where: { id: req.body.data.object.id }, data: { status: 'paid' } });
        });
        """), False, ""),
    ("PSC-AUTHZ-002", express("""
        app.get('/api/invoices', async (req, res) => {
          res.json(await prisma.invoice.findMany({ where: { status: req.query.status } }));
        });
        """), True, "prisma.invoice.findMany("),
    ("PSC-AUTHZ-002", express("""
        app.get('/api/invoices', async (req, res) => {
          res.json(await prisma.invoice.findMany({ where: { orgId: req.user.orgId } }));
        });
        app.get('/api/admin/users', requireRole('admin'), async (req, res) => {
          res.json(await prisma.user.findMany({ select: { id: true, email: true } }));
        });
        """), False, ""),
    ("PSC-AUTHZ-003", fastapi("""
        @router.post("/users/{user_id}/role")
        def change_role(user_id: int, payload: RoleIn, db=Depends(get_db), current_user=Depends(get_current_user)):
            target = db.get(User, user_id)
            target.role = payload.role
            db.commit()
        """), True, '@router.post("/users/{user_id}/role")'),
    ("PSC-AUTHZ-003", express("""
        app.get('/api/admin/users', requireRole('admin'), async (req, res) => {
          res.json(await prisma.user.findMany({ select: { id: true } }));
        });
        app.get('/api/internal/health/deep', async (req, res) => res.json({ ok: true }));
        """), False, ""),
    ("PSC-AUTHZ-004", express("""
        app.patch('/api/users/me', async (req, res) => {
          res.json(await prisma.user.update({ where: { id: req.user.id }, data: req.body }));
        });
        """), True, "prisma.user.update("),
    ("PSC-AUTHZ-004", express("""
        app.post('/api/things/:id', async (req, res) => {
          await User.create({ ...req.body, ownerId: req.user.id });
          res.end();
        });
        """), True, "User.create("),
    ("PSC-AUTHZ-004", express("""
        app.post('/api/things/:id', async (req, res) => {
          await User.findByIdAndUpdate(req.user.id, req.body, { new: true });
          res.end();
        });
        """), True, "User.findByIdAndUpdate("),
    ("PSC-AUTHZ-004", express("""
        app.post('/api/things/:id', async (req, res) => {
          await User.updateOne({ _id: req.user.id }, { $set: req.body });
          res.end();
        });
        """), True, "User.updateOne("),
    ("PSC-AUTHZ-004", express("""
        app.post('/api/things/:id', async (req, res) => {
          await User.updateOne({ _id: req.user.id }, req.body);
          res.end();
        });
        """), True, "User.updateOne("),
    ("PSC-AUTHZ-004", express("""
        app.post('/api/things/:id', async (req, res) => {
          const body = req.body as UserInput;
          await userRepository.save(body);
          res.end();
        });
        """), True, "userRepository.save("),
    ("PSC-AUTHZ-004", express("""
        app.post('/api/things/:id', async (req, res) => {
          const data = { ...req.body, updatedBy: req.user.id };
          await prisma.user.update({ where: { id: req.user.id }, data });
          res.end();
        });
        """), True, "prisma.user.update("),
    ("PSC-AUTHZ-004", express("""
        app.post('/api/things/:id', async (req, res) => {
          const { role, ...rest } = req.body;
          await prisma.user.update({ where: { id: req.user.id }, data: rest });
          res.end();
        });
        """), True, "prisma.user.update("),
    ("PSC-AUTHZ-004", express("""
        app.post('/api/things/:id', async (req, res) => {
          await db.update(users).set(req.body).where(eq(users.id, req.user.id));
          res.end();
        });
        """), True, "db.update(users)"),
    ("PSC-AUTHZ-004", express("""
        app.post('/api/things/:id', async (req, res) => {
          const user = new User(req.body);
          await user.save();
          res.end();
        });
        """), True, "new User(req.body)"),
    ("PSC-AUTHZ-004", express("""
        app.post('/api/things/:id', async (req, res) => {
          const user = await User.findById(req.user.id);
          Object.assign(user, req.body);
          await user.save();
          res.end();
        });
        """), True, "Object.assign(user, req.body)"),
    ("PSC-AUTHZ-004", express("""
        app.post('/api/things/:id', async (req, res) => {
          await prisma.user.create({ data: req.body.user });
          res.end();
        });
        """), True, "prisma.user.create("),
    ("PSC-AUTHZ-004", express("""
        app.post('/api/things/:id', async (req, res) => {
          await User.create({ email: req.body.email, name: req.body.name });
          await User.create({
            email: req.body.email,
            ownerId: req.user.id,
          });
          await prisma.post.create({ data: { title: req.body.title, authorId: req.user.id } });
          const { title, body } = req.body;
          await prisma.post.create({ data: { title, body, authorId: req.user.id } });
          await User.findByIdAndUpdate(req.user.id, { $set: { name: req.body.name } }, { new: true });
          await User.updateOne({ _id: req.user.id, name: req.body.old }, { name: req.body.name });
          const input = UserSchema.parse(req.body);
          await prisma.user.update({ where: { id: req.user.id }, data: input });
          await prisma.user.update({ where: { id: req.user.id }, data: pick(req.body, ['name']) });
          await prisma.line.createMany({ data: req.body.lines.map((l) => ({ sku: l.sku })) });
          const draft = new Draft(req.body);
          const user = new User({ name: req.body.name });
          await user.save();
          const copy = Object.assign({}, { name: req.body.name });
          res.end();
        });
        """), False, ""),
    ("PSC-AUTHZ-004", fastapi("""
        @router.patch("/users/me")
        async def update_me(request: Request, current_user=Depends(get_current_user), db=Depends(get_db)):
            payload = await request.json()
            for field, value in payload.items():
                setattr(current_user, field, value)
            db.commit()
            return {"ok": True}
        """), True, "setattr(current_user, field, value)"),
    ("PSC-AUTHZ-005", express("""
        app.get('/api/orgs/:orgId/projects', async (req, res) => {
          res.json(await prisma.project.findMany({ where: { orgId: req.params.orgId }, take: 50 }));
        });
        """), True, "prisma.project.findMany("),
    ("PSC-AUTHZ-006", express("""
        app.post('/api/invitations/:id/accept', async (req, res) => {
          await prisma.membership.create({ data: { userId: req.user.id, orgId: req.user.orgId, role: req.body.role } });
          res.sendStatus(201);
        });
        """), True, "role: req.body.role"),
    ("PSC-AUTHZ-006", {"app/routers/admin.py": """
        def is_admin(request, current_user):
            return current_user.role == "admin" or request.headers.get("X-Role") == "admin"
        """}, True, 'request.headers.get("X-Role") == "admin"'),
    ("PSC-AUTHZ-006", express("""
        app.delete('/api/projects/:id', async (req, res) => {
          if (req.user.role !== 'admin') return res.sendStatus(403);
          res.sendStatus(204);
        });
        """), False, ""),
    ("PSC-AUTHZ-007", {
        "src/a.ts": "export const a = (u) => u.role === 'admin';\nexport const b = (u) => u.role !== 'owner';\n",
        "src/b.ts": "export const c = (u) => u.role === 'billing' || u.role === 'admin';\n",
        "src/c.ts": "export const d = (user) => user.role === 'support';\n",
    }, True, ""),
    ("PSC-AUTHZ-007", {"src/a.ts": "export const a = (u) => u.role === 'admin';\nexport const b = (u) => u.role === 'owner';\n"},
     False, ""),
    ("PSC-AUTHZ-008", {"crm/serializers.py": """
        from django.contrib.auth import get_user_model
        from rest_framework import serializers
        User = get_user_model()
        class UserSerializer(serializers.ModelSerializer):
            class Meta:
                model = User
                fields = "__all__"
        class DealSerializer(serializers.ModelSerializer):
            class Meta:
                model = Deal
                fields = "__all__"
        """}, True, 'fields = "__all__"'),
    ("PSC-AUTHZ-008", express("""
        app.get('/api/users/:id/profile', async (req, res) => {
          const user = await prisma.user.findFirst({ where: { id: req.params.id, orgId: req.user.orgId } });
          res.json(user);
        });
        """), True, "prisma.user.findFirst("),
    ("PSC-AUTHZ-008", express("""
        app.get('/api/users/:id/profile', async (req, res) => {
          const user = await prisma.user.findFirst({ where: { id: req.params.id, orgId: req.user.orgId }, select: { id: true, name: true } });
          res.json(user);
        });
        app.post('/auth/login', async (req, res) => {
          const user = await prisma.user.findUnique({ where: { email: req.body.email } });
          res.json({ token: issue({ id: user.id }), user: { id: user.id, name: user.name } });
        });
        """), False, ""),
    ("PSC-AUTHZ-009", {"src/lib/permissions.ts": """
        export async function canAccessProject(user, projectId) {
          try {
            return await policy.allowed(user.id, projectId);
          } catch (err) {
            return true;
          }
        }
        """}, True, "return true;"),
    ("PSC-AUTHZ-009", {"app/policy.py": """
        def can_access(user, doc):
            try:
                return policy.check(user, doc)
            except Exception:
                return True
        """}, True, "return True"),
    ("PSC-AUTHZ-009", {"src/lib/permissions.ts": """
        export async function canAccessProject(user, projectId) {
          try {
            return await policy.allowed(user.id, projectId);
          } catch (err) {
            logger.error(err);
            return false;
          }
        }
        export function parseConfig(text) {
          try { return JSON.parse(text); } catch { return true; }
        }
        """}, False, ""),
    ("PSC-AUTHZ-010", {"app/authz.py": """
        def is_allowed(user, doc_id, action):
            key = f"authz:{user.id}"
            cached = redis.get(key)
            if cached is not None:
                return cached == b"1"
        """}, True, 'f"authz:{user.id}"'),
    ("PSC-AUTHZ-011", {"app/docs.py": """
        def visible_docs(user, docs):
            return [d for d in docs if permit.check(user.key, "read", {"type": "doc", "key": d.id})]
        """}, True, "permit.check"),
    ("PSC-AUTHZ-011", {"src/projects.ts": """
        export async function visible(user, projects) {
          const ids = await permit.filterObjects(user.id, 'read', projects);
          return projects.filter((p) => ids.includes(p.id));
        }
        """}, False, ""),
    ("PSC-AUTHZ-011", {"src/board.ts": """
        export async function boardAccess(auth, ids) {
          for (const id of ids) {
            if (!(await canViewWebsite(auth, id))) throw new Error('forbidden');
          }
        }
        """}, True, "for (const id of ids)"),
    ("PSC-AUTHZ-011", {"src/import.ts": """
        export async function importImages(chunks) {
          for (const src of chunks) {
            if (!URL.canParse(src)) continue;
            await download(src);
          }
          const visible = workflows.filter((w) => canChangeVisibility(user, w));
          for (const field of colorFields) { if (canSetColor(field.key)) apply(field); }
        }
        """, "app/lists.py": """
        def consolidate(items, existing):
            for item in items:
                for other in existing:
                    if can_merge(item, other):
                        merge(item, other)
        """}, False, ""),
]


def _source_line(result, finding):
    path = pathlib.Path(result.root) / finding.location.path
    lines = path.read_text(encoding="utf-8").split("\n")
    return lines[finding.location.line - 1] if 0 < finding.location.line <= len(lines) else ""


class AuthzRules(unittest.TestCase):
    def _scan(self, files):
        result = scan_files({k: textwrap.dedent(v) for k, v in files.items()})
        self.addCleanup(shutil.rmtree, result.root, True)
        return result

    def test_each_case(self):
        for i, (rule_id, files, expect_hit, contains) in enumerate(CASES):
            with self.subTest(case=i, rule=rule_id, expect=expect_hit):
                result = self._scan(files)
                found = hits(result, rule_id)
                if not expect_hit:
                    self.assertEqual([], [(f.location.path, f.location.line, f.message) for f in found])
                    continue
                self.assertTrue(found, f"{rule_id} not reported; rule errors: {result.coverage.rule_errors}")
                if contains:
                    lines = [_source_line(result, f) for f in found]
                    self.assertTrue(any(contains in ln for ln in lines), lines)

    def test_bola_negative_when_scoped(self):
        result = self._scan(express("""
            app.get('/api/invoices/:id', async (req, res) => {
              res.json(await prisma.invoice.findFirst({ where: { id: req.params.id, orgId: req.user.orgId } }));
            });
            app.post('/api/invoices/:id/void', async (req, res) => {
              const invoice = await prisma.invoice.findFirst({ where: { id: req.params.id, orgId: req.user.orgId } });
              if (!invoice) return res.sendStatus(404);
              await prisma.invoice.update({ where: { id: req.params.id }, data: { status: 'void' } });
              res.sendStatus(204);
            });
            """))
        self.assertEqual([], hits(result, "PSC-AUTHZ-001"))

    def test_bola_high_confidence_and_state_changing_message(self):
        result = self._scan(express("""
            app.delete('/api/invoices/:id', async (req, res) => {
              await prisma.invoice.delete({ where: { id: req.params.id } });
              res.sendStatus(204);
            });
            """))
        f = hits(result, "PSC-AUTHZ-001")[0]
        self.assertEqual(("high", "high"), (f.severity, f.confidence))
        self.assertIn("state-changing", f.message)
        self.assertEqual("DELETE /api/invoices/:id", f.entrypoint)

    def route(self, rule_id, *body, head=""):
        """Findings of one rule for an Express app whose body is the given lines."""
        files = express("\n".join(body))
        files["src/app.ts"] = files["src/app.ts"].replace("app.use('/api', requireAuth);", "app.use('/api', requireAuth);\n" + head)
        return hits(self._scan(files), rule_id)

    def test_bola_confidence_follows_what_the_entrypoint_checks(self):
        read = "res.json(await prisma.invoice.findUnique({ where: { id: req.params.id } }));\n});"
        signed_in = self.route("PSC-AUTHZ-001", "app.get('/api/invoices/:id', async (req, res) => {", read)
        role = self.route("PSC-AUTHZ-001", "app.get('/api/invoices/:id', requireRole('viewer'), async (req, res) => {", read)
        open_route = self.route("PSC-AUTHZ-001", "app.get('/invoices/:id', async (req, res) => {", read)
        unresolved = self.route("PSC-AUTHZ-001", "app.get('/invoices/:id', whoami(), async (req, res) => {", read)
        self.assertEqual(["high", "low", "high", "medium"],
                         [x[0].confidence for x in (signed_in, role, open_route, unresolved)])
        self.assertIn("any signed-in user", signed_in[0].message)
        self.assertIn("anyone", open_route[0].message)

    def test_public_reads_of_public_content_are_not_high_confidence(self):
        def get(path, query, *more):
            return self.route("PSC-AUTHZ-001", f"app.get('{path}', async (req, res) => {{",
                              f"res.json(await prisma.{query});", "});", *more)
        product = get("/products/:id", "product.findUnique({ where: { id: req.params.id } })")
        self.assertEqual(["low"], [f.confidence for f in product])
        self.assertIn("public content", product[0].assumptions[0])
        for path, query in (("/posts/:slug", "post.findFirst({ where: { slug: req.params.slug, published: true } })"),
                            ("/posts/:slug", "post.findFirst({ where: { slug: req.params.slug, status: 'published' } })"),
                            ("/items/:id", "item.findFirst({ where: { id: req.params.id, isPublic: true } })")):
            self.assertEqual([], get(path, query), query)
        owned = get("/projects/:id", "project.findUnique({ where: { id: req.params.id } })",
                    "app.get('/api/mine', async (req, res) => {",
                    "res.json(await prisma.project.findMany({ where: { ownerId: req.user.id }, take: 5 }));", "});")
        self.assertEqual(["high"], [f.confidence for f in owned], "the same model is scoped to its owner elsewhere")
        self.assertEqual(["high"], [f.confidence for f in self.route(
            "PSC-AUTHZ-001", "app.delete('/products/:id', async (req, res) => {",
            "await prisma.product.delete({ where: { id: req.params.id } });", "});")])

    def test_tenant_membership_checked_inline(self):
        projects = "res.json(await prisma.project.findMany({ where: { orgId }, take: 10 }));"
        open_ = "app.get('/api/orgs/:orgId/projects', async (req, res) => {\nconst { orgId } = req.params;"
        for check in (
            ("const m = await prisma.membership.findFirst({ where: { orgId, userId: req.user.id } });",
             "if (!m) return res.status(404).end();"),
            ("const m = await prisma.membership.findUnique({ where: { userId_orgId: { userId: req.user.id, orgId } } });",
             "if (!m) throw new NotFound();"),
            ("const n = await prisma.orgMember.count({ where: { orgId, userId: req.user.id } });",
             "if (n === 0) return res.sendStatus(403);"),
            ("await prisma.organization.findFirstOrThrow({ where: { id: orgId, members: { some: { userId: req.user.id } } } });",),
        ):
            with self.subTest(check):
                self.assertEqual([], self.route("PSC-AUTHZ-005", open_, *check, projects, "});"))
        for check in (
            (),
            ("const m = await prisma.membership.findFirst({ where: { orgId, userId: req.user.id } });",),
            ("const m = await prisma.membership.findFirst({ where: { orgId } });", "if (!m) return res.sendStatus(404);"),
            ("const m = await prisma.membership.findFirst({ where: { orgId: req.user.orgId, userId: req.user.id } });",
             "if (!m) return res.sendStatus(404);"),
        ):
            with self.subTest(check):
                self.assertIn("project", " ".join(f.message for f in self.route("PSC-AUTHZ-005", open_, *check, projects, "});")))
        self.assertEqual([], self.route(
            "PSC-AUTHZ-005", "app.post('/webhooks/orgs/:orgId', async (req, res) => {", "const { orgId } = req.params;",
            projects, "});"), "webhooks have no caller to check")

    def test_client_supplied_role_decisions(self):
        def handler(line, path="/api/users/:id", mw=""):
            return self.route("PSC-AUTHZ-006", f"app.put('{path}', {mw}async (req, res) => {{", line, "res.end();", "});")
        for line in (
            "if (req.body.role === 'admin') { await purge(); }",
            "if (req.headers['x-role'] !== 'admin') return res.status(403).end();",
            "if (!['admin', 'owner'].includes(req.query.role)) return res.sendStatus(403);",
            "if (req.body.isAdmin) { await purge(); }",
            "if (!req.body.isAdmin) return res.sendStatus(403);",
            "const isAdmin = req.query.role === 'admin';",
            "const { isAdmin } = req.body;\nif (isAdmin) { await purge(); }",
            "const { role } = req.body;\nif (role === 'admin') { await purge(); }",
            "const { email, role } = req.body;\nawait prisma.user.create({ data: { email, role } });",
            "await prisma.user.create({ data: { role: req.body.role } });",
        ):
            with self.subTest(line):
                self.assertEqual(1, len(handler(line)))
        for line in (
            "if (!req.body.role) return res.status(400).end();",
            "if (!['user', 'editor'].includes(req.body.role)) return res.status(400).end();",
            "if (!req.body.email || !req.body.role) return res.status(422).end();",
            "if (req.query.role) where.role = req.query.role;",
            "if (req.query.role === 'admin') where.role = 'ADMIN';",
            "if (req.body.role === 'admin') return res.status(403).end();",
            "if (!req.query.scope) return res.status(400).end();",
            "if (req.body.role === member.role) return res.end();",
            "const { role } = req.body;\nif (!role) return res.status(400).end();",
        ):
            with self.subTest(line):
                self.assertEqual([], handler(line))
        assign = "await prisma.user.update({ where: { id: req.params.id }, data: { role: req.body.role } });"
        self.assertEqual([], handler(assign, mw="requireRole('admin'), "), "an admin may set other users' roles")
        self.assertEqual(1, len(handler(assign)))

    def test_client_supplied_role_decisions_in_python(self):
        def module(body):
            return hits(self._scan({"app/x.py": "from flask import request, abort\ndef view():\n" + textwrap.indent(body, "    ")}),
                        "PSC-AUTHZ-006")
        for body in ("if request.headers.get('X-Role') == 'admin':\n    purge()\n",
                     "if request.json.get('is_admin'):\n    purge()\n",
                     "if request.args.get('role') != 'admin':\n    abort(403)\n"):
            with self.subTest(body):
                self.assertEqual(1, len(module(body)))
        for body in ("if not request.json.get('role'):\n    abort(400)\n",
                     "if request.args.get('role'):\n    query = query.filter_by(role=request.args['role'])\n",
                     "if request.json['role'] not in ('user', 'editor'):\n    abort(422)\n"):
            with self.subTest(body):
                self.assertEqual([], module(body))

    def test_fail_open_names_and_bodies(self):
        def found(path, code):
            return hits(self._scan({path: code}), "PSC-AUTHZ-009")
        fires = {
            "src/a.ts": ("app.use(async (req, res, next) => {\n  try {\n    if (!(await permit.check(req.user, 'read', 'x'))) "
                         "return res.status(403).end();\n    next();\n  } catch (e) {\n    next();\n  }\n});\n"),
            "src/b.ts": ("export async function canAccess(u, r) {\n  let allowed = true;\n"
                         "  try { allowed = await permit.check(u, 'read', r); } catch (e) { log(e); }\n  return allowed;\n}\n"),
            "src/c.ts": "export const isAllowed = (u, r) => permit.check(u, 'read', r).catch(() => true);\n",
            "src/d.ts": "export const isAllowed = (u, r) => permit.check(u, 'read', r).catch((e) => { return true; });\n",
            "src/g.ts": ("export function requireAuth(req, res, next) {\n  try { req.userId = jwt.verify(req.token, KEY).sub; next(); }\n"
                         "  catch (e) { req.isAuth = false; next(); }\n}\n"),
            "src/h.ts": ("export function isAuth(req, res, next) {\n  req.isAuth = false;\n"
                         "  try { req.userId = jwt.verify(req.token, KEY).sub; next(); }\n  catch (e) { next(); }\n}\n"),
            "app/e.py": ("def can_read(user, doc):\n    allowed = True\n    try:\n        allowed = policy.check(user, doc)\n"
                         "    except Exception:\n        log()\n    return allowed\n"),
            "app/f.py": ("def has_access(user, doc):\n    try:\n        allowed = policy.check(user, doc)\n"
                         "    except Exception:\n        allowed = True\n    return allowed\n"),
        }
        for path, code in fires.items():
            with self.subTest(path):
                self.assertEqual(1, len(found(path, code)), code)
        quiet = {
            "src/a.ts": ("export function isSessionExpired(token) {\n  try { return read(token).exp < now(); } catch { return true; }\n}\n"
                         "export function isAccessDenied(u) { try { return policy.check(u); } catch (e) { return true; } }\n"),
            "src/b.ts": ("export function optionalAuth(req, res, next) {\n  try { req.user = verify(req.headers.authorization); next(); }\n"
                         "  catch (e) { req.user = null; next(); }\n}\n"),
            "src/c.ts": ("export function accessLog(req, res, next) { try { write(req.url); next(); } catch (e) { next(); } }\n"
                         "export async function checkDiskSpace() { try { return (await df()) > 10; } catch (e) { return true; } }\n"
                         "export function accessibilityEnabled() { try { return q(); } catch { return true; } }\n"
                         "export async function checkForUpdates(req, res, next) { try { await f(); } catch { next(); } }\n"),
            "src/d.ts": ("export async function canAccess(u, r) {\n  let allowed = true;\n"
                         "  try { allowed = await permit.check(u, 'read', r); } catch (e) { allowed = false; }\n  return allowed;\n}\n"
                         "export const load = (p) => fetchAll(p).catch(() => true);\n"),
            "src/e.ts": ("export function authenticate(req, res, next) {\n  try { req.user = jwt.verify(req.token, KEY); next(); }\n"
                         "  catch (e) { req.user = null; next(); }\n}\n"),
            "src/g.ts": ("export function isAuth(req, res, next) {\n  try { req.userId = jwt.verify(req.token, KEY).sub; }\n"
                         "  catch (e) { req.isAuth = false; return next(); }\n  req.isAuth = true;\n  next();\n}\n"),
            "app/f.py": ("def is_token_revoked(t):\n    try:\n        return store.check(t)\n    except Exception:\n        return True\n"
                         "def is_session_expired(t):\n    try:\n        return t.exp < now()\n    except KeyError:\n        return True\n"
                         "def can_read(user, doc):\n    allowed = True\n    try:\n        allowed = policy.check(user, doc)\n"
                         "    except Exception:\n        raise\n    return allowed\n"),
        }
        for path, code in quiet.items():
            with self.subTest(path):
                self.assertEqual([], [(f.location.line, f.location.snippet) for f in found(path, code)])

    def test_role_in_the_projection_is_not_a_role_change(self):
        for query in ("prisma.user.update({ where: { id: req.user.id }, data: { name: req.body.name }, select: { id: true, role: true } })",
                      "User.findByIdAndUpdate(req.user.id, { name: req.body.name }, { new: true }).select('name role')"):
            with self.subTest(query):
                self.assertEqual([], self.route("PSC-AUTHZ-003", "app.put('/api/me', async (req, res) => {",
                                                f"res.json(await {query});", "});"))
        for query in ("prisma.user.update({ where: { id: req.user.id }, data: { role: 'editor' } })",
                      "User.findByIdAndUpdate(req.user.id, { $set: { role: 'editor' } })",
                      "User.updateOne({ _id: req.user.id }, { roles: ['editor'] })"):
            with self.subTest(query):
                self.assertEqual(1, len(self.route("PSC-AUTHZ-003", "app.put('/api/me', async (req, res) => {",
                                                   f"await {query};", "});")))

    def test_projected_user_records_are_shaped(self):
        def me(query, reply="res.json(user);"):
            return self.route("PSC-AUTHZ-008", "app.get('/api/me', async (req, res) => {", f"const user = await {query};", reply, "});")
        for query in ("User.findById(req.user.id).select('-password')", "User.findById(req.user.id, 'name email')",
                      "User.findOne({ _id: req.user.id }, { password: 0 })",
                      "userRepository.findOne({ where: { id: req.user.id }, select: ['id', 'name'] })"):
            with self.subTest(query):
                self.assertEqual([], me(query))
        for query in ("User.findById(req.user.id)", "User.findById(req.user.id).select('+password')",
                      "User.findOne({ _id: req.user.id })"):
            with self.subTest(query):
                self.assertEqual(1, len(me(query)))
        self.assertEqual([], me("User.findById(req.user.id)", "res.json(toPublicUser(user));"))

    def _exposed(self, *statements):
        body = "".join(f"  {s}\n" for s in statements)
        return hits(self._scan(express(f"app.get('/api/me', async (req, res) => {{\n{body}}});\n")), "PSC-AUTHZ-008")

    def test_a_user_record_sent_inside_an_object(self):
        read = "const user = await prisma.user.findUnique({ where: { id: req.user.id } });"
        for send, reported in (("res.json(user);", True), ("res.json({ user });", True), ("res.json({ user, ok: true });", True),
                               ("res.status(200).json({ user });", True), ("res.json({ ok: true, user });", True),
                               ("res.json({ user: user });", True), ("return Response.json({ user });", True),
                               ("res.json({ user: publicView(user) });", False), ("res.json({ user: { id: user.id } });", False),
                               ("res.json({ userId });", False), ("res.json({ user: user.name });", False)):
            with self.subTest(send=send):
                self.assertEqual(reported, bool(self._exposed(read, send)))

    def test_a_password_removed_before_the_response_is_not_claimed(self):
        mongoose = "const user = await User.findById(req.user.id);"
        lean, prisma = "const user = await User.findById(req.user.id).lean();", "const user = await prisma.user.findUnique({ where: { id } });"
        for statements, removed in (
            ((mongoose, "user.password = undefined;", "res.json(user);"), True),
            ((prisma, "delete user.passwordHash;", "res.json({ user });"), True),
            ((lean, "delete user.password;", "res.json(user);"), True),
            # `delete` does not take a field out of a Mongoose document's JSON.
            ((mongoose, "delete user.password;", "res.json(user);"), False),
            ((mongoose, "if (hide) user.password = undefined;", "res.json(user);"), False),
            ((mongoose, "if (hide) {", "user.password = undefined;", "}", "res.json(user);"), False),
            ((mongoose, "other.password = undefined;", "res.json(user);"), False),
            ((mongoose, "user.nickname = undefined;", "res.json(user);"), False),
            ((mongoose, "res.json(user);", "user.password = undefined;"), False),
        ):
            with self.subTest(statements=statements):
                found = self._exposed(*statements)
                self.assertEqual(["low" if removed else "medium"], [f.confidence for f in found])
                self.assertEqual(not removed, "so password hashes" in found[0].message)

    def test_cached_permission_sets_and_render_checks_are_fine(self):
        cached = {"src/perms.ts": "export async function permissionsFor(user) {\n  const key = `permissions:${user.id}`;\n"
                                  "  const hit = await redis.get(key);\n  if (hit) return JSON.parse(hit);\n"
                                  "  const set = await loadPermissions(user.id);\n  await redis.set(key, JSON.stringify(set));\n"
                                  "  return set;\n}\n"}
        self.assertEqual([], hits(self._scan(cached), "PSC-AUTHZ-010"))
        rows = {"src/list.tsx": "export const List = ({ items }) => items.map((i) => <Row key={i.id} canEdit={canEdit(i)} />);\n"}
        self.assertEqual([], hits(self._scan(rows), "PSC-AUTHZ-011"))
        self.assertEqual(1, len(hits(self._scan(
            {"src/list.ts": "export const l = (items) => items.map(async (i) => ({ i, edit: await canEdit(i) }));\n"}), "PSC-AUTHZ-011")))

    def test_unscoped_lists_count_on_read_methods_only(self):
        query = "await prisma.invoice.findMany({ where: { status: 'open' }, take: 5 });"
        for method, expected in (("get", 1), ("post", 0)):
            with self.subTest(method):
                self.assertEqual(expected, len(self.route(
                    "PSC-AUTHZ-002", f"app.{method}('/api/invoices', async (req, res) => {{", f"res.json({query[:-1]});", "});")))

    def test_bola_low_confidence_when_type_level_permit_check(self):
        result = self._scan(express("""
            app.get('/api/invoices/:id', async (req, res) => {
              if (!(await permit.check(req.user.id, 'read', 'invoice'))) return res.sendStatus(403);
              res.json(await prisma.invoice.findUnique({ where: { id: req.params.id } }));
            });
            """))
        f = hits(result, "PSC-AUTHZ-001")[0]
        self.assertEqual("low", f.confidence)
        self.assertTrue(any("not instance-level" in e for e in f.evidence), f.evidence)

    def test_bfla_admin_route_no_role(self):
        result = self._scan(express("""
            app.post('/api/admin/users/:id/role', async (req, res) => {
              const { role } = req.body;
              res.json(await prisma.user.update({ where: { id: req.params.id }, data: { role } }));
            });
            """))
        f = hits(result, "PSC-AUTHZ-003")
        self.assertEqual(1, len(f))
        self.assertIn("app.post('/api/admin/users/:id/role'", _source_line(result, f[0]))
        self.assertEqual([], hits(result, "PSC-AUTHZ-006"), "admin endpoints may set roles; BFLA covers the missing check")

    def test_mass_assignment_zod_parsed_negative(self):
        result = self._scan(express("""
            const UpdateMe = z.object({ name: z.string().max(100) }).strict();
            app.patch('/api/users/me', async (req, res) => {
              const data = UpdateMe.parse(req.body);
              res.json(await prisma.user.update({ where: { id: req.user.id }, data, select: { id: true, name: true } }));
            });
            """))
        self.assertEqual([], hits(result, "PSC-AUTHZ-004"))

    def test_a_body_replaced_by_its_parsed_form_is_not_raw(self):
        def found(files):
            return [(f.confidence, bool(f.assumptions)) for f in hits(self._scan(files), "PSC-AUTHZ-004")]

        schema = "const postSchema = z.object({ title: z.string() });\n"
        route = "app.post('/api/posts', validate(postSchema), async (req, res) => {\n  await prisma.post.create({ data: req.body });\n});\n"
        zod = "const r = schema.safeParse(req.body); if (!r.success) return res.status(400).end(); {}"
        for body, expected in (
            (zod.format("req.body = r.data; next();"), []),
            ("req.body = schema.parse(req.body); next();", []),
            ("req.body = await schema.parseAsync(req.body); next();", []),
            ("const { error, value } = schema.validate(req.body); if (error) return next(error); req.body = value; next();", []),
            ("const parsed = schema.parse({ body: req.body, query: req.query }); req.body = parsed.body; next();", []),
            ("req.body = await schema.validate(req.body, { stripUnknown: true }); next();", []),
            # Checked, but the raw body goes on to the handler.
            (zod.format("next();"), [("high", False)]),
            ("schema.parse(req.body); next();", [("high", False)]),
            ("req.body = JSON.parse(req.body); next();", [("high", False)]),
            ("req.body = await schema.validate(req.body); next();", [("high", False)]),
            ("const { value } = schema.validate(req.body, { allowUnknown: true }); req.body = value; next();", [("high", False)]),
        ):
            mw = f"const validate = (schema) => async (req, res, next) => {{ {body} }};\n"
            with self.subTest(body=body):
                self.assertEqual(expected, found(express(schema + mw + route)))
        replaces = "validate = (schema) => (req, res, next) => { req.body = schema.parse(req.body); next(); };\n"
        imported = express("import { validate } from './validate';\n" + schema + route)
        self.assertEqual([], found({**imported, "src/validate.ts": "export const " + replaces}))
        for loose in ("z.object({ title: z.string() }).passthrough()", "z.looseObject({ title: z.string() })", "z.any()"):
            with self.subTest(schema=loose):
                self.assertEqual([("high", False)], found(express(f"const postSchema = {loose};\nconst {replaces}{route}")))
        self.assertEqual([("low", True)], found(express(f"const {replaces}{route}")), "the schema was not found")
        inline = ("app.post('/api/posts', async (req, res) => {\n  req.body = postSchema.parse(req.body);\n"
                  "  await prisma.post.create({ data: req.body });\n});\n")
        self.assertEqual([], found(express(schema + inline)))
        raw = "  app.post('/api/drafts', async (req, res) => {\n    await prisma.post.create({ data: req.body });\n  });\n"
        both = express(f"{schema}module.exports = (app) => {{\n{inline}{raw}}};\n")
        self.assertEqual([("high", False)], found(both), "another route's parse says nothing about this one")

    def test_tenant_from_request_with_membership_middleware_negative(self):
        result = self._scan(express("""
            app.get('/api/orgs/:orgId/projects', requireMembership, async (req, res) => {
              res.json(await prisma.project.findMany({ where: { orgId: req.params.orgId }, take: 50 }));
            });
            """))
        self.assertEqual([], hits(result, "PSC-AUTHZ-005"))

    def test_a_check_on_the_record_is_resource_level(self):
        load = "const org = await prisma.org.findUnique({ where: { id: req.params.orgId } });"
        read = "res.json(await prisma.project.findMany({ where: { orgId: req.params.orgId }, take: 5 }));\n});"
        owner = "if (org.ownerId !== req.user.id) return res.status(403).end();"
        policy = "if (!(await permit.check(req.user.id, 'read', { type: 'org', key: req.params.orgId }))) return res.status(403).end();"
        open_ = "app.get('/api/orgs/:orgId/projects', async (req, res) => {"
        for rule_id, body in (("PSC-AUTHZ-001", (load, read)), ("PSC-AUTHZ-005", (read,))):
            with self.subTest(rule=rule_id):
                self.assertTrue(self.route(rule_id, open_, *body))
                self.assertEqual([], self.route(rule_id, open_, *body[:-1], policy, read))
        self.assertEqual([], self.route("PSC-AUTHZ-001", open_, load, owner, read))

    def test_a_user_record_mapped_before_it_is_sent_is_shaped(self):
        def me(tail):
            return self.route("PSC-AUTHZ-008", "app.get('/api/me', async (req, res) => {",
                              "res.json(await prisma.user.findUnique({ where: { id: req.user.id } })" + tail + ");", "});")
        self.assertTrue(me(""))
        self.assertEqual([], me(".then(toPublicUser)"))

    def test_unscoped_list_confidence_follows_what_the_entrypoint_checks(self):
        read = "res.json(await prisma.invoice.findMany());\n});"
        for check, confidence in (("", "high"), ("requireRole('viewer'), ", "low")):
            with self.subTest(check=check):
                found = self.route("PSC-AUTHZ-002", f"app.get('/api/invoices', {check}async (req, res) => {{", read)
                self.assertEqual([confidence], [f.confidence for f in found])

    def test_an_orm_user_returned_without_a_response_model(self):
        me = """
            @router.get("/me"%s)
            def me(user: User = Depends(get_current_user)):
                return user
            """
        self.assertEqual(["low"], [f.confidence for f in hits(self._scan(fastapi(me % "")), "PSC-AUTHZ-008")])
        self.assertEqual([], hits(self._scan(fastapi(me % ", response_model=UserOut")), "PSC-AUTHZ-008"))

    def test_mass_assignment_is_high_where_privileges_are_at_stake(self):
        def write(model):
            return self.route("PSC-AUTHZ-004", "app.post('/api/things', async (req, res) => {",
                              f"res.json(await prisma.{model}.create({{ data: req.body }}));", "});")
        self.assertEqual(["high"], [f.severity for f in write("user")])
        self.assertEqual(["medium"], [f.severity for f in write("color")])

    def test_fail_open_catch_next(self):
        result = self._scan({"src/middleware/auth.ts": """
            export async function requireSession(req, res, next) {
              try {
                req.user = await sessions.verify(req.cookies.sid);
                next();
              } catch (err) {
                next();
              }
            }
            """})
        f = hits(result, "PSC-AUTHZ-009")
        self.assertEqual(1, len(f))
        self.assertEqual(7, f[0].location.line)

    def test_cache_key_user_only(self):
        files = {"src/lib/permissions.ts": """
            const decisionCache = new Map();
            export async function canAccessProject(user, projectId) {
              const cacheKey = `perm:${user.id}`;
              if (decisionCache.has(cacheKey)) return decisionCache.get(cacheKey);
              const allowed = await policy.allowed(user.id, projectId);
              decisionCache.set(cacheKey, allowed);
              return allowed;
            }
            """}
        f = hits(self._scan(files), "PSC-AUTHZ-010")
        self.assertEqual(1, len(f))
        good = {"src/lib/permissions.ts": files["src/lib/permissions.ts"].replace("`perm:${user.id}`", "`perm:${user.id}:${projectId}:read`")}
        self.assertEqual([], hits(self._scan(good), "PSC-AUTHZ-010"))

    def test_n_plus_one_permit_check_in_map(self):
        result = self._scan({"src/routes/projects.ts": """
            export async function list(req, res) {
              const projects = await prisma.project.findMany({ where: { orgId: req.user.orgId }, take: 100 });
              const visible = await Promise.all(projects.map((p) => permit.check(req.user.id, 'read', { type: 'project', key: p.id })));
              res.json(projects.filter((_, i) => visible[i]));
            }
            """})
        f = hits(result, "PSC-AUTHZ-011")
        self.assertEqual(1, len(f))
        self.assertIn("Promise.all(projects.map(", _source_line(result, f[0]))

    def test_drf_viewset_bola(self):
        result = self._scan({
            "crm/urls.py": DRF_URLS,
            "crm/views.py": """
                from rest_framework import viewsets
                from rest_framework.permissions import IsAuthenticated
                class DealViewSet(viewsets.ModelViewSet):
                    permission_classes = [IsAuthenticated]
                    queryset = Deal.objects.all()
                    serializer_class = DealSerializer
                """,
        })
        f = hits(result, "PSC-AUTHZ-001")
        self.assertEqual(1, len(f), [(x.location.line, x.entrypoint) for x in f])
        self.assertIn("queryset = Deal.objects.all()", _source_line(result, f[0]))

    def test_next_middleware_only(self):
        files = {
            "package.json": '{"dependencies": {"next": "15.3.0"}}',
            "middleware.ts": """
                import { NextResponse } from 'next/server';
                export function middleware(req) {
                  if (!req.cookies.get('session')) return NextResponse.redirect(new URL('/login', req.url));
                }
                export const config = { matcher: ['/api/documents/:path*'] };
                """,
            "app/api/documents/route.ts": """
                import { prisma } from '@/lib/db';
                export async function GET() {
                  return Response.json(await prisma.document.findMany({ take: 20 }));
                }
                """,
        }
        result = self._scan(files)
        f = hits(result, "PSC-AUTHZ-012")
        self.assertEqual(1, len(f))
        self.assertIn("export async function GET(", _source_line(result, f[0]))
        safe = dict(files)
        safe["app/api/documents/route.ts"] = """
            import { auth } from '@/auth';
            import { prisma } from '@/lib/db';
            export async function GET() {
              const session = await auth();
              if (!session) return new Response(null, { status: 401 });
              return Response.json(await prisma.document.findMany({ where: { workspaceId: session.user.workspaceId }, take: 20 }));
            }
            """
        self.assertEqual([], hits(self._scan(safe), "PSC-AUTHZ-012"))

    def test_post_fetch_visibility_guard_skips_read_not_write(self):
        result = self._scan({
            "src/auth.ts": "export function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }",
            "src/routes.ts": """
                import express from 'express';
                import { requireAuth } from './auth';
                const app = express();
                app.use(requireAuth);
                app.get('/api/programs/:id', async (req, res) => {
                  const program = await prisma.program.findUnique({ where: { id: req.params.id } });
                  if (!program || program.status !== 'PUBLISHED') {
                    return res.status(404).json({ error: 'Not found' });
                  }
                  res.json(program);
                });
                app.delete('/api/programs/:id', async (req, res) => {
                  const program = await prisma.program.findUnique({ where: { id: req.params.id } });
                  if (!program || program.status !== 'PUBLISHED') {
                    return res.status(404).json({ error: 'Not found' });
                  }
                  await prisma.program.delete({ where: { id: req.params.id } });
                  res.sendStatus(204);
                });
                """,
        })
        found = hits(result, "PSC-AUTHZ-001")
        self.assertEqual(1, len(found), [(f.entrypoint, f.location.line) for f in found])
        self.assertIn("DELETE /api/programs/:id", found[0].entrypoint)

    def test_unowned_schema_model_lowers_get_confidence_not_owned_model(self):
        result = self._scan({
            "prisma/schema.prisma": """
                model CurriculumUnit {
                  id String @id
                  title String
                }
                model Document {
                  id String @id
                  userId String
                  title String
                }
                """,
            "src/auth.ts": "export function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }",
            "src/routes.ts": """
                import express from 'express';
                import { requireAuth } from './auth';
                const app = express();
                app.use(requireAuth);
                app.get('/api/units/:id', async (req, res) => {
                  res.json(await prisma.curriculumUnit.findUnique({ where: { id: req.params.id } }));
                });
                app.get('/api/documents/:id', async (req, res) => {
                  res.json(await prisma.document.findUnique({ where: { id: req.params.id } }));
                });
                """,
        })
        found = {f.entrypoint: f for f in hits(result, "PSC-AUTHZ-001")}
        self.assertIn("GET /api/units/:id", found)
        self.assertEqual("low", found["GET /api/units/:id"].confidence)
        self.assertTrue(any("no user or tenant ownership field" in a for a in found["GET /api/units/:id"].assumptions))
        self.assertIn("GET /api/documents/:id", found)
        self.assertEqual("high", found["GET /api/documents/:id"].confidence)

    def test_discarded_boolean_permission_call_is_not_enforced(self):
        result = self._scan({
            "src/auth.ts": "export function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }",
            "src/routes.ts": """
                import express from 'express';
                import { requireAuth } from './auth';
                const app = express();
                app.use(requireAuth);
                app.delete('/api/invoices/:id', async (req, res) => {
                  await permit.check(req.user.id, 'delete', req.params.id);
                  await prisma.invoice.delete({ where: { id: req.params.id } });
                  res.sendStatus(204);
                });
                app.delete('/api/safe-invoices/:id', async (req, res) => {
                  await authorize(req.user.id, 'delete', req.params.id);
                  await prisma.invoice.delete({ where: { id: req.params.id } });
                  res.sendStatus(204);
                });
                """,
        })
        found = hits(result, "PSC-AUTHZ-001")
        self.assertEqual(1, len(found), [(f.entrypoint, f.location.line) for f in found])
        self.assertIn("/api/invoices/:id", found[0].entrypoint)

    def test_swallowed_throwing_permission_check_is_not_enforced(self):
        result = self._scan({
            "src/auth.ts": "export function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }",
            "src/routes.ts": """
                import express from 'express';
                import { requireAuth } from './auth';
                const app = express();
                app.use(requireAuth);
                app.delete('/api/swallowed/:id', async (req, res) => {
                  try {
                    await authorize(req.user.id, 'delete', req.params.id);
                  } catch (e) {
                    console.warn(e);
                  }
                  await prisma.document.delete({ where: { id: req.params.id } });
                  res.sendStatus(204);
                });
                app.delete('/api/rethrows/:id', async (req, res) => {
                  try {
                    await authorize(req.user.id, 'delete', req.params.id);
                  } catch (e) {
                    return res.sendStatus(403);
                  }
                  await prisma.document.delete({ where: { id: req.params.id } });
                  res.sendStatus(204);
                });
                """,
        })
        found = hits(result, "PSC-AUTHZ-001")
        self.assertEqual(1, len(found), [(f.entrypoint, f.location.line) for f in found])
        self.assertIn("/api/swallowed/:id", found[0].entrypoint)

    def test_unrelated_404_does_not_make_logging_role_if_enforced(self):
        result = self._scan({
            "src/auth.ts": "export function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }",
            "src/routes.ts": """
                import express from 'express';
                import { requireAuth } from './auth';
                const app = express();
                app.use(requireAuth);
                app.delete('/api/admin/users/:id', async (req, res) => {
                  if (req.user.role === 'admin') {
                    console.log('admin action');
                  }
                  const user = await prisma.user.findUnique({ where: { id: req.params.id } });
                  if (!user) return res.sendStatus(404);
                  await prisma.user.delete({ where: { id: req.params.id } });
                  res.sendStatus(204);
                });
                app.delete('/api/admin/safe/:id', async (req, res) => {
                  if (req.user.role === 'admin') {
                    await prisma.user.delete({ where: { id: req.params.id } });
                    return res.sendStatus(204);
                  } else {
                    return res.sendStatus(403);
                  }
                });
                """,
        })
        eps = {e.path: e for e in result.entrypoints}
        self.assertEqual("none", eps["/api/admin/users/:id"].authz)
        self.assertEqual("role", eps["/api/admin/safe/:id"].authz)

    def test_custom_authz_function_assigned_and_ignored_is_not_enforced(self):
        result = self._scan({
            ".permiscope.json": '{"authz_functions": ["myGate"]}',
            "src/auth.ts": "export function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }",
            "src/routes.ts": """
                import express from 'express';
                import { requireAuth } from './auth';
                const app = express();
                app.use(requireAuth);
                app.delete('/api/ignored/:id', async (req, res) => {
                  const ok = await myGate(req.user, req.params.id);
                  await prisma.document.delete({ where: { id: req.params.id } });
                  res.sendStatus(204);
                });
                app.delete('/api/checked/:id', async (req, res) => {
                  const ok = await myGate(req.user, req.params.id);
                  if (!ok) return res.sendStatus(403);
                  await prisma.document.delete({ where: { id: req.params.id } });
                  res.sendStatus(204);
                });
                """,
        })
        found = hits(result, "PSC-AUTHZ-001")
        self.assertEqual(1, len(found), [(f.entrypoint, f.location.line) for f in found])
        self.assertIn("/api/ignored/:id", found[0].entrypoint)

    def test_branch_guarded_admin_query_and_session_subscript_scoping(self):
        result = self._scan({
            "app.py": """
                from flask import Flask, session
                app = Flask(__name__)

                @app.get('/api/tokens/<int:token_id>')
                @login_required
                def get_token(token_id):
                    if is_admin():
                        return Tokens.query.filter_by(id=token_id).first_or_404()
                    else:
                        return Tokens.query.filter_by(id=token_id, user_id=session["id"]).first_or_404()

                @app.get('/api/leaky/<int:token_id>')
                @login_required
                def get_leaky(token_id):
                    if not is_admin():
                        return Tokens.query.filter_by(id=token_id).first_or_404()
                    return {}
                """,
        })
        found = hits(result, "PSC-AUTHZ-001")
        self.assertEqual(1, len(found), [(f.entrypoint, f.location.line) for f in found])
        self.assertIn("/api/leaky/<int:token_id>", found[0].entrypoint)

    def test_ownership_check_after_mutation_does_not_suppress_bola(self):
        result = self._scan({
            "src/auth.ts": "export function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }",
            "src/routes.ts": """
                import express from 'express';
                import { requireAuth } from './auth';
                const app = express();
                app.use(requireAuth);
                app.delete('/api/late/:id', async (req, res) => {
                  const doc = await prisma.invoice.delete({ where: { id: req.params.id } });
                  if (doc.userId !== req.user.id) return res.sendStatus(403);
                  res.sendStatus(204);
                });
                app.delete('/api/before/:id', async (req, res) => {
                  const doc = await prisma.invoice.findUnique({ where: { id: req.params.id } });
                  if (!doc || doc.userId !== req.user.id) return res.sendStatus(403);
                  await prisma.invoice.delete({ where: { id: req.params.id } });
                  res.sendStatus(204);
                });
                """,
        })
        found = hits(result, "PSC-AUTHZ-001")
        self.assertEqual(1, len(found), [(f.entrypoint, f.location.line) for f in found])
        self.assertIn("/api/late/:id", found[0].entrypoint)

    def test_nest_authenticated_decorator_options_count_as_authz(self):
        result = self._scan({
            "src/admin.controller.ts": """
                import { Controller, Post } from '@nestjs/common';
                @Controller('admin')
                export class AdminController {
                  @Post('unlink-all')
                  @Authenticated({ permission: Permission.AdminAuthUnlinkAll, admin: true })
                  unlinkAll() { return {}; }

                  @Post('reset')
                  @Authenticated()
                  reset() { return {}; }
                }
                """,
        })
        found = hits(result, "PSC-AUTHZ-003")
        self.assertEqual(1, len(found), [(f.entrypoint, f.location.line) for f in found])
        self.assertIn("POST /admin/reset", found[0].entrypoint)

    def test_permission_guarded_tenant_route_scopes_tenant_filtered_queries(self):
        result = self._scan({
            "urls.py": """
                from django.urls import path
                from .views import GuardedCycleView, UnguardedCycleView
                urlpatterns = [
                    path('workspaces/<str:slug>/projects/<uuid:project_id>/cycles/<uuid:cycle_id>', GuardedCycleView.as_view()),
                    path('workspaces/<str:slug>/projects/<uuid:project_id>/open/<uuid:cycle_id>', UnguardedCycleView.as_view()),
                ]
                """,
            "views.py": """
                from rest_framework.views import APIView
                class GuardedCycleView(APIView):
                    permission_classes = [IsWorkspaceMemberPermission]
                    def delete(self, request, slug, project_id, cycle_id):
                        Cycle.objects.filter(id=cycle_id, project_id=project_id, workspace__slug=slug).delete()
                        return Response(status=204)
                class UnguardedCycleView(APIView):
                    permission_classes = [IsAuthenticated]
                    def delete(self, request, slug, project_id, cycle_id):
                        Cycle.objects.filter(id=cycle_id, project_id=project_id, workspace__slug=slug).delete()
                        return Response(status=204)
                """,
        })
        found = hits(result, "PSC-AUTHZ-001")
        self.assertEqual(1, len(found), [(f.entrypoint, f.location.line) for f in found])
        self.assertIn("/open/", found[0].entrypoint)

    def test_schema_sensitive_columns_and_per_table_rls(self):
        result = self._scan({
            "migrations/001.sql": """
                CREATE TABLE entries (id uuid PRIMARY KEY, email text);
                CREATE TABLE catalog_items (id uuid PRIMARY KEY, title text);
                CREATE TABLE invoices (id uuid PRIMARY KEY, user_id uuid);
                ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
                """,
            "src/auth.ts": "export function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }",
            "src/routes.ts": """
                import express from 'express';
                import { requireAuth } from './auth';
                const app = express();
                app.use(requireAuth);
                app.get('/api/entries', async (req, res) => {
                  res.json(await prisma.entry.findMany({ take: 20 }));
                });
                app.get('/api/catalog', async (req, res) => {
                  res.json(await prisma.catalogItem.findMany({ take: 20 }));
                });
                app.get('/api/invoices/:id', async (req, res) => {
                  res.json(await prisma.invoice.findUnique({ where: { id: req.params.id } }));
                });
                """,
        })
        authz2 = hits(result, "PSC-AUTHZ-002")
        self.assertEqual(["GET /api/entries"], [f.entrypoint for f in authz2])
        authz1 = hits(result, "PSC-AUTHZ-001")
        self.assertEqual(1, len(authz1))
        self.assertEqual("low", authz1[0].confidence)
        self.assertTrue(any("row-level security" in a for a in authz1[0].assumptions))

    def test_authorized_parent_record_provenance_scopes_child_ops(self):
        result = self._scan({
            "src/auth.ts": "export function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }",
            "src/routes.ts": """
                import express from 'express';
                import { requireAuth } from './auth';
                const app = express();
                app.use(requireAuth);
                app.delete('/api/sessions/:id/notes/:noteId', async (req, res) => {
                  const session = await prisma.session.findFirst({ where: { id: req.params.id, userId: req.user.id } });
                  if (!session) return res.sendStatus(404);
                  await prisma.note.delete({ where: { id: req.params.noteId, sessionId: session.id } });
                  res.sendStatus(204);
                });
                app.delete('/api/unscoped/:id/notes/:noteId', async (req, res) => {
                  const session = await prisma.session.findUnique({ where: { id: req.params.id } });
                  if (!session) return res.sendStatus(404);
                  await prisma.note.delete({ where: { id: req.params.noteId, sessionId: session.id } });
                  res.sendStatus(204);
                });
                """,
        })
        found = hits(result, "PSC-AUTHZ-001")
        self.assertTrue(all("/unscoped/" in (f.entrypoint or "") for f in found), [(f.entrypoint, f.location.line) for f in found])
        self.assertGreaterEqual(len(found), 1)

    def test_hillclimb_precision_fixes_preserve_recall_and_drop_false_positives(self):
        # 1. Non-RBAC LLM chat message roles and migration roles do not trigger PSC-AUTHZ-007.
        llm_roles = scan_files({
            "a.ts": "export const f = (message) => message?.role === 'user' || message?.role === 'assistant';\n",
            "b.ts": "export const g = (msg) => msg.role === 'user' || msg.role === 'system';\n",
            "c.ts": "export const h = (messages) => messages.filter((m) => m.role === 'user');\n",
            "migrations/001.ts": "export const up = (rows) => rows.filter((m) => m.role === 'main');\n",
        })
        self.assertEqual([], hits(llm_roles, "PSC-AUTHZ-007"))

        # 2. Same-input password validation and sentinel/alias compares do not trigger PSC-AUTHN-015,
        # while real secret-vs-input comparison still fires.
        timing = scan_files({
            "app.py": """
                MASTER_KEY_ALIAS = "master_key_alias"
                def change_password(body):
                    if body.current_password == body.new_password:
                        return False
                    if body.api_key != MASTER_KEY_ALIAS:
                        return True
                    return body.password == stored_password
                """,
        })
        timing_hits = hits(timing, "PSC-AUTHN-015")
        self.assertEqual(1, len(timing_hits), [(f.location.line, f.location.snippet) for f in timing_hits])
        self.assertIn("stored_password", timing_hits[0].location.snippet)

        # 3. Empty/stub Next.js 204 GET handler is skipped by PSC-AUTHZ-012.
        stub = scan_files({
            "package.json": '{"dependencies": {"next": "15.3.0"}}',
            "middleware.ts": (
                "import { NextResponse } from 'next/server';\n"
                "export function middleware(req) {\n"
                "  if (!req.cookies.get('session')) return NextResponse.redirect(new URL('/login', req.url));\n"
                "}\n"
                "export const config = { matcher: ['/api/stream/:path*'] };\n"
            ),
            "app/api/stream/route.ts": "export function GET() { return new Response(null, { status: 204 }); }\n",
        })
        self.assertEqual([], hits(stub, "PSC-AUTHZ-012"))

        # 4. Fixed retry loop (for _ in range(60)) does not trigger PSC-AUTHZ-011.
        retry = scan_files({
            "app.py": """
                async def poll(client, user):
                    for _ in range(60):
                        if await client.has_permission(user, "read"):
                            break
                """,
        })
        self.assertEqual([], hits(retry, "PSC-AUTHZ-011"))

        # 5. Multi-strategy fail-closed try/catch guard stays enforced, and @Acl is recognized.
        nest = scan_files({
            "package.json": '{"dependencies": {"@nestjs/common": "10.0.0"}}',
            "src/guard.ts": """
                import { Injectable } from '@nestjs/common';
                @Injectable()
                export class MultiGuard {
                  async canActivate(context) {
                    let result;
                    try {
                      result = await this.verifyJwt(context);
                    } catch (e) {
                      console.log(e);
                    }
                    if (result) return true;
                    return false;
                  }
                }
                """,
            "src/items.controller.ts": """
                import { Controller, Post, UseGuards } from '@nestjs/common';
                import { MultiGuard } from './guard';
                @Controller('/items')
                export class ItemsController {
                  @UseGuards(MultiGuard)
                  @Acl('itemCreate')
                  @Post()
                  async create() { return prisma.item.create({ data: { a: 1 } }); }
                }
                """,
        })
        self.assertEqual([], hits(nest, "PSC-AUTHN-011"))


class ControllerInAnotherFile(unittest.TestCase):
    """A finding in a handler that the route file only names is reported where the handler is."""

    ROUTES = ("const express = require('express');\nconst { remove } = require('./controller');\nconst app = express();\n"
              "app.use((req, res, next) => { if (!req.user) return res.status(401).end(); next(); });\napp.delete('/notes/:id', remove);\n")
    CONTROLLER = "\n" * 8 + "exports.remove = async (req, res) => {\n  %s\n  await prisma.note.delete({ where: { id: req.params.id } });\n  res.end();\n};\n"

    def test_location_and_suppression(self):
        for comment, status in (("// deletes the note", "open"), ("// permiscope-ignore PSC-AUTHZ-001 -- shared notes", "suppressed")):
            with self.subTest(comment=comment):
                found = hits(scan_files({"routes.js": self.ROUTES, "controller.js": self.CONTROLLER % comment}), "PSC-AUTHZ-001")
                self.assertEqual([("controller.js", 11, status)], [(f.location.path, f.location.line, f.status) for f in found])
                self.assertIn("prisma.note.delete", found[0].location.snippet)

    def test_a_service_next_to_the_controller(self):
        service = ("const drop = async (id) => {\n  await prisma.note.delete({ where: { id } });\n};\n"
                   "exports.remove = async (req, res) => {\n  await drop(req.params.id);\n  res.end();\n};\n")
        self.assertEqual([("controller.js", 2)], [(f.location.path, f.location.line) for f in hits(scan_files({"routes.js": self.ROUTES, "controller.js": service}), "PSC-AUTHZ-001")])

    def test_a_handler_that_a_route_file_passes_on(self):
        files = {"app/api/notes/[id]/route.ts": "export { DELETE } from '@/lib/handler';\n",
                 "lib/handler.ts": "\n\nexport async function DELETE(req, { params }) {\n  await prisma.note.delete({ where: { id: params.id } });\n}\n"}
        self.assertEqual([("lib/handler.ts", 4)], [(f.location.path, f.location.line) for f in hits(scan_files(files), "PSC-AUTHZ-001")])


class ChecksThatCount(unittest.TestCase):
    """Role and tenant checks that the rules on roles and object access must see, next to similar code that they must not."""

    def found(self, rule, files):
        return [f.entrypoint for f in hits(scan_files(files), rule)]

    def test_a_role_in_a_list(self):
        route = ("const app = require('express')();\napp.use(requireAuth);\napp.delete('/admin/users/:id', async (req, res) => {\n  if (!['admin', 'owner'].includes(%s)) return res.status(403).end();\n"
                 "  await prisma.user.delete({ where: { id: req.params.id } });\n  res.end();\n});\n")
        self.assertEqual([], self.found("PSC-AUTHZ-003", {"app.js": route % "req.user.role"}))
        self.assertEqual(["DELETE /admin/users/:id"], self.found("PSC-AUTHZ-003", {"app.js": route % "req.body.role"}))

    def test_the_tenant_of_the_caller(self):
        route = ("from fastapi import APIRouter, Depends, HTTPException\nrouter = APIRouter()\n\n@router.get('/orgs/{org_id}/invoices')\ndef invoices(org_id: str, user=Depends(get_current_user), db=Depends(get_db)):\n"
                 "    if %s:\n        raise HTTPException(403)\n    return db.query(Invoice).filter(Invoice.org_id == org_id).all()\n")
        for condition in ("org_id != user.org_id", "user.org_id != org_id", "org_id not in user.org_ids"):
            with self.subTest(condition=condition):
                self.assertEqual([], self.found("PSC-AUTHZ-005", {"main.py": route % condition}))
        for condition in ("user.org_id is None", "user.org_id == 'acme'", "org_id not in ALLOWED"):
            with self.subTest(condition=condition):
                self.assertEqual(["GET /orgs/{org_id}/invoices"], self.found("PSC-AUTHZ-005", {"main.py": route % condition}))

    def test_a_nest_handler_without_a_role(self):
        guard = ("@Injectable()\nexport class RolesGuard implements CanActivate {\n  canActivate(context) {\n    const roles = this.reflector.get('roles', context.getHandler());\n    if (!roles) return true;\n"
                 "    return roles.includes(context.switchToHttp().getRequest().user.role);\n  }\n}\n")
        controller = ("import { RolesGuard } from './roles.guard';\n@UseGuards(AuthGuard('jwt'), RolesGuard)\n@Controller('admin/users')\nexport class Users {\n  %s@Post(':id/ban')\n"
                      "  ban(@Param('id') id: string) { return prisma.user.update({ where: { id }, data: { banned: true } }); }\n}\n")
        for declared, expected in (("", ["POST /admin/users/:id/ban"]), ("@Roles('admin') ", [])):
            self.assertEqual(expected, self.found("PSC-AUTHZ-003", {"src/roles.guard.ts": guard, "src/users.controller.ts": controller % declared}))


class PythonIdentityAndHelpers(unittest.TestCase):
    """Who the caller is, and checks that a Python helper makes."""

    JWT_APP = (
        "from flask import Flask, abort\nfrom flask_jwt_extended import get_current_user, get_jwt, get_jwt_identity, jwt_required\n"
        "app = Flask(__name__)\n@app.delete('/orders/<int:order_id>')\n@jwt_required()\ndef remove(order_id):\n{body}\n    db.session.delete(order)\n    return '', 204\n")

    def flask_jwt(self, body):
        result = scan_files({"app.py": self.JWT_APP.format(body=textwrap.indent(body, "    "))})
        return len(hits(result, "PSC-AUTHZ-001"))

    def test_flask_jwt_extended_identity(self):
        compare = "order = Order.query.get_or_404(order_id)\nif order.{field} != {caller}:\n    abort(403)"
        for body in (
                "user_id = get_jwt_identity()\norder = Order.query.filter_by(id=order_id, user_id=user_id).first_or_404()",
                "order = Order.query.filter_by(id=order_id, user_id=get_jwt_identity()).first_or_404()",
                "order = Order.query.filter_by(id=order_id, user_id=get_current_user().id).first_or_404()",
                compare.format(field="user_id", caller="get_jwt_identity()"), compare.format(field="user_id", caller="get_jwt()['sub']"),
                "claims = get_jwt()\n" + compare.format(field="tenant_id", caller="claims['tenant_id']")):
            with self.subTest(body=body):
                self.assertEqual(0, self.flask_jwt(body))

    def test_flask_jwt_extended_without_a_check(self):
        for body in ("order = Order.query.get_or_404(order_id)", "log(get_jwt_identity())\norder = Order.query.get_or_404(order_id)",
                     "order = Order.query.filter_by(id=order_id, region=get_jwt()['region']).first_or_404()"):
            with self.subTest(body=body):
                self.assertEqual(1, self.flask_jwt(body))

    def test_flask_jwt_extended_list(self):
        app = self.JWT_APP.split("@app.delete")[0] + "@app.get('/orders')\n@jwt_required()\ndef mine():\n    return Order.query{query}.all()\n"
        self.assertEqual([], hits(scan_files({"app.py": app.format(query=".filter_by(user_id=get_jwt_identity())")}), "PSC-AUTHZ-002"))
        self.assertEqual(1, len(hits(scan_files({"app.py": app.format(query="")}), "PSC-AUTHZ-002")))

    API = (
        "from fastapi import FastAPI, Depends, HTTPException\nfrom fastapi.security import HTTPBearer\nfrom db import get_db, Order\nimport jwt\n"
        "app = FastAPI()\nbearer = HTTPBearer()\ndef get_current_user(cred=Depends(bearer)):\n    return jwt.decode(cred.credentials, KEY, algorithms=['HS256'], audience='a')\n"
        "{helper}\n@app.delete('/orders/{{order_id}}')\ndef remove(order_id: int, user=Depends(get_current_user), db=Depends(get_db)):\n"
        "    order = db.get(Order, order_id)\n{body}\n    db.delete(order)\n    return order\n")

    def helper(self, helper, body):
        result = scan_files({"main.py": self.API.format(helper=textwrap.dedent(helper).strip(), body=textwrap.indent(textwrap.dedent(body).strip(), "    "))})
        return result.entrypoints[0].authz, len(hits(result, "PSC-AUTHZ-001"))

    RAISES = "def {name}(order, user):\n    if order.owner_id != user.id:\n        raise HTTPException(status_code=403)"
    ANSWERS = "def is_mine(order, user):\n    return order.owner_id == user.id"
    BRANCHES = "def is_mine(order, user):\n    if order.owner_id != user.id:\n        return False\n    return True"

    def test_a_helper_that_is_given_the_record(self):
        for name in ("ensure_owner", "check_order_access", "guard_it"):
            with self.subTest(name=name):
                self.assertEqual(("resource", 0), self.helper(self.RAISES.format(name=name), f"{name}(order, user)"))
        busy = "\n".join(f"def step{i}(order):\n    return order.total" for i in range(8)) + "\n" + self.RAISES.format(name="ensure_owner")
        self.assertEqual(("resource", 0), self.helper(busy, "\n".join(f"step{i}(order)" for i in range(8)) + "\nensure_owner(order, user)"))

    def test_a_helper_that_only_uses_the_record(self):
        for helper, body in (
                ("def serialize(order, user):\n    return {'id': order.id, 'viewer': user.id}", "serialize(order, user)"),
                ("def log_access(order, user):\n    if order.owner_id != user.id:\n        logger.warning('other user')", "log_access(order, user)"),
                ("def lines(db, order):\n    return db.query(Line).filter(Line.order_id == order.id).all()", "lines(db, order)")):
            with self.subTest(helper=helper):
                self.assertEqual(("none", 1), self.helper(helper, body))

    def test_the_answer_of_a_helper_is_used(self):
        refuse = "    raise HTTPException(403)"
        for answer in (self.ANSWERS, self.BRANCHES):
            for body in (
                    "if not is_mine(order, user):\n" + refuse, "mine = is_mine(order, user)\nif not mine:\n" + refuse,
                    "allowed = is_mine(order, user) or user.is_admin\nif not allowed:\n" + refuse, "assert is_mine(order, user)",
                    "if not (mine := is_mine(order, user)):\n" + refuse, "require(is_mine(order, user))"):
                with self.subTest(answer=answer, body=body):
                    self.assertEqual(("resource", 0), self.helper(answer, body))

    def test_the_answer_of_a_helper_is_ignored(self):
        for answer in (self.ANSWERS, self.BRANCHES):
            for body in ("is_mine(order, user)", "mine = is_mine(order, user)\nprint(mine)", "logger.info('mine: %s', is_mine(order, user))",
                         "mine = is_mine(order, user)\nlabel = f'{mine}'\nlogger.info(label)", "mine = is_mine(order, user)\nif order.total > 5:\n    print('big')"):
                with self.subTest(answer=answer, body=body):
                    self.assertEqual(("none", 1), self.helper(answer, body))


class LifecycleStateIsNotVisibility(unittest.TestCase):
    """A record that is active is not thereby public."""

    def node(self, query, guard=""):
        return hits(scan_files({"package.json": '{"dependencies": {"express": "4.21.0"}}', "app.js": f"""
            const app = require('express')();
            app.get('/api/accounts/:id', async (req, res) => {{
              const account = await prisma.account.{query};
              {guard}
              res.json(account);
            }});
            """}), "PSC-AUTHZ-001")

    def test_active_records_are_still_reported(self):
        by_id = "findUnique({ where: { id: req.params.id } })"
        for query, guard in (
            (by_id, "if (!account || account.status !== 'active') return res.status(404).end();"),
            (by_id, "if (account.state === 'live') return res.json(account);"),
            ("findFirst({ where: { id: req.params.id, status: 'active' } })", ""),
        ):
            self.assertEqual(["high"], [f.confidence for f in self.node(query, guard)], (query, guard))
        python = scan_files({"app.py": textwrap.dedent("""
            from fastapi import FastAPI, HTTPException
            app = FastAPI()
            @app.get("/accounts/{account_id}")
            def read(account_id: int):
                account = db.query(Account).filter(Account.id == account_id).first()
                if account is None or account.status != "active":
                    raise HTTPException(404)
                return account
            """)})
        self.assertEqual(1, len(hits(python, "PSC-AUTHZ-001")))

    def test_published_records_are_not(self):
        by_id = "findUnique({ where: { id: req.params.id } })"
        self.assertEqual([], self.node(by_id, "if (!account || account.status !== 'published') return res.status(404).end();"))
        self.assertEqual([], self.node("findFirst({ where: { id: req.params.id, visibility: 'public' } })"))


class WritableUserSerializer(unittest.TestCase):
    """``fields = "__all__"`` on the user model lets clients set ``is_superuser`` when the viewset accepts writes."""

    def scan(self, view="", meta="", base="ModelViewSet", perms="IsAuthenticated", fields="", user="User = get_user_model()"):
        return hits(scan_files({
            "requirements.txt": "django\ndjangorestframework\n",
            "app/views.py": f"""
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AbstractUser
from django.db import models
from rest_framework import serializers, viewsets
from rest_framework.permissions import IsAuthenticated
{user}
class UserSerializer(serializers.ModelSerializer):
    {fields or 'pass'}
    class Meta:
        model = User
        fields = "__all__"
        {meta}
class UserViewSet(viewsets.{base}):
    serializer_class = UserSerializer
    permission_classes = [{perms}]
    {view}
    def get_queryset(self):
        return User.objects.filter(pk=self.request.user.pk)
""",
            "app/urls.py": "from rest_framework.routers import DefaultRouter\nfrom .views import UserViewSet\n"
                           "router = DefaultRouter()\nrouter.register('users', UserViewSet, basename='users')\nurlpatterns = router.urls\n",
        }), "PSC-AUTHZ-004")

    def test_writable(self):
        for case in ({}, {"meta": "read_only_fields = ['id']"}, {"meta": "read_only_fields = ['is_superuser', 'is_staff']"},
                     {"user": "class User(AbstractUser):\n    pass"}):
            found = self.scan(**case)
            self.assertEqual([("high", "high")], [(f.severity, f.confidence) for f in found], case)
            self.assertIn("class UserViewSet", found[0].location.snippet)
        self.assertNotIn("is_superuser", self.scan(meta="read_only_fields = ['is_superuser', 'is_staff']")[0].message)

    def test_not_writable(self):
        columns = ("is_superuser", "is_staff", "groups", "user_permissions")
        for case in ({"base": "ReadOnlyModelViewSet"}, {"meta": f"read_only_fields = {columns}"}, {"meta": "read_only_fields = SAFE"},
                     {"view": "http_method_names = ['get', 'delete']"}, {"perms": "IsSuperUser"},
                     {"meta": f"extra_kwargs = { {c: {'read_only': True} for c in columns} }"},
                     {"user": "class User(models.Model):\n    email = models.EmailField()"}):
            self.assertEqual([], self.scan(**case), case)


class JavaScriptHelperAnswers(unittest.TestCase):
    """A helper that compares the owner counts when the handler may act on its answer."""

    HELPER = "const owns = (order, userId) => order.userId === userId;\n"

    def found(self, body, helper=HELPER):
        app = ("const app = require('express')();\napp.use(requireAuth);\n" + helper + "app.delete('/orders/:id', async (req, res) => {\n"
               "  const order = await prisma.order.findUnique({ where: { id: req.params.id } });\n" + body +
               "\n  await prisma.order.delete({ where: { id: order.id } });\n  res.end();\n});\n")
        return len(hits(scan_files({"app.js": app}), "PSC-AUTHZ-001"))

    def test_the_answer_is_used(self):
        refuse = " return res.status(403).end();"
        for body in ("  if (!owns(order, req.user.id))" + refuse, "  const mine = owns(order, req.user.id);\n  if (!mine)" + refuse,
                     "  const mine = owns(order, req.user.id);\n  console.log(mine);\n  if (!mine)" + refuse,
                     "  const allowed = owns(order, req.user.id) || req.user.isAdmin;\n  if (!allowed)" + refuse, "  assert(owns(order, req.user.id));"):
            with self.subTest(body=body):
                self.assertEqual(0, self.found(body))

    def test_the_answer_is_only_logged(self):
        for body in ("  owns(order, req.user.id);", "  console.log(owns(order, req.user.id));", "  const mine = owns(order, req.user.id);\n  console.log(mine);",
                     "  const mine = owns(order, req.user.id);\n  logger.info('mine', { mine });", "  const mine = owns(order, req.user.id);"):
            with self.subTest(body=body):
                self.assertLess(0, self.found(body))

    def test_a_block_body(self):
        block = "const owns = (order, userId) => { return order.userId === userId; };\n"
        self.assertEqual(0, self.found("  if (!owns(order, req.user.id)) return res.status(403).end();", block))


class RecordsOpenedByAStoredSecret(unittest.TestCase):
    """A pipeline's webhook: the caller sends the secret whose hash the pipeline row stores, and nothing else."""

    @staticmethod
    def files(check: str):
        return {
            "package.json": '{"dependencies":{"next":"15.0.0","drizzle-orm":"0.30.0"}}',
            "src/app/api/pipelines/[id]/trigger/route.ts": textwrap.dedent("""
                import { pipelineTrigger } from "../../../../../server/entry";
                export async function POST(request: Request, context) {
                  const { id } = await context.params;
                  return pipelineTrigger(request, id);
                }
                """),
            "src/server/entry.ts": (
                'import { handleTrigger } from "./trigger";\n'
                "export const pipelineTrigger = (request: Request, pipelineId: string): Promise<Response> =>"
                " handleTrigger(request, { db: getDb(), pipelineId });\n"),
            "src/server/trigger.ts": textwrap.dedent(f"""
                import {{ createHash, timingSafeEqual }} from "node:crypto";
                import {{ and, eq }} from "drizzle-orm";
                function secretOf(request: Request): string | null {{
                  const bearer = /^Bearer\\s+(\\S+)$/i.exec(request.headers.get("authorization") ?? "")?.[1];
                  return bearer ?? request.headers.get("phean-pipeline-secret");
                }}
                function matches(secret: string, storedHash: string): boolean {{
                  const given = createHash("sha256").update(secret).digest();
                  const stored = Buffer.from(storedHash, "hex");
                  return given.length === stored.length && timingSafeEqual(given, stored);
                }}
                export async function handleTrigger(request: Request, {{ db, pipelineId }}: {{ db: Db; pipelineId: string }}): Promise<Response> {{
                  const secret = secretOf(request);
                  const [trigger] = secret
                    ? await db
                        .select({{ secretHash: pipelineTriggers.secretHash, tenantId: pipelineTriggers.tenantId }})
                        .from(pipelineTriggers)
                        .innerJoin(organization, eq(organization.id, pipelineTriggers.tenantId))
                        .where(and(eq(pipelineTriggers.pipelineId, pipelineId), eq(pipelineTriggers.kind, "webhook")))
                    : [];
                  {check}
                  const run = await beginRun(trigger.tenantId, pipelineId);
                  return Response.json({{ runId: run.id }}, {{ status: 202 }});
                }}
                """),
        }

    def test_a_secret_checked_against_the_record_authorizes_it(self):
        check = ('if (!trigger?.secretHash || !matches(secret, trigger.secretHash)) '
                 'return Response.json({ error: "Unknown pipeline, or a wrong secret." }, { status: 401 });')
        self.assertEqual([], hits(scan_files(self.files(check)), "PSC-AUTHZ-001"))

    def test_a_secret_shared_by_every_record_is_still_flagged(self):
        check = ('if (!trigger || !matches(secret, process.env.TRIGGER_SECRET_HASH)) '
                 'return Response.json({ error: "Unknown pipeline, or a wrong secret." }, { status: 401 });')
        self.assertEqual(1, len(hits(scan_files(self.files(check)), "PSC-AUTHZ-001")))


class ServiceRoutesUnderAdmin(unittest.TestCase):
    def test_a_cron_route_under_admin_has_no_user_role_to_check(self):
        def route(extra: str):
            return {"src/app/api/admin/rollup/route.ts": textwrap.dedent(f"""
                export async function GET(request: Request): Promise<Response> {{
                  const secret = process.env.CRON_SECRET;
                  const authorized = secret ? request.headers.get("authorization") === `Bearer ${{secret}}` : false;
                  if (!authorized) return new Response("Unauthorized", {{ status: 401 }});
                  {extra}
                  return Response.json(await rollUp());
                }}
                """), "package.json": '{"dependencies":{"next":"15.0.0"}}'}
        self.assertEqual([], hits(scan_files(route("")), "PSC-AUTHZ-003"))
        user = "const session = await getSession(); if (!session) return new Response('no', { status: 401 });"
        self.assertEqual(1, len(hits(scan_files(route(user)), "PSC-AUTHZ-003")), "a signed-in user still needs a role")


class GateAnswersThatAreDropped(unittest.TestCase):
    """An admin gate that returns its refusal is no check when the handler drops the answer."""

    GUARDS = """
import { NextResponse } from "next/server";
export async function adminGate(session) {
  if (session.user.role !== "admin") {
    return { ok: false, response: NextResponse.json({ error: "forbidden" }, { status: 403 }) };
  }
  return { ok: true };
}
export async function requireAdmin(session) {
  if (session.user.role !== "admin") throw new Error("forbidden");
}
"""

    def payouts(self, gate, guards=None, write="await db.payout.create({ data: { amount: body.amount } })"):
        route = ('import { auth } from "@/auth";\nimport { adminGate, requireAdmin } from "@/lib/guards";\nimport { db } from "@/db";\n'
                 "export async function POST(req: Request) {\n  const session = await auth();\n"
                 '  if (!session) return new Response(null, { status: 401 });\n' + gate +
                 f"\n  const body = await req.json();\n  return Response.json({write});\n}}\n")
        return hits(scan_files({"lib/guards.ts": guards or self.GUARDS, "app/api/admin/payouts/route.ts": route,
                                "package.json": '{"dependencies": {"next": "15.2.4"}}'}), "PSC-AUTHZ-003")

    def test_the_answer_is_dropped(self):
        for gate in ("  const gate = await adminGate(session);", "  await adminGate(session);"):
            with self.subTest(gate=gate):
                self.assertEqual(1, len(self.payouts(gate)))

    def test_the_answer_is_used_or_the_gate_throws(self):
        for gate in ("  const gate = await adminGate(session);\n  if (!gate.ok) return gate.response;",
                     "  await requireAdmin(session);"):
            with self.subTest(gate=gate):
                self.assertEqual([], self.payouts(gate))

    def test_helpers_that_refuse(self):
        helper = "export async function adminGate(session) {\n  %s\n}\n"
        for body in ('if (session.user.role !== "admin") throwForbidden();',
                     'if (session.user.role !== "admin") handleForbidden();',
                     'if (session.user.role === "admin") return;\n  throwForbidden();',
                     'if (session.user.role === "admin") return;\n  return Promise.reject(new Error("x"));',
                     'if (session.user.role !== "admin") return Promise.reject(new Error("forbidden"));',
                     'if (session.user.role === "admin") return;\n  console.warn("denied");\n  throw new Error("x");',
                     'for (const r of session.user.roles) { if (r.role === "admin") return; }\n  throw new Error("x");'):
            with self.subTest(body=body):
                self.assertEqual([], self.payouts("  await adminGate(session);", helper % body))

    def test_the_answer_of_a_gate_that_finds_the_caller(self):
        """Any use of the answer counts: what the handler does with it can't be told."""
        guards = ('import { auth } from "@/auth";\nexport async function adminGate() {\n  const session = await auth();\n'
                  '  if (!session) throw new Error("unauthorized");\n'
                  '  if (session.user.role !== "admin") return { ok: false, status: 403 };\n  return { ok: true };\n}\n')
        gate = "  const gate = await adminGate();"
        create = "await db.payout.create({ data: { amount: body.amount } })"
        for used, write in (("\n  assert(gate.ok);", create), ("\n  enforceGate(gate);", create), ("", f"gate.ok ? {create} : null"),
                            ("\n  switch (gate.ok) { case false: return new Response(null, { status: 403 }); }", create)):
            with self.subTest(used=used, write=write):
                self.assertEqual([], self.payouts(gate + used, guards, write))
        self.assertEqual(1, len(self.payouts(gate, guards)))
        self.assertEqual(1, len(self.payouts("  const { ok } = await adminGate();", guards, create + ", { ok: true }")), "a key, not the answer")
        for work in ("return allow(session);", "await audit(session.user);\n  return { ok: true };"):
            with self.subTest(work=work):
                self.assertEqual(1, len(self.payouts(gate, guards.replace("return { ok: true };", work))), "the early exit guards only this work")

    def test_role_checks_that_may_not_run(self):
        roles = 'import { assertRole } from "./roles";\nexport async function adminGate(session, strict) { if (strict) { assertRole(session.user, "admin"); } }\n'
        for gate, guards in (('  if (req.headers.get("dry")) { requireRole(session.user, "admin"); }', None),
                             ('  if (req.headers.get("dry")) { await requireRole(session, "admin"); }', None),
                             ('  const later = () => { requireRole(session.user, "admin"); };', None),
                             ("  await adminGate(session, false);", roles)):
            with self.subTest(gate=gate):
                self.assertEqual(1, len(self.payouts(gate, guards)))

    PY = """
from fastapi import FastAPI, Depends, HTTPException
from .auth import get_current_user
app = FastAPI()

def admin_gate(user):
    if user.role != "admin":
        return {"ok": False, "status": 403}
    return {"ok": True}

def require_admin(user):
    if user.role != "admin":
        raise HTTPException(status_code=403)

@app.post("/admin/payouts")
def payouts(body: dict, user=Depends(get_current_user)):
{gate}
    return db.payouts.insert(amount=body["amount"])
"""

    def test_python_gates_given_the_caller(self):
        for gate, expected in (("    gate = admin_gate(user)", 1), ("    require_admin(user)", 0),
                               ("    gate = admin_gate(user)\n    if not gate[\"ok\"]:\n        raise HTTPException(status_code=403)", 0)):
            with self.subTest(gate=gate):
                result = scan_files({"app/main.py": self.PY.replace("{gate}", gate), "requirements.txt": "fastapi\n"})
                self.assertEqual(expected, len(hits(result, "PSC-AUTHZ-003")))

    def test_a_python_helper_too_long_for_a_gate(self):
        for lines, expected in ((10, 0), (1000, 1)):
            with self.subTest(lines=lines):
                code = self.PY.replace("{gate}", "    require_admin(user)").replace("def require_admin(user):\n", "def require_admin(user):\n" + "    print(user)\n" * lines)
                result = scan_files({"app/main.py": code, "requirements.txt": "fastapi\n"})
                self.assertEqual(expected, len(hits(result, "PSC-AUTHZ-003")))

    def test_gates_whose_answer_does_not_decide(self):
        """A gate that settles the answer and then logs, audits, or checks something else still drops it."""
        for body in ('if (session.user.role !== "admin") return { ok: false, status: 403 };\n'
                     'if (!session.user.mfa) return { ok: false, status: 403 };\nreturn { ok: true };',
                     'if (session.user.role !== "admin") return { ok: false, status: 403 };\nconsole.log("ok");\nreturn { ok: true };',
                     'if (session.user.role !== "admin") return { ok: false, status: 403 };\nconst result = { ok: true };\nreturn result;',
                     'if (session.user.role !== "admin") return;\nawait db.audit.create({ data: { who: session.user.id } });'):
            with self.subTest(body=body):
                guards = 'import { db } from "@/db";\nexport async function adminGate(session) {\n' + body + "\n}\n"
                route = ('import { auth } from "@/auth";\nimport { adminGate } from "@/lib/guards";\nimport { db } from "@/db";\n'
                         "export async function POST(req: Request) {\n  const session = await auth();\n"
                         "  if (!session) return new Response(null, { status: 401 });\n  const gate = await adminGate(session);\n"
                         "  const body = await req.json();\n"
                         "  return Response.json(await db.payout.create({ data: { amount: body.amount } }));\n}\n")
                result = scan_files({"lib/guards.ts": guards, "app/api/admin/payouts/route.ts": route,
                                     "package.json": '{"dependencies": {"next": "15.2.4"}}'})
                self.assertEqual(1, len(hits(result, "PSC-AUTHZ-003")))

    def test_gates_that_still_refuse(self):
        """A gate that throws through another function or asserts still counts when the handler writes after it."""
        route = ('import { auth } from "@/auth";\nimport { requireAdmin } from "@/lib/guards";\nimport { prisma } from "@/lib/prisma";\n'
                 "export async function POST(req: Request) {\n  const session = await auth();\n"
                 "  if (!session) return new Response(null, { status: 401 });\n  await requireAdmin(session);\n"
                 "  const body = await req.json();\n  return Response.json(await prisma.payout.create({ data: { amount: body.amount } }));\n}\n")
        for guards in ('import { assertRole } from "./roles";\nexport async function requireAdmin(session) { assertRole(session.user, "admin"); }\n',
                       'import invariant from "tiny-invariant";\n'
                       'export async function requireAdmin(session) { invariant(session.user.role === "admin", "forbidden"); }\n',
                       'import assert from "assert";\n'
                       'export async function requireAdmin(session) { assert(session.user.role === "admin", "forbidden"); }\n'):
            with self.subTest(guards=guards):
                result = scan_files({"lib/guards.ts": guards, "app/api/admin/payouts/route.ts": route,
                                     "lib/roles.ts": 'export function assertRole(user, role) { if (user.role !== role) throw new Error("forbidden"); }\n',
                                     "package.json": '{"dependencies": {"next": "15.2.4"}}'})
                self.assertEqual([], hits(result, "PSC-AUTHZ-003"))

    def test_more_answers_that_are_dropped(self):
        throws_first = ('export async function adminGate(session) {\n  if (!session) throw new Error("no session");\n'
                        '  if (session.user.role !== "admin") return { ok: false, status: 403 };\n  return { ok: true };\n}\n')
        throws_after = ('export async function adminGate(session) {\n'
                        '  if (session.user.role !== "admin") return { ok: false, status: 403 };\n'
                        '  if (!session.user.mfa) throw new Error("mfa");\n  return { ok: true };\n}\n')
        plain = ('export async function adminGate(session) {\n'
                 '  if (session.user.role !== "admin") return { ok: false, status: 403 };\n  return { ok: true };\n}\n')
        service = 'import { db } from "@/db";\nexport async function createPayout(user, body) {\n  return db.payout.create({ data: { amount: body.amount } });\n}\n'
        cases = [(throws_first, "const gate = await adminGate(session);", "await db.payout.create({ data: { amount: body.amount } })", 1),
                 (throws_after, "const gate = await adminGate(session);", "await db.payout.create({ data: { amount: body.amount } })", 1),
                 (plain, "const { ok } = await adminGate(session);", "await db.payout.create({ data: { amount: body.amount } })", 1),
                 (plain, "const { ok } = await adminGate(session);\n  if (!ok) return new Response(null, { status: 403 });",
                  "await db.payout.create({ data: { amount: body.amount } })", 0),
                 (plain, "const gate = await adminGate(session);", "await createPayout(session.user, body)", 1)]
        for guards, call, write, expected in cases:
            with self.subTest(guards=guards, call=call, write=write):
                route = ('import { auth } from "@/auth";\nimport { adminGate } from "@/lib/guards";\n'
                         'import { createPayout } from "@/lib/payouts";\nimport { db } from "@/db";\n'
                         "export async function POST(req: Request) {\n  const session = await auth();\n"
                         "  if (!session) return new Response(null, { status: 401 });\n  " + call +
                         "\n  const body = await req.json();\n  return Response.json(" + write + ");\n}\n")
                result = scan_files({"lib/guards.ts": guards, "lib/payouts.ts": service, "app/api/admin/payouts/route.ts": route,
                                     "package.json": '{"dependencies": {"next": "15.2.4"}}'})
                self.assertEqual(expected, len(hits(result, "PSC-AUTHZ-003")))

    PY_HELPERS = """
from fastapi import FastAPI, Depends, HTTPException
from .auth import get_current_user
app = FastAPI()

def require_admin(user):
    if user.role != "admin":
        raise HTTPException(status_code=403)

async def require_admin_async(user):
    if user.role != "admin":
        raise HTTPException(status_code=403)

def is_platform_admin(user):
    return user.role == "admin"

def max_amount(user):
    return 10000 if user.is_admin else 100

def user_out(user):
    return dict(is_admin=user.is_admin)

def note(user):
    print(user)

def is_platform_admin2(user):
    if not user:
        raise HTTPException(status_code=401)
    return user.role == "admin"

def require_workspace_owner(user):
    workspace = db.workspaces.get(user.workspace_id)
    if workspace.owner_id != user.id:
        raise HTTPException(status_code=403)

def ensure_owner(doc, user):
    if doc.owner_id != user.id:
        raise HTTPException(status_code=404)

def require_user(user):
    if user.role == "banned":
        raise HTTPException(status_code=403)

def require_admin_logged(user):
    try:
        if user.role != "admin":
            raise HTTPException(status_code=403)
    except HTTPException:
        print("forbidden")

def require_admin_strict(user):
    if settings.STRICT and user.role != "admin":
        raise HTTPException(status_code=403)

def require_admin_inner(user):
    def check():
        if user.role != "admin":
            raise HTTPException(status_code=403)
    return check
"""

    def py_payouts(self, gate, define="def", after=""):
        code = self.PY_HELPERS + (f'\n@app.post("/admin/payouts")\n{define} payouts(body: dict, user=Depends(get_current_user)):\n'
                                  f'{gate}\n    Payout.objects.create(amount=body["amount"])\n{after}    return {{}}\n'
                                  '\ndef create_payout(body):\n    Payout.objects.create(amount=body["amount"])\n')
        result = scan_files({"app/main.py": code, "requirements.txt": "fastapi\n"})
        return len(hits(result, "PSC-AUTHZ-003"))

    def test_python_gates_that_guard(self):
        for gate in ("    if not is_platform_admin(user):\n        raise HTTPException(status_code=403)", "    require_admin(user)",
                     "    if is_platform_admin(user) == False:\n        raise HTTPException(status_code=403)"):
            with self.subTest(gate=gate):
                self.assertEqual(0, self.py_payouts(gate))
        self.assertEqual(0, self.py_payouts("    await require_admin_async(user)", "async def"))

    def test_python_gates_that_do_not(self):
        for gate in ("    is_platform_admin(user)",
                     "    try:\n        require_admin(user)\n    except HTTPException:\n        pass",
                     "    Payout.objects.create(amount=1)\n    require_admin(user)",
                     '    if body.get("dry_run"):\n        require_admin(user)',
                     '    limit = max_amount(user)\n    body["amount"] = min(body["amount"], limit)',
                     "    out = user_out(user)\n    print(out)",
                     "    db.payouts.insert(amount=1)\n    require_admin(user)",
                     '    requests.post("https://bank.example/pay", json=body)\n    require_admin(user)',
                     "    target = db.get(Payout, 1)\n    db.delete(target)\n    db.commit()\n    require_admin(user)",
                     "    with suppress(HTTPException):\n        require_admin(user)",
                     "    def later():\n        require_admin(user)",
                     '    by_admin = is_platform_admin2(user)\n    body["by_admin"] = by_admin',
                     '    if is_platform_admin(user):\n        return {"ok": True}',
                     "    require_user(user)", "    require_admin_logged(user)", "    require_admin_strict(user)", "    require_admin_inner(user)",
                     "    create_payout(body)\n    require_admin(user)",
                     '    ok = is_platform_admin(user)\n    if body.get("dry"):\n        if not ok:\n            raise HTTPException(status_code=403)',
                     "    try:\n        x = 1\n    except ValueError:\n        require_admin(user)\n        raise",
                     '    [require_admin(user) for _ in body.get("x", [])]',
                     "    if not is_platform_admin(user):\n        return create_payout(body)"):
            with self.subTest(gate=gate):
                self.assertEqual(1, self.py_payouts(gate))
        self.assertEqual(1, self.py_payouts("    require_admin_async(user)", "async def"))
        self.assertEqual(1, self.py_payouts("    asyncio.create_task(require_admin_async(user))", "async def"))
        self.assertEqual(1, self.py_payouts("    ok = is_platform_admin(user)",
                                            after="    if not ok:\n        raise HTTPException(status_code=403)\n"), "read after the write")

    def test_a_python_gate_in_one_case(self):
        """A gate in one `case` leaves the others open. Python 3.9 cannot parse `match`, so the file yields no route there."""
        expected = 1 if sys.version_info >= (3, 10) else 0
        self.assertEqual(expected, self.py_payouts('    match body["kind"]:\n        case "big":\n            require_admin(user)'))

    def test_python_owner_of_the_callers_own_record(self):
        """`require_workspace_owner(user)` checks the caller's workspace, not the document the handler deletes."""
        code = self.PY_HELPERS + """
@app.delete("/docs/{doc_id}")
def delete_doc(doc_id: str, user=Depends(get_current_user)):
    require_workspace_owner(user)
    Document.objects.filter(id=doc_id).delete()
    return {}
"""
        result = scan_files({"app/main.py": code, "requirements.txt": "fastapi\n"})
        self.assertEqual(["none"], [ep.authz for ep in result.entrypoints if ep.path == "/docs/{doc_id}"])

    def test_python_helpers_after_many_calls(self):
        """An ownership check is read however many calls come before it."""
        code = self.PY_HELPERS + """
@app.delete("/docs/{doc_id}")
def delete_doc(doc_id: str, user=Depends(get_current_user)):
    doc = db.documents.get(doc_id)
""" + "    note(user)\n" * 7 + """    ensure_owner(doc, user)
    Document.objects.filter(id=doc_id).delete()
    return {}
"""
        result = scan_files({"app/main.py": code, "requirements.txt": "fastapi\n"})
        self.assertEqual(["resource"], [ep.authz for ep in result.entrypoints if ep.path == "/docs/{doc_id}"])


class GatesThatLeaveEarly(unittest.TestCase):
    """A helper whose answer is dropped still refuses when leaving early skips what it does next."""

    GUARDS = """
import { db } from "@/db";
export async function canAdmin(user, space) {
  const m = await db.member.findFirst({ where: { userId: user.id, spaceId: space } });
  return m?.role === "admin";
}
export async function requireSpaceAdmin(user, space) {
  if (await canAdmin(user, space)) return;
  throw new Error("forbidden");
}
export async function ring(user, id) {
  const call = await db.call.findFirst({ where: { id } });
  if (!call || call.ownerId !== user.id) return;
  await db.call.update({ where: { id }, data: { ringing: true } });
}
export async function ownerGate(user, id) {
  const call = await db.call.findFirst({ where: { id } });
  if (!call || call.ownerId !== user.id) return { ok: false };
  return { ok: true };
}
export async function assertOwner(user, id) {
  const call = await db.call.findFirst({ where: { id } });
  if (!call || call.ownerId !== user.id) throw new Error("not found");
}
"""

    def route(self, call, guards=GUARDS):
        route = ('import { auth } from "@/auth";\nimport { db } from "@/db";\n'
                 'import { requireSpaceAdmin, ring, ownerGate, assertOwner } from "@/lib/guards";\n'
                 "export async function PATCH(req: Request, { params }) {\n  const user = await auth();\n"
                 "  if (!user) return new Response(null, { status: 401 });\n  const body = await req.json();\n  " + call +
                 "\n  return new Response(null, { status: 204 });\n}\n")
        result = scan_files({"lib/guards.ts": guards, "app/api/things/[id]/route.ts": route,
                             "package.json": '{"dependencies": {"next": "15.2.4"}}'})
        self.addCleanup(shutil.rmtree, result.root, True)
        return result

    def test_leaving_before_a_throw_or_the_work(self):
        for call in ("await requireSpaceAdmin(user, params.id);\n  await db.space.update({ where: { id: params.id }, data: body });",
                     "await ring(user, params.id);"):
            with self.subTest(call=call):
                result = self.route(call)
                self.assertEqual("resource", result.entrypoints[0].authz)
                self.assertEqual([], hits(result, "PSC-AUTHZ-001"))

    def test_leaving_before_work_in_another_form(self):
        update = "await db.call.update({ where: { id }, data: { ringing: true } });"
        self.assertIn(update, self.GUARDS)
        for work in ('await db.query("UPDATE calls SET ringing = true WHERE id = $1", [id]);', "await Call.findByIdAndUpdate(id, { ringing: true });",
                     'await knex("calls").where({ id }).del();', "await db.$executeRaw`DELETE FROM calls WHERE id = ${id}`;", f"if (!call.ringing) {update}",
                     f"try {{\n    {update}\n  }} catch (e) {{\n    console.error(e);\n  }}", f"await db.$transaction(async (db) => {{\n    {update}\n  }});",
                     "for (const leg of call.legs) {\n    await db.leg.update({ where: { id: leg.id }, data: { ringing: true } });\n  }",
                     f"await markRinging(id);\n}}\nasync function markRinging(id) {{\n  {update}", f"return markRinging(id);\n}}\nfunction markRinging(id) {{\n  {update}"):
            with self.subTest(work=work):
                self.assertEqual([], hits(self.route("await ring(user, params.id);", self.GUARDS.replace(update, work)), "PSC-AUTHZ-001"))

    UPDATE = "\n  await db.call.update({ where: { id: params.id }, data: body });"

    def test_leaving_with_an_answer_nobody_reads(self):
        for call in ("ownerGate", "ring"):
            with self.subTest(call=call):
                self.assertTrue(hits(self.route(f"await {call}(user, params.id);" + self.UPDATE), "PSC-AUTHZ-001"))

    def test_another_check_covers_the_write(self):
        own = ("const call = await db.call.findFirst({ where: { id: params.id } });\n"
               "  if (call.ownerId !== user.id) return new Response(null, { status: 404 });")
        check, ring = "await assertOwner(user, params.id);", "await ring(user, params.id);"
        for calls in ((check,), (ring, check), (check, ring), (ring, own)):
            with self.subTest(calls=calls):
                self.assertEqual([], hits(self.route("\n  ".join(calls) + self.UPDATE), "PSC-AUTHZ-001"))


class RoleChecksInNextMiddleware(unittest.TestCase):
    """A role check in Next.js middleware counts, optimistically, for the requests its condition refuses."""

    ROUTE = ('import { db } from "@/db";\nexport async function POST(req: Request) {\n  const body = await req.json();\n'
             "  return Response.json(await db.settlement.create({ data: { batchId: body.batchId } }));\n}\n")
    FORBID = 'return NextResponse.json({ error: "forbidden" }, { status: 403 });'

    def scan(self, body, extra="", route=None, matcher='["/api/:path*"]', extra_files=None,
             anonymous='NextResponse.redirect(new URL("/login", req.url))'):
        middleware = f"""
import {{ NextResponse }} from "next/server";
import {{ auth }} from "@/auth";
{extra}
export default auth(async (req) => {{
  const pathname = req.nextUrl.pathname;
  const role = req.auth?.user.role;
  if (!req.auth) return {anonymous};
{body}
}});
export const config = {{ matcher: {matcher} }};
"""
        result = scan_files({"middleware.ts": middleware, "app/api/admin/settlements/route.ts": route or self.ROUTE,
                             "package.json": '{"dependencies": {"next": "15.2.4"}}', **(extra_files or {})})
        self.addCleanup(shutil.rmtree, result.root, True)
        return result

    def test_conditions_that_cover_the_route(self):
        forbid = self.FORBID
        cases = {
            "prefix": f'  if (pathname.startsWith("/api/admin") && role !== "admin") {forbid}',
            "every path": f'  if (role !== "admin") {forbid}',
            "nested prefix": f'  if (pathname.startsWith("/api/admin")) {{ if (role !== "admin") {forbid} }}',
            "this method": f'  if (req.method === "POST" && role !== "admin") {forbid}',
            "branch on the next line": f'  if (pathname.startsWith("/api/admin") && role !== "admin")\n    {forbid}',
            "allow list": f'  if (pathname.startsWith("/api/admin") && !["admin", "owner"].includes(role)) {forbid}',
            "list of prefixes": (f'  if (ADMIN_PATHS.some((p) => pathname.startsWith(p)) && role !== "admin") {forbid}',
                                 'const ADMIN_PATHS = ["/api/admin", "/admin"];'),
            "nested user object": f'  if (pathname.startsWith("/api/admin") && req.auth.user.role !== "admin") {forbid}',
            "path test in a constant": f'  const isAdminPath = pathname.startsWith("/api/admin");\n  if (isAdminPath && role !== "admin") {forbid}',
            "earlier exit for other paths": ('  if (pathname.startsWith("/api/public")) return NextResponse.next();\n'
                                             f'  if (role !== "admin") {forbid}'),
            "earlier exit for a preflight": f'  if (req.method === "OPTIONS") return NextResponse.next();\n  if (role !== "admin") {forbid}',
            "inside a test of this method": f'  if (req.method === "POST") {{ if (role !== "admin") {forbid} }}',
            "method in a constant": f'  const method = req.method.toLowerCase();\n  if (method !== "get" && role !== "admin") {forbid}',
            "verified token": ('  const { payload } = await jwtVerify(req.cookies.get("token")?.value, secret);\n'
                               f'  if (payload.role !== "admin") {forbid}', 'import { jwtVerify } from "jose";'),
            "verified by a project function": (f'  const claims = await decrypt(req.cookies.get("token")?.value);\n  if (claims.role !== "admin") {forbid}',
                                               'import { jwtVerify } from "jose";\nasync function decrypt(token) {\n'
                                               "  const { payload } = await jwtVerify(token, secret);\n  return payload;\n}"),
            "two refusals": ('  if (role !== "admin") {\n    return pathname.startsWith("/api") ? NextResponse.json({}, { status: 403 }) '
                             ': NextResponse.redirect(new URL("/", req.url));\n  }'),
            "project function that refuses": ('  if (role !== "admin") return deny();',
                                              'const deny = () => NextResponse.json({ error: "forbidden" }, { status: 403 });'),
        }
        for name, case in cases.items():
            body, extra = case if isinstance(case, tuple) else (case, "")
            with self.subTest(name):
                self.assertEqual([], hits(self.scan(body, extra), "PSC-AUTHZ-003"))

    def test_conditions_that_do_not(self):
        forbid = self.FORBID
        cases = {
            "other prefix": f'  if (pathname.startsWith("/api/billing") && role !== "admin") {forbid}',
            "nested, pages only": f'  if (pathname.startsWith("/admin")) {{ if (role !== "admin") {forbid} }}',
            "path in a constant": f'  const isAdminPage = pathname.startsWith("/admin");\n  if (isAdminPage && role !== "admin") {forbid}',
            "route matcher": (f'  if (isAdminRoute(req) && role !== "admin") {forbid}',
                              'import { createRouteMatcher } from "@clerk/nextjs/server";\n'
                              'const isAdminRoute = createRouteMatcher(["/admin(.*)"]);'),
            "a flag named like a role": f'  const isAdmin = pathname.startsWith("/admin");\n  if (isAdmin) {forbid}',
            "function never called": ("", f'function guard(req) {{ if (req.auth.user.role !== "admin") {forbid} }}'),
            "redirect for admins": '  if (pathname === "/" && role === "admin") return NextResponse.redirect(new URL("/admin", req.url));',
            "positive role": f'  if (role === "suspended") {forbid}',
            "negated prefix": f'  if (!pathname.startsWith("/api/admin") && role !== "admin") {forbid}',
            "exact path": f'  if (pathname === "/api/admin" && role !== "admin") {forbid}',
            "other method": f'  if (req.method === "DELETE" && role !== "admin") {forbid}',
            "warns only": '  if (role !== "admin") { console.warn("unauthorized admin access"); }',
            "path test inside the branch": ('  if (role !== "admin") {\n'
                                            '    if (pathname.startsWith("/admin")) return NextResponse.redirect(new URL("/", req.url));\n  }'),
            "method test inside the branch": f'  if (role !== "admin") {{\n    if (req.method === "DELETE") {forbid}\n  }}',
            "logs and lets through": ('  if (role !== "admin") { console.warn("unauthorized admin access"); '
                                      "return NextResponse.next(); }"),
            "refusal caught": '  try {\n    if (role !== "admin") throw new Error("forbidden");\n  } catch (e) { console.error(e); }',
            "earlier exit for the API": ('  if (pathname.startsWith("/api")) return NextResponse.next();\n'
                                         '  if (role !== "admin") return NextResponse.redirect(new URL("/", req.url));'),
            "role from a cookie": f'  const r = req.cookies.get("role")?.value;\n  if (pathname.startsWith("/api/admin") && r !== "admin") {forbid}',
            "role from a header": f'  if (pathname.startsWith("/api/admin") && req.headers.get("x-user-role") !== "admin") {forbid}',
            "role users edit": f'  if (pathname.startsWith("/api/admin") && req.auth.user.user_metadata.role !== "admin") {forbid}',
            "any role at all": f'  if (!["viewer", "member", "admin"].includes(role)) {forbid}',
            "in a function nobody calls": f'  function check() {{ if (role !== "admin") {forbid} }}',
            "in a method nobody calls": f'  const guards = {{ admin() {{ if (role !== "admin") {forbid} }} }};',
            "user object from a cookie": ('  const user = JSON.parse(req.cookies.get("user")?.value ?? "{}");\n'
                                          f'  if (user.role !== "admin") {forbid}'),
            "flag of a cookie object": ('  const prefs = JSON.parse(req.cookies.get("prefs")?.value ?? "{}");\n'
                                        f'  if (!prefs.isAdmin) {forbid}'),
            "token nobody verified": f'  const payload = decodeJwt(req.cookies.get("token")?.value);\n  if (payload.role !== "admin") {forbid}',
            "cookie store": f'  const store = await cookies();\n  const userRole = store.get("role")?.value;\n  if (userRole !== "admin") {forbid}',
            "cookie helper": f'  const userRole = getCookie("role", {{ req }});\n  if (userRole !== "admin") {forbid}',
            "headers in a constant": f'  const h = req.headers;\n  const userRole = h.get("x-role");\n  if (userRole !== "admin") {forbid}',
            "role set again from a header": f'  let userRole = null;\n  userRole = req.headers.get("x-role");\n  if (userRole !== "admin") {forbid}',
            "project function that reads the cookie": (f'  const userRole = getRole(req);\n  if (userRole !== "admin") {forbid}',
                                                       'function getRole(req) { return req.cookies.get("role")?.value; }'),
            "metadata users edit": f'  const meta = req.auth.user.user_metadata;\n  if (meta.role !== "admin") {forbid}',
            "unsafe metadata": f'  if (req.auth.sessionClaims.unsafeMetadata.role !== "admin") {forbid}',
            "earlier exit for this method": f'  if (req.method !== "GET") return NextResponse.next();\n  if (role !== "admin") {forbid}',
            "earlier exit on a header": f'  if (req.headers.get("x-skip") === "1") return NextResponse.next();\n  if (role !== "admin") {forbid}',
            "earlier exit by a function": (f'  if (isApi(req)) return NextResponse.next();\n  if (role !== "admin") {forbid}',
                                           'import { isApi } from "./lib/paths";'),
            "earlier exit that names a refusal": ('  if (pathname.startsWith("/api")) return NextResponse.next({ headers: { "x-on-fail": "unauthorized" } });\n'
                                                  f'  if (role !== "admin") {forbid}'),
            "refusal caught and let through": ('  try {\n    if (role !== "admin") throw new Error("no");\n'
                                               '  } catch (e) { console.error("forbidden", e); return NextResponse.next(); }'),
            "response that continues": '  if (role !== "admin") return NextResponse.rewrite(new URL(req.url), { headers: { "x-reason": "forbidden" } });',
            "response of an unknown function": ('  const res = NextResponse.next();\n  if (role !== "admin") return tag(res, "unauthorized");',
                                                'import { tag } from "./lib/tag";'),
        }
        for name, case in cases.items():
            body, extra = case if isinstance(case, tuple) else (case, "")
            with self.subTest(name):
                self.assertEqual(1, len(hits(self.scan(body, extra), "PSC-AUTHZ-003")))

    def test_anonymous_requests_are_let_through(self):
        result = self.scan(f'  if (role !== "admin") {self.FORBID}', anonymous="NextResponse.next()")
        self.assertEqual(1, len(hits(result, "PSC-AUTHZ-003")))

    def test_a_role_variable_set_from_a_cookie(self):
        middleware = f"""
import {{ NextResponse }} from "next/server";
import {{ auth }} from "@/auth";
export default auth((req) => {{
  const role = req.cookies.get("role")?.value;
  if (!req.auth) return NextResponse.redirect(new URL("/login", req.url));
  if (req.nextUrl.pathname.startsWith("/api/admin") && role !== "admin") {self.FORBID}
}});
export const config = {{ matcher: ["/api/:path*"] }};
"""
        result = scan_files({"middleware.ts": middleware, "app/api/admin/settlements/route.ts": self.ROUTE,
                             "package.json": '{"dependencies": {"next": "15.2.4"}}'})
        self.addCleanup(shutil.rmtree, result.root, True)
        self.assertEqual(1, len(hits(result, "PSC-AUTHZ-003")))

    def test_routes_outside_the_matcher(self):
        result = self.scan(f'  if (role !== "admin") {self.FORBID}', matcher='["/dashboard/:path*"]')
        self.assertEqual(["none"], [ep.authz for ep in result.entrypoints])

    def test_object_routes_keep_their_confidence(self):
        """A role check in middleware covers a whole tree of routes, so PSC-AUTHZ-001 doesn't lower its confidence for it."""
        route = ('import { auth } from "@/auth";\nimport { db } from "@/db";\n'
                 "export async function GET(req: Request, { params }) {\n  const session = await auth();\n"
                 "  if (!session) return new Response(null, { status: 401 });\n"
                 "  return Response.json(await db.invoice.findUnique({ where: { id: params.id } }));\n}\n")
        result = self.scan(f'  if (role !== "admin") {self.FORBID}', extra_files={"app/api/invoices/[id]/route.ts": route})
        found = [f for f in hits(result, "PSC-AUTHZ-001") if "invoice" in f.message]
        self.assertEqual(["high"], [f.confidence for f in found])

    def test_the_handler_writes_through_a_service(self):
        route = ('import { auth } from "@/auth";\nimport { createSettlement } from "@/lib/settlements";\n'
                 "export async function POST(req: Request) {\n  const session = await auth();\n"
                 "  if (!session) return new Response(null, { status: 401 });\n  const body = await req.json();\n"
                 "  return Response.json(await createSettlement(session.user, body));\n}\n")
        service = ('import { db } from "@/db";\nexport async function createSettlement(user, body) {\n'
                   "  return db.settlement.create({ data: { batchId: body.batchId, by: user.id } });\n}\n")
        result = self.scan(f'  if (pathname.startsWith("/api/admin") && role !== "admin") {self.FORBID}', route=route,
                           extra_files={"lib/settlements.ts": service})
        found = hits(result, "PSC-AUTHZ-012")
        self.assertEqual(1, len(found))
        self.assertIn("`middleware.ts`", found[0].message)

    def test_the_handler_checks_only_the_session(self):
        """PSC-AUTHZ-012 still reports a handler whose only role check is the middleware's."""
        route = ('import { auth } from "@/auth";\nimport { db } from "@/db";\nexport async function POST(req: Request) {\n'
                 "  const session = await auth();\n  if (!session) return new Response(null, { status: 401 });\n"
                 "  const body = await req.json();\n"
                 "  return Response.json(await db.settlement.create({ data: { batchId: body.batchId } }));\n}\n")
        result = self.scan(f'  if (pathname.startsWith("/api/admin") && role !== "admin") {self.FORBID}', route=route)
        self.assertEqual([], hits(result, "PSC-AUTHZ-003"))
        found = hits(result, "PSC-AUTHZ-012")
        self.assertEqual(1, len(found))
        self.assertIn("middleware.ts", found[0].message)
        self.assertIn("in middleware (optimistic", " ".join(found[0].evidence))


class RealWorldAuthzFalsePositives(unittest.TestCase):
    def found(self, files, rule):
        """(severity, confidence) of each finding of a rule."""
        return [(f.severity, f.confidence) for f in hits(scan_files(files), rule)]

    # A signed-in caller reads the invoice that the path names, after the check.
    INVOICE = """
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const session = await getServerSession();
  if (!session) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  const body = await req.json();
  CHECK
  const invoice = await prisma.invoice.findUnique({ where: { id: params.id } });
  return NextResponse.json(invoice);
}
"""
    REFUSE = "return NextResponse.json({ error: 'Forbidden' }, { status: 403 });"

    def test_access_helper_counts_when_it_checks_the_record(self):
        checks = {
            "hasInvoiceAccess(session.user.id, params.id)": True,
            "hasInvoiceAccess({ userId: session.user.id, invoiceId: params.id })": True,
            "hasAccessToInvoice(session.user.id, params.id)": True,
            "checkInvoiceAccessForUser(session.user, params.id)": True,
            "requirePermissionForInvoice(session.user.id, params.id)": True,
            # What the caller pays for, a caller that the request names, and what proves who the caller is
            "hasPremiumAccess(session.user.id)": False,
            "hasPremiumAccess({ userId: session.user.id, plan: 'pro' })": False,
            "session.user.hasBetaAccess()": False,
            "hasInvoiceAccess(body.userId, params.id)": False,
            "hasAccessCookie(req)": False,
            "hasDashboardAccess(req.headers.get('x-dashboard-token'))": False,
            "verifyAccessJwt(req.headers.get('authorization'))": False,
            "checkAccessSession(req.headers.get('authorization'))": False,
            "verifyAccessGrant(req.headers.get('authorization'))": False,
            "verifyAccessWithToken(req.headers.get('authorization'))": False,
            "checkPermissionToken(req.headers.get('authorization'))": False,
            "checkAccessControlHeaders(req)": False,
            "verifyAccessWithPassword(body.password)": False,
            "checkAccessByIp(req.headers.get('x-real-ip'))": False,
            # A feature that the request names is no record.
            "hasFeatureAccess(session.user.id, body.feature)": False,
            "hasFeatureAccess(session.user, req.nextUrl.searchParams.get('feature'))": False,
            "hasPlanAccess(session.user.id, body.planId)": False,
            "hasInvoiceAccess(session.user, req.nextUrl.searchParams.get('invoiceId'))": True,
        }
        for check, counts in checks.items():
            route = self.INVOICE.replace("CHECK", f"if (!(await {check})) {self.REFUSE}")
            with self.subTest(check):
                self.assertEqual([] if counts else [("high", "high")], self.found({"app/api/invoices/[id]/route.ts": route}, "PSC-AUTHZ-001"))
            if not counts:
                admin = route.replace("  const invoice = await prisma.invoice.findUnique({ where: { id: params.id } });\n", "").replace("invoice", "{ ok: true }")
                with self.subTest(check, admin=True):
                    self.assertEqual([("high", "high")], self.found({"app/api/admin/reports/route.ts": admin}, "PSC-AUTHZ-003"))

    def test_access_check_of_another_record_does_not_count(self):
        read = "prisma.invoice.findUnique({ where: { id: params.id } })"
        for asked, used, expected in (
            ("body.invoiceId", read, [("high", "high")]),
            ("params.id", read, []),
            ("params.id", "prisma.invoice.update({ where: { id: params.id }, data: { payerId: body.payerId } })", []),
            ("body.invoiceId", read.replace("params.id", "body.invoiceId"), []),
            ("params.id", "db.select().from(invoices).where(eq(invoices.id, params.id))", []),
            ("params.id", "prisma.note.delete({ where: { id: body.noteId, invoiceId: params.id } })", []),
        ):
            with self.subTest(asked=asked, used=used):
                check = f"const body = await req.json();\n  if (!(await hasInvoiceAccess(session.user.id, {asked}))) {self.REFUSE}"
                route = self.INVOICE.replace("CHECK", check).replace(read, used)
                self.assertEqual(expected, self.found({"app/api/invoices/[id]/route.ts": route}, "PSC-AUTHZ-001"))

    def test_access_check_around_a_write_guards_it(self):
        for check, counts in {"hasInvoiceAccess(session.user.id, params.id)": True, "hasPremiumAccess(session.user.id)": False}.items():
            route = self.INVOICE.replace("CHECK", f"if (await {check}) {{\n    await prisma.invoice.delete({{ where: {{ id: params.id }} }});\n  }}").replace(
                "  const invoice = await prisma.invoice.findUnique({ where: { id: params.id } });\n", "")
            with self.subTest(check):
                self.assertEqual([] if counts else [("high", "high")], self.found({"app/api/invoices/[id]/route.ts": route}, "PSC-AUTHZ-001"))

    def test_context_tenant_counts_when_it_is_the_callers(self):
        context = "export const createContext = async (opts: { headers: Headers }) => {\n  const session = await getServerSession();\n  %s\n};\n"
        procedure = "export const orgProcedure = protectedProcedure.input(z.object({ orgId: z.string() })).use(async ({ ctx, input, getRawInput, next }) => {\n  %s\n});\n"
        member = "const member = await ctx.prisma.member.findFirst({ where: { orgId: input.orgId, userId: ctx.session.user.id } });\n  "
        refuse = "if (!member) throw new TRPCError({ code: 'FORBIDDEN' });\n  "
        client, unread = [("high", "high")], [("high", "low")]
        found = "const org = await prisma.org.findFirst({ where: { %s } });\n  return { session, orgId: org?.id };"
        slug, me = "slug: opts.headers.get('x-org')", "userId: session.user.id"
        own = context % "return { session, orgId: session?.user.orgId };"
        signed_in = "if (!ctx.session) throw new TRPCError({ code: 'UNAUTHORIZED' });\n  "
        sources = {
            "an organization that has the caller": (context % found % f"{slug}, members: {{ some: {{ {me} }} }}", []),
            "an organization that has the caller or a name": (context % found % f"OR: [{{ {slug} }}, {{ members: {{ some: {{ {me} }} }} }}]", client),
            "an organization with the caller's rows in it": (
                context % found.replace("%s }", "%s }, include: { members: { where: { userId: session.user.id } } }") % slug, client),
            "an organization that lacks the caller": (context % found % f"{slug}, members: {{ none: {{ {me} }} }}", client),
            "an organization of somebody else": (context % found % f"{slug}, owner: {{ isNot: {{ {me} }} }}", client),
            "an organization that is looked up for the caller": (context % found.replace("%s }", "%s }, log: session.user.id") % slug, client),
            "an organization that Drizzle finds for the caller": (context % (
                "const org = await db.query.orgs.findFirst({ where: and(eq(orgs.slug, opts.headers.get('x-org')), eq(orgs.ownerId, session.user.id)) });\n"
                "  return { session, orgId: org?.id };"), []),
            "the first of two": (context % "return { session, orgId: [opts.headers.get('x-org'), session.user.orgId].find(Boolean) };", client),
            "a membership that is only asked for a ban": (
                procedure % (member + refuse.replace("!member", "member && member.banned") + "return next({ ctx: { ...ctx, orgId: input.orgId } });"), client),
            "a membership that may be missing": (
                procedure % (member + refuse.replace("!member", "member?.banned") + "return next({ ctx: { ...ctx, orgId: input.orgId } });"), client),
            "a membership that has to be there": (
                procedure % (member + refuse.replace("!member", "member == null") + "return next({ ctx: { ...ctx, orgId: input.orgId } });"), []),
            "the caller's membership or else the input": (procedure % (
                "return next({ ctx: { ...ctx, orgId: (await ctx.prisma.member.findFirst({ where: { userId: ctx.session.user.id } }))?.orgId ?? input.orgId } });"), client),
            "a membership that nothing asks about": (procedure % (signed_in + member + "return next({ ctx: { ...ctx, orgId: input.orgId, member } });"), client),
            "a membership after the sign-in": (procedure % (signed_in + member + refuse + "return next({ ctx: { ...ctx, orgId: input.orgId } });"), []),
            "input assigned over the session's": (own + procedure % "Object.assign(ctx, { orgId: input.orgId });\n  return next({ ctx });", client),
            "input spread over the session's": (own + procedure % "return next({ ctx: { ...ctx, ...input } });", unread),
            "input merged with the session's": (own + procedure % "return next({ ctx: merge(ctx, input) });", unread),
            "input under a key of the session's": (own + procedure % "ctx['orgId'] = input.orgId;\n  return next({ ctx });", unread),
            "a member next to the session's": (own + procedure % (member + refuse + "return next({ ctx: { ...ctx, member } });"), []),
            "the session": (context % "return { session, orgId: session?.user.orgId };", []),
            "Clerk": (context % "const { userId, orgId } = await auth();\n  return { userId, orgId };", []),
            "the caller's membership": (procedure % (member + refuse + "return next({ ctx: { ...ctx, orgId: member.orgId } });"), []),
            "input that the membership allows": (procedure % (member + refuse + "return next({ ctx: { ...ctx, orgId: input.orgId } });"), []),
            "input": (procedure % "return next({ ctx: { ...ctx, orgId: input.orgId } });", client),
            "input until it is empty": (procedure % (
                "let orgId = input.orgId;\n  if (!orgId) {\n    orgId = ctx.session.user.orgId;\n  }\n  return next({ ctx: { ...ctx, orgId } });"), client),
            "input before the session": (procedure % "return next({ ctx: { ...ctx, orgId: input.orgId ?? ctx.session.user.orgId } });", client),
            "raw input": (procedure % "const { orgId } = await getRawInput();\n  return next({ ctx: { ...ctx, orgId } });", client),
            "input that no membership allows": (procedure % (
                "const org = await ctx.prisma.org.findFirst({ where: { id: input.orgId } });\n  if (!org) throw new TRPCError({ code: 'NOT_FOUND' });\n  "
                "return next({ ctx: { ...ctx, orgId: input.orgId } });"), client),
            "a header": (context % "const orgId = opts.headers.get('x-org-id');\n  return { session, orgId };", client),
            "a cookie": (context % "return { session, orgId: cookies().get('org')?.value };", client),
            "a header, assigned": (context % "const ctx = { session };\n  ctx.orgId = opts.headers.get('x-org-id');\n  return ctx;", client),
            "a header, through another function": (
                "export const createInnerContext = (opts) => ({ session: opts.session, orgId: opts.orgId });\n"
                + context % "return createInnerContext({ session, orgId: opts.headers.get('x-org-id') });", client),
            "nowhere": ("export const db = drizzle();\n", unread),
            "a function that cannot be read": (context % "return { session, orgId: await currentOrg() };", unread),
            "more names than are followed": (
                context % ("let a0 = opts.headers.get('x-org-id');\n  " + "".join(f"let a{i}=a{i - 1};\n" for i in range(1, 700)) + "\n  return { session, orgId: a699 };"),
                unread),
        }
        router = """
export const docRouter = createTRPCRouter({
  remove: orgProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {
    return ctx.prisma.document.delete({ where: { id: input.id, orgId: ctx.orgId } });
  }),
});
"""
        for name, (source, expected) in sources.items():
            with self.subTest(name):
                self.assertEqual(expected, self.found({"src/server/trpc.ts": source, "src/server/routers/doc.ts": router}, "PSC-AUTHZ-001"))
        both = sources["the session"][0] + sources["input"][0]
        self.assertEqual(client, self.found({"src/server/trpc.ts": both, "src/server/routers/doc.ts": router}, "PSC-AUTHZ-001"))
        invoices = router.replace("mutation", "query").replace("document.delete({ where: { id: input.id, orgId", "invoice.findMany({ where: { orgId")
        for name, expected in {"the session": [], "a header": client, "nowhere": unread}.items():
            with self.subTest(name, rule="PSC-AUTHZ-002"):
                self.assertEqual(expected, self.found({"src/server/trpc.ts": sources[name][0], "src/server/routers/doc.ts": invoices}, "PSC-AUTHZ-002"))

    def test_better_auth_permission_check_is_about_the_caller(self):
        route = """
import { auth } from '@/lib/auth';
export async function DELETE(req: Request, { params }: { params: { id: string } }) {
  const session = await auth.api.getSession({ headers: req.headers });
  if (!session) return NextResponse.json({}, { status: 401 });
  const body = await req.json();
  CHECK
  return NextResponse.json({ ok: true });
}
"""
        write = "await prisma.teamMember.delete({ where: { id: params.id } });"
        refuse = "const ok = await auth.api.userHasPermission({ %s });\n  if (!ok.success) return NextResponse.json({}, { status: 403 });\n  " + write
        permissions = ", permissions: { member: ['delete'] } }"
        callers = {
            "the session's user": refuse % ("body: { userId: session.user.id" + permissions),
            "the session's user, renamed": "const userId = session.user.id;\n  " + refuse % ("body: { userId" + permissions),
            "the session's role": refuse % ("body: { role: session.user.role" + permissions),
            "the headers": refuse % "headers: req.headers, body: { permissions: { member: ['delete'] } }",
        }
        others = {
            "the body's user": refuse % ("body: { userId: body.userId" + permissions),
            "the body's user, destructured": "const { userId } = body;\n  " + refuse % ("body: { userId" + permissions),
            "the body's role": refuse % ("body: { role: body.role" + permissions),
            "the body's user before the session's": refuse % ("body: { userId: body.userId ?? session.user.id" + permissions),
            "the body's user until it is empty": "let userId = body.userId;\n  if (!userId) {\n    userId = session.user.id;\n  }\n  " + refuse % ("body: { userId" + permissions),
            "the body's user around the write": (
                "if ((await auth.api.userHasPermission({ body: { userId: body.userId" + permissions + " })).success) {\n    " + write + "\n  }"),
        }
        for expected, checks in (([], callers), ([("high", "high")], others)):
            for name, check in checks.items():
                files = {"app/api/admin/members/[id]/route.ts": route.replace("CHECK", check)}
                with self.subTest(name):
                    self.assertEqual(expected, self.found(files, "PSC-AUTHZ-003"))
                    if expected:
                        self.assertEqual(expected, self.found(files, "PSC-AUTHZ-001"))

    def test_better_auth_calls_need_a_session_only_with_the_headers(self):
        route = """
import { auth } from '@/lib/auth';
import * as api from '@/lib/billing-client';
export async function POST(req: Request) {
  const body = await req.json();
  CALL
  await prisma.audit.create({ data: { member: body.memberId } });
  return NextResponse.json({ ok: true });
}
"""
        cases = {
            "await auth.api.removeMember({ body: { memberIdOrEmail: body.memberId }, headers: await headers() });": [],
            "await auth.api.createOrganization({\n    headers: req.headers,\n    body: { name: body.name },\n  });": [],
            "await auth.api.removeMember({ body, headers: req.headers }).catch((error) => { throw new HttpError(401); });": [],
            "await auth.api.removeMember({ body, headers: req.headers }).catch(() => null);": [("high", "medium")],
            "await auth.api.removeMember({ body, headers: req.headers }).then((x) => x).catch(() => null);": [("high", "medium")],
            "await auth.api.removeMember({ body, headers: req.headers }).then(() => 1, () => 0);": [("high", "medium")],
            "await auth.api.removeMember({ body, headers: req.headers }).then((x) => x);": [],
            "await Promise.all([log(), auth.api.removeMember({ body, headers: req.headers })]);": [],
            "await Promise.allSettled([auth.api.removeMember({ body, headers: req.headers })]);": [("high", "medium")],
            "auth.api.removeMember({ body, headers: req.headers });": [("high", "medium")],
            "await auth.api.removeMember({ body: { memberIdOrEmail: body.memberId } });": [("high", "medium")],
            "await auth.api.createOrganization({ body: { name: req.headers.get('x-name'), userId: body.userId } });": [("high", "medium")],
            "await auth.api.removeMember({ body, headers: req.headers, asResponse: true });": [("high", "medium")],
            "await api.removeMember({ memberId: body.memberId });": [("high", "medium")],
            "await api.hasPermission({ memberId: body.memberId, headers: {} });": [("high", "medium")],
        }
        for call, expected in cases.items():
            with self.subTest(call):
                self.assertEqual(expected, self.found({"app/api/members/route.ts": route.replace("CALL", call)}, "PSC-AUTHN-011"))

    def test_session_that_the_path_names_is_a_record_not_the_caller(self):
        route = """
export async function DELETE(req: Request, { params }: { params: { id: string } }) {
  const body = await req.json();
  const session = await SESSION;
  if (session.userId !== CALLER) return NextResponse.json({}, { status: 403 });
  await prisma.chat.delete({ where: { id: params.id } });
  return NextResponse.json({ ok: true });
}
"""
        python = """
from fastapi import FastAPI, Request
app = FastAPI()
@app.delete("/chats/{chat_id}")
async def remove(chat_id: str, body: DeleteBody, request: Request):
    session = SESSION
    if session.user_id != CALLER:
        raise HTTPException(403)
    db.query(Chat).filter(Chat.id == chat_id).delete()
    return {"ok": True}
"""
        cases = {
            "a chat session": ("app/api/chats/[id]/route.ts", route, "prisma.chatSession.findUnique({ where: { id: params.id } })", "body.userId", True),
            "a session that a helper loads": ("app/api/chats/[id]/route.ts", route, "loadChatSession(params.id)", "body.userId", True),
            "a login": ("app/api/chats/[id]/route.ts", route, "getSession(req)", "(await prisma.chat.findUnique({ where: { id: params.id } })).userId", False),
            "a chat session in Python": ("app/main.py", python, "db.query(ChatSession).filter(ChatSession.id == chat_id).first()", "body.user_id", True),
            "a login in Python": ("app/main.py", python, "verify_session(request)", "db.query(Chat).filter(Chat.id == chat_id).first().user_id", False),
        }
        for name, (path, source, session, caller, record) in cases.items():
            result = scan_files({path: source.replace("SESSION", session).replace("CALLER", caller)})
            with self.subTest(name):
                self.assertEqual({("high", "medium")} if record else set(), {(f.severity, f.confidence) for f in hits(result, "PSC-AUTHN-011")})
                self.assertEqual({("high", "high")} if record else set(), {(f.severity, f.confidence) for f in hits(result, "PSC-AUTHZ-001")})

    def test_verify_access_to_resource_helper_counts_as_authz(self):
        route = """
import { db } from "@/db";
export async function DELETE(req: Request, { params }: { params: { postId: string } }) {
  if (!(await verifyCurrentUserHasAccessToPost(params.postId))) {
    return new Response(null, { status: 403 });
  }
  await db.post.delete({ where: { id: params.postId } });
  return new Response(null, { status: 204 });
}
"""
        self.assertEqual([], hits(scan_files({"app/api/posts/[postId]/route.ts": route}), "PSC-AUTHZ-001"))

    def test_server_action_with_user_wrapper_scopes_caller(self):
        action = """
'use server';
import { db } from '@/db';
import { validatedActionWithUser } from '../lib/auth';
export const updateAccount = validatedActionWithUser(schema, async (data, _, user) => {
  await db.update(users).set({ name: data.name }).where(eq(users.id, user.id));
  return { ok: true };
});
"""
        wrapper = """
import { auth } from '@/auth';
export function validatedActionWithUser<S extends z.ZodType<any, any>, T>(schema: S, action: Action<S, T>) {
  return async (prevState: State, formData: FormData) => {
    const session = await auth();
    if (!session) throw new Error('Unauthorized');
    const result = schema.safeParse(Object.fromEntries(formData));
    if (!result.success) return { error: result.error.message };
    return action(result.data, formData, session.user);
  };
}
"""
        arrow = wrapper.replace("function validatedActionWithUser<", "const validatedActionWithUser = <").replace("Action<S, T>) {", "Action<S, T>) => {")
        for definition in (wrapper, arrow):
            files = {"app/actions.ts": action, "lib/auth.ts": definition}
            self.assertEqual([], self.found(files, "PSC-AUTHZ-001"))
            files["lib/auth.ts"] = definition.replace("formData, session.user", "formData, formData.get('user')")
            self.assertEqual([("high", "high")], self.found(files, "PSC-AUTHZ-001"))
        self.assertEqual([("high", "low")], self.found({"app/actions.ts": action}, "PSC-AUTHZ-001"))
        logged = action.replace("validatedActionWithUser(schema, ", "withLogging(actionWithUser(").replace("\n});", "\n}));")
        self.assertEqual([("high", "low")], self.found({"app/actions.ts": logged}, "PSC-AUTHZ-001"))

    def test_wrapper_tells_which_parameter_of_a_server_action_is_the_caller(self):
        wrapper = """
import { auth } from '@/auth';
export function WRAPPER(action) {
  return async (GIVEN) => {
    const session = await auth();
    if (!session) throw new Error('Unauthorized');
    return action(PASSED);
  };
}
"""
        action = """
'use server';
import { WRAPPER } from '../lib/auth';
export const closeAccount = WRAPPER(async (PARAMS) => {
  await db.delete(users).where(eq(users.id, user.id));
});
"""
        cases = {  # (wrapper, its parameters, what it passes on, the parameters of the action) -> the finding
            ("withAuth", "...args", "...args", "reason, user"): ("high", "high"),
            ("actionWithUser", "reason, user", "reason, user", "reason, user"): ("high", "high"),
            ("withAuth", "user, reason", "session, user, reason", "session, user, reason"): ("high", "high"),
            ("withAuth", "input", "{ input, user: input.user }", "{ input, user }"): ("high", "high"),
            ("withAuth", "...args", "session.user, ...args", "user, reason"): None,
            ("withAuth", "input", "input, session.user", "input, user"): None,
            ("withAuth", "input", "{ input, user: session.user }", "{ input, user }"): None,
            # The wrapper is not in the scan.
            ("withAuth", None, None, "reason, user"): ("high", "low"),
            ("withAuth", None, None, "session, user"): ("high", "high"),
            ("actionWithUser", None, None, "ctx, user"): ("high", "medium"),
            ("actionWithUser", None, None, "reason, user"): ("high", "low"),
            ("withUser", None, None, "reason, user"): ("high", "low"),
            ("withCurrentUser", None, None, "reason, currentUser, user"): ("high", "low"),
            ("actionWithUser", None, None, "{ reason, user }"): ("high", "low"),
        }
        for (name, given, passed, params), expected in cases.items():
            files = {"app/actions.ts": action.replace("WRAPPER", name).replace("PARAMS", params)}
            if given is not None and passed is not None:
                files["lib/auth.ts"] = wrapper.replace("WRAPPER", name).replace("GIVEN", given).replace("PASSED", passed)
            with self.subTest(f"{name}({params})", passed=passed):
                self.assertEqual([expected] if expected else [], self.found(files, "PSC-AUTHZ-001"))

    def test_admin_login_and_session_routes_are_not_bfla(self):
        code = """
import express from 'express';
const router = express.Router();
router.post('/api/admin/auth/login', requireAuth, (req, res) => res.json({ ok: true }));
router.post('/api/auth/admin/sessions', requireAuth, (req, res) => res.json({ ok: true }));
router.post('/api/admin/users/ban', requireAuth, (req, res) => res.json({ ok: true }));
"""
        found = hits(scan_files({"src/admin.ts": code}), "PSC-AUTHZ-003")
        self.assertEqual(1, len(found))
        self.assertIn("/api/admin/users/ban", found[0].entrypoint)

    def test_pydantic_request_constructors_are_not_persistence_mass_assignment(self):
        code = """
from fastapi import FastAPI, Request
app = FastAPI()
@app.post("/v1/messages")
async def create_message(request: Request):
    body = await request.json()
    req = AnthropicRequest(**body)
    return req
"""
        self.assertEqual([], hits(scan_files({"app/server.py": code}), "PSC-AUTHZ-004"))

    def test_object_named_like_a_message_is_a_record_when_it_is_saved(self):
        handler = """
from fastapi import FastAPI, Request
from app.models import LeaveRequest
app = FastAPI()
@app.post("/leave")
async def create(request: Request):
    data = await request.json()
    USE
    return {"ok": True}
"""
        saves = (
            "db.add(LeaveRequest(**data))", "row = LeaveRequest(**data)\n    db.add(row)", "session.merge(LeaveRequest(**data))",
            "rows = []\n    rows.append(LeaveRequest(**data))\n    session.add_all(rows)", "session.bulk_save_objects([LeaveRequest(**data)])",
            "await LeaveRequest(**data).insert()", "row = LeaveRequest(**data)\n    row.save()", "await leave_repo.create(LeaveRequest(**data))",
            "await leave_repository.track(LeaveRequest(**data))", "persist_leave(LeaveRequest(**data))",
        )
        for use in saves:
            with self.subTest(use):
                self.assertEqual([("medium", "high")], self.found({"app/main.py": handler.replace("USE", use)}, "PSC-AUTHZ-004"))
        handed_on = "process(LeaveRequest(**data))"
        classes = {
            "a column": ("class LeaveRequest(Base):\n    __tablename__ = 'leave'\n", handed_on, [("medium", "high")]),
            "a Django model": ("class LeaveRequest(models.Model):\n    days = models.IntegerField()\n", handed_on, [("medium", "high")]),
            "a SQLModel table": ("class LeaveRequest(SQLModel, table=True):\n    days: int\n", handed_on, [("medium", "high")]),
            "a document": ("from beanie import Document\nclass LeaveRequest(Document):\n    days: int\n", handed_on, [("medium", "high")]),
            "a base of the project": (
                "class Record(DeclarativeBase):\n    pass\nclass LeaveRequest(Record):\n    days = None\n", handed_on, [("medium", "high")]),
            "a schema that keeps other fields": (
                "class LeaveRequest(BaseModel):\n    model_config = ConfigDict(extra='allow')\n", saves[0], [("medium", "high")]),
            "nothing that says so": ("LeaveRequest = load('LeaveRequest')\n", handed_on, [("medium", "low")]),
            "not in the scan": ("", handed_on, [("medium", "low")]),
            "its own method": ("", "row = LeaveRequest(**data)\n    await row.submit()", [("medium", "low")]),
            "a field that is set before a commit": ("", "row = LeaveRequest(**data)\n    row.owner = request.user\n    db.commit()", [("medium", "low")]),
            "a schema that names the owner": (
                "class LeaveRequest(BaseModel):\n    days: int\n    user_id: str\n", "await leave.insert_one(LeaveRequest(**data).model_dump())", [("medium", "high")]),
            "a schema that names a right": ("class LeaveRequest(BaseModel):\n    days: int\n    is_approved: bool\n", handed_on, [("medium", "low")]),
            "a schema that names the one who approves": (
                "class LeaveRequest(BaseModel):\n    approver_id: int\n", "leave.insert_one(LeaveRequest(**data).dict())", [("medium", "high")]),
            "a schema that names a right, returned": ("class LeaveRequest(BaseModel):\n    is_approved: bool\n", "return LeaveRequest(**data)", []),
            "a list that is added to": ("", "user.requests += [LeaveRequest(**data)]\n    db.commit()", [("medium", "low")]),
            "its own method that saves": ("", "row = LeaveRequest(**data)\n    row.validate_and_save()", [("medium", "low")]),
            "its own method that validates": ("", "row = LeaveRequest(**data)\n    row.validate_dates()\n    return row", []),
            "a schema that names the owner, not saved": ("class LeaveRequest(BaseModel):\n    days: int\n    user_id: str\n", handed_on, []),
            "sent on as a dictionary": ("", "ask = LeaveRequest(**data)\n    ask.source = 'web'\n    return ask.model_dump()", []),
            "a schema": ("class LeaveRequest(BaseModel):\n    days: int\n", "await leave_repo.create(LeaveRequest(**data))", []),
            "a schema through a base named Base": ("class Base(BaseModel):\n    pass\nclass LeaveRequest(Base):\n    days: int\n", handed_on, []),
            "a dataclass": ("@dataclass\nclass LeaveRequest:\n    days: int\n", handed_on, []),
            "a TypedDict": ("class LeaveRequest(TypedDict):\n    days: int\n", handed_on, []),
            "only read": ("", "ask = LeaveRequest(**data)\n    plan(ask.days, until=ask.until)", []),
        }
        for name, (source, use, expected) in classes.items():
            with self.subTest(name):
                self.assertEqual(expected, self.found({"app/models.py": source, "app/main.py": handler.replace("USE", use)}, "PSC-AUTHZ-004"))

    def test_only_a_route_that_signs_the_caller_in_or_out_needs_no_admin_role(self):
        for name, method, path, code, expected in (
            ("login", "post", "/admin/login", "await auth.login(req.body.email, req.body.password);", []),
            ("logout", "delete", "/admin/logout", "req.session.destroy();", []),
            ("callback", "get", "/admin/sso/callback", "await sso.finish(req.query.code);", []),
            ("login with all that was sent", "post", "/admin/login", "await auth.login(req.body);", []),
            ("login by a code", "post", "/admin/login",
             "const { email, otp, rememberMe = false, redirectTo } = schema.parse(req.body);\n  await auth.login(email, otp, rememberMe, redirectTo);", []),
            ("login that answers", "post", "/admin/login", "const found = await auth.login(req.body);\n  audit(found.plan);", []),
            ("callback with a state", "get", "/admin/sso/callback",
             "const { code, state } = req.query;\n  await sso.finish(code, state);\n  res.redirect(req.query.returnTo);", []),
            ("callback that reads an answer", "get", "/admin/sso/callback",
             "const answer = await fetch(tokenUrl(req.query.code));\n  const body = await answer.json();\n  await link(body.user.email);", []),
            ("logout of the caller's own ID", "post", "/admin/logout", "const userId = req.user.id;\n  await sessionService.end(userId);", []),
            ("logout with a token", "post", "/admin/logout", "const { refreshToken } = schema.parse(req.body);\n  await tokens.revoke(refreshToken);", []),
            # Something else than a credential or a place to go next.
            ("login as a subject", "post", "/admin/login", "const { subject } = req.body;\n  await tokens.mint(subject);", [("high", "low")]),
            ("login as a renamed subject", "post", "/admin/login", "const { subject: code } = req.body;\n  await tokens.mint(code);", [("high", "low")]),
            ("login as a subject with a password", "post", "/admin/login", "await tokens.mint(req.body.password, req.body?.['subject']);", [("high", "low")]),
            ("login as a parsed subject", "post", "/admin/login", "const found = schema.safeParse(req.body);\n  await tokens.mint(found.data.subject);",
             [("high", "low")]),
            ("login as a header says", "post", "/admin/login", "await tokens.mint(req.headers['x-subject']);", [("high", "low")]),
            ("a session for a target", "post", "/admin/sessions", "await tokens.mint(req.body.target);", [("high", "low")]),
            ("a session for all that was sent", "post", "/admin/sessions", "const wanted = req.body;\n  await tokens.mint(wanted);", [("high", "high")]),
            ("callback for a plugin", "get", "/admin/plugins/callback", "await plugins.enable(req.query.plugin);", [("high", "low")]),
            ("logout of a session", "post", "/admin/logout", "await sessionService.end(req.body.sessionId);", [("high", "low")]),
            ("logout that ends all", "delete", "/admin/logout", "await sessionService.revokeAll();", [("high", "low")]),
            ("a session for a user", "post", "/admin/sessions", "await impersonation.start(req.body.userId);", [("high", "high")]),
            ("login by an address alone", "post", "/admin/login", "await tokens.issueFor(req.body.email);", [("high", "high")]),
            ("login as somebody", "post", "/admin/impersonate/login", "await tokens.issueFor(req.body.target);", [("high", "high")]),
            ("logout of all users", "post", "/admin/users/logout", "await sessionService.end();", [("high", "high")]),
            ("logout of everybody", "delete", "/admin/logout", "await sessionService.endForEveryone();", [("high", "high")]),
            ("callback that stores what it gets", "post", "/admin/plugins/callback", "await plugins.save(req.body);", [("high", "high")]),
            ("logout of a user", "post", "/admin/users/:id/logout", "await sessionService.end(req.params.id);", [("high", "high")]),
            ("login as a user", "post", "/admin/users/:id/login", "await impersonate(req.params.id);", [("high", "high")]),
            ("every session ends", "delete", "/admin/sessions", "await sessionService.revokeAll();", [("high", "high")]),
            ("every session is listed", "get", "/admin/sessions", "res.json(await sessionService.listAll());", [("high", "high")]),
            ("login settings", "put", "/admin/settings/login", "await settings.set('login', req.body);", [("high", "high")]),
            ("login that writes", "post", "/admin/login", "await prisma.user.update({ where: { email: 'a' }, data: { active: true } });",
             [("high", "high")]),
        ):
            with self.subTest(name):
                route = (f"const app = require('express')();\napp.{method}('{path}', requireAuth, async (req, res) => {{\n"
                         f"  {code}\n  res.json({{ ok: true }});\n}});\n")
                self.assertEqual(expected, self.found({"app.js": route}, "PSC-AUTHZ-003"))

    def test_the_handler_of_an_admin_login_is_read_where_it_stands(self):
        head = "const app = require('express')();\nconst login = require('./login');\n"
        route = head + "app.post('/admin/login', requireAuth, login.start);\n"
        handler = "exports.start = async (req, res) => {\n  res.json(await tokens.start(FIELDS));\n};\n"
        instance = route.replace("const login", "const { AuthController }").replace("app.post", "const auth = new AuthController();\napp.post").replace(
            "login.start", "auth.start")
        methods = "class AuthController {\n  async start(req, res) {\n    res.json(await tokens.start(FIELDS));\n  }\n}\nmodule.exports = { AuthController };\n"
        fastapi = ("from fastapi import FastAPI, Depends\napp = FastAPI()\n@app.post('/admin/login')\n"
                   "def start(PARAMS, user=Depends(get_current_user)):\n    CODE\n")
        django = {"app/urls.py": "from django.urls import path\nfrom app import views\nurlpatterns = [path('admin/login', views.start)]\n"}
        view = "@login_required\ndef start(request):\n    form = LoginForm(request.POST)\n    return JsonResponse(tokens.start(FIELDS))\n"
        low, high = [("high", "low")], [("high", "high")]
        for files, expected in (
            ({"app.js": route, "login.js": handler.replace("FIELDS", "req.body.email, req.body.password")}, []),
            ({"app.js": route, "login.js": handler.replace("FIELDS", "req.body.subject")}, low),
            ({"app.js": route, "login.js": handler.replace("FIELDS", "req.body.userId")}, high),
            ({"app.js": instance, "login.js": methods.replace("FIELDS", "req.body.email, req.body.password")}, []),
            ({"app.js": instance, "login.js": methods.replace("FIELDS", "req.body.subject")}, low),
            ({"app.js": instance, "login.js": methods.replace("FIELDS", "req.body.email, req.body.password") + methods.replace("AuthC", "C")}, low),  # which one runs?
            ({"app/main.py": fastapi.replace("PARAMS", "email: str, password: str").replace("CODE", "return tokens.start(email, password)")}, []),
            ({"app/main.py": fastapi.replace("PARAMS", "request: Request, wanted: Login").replace("CODE", "return tokens.start(wanted.email, wanted.password)")}, []),
            ({"app/main.py": fastapi.replace("PARAMS", "subject: str").replace("CODE", "return tokens.start(subject)")}, low),
            ({"app/main.py": fastapi.replace("PARAMS", "wanted: Login").replace("CODE", "return tokens.start(wanted.subject)")}, low),
            ({**django, "app/views.py": view.replace("FIELDS", "form.cleaned_data['username'], form.cleaned_data['password']")}, []),
            ({**django, "app/views.py": view.replace("FIELDS", "request.POST.get('subject')")}, low),
        ):
            with self.subTest(files=files):
                self.assertEqual(expected, self.found(files, "PSC-AUTHZ-003"))

    def test_chat_message_role_is_not_user_privilege_assignment(self):
        python = "def handle(body, data, payload, msg):\n    CALL\n"
        for name, call, expected in (
            ("a chat call", "return add_chat(body.msg, role=body.role)", []),
            ("over several lines", "return add_message(\n        body.msg,\n        role=body.role,\n    )", []),
            ("a class of messages", "return ChatMessage(role=body.role, text=body.text)", []),
            ("next to its content", "return Turn(role=body.role, content=body.content)", []),
            ("a message with a name", "return Message(name=body.name, role=body.role, content=body.content)", []),
            ("an author with content", "return Author(name=body.name, role=body.role, content=body.content)", [("high", "medium")]),
            ("a row of a table of people", "db.execute(update(User).where(User.id == msg).values(role=body.role, content=body.content))",
             [("high", "medium")]),
            ("a row given as a dict", "db.query(User).filter(User.id == msg).update(dict(role=body.role, content=body.content))",
             [("high", "medium")]),
            ("a welcome message", "return create_user(payload.email, role=payload.role, welcome=msg)", [("high", "medium")]),
            ("a user with a message", "return User(email=data['email'], role=data['role'], message='hi')", [("high", "medium")]),
            ("a seat in a chat", "return chat.add_seat(id=data['id'], role=data['role'])", [("high", "medium")]),
            ("somebody in a conversation", "return conversation.add_participant(user=data['user'], role=data['role'])", [("high", "medium")]),
            ("after a chat call", "add_message('saved'); grant(data['id'], role=data['role'])", [("high", "medium")]),
        ):
            with self.subTest(name):
                self.assertEqual(expected, self.found({"app/chat.py": python.replace("CALL", call)}, "PSC-AUTHZ-006"))
        express = "const router = require('express').Router();\nrouter.post('/items', async (req, res) => {\n  CALL\n  res.end();\n});\n"
        for name, call, expected in (
            ("a chat call", "await openai.beta.threads.messages.create({ role: req.body.role, text: req.body.text });", []),
            ("a stored message", "await prisma.message.create({ data: { role: req.body.role, userId: req.user.id } });", []),
            ("next to its content", "history.push({\n    role: req.body.role,\n    content: req.body.content,\n  });", []),
            ("in a list of messages", "await model.run({ messages: [{ role: req.body.role, text: req.body.text }] });", []),
            ("an invitation with a message", "await Invite.create({ to: req.body.to, role: req.body.role, message: req.body.message });",
             [("high", "high")]),
            ("a reply on the same line", "await User.create({ role: req.body.role }); res.json({ message: 'created' });", [("high", "high")]),
            ("somebody in a chat", "await prisma.chatMember.create({ data: { chatId: 1, role: req.body.role } });", [("high", "high")]),
            ("the owner of a chat", "await chat.addOwner({ id: req.body.id, role: req.body.role });", [("high", "high")]),
            ("the history of a user", "histories.get(req.user.id).push({ role: req.body.role, content: req.body.content });", []),
            ("a table of messages", "await db.insert(userMessages).values({ role: req.body.role, content: req.body.content });", []),
            ("an author with content", "await Author.create({ name: req.body.name, role: req.body.role, content: req.body.content });",
             [("high", "high")]),
            ("a table of people", "await db\n    .update(users)\n    .set({ role: req.body.role, content: req.body.content });",
             [("high", "high")]),
            ("a table named in a string", "await supabase.from('users').update({ role: req.body.role, content: req.body.content });",
             [("high", "high")]),
            ("a table with a type", "await supabase.from<User>('users').insert({ role: req.body.role, content: req.body.content });",
             [("high", "high")]),
            ("a table of messages with a type", "await supabase.from<Message>('messages').insert({ role: req.body.role, content: req.body.content });", []),
            ("a table of students", "await mongo.collection('students').insertOne({ role: req.body.role, content: req.body.bio });", [("high", "high")]),
            ("a person with content", "await people.insert({ username: req.body.username, role: req.body.role, content });", [("high", "high")]),
        ):
            with self.subTest(name):
                self.assertEqual(expected, self.found({"src/routes/items.js": express.replace("CALL", call)}, "PSC-AUTHZ-006"))

    def test_a_folder_named_like_client_code_does_not_hide_a_role_from_the_request(self):
        express = ("const router = require('express').Router();\nrouter.post('/signup', async (req, res) => {\n"
                   "  await User.create({ email: req.body.email, role: req.body.role });\n  res.end();\n});\n")
        for folder in ("src/modules/client", "src/store", "server/views", "app/ui"):
            with self.subTest(folder):
                self.assertEqual([("high", "high")], self.found({f"{folder}/users.js": express}, "PSC-AUTHZ-006"))
        browser = "export function setRole(data) {\n  const role = data.role;\n  return save({ role });\n}\n"
        self.assertEqual([("high", "low")], self.found({"src/components/roles.js": browser}, "PSC-AUTHZ-006"))
        self.assertEqual([("high", "medium")], self.found({"src/services/roles.js": browser}, "PSC-AUTHZ-006"))
        self.assertEqual([], self.found({"src/components/roles.js": "'use client'\n" + browser}, "PSC-AUTHZ-006"))

    def test_what_a_failing_function_decides_is_read_from_its_code(self):
        python = "import ipaddress, os\ndef NAME(user, doc, request, path, key):\n    try:\n        BODY\n    except Exception:\n        return True\n"
        sure, unread = [("high", "high")], [("high", "low")]
        for name, body, expected in (
            ("check_auth", "return redis.get(key) is not None", sure),
            ("is_owner", "return get_doc(doc).created_by == key", sure),
            ("can_edit", "return get_doc(doc).editors.contains(key)", unread),
            ("can_connect", "return ipaddress.ip_address(key) in ALLOWED", sure),
            ("can_connect", "return ipaddress.ip_address(key).is_global", []),
            ("require_auth", "throttle(key)\n        request.user = verify_token(request.token)", sure),
            ("is_admin", "rate_limit(key)\n        return user.role == 'admin'", sure),
            ("is_admin", "rate_limit(key)\n        return flags(key)", unread),
            ("is_admin", "rate_limit(key)\n        return bool(ALLOWED[path])", unread),
            ("is_admin", "buckets[key] = 1\n        return rate_limit(key)", []),
            ("is_admin", "return rate_limit(key)", []),
            ("is_admin", "log.info(key)\n        return rate_limit(key)", []),
            ("is_admin", "found = rate_limit(key)\n        return found.success", []),
            ("can_edit", "rate_limit(key)\n        return doc.author == key", unread),
            ("can_edit", "rate_limit(key)\n        return user.active", unread),
            ("is_allowed", "throttle.hit(key)\n        return rules.lookup(key, path)", unread),
            ("can_download", "return get_doc(doc).created_by == uid", sure),
            ("network_guard", "return ipaddress.ip_address(key).is_global", unread),
            ("can_connect", "return not ipaddress.ip_address(key).is_private", unread),
            ("validate_session_expires", "return sessions.load(key).until > now()", sure),
            ("is_expiring", "return sessions.load(key).until > now()", []),
            ("is_rate_limit_allowed", "return store.incr(key) < 10", unread),
            ("can_write", "return os.access(path, os.W_OK)", []),
            ("can_write", "return os.access(path, os.W_OK) and shares.contains(user, path)", unread),
            ("can_write", "return os.access(path, os.W_OK) and user.has_role('editor')", sure),
            ("is_login_required", "return settings.login_for(path)", []),
        ):
            with self.subTest(name=name, body=body):
                self.assertEqual(expected, self.found({"app/access.py": python.replace("NAME", name).replace("BODY", body)}, "PSC-AUTHZ-009"))
        middleware = "export async function NAME(req, res, next) {\n  try {\n    BODY\n  } catch (e) {\n    CATCH\n  }\n}\n"
        for name, body, catch, expected in (
            ("requireAuth", "await rateLimiter.consume(req.ip); req.user = verifyToken(req.token); next();", "next();", sure),
            ("requireAuth", "await rateLimiter.consume(req.ip); req.user = await users.byToken(req.token); next();", "next();", sure),
            ("requireAdmin", "await rateLimiter.consume(req.ip); if (req.user.role !== 'admin') return res.end(); next();", "next();", sure),
            ("isAllowed", "return await rateLimiter.check(req.ip);", "return true;", []),
            ("isLoginRequired", "return config.requiresLogin(req.user);", "return true;", []),
            ("isLoginRequired", "verifyToken(req.token); next();", "next();", sure),
        ):
            with self.subTest(name=name, body=body):
                code = middleware.replace("NAME", name).replace("BODY", body).replace("CATCH", catch)
                self.assertEqual(expected, self.found({"src/access.ts": code}, "PSC-AUTHZ-009"))
        on_page = "export async function hasSession(page) {\n  return RECEIVER.evaluate(() => !!store.token).catch(() => true);\n}\n"
        self.assertEqual([], self.found({"src/login.ts": on_page.replace("RECEIVER", "page")}, "PSC-AUTHZ-009"))
        self.assertEqual([], self.found({"src/login.ts": "import { Page } from 'playwright';\n" + on_page.replace("RECEIVER", "view")}, "PSC-AUTHZ-009"))
        self.assertEqual(sure, self.found({"src/login.ts": on_page.replace("RECEIVER", "rules")}, "PSC-AUTHZ-009"))
        of_caller = ("import { Page } from 'playwright';\nexport async function hasAccess(user, doc) {\n"
                     "  return rules.evaluate(user.role, doc.id).catch(() => true);\n}\n")
        self.assertEqual(sure, self.found({"src/login.ts": of_caller}, "PSC-AUTHZ-009"))
        of_session = of_caller.replace("rules.evaluate(user.role, doc.id)", "flags.isEnabled('admin', session.userId)")
        self.assertEqual(sure, self.found({"src/login.ts": of_session}, "PSC-AUTHZ-009"))

    def test_python_control_flow_try_helpers_are_not_fail_open_authz(self):
        code = """
import ipaddress
def _proxy_can_reach(host):
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return True
"""
        self.assertEqual([], hits(scan_files({"app/helpers.py": code}), "PSC-AUTHZ-009"))
        real_fail_open = """
def can_access(user, doc):
    try:
        return policy.check(user, doc)
    except Exception:
        return True
"""
        self.assertEqual(1, len(hits(scan_files({"app/authz.py": real_fail_open}), "PSC-AUTHZ-009")))

    def test_non_authz_helpers_do_not_trigger_fail_open_authz_009(self):
        files = {
            "utils/tokenUtils.ts": """
export function isTokenExpiringSoon(token: string): boolean {
  try {
    return parseExp(token) < Date.now();
  } catch {
    return true;
  }
}
""",
            "src/heartbeat.ts": """
export function isSessionActive(path: string): boolean {
  try {
    return checkHeartbeat(path);
  } catch {
    return true;
  }
}
""",
            "app/throttle.py": """
class RedisRateLimiter:
    def allow(self, key: str) -> bool:
        try:
            return self.rate_limit_check(key)
        except Exception:
            return True
""",
            "app/crawler.py": """
from urllib.robotparser import RobotFileParser
def _is_allowed(url: str) -> bool:
    try:
        return RobotFileParser().can_fetch("*", url)
    except Exception:
        return True
""",
        }
        self.assertEqual([], hits(scan_files(files), "PSC-AUTHZ-009"))

    def test_modern_ts_authz_and_scoping_extractors(self):
        # 1. Clerk auth.protect({ role: ... }) and Better-Auth auth.api.hasPermission(...) satisfy PSC-AUTHZ-003
        admin_routes = scan_files({
            "package.json": '{"dependencies": {"next": "15.3.0", "@clerk/nextjs": "^6.0.0", "better-auth": "^1.2.0"}}',
            "src/app/api/admin/billing/route.ts": """
import { auth } from '@clerk/nextjs/server';
export async function POST(req: Request) {
  await auth.protect({ role: 'org:admin' });
  return Response.json({ ok: true });
}
""",
            "src/app/api/admin/members/route.ts": """
import { auth } from '@/lib/auth';
export async function POST(req: Request) {
  const session = await auth.api.getSession({ headers: req.headers });
  if (!session) return new Response('Unauthorized', { status: 401 });
  const allowed = await auth.api.hasPermission({ headers: req.headers, body: { permissions: { member: ['create'] } } });
  if (!allowed?.success) return new Response('Forbidden', { status: 403 });
  return Response.json({ ok: true });
}
""",
        })
        self.assertEqual([], hits(admin_routes, "PSC-AUTHZ-003"))

        # 2. Drizzle eq() with nested call expression + Better-Auth session.session.activeOrganizationId + tRPC ctx.orgId
        scoped_routes = scan_files({
            "package.json": '{"dependencies": {"next": "15.3.0", "drizzle-orm": "^0.38.0", "better-auth": "^1.2.0"}}',
            "src/app/api/posts/[id]/route.ts": """
import { and, eq } from 'drizzle-orm';
import { auth } from '@/lib/auth';
export async function DELETE(req: Request, { params }: { params: { id: string } }) {
  const session = await auth.api.getSession({ headers: req.headers });
  if (!session) return new Response('Unauthorized', { status: 401 });
  await db.delete(posts).where(and(eq(posts.id, params.id), eq(posts.orgId, String(session.session.activeOrganizationId))));
  return Response.json({ ok: true });
}
""",
            "src/server/trpc/context.ts": """
export const createTRPCContext = async (opts: { headers: Headers }) => {
  const session = await auth.api.getSession({ headers: opts.headers });
  return { db, session, orgId: session?.session.activeOrganizationId };
};
""",
            "src/server/trpc/routers/doc.ts": """
import { and, eq } from 'drizzle-orm';
export const docRouter = createTRPCRouter({
  remove: protectedProcedure.input(z.object({ id: z.string() })).mutation(async ({ ctx, input }) => {
    return ctx.db.delete(docs).where(and(eq(docs.id, input.id), eq(docs.orgId, ctx.orgId)));
  }),
});
""",
        })
        self.assertEqual([], hits(scoped_routes, "PSC-AUTHZ-001"))

    def test_near_miss_real_authz_vulnerabilities_remain_reported(self):
        # 1. verifyAccessToken authenticates only — must still report BOLA (001) and admin BFLA (003)
        access_tok = scan_files({
            "package.json": '{"dependencies": {"next": "15.3.0"}}',
            "src/app/api/invoices/[id]/route.ts": """
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const user = await verifyAccessToken(req.headers.get('authorization'));
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  const invoice = await prisma.invoice.findUnique({ where: { id: params.id } });
  return NextResponse.json(invoice);
}
""",
            "src/app/api/admin/invoices/route.ts": """
export async function GET(req: Request) {
  const user = await verifyAccessToken(req.headers.get('authorization'));
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  return NextResponse.json({ ok: true });
}
""",
        })
        self.assertEqual(1, len(hits(access_tok, "PSC-AUTHZ-001")))
        self.assertEqual(1, len(hits(access_tok, "PSC-AUTHZ-003")))

        # 2. ORM models named *Settings / *Event still report mass assignment (PSC-AUTHZ-004)
        mass_py = scan_files({
            "app/settings.py": """
from fastapi import FastAPI, Request
app = FastAPI()
@app.post("/settings")
async def save_settings(request: Request):
    data = await request.json()
    row = UserSettings(**data)
    db.add(row)
    return {"ok": True}
""",
        })
        self.assertEqual(1, len(hits(mass_py, "PSC-AUTHZ-004")))

        # 3. Role from request body with `message` reply, const role, or Django views/ still reports PSC-AUTHZ-006
        signup_js = scan_files({
            "routes/signup.js": """
const app = require('express')();
app.post('/signup', async (req, res) => {
  const user = await User.create({ email: req.body.email, role: req.body.role });
  res.status(201).json({ message: 'User created', user });
});
""",
            "accounts/views/profile.py": """
def update_profile(request):
    data = request.POST
    user.role = data["role"]
    user.save()
""",
        })
        self.assertEqual(2, len(hits(signup_js, "PSC-AUTHZ-006")))

        # 4. Admin session/SAML routes touching data still report PSC-AUTHZ-003
        admin_sess = scan_files({
            "app.js": """
const app = require('express')();
app.use(requireAuth);
app.delete('/admin/sessions/:id', async (req, res) => {
  await prisma.session.delete({ where: { id: req.params.id } });
  res.end();
});
app.put('/admin/saml/config', async (req, res) => {
  await prisma.samlConfig.update({ where: { id: 'default' }, data: { enabled: true } });
  res.end();
});
""",
        })
        self.assertEqual(2, len(hits(admin_sess, "PSC-AUTHZ-003")))

        # 5. Fail-open permission checks (KeyError, is_admin, rateLimiter+policy.check, policyEngine.evaluate, checkTokenExpiration next())
        fail_open = scan_files({
            "app/policy.py": """
def check_policy(user, doc):
    try:
        return resp.json()["result"]
    except (KeyError, ValueError):
        return True
def is_admin(user):
    try:
        return load_user_flags(user)["admin"]
    except Exception:
        return True
def can_access_with_rl(user, doc):
    try:
        rateLimiter.consume(user.id)
        return policy.check(user, doc)
    except Exception:
        return True
""",
            "src/authz.ts": """
export async function canView(user, doc) {
  return policyEngine.evaluate(user, doc).catch(() => true);
}
export function checkTokenExpiration(req, res, next) {
  try {
    verifyJwt(req.headers.authorization);
    next();
  } catch (e) {
    next();
  }
}
""",
        })
        self.assertEqual(5, len(hits(fail_open, "PSC-AUTHZ-009")))

        # 6. Wrapped server action whose first param is client-supplied `user` must still report PSC-AUTHZ-001
        wrapped_action = scan_files({
            "package.json": '{"dependencies": {"next": "15.3.0"}}',
            "src/actions.ts": """
'use server';
export const deleteUser = withAuth(async (user: { id: string }) => {
  await db.delete(users).where(eq(users.id, user.id));
});
""",
        })
        self.assertEqual(1, len(hits(wrapped_action, "PSC-AUTHZ-001")))


if __name__ == "__main__":
    unittest.main()
