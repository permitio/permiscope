import shutil
import textwrap
import unittest

from tests.helpers import hits, scan_files

SCHEMA_TENANT = """
model Organization {
  id      String @id
  members Membership[]
}

model User {
  id    String @id
  email String @unique
  role  String @default("member")
  memberships Membership[]
}

model Membership {
  id     String @id
  user   User   @relation(fields: [userId], references: [id])
  userId String
  org    Organization @relation(fields: [orgId], references: [id])
  orgId  String
}

model Project {
  id      String @id
  orgId   String
  owner   User   @relation(fields: [ownerId], references: [id])
  ownerId String
}
"""


class _Base(unittest.TestCase):
    def scan(self, files):
        result = scan_files({k: textwrap.dedent(v) for k, v in files.items()})
        self.addCleanup(shutil.rmtree, result.root, True)
        self.assertEqual([], result.coverage.rule_errors)
        return result


class WildcardTests(_Base):
    def test_role_map_wildcard(self):
        result = self.scan({"src/roles.ts": """
            export const ROLE_PERMISSIONS = {
              admin: ['*'],
              support: ['invoice:*'],
              viewer: ['invoice:read'],
            };
            """})
        found = sorted(hits(result, "PSC-POLICY-001"), key=lambda f: f.location.line)
        self.assertEqual(2, len(found))
        admin, support = found
        self.assertIn("`admin`", admin.message)
        self.assertIn("break-glass", admin.message)
        self.assertIn("every action on `invoice`", support.message)
        self.assertEqual("medium", support.severity)

    def test_api_key_wildcard_scope(self):
        result = self.scan({"app/keys.py": """
            def create_api_key(owner):
                return ApiKey.objects.create(owner=owner, scopes=["*"])
            """})
        found = hits(result, "PSC-POLICY-001")
        self.assertEqual(1, len(found))
        self.assertEqual("medium", found[0].severity)

    def test_casl_manage_all(self):
        result = self.scan({"src/ability.ts": """
            import { AbilityBuilder } from '@casl/ability';
            export function defineAbility(user) {
              const { can, build } = new AbilityBuilder();
              if (user.isAdmin) can('manage', 'all');
              return build();
            }
            """})
        self.assertEqual(1, len(hits(result, "PSC-POLICY-001")))

    def test_cerbos_yaml_wildcard(self):
        result = self.scan({"policies/invoice.yaml": """
            apiVersion: api.cerbos.dev/v1
            resourcePolicy:
              resource: invoice
              rules:
                - actions:
                    - "*"
                  effect: EFFECT_ALLOW
                  roles: [finance]
            """})
        self.assertEqual(1, len(hits(result, "PSC-POLICY-001")))

    def test_kubernetes_flow_lists(self):
        role = ("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nrules:\n- apiGroups: ['*']\n"
                "  resources: ['*']\n  verbs: %s\n")
        for verbs in ("['*']", '["*"]', "['get', '*']"):
            with self.subTest(verbs):
                self.assertEqual(1, len(hits(self.scan({"rbac.yaml": role % verbs}), "PSC-POLICY-001")))
        self.assertEqual([], hits(self.scan({"rbac.yaml": role % "['get', 'list']"}), "PSC-POLICY-001"))
        self.assertEqual([], hits(self.scan({"events.yaml": "filters:\n  actions: ['*']\n"}), "PSC-POLICY-001"))

    def test_actions_outside_an_access_context_are_not_grants(self):
        self.assertEqual([], hits(self.scan({"src/bus.js": "export const bus = { actions: '*' };\n"}), "PSC-POLICY-001"))
        statement = "export const statement = { effect: 'Allow', actions: ['*'], resources: ['*'] };\n"
        self.assertEqual(1, len(hits(self.scan({"src/iam.js": statement}), "PSC-POLICY-001")))

    def test_explicit_permissions(self):
        result = self.scan({"src/roles.ts": "export const ROLES = { viewer: ['invoice:read'], editor: ['invoice:read', 'invoice:update'] };\n"})
        self.assertEqual([], hits(result, "PSC-POLICY-001"))

    def test_cors_wildcard_is_not_a_grant(self):
        result = self.scan({"src/app.ts": "app.use(cors({ origin: '*', methods: ['*'] }));\n"})
        self.assertEqual([], hits(result, "PSC-POLICY-001"))


PERMISSIONS = """
export async function canAccessProject(user, projectId) {
  if (user.role === 'admin') return true;
  const project = await prisma.project.findUnique({ where: { id: projectId } });
  return project?.orgId === user.orgId;
}
"""


class GlobalAdminTests(_Base):
    def test_admin_bypass_in_multi_tenant_app(self):
        result = self.scan({"prisma/schema.prisma": SCHEMA_TENANT, "src/permissions.ts": PERMISSIONS})
        found = hits(result, "PSC-POLICY-002")
        self.assertEqual(1, len(found))
        self.assertIn("`canAccessProject`", found[0].message)
        self.assertEqual("high", found[0].confidence)

    def test_membership_role_is_scoped(self):
        scoped = PERMISSIONS.replace("user.role === 'admin'", "membership.role === 'admin'")
        result = self.scan({"prisma/schema.prisma": SCHEMA_TENANT, "src/permissions.ts": scoped})
        self.assertEqual([], hits(result, "PSC-POLICY-002"))

    def test_single_tenant_app(self):
        result = self.scan({"src/permissions.ts": PERMISSIONS.replace("project?.orgId === user.orgId", "project?.ownerId === user.id")})
        self.assertEqual([], hits(result, "PSC-POLICY-002"))

    def test_python_has_object_permission(self):
        result = self.scan({
            "app/models.py": """
                from django.db import models

                class Deal(models.Model):
                    org = models.ForeignKey("Org", on_delete=models.CASCADE)
                """,
            "app/permissions.py": """
                class DealPermission:
                    def has_object_permission(self, request, view, obj):
                        if request.user.role == "admin":
                            return True
                        return obj.org_id == request.user.org_id
                """,
        })
        self.assertEqual(1, len(hits(result, "PSC-POLICY-002")))


class GlobalRoleTests(_Base):
    def test_role_on_user_with_roleless_membership(self):
        found = hits(self.scan({"prisma/schema.prisma": SCHEMA_TENANT}), "PSC-POLICY-003")
        self.assertEqual(1, len(found))
        self.assertIn("`User.role`", found[0].message)
        self.assertIn("`Membership`", found[0].message)
        self.assertEqual(10, found[0].location.line)

    def test_role_on_membership(self):
        schema = SCHEMA_TENANT.replace("  orgId  String\n}", "  orgId  String\n  role   String\n}")
        self.assertEqual([], hits(self.scan({"prisma/schema.prisma": schema}), "PSC-POLICY-003"))

    def test_resource_with_owner_is_not_a_membership(self):
        schema = SCHEMA_TENANT.replace("model Membership", "model Assignment")
        self.assertEqual([], hits(self.scan({"prisma/schema.prisma": schema}), "PSC-POLICY-003"))

    def test_sqlalchemy_models(self):
        result = self.scan({"app/models.py": """
            from sqlalchemy import Column, ForeignKey, String
            from app.db import Base

            class User(Base):
                __tablename__ = "users"
                id = Column(String, primary_key=True)
                role = Column(String, default="member")

            class TeamMember(Base):
                __tablename__ = "team_members"
                user_id = Column(String, ForeignKey("users.id"))
                team_id = Column(String, ForeignKey("teams.id"))
            """})
        self.assertEqual(1, len(hits(result, "PSC-POLICY-003")))


class PerResourceRoleTests(_Base):
    def test_template_role_name(self):
        result = self.scan({"src/authz.ts": """
            export function canEdit(user, project) {
              return user.roles.includes(`project:${project.id}:editor`);
            }
            """})
        found = hits(result, "PSC-POLICY-004")
        self.assertEqual(1, len(found))
        self.assertIn("minted per resource", found[0].message)

    def test_python_fstring_role(self):
        result = self.scan({"app/authz.py": """
            def can_edit(user, project):
                return user.has_role(f"project:{project.id}:editor")
            """})
        self.assertEqual(1, len(hits(result, "PSC-POLICY-004")))

    def test_static_role(self):
        result = self.scan({"src/authz.ts": "export const canEdit = (user) => user.roles.includes('editor');\n"})
        self.assertEqual([], hits(result, "PSC-POLICY-004"))

    def test_role_property_built_from_data(self):
        result = self.scan({"src/share.ts": """
            export async function share(documentId, userId, access) {
              await prisma.userRole.create({ data: { userId, role: `document:${documentId}:${access}` } });
            }
            """})
        self.assertEqual(1, len(hits(result, "PSC-POLICY-004")))

    def test_cloud_resource_names_are_not_minted_roles(self):
        result = self.scan({"src/deploy.ts": "export const p = { role: `arn:aws:iam::${account}:role/deploy` };\n"
                                             "export const g = { role: `projects/${project}/roles/deployer` };\n",
                            "app/deploy.py": "role = f'arn:aws:iam::{account}:role/deploy'\n"})
        self.assertEqual([], hits(result, "PSC-POLICY-004"))

    def test_stringified_role_is_not_minted(self):
        result = self.scan({"src/share.ts": "const row = { userId, role: `${user.role}` };\n",
                            "app/grants.py": "grant = {'role': f'{user.role}'}\n"})
        self.assertEqual([], hits(result, "PSC-POLICY-004"))

    def test_python_role_keyword(self):
        result = self.scan({"app/share.py": """
            def share(document, user, access):
                UserRole.objects.create(user=user, role=f"document:{document.pk}:{access}")
            """})
        self.assertEqual(1, len(hits(result, "PSC-POLICY-004")))


class AttributeRuleTests(_Base):
    def test_role_and_attribute_in_handler(self):
        result = self.scan({"src/routes/expenses.ts": """
            router.post('/expenses/:id/approve', async (req, res) => {
              const expense = await prisma.expense.findUnique({ where: { id: req.params.id } });
              if (req.user.role === 'manager' && expense.amount < 5000 && expense.department === req.user.department) {
                await prisma.expense.update({ where: { id: expense.id }, data: { approved: true } });
              }
              res.sendStatus(204);
            });
            """})
        self.assertEqual(1, len(hits(result, "PSC-POLICY-005")))

    def test_role_only(self):
        result = self.scan({"src/routes/expenses.ts": "if (req.user.role === 'manager' || req.user.role === 'admin') next();\n"})
        self.assertEqual([], hits(result, "PSC-POLICY-005"))

    def test_suffixed_amount_field(self):
        result = self.scan({"src/routes/invoices.ts": (
            "const canVoid = membership?.role === 'owner' || "
            "(membership?.role === 'billing' && invoice.amountCents < 500_000);\n")})
        self.assertEqual(1, len(hits(result, "PSC-POLICY-005")))


ROLE_ONLY_ROUTES = """
import { Router } from 'express';
import { requireRole } from '../auth';
const router = Router();
router.put('/projects/:id', requireRole('editor'), async (req, res) => {
  res.json(await prisma.project.update({ where: { id: req.params.id }, data: req.body }));
});
router.delete('/documents/:id', requireRole('editor'), async (req, res) => {
  res.json(await prisma.document.delete({ where: { id: req.params.id } }));
});
export default router;
"""
AUTH = """
export function requireRole(role) {
  return (req, res, next) => (req.user && req.user.role === role ? next() : res.sendStatus(403));
}
"""


class CoarseRecordTests(_Base):
    def test_role_only_record_endpoints(self):
        result = self.scan({"src/routes/projects.ts": ROLE_ONLY_ROUTES, "src/auth.ts": AUTH})
        found = hits(result, "PSC-POLICY-006")
        self.assertEqual(1, len(found))
        self.assertIn("2 endpoints", found[0].message)
        self.assertIn("`PUT /projects/:id`", found[0].message)

    def test_scoped_queries(self):
        scoped = ROLE_ONLY_ROUTES.replace("where: { id: req.params.id }", "where: { id: req.params.id, orgId: req.user.orgId }")
        result = self.scan({"src/routes/projects.ts": scoped, "src/auth.ts": AUTH})
        self.assertEqual([], hits(result, "PSC-POLICY-006"))


def admin_routes() -> str:
    areas = ["users", "billing", "projects", "audit-logs"]
    routes = []
    for area in areas:
        routes.append(f"router.get('/admin/{area}', requireRole('admin'), async (req, res) => res.json(await prisma.{area.split('-')[0]}.findMany()));")
        routes.append(f"router.post('/admin/{area}', requireRole('admin'), async (req, res) => res.json(await prisma.{area.split('-')[0]}.create({{ data: req.body }})));")
    return "import { Router } from 'express';\nimport { requireRole } from '../auth';\nconst router = Router();\n" + "\n".join(routes) + "\nexport default router;\n"


class OverloadedRoleTests(_Base):
    def test_admin_gates_many_areas(self):
        result = self.scan({"src/routes/admin.ts": admin_routes(), "src/auth.ts": AUTH})
        found = hits(result, "PSC-POLICY-007")
        self.assertEqual(1, len(found))
        self.assertIn("`admin` role alone gates 8 operations", found[0].message)

    def test_few_operations(self):
        few = "\n".join(admin_routes().split("\n")[:5]) + "\nexport default router;\n"
        result = self.scan({"src/routes/admin.ts": few, "src/auth.ts": AUTH})
        self.assertEqual([], hits(result, "PSC-POLICY-007"))

    def test_drf_permission_classes_under_ops_prefix(self):
        viewsets = "\n".join(
            f"class {name}ViewSet(viewsets.ModelViewSet):\n"
            f"    queryset = {name}.objects.all()\n"
            f"    serializer_class = {name}Serializer\n"
            f"    permission_classes = [IsAdminUser]\n"
            for name in ("Rep", "Account", "Deal"))
        result = self.scan({
            "requirements.txt": "Django>=5.0\ndjangorestframework>=3.15\n",
            "crm/backoffice.py": ("from rest_framework import viewsets\n"
                                  "from rest_framework.permissions import IsAdminUser\n\n" + viewsets),
            "crm/urls.py": """
                from django.urls import include, path
                from rest_framework.routers import DefaultRouter
                from . import backoffice
                router = DefaultRouter()
                router.register("ops/reps", backoffice.RepViewSet)
                router.register("ops/accounts", backoffice.AccountViewSet)
                router.register("ops/deals", backoffice.DealViewSet)
                urlpatterns = [path("api/", include(router.urls))]
                """,
            "acme/urls.py": "from django.urls import include, path\nurlpatterns = [path('', include('crm.urls'))]\n",
            "acme/settings.py": "ROOT_URLCONF = 'acme.urls'\nINSTALLED_APPS = ['rest_framework', 'crm']\n",
        })
        found = hits(result, "PSC-POLICY-007")
        self.assertEqual(1, len(found))
        self.assertIn("`accounts`, `deals`, `reps`", found[0].message)


if __name__ == "__main__":
    unittest.main()
