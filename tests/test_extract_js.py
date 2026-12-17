import pathlib
import shutil
import tempfile
import textwrap
import unittest

from tests.helpers import temp_dir, write_tree

from permiscope.config import Config
from permiscope.extract_js import extract_js
from permiscope.files import FileSet


def entrypoints(files, config=None):
    """Extract from a directory of its own, so that one test can try several variants."""
    tmp = write_tree(temp_dir("psc-js-"), {k: textwrap.dedent(v) for k, v in files.items()})
    cfg = config or Config()
    return extract_js(FileSet.from_directory(tmp, cfg), cfg).entrypoints


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="psc-js-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def extract(self, files, config=None):
        write_tree(self.tmp, {k: textwrap.dedent(v) for k, v in files.items()})
        cfg = config or Config()
        res = extract_js(FileSet.from_directory(self.tmp, cfg), cfg)
        return {e.id: e for e in res.entrypoints}, res


class Functions(_Base):
    def test_typescript_return_type_annotations(self):
        _, res = self.extract({"src/lib.ts": """
            export async function canAccess(user: User, id: string): Promise<boolean> {
              return true;
            }
            function readCache(key: string): boolean | undefined {
              return undefined;
            }
            export const check = async (u: User): Promise<void> => {
              await u.save();
            };
            """})
        funcs = res.files["src/lib.ts"].funcs
        self.assertEqual({"canAccess", "readCache", "check"}, set(funcs) & {"canAccess", "readCache", "check"})
        src = res.files["src/lib.ts"].src
        self.assertTrue(src[funcs["canAccess"].body_start:funcs["canAccess"].body_end].strip().startswith("{"))


class Express(_Base):
    def test_route_before_global_auth_is_none(self):
        eps, _ = self.extract(
            {
                "app.js": """
                const express = require('express');
                const { requireAuth } = require('./auth');
                const app = express();
                app.post('/api/export', (req, res) => { res.json({}); });
                app.use('/api', requireAuth);
                app.get('/api/me', (req, res) => res.json(req.user));
                app.get('/other', (req, res) => res.json({}));
                """
            }
        )
        self.assertEqual("none", eps["POST /api/export"].authn)
        self.assertTrue(any("registered before" in e for e in eps["POST /api/export"].authn_evidence))
        self.assertEqual("enforced", eps["GET /api/me"].authn)
        self.assertEqual("none", eps["GET /other"].authn)

    def test_router_mount_inherits_prefix_and_auth_cross_file(self):
        eps, _ = self.extract(
            {
                "src/app.ts": """
                import express from 'express';
                import invoices from './routes/invoices';
                import { requireAuth } from './middleware/auth';
                const app = express();
                app.use('/api', requireAuth);
                app.use('/api/invoices', invoices);
                """,
                "src/routes/invoices.ts": """
                import { Router } from 'express';
                const router = Router();
                router.get('/:id', async (req, res) => {
                  const inv = await prisma.invoice.findUnique({ where: { id: req.params.id } });
                  res.json(inv);
                });
                export default router;
                """,
            }
        )
        ep = eps["GET /api/invoices/:id"]
        self.assertEqual("enforced", ep.authn)
        self.assertEqual("src/routes/invoices.ts", ep.file)
        self.assertEqual(["id"], ep.id_params)
        self.assertTrue(ep.data_ops[0].by_id)
        self.assertEqual("none", ep.authz)

    def test_imported_middleware_is_not_a_mount(self):
        eps, _ = self.extract(
            {
                "app.ts": """
                import express from 'express';
                import { requireAuth } from './auth';
                import r from './r';
                const app = express();
                app.use('/api', requireAuth);
                app.use('/api/x', r);
                """,
                "auth.ts": "export function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }\n",
                "r.ts": "import { Router } from 'express';\nconst router = Router();\nrouter.get('/', (req, res) => res.json([]));\nexport default router;\n",
            }
        )
        self.assertEqual("enforced", eps["GET /api/x"].authn)
        self.assertIn("requireAuth", eps["GET /api/x"].middleware)

    def test_capability_token_route_is_public_intent(self):
        eps, _ = self.extract(
            {"app.js": "const app = require('express')();\napp.post('/invitations/:token/accept', (req, res) => res.end());\n"}
        )
        self.assertIn("public-intent", eps["POST /invitations/:token/accept"].tags)

    def test_login_lookup_is_not_authentication(self):
        eps, _ = self.extract(
            {
                "app.js": """
                const app = require('express')();
                app.post('/auth/login', async (req, res) => {
                  const user = await prisma.user.findUnique({ where: { email: req.body.email } });
                  if (!user || !check(req.body.password, user.hash)) return res.sendStatus(401);
                });
                """
            }
        )
        self.assertEqual("none", eps["POST /auth/login"].authn)

    def test_inline_role_middleware_is_role(self):
        eps, _ = self.extract(
            {
                "app.js": """
                const app = require('express')();
                app.delete('/admin/users/:id', requireAuth, requireRole('admin'), async (req, res) => {
                  await User.findByIdAndDelete(req.params.id);
                });
                """
            }
        )
        ep = eps["DELETE /admin/users/:id"]
        self.assertEqual(("enforced", "role"), (ep.authn, ep.authz))
        self.assertIn("admin", ep.tags)
        self.assertIn("state-changing", ep.tags)

    def test_unresolved_router_is_unknown(self):
        eps, _ = self.extract(
            {
                "app.js": """
                const express = require('express');
                const app = express();
                const mystery = require('some-package');
                app.use('/x', mystery.router);
                const r = express.Router();
                r.get('/y', (req, res) => res.json({}));
                """
            }
        )
        self.assertEqual("unknown", eps["GET /y"].authn)

    def test_handler_identifier_resolved_same_file(self):
        eps, _ = self.extract(
            {
                "app.js": """
                const app = require('express')();
                async function getDoc(req, res) {
                  const d = await prisma.doc.findUnique({ where: { id: req.params.id } });
                  res.json(d);
                }
                app.get('/docs/:id', getDoc);
                """
            }
        )
        ep = eps["GET /docs/:id"]
        self.assertEqual("getDoc", ep.handler)
        self.assertEqual(1, len(ep.data_ops))

    def test_controller_imported_cross_file(self):
        eps, _ = self.extract(
            {
                "routes.js": """
                const express = require('express');
                const ctrl = require('./controllers/notes');
                const app = express();
                app.get('/notes/:id', ctrl.show);
                """,
                "controllers/notes.js": """
                exports.show = async (req, res) => {
                  const n = await Note.findById(req.params.id);
                  res.json(n);
                };
                """,
            }
        )
        ep = eps["GET /notes/:id"]
        self.assertEqual(1, len(ep.data_ops))
        self.assertTrue(any("controllers/notes.js" in e for e in ep.authz_evidence + ep.authn_evidence) or ep.data_ops)

    def test_one_level_service_call_resolution(self):
        eps, _ = self.extract(
            {
                "app.js": """
                const app = require('express')();
                const { loadInvoice } = require('./svc');
                app.get('/inv/:id', requireAuth, async (req, res) => {
                  res.json(await loadInvoice(req.params.id));
                });
                """,
                "svc.js": """
                async function loadInvoice(id) {
                  return prisma.invoice.findUnique({ where: { id } });
                }
                module.exports = { loadInvoice };
                """,
            }
        )
        ep = eps["GET /inv/:id"]
        self.assertEqual(1, len(ep.data_ops))
        self.assertTrue(ep.data_ops[0].by_id)
        self.assertTrue(any("via loadInvoice" in e for e in ep.authz_evidence))


class Fastify(_Base):
    def test_prehandler_auth(self):
        eps, _ = self.extract(
            {
                "server.js": """
                const fastify = require('fastify')();
                fastify.get('/a', { preHandler: [fastify.authenticate] }, async (request, reply) => ({}));
                fastify.post('/b', async (request, reply) => ({}));
                fastify.route({ method: 'DELETE', url: '/c/:id', preHandler: requireAuth, handler: async (request) => ({}) });
                """
            }
        )
        self.assertEqual("enforced", eps["GET /a"].authn)
        self.assertEqual("none", eps["POST /b"].authn)
        self.assertEqual("enforced", eps["DELETE /c/:id"].authn)


class Nest(_Base):
    def test_class_guard_and_public_decorator(self):
        eps, _ = self.extract(
            {
                "src/notes.controller.ts": """
                @Controller('notes')
                @UseGuards(JwtAuthGuard)
                export class NotesController {
                  @Get(':id')
                  async findOne(@Param('id') id: string, @Req() req) {
                    return this.prisma.note.findUnique({ where: { id } });
                  }

                  @Public()
                  @Get()
                  list() {
                    return [];
                  }

                  @Roles('admin')
                  @Delete(':id')
                  remove(@Param('id') id: string) {}
                }
                """
            }
        )
        self.assertEqual("enforced", eps["GET /notes/:id"].authn)
        self.assertTrue(eps["GET /notes/:id"].data_ops[0].by_id)
        self.assertEqual("public", eps["GET /notes"].authn)
        self.assertEqual("role", eps["DELETE /notes/:id"].authz)


class Next(_Base):
    def test_app_router_dynamic_segment_path(self):
        eps, _ = self.extract(
            {
                "app/api/invoices/[id]/route.ts": """
                export async function GET(req: Request, { params }: { params: { id: string } }) {
                  const inv = await prisma.invoice.findUnique({ where: { id: params.id } });
                  return Response.json(inv);
                }
                export const DELETE = async (req: Request) => new Response(null);
                """,
                "src/app/(dash)/api/x/route.ts": "export async function POST() { return new Response('ok'); }\n",
            }
        )
        self.assertIn("GET /api/invoices/:id", eps)
        self.assertIn("DELETE /api/invoices/:id", eps)
        self.assertIn("POST /api/x", eps)
        self.assertTrue(eps["GET /api/invoices/:id"].data_ops[0].by_id)
        self.assertEqual("none", eps["GET /api/invoices/:id"].authn)

    def test_server_action_without_auth(self):
        eps, _ = self.extract(
            {
                "app/actions.ts": """
                'use server';
                export async function deleteDoc(id: string) {
                  await prisma.document.delete({ where: { id } });
                }
                export async function rename(id: string, name: string) {
                  const session = await auth();
                  if (!session) throw new Error('unauthorized');
                  await prisma.document.update({ where: { id, ownerId: session.user.id }, data: { name } });
                }
                """
            }
        )
        a = eps["action:deleteDoc"]
        self.assertEqual(("server-action", "POST", "none"), (a.kind, a.method, a.authn))
        self.assertTrue(a.data_ops[0].by_id)
        b = eps["action:rename"]
        self.assertEqual("enforced", b.authn)
        self.assertTrue(b.data_ops[0].scoped)

    def test_middleware_matcher_applies(self):
        eps, _ = self.extract(
            {
                "middleware.ts": """
                import { NextResponse } from 'next/server';
                export function middleware(req) {
                  const token = req.cookies.get('session');
                  if (!token) return NextResponse.redirect(new URL('/login', req.url));
                }
                export const config = { matcher: ['/api/documents/:path*'] };
                """,
                "app/api/documents/[id]/route.ts": "export async function GET() { return Response.json({}); }\n",
                "app/api/public/route.ts": "export async function GET() { return Response.json({}); }\n",
            }
        )
        doc = eps["GET /api/documents/:id"]
        self.assertEqual("enforced", doc.authn)
        self.assertIn("next-middleware (optimistic)", doc.authn_evidence)
        self.assertEqual("none", eps["GET /api/public"].authn)

    def test_pages_api(self):
        eps, _ = self.extract(
            {
                "pages/api/users/[id].ts": """
                export default async function handler(req, res) {
                  const session = await getServerSession(req, res, authOptions);
                  if (!session) return res.status(401).end();
                  res.json({});
                }
                """
            }
        )
        self.assertEqual("enforced", eps["ANY /api/users/:id"].authn)


class MiddlewareDefinitions(unittest.TestCase):
    """A middleware counts for what its definition does; its name is a hint when there is none."""

    HANDLER = "async (req, res) => { await prisma.user.delete({ where: { id: req.params.id } }); res.json({}); }"

    def authn(self, before, files=None):
        app = f"const express = require('express');\nconst app = express();\n{before}\napp.delete('/admin/users/:id', {self.HANDLER});\n"
        eps = entrypoints({"app.js": app, **(files or {})})
        return next(e for e in eps if e.path == "/admin/users/:id").authn

    def test_definitions_that_do_not_reject(self):
        for before in ("function enforceHttps(req, res, next) { if (!req.secure) return res.redirect('https://' + req.hostname + req.url); next(); }\napp.use(enforceHttps);",
                       "function tenantFromHost(req, res, next) { req.tenant = req.headers.host.split('.')[0]; next(); }\napp.use(tenantFromHost);",
                       "function requireAuth(req, res, next) { next(); }\napp.use(requireAuth);",
                       "const enforce = require('express-sslify');\napp.use(enforce.HTTPS({ trustProtoHeader: true }));",
                       "const xssProtection = require('x-xss-protection');\napp.use(xssProtection());",
                       "app.use(require('pino-http')());", "const authRoutes = require('./routes/auth');\napp.use('/api', authRoutes(db));",
                       "import { zValidator } from '@hono/zod-validator';\napp.use(zValidator('json', schema));",
                       "app.use(authRateLimit);", "app.use((req, res, next) => { console.log(req.url); next(); });"):
            with self.subTest(before=before):
                self.assertEqual("none", self.authn(before))

    def test_definitions_that_reject(self):
        for before in ("function requireAuth(req, res, next) { if (!req.session.userId) return res.status(401).end(); next(); }\napp.use(requireAuth);",
                       "function gate(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }\napp.use(gate);",
                       "const requireAuth = (opts) => (req, res, next) => { req.user = jwt.verify(req.headers.authorization, KEY); next(); };\napp.use(requireAuth({}));",
                       "const bearer = requireBearerAuth({ verifier });\napp.use(bearer);",
                       "const authn = expressjwt({ secret, algorithms: ['HS256'] });\napp.use(authn);",
                       "function currentUser(req, res, next) { req.user = jwt.verify(req.headers.token, KEY); next(); }\napp.use(currentUser);",
                       "const { requireAuth } = require('@acme/auth');\napp.use(requireAuth);",
                       "app.use((req, res, next) => { if (req.headers['x-api-key'] !== KEY) return res.status(401).end(); next(); });"):
            with self.subTest(before=before):
                self.assertEqual("enforced", self.authn(before))

    def test_a_definition_in_another_file(self):
        mw = ("exports.validateToken = (req, res, next) => {\n"
              "  jwt.verify(req.headers.authorization, KEY, (err, u) => { if (err) return res.sendStatus(401); next(); });\n};\n"
              "exports.currentUser = (req, res, next) => {\n  if (!req.session?.jwt) { return next(); }\n"
              "  try { req.user = jwt.verify(req.session.jwt, KEY); } catch (e) {}\n  next();\n};\n")
        self.assertEqual("enforced", self.authn("const { validateToken } = require('./mw');\napp.use(validateToken);", {"mw.js": mw}))
        self.assertEqual("none", self.authn("const { currentUser } = require('./mw');\napp.use(currentUser);", {"mw.js": mw}))

    def test_what_cannot_be_resolved_is_unknown(self):
        for before in ("const { gate } = require('./not-here');\napp.use(gate);", "const { attachContext } = require('@acme/server');\napp.use(attachContext);",
                       "app.use(expressjwt({ secret }).unless({ path: ['/admin'] }));"):
            with self.subTest(before=before):
                self.assertEqual("unknown", self.authn(before))

    def test_wrapped_middleware_is_judged_by_what_it_wraps(self):
        check = "function check(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }\n"
        passes = "function check(req, res, next) { next(); }\n"
        for wrap in ("app.use(asyncHandler(check));", "app.use(wrap(check));", "const requireAuth = asyncHandler(check);\napp.use(requireAuth);",
                     "const gate = catchAsync(check);\napp.use(gate);"):
            with self.subTest(wrap=wrap):
                self.assertEqual("enforced", self.authn(check + wrap))
                self.assertEqual("none", self.authn(passes + wrap))
        inline = "app.use(asyncHandler(async (req, res, next) => {{ {} next(); }}));"
        self.assertEqual("enforced", self.authn(inline.format("if (!req.user) throw new UnauthorizedError();")))
        self.assertEqual("none", self.authn(inline.format("req.started = Date.now();")))
        defined = "const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);\n"
        self.assertEqual("enforced", self.authn(defined + check + "app.use(asyncHandler(check));"), "also when the wrapper is defined in the project")
        for wrap, want in (("app.use(asyncHandler(requireAuth));", "enforced"), ("app.use(asyncHandler(somethingElse));", "unknown"), ("app.use(asyncHandler(express.json()));", "none"),
                           ("const requireAuth = makeGuard(options);\napp.use(requireAuth);", "enforced"), ("const { requireAuth } = require('@acme/auth');\napp.use(requireAuth());", "enforced")):
            with self.subTest(unresolved=wrap):
                self.assertEqual(want, self.authn(wrap))

    def test_a_helper_that_returns_early_rejects_nothing(self):
        def authn(helper):
            return entrypoints({"app/api/x/route.ts": (
                "import { getServerSession } from 'next-auth';\n"
                f"async function currentUser(request) {{\n  const session = await getServerSession(authOptions);\n  {helper}\n  return session.user;\n}}\n"
                "export async function DELETE(request) {\n  const user = await currentUser(request);\n  await prisma.order.deleteMany({});\n"
                "  return Response.json({});\n}\n")})[0].authn

        self.assertEqual("none", authn("if (!session) return null;"))
        self.assertEqual("enforced", authn("if (!session) throw new Error('unauthorized');"))
        self.assertEqual("enforced", authn("if (!session) redirect('/login');"))

    def test_handler_wrappers(self):
        def wrapped(wrapper, body="await prisma.user.delete({ where: { id: params.id } });"):
            return entrypoints({"app/api/users/[id]/route.ts": (
                f"import {{ auth }} from '@/auth';\nexport const DELETE = {wrapper}(async (req, {{ params }}) => {{ {body} }});\n")})[0]

        self.assertEqual("enforced", wrapped("withAuthHandler").authn)
        self.assertEqual("enforced", wrapped("authenticatedHandler").authn)
        self.assertEqual("public", wrapped("withoutAuth").authn)
        self.assertEqual(("none", []), (wrapped("asyncHandler").authn, wrapped("asyncHandler").middleware))
        self.assertEqual("none", wrapped("auth").authn)
        self.assertEqual("enforced", wrapped("auth", "if (!req.auth) return new Response(null, { status: 401 });").authn)


DELETE_USER = "await prisma.user.delete({ where: { id: req.params.id } });"
JS_HANDLER = f"async (req, res) => {{ {DELETE_USER} res.json({{}}); }}"


def authn_by_route(files):
    return {e.id: e.authn for e in entrypoints(files)}


class FunctionShapes(unittest.TestCase):
    """The body of a handler is found whatever its signature looks like."""

    def test_return_types(self):
        for returns in ("Promise<{ ok: boolean }>", "Promise<NextResponse<{ ok: boolean }>>", "{ ok: boolean }", "Promise<void>", "Promise<Array<{ a: string }>>",
                        "Promise<{ a: string } | { b: string }>", "Promise<[string, { a: 1 }]>", "Promise<(x: string) => void>", "x is string"):
            files = {"src/app.ts": f"import express from 'express';\nconst app = express();\napp.delete('/a/:id', async (req: Request, res: Response): {returns} => {{\n  {DELETE_USER}\n}});\n",
                     "app/api/b/route.ts": f"export async function DELETE(req: Request, {{ params }}: {{ params: {{ id: string }} }}): {returns} {{\n  await prisma.user.delete({{ where: {{ id: params.id }} }});\n}}\n",
                     "src/c.controller.ts": f"@Controller('c')\nexport class C {{\n  @Delete(':id')\n  async remove(@Param('id') id: string): {returns} {{\n    return this.prisma.user.delete({{ where: {{ id }} }});\n  }}\n}}\n"}
            with self.subTest(returns=returns):
                self.assertEqual({"DELETE /a/:id": ["delete"], "DELETE /api/b": ["delete"], "DELETE /c/:id": ["delete"]},
                                 {e.id: [o.op for o in e.data_ops] for e in entrypoints(files)})

    def test_exported_handlers_with_and_without_a_semicolon(self):
        body = "async (req, res) => { await prisma.user.delete({ where: { id: req.query.id } }); }"
        for source in (f"const handler = {body}\nexport default handler", f"const handler: NextApiHandler = {body}\nexport default handler",
                       f"const handler = {body}\nmodule.exports = handler", f"const handler = {body}\nexport {{ handler as default }}", f"export default {body}"):
            for end in ("", ";", ";\n", "\n\nexport const config = {};\n"):
                with self.subTest(source=source, end=end):
                    self.assertEqual([["delete"]], [[o.op for o in e.data_ops] for e in entrypoints({"pages/api/a/[id].ts": source + end})])
        for end in ("", ";", ";\n"):
            route = f"const handler = async (req, {{ params }}) => {{ await prisma.user.delete({{ where: {{ id: params.id }} }}); }}\nexport const DELETE = handler{end}"
            self.assertEqual([["delete"]], [[o.op for o in e.data_ops] for e in entrypoints({"app/api/g/[id]/route.ts": route})])
        unknown = entrypoints({"pages/api/a.ts": "export default createHandler(load());\n"})
        self.assertEqual([("unknown", "unknown")], [(e.authn, e.authz) for e in unknown])

    def test_wrappers_with_options_before_or_after(self):
        fn = "async (req, { params }) => { await prisma.user.delete({ where: { id: params.id } }); }"
        for call in (f"withAuth({fn}, {{ requiredRole: 'admin' }})", f"withAuth({{ requiredRole: 'admin' }}, {fn})", f"withAuth('admin', {fn})", f"withAuth('admin')({fn})",
                     f"withAuth({{ handler: {fn}, role: 'admin' }})", f"withLogging(withAuth({fn}, {{ a: 1 }}), 'x')", "withAuth(remove, { requiredRole: 'admin' })",
                     "withAuth({ requiredRole: 'admin' }, remove)"):
            with self.subTest(call=call):
                ep = entrypoints({"app/api/u/[id]/route.ts": f"const remove = {fn};\nexport const DELETE = {call};\n"})[0]
                self.assertEqual(("enforced", ["delete"]), (ep.authn, [o.op for o in ep.data_ops]))
        action = "'use server';\nexport const deleteUser = withAuth(async (id: string) => { await prisma.user.delete({ where: { id } }); }, { role: 'admin' });\n"
        ep = entrypoints({"app/actions.ts": action})[0]
        self.assertEqual(("enforced", ["delete"]), (ep.authn, [o.op for o in ep.data_ops]))
        self.assertTrue(any(m.startswith("withAuth") for m in ep.middleware), ep.middleware)

    def test_service_methods_named_like_the_controller(self):
        service = ("export class OrdersService {\n  constructor(private prisma: PrismaService) {}\n"
                   "  remove(id: string) {\n    return this.prisma.order.delete({ where: { id } });\n  }\n}\n")
        for field in ("constructor(private readonly svc: OrdersService) {}", "constructor(private readonly ordersService: OrdersService) {}", "private ordersService = inject(OrdersService);", "private ordersService = new OrdersService();",
                      "@Inject() private readonly ordersService: OrdersService;"):
            with self.subTest(field=field):
                eps = entrypoints({"src/orders.service.ts": service, "src/orders.controller.ts": (
                    "import { OrdersService } from './orders.service';\n@Controller('orders')\nexport class OrdersController {\n  " + field + "\n"
                    "  @Delete(':id')\n  remove(@Param('id') id: string) {\n    return this." + ("svc" if "svc" in field else "ordersService") + ".remove(id);\n  }\n}\n")})
                self.assertEqual([[("delete", "order", True)]], [[(o.op, o.model, o.by_id) for o in e.data_ops] for e in eps])


class Modules(unittest.TestCase):
    ROUTER = f"import {{ Router }} from 'express';\nconst router = Router();\nrouter.delete('/users/:id', {JS_HANDLER});\nexport default router;\n"
    APP = "import express from 'express';\nimport {{ usersRouter }} from '{spec}';\nconst app = express();\napp.use('/api', requireAuth, usersRouter);\n"

    def test_barrels(self):
        want = {"DELETE /api/users/:id": "enforced"}
        for barrel in ("export { default as usersRouter } from './users';\n", "import router from './users';\nexport { router as usersRouter };\n",
                       "import usersRouter from './users';\nexport { usersRouter };\n", "const usersRouter = require('./users');\nmodule.exports = { usersRouter };\n",
                       "module.exports = { usersRouter: require('./users') };\n", "exports.usersRouter = require('./users');\n", "export * from './deep';\n"):
            files = {"app.js": self.APP.format(spec="./routes"), "routes/index.js": barrel, "routes/users.js": self.ROUTER, "routes/deep.js": "export { default as usersRouter } from './users';\n"}
            with self.subTest(barrel=barrel):
                self.assertEqual(want, authn_by_route(files))
        handlers = {"app.js": "const express = require('express');\nconst { remove } = require('./handlers');\nconst app = express();\napp.delete('/x/:id', remove);\n",
                    "handlers/index.js": "export { remove } from './impl';\n", "handlers/impl.js": f"export const remove = {JS_HANDLER};\n"}
        self.assertEqual([["delete"]], [[o.op for o in e.data_ops] for e in entrypoints(handlers)])
        route = {"app/api/x/route.ts": "export { DELETE } from './impl';\n", "app/api/x/impl.ts": "export async function DELETE() { await prisma.user.deleteMany({}); }\n"}
        self.assertEqual({"DELETE /api/x": "none"}, authn_by_route(route))
        self.assertEqual({}, authn_by_route({"app.js": self.APP.format(spec="./a"), "a.js": "export * from './b';\n", "b.js": "export * from './a';\n"}), "a cycle ends")

    def test_path_aliases_of_each_package(self):
        for root, marker in (("", "tsconfig.json"), ("apps/web/", "tsconfig.json"), ("apps/web/", "package.json"), ("apps/web/", "jsconfig.json")):
            for src in ("src/", ""):
                with self.subTest(root=root, marker=marker, src=src):
                    files = {f"{root}{src}app.ts": self.APP.format(spec="@/routes/users").replace("{ usersRouter }", "usersRouter"), f"{root}{src}routes/users.ts": self.ROUTER,
                             f"{root}{marker}": "{}", "apps/api/src/routes/users.ts": "export default 1;\n", "apps/api/package.json": "{}"}
                    self.assertEqual({"DELETE /api/users/:id": "enforced"}, authn_by_route(files))


class Routers(unittest.TestCase):
    """Every way to make, pass, and chain a router."""

    def test_constructors(self):
        def route(name):
            return f"{name}.delete('/x/:id', {JS_HANDLER});\n"

        express = "const express = require('express');\n"
        for source in ("const router = require('express').Router();\n" + route("router"), express + "const router = new express.Router();\n" + route("router"),
                       express + "var app = module.exports = express();\n" + route("app"), express + "let app;\napp = express();\n" + route("app"),
                       express + "const app = express();\nconst v1 = app;\n" + route("v1"), "module.exports = function (server) {\n" + route("server") + "};\n",
                       "module.exports = (expressApp) => {\n" + route("expressApp") + "};\n", "export default (fastify, opts, done) => {\n" + route("fastify") + "  done();\n};\n",
                       "import * as express from 'express';\nconst usersRoute = express.Router();\n" + route("usersRoute"), "import Router from 'koa-router';\nconst r = new Router();\n" + route("r"),
                       express + "const routers = { users: express.Router() };\n" + route("routers.users"), express + "const router = express.Router();\nrouter['delete']('/x/:id', " + JS_HANDLER + ");\n",
                       "import { Hono } from 'hono';\nconst app = new Hono<{ Bindings: Env }>();\n" + route("app"), "const r: R = express.Router({ mergeParams: true });\n" + route("r"),
                       "export const users = express.Router().delete('/x/:id', " + JS_HANDLER + ");\n", "module.exports = express.Router().delete('/x/:id', " + JS_HANDLER + ");\n",
                       "const app = new Hono().get('/y', (c) => c.json({})).delete('/x/:id', " + JS_HANDLER + ");\n"):
            with self.subTest(source=source):
                self.assertEqual([["delete"]], [[o.op for o in e.data_ops] for e in entrypoints({"src/x.ts": source}) if e.path == "/x/:id"])

    def test_routers_in_classes(self):
        for field, name in (("private app: Express = express();", "this.app"), ("public readonly router = express.Router();", "this.router"), ("private app;\n  constructor() { this.app = express(); }", "this.app"),
                            ("constructor(private app: express.Application) {}", "this.app")):
            with self.subTest(field=field):
                eps = entrypoints({"src/s.ts": f"import express from 'express';\nexport class S {{\n  {field}\n  setup() {{\n    {name}.use(requireAuth);\n    {name}.delete('/x/:id', {JS_HANDLER});\n  }}\n}}\n"})
                self.assertEqual([("/x/:id", "enforced")], [(e.path, e.authn) for e in eps])

    def test_a_router_from_another_module(self):
        app = "import express from 'express';\nexport const app = express();\n{}app.get('/health', (req, res) => res.send('ok'));\n"
        routes = f"import {{ app }} from './app';\napp.delete('/x/:id', {JS_HANDLER});\n"
        self.assertEqual({"GET /health": "none", "DELETE /x/:id": "none"}, authn_by_route({"src/app.ts": app.format(""), "src/routes.ts": routes}))
        self.assertEqual({"GET /health": "enforced", "DELETE /x/:id": "enforced"}, authn_by_route({"src/app.ts": app.format("app.use(requireAuth);\n"), "src/routes.ts": routes}))
        client = {"src/client.ts": "import axios from 'axios';\nexport const api = axios.create({});\n", "src/use.ts": "import { api } from './client';\napi.delete('/x/1', { a: 1 });\n"}
        self.assertEqual({}, authn_by_route(client))

    def test_functions_that_take_the_app(self):
        server = "const express = require('express');\nconst app = express();\nrequire('./routes')(app);\napp.get('/health', (req, res) => res.send('ok'));\n"
        for routes in (f"module.exports = function (app) {{\n  app.delete('/x/:id', {JS_HANDLER});\n}};\n", f"module.exports = (a) => {{\n  a.delete('/x/:id', {JS_HANDLER});\n}};\n"):
            with self.subTest(routes=routes):
                self.assertEqual({"DELETE /x/:id": "none", "GET /health": "none"}, authn_by_route({"server.js": server, "routes.js": routes}))
        two = ("const app = express();\nfunction open(app) {\n  app.get('/open', (req, res) => 1);\n}\nfunction closed(app) {\n  app.use(requireAuth);\n  app.get('/closed', (req, res) => 1);\n}\nopen(app);\nclosed(app);\napp.get('/after', (req, res) => 1);\n")
        self.assertEqual({"GET /open": "none", "GET /closed": "enforced", "GET /after": "enforced"}, authn_by_route({"a.js": two}))

    def test_route_forms(self):
        head = "import express from 'express';\nconst P = '/admin';\nconst app = express();\n"
        for call, want in ((f"app.delete<{{ Params: {{ id: string }} }}>('/x/:id', {JS_HANDLER});", {"DELETE /x/:id"}), (f"app.delete(`${{P}}/x/:id`, {JS_HANDLER});", {"DELETE /admin/x/:id"}),
                           (f"app.delete(P + '/x/:id', {JS_HANDLER});", {"DELETE /admin/x/:id"}), (f"app.delete(['/x/:id', '/y/:id'], {JS_HANDLER});", {"DELETE /x/:id", "DELETE /y/:id"}),
                           (f"app.delete(/^\\/admin\\/k/, {JS_HANDLER});", {"DELETE /(dynamic)"}), (f"app.delete(paths.user, {JS_HANDLER});", {"DELETE /(dynamic)"}),
                           (f"app.delete('/x/:id', {JS_HANDLER}).get('/y', h);", {"DELETE /x/:id", "GET /y"}), (f"app\n  .delete('/x/:id', {JS_HANDLER})\n  .delete('/y/:id', {JS_HANDLER});", {"DELETE /x/:id", "DELETE /y/:id"}),
                           (f"app.route('/x/:id').delete({JS_HANDLER}).get(requireAuth, h);", {"DELETE /x/:id", "GET /x/:id"}), (f"app.on(['PUT', 'DELETE'], '/x/:id', {JS_HANDLER});", {"PUT /x/:id", "DELETE /x/:id"}),
                           ("app.get('env');", set())):
            with self.subTest(call=call):
                got = entrypoints({"src/app.ts": head + call + "\n"})
                self.assertEqual(want, {e.id for e in got})
                if want:
                    self.assertTrue(any(o.op == "delete" for e in got for o in e.data_ops))

    def test_router_prefixes(self):
        for source, want, authn in (("import Router from '@koa/router';\nconst r = new Router({ prefix: '/admin' });\nr.delete('/x/:id', (ctx) => 1);\n", "/admin/x/:id", "unknown"),
                             ("import Router from '@koa/router';\nconst r = new Router();\nr.prefix('/v2');\nr.delete('/x/:id', (ctx) => 1);\n", "/v2/x/:id", "unknown"),
                             ("import Router from '@koa/router';\nconst r = new Router();\nr.delete('remove', '/x/:id', (ctx) => 1);\n", "/x/:id", "unknown"),
                             ("import { Hono } from 'hono';\nconst r = new Hono().basePath('/v1');\nr.delete('/x/:id', (ctx) => 1);\n", "/v1/x/:id", "none"),
                             ("import { Hono } from 'hono';\nconst app = new Hono();\nconst r = app.basePath('/v1');\nr.delete('/x/:id', (ctx) => 1);\n", "/v1/x/:id", "none")):
            with self.subTest(source=source):
                eps = entrypoints({"src/a.ts": source})
                self.assertEqual([(want, authn)], [(e.path, e.authn) for e in eps])
        mounted = ("const Koa = require('koa');\nconst Router = require('@koa/router');\nconst app = new Koa();\nconst r = new Router({ prefix: '/admin' });\nr.delete('/x/:id', (ctx) => 1);\n"
                   "app.use(r.routes()).use(r.allowedMethods());\napp.use(requireAuth);\n")
        self.assertEqual({"DELETE /admin/x/:id": "none"}, authn_by_route({"src/a.js": mounted}))

    def test_fastify_plugins_and_options(self):
        head = "import Fastify from 'fastify';\nconst app = Fastify();\n"
        for source, want in ((f"app.register(async (instance) => {{\n  instance.addHook('preHandler', requireAuth);\n  instance.delete('/x/:id', {JS_HANDLER});\n}});\n", {"DELETE /x/:id": "enforced"}),
                             (f"app.register(async (app) => {{\n  app.addHook('preHandler', requireAuth);\n  app.delete('/x/:id', {JS_HANDLER});\n}}, {{ prefix: '/v1' }});\napp.delete('/y/:id', {JS_HANDLER});\n",
                              {"DELETE /v1/x/:id": "enforced", "DELETE /y/:id": "none"}),
                             (f"app.register(admin, {{ prefix: '/a' }});\nasync function admin(fastify, opts) {{\n  fastify.delete('/x/:id', {JS_HANDLER});\n}}\n", {"DELETE /a/x/:id": "none"}),
                             (f"app.get('/x', {{ preHandler: (req, reply, done) => {{ done(); }} }}, {JS_HANDLER});\n", {"GET /x": "none"}),
                             (f"app.get('/x', {{ onRequest: async (req, reply) => {{ try {{ await req.jwtVerify(); }} catch (e) {{ reply.code(401).send(); }} }} }}, {JS_HANDLER});\n", {"GET /x": "enforced"}),
                             (f"app.get('/x', {{ schema: {{ a: 1 }}, onRequest: [app.authenticate] }}, {JS_HANDLER});\n", {"GET /x": "enforced"})):
            with self.subTest(source=source):
                self.assertEqual(want, authn_by_route({"src/app.ts": head + source}))

    def test_route_like_calls_that_are_not_extracted_are_counted(self):
        tmp = write_tree(temp_dir("psc-js-"), {"a.js": f"const s = makeServer();\ns.delete('/x/:id', {JS_HANDLER});\ns.get('/y', (ctx) => 1);\n",
                                               "client.js": "$.get('/x', function (data) {});\naxios.get('/y', { a: 1 });\nrequest.post('/z', cb);\nhttp.get('/m', ({ request }) => 1);\nm.get('/key', (v) => v);\n"})
        res = extract_js(FileSet.from_directory(tmp, Config()), Config())
        self.assertEqual([], res.entrypoints)
        self.assertEqual(1, len([n for n in res.notes if n.startswith("2 route-like calls") and "a.js:2" in n]), res.notes)


class MiddlewarePaths(unittest.TestCase):
    def authn(self, before, path="/admin/users/:id"):
        app = f"const express = require('express');\nconst app = express();\n{before}\napp.delete('{path}', {JS_HANDLER});\n"
        return next(e for e in entrypoints({"app.js": app}) if e.path == path).authn

    def test_use_with_paths(self):
        for before, admin, account in (("app.use(['/account', '/billing'], requireAuth);", "none", "enforced"), ("const P = '/account';\napp.use(P, requireAuth);", "none", "enforced"),
                                       ("app.use(/^\\/account/, requireAuth);", "none", "enforced"), ("app.use(/^\\/(account|billing)/, requireAuth);", "unknown", "unknown"),
                                       ("app.use(prefix, requireAuth);", "unknown", "unknown"), ("app.use(`${base}/v1`, requireAuth);", "unknown", "unknown"),
                                       ("app.use('/account/*', requireAuth);", "none", "enforced"), ("app.use(['/api/auth', '/api/login'], limiter);", "none", "none"),
                                       ("app.use([requireAuth, log]);", "enforced", "enforced"), ("app.use('/Account', requireAuth);", "none", "enforced"), ("app.use('/acc', requireAuth);", "none", "none")):
            with self.subTest(before=before):
                self.assertEqual((admin, account), (self.authn(before), self.authn(before, "/account/:id")))

    def test_parameters_in_a_prefix_match_any_segment(self):
        self.assertEqual("enforced", self.authn("app.use('/orgs/:id', requireAuth);", "/orgs/:orgId/members/:mid"))
        self.assertEqual("none", self.authn("app.use('/orgs/:id/admin', requireAuth);", "/orgs/:orgId/members/:mid"))

    def test_all_and_wildcard_routes_are_middleware(self):
        for before, want in (("app.all('/admin/*', requireAuth);", "enforced"), ("app.all('*', requireAuth);", "enforced"), ("app.get('*', requireAuth);", "none"),
                             ("app.all('/other/*', requireAuth);", "none"), ("app.all('/admin/*', requireAuth, (req, res, next) => next());", "enforced"),
                             ("app.all('/admin/*', (req, res, next) => { if (!req.user) return res.sendStatus(401); next(); });", "enforced"),
                             ("app.all('/admin/ping', (req, res) => res.json({}));", "none")):
            with self.subTest(before=before):
                self.assertEqual(want, self.authn(before))

    def test_conditional_use_is_unknown(self):
        for before, want in (("if (process.env.SECURE) { app.use(requireAuth); }", "unknown"), ("if (process.env.SECURE) app.use(requireAuth);", "unknown"),
                             ("process.env.SECURE && app.use(requireAuth);", "unknown"), ("if (a) { b(); } else { app.use(requireAuth); }", "unknown"),
                             ("function setup() { app.use(requireAuth); }\nsetup();", "enforced"), ("if (x) { y(); }\napp.use(requireAuth);", "enforced"),
                             ("function secure(a) { a.use(requireAuth); }", "none")):
            with self.subTest(before=before):
                self.assertEqual(want, self.authn(before))
        both = f"const app = express();\nif (main) {{\n  app.use(requireAuth);\n  app.delete('/x/:id', {JS_HANDLER});\n}}\n"
        self.assertEqual({"DELETE /x/:id": "enforced"}, authn_by_route({"a.js": both}))


class NestScopes(unittest.TestCase):
    CONTROLLER = "@Controller('users')\nexport class UsersController {\n  @Delete(':id')\n  remove(@Param('id') id: string) {\n    return this.prisma.user.delete({ where: { id } });\n  }\n}\n"

    def test_global_guards_stay_in_their_application(self):
        guard = "@Module({ providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }] })\nexport class AppModule {}\n"
        for marker in ("package.json", "tsconfig.app.json", "src/main.ts"):
            with self.subTest(marker=marker):
                eps = entrypoints({"apps/a/src/app.module.ts": guard, "apps/a/src/u.controller.ts": self.CONTROLLER, "apps/b/src/u.controller.ts": self.CONTROLLER,
                                   f"apps/a/{marker}": "{}", f"apps/b/{marker}": "{}", "package.json": "{}"})
                self.assertEqual({"apps/a/src/u.controller.ts": "enforced", "apps/b/src/u.controller.ts": "none"}, {e.file: e.authn for e in eps})
        shared = entrypoints({"libs/auth/src/auth.module.ts": guard, "apps/a/src/u.controller.ts": self.CONTROLLER, "apps/a/package.json": "{}", "package.json": "{}"})
        self.assertEqual(["unknown"], [e.authn for e in shared], "a guard in a shared library may or may not be imported")

    def test_decorators_after_the_route_may_have_nested_calls(self):
        for decorator, want in (("@UseGuards(AuthGuard('jwt'))", "enforced"), ("@ApiResponse({ schema: f(g(1)) })\n  @UseGuards(AuthGuard('jwt'), new RolesGuard(h()))", "enforced"), ("@Header('x', y(z()))", "none")):
            with self.subTest(decorator=decorator):
                eps = entrypoints({"src/u.controller.ts": f"@Controller('u')\nexport class U {{\n  @Delete(':id')\n  {decorator}\n  remove(@Param('id') id: string) {{\n"
                                                          "    return this.prisma.user.delete({ where: { id } });\n  }\n}\n"})
                self.assertEqual([("DELETE /u/:id", want, ["delete"])], [(e.id, e.authn, [o.op for o in e.data_ops]) for e in eps])

    def test_a_handler_that_cannot_be_read_is_counted(self):
        tmp = write_tree(temp_dir("psc-js-"), {"src/u.controller.ts": "@Controller('u')\nexport class U {\n  @Get()\n  list = this.make('list');\n}\n"})
        res = extract_js(FileSet.from_directory(tmp, Config()), Config())
        self.assertEqual(([], 1), (res.entrypoints, res.unread_routes))
        self.assertEqual(["1 NestJS handlers could not be read (first: src/u.controller.ts:3)."], res.notes)

    def test_a_handler_that_is_an_arrow_property(self):
        eps = entrypoints({"src/u.controller.ts": "@Controller('u')\n@UseGuards(JwtAuthGuard)\nexport class U {\n  @Delete(':id')\n  remove = async (@Param('id') id: string): Promise<void> => {\n"
                                                  "    await this.prisma.user.delete({ where: { id } });\n  };\n}\n"})
        self.assertEqual([("DELETE /u/:id", "enforced", ["delete"])], [(e.id, e.authn, [o.op for o in e.data_ops]) for e in eps])

    def test_provider_forms(self):
        for provider, want in (("useFactory: (r) => new JwtAuthGuard(r), inject: [Reflector]", "enforced"), ("useFactory: (r) => { return new JwtAuthGuard(r); }", "enforced"),
                               ("useValue: new JwtAuthGuard()", "enforced"), ("useExisting: JwtAuthGuard", "enforced"), ("useClass: ThrottlerGuard", "none"), ("useFactory: makeGuard", "unknown")):
            with self.subTest(provider=provider):
                eps = entrypoints({"src/app.module.ts": f"@Module({{ providers: [{{ provide: APP_GUARD, {provider} }}] }})\nexport class AppModule {{}}\n", "src/u.controller.ts": self.CONTROLLER})
                self.assertEqual([want], [e.authn for e in eps])


class NestDecorators(unittest.TestCase):
    """Whatever stands between a route decorator and its method, the method is found."""

    def endpoints(self, between, method="remove(@Param('id') id: string) {"):
        tmp = write_tree(temp_dir("psc-js-"), {"src/u.controller.ts": (
            f"@Controller('u')\nexport class U {{\n  constructor(private readonly prisma: PrismaService) {{}}\n\n  @Get(':id')\n  {between}\n  {method}\n"
            "    return this.prisma.user.delete({ where: { id } });\n  }\n\n  @Post()\n  add(@Body() dto: Dto) {\n    return this.prisma.user.create({ data: dto });\n  }\n}\n")})
        res = extract_js(FileSet.from_directory(tmp, Config()), Config())
        return {e.id: (e.authn, [o.op for o in e.data_ops]) for e in res.entrypoints}, res.unread_routes

    def test_decorators_with_nested_calls(self):
        for between, authn in (
                ("@UseGuards(AuthGuard('jwt'))", "enforced"), ('@UseGuards(AuthGuard("jwt"), RolesGuard)', "enforced"), ("@Throttle({ default: { limit: 3, ttl: 60000 } })", "none"),
                ("@ApiResponse({ status: 200, schema: { allOf: [{ $ref: getSchemaPath(User) }] } })", "none"), ("@UseInterceptors(FileInterceptor('file', { limits: { fileSize: 1e6 } }))", "none"),
                ("@Roles(Role.Admin)", "enforced"), ("@UseGuards(\n    AuthGuard('jwt'),\n    new RolesGuard(reflector()),\n  )", "enforced"),
                ("// who may (call this)?\n  @UseGuards(AuthGuard('jwt'))\n  /* a ) stray\n     bracket ( */\n  @HttpCode(204)", "enforced"), ("@ApiTags('a') @UseGuards(AuthGuard('jwt')) @Header('x', y(z()))", "enforced"),
                ("@SetMetadata('k', ((x) => x)(1))\n  @ApiBearerAuth()\n  @UseGuards(AuthGuard(['jwt', 'basic']))", "enforced"), ("", "none")):
            with self.subTest(between=between):
                got, unread = self.endpoints(between)
                self.assertEqual(({"GET /u/:id": (authn, ["delete"]), "POST /u": ("none", ["create"])}, 0), (got, unread))

    def test_method_signatures(self):
        for method in ("async remove(@Param('id') id: string): Promise<{ ok: boolean }> {", "public async remove<T extends Dto>(@Param('id') id: string): Promise<T> {",
                       "override async remove(@Param('id', new ParseIntPipe({ optional: f(1) })) id: string) {", "protected readonly remove = async (@Param('id') id: string) => {",
                       "async *remove(@Param('id') id: string) {", "'remove'(@Param('id') id: string) {", "remove = (@Param('id') id: string): Promise<void> => {"):
            with self.subTest(method=method):
                got, unread = self.endpoints("@UseGuards(AuthGuard('jwt'))", method)
                self.assertEqual(({"GET /u/:id": ("enforced", ["delete"]), "POST /u": ("none", ["create"])}, 0), (got, unread))

    def test_what_cannot_be_read_is_counted(self):
        for method in ("[name](@Param('id') id: string) {", "get remove() {"):
            with self.subTest(method=method):
                got, unread = self.endpoints("@UseGuards(AuthGuard('jwt'))", method)
                self.assertEqual(({"POST /u": ("none", ["create"])}, 1), (got, unread))
        got, unread = self.endpoints("@UseGuards(AuthGuard('jwt'))", "remove = this.make((id) => {")
        self.assertEqual(({}, 2), (got, unread), "a controller whose brackets do not match counts with all of its routes")

    def test_server_sent_events_are_an_endpoint(self):
        eps = entrypoints({"src/u.controller.ts": "@Controller('u')\nexport class U {\n  @Sse('events')\n  @UseGuards(AuthGuard('jwt'))\n  events() { return this.stream; }\n}\n"})
        self.assertEqual({"GET /u/events": "enforced"}, {e.id: e.authn for e in eps})

    def test_routes_behind_another_decorator_are_counted(self):
        composed = {"function": "export function AuthGet(path: string) {\n  return applyDecorators(Get(path), UseGuards(JwtAuthGuard));\n}\n",
                    "arrow": "export const AuthGet = (path: string) => applyDecorators(UseGuards(JwtAuthGuard), Get(path));\n",
                    "block arrow": "export const AuthGet = (path: string) => {\n  return applyDecorators(RequestMapping({ path, method: RequestMethod.GET }));\n};\n"}
        controller = "@Controller('u')\nexport class U {\n  @AuthGet('a')\n  a() { return this.b(1); }\n\n  @Post()\n  add() { return 1; }\n\n  b(@AuthGet('c') c) { return c; }\n\n  d() { return class { @AuthGet('e') e() { return 1; } }; }\n}\n"
        for label, source in composed.items():
            with self.subTest(label):
                tmp = write_tree(temp_dir("psc-js-"), {"src/auth.ts": source, "src/u.controller.ts": "import { AuthGet } from './auth';\n" + controller})
                res = extract_js(FileSet.from_directory(tmp, Config()), Config())
                self.assertEqual((["POST /u"], 1), ([e.id for e in res.entrypoints], res.unread_routes))
                self.assertTrue(any("src/u.controller.ts:4" in n for n in res.notes), res.notes)
        for decorator, source in (("@RequestMapping({ path: 'a', method: RequestMethod.GET })", ""), ("@AuthGet('a')", "export const AuthGet = () => applyDecorators(UseGuards(JwtAuthGuard));\n")):
            with self.subTest(decorator):
                tmp = write_tree(temp_dir("psc-js-"), {"src/auth.ts": source, "src/u.controller.ts": f"@Controller('u')\nexport class U {{\n  {decorator}\n  a() {{ return 1; }}\n}}\n"})
                res = extract_js(FileSet.from_directory(tmp, Config()), Config())
                self.assertEqual(([], 0 if source else 1), ([e.id for e in res.entrypoints], res.unread_routes))

    def test_several_paths_and_an_anonymous_class(self):
        eps = entrypoints({"src/u.controller.ts": "@Controller(['u', 'users'])\n@UseGuards(AuthGuard('jwt'))\nexport default class {\n  @Get(['a', 'b'])\n  list() { return 1; }\n}\n"})
        self.assertEqual({f"GET /{c}/{m}": "enforced" for c in ("u", "users") for m in ("a", "b")}, {e.id: e.authn for e in eps})


class TrpcProcedures(unittest.TestCase):
    """A procedure counts for the middleware it is built with, wherever that is defined and whatever it is called."""

    INIT = "import { initTRPC, TRPCError } from '@trpc/server';\nconst t = initTRPC.context<Context>().create();\n"
    REJECTS = "const isAuthed = t.middleware(({ ctx, next }) => {\n  if (!ctx.session?.user) throw new TRPCError({ code: 'UNAUTHORIZED' });\n  return next({ ctx: { user: ctx.session.user } });\n});\n"
    PASSES = "const isAuthed = t.middleware(({ ctx, next }) => {\n  console.log(ctx.session);\n  return next();\n});\n"
    MUTATION = ".input(z.object({ id: z.string() })).mutation(async ({ input }) => db.user.delete({ where: { id: input.id } }))"

    def extract(self, files):
        tmp = write_tree(temp_dir("psc-js-"), files)
        res = extract_js(FileSet.from_directory(tmp, Config()), Config())
        return {e.path: e for e in res.entrypoints}, res

    def authn(self, setup, base, files=None):
        eps, res = self.extract({"src/router.ts": f"{self.INIT}{setup}export const appRouter = t.router({{\n  remove: {base}{self.MUTATION},\n}});\n", **(files or {})})
        self.assertEqual((["app.remove"], 0), (list(eps), res.unread_routes))
        self.assertEqual(["delete"], [o.op for o in eps["app.remove"].data_ops])
        return eps["app.remove"].authn

    def test_bases(self):
        for setup, base, want in (
                ("", "t.procedure", "none"), ("const publicProcedure = t.procedure;\n", "publicProcedure", "none"), (self.REJECTS, "t.procedure.use(isAuthed)", "enforced"),
                (self.PASSES, "t.procedure.use(isAuthed)", "none"), (self.REJECTS + "const authed = t.procedure.use(isAuthed);\n", "authed", "enforced"),
                (self.PASSES + "const authed = t.procedure.use(isAuthed);\n", "authed", "none"), (self.REJECTS + "export const protectedProcedure = t.procedure.use(timing).use(isAuthed);\n", "protectedProcedure", "enforced"),
                (self.PASSES + "export const protectedProcedure = t.procedure.use(isAuthed);\n", "protectedProcedure", "none"),
                (self.REJECTS + "const authed = t.procedure.use(isAuthed);\nconst org = authed.input(z.object({ org: z.string() })).use(({ next }) => next());\n", "org", "enforced"),
                ("const authed = t.procedure.use(async ({ ctx, next }) => {\n  if (!ctx.user) throw new TRPCError({ code: 'UNAUTHORIZED' });\n  return next();\n});\n", "authed", "enforced"),
                ("const isAuthed = t.middleware(async (opts) => {\n  const { ctx } = opts;\n  if (!ctx.user?.id) {\n    throw new TRPCError({ code: 'UNAUTHORIZED' });\n  }\n  return opts.next();\n});\nconst authed = t.procedure.use(isAuthed);\n", "authed", "enforced"),
                ("", "t.procedure.use(t.middleware(({ ctx, next }) => {\n  if (!ctx.user) throw new TRPCError({ code: 'UNAUTHORIZED' });\n  return next();\n}))", "enforced"),
                ("", "t.procedure.use(t.middleware(({ next }) => next()))", "none"),
                (self.REJECTS + "const plugin = t.procedure.use(isAuthed);\n", "t.procedure.concat(plugin)", "enforced"), (self.PASSES + "const plugin = t.procedure.use(isAuthed);\n", "t.procedure.unstable_concat(plugin)", "none"),
                ("const { procedure } = t;\n", "procedure", "none"), ("const base = t.procedure;\n", "base.use(requireUser)", "enforced"), ("", "protectedProcedure", "enforced"), ("", "publicProcedure", "none")):
            with self.subTest(setup=setup, base=base):
                self.assertEqual(want, self.authn(setup, base))

    def test_roles(self):
        admin = self.REJECTS + ("const admin = t.procedure.use(isAuthed).use(({ ctx, next }) => {\n  if (ctx.user.role !== 'admin') throw new TRPCError({ code: 'FORBIDDEN' });\n  return next();\n});\n")
        eps, _ = self.extract({"src/router.ts": f"{self.INIT}{admin}export const appRouter = t.router({{ remove: admin{self.MUTATION} }});\n"})
        self.assertEqual(("enforced", "role"), (eps["app.remove"].authn, eps["app.remove"].authz))
        eps, _ = self.extract({"src/router.ts": f"import {{ adminProcedure, t }} from '@acme/trpc';\nexport const appRouter = t.router({{ remove: adminProcedure{self.MUTATION} }});\n"})
        self.assertEqual(("enforced", "role"), (eps["app.remove"].authn, eps["app.remove"].authz))

    def test_evidence_names_a_base_that_checks_nothing(self):
        eps, _ = self.extract({"src/router.ts": f"{self.INIT}const open = t.procedure;\nexport const appRouter = t.router({{ a: open{self.MUTATION}, b: t.procedure{self.MUTATION} }});\n"})
        self.assertIn("open (no authentication middleware)", eps["app.a"].authn_evidence)
        self.assertEqual([], [e for e in eps["app.b"].authn_evidence if "no authentication middleware" in e])

    def test_procedures_from_another_file(self):
        for export in ("export const authed = t.procedure.use(isAuthed);\n", "const authed = t.procedure.use(isAuthed);\nexport { authed };\n"):
            for middleware, want in ((self.REJECTS, "enforced"), (self.PASSES, "none")):
                with self.subTest(export=export, want=want):
                    eps, res = self.extract({"src/trpc.ts": self.INIT + middleware + export + "export const router = t.router;\n", "src/routers/user.ts": (
                        f"import {{ authed, router }} from '../trpc';\nexport const userRouter = router({{\n  remove: authed{self.MUTATION},\n}});\n")})
                    self.assertEqual(({"user.remove": want}, 0), ({k: e.authn for k, e in eps.items()}, res.unread_routes))

    def test_procedures_in_constants_and_nested_routers(self):
        eps, res = self.extract({"src/remove.ts": f"{self.INIT}{self.REJECTS}const authed = t.procedure.use(isAuthed);\nexport const removeUser = authed{self.MUTATION};\n",
                                 "src/router.ts": f"{self.INIT}import {{ removeUser }} from './remove';\nexport const appRouter = t.router({{\n  removeUser,\n  users: t.router({{\n    drop: t.procedure{self.MUTATION},\n  }}),\n}});\n"})
        self.assertEqual(({"remove.removeUser": "enforced", "app.drop": "none"}, 0), ({k: e.authn for k, e in eps.items()}, res.unread_routes))

    def router(self, entries, setup="", files=None):
        eps, res = self.extract({"src/router.ts": f"{self.INIT}{setup}export const appRouter = t.router({{\n{entries}\n}});\n", **(files or {})})
        return {k: e.authn for k, e in eps.items()}, res

    def test_a_handler_outside_the_scan_is_still_an_endpoint(self):
        for base, setup, want in (("t.procedure", "", "none"), ("authed", self.REJECTS + "const authed = t.procedure.use(isAuthed);\n", "enforced"),
                                  ("protectedProcedure", "", "enforced"), ("t.procedure.use(isAuthed)", self.REJECTS, "enforced")):
            with self.subTest(base=base):
                eps, res = self.router(f"  list: {base}.query(listUsers),\n  save: {base}.input(schema).mutation(handlers.save),", "import { listUsers, handlers } from '@acme/db';\n" + setup)
                self.assertEqual(({"app.list": want, "app.save": want}, 0), (eps, res.unread_routes))

    def test_keys_and_nested_objects(self):
        eps, res = self.router("  'a-b': t.procedure.query(() => 1),\n  users: {\n    list: t.procedure.query(() => 1),\n    all: weird().query(() => 1),\n  },\n  [k]: t.procedure.query(() => 1),")
        self.assertEqual(({"app.a-b": "none", "app.list": "none"}, 2), (eps, res.unread_routes))

    def test_entries_that_lead_out_of_the_scan_are_counted(self):
        for entries, setup, unread in (
                ("  users: userRouter,", "import { userRouter } from '@acme/api';\n", 1), ("  userRouter,", "import { userRouter } from '@acme/api';\n", 1),
                ("  list: makeList(db),", "import { makeList } from '@acme/api';\n", 1), ("  ...shared,", "import { shared } from '@acme/api';\n", 1),
                ("  users: t.router({\n    all: weird().query(() => 1),\n  }),", "", 1), ("  users: nowhere,", "", 1), ("  drop: makeBase('admin').mutation(() => 1),", "const makeBase = (role) => t.procedure.use(requireRole(role));\n", 1),
                ("  drop: makeBase('admin').mutation(() => 1),", "function makeBase(role) { return t.procedure.use(requireRole(role)); }\n", 1),
                ("  users: usersRouter,", "import { routes } from '@acme/api';\nconst usersRouter = t.router(routes);\n", 1),
                ("  users: lazy(() => import('@acme/api')),", "import { lazy } from '@trpc/server';\n", 1)):
            with self.subTest(entries=entries):
                eps, res = self.router(entries + "\n  ok: t.procedure.query(() => 1),", setup)
                self.assertEqual(({"app.ok": "none"}, unread), (eps, res.unread_routes), res.notes)

    def test_entries_that_are_read_elsewhere_are_not_counted(self):
        users = {"src/users.ts": f"{self.INIT}export const userRouter = t.router({{ x: t.procedure.query(() => 1) }});\nexport const make = () => t.router({{ y: t.procedure.query(() => 1) }});\nexport const procs = {{ z: t.procedure.query(() => 1) }};\n"}
        for entries, setup, found in (
                ("  users: userRouter,", "import { userRouter } from './users';\n", "user.x"), ("  userRouter,", "import { userRouter } from './users';\n", "user.x"),
                ("  users: make(),", "import { make } from './users';\n", "users.y"), ("  ...procs,", "import { procs } from './users';\n", "users.z"),
                ("  users: all.userRouter,", "import * as all from './users';\n", "user.x"), ("  users: lazy(() => import('./users')),", "import { lazy } from '@trpc/server';\n", "user.x"),
                ("  users: usersRouter,", "const routes = { r: t.procedure.query(() => 1) };\nconst usersRouter = t.router(routes);\n", "router.r"),
                ("  users: all,", "const ownRouter = t.router({ s: t.procedure.query(() => 1) });\nconst all = t.mergeRouters(ownRouter);\n", "own.s"),
                ("  local,", "const local = t.router({ q: t.procedure.query(() => 1) });\n", "local.q"), ("  ...own,", "const own = { q: t.procedure.query(() => 1) };\n", "router.q")):
            with self.subTest(entries=entries):
                eps, res = self.router(entries, setup, users)
                self.assertIn(found, eps)
                self.assertEqual(0, res.unread_routes, res.notes)

    def test_the_chained_routers_of_version_9_are_counted(self):
        eps, res = self.extract({"src/r.ts": "import * as trpc from '@trpc/server';\nexport const r = trpc.router()\n  .query('a', { resolve() { return 1; } })\n  .mutation('b', { input: z.string(), resolve: async () => 1 })\n  .merge('c.', other);\n"})
        self.assertEqual(({}, 2), (eps, res.unread_routes))

    def test_calls_that_only_look_like_procedures(self):
        for code in ("const x = api.user.get.query({ id: 1 });\n", "import { saveProcedure } from '@acme/client';\nconst x = { a: saveProcedure.query({ id: 1 }), b: saveProcedure.mutation('x'), c: saveProcedure.query(null) };\n",
                     "const q = { rows: db.client.query('select 1'), m: gql.mutation({ a: 1 }) };\n",
                     "import { createRouter, createWebHistory } from 'vue-router';\nconst server = createRouter({ history: createWebHistory(), routes });\n", "export const x = y ? { a: pool.query(sql) } : null;\n"):
            with self.subTest(code=code):
                eps, res = self.extract({"src/c.ts": "import { api } from './trpc';\n" + code})
                self.assertEqual(({}, 0), (eps, res.unread_routes))

    def test_merged_routers(self):
        for args, unread in (("userRouter, t.router({ a: t.procedure.query(() => 1) })", 1), ("ownRouter", 0)):
            with self.subTest(args=args):
                eps, res = self.extract({"src/r.ts": f"{self.INIT}import {{ userRouter }} from '@acme/api';\nconst ownRouter = t.router({{ b: t.procedure.query(() => 1) }});\nexport const r = t.mergeRouters({args});\n"})
                self.assertIn("own.b", eps)
                self.assertEqual(unread, res.unread_routes, res.notes)

    def test_a_destructured_procedure(self):
        for setup, base in (("const { procedure } = t;\n", "procedure"), ("const { router, procedure: open } = t;\n", "open"), ("export const { procedure: base = 1, router } = initTRPC.create();\n", "base")):
            with self.subTest(setup=setup):
                self.assertEqual("none", self.authn(setup, base))

    def test_what_cannot_be_read_is_counted(self):
        eps, res = self.extract({"src/router.ts": f"{self.INIT}export const appRouter = t.router({{\n  remove: makeBase(){self.MUTATION},\n  list: factories['list'].query(() => db.user.findMany()),\n  ok: t.procedure.query(() => 1),\n}});\n"})
        self.assertEqual((["app.ok"], 2), (list(eps), res.unread_routes))
        self.assertEqual(1, len([n for n in res.notes if n.startswith("2 tRPC procedures or routers could not be read") and "src/router.ts:4" in n]), res.notes)
        client = {"src/client.ts": "import { api } from './api';\nexport function useUser() {\n  return { user: api.user.get.useQuery({ id: 1 }), save: api.user.save.useMutation(), raw: client.query('x') };\n}\n"}
        self.assertEqual(({}, 0), (self.extract(client)[0], self.extract(client)[1].unread_routes))


class GuardResults(unittest.TestCase):
    """An early return on what a helper returned is a check when the helper refuses, wherever it is defined."""

    LIB = textwrap.dedent("""\
        import { NextResponse } from 'next/server';
        async function base(min: string, slug: string) {
          const session = await getSession();
          if (!session) {
            return {
              ok: false as const,
              response: NextResponse.json({ error: 'x' }, { status: 401 }),
            };
          }
          return { ok: true as const, session };
        }
        export function needLevel(min: string, slug: string) { return base(min, slug); }
        export function needTop(slug: string) { return needLevel('top', slug); }
        export const needArrow = (slug: string) => needLevel('top', slug);
        export async function needNested(slug: string) {
          const r = await needLevel('top', slug);
          if (!r.ok) return r;
          return { ok: true, extra: 1 };
        }
        export function refusal(request: Request, route: string, token: string) {
          const header = request.headers.get('x-key');
          if (header !== token) { return new Response('no', { status: 401 }); }
          return null;
        }
        export async function access(id: string) {
          const s = await getSession();
          if (!s) return { error: NextResponse.json({}, { status: 401 }) };
          return { user: s.user };
        }
        export async function either(id: string) {
          const s = await getSession();
          if (!s) return { response: NextResponse.json({}, { status: 401 }) };
          return { session: s };
        }
        export async function orResponse(id: string) {
          const s = await getSession();
          if (!s) return new Response(null, { status: 401 });
          return s;
        }
        export async function must(slug: string) {
          const s = await getSession();
          if (!s) throw new HttpError(401);
          return s;
        }
        export const mustDeep = (slug: string) => must(slug);
        export function never(a: string, b: string) { console.log(a, b); return { ok: true, response: null, error: null }; }
        export function neverDeep(a: string) { return never(a, 'x'); }
        export function looseParse(a: string) { if (!a) return { ok: false, response: Response.json({}, { status: 400 }) }; return { ok: true }; }
        """)
    GUARDS = (
        ("needTop", "const auth = await needTop('a');", "if (!auth.ok) { return auth.response; }"),
        ("needArrow", "const auth = await needArrow('a');", "if (!auth.ok) return auth.response;"),
        ("needNested", "const auth = await needNested('a');", "if (auth.ok === false) {\n    log('no');\n    return auth.response;\n  }"),
        ("refusal", "const refused = refusal(request, 'r', TOKEN);", "if (refused) { return refused; }"),
        ("access", "const a = await access('x');", "if (a.error) { return a.error; }"),
        ("either", "const r = await either('x');", "if ('response' in r) return r.response;"),
        ("orResponse", "const r = await orResponse('x');", "if (r instanceof Response) return r;"),
        ("orResponse", "const r = await orResponse('x');", "if (r instanceof NextResponse) {\n    return r;\n  }"),
        ("access", "const { error, user } = await access('x');", "if (error) return error;"),
        ("access", "const { error: failed, user } = await access('x');", "if (failed) return failed;"),
    )

    def authn(self, files):
        eps = entrypoints(files)
        self.assertEqual(1, len(eps), eps)
        return eps[0].authn

    def handler(self, imports, before, guard, tail=""):
        return (f"{imports}\nexport async function POST(request, {{ params }}) {{\n  {before}\n  {guard}\n"
                f"  await db.thing.delete({{ where: {{ id: params.id }} }});\n  {tail}\n  return Response.json({{ ok: 1 }});\n}}\n")

    def variants(self, name, before, guard, tail=""):
        path, spec = "app/api/x/[id]/route.ts", "../../../../lib/guards"
        line = f"import {{ {name} }} from '%s';"
        local = {path: self.handler(line % spec, before, guard, tail), "lib/guards.ts": self.LIB}
        yield "the guard", "enforced", local
        yield "without the early return", "none", {path: self.handler(line % spec, before, "", tail), "lib/guards.ts": self.LIB}
        yield "a helper that never refuses", "none", {path: self.handler(line.replace(name, "neverDeep") % spec, before.replace(f"{name}(", "neverDeep("), guard, tail), "lib/guards.ts": self.LIB}
        yield "a helper outside the scan", "unknown", {path: self.handler(line % "@corp/guards", before, guard, tail)}
        yield "a helper outside the scan, without the early return", "none", {path: self.handler(line % "@corp/guards", before, "", tail)}
        yield "through a barrel", "enforced", {path: self.handler(line % "../../../../lib", before, guard, tail), "lib/guards.ts": self.LIB, "lib/index.ts": "export * from './guards';\n"}

    def test_result_objects(self):
        for name, before, guard in self.GUARDS:
            for label, want, files in self.variants(name, before, guard):
                with self.subTest(guard=guard, variant=label):
                    self.assertEqual(want, self.authn(files))

    def test_inside_a_try_block(self):
        for label, want, files in self.variants("needTop", "try {\n  const v = await needTop('h');", "if (!v.ok) return v.response;", "} catch (e) { return new Response(null, { status: 500 }); }"):
            with self.subTest(label):
                self.assertEqual(want, self.authn(files))

    def test_a_helper_that_throws(self):
        for name in ("must", "mustDeep"):
            for before in (f"await {name}('a');", f"const s = await {name}('a');"):
                with self.subTest(before=before):
                    files = {"app/api/x/route.ts": self.handler(f"import {{ {name} }} from '../../../lib/guards';", before, ""), "lib/guards.ts": self.LIB}
                    self.assertEqual("enforced", self.authn(files))
                    files["lib/guards.ts"] = self.LIB.replace("throw new HttpError(401)", "console.log('no session')")
                    self.assertEqual("none", self.authn(files))

    def test_what_a_helper_does_without_refusing_is_not_credited(self):
        head = "import { f } from '../../../lib/g';"
        session = "const s = await getSession();\n  "
        for label, helper, before, guard, want in (
                ("a result that is ignored", session + "if (!s) return false;\n  return true;", "const ok = await f('a');", "", "none"),
                ("a result that is only logged", session + "if (!s) return false;\n  return true;", "const ok = await f('a');\n  console.log(ok);", "", "none"),
                ("a call without its result", session + "if (!s) return null;\n  return s;", "await f('a');", "", "none"),
                ("a result that is checked", session + "if (!s) return false;\n  return true;", "const ok = await f('a');", "if (!ok) return new Response(null, { status: 401 });", "enforced"),
                ("a call in the condition", session + "if (!s) return false;\n  return true;", "", "if (!(await f('a'))) return new Response(null, { status: 401 });", "enforced"),
                ("a call in the condition, unchecked", "return true;", "", "if (!(await f('a'))) return new Response(null, { status: 401 });", "none"),
                ("defaults for anonymous callers", session + "if (!s) return defaults;\n  return load(s);", "const p = await f('a');", "if (!p) return Response.json({}, { status: 404 });", "none"),
                ("an empty list for anonymous callers", session + "if (!s) return { items: [] };\n  return load(s);", "const p = await f('a');", "if (!p.items) return Response.json([]);", "none"),
                ("another service's 401", "const r = await fetch(URL);\n  if (r.status === 401) throw new Error('Unauthorized');\n  return r.json();", "const d = await f('a');", "", "none"),
                ("another service's 401 as a value", "const r = await fetch(URL);\n  if (!r.ok) return { error: 'unauthorized' };\n  return r.json();", "const d = await f('a');", "if (d.error) return d.error;", "unknown"),
                ("a 403 for something else", "if (!allowed(origin)) return { response: new Response(null, { status: 403 }) };\n  return {};", "const c = await f(origin);", "if (c.response) return c.response;", "unknown"),
                ("a rate limit", "if (count > 10) return { response: new Response(null, { status: 429 }) };\n  return {};", "const c = await f('a');", "if (c.response) return c.response;", "none"),
                ("a 401 in a comment", "// 401\n  return { ok: true };", "const c = await f('a');", "if (!c.ok) return c.response;", "none")):
            with self.subTest(label):
                files = {"app/api/x/route.ts": self.handler(head, before, guard), "lib/g.ts": f"export async function f(origin) {{\n  {helper}\n}}\n"}
                self.assertEqual(want, self.authn(files))

    def test_branches_that_let_the_refused_request_through(self):
        spec = "import { needTop } from '../../../lib/guards';"
        for before, guard, want in (("const auth = await needTop('a');", "if (auth.ok) { return Response.json({ cached: true }); }", "none"),
                                    ("if (!auth.ok) return auth.response;", "const auth = await needTop('a');", "none"),
                                    ("const auth = await needTop('a');", "if (!auth.ok) { console.log('refused'); }", "none"),
                                    ("const auth = await needTop('a');", "if (!auth.ok) throw new Error('x');", "enforced")):
            with self.subTest(before=before, guard=guard):
                self.assertEqual(want, self.authn({"app/api/x/route.ts": self.handler(spec, before, guard), "lib/guards.ts": self.LIB}))

    def test_a_chain_that_is_too_long_to_follow(self):
        chain = self.LIB + "".join(f"export function d{i}(a: string) {{ return {f'd{i - 1}' if i else 'needTop'}(a); }}\n" for i in range(8))
        for guard, want in (("if (!r.ok) return r.response;", "unknown"), ("", "none")):
            with self.subTest(guard=guard):
                files = {"app/api/x/route.ts": self.handler("import { d7 } from '../../../lib/guards';", "const r = await d7('a');", guard), "lib/guards.ts": chain}
                self.assertEqual(want, self.authn(files))

    def test_input_validation_is_not_a_guard(self):
        for before, guard in (("const p = schema.safeParse(body);", "if (!p.success) return p.error;"), ("const p = await looseParse('x');", "if (!p.ok) return p.response;"),
                              ("const row = await prisma.thing.findFirst({});", "if (!row) return row;"), ("const { error } = schema.validate(body);", "if (error) return error;"),
                              ("const item = await loadItem('x');", "if (!item) return Response.json({}, { status: 404 });")):
            with self.subTest(before=before):
                files = {"app/api/x/route.ts": self.handler("import { looseParse } from '../../../lib/guards';\nimport { schema } from '@corp/schema';\nimport { loadItem } from '@corp/items';\nimport { prisma } from '@corp/db';", before, guard), "lib/guards.ts": self.LIB}
                self.assertEqual("none", self.authn(files))

    def test_a_refusal_of_an_unread_helper_that_the_handler_words_itself(self):
        for outcome, want in (("return Response.json({}, { status: 401 });", "unknown"), ("return new Response('Forbidden', { status: 403 });", "unknown"), ("return Response.json({}, { status: 404 });", "none")):
            with self.subTest(outcome=outcome):
                files = {"app/api/x/route.ts": self.handler("import { check } from '@corp/check';", "const ok = await check(request);", f"if (!ok) {outcome}")}
                self.assertEqual(want, self.authn(files))


class ThinHandlers(unittest.TestCase):
    """A handler that returns what another function returns is judged by that function."""

    GUARD = "const s = await getSession();\n  if (!s) return new Response(null, { status: 401 });"

    def authn(self, guard, depth, call, export="export async function POST(request, { params }) {\n  return %s;\n}\n"):
        lib = f"export async function h0(request, params, deps) {{\n  {guard}\n  await db.thing.delete({{ where: {{ id: params.id }} }});\n  return Response.json({{}});\n}}\n"
        lib += "".join(f"export async function h{i}(request, params, deps) {{ return await h{i - 1}(request, params, deps); }}\n" for i in range(1, depth + 1))
        eps = entrypoints({"lib/h.ts": lib, "app/api/x/[id]/route.ts": f"import {{ h{depth} as handleX }} from '../../../../lib/h';\n" + export % call})
        self.assertEqual(1, len(eps))
        self.assertEqual(["delete"], [o.op for o in eps[0].data_ops])
        return eps[0].authn

    def test_calls_and_levels(self):
        for depth in (0, 1, 2, 3):
            for call in ("handleX(request, await params, deps)", "await handleX(request, await params, { db, log: (m) => console.log(m) })"):
                with self.subTest(depth=depth, call=call):
                    self.assertEqual("enforced", self.authn(self.GUARD, depth, call))
                    self.assertEqual("none", self.authn("", depth, call))
        arrow = "export const POST = async (request, { params }) => %s;\n"
        self.assertEqual(("enforced", "none"), (self.authn(self.GUARD, 1, "handleX(request, await params, deps)", arrow), self.authn("", 1, "handleX(request, await params, deps)", arrow)))

    def test_a_refusal_that_is_not_returned_is_not_credited(self):
        files = {"lib/h.ts": f"export async function h(request) {{\n  {self.GUARD}\n  return null;\n}}\n",
                 "app/api/x/route.ts": "import { h } from '../../../lib/h';\nexport async function POST(request) {\n  await h(request);\n  await db.thing.delete({ where: { id: 1 } });\n  return Response.json({});\n}\n"}
        self.assertEqual(["none"], [e.authn for e in entrypoints(files)])

    def test_a_check_outside_the_scan_in_the_function_that_is_returned(self):
        for guard, want in (("if (a.error) return a.error;", "unknown"), ("", "none")):
            with self.subTest(guard=guard):
                files = {"lib/h.ts": f"import {{ check }} from '@corp/check';\nexport async function h(request) {{\n  const a = await check(request);\n  {guard}\n  return Response.json({{}});\n}}\n",
                         "app/api/x/route.ts": "import { h } from '../../../lib/h';\nexport async function POST(request) {\n  return h(request);\n}\n"}
                self.assertEqual([want], [e.authn for e in entrypoints(files)])

    def test_outside_the_scan(self):
        for call, want in (("handleX(request, await params, deps)", "unknown"), ("auth.handler(request)", "unknown"), ("Response.json(await request.json())", "none"), ("handleX(await params)", "none"), ("fetch(request)", "none")):
            with self.subTest(call=call):
                eps = entrypoints({"app/api/x/route.ts": f"import {{ handleX, auth }} from '@corp/h';\nexport async function POST(request, {{ params }}) {{\n  return {call};\n}}\n"})
                self.assertEqual([want], [e.authn for e in eps])


class MalformedExports(unittest.TestCase):
    def test_an_export_name_that_is_not_an_identifier(self):
        for name in ("save(", "a[", "a*+", "a|b", "{,"):
            with self.subTest(name=name):
                tmp = write_tree(temp_dir("psc-js-"), {"app/actions.ts": f"'use server';\nexport {{ {name} }};\nexport async function ok() {{ await db.thing.delete({{ where: {{ id: 1 }} }}); }}\n"})
                res = extract_js(FileSet.from_directory(tmp, Config()), Config())
                self.assertEqual([], [e for e in res.parse_errors if "unbalanced brackets" not in e])
                self.assertIn("ok", [e.handler for e in res.entrypoints])


class ConstantHandlers(unittest.TestCase):
    def test_a_handler_that_only_returns_a_constant_changes_nothing(self):
        for body, changes in (("return Response.json({ message: 'gone' }, { status: 410 });", False), ("return NextResponse.json({ ok: true });", False), ("return new Response(null, { status: 405, headers: { Allow: 'GET' } });", False),
                              ("return new NextResponse('no', { status: 404 });", False), ("await save();\n  return Response.json({});", True), ("return Response.json(await save());", True),
                              ("const b = await request.json();\n  return Response.json(b);", True), ("count += 1;\n  return Response.json({});", True), ("store.x = 1;\n  return Response.json({});", True),
                              ("delete cache.x;\n  return Response.json({});", True), ("queue.push(1);\n  return Response.json({});", True), ("count++;\n  return Response.json({});", True),
                              ("return handle();", True), ("return Response.json({ a: request.headers });", True), ("return tag`x`;", True)):
            with self.subTest(body=body):
                ep, = entrypoints({"app/api/p/route.ts": f"export async function POST(request) {{\n  {body}\n}}\n"})
                self.assertEqual(changes, "state-changing" in ep.tags)


class NextMiddleware(unittest.TestCase):
    ROUTE = "export async function DELETE(req) { return Response.json({}); }\n"
    COOKIE = "export function middleware(req) {\n  if (!req.cookies.get('session')) return NextResponse.redirect(new URL('/login', req.url));\n}\n"

    def authn(self, middleware, files=None):
        routes = {f"app/api/{name}/route.ts": self.ROUTE for name in ("admin", "dashboard", "export.csv")}
        return {e.path: e.authn for e in entrypoints({**routes, "middleware.ts": middleware, **(files or {})})}

    def test_matcher_forms(self):
        cases = {
            "export const config: MiddlewareConfig = { matcher: ['/dashboard/:path*'] };": "none",
            "export const config = { matcher: '/dashboard/:path*' } satisfies MiddlewareConfig;": "none",
            "const PATHS = ['/dashboard/:path*'];\nexport const config = { matcher: PATHS };": "none",
            "export const config = { matcher: ['/api/:path*'] };": "enforced",
            "export const config = { matcher: [{ source: '/api/:path*', missing: [{ type: 'header', key: 'x' }] }] };": "enforced",
            "export const config = { matcher: ['/((?!api|_next/static|favicon.ico).*)'] };": "none",
            "export const config = { matcher: ['/((?!_next|[^?]*\\\\.(?:html?|css|js(?!on))).*)', '/(api|trpc)(.*)'] };": "enforced",
            "export const config = { matcher: makeMatcher() };": "unknown",
            "export const config = { matcher: ['/(?!x)(a|a)*b'] };": "unknown",
            "": "enforced",
        }
        for config, want in cases.items():
            with self.subTest(config=config):
                self.assertEqual(want, self.authn(self.COOKIE + config)["/api/admin"])

    def test_a_negative_matcher_that_excludes_dotted_paths(self):
        got = self.authn(self.COOKIE + "export const config = { matcher: ['/((?!.*\\\\..*|_next).*)'] };")
        self.assertEqual(("enforced", "none"), (got["/api/admin"], got["/api/export.csv"]))

    def test_middleware_that_does_not_reject_protects_nothing(self):
        bare = "import { clerkMiddleware } from '@clerk/nextjs/server';\nexport default clerkMiddleware();\n"
        self.assertEqual("none", self.authn(bare)["/api/admin"])
        self.assertEqual("enforced", self.authn(bare.replace("()", "(async (auth) => { await auth.protect(); })"))["/api/admin"])
        session = "import { updateSession } from './lib/session';\nexport async function middleware(req) { return updateSession(req); }\n"
        refresh = "export async function updateSession(req) { const s = createServerClient(); await s.auth.getUser(); return NextResponse.next(); }\n"
        self.assertEqual("none", self.authn(session, {"lib/session.ts": refresh})["/api/admin"])
        reject = refresh.replace("await s.auth.getUser();", "const { data } = await s.auth.getUser(); if (!data.user) return NextResponse.redirect('/login');")
        self.assertEqual("enforced", self.authn(session, {"lib/session.ts": reject})["/api/admin"])
        self.assertEqual("unknown", self.authn(session)["/api/admin"])
        authjs = "export { auth as middleware } from './auth';\n"
        config = "export const { auth, handlers } = NextAuth({ callbacks: { session() {} } });\n"
        self.assertEqual("none", self.authn(authjs, {"auth.ts": config})["/api/admin"])
        self.assertEqual("enforced", self.authn(authjs, {"auth.ts": config.replace("session()", "authorized({ auth })")})["/api/admin"])

    def test_middleware_that_cannot_be_resolved_is_unknown(self):
        for middleware in (
                "export { auth as middleware } from '@/auth';\n", "import { auth } from '@/auth';\nexport default auth;\n",
                "import { withGuard } from '@acme/edge';\nexport default withGuard();\n", "import { withGuard } from '@acme/edge';\nexport default withGuard(async (req) => NextResponse.next());\n",
                "export { middleware } from '@acme/edge';\n", "export { default } from '@acme/edge/middleware';\n",
                "import { guard } from '@acme/edge';\nexport async function middleware(req) {\n  return guard(req);\n}\n", "import { chain } from '@/lib/chain';\nexport default chain([withA, withB]);\n",
                "import { handle } from '@/lib/edge';\nexport const middleware = handle;\n"):
            with self.subTest(middleware=middleware):
                self.assertEqual("unknown", self.authn(middleware)["/api/admin"])

    def test_middleware_with_another_job_protects_nothing(self):
        for middleware in (
                "import createMiddleware from 'next-intl/middleware';\nexport default createMiddleware(routing);\n",
                "import createMiddleware from 'next-intl/middleware';\nconst intl = createMiddleware(routing);\nexport default function middleware(req) {\n  return intl(req);\n}\n",
                "import { NextResponse } from 'next/server';\nexport function middleware(req) {\n  return NextResponse.rewrite(new URL('/x', req.url));\n}\n",
                "export function middleware(req) {\n  console.log(req.url);\n  return NextResponse.next();\n}\n"):
            with self.subTest(middleware=middleware):
                self.assertEqual("none", self.authn(middleware)["/api/admin"])

    def test_middleware_defined_in_another_file(self):
        for export in ("export { middleware } from './lib/mw';\n", "import { middleware } from './lib/mw';\nexport default middleware;\n"):
            with self.subTest(export=export):
                self.assertEqual("enforced", self.authn(export, {"lib/mw.ts": self.COOKIE})["/api/admin"])
                self.assertEqual("none", self.authn(export, {"lib/mw.ts": "export function middleware(req) {\n  return NextResponse.next();\n}\n"})["/api/admin"])

    def test_clerk_route_matchers_limit_what_is_protected(self):
        head = "const isRoute = createRouteMatcher(['/api/dashboard(.*)']);\n"
        protect = "export default clerkMiddleware(async (auth, req) => { if (%sisRoute(req)) await auth.protect(); });\n"
        got = self.authn(head + protect % "")
        self.assertEqual(("none", "enforced"), (got["/api/admin"], got["/api/dashboard"]))
        got = self.authn(head + protect % "!")
        self.assertEqual(("enforced", "none"), (got["/api/admin"], got["/api/dashboard"]))

    def test_each_app_of_a_monorepo_has_its_own_middleware(self):
        eps = entrypoints({"apps/web/src/middleware.ts": self.COOKIE, "lib/middleware.ts": self.COOKIE,
                           "apps/web/app/api/admin/route.ts": self.ROUTE, "app/api/admin/route.ts": self.ROUTE})
        self.assertEqual({"apps/web/app/api/admin/route.ts": "enforced", "app/api/admin/route.ts": "none"}, {e.file: e.authn for e in eps})


class Trpc(_Base):
    def test_procedures_built_on_the_instance(self):
        eps = entrypoints({"trpc.ts": "import { initTRPC } from '@trpc/server';\nconst t = initTRPC.create();\nexport const appRouter = t.router({\n"
                                      "  remove: t.procedure.input(z.object({ id: z.string() })).mutation(async ({ input }) => db.user.delete({ where: { id: input.id } })),\n"
                                      "  list: t.procedure.use(isAuthed).query(async () => db.user.findMany()),\n  plain: procedure.query(() => 1),\n});\n"})
        self.assertEqual({"app.remove": ("none", ["delete"]), "app.list": ("enforced", ["list"]), "app.plain": ("none", [])},
                         {e.path: (e.authn, [o.op for o in e.data_ops]) for e in eps})

    def test_public_vs_protected_procedure(self):
        eps, _ = self.extract(
            {
                "server/routers/post.ts": """
                export const postRouter = createTRPCRouter({
                  byId: publicProcedure.input(z.object({ id: z.string() })).query(({ ctx, input }) => {
                    return ctx.db.post.findUnique({ where: { id: input.id } });
                  }),
                  remove: protectedProcedure.input(z.string()).mutation(async ({ ctx, input }) => {
                    return ctx.db.post.delete({ where: { id: input } });
                  }),
                });
                """
            }
        )
        self.assertEqual("none", eps["QUERY post.byId"].authn)
        self.assertEqual("rpc", eps["QUERY post.byId"].kind)
        self.assertEqual("enforced", eps["MUTATION post.remove"].authn)
        self.assertIn("state-changing", eps["MUTATION post.remove"].tags)


class ConfigTests(_Base):
    def test_custom_auth_middleware_name(self):
        eps, _ = self.extract(
            {"app.js": "const app = require('express')();\napp.get('/x', gatekeeper, (req, res) => res.end());\n"},
            Config(auth_middleware=["gatekeeper"]),
        )
        self.assertEqual("enforced", eps["GET /x"].authn)


class Robustness(_Base):
    def test_unbalanced_file_reported_not_fatal(self):
        eps, res = self.extract(
            {
                "bad.js": "const app = require('express')();\napp.get('/a', (req, res) => {\n",
                "good.js": "const app = require('express')();\napp.get('/b', (req, res) => res.end());\n",
            }
        )
        self.assertIn("GET /b", eps)
        self.assertTrue(any("bad.js" in e for e in res.parse_errors))

    def test_client_calls_are_not_routes(self):
        eps, _ = self.extract(
            {
                "web/api.ts": """
                import axios from 'axios';
                export const getX = () => axios.get('/api/x', { headers });
                export const post = () => api.post('/api/y', body);
                """
            }
        )
        self.assertEqual({}, eps)

    def test_nest_require_authentication_and_unauthorized_exception_guard(self):
        eps, _ = self.extract(
            {
                "package.json": '{"dependencies": {"@nestjs/common": "10.0.0"}}',
                "src/secret.guard.ts": """
                import { Injectable, UnauthorizedException } from '@nestjs/common';
                @Injectable()
                export class HeaderSecretGuard {
                  canActivate(context) {
                    const req = context.switchToHttp().getRequest();
                    if (!checkHeader(req.headers)) {
                      throw new UnauthorizedException();
                    }
                    return true;
                  }
                }
                """,
                "src/items.controller.ts": """
                import { Controller, Post, UseGuards } from '@nestjs/common';
                import { HeaderSecretGuard } from './secret.guard';
                @Controller('/items')
                export class ItemsController {
                  @RequireAuthentication()
                  @Post('/a')
                  async a() { return prisma.item.create({ data: { x: 1 } }); }

                  @UseGuards(HeaderSecretGuard)
                  @Post('/b')
                  async b() { return prisma.item.create({ data: { x: 2 } }); }
                }
                """,
            }
        )
        self.assertEqual("enforced", eps["POST /items/a"].authn)
        self.assertEqual("enforced", eps["POST /items/b"].authn)


GATE = "exports.gate = (req, res, next) => { if (!req.user) return res.status(401).end(); next(); };\n"


class NextLayouts(unittest.TestCase):
    """Which middleware and which URL belong to a route file."""

    MIDDLEWARE = NextMiddleware.COOKIE
    ROUTE = NextMiddleware.ROUTE

    def authn(self, *paths):
        return {e.file: (e.path, e.authn) for e in entrypoints({path: self.MIDDLEWARE if "middleware" in path else self.ROUTE for path in paths})}

    def test_where_the_app_is(self):
        for top, root in (("src/", "src/"), ("", ""), ("apps/web/src/", "apps/web/src/"), ("apps/app/", "apps/app/"), ("frontend/app/src/", "frontend/app/src/")):
            with self.subTest(top=top):
                route = f"{root}app/api/notes/route.ts"
                self.assertEqual("enforced", self.authn(f"{top}middleware.ts", route)[route][1])
        page = {"src/middleware.ts": self.MIDDLEWARE, "src/pages/api/a.ts": "export default async function handler(req, res) { res.end(); }\n"}
        self.assertEqual(["enforced"], [e.authn for e in entrypoints(page)])

    def test_a_url_with_a_segment_called_app_or_pages(self):
        got = self.authn("middleware.ts", "app/api/app/route.ts", "app/api/pages/[id]/route.ts", "src/app/api/pages/route.ts")
        self.assertEqual({"app/api/app/route.ts": ("/api/app", "enforced"), "app/api/pages/[id]/route.ts": ("/api/pages/:id", "enforced"),
                          "src/app/api/pages/route.ts": ("/api/pages", "enforced")}, got)
        self.assertEqual({}, self.authn("pages/app/x/route.ts"))

    def test_the_middleware_of_another_app(self):
        route = "apps/web/app/api/notes/route.ts"
        self.assertEqual("none", self.authn("apps/admin/middleware.ts", "apps/admin/app/api/a/route.ts", route)[route][1])


class BareImports(unittest.TestCase):
    """`import { keep } from 'middlewares/keep'` with a `baseUrl` in tsconfig.json."""

    def authn(self, files, spec="middlewares/keep"):
        app = f"import express from 'express';\nimport {{ gate }} from '{spec}';\nconst app = express();\napp.post('/notes', gate, async (req, res) => {{ res.end(); }});\n"
        return entrypoints({"api/src/app.ts": app, **files})[0].authn

    def test_base_url(self):
        gate = {"api/src/middlewares/keep.ts": GATE.replace("exports.gate", "export const gate")}
        config = '{\n  // paths\n  "compilerOptions": { "baseUrl": "%s" }\n}\n'
        self.assertEqual("enforced", self.authn({**gate, "api/tsconfig.json": config % "src"}))
        self.assertEqual("enforced", self.authn({**gate, "api/tsconfig.json": config % "./src"}))
        self.assertEqual("enforced", self.authn({**gate, "api/tsconfig.json": config % "."}, "src/middlewares/keep"))
        self.assertEqual("none", self.authn({**gate, "api/tsconfig.json": config % "src"}, "left-pad"), "a package that is not in the project")
        self.assertEqual("none", self.authn({**gate, "web/tsconfig.json": config % "src"}), "the configuration of another package")


class OpenApiRoutes(unittest.TestCase):
    HEAD = "import { OpenAPIHono, createRoute } from '@hono/zod-openapi';\n"
    HANDLER = "async (c) => { await prisma.note.delete({ where: { id: c.req.valid('param').id } }); return c.json({}); }"

    def scan(self, source, files=None):
        cfg = Config()
        files = {"index.ts": self.HEAD + source, **(files or {})}
        return extract_js(FileSet.from_directory(write_tree(temp_dir("psc-js-"), files), cfg), cfg)

    def test_routes(self):
        route = "createRoute({ method: 'delete', path: '/notes/{id}', responses: {} })"
        shared = {"routes.ts": self.HEAD + f"export const route = {route};\n"}
        for source, files in ((f"const route = {route};\nconst app = new OpenAPIHono();\napp.openapi(route, {self.HANDLER});\n", {}), (f"const app = new OpenAPIHono();\napp.openapi({route}, {self.HANDLER});\n", {}),
                              (f"export const app = new OpenAPIHono().openapi({route}, {self.HANDLER});\n", {}),
                              (f"import {{ route }} from './routes';\nconst app = new OpenAPIHono();\napp.openapi(route, {self.HANDLER});\n", shared)):
            with self.subTest(source=source):
                result = self.scan(source, files)
                self.assertEqual([("DELETE /notes/:id", "none", ["id"], [True])], [(e.id, e.authn, e.id_params, [o.by_id for o in e.data_ops]) for e in result.entrypoints])
                self.assertEqual(0, result.unread_routes)

    def test_its_middleware(self):
        for middleware in ("[requireAuth] as const", "requireAuth"):
            source = f"const app = new OpenAPIHono();\napp.openapi(createRoute({{ method: 'delete', path: '/notes/{{id}}', middleware: {middleware} }}), {self.HANDLER});\n"
            self.assertEqual(["enforced"], [e.authn for e in self.scan(source).entrypoints])

    def test_a_route_that_cannot_be_read_is_counted(self):
        result = self.scan(f"import {{ route }} from '@acme/routes';\nconst app = new OpenAPIHono();\napp.openapi(route, {self.HANDLER});\n")
        self.assertEqual(([], 1), (result.entrypoints, result.unread_routes))


class HandlersInOtherFiles(unittest.TestCase):
    """A controller in another file is read however it exports its functions."""

    ROUTES = "import express from 'express';\n%s\nconst app = express();\napp.delete('/notes/:id', requireAuth, %s);\n"
    BODY = "async (req, res) => { await prisma.note.delete({ where: { id: req.params.id } }); res.end(); }"
    METHOD = "(req, res) { await prisma.note.delete({ where: { id: req.params.id } }); res.end(); }"
    ONE = "const { remove } = require('./c');"
    ALL = "const c = require('./c');"

    def read(self, controller, imports=ONE, handler="remove"):
        return entrypoints({"app.js": self.ROUTES % (imports, handler), "c.js": controller})[0]

    def test_exports(self):
        body, method = self.BODY, self.METHOD
        for controller in (f"exports.remove = asyncHandler({body});\n", f"exports.remove = catchAsync(trace({body}));\n", f"module.exports.remove = {body};\n",
                           f"const remove = asyncHandler({body});\nmodule.exports = {{ remove }};\n",
                           f"module.exports = {{ remove: asyncHandler({body}) }};\n", f"module.exports = {{ remove: {body} }};\n", f"module.exports = {{ async remove{method} }};\n",
                           f"module.exports = {{\n  async remove{method},\n  async list(req, res) {{ res.end(); }},\n}};\n",
                           f"const ctl = {{}};\nctl.remove = {body};\nmodule.exports = ctl;\n", f"const ctl = {{ remove: {body} }};\nmodule.exports = ctl;\n"):
            for imports, handler in ((self.ONE, "remove"), (self.ALL, "c.remove"), (self.ALL, "c.remove.bind(c)")):
                with self.subTest(controller=controller, handler=handler):
                    found = self.read(controller, imports, handler)
                    self.assertEqual((["delete"], "enforced", "none"), ([o.op for o in found.data_ops], found.authn, found.authz))

    def test_members_of_an_imported_value(self):
        body, method = self.BODY, self.METHOD
        for controller, imports in ((f"export const c = {{ remove: {body} }};\n", "import { c } from './c';"), (f"export default {{ remove: asyncHandler({body}) }};\n", "import c from './c';"),
                                    (f"class C {{\n  remove = {body};\n}}\nmodule.exports = new C();\n", self.ALL), (f"class C {{\n  remove = asyncHandler({body});\n}}\nexport const c = new C();\n", "import { c } from './c';"),
                                    (f"class C {{\n  async remove{method}\n}}\nmodule.exports = new C();\n", self.ALL)):
            for handler in ("c.remove", "c.remove.bind(c)"):
                with self.subTest(controller=controller, handler=handler):
                    self.assertEqual(["delete"], [o.op for o in self.read(controller, imports, handler).data_ops])

    def test_a_check_around_the_handler_is_kept(self):
        for controller in (f"exports.remove = requireAdmin({self.BODY});\n", f"module.exports = {{ remove: requireAdmin({self.BODY}) }};\n", f"exports.remove = asyncHandler(requireAdmin({self.BODY}));\n"):
            with self.subTest(controller=controller):
                self.assertEqual("role", self.read(controller).authz)

    def test_a_handler_that_cannot_be_read(self):
        for controller in ("exports.remove = createThing({ onDone: 1 });\n", "exports.remove = factory.remove;\n"):
            for guard, authn, evidence in (("logger", "unknown", ["the handler could not be resolved"]), ("requireAuth", "enforced", ["requireAuth (authentication)"])):
                with self.subTest(controller=controller, guard=guard):
                    found = entrypoints({"app.js": (self.ROUTES % (self.ONE, "remove")).replace("requireAuth", guard), "c.js": controller})[0]
                    self.assertEqual(([], "unknown", authn, evidence), (found.data_ops, found.authz, found.authn, found.authn_evidence))

    def test_an_audit_entry_is_not_the_change(self):
        service = "export const %s = { async %s(e) { await prisma.entry.create({ data: e }); } };\n"
        source = "import { %s } from './c';\nconst app = require('express')();\napp.post('/r', async (req, res) => { await %s(req.body); res.end(); });\n"
        for holder, method, ops in (("auditLog", "record", []), ("audit", "log", []), ("auditService", "create", ["create"]), ("notes", "record", ["create"])):
            with self.subTest(holder=holder):
                found = entrypoints({"app.js": source % (holder, f"{holder}.{method}"), "c.js": service % (holder, method)})[0]
                self.assertEqual(ops, [o.op for o in found.data_ops])


class HandlersInAnArray(unittest.TestCase):
    def authn(self, handlers, before=""):
        source = f"const app = require('express')();\nconst create = async (req, res) => {{ await prisma.note.create({{ data: {{ t: 1 }} }}); res.end(); }};\n{before}app.post('/notes', {handlers});\n"
        found = entrypoints({"app.js": source})[0]
        return found.authn, [o.op for o in found.data_ops]

    def test_the_handler_is_the_last_one(self):
        for handlers, before, authn in (("[requireAuth, create]", "", "enforced"), ("[requireAuth, [limit, create]]", "", "enforced"), ("chain", "const chain = [requireAuth, create];\n", "enforced"),
                                        ("requireAuth, [create]", "", "enforced"), ("[logger, create]", "", "none"), ("[create]", "", "none")):
            with self.subTest(handlers=handlers):
                self.assertEqual((authn, ["create"]), self.authn(handlers, before))


class WrappersOfTheProject(unittest.TestCase):
    """What a wrapper does is read from its definition, whatever its name says."""

    def authn(self, wrapper, definition):
        return entrypoints({"lib/w.ts": definition, "app/api/notes/route.ts": f"import {{ {wrapper} }} from '@/lib/w';\nexport const POST = {wrapper}(async (req) => {{ await prisma.note.create({{ data: {{}} }}); }});\n"})[0].authn

    def test_wrappers(self):
        check = "const session = await auth(); if (!session) return new Response(null, { status: 401 }); return fn(req);"
        errors = "try { return await fn(req); } catch (e) { return new Response(null, { status: 401 }); }"
        for name in ("apiHandler", "asyncHandler", "withErrors"):
            with self.subTest(name=name):
                self.assertEqual("enforced", self.authn(name, f"export const {name} = (fn) => async (req) => {{ {check} }};\n"))
                self.assertEqual("none", self.authn(name, f"export const {name} = (fn) => async (req) => {{ {errors} }};\n"))


class FastifyPlugins(unittest.TestCase):
    HOOK = "async (app) => { app.addHook('onRequest', async (req, reply) => { if (!req.user) return reply.code(401).send(); }); }"
    SERVER = "const app = require('fastify')();\n%sapp.post('/notes', async (req, reply) => { await prisma.note.create({ data: {} }); });\n"

    def authn(self, register, files=None):
        return entrypoints({"server.js": self.SERVER % register, **(files or {})})[0].authn

    def test_hooks_reach_the_parent_only_through_fastify_plugin(self):
        fp = "const fp = require('fastify-plugin');\n"
        register = "app.register(require('./auth'));\n"
        for plugin, authn in ((f"{fp}module.exports = fp({self.HOOK});\n", "enforced"), (f"{fp}module.exports = fp({self.HOOK}, {{ name: 'auth' }});\n", "enforced"),
                              (f"{fp}const gate = {self.HOOK};\nmodule.exports = fp(gate);\n", "enforced"), (f"module.exports = {self.HOOK};\n", "none")):
            with self.subTest(plugin=plugin):
                self.assertEqual(authn, self.authn(register, {"auth.js": plugin}))
        self.assertEqual("enforced", self.authn("const gate = require('./auth');\napp.register(gate);\n", {"auth.js": f"{fp}module.exports = fp({self.HOOK});\n"}))
        self.assertEqual("enforced", self.authn(f"{fp}app.register(fp({self.HOOK}));\n"))
        self.assertEqual("unknown", self.authn(f"if (process.env.SECURE) {{ {register} }}\n", {"auth.js": f"{fp}module.exports = fp({self.HOOK});\n"}))

    def test_plugins_that_cannot_be_read(self):
        built = "module.exports = build({ hook: (app) => app.addHook('onRequest', check) }).plugin;\n"
        self.assertEqual("unknown", self.authn("app.register(require('./gate'));\n", {"gate.js": built}))
        self.assertEqual("none", self.authn("app.register(require('./gate'));\n", {"gate.js": "module.exports = build({}).plugin;\n"}))
        for register in ("app.register(require('@fastify/cors'));\n", "const cors = require('@fastify/cors');\napp.register(cors, { origin: true });\n", "app.register(require('@fastify/jwt'), { secret: s });\n"):
            with self.subTest(register=register):
                self.assertEqual("none", self.authn(register))


class SharedOptionalIdentity(unittest.TestCase):
    """Middleware that identifies whoever it can says nothing about the routes behind it; on one route it is a decision."""

    BODY = "async (req, res) => { await prisma.note.create({ data: { t: 1 } }); res.end(); }"

    def authn(self, setup, route="app.post('/notes', %s);\n"):
        found = entrypoints({"app.js": "const express = require('express');\nconst app = express();\n" + setup + route % self.BODY})[0]
        return found.authn, " ".join(found.authn_evidence)

    def test_app_and_router_level(self):
        reads = "(req, res, next) => { const user = load(req); if (!user) return next(); req.user = user; next(); }"
        for setup in ("app.use(optionalAuth);\n", f"app.use({reads});\n", "app.use('/notes', optionalAuth);\n", "const { auth } = require('express-openid-connect');\napp.use(auth({ authRequired: false }));\n"):
            with self.subTest(setup=setup):
                authn, evidence = self.authn(setup)
                self.assertEqual("none", authn)
                self.assertIn("optional", evidence)
        self.assertEqual("none", self.authn("const r = express.Router();\nr.use(optionalAuth);\napp.use('/r', r);\n", "r.post('/notes', %s);\n")[0])
        self.assertEqual("none", self.authn("const r = express.Router();\napp.use('/r', optionalAuth, r);\n", "r.post('/notes', %s);\n")[0])

    def test_on_the_route(self):
        self.assertEqual("public", self.authn("", "app.post('/notes', optionalAuth, %s);\n")[0])

    def test_with_a_check_behind_it(self):
        self.assertEqual("enforced", self.authn("app.use(optionalAuth);\napp.use(requireAuth);\n")[0])
        self.BODY = "async (req, res) => { if (!req.user) return res.status(401).end(); await prisma.note.create({ data: { t: 1 } }); }"
        self.assertEqual("enforced", self.authn("app.use(optionalAuth);\n")[0])


class ChecksByHelpers(unittest.TestCase):
    """A caller is turned away because of what another function says about the request."""

    def both(self, check, files=None, imports=""):
        """The verdict with the check in the handler, and in middleware."""
        out = []
        for mw, first in (("", check), (f"app.use(async (req, res, next) => {{ {check} next(); }});\n", "")):
            source = f"{imports}const app = require('express')();\n{mw}app.post('/notes', async (req, res) => {{ {first} await prisma.note.create({{ data: {{ t: 1 }} }}); res.end(); }});\n"
            out.append(entrypoints({"app.js": source, **(files or {})})[0].authn)
        return out

    LOAD = "const { load } = require('./load');\n"
    CHECK = "const user = await load(req); if (!user) return res.status(401).end();"

    def test_a_helper_that_reads_the_credential(self):
        for helper in ("exports.load = async (req) => { const t = req.headers.authorization; if (!t) return null; return db.user.findFirst({ where: { token: t } }); };\n",
                       "exports.load = async (req) => { const t = req.cookies.sid; return t ? sessions.find(t) : null; };\n"):
            with self.subTest(helper=helper):
                self.assertEqual(["enforced"] * 2, self.both(self.CHECK, {"load.js": helper}, self.LOAD))

    def test_a_helper_that_is_not_in_the_scan(self):
        for check in (self.CHECK, "if (!(await load(req))) return res.status(401).end();", "const u = await load(req.headers); if (!u) return res.status(403).end();"):
            with self.subTest(check=check):
                self.assertEqual(["unknown"] * 2, self.both(check))
                self.assertEqual(["unknown"] * 2, self.both(check, imports=self.LOAD))

    def test_what_is_not_a_check_of_the_caller(self):
        for check in ("const n = await load(req.params.id); if (!n) return res.status(404).end();", "const r = await upstream(req); if (r.status === 401) return res.status(401).end();",
                      "const ok = verifyCaptcha(req); if (!ok) return res.status(403).end();", "const n = await load(req.body); if (!n) return res.status(403).end();"):
            with self.subTest(check=check):
                self.assertEqual(["none"] * 2, self.both(check))
        helper = {"load.js": "exports.load = async (req) => notes.find(req.body.id) || null;\n"}
        self.assertEqual(["none"] * 2, self.both("const n = await load(req); if (!n) return res.status(404).end();", helper, self.LOAD))


class PathConditions(unittest.TestCase):
    """Middleware that checks some paths only."""

    def next(self, body, head="", path="app/api/a/route.ts"):
        mw = ("import { NextResponse } from 'next/server';\n" + head + "export function middleware(req) {\n  const { pathname } = req.nextUrl;\n  const token = req.cookies.get('session');\n  "
              + body + "\n  return NextResponse.next();\n}\n")
        return entrypoints({"middleware.ts": mw, path: "export async function POST() { await prisma.note.create({ data: { t: 'x' } }); }\n"})[0].authn

    LOGIN = "return NextResponse.redirect(new URL('/login', req.url));"
    PASS = "return NextResponse.next();"

    def test_paths_that_are_let_through(self):
        for body, head in ((f"if (pathname.startsWith('/dashboard') && !token) {{ {self.LOGIN} }}", ""), (f"if (req.nextUrl.pathname.startsWith('/dashboard')) {{ if (!token) {self.LOGIN} }}", ""),
                           (f"if (pathname.startsWith('/api')) {self.PASS} if (!token) {self.LOGIN}", ""), (f"if (pathname === '/api/a') return; if (!token) {self.LOGIN}", ""),
                           (f"if (PUBLIC.some((p) => pathname.startsWith(p))) {self.PASS} if (!token) {self.LOGIN}", "const PUBLIC = ['/login', '/api/a'];\n"),
                           (f"if (!PUBLIC.includes(pathname) && !token) {self.LOGIN}", "const PUBLIC = ['/login', '/api/a'];\n"), (f"if (token || PUBLIC.has(pathname)) {self.PASS} {self.LOGIN}", "const PUBLIC = new Set(['/api/a']);\n"),
                           (f"const open = pathname.startsWith('/api'); if (!open && !token) {self.LOGIN}", ""), (f"if (isOpen(pathname)) {self.PASS} if (!token) {self.LOGIN}", "const isOpen = (p) => p === '/' || p.startsWith('/api/');\n"),
                           (f"if (isOpen(req)) {self.PASS} if (!token) {self.LOGIN}", "function isOpen(request) { return request.nextUrl.pathname.startsWith('/api/'); }\n"),
                           (f"if (/^\\/dashboard/.test(pathname) && !token) {self.LOGIN}", ""), (f"if (pathname.startsWith('/app')) {{ if (!token) {self.LOGIN} }} else {{ {self.PASS} }}", ""),
                           (f"if (pathname.startsWith('/api')) {{ {self.PASS} }} else if (!token) {{ {self.LOGIN} }}", "")):
            with self.subTest(body=body):
                self.assertEqual("none", self.next(body, head))

    def test_paths_that_are_checked(self):
        for body, head in ((f"if (pathname.startsWith('/api') && !token) {self.LOGIN}", ""), (f"if (pathname.startsWith('/_next') || pathname.includes('.')) {self.PASS} if (!token) {self.LOGIN}", ""),
                           (f"if (pathname === '/login') {{ if (token) return NextResponse.redirect(new URL('/', req.url)); {self.PASS} }} if (!token) {self.LOGIN}", ""),
                           (f"if (/\\.(png|svg)$/.test(pathname)) {self.PASS} if (!token) {self.LOGIN}", ""), (f"if (PUBLIC.some((p) => pathname === p || pathname.startsWith(`${{p}}/`))) {self.PASS} if (!token) {self.LOGIN}", "const PUBLIC = ['/login', '/api/auth'];\n"),
                           (f"const names = OPEN.map((p) => {{ return p.trim(); }}); if (names.length > 9 && pathname === '/x') {self.PASS} if (!token) {self.LOGIN}", ""),
                           (f"if (!token && pathname !== '/login') {self.LOGIN}", ""), (f"if (token) {self.PASS} {self.LOGIN}", ""), (f"if (pathname.startsWith('/app')) {{ if (!token) {self.LOGIN} }} else if (!token) {{ return new NextResponse(null, {{ status: 401 }}); }}", "")):
            with self.subTest(body=body):
                self.assertEqual("enforced", self.next(body, head))

    def test_paths_that_cannot_be_read(self):
        for body, head in ((f"if (isOpen(pathname)) {self.PASS} if (!token) {self.LOGIN}", "import { isOpen } from '@acme/paths';\n"), (f"if (OPEN.includes(pathname)) {self.PASS} if (!token) {self.LOGIN}", "import { OPEN } from '@acme/paths';\n"),
                           (f"switch (pathname) {{ case '/login': {self.PASS} }} if (!token) {self.LOGIN}", ""), (f"if (process.env.OPEN.split(',').includes(pathname)) {self.PASS} if (!token) {self.LOGIN}", "")):
            with self.subTest(body=body):
                self.assertEqual("unknown", self.next(body, head))

    def test_a_check_in_another_file(self):
        session = ("export async function updateSession(request) {\n  const { data: { user } } = await supabase.auth.getUser();\n"
                   "  if (!user && %s) {\n    const url = request.nextUrl.clone(); url.pathname = '/login'; return NextResponse.redirect(url);\n  }\n  return NextResponse.next({ request });\n}\n")
        for condition, authn in (("!request.nextUrl.pathname.startsWith('/login')", "enforced"), ("!request.nextUrl.pathname.startsWith('/api')", "none")):
            files = {"middleware.ts": "import { updateSession } from '@/lib/session';\nexport async function middleware(request) {\n  return await updateSession(request);\n}\n",
                     "lib/session.ts": session % condition, "app/api/a/route.ts": "export async function POST() { await prisma.note.create({ data: { t: 'x' } }); }\n"}
            with self.subTest(condition=condition):
                self.assertEqual([authn], [e.authn for e in entrypoints(files)])

    def express(self, middleware, routes=("/open/notes", "/closed/notes"), use="app.use(%s);\n"):
        source = "const express = require('express');\nconst app = express();\n" + use % middleware + "".join(f"app.post('{r}', async (req, res) => {{ await prisma.note.create({{ data: {{ t: 1 }} }}); res.end(); }});\n" for r in routes)
        return [e.authn for e in entrypoints({"app.js": source})]

    def test_express(self):
        for condition, refuse in (("req.path.startsWith('/open')", "return requireAuth(req, res, next);"), ("req.path.startsWith('/open')", "if (!req.user) return res.status(401).end(); next();"),
                                  ("['/open/notes'].includes(req.path)", "return requireAuth(req, res, next);"), ("req.originalUrl.startsWith('/open')", "if (!req.user) return res.status(401).end(); next();")):
            with self.subTest(condition=condition, refuse=refuse):
                self.assertEqual(["none", "enforced"], self.express(f"(req, res, next) => {{ if ({condition}) return next(); {refuse} }}"))
        self.assertEqual(["enforced", "enforced"], self.express("(req, res, next) => { if (req.path === '/health') return next(); return requireAuth(req, res, next); }"))
        self.assertEqual(["unknown", "unknown"], self.express("(req, res, next) => { if (OPEN.test(req.path)) return next(); return requireAuth(req, res, next); }"))

    def test_middleware_made_by_a_function(self):
        made = "((open) => { return (req, res, next) => { if (req.path.startsWith('/open')) return next(); return requireAuth(req, res, next); }; })()"
        self.assertEqual("none", self.express("gate()", use=f"const gate = {made[1:-3]};\napp.use(%s);\n")[0])
        hook = "(req, res, next) => { if (req.path === '/x') return next(); jwt.verify(req.headers.authorization, KEY, (err, user) => { if (err) return res.sendStatus(401); req.user = user; next(); }); }"
        self.assertEqual(["enforced", "enforced"], self.express(hook))

    def test_a_path_below_a_mount(self):
        gate = "(req, res, next) => { if (%s.startsWith('/open')) return next(); if (!req.user) return res.status(401).end(); next(); }"
        self.assertEqual(["none", "enforced"], self.express(gate % "req.path", ("/api/open", "/api/closed"), "app.use('/api', %s);\n"))
        self.assertEqual(["enforced", "enforced"], self.express(gate % "req.originalUrl", ("/api/open", "/api/closed"), "app.use('/api', %s);\n"))


class NestDeclarations(unittest.TestCase):
    """A guard that asks the Reflector which role a handler wants lets everyone in where none is declared."""

    KEY = "export const ROLES_KEY = 'roles';\nexport const Roles = (...roles) => SetMetadata(ROLES_KEY, roles);\n"
    JWT = "@Injectable()\nexport class JwtAuthGuard extends AuthGuard('jwt') {}\n"
    GUARD = ("import { ROLES_KEY } from './roles';\n@Injectable()\nexport class RolesGuard implements CanActivate {\n  constructor(private reflector: Reflector) {}\n  canActivate(context) {\n"
             "    const roles = this.reflector.getAllAndOverride(ROLES_KEY, [context.getHandler(), context.getClass()]);\n    if (!roles) { return %s; }\n"
             "    const { user } = context.switchToHttp().getRequest();\n    return roles.some((role) => user.roles?.includes(role));\n  }\n}\n")

    def read(self, method="", klass="", guard=GUARD % "true", extra="", everywhere=True):
        guards = "" if everywhere else "@UseGuards(JwtAuthGuard, RolesGuard)\n"
        files = {"src/roles.ts": self.KEY + extra, "src/jwt.ts": self.JWT, "src/a.controller.ts": (
            "import { RolesGuard } from './roles.guard';\nimport { JwtAuthGuard } from './jwt';\nimport { Roles, Admin, Auth, Wants } from './roles';\n"
            f"{guards}{klass}@Controller('users')\nexport class A {{\n  {method}@Post(':id/ban')\n  ban(@Param('id') id: string) {{ return prisma.user.update({{ where: {{ id }}, data: {{ banned: true }} }}); }}\n}}\n")}
        if guard:
            files["src/roles.guard.ts"] = guard
        if everywhere:
            files["src/app.module.ts"] = ("import { RolesGuard } from './roles.guard';\nimport { JwtAuthGuard } from './jwt';\n"
                                          "@Module({ providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }, { provide: APP_GUARD, useClass: RolesGuard }] })\nexport class AppModule {}\n")
        found = entrypoints(files)[0]
        return found.authn, found.authz

    def test_no_role_declared(self):
        for everywhere in (True, False):
            self.assertEqual(("enforced", "none"), self.read(everywhere=everywhere))
            self.assertEqual(("enforced", "none"), self.read("@HttpCode(200) ", everywhere=everywhere))

    def test_a_role_declared(self):
        for everywhere in (True, False):
            self.assertEqual(("enforced", "role"), self.read("@Roles('admin') ", everywhere=everywhere))
            self.assertEqual(("enforced", "role"), self.read(klass="@Roles('admin')\n", everywhere=everywhere))
        for method, extra in (("@Admin() ", "export const Admin = () => SetMetadata(ROLES_KEY, ['admin']);\n"), ("@Auth('admin') ", "export function Auth(...roles) {\n  return applyDecorators(Roles(...roles), ApiBearerAuth());\n}\n"),
                              ("@Auth('admin') ", "export const Auth = (...roles) => applyDecorators(SetMetadata('roles', roles), UseGuards(JwtAuthGuard, RolesGuard));\n")):
            with self.subTest(extra=extra):
                self.assertEqual(("enforced", "role"), self.read(method, extra=extra))
        wants = self.GUARD.replace("ROLES_KEY", "Wants") % "true"
        self.assertEqual(("enforced", "role"), self.read("@Wants(['admin']) ", guard=wants, extra="export const Wants = Reflector.createDecorator<string[]>();\n"))

    def test_other_metadata_is_not_a_role(self):
        self.assertEqual(("enforced", "none"), self.read("@Auth() ", extra="export const Auth = () => applyDecorators(SetMetadata('cache', 60), HttpCode(200));\n"))

    def test_guards_that_need_no_declaration(self):
        self.assertEqual(("enforced", "role"), self.read(guard=self.GUARD % "false"))
        fixed = "@Injectable()\nexport class RolesGuard implements CanActivate {\n  canActivate(context) {\n    const { user } = context.switchToHttp().getRequest();\n    return user.role === 'admin';\n  }\n}\n"
        self.assertEqual(("enforced", "role"), self.read(guard=fixed))

    def test_a_roles_guard_alone_is_no_login(self):
        module = "import { RolesGuard } from './roles.guard';\n@Module({ providers: [{ provide: APP_GUARD, useClass: RolesGuard }] })\nexport class M {}\n"
        files = {"src/m.ts": module, "src/roles.ts": self.KEY, "src/roles.guard.ts": self.GUARD % "true", "src/a.controller.ts": "@Controller('a')\nexport class A {\n  @Post()\n  add() { return prisma.a.create({ data: {} }); }\n}\n"}
        self.assertEqual([("none", "none")], [(e.authn, e.authz) for e in entrypoints(files)])


class NestMiddleware(unittest.TestCase):
    CHECK = "@Injectable()\nexport class Gate implements NestMiddleware {\n  use(req, res, next) {\n    if (!req.headers.authorization) throw new UnauthorizedException();\n    req.user = verify(req.headers.authorization);\n    next();\n  }\n}\n"
    LOG = "@Injectable()\nexport class Gate implements NestMiddleware {\n  use(req, res, next) {\n    console.log(req.url);\n    next();\n  }\n}\n"
    CATS = "@Controller('cats')\nexport class CatsController {\n  @Post()\n  add() { return prisma.cat.create({ data: {} }); }\n  @Get()\n  all() { return prisma.cat.findMany(); }\n}\n"

    def authn(self, chain, gate=CHECK):
        module = "import { Gate } from './gate';\n@Module({})\nexport class AppModule implements NestModule {\n  configure(consumer: MiddlewareConsumer) {\n    consumer%s;\n  }\n}\n"
        found = entrypoints({"src/app.module.ts": module % chain, "src/gate.ts": gate, "src/cats.controller.ts": self.CATS})
        return {e.method: e.authn for e in found}

    def test_where_it_runs(self):
        both, none, post = {"GET": "enforced", "POST": "enforced"}, {"GET": "none", "POST": "none"}, {"GET": "none", "POST": "enforced"}
        for chain, expected in ((".apply(Gate).forRoutes(CatsController)", both), (".apply(Gate).forRoutes(DogsController, CatsController)", both), (".apply(Gate).forRoutes('*')", both), (".apply(Gate).forRoutes('cats')", both),
                                (".apply(Logger, Gate)\n      .forRoutes('{*splat}')", both), (".apply(Gate).forRoutes({ path: '*', method: RequestMethod.ALL })", both), (".apply(Gate).forRoutes({ path: 'cats', method: RequestMethod.POST })", post),
                                (".apply(Gate).exclude({ path: 'cats', method: RequestMethod.GET }).forRoutes(CatsController)", post), (".apply(Gate).exclude('cats').forRoutes('*')", none), (".apply(Gate).exclude('health').forRoutes('*')", both),
                                (".apply(Gate).forRoutes(DogsController)", none), (".apply(Gate).forRoutes('dogs')", none), (".apply(AuthMiddleware).forRoutes('*')", both), (".apply(Gate).forRoutes(...this.routes)", {"GET": "unknown", "POST": "unknown"})):
            with self.subTest(chain=chain):
                self.assertEqual(expected, self.authn(chain))

    def test_middleware_that_checks_nothing(self):
        self.assertEqual({"GET": "none", "POST": "none"}, self.authn(".apply(Gate).forRoutes('*')", self.LOG))


if __name__ == "__main__":
    unittest.main()


class GatesOutsideTheHandler(_Base):
    """Checks that a Next.js handler makes through helpers in other files (found scanning a Next.js + MCP app)."""

    VIEWER = """
        import { headers } from "next/headers";
        import { redirect } from "next/navigation";
        export async function getViewer() {
          const session = await auth.api.getSession({ headers: await headers() });
          if (!session) redirect("/sign-in");
          return session;
        }
        """

    def backoffice(self, gate: str):
        return {
            "src/server/auth/session.ts": self.VIEWER,
            "src/server/backoffice/context.ts": """
            export async function platformAdminRefusal(ctx) {
              const [row] = await ctx.db.select({ email: user.email }).from(user).where(eq(user.id, ctx.admin.id));
              if (!row || !admins().has(row.email)) return "not_admin";
              return null;
            }
            """,
            "src/server/backoffice/session.ts": f"""
            import {{ notFound }} from "next/navigation";
            import {{ cache }} from "react";
            import {{ getViewer }} from "../auth/session";
            import {{ platformAdminRefusal }} from "./context";
            export const requireBackoffice = cache(async () => {{
              const {{ user }} = await getViewer();
              const ctx = {{ db, admin: user }};
              {gate}
              return {{ ctx }};
            }});
            """,
            "src/app/admin/export/route.ts": """
            import { requireBackoffice } from "../../../server/backoffice/session";
            export async function GET(request: Request): Promise<Response> {
              const access = await requireBackoffice();
              return new Response(JSON.stringify(await exportAll(access.ctx)));
            }
            """,
        }

    def test_an_admin_gate_that_ends_in_not_found_is_a_role_check(self):
        gate = 'const refusal = await platformAdminRefusal(ctx);\n              if (refusal === "not_admin") notFound();'
        eps, _ = self.extract(self.backoffice(gate))
        ep = eps["GET /admin/export"]
        self.assertEqual(("enforced", "role"), (ep.authn, ep.authz))
        self.assertIn("platformAdminRefusal", " ".join(ep.authz_evidence))

    def test_an_admin_lookup_that_turns_nobody_away_is_not(self):
        eps, _ = self.extract(self.backoffice("const refusal = await platformAdminRefusal(ctx);"))
        self.assertEqual(("enforced", "none"), (eps["GET /admin/export"].authn, eps["GET /admin/export"].authz))

    def test_a_handler_a_factory_makes_is_read(self):
        def files(check: str):
            return {
                "src/app/native/confirm/route.ts": """
                import { confirmRoute } from "../../../server/native";
                export function POST(request: Request): Promise<Response> {
                  return confirmRoute(auth, "https://example.com")(request);
                }
                """,
                "src/server/native.ts": f"""
                export function confirmRoute(provider, baseUrl) {{
                  return async (request) => {{
                    const form = await request.formData();
                    {check}
                    await decide(provider, {{ requestId: String(form.get("request")) }});
                    return Response.redirect(baseUrl, 303);
                  }};
                }}
                """,
            }
        session = ('const session = await provider.api.getSession({ headers: request.headers });\n'
                   '                    if (!session) return Response.redirect(baseUrl + "/sign-in", 303);')
        eps, _ = self.extract(files(session))
        self.assertEqual("enforced", eps["POST /native/confirm"].authn)
        self.assertIn("via confirmRoute(…)", " ".join(eps["POST /native/confirm"].authz_evidence))
        eps, _ = self.extract(files("const session = null;"))
        self.assertEqual("none", eps["POST /native/confirm"].authn)

    def test_better_auth_endpoints_that_require_a_session(self):
        def action(call: str):
            return {"src/app/account/actions.ts": f"""
                "use server";
                import {{ headers }} from "next/headers";
                export async function changeAction(value: string) {{
                  await auth.api.{call}({{ body: {{ value }}, headers: await headers() }});
                  return {{ ok: true }};
                }}
                """}
        eps, _ = self.extract(action("setPassword"))
        self.assertEqual("enforced", eps["action:changeAction"].authn)
        eps, _ = self.extract(action("signUpEmail"))
        self.assertEqual("none", eps["action:changeAction"].authn)

    def test_a_route_only_a_server_secret_opens_is_a_service_route(self):
        def route(extra: str):
            return {"src/app/api/admin/rollup/route.ts": f"""
                export async function GET(request: Request): Promise<Response> {{
                  const secret = process.env.CRON_SECRET;
                  const authorized = secret ? request.headers.get("authorization") === `Bearer ${{secret}}` : false;
                  if (!authorized) return new Response("Unauthorized", {{ status: 401 }});
                  {extra}
                  return Response.json(await rollUp());
                }}
                """}
        eps, _ = self.extract(route(""))
        self.assertIn("service-credential", eps["GET /api/admin/rollup"].tags)
        eps, _ = self.extract(route("const session = await getSession(); if (!session) return new Response('no', { status: 401 });"))
        self.assertNotIn("service-credential", eps["GET /api/admin/rollup"].tags)
