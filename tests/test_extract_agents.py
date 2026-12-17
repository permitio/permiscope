import pathlib
import shutil
import tempfile
import textwrap
import unittest

from tests.helpers import temp_dir, write_tree

from permiscope.config import Config
from permiscope.extract_agents import extract_agents
from permiscope.files import FileSet


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="psc-agents-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def extract(self, files):
        write_tree(self.tmp, {k: textwrap.dedent(v) for k, v in files.items()})
        cfg = Config()
        res = extract_agents(FileSet.from_directory(self.tmp, cfg), cfg)
        return {t.path: t for t in res.tools}, res

    def line_of(self, files, path, needle):
        text = textwrap.dedent(files[path])
        for i, line in enumerate(text.split("\n"), 1):
            if needle in line:
                return i
        raise AssertionError(f"{needle!r} not in {path}")


TS_OPEN_SERVER = {
    "src/mcp.ts": """
    import express from 'express';
    import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
    import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
    import { z } from 'zod';
    import { prisma } from './db';
    import { sendMail } from './mailer';

    export function build() {
      const server = new McpServer({ name: 'acme-invoices', version: '1.0.0' });
      server.registerTool('delete_invoice', {
        description: 'Delete an invoice',
        inputSchema: { invoiceId: z.string() },
      }, async ({ invoiceId }) => {
        await prisma.invoice.delete({ where: { id: invoiceId } });
        return { content: [] };
      });
      server.registerTool('fetch_url', { inputSchema: { url: z.string() } }, async ({ url }) => {
        const r = await fetch(url);
        return { content: [{ type: 'text', text: await r.text() }] };
      });
      server.tool('send_email', { to: z.string(), body: z.string() }, async ({ to, body }) => {
        await sendMail({ to, text: body });
        return { content: [] };
      });
      return server;
    }

    export function start() {
      const app = express();
      app.post('/mcp', async (req, res) => {
        const server = build();
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
        await server.connect(transport);
        await transport.handleRequest(req, res, req.body);
      });
      app.listen(3001, '0.0.0.0');
    }
    """,
}

TS_PROTECTED_SERVER = """
import express from 'express';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import { prisma } from './db';

function requireScope(authInfo, scope) {
  if (!authInfo || !authInfo.scopes.includes(scope)) throw new Error('insufficient_scope');
}

async function userFromAuthInfo(authInfo) {
  return prisma.user.findUnique({ where: { id: authInfo.extra.sub } });
}

function build() {
  const server = new McpServer({ name: 'billing', version: '1.0.0' });
  server.registerTool('get_invoice', { inputSchema: { invoiceId: z.string() } }, async ({ invoiceId }, extra) => {
    requireScope(extra.authInfo, 'invoices:read');
    const user = await userFromAuthInfo(extra.authInfo);
    const invoice = await prisma.invoice.findFirst({ where: { id: invoiceId, orgId: user.orgId } });
    return { content: [{ type: 'text', text: JSON.stringify(invoice) }] };
  });
  server.registerTool('billing_summary', { inputSchema: { customerId: z.string() } }, async ({ customerId }, extra) => {
    const r = await fetch(`${BILLING_URL}/v1/customers/${customerId}`, {
      headers: { Authorization: `Bearer ${extra.authInfo?.token}` },
    });
    return { content: [{ type: 'text', text: await r.text() }] };
  });
  return server;
}

const app = express();
const bearerAuth = requireBearerAuth({ verifier, requiredScopes: ['invoices:read'] });
app.post('/mcp', bearerAuth, async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, allowedOrigins: ['https://app.acme.test'] });
  await build().connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3002, '127.0.0.1');
"""


class McpTs(_Base):
    def test_streamable_http_without_auth(self):
        tools, res = self.extract(TS_OPEN_SERVER)
        self.assertEqual(1, len(res.mcp_servers))
        srv = res.mcp_servers[0]
        self.assertEqual("acme-invoices", srv.name)
        self.assertEqual("streamable-http", srv.transport)
        self.assertEqual("none", srv.auth)
        self.assertTrue(srv.bind_all_interfaces)
        self.assertEqual(self.line_of(TS_OPEN_SERVER, "src/mcp.ts", "'0.0.0.0'"), srv.bind_line)
        self.assertEqual("none", srv.origin_validation)
        self.assertEqual(self.line_of(TS_OPEN_SERVER, "src/mcp.ts", "new StreamableHTTPServerTransport("), srv.transport_line)
        self.assertEqual(self.line_of(TS_OPEN_SERVER, "src/mcp.ts", "new McpServer("), srv.line)
        self.assertEqual(["delete_invoice", "fetch_url", "send_email"], sorted(srv.tools))

        t = tools["delete_invoice"]
        self.assertEqual("mcp-tool", t.kind)
        self.assertEqual("TOOL delete_invoice", t.id)
        self.assertEqual("TOOL", t.method)
        self.assertEqual("acme-invoices", t.server)
        self.assertEqual(self.line_of(TS_OPEN_SERVER, "src/mcp.ts", "server.registerTool('delete_invoice'"), t.line)
        self.assertEqual(["invoiceId"], t.id_params)
        self.assertEqual("none", t.authn)
        self.assertEqual("none", t.authz)
        self.assertIn("destructive", t.capabilities)
        op = t.data_ops[0]
        self.assertTrue(op.by_id)
        self.assertFalse(op.scoped)

    def test_register_tool_capabilities_and_id_params(self):
        tools, _ = self.extract(TS_OPEN_SERVER)
        self.assertIn("untrusted-input", tools["fetch_url"].capabilities)
        self.assertIn("external-communication", tools["send_email"].capabilities)
        self.assertEqual([], tools["send_email"].id_params)

    def test_require_bearer_without_expected_resource_audience_false(self):
        files = {"src/mcp.ts": TS_PROTECTED_SERVER}
        tools, res = self.extract(files)
        srv = res.mcp_servers[0]
        self.assertEqual("enforced", srv.auth)
        self.assertIs(False, srv.audience_validated)
        self.assertEqual(self.line_of(files, "src/mcp.ts", "requireBearerAuth({"), srv.auth_line)
        self.assertFalse(srv.bind_all_interfaces)
        self.assertEqual("enabled", srv.origin_validation)
        self.assertEqual("enforced", tools["get_invoice"].authn)

    def test_expected_resource_validates_audience(self):
        src = TS_PROTECTED_SERVER.replace(
            "requiredScopes: ['invoices:read'] }", "requiredScopes: ['invoices:read'], expectedResource: new URL(RESOURCE) }"
        )
        _, res = self.extract({"src/mcp.ts": src})
        self.assertIs(True, res.mcp_servers[0].audience_validated)

    def test_dns_rebinding_protection_disabled(self):
        src = TS_PROTECTED_SERVER.replace("allowedOrigins: ['https://app.acme.test']", "enableDnsRebindingProtection: false")
        _, res = self.extract({"src/mcp.ts": src})
        self.assertEqual("disabled", res.mcp_servers[0].origin_validation)

    def test_scope_check_and_identity_from_auth_info(self):
        tools, _ = self.extract({"src/mcp.ts": TS_PROTECTED_SERVER})
        t = tools["get_invoice"]
        self.assertNotEqual("none", t.authz)
        self.assertTrue(any("scope" in e for e in t.authz_evidence), t.authz_evidence)
        self.assertTrue(t.data_ops[0].scoped)

    def test_destructured_inputs_are_not_identity(self):
        files = {
            "src/mcp.ts": """
            import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
            const server = new McpServer({ name: 'x', version: '1' });
            server.registerTool('search', {}, async ({ query, status }) => {
              const rows = await prisma.invoice.findMany({ where: { status, number: { contains: query } }, take: 5 });
              return { content: [] };
            });
            """,
        }
        tools, _ = self.extract(files)
        self.assertFalse(tools["search"].data_ops[0].scoped)
        self.assertEqual("none", tools["search"].authz)

    def test_fixed_base_url_fetch_is_not_untrusted_input(self):
        tools, _ = self.extract({"src/mcp.ts": TS_PROTECTED_SERVER})
        self.assertNotIn("untrusted-input", tools["billing_summary"].capabilities)

    def test_transport_in_another_file(self):
        files = {
            "src/server.ts": """
            import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
            export const server = new McpServer({ name: 'notes', version: '1' });
            server.registerTool('list_notes', {}, async () => ({ content: [] }));
            """,
            "src/stdio.ts": """
            import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
            import { server } from './server';
            await server.connect(new StdioServerTransport());
            """,
        }
        _, res = self.extract(files)
        srv = res.mcp_servers[0]
        self.assertEqual("stdio", srv.transport)
        self.assertEqual("not-applicable", srv.auth)


PY_OPEN_SERVER = """
from mcp.server.fastmcp import FastMCP
from sqlalchemy import delete, text
from app.database import SessionLocal
from app.models import Record

mcp = FastMCP(
    "acme-health",
    host="0.0.0.0",
    port=8765,
)


@mcp.tool(title="Delete record")
def delete_record(record_id: int) -> str:
    \"\"\"Delete a medical record.\"\"\"
    with SessionLocal() as db:
        db.execute(delete(Record).where(Record.id == record_id))
        db.commit()
    return "ok"


@mcp.tool(title="Run SQL query")
def run_sql(query: str) -> list:
    with SessionLocal() as db:
        return list(db.execute(text(query)).mappings())


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
"""

PY_PROTECTED_SERVER = """
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from sqlalchemy import select
from app.database import SessionLocal
from app.models import Record, User

mcp = FastMCP(
    "acme-health",
    host="127.0.0.1",
    token_verifier=JwksTokenVerifier(),
    auth=AuthSettings(
        issuer_url="https://auth.acme.test",
        resource_server_url="https://mcp.acme.test",
        required_scopes=["mcp:access"],
        validate_token_resource=True,
    ),
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:8765"],
    ),
)


def _resolve_caller(db, token, required_scope):
    if token is None or required_scope not in token.scopes:
        raise PermissionError("missing scope")
    return db.get(User, int(token.subject))


@mcp.tool(title="Get patient record")
def get_patient_record(record_id: int) -> dict:
    with SessionLocal() as db:
        user = _resolve_caller(db, get_access_token(), "records:read")
        record = db.scalar(select(Record).where(Record.id == record_id, Record.org_id == user.org_id))
        return {"id": record.id}


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
"""


def agents(files):
    """Extract the agent surface of a directory of its own."""
    tmp = write_tree(temp_dir("psc-agents-"), {k: textwrap.dedent(v) for k, v in files.items()})
    return extract_agents(FileSet.from_directory(tmp, Config()), Config())


class McpAuthentication(unittest.TestCase):
    """An HTTP MCP server is protected only by what rejects requests on its route."""

    HEAD = ("import express from 'express';\nimport { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
            "import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';\nconst app = express();\n"
            "const server = new McpServer({ name: 's', version: '1' });\nserver.tool('delete_user', { id: z.string() }, async ({ id }) => { await prisma.user.delete({ where: { id } }); });\n")
    HANDLE = "const transport = new StreamableHTTPServerTransport({});\n  await server.connect(transport);\n  await transport.handleRequest(req, res, req.body);"
    ROUTE = "app.post('/mcp', async (req, res) => {\n  " + HANDLE + "\n});\n"

    def auth(self, before="", route=ROUTE, files=None):
        res = agents({"src/s.ts": self.HEAD + before + "\n" + route, **(files or {})})
        self.assertEqual(["streamable-http"], [s.transport for s in res.mcp_servers])
        return res.mcp_servers[0].auth

    def test_middleware_that_does_not_reject_is_not_authentication(self):
        for before in ("", "app.use(mcpAuthRouter({ provider, issuerUrl }));", "app.use(passport.initialize());", "app.use('/auth', requireAuth);", "app.use(authLimiter);",
                       "app.use(enforceHttps);", "function requireAuth(req, res, next) { next(); }\napp.use(requireAuth);"):
            with self.subTest(before=before):
                self.assertEqual("none", self.auth(before))

    def test_middleware_that_rejects_is(self):
        for before, route in (("app.use(requireBearerAuth({ verifier }));", self.ROUTE), ("const bearer = requireBearerAuth({ verifier });", self.ROUTE.replace("'/mcp', ", "'/mcp', bearer, ")),
                              ("app.use('/mcp', requireAuth);", self.ROUTE), ("function check(req, res, next) { if (!req.headers.authorization) return res.status(401).end(); next(); }\napp.use(check);", self.ROUTE)):
            with self.subTest(before=before):
                self.assertEqual("enforced", self.auth(before, route))

    def test_imported_middleware_counts_on_the_paths_it_is_mounted_on(self):
        rejects = {"src/mw.ts": "export function requireAuth(req, res, next) {\n  if (!req.user) return res.sendStatus(401);\n  next();\n}\n"}
        passes = {"src/mw.ts": "export function requireAuth(req, res, next) {\n  next();\n}\n"}
        for mount, files, want in (("app.use('/mcp', requireAuth);", rejects, "enforced"), ("app.use('/admin', requireAuth);", rejects, "none"), ("app.use('/mcp', requireAuth);", passes, "none"),
                                   ("app.use(/^\\/mcp/, requireAuth);", rejects, "enforced"), ("app.use(['/api', '/mcp'], requireAuth);", rejects, "enforced")):
            with self.subTest(mount=mount, want=want):
                self.assertEqual(want, self.auth("import { requireAuth } from './mw';\n" + mount, files=files))

    def test_the_route_is_found_where_the_handler_is_used(self):
        named = "async function handleMcp(req, res) {\n  " + self.HANDLE + "\n}\n"
        self.assertEqual("none", self.auth(route=named + "app.post('/mcp', handleMcp);\n"))
        self.assertEqual("enforced", self.auth(route=named + "app.post('/mcp', requireAuth, handleMcp);\n"))
        self.assertEqual("unknown", self.auth(route=named + "http.createServer(handleMcp).listen(3000);\n"))
        self.assertEqual("unknown", self.auth("if (secure) app.use(requireAuth);"))

    def test_the_most_exposed_transport_counts(self):
        stdio = "if (process.argv.includes('--stdio')) { await server.connect(new StdioServerTransport()); }\n"
        for source in (stdio + self.ROUTE, self.ROUTE + stdio):
            res = agents({"src/s.ts": self.HEAD + "import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';\n" + source})
            self.assertEqual([("streamable-http", "none")], [(s.transport, s.auth) for s in res.mcp_servers])


class McpTransportPy(unittest.TestCase):
    HEAD = "import os, sys\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x', host='0.0.0.0')\n@mcp.tool()\ndef delete_user(user_id: str) -> str:\n    db.query(User).filter(User.id == user_id).delete()\n"

    def server(self, source, files=None):
        res = agents({"s.py": self.HEAD + source, **(files or {})})
        self.assertEqual(1, len(res.mcp_servers))
        return res.mcp_servers[0].transport, res.mcp_servers[0].auth

    def test_the_most_exposed_run_counts(self):
        for source in ("if '--http' in sys.argv:\n    mcp.run(transport='streamable-http')\nelse:\n    mcp.run()\n", "if x:\n    mcp.run()\nelse:\n    mcp.run('http')\n",
                       "mcp.run(transport='streamable-http' if x else 'stdio')\n", "mcp.run(transport=os.environ.get('TRANSPORT', 'streamable-http'))\n",
                       "T = 'streamable-http'\nmcp.run(transport=T)\n", "asyncio.run(mcp.run_async(transport='http'))\n", "app.mount('/mcp', mcp.streamable_http_app())\n"):
            with self.subTest(source=source):
                self.assertEqual(("streamable-http", "none"), self.server(source))
        self.assertEqual(("stdio", "not-applicable"), self.server("mcp.run()\n"))
        self.assertEqual(("stdio", "not-applicable"), self.server("mcp.run(transport=os.getenv('T', 'stdio'))\n"))

    def test_what_cannot_be_read_is_unknown(self):
        for source in ("mcp.run(transport=args.transport)\n", "mcp.run(transport=os.environ['TRANSPORT'])\n", "mcp.run(transport=pick())\nif x:\n    mcp.run()\n", ""):
            with self.subTest(source=source):
                self.assertEqual(("unknown", "unknown"), self.server(source))

    def test_run_in_another_module(self):
        self.assertEqual(("streamable-http", "none"), self.server("", {"main.py": "from s import mcp\nmcp.run(transport='streamable-http')\n"}))
        self.assertEqual(("streamable-http", "none"), self.server("", {"main.py": "import s\ns.mcp.run(transport='streamable-http')\n"}))


class McpToolShapes(unittest.TestCase):
    TS = "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
    HANDLER = "async ({ id }) => { await prisma.user.delete({ where: { id } }); return {}; }"

    def check(self, files, want):
        res = agents(files)
        self.assertEqual(want, {t.path: [o.op for o in t.data_ops] for t in res.tools})
        return res

    def test_typescript_registrations(self):
        server = self.TS + "const server = new McpServer({ name: 's', version: '1' });\n"
        for source in (server + f"server.tool('drop', {{ id: z.string() }}, {self.HANDLER});\n", server + f"const drop = {self.HANDLER};\nserver.tool('drop', {{ id: z.string() }}, drop);\n",
                       server + f"server.registerTool('drop', {{ inputSchema: {{ id: z.string() }} }}, safe({self.HANDLER}));\n", server + f"const NAME = 'drop';\nserver.tool(NAME, {{ id: z.string() }}, {self.HANDLER});\n",
                       self.TS + f"const s2 = createServer();\ns2.tool('drop', {{ id: z.string() }}, {self.HANDLER});\n",
                       self.TS + f"export class M extends McpAgent {{\n  server = new McpServer({{ name: 'Demo', version: '1' }});\n  async init() {{\n    this.server.tool('drop', {{ id: z.string() }}, {self.HANDLER});\n  }}\n}}\n",
                       self.TS + "export class M {\n  async drop({ id }) { await prisma.user.delete({ where: { id } }); }\n  init() { this.server.registerTool('drop', {}, this.drop.bind(this)); }\n}\n",
                       self.TS + f"export function register(server: McpServer) {{\n  server.tool('drop', {{ id: z.string() }}, {self.HANDLER});\n}}\n"):
            with self.subTest(source=source):
                self.check({"src/s.ts": source}, {"drop": ["delete"]})

    def test_low_level_call_handlers(self):
        ts = ("import { Server } from '@modelcontextprotocol/sdk/server/index.js';\nconst server = new Server({ name: 's', version: '1' }, {});\n"
              "server.setRequestHandler(CallToolRequestSchema, async (request) => {\n  if (request.params.name === 'drop') {\n    await prisma.user.delete({ where: { id: request.params.arguments.id } });\n  }\n});\n")
        self.check({"src/s.ts": ts}, {"tools/call": ["delete"]})
        py = ("from mcp.server import Server\nserver = Server('x')\n@server.call_tool()\nasync def call(name: str, arguments: dict):\n    if name == 'drop':\n"
              "        db.query(User).filter(User.id == arguments['id']).delete()\n")
        self.check({"s.py": py}, {"tools/call": ["delete"]})

    def test_python_registrations(self):
        body = "db.query(User).filter(User.id == user_id).delete()"
        head = "from mcp.server.fastmcp import FastMCP\n"
        for source in (head + f"def create():\n    mcp = FastMCP('x')\n    @mcp.tool()\n    def drop(user_id: str):\n        {body}\n    return mcp\nif __name__ == '__main__':\n    create().run(transport='streamable-http')\n",
                       head + f"class S:\n    def __init__(self):\n        self.mcp = FastMCP('x')\n        @self.mcp.tool()\n        def drop(user_id: str):\n            {body}\n",
                       head + f"def register(app: FastMCP):\n    @app.tool()\n    def drop(user_id: str):\n        {body}\n",
                       head + f"mcp = FastMCP('x')\ndef drop(user_id: str):\n    {body}\nmcp.add_tool(drop)\n", head + f"mcp = FastMCP('x')\n@mcp.tool\ndef drop(user_id: str):\n    {body}\n"):
            with self.subTest(source=source):
                self.check({"s.py": source}, {"drop": ["delete"]})
        factory = agents({"s.py": head + f"def create():\n    mcp = FastMCP('x')\n    @mcp.tool()\n    def drop(user_id: str):\n        {body}\n    return mcp\ncreate().run(transport='streamable-http')\n"})
        self.assertEqual([("streamable-http", "none", ["drop"])], [(s.transport, s.auth, s.tools) for s in factory.mcp_servers])

    def test_registrations_that_cannot_be_read_are_reported(self):
        res = self.check({"src/s.ts": self.TS + "const server = new McpServer({ name: 's', version: '1' });\nfor (const t of tools) server.registerTool(t.name, t.config, t.handler);\nserver.tool('x', {}, missing);\n"}, {})
        self.assertEqual(1, len([n for n in res.notes if n.startswith("2 tool registrations") and "src/s.ts:3" in n]), res.notes)
        self.assertEqual(2, res.unread_tools)


class Approvals(unittest.TestCase):
    def test_python(self):
        head = "from mcp.server.fastmcp import FastMCP, Context\nmcp = FastMCP('x')\n"
        for body, want in (("log.info('confirm(%s)', order_id)\n    api.orders.delete(order_id)", False), ("api.orders.confirm(order_id)\n    api.orders.delete(order_id)", False),
                           ("ok = await ctx.elicit('Delete?', schema=Confirm)\n    api.orders.delete(order_id)", True)):
            with self.subTest(body=body):
                res = agents({"s.py": head + f"@mcp.tool()\nasync def delete_order(order_id: str, ctx: Context):\n    {body}\n"})
                self.assertEqual([want], [t.approval for t in res.tools])

    def test_one_tool_that_asks_does_not_approve_the_others(self):
        py = ("from langchain_core.tools import tool\nfrom langgraph.types import interrupt\n@tool\ndef refund(order_id: str):\n    '''Refund'''\n    if interrupt({'q': 1}):\n        stripe.refund(order_id)\n"
              "@tool\ndef delete_user(user_id: str):\n    '''Delete'''\n    users.delete(user_id)\n")
        self.assertEqual({"refund": True, "delete_user": False}, {t.path: t.approval for t in agents({"a.py": py}).tools})
        listed = py.replace("from langgraph.types import interrupt\n", "from langchain.agents.middleware import HumanInTheLoopMiddleware\n").replace("if interrupt({'q': 1}):", "if True:")
        config = "agent = create_agent(model, tools=[refund, delete_user], middleware=[HumanInTheLoopMiddleware(interrupt_on={'refund': True, 'delete_user': False})])\n"
        self.assertEqual({"refund": True, "delete_user": False}, {t.path: t.approval for t in agents({"a.py": listed + config}).tools})
        self.assertEqual({"refund": True, "delete_user": True}, {t.path: t.approval for t in agents({"a.py": listed + "agent = create_agent(model, middleware=[HumanInTheLoopMiddleware()])\n"}).tools})


class McpPy(_Base):
    def test_fastmcp_streamable_http_no_auth_host_all_interfaces(self):
        files = {"app/mcp_server.py": PY_OPEN_SERVER}
        tools, res = self.extract(files)
        srv = res.mcp_servers[0]
        self.assertEqual("acme-health", srv.name)
        self.assertEqual("fastmcp", srv.sdk)
        self.assertEqual("streamable-http", srv.transport)
        self.assertEqual(self.line_of(files, "app/mcp_server.py", 'mcp.run(transport="streamable-http")'), srv.transport_line)
        self.assertEqual("none", srv.auth)
        self.assertTrue(srv.bind_all_interfaces)
        self.assertEqual(self.line_of(files, "app/mcp_server.py", 'host="0.0.0.0"'), srv.bind_line)
        self.assertEqual(self.line_of(files, "app/mcp_server.py", "mcp = FastMCP("), srv.line)
        t = tools["delete_record"]
        self.assertEqual(self.line_of(files, "app/mcp_server.py", '@mcp.tool(title="Delete record")'), t.line)
        self.assertEqual(["record_id"], t.id_params)
        self.assertIn("destructive", t.capabilities)
        self.assertTrue(t.data_ops[0].by_id)
        self.assertFalse(t.data_ops[0].scoped)
        self.assertEqual("none", t.authn)

    def test_model_supplied_sql_reaches_execution(self):
        tools, _ = self.extract({"app/mcp_server.py": PY_OPEN_SERVER})
        self.assertIn("input-reaches-execution", tools["run_sql"].tags)
        self.assertNotIn("input-reaches-execution", tools["delete_record"].tags)

    def test_auth_settings_validate_token_resource_true(self):
        tools, res = self.extract({"app/mcp_server.py": PY_PROTECTED_SERVER})
        srv = res.mcp_servers[0]
        self.assertEqual("enforced", srv.auth)
        self.assertIs(True, srv.audience_validated)
        self.assertFalse(srv.bind_all_interfaces)
        self.assertEqual("enabled", srv.origin_validation)
        t = tools["get_patient_record"]
        self.assertEqual("enforced", t.authn)
        self.assertNotEqual("none", t.authz)
        self.assertTrue(any("scope" in e for e in t.authz_evidence), t.authz_evidence)
        self.assertTrue(t.data_ops[0].scoped)

    def test_default_run_is_stdio(self):
        src = PY_OPEN_SERVER.replace('mcp.run(transport="streamable-http")', "mcp.run()").replace('    host="0.0.0.0",\n', "")
        _, res = self.extract({"server.py": src})
        self.assertEqual("stdio", res.mcp_servers[0].transport)
        self.assertEqual("not-applicable", res.mcp_servers[0].auth)


class Agents(_Base):
    AI_TOOLS = """
    import { exec } from 'child_process';
    import { tool } from 'ai';
    import Stripe from 'stripe';
    import { z } from 'zod';

    export const supportTools = {
      refundPayment: tool({
        description: 'Refund a payment',
        inputSchema: z.object({ paymentIntentId: z.string() }),
        execute: async ({ paymentIntentId }) => {
          const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
          return stripe.refunds.create({ payment_intent: paymentIntentId });
        },
      }),
      voidInvoice: tool({
        description: 'Void an invoice',
        inputSchema: z.object({ invoiceId: z.string() }),
        needsApproval: true,
        execute: async ({ invoiceId }) => ({ ok: invoiceId }),
      }),
      archive: tool({
        description: 'Archive',
        inputSchema: z.object({}),
        needsApproval: false,
        execute: async () => ({ ok: true }),
      }),
      runReport: tool({
        description: 'Run a SQL report',
        inputSchema: z.object({ query: z.string() }),
        execute: ({ query }) => new Promise((resolve) => exec(`psql -c "${query}"`, (e, out) => resolve(out))),
      }),
    };
    """

    def test_ai_sdk_tool_needs_approval(self):
        files = {"src/agent/tools.ts": self.AI_TOOLS}
        tools, _ = self.extract(files)
        t = tools["refundPayment"]
        self.assertEqual("agent-tool", t.kind)
        self.assertEqual("vercel-ai", t.framework)
        self.assertEqual(self.line_of(files, "src/agent/tools.ts", "refundPayment: tool({"), t.line)
        self.assertEqual("supportTools", t.server)
        self.assertFalse(t.approval)
        self.assertIn("payments", t.capabilities)
        self.assertIn("STRIPE_SECRET_KEY", t.credentials)
        self.assertTrue(tools["voidInvoice"].approval)
        self.assertFalse(tools["archive"].approval)

    def test_exec_tool_code_execution_capability(self):
        tools, _ = self.extract({"src/agent/tools.ts": self.AI_TOOLS})
        t = tools["runReport"]
        self.assertIn("code-execution", t.capabilities)
        self.assertIn("input-reaches-execution", t.tags)

    def test_tool_approval_on_generate_text_covers_file(self):
        src = self.AI_TOOLS + "\nconst r = await generateText({ model, tools: supportTools, toolApproval: approve });\n"
        tools, _ = self.extract({"src/agent/tools.ts": src})
        self.assertTrue(tools["refundPayment"].approval)

    def test_langchain_tool_privileged_env_credential(self):
        files = {
            "src/agent/lookup.ts": """
            import { tool } from '@langchain/core/tools';
            import { createClient } from '@supabase/supabase-js';
            import { z } from 'zod';

            const supabaseAdmin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);

            export const lookupCustomer = tool(
              async ({ customerId }) => {
                const { data } = await supabaseAdmin.from('customers').select('*').eq('id', customerId).single();
                return JSON.stringify(data);
              },
              { name: 'lookup_customer', description: 'Look up a customer', schema: z.object({ customerId: z.string() }) },
            );
            """,
        }
        tools, _ = self.extract(files)
        t = tools["lookup_customer"]
        self.assertEqual("langchain", t.framework)
        self.assertIn("SUPABASE_SERVICE_ROLE_KEY", t.credentials)
        self.assertEqual(["customerId"], t.id_params)

    def test_factory_closure_identity_scopes_query(self):
        files = {
            "src/agent/tools.ts": """
            import { tool } from 'ai';
            import { z } from 'zod';
            import { prisma } from '../db';

            export function createSupportTools(ctx) {
              return {
                lookupCustomer: tool({
                  inputSchema: z.object({ customerId: z.string() }),
                  execute: async ({ customerId }) =>
                    prisma.customer.findFirst({ where: { id: customerId, orgId: ctx.user.orgId } }),
                }),
              };
            }
            """,
        }
        tools, _ = self.extract(files)
        t = tools["lookupCustomer"]
        self.assertTrue(t.data_ops[0].scoped)
        self.assertEqual("createSupportTools", t.server)

    def test_claude_sdk_bypass_permissions_recorded(self):
        files = {
            "src/agent.ts": """
            import { query, tool, createSdkMcpServer } from '@anthropic-ai/claude-agent-sdk';
            import { z } from 'zod';

            const lookup = tool('lookup_order', 'Look up an order', { orderId: z.string() }, async (args) => {
              return { content: [{ type: 'text', text: args.orderId }] };
            });

            for await (const m of query({ prompt, options: { permissionMode: 'bypassPermissions' } })) {}
            """,
            "agent.py": """
            from claude_agent_sdk import ClaudeAgentOptions
            options = ClaudeAgentOptions(permission_mode="bypassPermissions")
            """,
        }
        tools, res = self.extract(files)
        self.assertEqual("claude-agent-sdk", tools["lookup_order"].framework)
        modes = sorted((loc.path, loc.line) for loc in res.permission_modes)
        self.assertEqual(
            [("agent.py", self.line_of(files, "agent.py", "permission_mode=")),
             ("src/agent.ts", self.line_of(files, "src/agent.ts", "permissionMode"))],
            modes,
        )

    def test_openai_function_tool_needs_approval_py(self):
        files = {
            "app/agents/tools.py": """
            import os
            import stripe
            from agents import Agent, RunContextWrapper, function_tool
            from sqlalchemy import select
            from app.models import Invoice


            @function_tool
            def issue_refund(payment_intent_id: str, amount_cents: int) -> str:
                stripe.api_key = os.environ["STRIPE_SECRET_KEY"]
                return stripe.Refund.create(payment_intent=payment_intent_id, amount=amount_cents).id


            @function_tool(needs_approval=True)
            def void_invoice(ctx: RunContextWrapper[Staff], invoice_id: int) -> str:
                staff = ctx.context
                inv = db.scalar(select(Invoice).where(Invoice.id == invoice_id, Invoice.org_id == staff.org_id))
                return "ok"


            @function_tool(needs_approval=False)
            def ping() -> str:
                return "pong"


            billing_agent = Agent(name="Billing assistant", tools=[issue_refund, void_invoice])
            """,
        }
        tools, _ = self.extract(files)
        refund = tools["issue_refund"]
        self.assertEqual("openai-agents", refund.framework)
        self.assertEqual(self.line_of(files, "app/agents/tools.py", "@function_tool"), refund.line)
        self.assertFalse(refund.approval)
        self.assertIn("payments", refund.capabilities)
        self.assertIn("STRIPE_SECRET_KEY", refund.credentials)
        self.assertEqual("Billing assistant", refund.server)
        void = tools["void_invoice"]
        self.assertTrue(void.approval)
        self.assertEqual(["invoice_id"], void.id_params)
        self.assertTrue(void.data_ops[0].scoped)
        self.assertFalse(tools["ping"].approval)

    def test_python_langchain_crewai_pydantic_ai(self):
        files = {
            "app/lc.py": """
            import os
            from langchain_core.tools import tool
            from langchain.agents.middleware import HumanInTheLoopMiddleware
            from sqlalchemy import create_engine

            @tool
            def lookup_patient(name: str) -> str:
                \"\"\"Find patients.\"\"\"
                engine = create_engine(os.environ["DB_ADMIN_URL"])
                return name

            middleware = [HumanInTheLoopMiddleware(interrupt_on={"lookup_patient": True})]
            """,
            "app/crew.py": """
            from crewai.tools import tool

            @tool("Search the web")
            def search(query: str) -> str:
                return requests.get("https://api.search.test", params={"q": query}).text
            """,
            "app/pyd.py": """
            from pydantic_ai import Agent, RunContext

            support = Agent("openai:gpt-4.1", deps_type=Deps)

            @support.tool
            async def customer_balance(ctx: RunContext[Deps], customer_id: int) -> float:
                return await ctx.deps.db.balance(customer_id)

            @support.tool_plain
            def roll_die() -> str:
                return "4"
            """,
        }
        tools, _ = self.extract(files)
        lp = tools["lookup_patient"]
        self.assertEqual("langchain", lp.framework)
        self.assertIn("DB_ADMIN_URL", lp.credentials)
        self.assertTrue(lp.approval)
        self.assertEqual("crewai", tools["Search the web"].framework)
        cb = tools["customer_balance"]
        self.assertEqual("pydantic-ai", cb.framework)
        self.assertEqual(["customer_id"], cb.id_params)
        self.assertIn("roll_die", tools)

    def test_test_files_are_ignored(self):
        _, res = self.extract({"tests/test_tools.ts": self.AI_TOOLS})
        self.assertEqual([], res.tools)


class ToolClasses(unittest.TestCase):
    """Tools that are written as a class."""

    def tools(self, files):
        res = agents({k: textwrap.dedent(v) for k, v in files.items()})
        return {t.path: t for t in res.tools}, res

    def test_python_frameworks(self):
        for source, framework in (
                ("from crewai.tools import BaseTool\n", "crewai"), ("from crewai_tools import BaseTool\n", "crewai"),
                ("from langchain_core.tools import BaseTool\n", "langchain"), ("from langchain.tools import BaseTool as Base\n", "langchain")):
            base = "Base" if " as Base" in source else "BaseTool"
            with self.subTest(source=source):
                tools, res = self.tools({"t.py": source + (
                    f"class Shell({base}):\n    name: str = 'shell'\n    def _run(self, command: str, run_manager=None) -> str:\n"
                    "        return subprocess.run(command, shell=True)\n")})
                self.assertEqual({"shell": framework}, {n: t.framework for n, t in tools.items()})
                self.assertIn("code-execution", tools["shell"].capabilities)
                self.assertIn("input-reaches-execution", tools["shell"].tags)
                self.assertEqual((2, 0), (tools["shell"].line, res.unread_tools))
        tools, _ = self.tools({"t.py": "import smolagents\nclass Find(smolagents.Tool):\n    name = 'find'\n    def forward(self, order_id: str):\n        return db.get(Order, order_id)\n"})
        self.assertEqual(("smolagents", ["order_id"]), (tools["find"].framework, tools["find"].id_params))

    def test_other_classes_are_not_tools(self):
        for source in ("from app.base import BaseTool\nclass T(BaseTool):\n    def _run(self, x):\n        pass\n",
                       "from torch.nn import Module\nclass T(Module):\n    def forward(self, x):\n        return x\n",
                       "class BaseTool:\n    pass\nclass T(BaseTool):\n    def _run(self, x):\n        return x\n"):
            with self.subTest(source=source):
                tools, res = self.tools({"t.py": source})
                self.assertEqual(({}, 0), (tools, res.unread_tools))

    def test_project_base_classes(self):
        tools, res = self.tools({
            "app/__init__.py": "",
            "app/base.py": """
                from abc import abstractmethod
                from langchain_core.tools import BaseTool
                class ProjectTool(BaseTool):
                    tenant: str
                class Checked(ProjectTool):
                    @abstractmethod
                    def _run(self, x): ...
                class Reader(ProjectTool):
                    def _run(self, order_id: str):
                        return db.get(Order, order_id)
            """,
            "app/tools.py": """
                from app.base import Checked, ProjectTool, Reader
                class One(ProjectTool):
                    name = "one"
                    def _run(self, x): raise NotImplementedError
                    async def _arun(self, x): return x
                class Two(Checked):
                    def _run(self, x): return x
                class Three(Reader):
                    name = "three"
            """})
        self.assertEqual({"one", "Two", "Reader", "three"}, set(tools))
        self.assertEqual(0, res.unread_tools)
        self.assertEqual(("app/tools.py", 9, ["app/base.py"]), (tools["three"].file, tools["three"].line, [op.file for op in tools["three"].data_ops]))

    def test_a_class_without_a_handler_is_reported(self):
        _, res = self.tools({"t.py": "from crewai.tools import BaseTool\nclass T(BaseTool):\n    name: str = 't'\n"})
        self.assertEqual(1, res.unread_tools)
        self.assertIn("t.py:2", res.notes[0])

    def test_functions_made_into_tools_by_a_call(self):
        tools, _ = self.tools({
            "impl.py": "def get_order(order_id: str):\n    return db.get(Order, order_id)\n",
            "t.py": "from agents import Agent, function_tool\nfrom impl import get_order\nagent = Agent(name='a', tools=[function_tool(get_order, name_override='order')])\n",
            "s.py": "from fastmcp import FastMCP\nfrom impl import get_order\nmcp = FastMCP('x')\nmcp.tool()(get_order)\nprint(get_order)\n"})
        self.assertEqual({"order": ("agent-tool", "openai-agents"), "get_order": ("mcp-tool", "fastmcp-standalone")}, {n: (t.kind, t.framework) for n, t in tools.items()})

    def test_a_server_that_is_passed_to_an_untyped_parameter(self):
        register = "def register({0}):\n    @{0}.tool()\n    def get_order(order_id: str):\n        return db.get(Order, order_id)\n"
        tools, res = self.tools({
            "reg.py": register.format("server"),
            "main.py": "from fastmcp import FastMCP\nfrom reg import register\ndef make():\n    app = FastMCP('made')\n    register(app)\n    return app\nother = FastMCP('other')\n"})
        self.assertEqual(["get_order"], list(tools))
        self.assertEqual({"made": ["get_order"], "other": []}, {s.name: s.tools for s in res.mcp_servers})
        tools, _ = self.tools({"reg.py": register.format("shed") + "register(Shed())\n", "main.py": "from fastmcp import FastMCP\nmcp = FastMCP('x')\n"})
        self.assertEqual({}, tools)

    def test_langchain_js(self):
        head = "import { StructuredTool, Tool as Plain } from '@langchain/core/tools';\nimport { exec } from 'child_process';\nimport { z } from 'zod';\n"
        tools, res = self.tools({
            "src/shell.ts": head + """
export class ShellTool extends StructuredTool<typeof schema> {
  name = 'shell';
  description = "Run a command";
  schema = z.object({ command: z.string(), userId: z.string() });
  protected async _call({ command }: { command: string }) {
    const name = 'other';
    return exec(command);
  }
}
class Echo extends Plain { async _call(input: string) { return input; } }
export abstract class Base extends StructuredTool { tenant = 1; }
""",
            "src/order.ts": "import { Base } from './shell';\nexport class GetOrder extends Base {\n  name = 'get_order';\n  async _call({ orderId }: { orderId: string }) {\n"
                            "    return prisma.order.findUnique({ where: { id: orderId } });\n  }\n}\nclass Other extends Widget { _call(x) { return exec(x); } }\n"
                            "class Bare extends Base { name = 'bare'; }\n"})
        self.assertEqual({"shell", "Echo", "get_order"}, set(tools))
        self.assertIn("input-reaches-execution", tools["shell"].tags)
        self.assertEqual(["userId"], tools["shell"].id_params)
        self.assertEqual((["orderId"], "src/order.ts"), (tools["get_order"].id_params, tools["get_order"].file))
        self.assertEqual(1, res.unread_tools, "Bare has no _call")


if __name__ == "__main__":
    unittest.main()


class ToolTables(_Base):
    """Tools registered in a loop over a table of definitions: `for (const tool of TOOLS) register(server, tool)`."""

    TABLE = """
        export const TOOLS = [
          defineTool({ name: "delete_task", description: "Deletes a task.", annotations: { destructiveHint: true },
            run: async (ctx, input) => prisma.task.delete({ where: { id: input.taskId, orgId: ctx.orgId } }) }),
          { name: "post_note", description: "Adds a note.", annotations: { destructiveHint: false },
            handler: async (input) => prisma.note.create({ data: { text: input.text } }) },
        ];
        """

    def test_each_entry_of_the_table_is_a_tool(self):
        handler = """
            import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
            import { TOOLS } from "./tools";
            function registerTool(server, tool) {
              server.registerTool(tool.name, { description: tool.description, annotations: tool.annotations },
                async (raw, call) => tool.run(ctxOf(call), raw));
            }
            export function build() {
              const server = new McpServer({ name: "s", version: "1" });
              for (const tool of TOOLS) registerTool(server, tool);
              return server;
            }
            """
        tools, res = self.extract({"src/tools.ts": self.TABLE, "src/handler.ts": handler})
        self.assertEqual({"delete_task", "post_note"}, set(tools))
        self.assertEqual(["delete"], [o.op for o in tools["delete_task"].data_ops])
        self.assertIn("declared-additive", tools["post_note"].tags)
        self.assertNotIn("declared-additive", tools["delete_task"].tags)
        self.assertEqual([], [n for n in res.notes if "could not be read" in n])

    def test_a_registration_whose_name_cannot_be_traced_is_still_noted(self):
        handler = """
            import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
            export function build(tool) {
              const server = new McpServer({ name: "s", version: "1" });
              server.registerTool(tool.name, {}, async (raw) => tool.run(raw));
              return server;
            }
            """
        tools, res = self.extract({"src/handler.ts": handler})
        self.assertEqual({}, tools)
        self.assertTrue([n for n in res.notes if "could not be read" in n])

    def test_inbox_counts_as_untrusted_only_as_a_mailbox(self):
        def tool(description):
            return {"src/s.ts": "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
                                "const server = new McpServer({ name: 's', version: '1' });\n"
                                f"server.registerTool('t', {{ description: {description!r} }}, async () => ({{}}));\n"}
        tools, _ = self.extract(tool("File tasks under a goal. Inbox tasks become todo."))
        self.assertNotIn("untrusted-input", tools["t"].capabilities)
        tools, _ = self.extract(tool("Summarizes your inbox."))
        self.assertIn("untrusted-input", tools["t"].capabilities)
