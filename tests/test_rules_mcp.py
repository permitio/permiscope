import pathlib
import shutil
import textwrap
import unittest

from tests.helpers import hits, scan_files
from tests.test_extract_agents import PY_OPEN_SERVER, PY_PROTECTED_SERVER, TS_OPEN_SERVER, TS_PROTECTED_SERVER



def _source_line(result, finding):
    path = pathlib.Path(result.root) / finding.location.path
    lines = path.read_text(encoding="utf-8").split("\n")
    return lines[finding.location.line - 1] if 0 < finding.location.line <= len(lines) else ""


_FORWARD = """    const r = await fetch(`${BILLING_URL}/v1/customers/${customerId}`, {
      headers: { Authorization: `Bearer ${extra.authInfo?.token}` },
    });"""
assert _FORWARD in TS_PROTECTED_SERVER

TOKEN_COMMENT = TS_PROTECTED_SERVER.replace(
    _FORWARD,
    """    // never forward extra.authInfo.token in an Authorization header
    const r = await fetch(`${BILLING_URL}/v1/customers/${customerId}`, { headers: serviceHeaders() });""",
)
assert TOKEN_COMMENT != TS_PROTECTED_SERVER

TOKEN_EXCHANGE = TS_PROTECTED_SERVER.replace(
    _FORWARD,
    """    const exchanged = await fetch(`${AUTH_URL}/oauth/token`, {
      method: 'POST',
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: extra.authInfo?.token ?? '',
        subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        resource: BILLING_URL,
      }),
    }).then((x) => x.json());
    const r = await fetch(`${BILLING_URL}/v1/customers/${customerId}`, {
      headers: { Authorization: `Bearer ${exchanged.access_token}` },
    });""",
)
assert TOKEN_EXCHANGE != TS_PROTECTED_SERVER


class _Base(unittest.TestCase):
    def scan(self, files):
        result = scan_files({k: textwrap.dedent(v) for k, v in files.items()})
        self.addCleanup(shutil.rmtree, result.root, True)
        self.assertEqual([], result.coverage.rule_errors)
        return result

    def lines(self, result, rule_id):
        return [_source_line(result, f).strip() for f in hits(result, rule_id)]


class Unauthenticated(_Base):
    def test_ts_streamable_http_without_auth_is_critical_with_destructive_tool(self):
        result = self.scan(TS_OPEN_SERVER)
        found = hits(result, "PSC-MCP-001")
        self.assertEqual(1, len(found))
        self.assertIn("new StreamableHTTPServerTransport(", _source_line(result, found[0]))
        self.assertEqual("critical", found[0].severity)
        self.assertIn("delete_invoice", found[0].message)

    def test_python_fastmcp_without_auth(self):
        result = self.scan({"app/mcp_server.py": PY_OPEN_SERVER})
        self.assertEqual(['mcp.run(transport="streamable-http")'], self.lines(result, "PSC-MCP-001"))

    def test_protected_and_stdio_negative(self):
        stdio = PY_OPEN_SERVER.replace('mcp.run(transport="streamable-http")', "mcp.run()")
        result = self.scan({"src/mcp.ts": TS_PROTECTED_SERVER, "app/protected.py": PY_PROTECTED_SERVER, "app/local.py": stdio})
        self.assertEqual([], hits(result, "PSC-MCP-001"))


class TokenPassthrough(_Base):
    def test_client_token_forwarded_downstream(self):
        result = self.scan({"src/mcp.ts": TS_PROTECTED_SERVER})
        found = hits(result, "PSC-MCP-002")
        self.assertEqual(1, len(found))
        self.assertIn("extra.authInfo?.token", _source_line(result, found[0]))
        self.assertEqual("TOOL billing_summary", found[0].entrypoint)

    def test_token_exchange_negative(self):
        result = self.scan({"src/mcp.ts": TOKEN_EXCHANGE})
        self.assertEqual([], hits(result, "PSC-MCP-002"))

    def test_a_comment_about_the_token_is_not_passthrough(self):
        result = self.scan({"src/mcp.ts": TOKEN_COMMENT})
        self.assertEqual([], hits(result, "PSC-MCP-002"))

    def test_only_the_token_itself_is_an_alias(self):
        def forwards(body):
            return len(hits(self.scan({"src/mcp.ts": TS_PROTECTED_SERVER.replace(_FORWARD, body)}), "PSC-MCP-002"))
        call = "\n    const r = await fetch(`${BILLING_URL}/v1`, {\n      headers: { Authorization: `Bearer ${%s}` },\n    });"
        for body in ("    const downstream = await exchangeToken(extra.authInfo.token);" + call % "downstream",
                     "    const downstream = await getOnBehalfOfToken(extra.authInfo?.token);" + call % "downstream",
                     "    const claims = await jwtVerify(extra.authInfo.token, jwks, { audience });" + call % "await mint(claims.sub)"):
            with self.subTest(body):
                self.assertEqual(0, forwards(body))
        for body in ("    const token = extra.authInfo!.token;" + call % "token",
                     "    const auth = `Bearer ${extra.authInfo.token}`;\n    const r = await fetch(`${BILLING_URL}/v1`, {\n"
                     "      headers: { Authorization: auth },\n    });"):
            with self.subTest(body):
                self.assertEqual(1, forwards(body))

    def _forwards(self, *statements, python=False):
        """The lines reported in a tool whose body is ``statements``, with their confidence."""
        if python:
            source = ("from mcp.server.fastmcp import FastMCP\nfrom mcp.server.auth.middleware.auth_context import get_access_token\n"
                      "mcp = FastMCP('ops')\n@mcp.tool()\nasync def lookup(q: str) -> str:\n"
                      + "".join(f"    {s}\n" for s in statements) + "    return 'ok'\n")
            result = self.scan({"server.py": source})
        else:
            source = ("import { z } from 'zod';\nimport { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
                      "const server = new McpServer({ name: 'ops', version: '1.0.0' });\n"
                      "server.registerTool('lookup', { description: 'p', inputSchema: { q: z.string() } }, async ({ q }, extra) => {\n"
                      + "".join(f"  {s}\n" for s in statements) + "  return { content: [] };\n});\n")
            result = self.scan({"server.ts": source})
        return [(line, f.confidence) for line, f in zip(self.lines(result, "PSC-MCP-002"), hits(result, "PSC-MCP-002"))]

    def test_a_call_on_one_line_forwards_the_token(self):
        for line in ("const r = await fetch(`https://api.x.example?q=${q}`, { headers: { Authorization: `Bearer ${extra.authInfo.token}` } });",
                     "const headers = { Authorization: `Bearer ${extra.authInfo?.token}` };",
                     "const headers = { Authorization: 'Bearer ' + extra.authInfo.token };"):
            with self.subTest(line=line):
                self.assertEqual([(line, "high")], self._forwards(line, "await fetch(url, { headers });"))
        for line in ('r = await client.get(url, headers={"Authorization": f"Bearer {get_access_token().token}"})',
                     'headers = {"Authorization": f"Bearer {get_access_token().token}"}'):
            with self.subTest(line=line):
                self.assertEqual([(line, "high")], self._forwards(line, python=True))

    def test_a_copied_token_is_reported_where_it_is_sent(self):
        send = "await fetch(url, { headers: { Authorization: auth } });"
        for copy in ("const auth = extra.authInfo.token;", "const auth = `Bearer ${extra.authInfo.token}`;",
                     "const auth = 'Bearer ' + extra.authInfo.token;"):
            with self.subTest(copy=copy):
                self.assertEqual([(send, "high")], self._forwards(copy, send))
        send = "await fetch(url, { headers: { Authorization: caller.token } });"
        self.assertEqual([(send, "high")], self._forwards("const caller = { token: extra.authInfo.token };", send))
        send = "await fetch(url, { headers: { Authorization: caller.token } });"
        self.assertEqual([(send, "high")], self._forwards("const caller = { token: extra.authInfo.token };", send))
        send = 'await client.get(url, headers={"Authorization": auth})'
        for copy in ('auth = get_access_token().token', 'auth = f"Bearer {get_access_token().token}"',
                     'auth = "Bearer " + get_access_token().token'):
            with self.subTest(copy=copy):
                self.assertEqual([(send, "high")], self._forwards(copy, send, python=True))

    def test_a_token_that_is_checked_or_traded_on_one_line_is_not_forwarded(self):
        own = "await fetch(url, { headers: { Authorization: `Bearer ${SERVICE_TOKEN}` } });"
        for line in ("const claims = await verifyToken(extra.authInfo.token);", "const user = await loadUser(extra.authInfo.token);",
                     "const form = { grant_type: 'token-exchange', subject_token: extra.authInfo.token };"):
            with self.subTest(line=line):
                self.assertEqual([], self._forwards(line, own))

    def test_python_access_token_forwarded(self):
        src = PY_PROTECTED_SERVER.replace(
            "if __name__",
            "@mcp.tool()\n"
            "def billing_summary(customer_id: str) -> str:\n"
            "    token = get_access_token()\n"
            "    r = httpx.get(f\"{BILLING_URL}/customers/{customer_id}\", headers={\"Authorization\": f\"Bearer {token.token}\"})\n"
            "    return r.text\n\n\n"
            "if __name__",
        )
        result = self.scan({"app/mcp_server.py": src})
        self.assertEqual(1, len(hits(result, "PSC-MCP-002")))

    def test_destructured_token_alias_forwarded(self):
        src = TS_PROTECTED_SERVER.replace(_FORWARD, """    const { token: clientToken } = extra.authInfo!;
    const r = await fetch(`${BILLING_URL}/v1/customers/${customerId}`, {
      headers: { Authorization: `Bearer ${clientToken}` },
    });""")
        result = self.scan({"src/mcp.ts": src})
        found = hits(result, "PSC-MCP-002")
        self.assertEqual(["headers: { Authorization: `Bearer ${clientToken}` },"], self.lines(result, "PSC-MCP-002"))
        self.assertEqual("high", found[0].confidence)

    def test_server_copies_incoming_authorization_header_outbound(self):
        no_tool_forward = TS_PROTECTED_SERVER.replace(
            _FORWARD, "    const r = await fetch(`${BILLING_URL}/v1/customers/${customerId}`);")
        handler = "  await transport.handleRequest(req, res, req.body);"
        cases = {
            "headers: { authorization: req.headers.authorization }": 1,
            "headers: { 'x-sub': (await jwtVerify(req.headers.authorization)).sub }": 0,
            "headers: {}, body: new URLSearchParams({ subject_token: req.headers.authorization })": 0,
        }
        for options, expected in cases.items():
            with self.subTest(options):
                src = no_tool_forward.replace(
                    handler, f"  await fetch(`${{AUDIT_URL}}/events`, {{ method: 'POST', {options} }});\n{handler}")
                result = self.scan({"src/mcp.ts": src})
                found = hits(result, "PSC-MCP-002")
                self.assertEqual(expected, len(found))
                if found:
                    self.assertIn(options, _source_line(result, found[0]))
                    self.assertEqual(("medium", None), (found[0].confidence, found[0].entrypoint))


class Audience(_Base):
    def test_bearer_auth_without_audience_check(self):
        result = self.scan({"src/mcp.ts": TS_PROTECTED_SERVER})
        self.assertEqual(["const bearerAuth = requireBearerAuth({ verifier, requiredScopes: ['invoices:read'] });"],
                         self.lines(result, "PSC-MCP-003"))

    def test_mcp_audience_expected_resource_negative(self):
        for variant in (
            "requireBearerAuth({ verifier, requiredScopes: ['invoices:read'], expectedResource: new URL(MCP_URL) })",
            "requireBearerAuth({ verifier, requiredScopes: ['invoices:read'] });\n"
            "const verifier = { verifyAccessToken: async (t) => { const { payload } = await jwtVerify(t, JWKS, "
            "{ issuer: ISSUER, audience: MCP_URL }); return toAuthInfo(t, payload); } }",
            "requireBearerAuth({ verifier, requiredScopes: ['invoices:read'] });\n"
            "if (!checkResourceAllowed({ requestedResource: data.aud, configuredResource: MCP_URL })) throw new Error('aud');",
        ):
            with self.subTest(variant=variant[:60]):
                src = TS_PROTECTED_SERVER.replace("requireBearerAuth({ verifier, requiredScopes: ['invoices:read'] })", variant)
                result = self.scan({"src/mcp.ts": src})
                self.assertEqual([], hits(result, "PSC-MCP-003"))

    def test_python_verifier_with_audience(self):
        result = self.scan({"app/mcp_server.py": PY_PROTECTED_SERVER})
        self.assertEqual([], hits(result, "PSC-MCP-003"))


class PerToolAuthorization(_Base):
    def test_tools_without_scope_or_permission(self):
        result = self.scan(TS_OPEN_SERVER)
        lines = self.lines(result, "PSC-MCP-004")
        self.assertEqual(1, len(lines), lines)
        self.assertIn("registerTool('delete_invoice'", lines[0])

    def test_stdio_tools_have_no_client_to_scope(self):
        """The MCP authorization spec covers HTTP transports; stdio takes its credentials from the environment."""
        http = self.scan({"app/mcp_server.py": PY_OPEN_SERVER})
        self.assertEqual({"medium"}, {f.confidence for f in hits(http, "PSC-MCP-004")})
        stdio = self.scan({"app/mcp_server.py": PY_OPEN_SERVER.replace('mcp.run(transport="streamable-http")', "mcp.run()")})
        self.assertEqual([], hits(stdio, "PSC-MCP-004"))
        library = self.scan({"app/mcp_server.py": PY_OPEN_SERVER.replace('mcp.run(transport="streamable-http")', "pass")})
        self.assertTrue(hits(library, "PSC-MCP-004"))
        self.assertEqual({"low"}, {f.confidence for f in hits(library, "PSC-MCP-004")}, "the transport is not known")

    def test_scope_checked_tool_negative(self):
        result = self.scan({"src/mcp.ts": TS_PROTECTED_SERVER, "app/mcp_server.py": PY_PROTECTED_SERVER})
        self.assertEqual([], hits(result, "PSC-MCP-004"))

    def test_python_code_execution_tool(self):
        result = self.scan({"app/mcp_server.py": PY_OPEN_SERVER})
        self.assertTrue(any('title="Run SQL query"' in ln for ln in self.lines(result, "PSC-MCP-004")))


class Exposure(_Base):
    def test_bind_all_interfaces(self):
        result = self.scan(TS_OPEN_SERVER)
        lines = self.lines(result, "PSC-MCP-005")
        self.assertEqual(1, len(lines))
        self.assertIn("'0.0.0.0'", lines[0])

    def test_binding_behind_authentication_and_host_validation(self):
        """A container has to bind every interface; what is left to report depends on the two checks in front of the tools."""
        source = ("import os\nimport jwt\nfrom mcp.server.auth.provider import AccessToken, TokenVerifier\n"
                  "from mcp.server.auth.settings import AuthSettings\nfrom mcp.server.fastmcp import FastMCP\n"
                  "from mcp.server.transport_security import TransportSecuritySettings\nclass Verifier(TokenVerifier):\n"
                  "    async def verify_token(self, token):\n"
                  "        claims = jwt.decode(token, os.environ['K'], algorithms=['RS256'], audience='https://mcp.example.com')\n"
                  "        return AccessToken(token=token, client_id=claims['sub'], scopes=['read'])\n"
                  "mcp = FastMCP('weather', host='0.0.0.0', %s)\n"
                  "@mcp.tool()\ndef add(a: int, b: int) -> int:\n    return a + b\nmcp.run(transport='streamable-http')\n")
        auth = ("token_verifier=Verifier(), auth=AuthSettings(issuer_url='https://idp.example.com', "
                "resource_server_url='https://mcp.example.com', required_scopes=['read'])")
        on = "transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=['mcp.example.com'])"
        off = "transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False)"
        for options, expected in (((auth, on), []), ((auth,), ["low"]), ((auth, off), ["high"]), ((on,), ["high"]), ((off,), ["high"])):
            with self.subTest(options=options):
                found = hits(self.scan({"server.py": source % ", ".join(options)}), "PSC-MCP-005")
                self.assertEqual(expected, [f.confidence for f in found])
                self.assertEqual([c == "low" for c in expected], [bool(f.assumptions) for f in found])

    def test_dns_rebinding_protection_disabled(self):
        src = TS_PROTECTED_SERVER.replace("allowedOrigins: ['https://app.acme.test']", "enableDnsRebindingProtection: false")
        result = self.scan({"src/mcp.ts": src})
        self.assertEqual(1, len(hits(result, "PSC-MCP-005")))

    def test_localhost_with_origin_validation_negative(self):
        result = self.scan({"src/mcp.ts": TS_PROTECTED_SERVER, "app/mcp_server.py": PY_PROTECTED_SERVER})
        self.assertEqual([], hits(result, "PSC-MCP-005"))


class PythonHttpMiddleware(unittest.TestCase):
    """A Python MCP server is judged with the middleware in front of it."""

    HEAD = (
        "import os\nfrom fastapi import FastAPI\nfrom fastmcp import FastMCP\nfrom starlette.applications import Starlette\n"
        "from starlette.middleware import Middleware\nfrom starlette.middleware.base import BaseHTTPMiddleware\n"
        "from starlette.middleware.cors import CORSMiddleware\nfrom starlette.responses import JSONResponse\nfrom starlette.routing import Mount\n"
        "mcp = FastMCP('orders')\n@mcp.tool()\ndef list_regions() -> list:\n    return ['eu']\n"
        "class Guard(BaseHTTPMiddleware):\n    async def dispatch(self, request, call_next):\n"
        "        if request.headers.get('authorization') != 'Bearer ' + os.environ['MCP_TOKEN']:\n"
        "            return JSONResponse({'error': 'unauthorized'}, status_code=401)\n        return await call_next(request)\n"
        "class Timing(BaseHTTPMiddleware):\n    async def dispatch(self, request, call_next):\n"
        "        response = await call_next(request)\n        response.headers['x-time'] = '1'\n        return response\n"
        "class AsgiGuard:\n    def __init__(self, app):\n        self.app = app\n    async def __call__(self, scope, receive, send):\n"
        "        headers = dict(scope['headers'])\n        if headers.get(b'authorization') != KEY:\n"
        "            await JSONResponse({}, status_code=401)(scope, receive, send)\n            return\n        await self.app(scope, receive, send)\n")
    FORMS = {
        "add_middleware": "app = mcp.http_app()\napp.add_middleware({0})\n",
        "http_app argument": "app = mcp.http_app(middleware=[Middleware({0})])\n",
        "run argument": "mcp.run(transport='http', middleware=[Middleware({0})])\n",
        "named list": "layers = [Middleware({0})]\napp = mcp.http_app(middleware=layers)\n",
        "starlette mount": "app = Starlette(routes=[Mount('/', app=mcp.http_app())], middleware=[Middleware({0})])\n",
        "fastapi mount": "app = FastAPI()\napp.add_middleware({0})\napp.mount('/mcp', mcp.http_app())\n",
        "mount of a variable": "inner = mcp.http_app()\napp = FastAPI()\napp.add_middleware({0})\napp.mount('/mcp', inner)\n",
        "wrapper": "app = {0}(mcp.http_app())\n",
    }

    def scan(self, code, **files):
        result = scan_files({"server.py": self.HEAD + code, "requirements.txt": "fastmcp==2.0.0\n", **files})
        return result.mcp_servers[0].auth, len(hits(result, "PSC-MCP-001"))

    def test_middleware_that_asks_for_a_credential(self):
        for label, form in self.FORMS.items():
            for guard, want in (("Guard", "enforced"), ("AsgiGuard", "unknown")):  # a raw ASGI refusal is not followed
                with self.subTest(form=label, guard=guard):
                    self.assertEqual((want, 0), self.scan(form.format(guard)))

    def test_middleware_that_does_not(self):
        for label, form in self.FORMS.items():
            for other in ("Timing", "CORSMiddleware"):
                with self.subTest(form=label, middleware=other):
                    self.assertEqual(("none", 1), self.scan(form.format(other)))

    def test_function_middleware(self):
        code = ("app = FastAPI()\n@app.middleware('http')\nasync def check(request, call_next):\n{}    return await call_next(request)\n"
                "app.mount('/', mcp.http_app())\n")
        refuse = "    if request.headers.get('authorization') != KEY:\n        return JSONResponse({}, status_code=401)\n"
        self.assertEqual(("enforced", 0), self.scan(code.replace("{}", refuse, 1)))
        self.assertEqual(("none", 1), self.scan(code.replace("{}", "", 1)))

    def test_middleware_outside_the_scan_is_judged_by_name(self):
        for name, want in (("JWTAuthMiddleware", ("unknown", 0)), ("GZipMiddleware", ("none", 1)), ("AuthorMiddleware", ("none", 1))):
            with self.subTest(name=name):
                self.assertEqual(want, self.scan(f"from vendor.http import {name}\napp = mcp.http_app()\napp.add_middleware({name})\n"))

    def test_the_least_protected_way_in_counts(self):
        guarded = "a = mcp.http_app()\na.add_middleware(Guard)\n"
        self.assertEqual(("none", 1), self.scan(guarded + "b = mcp.http_app()\n"))
        self.assertEqual(("enforced", 0), self.scan(guarded + "def local():\n    mcp.run(transport='stdio')\n"))
        self.assertEqual(("none", 1), self.scan("other = FastAPI()\nother.add_middleware(Guard)\napp = mcp.http_app()\n"))

    def test_auth_that_is_assigned(self):
        code = "from fastmcp.server.auth.providers.jwt import JWTVerifier\nmcp.auth = {}\nmcp.run(transport='http')\n"
        self.assertEqual(("enforced", 0), self.scan(code.format("JWTVerifier(jwks_uri='https://example.test/jwks', issuer='x', audience='y')")))
        self.assertEqual(("none", 1), self.scan(code.format("None")))
        self.assertEqual(("none", 1), self.scan("client.auth = Token()\nmcp.run(transport='http')\n"))

    def test_the_application_is_made_in_another_module(self):
        main = "from server import mcp, Guard\napp = mcp.http_app()\n{}"
        self.assertEqual(("enforced", 0), self.scan("", **{"main.py": main.format("app.add_middleware(Guard)\n")}))
        self.assertEqual(("none", 1), self.scan("", **{"main.py": main.format("")}))


class ToolsOfEachServer(_Base):
    def test_severity_depends_on_the_servers_own_tools(self):
        server = """
            from mcp.server.fastmcp import FastMCP
            mcp = FastMCP("{name}")
            @mcp.tool()
            def {tool}(item_id: int):
                {body}
            mcp.run(transport="streamable-http")
            """
        result = self.scan({
            "weather.py": server.format(name="weather", tool="forecast", body="return 'sunny'"),
            "admin.py": server.format(name="admin", tool="delete_item",
                                      body="return db.query(Item).filter(Item.id == item_id).delete()"),
        })
        self.assertEqual({"weather.py": "high", "admin.py": "critical"},
                         {f.location.path: f.severity for f in hits(result, "PSC-MCP-001")})


if __name__ == "__main__":
    unittest.main()
