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

    def test_dns_rebinding_protection_disabled(self):
        src = TS_PROTECTED_SERVER.replace("allowedOrigins: ['https://app.acme.test']", "enableDnsRebindingProtection: false")
        result = self.scan({"src/mcp.ts": src})
        self.assertEqual(1, len(hits(result, "PSC-MCP-005")))

    def test_localhost_with_origin_validation_negative(self):
        result = self.scan({"src/mcp.ts": TS_PROTECTED_SERVER, "app/mcp_server.py": PY_PROTECTED_SERVER})
        self.assertEqual([], hits(result, "PSC-MCP-005"))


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
