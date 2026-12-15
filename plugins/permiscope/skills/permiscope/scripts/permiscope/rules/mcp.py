"""MCP rules: PSC-MCP-001 .. PSC-MCP-005.

An MCP server has three authorization boundaries: may this client reach the server, may it call this tool, and may
the user behind it touch this resource. These rules cover the first two and the token handling between them
(audience validation and token passthrough); resource-level checks inside tools are PSC-AGENT-004.
"""

from __future__ import annotations

import re
from typing import Iterator, List, Optional, Set, Tuple

from ..model import Entrypoint, Finding, McpServer
from . import RuleMeta, ScanContext, rule
from .common import HTTP_TRANSPORTS, names, tool_entrypoints


def _meta(n: int, title: str, kind: str, severity: str, topics: str, standards: str, summary: str,
          remediation: str, tests: Tuple[str, ...], agentic_impact: Optional[str] = None) -> RuleMeta:
    return RuleMeta(
        id=f"PSC-MCP-{n:03d}", title=title, category="mcp", kind=kind, severity=severity, summary=summary,
        remediation=remediation, standards=tuple(standards.split()), topics=tuple(topics.split()), tests=tests,
        agentic_impact=agentic_impact,
    )


def _tools(ctx: ScanContext, s: McpServer) -> List[Entrypoint]:
    return [t for t in tool_entrypoints(ctx) if t.kind == "mcp-tool" and t.server == s.name and t.path in s.tools]


def _where(s: McpServer, line: Optional[int]) -> Tuple[str, int]:
    return (s.transport_file or s.file), (line or s.transport_line or s.line)


def _label(s: McpServer) -> str:
    return f"MCP server `{s.name}`" if s.name else "An MCP server"


# ---------------------------------------------------------------------------
# PSC-MCP-001 Remote MCP server without authentication
# ---------------------------------------------------------------------------

M001 = _meta(
    1, "Remote MCP server without authentication", "vulnerability", "high", "authentication external-boundary",
    "cwe:306 mcp:authorization",
    "An MCP server is reachable over HTTP and accepts tool calls without an access token.",
    "Protect HTTP transports as an OAuth 2.1 resource server, as the MCP authorization spec describes: in TypeScript, "
    "`requireBearerAuth({ verifier, requiredScopes })` with a verifier that checks issuer, expiry and audience; in "
    "Python FastMCP, `token_verifier=` plus `AuthSettings(issuer_url=..., resource_server_url=..., "
    "required_scopes=[...])`. Publish protected resource metadata (RFC 9728). For local-only use, prefer the stdio "
    "transport.",
    ("A tool call without a bearer token gets 401 with a WWW-Authenticate header.",
     "A token issued for a different resource is rejected."),
    "Any agent or script that can reach the endpoint can call every tool on the server.",
)


@rule(M001)
def _mcp_001(ctx: ScanContext) -> Iterator[Finding]:
    for s in ctx.mcp_servers:
        if s.transport not in HTTP_TRANSPORTS or s.auth != "none":
            continue
        tools = _tools(ctx, s)
        risky = [t for t in tools if set(t.capabilities) & {"destructive", "payments"}]
        message = (f"{_label(s)} is served over {s.transport} with no authentication, so anyone who can reach the "
                   f"endpoint can call its {len(s.tools)} tool{'s' if len(s.tools) != 1 else ''}"
                   + (f" ({names(s.tools, 6)})." if s.tools else "."))
        if risky:
            message += f" That includes {names([t.path for t in risky])}, which can delete data or move money."
        if s.bind_all_interfaces:
            message += " It also listens on all network interfaces."
        path, line = _where(s, s.transport_line)
        yield ctx.finding(M001, path, line, message, severity="critical" if risky else None, confidence="high",
                          evidence=list(s.evidence))


# ---------------------------------------------------------------------------
# PSC-MCP-002 Token passthrough
# ---------------------------------------------------------------------------

M002 = _meta(
    2, "MCP token passthrough to downstream APIs", "vulnerability", "high", "agent-identity",
    "cwe:441 mcp:token-passthrough",
    "The MCP server forwards the access token it received from the client to another API instead of obtaining its own "
    "token for that API.",
    "Do not forward client tokens. Get a token for the downstream API that is issued to this server: OAuth 2.0 Token "
    "Exchange (RFC 8693) with the downstream API as `resource`/`audience`, or the server's own client credentials plus "
    "a per-user authorization check. Accept only tokens whose audience is this MCP server.",
    ("A token issued for the MCP server is rejected by the downstream API.",
     "Downstream calls carry a token whose audience is the downstream API."),
    "The downstream API cannot tell the agent from the user, audit trails break, and a token stolen from the MCP layer "
    "works everywhere the user's token works.",
)

_TOKEN_EXPR = r"authInfo\s*[?!]?\s*\.\s*token\b|get_access_token\s*\(\s*\)\s*\.\s*token\b"
_INCOMING_AUTH = (r"\b(?:req|request)\s*\.\s*headers\s*(?:\.\s*authorization\b|\[\s*['\"][Aa]uthorization['\"]\s*\]"
                  r"|\.\s*get\s*\(\s*['\"][Aa]uthorization['\"])")
_EXCHANGE = re.compile(r"subject_token|token-exchange|introspect|exchange\w*token|on_?behalf_?of|token_?vault", re.I)
# The token handed to a function that checks it or trades it for another.
_CONSUMED = re.compile(rf"(?i)\b\w*(?:verif|decode|validat|parse|introspect|exchange|on_?behalf_?of)\w*\s*\([^()]*?(?:{_TOKEN_EXPR})")
# What may stand before the token when a variable takes only the token or a string built from it.
_STRING_AROUND = r"(?:[^;\n(`{]*?|`[^`(]*?|[fF][rR]?['\"][^'\"\n(]*?\{\s*)"
_COPIES = re.compile(rf"\s*(?:const|let|var)?\s*\w+\s*=\s*{_STRING_AROUND}(?:{_TOKEN_EXPR})[\s}}`'\")]*;?\s*$")
_ASSIGNS = re.compile(rf"\s*(?:const|let|var)?\s*\w+\s*=\s*[^;\n]*(?:{_TOKEN_EXPR})[\s}}`'\")]*;?\s*$")
_OUTBOUND_AUTH = re.compile(r"[Aa]uthorization|Bearer|\bheaders\b|\bauth\s*=")


def _aliases(code: str) -> Tuple[Set[str], Set[str]]:
    """Variables holding the client token, and Python variables holding the access-token object."""
    # Only the token itself or a string built from it: the result of a call made with it is something else.
    # An object that already holds the token as a header is the place to report, not its later uses.
    tokens = {m.group(1) for m in re.finditer(
        rf"(?:\b(?:const|let|var)\s+|^\s*)(\w+)\s*=\s*(?:{_STRING_AROUND}|([^;\n(`]*?))(?:{_TOKEN_EXPR})", code, re.M)
        if not _OUTBOUND_AUTH.search(m.group(2) or "")}
    for m in re.finditer(r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*[^;\n]*\bauthInfo\b", code):
        for part in m.group(1).split(","):
            key, _, alias = part.partition(":")
            if key.strip() == "token":
                tokens.add((alias or key).strip())
    objects = set(re.findall(r"^\s*(\w+)\s*=\s*get_access_token\s*\(\s*\)\s*$", code, re.M))
    return tokens, objects


@rule(M002)
def _mcp_002(ctx: ScanContext) -> Iterator[Finding]:
    seen: Set[Tuple[str, int]] = set()
    for t in tool_entrypoints(ctx):
        if t.kind != "mcp-tool":
            continue
        code = ctx.entrypoint_code(t)
        lines = code.split("\n")
        tokens, objects = _aliases(code)
        uses = [_TOKEN_EXPR] + [rf"(?<![\w.]){re.escape(v)}\b(?!\s*=[^=])" for v in tokens]
        uses += [rf"\b{re.escape(o)}\s*\.\s*token\b" for o in objects]
        use = re.compile("|".join(f"(?:{u})" for u in uses))
        for i, text in enumerate(lines):
            if not use.search(text) or _COPIES.match(text) or _CONSUMED.search(text):
                continue
            window = "\n".join(lines[max(0, i - 3): i + 2])
            # `const user = await load(token);` sends nothing itself, whatever the lines around it do.
            if _EXCHANGE.search(window) or not _OUTBOUND_AUTH.search(text if _ASSIGNS.match(text) else window):
                continue
            line = t.line + i
            if (t.file, line) in seen:
                continue
            seen.add((t.file, line))
            direct = bool(re.search(r"[Aa]uthorization|Bearer", text))
            yield ctx.finding(
                M002, t.file, line,
                f"Tool `{t.path}` forwards the client's MCP access token to a downstream API. That token was issued for "
                "this MCP server, so the downstream API is either accepting tokens meant for someone else or the "
                "token's audience is too broad.",
                confidence="high" if direct else "medium",
                evidence=[f"line {line}: `{text.strip()[:120]}`"], entrypoint=t.id,
            )
    servers = {s.transport_file or s.file for s in ctx.mcp_servers} | {s.file for s in ctx.mcp_servers}
    incoming = re.compile(_INCOMING_AUTH)
    for path in sorted(servers):
        code = ctx.code(path)
        lines = code.split("\n")
        for m in incoming.finditer(code):
            i = ctx.line_of(path, m.start()) - 1
            window = "\n".join(lines[max(0, i - 3): i + 2])
            if _EXCHANGE.search(window) or not re.search(r"\bheaders\s*[:=]", window) or (path, i + 1) in seen:
                continue
            if re.search(r"\b(?:verify|verifyToken|jwtVerify|decode|split)\b", lines[i]):
                continue
            seen.add((path, i + 1))
            yield ctx.finding(
                M002, path, i + 1,
                "The MCP server copies the incoming Authorization header into an outbound request, passing the "
                "client's token through to another API.",
                confidence="medium", evidence=[f"line {i + 1}: `{lines[i].strip()[:120]}`"],
            )


# ---------------------------------------------------------------------------
# PSC-MCP-003 Audience not validated
# ---------------------------------------------------------------------------

M003 = _meta(
    3, "MCP access-token audience not validated", "vulnerability", "high", "identity-assertion",
    "asvs:9.2.3 asvs:10.3.1 mcp:audience",
    "The MCP server accepts bearer tokens without checking that they were issued for this server (audience or "
    "resource indicator).",
    "Validate the token audience against this server's canonical URL: verify JWTs with an expected audience "
    "(`jwtVerify(token, jwks, { issuer, audience })`) or check the introspection response's `aud` (the TypeScript "
    "SDK's `checkResourceAllowed`), and have clients request tokens with the RFC 8707 `resource` parameter. In Python, "
    "check `aud` inside the TokenVerifier.",
    ("A valid token issued for a different API is rejected with 401.",),
    "Any token from the same authorization server, including one minted for an unrelated API or agent, unlocks this "
    "server's tools.",
)


@rule(M003)
def _mcp_003(ctx: ScanContext) -> Iterator[Finding]:
    for s in ctx.mcp_servers:
        if s.auth != "enforced" or s.audience_validated is not False:
            continue
        path, line = _where(s, s.auth_line)
        yield ctx.finding(
            M003, path, line,
            f"{_label(s)} requires a bearer token but nothing checks the token's audience, so a token issued for "
            "another API by the same authorization server is accepted.",
            confidence="medium",
            evidence=["no audience / resource check in the bearer-auth options or the token verifier"],
            assumptions=["The verifier may check `aud` in code that was not resolved (for example an imported "
                         "module); confirm before fixing."],
        )


# ---------------------------------------------------------------------------
# PSC-MCP-004 Tool without per-tool authorization
# ---------------------------------------------------------------------------

M004 = _meta(
    4, "MCP tool without per-tool authorization", "agentic-risk", "medium", "access-control",
    "asvs:8.2.1 asi:ASI02 mcp:scope-minimization",
    "A tool that reads or changes data runs for any client that can connect; no scope or permission check limits who "
    "may call it.",
    "Check a scope or permission in each tool (`requireScope(extra.authInfo, 'invoices:write')`, "
    "`if 'records:read' not in token.scopes: raise ...`), request the minimum scopes per tool, and still authorize the "
    "underlying resource for the calling user.",
    ("A token with only `invoices:read` cannot call a write or delete tool.",),
    "Any connected client or agent gets every tool on the server, including destructive ones.",
)
_DATA_CAPS = {"destructive", "payments", "writes-data", "reads-data", "code-execution"}


@rule(M004)
def _mcp_004(ctx: ScanContext) -> Iterator[Finding]:
    transports = {(t.file, t.line, t.id): s.transport for s in ctx.mcp_servers for t in _tools(ctx, s)}
    for t in tool_entrypoints(ctx):
        if t.kind != "mcp-tool" or t.authz != "none":
            continue
        transport = transports.get((t.file, t.line, t.id), "unknown")
        if transport == "stdio":
            continue  # one local user's process: there is no client token to check a scope on
        caps = set(t.capabilities) & _DATA_CAPS
        if not caps or any("scope" in e for e in t.authz_evidence):
            continue
        yield ctx.finding(
            M004, t.file, t.line,
            f"MCP tool `{t.path}` ({', '.join(sorted(caps))}) has no scope or permission check, so every client "
            "that can connect may call it.",
            confidence="medium" if transport in HTTP_TRANSPORTS else "low",
            evidence=[f"capabilities: {', '.join(t.capabilities)}"],
            assumptions=() if transport in HTTP_TRANSPORTS else ["Assumes the server is reached over HTTP; its transport "
                                                                 "was not found."],
            entrypoint=t.id,
        )


# ---------------------------------------------------------------------------
# PSC-MCP-005 Exposure: all interfaces / no Origin validation
# ---------------------------------------------------------------------------

M005 = _meta(
    5, "MCP HTTP server bound to all interfaces or without Origin validation", "vulnerability", "medium",
    "external-boundary", "cwe:346 mcp:origin-validation",
    "An HTTP MCP server listens on every network interface, or does not validate the Origin header, so other hosts "
    "or malicious web pages (via DNS rebinding) can reach it.",
    "Bind local servers to 127.0.0.1 and validate the `Origin` and `Host` headers on every request (TypeScript: "
    "`allowedHosts`/`allowedOrigins` or `createMcpExpressApp`; Python: `TransportSecuritySettings("
    "enable_dns_rebinding_protection=True, allowed_hosts=[...])`). Require authentication for anything reachable "
    "beyond localhost.",
    ("A request with `Origin: https://evil.example` is rejected with 403.",),
    "A web page open in the user's browser, or another host on the network, can call the tools the user's own agent "
    "uses, with the user's local credentials.",
)
_DISABLED = re.compile(r"\benableDnsRebindingProtection\s*:\s*false\b|enable_dns_rebinding_protection\s*=\s*False")


@rule(M005)
def _mcp_005(ctx: ScanContext) -> Iterator[Finding]:
    for s in ctx.mcp_servers:
        if s.transport not in HTTP_TRANSPORTS:
            continue
        evidence = list(s.evidence)
        if s.bind_all_interfaces and s.auth == "enforced" and s.origin_validation == "enabled":
            continue  # a container has to bind every interface, and both checks stand in front of its tools
        if s.bind_all_interfaces:
            path, line = _where(s, s.bind_line)
            guarded = s.auth == "enforced" and s.origin_validation != "disabled"
            message = f"{_label(s)} listens on all network interfaces"
            message += (" and has DNS-rebinding protection turned off." if s.origin_validation == "disabled" else
                        " and does not validate the Origin header." if s.origin_validation == "none" else ".")
            if s.auth == "none":
                message += " With no authentication, anyone on the network can call its tools."
            yield ctx.finding(M005, path, line, message, confidence="low" if guarded else "high", evidence=evidence,
                              assumptions=["Assumes no proxy in front of the server checks the Host and Origin headers."] if guarded else ())
        elif s.origin_validation == "disabled":
            path, line = _where(s, None)
            for candidate in dict.fromkeys([s.transport_file or s.file, s.file]):
                m = _DISABLED.search(ctx.code(candidate))
                if m:
                    path, line = candidate, ctx.line_of(candidate, m.start())
                    break
            yield ctx.finding(
                M005, path, line,
                f"{_label(s)} has DNS-rebinding protection turned off, so a malicious web page can reach it through "
                "the user's browser.",
                confidence="high", evidence=evidence,
            )
        elif s.origin_validation == "none" and s.auth == "none":
            path, line = _where(s, s.transport_line)
            yield ctx.finding(
                M005, path, line,
                f"{_label(s)} accepts unauthenticated HTTP requests without validating the Origin header, so a "
                "malicious web page can reach it through DNS rebinding even on localhost.",
                confidence="low", evidence=evidence,
                assumptions=["Some SDK versions enable DNS-rebinding protection by default; check the installed "
                             "version."],
            )
