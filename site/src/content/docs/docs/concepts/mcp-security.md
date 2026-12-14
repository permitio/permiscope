---
title: MCP security
description: How Permiscope reviews Model Context Protocol servers for authentication, per-tool authorization, token handling, and resource-level access, against the 2026-07-28 MCP authorization spec.
---

An MCP server turns your application into a set of tools that any connected model can call. Permiscope extracts MCP servers and their tools as entrypoints and checks them against the [MCP authorization spec, revision 2026-07-28](https://modelcontextprotocol.io/specification/latest/basic/authorization) and current SDK behavior.

## Three boundaries

MCP authorization has to hold at three separate boundaries. Passing one says nothing about the next: permission to call `get_invoice` doesn't mean access to every invoice, or to every field of one.

| Boundary | Question | Typical failure | Rules |
|---|---|---|---|
| **1. Client to server** | Is the client authenticated for this server? | A remote server with no auth, or tokens for any audience accepted | `PSC-MCP-001`, `PSC-MCP-003`, `PSC-MCP-005` |
| **2. Tool invocation** | May this principal call this tool? | One server-wide check covers read and destructive tools alike | `PSC-MCP-004` |
| **3. Resource and action** | May this principal act on this record, in this context? | The tool returns any invoice by ID, with every column | `PSC-AGENT-004`, `PSC-AUTHZ-001`, `PSC-AUTHZ-008` |

```ts
// Boundary 1 only: any authenticated client reads any invoice, every field
server.registerTool('get_invoice', { inputSchema: { id: z.string() } }, async ({ id }) =>
	({ content: [{ type: 'text', text: JSON.stringify(await db.invoice.findUnique({ where: { id } })) }] }));

// Boundaries 2 and 3: a tool scope, an instance check, and field selection
server.registerTool('get_invoice', { inputSchema: { id: z.string() } }, async ({ id }, extra) => {
	if (!extra.authInfo?.scopes.includes('invoices:read')) throw new Error('insufficient_scope');
	const inv = await db.invoice.findFirst({
		where: { id, customerId: customerOf(extra.authInfo) },
		select: { id: true, status: true, total: true },
	});
	if (!inv) throw new Error('not found');
	return { content: [{ type: 'text', text: JSON.stringify(inv) }] };
});
```

## What the engine checks

| Rule | Detects |
|---|---|
| [`PSC-MCP-001`](/docs/reference/rules/mcp/) | A remote server (Streamable HTTP, SSE) with no authentication. Critical when it exposes destructive or payment tools. |
| `PSC-MCP-002` | The client's token forwarded to an upstream API (token passthrough), which the spec forbids. |
| `PSC-MCP-003` | Auth configured, but the token audience isn't validated, so tokens minted for other resources work. |
| `PSC-MCP-004` | Data-touching tools on a server where no tool checks scopes or permissions. |
| `PSC-MCP-005` | An HTTP server bound to all interfaces, or with Origin validation disabled (DNS rebinding). |

For each server, a scan records the SDK, transport, auth state, whether audience is validated, the bind address, Origin validation, and the tool list. Run `permiscope discover .` to see them.

## SDK details that matter

These defaults are easy to miss, and they change between versions. Confirm them against your lockfile.

- **TypeScript SDK v1:** `requireBearerAuth` checks the audience only when `expectedResource` is set. Handlers that never read `extra.authInfo` have no per-tool authorization. The transport's DNS-rebinding options default to off.
- **TypeScript SDK v2:** `ctx.http?.authInfo` replaces `extra.authInfo`, and `.tool()` was removed. `createMcpHandler` checks neither Host nor Origin, so put both in front of it.
- **Python `mcp`:** `AuthSettings.validate_token_resource` defaults to off, so the audience isn't checked unless your verifier does it. `host="0.0.0.0"` binds every interface.
- **FastMCP:** a `JWTVerifier` without `audience=` accepts any audience. Use `auth=require_scopes(...)` per tool, and still check the instance inside.

## Beyond the scanner

The skill guides your assistant through checks that need judgment:

- **Protected Resource Metadata** (RFC 9728) and `WWW-Authenticate` discovery, 401 for bad tokens, and 403 `insufficient_scope` for step-up.
- **Confused deputy in proxy servers** that broker a third-party authorization server with a static client ID: per-user consent, CSRF-protected consent pages, and exact `redirect_uri` matching.
- **SSRF** in metadata and Client ID Metadata Document fetching.
- **Handle hijacking**: stream, task, or legacy session handles are never authentication.
- **Tool description poisoning**: descriptions and outputs are untrusted data. Pin tool definitions when a user approves them.
- **Argument-level authorization**: tenant from the token, never from arguments; URLs, paths, amounts, and recipients constrained. Schema validation isn't authorization.
- **Rate limits** keyed per client or agent, not per IP.

## Gateways

An MCP gateway can centralize authentication, per-tool policy, consent, audit, and credential isolation. It can't replace resource-level checks in your APIs, it's bypassed if the server is reachable directly, and a gateway that forwards the client's token is still doing token passthrough. Treat it as one layer of defense in depth. [Using Permiscope with Permit.io](/docs/guides/permit/) describes one option.

## Checklist

- Every remote transport authenticates every connection.
- Tokens are validated for signature, expiry, issuer, and audience.
- No client token is forwarded upstream; upstream calls use tokens minted for the upstream.
- Streamable HTTP validates `Origin`, and local servers bind to `127.0.0.1`.
- Each tool has its own scope or policy check, with no catch-all scopes.
- Each ID argument is checked against the caller's resources and tenant, and responses return only permitted fields.
- Write and destructive tools need verifiable approval or step-up.
- The review states the protocol revision and SDK versions it was checked against.

Ask your assistant:

```text
Review my MCP server's tool authorization with Permiscope, boundary by boundary.
```
