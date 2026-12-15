# Acme Invoices API

REST API behind Acme Invoices: organizations issue invoices to their
customers, collect payment through Stripe, and share read-only invoice links.
The same service hosts an MCP server for AI clients and a support assistant
that can look up customers, refund payments and run finance reports.

Express 5, Prisma, the Vercel AI SDK and the MCP TypeScript SDK.

## Access model

- **Identity:** a Redis-backed session cookie (`__Host-`, `Secure`,
  `HttpOnly`, `SameSite=Lax`) for the web app, or a short-lived bearer token
  checked for signature, issuer and audience. Passwords are argon2id hashes;
  sign-in, sign-up and invitation acceptance are rate limited, and the whole
  API allows 300 requests a minute per client address.
- **Tenancy:** every `/api` route requires a signed-in user, and every query is
  scoped to the caller's organization. Routes that take an `:orgId` check
  membership first.
- **Roles and policy:** organization roles (`owner`, `billing`) gate writes;
  instance-level decisions (read, void, refund, export) go to the policy service
  over the AuthZEN evaluation API, and any error or timeout is a deny. Staff
  tooling under `/api/admin` requires the platform `admin` role.
- **Share links:** unauthenticated by design. The 43-character random token is
  the capability, links expire, and the response holds only what the customer
  already received.
- **Webhooks:** Stripe signatures are verified against the raw body.
- **Support assistant:** refunds need a staff member's approval
  (`needsApproval`), and each tool re-checks policy for the target record. Calls
  to the billing API use a delegated token from an RFC 8693 token exchange, so
  billing sees both the user and the agent.
- **MCP server:** OAuth bearer tokens are verified against the authorization
  server's JWKS with the MCP resource as audience, reads need `invoices:read`
  and voiding needs `invoices:write` plus the user's confirmation, and Host and
  Origin are checked.
- **Audit:** sign-ins, denials, voids, refunds, exports and role changes are
  written to the audit log (`src/lib/audit.ts`).

## Local development

```bash
npm install
npx prisma migrate deploy
npm run dev                      # API on :4000, MCP on :3333 when MCP_ENABLED=1
npm test                         # integration tests; needs DATABASE_URL and Redis
```

Prisma reads `DATABASE_URL`. Every setting in `src/config.ts` is required, and
the server refuses to start without it: `REDIS_URL`, `CORS_ALLOWED_ORIGINS`, `SESSION_SECRET`, the `JWT_*`
settings, `STRIPE_SECRET_KEY` and `STRIPE_WEBHOOK_SECRET`,
`POLICY_SERVICE_URL`, `AUTH_SERVER_URL`, the `BILLING_API_*` and `AGENT_*`
settings for delegated billing calls, and the `MCP_*` settings for the MCP
server.

## API

| Method and path | Description |
|---|---|
| `POST /auth/signup` | Create an account and organization |
| `POST /auth/login` | Sign in |
| `POST /auth/invitations/<token>/accept` | Join an organization from an invitation |
| `POST /auth/logout` | Sign out |
| `GET /api/invoices`, `GET /api/invoices/<id>` | Invoices in your organization |
| `POST /api/invoices` | Issue an invoice (owner, billing) |
| `POST /api/invoices/export` | Export invoices (owner, billing) |
| `POST /api/invoices/<id>/void` | Void an unpaid invoice (owner, billing) |
| `GET /api/projects`, `GET /api/projects/<id>` | Projects |
| `DELETE /api/projects/<id>` | Archive a project (owner) |
| `GET /api/orgs/<orgId>/projects`, `GET /api/orgs/<orgId>/members` | Organization projects and members (members only) |
| `GET /api/users/me`, `PATCH /api/users/me` | Your profile |
| `GET /api/users` | Users in your organization (owner) |
| `GET /api/admin/users`, `POST /api/admin/users/<id>/role` | Staff tooling (platform admins) |
| `POST /api/assistant` | Support assistant chat (owner, billing) |
| `GET /share/<token>` | Shared invoice link |
| `POST /webhooks/stripe` | Stripe events |
| `GET /healthz` | Health check |

## MCP tools

`search_invoices` and `get_invoice` (`invoices:read`) and `void_invoice`
(`invoices:write`, with confirmation).
