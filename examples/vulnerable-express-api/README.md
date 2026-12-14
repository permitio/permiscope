# Acme Invoices API

REST API behind Acme Invoices: organizations issue invoices to their
customers, collect payment through Stripe, and share read-only invoice links.
The same service hosts an MCP server for AI clients and a support assistant
that can look up customers, refund payments and run finance reports.

Express 4, Prisma, the Vercel AI SDK and the MCP TypeScript SDK.

## Local development

```bash
npm install
npx prisma migrate deploy
npm run dev                      # API on :4000, MCP on :3333 when MCP_ENABLED=1
```

Prisma reads `DATABASE_URL`; the rest of the configuration is read from the
environment too: `JWT_SECRET`, `STRIPE_SECRET_KEY`,
`SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY`, `POLICY_SERVICE_URL`,
`AUTH_SERVER_URL`, `BILLING_API_URL`, `SMTP_URL` and `MAIL_FROM`, `APP_URL`,
`PUBLIC_URL`, `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` for sending invoices
from an organization's Gmail, `PORT`, and `MCP_ENABLED`, `MCP_PORT` and
`BILLING_PROXY_PORT` for the MCP servers.

## API

| Method and path | Description |
|---|---|
| `POST /auth/signup` | Create an account and organization |
| `POST /auth/login` | Sign in |
| `POST /auth/invitations/<token>/accept` | Join an organization from an invitation |
| `POST /auth/token/refresh` | Exchange an access token for a fresh one |
| `POST /auth/logout` | Sign out |
| `GET /api/invoices`, `GET /api/invoices/<id>` | Invoices |
| `POST /api/invoices` | Issue an invoice |
| `POST /api/invoices/<id>/void` | Void an unpaid invoice |
| `GET /api/projects`, `GET /api/projects/<id>` | Projects |
| `PATCH /api/projects/<id>` | Rename a project (support and admin staff) |
| `DELETE /api/projects/<id>` | Archive a project |
| `GET /api/orgs/<orgId>/projects`, `GET /api/orgs/<orgId>/members` | Organization projects and members |
| `DELETE /api/orgs/<orgId>/members/<userId>` | Remove a member (owners) |
| `GET /api/users/me`, `PATCH /api/users/me` | Your profile |
| `GET /api/users` | Users in your organization |
| `GET /api/admin/users`, `POST /api/admin/users/<id>/role` | Staff tooling |
| `POST /api/assistant` | Support assistant chat |
| `GET /share/<token>` | Shared invoice link |
| `GET /internal/me/entitlements`, `POST /internal/me/invoices/<id>/reminders` | Service-to-service calls from the billing worker |
| `POST /webhooks/stripe` | Stripe events |

## MCP tools

`search_invoices`, `get_invoice`, `delete_invoice`, `fetch_url` and
`send_email` on the main MCP server; `get_billing_summary` on the billing proxy.

## Assistant tools

`lookupCustomer`, `refundPayment` and `runReport`.
