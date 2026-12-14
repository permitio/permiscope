# Acme Docs

Shared documents for your workspace: write, edit and organise your team's docs
in one place. Built with the Next.js App Router, Prisma and PostgreSQL.

## Access model

- **Identity:** an HS256 session cookie (8 hours, `HttpOnly`, `SameSite=Lax`)
  issued by `/api/auth/login`. The app refuses to start without a
  `SESSION_SECRET` of at least 32 characters. Signing out raises the account's
  `tokenVersion`, which ends every session issued before.
- **Checks live next to the data:** `middleware.ts` only redirects signed-out
  visitors. Every route handler, server action and page calls `auth()` or
  `requireSession()` itself, so a skipped or misconfigured middleware matcher
  does not open anything up.
- **Tenancy:** every query is scoped to the caller's `workspaceId`; documents
  in other workspaces answer 404. Request bodies never choose the workspace or
  the author.
- **Roles:** members delete their own documents; workspace `admin`s can delete
  any document in the workspace.
- **Abuse limits:** sign-in is rate-limited per account and per client address
  (Upstash), and list endpoints return at most 50 documents per page.
- **Audit:** sign-ins and every document create, update and delete are written
  to `AuditEvent` (`lib/audit.ts`).

## Local development

```bash
npm install
# .env.local: DATABASE_URL, SESSION_SECRET, UPSTASH_REDIS_REST_URL, UPSTASH_REDIS_REST_TOKEN
npx prisma migrate dev
npm run dev
npm test
```

## API

| Method and path | Description |
|---|---|
| `POST /api/auth/login` | Sign in with email and password; sets the session cookie |
| `POST /api/auth/logout` | End every session of the signed-in user |
| `GET /api/documents?before=<ISO date>` | One page of the workspace's documents, newest first, with `nextBefore` |
| `POST /api/documents` | Create a document (`title`, `content`) |
| `GET /api/documents/:id` | A document in your workspace, with its author |
| `DELETE /api/documents/:id` | Delete your document (admins: any document in the workspace) |
