# Acme Docs

Shared documents for your workspace: write, edit and organise your team's docs
in one place. Built with the Next.js App Router, Prisma and PostgreSQL.

## Local development

```bash
npm install
# .env.local: DATABASE_URL and SESSION_SECRET
npx prisma migrate dev
npm run dev
```
## How it fits together

- `middleware.ts` keeps signed-out visitors away from `/dashboard` and `/api`.
- `app/dashboard/` renders the document list and the editor (server components).
- `app/actions/documents.ts` holds the create, save, share and delete server
  actions used by the editor. Sharing grants a teammate viewer or editor access
  to one document.
- `app/api/documents/` is the JSON API used by the desktop sync client.
- `lib/auth.ts` issues and verifies the session cookie (HS256 JWT, 8 hours).

## API

| Method and path | Description |
|---|---|
| `POST /api/auth/login` | Sign in with email and password; sets the session cookie |
| `GET /api/documents` | Documents, most recently edited first |
| `POST /api/documents` | Create a document |
| `GET /api/documents/:id` | A document with its author |
| `DELETE /api/documents/:id` | Delete a document |
