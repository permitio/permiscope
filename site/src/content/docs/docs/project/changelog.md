---
title: "Changelog"
description: "Release notes for Permiscope by Permit.io."
---

<!-- Generated from the repository CHANGELOG.md by site/scripts/export_data.py. -->

## Unreleased

### Install

- Permiscope is on PyPI as `permit-permiscope` (the command is still `permiscope`). The docs, the install tabs, and the CI examples install it from there, and `make version` moves the `permit-permiscope==X.Y.Z` pins
- The installation page lists where Permiscope is published, and what to use where it isn't listed yet

### Scan fixes from dogfooding a Next.js and MCP app

Scan verdicts change in both directions: tools that were skipped are now assessed and can raise new findings, and fewer findings are raised where the check lives outside the handler. Regenerate baselines after upgrading.

- `permiscope report` reads a scan JSON whose findings carry a `denial-tests` signal; it refused them with "the values in Finding.screening must be strings". The scan result schema now lists the signal's `files`
- MCP tools registered in a loop over a table of definitions (`for (const tool of TOOLS) server.registerTool(tool.name, ...)`) are each extracted and assessed, by the `name` and the `run`, `handler`, `execute`, or `service` function in each entry, also when the loop is in a function that the registering one calls
- A Next.js handler that returns the function a factory makes (`return makeRoute(deps)(request)`) is read through the made function
- A call named for administrators or roles whose result ends the request is a role check, in the handler or in a helper it calls: `if (refusal === "not_admin") notFound()`. Next.js `notFound()`, `forbidden()`, `unauthorized()`, and `redirect()` end a request like `return` or `throw`
- A route that only a secret from the server's configuration opens is tagged `service-credential`, and PSC-AUTHZ-003 no longer asks it for a user role
- PSC-AUTHZ-001 accepts a record read by ID when the code that follows turns the caller away unless what they sent matches a secret stored on that record, as a webhook's per-pipeline secret does
- PSC-AUTHN-015 reports a credential compared with `===` against a template that splices in a secret: `` header === `Bearer ${secret}` ``
- Better Auth's server API calls that require a session (`auth.api.setPassword`, `changePassword`, `updateUser`, `deleteUser`, and others) count as authentication
- A test runner's configuration (`playwright.config.ts`, `vitest.config.mts`, `cypress.config.js`, and the like) is test code, so the throwaway secrets it starts its test server with are not reported
- PSC-AGENT-001 skips an MCP tool whose annotations declare `destructiveHint: false` when its code only adds records
- In a tool's description, "inbox" makes it a source of untrusted content only as someone's mailbox ("reads your inbox"), not as the name of a state ("Inbox tasks become todo")

### Scan fixes from a planted-holes test app

- An admin or role helper that returns its refusal instead of throwing is no check when the handler drops its answer: `const gate = await adminGate(session)` with no use of `gate` after it, or `const { ok } = ...` with `ok` never read, so PSC-AUTHZ-003 reports the route. Any use of the answer counts. So does a helper that throws, rejects, or ends the request, also through a function it calls or an `assert`, and one that leaves early when what comes next, outside any other test, throws. A `throw` under a test of its own (`if (!session) throw ...`) does not. A helper that leaves early before its own write, or before a call that makes it, guards that write, not what the handler writes after it, unless another check covers that
- A role check on one line inside a block (`if (dryRun) { requireRole(user, "admin"); }`) is read like one over several lines, and does not count for what runs outside the block
- Python handlers follow helpers given only the caller, such as `require_admin(user)`. A role or permission check there counts only when the helper always raises for callers without the role, or the handler refuses when the answer is no (`if not is_admin(user): raise ...`), and only when it always runs before the first write, also one made by another helper, and before a request that sends data (`requests.post(...)`). A gate under an `if`, in a loop, in an `except`, a `match` case, or a nested function, one whose error is swallowed, and an async helper that nobody awaits don't count. Neither do helpers that only read a flag (`max_amount(user)`) or refuse one role (`user.role == "banned"`), and an owner check on the caller's own record (`require_workspace_owner(user)`) does not cover the handler's record
- A role check in Next.js middleware counts, as optimistic evidence, for the routes it always refuses. It has to test that the caller lacks a privileged role (`role !== "admin"`, `!["admin", "owner"].includes(role)`) that comes from the session or a verified token, not from a cookie, a header, the URL, an unverified token, or metadata that users edit. Its branch has to refuse, nothing before it may let the request through, and every other part of the condition has to cover the route: a `pathname.startsWith(...)` prefix or the request method. Route matchers such as Clerk's `createRouteMatcher`, exact paths, and conditions it can't read leave the route reported. PSC-AUTHZ-012 reports a handler that checks the session while the role it needs is checked only in middleware, and a middleware role check does not lower PSC-AUTHZ-001's confidence on object routes
- Agent tools made by a function that takes the caller (`createTools(session)`) see that parameter as the caller, so a record checked against it (`charge.orgId !== session.orgId`) is authorized and PSC-AGENT-004 no longer fires. This holds in JavaScript, TypeScript, and Python for `session`, `auth`, `identity`, `claims`, and `user` names, and for `ctx` or `context` only through identity fields (`ctx.orgId`, `ctx.user`). Parameters next to `ctx` (a Convex action's arguments, a GraphQL resolver's), `ctx.request.body`, and a database session (`session: Session`, `session.query(...)`) are not the caller
- PSC-AGENT-002 skips a tool that checks the record against the caller before a shared service credential acts on it, when the tool uses the credential only to call its client or send a request, and these calls take only literals, the caller's fields, plain inputs such as `amount` or `reason`, and fields of records that were compared with the caller first (`stripe.refunds.create({ charge: charge.stripeId })`). Any other value (`input.customerId`, `email`, `...input`) or use (a copy of the client, the client given to a helper, a helper that uses the credential itself, also from another file) keeps the finding, at low confidence
- Token revocation is found when it is written as a deny-list lookup (`revokedTokens.has(payload.jti)`, `isRevoked(jti)`, a `blacklist:${token}` Redis key, Flask-JWT-Extended's `token_in_blocklist_loader`), `revoke(token)`, a `revokedToken` table, a `revokedAt` session column, or an `iat` cut-off against a named field such as `passwordChangedAt` or `tokensValidAfter`. PSC-TOKEN-005 no longer fires on those projects. PSC-TOKEN-002 says the code appears able to revoke a token, cites where, and assumes that verification consults that check, at medium confidence
- PSC-TOKEN-002 cites only server code that names an access token, a session, or a `jti`. Code that may revoke but names none (`revokeAccess(user.id)`, `blacklist.check(raw)`) only keeps PSC-TOKEN-005 quiet, as before. API keys, personal access, reset, invite, and verification tokens, payment, chat, and training sessions, a provider's OAuth tokens, certificates, IP and stop-word lists, shares and roles, `URL.revokeObjectURL(...)`, an ORM's `session.delete(row)`, and front-end code no longer do either. A logout counts as server-side when it revokes, also in SQL (`UPDATE users SET token_version = ...`), but not when it only says so (`res.json({ revoked: true })`)
- A chat message's `role` compared with `"assistant"`, `"tool"`, or `"function"` is not a role check on the caller, and neither is one compared with `"system"` or `"developer"` on a message (`m.role`, `lastMessage.role`). Only the comparison that was matched is read, and a role on the caller (`user.role`, `session.user.role`) always counts

### Scan fixes from 20,000-repository OSS benchmark

Verdicts change in both directions. A finding is dropped when the code shows that it is wrong. When only a name or a path speaks against it, the finding stays, at lower confidence or with a screening signal.

- Each scan classifies the project (`app_profile`: `multi-tenant-service`, `web-service`, `single-user-mcp`, `local-cli`, `unknown`). `single-user-mcp` needs every MCP server on stdio, and `local-cli` a command-line library or a declared command; neither is given to a project with a route or an HTTP MCP server. The signals `single-user-mcp` and `local-cli-app` are attached to PSC-AGENT-002 and PSC-AGENT-004 only, and a gate on the balanced cutoff still counts a high-confidence critical or high vulnerability that has one
- More TypeScript authentication and ORM code is read:
  - Clerk's `auth.protect()`, with or without a role or permission, and `getAuth(req)`
  - Better Auth's `auth.api.getSession()`, the organization calls that are given the request's headers and whose error no `.catch()` drops, `toNodeHandler(auth)` mounts, and `getSessionCookie()` in Next.js middleware. `auth.api.userHasPermission()` is a permission check when the user or role in it comes from the session
  - WorkOS `withAuth({ ensureSignedIn: true })` and `authkitMiddleware({ middlewareAuth: { enabled: true } })`. Its `unauthenticatedPaths` stay open, also when the list is in a constant or another file, and a list that can't be read makes the protection unknown
  - `ctx.orgId` and `ctx.tenantId` scope a query when the project sets them from the session, from a row that has to match the caller, or from input whose membership it tests. Set from other input, a header, or a cookie they scope nothing, and without a source that can be read the finding stays, at low confidence
  - Drizzle's `eq()` and `inArray()` filters, also over several lines and with nested calls in the value
- PSC-AUTHN-001 is quiet for a predicate such as `is_jwt()` while its callers verify the token too, or only choose a word or a log line by its answer, unless the word is compared later or names a right (`'admin'`), for a decode that is followed by a verification of the same token, for a decode behind a setting such as `ALLOW_UNSECURED_JWT` that is off by default, and for a key lookup that does nothing with the decoded header but pass it on. `get_unverified_*` helpers are at medium confidence. A decode is low when the code runs in a browser (`"use client"`, a React hook, `localStorage`, `window.location`) or only renders the claim; a `.tsx` or `.jsx` file without such code, outside `app/`, keeps its severity at lower confidence, and a server component is reported as before. A token from the response to a call that the code makes to the token endpoint is low as well, but not one from a parameter or the request, or from an address that the request names
- PSC-AUTHN-004 skips tokenizer tokens (`BOS_TOKEN = "<|reserved_0|>"`) and a few names that describe a secret (`secrets_volume`, `_SECRET_GUARDRAIL`) when the value is a plain name or a text, Supabase's public `role: "anon"` JWTs, and strings of code (`'Env.schema.secret()'`)
- PSC-AUTHN-005 reports a private key when key text follows its first line, also behind header fields (`Proc-Type`, `DEK-Info`) and escaped, URL-encoded, `<br>`, `&nbsp;`, `;`, or `|` line breaks, or when it stands elsewhere in the file. A constant or a regular expression with only the first line is skipped, and so are presigned S3 URLs (`X-Amz-Credential=`) and placeholders. Helicone and OpenRouter keys get their own label, and Google keys meant for browsers (Maps, Firebase, CrUX, `EXPO_PUBLIC_*`, `NEXT_PUBLIC_*`) are at low confidence
- PSC-AUTHN-009 skips fast hashes that don't store a password: Apache's `$apr1$`, a lookup in a breach database, a function whose own name starts with `breach_check` or `k_anonymity` and doesn't go on to store (`breach_check_and_save`), and, in a module with a slow key derivation, the digest that a function named for a key gives back as a Fernet key or a cipher. Fast hashes that are compared with `hmac.compare_digest` or `timingSafeEqual` are still reported
- PSC-AUTHN-011 skips the other methods of a path whose MCP route is itself open (PSC-MCP-001 reports that route) when they write nothing but the MCP session, tRPC catch-all routes that call a tRPC adapter and Better Auth and NextAuth mounts when they write nothing themselves, server actions that sign the caller out and use no input except where to go next, unless they end every session or one that a header names, and an admin page when all that the handler does is to send one `.html` file or a literal page
- PSC-AUTHZ-001 counts `verify...Access`, `check...Access`, and similar helpers as a permission check, not when they check a token, key, session, cookie, password, or address (`verifyAccessJwt`), and `has...Access(...)` when it is given the record, not only the feature or plan, that the request names, and the query is about the same record. A Better Auth call counts when it is awaited and its failure is not caught. A tenant that is looked up counts as the caller's when the lookup has to match the caller or a missing membership turns them away, and input that is copied into the context makes the finding low, not quiet. The parameters of a wrapped server action are read from the wrapper: `session.user` that it passes on is the caller, a forwarded argument is client input. When the wrapper is not in the scan, the finding stays, at low confidence, whatever the wrapper is called
- PSC-AUTHZ-003 skips an admin route that signs the caller in or out: its path ends in login, logout, or callback, or opens a session with POST, it has no id and no segment for other people (`/admin/users/logout`), and its handler touches no data. A handler that names a user, or an email without a password, code, or token, ends every session, or hands all that a callback was sent to other code is reported. One that takes anything else from the request except where to go next (`tokens.mint(req.body.subject)`), or that is not found in the scan, is at low confidence
- PSC-AUTHZ-004 skips a class named like a message (`*Request`, `*Response`, `*Input`, `*DTO`, and the like) when it only takes its declared fields, or when the handler only reads or returns the object. A database model, and an object that is saved, are reported whatever the name, unless its class takes declared fields only and none of them is an owner or a role. A class that can't be judged, also one with a method of its own that is called (`LeaveRequest(**data).submit()`) or that declares a role or an approval and is handed to other code, is at low confidence
- PSC-AUTHZ-006 skips the `role` of a chat message, which is one given to a call that takes a message, or one with `content` and no `name` next to it, unless the call or the table that it is written to names a person (`db.update(users)`, `from<User>('users')`). In a client folder, a file that reads no server request is at low confidence, and one with `"use client"` is skipped
- PSC-AUTHZ-009 skips a rate limit, `robots.txt`, a heartbeat, and a file mode when the `try` holds nothing else that may check the caller, and is at low confidence when another call, comparison, or look into a table of what is allowed there may. Playwright's `page.evaluate()` is skipped unless it is given a field of the user. A Python function whose `try` shows no check is at low confidence, and `isLoginRequired` that returns true fails closed
- PSC-AGENT-001, PSC-AGENT-002, and PSC-AGENT-003 no longer take `listDropboxFolders`, `drag_and_drop`, `get_recent_charges`, `execution_summary`, and `evaluate_plans` for dangerous names, except that a tool which takes code still runs it (`get_execution_result(code)`). `truncate(text, 80)` changes a value, `Order.truncate()`, `truncate(Order)`, and `truncate("orders")` delete. A tool that starts with `get` or `list` and goes on to delete or refund (`get_or_delete_user`) is not read-only. `ROOT` and `MASTER` name a privileged credential only together with a word for one, in any order (`ROOT_DB_PASSWORD`, not `PROJECT_ROOT`)
- PSC-MCP-003 skips a FastMCP server only when every value that its `auth=` can have is a `StaticTokenVerifier`
- New screening signals: `no-cookie-auth` (no authentication library, and no code that sets or reads a cookie or a session), `localhost-bind` (a server or a FastMCP run that listens on the local machine, unless it does so only under `__main__` or a Dockerfile, compose file, or Procfile sets another host), `unbounded-range`, and `django-dev-settings`. Until the probability model is refitted, a new signal is shown with the finding but has no weight in its probability. More paths count as non-production (`evals/`, root `sim/`, `challenges/`, `evaluations/`, and `tutorials/`, `testproj/`, `test_project/`, `example_project/`, `adapter-tests/`, `e2e-compat/`, `dev-scripts/`, `mock-server.*`, `.env.example`, `{{cookiecutter.*}}/`)
- `Procfile` is read like a Dockerfile, and `LineIndex` objects are built on the first match, which makes scans of large repositories faster

### Security of the scanner

- A crafted version number or a long run of escapes in a scanned file no longer makes a scan hang

### Examples

- The secure Next.js app runs on Next.js 15, and the example apps no longer declare versions with known vulnerabilities, except the ones that are planted bugs
- The secure Django app limits requests per user and sign-in attempts per address, and the secure Express app limits API requests per address

### Docs and site

- Added strictly anonymized aggregate results from the 5,500-repository open-source ecosystem benchmark (v0.4.2, calibrated 39% cutoff, domain slices, star tiers, and top rules) to `reports/real-world.json` and the docs Benchmarks page
- The first install option on the home page and in the docs is "Any agent": a prompt to paste into any agent, which installs the skill from the latest release. The `npx skills` tab is now called "skills CLI"

## 0.5.0 — 2026-12-15

### Releases and contributors

- Releases made while the repository is public also carry a signed CycloneDX SBOM for the sdist and wheel
- A release stops unless CI passed on `main` for the tagged commit, and it audits the locked dependencies and scans the whole history for secrets before anything is published
- `make lint` type-checks the Python code with ty, and the docs site is linted with oxlint and type-checked before it builds
- CI fails when too few unit tests ran or one was skipped, when no example app was measured, and when the site has no links to check

### Code review fixes

Scan verdicts change in both directions, and some findings get a new fingerprint: the ones in a handler that lives in another file than its route, and the ones on a line whose secret is now masked. Regenerate baselines after upgrading.

**JavaScript and TypeScript**

- Role checks written as `roles.includes(req.user.role)` are recognised when the role is the caller's
- Comparing the caller's tenant, or the list of tenants the caller belongs to, with the one in the request counts as a resource check in either operand order and whatever the variable is called. Comparing it with a constant no longer counts
- An ownership comparison stored in a constant counts when a later branch acts on it
- A 401 or 403 that depends on a credential header, or on what a helper found for it, counts as authentication in handlers and middleware
- Middleware that calls `next()` for callers without a session is no longer taken for a login check, and optional login on a whole app or router no longer marks its routes as public. Scans may report more unauthenticated changes (PSC-AUTHN-011)
- Path conditions inside Next.js, Express, Hono, and Fastify middleware are evaluated for each route
- NestJS: a roles guard that lets callers through when no role is declared counts only where a role is declared, and middleware applied with `consumer.apply().forRoutes()` is read
- Handlers are read when they are wrapped, bound, class fields, members of an exported object, or the last item of an array. Wrappers defined in the project are judged by their code
- Routes registered with `app.openapi(createRoute(...), handler)` are extracted, and hooks of plugins made with `fastify-plugin` apply to the parent
- Next.js: middleware under a top-level `src/` is found, and routes with a URL segment called `app` or `pages` are no longer missed
- Imports through `baseUrl` in tsconfig.json or jsconfig.json are resolved
- Code after a JSX element is no longer skipped
- A finding in a handler that lives in another file than its route now points to that file, so inline `permiscope-ignore` comments there work. These findings get a new fingerprint: recreate a baseline that contains them
- Writing an audit log entry from a JavaScript or TypeScript handler is no longer counted as the change that the handler makes
- A captcha token, or a record named `session` that was looked up by a request value, is no longer taken for a login
- A JavaScript ownership helper counts only when the handler may act on its answer

**Python, agents, and MCP**

- Agent tools that close over the caller, such as `toolsFor(userId)` or a user looked up before the tools are made, are recognized as scoped to that caller in JavaScript, TypeScript, and Python
- Agent tools written as classes are found: LangChain and CrewAI `BaseTool`, smolagents `Tool`, and LangChain.js `StructuredTool` and `Tool`. So are `function_tool(fn)`, `mcp.tool()(fn)`, and tools registered on a server that is passed to an untyped parameter
- Python MCP servers are judged with the HTTP middleware around them and with an assigned `mcp.auth`, so a server behind a bearer-token middleware is no longer reported as unauthenticated. CORS and similar middleware is still no check
- Python dependencies, decorators, hooks, and handlers that reject a request without a valid credential count as authentication whatever they are called
- A FastAPI dependency that returns `None` for an anonymous request no longer counts as authentication, unless the handler or another dependency rejects the missing user
- FastAPI routes protected by `APIKeyHeader`, `HTTPBasic`, `OAuth2AuthorizationCodeBearer`, and the other security schemes are recognized as authenticated
- Flask blueprints and FastAPI routers are found when they are imported from another module, and routes whose prefix is not a literal are kept. Routers that cannot be resolved are counted in the coverage
- Decorators on a Flask `before_request` hook are read
- Identities from Flask-JWT-Extended (`get_jwt_identity()`, `get_current_user()`, and claims of `get_jwt()`) are recognized
- Python helpers that are given the loaded record, such as `ensure_owner(order, user)`, are followed. A helper whose answer is ignored, printed, or logged is no check
- Django REST Framework object permissions count only when a view's own `get_object` calls `check_object_permissions`, and what that method reads and checks is part of the handler
- When a scan holds several Django projects, each is judged by its own settings
- Requirements files in a `requirements/` directory are read for known vulnerable versions
- The `dontAsk` permission mode is no longer reported as a permission bypass
- One unreadable agent configuration file no longer drops the results of the others

**Rules**

- PSC-AUTHN-016 reports NestJS, Fastify, and Hono tokens that are issued without an expiry, reading the module or plugin defaults, the call's options, and the `exp` claim
- PSC-MCP-002 finds token passthrough when the tool's call is written on one line or the token is copied to another variable first
- PSC-AUTHZ-008 finds a full user record sent inside an object, such as `res.json({ user })`, and no longer says a password is exposed when the code removes it first
- PSC-AUTHZ-004 accepts a request body that a handler or middleware replaced with the result of its schema
- PSC-MCP-005 no longer reports a server that binds every interface when its code enforces authentication and validates Host or Origin
- PSC-TOKEN-008 no longer mistakes Django's own `user.groups` relation for the Entra ID groups claim
- PSC-AUTHN-001 rates decoding a token only to read when it expires as low severity
- PSC-AUTHN-003 states what PyJWT and python-jose do when no audience is passed, at low confidence
- Fewer false positives: Python constants that only name a key, test and development settings classes, identity headers on responses, a fast digest that bcrypt or another slow hash takes, session fixation where the session lives in the cookie, and middleware that marks a failed sign-in and continues
- Token findings say plainly when a token never expires, and no longer say that anyone can read an encrypted Auth.js session token
- `PSC-AUTHZ-001` reports reads by ID that only check that the record is `active` or `live`
- A documented 404 in a NestJS decorator or Fastify schema no longer hides `PSC-AUTHN-011` or `PSC-AUTHZ-012`, and Flask and FastAPI handlers that only abort are no longer reported by `PSC-AUTHN-011`
- `PSC-AUTHZ-004` reports DRF viewsets that let clients set `is_superuser`, `is_staff`, `groups`, or `user_permissions` through a `fields = "__all__"` user serializer
- PSC-AUTHN-004 reports a hardcoded JWT key that is converted to bytes first, such as `Buffer.from('…')`

**Reports, diff, and the Action**

- Goldfish briefs mask secrets that span several lines, such as private key blocks and keys in wrapped `jwt` calls
- Reports mask a JWT key in a wrapped call or inside `Buffer.from`, `createSecretKey` or `TextEncoder().encode`. The fingerprint of a finding on such a line changes, so regenerate a baseline that holds one
- SARIF output has unique rule tags, `justification` on suppressions and percent-encoded paths, so code scanning accepts it
- The GitHub Action no longer uploads suppressed or baselined findings to code scanning
- `permiscope diff --base REF` compares with the merge base of REF and HEAD, so newer commits on the base branch no longer count as changes of the pull request
- `permiscope diff` matches findings in files that git reports as renamed, and findings of routes that moved to another file, instead of listing them as new and resolved
- `permiscope diff` lists files it could not analyze (`not_analyzed` in JSON) and no longer counts their findings as resolved
- Every report names the files that could not be parsed and the Python version that ran the scan. With `--fail-on`, a warning on stderr says what the gate did not check
- Review verdicts change the posture rating of the areas they cover
- `--fail-on` keeps its exit code when the reader of the output stops early, for example `| head`
- `--limit` rejects values below 1
- SQL tables are read the same whatever ends the statement, such as `ENGINE=InnoDB`, `WITHOUT ROWID` or `PARTITION BY`. Drizzle and TypeORM models are read past nested options and methods
- SQL, Drizzle and TypeORM files with many unclosed blocks no longer hold up a scan
- Markdown reports escape repository text, so a route or a setting cannot break a table, or become a link, an image or HTML
- The Mermaid access graph no longer merges routes whose names differ only in punctuation
- A saved scan with values outside the format, or a verdicts or baseline file that is nested too deeply, is a usage error (exit 2)
- `-o` writes to devices and pipes, such as `/dev/stdout` and `>(command)`; a symbolic link to one is still replaced, not followed
- A code file that could not be parsed lowers the coverage rating to partial

**Docs, site, and examples**

- Every workflow example that uploads SARIF grants `actions: read`, which private repositories need
- Accuracy figures follow the shipped calibration, and the published totals count only open-source projects, not the repository's own examples
- The FAQ, docs home, and landing page say that authorization design defaults to Permit and names the alternatives
- The rating tables explain the probability cutoff and registrations that could not be read, and report examples write under `.permiscope/`
- The landing page prints in full, its GitHub link has an accessible name on phones, and the footer's Permit.io link is underlined
- The secure FastAPI app limits an organization's patient list to clinicians and admins and audits lists of patients and records; the secure Flask app no longer lets an owner resubmit a decided expense; the secure Express app uses Express 5, so a failed handler answers 500 instead of stopping the server
- The Node apps no longer carry partial lockfiles, and both Express apps ship their initial database migration
- `scripts/calibrate.py --write` refuses to run without `--reviews`

### Brand, site, and docs

- New identity for Permit Permiscope: a mark that draws a periscope as a P whose foot kicks into a checkmark, Permit.io's orange and violet, and Bricolage Grotesque, Manrope, and IBM Plex Mono. Logos, icons, and colours are in `assets/brand/`
- The landing page is rebuilt around a real finding from `examples/vulnerable-express-api`, and the docs, README banner, diagram, and social images use the new identity in light and dark themes
- The font license notice moved from the site footer to a new Credits and licenses page, linked from the footer

### Packaging and listings

- The Python package will be published on PyPI as `permit-permiscope`, because the name `permiscope` there belongs to an unrelated project. The command it installs is still `permiscope`
- Each release also carries `permiscope-skill.zip`, the skill alone, for upload in claude.ai, Claude Desktop, and Cowork. The installation docs, README, and landing page show that path and VS Code's **Install Plugin from Source**
- The Claude directory listing icon, `.claude-plugin/icon.png`
- Plugin manifests, the Codex listing, and the package metadata link to the site at `https://permiscope.permit.io`, and the Codex listing uses Permit.io's violet

### Auth Design mode

- New skill mode for designing authentication and authorization, not only reviewing it: a requirements interview, an authentication architecture per principal and client, the smallest authorization model that fits (RBAC, tenant-scoped RBAC, ReBAC, ABAC, agent delegation), an enforcement architecture, and a merge-sized implementation plan with tests and the `PSC-…` rules that guard each decision. It grounds the design in `discover` and `scan` output when there is a repository
- Authentication advice stays vendor-neutral. For authorization, the mode uses the engine the user names or the team already runs, plain code when no model is needed, and otherwise defaults to Permit.io when a policy model is needed or the policy needs ReBAC, ABAC, delegation, or approvals, saying so and naming the alternatives
- `references/auth-design.md` and the `assets/auth-design-template.md` Auth Design Record, plus a new guide on the site

### Security of the scanner

- Scanning a repository no longer lets its git settings run programs: every `git` call ignores hooks, filters, file-system monitors, and other configured commands, and has a time limit
- The GitHub Action runs its own modules only, whatever files the checkout contains, and its `path` and `baseline` inputs must resolve inside the workspace. `python -m permiscope` no longer imports modules from the current directory
- Redaction covers whole private keys, every secret assignment on a line, and more credential formats, in every field of every report. Compiler warnings no longer print scanned source lines
- Text from the scanned repository cannot add lines, control characters, or workflow commands to terminal, Markdown, or Action output, and is capped in the agent brief
- `permiscope report` checks the types of a saved scan before it renders it

### Settings that hide findings

- Coverage notes say when a project's `.permiscope.json` excludes paths, ignores rules, or changes what counts as a check. `--no-suppress` also ignores those settings, and `diff` uses the base revision's settings, so a change cannot hide its own findings
- `diff --no-suppress` scans both sides without suppressions and project settings
- A missing baseline file is a usage error that names the command to create it
- The commands that reports and `--help` suggest write to `.permiscope/`, which scans skip. Reports in the scanned directory were read by the next scan
- The Markdown report recommends gates by severity and confidence, without the probability cutoff

### Coverage

- Every file that a scan leaves out is counted with its reason: excluded directories that hold code, nested repositories, unreadable directories, oversized files, test directories, and a total size limit
- A failure in one file is recorded and no longer ends the scan, and repeated or malformed source no longer makes extraction take minutes
- A comment, string, or template that is never closed is reported as a parse error
- Route and tool registrations that are seen but cannot be read, including NestJS methods and the procedures and routers of tRPC, are counted in the coverage notes, and lower the coverage rating to partial. The JSON report has the count as `coverage.routes_unread`

### Authentication and authorization verdicts

These change which endpoints are reported as protected.

- Middleware, guards, decorators, and dependencies count for what their definition does when the scan can read it: one that never rejects a request is `none`, with evidence. When it cannot be read, the name decides, word by word, or the verdict is `unknown`
- Opt-outs (`optional=True`, `auto_error=False`, `credentialsRequired: false`, `.unless()`, `anonymous`) are no longer enforcement
- In a handler, looking the caller up is authentication only when the request is rejected without one, and a role or ownership check counts only when its result is used to reject
- Express paths given as arrays, constants, or regular expressions are read; prefixes are compared by segment with parameters as wildcards; `all()` and wildcard routes that call `next()` are middleware; and a conditional `use()` makes authentication `unknown`
- Next.js middleware counts only for the paths its matcher covers and only when it rejects; it is `unknown` when its definition is not among the scanned files. NestJS global guards stay in their own application
- A check behind `asyncHandler` or a similar wrapper counts, and owner checks with `equals()` or on subscripts are resource-level checks
- FastAPI dependencies resolve through modules, aliases, lists, and callable objects. Flask hooks of an application reach its blueprints, and a decorator above the route decorator has no effect
- Django REST Framework permissions are evaluated per route: `get_permissions`, `@action` overrides, composed classes, read-only classes, and the body of project permission classes. A default of `AllowAny` is `none`, and Django's `LoginRequiredMiddleware` does not cover DRF views
- An MCP server's authentication is that of the endpoint that serves it, and its most exposed transport counts

- A handler that leaves early on what a helper returned is authenticated when the helper refuses, and one that returns what another function returns is judged by that function, through imports, re-exports, and up to four calls. A check outside the scanned files makes the verdict `unknown`
- A helper that never refuses, whose result is ignored, or that gives anonymous callers a default is no check, and neither is another service's 401; a bare 403 is `unknown`
- A handler that only returns a constant is not state-changing
- A SQLAlchemy query by primary key, or whose result is only used to take one row, is not a list

### Extraction

- JavaScript: routers however they are made or passed, including class fields, factories, plugin callbacks, and imports; chained and generic route calls; router prefixes; re-exports, barrels, and `@/` paths per package; handlers behind wrappers and any return type; NestJS methods whatever their decorators and signature, with every path of a route or controller that has several; and tRPC procedures under any name, judged by the middleware they are built with
- Python: `add_api_route`, `add_url_rule`, `MethodView`, Flask-RESTful and Flask-RESTX resources, routers on instances, nested blueprints, and paths built from constants
- Django: URL patterns in lists, included modules, and imported routers; wrapped views; generic views with a model; and settings read entry by entry
- MCP and agents: class-based servers, named and wrapped handlers, servers made in functions, `add_tool`, and low-level call handlers. A tool that asks for approval no longer approves the others in its file
- Data access: Knex, MongoDB, Kysely, PyMongo subscripts, SQL in Python, models behind a module, and queries held in a variable. Only the filter of a statement makes it scoped, not what it writes or logs, and a write takes the raw body only when the whole object flows into it
- `exec` on a regular expression or a query object is no longer code execution, and SQL that deletes, drops, or truncates makes a tool destructive
- `pyproject.toml` dependencies with extras, dependency groups, and uv development dependencies are read
- Installed versions come from pnpm, Yarn, Bun, Poetry, uv, PDM, and Pipenv lockfiles too, also from the one above a workspace package; the inventory marks them `locked`

### HTML report

- The report header carries the new Permiscope mark
- Fits a 320-pixel screen and keeps the section links there; links in text are underlined; dismissed and intended findings meet AA contrast; printing is light in every color scheme; scrolling respects reduced motion; wide tables scroll from the keyboard; and a malformed URL hash no longer stops the script

### Output files

- `-o`, `baseline`, and Goldfish output are never written through a symbolic link inside the scanned repository, and the temporary file has an unpredictable name

### Field-test accuracy and agent configuration

- `PSC-AGENT-007` cites the helper file path when an unbounded list query lives in a helper called from a route, skips secondary `in` queries bounded by an earlier paginated query and child queries bounded by an enum composite key in the schema, and lowers confidence on single-resource detail child queries
- `PSC-AUTHZ-001` recognizes post-fetch visibility and publication status guards on reads (e.g., `status !== "PUBLISHED"`) and lowers confidence on authenticated `GET` reads of schema-defined models with no direct or transitive user or tenant ownership field
- `PSC-TOKEN-002` and `PSC-TOKEN-005` detect raw SQL account-status lookups against `users`, `accounts`, `profiles`, `members`, and `principals` tables (with optional schema prefixes) and narrow their messages when per-request account status checks are observed
- Shell and PowerShell scripts (`.sh`, `.bash`, `.zsh`, `.ps1`) are counted in `coverage.unsupported`, and scans with zero entrypoints alongside unsupported-language files no longer report `coverage: good`
- `posture` aligns area ratings with `probability.CUTOFF` and review verdicts so low-probability or dismissed high-severity findings rate `needs-attention` instead of `at-risk`
- Coding-agent permission and hook configurations (Claude Code `.claude/settings*.json` / `$schema`, Cursor `.cursor/cli.json` / `hooks.json`, Gemini `.gemini/settings.json`, and Codex `.codex/config.toml`) are inventoried in `signals.agent_configs`, surfaced in `posture` and `agentic_delta`, and checked by `PSC-AGENT-006` for bypass or wildcard auto-approve modes (noting compensating `deny` rules or hooks when present)
- Authorization and approval checks only count as enforced when their result actually gates execution: discarded boolean permission calls (`permit.check`, `ability.can`, `hasPermission`), swallowed throwing checks (`try { authorize(...) } catch {}`), non-rejecting `if` blocks sharing a handler with an unrelated `404`, ignored custom `authz_functions` assignments, and ignored or `false` approval flags no longer suppress findings
- Per-operation guard coverage: queries inside positive authorization branches (such as `if is_admin():`), Flask `session["id"]` subscript scoping, NestJS `@Authenticated({ permission, admin: true })` decorator options, and tenant-filtered queries under permission-guarded tenant routes are recognized, while ownership checks placed *after* a mutation no longer suppress `PSC-AUTHZ-001`
- Data semantics and provenance: `schema.py` now parses SQL DDL/migrations (including per-table PostgreSQL RLS), Drizzle tables, TypeORM entities, and sensitive PII/credential/financial columns; `PSC-AUTHZ-002` flags generically named models holding sensitive columns; per-table RLS lowers `PSC-AUTHZ-001`/`PSC-AUTHZ-002` confidence with an explicit assumption; caller-scoped parent reads propagate authorization to child queries using `<parent>.id`; and `PSC-POLICY-002` lowers confidence when no multi-tenant membership schema is present
- False-positive reduction across extractors and rules: fail-closed multi-strategy `try/catch` guards (`signals.py`); destructuring taint, identity-alias helper following, key-aware object-literal argument mapping, and NestJS `@Acl` / `checkAcl` recognition (`extract_js.py`, `signals.py`); Python C3 MRO class resolution, aliased DRF framework bases, and Flask-RESTful `method_decorators` dicts (`extract_py.py`); route-parameter tenant lookups and membership-query guards (`rules/authz.py`, `extract_py.py`); non-RBAC chat/migration/ARIA role filtering in `PSC-AUTHZ-007`; pure in-memory helper and fixed-retry-loop filtering in `PSC-AUTHZ-011`; no-op stub handler filtering in `PSC-AUTHZ-012`/`PSC-AUTHN-011`; sentinel/alias and same-input password-validation filtering in `PSC-AUTHN-015`; inline/spread `exp` and manual `aud` checks in `PSC-AUTHN-016`/`PSC-AUTHN-003`; OAuth/callback/throttle recognition in `PSC-AUTHN-017`; and tenant-before-admin ordering in `PSC-POLICY-002`
- NestJS `@RequireAuthentication` / `UnauthorizedException` `CanActivate` guard recognition (`extract_js.py`) and refitted probability model (`calibration.py`, `reports/calibration.json`, balanced cutoff `0.39`, held-out AUC `0.916`, including a fitted coefficient for `PSC-POLICY-002`)
- Removed external training-app dumps from `reports/` and anonymized `reports/real-world.json`, `reports/README.md`, and the docs benchmarks page so no third-party project names, repository URLs, commit SHAs, or path identifiers remain in the repository; refreshed the in-repo Express example reports
- `.permiscope.json` accepts `1.0` for `max_file_bytes`, as JSON editors do, and rejects a `$schema` that is not a string

### Baselines: some fingerprints changed

Regenerate a baseline that holds one of these, or the finding shows up as new once:

- `PSC-AUTHN-004` and `PSC-AUTHN-005` include a short digest of the value, so a replaced secret is a new finding
- Findings about the whole project are identified by rule instead of by the line that represents them: `PSC-LIFE-001`, `PSC-LIFE-002`, `PSC-LIFE-003`, `PSC-AUTHN-017`, `PSC-AUTHZ-007`, `PSC-POLICY-006`, `PSC-POLICY-007`, `PSC-POLICY-004` (role sprawl), `PSC-TOKEN-005` (issuance without revocation), and `PSC-AGENT-007` (collapsed)
- Findings on a line with an inline `permiscope-ignore` comment: the comment is no longer part of the fingerprint
- `PSC-AUTHN-020` in a requirements list or a TOML table: the finding points at the requirement instead of line 1
- `PSC-AUTHN-001` with decode options held in a variable: the finding points at the decode call, one finding per call

### `diff` and suppressions

- `permiscope diff` reports a second copy of a known line as new, lists findings that the change suppresses under "Newly suppressed" instead of "Resolved" (`newly_suppressed` and `suppressed` in JSON), and reports a weakened entrypoint when two services share its route
- A `permiscope-ignore` marker counts only as the first words of a comment. Text in a string, in JSON, or later in a comment suppresses nothing, and `{/* permiscope-ignore … */}` works in JSX
- Reasons are redacted, and reports name at most five malformed markers

### Goldfish and reviews

- Brief files and baselines are never written through a symbolic link, and a briefs directory whose `index.md` Permiscope did not write is refused
- A brief for a secret (`PSC-AUTHN-004`, `PSC-AUTHN-005`) shows a redacted excerpt and tells the reviewer not to open the file. Every brief keeps repository text between two markers and says that it is untrusted data and that secrets are never printed
- A verdicts file whose verdict contradicts its probability (`dismissed` at 0.8) exits `2`
- The skill keeps a review's files in `.permiscope/`, which git ignores, asks before starting more than 10 reviewers or deleting the folder, and reports findings as unchallenged when the assistant cannot start subagents

### Probability

- `--min-probability balanced` no longer drops critical and high vulnerabilities at high confidence that nothing argues against, so a gate on it holds in large repositories
- A screening signal never raises a probability

### Fewer missed findings

- `PSC-AUTHN-001`: a decode-only JWT is found under any import name, with `jwt-decode`, and in a file that also verifies or signs other tokens
- `PSC-AUTHN-002`, `003`, `004`, `016`: renamed and destructured JWT imports, and options held in a variable
- `PSC-AUTHN-004`: secrets in `const`, `let`, `var`, and class fields, an identifier passed as the JWT key, `app.config.from_mapping`, and pydantic `Field` defaults
- `PSC-AUTHN-007`: `csrf_exempt` in Django URL configurations
- `PSC-AUTHN-009`: passwords stored, compared, or looked up in plaintext
- `PSC-AUTHN-015`: header names written as strings, such as `req.headers['x-api-key'] === process.env.API_KEY`
- `PSC-AUTHN-019`: origins in a list variable, callbacks that echo their parameter, and Flask-CORS `resources`
- `PSC-AUTHZ-004`: the whole body in the second argument of mongoose updates, in `new Model(req.body)`, and in `Object.assign(record, req.body)`
- `PSC-AUTHZ-006`: roles and admin flags destructured from the request
- `PSC-AUTHZ-009`: inline middleware, and a variable that defaults to allow
- A comment that mentions a check no longer hides a finding, and a comment that describes a bad pattern no longer creates one
- A rule that raises is recorded in `coverage.rule_errors` and the others still run

### Fewer false positives

- `PSC-AUTHN-004`: labels, translations, column types, error codes, storage keys, and secret-store references
- `PSC-AUTHN-006`: readable CSRF and XSRF cookies. `PSC-AUTHN-008`: storage keys that only contain a word such as "access"
- `PSC-AUTHN-001`: a predicate that only compares the issuer or audience of an unverified token is a low-severity, low-confidence note, and claims that choose a key or an environment are fine when a later call in the function verifies the same token
- `PSC-AUTHN-011`: medium confidence when several open routes begin with the same unrecognized call, or when most routes have authentication that could not be resolved
- `PSC-AUTHN-020`: the version in the lockfile decides when there is one. Without it, a range that can install the fix says what it allows instead of naming its lower bound as installed
- `PSC-AUTHN-010`, `011`: tenant headers next to a membership check, and public intake forms, are low confidence
- `PSC-AUTHN-013`, `014`, `015`, `016`, `017`, `018`, `019`, `020`: narrower matches, and a version range that can install the fix is medium confidence
- `PSC-AUTHZ-001`, `003`, `004`, `005`, `006`, `008`, `009`, `010`, `011`: judged by what the code decides, not by nearby words
- `PSC-AGENT-008`: JSX elements, and instructions in `AGENTS.md` that hide nothing
- `PSC-MCP-002`, `PSC-MCP-004`: exchanged tokens and stdio servers. `PSC-POLICY-001`, `PSC-POLICY-004`: cloud resource names. `PSC-TOKEN-006`: account and profile records that belong to a user
- The unpinned-algorithm message of `PSC-AUTHN-002` cites CVE-2022-23540 for unsigned tokens with a missing key and CVE-2022-23541 for RSA/HMAC confusion

### Compliance relevance

- A control is "supported by observed evidence" only when a signal says something about that control, and AAL2 never is. NIST CSF 2.0 titles and several PCI DSS and ISO mappings were corrected

### Performance

- Several rules took quadratic time on repeated or unfinished source and no longer do
- A FastAPI file with 2,000 routes scans in about 4 seconds instead of minutes

### Examples and evaluation

- `expected.json` names every accurate finding that is not a planted bug, one by one, and a secure twin must have no open finding at any confidence. Five accurate findings became labels (Express 59, FastAPI 41, Flask 27, Next.js 16, Django REST Framework 12)
- The secure FastAPI and Next.js apps end tokens on sign-out

### Docs and site

- The documented workflows set `persist-credentials: false` on every checkout, grant the SARIF upload its permission, and no longer pass a baseline that does not exist
- The docs list the known extraction gaps, say which rules the probability was fitted on and when, and describe gates, baselines, and suppressions as they work
- Report commands write under `.permiscope/`, which the scanner skips, so a later scan does not read its own reports
- `reports/` and the site name no file or line of a third-party project
- The site links the policy and token rule pages, sends a Content-Security-Policy and HSTS, works by keyboard and without JavaScript, and underlines links in text
- The quickstart has every install command, and `SUPPORT.md` says where questions go

### GitHub Action

- The Action names the actions it uses by commit, so it also runs where GitHub is set to require full-length commit SHAs

### Releases

- Each release carries a `SHA256SUMS` file, and the plugin archives are reproducible. `SECURITY.md` has the commands that verify a download's checksum and provenance.

### Contributors

- `make lint` runs every check of CI's lint job: file hygiene, ruff with more rules, typos, actionlint, zizmor, gitleaks, and the Agent Skills validator. The tools are pinned in `uv.lock`, any uv or pipx runs them, and `make hooks` runs them before each commit.
- One `CI` check covers every job, with a secret scan of a pull request's commits, an audit of the docs site's packages, and a build that has to be reproducible

## 0.4.2 — 2026-11-19

### Plugin

- The plugin now lives in `plugins/permiscope/`, so Claude Code, Cursor, and Codex install only the skill and its manifests (about 1.4 MB) instead of the whole repository. The Action, the pre-commit hook, and the Python package are unchanged.
- **Gemini CLI:** `gemini extensions install https://github.com/permitio/permiscope`. Each release attaches the plugin as an extension archive.
- An [Agent Plugins](https://agent-plugins.org) `plugin.json`, which VS Code, Copilot CLI, Cursor, and Kiro read
- The JSON schema URLs moved with the skill, to `…/main/plugins/permiscope/skills/permiscope/assets/`. Update a `$schema` in `.permiscope.json` if you set one.
- Running the CLI from a clone is now `python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py`

### Docs and listings

- A privacy statement (`docs/privacy.md` and the site's privacy page) covering what each install path processes, sends, and keeps, including what the GitHub Action uploads to code scanning
- `SUPPORT.md` routes questions, false positives, missed findings, and security reports; `SECURITY.md` states what is in scope and when to expect a reply
- The README lists the policy-quality and token checks and the supported stacks, and shows current example output
- The Codex listing uses a subtitle within OpenAI's 30-character limit and adds a composer icon
- The CI guides warn that public repositories show scan results to anyone

## 0.4.1 — 2026-11-18

### Fixes

- `PSC-TOKEN-006` no longer reports offboarding gaps in code that has no sessions or tokens to outlive the account (no verification, no token issuance, and no identity library)
- The terminal report prints the coverage warning under the entrypoint counts, and says "No open findings, but coverage is limited" when no route could be assessed

## 0.4.0 — 2026-11-18

### Policy quality: where the access model should be finer-grained

- **Seven `PSC-POLICY-*` rules** (`--rule policy`, a new `policy` posture row, and a new rule page). They point at where authorization exists but is coarser than the data it protects, with the finer-grained alternative in each finding:
  - `PSC-POLICY-001` wildcard grants (`'*'`, `'invoice:*'`, CASL `manage all`, Cerbos `actions: ["*"]`)
  - `PSC-POLICY-002` an authorization function that returns allow for a global admin in a multi-tenant app
  - `PSC-POLICY-003` a role on the user while users join tenants through a membership with no role
  - `PSC-POLICY-004` role names minted per resource (`` `document:${id}:editor` ``) or role sprawl
  - `PSC-POLICY-005` role checks combined with resource attributes in handler code (implicit ABAC)
  - `PSC-POLICY-006` several by-ID operations on one model behind a role or type-level permission only
  - `PSC-POLICY-007` one role gating many unrelated capabilities, including Django REST Framework `IsAdminUser` back offices
- **Role inventory** recognises `requireRole('x')`, `hasRole`, `@Roles(...)`, `roles_required`, and dict-style claims (`"admin" in user["roles"]`, `claims.get("role") ==`)

### Tokens: overload, lifetimes, revocation, and offboarding

- **Nine `PSC-TOKEN-*` rules** (`--rule token` and a `tokens` posture row). Lifetimes are resolved to seconds across jsonwebtoken, jose, PyJWT, Flask-JWT-Extended, SimpleJWT, NextAuth, Auth0 Actions, and cookie `maxAge`, including constants, arithmetic, `timedelta`, and environment defaults:
  - `PSC-TOKEN-001` roles, permissions, groups, scopes, or memberships signed into tokens (stale access after a role change; cookies over 4 KB and headers over 8 KB)
  - `PSC-TOKEN-002` access tokens over 1 hour and stateless sessions over 24 hours
  - `PSC-TOKEN-003` refresh tokens that are not rotated and invalidated, including SimpleJWT without rotation, blacklisting, or the `token_blacklist` app
  - `PSC-TOKEN-004` refresh that mints tokens without loading the account
  - `PSC-TOKEN-005` self-contained tokens that nothing can revoke, and logout that only clears the cookie
  - `PSC-TOKEN-006` deactivating a user or removing a member while their sessions and tokens stay valid
  - `PSC-TOKEN-007` a whole user record signed into a token
  - `PSC-TOKEN-008` Microsoft Entra `groups` claims read without handling group overage (over 200 groups in a JWT)
  - `PSC-TOKEN-009` broad provider scopes (`https://mail.google.com/`, GitHub `repo`, Graph `*.ReadWrite.All`), medium when agents use the grant
- **Compliance topic `account-lifecycle`** relates offboarding findings to SOC 2 CC6.2, ISO/IEC 27001 5.18, NIST SP 800-53 AC-2, PCI DSS 8.2.5, and HIPAA 164.308(a)(3)(ii)(C), as relevance only
- The agentic delta cites policy and token findings in its Authorization, Credentials, and Revocation rows

### Design notices

- A low or info finding that is not a vulnerability (a 2-hour access token, a wildcard owner grant, roles in a short-lived token) is a **design notice**. Notices are reported and shown in posture as "design notices to review", but never turn a compliance control into "Potential gap" on their own and never fail `--fail-on medium`. The skill and report template give notices their own section

### Accuracy and coverage

- **Blind spots are no longer reported as clean.** Coverage is `limited` when web frameworks are present but no request entrypoint was extracted, and `partial` when a framework has no extractor
- FastAPI dependencies that decode a JWT with a raising verifier count as enforced authentication
- `"BLACKLIST_AFTER_ROTATION": False` and token introspection are no longer read as revocation evidence
- "Authz mechanisms observed" no longer lowers the probability of policy-quality findings
- The terminal's `--min-probability` hint no longer prints when the flag is already set, and truncated severity headers say "N of M"

### Examples

- New plants and labels in every vulnerable example: Express (organization role map, token refresh, member removal, project rename, invoice void limits, Gmail sending), Django (SimpleJWT for the mobile app and a sales-operations back office), Flask (mobile bearer tokens and Entra ID sign-in), and Next.js (per-user roles and document sharing). Every secure twin still scans clean

## 0.3.0 — 2026-11-04

### Documentation

- **Field report:** a docs page on what Permiscope found in 27 open-source codebases, which findings were real, and why 8 of the 9 issues in production apps scored below the balanced cutoff until a Goldfish reviewer read the code. Production apps stay unnamed until their issues are fixed

### Probability and false-positive screening

- **Every finding has a probability:** the calibrated chance that it is real and worth a developer's attention, in every format (`probability` in JSON, `properties.probability` and `rank` in SARIF). It comes from a logistic model fitted on 295 judged findings from 26 open-source repositories plus the planted bugs in the example apps, and each finding's `screening` list says what lowered it. `calibration` in the JSON records the model's cutoff and fit date
- **Balanced cutoff:** `--min-probability balanced` (or a number such as `0.5` or `50%`) hides open findings below the cutoff on `scan`, `report`, `diff`, and `goldfish`, and the GitHub Action has a matching `min-probability` input. The cutoff maximizes F1 averaged over held-out real-world and example findings. On judged real-world findings it keeps 71% of real findings at 52% precision (unfiltered, 27% were real); on the example apps it keeps 98.5% of planted bugs and no secure-twin finding. The HTML report has a probability chip on every card and a filter for findings above or below the cutoff
- **Goldfish probabilities:** the Goldfish report shows each finding's probability before and after counter-evidence, and the brief index shows the final one. The briefs leave it out so reviewers are not anchored, and ask for a verdict and a probability judged on whether the weakness is present, not how much it matters. A new `intended` verdict covers accurate findings that are harmless by design (public endpoints, tests, seeds, documented placeholders); `dismissed` now means the claim is wrong. `--verdicts` takes the reviewer's `probability`, works with every format, and combines it with Permiscope's into `review.combined` (kept between 1% and 99%), which then drives ranking and `--min-probability`. On 96 judged findings, zero-context reviewers marked every real finding `confirmed` or `likely`, and the combined probability kept all of them at 88% precision
- `scripts/calibrate.py` refits the model and cutoff from a private labelled dataset and writes `calibration.py` and the aggregate `reports/calibration.json`; per-repository labels are never published
- **Fewer false positives on real code.** Fixes driven by the judged findings stopped reporting 106 judged false positives and intended findings without losing any judged real one (652 open findings on the same repositories fell to 419):
  - Vitest and Jest setup files count as tests. Findings in examples, fixtures, seeds, mocks, stories, and docs stay reported but get a `non-production-path` screening signal that lowers their probability
  - Unverified `jwt.decode` that only peeks at a token before a keyed, verified decode in the same function is no longer reported; JWT audience findings drop to low confidence when the app mints its own tokens and never sets an audience
  - Hardcoded-secret rules skip docstrings, key prefixes, file paths, URLs, password hashes, and values named like masks, sentinels, directories, or strength rules
  - Timing-unsafe comparisons skip enum and type discriminators, password-confirmation fields, SQLAlchemy column predicates, and `'use client'` code
  - Django CSRF-exempt views that never touch the session or logged-in user are not reported
  - Webhook findings skip non-POST routes, user-authenticated routes, and capability URLs with a secret in the path, and recognise `x-*-signature`, `webhook-signature`, and Telegram secret-token headers as verification
  - Authorization N+1 findings skip synchronous `filter`/`some`/`every` predicates and `can<Verb>` helpers that are not access checks (`URL.canParse`, `canMerge`)
  - Route wrappers with an `auth` option (`withApi({ auth: "session", handler })`) are classified from the option, and sign-out paths count as auth endpoints
  - Data operations followed into another file are reported at that file and line
  - Python files using Python 3.14's unparenthesized `except A, B:` parse instead of being skipped

### Visual reports

- **Visual HTML report:** `scan` and `report` take `--format html` and write one self-contained page: a conclusion-first summary with a severity × confidence matrix, the access map, an interactive access graph, agents and MCP servers with the lethal-trifecta check, filterable finding cards, compliance relevance, and coverage limits, in light and dark themes. The page makes no network requests: its style and script are pinned by a Content-Security-Policy, and the CLI checks the page before writing it atomically and prints a receipt
- **Review verdicts:** `--verdicts FILE` shows each finding as confirmed, likely, dismissed, intended, or needs-runtime, with the reviewer's note and probability, so a Goldfish review can be handed over as a report. The format is `assets/verdicts.schema.json`, and gates still count every open finding unless `--min-probability` is set
- **Source links:** `--source-url "https://github.com/OWNER/REPO/blob/COMMIT/{path}#L{line}"` links every location in the HTML report to the reviewed commit
- **Mermaid views:** `graph --view exposure` draws only entrypoints with open findings, grouped by how callers authenticate, and `graph --view agents` draws MCP servers and agent toolsets with the data and credentials each tool reaches
- The access graph's Mermaid (in `graph` and the Markdown report) quotes its labels, so routes and library names with parentheses or braces no longer break the diagram. It failed to render for 7 of the 10 examples before
- The skill has a "Show it" step and a new `references/visualization.md` on choosing a surface, folding in Goldfish verdicts, and keeping visuals truthful; the agent brief and terminal summary suggest the HTML report and Mermaid views
- The HTML report, landing page, and docs drop the patterns [Impeccable](https://impeccable.style/) flags as generated UI (gradient text, glows, small uppercase labels above headings, icon-card rows, metric tiles, side stripes, a second cyan accent), meet WCAG AA contrast in light and dark themes, and keep prose to about 75 characters a line. The site uses Archivo instead of Inter
- A new logo: a lowercase p whose bowl is a lens with a keyhole. The HTML report's top bar shows it, and the Cursor and Codex plugin listings use the new icon from `assets/brand/`

### Working with AI assistants

- **Agent brief fits its budget without cutting findings:** `--format agent` adds whole findings until its 30,000-character budget is used, puts the usage instructions and coverage limits first, says how many findings were left out by severity, and lists verification steps and fixes once per rule
- **Follow-up commands you can paste:** the agent brief and terminal summary print next steps using the same invocation that started Permiscope, such as `python3 <skill-dir>/scripts/permiscope.py`
- **Narrow results:** `--rule` (a rule id or an area such as `authz` or `mcp`) and `--min-severity` on `scan` and `report`, and `--rule` on `goldfish`
- **One Goldfish brief per file:** `goldfish --briefs-dir DIR` writes a self-contained brief for each finding plus an `index.md`, and each brief carries the finding's fingerprint and repository root so verdicts can be matched back
- The skill finds its scanner in Claude Code, Cursor, Codex, and other assistants, instead of assuming it lives at `skills/permiscope` in the reviewed repository
- Codex metadata in `skills/permiscope/agents/openai.yaml`
- `explain` accepts short ids such as `authz-1`
- `-q` silences progress messages
- Clear usage errors, with exit code 2, when `report` is given a file that is not a scan JSON or `scan` is given a file instead of a directory
- `-o`, `--briefs-dir`, and `baseline -o` create missing directories, and a path that cannot be written is a usage error (exit 2) naming the path, not an internal error. `baseline` reports how many fingerprints it recorded, and writes LF line endings on every OS
- **The skill scans once per review:** it saves the scan to `.permiscope/scan.json` (a directory the scanner skips) and renders the brief, Goldfish briefs, and HTML report from it, so fingerprints match across steps

### Detection

- **Flask:** Flask-SQLAlchemy queries (`Model.query.get_or_404`, `db.get_or_404`, `db.select`, `db.paginate`, …) are data access, so unscoped lookups are reported. Blueprints registered inside an application factory resolve, `if current_user.id != user_id: abort(403)` counts as an ownership check, and a `db.select` paginated on another line is not unbounded
- **Django REST Framework:** viewsets whose actions, permissions, or queryset come from a project base class are analysed (they produced no routes before), and Django `tests.py` files count as tests
- **Goldfish:** row-level security and policy-as-code files count as counter-evidence only for authorization, agentic, and MCP findings, so "Policy-as-code without tests" is no longer contested by the policy files themselves. Project-level notes no longer appear in a brief's reading list
- **More secrets redacted:** keys passed straight to `jwt.sign`/`jwt.verify`, `createHmac`, `hmac.new`, `cookieParser`, or `new TextEncoder().encode(...)` are masked in every format and in Goldfish briefs, and so is source text attached to entrypoints and MCP servers in `scan --format json` and `discover`
- Dependency version specs such as `"jsonwebtoken": "^8.5.1"` are no longer redacted as secrets
- **Faster on large TypeScript repositories:** resolving an import no longer searches the whole file list, and JavaScript and TypeScript sources are parsed once per scan instead of twice. A large server codebase went from 109 to 40 seconds with identical results
- `PSC-MCP-005` findings describe their agentic impact like the other MCP rules
- Fixed a malformed counter-evidence line and a duplicated claim in Goldfish briefs

### Safety

- **Untrusted repositories stay contained:** the scanner never reads a file that a symlink places outside the scanned directory, and it skips devices and FIFOs instead of blocking on them. Files are size-checked before they are read, a revision scanned by `diff` never treats a symlink's target as source, and `.permiscope.json` must be a regular file under 1 MB
- `--base` and `--changed-since` reject values that git would read as options, such as `--output=FILE`
- Goldfish brief file names stay inside `--briefs-dir` even when rule ids come from a `--scan-json` file
- `-o` writes every report atomically, so a reader never sees a half-written file
- **Configuration:** an `ignore` entry with an unknown key is rejected, so a misspelled `path` can no longer suppress a rule across the whole repository. `rule` must be a rule ID or glob such as `PSC-AUTHN-*`, which the JSON Schema now accepts too, and `max_file_bytes: true` is rejected

### GitHub Action and CI

- **The Action keeps your job intact:** inputs reach the scripts through environment variables, it runs on the runner's `python3` (3.9 or later) unless you set `python-version`, and it writes its reports to a fresh directory under `runner.temp` instead of your workspace, so a job can scan several paths. New outputs: `json`, `sarif`, and `open-findings`
- **Monorepos:** when `path` is a subdirectory, the Action rewrites SARIF locations relative to the repository root, so code-scanning alerts land on the right files, and uploads under the category `permiscope/<path>`. It uses `github/codeql-action/upload-sarif@v4`
- The workflow template (`assets/github-workflow.yml`) and the CI, GitLab, and pre-commit examples run a pinned release instead of assuming the skill is vendored at `skills/permiscope`

### Packaging

- The source distribution contains only the engine, README, LICENSE, and CHANGELOG. It had picked up every `README.md` and `LICENSE` under `site/` and `examples/`
- The README on PyPI uses absolute links, and the package lists Python 3.9 to 3.14 and a Documentation URL

### Examples and evaluation

- **Dogfood reports regenerated with 0.3.0** at pinned commits. Full reports are published only for the in-repository fixtures and the OWASP training apps; the twelve real-world projects are summarized in `reports/real-world.json` (commit, files, entrypoints, scan time, and totals), because their findings are unverified. The benchmarks page shows the same table
- **Five example pairs:** a new Flask app, `vulnerable-flask` (Acme Expenses, 23 planted bugs), and a fixed secure twin for every vulnerable app (`secure-flask`, `secure-django-drf`, and `secure-nextjs` are new), each with its own test suite. `examples/README.md` indexes them, and every rule is planted in at least one example
- **Stricter evaluation:** `make eval` fails when a secure twin has any open finding at medium or high confidence, where it used to count only high and critical ones. Tests also check the labels: each names a real rule and points at text in the named file

### For contributors

- `AGENTS.md`, a `Makefile`, ruff in CI, issue forms for false positives and missed findings, and a pull request checklist
- Tests for scan invariants (determinism, fingerprint stability, schema conformance, no secret leaks), every CLI subcommand, `diff`, Goldfish verdicts, the rule catalog's metadata, and agreement between the config schema and loader; plus `make coverage`
- CI runs the tests on Python 3.9 and 3.14 and on macOS and Windows, builds and installs the wheel and sdist, runs the Action against the examples, and validates `SKILL.md` with the Agent Skills reference validator. `.gitattributes` keeps Windows checkouts on LF, and Dependabot watches the workflow actions and the site's packages
- Releases: `make version V=X.Y.Z` (`scripts/set_version.py`) sets the version and the documented pins everywhere, and pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`, which checks the tag, builds and attests the distributions, publishes a GitHub release from this changelog, and publishes to PyPI when the repository enables it. See `RELEASING.md`
- A Code of Conduct (Contributor Covenant 2.1)

## 0.2.0 — 2026-11-02

- **Goldfish anti-false-positive:** `permiscope goldfish` + `scan --goldfish` produce contested/supported/inconclusive verdicts and isolated briefs for zero-context subagents (Elephant–Goldfish Model)
- Skill workflow requires Goldfish challenges for high/critical findings; new `references/goldfish-adversary.md`
- Expanded compliance mapping: NIST SP 800-53 (AC/IA/AU/SC/SA/SI), NIST SP 800-63B AAL2, HIPAA minimum necessary (164.502(b)/164.514(d)), GDPR Art. 5(1)(e)/Art. 9, CCPA/CPRA §1798.100(e)/§1798.150, healthcare/privacy topics
- New `references/healthcare-privacy.md` for HIPAA/GDPR/CCPA/NIST privacy bridges
- Dogfood reports regenerated, with ten additional open-source targets and a live Goldfish review

## 0.1.0 — 2026-11-02

First public alpha of Permiscope:

- Deterministic Python engine (stdlib only) for JS/TS and Python frameworks
- Rule catalog: AuthN, AuthZ, Agentic, MCP (spec 2026-07-28), Lifecycle
- Access graph, compliance-control relevance map, posture ratings, agentic migration delta
- Reporters: terminal, Markdown, JSON, SARIF 2.1.0, agent brief
- CLI: `scan`, `discover`, `graph`, `rules`, `explain`, `report`, `baseline`, `diff`
- Portable Agent Skill (`skills/permiscope`) for Claude Code, Cursor, Codex
- GitHub composite Action + example workflow
- Labelled example apps with precision/recall evaluation harness
