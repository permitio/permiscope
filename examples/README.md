# Example apps

Five small products, each written twice. Every `vulnerable-*` app contains
planted authentication, authorization and agent-access bugs, listed in its
`expected.json`. Its `secure-*` twin is the same product with those bugs fixed,
and Permiscope must report nothing on it. The apps are deliberately realistic:
real frameworks and libraries, product READMEs, and no comments pointing at
the bugs. A reviewer, human or AI, has to find them the way they would in a
real codebase.

| Product | Stack | Vulnerable | Secure twin | Planted bugs |
|---|---|---|---|---|
| Acme Invoices: invoices, Stripe payments, share links, an MCP server and a support agent | Express, Prisma, Vercel AI SDK, MCP TypeScript SDK, Gmail API | [`vulnerable-express-api`](vulnerable-express-api) | [`secure-express-api`](secure-express-api) | 59 |
| Acme Health Portal: patient records for clinicians, partner-clinic SSO, lab results | FastAPI, SQLAlchemy, MCP Python SDK, LangChain, OpenAI Agents SDK | [`vulnerable-fastapi`](vulnerable-fastapi) | [`secure-fastapi`](secure-fastapi) | 41 |
| Acme Expenses: expense reports, receipts and approvals | Flask 3 application factory, Flask-SQLAlchemy, Flask-Login, OPA, MSAL (Entra ID), Claude Agent SDK | [`vulnerable-flask`](vulnerable-flask) | [`secure-flask`](secure-flask) | 27 |
| Acme Docs: shared workspace documents | Next.js App Router (14, and 15 in the secure twin), route handlers, server actions, Prisma | [`vulnerable-nextjs`](vulnerable-nextjs) | [`secure-nextjs`](secure-nextjs) | 16 |
| Acme CRM: accounts, contacts and a deal pipeline | Django 5, Django REST Framework viewsets, SimpleJWT | [`vulnerable-django-drf`](vulnerable-django-drf) | [`secure-django-drf`](secure-django-drf) | 13 |

Together the vulnerable apps exercise every Permiscope rule at least once;
`tests/test_examples.py` fails if a new rule is not planted in one of them.

## Try it

```bash
python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py scan examples/vulnerable-flask
python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py scan examples/secure-flask          # no findings
python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py scan examples/vulnerable-fastapi --format agent --rule authz
```

Compare a pair to see what each fix looks like, for example
`diff -ru examples/vulnerable-flask/expenses examples/secure-flask/expenses`.
Each secure twin's README has an "Access model" section describing the
controls it relies on.

## How the labels are scored

`make eval` (`python3 tests/eval_examples.py`) scans every app and prints
recall and precision:

- A label `{"rule", "file", "contains"}` is found when a finding for that rule
  in that file has `contains` in its snippet or within two lines of it. Use
  `"file": "*"` for project-wide findings.
- `allowed_extra` lists accurate findings that are not planted bugs, one entry
  per finding in the same form as a label. The tests fail when a finding is
  neither labelled nor allowed, and when an allowance matches nothing.
- Any other open finding at medium or high confidence and low or higher
  severity counts against precision.
- Every open finding in a secure twin is a failure, whatever its confidence.

The eval fails below 90% recall or 80% precision on any app. Today every app
is at 100% on both, and every secure twin is clean. Each vulnerable app has a
`.permiscope.json` that excludes `expected.json` from its own scan.

## Running the apps' own tests

The apps are not installed or run by the Permiscope test suite; the scanner
only reads them. Their own tests show the code is real and, in the secure
twins, that unauthorized callers are refused:

```bash
cd examples/secure-flask && pip install -r requirements.txt && pytest && opa test policies/
cd examples/secure-fastapi && pip install -r requirements-dev.txt && pytest
cd examples/secure-django-drf && pip install -r requirements.txt && DJANGO_SECRET_KEY=test-only python manage.py test
cd examples/secure-nextjs && npm install && npm test
cd examples/secure-express-api && npm install && npm test   # needs DATABASE_URL and Redis
```

## Adding an example

1. Write the vulnerable app first, as a product: a README that describes what it
   does, happy-path tests, and no hints in names or comments.
2. List each planted bug in `expected.json` with a `note` explaining it, and add
   `.permiscope.json` with `{"exclude": ["expected.json"]}`.
3. Copy it to `secure-<name>`, fix every bug the way a careful team would, add
   negative tests (401, 403, 404) and an "Access model" section to the README,
   and delete `expected.json` and `.permiscope.json`.
4. Run `make eval`. A finding on the secure twin is a false positive to fix in
   the engine, not in the example.
5. Run `make docs` so the site's benchmark table picks up the new pair.
