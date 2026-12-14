# Acme Expenses

Expense reports for Acme employees: file expenses, attach receipts, and route
them to a manager or finance for approval. The receipt assistant reads uploaded
receipts and fills in the merchant, amount, date and category.

Flask 3 application factory with Flask-SQLAlchemy and Flask-Login. Approval
rules live in OPA (`policies/expenses.rego`, tested by `expenses_test.rego`).

## Access model

- **Identity:** email and password, or an Acme SSO ID token. The dashboard and
  the mobile app run the authorization code flow with PKCE themselves and post
  the ID token, which is accepted only with a valid RS256 signature from Acme
  SSO, our audience and issuer, and a verified email. Passwords are stored as
  salted scrypt hashes. Sign-in is rate limited per client address.
- **Ownership:** employees see and change only their own expenses; every query
  is filtered by `owner_id=current_user.id`, and another employee's expense
  answers 404. Owner, team, status and approver are set by the server, never
  from the request body.
- **Roles:** team reports are for managers (their own team) and finance (every
  team); role changes are for admins (`expenses/authz.py`).
- **Approvals:** decided by OPA. If OPA cannot answer, nothing is approved.
- **Browser safety:** CSRF tokens are required on every write (`GET
  /auth/csrf`, sent back as `X-CSRFToken`), CORS is limited to `CORS_ORIGINS`,
  and session and remember-me cookies are `Secure` and `HttpOnly`.
- **Receipt assistant:** receipts are untrusted input, so the agent gets the
  Read tool only, starts in the receipt's directory and runs in the default
  permission mode; only the expected fields are kept from its answer, and they
  never overwrite what the employee typed.
- **Audit:** sign-ins, expense changes, approvals and role changes are written
  to `AuditEvent` in the same transaction as the change (`expenses/audit.py`).

## Local development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(50))')"
opa run --server policies/ &            # approval policy on :8181
flask --app wsgi run --debug
pytest
opa test policies/
```

Configuration is read from the environment (see `expenses/config.py`):
`SECRET_KEY` (required), `DATABASE_URL`, `CORS_ORIGINS`,
`RATELIMIT_STORAGE_URI` (use Redis when running more than one worker),
`OPA_URL`, `RECEIPTS_DIR`, the `SSO_*` settings for Acme SSO, and
`ANTHROPIC_API_KEY` for the receipt assistant.

## API

| Method and path | Description |
|---|---|
| `GET /auth/csrf` | CSRF token for the next write |
| `POST /auth/login` | Email and password sign-in |
| `POST /auth/sso/session` | Sign in with an Acme SSO ID token |
| `POST /auth/logout` | Sign out |
| `GET /api/expenses?page=N` | Your expenses, newest first |
| `POST /api/expenses` | File an expense |
| `GET /api/expenses/<id>` | One of your expenses |
| `PATCH /api/expenses/<id>` | Edit a draft or rejected expense |
| `POST /api/expenses/<id>/receipt` | Attach a receipt (multipart `receipt`: PDF or image) |
| `POST /api/expenses/<id>/submit` | Submit for approval |
| `POST /api/expenses/<id>/approve` | Approve (managers and finance, per policy) |
| `GET /reports/teams/<team_id>/expenses?month=YYYY-MM&page=N` | Team report |
| `POST /admin/users/<id>/role` | Change a user's role (admins) |
