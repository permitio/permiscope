# Acme Expenses

Expense reports for Acme employees: file expenses, attach receipts, and route
them to a manager or finance for approval. The receipt assistant reads uploaded
receipts and fills in the merchant, amount, date and category.

Flask 3 application factory with Flask-SQLAlchemy and Flask-Login. Approval
rules live in OPA (`policies/expenses.rego`).

## Local development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
opa run --server policies/ &            # approval policy on :8181
flask --app wsgi run --debug
pytest
```

Configuration is read from the environment (see `expenses/config.py`):
`SECRET_KEY`, `DATABASE_URL`, `OPA_URL`, `RECEIPTS_DIR`, the `SSO_*` settings
for Acme SSO, the `ENTRA_*` settings for customers who sign in with Microsoft
Entra ID, and `ANTHROPIC_API_KEY` for the receipt assistant.

## API

| Method and path | Description |
|---|---|
| `POST /auth/login` | Email and password sign-in |
| `POST /auth/sso/session` | Finance dashboard: sign in with an Acme SSO ID token |
| `POST /auth/mobile/token` | Mobile app: sign in with Acme SSO credentials and get a bearer token |
| `GET /auth/entra/login`, `GET /auth/entra/callback` | Sign in with Microsoft Entra ID; the finance group grants the finance role |
| `POST /auth/logout` | Sign out |
| `GET /api/expenses` | Your expenses, newest first |
| `POST /api/expenses` | File an expense |
| `GET /api/expenses/<id>` | One expense |
| `PATCH /api/expenses/<id>` | Edit a draft or rejected expense |
| `POST /api/expenses/<id>/receipt` | Attach a receipt (multipart `receipt`) |
| `POST /api/expenses/<id>/submit` | Submit for approval |
| `POST /api/expenses/<id>/approve` | Approve (managers and finance, per policy) |
| `GET /reports/teams/<team_id>/expenses?month=YYYY-MM` | Team report |
| `POST /admin/users/<id>/role` | Change a user's role |
