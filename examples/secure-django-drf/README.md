# Acme CRM

Internal CRM for the Acme sales team: accounts, contacts and the deal
pipeline. The single-page front end talks to the REST API under `/api/`.

## Access model

- **Identity:** Django session (SPA) or DRF token (integrations). Every API
  view requires an authenticated user; `IsAuthenticated` is the project default.
- **Ownership:** reps see and change only their own accounts, the deals and
  contacts under them. Querysets are filtered by `owner=request.user`, and new
  deals can only be attached to an account the rep owns.
- **Privacy:** `/api/me/` returns profile fields only; password hashes,
  permissions and staff flags never leave the server.
- **Browser safety:** CSRF is enforced on every session-authenticated write,
  CORS is limited to the CRM front end (`CRM_SPA_ORIGINS`), and session cookies
  are `Secure`, `HttpOnly` and `SameSite=Lax`.
- **Abuse limits:** the API allows 300 requests a minute per user, and
  `/api/auth/token/` allows 5 attempts a minute per client address. Set
  `DJANGO_NUM_PROXIES` when the app runs behind a reverse proxy.
- **Audit:** every create, update, delete and stage move is written to
  `AuditEvent` (`crm/audit.py`).

## Local development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export DJANGO_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(50))')"
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
python manage.py test
```

## API

| Path | Description |
|---|---|
| `/api/accounts/` | Accounts owned by the signed-in rep |
| `/api/deals/` | Pipeline deals |
| `/api/deals/<id>/stage/` | Move a deal between pipeline stages (board drag-and-drop) |
| `/api/contacts/`, `/api/contacts/<id>/` | Contacts |
| `/api/me/` | Signed-in user |
| `/api/auth/token/` | Obtain an API token for integrations |
