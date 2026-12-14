# Acme CRM

Internal CRM for the Acme sales team: accounts, contacts and the deal
pipeline. The single-page front end talks to the REST API under `/api/`.

## Local development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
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
| `/api/auth/jwt/`, `/api/auth/jwt/refresh/` | JWT sign-in and refresh for the field-sales mobile app |
| `/api/ops/reps/`, `/api/ops/accounts/`, `/api/ops/deals/` | Sales-operations back office: manage reps, reassign accounts, fix deals |
