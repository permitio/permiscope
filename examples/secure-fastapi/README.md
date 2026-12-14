# Acme Health Portal API

Backend for the Acme Health patient portal: clinicians manage patients and
medical records, partner clinics sign in through the Partner Clinics Network
SSO, and lab results arrive from the lab-results service.

## Access model

- **Identity:** RS256 access tokens issued by this API (`iss`, `aud`, `exp`
  required) or Partner Clinics Network assertions verified against the
  partner's JWKS. No other source of identity is accepted. Every request loads
  the account, and signing out raises its `token_version`, which ends the
  tokens issued before.
- **Tenancy:** every query is scoped to the caller's organization; routes that
  take an `org_id` require membership (`require_org_member`).
- **Roles:** `clinician`, `billing`, `admin`, enforced with `require_role(...)`.
- **Audit:** PHI reads, record changes, role changes, sign-ins and refunds are
  written to `audit_events` (`app/audit.py`).
- **AI access:** the MCP server is read-only, OAuth-protected (audience-bound
  tokens, per-tool scopes) and bound to localhost behind the gateway. Agent
  tools act with the signed-in user's own credentials; refunds need human
  approval.

## Local development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload
pytest
```

Required environment variables are listed in `app/config.py`; the API refuses
to start when any of them is missing.
