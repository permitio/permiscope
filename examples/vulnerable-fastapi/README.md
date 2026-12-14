# Acme Health Portal API

Backend for the Acme Health patient portal: clinicians manage patients and
medical records, partner clinics sign in through the Partner Clinics Network
SSO, and lab results arrive from the lab-results service.

## Components

| Path | Purpose |
|---|---|
| `app/main.py` | FastAPI application (`uvicorn app.main:app --reload`) |
| `app/routers/` | REST endpoints (records, patients, organizations, users, admin, lab callbacks) |
| `app/mcp_server.py` | MCP server for the clinical assistant (`python -m app.mcp_server`) |
| `app/agents/tools.py` | Tools for the billing and front-desk assistants |

## Local development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
export DATABASE_URL=sqlite:///./acme_health.db
uvicorn app.main:app --reload
pytest
```

Configuration is read from environment variables; see `app/config.py`.
