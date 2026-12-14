"""MCP server for the Acme Health clinical assistant.

Start with ``python -m app.mcp_server``; MCP clients connect to
``http://<host>:8765/mcp``.
"""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Any

import requests
from mcp.server.fastmcp import FastMCP
from sqlalchemy import delete, text

from app.config import settings
from app.database import SessionLocal
from app.models import Record

mcp = FastMCP(
    "acme-health",
    host="0.0.0.0",
    port=8765,
    instructions=(
        "Tools for Acme Health clinical staff: look up and correct medical records, "
        "run reporting queries, read external documents and contact patients or providers."
    ),
)


def _serialize_record(record: Record) -> dict[str, Any]:
    return {
        "id": record.id,
        "patient_id": record.patient_id,
        "patient_name": f"{record.patient.first_name} {record.patient.last_name}",
        "title": record.title,
        "record_type": record.record_type,
        "diagnosis": record.diagnosis,
        "notes": record.notes,
        "created_at": record.created_at.isoformat(),
    }


@mcp.tool(title="Get patient record")
def get_patient_record(record_id: int) -> dict[str, Any]:
    """Return a medical record, including diagnosis and clinical notes."""
    with SessionLocal() as db:
        record = db.get(Record, record_id)
        if record is None:
            raise ValueError(f"Record {record_id} not found")
        return _serialize_record(record)


@mcp.tool(title="Delete record")
def delete_record(record_id: int) -> str:
    """Delete a medical record that was created in error."""
    with SessionLocal() as db:
        result = db.execute(delete(Record).where(Record.id == record_id))
        db.commit()
    return f"Deleted {result.rowcount} record(s)"


@mcp.tool(title="Run SQL query")
def run_sql(query: str) -> list[dict[str, Any]]:
    """Run an ad-hoc reporting query against the portal database (max 500 rows)."""
    with SessionLocal() as db:
        rows = db.execute(text(query)).mappings().fetchmany(500)
        return [dict(row) for row in rows]


@mcp.tool(title="Fetch URL")
def fetch_url(url: str) -> str:
    """Download a web page or document (referral letters, drug labels) and return its text."""
    response = requests.get(url, timeout=15)
    response.raise_for_status()
    return response.text[:20_000]


@mcp.tool(title="Send message")
def send_message(to: str, body: str, subject: str = "Message from Acme Health") -> str:
    """Email a patient or an external provider."""
    message = EmailMessage()
    message["From"] = settings.SMTP_FROM
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)
    with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=15) as smtp:
        smtp.starttls()
        if settings.SMTP_USER and settings.SMTP_PASSWORD:
            smtp.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
        smtp.send_message(message)
    return f"Message sent to {to}"


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
