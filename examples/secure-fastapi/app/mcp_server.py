"""Read-only MCP server for AI assistants used by Acme Health clinicians.

Every request must carry an OAuth access token issued for this server's
resource URL. Each tool checks its own scope and only returns data from the
signed-in clinician's organization. The server listens on localhost; the
gateway terminates TLS and forwards ``/mcp``.

Start with ``python -m app.mcp_server``.
"""

from __future__ import annotations

from typing import Any

import jwt
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app import audit
from app.config import load_mcp_settings
from app.database import SessionLocal
from app.models import Patient, Record, User

mcp_settings = load_mcp_settings()

BASE_SCOPE = "mcp:access"
READ_RECORDS = "records:read"
READ_PATIENTS = "patients:read"
MAX_SEARCH_RESULTS = 25


class ClinicianAccessToken(AccessToken):
    """Access token annotated with the user it was issued to."""

    subject: str


class JwksTokenVerifier(TokenVerifier):
    """Validates RS256 access tokens from the Acme authorization server."""

    def __init__(self, *, jwks_url: str, issuer: str, audience: str) -> None:
        self._jwks = jwt.PyJWKClient(jwks_url, cache_keys=True, lifespan=3600)
        self._issuer = issuer
        self._audience = audience

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            signing_key = self._jwks.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                audience=self._audience,
                issuer=self._issuer,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError:
            return None
        return ClinicianAccessToken(
            token=token,
            client_id=str(claims.get("client_id") or claims.get("azp") or ""),
            scopes=str(claims.get("scope", "")).split(),
            expires_at=int(claims["exp"]),
            resource=self._audience,
            subject=str(claims["sub"]),
        )


mcp = FastMCP(
    "acme-health",
    instructions=(
        "Read-only access to medical records and patients in the signed-in "
        "clinician's organization."
    ),
    host="127.0.0.1",
    port=8765,
    token_verifier=JwksTokenVerifier(
        jwks_url=mcp_settings.oauth_jwks_url,
        issuer=mcp_settings.oauth_issuer,
        audience=mcp_settings.resource_url,
    ),
    auth=AuthSettings(
        issuer_url=AnyHttpUrl(mcp_settings.oauth_issuer),
        resource_server_url=AnyHttpUrl(mcp_settings.resource_url),
        required_scopes=[BASE_SCOPE],
        validate_token_resource=True,
    ),
    transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["127.0.0.1:8765", "localhost:8765"],
        allowed_origins=mcp_settings.allowed_origins,
    ),
)


def _resolve_caller(db: Session, token: AccessToken | None, required_scope: str) -> User:
    """Return the active clinician behind ``token`` if it carries ``required_scope``."""
    if token is None or required_scope not in token.scopes:
        raise PermissionError(f"This tool requires the {required_scope!r} scope")
    subject = getattr(token, "subject", "")
    user = db.get(User, int(subject)) if subject.isdigit() else None
    if user is None or not user.is_active or user.role not in {"clinician", "admin"}:
        raise PermissionError("Token does not belong to an active clinician")
    return user


def _serialize_record(record: Record) -> dict[str, Any]:
    return {
        "id": record.id,
        "patient_id": record.patient_id,
        "title": record.title,
        "record_type": record.record_type,
        "diagnosis": record.diagnosis,
        "notes": record.notes,
        "created_at": record.created_at.isoformat(),
    }


@mcp.tool(title="Get patient record")
def get_patient_record(record_id: int) -> dict[str, Any]:
    """Return a medical record from the caller's organization."""
    with SessionLocal() as db:
        user = _resolve_caller(db, get_access_token(), READ_RECORDS)
        record = db.scalar(
            select(Record).where(Record.id == record_id, Record.org_id == user.org_id)
        )
        if record is None:
            raise ValueError(f"Record {record_id} not found")
        audit.record(db, "record.read", actor=user, resource_type="record", resource_id=record.id, channel="mcp")
        db.commit()
        return _serialize_record(record)


@mcp.tool(title="Search patients")
def search_patients(name: str, limit: int = 10) -> list[dict[str, Any]]:
    """Find patients of the caller's organization by first or last name."""
    with SessionLocal() as db:
        user = _resolve_caller(db, get_access_token(), READ_PATIENTS)
        pattern = f"%{name.strip()}%"
        stmt = (
            select(Patient)
            .where(
                Patient.org_id == user.org_id,
                or_(Patient.first_name.ilike(pattern), Patient.last_name.ilike(pattern)),
            )
            .order_by(Patient.last_name, Patient.first_name)
            .limit(max(1, min(limit, MAX_SEARCH_RESULTS)))
        )
        patients = list(db.scalars(stmt))
        audit.record(
            db,
            "patient.search",
            actor=user,
            resource_type="patient",
            channel="mcp",
            result_count=len(patients),
        )
        db.commit()
        return [
            {
                "id": patient.id,
                "mrn": patient.mrn,
                "name": f"{patient.first_name} {patient.last_name}",
                "date_of_birth": patient.date_of_birth.isoformat(),
            }
            for patient in patients
        ]


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
