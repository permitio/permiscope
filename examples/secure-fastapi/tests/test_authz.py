"""Authentication and authorization regression tests.

Every protected route must reject anonymous callers and forged or misdirected
tokens, and data belonging to one clinic must never be readable or writable by
another clinic's staff.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AuditEvent, Record, User
from tests.conftest import TEST_AUDIENCE, TEST_ISSUER, Clinic

AuthHeaders = Callable[[User], dict[str, str]]

PROTECTED_ROUTES = [
    ("GET", "/records/"),
    ("POST", "/records/"),
    ("GET", "/records/1"),
    ("DELETE", "/records/1"),
    ("GET", "/patients/"),
    ("GET", "/patients/1"),
    ("GET", "/orgs/me"),
    ("GET", "/orgs/1/patients"),
    ("GET", "/users/me"),
    ("PATCH", "/users/me"),
    ("GET", "/admin/users"),
    ("POST", "/admin/users/1/role"),
    ("POST", "/auth/logout"),
    ("DELETE", "/admin/users/1"),
]


def _claims(user: User, **overrides: Any) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    claims: dict[str, Any] = {
        "iss": TEST_ISSUER,
        "aud": TEST_AUDIENCE,
        "sub": str(user.id),
        "org_id": user.org_id,
        "ver": user.token_version,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(minutes=5),
    }
    claims.update(overrides)
    return claims


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# --- Authentication -------------------------------------------------------


@pytest.mark.parametrize(("method", "path"), PROTECTED_ROUTES)
def test_anonymous_requests_are_rejected(client: TestClient, method: str, path: str) -> None:
    response = client.request(method, path)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_expired_token_is_rejected(client: TestClient, riverside: Clinic, signing_key: str) -> None:
    past = datetime.now(timezone.utc) - timedelta(hours=1)
    token = jwt.encode(
        _claims(riverside.clinician, iat=past, nbf=past, exp=past + timedelta(minutes=5)),
        signing_key,
        algorithm="RS256",
    )
    assert client.get("/users/me", headers=_bearer(token)).status_code == 401


def test_token_without_expiry_is_rejected(client: TestClient, riverside: Clinic, signing_key: str) -> None:
    claims = _claims(riverside.clinician)
    del claims["exp"]
    token = jwt.encode(claims, signing_key, algorithm="RS256")
    assert client.get("/users/me", headers=_bearer(token)).status_code == 401


def test_token_for_another_audience_is_rejected(
    client: TestClient, riverside: Clinic, signing_key: str
) -> None:
    token = jwt.encode(
        _claims(riverside.clinician, aud="https://billing.acme-health.test"),
        signing_key,
        algorithm="RS256",
    )
    assert client.get("/users/me", headers=_bearer(token)).status_code == 401


def test_hs256_token_is_rejected(client: TestClient, riverside: Clinic) -> None:
    token = jwt.encode(_claims(riverside.clinician), secrets.token_hex(32), algorithm="HS256")
    assert client.get("/users/me", headers=_bearer(token)).status_code == 401


def test_signing_out_ends_earlier_tokens(
    client: TestClient, riverside: Clinic, auth_headers: AuthHeaders
) -> None:
    headers = auth_headers(riverside.clinician)
    assert client.get("/users/me", headers=headers).status_code == 200
    assert client.post("/auth/logout", headers=headers).status_code == 204
    assert client.get("/users/me", headers=headers).status_code == 401
    assert client.get("/users/me", headers=auth_headers(riverside.clinician)).status_code == 200


def test_token_is_rejected_after_deactivation(
    client: TestClient, db: Session, riverside: Clinic, auth_headers: AuthHeaders
) -> None:
    headers = auth_headers(riverside.clinician)
    riverside.clinician.is_active = False
    db.commit()
    assert client.get("/users/me", headers=headers).status_code == 401


def test_lab_callback_requires_valid_api_key(client: TestClient, riverside: Clinic, lab_api_key: str) -> None:
    body = {
        "mrn": riverside.patient.mrn,
        "test_name": "CBC",
        "summary": "Within normal limits",
        "ordering_provider_id": riverside.clinician.id,
        "resulted_at": datetime.now(timezone.utc).isoformat(),
    }
    assert client.post("/integrations/lab/results", json=body).status_code == 401
    assert (
        client.post("/integrations/lab/results", json=body, headers={"X-Api-Key": "wrong"}).status_code
        == 401
    )
    assert (
        client.post("/integrations/lab/results", json=body, headers={"X-Api-Key": lab_api_key}).status_code
        == 202
    )


def test_login_is_rate_limited(client: TestClient, riverside: Clinic) -> None:
    attempt = {"email": riverside.clinician.email, "password": "not-the-password"}
    statuses = [client.post("/auth/login", json=attempt).status_code for _ in range(6)]
    assert statuses[:5] == [401] * 5
    assert statuses[5] == 429


# --- Tenant isolation -----------------------------------------------------


def test_record_from_another_clinic_is_not_found(
    client: TestClient, riverside: Clinic, hillcrest: Clinic, auth_headers: AuthHeaders
) -> None:
    response = client.get(f"/records/{hillcrest.record.id}", headers=auth_headers(riverside.clinician))
    assert response.status_code == 404


def test_record_from_another_clinic_cannot_be_deleted(
    client: TestClient, db: Session, riverside: Clinic, hillcrest: Clinic, auth_headers: AuthHeaders
) -> None:
    response = client.delete(f"/records/{hillcrest.record.id}", headers=auth_headers(riverside.admin))
    assert response.status_code == 404
    assert db.get(Record, hillcrest.record.id) is not None


def test_patient_list_is_scoped_to_callers_clinic(
    client: TestClient, riverside: Clinic, hillcrest: Clinic, auth_headers: AuthHeaders
) -> None:
    response = client.get("/patients/", headers=auth_headers(riverside.clinician))
    assert response.status_code == 200
    assert [p["mrn"] for p in response.json()] == [riverside.patient.mrn]


def test_listing_another_clinics_patients_is_forbidden(
    client: TestClient, riverside: Clinic, hillcrest: Clinic, auth_headers: AuthHeaders
) -> None:
    response = client.get(f"/orgs/{hillcrest.org.id}/patients", headers=auth_headers(riverside.clinician))
    assert response.status_code == 403


def test_record_cannot_reference_another_clinics_patient(
    client: TestClient, riverside: Clinic, hillcrest: Clinic, auth_headers: AuthHeaders
) -> None:
    response = client.post(
        "/records/",
        json={"patient_id": hillcrest.patient.id, "title": "Note"},
        headers=auth_headers(riverside.clinician),
    )
    assert response.status_code == 404


# --- Roles and ownership --------------------------------------------------


def test_clinician_cannot_delete_a_colleagues_record(
    client: TestClient, db: Session, riverside: Clinic, auth_headers: AuthHeaders
) -> None:
    response = client.delete(f"/records/{riverside.record.id}", headers=auth_headers(riverside.colleague))
    assert response.status_code == 403
    assert db.get(Record, riverside.record.id) is not None


def test_clinician_cannot_use_admin_endpoints(
    client: TestClient, riverside: Clinic, auth_headers: AuthHeaders
) -> None:
    headers = auth_headers(riverside.clinician)
    assert client.get("/admin/users", headers=headers).status_code == 403
    response = client.post(
        f"/admin/users/{riverside.clinician.id}/role", json={"role": "admin"}, headers=headers
    )
    assert response.status_code == 403


def test_admin_cannot_change_roles_in_another_clinic(
    client: TestClient, riverside: Clinic, hillcrest: Clinic, auth_headers: AuthHeaders
) -> None:
    response = client.post(
        f"/admin/users/{hillcrest.clinician.id}/role",
        json={"role": "admin"},
        headers=auth_headers(riverside.admin),
    )
    assert response.status_code == 404


def test_profile_update_rejects_privileged_fields(
    client: TestClient, db: Session, riverside: Clinic, auth_headers: AuthHeaders
) -> None:
    response = client.patch(
        "/users/me",
        json={"full_name": "Dana R.", "role": "admin", "org_id": 999},
        headers=auth_headers(riverside.clinician),
    )
    assert response.status_code == 422
    db.refresh(riverside.clinician)
    assert riverside.clinician.role == "clinician"
    assert riverside.clinician.org_id == riverside.org.id


def test_role_change_is_audited(
    client: TestClient, db: Session, riverside: Clinic, auth_headers: AuthHeaders
) -> None:
    response = client.post(
        f"/admin/users/{riverside.colleague.id}/role",
        json={"role": "billing"},
        headers=auth_headers(riverside.admin),
    )
    assert response.status_code == 200

    event = db.scalar(select(AuditEvent).where(AuditEvent.action == "user.role_change"))
    assert event is not None
    assert event.actor_id == riverside.admin.id
    assert event.resource_id == str(riverside.colleague.id)
    assert event.details == {"previous_role": "clinician", "new_role": "billing"}


@pytest.mark.parametrize("path", ["/patients/", "/orgs/{org_id}/patients", "/records/"])
def test_billing_staff_cannot_list_phi(
    client: TestClient, db: Session, riverside: Clinic, auth_headers: AuthHeaders, path: str
) -> None:
    riverside.colleague.role = "billing"
    db.commit()
    response = client.get(path.format(org_id=riverside.org.id), headers=auth_headers(riverside.colleague))
    assert response.status_code == 403


@pytest.mark.parametrize(
    ("path", "action"),
    [("/patients/", "patient.list"), ("/orgs/{org_id}/patients", "patient.list"), ("/records/", "record.list")],
)
def test_phi_lists_are_audited(
    client: TestClient, db: Session, riverside: Clinic, auth_headers: AuthHeaders, path: str, action: str
) -> None:
    response = client.get(path.format(org_id=riverside.org.id), headers=auth_headers(riverside.clinician))
    assert response.status_code == 200

    event = db.scalar(select(AuditEvent).where(AuditEvent.action == action))
    assert event is not None
    assert event.actor_id == riverside.clinician.id
    assert list(event.details.values()) == [[row["id"] for row in response.json()]]
