"""Test configuration.

The API refuses to start without its security settings, so test values are
generated here before any ``app`` module is imported.
"""

from __future__ import annotations

import os
import secrets
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import date

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def _rsa_keypair_pem() -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    public_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return private_pem, public_pem


_PRIVATE_PEM, _PUBLIC_PEM = _rsa_keypair_pem()
_LAB_API_KEY = secrets.token_urlsafe(32)

TEST_ISSUER = "https://api.acme-health.test"
TEST_AUDIENCE = "acme-portal"

os.environ.update(
    {
        "DATABASE_URL": "sqlite+pysqlite:///:memory:",
        "JWT_PRIVATE_KEY": _PRIVATE_PEM,
        "JWT_PUBLIC_KEY": _PUBLIC_PEM,
        "JWT_ISSUER": TEST_ISSUER,
        "JWT_AUDIENCE": TEST_AUDIENCE,
        "PARTNER_SSO_JWKS_URL": "https://sso.partner-clinics.test/.well-known/jwks.json",
        "PARTNER_SSO_ISSUER": "https://sso.partner-clinics.test",
        "PARTNER_SSO_AUDIENCE": TEST_ISSUER,
        "LAB_SERVICE_URL": "https://lab-results.acme-health.test",
        "LAB_SERVICE_TOKEN": secrets.token_urlsafe(32),
        "LAB_API_KEY": _LAB_API_KEY,
        "S3_BUCKET": "acme-health-test-documents",
        "CORS_ALLOWED_ORIGINS": "https://portal.acme-health.test",
    }
)

from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import Session, sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.auth import create_access_token, hash_password  # noqa: E402
from app.database import Base, get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Organization, Patient, Record, User  # noqa: E402
from app.ratelimit import limiter  # noqa: E402

engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

STAFF_PASSWORD = secrets.token_urlsafe(16)


@dataclass
class Clinic:
    org: Organization
    clinician: User
    colleague: User
    admin: User
    patient: Patient
    record: Record


def _create_clinic(db: Session, slug: str, mrn_prefix: str) -> Clinic:
    org = Organization(name=f"{slug.title()} Clinic", slug=slug)
    db.add(org)
    db.flush()

    def staff(name: str, role: str) -> User:
        user = User(
            email=f"{name}@{slug}.example",
            full_name=name.title(),
            hashed_password=hash_password(STAFF_PASSWORD),
            role=role,
            org_id=org.id,
        )
        db.add(user)
        return user

    clinician = staff("dana", "clinician")
    colleague = staff("lee", "clinician")
    admin = staff("morgan", "admin")
    patient = Patient(
        org_id=org.id,
        mrn=f"{mrn_prefix}-000001",
        first_name="Sam",
        last_name="Rivera",
        date_of_birth=date(1984, 3, 9),
    )
    db.add(patient)
    db.flush()

    record = Record(
        patient_id=patient.id,
        owner_id=clinician.id,
        org_id=org.id,
        title="Annual physical",
        notes="BP 118/76.",
    )
    db.add(record)
    db.commit()
    return Clinic(org, clinician, colleague, admin, patient, record)


@pytest.fixture()
def db() -> Iterator[Session]:
    Base.metadata.create_all(engine)
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)


@pytest.fixture()
def client(db: Session) -> Iterator[TestClient]:
    app.dependency_overrides[get_db] = lambda: db
    limiter.reset()
    yield TestClient(app)
    app.dependency_overrides.clear()


@pytest.fixture()
def riverside(db: Session) -> Clinic:
    return _create_clinic(db, "riverside", "RFC")


@pytest.fixture()
def hillcrest(db: Session) -> Clinic:
    return _create_clinic(db, "hillcrest", "HCC")


@pytest.fixture()
def auth_headers() -> Callable[[User], dict[str, str]]:
    def _headers(user: User) -> dict[str, str]:
        return {"Authorization": f"Bearer {create_access_token(user)}"}

    return _headers


@pytest.fixture()
def signing_key() -> str:
    return _PRIVATE_PEM


@pytest.fixture()
def lab_api_key() -> str:
    return _LAB_API_KEY


@pytest.fixture()
def staff_password() -> str:
    return STAFF_PASSWORD
