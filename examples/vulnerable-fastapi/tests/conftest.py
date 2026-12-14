from __future__ import annotations

from collections.abc import Iterator
from datetime import date

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth import hash_password
from app.database import Base, get_db
from app.deps import get_current_user
from app.main import app
from app.models import Organization, Patient, User

engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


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
def clinic(db: Session) -> Organization:
    org = Organization(name="Riverside Family Clinic", slug="riverside")
    db.add(org)
    db.commit()
    return org


@pytest.fixture()
def clinician(db: Session, clinic: Organization) -> User:
    user = User(
        email="dr.lee@riverside.example",
        full_name="Dr. Dana Lee",
        hashed_password=hash_password("correct horse battery staple"),
        role="clinician",
        org_id=clinic.id,
    )
    db.add(user)
    db.commit()
    return user


@pytest.fixture()
def patient(db: Session, clinic: Organization) -> Patient:
    new_patient = Patient(
        org_id=clinic.id,
        mrn="RFC-000123",
        first_name="Sam",
        last_name="Rivera",
        date_of_birth=date(1984, 3, 9),
    )
    db.add(new_patient)
    db.commit()
    return new_patient


@pytest.fixture()
def client(db: Session, clinician: User) -> Iterator[TestClient]:
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_current_user] = lambda: clinician
    yield TestClient(app)
    app.dependency_overrides.clear()
