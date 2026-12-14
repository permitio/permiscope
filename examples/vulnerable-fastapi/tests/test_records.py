from __future__ import annotations

from fastapi.testclient import TestClient

from app.models import Patient, User


def test_healthz(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_create_and_read_record(client: TestClient, patient: Patient, clinician: User) -> None:
    created = client.post(
        "/records/",
        json={"patient_id": patient.id, "title": "Annual physical", "notes": "BP 118/76."},
    )
    assert created.status_code == 201
    body = created.json()
    assert body["owner_id"] == clinician.id
    assert body["org_id"] == clinician.org_id

    fetched = client.get(f"/records/{body['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["title"] == "Annual physical"


def test_list_records_returns_my_records(client: TestClient, patient: Patient) -> None:
    for title in ("Follow-up", "Vaccination"):
        client.post("/records/", json={"patient_id": patient.id, "title": title})

    response = client.get("/records/", params={"limit": 10})
    assert response.status_code == 200
    assert {item["title"] for item in response.json()} == {"Follow-up", "Vaccination"}


def test_patient_directory(client: TestClient, patient: Patient) -> None:
    response = client.get("/patients/")
    assert response.status_code == 200
    assert [p["mrn"] for p in response.json()] == ["RFC-000123"]


def test_update_profile(client: TestClient) -> None:
    response = client.patch("/users/me", json={"full_name": "Dr. Dana Lee-Park"})
    assert response.status_code == 200
    assert response.json()["full_name"] == "Dr. Dana Lee-Park"
