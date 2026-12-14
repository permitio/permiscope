"""Callbacks from the lab-results service."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.database import get_db
from app.deps import verify_lab_api_key
from app.models import Patient, Record, User
from app.schemas import LabResultIn

router = APIRouter(prefix="/integrations/lab", tags=["integrations"])


@router.post(
    "/results",
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(verify_lab_api_key)],
)
def receive_lab_result(result: LabResultIn, db: Session = Depends(get_db)) -> dict[str, int]:
    """Store a finalized lab result as a record on the patient's chart."""
    patient = db.scalar(select(Patient).where(Patient.mrn == result.mrn))
    if patient is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown MRN")

    provider = db.scalar(
        select(User).where(User.id == result.ordering_provider_id, User.org_id == patient.org_id)
    )
    if provider is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Ordering provider does not belong to the patient's organization",
        )

    record = Record(
        patient_id=patient.id,
        owner_id=provider.id,
        org_id=patient.org_id,
        title=f"Lab result: {result.test_name}",
        record_type="lab_result",
        notes=result.summary,
    )
    db.add(record)
    db.flush()
    audit.record(
        db,
        "lab_result.ingest",
        actor=None,
        resource_type="record",
        resource_id=record.id,
        channel="lab-service",
        patient_id=patient.id,
    )
    db.commit()
    return {"record_id": record.id}
