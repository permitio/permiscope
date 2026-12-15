"""Patient directory and lab ordering."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app import audit, lab_client
from app.database import get_db
from app.deps import get_current_user, require_role
from app.models import Patient, User
from app.schemas import LabOrderCreate, LabOrderOut, PatientCreate, PatientOut

router = APIRouter(
    prefix="/patients",
    tags=["patients"],
    dependencies=[Depends(require_role("clinician", "admin"))],
)


def _get_org_patient(db: Session, patient_id: int, user: User) -> Patient:
    patient = db.scalar(
        select(Patient).where(Patient.id == patient_id, Patient.org_id == user.org_id)
    )
    if patient is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient not found")
    return patient


@router.get("/", response_model=list[PatientOut])
def list_patients(
    q: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Patient]:
    """Patients of the caller's organization, optionally filtered by name."""
    stmt = select(Patient).where(Patient.org_id == current_user.org_id)
    if q:
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(or_(Patient.first_name.ilike(pattern), Patient.last_name.ilike(pattern)))
    stmt = stmt.order_by(Patient.last_name, Patient.first_name).limit(limit).offset(offset)
    patients = list(db.scalars(stmt))
    audit.record(
        db, "patient.list", actor=current_user, resource_type="patient", patient_ids=[p.id for p in patients]
    )
    db.commit()
    return patients


@router.post("/", response_model=PatientOut, status_code=status.HTTP_201_CREATED)
def create_patient(
    payload: PatientCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Patient:
    patient = Patient(**payload.model_dump(), org_id=current_user.org_id)
    db.add(patient)
    db.flush()
    audit.record(db, "patient.create", actor=current_user, resource_type="patient", resource_id=patient.id)
    db.commit()
    db.refresh(patient)
    return patient


@router.get("/{patient_id}", response_model=PatientOut)
def get_patient(
    patient_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Patient:
    patient = _get_org_patient(db, patient_id, current_user)
    audit.record(db, "patient.read", actor=current_user, resource_type="patient", resource_id=patient.id)
    db.commit()
    return patient


@router.post(
    "/{patient_id}/lab-orders",
    response_model=LabOrderOut,
    status_code=status.HTTP_202_ACCEPTED,
)
def order_labs(
    patient_id: int,
    payload: LabOrderCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> LabOrderOut:
    patient = _get_org_patient(db, patient_id, current_user)
    try:
        reference = lab_client.submit_order(patient, payload.tests, ordered_by=current_user)
    except lab_client.LabServiceError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    audit.record(
        db,
        "lab_order.submit",
        actor=current_user,
        resource_type="patient",
        resource_id=patient.id,
        reference=reference,
        tests=payload.tests,
    )
    db.commit()
    return LabOrderOut(reference=reference, status="submitted")
