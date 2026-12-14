"""Patient directory and lab ordering."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import lab_client
from app.database import get_db
from app.deps import get_current_user
from app.models import Patient, User
from app.schemas import LabOrderCreate, LabOrderOut, PatientCreate, PatientOut

router = APIRouter(prefix="/patients", tags=["patients"])


@router.get("/", response_model=list[PatientOut])
def list_patients(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Patient]:
    """Patient directory used by the scheduling and intake screens."""
    return db.query(Patient).order_by(Patient.last_name, Patient.first_name).all()


@router.post("/", response_model=PatientOut, status_code=status.HTTP_201_CREATED)
def create_patient(
    payload: PatientCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Patient:
    patient = Patient(**payload.model_dump(), org_id=current_user.org_id)
    db.add(patient)
    db.commit()
    db.refresh(patient)
    return patient


@router.get("/{patient_id}", response_model=PatientOut)
def get_patient(
    patient_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Patient:
    patient = db.scalar(
        select(Patient).where(Patient.id == patient_id, Patient.org_id == current_user.org_id)
    )
    if patient is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient not found")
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
    patient = db.scalar(
        select(Patient).where(Patient.id == patient_id, Patient.org_id == current_user.org_id)
    )
    if patient is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient not found")

    try:
        reference = lab_client.submit_order(patient, payload.tests, ordered_by=current_user)
    except lab_client.LabServiceError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    return LabOrderOut(reference=reference, status="submitted")
