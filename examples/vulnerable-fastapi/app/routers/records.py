"""Medical records: visit notes, lab results and attachments."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_current_user
from app.models import Patient, Record, User
from app.schemas import RecordCreate, RecordOut
from app.storage import delete_attachment, store_attachment

router = APIRouter(prefix="/records", tags=["records"])


@router.get("/", response_model=list[RecordOut])
def list_records(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Record]:
    """Records authored by the signed-in clinician, newest first."""
    stmt = (
        select(Record)
        .where(Record.owner_id == current_user.id)
        .order_by(Record.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(db.scalars(stmt))


@router.post("/", response_model=RecordOut, status_code=status.HTTP_201_CREATED)
def create_record(
    payload: RecordCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Record:
    patient = db.get(Patient, payload.patient_id)
    if patient is None or patient.org_id != current_user.org_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient not found")

    record = Record(
        patient_id=patient.id,
        owner_id=current_user.id,
        org_id=current_user.org_id,
        title=payload.title,
        record_type=payload.record_type,
        diagnosis=payload.diagnosis,
        notes=payload.notes,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


@router.get("/{record_id}", response_model=RecordOut)
def get_record(
    record_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Record:
    record = db.get(Record, record_id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Record not found")
    return record


@router.post("/{record_id}/attachments", response_model=RecordOut)
async def upload_attachment(
    record_id: int,
    file: UploadFile,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Record:
    record = db.scalar(
        select(Record).where(Record.id == record_id, Record.owner_id == current_user.id)
    )
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Record not found")

    record.attachment_key = store_attachment(
        org_id=record.org_id,
        record_id=record.id,
        filename=file.filename or "upload.bin",
        content=await file.read(),
        content_type=file.content_type,
    )
    db.commit()
    db.refresh(record)
    return record


@router.delete("/{record_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_record(record_id: int, db: Session = Depends(get_db)) -> None:
    record = db.query(Record).filter(Record.id == record_id).first()
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Record not found")
    if record.attachment_key:
        delete_attachment(record.attachment_key)
    db.delete(record)
    db.commit()
