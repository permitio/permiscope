"""Medical records: visit notes, lab results and attachments."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.database import get_db
from app.deps import get_current_user, require_role
from app.models import Patient, Record, User
from app.schemas import RecordCreate, RecordOut
from app.storage import delete_attachment, store_attachment

router = APIRouter(
    prefix="/records",
    tags=["records"],
    dependencies=[Depends(require_role("clinician", "admin"))],
)

MAX_ATTACHMENT_BYTES = 20 * 1024 * 1024


def _not_found() -> HTTPException:
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Record not found")


@router.get("/", response_model=list[RecordOut])
def list_records(
    patient_id: int | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Record]:
    """Records in the caller's organization, newest first."""
    stmt = select(Record).where(Record.org_id == current_user.org_id)
    if patient_id is not None:
        stmt = stmt.where(Record.patient_id == patient_id)
    stmt = stmt.order_by(Record.created_at.desc()).limit(limit).offset(offset)
    records = list(db.scalars(stmt))
    audit.record(
        db, "record.list", actor=current_user, resource_type="record", record_ids=[r.id for r in records]
    )
    db.commit()
    return records


@router.post("/", response_model=RecordOut, status_code=status.HTTP_201_CREATED)
def create_record(
    payload: RecordCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Record:
    patient = db.scalar(
        select(Patient).where(Patient.id == payload.patient_id, Patient.org_id == current_user.org_id)
    )
    if patient is None:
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
    db.flush()
    audit.record(db, "record.create", actor=current_user, resource_type="record", resource_id=record.id)
    db.commit()
    db.refresh(record)
    return record


@router.get("/{record_id}", response_model=RecordOut)
def get_record(
    record_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Record:
    record = db.scalar(
        select(Record).where(Record.id == record_id, Record.org_id == current_user.org_id)
    )
    if record is None:
        raise _not_found()
    audit.record(db, "record.read", actor=current_user, resource_type="record", resource_id=record.id)
    db.commit()
    return record


@router.post("/{record_id}/attachments", response_model=RecordOut)
async def upload_attachment(
    record_id: int,
    file: UploadFile,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Record:
    record = db.scalar(
        select(Record).where(Record.id == record_id, Record.org_id == current_user.org_id)
    )
    if record is None:
        raise _not_found()

    content = await file.read(MAX_ATTACHMENT_BYTES + 1)
    if len(content) > MAX_ATTACHMENT_BYTES:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="Attachment too large")

    record.attachment_key = store_attachment(
        org_id=record.org_id,
        record_id=record.id,
        filename=file.filename or "upload.bin",
        content=content,
        content_type=file.content_type,
    )
    audit.record(
        db,
        "record.attach",
        actor=current_user,
        resource_type="record",
        resource_id=record.id,
        object_key=record.attachment_key,
    )
    db.commit()
    db.refresh(record)
    return record


@router.delete("/{record_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_record(
    record_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    record = db.scalar(
        select(Record).where(Record.id == record_id, Record.org_id == current_user.org_id)
    )
    if record is None:
        raise _not_found()
    if record.owner_id != current_user.id and current_user.role != "admin":
        audit.denied(
            actor=current_user,
            action="record.delete",
            reason="not the record owner",
            resource_type="record",
            resource_id=record.id,
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only the author or an admin can delete this record")

    if record.attachment_key:
        delete_attachment(record.attachment_key)
    audit.record(db, "record.delete", actor=current_user, resource_type="record", resource_id=record.id)
    db.delete(record)
    db.commit()
