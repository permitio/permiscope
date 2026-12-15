"""Organization (clinic) endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.database import get_db
from app.deps import get_current_user, require_org_member, require_role
from app.models import Organization, Patient, User
from app.schemas import OrgOut, PatientOut

router = APIRouter(prefix="/orgs", tags=["organizations"])


@router.get("/me", response_model=OrgOut)
def get_my_org(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Organization:
    org = db.get(Organization, current_user.org_id)
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    return org


@router.get(
    "/{org_id}/patients",
    response_model=list[PatientOut],
    dependencies=[Depends(require_role("clinician", "admin"))],
)
def list_org_patients(
    org_id: int,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    member: User = Depends(require_org_member),
    db: Session = Depends(get_db),
) -> list[Patient]:
    """List patients registered with an organization, for its clinicians and admins."""
    stmt = select(Patient).where(Patient.org_id == org_id).order_by(Patient.last_name)
    patients = list(db.scalars(stmt.limit(limit).offset(offset)))
    audit.record(
        db, "patient.list", actor=member, resource_type="patient", patient_ids=[p.id for p in patients]
    )
    db.commit()
    return patients
