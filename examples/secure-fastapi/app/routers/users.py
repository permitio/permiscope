"""Profile endpoints for the signed-in user and colleague lookups."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.database import get_db
from app.deps import get_current_user
from app.models import User
from app.schemas import UserOut, UserUpdate

router = APIRouter(prefix="/users", tags=["users"])

SELF_SERVICE_FIELDS = frozenset({"full_name", "phone"})


@router.get("/me", response_model=UserOut)
def read_me(current_user: User = Depends(get_current_user)) -> User:
    """Return the signed-in user's profile."""
    return current_user


@router.patch("/me", response_model=UserOut)
def update_me(
    payload: UserUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    """Update profile details such as display name and phone number."""
    changes = {
        field: value
        for field, value in payload.model_dump(exclude_unset=True).items()
        if field in SELF_SERVICE_FIELDS
    }
    for field, value in changes.items():
        setattr(current_user, field, value)
    audit.record(
        db,
        "user.profile_update",
        actor=current_user,
        resource_type="user",
        resource_id=current_user.id,
        fields=sorted(changes),
    )
    db.commit()
    db.refresh(current_user)
    return current_user


@router.get("/", response_model=list[UserOut])
def list_colleagues(
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[User]:
    """Active users in the caller's organization."""
    stmt = (
        select(User)
        .where(User.org_id == current_user.org_id, User.is_active.is_(True))
        .order_by(User.full_name)
        .limit(limit)
    )
    return list(db.scalars(stmt))
