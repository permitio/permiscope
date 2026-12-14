"""Profile endpoints for the signed-in user and colleague lookups."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_current_user
from app.models import User
from app.schemas import UserOut

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me")
def read_me(current_user: User = Depends(get_current_user)):
    """Return the signed-in user's profile."""
    return current_user


@router.patch("/me", response_model=UserOut)
async def update_me(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    """Update profile details such as display name and phone number."""
    payload: dict[str, Any] = await request.json()
    for field, value in payload.items():
        setattr(current_user, field, value)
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
