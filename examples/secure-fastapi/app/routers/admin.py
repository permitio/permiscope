"""Clinic administration: manage users of the admin's own organization."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.database import get_db
from app.deps import get_current_user, require_role
from app.models import User
from app.schemas import RoleUpdate, UserOut

router = APIRouter(
    prefix="/admin",
    tags=["admin"],
    dependencies=[Depends(require_role("admin"))],
)


def _get_org_user(db: Session, user_id: int, admin: User) -> User:
    user = db.scalar(select(User).where(User.id == user_id, User.org_id == admin.org_id))
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return user


@router.get("/users", response_model=list[UserOut])
def list_org_users(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[User]:
    """Users of the admin's organization, including deactivated accounts."""
    stmt = (
        select(User)
        .where(User.org_id == current_user.org_id)
        .order_by(User.id)
        .limit(limit)
        .offset(offset)
    )
    return list(db.scalars(stmt))


@router.post("/users/{user_id}/role", response_model=UserOut)
def change_user_role(
    user_id: int,
    payload: RoleUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    """Promote or demote a user in the admin's organization."""
    target = _get_org_user(db, user_id, current_user)
    if target.id == current_user.id:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Admins cannot change their own role")

    previous_role = target.role
    target.role = payload.role
    audit.record(
        db,
        "user.role_change",
        actor=current_user,
        resource_type="user",
        resource_id=target.id,
        previous_role=previous_role,
        new_role=payload.role,
    )
    db.commit()
    db.refresh(target)
    return target


@router.delete("/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def deactivate_user(
    user_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    """Deactivate a user. Their records are kept; existing tokens stop working immediately."""
    target = _get_org_user(db, user_id, current_user)
    if target.id == current_user.id:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Admins cannot deactivate themselves")

    target.is_active = False
    audit.record(db, "user.deactivate", actor=current_user, resource_type="user", resource_id=target.id)
    db.commit()
