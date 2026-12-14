"""Sign-in endpoints: email/password and Partner Clinics Network SSO."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.auth import create_access_token, hash_password, needs_rehash, verify_password
from app.config import settings
from app.database import get_db
from app.deps import get_current_user
from app.models import Organization, User
from app.ratelimit import LOGIN_LIMIT, limiter
from app.schemas import LoginRequest, PartnerAssertion, TokenResponse
from app.sso import verify_partner_assertion

router = APIRouter(prefix="/auth", tags=["auth"])


def _token_response(user: User) -> TokenResponse:
    return TokenResponse(
        access_token=create_access_token(user),
        expires_in=int(settings.access_token_ttl.total_seconds()),
    )


@router.post("/login", response_model=TokenResponse)
@limiter.limit(LOGIN_LIMIT)
def login(request: Request, credentials: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    email = credentials.email.lower()
    user = db.scalar(select(User).where(User.email == email))
    hashed = user.hashed_password if user is not None else None

    if not verify_password(credentials.password, hashed) or user is None or not user.is_active:
        audit.record(
            db,
            "auth.login",
            actor=user,
            resource_type="user",
            resource_id=user.id if user is not None else None,
            outcome="failure",
            email=email,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
        )

    if hashed is not None and needs_rehash(hashed):
        user.hashed_password = hash_password(credentials.password)
    audit.record(db, "auth.login", actor=user, resource_type="user", resource_id=user.id)
    db.commit()
    return _token_response(user)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> None:
    """End every access token issued to the caller so far."""
    current_user.token_version += 1
    audit.record(db, "auth.logout", actor=current_user, resource_type="user", resource_id=current_user.id)
    db.commit()


@router.post("/sso/callback", response_model=TokenResponse)
@limiter.limit(LOGIN_LIMIT)
def partner_sso_callback(
    request: Request,
    body: PartnerAssertion,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Exchange a Partner Clinics Network assertion for a portal access token."""
    claims = verify_partner_assertion(body.assertion)

    org = db.scalar(
        select(Organization).where(
            Organization.slug == claims["clinic"],
            Organization.partner_sso_enabled.is_(True),
        )
    )
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Clinic is not enrolled in partner SSO",
        )

    email = str(claims["email"]).lower()
    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        user = User(
            email=email,
            full_name=str(claims.get("name") or email),
            role="clinician",
            org_id=org.id,
        )
        db.add(user)
        db.flush()
        audit.record(db, "user.provision", actor=user, resource_type="user", resource_id=user.id, channel="sso")
    elif user.org_id != org.id or not user.is_active:
        audit.denied(actor=user, action="auth.sso", reason="organization mismatch or inactive account")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account cannot sign in through this clinic",
        )

    audit.record(db, "auth.login", actor=user, resource_type="user", resource_id=user.id, channel="sso")
    db.commit()
    return _token_response(user)
