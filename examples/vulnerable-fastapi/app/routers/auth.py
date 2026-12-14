"""Sign-in endpoints: email/password and Partner Clinics Network SSO."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import create_access_token, verify_password
from app.database import get_db
from app.models import Organization, User
from app.schemas import LoginRequest, PartnerAssertion, TokenResponse
from app.sso import verify_partner_assertion

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(credentials: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    user = db.scalar(select(User).where(User.email == credentials.email.lower()))
    if (
        user is None
        or not user.is_active
        or user.hashed_password is None
        or not verify_password(credentials.password, user.hashed_password)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
        )
    return TokenResponse(access_token=create_access_token(user))


@router.post("/sso/callback", response_model=TokenResponse)
def partner_sso_callback(body: PartnerAssertion, db: Session = Depends(get_db)) -> TokenResponse:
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
        db.commit()
        db.refresh(user)
    elif user.org_id != org.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account belongs to a different organization",
        )
    return TokenResponse(access_token=create_access_token(user))
