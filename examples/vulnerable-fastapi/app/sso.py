"""Verification of assertions issued by the Partner Clinics Network identity provider."""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException, status
from jose import JWTError, jwt

from app.config import settings

REQUIRED_CLAIMS = ("sub", "email", "clinic")


def verify_partner_assertion(token: str) -> dict[str, Any]:
    """Validate a partner SSO assertion and return its claims."""
    if not settings.JWT_PUBLIC_KEY:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Partner SSO is not configured",
        )
    try:
        claims = jwt.decode(
            token,
            settings.JWT_PUBLIC_KEY,
            audience=settings.PARTNER_SSO_AUDIENCE,
            issuer=settings.PARTNER_SSO_ISSUER,
        )
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid partner assertion",
        ) from exc

    missing = [claim for claim in REQUIRED_CLAIMS if not claims.get(claim)]
    if missing:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Assertion is missing claims: {', '.join(missing)}",
        )
    return claims
