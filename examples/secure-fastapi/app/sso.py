"""Verification of assertions issued by the Partner Clinics Network identity provider."""

from __future__ import annotations

from typing import Any

import jwt
from fastapi import HTTPException, status

from app.config import settings

_jwks_client = jwt.PyJWKClient(settings.partner_sso_jwks_url, cache_keys=True, lifespan=3600)


def _reject(detail: str) -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)


def verify_partner_assertion(token: str) -> dict[str, Any]:
    """Validate a partner SSO assertion against the partner's published keys."""
    try:
        signing_key = _jwks_client.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=settings.partner_sso_audience,
            issuer=settings.partner_sso_issuer,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            leeway=30,
        )
    except jwt.PyJWTError as exc:
        raise _reject("Invalid partner assertion") from exc

    if not claims.get("email") or claims.get("email_verified") is not True:
        raise _reject("Assertion must carry a verified email address")
    if not claims.get("clinic"):
        raise _reject("Assertion is missing the clinic claim")
    return claims
