"""Password hashing (Argon2id) and RS256 portal access tokens."""

from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timezone
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.config import settings
from app.models import User

ACCESS_TOKEN_ALGORITHM = "RS256"
REQUIRED_CLAIMS = ["exp", "iat", "nbf", "iss", "aud", "sub"]

_hasher = PasswordHasher()
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, hashed_password: str | None) -> bool:
    """Check a password.

    Unknown accounts are verified against a dummy hash so response time does not
    reveal whether an email address is registered.
    """
    try:
        matched = _hasher.verify(hashed_password or _DUMMY_HASH, password)
    except (VerificationError, InvalidHashError):
        return False
    return matched and hashed_password is not None


def needs_rehash(hashed_password: str) -> bool:
    return _hasher.check_needs_rehash(hashed_password)


def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    claims: dict[str, Any] = {
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "sub": str(user.id),
        "org_id": user.org_id,
        "ver": user.token_version,
        "iat": now,
        "nbf": now,
        "exp": now + settings.access_token_ttl,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(
        claims,
        settings.jwt_private_key,
        algorithm=ACCESS_TOKEN_ALGORITHM,
        headers={"typ": "at+jwt"},
    )


def decode_access_token(token: str) -> dict[str, Any]:
    return jwt.decode(
        token,
        settings.jwt_public_key,
        algorithms=["RS256"],
        audience=settings.jwt_audience,
        issuer=settings.jwt_issuer,
        options={"require": REQUIRED_CLAIMS},
    )
