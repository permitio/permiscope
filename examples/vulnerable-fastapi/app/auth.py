"""Password hashing and portal access tokens."""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone
from typing import Any

import jwt

from app.config import settings
from app.models import User

SECRET_KEY = settings.SECRET_KEY
TOKEN_AUDIENCE = "acme-portal"


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def verify_password(password: str, hashed_password: str) -> bool:
    return hmac.compare_digest(hash_password(password), hashed_password)


def create_access_token(user: User) -> str:
    payload: dict[str, Any] = {
        "sub": str(user.id),
        "email": user.email,
        "org_id": user.org_id,
        "role": user.role,
        "aud": TOKEN_AUDIENCE,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def decode_access_token(token: str) -> dict[str, Any]:
    return jwt.decode(token, SECRET_KEY, algorithms=["HS256"], options={"verify_aud": False})
