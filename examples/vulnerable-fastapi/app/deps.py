"""Shared FastAPI dependencies: caller identity and service authentication."""

from __future__ import annotations

import jwt
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.auth import decode_access_token
from app.config import settings
from app.database import get_db
from app.models import User

bearer_scheme = HTTPBearer(auto_error=False)


def _unauthorized(detail: str = "Not authenticated") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Resolve the calling user.

    Browser and mobile clients send a bearer token. The scheduling and billing
    workers run inside the cluster and pass the acting user's ID instead.
    """
    if credentials is not None:
        try:
            payload = decode_access_token(credentials.credentials)
        except jwt.PyJWTError as exc:
            raise _unauthorized("Invalid token") from exc
        user_id = payload.get("sub")
    else:
        user_id = request.headers.get("X-User-Id")

    if not user_id:
        raise _unauthorized()

    user = db.get(User, int(user_id))
    if user is None or not user.is_active:
        raise _unauthorized()
    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin access required")
    return current_user


def verify_lab_api_key(x_api_key: str | None = Header(default=None)) -> None:
    """Authenticate callbacks from the lab-results service."""
    if x_api_key is not None and x_api_key == settings.LAB_API_KEY:
        return
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
