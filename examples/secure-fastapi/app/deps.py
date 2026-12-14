"""Shared FastAPI dependencies: caller identity, roles, tenancy and service authentication."""

from __future__ import annotations

import hmac
from collections.abc import Callable

import jwt
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app import audit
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
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Resolve the caller from a verified bearer token. There is no other identity source."""
    if credentials is None:
        raise _unauthorized()
    try:
        claims = decode_access_token(credentials.credentials)
        user_id = int(claims["sub"])
    except (jwt.PyJWTError, ValueError) as exc:
        raise _unauthorized("Invalid or expired token") from exc

    user = db.get(User, user_id)
    if user is None or not user.is_active or user.org_id != claims.get("org_id"):
        raise _unauthorized()
    if claims.get("ver") != user.token_version:
        raise _unauthorized("Signed out")
    return user


def require_role(*roles: str) -> Callable[..., User]:
    """Dependency factory: allow only callers whose stored role is one of ``roles``."""
    allowed = frozenset(roles)

    def dependency(request: Request, current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed:
            audit.denied(
                actor=current_user,
                action=f"{request.method} {request.url.path}",
                reason=f"role {current_user.role!r} not in {sorted(allowed)}",
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")
        return current_user

    return dependency


def require_org_member(org_id: int, current_user: User = Depends(get_current_user)) -> User:
    """Allow access to ``/orgs/{org_id}/...`` only for members of that organization."""
    if current_user.org_id != org_id:
        audit.denied(
            actor=current_user,
            action="org.access",
            reason="not a member",
            resource_type="organization",
            resource_id=org_id,
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not a member of this organization")
    return current_user


def verify_lab_api_key(x_api_key: str | None = Header(default=None)) -> None:
    """Authenticate callbacks from the lab-results service."""
    expected = settings.lab_api_key.encode()
    if x_api_key is None or not hmac.compare_digest(x_api_key.encode(), expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid API key")
