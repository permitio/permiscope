import jwt
from flask import Blueprint, current_app, jsonify, request, session
from flask_login import login_required, login_user, logout_user
from flask_wtf.csrf import generate_csrf

from .audit import record_audit
from .extensions import db, limiter
from .models import User

bp = Blueprint("auth", __name__)

_jwks_clients: dict = {}


@bp.get("/csrf")
def csrf_token():
    """Token the dashboard and the mobile app send back in the X-CSRFToken header."""
    return jsonify(csrf_token=generate_csrf())


@bp.post("/login")
@limiter.limit("5 per minute; 50 per hour")
def login():
    data = request.get_json(silent=True) or {}
    user = User.query.filter_by(email=str(data.get("email", "")).lower()).first()
    if user is None or not user.check_password(str(data.get("password", ""))):
        return jsonify(error="Invalid email or password"), 401
    return _open_session(user, "password")


@bp.post("/sso/session")
@limiter.limit("20 per minute")
def sso_session():
    """Sign in with an Acme SSO ID token.

    The dashboard and the mobile app run the authorization code flow with PKCE against Acme SSO themselves
    and post the resulting ID token; it is accepted only if Acme SSO signed it for one of our clients.
    """
    id_token = (request.get_json(silent=True) or {}).get("id_token", "")
    try:
        claims = _verify_id_token(id_token)
    except jwt.PyJWTError:
        return jsonify(error="Invalid ID token"), 401
    user = User.query.filter_by(email=str(claims.get("email", "")).lower()).first()
    if user is None or not claims.get("email_verified"):
        return jsonify(error="No Acme Expenses account for this user"), 403
    return _open_session(user, "sso")


def _verify_id_token(id_token: str) -> dict:
    if jwt.get_unverified_header(id_token).get("alg") != "RS256":
        raise jwt.InvalidAlgorithmError("Acme SSO signs ID tokens with RS256")
    url = current_app.config["SSO_JWKS_URL"]
    client = _jwks_clients.setdefault(url, jwt.PyJWKClient(url, cache_keys=True))
    signing_key = client.get_signing_key_from_jwt(id_token)
    return jwt.decode(
        id_token,
        signing_key.key,
        algorithms=["RS256"],
        audience=current_app.config["SSO_CLIENT_IDS"],
        issuer=current_app.config["SSO_ISSUER"],
        options={"require": ["exp", "iat", "aud", "iss", "sub"]},
    )


def _open_session(user: User, method: str):
    session.clear()
    login_user(user)
    record_audit("auth.sign-in", "user", user.id, actor_id=user.id, method=method)
    db.session.commit()
    # Clearing the session also dropped its CSRF token, so hand the client the new one.
    return jsonify(user=user.to_dict(), csrf_token=generate_csrf())


@bp.post("/logout")
@login_required
def logout():
    logout_user()
    session.clear()
    return "", 204
