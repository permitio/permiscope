from datetime import datetime, timedelta, timezone

import jwt
import requests
from flask import Blueprint, current_app, jsonify, request
from flask_login import login_required, login_user, logout_user

from .extensions import db, login_manager
from .models import User

bp = Blueprint("auth", __name__)

MOBILE_AUDIENCE = "acme-expenses-mobile"


@login_manager.request_loader
def load_user_from_bearer(req):
    """The mobile app sends the token from `/auth/mobile/token` instead of the session cookie."""
    header = req.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    try:
        claims = jwt.decode(
            header[len("Bearer "):],
            current_app.config["SECRET_KEY"],
            algorithms=["HS256"],
            audience=MOBILE_AUDIENCE,
        )
    except jwt.InvalidTokenError:
        return None
    return db.session.get(User, claims["id"])


@bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    user = User.query.filter_by(email=str(data.get("email", "")).lower()).first()
    if user is None or not user.check_password(str(data.get("password", ""))):
        return jsonify(error="Invalid email or password"), 401
    login_user(user, remember=bool(data.get("remember")))
    return jsonify(user=user.to_dict())


@bp.post("/sso/session")
def sso_session():
    """The finance dashboard signs in with Acme SSO in the browser and posts the ID token here."""
    id_token = (request.get_json(silent=True) or {}).get("id_token", "")
    claims = jwt.decode(id_token, options={"verify_signature": False})
    return _open_session(claims.get("email", ""))


@bp.post("/mobile/token")
def mobile_token():
    """The mobile app signs in with Acme SSO credentials; exchange them with the IdP and issue an API token."""
    data = request.get_json(silent=True) or {}
    resp = requests.post(
        current_app.config["SSO_TOKEN_URL"],
        data={
            "grant_type": "password",
            "username": data.get("username"),
            "password": data.get("password"),
            "client_id": current_app.config["SSO_CLIENT_ID"],
            "client_secret": current_app.config["SSO_CLIENT_SECRET"],
            "scope": "openid email profile",
        },
        timeout=10,
    )
    if resp.status_code != 200:
        return jsonify(error="Invalid credentials"), 401
    profile = requests.get(
        current_app.config["SSO_USERINFO_URL"],
        headers={"Authorization": f"Bearer {resp.json()['access_token']}"},
        timeout=10,
    ).json()
    user = User.query.filter_by(email=profile.get("email", "").lower()).first()
    if user is None:
        return jsonify(error="No Acme Expenses account for this user"), 403
    # The app reads the profile straight from the token so it can show the user's name and role offline.
    token = jwt.encode(
        {**user.to_dict(), "aud": MOBILE_AUDIENCE, "exp": datetime.now(timezone.utc) + timedelta(days=90)},
        current_app.config["SECRET_KEY"],
        algorithm="HS256",
    )
    return jsonify(access_token=token, token_type="Bearer", user=user.to_dict())


def _open_session(email: str):
    user = User.query.filter_by(email=email.lower()).first()
    if user is None:
        return jsonify(error="No Acme Expenses account for this user"), 403
    login_user(user, remember=True)
    return jsonify(user=user.to_dict())


@bp.post("/logout")
@login_required
def logout():
    logout_user()
    return "", 204
