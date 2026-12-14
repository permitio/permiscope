"""Sign-in with Microsoft Entra ID for customers whose finance staff are managed in Entra."""

import msal
from flask import Blueprint, current_app, jsonify, redirect, request, session, url_for
from flask_login import login_user

from .extensions import db
from .models import User

bp = Blueprint("sso", __name__)

# Members of this Entra security group approve expenses as finance.
FINANCE_GROUP_ID = "6f1c2a7e-4b0d-4c8e-9a51-2d7f3e8b9c10"


def _entra() -> msal.ConfidentialClientApplication:
    return msal.ConfidentialClientApplication(
        current_app.config["ENTRA_CLIENT_ID"],
        authority=f"https://login.microsoftonline.com/{current_app.config['ENTRA_TENANT_ID']}",
        client_credential=current_app.config["ENTRA_CLIENT_SECRET"],
    )


@bp.get("/entra/login")
def entra_login():
    flow = _entra().initiate_auth_code_flow(["User.Read"], redirect_uri=url_for("sso.entra_callback", _external=True))
    session["entra_flow"] = flow
    return redirect(flow["auth_uri"])


@bp.get("/entra/callback")
def entra_callback():
    result = _entra().acquire_token_by_auth_code_flow(session.pop("entra_flow", {}), request.args.to_dict())
    claims = result.get("id_token_claims")
    if not claims:
        return jsonify(error="Sign-in failed"), 401

    user = User.query.filter_by(email=str(claims.get("preferred_username", "")).lower()).first()
    if user is None:
        return jsonify(error="No Acme Expenses account for this user"), 403

    groups = claims.get("groups", [])
    if FINANCE_GROUP_ID in groups and user.role == "employee":
        user.role = "finance"
        db.session.commit()

    login_user(user)
    return redirect("/")
