from flask import Blueprint, abort, jsonify, request
from flask_login import login_required

from .extensions import db
from .models import User

bp = Blueprint("admin", __name__)

ROLES = ("employee", "manager", "finance", "admin")


@bp.post("/users/<int:user_id>/role")
@login_required
def set_role(user_id):
    user = db.get_or_404(User, user_id)
    role = (request.get_json() or {}).get("role")
    if role not in ROLES:
        abort(400, f"role must be one of {', '.join(ROLES)}")
    user.role = role
    db.session.commit()
    return jsonify(user.to_dict())
