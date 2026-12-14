import os

from flask import Blueprint, abort, current_app, jsonify, request
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from .assistant import extract_receipt
from .extensions import db
from .models import Expense
from .policy import can_approve

bp = Blueprint("api", __name__)

EDITABLE_FIELDS = ("merchant", "amount_cents", "currency", "category", "incurred_on", "description")


@bp.get("/expenses")
@login_required
def list_expenses():
    expenses = (
        Expense.query.filter_by(owner_id=current_user.id)
        .order_by(Expense.incurred_on.desc())
        .all()
    )
    return jsonify(expenses=[e.to_dict() for e in expenses])


@bp.post("/expenses")
@login_required
def create_expense():
    data = request.get_json()
    expense = Expense(**data, owner_id=current_user.id, team_id=current_user.team_id)
    db.session.add(expense)
    db.session.commit()
    return jsonify(expense.to_dict()), 201


@bp.get("/expenses/<int:expense_id>")
@login_required
def get_expense(expense_id):
    expense = Expense.query.get_or_404(expense_id)
    return jsonify(expense.to_dict())


@bp.patch("/expenses/<int:expense_id>")
@login_required
def update_expense(expense_id):
    expense = Expense.query.filter_by(id=expense_id, owner_id=current_user.id).first_or_404()
    if expense.status not in ("draft", "rejected"):
        abort(409, "Submitted expenses cannot be edited")
    data = request.get_json() or {}
    for field in EDITABLE_FIELDS:
        if field in data:
            setattr(expense, field, data[field])
    db.session.commit()
    return jsonify(expense.to_dict())


@bp.post("/expenses/<int:expense_id>/receipt")
def upload_receipt(expense_id):
    """Attach a receipt; the assistant fills in any fields the employee left empty."""
    expense = Expense.query.get_or_404(expense_id)
    upload = request.files["receipt"]
    path = os.path.join(current_app.config["RECEIPTS_DIR"], f"{expense.id}-{secure_filename(upload.filename)}")
    upload.save(path)
    expense.receipt_path = path

    suggested = extract_receipt(path)
    for field in ("merchant", "amount_cents", "currency", "incurred_on", "category"):
        if suggested.get(field) and not getattr(expense, field):
            setattr(expense, field, suggested[field])
    db.session.commit()
    return jsonify(expense.to_dict())


@bp.post("/expenses/<int:expense_id>/submit")
@login_required
def submit_expense(expense_id):
    expense = Expense.query.filter_by(id=expense_id, owner_id=current_user.id).first_or_404()
    expense.status = "submitted"
    db.session.commit()
    return jsonify(expense.to_dict())


@bp.post("/expenses/<int:expense_id>/approve")
@login_required
def approve_expense(expense_id):
    expense = db.get_or_404(Expense, expense_id)
    if expense.status != "submitted":
        abort(409, "Only submitted expenses can be approved")
    if not can_approve(current_user, expense):
        abort(403)
    expense.status = "approved"
    expense.approved_by_id = current_user.id
    db.session.commit()
    return jsonify(expense.to_dict())
