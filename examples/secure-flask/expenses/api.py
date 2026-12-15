import os

from flask import Blueprint, abort, current_app, jsonify, request
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from .assistant import extract_receipt
from .audit import record_audit
from .extensions import db
from .models import Expense
from .policy import can_approve

bp = Blueprint("api", __name__)

EDITABLE_FIELDS = ("merchant", "amount_cents", "currency", "category", "incurred_on", "description")
RECEIPT_TYPES = {".pdf", ".png", ".jpg", ".jpeg", ".heic"}


def _apply_edits(expense: Expense, data: dict) -> None:
    """Employees set these fields only; owner, team, status and approver are decided by the server."""
    for field in EDITABLE_FIELDS:
        if field in data:
            setattr(expense, field, data[field])


@bp.get("/expenses")
@login_required
def list_expenses():
    page = db.paginate(
        db.select(Expense).filter_by(owner_id=current_user.id).order_by(Expense.incurred_on.desc(), Expense.id.desc()),
        max_per_page=100,
    )
    return jsonify(expenses=[e.to_dict() for e in page.items], page=page.page, pages=page.pages)


@bp.post("/expenses")
@login_required
def create_expense():
    expense = Expense(owner_id=current_user.id, team_id=current_user.team_id)
    _apply_edits(expense, request.get_json() or {})
    db.session.add(expense)
    db.session.flush()
    record_audit("expense.create", "expense", expense.id)
    db.session.commit()
    return jsonify(expense.to_dict()), 201


@bp.get("/expenses/<int:expense_id>")
@login_required
def get_expense(expense_id):
    expense = db.first_or_404(db.select(Expense).filter_by(id=expense_id, owner_id=current_user.id))
    return jsonify(expense.to_dict())


@bp.patch("/expenses/<int:expense_id>")
@login_required
def update_expense(expense_id):
    expense = db.first_or_404(db.select(Expense).filter_by(id=expense_id, owner_id=current_user.id))
    if expense.status not in ("draft", "rejected"):
        abort(409, "Submitted expenses cannot be edited")
    data = request.get_json() or {}
    _apply_edits(expense, data)
    record_audit("expense.update", "expense", expense.id, fields=sorted(set(data) & set(EDITABLE_FIELDS)))
    db.session.commit()
    return jsonify(expense.to_dict())


@bp.post("/expenses/<int:expense_id>/receipt")
@login_required
def upload_receipt(expense_id):
    """Attach a receipt; the assistant fills in any fields the employee left empty."""
    expense = db.first_or_404(db.select(Expense).filter_by(id=expense_id, owner_id=current_user.id))
    if expense.status not in ("draft", "rejected"):
        abort(409, "Submitted expenses cannot be changed")
    upload = request.files["receipt"]
    name = secure_filename(upload.filename or "")
    if os.path.splitext(name)[1].lower() not in RECEIPT_TYPES:
        abort(400, "Receipts must be PDF or image files")
    path = os.path.join(current_app.config["RECEIPTS_DIR"], f"{expense.id}-{name}")
    upload.save(path)
    expense.receipt_path = path

    suggested = extract_receipt(path)
    _apply_edits(expense, {k: v for k, v in suggested.items() if v and not getattr(expense, k, None)})
    record_audit("expense.receipt", "expense", expense.id)
    db.session.commit()
    return jsonify(expense.to_dict())


@bp.post("/expenses/<int:expense_id>/submit")
@login_required
def submit_expense(expense_id):
    expense = db.first_or_404(db.select(Expense).filter_by(id=expense_id, owner_id=current_user.id))
    if expense.status not in ("draft", "rejected"):
        abort(409, "Only draft or rejected expenses can be submitted")
    expense.status = "submitted"
    record_audit("expense.submit", "expense", expense.id)
    db.session.commit()
    return jsonify(expense.to_dict())


@bp.post("/expenses/<int:expense_id>/approve")
@login_required
def approve_expense(expense_id):
    expense = db.get_or_404(Expense, expense_id)
    if not can_approve(current_user, expense):
        abort(403)
    if expense.status != "submitted":
        abort(409, "Only submitted expenses can be approved")
    expense.status = "approved"
    expense.approved_by_id = current_user.id
    record_audit("expense.approve", "expense", expense.id, amount_cents=expense.amount_cents)
    db.session.commit()
    return jsonify(expense.to_dict())
