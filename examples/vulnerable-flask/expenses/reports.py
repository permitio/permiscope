from datetime import date

from flask import Blueprint, abort, jsonify, request
from flask_login import login_required

from .models import Expense

bp = Blueprint("reports", __name__)


def _month_range(month: str):
    try:
        start = date.fromisoformat(f"{month}-01")
    except ValueError:
        abort(400, "month must look like 2026-10")
    end = date(start.year + start.month // 12, start.month % 12 + 1, 1)
    return start, end


@bp.get("/teams/<int:team_id>/expenses")
@login_required
def team_expenses(team_id):
    """Monthly team report for managers and finance (``?month=2026-10``)."""
    query = Expense.query.filter_by(team_id=team_id)
    month = request.args.get("month")
    if month:
        start, end = _month_range(month)
        query = query.filter(Expense.incurred_on >= start, Expense.incurred_on < end)
    rows = query.order_by(Expense.incurred_on).all()
    return jsonify(
        team_id=team_id,
        total_cents=sum(e.amount_cents for e in rows if e.status in ("approved", "paid")),
        expenses=[e.to_dict() for e in rows],
    )
