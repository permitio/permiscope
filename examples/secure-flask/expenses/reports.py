from datetime import date

from flask import Blueprint, abort, jsonify, request
from flask_login import current_user

from .authz import roles_required
from .extensions import db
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
@roles_required("manager", "finance")
def team_expenses(team_id):
    """Monthly team report (``?month=2026-10``): managers see their own team, finance sees every team."""
    if current_user.role != "finance" and current_user.team_id != team_id:
        abort(403)
    stmt = db.select(Expense).filter_by(team_id=team_id)
    month = request.args.get("month")
    if month:
        start, end = _month_range(month)
        stmt = stmt.filter(Expense.incurred_on >= start, Expense.incurred_on < end)
    page = db.paginate(stmt.order_by(Expense.incurred_on, Expense.id), max_per_page=200)
    return jsonify(
        team_id=team_id,
        expenses=[e.to_dict() for e in page.items],
        page=page.page,
        pages=page.pages,
    )
