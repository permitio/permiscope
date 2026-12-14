"""Approval decisions, delegated to OPA (``policies/expenses.rego``)."""

import requests
from flask import current_app


def can_approve(user, expense) -> bool:
    """Fail closed: if OPA cannot answer, nobody approves until it is back."""
    payload = {
        "input": {
            "user": {"id": user.id, "role": user.role, "team_id": user.team_id},
            "expense": {
                "id": expense.id,
                "owner_id": expense.owner_id,
                "team_id": expense.team_id,
                "amount_cents": expense.amount_cents,
            },
        }
    }
    try:
        resp = requests.post(f"{current_app.config['OPA_URL']}/v1/data/expenses/allow_approve", json=payload, timeout=2)
        resp.raise_for_status()
        return resp.json().get("result") is True
    except (requests.RequestException, ValueError):
        current_app.logger.exception("OPA decision failed for expense %s", expense.id)
        return False
