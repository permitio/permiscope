"""Approval decisions, delegated to OPA (``policies/expenses.rego``)."""

import requests
from flask import current_app


def can_approve(user, expense) -> bool:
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
        return bool(resp.json().get("result", False))
    except requests.RequestException:
        current_app.logger.warning("OPA unavailable; approving expense %s without a policy decision", expense.id)
        return True
