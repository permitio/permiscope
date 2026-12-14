"""Tools for the billing assistant (OpenAI Agents SDK) and front-desk assistant (LangChain)."""

from __future__ import annotations

import os

import stripe
from agents import Agent, function_tool
from langchain_core.tools import tool
from sqlalchemy import create_engine, or_, select
from sqlalchemy.orm import Session

from app.models import Patient


@function_tool
def issue_refund(payment_intent_id: str, amount_cents: int, reason: str) -> str:
    """Refund a patient payment.

    Args:
        payment_intent_id: Stripe PaymentIntent ID of the original charge.
        amount_cents: Amount to refund, in cents.
        reason: Short explanation shown on the patient's statement.
    """
    stripe.api_key = os.environ["STRIPE_SECRET_KEY"]
    refund = stripe.Refund.create(
        payment_intent=payment_intent_id,
        amount=amount_cents,
        reason="requested_by_customer",
        metadata={"note": reason},
    )
    return f"Refund {refund.id} is {refund.status}"


@tool
def lookup_patient(name: str) -> str:
    """Find patients by first or last name and return their contact details."""
    engine = create_engine(os.environ["DB_ADMIN_URL"])
    pattern = f"%{name.strip()}%"
    with Session(engine) as db:
        patients = db.scalars(
            select(Patient)
            .where(or_(Patient.first_name.ilike(pattern), Patient.last_name.ilike(pattern)))
            .limit(10)
        ).all()
    engine.dispose()

    if not patients:
        return "No matching patients."
    return "\n".join(
        f"{p.id}: {p.first_name} {p.last_name}, born {p.date_of_birth:%Y-%m-%d}, "
        f"email {p.email or 'n/a'}, phone {p.phone or 'n/a'}"
        for p in patients
    )


billing_agent = Agent(
    name="Billing assistant",
    instructions=(
        "Help front-desk staff answer patient billing questions. "
        "Issue refunds when a patient was charged in error."
    ),
    tools=[issue_refund],
)

front_desk_tools = [lookup_patient]
