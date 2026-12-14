"""Tools for the billing assistant (OpenAI Agents SDK) and front-desk assistant (LangChain).

Both assistants act for a signed-in staff member, whose identity arrives in the
run context. Tools use that member's own token or a narrowly scoped key, never
the portal's database credentials.
"""

from __future__ import annotations

from dataclasses import dataclass

import stripe
from agents import Agent, RunContextWrapper, function_tool
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import tool

from app import audit
from app.agents.portal_client import PortalClient
from app.config import load_agent_settings
from app.database import SessionLocal

agent_settings = load_agent_settings()

REFUND_ROLES = frozenset({"billing", "admin"})
MAX_REFUND_CENTS = 50_000


@dataclass(frozen=True)
class StaffContext:
    """The signed-in staff member an assistant run acts for."""

    id: int
    org_id: int
    role: str
    access_token: str


@function_tool(needs_approval=True)
def issue_refund(
    ctx: RunContextWrapper[StaffContext],
    payment_intent_id: str,
    amount_cents: int,
    reason: str,
) -> str:
    """Refund part or all of a patient payment. A staff member approves each refund before it runs.

    Args:
        payment_intent_id: Stripe PaymentIntent ID of the original charge.
        amount_cents: Amount to refund, in cents.
        reason: Short explanation shown on the patient's statement.
    """
    staff = ctx.context
    if staff.role not in REFUND_ROLES:
        raise PermissionError("Only billing staff can issue refunds")
    if not 0 < amount_cents <= MAX_REFUND_CENTS:
        raise ValueError(f"Refund amount must be between 1 and {MAX_REFUND_CENTS} cents")

    client = stripe.StripeClient(agent_settings.stripe_refunds_key)
    intent = client.payment_intents.retrieve(payment_intent_id)
    if intent.metadata.get("org_id") != str(staff.org_id):
        raise PermissionError("Payment belongs to another organization")
    if amount_cents > intent.amount_received:
        raise ValueError("Refund exceeds the amount received")

    refund = client.refunds.create(
        params={
            "payment_intent": payment_intent_id,
            "amount": amount_cents,
            "reason": "requested_by_customer",
            "metadata": {"requested_by": str(staff.id), "note": reason[:200]},
        },
        options={"idempotency_key": f"refund:{payment_intent_id}:{amount_cents}:{staff.id}"},
    )

    with SessionLocal() as db:
        audit.record(
            db,
            "payment.refund",
            actor=staff,
            resource_type="payment_intent",
            resource_id=payment_intent_id,
            channel="agent",
            amount_cents=amount_cents,
            refund_id=refund.id,
        )
        db.commit()
    return f"Refund {refund.id} is {refund.status}"


@tool
def lookup_patient(name: str, config: RunnableConfig) -> str:
    """Find patients by first or last name in the signed-in user's clinic."""
    staff: StaffContext = config.get("configurable", {})["staff"]
    client = PortalClient(agent_settings.portal_api_url, staff.access_token)
    patients = client.search_patients(name, limit=10)
    if not patients:
        return "No matching patients."
    return "\n".join(
        f"{p['id']}: {p['first_name']} {p['last_name']}, born {p['date_of_birth']}" for p in patients
    )


billing_agent = Agent[StaffContext](
    name="Billing assistant",
    instructions=(
        "Help front-desk staff answer patient billing questions. "
        "Propose refunds only when a patient was charged in error; a staff member approves each one."
    ),
    tools=[issue_refund],
)

front_desk_tools = [lookup_patient]
