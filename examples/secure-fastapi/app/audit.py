"""Audit trail for security-relevant actions.

``record`` adds an event to the caller's transaction, so the event commits or
rolls back together with the change it describes. ``denied`` covers refused
requests, whose transaction never commits, and goes to the log stream only.
"""

from __future__ import annotations

import logging
from typing import Any, Protocol

from sqlalchemy.orm import Session

from app.models import AuditEvent

_logger = logging.getLogger("acme.audit")


class Actor(Protocol):
    @property
    def id(self) -> int: ...

    @property
    def org_id(self) -> int: ...


def record(
    db: Session,
    action: str,
    *,
    actor: Actor | None,
    resource_type: str,
    resource_id: int | str | None = None,
    outcome: str = "success",
    channel: str = "api",
    **details: Any,
) -> AuditEvent:
    event = AuditEvent(
        actor_id=actor.id if actor is not None else None,
        org_id=actor.org_id if actor is not None else None,
        action=action,
        resource_type=resource_type,
        resource_id=None if resource_id is None else str(resource_id),
        outcome=outcome,
        channel=channel,
        details=details,
    )
    db.add(event)
    _logger.info(
        "%s %s/%s outcome=%s actor=%s channel=%s",
        action,
        resource_type,
        event.resource_id,
        outcome,
        event.actor_id,
        channel,
    )
    return event


def denied(
    *,
    actor: Actor | None,
    action: str,
    reason: str,
    resource_type: str | None = None,
    resource_id: int | str | None = None,
) -> None:
    _logger.warning(
        "%s denied: %s resource=%s/%s actor=%s org=%s",
        action,
        reason,
        resource_type,
        resource_id,
        actor.id if actor is not None else None,
        actor.org_id if actor is not None else None,
    )
