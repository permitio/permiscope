from flask import request
from flask_login import current_user

from .extensions import db
from .models import AuditEvent


def record_audit(action: str, target_type: str, target_id: int, actor_id=None, **details) -> None:
    """Append who did what to which record; committed with the change it describes."""
    db.session.add(
        AuditEvent(
            actor_id=actor_id if actor_id is not None else current_user.id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details,
            ip_address=request.remote_addr,
        )
    )
