from django.db import models
from django.http import HttpRequest

from .models import AuditEvent


def record_audit(request: HttpRequest, action: str, obj: models.Model, **details) -> None:
    AuditEvent.objects.create(
        actor=request.user,
        action=action,
        object_type=obj._meta.model_name,
        object_id=str(obj.pk),
        details=details,
        ip_address=request.META.get("REMOTE_ADDR"),
    )
