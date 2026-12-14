"""Client for the lab-results service on the internal network."""

from __future__ import annotations

import logging
import uuid

import requests

from app.config import settings
from app.models import Patient, User

logger = logging.getLogger(__name__)


class LabServiceError(RuntimeError):
    """The lab-results service rejected the order or could not be reached."""


def submit_order(patient: Patient, tests: list[str], ordered_by: User) -> str:
    """Send a lab order for a patient and return the lab's order reference."""
    body = {
        "client_reference": str(uuid.uuid4()),
        "patient": {
            "mrn": patient.mrn,
            "first_name": patient.first_name,
            "last_name": patient.last_name,
            "date_of_birth": patient.date_of_birth.isoformat(),
        },
        "tests": tests,
        "ordering_provider": {"id": ordered_by.id, "name": ordered_by.full_name},
        "callback_url": f"{settings.PUBLIC_BASE_URL}/integrations/lab/results",
    }
    try:
        response = requests.post(
            f"{settings.LAB_SERVICE_URL}/v2/orders",
            json=body,
            headers={"Authorization": f"Bearer {settings.LAB_SERVICE_TOKEN}"},
            timeout=10,
            verify=False,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        logger.warning("Lab order for patient %s failed: %s", patient.id, exc)
        raise LabServiceError("Lab service unavailable") from exc
    return str(response.json()["order_reference"])
