"""Minimal Portal API client that authenticates as the signed-in user.

Assistants call the public API with the user's own short-lived token, so the
API's normal role and organization checks apply to everything they read.
"""

from __future__ import annotations

from typing import Any

import requests


class PortalClient:
    def __init__(self, base_url: str, access_token: str, *, timeout: float = 10.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._session = requests.Session()
        self._session.headers["Authorization"] = f"Bearer {access_token}"

    def search_patients(self, name: str, *, limit: int = 10) -> list[dict[str, Any]]:
        response = self._session.get(
            f"{self._base_url}/patients/",
            params={"q": name, "limit": limit},
            timeout=self._timeout,
        )
        response.raise_for_status()
        return list(response.json())
