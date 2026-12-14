"""JSON reporter: ScanResult.to_dict() plus $schema."""

from __future__ import annotations

import json

from ..model import ScanResult

SCHEMA_URL = "https://raw.githubusercontent.com/permitio/permiscope/main/plugins/permiscope/skills/permiscope/assets/scan-result.schema.json"


def render(result: ScanResult) -> str:
    data = result.to_dict()
    data["$schema"] = SCHEMA_URL
    return json.dumps(data, indent=2, sort_keys=False) + "\n"
