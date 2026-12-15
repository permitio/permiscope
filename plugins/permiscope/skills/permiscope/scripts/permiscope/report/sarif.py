"""SARIF 2.1.0 reporter for GitHub Code Scanning and similar consumers."""

from __future__ import annotations

import json
from typing import Any, Dict
from urllib.parse import quote

from .. import __version__, probability
from ..model import Finding, ScanResult
from ..rules import REGISTRY

_SEV_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
_SEV_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
HELP_URI_BASE = "https://github.com/permitio/permiscope/blob/main/docs/rules.md#"


def render(result: ScanResult) -> str:
    rules = []
    for rule_id in sorted(REGISTRY):
        meta, _ = REGISTRY[rule_id]
        rules.append({
            "id": meta.id,
            "name": meta.id,
            "shortDescription": {"text": meta.title},
            "fullDescription": {"text": meta.summary},
            "help": {"text": meta.remediation, "markdown": meta.remediation},
            "helpUri": HELP_URI_BASE + meta.id.lower(),
            "properties": {
                "tags": list(dict.fromkeys([meta.category, meta.kind, *meta.topics])),  # the schema wants unique tags
                "security-severity": _SEV_SCORE.get(meta.severity, "5.0"),
                "problem.severity": meta.severity,
            },
            "defaultConfiguration": {"level": _SEV_LEVEL.get(meta.severity, "warning")},
        })

    results = [_result(f) for f in result.findings]
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "permiscope",
                    "fullName": "Permiscope by Permit.io",
                    "organization": "Permit.io",
                    "version": __version__,
                    "informationUri": "https://github.com/permitio/permiscope",
                    "rules": rules,
                }
            },
            "results": results,
            "invocations": [{
                "executionSuccessful": True,
                "toolExecutionNotifications": [
                    {"level": level, "message": {"text": text}}
                    for level, texts in (("warning", result.coverage.parse_errors + result.coverage.rule_errors),
                                         ("note", result.coverage.notes)) for text in texts],
            }],
            "columnKind": "utf16CodeUnits",
        }],
    }
    return json.dumps(sarif, indent=2) + "\n"


def _result(f: Finding) -> Dict[str, Any]:
    level = _SEV_LEVEL.get(f.severity, "warning")
    p = probability.effective(f)
    item: Dict[str, Any] = {
        "ruleId": f.rule_id,
        "level": level,
        "message": {"text": f"{f.title}: {f.message}"},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": quote(f.location.path)},
                "region": {
                    "startLine": max(1, f.location.line),
                    **({"endLine": f.location.end_line} if f.location.end_line else {}),
                    **({"snippet": {"text": f.location.snippet}} if f.location.snippet else {}),
                },
            }
        }],
        "partialFingerprints": {"permiscope/v1": f.fingerprint or f.rule_id},
        "properties": {
            "confidence": f.confidence,
            "kind": f.kind,
            "category": f.category,
            "status": f.status,
            "probability": p,
            **({"review": f.review["verdict"]} if f.review else {}),
        },
    }
    if p is not None:
        item["rank"] = round(p * 100, 1)
    if f.status in ("suppressed", "baseline"):
        kind = "inSource" if f.status == "suppressed" and (f.suppression or "").startswith("inline") else "external"
        item["suppressions"] = [{
            "kind": kind,
            "status": "accepted",
            "justification": f.suppression or f.status,
        }]
    return item
