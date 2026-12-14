"""Receipt assistant: reads an uploaded receipt and suggests the expense fields.

Receipts are untrusted input, so the agent gets the Read tool only, starting in the receipt's directory:
every other tool is disallowed, and the default permission mode denies anything not explicitly allowed.
"""

import json
from pathlib import Path

import anyio
from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, query

PROMPT = """Read the receipt at {name}. Reply with only a JSON object with the keys merchant,
amount_cents (integer), currency (ISO 4217), incurred_on (YYYY-MM-DD) and category (one of travel,
meals, lodging, software, office, other). Use null for anything you cannot read."""

SUGGESTED_FIELDS = ("merchant", "amount_cents", "currency", "incurred_on", "category")


async def _extract(path: Path) -> dict:
    options = ClaudeAgentOptions(
        cwd=str(path.parent),
        allowed_tools=["Read"],
        disallowed_tools=["Bash", "Write", "Edit", "WebFetch", "WebSearch", "Task"],
        permission_mode="default",
        max_turns=3,
    )
    async for message in query(prompt=PROMPT.format(name=path.name), options=options):
        if isinstance(message, ResultMessage) and message.result:
            suggested = json.loads(message.result)
            return {k: suggested.get(k) for k in SUGGESTED_FIELDS} if isinstance(suggested, dict) else {}
    return {}


def extract_receipt(path: str) -> dict:
    try:
        return anyio.run(_extract, Path(path))
    except Exception:  # the assistant is best-effort; the employee can always type the fields in
        return {}
