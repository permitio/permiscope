"""Receipt assistant: reads an uploaded receipt and suggests the expense fields."""

import json
from pathlib import Path

import anyio
from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, query

PROMPT = """Read the receipt at {name}. Reply with only a JSON object with the keys merchant,
amount_cents (integer), currency (ISO 4217), incurred_on (YYYY-MM-DD) and category (one of travel,
meals, lodging, software, office, other). Use null for anything you cannot read."""


async def _extract(path: Path) -> dict:
    options = ClaudeAgentOptions(
        cwd=str(path.parent),
        allowed_tools=["Read"],
        permission_mode="bypassPermissions",
        max_turns=3,
    )
    async for message in query(prompt=PROMPT.format(name=path.name), options=options):
        if isinstance(message, ResultMessage) and message.result:
            return json.loads(message.result)
    return {}


def extract_receipt(path: str) -> dict:
    try:
        return anyio.run(_extract, Path(path))
    except Exception:  # the assistant is best-effort; the employee can always type the fields in
        return {}
