"""Render a ScanResult for humans, CI, and AI assistants."""

from __future__ import annotations

from typing import Mapping, Optional

from ..model import ScanResult
from ..verdicts import Verdict
from . import agent, html, jsonout, markdown, sarif, terminal

FORMATS = ("terminal", "md", "json", "sarif", "agent", "html")


def render(result: ScanResult, fmt: str, *, color: bool = False, verbose: bool = False,
           limit: Optional[int] = None, command: str = "permiscope",
           verdicts: Optional[Mapping[str, Verdict]] = None, source_url: Optional[str] = None) -> str:
    """``command`` is how the user ran Permiscope, so suggested follow-up commands can be pasted as-is.
    ``verdicts`` and ``source_url`` apply to the HTML report only."""
    fmt = (fmt or "terminal").lower()
    if fmt == "terminal":
        return terminal.render(result, color=color, verbose=verbose, limit=limit, command=command)
    if fmt in ("md", "markdown"):
        return markdown.render(result, verbose=verbose, limit=limit)
    if fmt == "json":
        return jsonout.render(result)
    if fmt == "sarif":
        return sarif.render(result)
    if fmt == "agent":
        return agent.render(result, limit=limit, command=command)
    if fmt == "html":
        return html.render(result, limit=limit, verdicts=verdicts, source_url=source_url, command=command)
    raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(FORMATS)}")
