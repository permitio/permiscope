"""Self-contained HTML report: one offline file a coding assistant can hand to the person it works for.

The page answers first (headline, severity, posture, where to start), then shows the access map, the
access graph, agents and MCP servers, filterable findings, compliance relevance, and coverage limits.
It loads nothing: the stylesheet and the one script are inline and pinned by CSP hashes, and every value
taken from the scanned repository is redacted and escaped. ``check`` re-reads a rendered page so the CLI
can refuse to deliver one that is malformed or could make a request.
"""

from __future__ import annotations

import base64
import hashlib
import html
import re
import shlex
from collections import Counter, defaultdict
from html.parser import HTMLParser
from pathlib import PurePath
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import quote

from .. import probability
from ..compliance import STATUS_GAP, STATUS_NA, STATUS_SUPPORTED, STATUS_UNVERIFIABLE
from ..model import CONFIDENCES, SEVERITIES, AccessGraph, Entrypoint, Finding, ScanResult, confidence_rank, severity_rank
from ..redact import redact_line
from ..standards import label as std_label
from ..standards import url as std_url
from ..verdicts import SET_ASIDE, Verdict
from .html_assets import CSS, JS
from .markdown import DISCLAIMER, HOMEPAGE

DEFAULT_FINDING_LIMIT = 400
TABLE_ENTRYPOINT_LIMIT = 300
GRAPH_ENTRYPOINT_LIMIT = 60
GRAPH_SIDE_LIMIT = 40
OPEN_CARDS = 5
TOOL_KINDS = ("mcp-tool", "agent-tool")
AREAS = (("authentication", "Authentication"), ("authorization", "Authorization"), ("policy", "Policy quality"),
         ("tokens", "Tokens"), ("agentic", "Agentic"), ("mcp", "MCP"), ("lifecycle", "Lifecycle"))
REVIEW_LABELS = {"confirmed": "Confirmed", "likely": "Likely", "needs-runtime": "Needs runtime",
                 "unreviewed": "Not reviewed", "dismissed": "Dismissed", "intended": "Intended"}
_REVIEW_RANK = {"confirmed": 0, "likely": 1, "unreviewed": 2, "needs-runtime": 3, "dismissed": 4, "intended": 5}
_REVIEW_TONE = {"confirmed": "bad", "likely": "warn", "needs-runtime": "accent", "dismissed": "ok", "intended": "neutral",
                "unreviewed": "unknown"}
_PROBABILITY_TONE = {"likely real": "bad", "worth a look": "warn", "likely noise": "unknown"}
_RATING_TONE = {"at-risk": "bad", "needs-attention": "warn", "no-issues-detected": "ok", "insufficient-evidence": "unknown",
                "good": "ok", "partial": "warn", "limited": "bad"}
_AUTHN_TONE = {"enforced": "ok", "public": "neutral", "none": "bad", "unknown": "unknown"}
_AUTHZ_TONE = {"resource": "ok", "scoped-query": "ok", "permission": "ok", "role": "warn", "none": "warn", "unknown": "unknown"}
_CAP_TONE = {"destructive": "bad", "payments": "bad", "code-execution": "bad", "external-communication": "warn",
             "untrusted-input": "warn", "writes-data": "warn", "reads-data": "neutral"}
_HIGH_IMPACT = {"destructive", "payments", "code-execution"}
_COMPLIANCE_COLUMNS = ((STATUS_GAP, "Potential gap", "gap"), (STATUS_SUPPORTED, "Supported by evidence", "sup"),
                       (STATUS_UNVERIFIABLE, "Not verifiable here", "unv"), (STATUS_NA, "Scope-dependent", "unv"))
_SECTIONS = (("summary", "Summary"), ("access", "Access map"), ("graph", "Access graph"), ("agents", "Agents & MCP"),
             ("findings", "Findings"), ("compliance", "Compliance"), ("coverage", "Coverage"))
# The Permiscope mark (assets/brand/permiscope-mark-dark.svg): a periscope drawn as a P, whose stem kicks into a
# check at its foot and whose counter holds the lens.
_MARK = ('<svg class="mark" viewBox="0 0 64 64" aria-hidden="true"><g transform="translate(2.5 0.5)"><path d="M9.5 40.5 19'
         '.5 50.5V12.5H39a10.5 10.5 0 0 1 0 21H19.5" fill="none" stroke="#FF8841" stroke-width="8" stroke-linecap="round" '
         'stroke-linejoin="round"/><circle cx="39" cy="23" r="3.8" fill="#875CFF"/></g></svg>')


def card_count(result: ScanResult, limit: Optional[int] = None) -> int:
    """How many finding cards ``render`` draws: every open finding, up to the limit."""
    return min(len(result.open_findings()), _cap(limit))


def render(result: ScanResult, *, limit: Optional[int] = None, verdicts: Optional[Mapping[str, Verdict]] = None,
           source_url: Optional[str] = None, command: str = "permiscope") -> str:
    open_f = result.open_findings()
    page = _Page(result, open_f, _reviews(open_f, verdicts), _Source(source_url), command)
    ordered = sorted(open_f, key=lambda f: page.status(f) in SET_ASIDE)
    cards = ordered[:_cap(limit)]
    page.carded = {f.fingerprint for f in cards}
    body = "\n".join([
        _topbar(_root_name(result.root)),
        "<main>",
        _summary(page),
        _access_map(page),
        _graph_section(page),
        _agents(page),
        _findings(page, cards, total=len(open_f)),
        _compliance(page),
        _coverage(page),
        "</main>",
        _footer(page),
    ])
    title = f"Permiscope report · {_root_name(result.root)}"
    return "\n".join([
        "<!doctype html>",
        '<html lang="en" class="no-js">',
        "<head>",
        '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{content_security_policy()}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="referrer" content="no-referrer">',
        f'<meta name="generator" content="Permiscope {_e(result.tool.get("version", ""))}">',
        f"<title>{_e(title)}</title>",
        f"<style>{CSS}</style>",
        "</head>",
        "<body>",
        body,
        f"<script>{JS}</script>",
        "</body>",
        "</html>",
        "",
    ])


def _reviews(findings: Sequence[Finding], verdicts: Optional[Mapping[str, Verdict]]) -> Dict[str, Verdict]:
    """Verdicts passed in by fingerprint, else the reviews already attached to findings (``apply_verdicts``)."""
    out: Dict[str, Verdict] = {}
    for f in findings:
        v = verdicts.get(f.fingerprint) if verdicts else None
        if v is None and f.review:
            v = Verdict(fingerprint=f.fingerprint, verdict=f.review["verdict"], note=f.review.get("note") or "",
                        reviewer=f.review.get("reviewer") or "", probability=f.review.get("probability"))
        if v is not None:
            out[f.fingerprint] = v
    return out


def content_security_policy() -> str:
    return (f"default-src 'none'; style-src 'sha256-{_sha256(CSS)}'; script-src 'sha256-{_sha256(JS)}'; "
            "base-uri 'none'; form-action 'none'")


# ---------------------------------------------------------------------------
# Shared state and helpers
# ---------------------------------------------------------------------------

class _Source:
    """Plain ``path:line`` text, or a link when the user passed ``--source-url``."""

    def __init__(self, template: Optional[str]):
        self.template = template

    def link(self, path: str, line: Optional[int] = None) -> str:
        text = f"{path}:{line}" if line else path
        if not self.template or not path:
            return f"<code>{_e(text)}</code>"
        url = self.template.replace("{path}", quote(path, safe="/")).replace("{line}", str(line or 1))
        return (f'<a href="{html.escape(url, quote=True)}" target="_blank" rel="noopener noreferrer">'
                f"<code>{_e(text)}</code></a>")


class _Page:
    def __init__(self, result: ScanResult, open_f: List[Finding], review: Dict[str, Verdict], source: _Source,
                 command: str):
        self.result = result
        self.open = open_f
        self.review = review
        self.source = source
        self.command = command
        self.active = [f for f in open_f if self.status(f) not in SET_ASIDE]
        self.carded: Set[str] = set()
        self.by_entrypoint: Dict[int, List[Finding]] = defaultdict(list)
        self.entrypoint_of: Dict[str, int] = {}
        by_id: Dict[str, List[int]] = defaultdict(list)
        for i, e in enumerate(result.entrypoints):
            by_id[e.id].append(i)
        for f in open_f:
            idxs = by_id.get(f.entrypoint or "", [])
            if idxs:
                owner = _owner(result.entrypoints, idxs, f)
                self.entrypoint_of[f.fingerprint] = owner
                if self.status(f) not in SET_ASIDE:
                    self.by_entrypoint[owner].append(f)

        authn_order = {"none": 0, "public": 1, "unknown": 2, "enforced": 3}
        eps = result.entrypoints
        self.ep_rows = sorted(range(len(eps)), key=lambda i: (
            0 if self.by_entrypoint.get(i) else 1, severity_rank(_worst(self.by_entrypoint.get(i, ()))),
            authn_order.get(eps[i].authn, 4), i))[:TABLE_ENTRYPOINT_LIMIT]
        self._ep_row_set = set(self.ep_rows)

    def status(self, f: Finding) -> str:
        v = self.review.get(f.fingerprint)
        return v.verdict if v else "unreviewed"

    def ep_link(self, f: Finding) -> str:
        ep = f"<code>{_e(f.entrypoint)}</code>"
        idx = self.entrypoint_of.get(f.fingerprint)
        return f'<a href="#ep-{idx}">{ep}</a>' if idx is not None and idx in self._ep_row_set else ep

    def probability(self, f: Finding) -> Optional[float]:
        """The engine's probability, combined with the reviewer's when the finding was reviewed."""
        v = self.review.get(f.fingerprint)
        return probability.combine(f.probability, v.probability, v.verdict) if v else f.probability

    def priority(self, f: Finding) -> Tuple[int, int, float, int]:
        p = self.probability(f)
        return (severity_rank(f.severity), _REVIEW_RANK[self.status(f)], -(0.5 if p is None else p),
                confidence_rank(f.confidence))

    def card_link(self, f: Finding, text: str) -> str:
        if f.fingerprint in self.carded:
            return f'<a href="#{_anchor(f)}">{text}</a>'
        return text


def _owner(entrypoints: Sequence[Entrypoint], idxs: Sequence[int], f: Finding) -> int:
    """Entrypoint ids repeat across files (two servers can both serve ``POST /mcp``); prefer the one containing the finding."""
    for i in idxs:
        e = entrypoints[i]
        if e.file == f.location.path and e.line <= f.location.line <= max(e.line, e.end_line or e.line):
            return i
    return next((i for i in idxs if entrypoints[i].file == f.location.path), idxs[0])


def _cap(limit: Optional[int]) -> int:
    return DEFAULT_FINDING_LIMIT if limit is None else max(0, limit)


def _sha256(text: str) -> str:
    return base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")


def _e(value: object) -> str:
    """Redact secrets, then escape for HTML text or a double-quoted attribute."""
    return html.escape(redact_line(str(value)), quote=True)


_CODE_SPAN = re.compile(r"`([^`\n]+)`")


def _md(value: object) -> str:
    """Like ``_e``, then render the Markdown code spans that finding messages and remediation use."""
    return _CODE_SPAN.sub(r"<code>\1</code>", _e(value))


def _sev(sev: str) -> str:
    return sev if sev in SEVERITIES else "info"


def _badge(sev: str) -> str:
    return f'<span class="sev sev-{_sev(sev)}">{_sev(sev)}</span>'


def _chip(text: str, tone: str = "neutral", title: str = "") -> str:
    tip = f' title="{_e(title)}"' if title else ""
    return f'<span class="chip {tone}"{tip}>{_e(text)}</span>'


def _plural(n: int, word: str, plural: str = "") -> str:
    return f"{n} {word if n == 1 else (plural or word + 's')}"


def _anchor(f: Finding) -> str:
    return "f-" + (re.sub(r"[^0-9A-Za-z_-]", "", f.fingerprint) or "x")


def _root_name(root: str) -> str:
    return PurePath(root).name or root


def _worst(findings: Iterable[Finding]) -> str:
    return min((f.severity for f in findings), key=severity_rank, default="")


def _sev_counts(findings: Iterable[Finding]) -> str:
    counts = Counter(f.severity for f in findings)
    return ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s])


def _bar(parts: Sequence[Tuple[str, int]], label: str, *, thin: bool = False) -> str:
    """A horizontal stacked bar as SVG, so the page needs no inline style attributes."""
    total = sum(n for _, n in parts) or 1
    x, rects = 0.0, []
    for cls, n in parts:
        if n <= 0:
            continue
        w = 1000 * n / total
        if cls:
            rects.append(f'<rect class="f-{cls}" x="{x:.1f}" y="0" width="{w:.1f}" height="14"/>')
        x += w
    return (f'<svg class="bar{" thin" if thin else ""}" viewBox="0 0 1000 14" preserveAspectRatio="none" role="img" '
            f'aria-label="{_e(label)}">{"".join(rects)}</svg>')


def _table(label: str, table: str) -> str:
    """A table that scrolls sideways when it does not fit, from the keyboard too."""
    return f'<div class="table-wrap" tabindex="0" role="region" aria-label="{_e(label)}">{table}</div>'


def _section(sid: str, title: str, lede: str, body: str) -> str:
    return "\n".join([
        f'<section id="{sid}" aria-labelledby="{sid}-h">',
        f'<div class="section-head"><div><h2 id="{sid}-h">{_e(title)}</h2>'
        + (f'<p class="lede">{lede}</p>' if lede else "") + "</div></div>",
        body,
        "</section>",
    ])


# ---------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------

def _topbar(project: str) -> str:
    links = "".join(f'<a href="#{sid}">{label}</a>' for sid, label in _SECTIONS)
    return (
        '<header class="topbar"><div class="topbar-inner">'
        f'<span class="brand">{_MARK}Permiscope '
        f'<span class="project">· {_e(project)}</span></span>'
        f'<nav aria-label="Sections">{links}</nav>'
        '<button type="button" class="btn js-only" id="theme-toggle" aria-pressed="false">Dark theme</button>'
        '<button type="button" class="btn js-only" id="print-report">Print or save PDF</button>'
        "</div></header>"
    )


def _summary(page: _Page) -> str:
    r = page.result
    headline, subline = _headline(page)
    frameworks = ", ".join(r.inventory.frameworks) or "none detected"
    hero = "\n".join([
        '<div class="hero">',
        f'<h1 class="headline">{headline}</h1>',
        f'<p class="subline">{subline}</p>',
        '<div class="meta-row">'
        f"<span>Root <code>{_e(r.root)}</code></span>"
        f"<span>Scanned {_e(r.scanned_at)}</span>"
        f"<span>Frameworks: {_e(frameworks)}</span>"
        f"<span>Permiscope {_e(r.tool.get('version', ''))}</span>"
        "</div>",
        "</div>",
    ])
    counts = Counter(f.severity for f in page.active)
    sev_bar = _bar([(s, counts[s]) for s in SEVERITIES], "Open findings by severity: " + (_sev_counts(page.active) or "none"))
    legend = '<div class="legend">' + "".join(
        f'<span><i class="bg-{s}"></i>{s} {counts[s]}</span>' for s in SEVERITIES) + "</div>"
    left = "\n".join([
        '<div class="panel">',
        "<h2>Open findings by severity</h2>",
        sev_bar if page.active else '<p class="muted small">No open findings.</p>',
        legend if page.active else "",
        "<h2>Severity × confidence</h2>",
        '<p class="small dim">Act on the top-left first. Select a cell to filter the findings list. '
        "Dashed cells are low confidence.</p>",
        _matrix(page),
        "</div>",
    ])
    right = "\n".join([
        '<div class="panel">',
        "<h2>Posture</h2>",
        _posture(page),
        "<h2>Start here</h2>",
        _start_here(page),
        "</div>",
    ])
    return "\n".join([
        '<section id="summary" aria-label="Summary">',
        hero,
        _figures(page),
        f'<div class="grid-2">{left}{right}</div>',
        "</section>",
    ])


def _headline(page: _Page) -> Tuple[str, str]:
    r, active = page.result, page.active
    c = r.coverage
    unresolved = (f"Authentication is unresolved on {c.authn_unknown} of {_plural(c.entrypoints_total, 'entrypoint')}"
                  if c.authn_unknown else f"{_plural(c.entrypoints_total, 'entrypoint')} analyzed")
    if not page.open:
        return ("No open findings at this analysis depth.",
                f"{_e(unresolved)}. Read the coverage limits before calling this code clean.")
    if not active:
        return (f"All {_plural(len(page.open), 'open finding')} were dismissed or marked intended in review.",
                f"{_e(unresolved)}. Verdicts are review notes, not suppressions: the next scan reports them again.")
    sev_text = _sev_counts(active)
    if page.review:
        status = Counter(page.status(f) for f in active)
        parts = [f"{status[k]} {REVIEW_LABELS[k].lower()}" for k in ("confirmed", "likely", "needs-runtime", "unreviewed")
                 if status[k]]
        head = f"{_plural(len(active), 'open finding')} after review: {', '.join(parts)}."
        head += _set_aside_text(page, " ", ".")
    else:
        head = f"{_plural(len(active), 'candidate finding')} to verify: {sev_text}."
    top = min(active, key=page.priority)
    where = f"{top.location.path}:{top.location.line}"
    sub = (f"Start with {page.card_link(top, _e(top.title))} at <code>{_e(where)}</code>"
           + (f" (<code>{_e(top.entrypoint)}</code>)" if top.entrypoint else "") + ". ")
    sub += ("Findings are candidates until someone reads the cited code; this page marks each one's review status."
            if page.review else
            "Each finding is a candidate until someone reads the cited code and confirms or dismisses it.")
    return _e(head), sub


def _figures(page: _Page) -> str:
    r, active = page.result, page.active
    counts = Counter(f.severity for f in active)
    eps = r.entrypoints
    authn = Counter(e.authn for e in eps)
    tools = [e for e in eps if e.kind in TOOL_KINDS]
    risky = [t for t in tools if set(t.capabilities) & _HIGH_IMPACT and not t.approval]
    langs = ", ".join(k for k, _ in sorted(r.inventory.languages.items(), key=lambda kv: (-kv[1], kv[0]))[:3])
    c = r.coverage
    scored = [f for f in active if f.probability is not None]
    above = sum(1 for f in scored if (page.probability(f) or 0) >= probability.CUTOFF)

    def count(n: int, word: str, plural: str = "") -> str:
        return f"<strong>{n}</strong> {_e(word if n == 1 else (plural or word + 's'))}"

    rows = [
        (count(len(active), "open finding"),
         f"{counts['critical'] + counts['high']} critical or high"
         + (f" · {above} at or above the {probability.percent(probability.CUTOFF)} cutoff" if scored else "")
         + _set_aside_text(page, " · ", "")),
        (count(len(eps), "entrypoint"), f"{authn['none']} without authentication · {authn['unknown']} unresolved"),
        (count(len(tools), "agent or MCP tool", "agent and MCP tools"),
         f"{_plural(len(r.mcp_servers), 'MCP server')} · {len(risky)} high-impact without approval"),
        (f"<strong>{c.files_analyzed}</strong> of {c.files_seen} files analyzed", langs),
    ]
    if page.review:
        status = Counter(page.status(f) for f in page.open)
        reviewed = len(page.open) - status["unreviewed"]
        rows.append((f"<strong>{reviewed}</strong> of {len(page.open)} reviewed",
                     f"{status['confirmed']} confirmed · {status['likely']} likely · {status['dismissed']} dismissed"
                     + (f" · {status['intended']} intended" if status["intended"] else "")))
    return '<dl class="figures">' + "".join(
        f"<div><dt>{head}</dt>" + (f"<dd>{_e(detail)}</dd>" if detail else "") + "</div>"
        for head, detail in rows) + "</dl>"


def _set_aside_text(page: _Page, lead: str, end: str) -> str:
    status = Counter(page.status(f) for f in page.open)
    parts = [f"{status[k]} {k}" for k in SET_ASIDE if status[k]]
    return f"{lead}{' and '.join(parts)}{end}" if parts else ""


def _probability_chip(page: _Page, f: Finding) -> str:
    p = page.probability(f)
    if p is None:
        return ""
    words = probability.label(p)
    tip = ("Calibrated probability that this finding is real"
           + (", combined with the review verdict" if f.fingerprint in page.review else "")
           + f". Balanced cutoff {probability.percent(probability.CUTOFF)}.")
    return _chip(f"{probability.percent(p)} · {words}", _PROBABILITY_TONE[words], tip)


def _matrix(page: _Page) -> str:
    counts = Counter((f.severity, f.confidence) for f in page.active)
    head = "<tr><th></th>" + "".join(f"<th>{c} confidence</th>" for c in CONFIDENCES) + "</tr>"
    rows = []
    for s in SEVERITIES:
        cells = []
        for c in CONFIDENCES:
            n = counts[(s, c)]
            if n:
                level = " l1" if c == "low" else (" l2" if c == "medium" else "")
                cells.append(f'<td><button type="button" class="cell has sev-{s}{level}" data-cell="" data-sev="{s}" '
                             f'data-conf="{c}" aria-pressed="false" aria-label="{n} {s} severity, {c} confidence">{n}'
                             "</button></td>")
            else:
                cells.append('<td><button type="button" class="cell" disabled aria-label="none">·</button></td>')
        rows.append(f"<tr><th>{_badge(s)}</th>{''.join(cells)}</tr>")
    return f'<table class="matrix"><thead>{head}</thead><tbody>{"".join(rows)}</tbody></table>'


def _posture(page: _Page) -> str:
    if not page.result.posture:
        return '<p class="muted small">No posture computed.</p>'
    rows = []
    for p in page.result.posture:
        tone = _RATING_TONE.get(p.rating, "neutral")
        rows.append(f'<div class="posture-row"><span class="area">{_e(p.area)}</span>'
                    f'<span>{_chip(p.rating.replace("-", " "), tone)}</span>'
                    f'<span class="why">{_e(p.rationale)}</span></div>')
    return '<div class="posture">' + "".join(rows) + "</div>"


def _start_here(page: _Page) -> str:
    if not page.active:
        return '<p class="muted small">Nothing open. Check the coverage section for what was not analyzed.</p>'
    items = []
    for f in sorted(page.active, key=page.priority)[:6]:
        review = (" " + _chip(REVIEW_LABELS[page.status(f)], _REVIEW_TONE[page.status(f)])) if page.review else ""
        review += (" " + _probability_chip(page, f)) if f.probability is not None else ""
        items.append(f"<li>{_badge(f.severity)}<span>{page.card_link(f, _e(f.title))}{review}"
                     f'<span class="where">{_e(f.rule_id)} · {_e(f.location.path)}:{_e(f.location.line)}</span></span></li>')
    return '<ul class="top-list">' + "".join(items) + "</ul>"


def _access_map(page: _Page) -> str:
    eps = page.result.entrypoints
    lede = ("Every entrypoint Permiscope found: how it authenticates the caller, how it authorizes the action, and "
            "what data it touches. <em>Unknown</em> means the check was not resolved, not that it is missing.")
    if not eps:
        return _section("access", "Access map", lede, '<div class="panel"><p class="empty">No entrypoints were found. '
                        "Check the coverage section for unsupported languages or frameworks.</p></div>")
    shown = page.ep_rows
    rows = []
    for i in shown:
        e = eps[i]
        found = page.by_entrypoint.get(i, [])
        rows.append(
            f'<tr id="ep-{i}" data-ep="" data-findings="{len(found)}">'
            f'<td><span class="kind">{_e(e.kind)}</span><code>{_e(e.id)}</code>'
            + (f'<div class="small dim">{_e(e.framework)}' + (f" · {_e(e.handler)}" if e.handler else "") + "</div>")
            + "</td>"
            f"<td>{_chip(e.authn, _AUTHN_TONE.get(e.authn, 'neutral'), '; '.join(e.authn_evidence[:3]))}</td>"
            f"<td>{_chip(e.authz, _AUTHZ_TONE.get(e.authz, 'neutral'), '; '.join(e.authz_evidence[:3]))}</td>"
            f"<td>{_data_chips(e)}</td>"
            f"<td>{_capability_chips(e)}</td>"
            f"<td>{_finding_counts(page, found)}</td>"
            f"<td>{page.source.link(e.file, e.line)}</td>"
            "</tr>")
    note = ""
    if len(eps) > len(shown):
        note = (f'<p class="small dim">Showing {len(shown)} of {len(eps)} entrypoints, those with findings first. '
                f"<code>{_e(page.command)} discover {_e(shlex.quote(page.result.root))} --format json</code> lists all of them.</p>")
    tools = ('<div class="toolbar js-only">'
             '<input type="search" id="ep-q" placeholder="Filter entrypoints" aria-label="Filter entrypoints">'
             '<label><input type="checkbox" id="ep-only"> Only entrypoints with findings</label>'
             '<span class="count" id="ep-count" aria-live="polite"></span></div>')
    table = _table("Access map", '<table class="data"><thead><tr><th>Entrypoint</th><th>Authentication</th>'
                   "<th>Authorization</th><th>Data</th><th>Capabilities</th><th>Open findings</th><th>Source</th></tr></thead>"
                   f"<tbody>{''.join(rows)}</tbody></table>")
    return _section("access", "Access map", lede, f'<div class="panel">{tools}{table}{note}</div>')


def _data_chips(e: Entrypoint) -> str:
    seen: List[Tuple[str, str]] = []
    for op in e.data_ops:
        if op.model:
            kind = "write" if op.op in ("create", "update", "delete", "raw") else "read"
            if (op.model, kind) not in seen:
                seen.append((op.model, kind))
    if not seen:
        return '<span class="dim">—</span>'
    chips = [_chip(f"{model} {kind}", "warn" if kind == "write" else "neutral") for model, kind in seen[:4]]
    if len(seen) > 4:
        chips.append(_chip(f"+{len(seen) - 4}", "neutral"))
    return '<div class="chips">' + "".join(chips) + "</div>"


def _capability_list(e: Entrypoint) -> List[str]:
    chips = [_chip(c, _CAP_TONE.get(c, "neutral")) for c in sorted(e.capabilities)]
    if e.kind in TOOL_KINDS:
        chips.append(_chip("approval", "ok") if e.approval else _chip("no approval", "unknown"))
    return chips


def _capability_chips(e: Entrypoint) -> str:
    chips = _capability_list(e)
    return '<div class="chips">' + "".join(chips) + "</div>" if chips else '<span class="dim">—</span>'


def _finding_counts(page: _Page, found: Sequence[Finding]) -> str:
    if not found:
        return '<span class="dim">—</span>'
    counts = Counter(f.severity for f in found)
    first = {s: next(f for f in sorted(found, key=page.priority) if f.severity == s) for s in counts}
    return '<div class="chips">' + "".join(
        page.card_link(first[s], f'<span class="sev sev-{_sev(s)}">{counts[s]} {_sev(s)}</span>')
        for s in SEVERITIES if counts[s]) + "</div>"


# ---------------------------------------------------------------------------
# Access graph (layered SVG)
# ---------------------------------------------------------------------------

_COLUMN = {"identity": 0, "enforcement": 1, "entrypoint": 2, "resource": 3, "role": 3, "header": 3}
_COL_X = (8, 236, 464, 790)
_COL_W = (196, 196, 290, 202)
_COL_TITLES = ("Identity", "Enforcement", "Entrypoints · MCP servers", "Resources · roles · headers")
_PITCH = 30
_NODE_H = 22
_TOP = 34
_EDGE_TYPES = (("protected_by", "protected by"), ("authenticates_with", "authenticates with"),
               ("trusts_identity_from", "trusts identity from header"), ("checks_role", "checks role"),
               ("reads", "reads"), ("writes", "writes"))
_NODE_TYPES = (("identity", "identity"), ("enforcement", "enforcement"), ("resource", "resource"), ("role", "role"),
               ("header", "client header"))


def _graph_section(page: _Page) -> str:
    lede = ("Who is identified by what, which checks guard each entrypoint, and what each one reads or writes. "
            "Only relationships found in the code are drawn; dashed lines are inferred from naming and libraries, "
            "not observed directly.")
    graph = page.result.graph
    if not graph.nodes:
        return _section("graph", "Access graph", lede, '<div class="panel"><p class="empty">No access graph was built: '
                        "no identity mechanisms, enforcement points, or entrypoints were found.</p></div>")
    svg, note = _graph_svg(graph, _graph_severity(page))
    legend = ('<div class="legend">'
              + "".join(f'<span><span class="box" aria-hidden="true" data-k="{k}"></span>{_e(label)}</span>'
                        for k, label in _NODE_TYPES)
              + "".join(f'<span><span class="swatch edge-{k}" aria-hidden="true"></span>{_e(label)}</span>'
                        for k, label in _EDGE_TYPES)
              + '<span><span class="swatch dashed" aria-hidden="true"></span>inferred</span>'
              + '<span>dot: worst open finding on the entrypoint</span></div>')
    focus = ('<div class="focus-panel js-only" id="graph-focus" aria-live="polite">Select a node to see what it '
             "connects to. Select it again, the background, or press Escape to reset.</div>")
    body = f'<div class="panel"><div class="graph-wrap">{svg}</div>{focus}{legend}{note}</div>'
    return _section("graph", "Access graph", lede, body)


def _graph_severity(page: _Page) -> Dict[str, str]:
    """Worst open finding per entrypoint node label; MCP server nodes take findings located in the server's files."""
    worst: Dict[str, str] = {}

    def bump(key: str, sev: str) -> None:
        if key not in worst or severity_rank(sev) < severity_rank(worst[key]):
            worst[key] = sev

    for f in page.active:
        if f.entrypoint:
            bump(f.entrypoint, f.severity)
    for srv in page.result.mcp_servers:
        files = {srv.file, srv.transport_file or srv.file}
        for f in page.active:
            if f.category == "mcp" and not f.entrypoint and f.location.path in files:
                bump(f"mcp:{srv.name or srv.file}", f.severity)
    return worst


def _graph_svg(graph: AccessGraph, worst: Dict[str, str]) -> Tuple[str, str]:
    nodes = {n.id: n for n in graph.nodes}

    def col(nid: str) -> int:
        return _COLUMN.get(nodes[nid].type, 3)

    degree: Counter = Counter()
    for e in graph.edges:
        degree[e.source] += 1
        degree[e.target] += 1
    eps = sorted((n for n in graph.nodes if n.type == "entrypoint"),
                 key=lambda n: (0 if n.label in worst else 1, severity_rank(worst.get(n.label, "")), -degree[n.id], n.label))
    total_eps = len(eps)
    shown: Set[str] = {n.id for n in eps[:GRAPH_ENTRYPOINT_LIMIT]}
    near: Counter = Counter()
    for e in graph.edges:
        for a, b in ((e.source, e.target), (e.target, e.source)):
            if a in shown:
                near[b] += 1
    hidden_side = 0
    for c in (1, 0, 3):
        cands = sorted((n for n in graph.nodes if _COLUMN.get(n.type, 3) == c),
                       key=lambda n: (-near[n.id], -degree[n.id], n.label))
        shown.update(n.id for n in cands[:GRAPH_SIDE_LIMIT])
        hidden_side += max(0, len(cands) - GRAPH_SIDE_LIMIT)
        if c == 1:
            for e in graph.edges:
                for a, b in ((e.source, e.target), (e.target, e.source)):
                    if a in shown and col(a) == 1:
                        near[b] += 1
    edges = [e for e in graph.edges if e.source in shown and e.target in shown and col(e.source) != col(e.target)]
    adj: Dict[str, List[str]] = defaultdict(list)
    for e in edges:
        adj[e.source].append(e.target)
        adj[e.target].append(e.source)
    columns: Dict[int, List[str]] = defaultdict(list)
    for nid in shown:
        columns[col(nid)].append(nid)
    rows = max(len(v) for v in columns.values())
    bottom = _TOP + (rows - 1) * _PITCH

    enf_rank = {nid: i for i, nid in enumerate(sorted(columns[1], key=lambda n: (-len(adj[n]), nodes[n].label)))}
    ep_order = sorted(columns[2], key=lambda n: (
        min((enf_rank[m] for m in adj[n] if m in enf_rank), default=-1),
        severity_rank(worst.get(nodes[n].label, "")), nodes[n].label))
    offset = (rows - len(ep_order)) * _PITCH / 2
    y: Dict[str, float] = {nid: _TOP + offset + i * _PITCH for i, nid in enumerate(ep_order)}

    def settle(c: int, anchors: Set[int]) -> None:
        wanted = []
        for i, nid in enumerate(sorted(columns[c], key=lambda n: nodes[n].label)):
            ys = [y[m] for m in adj[nid] if m in y and col(m) in anchors]
            wanted.append((nid, sum(ys) / len(ys) if ys else bottom + 1 + i))
        y.update(_spread(wanted, _TOP, bottom))

    settle(1, {2})
    settle(0, {1})
    settle(3, {2})

    height = bottom + _NODE_H + 10
    parts = [f'<svg id="access-graph" class="graph" viewBox="0 0 1000 {height:.0f}" role="group" '
             'aria-label="Access graph: identity, enforcement, entrypoints, and the resources, roles, and headers they use">']
    for c, title in enumerate(_COL_TITLES):
        count = len(columns[c])
        suffix = f" ({count} of {total_eps})" if c == 2 and total_eps > count else f" ({count})"
        parts.append(f'<text class="col-title" x="{_COL_X[c] + 2}" y="16">{_e(title + suffix)}</text>')
    ids = {nid: f"n{i}" for i, nid in enumerate(sorted(shown))}
    parts.append('<g class="edges">')
    for e in edges:
        a, b = (e.source, e.target) if col(e.source) < col(e.target) else (e.target, e.source)
        x1, x2 = _COL_X[col(a)] + _COL_W[col(a)], _COL_X[col(b)]
        y1, y2 = y[a] + _NODE_H / 2, y[b] + _NODE_H / 2
        mx = (x1 + x2) / 2
        prov = "inferred" if e.provenance == "inferred" else "observed"
        etype = re.sub(r"[^a-z_]", "", e.type)
        parts.append(f'<path class="edge e-{etype}{" inferred" if prov == "inferred" else ""}" data-s="{ids[e.source]}" '
                     f'data-t="{ids[e.target]}" data-type="{etype}" data-prov="{prov}" '
                     f'd="M{x1:.1f} {y1:.1f} C{mx:.1f} {y1:.1f} {mx:.1f} {y2:.1f} {x2:.1f} {y2:.1f}"/>')
    parts.append("</g>")
    parts.append('<g class="nodes">')
    for nid in sorted(shown, key=lambda n: (col(n), y[n])):
        parts.append(_graph_node(nodes[nid], ids[nid], col(nid), y[nid], worst))
    parts.append("</g></svg>")
    notes = []
    if total_eps > len(columns[2]):
        notes.append(f"Showing {len(columns[2])} of {total_eps} entrypoints, those with findings first; "
                     "the access map lists all of them.")
    if hidden_side:
        notes.append(f"{_plural(hidden_side, 'less-connected identity, enforcement, or resource node')} not drawn.")
    if len(edges) < len(graph.edges):
        notes.append(f"{len(graph.edges) - len(edges)} of {len(graph.edges)} edges are not drawn because an end is hidden.")
    note = f'<p class="small dim">{_e(" ".join(notes))}</p>' if notes else ""
    return "".join(parts), note


def _spread(wanted: List[Tuple[str, float]], top: float, bottom: float) -> Dict[str, float]:
    """Place nodes as close to their wanted y as possible without overlapping, inside [top, bottom]."""
    wanted = sorted(wanted, key=lambda t: (t[1], t[0]))
    ys: List[float] = []
    for _, want in wanted:
        ys.append(max(want, top if not ys else ys[-1] + _PITCH))
    if ys and ys[-1] > bottom:
        ys[-1] = bottom
        for i in range(len(ys) - 2, -1, -1):
            ys[i] = min(ys[i], ys[i + 1] - _PITCH)
    return {nid: yy for (nid, _), yy in zip(wanted, ys)}


def _graph_node(n, key: str, c: int, y: float, worst: Dict[str, str]) -> str:
    x, w = _COL_X[c], _COL_W[c]
    is_ep = n.type == "entrypoint"
    text_x = x + (20 if is_ep else 9)
    max_chars = int((w - (text_x - x) - 8) / 6.9)
    label = redact_line(n.label)
    shown = label if len(label) <= max_chars else label[: max_chars - 1] + "…"
    sev = worst.get(n.label, "") if is_ep else ""
    inferred = n.provenance == "inferred"
    tip = f"{n.type}: {label}" + (" (inferred)" if inferred else "") + (f" · worst open finding: {sev}" if sev else "")
    ntype = re.sub(r"[^a-z]", "", n.type)
    dot = ""
    if is_ep:
        dot_cls = f"sev-{_sev(sev)}" if sev else "none"
        dot = f'<circle class="dot {dot_cls}" cx="{x + 10}" cy="{y + _NODE_H / 2:.1f}" r="4"/>'
    return (f'<g class="node t-{ntype}{" inferred" if inferred else ""}" data-node="{key}" data-label="{_e(label)}" '
            f'tabindex="0" role="button" aria-label="{_e(tip)}"><title>{_e(tip)}</title>'
            f'<rect x="{x}" y="{y:.1f}" width="{w}" height="{_NODE_H}" rx="6"/>{dot}'
            f'<text x="{text_x}" y="{y + 15:.1f}">{_e(shown)}</text></g>')


# ---------------------------------------------------------------------------
# Agents and MCP
# ---------------------------------------------------------------------------

def _agents(page: _Page) -> str:
    r = page.result
    lede = ("What agents can do on someone's behalf: each MCP server and agent toolset, how callers authenticate, "
            "and what its tools can reach. Toolsets that combine private data, untrusted content, and an outbound "
            "channel are flagged (the lethal trifecta).")
    eps = list(enumerate(r.entrypoints))
    tools = [(i, e) for i, e in eps if e.kind in TOOL_KINDS]
    if not tools and not r.mcp_servers:
        return _section("agents", "Agents & MCP", lede,
                        '<div class="panel"><p class="empty">No agent tools or MCP servers were found.</p></div>')
    cards = []
    used: Set[int] = set()
    for srv in r.mcp_servers:
        own = [(i, e) for i, e in tools if e.kind == "mcp-tool" and i not in used and (
            (srv.name and e.server == srv.name) or (not srv.name and e.file == srv.file))]
        used.update(i for i, _ in own)
        cards.append(_server_card(page, srv, own))
    groups: Dict[Tuple[str, str], List[Tuple[int, Entrypoint]]] = defaultdict(list)
    for i, e in tools:
        if i not in used:
            groups[(e.kind, e.server or e.file)].append((i, e))
    for (kind, name), members in sorted(groups.items()):
        cards.append(_toolset_card(page, kind, name, members))
    delta = _delta_table(page)
    body = f'<div class="cards">{"".join(cards)}</div>{delta}'
    return _section("agents", "Agents & MCP", lede, body)


def _server_card(page: _Page, srv, own: Sequence[Tuple[int, Entrypoint]]) -> str:
    stdio = srv.transport == "stdio"
    auth_tone = "neutral" if stdio else _AUTHN_TONE.get(srv.auth, "unknown")
    auth_text = "local process (stdio)" if stdio else srv.auth
    aud = {True: ("validated", "ok"), False: ("not validated", "bad"), None: ("unknown", "unknown")}[srv.audience_validated]
    origin_tone = {"enabled": "ok", "disabled": "bad", "none": "bad", "not-applicable": "neutral"}.get(srv.origin_validation, "unknown")
    facts = [
        ("Authentication", _chip(auth_text, auth_tone)
         + (" " + page.source.link(srv.transport_file or srv.file, srv.auth_line) if srv.auth_line else "")),
        ("Token audience", _chip(aud[0], aud[1]) if not stdio else _chip("not applicable", "neutral")),
        ("Origin check", _chip(srv.origin_validation, origin_tone)),
        ("Listens on", (_chip("all interfaces", "bad") + (" " + page.source.link(srv.transport_file or srv.file, srv.bind_line)
                                                         if srv.bind_line else ""))
         if srv.bind_all_interfaces else _chip("no all-interfaces bind found", "neutral")),
    ]
    files = {srv.file, srv.transport_file or srv.file}
    server_findings = [f for f in page.active if f.category == "mcp" and not f.entrypoint and f.location.path in files]
    tool_eps = [e for _, e in own]
    title = srv.name or srv.file
    head = (f'<div class="card-head"><div><h3>{_e(title)}</h3>'
            f'<div class="small dim">MCP server · {_e(srv.sdk)} · {page.source.link(srv.file, srv.line)}</div></div>'
            f'<div class="chips">{_chip(srv.transport, "accent")}{_finding_counts(page, server_findings)}</div></div>')
    dl = '<dl class="facts">' + "".join(f"<dt>{_e(k)}</dt><dd>{v}</dd>" for k, v in facts) + "</dl>"
    listed = _tool_list(page, own) if own else (
        '<p class="small muted">Tools: ' + (", ".join(f"<code>{_e(t)}</code>" for t in srv.tools) or "none found") + "</p>")
    return f'<article class="panel">{head}{dl}{_trifecta(tool_eps)}{listed}</article>'


def _toolset_card(page: _Page, kind: str, name: str, members: Sequence[Tuple[int, Entrypoint]]) -> str:
    first = members[0][1]
    label = "MCP tools" if kind == "mcp-tool" else "Agent toolset"
    creds = sorted({c for _, e in members for c in e.credentials})
    facts = [("Framework", _e(first.framework)), ("Defined in", page.source.link(first.file, first.line))]
    if creds:
        facts.append(("Runs with", " ".join(f"<code>{_e(c)}</code>" for c in creds)))
    dl = '<dl class="facts">' + "".join(f"<dt>{_e(k)}</dt><dd>{v}</dd>" for k, v in facts) + "</dl>"
    head = (f'<div class="card-head"><div><h3>{_e(name)}</h3><div class="small dim">{label}</div></div>'
            f'<div class="chips">{_chip(_plural(len(members), "tool"), "accent")}</div></div>')
    return f'<article class="panel">{head}{dl}{_trifecta([e for _, e in members])}{_tool_list(page, members)}</article>'


def _trifecta(tools: Sequence[Entrypoint]) -> str:
    caps = set().union(*(set(t.capabilities) for t in tools)) if tools else set()
    legs = (("private data", "reads-data"), ("untrusted content", "untrusted-input"),
            ("outbound channel", "external-communication"))
    lit = [cap in caps for _, cap in legs]
    tone = "bad" if all(lit) else "warn"
    chips = "".join(_chip(name, tone) if on else _chip(f"no {name}", "unknown") for (name, _), on in zip(legs, lit))
    out = f'<div class="trifecta"><span class="dim">Trifecta:</span>{chips}</div>'
    if all(lit):
        out += ('<p class="alert"><strong>Lethal trifecta.</strong> One session with these tools can read private data, '
                "take in untrusted content, and send data out. Instructions hidden in fetched content could make the "
                "agent exfiltrate data.</p>")
    unapproved = [t.path for t in tools if set(t.capabilities) & _HIGH_IMPACT and not t.approval]
    if unapproved:
        out += ('<p class="alert"><strong>High-impact without human approval:</strong> '
                + ", ".join(f"<code>{_e(n)}</code>" for n in unapproved[:6]) + "</p>")
    return out


def _tool_list(page: _Page, members: Sequence[Tuple[int, Entrypoint]]) -> str:
    items = []
    for i, e in members:
        found = page.by_entrypoint.get(i, [])
        items.append(f'<li><div class="card-head"><span class="name"><code>{_e(e.path)}</code></span>'
                     f"{_finding_counts(page, found) if found else ''}</div>"
                     f'<div class="chips">{_chip("authz " + e.authz, _AUTHZ_TONE.get(e.authz, "neutral"))}'
                     f'{"".join(_capability_list(e))}</div></li>')
    return '<ul class="tools">' + "".join(items) + "</ul>"


def _delta_table(page: _Page) -> str:
    rows = page.result.agentic_delta
    if not rows:
        return ""
    body = "".join(f"<tr><td><strong>{_e(d.control)}</strong></td><td>{_e(d.current)}</td>"
                   f"<td>{_e(d.agentic_exposure)}</td><td>{_md(d.recommendation)}</td></tr>" for d in rows)
    return ('<div class="panel" id="agentic-delta"><h3>What changes when agents act</h3>'
            '<p class="small dim">Each control as it works for people today, and the exposure when an agent uses it.</p>'
            + _table("What changes when agents act", '<table class="data"><thead><tr><th>Control</th><th>Today</th>'
                     f"<th>Agentic exposure</th><th>Recommendation</th></tr></thead><tbody>{body}</tbody></table>") + "</div>")


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

def _findings(page: _Page, cards: Sequence[Finding], *, total: int) -> str:
    lede = ("Ranked by severity, then by the calibrated probability that the finding is real. Each card cites the "
            "code, the evidence, what was assumed, how to fix it, and the tests that prove the fix.")
    if not total:
        return _section("findings", "Findings", lede, '<div class="panel"><p class="empty">No open findings.</p></div>')
    sev_counts = Counter(f.severity for f in cards)
    areas = sorted({f.category for f in cards}, key=lambda a: [k for k, _ in AREAS].index(a) if a in dict(AREAS) else 99)
    toggles = "".join(
        f'<button type="button" class="btn" data-sev-toggle="{s}" aria-pressed="true">{_badge(s)} {sev_counts[s]}</button>'
        for s in SEVERITIES if sev_counts[s])
    area_opts = '<option value="">All areas</option>' + "".join(
        f'<option value="{_e(a)}">{_e(dict(AREAS).get(a, a))}</option>' for a in areas)
    review_sel = ""
    if page.review:
        present = Counter(page.status(f) for f in cards)
        review_sel = ('<select id="filter-review" aria-label="Review status"><option value="">Any review status</option>'
                      + "".join(f'<option value="{k}">{REVIEW_LABELS[k]} ({present[k]})</option>'
                                for k in REVIEW_LABELS if present[k]) + "</select>")
    prob_sel = ""
    bands = Counter(_band(page, f) for f in cards)
    if bands["above"] or bands["below"]:
        cut = probability.percent(probability.CUTOFF)
        prob_sel = ('<select id="filter-prob" aria-label="Probability"><option value="">Any probability</option>'
                    f'<option value="above">At or above the {cut} cutoff ({bands["above"]})</option>'
                    f'<option value="below">Below the {cut} cutoff ({bands["below"]})</option></select>')
    toolbar = ('<div class="toolbar js-only">' + toggles
               + f'<select id="filter-area" aria-label="Area">{area_opts}</select>' + review_sel + prob_sel
               + '<input type="search" id="filter-q" placeholder="Search findings" aria-label="Search findings">'
               '<button type="button" class="btn" id="filter-clear">Clear filters</button>'
               '<button type="button" class="btn" id="expand-all">Expand all</button>'
               '<button type="button" class="btn" id="collapse-all">Collapse all</button>'
               '<span class="count" id="finding-count" aria-live="polite"></span></div>')
    opened = 0
    blocks = []
    for f in cards:
        open_it = opened < OPEN_CARDS and f.severity in ("critical", "high") and page.status(f) not in SET_ASIDE
        opened += open_it
        blocks.append(_finding_card(page, f, open_it))
    note = ""
    if total > len(cards):
        note = (f'<p class="small dim">Showing {len(cards)} of {total} open findings. Narrow with '
                "<code>--min-severity high</code> or <code>--rule authz</code>, or raise <code>--limit</code>.</p>")
    empty = '<p class="empty" id="finding-empty" hidden>No findings match these filters.</p>'
    return _section("findings", "Findings", lede, toolbar + "\n".join(blocks) + empty + note)


def _finding_card(page: _Page, f: Finding, open_it: bool) -> str:
    status = page.status(f)
    sev = _sev(f.severity)
    where = f"{f.location.path}:{f.location.line}"
    review_chip = _chip(REVIEW_LABELS[status], _REVIEW_TONE[status]) if page.review else ""
    review_chip += _probability_chip(page, f)
    summary = (f"<summary>{_badge(sev)}<h3><span class=\"ftitle\">{_e(f.title)}</span>"
               f'<span class="fsub">{_e(f.rule_id)} · {_e(f.confidence)} confidence · {_e(f.kind)} · {_e(where)}'
               + (f" · {_e(f.entrypoint)}" if f.entrypoint else "") + f"</span></h3>"
               f'<span class="chips">{review_chip}</span></summary>')
    body = []
    verdict = page.review.get(f.fingerprint)
    if verdict:
        by = f" by {_e(verdict.reviewer)}" if verdict.reviewer else ""
        odds = ""
        if verdict.probability is not None:
            odds = (f" (reviewer {probability.percent(verdict.probability)}, Permiscope "
                    f"{probability.percent(f.probability)}, combined {probability.percent(page.probability(f))})")
        body.append(f'<div class="verdict v-{status}"><strong>{REVIEW_LABELS[status]}</strong>{by}{odds}'
                    + (f": {_md(verdict.note)}" if verdict.note else ".") + "</div>")
    body.append(f"<p>{_md(f.message)}</p>")
    loc = page.source.link(f.location.path, f.location.line)
    if f.entrypoint:
        loc += " · entrypoint " + page.ep_link(f)
    body.append(f"<div><h4>Location</h4>{loc}</div>")
    if f.location.snippet:
        body.append(f'<pre class="snippet"><code>{_e(f.location.snippet)}</code></pre>')
    if f.screening:
        body.append("<div><h4>Counter-evidence</h4><ul>"
                    + "".join(f"<li>{_md(s.get('detail', ''))}</li>" for s in f.screening[:6]) + "</ul></div>")
    for title, items in (("Evidence", f.evidence[:8]), ("Assumptions", f.assumptions)):
        if items:
            body.append(f"<div><h4>{title}</h4><ul>" + "".join(f"<li>{_md(x)}</li>" for x in items) + "</ul></div>")
    if f.agentic_impact:
        body.append(f"<div><h4>Agentic impact</h4><p>{_md(f.agentic_impact)}</p></div>")
    if f.remediation:
        body.append(f"<div><h4>Fix</h4><p>{_md(f.remediation)}</p></div>")
    if f.tests:
        body.append("<div><h4>Tests that prove the fix</h4><ul>" + "".join(f"<li>{_md(t)}</li>" for t in f.tests)
                    + "</ul></div>")
    if f.standards:
        refs = []
        for s in f.standards:
            href = std_url(s)
            text = _e(std_label(s))
            refs.append(f'<a href="{html.escape(href, quote=True)}" target="_blank" rel="noopener noreferrer">{text}</a>'
                        if href.startswith("https://") else text)
        body.append(f'<div><h4>Standards</h4><p class="small">{" · ".join(refs)}</p></div>')
    body.append(f'<p class="small dim">Fingerprint <code>{_e(f.fingerprint)}</code> · details: '
                f"<code>{_e(page.command)} explain {_e(f.rule_id)}</code></p>")
    attrs = (f'class="finding s-{sev} r-{status}" id="{_anchor(f)}" data-finding="" data-sev="{sev}" '
             f'data-conf="{_e(f.confidence)}" data-area="{_e(f.category)}" data-review="{status}" '
             f'data-prob="{_band(page, f)}"')
    return (f"<article {attrs}><details{' open' if open_it else ''}>{summary}"
            f'<div class="fbody">{"".join(body)}</div></details></article>')


def _band(page: _Page, f: Finding) -> str:
    p = page.probability(f)
    if p is None:
        return "unscored"
    return "above" if p >= probability.CUTOFF else "below"


# ---------------------------------------------------------------------------
# Compliance relevance and coverage
# ---------------------------------------------------------------------------

def _compliance(page: _Page) -> str:
    controls = page.result.compliance
    lede = ("Which framework controls the findings are relevant to, for evidence planning. "
            "<strong>Relevance, not compliance:</strong> a status describes code-level observations only; "
            "it never means a control passes, fails, or is certified.")
    if not controls:
        return _section("compliance", "Compliance relevance", lede,
                        '<div class="panel"><p class="empty">No mapped controls.</p></div>')
    by_fw: Dict[str, list] = defaultdict(list)
    for c in controls:
        by_fw[c.framework].append(c)
    head = "<tr><th>Framework</th>" + "".join(f"<th>{_e(label)}</th>" for _, label, _ in _COMPLIANCE_COLUMNS) + "</tr>"
    rows = []
    for fw in sorted(by_fw):
        counts = Counter(c.status for c in by_fw[fw])
        cells = "".join(f'<td class="n {cls if counts[status] else "z"}">{counts[status]}</td>'
                        for status, _, cls in _COMPLIANCE_COLUMNS)
        rows.append(f"<tr><td>{_e(fw)}</td>{cells}</tr>")
    table = _table("Controls by framework and status", f'<table class="data heat"><thead>{head}</thead><tbody>{"".join(rows)}</tbody></table>')
    first_card: Dict[str, Finding] = {}
    for f in page.active:
        if f.fingerprint in page.carded and f.rule_id not in first_card:
            first_card[f.rule_id] = f
    details = []
    for fw in sorted(by_fw):
        items = []
        for c in sorted(by_fw[fw], key=lambda c: (c.status != STATUS_GAP, c.control)):
            tone = "bad" if c.status == STATUS_GAP else ("ok" if c.status == STATUS_SUPPORTED else "unknown")
            rules = ", ".join(page.card_link(first_card[r], f"<code>{_e(r)}</code>") if r in first_card
                              else f"<code>{_e(r)}</code>" for r in c.findings[:8])
            more = f" +{len(c.findings) - 8}" if len(c.findings) > 8 else ""
            items.append(f"<tr><td><code>{_e(c.control)}</code></td><td>{_e(c.title)}"
                         + (f'<div class="small dim">{_e(c.scope_note)}</div>' if c.scope_note else "")
                         + f"</td><td>{_chip(c.status, tone)}</td><td>{rules or '—'}{more}</td>"
                         f"<td class=\"small\">{_e(c.evidence_needed)}</td></tr>")
        details.append(f'<details class="fw"><summary>{_e(fw)} · {_plural(len(by_fw[fw]), "control")}</summary>'
                       + _table(f"{fw} controls", '<table class="data"><thead><tr><th>Control</th><th>Title</th>'
                                "<th>Status</th><th>Related rules</th><th>Evidence still needed</th></tr></thead>"
                                f"<tbody>{''.join(items)}</tbody></table>") + "</details>")
    body = (f'<div class="panel">{table}<p class="note">{_e(DISCLAIMER)}</p>'
            f'<div class="fw-list">{"".join(details)}</div></div>')
    return _section("compliance", "Compliance relevance", lede, body)


def _coverage(page: _Page) -> str:
    r = page.result
    c = r.coverage
    total = c.entrypoints_total
    meters = [
        ("Files analyzed", c.files_analyzed, c.files_seen, "accent"),
        ("Entrypoints with resolved authentication", total - c.authn_unknown, total, "ok"),
        ("Entrypoints with resolved authorization", total - c.authz_unknown, total, "ok"),
    ]
    meter_html = "".join(
        f'<div><div class="small"><strong>{_e(label)}</strong> <span class="dim">{n} of {d}</span></div>'
        + _bar([(tone, n), ("", max(0, d - n))], f"{label}: {n} of {d}", thin=True) + "</div>"
        for label, n, d, tone in meters if d)
    langs = "".join(_chip(f"{k} {v}", "neutral") for k, v in sorted(c.by_language.items()))
    items = []
    if c.unsupported:
        items.append("Not analyzed (unsupported languages): " + ", ".join(f"{_e(k)} ({_e(v)} files)" for k, v in sorted(c.unsupported.items())))
    if c.skipped:
        items.append("Skipped: " + ", ".join(f"{_e(v)} {_e(k)}" for k, v in sorted(c.skipped.items())))
    if c.parse_errors:
        items.append(f"{_plural(len(c.parse_errors), 'file')} failed to parse, e.g. <code>{_e(c.parse_errors[0])}</code>")
    if c.rule_errors:
        items.append(f"{_plural(len(c.rule_errors), 'rule error')}, e.g. {_e(c.rule_errors[0])}")
    if c.suppressed:
        items.append("Suppressed: " + ", ".join(f"{_e(v)} {_e(k)}" for k, v in sorted(c.suppressed.items()))
                     + " (review them with <code>--no-suppress</code>)")
    items += [_e(note) for note in c.notes]
    items.append("Not verified by a static review: runtime behaviour, deployed configuration, gateways and identity "
                 "providers outside the repository, and anything a penetration test would exercise.")
    body = (f'<div class="panel"><div class="grid-2"><div>{meter_html}</div>'
            f'<div><h3>Languages</h3><div class="chips">{langs or "<span class=dim>—</span>"}</div></div></div>'
            "<h3>Limits</h3><ul>" + "".join(f"<li>{i}</li>" for i in items) + "</ul></div>")
    lede = "What the scan could and could not see. Findings are only as complete as this coverage."
    return _section("coverage", "Coverage and limits", lede, body)


def _footer(page: _Page) -> str:
    r = page.result
    cmd = f"{page.command} scan {shlex.quote(r.root)} --format html -o .permiscope/report.html"
    return ("<footer>"
            f'<p>Generated by <a href="{HOMEPAGE}" target="_blank" rel="noopener noreferrer">Permiscope</a> by Permit.io '
            f"{_e(r.tool.get('version', ''))} from a scan at {_e(r.scanned_at)}. Regenerate: <code>{_e(cmd)}</code></p>"
            f"<p>{_e(DISCLAIMER)}</p>"
            "<p>This file is self-contained: it loads nothing from the network, and secrets found in the code are "
            "shown as «redacted».</p>"
            "</footer>")


# ---------------------------------------------------------------------------
# Delivery check
# ---------------------------------------------------------------------------

_VOID = frozenset("area base br col embed hr img input link meta param source track wbr".split())
_FORBIDDEN_TAGS = frozenset("base embed form frame iframe img link object audio video source track portal".split())
_META_NAMES = frozenset("viewport referrer generator".split())
_LOADING_ATTRS = frozenset("src srcset srcdoc action formaction poster ping background data codebase manifest".split())


class _Checker(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: List[str] = []
        self.problems: List[str] = []
        self.csp: List[str] = []
        self.scripts: List[str] = []
        self.styles: List[str] = []
        self.cards = 0
        self.ids: Set[str] = set()
        self.fragments: Set[str] = set()
        self._raw: Optional[str] = None
        self._buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self._inspect(tag, attrs)
        if tag in _VOID:
            return
        self.stack.append(tag)
        if tag in ("script", "style"):
            self._raw, self._buf = tag, []

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self._inspect(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag in _VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.problems.append(f"unbalanced </{tag}> while <{self.stack[-1] if self.stack else 'nothing'}> is open")
            if tag in self.stack:
                while self.stack.pop() != tag:
                    pass
            return
        self.stack.pop()
        if tag == self._raw:
            (self.scripts if tag == "script" else self.styles).append("".join(self._buf))
            self._raw = None

    def handle_data(self, data: str) -> None:
        if self._raw:
            self._buf.append(data)

    def _inspect(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag in _FORBIDDEN_TAGS:
            self.problems.append(f"<{tag}> is not allowed in a self-contained report")
        for name, value in attrs:
            value = (value or "").strip()
            if name == "id":
                self.ids.add(value)
            elif name == "data-finding":
                self.cards += 1
            elif name.startswith("on"):
                self.problems.append(f"inline event handler {name} on <{tag}>")
            elif name == "style":
                self.problems.append(f"inline style attribute on <{tag}> (the CSP blocks it)")
            elif name in _LOADING_ATTRS:
                self.problems.append(f"<{tag} {name}> would load a resource")
            elif name in ("href", "xlink:href"):
                if value.startswith("#") and len(value) > 1:
                    self.fragments.add(value[1:])
                if tag == "a":
                    if not value.lower().startswith(("#", "https://", "http://")):
                        self.problems.append(f"link with an unexpected scheme: {value[:40]!r}")
                elif not value.startswith("#"):
                    self.problems.append(f"<{tag} {name}> points outside the page")
        if tag == "meta":
            meta = dict(attrs)
            if (meta.get("http-equiv") or "").lower() == "content-security-policy":
                self.csp.append(meta.get("content") or "")
            elif "charset" not in meta and (meta.get("name") or "").lower() not in _META_NAMES:
                self.problems.append("a <meta> tag that could redirect the page or set its policy")


def check(text: str, *, findings: Optional[int] = None) -> List[str]:
    """Problems that should stop delivery: malformed markup, anything that could load or run outside the
    page, or a finding without a card. An empty list means the page is safe to hand over."""
    problems: List[str] = []
    if not text.lstrip().lower().startswith("<!doctype html>"):
        problems.append("missing <!doctype html>")
    parser = _Checker()
    parser.feed(text)
    parser.close()
    problems += parser.problems
    if parser.stack:
        problems.append("unclosed " + ", ".join(f"<{t}>" for t in parser.stack[-5:]))
    if len(parser.csp) != 1:
        problems.append(f"expected one Content-Security-Policy meta tag, found {len(parser.csp)}")
    else:
        csp = parser.csp[0]
        if "default-src 'none'" not in csp:
            problems.append("the Content-Security-Policy does not start from default-src 'none'")
        for kind, blocks in (("script", parser.scripts), ("style", parser.styles)):
            for block in blocks:
                if f"'sha256-{_sha256(block)}'" not in csp:
                    problems.append(f"an inline {kind} is not pinned by the Content-Security-Policy")
    for css in parser.styles:
        if re.search(r"@import|url\(\s*['\"]?(?!#|data:)", css, re.I):
            problems.append("the stylesheet references an external resource")
    dangling = sorted(parser.fragments - parser.ids)
    if dangling:
        problems.append(f"{_plural(len(dangling), 'link')} to a missing #id, e.g. #{dangling[0]}")
    if findings is not None and parser.cards != findings:
        problems.append(f"{parser.cards} finding card(s) for {findings} finding(s)")
    return problems
