"""Mermaid views of a scan for chats, pull requests, and docs that render Mermaid.

``access`` is the access graph. ``agents`` shows each MCP server and agent toolset with its tools and what
they can reach. ``exposure`` shows only entrypoints with open findings, grouped by how callers authenticate.
Every node and edge comes from the scan; nothing is inferred for the picture.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Dict, List, Sequence, Tuple

from .graph import mermaid_label as _label
from .graph import to_mermaid
from .model import SEVERITIES, Entrypoint, Finding, ScanResult, severity_rank

VIEWS = ("access", "agents", "exposure")
LIMIT = 40
_HIGH_IMPACT = {"destructive", "payments", "code-execution"}
_WRITE_OPS = ("create", "update", "delete", "raw")
_SEV_STYLE = {
    "critical": "fill:#fde8ed,stroke:#d3204b,stroke-width:2px,color:#16162b",
    "high": "fill:#fdeee3,stroke:#d9600f,stroke-width:2px,color:#16162b",
    "medium": "fill:#fbf3d6,stroke:#a87a00,color:#16162b",
    "low": "fill:#e4f0fb,stroke:#1c74c4,color:#16162b",
    "info": "fill:#eef1f5,stroke:#64748b,color:#16162b",
}
_AUTHN_GROUPS = (("none", "No authentication"), ("public", "Public by design"),
                 ("unknown", "Authentication unresolved"), ("enforced", "Authenticated"))


def mermaid(result: ScanResult, view: str = "access", *, limit: int = LIMIT) -> str:
    if view == "access":
        return to_mermaid(result.graph, limit=limit)
    if view == "agents":
        return _agents(result, limit)
    if view == "exposure":
        return _exposure(result, limit)
    raise ValueError(f"unknown view {view!r}; choose from {', '.join(VIEWS)}")


class _Ids:
    def __init__(self, prefix: str):
        self.prefix = prefix
        self.ids: Dict[str, str] = {}

    def __call__(self, key: str) -> str:
        if key not in self.ids:
            self.ids[key] = f"{self.prefix}{len(self.ids)}"
        return self.ids[key]


def _resources(e: Entrypoint) -> List[Tuple[str, str]]:
    seen: List[Tuple[str, str]] = []
    for op in e.data_ops:
        if op.model:
            verb = "writes" if op.op in _WRITE_OPS else "reads"
            if (op.model, verb) not in seen:
                seen.append((op.model, verb))
    return seen


def _agents(result: ScanResult, limit: int) -> str:
    tools = [e for e in result.entrypoints if e.kind in ("mcp-tool", "agent-tool")]
    lines = ["flowchart LR"]
    if not tools and not result.mcp_servers:
        lines.append(f"  empty[{_label('No agent tools or MCP servers found')}]")
        return "\n".join(lines) + "\n"
    groups: List[Tuple[str, List[Entrypoint], str]] = []
    used = set()
    for srv in result.mcp_servers:
        own = [t for t in tools if t.kind == "mcp-tool" and id(t) not in used
               and ((srv.name and t.server == srv.name) or (not srv.name and t.file == srv.file))]
        used.update(id(t) for t in own)
        if srv.transport == "stdio":
            auth = "local stdio"
        else:
            auth = {"enforced": "auth required", "none": "NO AUTH", "unknown": "auth unresolved"}.get(srv.auth, srv.auth)
        bind = ", all interfaces" if srv.bind_all_interfaces else ""
        groups.append((f"MCP {srv.name or srv.file} · {srv.transport} · {auth}{bind}", own,
                       "exposed" if srv.auth == "none" and srv.transport != "stdio" else ""))
    rest: Dict[Tuple[str, str], List[Entrypoint]] = defaultdict(list)
    for t in tools:
        if id(t) not in used:
            rest[(t.kind, t.server or t.file)].append(t)
    for (kind, name), members in sorted(rest.items()):
        groups.append((f"{'MCP tools' if kind == 'mcp-tool' else 'Agent toolset'} {name}", members, ""))

    tool_id, res_id, cred_id = _Ids("t"), _Ids("r"), _Ids("c")
    edges: List[str] = []
    classes: Dict[str, List[str]] = defaultdict(list)
    drawn = 0
    for gi, (title, members, style) in enumerate(groups):
        lines.append(f"  subgraph g{gi}[{_label(title, max_chars=80)}]")
        lines.append("    direction TB")
        if not members:
            lines.append(f"    g{gi}_none[{_label('no tools resolved')}]")
        for t in members:
            if drawn >= limit:
                break
            drawn += 1
            tid = tool_id(f"{t.file}:{t.line}:{t.path}")
            caps = sorted(t.capabilities)
            detail = " · ".join(caps) if caps else "no detected capabilities"
            if t.approval:
                detail += " · approval"
            lines.append(f"    {tid}[{_label(t.path, detail)}]")
            if set(caps) & _HIGH_IMPACT and not t.approval:
                classes["risky"].append(tid)
            elif "untrusted-input" in caps:
                classes["untrusted"].append(tid)
            elif t.approval:
                classes["approved"].append(tid)
            for model, verb in _resources(t):
                edges.append(f"  {tid} -->|{verb}| {res_id(model)}")
            for cred in t.credentials:
                edges.append(f"  {tid} -.->|uses| {cred_id(cred)}")
        lines.append("  end")
        if style == "exposed":
            lines.append(f"  style g{gi} stroke:#d3204b,stroke-width:2px")
    for model, rid in res_id.ids.items():
        lines.append(f"  {rid}[({_label(model)})]")
    for cred, cid in cred_id.ids.items():
        lines.append(f"  {cid}{{{{{_label(cred)}}}}}")
    lines.extend(dict.fromkeys(edges))
    lines += [
        "  classDef risky fill:#fde8ed,stroke:#d3204b,stroke-width:2px,color:#16162b",
        "  classDef untrusted fill:#fbf3d6,stroke:#a87a00,color:#16162b",
        "  classDef approved fill:#e2f5ea,stroke:#138a4a,color:#16162b",
    ]
    for cls, ids in sorted(classes.items()):
        lines.append(f"  class {','.join(ids)} {cls}")
    if drawn < len(tools):
        lines.append(f"  more[{_label(f'{len(tools) - drawn} more tools not drawn')}]")
    return "\n".join(lines) + "\n"


def _exposure(result: ScanResult, limit: int) -> str:
    open_f = result.open_findings()
    by_ep: Dict[int, List[Finding]] = defaultdict(list)
    index: Dict[str, List[int]] = defaultdict(list)
    for i, e in enumerate(result.entrypoints):
        index[e.id].append(i)
    loose: List[Finding] = []
    for f in open_f:
        idxs = index.get(f.entrypoint or "", [])
        if not idxs:
            loose.append(f)
            continue
        owner = next((i for i in idxs if result.entrypoints[i].file == f.location.path), idxs[0])
        by_ep[owner].append(f)
    lines = ["flowchart LR"]
    if not open_f:
        lines.append(f"  clean[{_label('No open findings')}]")
        return "\n".join(lines) + "\n"
    ranked = sorted(by_ep, key=lambda i: (min(severity_rank(f.severity) for f in by_ep[i]), -len(by_ep[i]),
                                         result.entrypoints[i].id))
    shown = ranked[:limit]
    ep_id, res_id = _Ids("e"), _Ids("r")
    edges: List[str] = []
    classes: Dict[str, List[str]] = defaultdict(list)
    for state, title in _AUTHN_GROUPS:
        members = [i for i in shown if result.entrypoints[i].authn == state]
        if not members:
            continue
        lines.append(f"  subgraph a_{state}[{_label(title)}]")
        for i in members:
            e = result.entrypoints[i]
            eid = ep_id(str(i))
            lines.append(f"    {eid}[{_label(e.id, _counts(by_ep[i]))}]")
            classes[min((f.severity for f in by_ep[i]), key=severity_rank)].append(eid)
            for model, verb in _resources(e):
                edges.append(f"  {eid} -->|{verb}| {res_id(model)}")
        lines.append("  end")
    other = [i for i in shown if result.entrypoints[i].authn not in dict(_AUTHN_GROUPS)]
    for i in other:
        eid = ep_id(str(i))
        lines.append(f"  {eid}[{_label(result.entrypoints[i].id, _counts(by_ep[i]))}]")
        classes[min((f.severity for f in by_ep[i]), key=severity_rank)].append(eid)
    for model, rid in res_id.ids.items():
        lines.append(f"  {rid}[({_label(model)})]")
    lines.extend(dict.fromkeys(edges))
    if loose:
        rules = ", ".join(dict.fromkeys(f.rule_id for f in loose))
        lines.append(f"  project[{_label('Not tied to one entrypoint', _counts(loose), rules, max_chars=90)}]")
        classes[min((f.severity for f in loose), key=severity_rank)].append("project")
    if len(by_ep) > len(shown):
        lines.append(f"  more[{_label(f'{len(by_ep) - len(shown)} more entrypoints with findings not drawn')}]")
    for sev in SEVERITIES:
        if classes.get(sev):
            lines.append(f"  classDef {sev} {_SEV_STYLE[sev]}")
            lines.append(f"  class {','.join(classes[sev])} {sev}")
    return "\n".join(lines) + "\n"


def _counts(findings: Sequence[Finding]) -> str:
    c = Counter(f.severity for f in findings)
    return ", ".join(f"{c[s]} {s}" for s in SEVERITIES if c[s])
