"""Access-architecture graph: identities, enforcement, entrypoints, resources, roles, headers."""

from __future__ import annotations

import re
from typing import Dict, Optional, Sequence, Set, Tuple

from .model import AccessGraph, Entrypoint, GraphEdge, GraphNode, Inventory, McpServer, ProjectSignals
from .redact import redact_line
from .signals import AUTHN_NAME, AUTHZ_PERMISSION_NAME, AUTHZ_ROLE_NAME

_HEADER_NAMES = re.compile(
    r"(?i)\b(x-user-id|x-user|x-userid|x-user-email|x-forwarded-user|x-auth-user|"
    r"x-authenticated-user|x-remote-user|remote-user|x-role|x-user-role|"
    r"x-tenant-id|x-org-id|x-account-id|x-consumer-id|"
    r"x-goog-authenticated-user-email|x-amzn-oidc-data|x-ms-client-principal)\b"
)
_EDGE_ORDER = ("protected_by", "authenticates_with", "trusts_identity_from", "checks_role", "reads", "writes")


def build_graph(*, inventory: Inventory, entrypoints: Sequence[Entrypoint], mcp_servers: Sequence[McpServer],
                signals: ProjectSignals, findings_evidence: Optional[Sequence[str]] = None) -> AccessGraph:
    nodes: Dict[str, GraphNode] = {}
    edges: Set[Tuple[str, str, str, str]] = set()

    def node(nid: str, ntype: str, label: str, provenance: str = "observed") -> str:
        if nid not in nodes:
            nodes[nid] = GraphNode(id=nid, type=ntype, label=label, provenance=provenance)
        return nid

    def edge(src: str, tgt: str, etype: str, provenance: str = "observed") -> None:
        edges.add((src, tgt, etype, provenance))

    for lib in inventory.by_category("authn") + inventory.by_category("oauth-oidc") + inventory.by_category("jwt") + inventory.by_category("session"):
        node(f"identity:{lib.name}", "identity", lib.label or lib.name)

    for name in signals.identity_mechanisms:
        key = name.split(" (", 1)[0].strip().lower().replace(" ", "-")
        node(f"identity:{key}", "identity", name)

    for lib in inventory.by_category("authz"):
        node(f"enforcement:{lib.name}", "enforcement", lib.label or lib.name)

    for kind, paths in signals.policy_files.items():
        node(f"enforcement:policy-{kind}", "enforcement", f"{kind} policy", "observed" if paths else "inferred")

    for role, _count in list(signals.role_literals.items())[:20]:
        node(f"role:{role}", "role", role)

    header_hits: Set[str] = set()
    for text in findings_evidence or ():
        for m in _HEADER_NAMES.finditer(text):
            header_hits.add(m.group(1).lower())

    for ep in entrypoints:
        eid = node(f"entrypoint:{ep.id}", "entrypoint", ep.id)
        for mw in ep.middleware:
            short = mw.split("(")[0].split(".")[-1]
            if AUTHN_NAME.search(short) or AUTHN_NAME.search(mw):
                mid = node(f"enforcement:{short}", "enforcement", short)
                edge(eid, mid, "protected_by")
                for lib in inventory.by_category("authn") + inventory.by_category("jwt") + inventory.by_category("session"):
                    edge(mid, f"identity:{lib.name}", "authenticates_with", "inferred")
            elif AUTHZ_ROLE_NAME.search(short) or AUTHZ_PERMISSION_NAME.search(short) or AUTHZ_ROLE_NAME.search(mw):
                mid = node(f"enforcement:{short}", "enforcement", short)
                edge(eid, mid, "protected_by")
        for ev in ep.authn_evidence + ep.authz_evidence:
            for m in _HEADER_NAMES.finditer(ev):
                header_hits.add(m.group(1).lower())
            role_m = re.search(r"(?i)\brole(?:s)?\s*[:=]\s*['\"]?([A-Za-z0-9_-]+)", ev)
            if role_m:
                rid = node(f"role:{role_m.group(1)}", "role", role_m.group(1))
                edge(eid, rid, "checks_role")
            if "role" in ep.authz or any(AUTHZ_ROLE_NAME.search(x) for x in ep.authz_evidence):
                for role in list(signals.role_literals)[:5]:
                    edge(eid, f"role:{role}", "checks_role", "inferred")
        for op in ep.data_ops:
            if not op.model:
                continue
            rid = node(f"resource:{op.model}", "resource", op.model)
            edge(eid, rid, "writes" if op.op in ("create", "update", "delete", "raw") else "reads")

    for hdr in sorted(header_hits):
        hid = node(f"header:{hdr}", "header", hdr)
        for ep in entrypoints:
            blob = " ".join(ep.authn_evidence + ep.authz_evidence + ep.middleware)
            if hdr in blob.lower():
                edge(f"entrypoint:{ep.id}", hid, "trusts_identity_from")

    for srv in mcp_servers:
        sid = node(f"entrypoint:mcp:{srv.name or srv.file}", "entrypoint", f"mcp:{srv.name or srv.file}")
        if srv.auth == "enforced":
            mid = node("enforcement:mcp-bearer", "enforcement", "MCP bearer auth")
            edge(sid, mid, "protected_by")

    ordered_edges = sorted(edges, key=lambda e: (_EDGE_ORDER.index(e[2]) if e[2] in _EDGE_ORDER else 99, e[0], e[1]))
    return AccessGraph(
        nodes=sorted(nodes.values(), key=lambda n: (n.type, n.id)),
        edges=[GraphEdge(source=s, target=t, type=etype, provenance=p) for s, t, etype, p in ordered_edges],
    )


def to_mermaid(graph: AccessGraph, limit: int = 40) -> str:
    """Render a Mermaid flowchart; escape quotes and cap edges for readability."""
    used: Set[str] = set()
    lines = ["flowchart LR"]
    ids: Dict[str, str] = {}

    def mid(nid: str) -> str:
        """Readable, and one per node: ids that differ only in punctuation, such as two routes, get a number."""
        if nid not in ids:
            base = name = re.sub(r"[^A-Za-z0-9_]", "_", nid)
            n = 1
            while name in ids.values():
                n += 1
                name = f"{base}_{n}"
            ids[nid] = name
        return ids[nid]

    edge_count = 0
    for e in graph.edges:
        if edge_count >= limit:
            break
        used.add(e.source)
        used.add(e.target)
        label = e.type.replace("_", " ")
        lines.append(f"  {mid(e.source)} -->|{label}| {mid(e.target)}")
        edge_count += 1
    for n in graph.nodes:
        if n.id not in used and len(used) < limit * 2:
            used.add(n.id)
        if n.id in used:
            lines.insert(1, f"  {mid(n.id)}[{mermaid_label(n.label, max_chars=120)}]")
    if edge_count >= limit and len(graph.edges) > limit:
        lines.append(f"  note[\"… {len(graph.edges) - limit} more edges omitted\"]")
    return "\n".join(lines) + "\n"


def mermaid_label(*lines: str, max_chars: int = 60) -> str:
    """A quoted Mermaid label, one argument per line, redacted and shortened. Entity codes keep brackets,
    braces, and quotes from routes and library names from being read as Mermaid syntax."""
    out = []
    for text in lines:
        text = redact_line(str(text))
        if len(text) > max_chars:
            text = text[: max_chars - 1] + "…"
        out.append(text.replace("#", "#35;").replace("&", "#amp;").replace('"', "#quot;")
                   .replace("<", "#lt;").replace(">", "#gt;"))
    return '"' + "<br/>".join(out) + '"'
