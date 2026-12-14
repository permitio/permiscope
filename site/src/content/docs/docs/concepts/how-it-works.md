---
title: How it works
description: The Permiscope pipeline, from repository discovery to entrypoint extraction, enforcement classification, rules, access graph, Goldfish challenges, and reports.
---

Permiscope combines a deterministic engine with AI-assisted review. The engine is fast, repeatable, and safe to run in CI. The skill directs your coding assistant to verify what the engine found and to reason about what static analysis can't see.

## The pipeline

| Stage | What happens |
|---|---|
| **1. Discover** | Git-aware file inventory with size limits and exclusions. Lockfiles and manifests (`package.json`, `requirements.txt`, `pyproject.toml`, and others) produce a dependency inventory: web frameworks, auth and JWT libraries, authorization engines, agent frameworks, MCP SDKs, and ORMs. |
| **2. Extract** | Framework-aware extraction of **entrypoints**: HTTP routes, Next.js Server Actions and middleware, tRPC procedures, MCP tools, and agent tools. [Supported stacks](/docs/reference/supported-stacks/) lists what is recognized. Middleware is applied in registration order, mounted routers inherit prefixes and middleware, and handler calls are followed one level into services. |
| **3. Classify** | For each entrypoint: authentication (`enforced`, `public`, `none`, `unknown`) and authorization (`resource`, `role`, `permission`, `scoped-query`, `none`, `unknown`), with the evidence that produced the classification. |
| **4. Analyze** | The [rule catalog](/docs/reference/rules/) runs over entrypoints, files, and project signals. Permiscope also builds an access graph, an **agentic migration delta**, posture ratings, and a compliance-relevance map. |
| **5. Challenge** | [Goldfish](/docs/concepts/goldfish/) looks for counter-evidence (guards, scoped queries, gateways, tests) and writes isolated briefs so zero-context subagents can try to disprove high-severity findings. |
| **6. Report** | Terminal, agent brief, Markdown, HTML, JSON, or SARIF. See [Output formats](/docs/reference/output-formats/). |

## Entrypoints are the unit of analysis

An entrypoint is anything a caller can invoke: `GET /invoices/:id`, a Server Action, a tRPC mutation, an MCP tool, or an agent tool. Tools are modeled the same way as routes. The model-supplied arguments play the role of request input, and whoever the agent acts for plays the role of the caller. That's why the same authorization reasoning applies to an API and to the agent that calls it.

## Unknown is not none

Static analysis can't always see where a check happens. Enforcement might live in a gateway, a decorator imported from another package, or database row-level security. When Permiscope can't resolve it:

- the entrypoint is classified `unknown`, not `none`;
- findings that depend on it get lower confidence;
- the posture for that area becomes `insufficient-evidence` when more than half of its entrypoints are unknown;
- the coverage section lists what wasn't analyzed.

You can teach the engine about project-specific helpers with [`auth_middleware` and `authz_functions`](/docs/guides/configuration/).

## The access graph

`permiscope graph . --format mermaid` prints identities, roles, resources, entrypoints, and enforcement points as a Mermaid flowchart. Use it to explain the access architecture in a design review, or ask your assistant to summarize it. `--view exposure` and `--view agents` draw narrower diagrams, and the [HTML report](/docs/guides/visual-reports/) includes an interactive version of the graph.

```bash
permiscope graph . --format mermaid > access-graph.mmd
permiscope graph . --format json    # for tooling
```

## Deterministic engine, AI-assisted review

The engine never calls a model. The skill's workflow adds the judgment a scanner can't make:

1. **Scope:** confirm languages, frameworks, agents, MCP, and which compliance frameworks matter.
2. **Scan:** save one scan to `.permiscope/scan.json`, a working folder git ignores, and read a compact, redacted brief rendered from it.
3. **Reconstruct:** summarize identity mechanisms, enforcement points, roles, and trusted headers.
4. **Goldfish:** challenge each high and critical finding in a fresh, zero-context subagent, or mark it unchallenged when the assistant can't start one.
5. **Verify:** mark each candidate `confirmed`, `likely`, `dismissed` (with a reason), `intended`, or `needs-runtime`.
6. **Go beyond the scanner:** cross-service identity propagation, policy engines outside the repo, gateway auth, RLS.
7. **Agentic and compliance:** the migration delta and control relevance, recomputed after dismissals.
8. **Report** with coverage limits.
9. **Offer next steps:** fixes, regression tests, policy models, and CI gates, asking before any file change.

See [Coding assistants](/docs/guides/coding-assistants/) for modes and prompts.
