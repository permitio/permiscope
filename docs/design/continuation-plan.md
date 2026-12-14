# Permiscope Continuation Plan (pickup from `feat/permiscope-v0`)

**Date:** 2026-11-02 (Asia/Jerusalem)  
**Branch:** `cursor/permiscope-complete-a24f` (from `feat/permiscope-v0`)  
**Source of truth:** [`design.md`](design.md), [`docs/dev-plan.md`](dev-plan.md), [`docs/research.md`](../research.md)

## Where we left off

Tasks **1–10** are implemented and green (**282** unit tests). The deterministic engine already:

- Discovers files, inventory, and frameworks
- Extracts JS/TS + Python HTTP entrypoints, MCP servers, and agent tools
- Runs AuthN / AuthZ / Agentic / MCP / Lifecycle rules
- Supports suppressions and baselines

Smoke scan on `examples/vulnerable-express-api` currently yields **53 findings / 36 entrypoints / 2 MCP servers**, including critical JWT-verify and unauthenticated MCP issues. `graph`, `compliance`, and `posture` are still empty; the CLI subcommands are stubs.

## Remaining work (Tasks 11–16 + dogfood)

| # | Deliverable | UX emphasis |
|---|---|---|
| 11 | Access graph, compliance mapping, posture, wire into `engine.scan` | Auditors see honest evidence statuses; developers see clear at-risk areas |
| 12 | Reporters (`terminal`/`md`/`json`/`sarif`/`agent`) + full CLI | Fast terminal summary; AI-friendly agent format; SARIF for GitHub |
| 13 | `diff` against a git ref | PR reviewers see only *new* auth regressions |
| 14 | Example eval harness + missing expected fixtures tuning | Measurable recall/precision so developers trust findings |
| 15 | `SKILL.md`, missing `authorization.md`, report/assets templates | Great assistant UX: progressive disclosure, verify-then-report |
| 16 | README, Action, plugins, LICENSE, docs | 30-second install on Claude / Cursor / Codex / CLI |
| 17 | Run on real open-source web projects → `reports/` | Prove value on real code, not only fixtures |

## Research refresh (2026-11-02)

- **ASVS 5.0.0** (May 2025): auth in V6, sessions in V7, authorization in V8 (`8.2.1` function-level, `8.2.2` object-level/BOLA, `8.2.3` field-level). Citations stay `asvs:v5.0.0-x.y.z`.
- **MCP authorization** baseline remains **2026-07-28**: resource-server token validation, audience binding (RFC 8707), no token passthrough, Origin checks for Streamable HTTP.
- **Agent Skills** (`agentskills.io`): `name` must match directory; `description` ≤ 1024 chars, third person; body ≤ ~500 lines; references one level deep.

## Non-negotiables (unchanged)

- Stdlib-only under `skills/permiscope/scripts/`
- No network from the engine; read-only by default
- Never claim compliance/certification
- Redact secrets in every format
- Excellent DX: helpful `--help`, deterministic output, `--fail-on` opt-in, clear next steps

## Acceptance for this continuation

1. Full unittest suite green (including new Task 11–16 tests)
2. Example eval: vulnerable recall ≥ 0.9, precision ≥ 0.8; secure apps have no high/critical open findings at medium confidence
3. `permiscope scan` produces terminal + md + sarif + agent reports
4. Skill frontmatter valid; relative links resolve
5. At least **3** real open-source web projects scanned with Markdown reports checked in under `reports/`
