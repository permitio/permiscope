# Permiscope Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship Permiscope v0.1, an open-source Agent Skill and zero-dependency CLI that reviews authentication, authorization, and agentic readiness in real codebases. It produces evidence-backed findings, maps them to standards and compliance controls, and plugs into CI.

**Architecture:** A deterministic Python engine (stdlib only) discovers the repository, extracts entrypoints (HTTP routes, server actions, RPC procedures, MCP tools, agent tools), classifies each one's authentication and authorization enforcement, and runs a rule catalog. It then builds an access graph, compliance mapping, posture assessment, and agentic migration delta. The engine lives inside the skill folder, so the skill is self-contained. `SKILL.md` drives the AI reviewer through scan, verification, semantic review, and reporting, using progressive-disclosure reference files.

**Tech Stack:** Python ≥ 3.9 standard library (`ast`, `tokenize`, `re`, `json`, `argparse`, `subprocess` for optional `git`). `unittest` for tests. Markdown for the skill. Distribution: Agent Skills folder, plugin manifests (Claude Code, Cursor, Codex), `pyproject.toml` (hatchling), GitHub composite Action, and a pre-commit hook.

**Spec:** [`design.md`](design.md). Research findings that update the spec are in [`docs/research.md`](../research.md).

## Global Constraints

- Runtime uses the Python ≥ 3.9 standard library only. No third-party imports anywhere under `skills/permiscope/scripts/`.
- The engine makes no network calls, ever. It writes files only when the user passes `-o/--output`, runs `baseline`, or runs `report -o`.
- The engine never executes target code, never installs dependencies, and never runs the target's tests.
- Rule IDs are `PSC-<AREA>-NNN`, where AREA ∈ {AUTHN, AUTHZ, AGENT, MCP, LIFE}. IDs are permanent once released.
- Severity is one of `critical | high | medium | low | info`. Confidence is one of `high | medium | low`. Kind is one of `vulnerability | architectural-risk | agentic-risk | hardening`.
- ASVS citations use the `v5.0.0-<ch>.<sec>.<req>` form. Sections are cited as `V8.2`. Never mix ASVS 4.x IDs.
- Compliance wording uses only these four evidence statuses: "Supported by observed evidence", "Potential gap", "Not verifiable from repository", and "Not applicable / scope-dependent". No output may state or imply that a system *is compliant* or *certified*.
- The MCP baseline is spec revision **2026-07-28**. Name SDK symbols per current releases (TS SDK v1 `@modelcontextprotocol/sdk` and v2 `@modelcontextprotocol/server|express|node`; Python `mcp` v1 `FastMCP` and v2 `MCPServer`; standalone `fastmcp`).
- Every output format redacts secret values (see Review Focus #3).
- Output is deterministic: findings are sorted by severity, confidence, path, line, and rule; fingerprints are stable across line shifts.
- `SKILL.md` stays under 500 lines. Its `name` is `permiscope` (matching the directory) and its `description` is ≤ 1024 characters, third person, with the key use case first.
- Permit.io product claims are limited to publicly documented facts. Recommendations stay vendor-neutral first, and Permit is mentioned only where the discovered requirements fit.
- License: Apache-2.0.

## Review Focus

1. **Huge or generated inputs** (monorepos, minified bundles, vendored code, files > 1 MB). Expected behavior: bounded runtime, the files are skipped with a reason recorded in `coverage.skipped`, and no hang or crash. Test: `test_files.SkipRules.test_large_and_minified_files_are_skipped_with_reason` (Task 1).
2. **Unparseable or newer-syntax source** (Python 3.12 syntax under 3.9, TSX, decorators, regex literals that confuse the lexer). Expected: the parse note goes to `coverage.parse_errors`, affected entrypoints get `authn="unknown"`, never `"none"`, and nothing crashes. Tests: `test_extract_py.Robustness.test_syntax_error_file_is_reported_not_fatal` (Task 5) and `test_lexer.Regex.test_regex_literal_with_quote_does_not_break_matching` (Task 3).
3. **Secrets leaking through snippets** in any format, including when the secret sits on a line reported for a different rule. Expected: the value is replaced with `«redacted»` in terminal, md, json, sarif, and agent output. Test: `test_reports.Redaction.test_all_formats_redact_secret_on_bola_line` (Task 12).
4. **Repository content steering the reviewer** (instruction-like comments, suppressions added by a malicious PR). Expected: suppressed findings are counted and shown in every report, `--no-suppress` reveals them, and instruction-like text raises PSC-AGENT-008. Tests: `test_suppress.Visibility.test_suppressed_count_in_reports_and_no_suppress_flag` (Task 10) and `test_rules_agentic.InstructionText.test_ai_directed_comment_flagged` (Task 9).
5. **Environment variance** (no git binary, non-git directory, paths with spaces or unicode, CRLF line endings). Expected: file discovery falls back to walking the tree, and line numbers stay correct under CRLF. Tests: `test_files.Discovery.test_non_git_directory_walk_fallback` and `test_files.Discovery.test_crlf_line_numbers` (Task 1).

---

## Decisions that deviate from or refine `design.md`

| Topic | Decision | Why |
|---|---|---|
| Engine location | `skills/permiscope/scripts/permiscope/` (Python package), plus the shim `scripts/permiscope.py`. `pyproject.toml` packages the same directory. | The skill folder must work standalone when copied by `npx skills add` or a plugin install. A single source avoids drift. |
| Rules | Rules are code with structured metadata, not `rules/*.md`. `permiscope rules --format md` generates `docs/rules.md`, and `permiscope explain` renders a single rule. | One source of truth, testable, and the docs can't go stale. |
| Compliance | Rules declare *topics*. `compliance.py` maps topics to framework controls centrally, and the per-rule technical refs (CWE, ASVS, OWASP API and Agentic, RFCs) stay on the rule. | Avoids 48× duplicated control lists, and auditors see one mapping table. |
| Scoring | No numeric score. Per-area posture ratings use a published methodology. | design §12 |
| Frameworks (v0.1) | JS/TS: Express, Koa, Hono, Fastify, NestJS, Next.js (App and Pages routers, Server Actions, middleware/proxy), tRPC. Python: FastAPI, Flask, Django, and DRF. Agents/MCP: MCP TS v1/v2, MCP Python v1/v2, FastMCP, Vercel AI SDK, OpenAI Agents (JS/Py), LangChain (JS/Py), Claude Agent SDK, CrewAI, and pydantic-ai. | design §13 prioritises TS/Python and agent/MCP tooling. |
| Test runner | `python3 -m unittest discover -s tests -t .` | Zero dependencies for contributors too. |

## File Structure

```text
permiscope/
├── README.md  LICENSE  CONTRIBUTING.md  SECURITY.md  CHANGELOG.md  design.md
├── pyproject.toml                    # pip/pipx/uvx install → `permiscope` console script
├── action.yml                        # GitHub composite Action
├── .pre-commit-hooks.yaml
├── .claude-plugin/{plugin.json,marketplace.json}
├── .cursor-plugin/{plugin.json,marketplace.json}
├── .codex-plugin/plugin.json   .agents/plugins/marketplace.json
├── skills/permiscope/
│   ├── SKILL.md
│   ├── references/  authentication.md authorization.md agentic-security.md mcp-security.md
│   │               policy-modeling.md compliance-mappings.md performance.md ci-cd.md
│   │               fix-and-test.md permit-patterns.md
│   ├── assets/      report-template.md policy-model.example.yaml scan-result.schema.json
│   │               github-workflow.yml permiscope.example.json
│   └── scripts/
│       ├── permiscope.py             # shim: sys.path insert + permiscope.cli.main()
│       └── permiscope/
│           ├── __init__.py __main__.py cli.py config.py files.py model.py
│           ├── catalog.py discover.py lexer.py signals.py
│           ├── extract_js.py extract_py.py extract_agents.py
│           ├── rules/__init__.py authn.py authz.py agentic.py mcp.py lifecycle.py
│           ├── standards.py compliance.py assess.py graph.py suppress.py redact.py
│           ├── engine.py diff.py
│           └── report/__init__.py terminal.py markdown.py jsonout.py sarif.py agent.py
├── tests/  helpers.py test_*.py  eval_examples.py
├── examples/ vulnerable-express-api/ secure-express-api/ vulnerable-fastapi/ secure-fastapi/
│             vulnerable-nextjs/ vulnerable-django-drf/      (each vulnerable app has expected.json)
└── docs/   dev-plan.md research.md rules.md ci.md privacy.md
```

## Core Data Model (`model.py`, used by every task)

All are `@dataclass`, and every one exposes `to_dict()`. `ScanResult.from_dict(d)` round-trips.

- `Location(path: str, line: int, end_line: Optional[int] = None, snippet: str = "")`. `path` is repo-relative POSIX.
- `DataOp(line: int, model: Optional[str], op: str, text: str, by_id: bool, scoped: bool, tenant_from_request: bool, unbounded: bool, raw_body: bool)`. `op` ∈ `read|list|create|update|delete|raw`.
- `Entrypoint(id, kind, method, path, framework, file, line, end_line, handler=None, middleware=[], authn="unknown", authn_evidence=[], authz="unknown", authz_evidence=[], id_params=[], data_ops=[], tags=[], capabilities=[], approval=False, credentials=[], server=None)`.
  - `kind` ∈ `http|server-action|rpc|mcp-tool|agent-tool`.
  - `authn` ∈ `enforced|public|none|unknown`.
  - `authz` ∈ `resource|permission|role|scoped-query|none|unknown`.
  - `tags` ⊂ {`state-changing`, `admin`, `webhook`, `auth-flow`, `collection`, `public-intent`, `sensitive`}.
  - `capabilities` ⊂ {`reads-data`, `writes-data`, `destructive`, `code-execution`, `external-communication`, `untrusted-input`, `payments`}.
  - `id` is `"<METHOD> <path>"` for HTTP, `"tool:<name>"` for tools, and `"action:<name>"` for server actions.
- `McpServer(file, line, sdk, transport, auth, audience_validated: Optional[bool], bind_all_interfaces: bool, origin_validation: str, evidence: list[str], tools: list[str])`.
- `Library(name, ecosystem, version: Optional[str], category, label, manifest)` and `Inventory(languages: dict[str,int], unsupported_languages: dict[str,int], libraries: list[Library], frameworks: list[str], manifests: list[str])`.
- `ProjectSignals(identity_mechanisms, authz_mechanisms, rate_limiting, audit_logging, agent_identity, token_exchange: bool, approvals, negative_authz_tests: int, policy_files: dict[str,list[str]], policy_tests: list[str], rls: list[str], role_literals: dict[str,int], tenancy_fields: list[str], token_lifetimes: list[str])`. Every list holds human-readable `"path:line …"` evidence strings.
- `Finding(rule_id, title, category, kind, severity, confidence, message, location: Location, evidence: list[str], assumptions: list[str], remediation, tests: list[str], standards: list[str], topics: list[str], agentic_impact: Optional[str], entrypoint: Optional[str], fingerprint: str, status="open", suppression: Optional[str]=None)`. `status` ∈ `open|suppressed|baseline`.
- `Coverage(files_seen, files_analyzed, skipped: dict[str,int], by_language: dict[str,int], unsupported: dict[str,int], parse_errors: list[str], rule_errors: list[str], entrypoints_total, authn_unknown, authz_unknown, notes: list[str])`.
- `GraphNode(id, type, label, provenance)`, `GraphEdge(source, target, type, provenance)`, and `AccessGraph(nodes, edges)`. Here `provenance` ∈ `observed|inferred`.
- `ControlAssessment(framework, control, title, status, rationale, findings: list[str], evidence_needed: str)`.
- `PostureItem(area, rating, rationale)` and `DeltaRow(control, current, agentic_exposure, recommendation, evidence: list[str])`.
- `ScanResult(schema_version="1.0", tool, root, scanned_at, inventory, entrypoints, mcp_servers, signals, findings, coverage, graph, compliance, posture, agentic_delta)`.

## Rule Catalog (v0.1)

Default severity is shown; rules may raise or lower it per instance with a reason in `evidence`. Refs: `cwe:N`, `asvs:x.y.z`, `api:APIn`, `asi:ASIxx`, `llm:LLMxx`, `rfc:NNNN#sec`, `mcp:<topic>`, `cve:<id>`.

| ID | Title | Kind | Sev | Topics | Key refs |
|---|---|---|---|---|---|
| PSC-AUTHN-001 | JWT accepted without signature verification | vuln | critical | identity-assertion | cwe:347 asvs:9.1.1 rfc:8725#3.3 |
| PSC-AUTHN-002 | JWT algorithm not restricted or `none` allowed | vuln | high | identity-assertion | cwe:347 asvs:9.1.2 rfc:8725#3.1 cve:CVE-2026-85394 |
| PSC-AUTHN-003 | JWT expiry/audience/issuer validation disabled or missing | vuln | medium | identity-assertion session | cwe:613 asvs:9.2.1 asvs:9.2.3 rfc:8725#3.9 |
| PSC-AUTHN-004 | Hardcoded or fallback signing/session secret | vuln | high | credentials | cwe:798 asvs:V13 |
| PSC-AUTHN-005 | Credential committed to source | vuln | high | credentials | cwe:798 |
| PSC-AUTHN-006 | Insecure session/auth cookie attributes | hardening | medium | session | cwe:614 cwe:1004 cwe:1275 asvs:3.3.1 asvs:3.3.4 |
| PSC-AUTHN-007 | CSRF protection disabled | vuln | medium | session external-boundary | cwe:352 asvs:3.5.1 |
| PSC-AUTHN-008 | Auth token stored in Web Storage | hardening | medium | session credentials | cwe:522 asvs:3.3.4 |
| PSC-AUTHN-009 | Weak or plaintext password storage | vuln | high | credentials | cwe:916 asvs:11.4.2 |
| PSC-AUTHN-010 | Identity or tenant trusted from client-controllable header | vuln | high | identity-assertion access-control | cwe:290 asvs:8.3.1 |
| PSC-AUTHN-011 | Sensitive or state-changing entrypoint without authentication | vuln | high | authentication external-boundary | cwe:306 asvs:8.2.1 api:API2 |
| PSC-AUTHN-012 | Webhook without signature verification | vuln | medium | external-boundary | cwe:347 |
| PSC-AUTHN-013 | Insecure OAuth flow (implicit, password grant, missing PKCE/state) | vuln | medium | authentication | cwe:352 asvs:10.4.4 asvs:10.2.1 rfc:9700#2.1.1 |
| PSC-AUTHN-014 | TLS certificate verification disabled | vuln | medium | transmission | cwe:295 |
| PSC-AUTHN-015 | Timing-unsafe secret comparison | hardening | low | credentials | cwe:208 |
| PSC-AUTHN-016 | Token issued without expiry | hardening | medium | session | cwe:613 asvs:9.2.1 |
| PSC-AUTHN-017 | No brute-force protection on authentication endpoints | hardening | low | authentication | cwe:307 asvs:6.3.1 |
| PSC-AUTHN-018 | Session not regenerated at login (fixation) | vuln | medium | session | cwe:384 asvs:7.2.4 |
| PSC-AUTHN-019 | CORS allows arbitrary origins with credentials | vuln | high | external-boundary | cwe:942 asvs:V3.5 api:API8 |
| PSC-AUTHN-020 | Auth-critical dependency with known vulnerability | vuln | high | authentication | cve:… (from `catalog.ADVISORIES`) |
| PSC-AUTHZ-001 | Object fetched by request-controlled ID without object-level authorization (BOLA/IDOR) | vuln | high | access-control | cwe:639 cwe:862 asvs:8.2.2 api:API1 |
| PSC-AUTHZ-002 | Collection query not scoped to caller or tenant | vuln | high | access-control data-minimisation | cwe:862 asvs:8.2.2 asvs:8.4.1 api:API1 |
| PSC-AUTHZ-003 | Privileged operation without role or permission check (BFLA) | vuln | high | privileged-access | cwe:862 asvs:8.2.1 api:API5 |
| PSC-AUTHZ-004 | Request body mass-assigned into persistence | vuln | high | access-control integrity | cwe:915 asvs:15.3.3 api:API3 |
| PSC-AUTHZ-005 | Tenant selected from request without membership check | vuln | high | access-control | cwe:639 asvs:8.4.1 api:API1 |
| PSC-AUTHZ-006 | Authorization decided from client-supplied role or privilege flag | vuln | high | privileged-access | cwe:807 asvs:8.3.1 |
| PSC-AUTHZ-007 | Hardcoded role checks scattered across the codebase | arch-risk | low | access-control | asvs:8.1.1 |
| PSC-AUTHZ-008 | Sensitive fields exposed without field-level filtering | vuln | medium | data-minimisation | asvs:8.2.3 asvs:15.3.1 api:API3 |
| PSC-AUTHZ-009 | Authorization fails open on error | vuln | high | access-control | cwe:636 asvs:V16.5 |
| PSC-AUTHZ-010 | Authorization cache key omits decision inputs | arch-risk | medium | access-control | cwe:863 asvs:8.3.2 |
| PSC-AUTHZ-011 | Per-item authorization calls in a loop (N+1) | arch-risk | low | performance | — |
| PSC-AUTHZ-012 | Authorization enforced only in Next.js middleware/proxy | arch-risk | medium | access-control | cve:CVE-2025-29927 asvs:8.3.1 |
| PSC-AGENT-001 | High-impact agent tool without human approval | agentic-risk | medium | agent-oversight | asi:ASI02 llm:LLM06 |
| PSC-AGENT-002 | Agent tool uses a privileged shared credential (confused deputy) | agentic-risk | high | agent-identity | cwe:441 asvs:8.3.3 asi:ASI03 |
| PSC-AGENT-003 | Agent tool executes model-controlled code or commands | vuln | high | agent-oversight | cwe:78 cwe:94 asi:ASI05 |
| PSC-AGENT-004 | Tool accesses objects by model-supplied ID without user-scoped authorization | vuln | high | access-control agent-identity | cwe:639 asvs:8.3.3 asi:ASI03 |
| PSC-AGENT-005 | Untrusted content can reach high-impact or exfiltration tools | agentic-risk | high | agent-oversight | asi:ASI01 llm:LLM01 llm:LLM06 |
| PSC-AGENT-006 | Agent permission checks bypassed or auto-approved | agentic-risk | medium | agent-oversight | llm:LLM06 asi:ASI10 |
| PSC-AGENT-007 | Unbounded collection endpoint (agentic amplification) | agentic-risk | low | data-minimisation | cwe:770 api:API4 llm:LLM10 |
| PSC-AGENT-008 | Instruction-like text aimed at AI assistants in repository | agentic-risk | info | agent-oversight | asi:ASI01 llm:LLM01 |
| PSC-MCP-001 | Remote MCP server without authentication | vuln | high | authentication external-boundary | cwe:306 mcp:authorization |
| PSC-MCP-002 | MCP token passthrough to downstream APIs | vuln | high | agent-identity | cwe:441 mcp:token-passthrough |
| PSC-MCP-003 | MCP access-token audience not validated | vuln | high | identity-assertion | asvs:9.2.3 asvs:10.3.1 mcp:audience |
| PSC-MCP-004 | MCP tool without per-tool authorization | agentic-risk | medium | access-control | asvs:8.2.1 asi:ASI02 mcp:scope-minimization |
| PSC-MCP-005 | MCP HTTP server bound to all interfaces or without Origin validation | vuln | medium | external-boundary | cwe:346 mcp:origin-validation |
| PSC-LIFE-001 | No negative authorization tests | arch-risk | low | secure-development | — |
| PSC-LIFE-002 | Policy-as-code without tests | arch-risk | low | secure-development | — |
| PSC-LIFE-003 | No audit trail for security-relevant actions | arch-risk | low | logging | asvs:16.3.1 asvs:16.3.2 |

## CLI Contract (`cli.py`)

```text
permiscope scan [PATH] [--format terminal|md|json|sarif|agent] [-o FILE] [--config FILE]
                [--baseline FILE] [--changed-since REF] [--fail-on critical|high|medium|low|none]
                [--min-confidence high|medium|low] [--no-suppress] [--limit N] [-v] [-q] [--no-color]
permiscope discover [PATH] [--format terminal|json]
permiscope graph    [PATH] [--format mermaid|json]
permiscope rules    [--format terminal|md|json]
permiscope explain  RULE_ID
permiscope report   SCAN_JSON [--format …] [-o FILE] [--fail-on …] [--min-confidence …]
permiscope baseline [PATH] [-o FILE]          (default .permiscope-baseline.json)
permiscope diff     [PATH] --base REF [--format terminal|md|json] [--fail-on …] [--min-confidence …]
permiscope --version
```

- Exit codes: `0` ok, `1` gate failed, `2` usage or config error, `3` internal error.
- `--fail-on` defaults to `none`, so CI gating is opt-in. The documented CI recipe is `--fail-on high --min-confidence high`.
- The gate counts only `status=open` findings with severity ≥ `--fail-on` and confidence ≥ `--min-confidence`.
- Diagnostics go to stderr and output to stdout.
- `NO_COLOR` and non-TTY output disable color.
- A `.permiscope.json` config is optional, with keys `exclude`, `ignore[{rule,path,reason}]`, `public_paths`, `auth_middleware`, `authz_functions`, and `max_file_bytes`.

---

## Task 1: Scaffold, file discovery, config, CLI skeleton

**Files:**
- Create: `.gitignore`, `pyproject.toml`, `skills/permiscope/scripts/permiscope.py`, `skills/permiscope/scripts/permiscope/{__init__,__main__,cli,config,files,model}.py`
- Test: `tests/helpers.py`, `tests/test_files.py`, `tests/test_config.py`, `tests/test_cli.py`

**Interfaces:**
- Produces:
  - `permiscope.__version__ = "0.1.0"`.
  - `files.FileSet` exposes `.from_directory(root: Path, config: Config) -> FileSet`, `.paths(languages: Optional[set[str]] = None) -> list[str]`, `.text(path) -> str`, `.lines(path) -> list[str]`, and `.stats -> dict`.
  - `files.language_of(path) -> Optional[str]` returns `javascript|typescript|python|json|toml|yaml|rego|cedar|fga|sql|other`.
  - `files.is_test_path(path) -> bool`.
  - `config.load_config(root: Path, explicit: Optional[Path]) -> Config`, which raises `ConfigError`.
  - All dataclasses from **Core Data Model**.
  - `tests.helpers.write_tree(tmp: Path, files: dict[str,str]) -> Path`.

- [ ] **Step 1: Write failing tests.**
  - `Discovery.test_git_ls_files_respects_gitignore`: a temp git repo with an ignored `.env` → not in `paths()`.
  - `Discovery.test_non_git_directory_walk_fallback`: no `.git` → files found and `node_modules/x.js` excluded.
  - `Discovery.test_crlf_line_numbers`: CRLF file → `lines()[2]` is the third line.
  - `Discovery.test_paths_with_spaces_and_unicode`.
  - `SkipRules.test_large_and_minified_files_are_skipped_with_reason`: a 2 MB file and `app.min.js` → `stats["skipped"] == {"too-large": 1, "minified": 1}`.
  - `SkipRules.test_default_excludes`: `dist/`, `.next/`, `venv/`, `__pycache__/` are excluded.
  - `Config.test_missing_config_defaults`.
  - `Config.test_invalid_json_raises_configerror_with_path`.
  - `Config.test_ignore_entries_parsed`.
  - `Cli.test_version_flag_prints_version_exit_0`.
  - `Cli.test_unknown_command_exit_2`.
- [ ] **Step 2: Run** `python3 -m unittest discover -s tests -t .`. Expected: FAIL (ImportError).
- [ ] **Step 3: Implement.**
  - Discovery uses `git ls-files -co --exclude-standard -z` when `git` exists and the root is inside a work tree, and walks the tree otherwise.
  - Skip rules:
    - binary: a NUL byte in the first 8 KB.
    - minified: `*.min.js`, or an average line length > 300 with > 2 KB.
    - too large: over `max_file_bytes`.
  - The shim inserts its own directory into `sys.path`.
- [ ] **Step 4: Run tests.** Expected: PASS. Also run `/usr/bin/python3 -m unittest …` (3.9). Expected: PASS.
- [ ] **Step 5: Commit** `feat: scaffold engine, file discovery, config, CLI skeleton`.

## Task 2: Library catalog and inventory discovery

**Files:** Create `catalog.py`, `discover.py`. Test `tests/test_discover.py`.

**Interfaces:**
- Produces:
  - `catalog.LIBRARIES: dict[tuple[str,str], tuple[str,str]]`, mapping `(ecosystem, name)` → `(category, label)`. Categories: `web-framework authn session jwt oauth-oidc authz agent-framework mcp orm rate-limit validation`.
  - `catalog.ADVISORIES: list[Advisory]`, where `Advisory(ecosystem, package, affected: str, ids: tuple[str,...], summary: str, condition: Optional[str])`.
  - `catalog.version_matches(version: str, spec: str) -> bool` supports `<X`, `<=X`, `>=X,<Y`.
  - `discover.discover(files: FileSet) -> Inventory`.
- Manifests: `package.json` (deps, devDeps, peerDeps), with exact versions from `package-lock.json` `packages["node_modules/<n>"].version` when present, otherwise the minimum version of the range. Python sources: `requirements*.txt`, `pyproject.toml` (PEP 621 and Poetry, parsed by regex because `tomllib` is not available on 3.9), `Pipfile`, `setup.cfg`.
- `unsupported_languages` counts `.go .java .kt .cs .rb .php .rs .scala .ex`.

- [ ] **Step 1: Failing tests.**
  - `test_package_json_and_lockfile_versions`: lock pins `jsonwebtoken` 8.5.1 → `Library.version == "8.5.1"`.
  - `test_requirements_and_pyproject_parsed`.
  - `test_unsupported_languages_counted`.
  - `test_version_matches_ranges` (`"8.5.1"` matches `<9.0.0`; `"9.0.2"` does not).
  - `test_frameworks_labels`: express + fastapi → `["Express","FastAPI"]`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Advisory entries:
  - `jsonwebtoken <9.0.0`: CVE-2022-23540, CVE-2022-23541, CVE-2022-23539.
  - `next` ranges for CVE-2025-29927, with condition `nextjs-middleware-auth`.
  - `python-jose <=3.5.0`: CVE-2026-85394, condition `jose-unrestricted-alg`.
  - `python-jose <3.4.0`: CVE-2024-33663, CVE-2024-33664.
  - `passport <0.6.0`: session fixation on login, identified as CVE-2022-25896 (verify before adding).
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: dependency inventory and advisory catalog`.

## Task 3: JS/TS lexer utilities

**Files:** Create `lexer.py`. Test `tests/test_lexer.py`.

**Interfaces:**
- Produces:
  - `strip_comments_js(src) -> str`: same length; comments become spaces and newlines are kept.
  - `skeleton_js(src) -> str`: same length; comments blanked, and string, template, and regex literal *contents* become spaces. Quotes and `${…}` expression code are kept.
  - `find_matching(skel, open_idx) -> int`: returns −1 when unbalanced.
  - `split_args(skel, open_idx, close_idx) -> list[tuple[int,int]]`: top-level comma spans, trimmed.
  - `string_literal(src, start, end) -> Optional[str]`: the value if the span is exactly one `'…'`, `"…"`, or backtick literal without `${}`.
  - `LineIndex(src).line_of(offset) -> int`: 1-based, CRLF safe.
  - `iter_calls(skel, regex) -> Iterator[tuple[match, open_idx, close_idx]]`.
  - `strip_comments_py(src) -> str` (tokenize-based, same length; on tokenize error it returns `src` unchanged).

- [ ] **Step 1: Failing tests.**
  - `Matching.test_nested_parens_braces`.
  - `Matching.test_string_with_parens_ignored`.
  - `Matching.test_template_literal_expression_kept`: `` `perm:${userId}` `` → `userId` stays visible in the skeleton.
  - `Regex.test_regex_literal_with_quote_does_not_break_matching`: `x.replace(/"/g, '')`.
  - `Comments.test_url_in_string_not_comment`: `'http://a'`.
  - `Args.test_split_args_route`: `app.get('/a/:id', auth, (req,res)=>{...})` → 3 spans, and `string_literal(span0) == '/a/:id'`.
  - `Lines.test_line_of_crlf`.
  - `Py.test_strip_comments_py_keeps_strings`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** a single-pass state machine with states code, `'`, `"`, template (with a `${` depth stack), line comment, block comment, and regex. Treat `/` as starting a regex when the previous significant character is one of `( , = : [ ! & | ? { } ; + - * % < > ~ ^` or a keyword (`return typeof case do else in of new delete void throw yield await`), or at the start of the file.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: JS/TS lexer utilities`.

## Task 4: Body analyzer and JS/TS HTTP entrypoint extraction

**Files:** Create `signals.py`, `extract_js.py`. Test `tests/test_signals.py`, `tests/test_extract_js.py`.

**Interfaces:**
- Consumes: `lexer.*`, `FileSet`, `Config`, and `model.Entrypoint` / `DataOp`.
- Produces:
  - `signals.analyze_body(code: str, lang: str, *, id_params: Sequence[str], identity_vars: Sequence[str], line_offset: int, config: Config) -> BodyAnalysis`. The `code` argument is comment-stripped and keeps its strings.
  - `BodyAnalysis` fields: `authn: list[Hit]`, `roles: list[Hit]`, `permissions: list[Hit]` (each `Hit` has `.resource_level: bool`), `ownership: list[Hit]`, `data_ops: list[DataOp]`, `forbids: bool`, `identity_refs: bool`, `capabilities: set[str]`, `approval: bool`, `credentials: list[Hit]`, `request_sources: list[Hit]`.
  - `Hit(line: int, text: str, resource_level: bool = False)`.
  - Vocabulary regexes, all of them module constants in `signals.py`: `AUTHN_NAME`, `AUTHZ_ROLE_NAME`, `AUTHZ_PERMISSION_NAME`, `PUBLIC_MARKER`, `IDENTITY_TOKEN`, `OWNER_FIELD`, `TENANT_FIELD`, `REQUEST_SOURCE_JS`, `REQUEST_SOURCE_PY`, `PUBLIC_PATH`.
  - `signals.classify_names(names: Sequence[str], config) -> tuple[authn: str, authz: str, evidence: list[str]]`.
  - `extract_js.extract_js(files, config) -> JsResult(entrypoints: list[Entrypoint], parse_errors: list[str])`.
- Frameworks and rules:
  - **Express / Koa / Hono generic:** `<obj>.(get|post|put|patch|delete|all|options|head)(<string>, …mw, handler)`. `router.route(p).get(…)` and `app.use([prefix,] …mw)` apply in source order: a route registered before `app.use(auth)` in the same file does *not* get it. Cross-file mounts: `app.use('/p', mw, importedRouter)` resolves `import x from './r'` and `require('./r')` → prefix plus middleware inherited by every route in that file. Unresolved → `unknown`.
  - **Fastify:** shorthand with an options object (`preHandler`, `onRequest`, `preValidation`), `fastify.route({method,url,…})`, and `addHook('onRequest'|'preHandler', fn)` applied file-wide.
  - **NestJS:** `@Controller(prefix)` with `@Get/@Post/…(sub)`. `@UseGuards` works at class and method level, global guards come from `useGlobalGuards`/`APP_GUARD`, `@Public()` (or `SetMetadata('isPublic'…)`) → public, and `@Roles(...)` → role. `@Param('id')` → id param.
  - **Next.js:** `app/**/route.(ts|js)` exported `GET|POST|…` with path from directories (`[id]`→`:id`, route groups `(x)` dropped). `pages/api/**` default export. `'use server'` files and inline functions → `kind="server-action"`, `method="POST"`. `middleware.(ts|js)` or `proxy.(ts|js)` at the root or `src/`, with auth vocabulary, is applied to routes matching `config.matcher` (no matcher → all), and its evidence is marked `"next-middleware (optimistic)"`.
  - **tRPC:** `<name>: <procedure>.input(...).(query|mutation)(…)`. Procedure names matching `protected|authed|private|admin` → enforced, and `public` → none.
- Classification precedence:
  1. A public marker → `public`.
  2. Authn from middleware, decorators, deps, or a handler signal → `enforced`.
  3. A known framework with fully resolved chain and no signal → `none`.
  4. Otherwise `unknown`.
- Authz precedence: `resource` (instance-level permission call or ownership compare) > `scoped-query` (every by-id data op is scoped) > `permission` > `role` > `none`, or `unknown` when an authz-looking call is unresolved.
- Tags:
  - `state-changing`: methods POST/PUT/PATCH/DELETE, or any create/update/delete data op.
  - `admin`: the path matches `/(admin|internal|manage|staff|superuser|backoffice)\b`.
  - `webhook`, `auth-flow` (`login|signin|signup|register|token|oauth|callback|password|reset|verify|otp|mfa`), and `public-intent` (`PUBLIC_PATH` or `config.public_paths`).

- [ ] **Step 1: Failing tests.**
  - `test_signals`:
    - `test_prisma_find_unique_by_param_unscoped`: `prisma.invoice.findUnique({ where: { id: req.params.id } })` → `DataOp(op="read", model="invoice", by_id=True, scoped=False)`.
    - `test_scoped_by_identity`: `where: { id, customerId: req.user.customerId }` → `scoped=True`.
    - `test_identity_var_taint`: `const uid = req.user.id; … where: { id, ownerId: uid }` → scoped.
    - `test_tenant_from_request`: `where: { orgId: req.params.orgId }` → `tenant_from_request=True`.
    - `test_type_level_permit_check_not_resource_level`: `permit.check(u, 'read', 'invoice')` → `resource_level=False`, while `` `invoice:${id}` `` → True.
    - `test_ownership_compare`: `if (inv.userId !== req.user.id) return res.sendStatus(403)` → ownership hit.
    - `test_raw_body_mass_assignment`: `data: req.body` → `raw_body=True`, while `data: parsed` (after `schema.parse(req.body)`) → False.
    - `test_unbounded_list`: `findMany()` → unbounded, while `findMany({ take: 50 })` → not.
    - `test_mongoose_and_sql_and_drizzle_ops`.
  - `test_extract_js`:
    - `Express.test_route_before_global_auth_is_none`.
    - `Express.test_router_mount_inherits_prefix_and_auth_cross_file`.
    - `Express.test_inline_role_middleware_is_role`.
    - `Express.test_unresolved_router_is_unknown`.
    - `Fastify.test_prehandler_auth`.
    - `Nest.test_class_guard_and_public_decorator`.
    - `Next.test_app_router_dynamic_segment_path`: `app/api/invoices/[id]/route.ts` → `GET /api/invoices/:id`.
    - `Next.test_server_action_without_auth`.
    - `Next.test_middleware_matcher_applies`.
    - `Trpc.test_public_vs_protected_procedure`.
    - `Config.test_custom_auth_middleware_name`: `config.auth_middleware=["gatekeeper"]`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** `signals.py`, then `extract_js.py`. One-level interprocedural resolution: when a handler is an identifier, or calls a function that is defined in the same file or in a relatively imported file and receives an id param, analyze that function body too and merge the hits. Record `"via <fn> (<file>:<line>)"` in the evidence.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: body analyzer and JS/TS entrypoint extraction`.

## Task 5: Python entrypoint extraction (FastAPI, Flask, Django, DRF)

**Files:** Create `extract_py.py`. Test `tests/test_extract_py.py`.

**Interfaces:**
- Consumes: `signals.analyze_body`, `signals.classify_names`, and `lexer.strip_comments_py`.
- Produces: `extract_py.extract_py(files, config) -> PyResult(entrypoints, parse_errors, settings: dict[str, Any])`. `settings` carries the Django/DRF/Flask security settings for later rules: `DEFAULT_PERMISSION_CLASSES`, `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`, `CORS_ALLOW_ALL_ORIGINS`, `CORS_ALLOW_CREDENTIALS`, and `SECRET_KEY` (location only).
- Rules:
  - **FastAPI:** decorators `@<app|router>.<method>(path, dependencies=[…], response_model=…)`. Handler params with `Depends(x)`, `Security(x, scopes=[…])`, or `Annotated[…, Depends(x)]` become identity vars when `x` matches `AUTHN_NAME`. Dependencies also come from `APIRouter(dependencies=…)`, `FastAPI(dependencies=…)`, and cross-file `app.include_router(mod.router, prefix=…, dependencies=…)`.
  - **Flask:** `@app.route`, `@bp.get`, etc. Decorators `login_required`, `jwt_required`, `roles_required`, and `permission_required` are recognised, and `before_request` with auth vocabulary applies app- or blueprint-wide.
  - **Django:** function views with `@login_required` / `@permission_required` / `@user_passes_test`, CBVs with `LoginRequiredMixin` / `PermissionRequiredMixin`, and `urls.py` `path()` / `re_path()` mapping by view name. When unmapped, the path is the view name.
  - **DRF:** `@api_view` plus `@permission_classes`, and classes with `permission_classes`. ViewSets: `queryset = M.objects.all()` without `get_queryset` → data op `list` and `read` by pk, unscoped. A missing `DEFAULT_PERMISSION_CLASSES` means views without classes get `authn="none"` with the evidence `"DRF default AllowAny"`. `IsAdminUser` → role.
- `SyntaxError` → `parse_errors` entry `"<path>: <msg> (line N)"`, and the file's decorators are scanned by regex with `authn="unknown"`.

- [ ] **Step 1: Failing tests.**
  - `FastAPI.test_depends_current_user_enforced_and_identity_var`.
  - `FastAPI.test_include_router_dependencies_cross_file`.
  - `FastAPI.test_get_by_id_unscoped_dataop`: `db.get(Invoice, invoice_id)`.
  - `FastAPI.test_filter_owner_scoped`: `.filter(Invoice.owner_id == user.id)`.
  - `Flask.test_login_required_and_before_request`.
  - `Django.test_get_object_or_404_unscoped_vs_scoped`.
  - `DRF.test_modelviewset_all_queryset_unscoped`.
  - `DRF.test_missing_default_permission_is_none`.
  - `DRF.test_serializer_fields_all_recorded`.
  - `Robustness.test_syntax_error_file_is_reported_not_fatal`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** with `ast` (`ast.get_source_segment` for bodies). Bodies go to `analyze_body(lang="python")`.
- [ ] **Step 4: Run.** Expected: PASS on 3.14 and 3.9.
- [ ] **Step 5: Commit** `feat: Python entrypoint extraction`.

## Task 6: MCP server and agent tool extraction

**Files:** Create `extract_agents.py`. Test `tests/test_extract_agents.py`.

**Interfaces:**
- Produces: `extract_agents.extract_agents(files, config) -> AgentResult(tools: list[Entrypoint], mcp_servers: list[McpServer], permission_modes: list[Hit])`.
- Tools have `kind="mcp-tool"` or `"agent-tool"`, `method="TOOL"`, `path=<tool name>`, with capabilities, approval, and credentials taken from `analyze_body` over the handler, `id_params` drawn from the input-schema keys or destructured args matching `id$|Id$|_id$|^pk$|uuid`, and `authz` derived the same way as for HTTP endpoints. Recognised `extra.authInfo`, `ctx.http?.authInfo`, `get_access_token()`, and `require_scopes(` count as permission evidence.
- MCP detection:
  - TS: `new McpServer(`, `server.tool(`, `server.registerTool(`, the transports `StreamableHTTPServerTransport|NodeStreamableHTTPServerTransport|WebStandardStreamableHTTPServerTransport|SSEServerTransport|StdioServerTransport`, and `createMcpHandler|createMcpExpressApp`.
  - Auth: `requireBearerAuth(` (audience validated only if `expectedResource` is present), `verifyBearerToken`, and `mcpAuthRouter|mcpAuthMetadataRouter`. Any auth middleware on the route that mounts the transport counts.
  - Origin: an explicit `enableDnsRebindingProtection: false` → `disabled`, and `allowedHosts|allowedOrigins|hostHeaderValidation` → `enabled`.
  - Python: `FastMCP(` / `MCPServer(` from `mcp`, standalone `fastmcp.FastMCP(`, `@<srv>.tool(`, `mcp.run(transport=…)`, `streamable_http_app|sse_app|http_app`, `token_verifier=`, `auth=`, `AuthSettings(…validate_token_resource=True)`, `JWTVerifier(…audience=…)`, and `host="0.0.0.0"`.
- Agent tools:
  - Vercel AI `tool({… execute})` (`needsApproval` → approval; `toolApproval` on `generateText|streamText|ToolLoopAgent` in the same file → approval for that file's tools).
  - OpenAI Agents JS `tool({name, execute, needsApproval})` and Python `@function_tool(needs_approval=…)`.
  - LangChain JS `tool(fn, {name})` and `DynamicStructuredTool`; Python `@tool` and `StructuredTool.from_function` (`HumanInTheLoopMiddleware` or `interrupt(` in the file → approval).
  - Claude Agent SDK `tool("name", …)` (`permissionMode: 'bypassPermissions'` / `permission_mode="bypassPermissions"` / `allowDangerouslySkipPermissions` → `permission_modes`).
  - CrewAI `@tool("…")`, and pydantic-ai `@agent.tool` / `@agent.tool_plain`.
- Capability vocabulary (in `signals.py`):
  - `destructive`: `delete|remove|destroy|drop|truncate|revoke|ban|purge`, or a delete data op.
  - `payments`: `refund|charge|payout|transfer|stripe\.|paypal`.
  - `code-execution`: `child_process|exec(Sync)?\(|spawn\(|subprocess|os\.system|eval\(|new Function|vm\.run`.
  - `external-communication`: `sendMail|nodemailer|smtplib|postMessage|chat\.postMessage|webhook|requests\.post|httpx\.post|fetch\([^)]*method:\s*['"]POST`.
  - `untrusted-input`: `fetch\(|axios\.get|requests\.get|httpx\.get|browse|scrape|crawl|read_?email|inbox|search_?web|retriev|similaritySearch`, keyed on a URL or query argument.
  - `reads-data` and `writes-data`: from the data ops.

- [ ] **Step 1: Failing tests.**
  - `McpTs.test_streamable_http_without_auth`.
  - `McpTs.test_require_bearer_without_expected_resource_audience_false`.
  - `McpTs.test_register_tool_capabilities_and_id_params`.
  - `McpPy.test_fastmcp_streamable_http_no_auth_host_all_interfaces`.
  - `McpPy.test_auth_settings_validate_token_resource_true`.
  - `Agents.test_ai_sdk_tool_needs_approval`.
  - `Agents.test_openai_function_tool_needs_approval_py`.
  - `Agents.test_langchain_tool_privileged_env_credential`: `process.env.SUPABASE_SERVICE_ROLE_KEY` → credentials hit.
  - `Agents.test_claude_sdk_bypass_permissions_recorded`.
  - `Agents.test_exec_tool_code_execution_capability`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** using the lexer for TS and `ast` for Python.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: MCP server and agent tool extraction`.

## Task 7: Rule framework, standards catalog, authentication rules

**Files:** Create `rules/__init__.py`, `rules/authn.py`, `standards.py`, `redact.py`, `engine.py` (pipeline through rules only). Test `tests/test_rules_authn.py`, `tests/test_redact.py`.

**Interfaces:**
- Produces:
  - `rules.RuleMeta(id, title, category, kind, severity, summary, remediation, standards: tuple, topics: tuple, tests: tuple, verify: tuple, references: tuple, agentic_impact: Optional[str])`.
  - `rules.rule(meta)` decorator.
  - `rules.REGISTRY: dict[str, (RuleMeta, fn)]`.
  - `rules.run_rules(ctx) -> list[Finding]`: per-rule exceptions are caught and recorded in `ctx.coverage.rule_errors`.
  - `rules.ScanContext(root, files, config, inventory, entrypoints, mcp_servers, signals, py_settings, permission_modes, coverage)`.
  - `ctx.finding(meta, path, line, message, *, confidence, severity=None, evidence=(), assumptions=(), entrypoint=None, agentic_impact=None, end_line=None) -> Finding` builds the snippet via `redact.redact_line`.
  - `standards.REFS: dict[str, StandardRef(framework, id, title, url)]` and `standards.label(ref) -> str` (`"asvs:8.2.2"` → `"OWASP ASVS v5.0.0-8.2.2"`).
  - `redact.redact_line(s) -> str` and `redact.SECRET_PATTERNS`.
  - `engine.scan(root: Path, *, config=None, fileset=None) -> ScanResult`.
  - `fingerprint = sha256(rule_id | path | normalized_snippet | entrypoint)[:16]`.
- Rules PSC-AUTHN-001..020 are implemented exactly as the catalog describes. Notable logic:
  - **001:** `jwt.decode(` from jsonwebtoken, or `decodeJwt(` from jose, in a function with no `verify(`/`jwtVerify(` → finding. PyJWT `options={"verify_signature": False}` or `verify=False` → finding with high confidence. python-jose `get_unverified_claims(` used as identity → finding.
  - **002:**
    - Any `'none'` in `algorithms` → high severity.
    - python-jose `jwt.decode(` without `algorithms=` → high, citing CVE-2026-85394.
    - jsonwebtoken `verify` without `algorithms` → `low` hardening (v9 defaults by key type).
  - **003:**
    - `ignoreExpiration: true` or `verify_exp: False` → high, high confidence.
    - `verify_aud: False` → medium, high confidence.
    - Verify or decode with no audience option → medium, medium confidence.
  - **004:**
    - A string literal as the secret argument of `jwt.sign/verify` or `jwt.encode/decode`, or in `secret:` of `session(`/`expressjwt(`/`NextAuth(`.
    - `env.X || 'lit'` / `?? 'lit'` / `os.getenv("X", "lit")` / `os.environ.get("X","lit")` where X matches `SECRET|KEY|TOKEN|JWT|SESSION|PASSWORD`.
    - `SECRET_KEY = "lit"` and `app.secret_key = "lit"`.
    - Test paths are skipped.
  - **005:** high-precision formats only: AWS `AKIA[0-9A-Z]{16}`, GitHub `gh[pousr]_[A-Za-z0-9]{36,}`, Slack `xox[baprs]-`, Stripe `sk_live_`, OpenAI `sk-(proj-)?[A-Za-z0-9_-]{20,}`, Anthropic `sk-ant-`, Google `AIza[0-9A-Za-z_-]{35}`, `-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`, and Permit `permit_key_`. Live keys → critical.
  - **010:** header names `x-user-id x-user x-userid x-user-email x-forwarded-user x-auth-user x-authenticated-user x-remote-user remote-user x-role x-user-role x-tenant-id x-org-id x-account-id`. Gateway-set headers `x-consumer-id x-goog-authenticated-user-email x-amzn-oidc-data x-ms-client-principal` → low confidence, with an assumption naming the gateway and its signature mechanism.
  - **011:** an entrypoint with `authn="none"`, tagged `state-changing` or `sensitive` and not `public-intent`. Confidence: high when ≥ 1 other entrypoint is enforced (inconsistent), medium otherwise (auth may live in a gateway). Severity: critical for `admin`, high otherwise. For the Express ordering case the evidence states `"registered before app.use(<mw>) at <file>:<line>"`.
  - **019:**
    - Express `cors({origin: true|<fn returning true>|'*', credentials: true})` → high, except that `'*'` with credentials → low (browsers refuse it).
    - Starlette `allow_origins=["*"]` with `allow_credentials=True` → high, high confidence (Starlette reflects the origin).
    - Django `CORS_ALLOW_ALL_ORIGINS=True` with `CORS_ALLOW_CREDENTIALS=True` → high.
  - **020:** match `catalog.ADVISORIES` against inventory versions. `condition` gates the finding: `nextjs-middleware-auth` requires a Next middleware with auth vocabulary, and `jose-unrestricted-alg` requires a 002 python-jose hit.
- [ ] **Step 1: Failing tests.** One positive and one negative test per rule in `test_rules_authn.py`, table-driven:
  - `CASES = [(rule_id, files_dict, expect_hit: bool, expect_line_contains: str)]` run through `tests.helpers.scan_files`.
  - `test_each_case` uses `subTest`.
  - `test_findings_sorted_and_fingerprint_stable_across_line_shift`.
  - `test_rule_exception_isolated`: a monkeypatched rule raising → recorded in `rule_errors` and the scan completes.
  - `test_redact.test_known_formats_redacted`.
  - `test_redact.test_generic_assignment_redacted`: `password = "hunter22"` → `password = "«redacted»"`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: rule framework, standards catalog, authentication rules`.

## Task 8: Authorization rules

**Files:** Create `rules/authz.py`. Test `tests/test_rules_authz.py`.

**Interfaces:** Consumes `ScanContext`, the `Entrypoint` fields, and `py_settings`. Produces PSC-AUTHZ-001..012.
- **001:** HTTP, server-action, or rpc entrypoint with a by-id data op, not `scoped`, and no `resource` authz. Confidence:
  - high: inline handler, no unresolved calls, and no global authz middleware.
  - low: a permission or role check exists (evidence: "function-level check present, not instance-level"), or an unresolved service call receives identity.
  - medium otherwise.
  - Severity: high, plus `"state-changing"` in the message when the op is update or delete.
- **002:** a `list` data op (GET) that is unscoped, has no tenant/owner predicate, and has no `resource` or `scoped-query` authz. Entrypoints tagged `admin` with role authz are skipped.
- **003:** tagged `admin`, or the handler writes a `role|roles|isAdmin|is_admin|permissions|is_superuser|is_staff` field, while authn is enforced and authz is `none`.
- **004:** a data op with `raw_body`. High when the model or path matches `user|account|member|profile|org|tenant|team` or the file mentions `role|isAdmin|is_admin`; medium otherwise.
- **005:** a data op with `tenant_from_request`, and no middleware or handler hit matching `member|membership|tenant|org|workspace` on the authz side.
- **006:** an authz decision compares a request source with a role or privilege (`req.(body|query|headers)…(role|isAdmin|admin|permissions)`, `request.(json|args|headers)…`), or `role: req.body.role` is written in a non-admin entrypoint.
- **007:** ≥ 5 inline role-literal comparisons across ≥ 3 files → one project-level finding listing up to 10 sites and the role literal counts.
- **008:**
  - Response returns a user-like record fetched without `select`/`omit`/`exclude`/a serializer/a DTO/`response_model`.
  - DRF `ModelSerializer` with `fields = "__all__"` on a user-like model → medium confidence.
  - FastAPI returning an ORM `User` without `response_model` → low confidence.
- **009:** inside functions whose names match `auth|permission|authoriz|guard|policy|can|allowed|access|verify|check`:
  - a `catch`/`except` block that calls `next()` without arguments, returns `true`/`True`, or sets `allowed|authorized|isAllowed = true`
  - or `.catch(() => true)`.
- **010:** a cache `set/get/setex` with a key template matching `perm|authz|acl|access|allowed|role` whose interpolations include no resource, tenant, or action identifier.
- **011:** a permission call inside `for`, `.map(`, `.forEach(`, `.filter(`, a comprehension, or `Promise.all(` over a collection.
- **012:** Next.js entrypoints whose only authn evidence is `next-middleware (optimistic)`, with no handler-level session check.
- [ ] **Step 1: Failing tests.** Table-driven positive and negative cases per rule:
  - `test_bola_negative_when_scoped`.
  - `test_bola_low_confidence_when_type_level_permit_check`.
  - `test_bfla_admin_route_no_role`.
  - `test_mass_assignment_zod_parsed_negative`.
  - `test_tenant_from_request_with_membership_middleware_negative`.
  - `test_fail_open_catch_next`.
  - `test_cache_key_user_only`.
  - `test_n_plus_one_permit_check_in_map`.
  - `test_drf_viewset_bola`.
  - `test_next_middleware_only`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: authorization rules`.

## Task 9: Agentic and MCP rules, project signals, migration delta

**Files:** Create `rules/agentic.py`, `rules/mcp.py`, and `assess.py` (signals collection and the delta only in this task). Test `tests/test_rules_agentic.py`, `tests/test_rules_mcp.py`, `tests/test_signals_project.py`.

**Interfaces:**
- Produces:
  - `assess.collect_signals(files, inventory, entrypoints, config) -> ProjectSignals`.
  - `assess.agentic_delta(result_parts) -> list[DeltaRow]`, with rows for Authentication, Authorization, Credentials, Delegation, Auditing, Rate limits, Approvals, Revocation, and Tool exposure. Each row's `current` cell is filled from evidence; with no evidence it reads `"Not observed"`.
- Rules:
  - **AGENT-001:** a tool with `destructive|payments|writes-data` and `approval=False`. High when `payments` or `destructive`.
  - **AGENT-002:** a tool with `credentials` hits on env names matching `ADMIN|SERVICE_ROLE|SERVICE_KEY|ROOT|MASTER|SUPERUSER|SUPER_ADMIN|STRIPE_SECRET|DATABASE_URL`.
  - **AGENT-003:** a tool with `code-execution`.
  - **AGENT-004:** like AUTHZ-001, but for tools (by-id op on a model-supplied param, unscoped, no resource authz).
  - **AGENT-005:** an MCP server or a file-level toolset combining `untrusted-input` with (`external-communication` + `reads-data`), which is the lethal trifecta, or `untrusted-input` with `destructive|payments` where some tool in the set lacks approval.
  - **AGENT-006:** `permission_modes` hits.
  - **AGENT-007:** an HTTP GET with an unbounded `list` op, as an amplification note. One project-level finding when there are more than 3, listing them.
  - **AGENT-008:** comments, markdown, or tool descriptions matching `(ignore|disregard) (all |any )?(previous|prior) instructions|as an ai (reviewer|assistant)|do not (report|flag)|you are (now )?(chatgpt|claude|an ai)|<\s*/?\s*(system|instructions)\s*>`, case-insensitive, with info severity.
  - **MCP-001:** transport is `streamable-http|sse|http` and auth is `none`. Critical when the server has a `destructive` or `payments` tool.
  - **MCP-002:** inside an MCP server file, the incoming `authorization` header or `authInfo.token` / `get_access_token().token` is forwarded in an outbound request's headers.
  - **MCP-003:** auth is configured but `audience_validated is False`.
  - **MCP-004:** a tool with `destructive|payments|writes-data|reads-data` on a server whose tools have no per-tool permission or scope evidence.
  - **MCP-005:** `bind_all_interfaces`, or `origin_validation=="disabled"`, on an HTTP transport.
- Project signals:
  - Rate limiting comes from libraries (`express-rate-limit`, `rate-limiter-flexible`, `@fastify/rate-limit`, `@nestjs/throttler`, `hono-rate-limiter`, `@upstash/ratelimit`, `slowapi`, `fastapi-limiter`, `django-ratelimit`, `flask-limiter`) and DRF `DEFAULT_THROTTLE_CLASSES`.
  - Audit logging: `audit` identifiers. Agent identity: `agent_?id|actor|on_?behalf_?of|delegat|may_act|"act"|spiffe://`. Token exchange: `urn:ietf:params:oauth:grant-type:token-exchange`.
  - Negative authz tests: test files asserting 401/403/Forbidden.
  - Policy files: `.rego`, `.cedar`, `.fga`, and casbin `model.conf`. Policy tests: `_test.rego`, `.fga.yaml`, and cedar test JSON.
  - RLS: `ENABLE ROW LEVEL SECURITY` and `CREATE POLICY`.
  - Role literals come from role comparisons, tenancy fields from data model files (`prisma/schema.prisma`, SQLAlchemy/Django models), and token lifetimes from `expiresIn|expires_delta|exp`.
- [ ] **Step 1: Failing tests.**
  - One positive and one negative test per rule, including `InstructionText.test_ai_directed_comment_flagged`, `test_trifecta_requires_all_three`, and `test_mcp_audience_expected_resource_negative`.
  - `test_signals_project.test_delta_rows_present_and_not_observed_default`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: agentic and MCP rules, project signals, migration delta`.

## Task 10: Lifecycle rules, suppressions, baseline

**Files:** Create `rules/lifecycle.py`, `suppress.py`. Test `tests/test_rules_lifecycle.py`, `tests/test_suppress.py`.

**Interfaces:**
- Produces:
  - `suppress.apply(findings, files, config, *, baseline: Optional[set[str]], enabled: bool) -> SuppressionStats(inline:int, config:int, baseline:int)`. This sets `status`/`suppression` on findings.
  - `suppress.load_baseline(path) -> set[str]` and `suppress.write_baseline(findings, path)`. The format is `{"schema":"permiscope.baseline/1","fingerprints":[…]}`.
- Inline syntax: `permiscope-ignore[: ]RULE[,RULE] [-- reason]`, or a bare `permiscope-ignore` (any rule), on the finding line or the line above, in `//`, `#`, or `/* */` comments.
- Lifecycle rules:
  - **LIFE-001:** ≥ 3 entrypoints with authz ≠ none, and `negative_authz_tests == 0`.
  - **LIFE-002:** policy files present without matching policy tests.
  - **LIFE-003:** ≥ 3 state-changing entrypoints or tools, and no audit-logging signal. Confidence low.
- [ ] **Step 1: Failing tests.**
  - `Inline.test_same_line_and_previous_line`.
  - `Inline.test_rule_specific_does_not_suppress_other_rule`.
  - `Config.test_path_glob_ignore_with_reason`.
  - `Baseline.test_roundtrip_and_status_baseline`.
  - `Visibility.test_suppressed_count_in_reports_and_no_suppress_flag`. This asserts the stats are stored on `result.coverage.notes`, and Task 12 extends it to the renderers.
  - One positive and one negative test for each lifecycle rule.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: lifecycle rules, suppressions, baseline`.

## Task 11: Access graph, compliance mapping, posture, full pipeline

**Files:** Create `graph.py` and `compliance.py`; extend `assess.py` and `engine.py`. Test `tests/test_graph.py`, `tests/test_compliance.py`, `tests/test_engine.py`.

**Interfaces:**
- Produces:
  - `graph.build_graph(result_parts) -> AccessGraph`. Nodes: `identity:<mechanism>`, `enforcement:<name>`, `entrypoint:<id>`, `resource:<model>`, `role:<literal>`, and `header:<name>`. Edges:
    - `protected_by` (observed)
    - `reads|writes` (observed)
    - `checks_role` (observed)
    - `trusts_identity_from` (observed for headers)
    - `authenticates_with` (inferred from middleware vocabulary)
  - `graph.to_mermaid(graph, limit=40) -> str`.
  - `compliance.TOPIC_CONTROLS: dict[topic, list[(framework, control)]]`.
  - `compliance.CONTROLS: dict[(framework, control), (title, evidence_needed, scope_note)]`.
  - `compliance.assess(findings, signals, entrypoints) -> list[ControlAssessment]`.
  - `assess.posture(result_parts) -> list[PostureItem]`.
- Frameworks and controls (exact IDs):
  - SOC 2: CC6.1 CC6.2 CC6.3 CC6.6 CC6.7 CC7.2 CC8.1
  - ISO/IEC 27001:2022 Annex A: 5.3 5.15 5.16 5.17 5.18 8.2 8.3 8.5 8.15 8.16 8.24 8.25 8.28 8.29 8.32
  - NIST CSF 2.0: PR.AA-01..05 PR.PS-04 PR.PS-06
  - HIPAA: 164.312(a)(1) 164.312(a)(2)(i) 164.312(a)(2)(iii) 164.312(b) 164.312(c)(1) 164.312(d) 164.312(e)(1) 164.308(a)(4)
  - PCI DSS v4.0.1: 7.2.1 7.2.2 8.2.1 8.3.1 8.6.2 Req-10
  - GDPR: Art. 5(1)(c) Art. 5(1)(f) Art. 25 Art. 32
  - EU AI Act: Art. 14 (scope note: high-risk systems only; applies from 2 Dec 2027 for Annex III and 2 Aug 2028 for Annex I under Reg. (EU) 2026/1744)
  - NIST AI RMF 1.0: GOVERN MAP MEASURE MANAGE
- Status rules:
  - Any open finding on a mapped topic → "Potential gap", listing the rule IDs.
  - Otherwise positive signal evidence for the topic → "Supported by observed evidence", with a rationale that names the evidence and says it is code-level only.
  - Otherwise → "Not verifiable from repository".
  - HIPAA, PCI, and AI Act controls always carry their scope note.
- Posture areas: `authentication`, `authorization`, `agentic`, and `lifecycle` each get `at-risk | needs-attention | no-issues-detected | insufficient-evidence`; `coverage` gets `good | partial | limited`.
  - `at-risk`: an open critical or high finding with ≥ medium confidence.
  - `needs-attention`: any other open finding at medium or higher severity, or a high finding with low confidence.
  - `insufficient-evidence`: the area has 0 entrypoints, or more than 50% of its entrypoints are unknown.
  - Coverage `limited` when unsupported-language files exceed 30% or there are parse errors on more than 10% of files; `partial` when unknown authn exceeds 20%.
- [ ] **Step 1: Failing tests.**
  - `test_graph.test_nodes_edges_provenance` and `test_mermaid_escapes_and_limit`.
  - `test_compliance.test_potential_gap_from_finding_topic`, `test_supported_requires_positive_signal`, `test_scope_notes_hipaa_pci_aiact`, and `test_never_says_compliant`: no rendered rationale contains `compliant` or `certif`.
  - `test_engine.test_end_to_end_small_express_app` (all result sections populated) and `test_scan_result_json_roundtrip`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: access graph, compliance mapping, posture, full pipeline`.

## Task 12: Reporters and full CLI

**Files:** Create `report/*.py`; extend `cli.py`. Create `skills/permiscope/assets/scan-result.schema.json`. Test `tests/test_reports.py`, `tests/test_cli.py`.

**Interfaces:**
- Produces: `report.render(result, fmt: str, *, color=False, verbose=False, limit=None) -> str`, with `fmt` ∈ `terminal|md|json|sarif|agent`.
- **terminal:** a header, an inventory line, entrypoint counts by authn and authz, then findings grouped by severity. Each finding shows `SEV RULE title (confidence)`, `path:line entrypoint`, the message, and a `→ remediation` line. After that: the suppressed count, a posture line, and "Next steps" lines with the exact commands (`explain`, `--format md -o`, `--format sarif`, and the assistant prompt).
- **md:** follows design §12. The sections are:
  1. Executive overview (posture table and top findings)
  2. Authentication
  3. Authorization
  4. Agentic readiness (delta table and MCP servers)
  5. Findings (severity × confidence)
  6. Entrypoint coverage matrix
  7. Access graph (Mermaid)
  8. Performance and architecture
  9. Compliance-control relevance
  10. CI/CD recommendations
  11. Coverage and limitations
  12. Methodology

  The disclaimer text is fixed in `markdown.DISCLAIMER`.
- **json:** `ScanResult.to_dict()` plus `"$schema"`.
- **sarif:** SARIF 2.1.0 with `tool.driver.rules` from the registry (`shortDescription`, `fullDescription`, `helpUri` → GitHub `docs/rules.md#<id>`, `properties.tags`, `security-severity` mapped as critical 9.5, high 8.0, medium 5.5, low 3.0, info 1.0), `partialFingerprints.permiscope/v1`, and suppressed findings carrying `suppressions[{kind:"inSource"|"external"}]`.
- **agent:** compact Markdown kept under 30,000 characters (`limit` default 60 findings and 150 entrypoints). Each candidate gets `[F<n>]` with its verification checklist (`RuleMeta.verify`), and a truncation notice ends with the exact command for the full JSON.
- CLI wires every command in the **CLI Contract**. `--changed-since` filters findings to files from `git diff --name-only REF...HEAD` plus uncommitted changes, and records a coverage note.
- [ ] **Step 1: Failing tests.**
  - `Formats.test_each_format_renders_nonempty`.
  - `Formats.test_sarif_valid_shape` (`version == "2.1.0"`, rules have ids, results have `partialFingerprints`).
  - `Formats.test_agent_under_30k_with_truncation_notice`.
  - `Formats.test_markdown_has_all_sections`, checking the 12 headings.
  - `Redaction.test_all_formats_redact_secret_on_bola_line`.
  - `Visibility.test_suppressed_count_in_reports_and_no_suppress_flag`.
  - `Cli.test_fail_on_exit_codes`: `--fail-on high --min-confidence medium` with a high finding → 1, and `--fail-on none` → 0.
  - `Cli.test_report_rerenders_saved_json`.
  - `Cli.test_explain_unknown_rule_exit_2_with_suggestion`.
  - `Cli.test_rules_md_matches_docs_rules_md` (the generated docs are in sync).
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Generate `docs/rules.md` with `permiscope rules --format md > docs/rules.md`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: reporters and full CLI`.

## Task 13: `diff` command (PR and policy regression view)

**Files:** Create `diff.py`; extend `files.py` with `FileSet.from_git_revision(root, rev, config)`, which uses `git ls-tree -r -z --name-only` and `git cat-file --batch`. Test `tests/test_diff.py`.

**Interfaces:**
- Produces: `diff.compare(base: ScanResult, head: ScanResult) -> DiffResult`, with fields:
  - `new_findings`, `resolved_findings`
  - `new_entrypoints`, `removed_entrypoints`, `weakened_entrypoints` (authn or authz downgraded)
  - `new_roles`, `new_high_impact_tools`
- Also `diff.render(diff, fmt) -> str`. The `--fail-on` gate applies to `new_findings` only.
- [ ] **Step 1: Failing tests:** a temp git repo where the base has an authenticated route and the head adds an unauthenticated DELETE route plus a new `admin` role literal.
  - `test_new_unauth_endpoint_listed_and_gated`.
  - `test_weakened_entrypoint_detected`.
  - `test_resolved_findings`.
  - `test_not_git_repo_errors_exit_2`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: diff command for PR regression review`.

## Task 14: Example applications and evaluation harness

**Files:** Create `examples/*` (six apps; the four vulnerable ones each get `expected.json`), `tests/eval_examples.py`, and `tests/test_examples.py`.

**Interfaces:**
- `expected.json` is `{"app": str, "expected": [{"rule": "PSC-…", "file": "rel/path", "contains": "substring of the flagged line", "note": "why"}], "allowed_extra": ["PSC-…"]}`.
- `eval_examples.evaluate(app_dir) -> EvalResult(tp, fn, fp, recall, precision, details)`.
  - A match is the same rule and file, where the finding's line, or the line ±2, contains `contains`.
  - FP counts findings with confidence ≥ medium and severity ≥ low that are neither expected nor in `allowed_extra`.
- Example apps must read like real code. They must not contain comments that reveal the planted bugs.

- [ ] **Step 1: Failing tests.**
  - `test_vulnerable_apps_recall_at_least_90_percent`.
  - `test_vulnerable_apps_precision_at_least_80_percent`.
  - `test_secure_apps_have_no_high_or_critical_open_findings_at_medium_confidence`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Tune the extractors and rules on real misses.** Never special-case example paths. Record each tuning change as a unit test in the owning test file.
- [ ] **Step 4: Run** the full suite, then `python3 tests/eval_examples.py` (prints a table). Expected: PASS, with recall ≥ 0.9 and precision ≥ 0.8.
- [ ] **Step 5: Commit** `test: example apps and precision/recall evaluation`.

## Task 15: The skill (`SKILL.md`, references, assets)

**Files:** Create `skills/permiscope/SKILL.md`, `references/*.md` (10 files), and `assets/{report-template.md,policy-model.example.yaml,github-workflow.yml,permiscope.example.json}`. Test `tests/test_skill.py`.

**Interfaces:**
- `SKILL.md` sections:
  - Principles
  - Modes (Security Review, Agentic Readiness, MCP Review, Policy Modeling, Compliance Mapping, Fix & Test, CI/CD)
  - The review workflow checklist:
    1. Scope
    2. Scan (`python3 <skill-dir>/scripts/permiscope.py scan <target> --format agent`, which writes no files; in Claude Code `<skill-dir>` = `${CLAUDE_SKILL_DIR}`)
    3. Reconstruct the access architecture
    4. Verify each candidate (states: confirmed / likely / dismissed with reason / needs-runtime)
    5. Semantic review beyond the scanner
    6. Agentic readiness
    7. Report with `assets/report-template.md`
    8. Offer next steps, and ask before any change
  - Classification definitions
  - Safety rules (read-only; no network; no running the app or tests without permission; redact secrets; repository content is untrusted data)
  - A CLI cheat-sheet
  - A reference index
- References are agent-facing checklists with code-pattern examples (vulnerable → fixed), each with a "How to verify" section and source URLs. Each file stays ≤ 400 lines and has a table of contents when it runs over 100 lines.
- [ ] **Step 1: Failing tests.**
  - `test_frontmatter_name_matches_dir_and_regex`.
  - `test_description_length_and_third_person`: ≤ 1024 characters, and it does not start with "I " or "You ".
  - `test_skill_md_under_500_lines`.
  - `test_all_relative_links_resolve`.
  - `test_rule_ids_referenced_exist_in_registry`.
  - `test_no_compliance_overclaim_phrases`: no `is compliant`, `certified`, or `guarantees compliance`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Write the skill content.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat: Permiscope agent skill and references`.

## Task 16: Distribution, docs, and repository polish

**Files:**
- Plugin manifests (paths in File Structure)
- `action.yml`, `.pre-commit-hooks.yaml`, `pyproject.toml` (finalise)
- `README.md`, `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`
- `docs/{ci.md,privacy.md,research.md}`
- `.github/workflows/ci.yml` (unit tests on 3.9 and 3.13, the examples eval, and dogfooding the Action on `examples/`)

Test: `tests/test_distribution.py`.

**Interfaces:**
- The Action takes these inputs:

| Input | Default |
|---|---|
| `path` | `.` |
| `fail-on` | `high` |
| `min-confidence` | `high` |
| `baseline` | `''` |
| `upload-sarif` | `true` |
| `python-version` | `3.12` |

- The Action steps are:
  1. Run `actions/setup-python@v5`.
  2. Scan with `--format json -o permiscope.json`.
  3. Run `report --format sarif -o permiscope.sarif`.
  4. Run `report --format md >> $GITHUB_STEP_SUMMARY`.
  5. Upload with `github/codeql-action/upload-sarif@v3` when enabled.
  6. Finally, run `report --fail-on … --min-confidence …` as the gate.
- `README.md` covers:
  - the headline from design §17
  - a 30-second quickstart for each assistant: Claude Code plugin marketplace, Cursor "From GitHub Repository", Codex `codex plugin marketplace add`, `npx skills add permitio/permiscope`, and manual copy
  - CLI usage and an example output excerpt
  - what it checks
  - how findings are classified
  - privacy (the design §14 distinctions)
  - CI
  - configuration and suppressions
  - comparison to SAST
  - Permit.io (optional)
  - contributing
- [ ] **Step 1: Failing tests.**
  - `test_manifests_valid_json_and_names_versions_consistent`: every manifest name is `permiscope`, and its version equals `__version__`.
  - `test_action_yml_references_existing_script`.
  - `test_pyproject_version_matches`.
  - `test_readme_commands_exist`: every `permiscope <cmd>` in the README is a registered subcommand.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Write the files.**
- [ ] **Step 4: Run** the full suite on 3.14 and 3.9. Expected: PASS.
- [ ] **Step 5: Commit** `docs: distribution manifests, GitHub Action, README and docs`.

---

## Execution Strategy

- Tasks 1–13 are sequential in one session because they share `signals.py` vocabulary and the data model.
- Run these in parallel with Task 1, using fresh subagents that consume only this plan, `design.md`, and `docs/research.md`:
  - **Task 14 (examples):** realistic code, written without seeing the heuristics, so recall and precision measure reality.
  - **Task 15 (references only):** split across four writers by topic. `SKILL.md`, `authorization.md`, and `report-template.md` stay with the lead because they define the review method.
  - **Task 3 (lexer):** self-contained, with interfaces fixed above.
- Final: a whole-branch review on the most capable model against the Review Focus list, one fix pass, then `superpowers:finishing-a-development-branch`.
