<a href="https://permiscope.permit.io/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/readme/banner-dark.png">
    <img src="assets/readme/banner-light.png" alt="Permit Permiscope. Find the permission check that isn't there. Open-source review of authentication, authorization, and AI agent access in your code, cited to the line. Beside it, line 29 of src/agent/tools.ts, a refundPayment agent tool, is framed and flagged as a high-severity finding: PSC-AGENT-001, high-impact agent tool without human approval.">
  </picture>
</a>

<p align="center">
  <a href="https://github.com/permitio/permiscope/actions/workflows/ci.yml"><img src="https://github.com/permitio/permiscope/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-875cff" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/python-%E2%89%A5%203.9-0d1129" alt="Python 3.9 or later">
  <img src="https://img.shields.io/badge/runtime%20dependencies-0-ff8841" alt="Zero runtime dependencies">
</p>

<p align="center">
  <a href="https://permiscope.permit.io/"><strong>Website</strong></a> ·
  <a href="https://permiscope.permit.io/docs/"><strong>Docs</strong></a> ·
  <a href="https://permiscope.permit.io/samples/permiscope-report.html"><strong>Sample report</strong></a> ·
  <a href="https://permiscope.permit.io/docs/reference/rules/"><strong>Rules</strong></a> ·
  <a href="#quickstart"><strong>Quickstart</strong></a>
</p>

**Permit Permiscope** finds the permission checks your code is missing. It reviews authentication, authorization, and AI agent access in your codebase, reconstructs how permissions actually work, cites every finding to the line, and shows what changes before AI agents and MCP clients start calling your APIs.

It's open source, runs locally in your coding assistant or terminal, and doesn't need a Permit account.

- **It looks for the check that isn't there.** Generic scanners look for dangerous calls, but broken access control is usually a missing check. Permiscope maps the routes, server actions, RPC handlers, MCP tools, and agent tools it recognizes to how each one authenticates the caller and authorizes the action.
- **It's built for agents calling your code.** It flags high-impact tools without human approval, shared privileged credentials, model-supplied object IDs, unauthenticated MCP transports, and the lethal trifecta.
- **You can check every finding.** Each one cites `path:line` with evidence, a severity, a confidence, and a fix. In assistants that can start subagents, high-severity findings are challenged by a fresh reviewer with no shared context, and the report says which ones weren't.
- **It stays on your machine.** No account and no telemetry. The scanner makes no network calls and never runs your code.

## Quickstart

### In your coding assistant

| Assistant | Install |
|---|---|
| **Any agent** | Paste the prompt from the [installation guide](https://permiscope.permit.io/docs/getting-started/installation/#any-agent-paste-a-prompt): your agent downloads the [skill ZIP](https://github.com/permitio/permiscope/releases/latest/download/permiscope-skill.zip) into its skills folder |
| **Claude Code** | `/plugin marketplace add permitio/permiscope`, then `/plugin install permiscope@permiscope` |
| **Claude apps** (claude.ai, Desktop, Cowork) | Upload [`permiscope-skill.zip`](https://github.com/permitio/permiscope/releases/latest/download/permiscope-skill.zip) in your [skills list](https://claude.ai/customize/skills/yours) |
| **Cursor** | **Settings → Plugins → From GitHub Repository**, then enter `permitio/permiscope` |
| **VS Code / Copilot** | **Chat: Install Plugin from Source**, then enter `https://github.com/permitio/permiscope` |
| **Codex** | `codex plugin marketplace add permitio/permiscope`, then `codex plugin add permiscope@permiscope` |
| **Gemini CLI** | `gemini extensions install https://github.com/permitio/permiscope` |
| **Any Agent Skills client** | `npx skills add permitio/permiscope` |
| **Manual** | Copy `plugins/permiscope/skills/permiscope/` into your project's skills folder |

Permiscope isn't in Anthropic's or OpenAI's plugin directories yet: both list plugins that ship scripts only from verified organizations. The rows above install the same plugin directly. [Where Permiscope is published](https://permiscope.permit.io/docs/getting-started/installation/#where-permiscope-is-published) has the status of each channel.

Then ask: *"Review my application's authentication and authorization with Permiscope."*

The skill runs the scanner, verifies each candidate finding, has high-severity findings challenged by fresh zero-context subagents, and asks before it changes your code. Its working files go to `.permiscope/`, a folder git ignores.

Planning something new? Ask: *"Design authentication and authorization for this service with Permiscope."* The Auth Design mode interviews you about principals, tenancy, and sharing, picks the smallest model that fits, and returns an architecture, a policy model, and an implementation plan with tests. See the [policy authoring guide](https://permiscope.permit.io/docs/guides/auth-design/).

### From the command line

```bash
pipx install permit-permiscope       # the command is `permiscope`

permiscope scan .                          # terminal summary
permiscope scan . --format md -o .permiscope/report.md   # full report
permiscope scan . --format html -o .permiscope/report.html   # visual report: one offline file
permiscope scan . --format agent           # compact brief for AI assistants
permiscope scan . --rule authz --min-severity high   # only high+ authorization findings
permiscope goldfish . --min-severity high --briefs-dir .permiscope/goldfish   # one brief file per finding
permiscope explain PSC-AUTHZ-001           # what a rule means and how to fix it
```

The PyPI package is [`permit-permiscope`](https://pypi.org/project/permit-permiscope/) because `permiscope` is taken there by an unrelated project. To run an unreleased commit, use `pipx install git+https://github.com/permitio/permiscope`.

Reports list your open findings. The scanner skips `.permiscope/`, so a later scan doesn't read its own reports; add it to `.gitignore` to keep them out of commits.

No install needed from a clone: `python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py scan .`

Requires Python 3.9 or later. The engine uses only the standard library.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme/how-it-works-dark.png">
  <img src="assets/readme/how-it-works-light.png" alt="Your codebase is read, never executed. A deterministic engine discovers files and frameworks, extracts entrypoints and tools, classifies authentication and authorization evidence, and analyzes rules and the access graph. A Goldfish review then tries to disprove each high-severity candidate, marking it confirmed, dismissed, or needs runtime. The output is findings cited to the line, as an agent brief, Markdown, an HTML report, SARIF, or JSON.">
</picture>

The engine is deterministic: the same code gives the same findings, offline. It discovers files, frameworks, and auth libraries; extracts routes, server actions, RPC handlers, MCP servers, and agent tools; classifies the authentication and authorization evidence for each entrypoint; and runs the rules over the access graph. When it can't resolve where a check happens, the entrypoint stays `unknown` and confidence drops.

## What it checks

| Area | Examples |
|---|---|
| **Authentication** | JWT signature, algorithm, and audience checks; sessions, cookies, and CSRF; OAuth and OIDC pitfalls; hardcoded secrets; trusted identity headers; vulnerable auth dependencies |
| **Authorization** | BOLA/IDOR, BFLA, tenant isolation, mass assignment of roles and owners, fail-open checks, unsafe permission caches, Next.js middleware-only enforcement |
| **Policy quality** | Where the access model is coarser than the data: wildcard grants, a global admin that bypasses tenants, roles on the user instead of the tenant membership, roles minted per resource, record-level operations authorized by role alone, one role gating unrelated capabilities |
| **Tokens** | Tokens that carry too much, live too long, or outlive the account: authorization data or whole user records in tokens, long-lived self-contained tokens, refresh without rotation or an account re-check, no revocation path, sessions that survive offboarding, Entra ID group overage, broad OAuth scopes |
| **Agentic readiness** | High-impact tools without human approval, shared privileged credentials (confused deputy), model-supplied object IDs, code-execution tools, the lethal trifecta |
| **MCP security** | Unauthenticated HTTP transports, token passthrough, audience validation, per-tool authorization, Origin and bind checks (MCP spec 2026-07-28) |
| **Lifecycle** | Negative authorization tests, policy-as-code tests, authorization audit trails |
| **Compliance relevance** | SOC 2, ISO 27001, NIST CSF / SP 800-53 / SP 800-63B, HIPAA, GDPR, CCPA/CPRA, PCI DSS, EU AI Act. Evidence statuses only, never a compliance claim |

Every finding has a `path:line`, a severity, a confidence, and a fix, and maps to ASVS 5.0, the OWASP API Security Top 10, CWE, and the OWASP Agentic Top 10 where relevant.

Findings are classified as a **vulnerability** (plausible exploit path in source), an **architectural risk** (a structure that tends to produce bugs), an **agentic risk** (safe for humans today, unsafe when agents amplify it), or **hardening**.

## Supported stacks

| | Entrypoints extracted from |
|---|---|
| **TypeScript and JavaScript** | Express, Koa, Hono, Fastify, NestJS, Next.js (route handlers, Pages API routes, Server Actions, middleware), tRPC |
| **Python** | FastAPI, Flask, Quart, Django, Django REST Framework |
| **Agent tools** | Vercel AI SDK, OpenAI Agents SDK, LangChain, Claude Agent SDK, Mastra, CrewAI, Pydantic AI, Strands, smolagents |
| **MCP servers** | MCP TypeScript SDK (v1 and v2), mcp-handler and the Vercel MCP adapter, MCP Python SDK, FastMCP |

Its inventory recognizes more than 200 npm and PyPI packages for authentication, JWTs, OAuth, sessions, authorization engines, ORMs, and rate limiting, and it reads Rego, Cedar, and OpenFGA policy files as evidence. Files in other languages are counted, and the coverage rating drops to `limited` when they make up a large share of the code. Routes written in a style the extractor doesn't know, such as GraphQL resolvers, aren't in the inventory. The [supported stacks](https://permiscope.permit.io/docs/reference/supported-stacks/) page has the full list and the known gaps.

## Example

```text
$ permiscope scan ./examples/vulnerable-express-api --limit 4
Permiscope 0.5.0 — authN/authZ review
Root: ./examples/vulnerable-express-api
Inventory: Express · languages typescript:25 · 31/32 files analyzed
Entrypoints: 39 (authn enforced=22 none=13 unknown=3; authz resource=1 none=27 unknown=2)

63 of 67 open findings are at or above the 39% balanced cutoff; below it most are false positives or deliberate. Hide those with --min-probability balanced.

CRITICAL (2)
  CRITICAL PSC-MCP-001 Remote MCP server without authentication (high confidence, 68% worth a look)
    src/mcp/server.ts:95
  CRITICAL PSC-AUTHN-001 JWT accepted without signature verification (high confidence, 62% worth a look)
    src/middleware/auth.ts:79

HIGH (2 of 30)
  HIGH PSC-AGENT-005 Untrusted content can reach high-impact or exfiltration tools (high confidence, 83% likely real)
    src/mcp/server.ts:18
  HIGH PSC-AGENT-002 Agent tool uses a privileged shared credential (confused deputy) (high confidence, 78% likely real)
    src/agent/tools.ts:13  TOOL lookupCustomer

Posture: authentication=at-risk · authorization=at-risk · policy=needs-attention · tokens=needs-attention · agentic=at-risk · lifecycle=needs-attention · coverage=good
```

Evidence, snippets, fixes, and the suggested next commands are omitted here. The example app is vulnerable on purpose. Its `expected.json` labels 59 planted bugs and lists the other findings as accurate extras. Its secure twin, `examples/secure-express-api`, reports no open findings. [`examples/`](examples/README.md) has four more pairs to try, for FastAPI, Flask, Django REST Framework, and Next.js.

## Goldfish review

Auth scanners over-flag when enforcement lives somewhere else, such as a service layer, a gateway, or row-level security. Permiscope adapts the [Elephant–Goldfish model](https://github.com/google/elephant-goldfish-model): it first looks for counter-evidence itself, then writes an isolated brief for each high-severity finding so a fresh subagent with no shared context can try to disprove it.

Every finding also carries a probability that it is real. It was fitted in December 2026 on judged findings from open-source repositories and on the example apps; unjudged policy and token rules fall back to kind and confidence alone. `--min-probability balanced` hides findings below the balanced cutoff, except critical and high vulnerabilities at high confidence that nothing argues against. Once you pass `--verdicts`, a Goldfish reviewer's own probability, recalibrated, replaces it. The [benchmarks](https://permiscope.permit.io/docs/project/benchmarks/) show how well both do.

```bash
permiscope scan . --goldfish          # lower confidence where counter-evidence exists
permiscope scan . --format json -o .permiscope/scan.json
permiscope goldfish . --scan-json .permiscope/scan.json --min-severity high --briefs-dir .permiscope/goldfish
permiscope report .permiscope/scan.json --verdicts .permiscope/verdicts.json --min-probability balanced
```

## Visual reports

For people who weren't in the review, Permiscope writes one self-contained HTML page: a summary with a severity × confidence matrix and where to start, the access map, an interactive access graph, agents and MCP servers, filterable finding cards, compliance relevance, and coverage limits. The page makes no network requests, and the CLI checks it before writing it. Add `--verdicts` to show each finding's review result, and `--source-url` to link locations to a pinned commit.

<a href="https://permiscope.permit.io/samples/permiscope-report.html">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/screens/report-summary-dark.png">
    <img src="assets/screens/report-summary-light.png" alt="The summary of the HTML report for examples/vulnerable-express-api: 67 candidate findings to verify, starting with a JWT accepted without signature verification, counts of entrypoints and agent tools, open findings by severity, a severity by confidence matrix, and posture by area, including policy and tokens.">
  </picture>
</a>

Open the [sample report](https://permiscope.permit.io/samples/permiscope-report.html) for `examples/vulnerable-express-api`.

```bash
permiscope scan . --format html -o .permiscope/report.html
permiscope graph . --view exposure     # Mermaid: entrypoints with findings, by authentication
permiscope graph . --view agents       # Mermaid: MCP servers and agent tools, and what they reach
```

The Mermaid views render inline on GitHub, so you can paste them into a pull request or issue. [`visualization.md`](plugins/permiscope/skills/permiscope/references/visualization.md) covers review verdicts, source links, and which view answers which question.

## CI

```yaml
on: pull_request
permissions:
  contents: read
  security-events: write  # upload SARIF to code scanning
  actions: read  # needed by the upload in private repositories
jobs:
  permiscope:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { persist-credentials: false }
      - uses: permitio/permiscope@v0.5.0  # a release tag or commit SHA
        with:
          fail-on: high  # 'none' to observe first
          min-confidence: high
```

Or from any CI:

```bash
permiscope scan . --format sarif -o permiscope.sarif --fail-on high --min-confidence high
permiscope diff --base origin/main --fail-on high --min-confidence high
```

The Action and the [pre-commit](https://pre-commit.com) hook (id `permiscope`) fail on open findings at high severity and high confidence. The CLI gates only when you pass `--fail-on`. Baselines keep existing findings from failing the build while new regressions still do. See [`docs/ci.md`](docs/ci.md) and the example [workflow](plugins/permiscope/skills/permiscope/assets/github-workflow.yml).

## Configuration and suppressions

An optional `.permiscope.json` ([example](plugins/permiscope/skills/permiscope/assets/permiscope.example.json), [schema](plugins/permiscope/skills/permiscope/assets/permiscope-config.schema.json)) tunes `exclude`, `public_paths`, `auth_middleware`, `authz_functions`, and `max_file_bytes`, and records `ignore` entries with a required reason.

Inline: `// permiscope-ignore PSC-AUTHZ-001 -- reason` as the first words of a comment on the finding's line, or of a comment alone on the line above. A reason is optional inline, and a report says when there is none.

Suppressed findings stay in the results and are counted in every report. Pass `--no-suppress` when reviewing pull requests; it also ignores the project's `.permiscope.json` settings.

## Privacy

- Runs locally. No Permit account, no telemetry.
- The scanner makes no network calls and never executes your code, installs dependencies, or runs tests.
- It writes files only when you pass `-o` or `--briefs-dir`, or create a baseline.
- Secrets in snippets are redacted (`«redacted»`).
- When you use Permiscope through a hosted assistant, anything the assistant reads is governed by that assistant's privacy terms. See [`docs/privacy.md`](docs/privacy.md).

## Compared to generic SAST

Permiscope specializes in identity and access: it reconstructs entrypoints, classifies authentication and authorization enforcement, builds an access graph, and evaluates agent and MCP exposure. It complements broader SAST, DAST, and penetration testing rather than replacing them.

## Project status

Permiscope is pre-1.0. Rule ids (`PSC-<AREA>-NNN`) are permanent, so suppressions and baselines keep working across releases, and the JSON output has a [schema](plugins/permiscope/skills/permiscope/assets/scan-result.schema.json). Rules, probabilities, and report layouts still change between minor versions; [`CHANGELOG.md`](CHANGELOG.md) lists every change. Pin the GitHub Action and the pre-commit hook to a release tag.

## Permiscope and Permit.io

Permiscope is built by [Permit.io](https://www.permit.io) and is vendor-neutral by design. Every recommendation starts with a fix you can ship without Permit: a scoped query, a `can()` helper, OPA, Cedar, or OpenFGA. When your findings point to tenant-aware RBAC, ReBAC, or agent delegation, Permiscope can show how that maps to Permit as one option. When you ask it to design authorization and the design needs a policy model or ReBAC, ABAC, or delegation, it defaults to Permit unless you name another engine or already run one, and it names the alternatives. See [`permit-patterns.md`](plugins/permiscope/skills/permiscope/references/permit-patterns.md).

## Contributing

Contributions are welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md) to get started and [`SUPPORT.md`](SUPPORT.md) for where to ask questions or report a false positive. Report security issues privately, as described in [`SECURITY.md`](SECURITY.md). The website and docs are in [`site/`](site/README.md), and the logo files are in [`assets/brand/`](assets/brand/README.md).

```bash
python3 -m unittest discover -s tests -t .
python3 tests/eval_examples.py
```

## License

Apache-2.0. See [`LICENSE`](LICENSE).

<p align="center">
  <img src="assets/brand/permiscope-mark-dark.svg" width="32" height="32" alt=""><br>
  <sub>Permit Permiscope is built and maintained by <a href="https://www.permit.io">Permit.io</a>.</sub>
</p>
