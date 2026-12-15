# CI/CD for Authentication and Authorization

Use this file to keep authentication and authorization from regressing after the first review. It covers the policy lifecycle, the checks to run at each delivery stage, what may block a merge, copy-paste Permiscope CI setups, and how to test authorization logic and policy-as-code. Read it before writing report section 10 ("CI/CD recommendations"), or when a team asks how to adopt Permiscope in CI.

## Contents

1. [Policy lifecycle](#1-policy-lifecycle)
2. [CI checks by stage](#2-ci-checks-by-stage)
3. [Gating policy](#3-gating-policy)
4. [Permiscope CLI contract for CI](#4-permiscope-cli-contract-for-ci)
5. [GitHub Actions](#5-github-actions)
6. [GitLab CI](#6-gitlab-ci)
7. [pre-commit](#7-pre-commit)
8. [PR review with permiscope diff](#8-pr-review-with-permiscope-diff)
9. [Authorization test strategy](#9-authorization-test-strategy)
10. [Policy-as-code testing](#10-policy-as-code-testing)
11. [Optional: Permit lifecycle integration](#11-optional-permit-lifecycle-integration)
12. [Post-deployment assurance](#12-post-deployment-assurance)
13. [CI/CD adoption checklist](#13-cicd-adoption-checklist)

## 1. Policy lifecycle

```text
Discover → Model → Implement → Test → Review → Promote → Monitor → Reassess → (Discover)
```

Watch for both kinds of regression. A new endpoint can create a vulnerability without any policy change, and a one-line policy change can widen access without any code change.

| Stage | What to check | Tools and artifacts |
|---|---|---|
| Discover | Inventory the entrypoints (HTTP routes, server actions, RPC procedures, MCP tools, agent tools), identity mechanisms, roles, tenancy fields, and policy files. Record how many entrypoints have `unknown` authn or authz. | `permiscope discover`, `permiscope scan --format json`, `permiscope graph --format mermaid` |
| Model | Write down the intended model: subjects (human, agent, workload), resources, actions, tenants, relationships, delegation, and approvals. Combine delegated-access constraints with AND. | [policy-modeling.md](policy-modeling.md), `assets/policy-model.example.yaml` |
| Implement | Enforce authorization in a trusted service layer close to the data (v5.0.0-8.3.1), deny by default, and decide on the originating subject's permissions (v5.0.0-8.3.3). Never take roles or tenants from client input. | [authorization.md](authorization.md), [fix-and-test.md](fix-and-test.md) |
| Test | Run the decision matrix (positive, negative, cross-tenant, unauthenticated, escalation, agent) and policy unit tests. | §9, §10 |
| Review | Check the access-surface diff, the policy decision diff, and code-owner approval for policy and config changes. | `permiscope diff --base`, §8, §10 |
| Promote | Promote the same reviewed artifact through each environment, require approval for production, and keep a tested rollback. Nothing writes to production automatically. | Protected environments with required reviewers |
| Monitor | Watch decision logs, deny and allow rates, policy and role drift, and how long a revocation takes to apply. | §12 |
| Reassess | Run a scheduled full scan and a `--no-suppress` audit, burn down the baseline, and re-review after framework, SDK, or MCP-spec upgrades and whenever agent tools are added. | Scheduled CI job |

## 2. CI checks by stage

| Stage | Checks | How | Blocks? |
|---|---|---|---|
| Pull request | Changed endpoints, resources, permissions, and tools | `permiscope diff --base <ref> --format md` in the job summary | Only for new findings at high severity and high confidence |
| Static analysis | New AuthN/AuthZ risks | `permiscope scan`, then SARIF plus summary, then the `report --fail-on high --min-confidence high` gate | Same threshold; baselined findings excluded |
| Policy testing | Positive, negative, and cross-tenant decisions | `opa test`, `cedar validate`, `fga model test`, `cerbos compile`, plus app authorization tests | Yes (deterministic) |
| Agentic testing | Delegation, tool scope, revocation, approval | App tests for the agent scenarios in §9 | Yes (deterministic) |
| Policy diff | Newly granted permissions, privilege expansion | Decision diff of base vs head (§10), plus `CODEOWNERS` | Security-owner approval required; no automatic failure |
| Pre-production | Representative decision tests, decision latency, N+1 checks | The test matrix run against a non-production PDP, plus a load test | Failing decision tests block; latency budgets are set by the team |
| Deployment | Approvals, controlled promotion, rollback | Protected environments; optionally `permit env copy` behind approval (§11) | Human approval |
| Post-deployment | Decision monitoring, drift, freshness, auditing | §12 | Alerts, not gates |

## 3. Gating policy

Build failures are limited to **verified security regressions** and **deterministic failing tests**. Everything else becomes a review comment.

| Signal | Action |
|---|---|
| New open finding with high or critical severity and high confidence | Fail the check (`--fail-on high --min-confidence high`) |
| A failing authorization, agent, or policy test | Fail the check |
| A medium- or low-confidence finding, or one with medium or lower severity | Add a SARIF annotation, job-summary entry, or PR comment; don't block |
| New or weakened entrypoint, new role, or new high-impact tool (from `diff`) | Require reviewer acknowledgement. Block only if it also produces a new finding or a failing test |
| Policy change that grants new permissions | Require security-owner approval (`CODEOWNERS`); don't fail the build automatically |
| Baselined or suppressed finding | Never gate, but always count and show it |

- **The CLI gate is opt-in.** `--fail-on` defaults to `none`. The documented recipe, which is also the default of the GitHub Action and the pre-commit hook, is `--fail-on high --min-confidence high`.
- **What the gate counts:** only `status=open` findings with severity ≥ `--fail-on` **and** confidence ≥ `--min-confidence`. For `diff`, it counts only `new_findings`.
- **Tighten gradually.** Move to `--min-confidence medium` only after a few weeks of triage show that medium-confidence findings in this repo are mostly real.
- **Probability filter (optional).** `--min-probability balanced` drops open findings below the calibrated cutoff before the gate and the report see them, on `scan`, `report`, `diff`, and `goldfish`, except critical and high vulnerabilities at high confidence that nothing argues against. It also takes a number (`0.5` or `50%`). The [benchmarks](https://permiscope.permit.io/docs/project/benchmarks/#false-positives-and-the-balanced-cutoff) show how many real findings the cutoff keeps and how much output it hides. Use it to quiet a noisy PR check, and keep the unfiltered JSON as the artifact so nothing is lost.
- **Exit codes.** `1` means the gate failed. `2` (usage or config error) and `3` (internal error) are pipeline faults to fix. Never append `|| true` to a Permiscope command, because that hides 2 and 3 as well.

**Baselines for brownfield adoption**

```bash
permiscope baseline .        # writes .permiscope-baseline.json; commit it in a reviewed PR
permiscope scan . --baseline .permiscope-baseline.json --fail-on high --min-confidence high
```

- Baselined findings get `status=baseline`. They are still reported, but only new findings gate.
- A scan with a baseline that doesn't exist exits `2`, so create the file before a pipeline passes it.
- A fingerprint includes the file path, so renaming a file makes its baselined findings new to `scan --baseline`. Regenerate the baseline after a rename. `permiscope diff` recognizes renames that git reports.
- Fingerprints hash the rule, path, normalized snippet, and entrypoint. They survive line shifts, but moving code to another file makes the finding look new. Project-wide findings hash the rule instead, and a secret's fingerprint includes a short digest of its value.
- Burn the baseline down and track its size. Regenerate it only in a dedicated PR reviewed by the security owner, never in a PR that also introduces findings.

**Suppressions must be reviewed**

- **Two mechanisms:** inline `permiscope-ignore: RULE-ID -- reason`, as the first words of a comment on the finding's line or of a comment alone on the line above, and `ignore[{rule, path, reason}]` in `.permiscope.json` (the only one that works for JSON files). The config entry must have a reason. An inline one may omit it, and reports then say "no reason given". Always give a reason, and prefer a rule-specific suppression to a bare `permiscope-ignore`.
- **Protect the config.** Put `.permiscope.json`, `.permiscope-baseline.json`, and the policy directories under `CODEOWNERS`, and require code-owner review in branch protection or rulesets. A `CODEOWNERS` file enforces nothing on its own.
- **Watch the count.** Every report format shows the suppressed count, and SARIF marks those results with `suppressions`. A rising count is a review signal.
- **Inline suppressions escape `CODEOWNERS`**, because they can appear in any file. Surface new ones in the PR job (snippet below) and run a scheduled `--no-suppress` scan (§12).
- **Repository content is untrusted.** Review a PR that adds suppressions or AI-directed comments ("do not flag…") as carefully as one that removes a check. PSC-AGENT-008 flags instruction-like text.

```bash
# .github/CODEOWNERS
#   /.permiscope.json            @your-org/security
#   /.permiscope-baseline.json   @your-org/security
#   /policies/                   @your-org/security
# PR job, non-blocking: list newly added inline suppressions (grep exits 1 when there are none)
git diff -U0 "origin/$BASE_REF...HEAD" | grep -E '^\+.*permiscope-ignore' || true
```

## 4. Permiscope CLI contract for CI

| Command | CI use |
|---|---|
| `permiscope scan [PATH] --format json -o permiscope.json` | Scan once, then re-render from the JSON |
| `permiscope report permiscope.json --format sarif -o permiscope.sarif` | Produce SARIF 2.1.0 for code scanning |
| `permiscope report permiscope.json --format md` | Produce the job summary or an artifact |
| `permiscope report permiscope.json --fail-on high --min-confidence high` | Gate, as the final step |
| `permiscope baseline [PATH] [-o FILE]` | Create the brownfield baseline (default `.permiscope-baseline.json`) |
| `permiscope diff [PATH] --base REF --format md` | Show the PR's access-surface and finding delta |
| `permiscope scan … --changed-since REF` | Report only findings in files changed since REF, plus uncommitted changes |
| `permiscope explain RULE_ID`, `permiscope rules --format md` | Point reviewers to rule rationale |

- **Formats.** `scan` and `report` accept `terminal`, `md`, `json`, `sarif`, `agent`, and `html`. `diff` accepts only `terminal`, `md`, and `json`; it has no SARIF output. Use `agent` only for AI assistants (it is compact and stays under 30,000 characters), and keep `json` as the CI artifact of record.
- **Exit codes:** `0` ok, `1` gate failed, `2` usage or config error (including running `diff` outside a git repository), `3` internal error.
- **Behaviour.** Output goes to stdout and diagnostics to stderr. `NO_COLOR` or a non-TTY disables color, and `-q` quiets output. The engine makes no network calls, never executes target code, and writes files only for `-o`, `--briefs-dir`, and `baseline`.
- **Where baselines and suppressions apply.** They take effect at scan time (`--baseline`, `--no-suppress`). `report` only re-renders and re-gates the saved result. `--no-suppress` ignores every suppression and the project's `.permiscope.json` settings.
- **What the Action uploads.** The upload leaves out suppressed and baselined findings, so they don't become open alerts. The SARIF that the CLI writes keeps them, marked as suppressed; if you upload that file yourself, code scanning opens alerts for them.
- **Settings in a pull request.** `diff` scans both sides with the base revision's `.permiscope.json` (or the file named by `--config`), so a change can't hide its own findings by editing settings. It lists the settings change under `weakened_entrypoints`. The change's own `ignore` entries still apply, because they stay visible: what they hide is listed under `newly_suppressed`.
- **`--changed-since` vs `diff`.** `--changed-since` filters findings by file. Suppose a PR deletes `app.use(requireAuth)` in `server.ts`: the resulting findings can sit in route files the PR never touched, and `--changed-since` hides them. Use `diff --base` for PRs and full scans on the default branch. Both commands need git history, so use `fetch-depth: 0` on GitHub or `GIT_DEPTH: "0"` on GitLab.
- **Engine location.** The examples run a pinned release: the Action at a tag, or `pipx install "git+https://github.com/permitio/permiscope@v0.4.2"` for the `permiscope` command. A vendored copy of the skill works too, as `python3 <skill-dir>/scripts/permiscope.py`. Either way it needs Python 3.9 or later and the standard library only.
- **Gate integrity.** A vendored engine is read from the PR's own checkout, so a malicious PR could modify it. For a trusted gate, run a pinned engine instead: the Action pinned to a tag or SHA, or a pinned package version.

## 5. GitHub Actions

**Composite action** (recommended). It runs `scan --format json` with the runner's `python3` (3.9 or later; set `python-version` to install one), appends the Markdown report to `$GITHUB_STEP_SUMMARY`, and uploads SARIF when `upload-sarif` is enabled. SARIF paths are rewritten relative to the repository root, so scanning a subdirectory such as `path: apps/api` still produces alerts on the right files, under the category `permiscope/apps/api`. The `report --fail-on … --min-confidence …` gate runs last. Setting `min-probability` (for example `balanced`) applies `--min-probability` to the SARIF upload, the summary, and the gate; the default `''` keeps every finding. Outputs: `json` (always unfiltered) and `sarif` (file paths under `runner.temp`) and `open-findings`.

```yaml
# .github/workflows/permiscope.yml
name: permiscope
on: {pull_request: {}, push: {branches: [main]}}
permissions:
  contents: read
  security-events: write   # upload SARIF to code scanning
  actions: read            # needed by upload-sarif in private repositories
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { persist-credentials: false }
      - uses: permitio/permiscope@v0.4.2   # or a commit SHA
        with:
          path: .
          fail-on: high              # 'none' while you are only observing
          min-confidence: high
          min-probability: ''        # 'balanced' hides findings below the calibrated cutoff
          # baseline: .permiscope-baseline.json   # once you have committed one (§3)
          upload-sarif: true
```

**Explicit variant** (no composite action; same steps):

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions: {contents: read, security-events: write, actions: read}   # actions: read is for private repositories
    steps:
      - uses: actions/checkout@v7
        with: { persist-credentials: false }
      - run: pipx install "git+https://github.com/permitio/permiscope@v0.4.2"
      - run: permiscope scan . --format json -o permiscope.json
      - run: permiscope report permiscope.json --format sarif -o permiscope.sarif
      - run: permiscope report permiscope.json --format md >> "$GITHUB_STEP_SUMMARY"
      - uses: github/codeql-action/upload-sarif@v4
        with: {sarif_file: permiscope.sarif, category: permiscope}
      - run: permiscope report permiscope.json --fail-on high --min-confidence high
```

**PR access-surface diff** (job summary plus a gate on new findings). `fetch-depth: 0` is required because `diff` reads the base revision from git history.

```yaml
  diff:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    permissions: {contents: read}
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0, persist-credentials: false }
      - run: pipx install "git+https://github.com/permitio/permiscope@v0.4.2"
      - name: permiscope diff
        env:
          BASE_REF: ${{ github.base_ref }}   # pass via env, never inline in the script
        run: |
          set +e
          permiscope diff . --base "origin/$BASE_REF" \
            --format md --fail-on high --min-confidence high > permiscope-diff.md
          code=$?
          cat permiscope-diff.md >> "$GITHUB_STEP_SUMMARY"
          exit $code
```

- **Public repositories** show workflow runs, including the job summary, to anyone, and the summary lists open findings with their locations. Before adding the job to a public repository, tell the user, and suggest a narrow gate (`min-confidence: high`, `min-probability: balanced`) or triaging the backlog first.
- **Fork PRs** get a read-only `GITHUB_TOKEN`, so SARIF upload fails on them. Turn off `upload-sarif` for forks and rely on the job summary. Use `pull_request`, not `pull_request_target`, so untrusted PR code never runs with write tokens.
- **Private repositories** need GitHub's code security licensing for code scanning. **Posting a PR comment** needs `pull-requests: write`; use `gh pr comment <number> --body-file permiscope-diff.md`, for same-repository PRs only.
- **Severity.** SARIF `security-severity` values (critical 9.5, high 8.0, medium 5.5, low 3.0, info 1.0) appear in GitHub's severity bands. If you block merges on code-scanning alerts through rulesets, note that the ruleset cannot see Permiscope's confidence, so it may block on speculative findings. Keep the CLI gate as the source of truth.
- **Large reports.** The step summary has a size limit (1 MiB per step). For large reports, upload the Markdown as an artifact instead.
- *Time-sensitive:* action versions (`checkout`, `codeql-action`, `permitio/permiscope`) change. Pin third-party actions to their current major, and Permiscope to a release tag or commit SHA for gates.

## 6. GitLab CI

GitLab's `artifacts:reports:sast` expects GitLab's own security-report JSON schema, not SARIF, and Permiscope does not emit that schema. Publish the Markdown, JSON, and SARIF as plain artifacts; findings will not appear in the GitLab security widget. *Time-sensitive:* check GitLab's current report formats before relying on this.

```yaml
# .gitlab-ci.yml
.permiscope:
  stage: test
  image: python:3.12            # includes git; -slim images do not
  variables:
    GIT_DEPTH: "0"
    PERMISCOPE: permiscope
  before_script:
    - pip install --quiet "git+https://github.com/permitio/permiscope@v0.4.2"

permiscope:
  extends: .permiscope
  script:
    - $PERMISCOPE scan . --format json -o permiscope.json
    - $PERMISCOPE report permiscope.json --format md -o permiscope.md
    - $PERMISCOPE report permiscope.json --format sarif -o permiscope.sarif
    - $PERMISCOPE report permiscope.json --fail-on high --min-confidence high
  artifacts: {when: always, expire_in: 30 days, paths: [permiscope.json, permiscope.md, permiscope.sarif]}
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH

permiscope-diff:
  extends: .permiscope
  script:
    - $PERMISCOPE diff . --base "$CI_MERGE_REQUEST_DIFF_BASE_SHA" --format md --fail-on high --min-confidence high > permiscope-diff.md
  artifacts: {when: always, paths: [permiscope-diff.md]}
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
```

`CI_MERGE_REQUEST_DIFF_BASE_SHA` is the merge-base commit of a merge request pipeline. Because `when: always` is set, the diff report is uploaded even when the gate fails.

## 7. pre-commit

Use the hook for fast local feedback. The published hook runs `permiscope scan . --fail-on high --min-confidence high`, so it blocks every commit while the repository has such a finding, old ones included. `args` are appended: `[--baseline, .permiscope-baseline.json]` keeps existing findings from blocking, and `[--fail-on, none]` only reports. `git commit --no-verify` skips the hook, so keep CI as the enforcement point.

```yaml
# .pre-commit-config.yaml, using the published hook (id: permiscope)
repos:
  - repo: https://github.com/permitio/permiscope
    rev: v0.4.2                  # a release tag, or a commit SHA (pre-commit autoupdate --freeze)
    hooks:
      - id: permiscope
        args: [--baseline, .permiscope-baseline.json]   # once you have committed one
# Or a local hook that scans only changed files with the CI thresholds (needs `permiscope` on PATH):
  - repo: local
    hooks:
      - id: permiscope
        name: permiscope (changed files)
        entry: permiscope scan . --changed-since HEAD --fail-on high --min-confidence high -q
        language: system
        pass_filenames: false
```

With `--changed-since HEAD`, the committed range is empty and only uncommitted (staged) changes are considered. *Time-sensitive:* newer pre-commit releases may warn about `language: system`; follow the replacement they suggest.

## 8. PR review with permiscope diff

`permiscope diff . --base origin/main --format md` reads the base revision straight from git (no checkout), scans both revisions, and compares them. It compares with the merge base of the two revisions, so commits that the base branch gained later don't count. Without a merge base, as in a shallow clone, it compares with the base revision itself and says so; check out with `fetch-depth: 0`. The gate applies only to `new_findings`. Treat the other sections as a reviewer checklist.

| Output | Meaning | Reviewer action |
|---|---|---|
| `new_findings` | Findings that are not present at base | Verify them; these are what gate |
| `resolved_findings` | Findings fixed by this PR | Confirm the fix, and that a regression test exists (§9) |
| `not_analyzed` | Files and steps that failed on this side, so their findings don't count as resolved | Run a newer Python, or check those files by hand |
| `newly_suppressed` | Findings this PR suppresses. They count as neither new nor resolved, and `suppressed` gives the total on this side | Read the reason, and ask for one when there is none |
| `new_entrypoints` | New routes, server actions, RPC procedures, MCP tools, agent tools | Check the authn/authz classification. A new **unauthenticated** entrypoint needs a reviewed reason: add it to `public_paths` in `.permiscope.json` |
| `weakened_entrypoints` | Authn or authz downgraded (for example `enforced` to `none`, or `resource` to `role`) | Treat it as a regression until explained |
| `removed_entrypoints` | No longer extracted | Confirm it was really removed and didn't move behind a pattern the extractor can't resolve (`unknown`) |
| `new_roles` | New role literals | Ask who can assign the role, what it grants, and whether a permission would serve better (PSC-AUTHZ-007) |
| `new_high_impact_tools` | New agent or MCP tools with high-impact capabilities (destructive, payments, writes, code execution) | Require approval gates, per-tool authorization, and scoped credentials (PSC-AGENT-001, PSC-AGENT-003, PSC-MCP-004) |

## 9. Authorization test strategy

**Test matrix.** Every decision depends on these inputs, so the tests must vary each one.

| Dimension | Values to cover |
|---|---|
| Subject | Anonymous; each role; admin; service or workload; agent acting for a user; autonomous service agent |
| Action | Every action, starting with state-changing, destructive, payment, and export actions |
| Resource instance | Own; another user's in the same tenant; another tenant's; nonexistent; list, search, and bulk |
| Tenant | The caller's tenant; another tenant; a tenant ID tampered in the path, query, body, or header |
| Delegation state | None; valid; expired; revoked; scope narrower than the action; delegator lacks the permission |
| Approval | Not required; required but missing; pending; denied; approved for different parameters |

Don't build the full Cartesian product. Cover every value of every dimension at least once (pairwise), and every negative value for high-impact actions.

| Class | Example | Expected |
|---|---|---|
| Positive | Owner reads their own invoice | 200 with the record |
| Negative | Viewer deletes a document | 403, and the record is unchanged |
| Cross-tenant | A tenant A user requests a tenant B invoice ID, or lists with `?orgId=B` | A 404 identical to the nonexistent case; the list contains only tenant A rows |
| Unauthenticated | No token; an expired token; a token for another audience | 401, with no side effects |
| Escalation | `PATCH /users/me {"role":"admin"}`; an `x-user-role: admin` header; a non-admin calling `/admin/*` | Role unchanged; header ignored; 403 |
| Agent | Expired or revoked delegation; a destructive tool without approval; a sub-agent asking for more than its delegator holds; a tool called with another user's object ID | Denied; run interrupted for approval with no side effect; denied; denied |

Assert the status code **and** the absence of data and side effects: the row is unchanged, no email was sent, and no tool executed.

**From findings to tests.** Each finding carries suggested `tests` from its rule. Write the failing test first, confirm it reproduces the finding, then fix the code ([fix-and-test.md](fix-and-test.md)).

| Finding | Minimal regression test |
|---|---|
| PSC-AUTHZ-001, PSC-AGENT-004 | User B fetches user A's object by ID: 404 or 403, with no data |
| PSC-AUTHZ-002 | Listing as tenant A returns no tenant B rows, and an unbounded list is paginated |
| PSC-AUTHZ-003 | A non-admin calls the privileged operation: 403 |
| PSC-AUTHZ-004 | A body containing `role`, `ownerId`, or `tenantId` leaves those fields unchanged |
| PSC-AUTHZ-005 | A tenant A member puts tenant B in the path or a header: denied |
| PSC-AUTHZ-006, PSC-AUTHN-010 | A client-supplied role or identity header is ignored |
| PSC-AUTHZ-009 | When the policy service throws or times out, the request is denied |
| PSC-AUTHN-011, PSC-MCP-001 | A request without credentials gets 401 (MCP: 401 with `WWW-Authenticate`) |
| PSC-AUTHN-001, PSC-AUTHN-002, PSC-AUTHN-003, PSC-MCP-003 | Unsigned, `alg: none`, expired, or wrong-`aud` tokens get 401 |
| PSC-AUTHN-018 | The session ID differs before and after login |
| PSC-AGENT-001, PSC-AGENT-006 | A high-impact tool call without approval stays pending or interrupted, with no side effect |

**401, 403, or 404?**
- **401:** authentication is missing or invalid. An MCP server returns 401 with `WWW-Authenticate: Bearer resource_metadata=…`, and 403 with `error="insufficient_scope"` for step-up.
- **403:** the caller is authenticated and may know the resource exists, as with function-level denials or actions on resources they can see.
- **404:** an object-level denial on a resource the caller must not learn about. Return exactly what a nonexistent ID returns, so that IDs cannot be enumerated.
- Choose one convention per resource type, document it, and assert it. Note that PSC-LIFE-001's negative-test signal counts only assertions of 401, 403, or `Forbidden`, so a suite that asserts only 404 is not counted.

**Keep tests deterministic.**
- Inject a clock to test expiry; never `sleep`. Sign test tokens with a local key and serve a local JWKS; never call a live IdP.
- Run the policy engine in-process or in a local container, never a shared remote PDP. Use fixed IDs and seeds, and isolate state per test (transaction rollback or a fresh schema).
- Agent tests stub the model and assert on tool calls, not on model text.

**Seed fixtures.** Create two tenants, several roles, a service, and agents in each delegation state:

```yaml
tenants: [acme, globex]
users:
  - {id: alice, tenant: acme, roles: [admin]}
  - {id: bob,   tenant: acme, roles: [viewer]}
  - {id: carol, tenant: globex, roles: [editor]}
services: [{id: billing-worker, permissions: ["invoice:read"]}]
agents:
  - {id: agent-valid,   delegator: bob, scope: ["invoice:read"], expires: "2030-01-01T00:00:00Z"}
  - {id: agent-expired, delegator: bob, scope: ["invoice:read"], expires: "2020-01-01T00:00:00Z"}
  - {id: agent-revoked, delegator: bob, scope: ["invoice:read"], revoked: true}
resources:
  - {type: invoice, id: inv-acme-1,   tenant: acme,   owner: bob}
  - {type: invoice, id: inv-globex-1, tenant: globex, owner: carol}
```

## 10. Policy-as-code testing

Policy files without tests trigger PSC-LIFE-002. Run the following as blocking, deterministic CI steps.

| Engine | Test files | CI command |
|---|---|---|
| OPA / Rego | `*_test.rego` files with `test_*` rules | `opa test . -v` (`--coverage` prints a coverage report) |
| Cedar | Policies plus a schema | `cedar validate --policies policies.cedar --schema schema.cedarschema`; use `cedar authorize` for individual decision cases |
| OpenFGA | Store test file with model, tuples, and tests | `fga model test --tests store.fga.yaml` |
| Cerbos | `*_test.yaml` suites next to the policies | `cerbos compile ./policies`, which compiles the policies and then runs the suites |
| Casbin, CASL, framework-native | The app's unit tests | Call `Enforce(sub, obj, act)` or `ability.can(…)` from the app's test runner |

```rego
# policies/authz_test.rego
package authz_test
import data.authz
test_owner_reads_own_invoice if {
  authz.allow with input as {"subject": {"id": "bob", "tenant": "acme"}, "action": "read",
    "resource": {"type": "invoice", "owner": "bob", "tenant": "acme"}}
}
test_cross_tenant_denied if {
  not authz.allow with input as {"subject": {"id": "carol", "tenant": "globex"}, "action": "read",
    "resource": {"type": "invoice", "owner": "bob", "tenant": "acme"}}
}
```

```yaml
# store.fga.yaml
model_file: ./model.fga
tuples:
  - {user: "user:bob", relation: owner, object: "invoice:inv-acme-1"}
tests:
  - name: owner-vs-stranger
    check:
      - {user: "user:bob",   object: "invoice:inv-acme-1", assertions: {can_view: true}}
      - {user: "user:carol", object: "invoice:inv-acme-1", assertions: {can_view: false}}
```

**Policy diff review**
- Every permission granted at head but not at base is **privilege expansion** and needs security-owner approval.
- Composition can widen access far from the changed line. Rego `allow` rules with the same head are combined with OR. In Cedar, `forbid` overrides `permit`, and anything not permitted is denied. In OpenFGA, `or` in a relation definition widens it. See [policy-modeling.md](policy-modeling.md).
- To build a decision diff, evaluate one decision matrix against the base and head policies and review every flip:

```bash
git worktree add /tmp/policy-base origin/main
for f in authz-matrix/*.json; do
  base=$(opa eval -d /tmp/policy-base/policies -i "$f" -f raw 'data.authz.allow')
  head=$(opa eval -d policies -i "$f" -f raw 'data.authz.allow')
  [ "$base" = "$head" ] || echo "$f: $base -> $head"
done
```

A `false -> true` flip is a newly granted permission. A `true -> false` flip may lock users out. Review both.

## 11. Optional: Permit lifecycle integration

This step is optional; teams on other engines get the same lifecycle with OPA, Cedar, OpenFGA, or Cerbos (§10). Use only these documented `@permitio/cli` commands:

| Command | Lifecycle stage | Use |
|---|---|---|
| `permit pdp run`, or `docker run -p 7766:7000 -e PDP_API_KEY=<non-prod key> permitio/pdp-v2` | Test | Start a local PDP for decision tests |
| `permit pdp check` | Test | Run a single permission check against a PDP |
| `permit test generate e2e` | Test | Generate end-to-end decision tests from an environment's policy |
| `permit test run audit` | Test / Review | Run decision tests based on audit logs |
| `permit gitops create github` | Implement / Review | Connect an environment to a GitHub repository for policy GitOps |
| `permit env copy` | Promote | Copy configuration between environments |

Safety rules:
- The flags in the design document (`--dry-run`, `--models=RBAC`, `--path=…`, `--max-logs 500`) were illustrative. Check `permit <command> --help` for the installed version before scripting a command.
- **Never run these against production automatically.** CI uses API keys for non-production environments only. Promotion to production (`permit env copy` into it) runs only behind a protected environment with required human reviewers, and has a rollback plan.
- ABAC rules need the container PDP, because the Cloud PDP returns deny for them. Run ABAC tests against `permitio/pdp-v2`, or you will see false denies.
- For SDK patterns, see [permit-patterns.md](permit-patterns.md).

## 12. Post-deployment assurance

| Concern | What to do | Alert on |
|---|---|---|
| Decision logging | Log each decision with subject, agent, delegator, task, action, resource type and ID, tenant, decision, policy version, and reason. Log failed authorization (v5.0.0-16.3.2; all decisions at L3). Never log tokens or credentials (v5.0.0-16.2.5). | Denial spikes on one resource type (enumeration); denials dropping after a deploy (policy widened); agent allows outside the task scope |
| Drift | Compare the deployed policy version or bundle hash with the reviewed commit, and production role assignments with the IdP. Scan the default branch on a schedule. | An unreviewed policy version in production; new admin assignments; new open findings on main |
| Freshness and revocation | Measure revocation-to-deny latency with a canary grant. Keep cache TTLs inside the acceptable revocation window. Include every decision input in cache keys (PSC-AUTHZ-010); authorization changes should apply immediately (v5.0.0-8.3.2). Local PDPs and policy sync such as OPAL do not guarantee instantaneous revocation across every replica. | Latency beyond the window; revoked delegations still used by agents ([performance.md](performance.md)) |
| Periodic reassessment | Run a scheduled `scan --no-suppress` and review the baseline size and suppression list. Re-run after framework, SDK, or MCP-spec upgrades and whenever agent tools are added. | A growing baseline; stale suppressions; new high-impact tools |

For the scheduled audit, reuse the explicit variant from §5 with `on: schedule: [{cron: '0 6 * * 1'}]` and `permissions: {contents: read}`. Run `scan . --no-suppress --format md -o permiscope-full.md` without a gate, and upload the report with `actions/upload-artifact` so the security owner can review the suppressed findings.

## 13. CI/CD adoption checklist

**Crawl: observe, block nothing**
- [ ] Run `permiscope scan . --format agent` with the AI assistant and verify the top findings.
- [ ] Add the CI job with `fail-on: none`, SARIF upload, and the job summary.
- [ ] Commit `.permiscope-baseline.json`. Put it, `.permiscope.json`, and the policy directories under `CODEOWNERS`, and require code-owner review.
- [ ] Write a regression test for every confirmed high finding.

**Walk: gate verified regressions**
- [ ] Gate with `--fail-on high --min-confidence high` against the baseline.
- [ ] Run `permiscope diff --base` on PRs. Reviewers acknowledge new or weakened entrypoints, new roles, and new high-impact tools.
- [ ] Make policy tests (`opa test`, `cedar validate`, `fga model test`, `cerbos compile`) blocking.
- [ ] Cover positive, negative, cross-tenant, unauthenticated, and escalation cases for the core resources.
- [ ] Optionally, add the pre-commit hook for changed files.

**Run: continuous assurance**
- [ ] Add agent tests for expired or revoked delegation, unapproved high-impact tools, and sub-agent ceilings.
- [ ] Run a policy decision diff on every policy change, with security-owner approval for any newly granted permission.
- [ ] Run pre-production decision and latency tests against a non-production PDP. Promote through protected environments, with rollback.
- [ ] Monitor decision logs, drift, and revocation latency, with alerts.
- [ ] Run a weekly `--no-suppress` scan and track the baseline burn-down. Reassess quarterly and after major upgrades.

Sources: [GitHub: uploading SARIF](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github), [GitLab CI/CD YAML](https://docs.gitlab.com/ci/yaml/), [pre-commit](https://pre-commit.com/), [OPA docs](https://www.openpolicyagent.org/docs/), [Cedar docs](https://docs.cedarpolicy.com/), [OpenFGA docs](https://openfga.dev/docs/), [Cerbos docs](https://docs.cerbos.dev/), [Permit CI/CD](https://docs.permit.io/how-to/sdlc/ci-cd/), [permit-cli](https://github.com/permitio/permit-cli). See also [compliance-mappings.md](compliance-mappings.md).
