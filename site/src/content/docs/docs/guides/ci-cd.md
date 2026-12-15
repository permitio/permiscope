---
title: CI/CD and GitHub Action
description: Gate pull requests on new high-confidence authorization findings with the Permiscope GitHub Action, SARIF, baselines, access-surface diffs, GitLab CI, and pre-commit.
---

Use CI to keep authentication and authorization from regressing after the first review. Permiscope is built for it: no network calls, no dependencies beyond Python 3.9+, stable exit codes, and SARIF for code scanning.

## Gating policy

Fail builds only for **verified regressions** and **failing deterministic tests**. Everything else becomes an annotation or review comment.

| Signal | Action |
|---|---|
| New open finding with high or critical severity **and** high confidence | Fail the check (`--fail-on high --min-confidence high`). |
| Failing authorization, agent, or policy test | Fail the check. |
| Medium- or low-confidence findings, or lower severities | Annotate through SARIF or the job summary. Don't block. |
| New or weakened entrypoint, new role, or new high-impact tool | Ask a reviewer to acknowledge it. |
| Baselined or suppressed finding | Never gate, but always count and show it. |

The CLI's `--fail-on` defaults to `none`, so gating is opt-in there. The GitHub Action and the pre-commit hook default to `high` with `high` confidence. Move to `--min-confidence medium` only after a few weeks of triage show that medium-confidence findings in your codebase are mostly real.

If the check is still noisy, add `--min-probability balanced`. It drops open findings below the calibrated [balanced cutoff](/docs/concepts/findings/#probability) before the gate and the report see them, except critical and high vulnerabilities at high confidence that nothing argues against. On judged real-world findings the cutoff alone kept about seven in ten real findings while hiding about four-fifths of the output, and it kept nearly all of the planted bugs in the example apps ([benchmarks](/docs/project/benchmarks/#false-positives-and-the-balanced-cutoff)). Keep the unfiltered JSON as your artifact so nothing is lost.

## GitHub Action

```yaml
# .github/workflows/permiscope.yml
name: permiscope
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write # upload SARIF to code scanning
  actions: read # needed by upload-sarif in private repositories
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { persist-credentials: false }
      - uses: permitio/permiscope@v0.4.2 # a release tag, or a commit SHA for a trusted gate
        with:
          fail-on: high # use 'none' while you're only observing
          min-confidence: high
          min-probability: '' # 'balanced' hides findings below the calibrated cutoff
          # baseline: .permiscope-baseline.json # once you have committed one, see Baselines
          upload-sarif: true
```

The action scans to JSON with the runner's Python, writes a Markdown report to the job summary, uploads SARIF, and runs the gate last. SARIF paths are relative to the repository root even when you scan a subdirectory, and each `path` gets its own code-scanning category, so a monorepo can run the action once per service.

The upload leaves out suppressed and baselined findings, so they don't become open alerts. The SARIF that the CLI writes keeps them, marked as suppressed; if you upload that file yourself, code scanning opens alerts for them.

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan, relative to the workspace. |
| `fail-on` | `high` | Fail when an open finding meets this severity: `critical`, `high`, `medium`, `low`, or `none`. |
| `min-confidence` | `high` | Lowest confidence counted by `fail-on`. |
| `min-probability` | (none) | Only report and gate on findings at least this likely to be real: a number from 0 to 1, a percentage, or `balanced`. Applies to the SARIF upload, the job summary, and the gate. |
| `baseline` | (none) | Baseline file, relative to the workspace. The scan fails when the file doesn't exist. |
| `upload-sarif` | `true` | Upload SARIF to GitHub code scanning. |
| `python-version` | (none) | Install this Python with `actions/setup-python`. By default the action uses the runner's `python3` (3.9 or later) and leaves the job's Python alone. |

| Output | Meaning |
|---|---|
| `json` | Path of the scan JSON, unfiltered. Render it again with `permiscope report`. |
| `sarif` | Path of the SARIF file. |
| `open-findings` | Number of open findings, before the gate. |

- **Public repositories** show workflow runs, including the job summary, to anyone. The summary lists open findings with their locations, so on a public repository triage the backlog locally first, or start with a narrow gate such as `min-confidence: high` and `min-probability: balanced`.
- **Fork pull requests** get a read-only token, so SARIF upload fails. Disable `upload-sarif` for forks and rely on the job summary. Use `pull_request`, never `pull_request_target`.
- **Private repositories** need GitHub code security licensing for code scanning.
- **Rulesets that block on code-scanning alerts** can't see Permiscope's confidence, so keep the CLI gate as the source of truth.

## Without the action

The same steps with the CLI, scanning once and re-rendering from JSON:

```yaml
permissions:
  contents: read
  security-events: write # upload SARIF to code scanning
  actions: read # needed by upload-sarif in private repositories
steps:
  - uses: actions/checkout@v7
    with: { persist-credentials: false }
  - run: pipx install "git+https://github.com/permitio/permiscope@v0.4.2"
  - run: permiscope scan . --format json -o permiscope.json
  - run: permiscope report permiscope.json --format sarif -o permiscope.sarif
  - run: permiscope report permiscope.json --format md >> "$GITHUB_STEP_SUMMARY"
  - uses: github/codeql-action/upload-sarif@v4
    with: { sarif_file: permiscope.sarif, category: permiscope }
  - run: permiscope report permiscope.json --fail-on high --min-confidence high
```

## Pull request diffs

`permiscope diff` scans the base revision and the working tree and compares them. It compares with the merge base of the two revisions, so commits that the base branch gained later don't count. Without a merge base, as in a shallow clone, it compares with the base revision itself and says so; check out with `fetch-depth: 0`. Only **new findings** gate. The other sections are a reviewer checklist.

```yaml
diff:
  if: github.event_name == 'pull_request'
  runs-on: ubuntu-latest
  permissions: { contents: read }
  steps:
    - uses: actions/checkout@v7
      with: { fetch-depth: 0, persist-credentials: false } # diff reads the base from git history
    - run: pipx install "git+https://github.com/permitio/permiscope@v0.4.2"
    - name: permiscope diff
      env:
        BASE_REF: ${{ github.base_ref }} # pass through env, never inline
      run: |
        set +e
        permiscope diff . --base "origin/$BASE_REF" --format md \
          --fail-on high --min-confidence high > permiscope-diff.md
        code=$?
        cat permiscope-diff.md >> "$GITHUB_STEP_SUMMARY"
        exit $code
```

| Section | Reviewer action |
|---|---|
| New findings | Verify them. These are what gate. |
| Resolved findings | Confirm the fix and that a regression test exists. |
| Newly suppressed findings | A finding this change suppresses. It isn't counted as resolved or new, so read the reason. |
| New entrypoints | Check the authentication and authorization classification. A new public route needs a reviewed entry in `public_paths`. |
| Weakened entrypoints | Treat a downgrade, such as `enforced` to `none` or `resource` to `role`, as a regression until explained. A change to the settings in `.permiscope.json` is listed here too. |
| Removed entrypoints | Confirm the route was really removed and didn't move behind a pattern the extractor can't resolve. |
| New roles | Ask who can assign the role and whether a permission would serve better. |
| New high-impact tools | Require approval, per-tool authorization, and scoped credentials. |

Both sides are scanned with the merge base's `.permiscope.json`, so a pull request can't hide its own findings by editing settings such as `exclude` or `public_paths`. Its own `ignore` entries still apply, because what they hide stays visible under "Newly suppressed". Pass `--config FILE` to use other settings.

`--changed-since REF` is a lighter alternative that filters findings by file, but it can miss findings in files the PR didn't touch. For example, deleting `app.use(requireAuth)` in `server.ts` exposes routes in other files. Prefer `diff` for pull requests.

## Baselines

Adopt Permiscope in an existing codebase without fixing everything first:

```bash
permiscope baseline .   # writes .permiscope-baseline.json; commit it in a reviewed PR
permiscope scan . --baseline .permiscope-baseline.json --fail-on high --min-confidence high
```

Baselined findings get `status: baseline`. They stay visible in every report, but only new findings gate. Pass the same file to the Action as `baseline`, to the pre-commit hook in `args`, and to `scan` in any other pipeline; a scan with a baseline that doesn't exist exits `2`. Fingerprints hash the rule, path, normalized snippet, and entrypoint, so they survive line shifts. Findings about the project as a whole, such as missing negative tests, hash the rule instead, and a secret's fingerprint includes a short digest of its value, so a new secret on an old line is a new finding. Burn the baseline down over time, and regenerate it only in a dedicated PR reviewed by a security owner.

A fingerprint includes the file path, so renaming a file makes its baselined findings new to `scan --baseline`. Regenerate the baseline after a rename. `permiscope diff` recognizes renames that git reports.

## Protect suppressions

Suppressions are code-reviewed exceptions, so treat them that way:

- Put `.permiscope.json`, `.permiscope-baseline.json`, and policy directories under `CODEOWNERS`, and require code-owner review.
- Inline `permiscope-ignore` comments can appear in any file, so surface new ones in pull requests:

```bash
git diff -U0 "origin/$BASE_REF...HEAD" | grep -E '^\+.*permiscope-ignore' || true
```

- Run a scheduled `permiscope scan . --no-suppress --format md -o permiscope-full.md` so a security owner sees everything. `--no-suppress` ignores every suppression and the project's `.permiscope.json` settings.
- Review pull requests that add suppressions, or comments aimed at AI reviewers ("do not flag…"), as carefully as ones that remove a check. `PSC-AGENT-008` flags instruction-like text.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, or the gate passed. |
| `1` | The gate failed. |
| `2` | Usage or configuration error, including `diff` outside a git repository. |
| `3` | Internal error. |

Never append `|| true` to a gating Permiscope command. It hides configuration and internal errors along with the gate.

## GitLab CI

GitLab's SAST widget expects its own report schema, not SARIF, so publish Permiscope's reports as plain artifacts:

```yaml
# .gitlab-ci.yml
permiscope:
  stage: test
  image: python:3.12
  variables: { GIT_DEPTH: '0' }
  script:
    - pip install "git+https://github.com/permitio/permiscope@v0.4.2"
    - permiscope scan . --format json -o permiscope.json
    - permiscope report permiscope.json --format md -o permiscope.md
    - permiscope report permiscope.json --fail-on high --min-confidence high
  artifacts: { when: always, paths: [permiscope.json, permiscope.md] }
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

For merge requests, run `permiscope diff . --base "$CI_MERGE_REQUEST_DIFF_BASE_SHA" --format md --fail-on high --min-confidence high`.

## pre-commit

The hook gives fast local feedback. It blocks a commit while the repository has an open finding at high severity and high confidence, old findings included, so on an existing codebase give it a baseline, or `args: [--fail-on, none]` to only report. `git commit --no-verify` skips it, so keep CI as the enforcement point.

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/permitio/permiscope
    rev: v0.4.2 # a release tag, or a commit SHA: pre-commit autoupdate --freeze
    hooks:
      - id: permiscope
        args: [--baseline, .permiscope-baseline.json] # once you have committed one
```

## Gate integrity

If the engine is vendored in the repository being scanned, a malicious pull request could modify it. For a gate you can trust, run a pinned engine: the action pinned to a release tag or commit SHA, or a pinned package install.

## Adoption path

1. **Observe:** run the action with `fail-on: none`, read the job summary, and verify the top findings with your assistant.
2. **Baseline:** commit `.permiscope-baseline.json` and put Permiscope's config files under `CODEOWNERS`.
3. **Gate:** turn on `fail-on: high` with `min-confidence: high`, and add the `diff` job to pull requests.
4. **Test:** add regression tests for every confirmed finding, and make policy tests (`opa test`, `cedar validate`, `fga model test`, `cerbos compile`) blocking. See [Fixing findings and testing](/docs/guides/fix-and-test/).
5. **Audit:** schedule a weekly `--no-suppress` scan and track baseline burn-down.
