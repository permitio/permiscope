# CI/CD with Permiscope

Permiscope is designed for PR and main-branch gates without false confidence.

## Recommended gate

```bash
permiscope scan . --format sarif -o permiscope.sarif \
  --fail-on high --min-confidence high
```

- The CLI's `--fail-on` defaults to `none`, so gating is opt-in there. The Action and the pre-commit hook gate on high severity and high confidence unless you change it.
- Only `status=open` findings count.
- Medium-confidence findings are better as review comments than hard blockers.

## Pull request regression view

```bash
permiscope diff --base origin/main --fail-on high --min-confidence high
```

Only new findings gate. The output also lists resolved and newly suppressed findings, weakened entrypoints, new roles, and new high-impact tools for a reviewer. A finding that a pull request suppresses counts as newly suppressed, not as resolved.

## GitHub Action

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
          fail-on: high  # the default; 'none' to observe first
          min-confidence: high
```

Without `security-events: write` the SARIF upload fails, and the job with it: grant it, or set `upload-sarif: false`. Pull requests from forks always get a read-only token.

The Action scans with the runner's Python 3.9 or later (or installs `python-version` if you set it), appends the Markdown report to the job summary, optionally uploads SARIF, then applies the severity gate. Set `min-probability: balanced` to report and gate only findings above the calibrated probability cutoff. Critical and high vulnerabilities at high confidence that nothing argues against stay either way. SARIF paths are relative to the repository root even when `path` is a subdirectory. The outputs `json`, `sarif`, and `open-findings` give the report paths and the open finding count.

The upload leaves out suppressed and baselined findings, so they don't become open alerts. The SARIF that the CLI writes keeps them, marked as suppressed; if you upload that file yourself, code scanning opens alerts for them.

On a public repository, anyone can read workflow runs, including the job summary and the findings it lists. Triage the backlog, or start with `min-confidence: high` and `min-probability: balanced`, before you add the job there.

## Baselines

For brownfield repos:

```bash
permiscope baseline . -o .permiscope-baseline.json
permiscope scan . --baseline .permiscope-baseline.json --fail-on high
```

Baseline hits are marked `status=baseline` and excluded from the gate while remaining visible in reports. Create the file before you pass it: a scan with a baseline that doesn't exist exits `2`.

A fingerprint includes the file path, so renaming a file makes its baselined findings new to `scan --baseline`. Regenerate the baseline after a rename. `permiscope diff` recognizes renames that git reports.

## Suppressions in PRs

Inline `permiscope-ignore` comments and config ignores are counted in every report. An inline marker counts only as the first words of a comment, so text inside a string or a longer comment suppresses nothing. Reviewers should run `--no-suppress` (or inspect suppressed counts); it ignores every suppression and the project's `.permiscope.json` settings.
