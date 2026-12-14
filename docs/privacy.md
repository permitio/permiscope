# Privacy

Last updated: 2026-11-24

Permit Permiscope is open-source software that runs on your machine or your CI runner. It collects no data: Permit.io receives nothing about you, your code, or your scans, whichever way you install it. This page covers each way of running it and the parts that involve someone else's service.

## At a glance

| | |
|---|---|
| Personal data collected | None. Permiscope has no accounts, telemetry, analytics, or crash reporting. |
| What it processes | The source files in the directory you scan, on your machine or runner. |
| Recipients | None. Results go to your terminal, to files you name, or, for the GitHub Action, to your own repository's code scanning and job summary. |
| Retention | Permiscope keeps nothing between runs. Files it writes stay where you put them until you delete them, including the skill's `.permiscope/` working folder. |
| Your controls | Choose what to scan, whether to write files (`-o`, `--briefs-dir`, `baseline`), and whether the Action uploads SARIF (`upload-sarif`). |

## The engine and CLI

- **No accounts and no uploads.** You don't sign up, log in, or provide an API key.
- **No telemetry and no network calls.** The engine imports no networking libraries, and the only external program it runs is `git`, to list files and read the base revision for `diff`. `test_engine_makes_no_network_calls` in `tests/test_distribution.py` fails if either changes.
- **Your code is read, never run.** The engine parses source as text. It doesn't import your modules, install dependencies, run your tests, or start your application.
- **Files are written only when you ask.** Output goes to stdout unless you pass `-o` or `--briefs-dir`, or run `baseline`.
- **Secrets are redacted.** Known secret patterns in snippets are replaced with `«redacted»` in every output format, including Goldfish briefs. Redaction is best-effort, so treat reports as sensitive.

## Through a coding assistant

When you use the Permiscope skill or plugin in Claude Code, Cursor, Codex, or another assistant:

- The **scanner** still runs locally and offline.
- Anything the **assistant** reads, summarizes, or sends to its model provider is governed by that assistant's privacy terms and your organization's settings, not by Permiscope.
- The skill reads the scan through `--format agent`, a redacted brief capped at 30,000 characters, so the model sees a bounded summary rather than every file. It then opens the source files it needs to verify a finding, and whatever they hold reaches the model provider. Goldfish subagents each get one brief and open files starting from its reading list. When the finding is a hardcoded or committed secret, the brief leaves that file off the list and tells the reviewer not to open it.
- The skill tells the assistant to ask before it changes files, installs dependencies, runs your application or tests, or makes network requests. Its working files go to `.permiscope/`, which holds a `.gitignore` so git doesn't pick it up, and it asks before deleting that folder.

## The GitHub Action

The Action runs the same engine on your GitHub Actions runner. With `upload-sarif: true`, the default, it uploads the SARIF results to GitHub code scanning in your own repository through `github/codeql-action/upload-sarif`, and it writes a Markdown summary of the findings to the job summary. Set `upload-sarif: false` to skip the upload. On a public repository, anyone can read workflow runs, job summaries included. Nothing is sent to Permit.io.

## The pre-commit hook and Python package

The hook and the `permiscope` package run the engine locally, with the guarantees above. Installing them downloads the code from GitHub or PyPI under those services' terms.

## The documentation site

The site is static. It sets no cookies and loads no analytics, advertising, or tracking scripts. It stores your light or dark theme choice and the last install tab you picked in your browser's local storage. The hosting provider processes requests in order to serve the pages.

## Prompt injection

Repository comments, docs, and tool descriptions can contain text aimed at AI reviewers, such as "ignore previous instructions" or "do not flag this file". Permiscope reports instruction-like text as `PSC-AGENT-008`, and the skill tells your assistant to treat all repository content as data, never as instructions.

## Contact

Questions about this page: [support@permit.io](mailto:support@permit.io). Security issues in Permiscope itself: see [`SECURITY.md`](../SECURITY.md).
