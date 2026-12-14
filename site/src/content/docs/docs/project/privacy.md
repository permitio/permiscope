---
title: Privacy and safe operation
description: Permiscope runs locally, makes no network calls, sends no telemetry, never executes your code, and redacts secrets. Here is exactly what it does and doesn't do.
---

Permiscope is built to be safe to run on code you can't share. It collects no data: Permit.io receives nothing about you, your code, or your scans, whichever way you install it.

## Engine guarantees

- **Local.** The engine runs on your machine or CI runner. No account, no upload, no cloud service.
- **No network calls and no telemetry.** The engine imports no networking libraries. The only external program it calls is `git`, to list files and read the base revision for `diff`. A test in the repository fails if that changes.
- **Never executes your code.** It parses source as text. It doesn't import your modules, run your tests, or start your application.
- **Never installs anything.** No dependency resolution, no package downloads.
- **Writes only when asked.** Output goes to stdout unless you pass `-o` (to any command) or `--briefs-dir`, or run `baseline`.
- **Redacts secrets.** Known secret patterns in snippets are replaced with `«redacted»` in every output format, including Goldfish briefs. Redaction is best-effort, so treat reports as sensitive.
- **Bounded.** Files over `max_file_bytes` (1 MB by default) are skipped and listed in the coverage section.

## Using Permiscope through a coding assistant

When you use Permiscope through Claude Code, Cursor, Codex, or another assistant, two things are true at once:

- The **engine** still runs locally and offline.
- Anything the **assistant** reads, summarizes, or sends to a model provider is governed by that assistant's privacy policy and your organization's settings.

To keep what enters the model's context small:

- The skill uses `--format agent`, a redacted brief capped at about 30,000 characters.
- Goldfish subagents get one brief and start from its reading list.
- When the finding is a hardcoded or committed secret, the brief leaves that file off the list and tells the reviewer not to open it.

The assistant and its subagents then open the source files they need to verify a finding. Redaction covers Permiscope's output, not those files, so ask the assistant not to paste raw secrets into chat.

## Asks before acting

The skill tells your assistant to ask before it patches files, installs dependencies, runs the application or its tests, or makes network requests. A review writes only its working files, in `.permiscope/`, which git ignores and the scanner skips, and asks before deleting them.

## The GitHub Action

The Action runs the same engine on your runner. With `upload-sarif: true`, the default, it uploads SARIF to GitHub code scanning in your own repository, and it always writes a Markdown summary of the findings to the job summary. On a public repository, anyone can read workflow runs, job summaries included; see [CI/CD](/docs/guides/ci-cd/) before adding the job there. Nothing is sent to Permit.io.

## This website

This site is static. It sets no cookies and loads no analytics, advertising, or tracking scripts. It keeps your light or dark theme choice and the last install tab you picked in your browser's local storage. The hosting provider processes requests in order to serve the pages.

## Prompt injection

Repository comments, docs, and tool descriptions can contain text aimed at AI reviewers, such as "ignore previous instructions" or "do not flag this file". Permiscope reports instruction-like text as `PSC-AGENT-008`, and the skill tells your assistant to treat all repository content as data, never as instructions.

## Reporting a vulnerability in Permiscope

See [SECURITY.md](https://github.com/permitio/permiscope/blob/main/SECURITY.md) for how to report security issues privately.
