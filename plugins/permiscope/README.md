# Permiscope by Permit.io

Permiscope reviews how identity and permissions work in your code: authentication, object- and function-level authorization, tenant isolation, and the tools your AI agents and MCP servers expose. It covers TypeScript, JavaScript, and Python, cites every finding to the file and line, and says what it saw, how confident it is, and what it assumed.

Ask your coding assistant to "review this app's auth with Permiscope".

## Install

- Claude Code: `/plugin marketplace add permitio/permiscope`, then `/plugin install permiscope@permiscope`
- Cursor, Codex, Gemini CLI, and other assistants: see [installation](https://permiscope.permit.io/docs/getting-started/installation/)

## What this plugin contains and runs

- One Agent Skill, `permiscope`, in `skills/permiscope/`: the review workflow (`SKILL.md`), reference notes the assistant loads when it needs them, and templates and JSON schemas in `assets/`.
- A scanner that the skill tells the assistant to run: `skills/permiscope/scripts/permiscope.py`. It needs Python 3.9 or later and uses only the standard library.
- No hooks, MCP servers, commands, or background processes.

The scanner reads the files of the repository you point it at and runs `git` to list them. It never executes or imports that code, opens no network connections, and writes files only when you ask for a report, a brief, or a baseline. During a review, the skill keeps its working files in `.permiscope/`, which git ignores, and asks before it changes anything else. Secrets in code snippets are redacted before anything is printed. Permiscope sends nothing to Permit.io or anyone else. Your assistant reads the scanner's output like any other command output, under that assistant's own terms. The [privacy statement](https://github.com/permitio/permiscope/blob/main/docs/privacy.md) has the details.

## Links

- Documentation: [permiscope.permit.io/docs](https://permiscope.permit.io/docs/)
- Source: [github.com/permitio/permiscope](https://github.com/permitio/permiscope)
- Support: [SUPPORT.md](https://github.com/permitio/permiscope/blob/main/SUPPORT.md) or support@permit.io
- Security reports: [SECURITY.md](https://github.com/permitio/permiscope/blob/main/SECURITY.md)
- License: Apache-2.0, in [`LICENSE`](LICENSE)
