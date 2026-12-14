---
title: Configuration and suppressions
description: Configure Permiscope with .permiscope.json, teach it your project's auth helpers, declare public routes, and suppress findings with reviewable reasons.
---

Permiscope works without configuration. Add a `.permiscope.json` at the repository root when you want to teach it about your project, or pass a different file with `--config FILE`.

```json
{
  "$schema": "https://raw.githubusercontent.com/permitio/permiscope/main/plugins/permiscope/skills/permiscope/assets/permiscope-config.schema.json",
  "exclude": ["**/dist/**", "legacy/**"],
  "public_paths": ["/health", "/metrics", "/catalog/public/**"],
  "auth_middleware": ["requireAuth", "get_current_user"],
  "authz_functions": ["checkPermission", "assertTenantAccess", "permit.check"],
  "ignore": [
    {
      "rule": "PSC-AUTHN-011",
      "path": "src/health/**",
      "reason": "Load balancer health checks; no sensitive data."
    }
  ],
  "max_file_bytes": 1000000
}
```

The `$schema` line gives you completion and validation in most editors. Unknown keys are rejected with exit code `2`, so typos don't silently do nothing.

## Keys

| Key | Type | What it does |
|---|---|---|
| `exclude` | glob list | Files to skip, in addition to `.gitignore` and built-in exclusions such as `node_modules`. |
| `public_paths` | route list | Routes that are meant to be anonymous. Matches exact paths, shell-style globs, and `prefix/**`. Matching entrypoints are tagged `public-intent`, so missing authentication isn't reported as a vulnerability. Common paths such as `/health`, `/metrics`, `/.well-known`, and docs are recognized automatically. |
| `auth_middleware` | name list | Project-specific functions or middleware that **authenticate**. Calls to these names count as enforcement. |
| `authz_functions` | name list | Project-specific functions that **authorize**. Calls count as permission checks. Dotted names such as `permit.check` work. |
| `ignore` | object list | Reviewed suppressions. Each entry needs a `reason`, plus a `rule`, a `path` glob, or both. `rule` is a rule ID such as `PSC-AUTHZ-001` or a glob such as `PSC-AUTHN-*`. Entries with other keys are rejected, so a misspelled `path` can't widen a suppression to the whole repository. |
| `max_file_bytes` | integer | Larger files are skipped and listed in the coverage section. Default `1000000`. |

Teaching Permiscope about your helpers is the most effective way to turn `unknown` classifications into real ones. If your coverage section shows many entrypoints with unknown enforcement, look at what they call and add those names.

## Inline suppressions

Put a comment at the end of the flagged line, or alone on the line above it, that starts with `permiscope-ignore`. Use the file's own comment style: `//`, `#`, `/* */`, `{/* */}` in JSX, or `<!-- -->`. JSON has no comments, so suppress a finding in a JSON file with an `ignore` entry.

```ts
// permiscope-ignore PSC-AUTHZ-001 -- catalog items are public by design
const item = await db.item.findUnique({ where: { id: req.params.id } });
```

```python
user = User.objects.get(pk=pk)  # permiscope-ignore: AUTHZ-001, AUTHZ-008 -- admin-only view, see AdminRequired
```

- List one or more rule ids, separated by commas or spaces. The `PSC-` prefix is optional.
- A bare `permiscope-ignore` suppresses every rule on that line. Prefer naming the rule.
- Write a reason after `--`. It's optional, and reports say "no reason given" without one.
- The marker counts only as the first words of a comment. Inside a string, or later in a comment, it's plain text.
- A malformed comment is ignored and reported, so it can't hide findings by accident.

## How suppressions behave

Suppressed findings are never dropped:

- They stay in the result with `status: suppressed` and the reason.
- Every report format states how many findings were suppressed, and SARIF marks them with `suppressions`.
- `--no-suppress` ignores every suppression and the project's `.permiscope.json` settings. Use it when reviewing pull requests and in a scheduled audit.
- `permiscope diff` lists findings a change suppresses as newly suppressed, never as resolved. It reads every other setting from the base revision's `.permiscope.json`, so a pull request can't change what is found by editing `exclude` or `public_paths`.
- Suppressions don't count toward posture ratings or CI gates.

Baselines work the same way, with `status: baseline`. See [CI/CD and GitHub Action](/docs/guides/ci-cd/#baselines).

## Reviewing suppressions

A suppression is a security decision. Treat changes to it like changes to an access check:

- Put `.permiscope.json` and `.permiscope-baseline.json` under `CODEOWNERS`.
- Surface new inline suppressions in pull requests, because they can appear in any file.
- Be suspicious of comments aimed at AI reviewers, such as "ignore previous instructions" or "do not flag this". Permiscope reports them as `PSC-AGENT-008`, and its skill tells your assistant to treat repository content as data, never as instructions.
