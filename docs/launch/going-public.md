# Making the repository public

A checklist for turning `permitio/permiscope` from private to public. Work through it in order.

Status on 2026-11-18: the tree is ready to publish (Apache-2.0, `SECURITY.md`, `SUPPORT.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, issue forms, aggregate-only real-world reports, and no secrets in any commit). The docs site, the repository settings, and the loose ends in section 2 are not ready yet.

Checked again on 2026-11-24: gitleaks and TruffleHog scanned every commit on GitHub, including the ones only pull requests hold, and gitleaks the release files and the Actions logs. They found only made-up values in tests and examples, which `.gitleaks.toml` lists.

## 1. Decisions

Made on 2026-11-18.

| Decision | Choice | What follows |
|---|---|---|
| **History** | Rewrite before opening | Remove earlier commits' full scan reports of third-party open-source projects with `git filter-repo` after merging the open PR stack. In the working tree, `reports/` keeps only the in-repository example fixture reports plus anonymized aggregate counts in `reports/real-world.json` and `reports/calibration.json` ([`reports/README.md`](../../reports/README.md)). |
| **Plugin layout** | `plugins/permiscope/` holds the plugin | Installs and directory listings get only the skill and its manifests ([`marketplaces.md`](marketplaces.md#wave-0-prerequisites)). |
| **Design documents** | Trim `docs/design/design.md` | Its go-to-market sections were removed; the rest is implementation history. |
| **Site address** | `permiscope.permit.io` | Needs a DNS record at permit.io (section 3). Listings, PyPI, and the manifests link to it, so changing it later means a release and a resubmission everywhere. |
| **Contribution terms** | Inbound under Apache-2.0 | As `CONTRIBUTING.md` says today; no DCO or CLA. |
| **Security commitments** | As written in `SECURITY.md` | An acknowledgement within 5 business days, and coordinated disclosure normally within 90 days. |

## 2. Tidy the history

Done on 2026-11-18. Pull requests #2 to #9 (`cursor/*`) are closed as superseded, because their work reached `main` through later pull requests. Every other branch was deleted after checking that `main` has all of its changes, so `main` is the only branch. Closing a pull request or deleting a branch doesn't hide its commits, but it keeps the public list to the work that matters.

## 3. Prepare while private

**Docs site**

1. **To do:** Vercel's GitHub App is installed on `permitio` for selected repositories only, so add `permiscope` under its repository access (organization Settings, GitHub Apps, Vercel, Configure). Then import the repository in the Permit team with **Root Directory** `site` and **Include files outside the root directory** enabled ([`site/README.md`](../../site/README.md#deploy)). Pushes to `main` deploy production, and pull requests get previews.
2. Add `permiscope.permit.io` to the project's domains, and create the DNS record Vercel shows for it at permit.io's DNS provider.
3. Open the landing page, the docs, the sample report, and the rule pages, and confirm none answer 404.

**Repository settings**

Applied on 2026-11-18 unless marked otherwise:

1. About: the description "Permiscope by Permit.io: find authentication, authorization, and AI agent and MCP access bugs in your code", `https://permiscope.permit.io` as the homepage, and 20 topics that directories match on: `security`, `appsec`, `sast`, `authorization`, `authentication`, `access-control`, `idor`, `bola`, `mcp-security`, `ai-security`, `ai-agents`, `agent-skills`, `claude-code-plugin`, `cursor-plugin`, `codex-plugin`, `gemini-cli-extension`, `github-action`, `pre-commit-hook`, `python`, and `typescript`. `gemini-cli-extension` puts the repository in the Gemini CLI gallery once a release carries the plugin archives.
2. **To do:** upload `assets/brand/social-preview.png` as the social preview (Settings, General). GitHub has no API for it.
3. Features: Wiki and Projects are off. Discussions stay off; if you turn them on, add them to `SUPPORT.md`.
4. Pull requests: rebase merging, which the release process uses, is allowed, and head branches are deleted after merge.
5. Actions: the default `GITHUB_TOKEN` is read-only, and it can't approve pull requests. Every job declares the permissions it needs, and every action is pinned to a commit.
6. The `main` ruleset requires a pull request and the CI checks (`lint`, the four `test` jobs, `package`, `action`, `dogfood-examples`, and the site's `build`), and blocks force pushes and deletion. Admins can merge a pull request that hasn't met the rules, but can't push to `main` directly. The `CI` job passes only when every other job did, so the ruleset can require `CI` in their place once that job has run on `main`.
7. The `release tags` ruleset lets only admins create, move, or delete `v*` tags, because users pin the Action and the hook to them. Admins keep that right so they can delete a tag whose release failed its checks (`RELEASING.md`).
8. `.github/CODEOWNERS` names `@permitio/r-d`, which has write access, so GitHub asks the team to review every pull request.
9. The `pypi` environment requires a reviewer's approval and accepts deployments only from `v*` tags. `PUBLISH_PYPI` stays unset until the repository is public.
10. **To do:** create the `release` environment, which the GitHub release now waits for, before the next tag: required reviewers, no admin bypass, and deployments only from release tags (`v[0-9]*`). GitHub otherwise creates it without any rules.

**Listings**

1. Set up the accounts in wave 0 of [`marketplaces.md`](marketplaces.md#accounts), and review its listing kit. The plugin folder and its manifests are done.
2. Run Validate in Anthropic's developer portal, which accepts a private repository, and fix every blocking finding before the switch.

## 4. The switch

1. Settings, Danger zone, **Change visibility**, Public.
2. Right after, in Settings, Actions, require approval for workflows from first-time outside contributors (GitHub allows it only on public repositories). In the security settings, turn on private vulnerability reporting (the links in `SECURITY.md` and the issue chooser need it), secret scanning with push protection, Dependabot alerts, and Dependabot security updates. Expect secret-scanning alerts on the deliberately fake credentials in `examples/`, `tests/test_redact.py`, and `tests/test_reports.py`; close them as used in tests. Expect Dependabot alerts on the example apps' packages too. Dependency review on pull requests starts by itself.
3. Check every install path from a machine that has never had access to the private repository:

   | Path | Check |
   |---|---|
   | Claude Code | `/plugin marketplace add permitio/permiscope`, then `/plugin install permiscope@permiscope` |
   | Cursor | Settings, Plugins, From GitHub Repository, `permitio/permiscope` |
   | Codex | `codex plugin marketplace add permitio/permiscope`, then `codex plugin add permiscope@permiscope` |
   | Gemini CLI | `gemini extensions install https://github.com/permitio/permiscope`, after a release that carries the plugin archives |
   | Agent Skills | `npx skills add permitio/permiscope` |
   | CLI | `pipx install git+https://github.com/permitio/permiscope@vX.Y.Z`, then `permiscope scan` on an example |
   | Action | A workflow in a scratch repository that uses `permitio/permiscope@vX.Y.Z` |
   | pre-commit | `rev: vX.Y.Z`, `id: permiscope` in a scratch repository |

## 5. After the switch

1. **PyPI.** The distribution is `permit-permiscope`: an unrelated project registered `permiscope` on PyPI and npm before us (found on 2026-12-14). Set the repository variable `PUBLISH_PYPI` to `true`, add the trusted publisher on pypi.org ([`RELEASING.md`](../../RELEASING.md#one-time-setup)), and cut the next patch release. Then change the documented installs from the `git+` URL to `pipx install permit-permiscope`; `RELEASING.md` lists the files.
2. **Provenance.** Release attestations start working once the repository is public. The release workflow's `verify` job checks them.
3. **Listings.** Submit to the marketplaces and directories in [`marketplaces.md`](marketplaces.md).
