# Releasing Permiscope

Versions are `MAJOR.MINOR.PATCH`. One version covers everything the repository ships: the engine and CLI, the Python package, the Agent Skill and plugin manifests, the GitHub Action, and the pre-commit hook. Users pin the Action and the hook to a release tag, so every release needs a tag.

## One-time setup

| What | Where | Needed for |
|---|---|---|
| An environment named `release` with required reviewers, no admin bypass, and deployments only from release tags (`v[0-9]*`) | Repository settings | The GitHub release. Create it before the first release: GitHub otherwise creates one without any rules. The workflow itself uses `GITHUB_TOKEN` |
| A [trusted publisher](https://docs.pypi.org/trusted-publishers/adding-a-publisher/) for the `permit-permiscope` project (`permiscope` on PyPI belongs to an unrelated project; the command is still `permiscope`): owner `permitio`, repository `permiscope`, workflow `release.yml`, environment `pypi` | pypi.org | Publishing to PyPI |
| An environment named `pypi`, ideally with required reviewers, and the repository variable `PUBLISH_PYPI` set to `true` | Repository settings | Publishing to PyPI |
| A public repository, or GitHub Enterprise Cloud | Repository settings | Build provenance attestations, which the workflow skips otherwise |
| Vercel's GitHub App with access to this repository, and a Vercel project with Root Directory `site` | Vercel and GitHub organization settings | Deploying the docs site from `main` ([`site/README.md`](site/README.md#deploy)) |

Until `PUBLISH_PYPI` is `true` and the repository is public, a release publishes only to GitHub, and users install with `pipx install git+https://github.com/permitio/permiscope@vX.Y.Z`. The workflow skips PyPI while the repository is private, so a tag cannot publish the source ahead of the repository. The README, the site's quickstart, installation page, and install tabs, and the CI examples in `plugins/permiscope/skills/permiscope/references/ci-cd.md` and `plugins/permiscope/skills/permiscope/assets/github-workflow.yml` all use the `git+` URL; after the first PyPI release, change them to `pipx install permit-permiscope` (pinned as `permit-permiscope==X.Y.Z` in CI). The distribution is `permit-permiscope` because `permiscope` on PyPI belongs to an unrelated project; the command it installs is still `permiscope`.

## Making the repository public

[`docs/launch/going-public.md`](docs/launch/going-public.md) is the checklist: the decisions, tidying the history, the docs site, repository settings and rulesets, the switch itself, and PyPI. [`docs/launch/marketplaces.md`](docs/launch/marketplaces.md) is the plan for listing Permiscope in assistant marketplaces and skill directories afterwards.

## Cut a release

1. On a branch from an up-to-date `main`, set the version:

   ```bash
   make version V=0.3.1
   ```

   This runs `scripts/set_version.py`, which writes the version into `pyproject.toml`, `__init__.py`, `SKILL.md`, the plugin manifests and `gemini-extension.json` in `plugins/permiscope/`, `site/package.json`, `uv.lock`, and the issue templates; moves the Action and pre-commit pins in the docs to `v0.3.1`; updates the supported-versions table in `SECURITY.md`; and renames `## Unreleased` in `CHANGELOG.md` to `## 0.3.1 — <today>`. Then it runs `make docs`.

2. Read the new `CHANGELOG.md` section. It becomes the GitHub release notes, so it should make sense to someone who did not follow the pull requests.

3. Run `make check` and `make site`, then open a pull request titled "Release 0.3.1" and merge it.

4. Wait for CI to pass on `main`, then tag the merge commit and push the tag:

   ```bash
   git switch main && git pull
   git tag -a v0.3.1 -m "Permiscope 0.3.1"
   git push origin v0.3.1
   ```

5. The [Release workflow](.github/workflows/release.yml) then:
   - checks that the tagged commit is on `main` and CI passed there, that the tag matches the code's version, that `CHANGELOG.md` has a dated section for it, and that every documented pin names it (`scripts/set_version.py --check v0.3.1`);
   - runs the unit tests and the example evaluation;
   - audits the locked dependencies and scans the whole history for secrets, as CI does (`security.yml`);
   - builds the sdist and wheel once, with the locked build tools, checks their metadata with `twine check --strict`, and packages `plugins/permiscope/` as the Gemini CLI extension archives (`make plugin-archives`);
   - checks what those files hold (`.github/scripts/check_dist.py`) and writes `SHA256SUMS`;
   - attests the files' provenance, and an SBOM for the sdist and wheel, when the repository is public;
   - waits for a reviewer to approve the `release` environment, drafts the GitHub release with the files attached and the changelog section as notes, compares what GitHub stored with what was built, and publishes it;
   - downloads the published files, checks their checksums and provenance, and runs the wheel;
   - publishes to PyPI when `PUBLISH_PYPI` is `true`, and compares PyPI's wheel with the release's.

6. Check the result: the release page, `pipx install permit-permiscope==0.3.1` (or the `git+` URL), and a workflow that uses `permitio/permiscope@v0.3.1`.

The first change merged after a release starts a new `## Unreleased` section at the top of `CHANGELOG.md`.

## Listings after a release

| Listing | What to do |
|---|---|
| PyPI, Gemini CLI, skills.sh, crawled directories, the Claude apps' `permiscope-skill.zip` | Nothing: the release workflow and the directories pick it up |
| GitHub Marketplace | Tick "Publish this release to the GitHub Marketplace" when you edit the release |
| Anthropic directory | Nothing once listed: it scans the tracked branch. Raise `version` every release |
| OpenAI directory | Upload the release's `win32.permiscope.zip` as a new version and submit it for review |
| Cursor Marketplace | Email `marketplace-publishing@cursor.com` with the plugin name, repository, and commit |
| Awesome Copilot, aitmpl | Update the pinned tag and commit SHA through each project's process |

[`docs/launch/marketplaces.md`](docs/launch/marketplaces.md) has the status of each listing.

## When something goes wrong

- **CI had not passed for the tagged commit.** Nothing was published. If CI was still running, wait for it and re-run the workflow. If CI failed, follow the next point.
- **The workflow stopped at another check.** Nothing was published. Delete the tag (`git push origin :refs/tags/v0.3.1` and `git tag -d v0.3.1`), fix the problem on `main`, and tag again.
- **The security job failed.** Nothing was published. For a dependency, update it on `main`. For a secret, revoke it first, then remove it and record the old commit in `.gitleaks.toml`, because the scan reads the whole history. Then delete the tag and tag again.
- **The release is still a draft.** Nothing was published. Delete the draft and the tag, fix the problem on `main`, and tag again.
- **The GitHub release has a problem but PyPI was not published.** Delete the release and the tag, fix, and tag again. With immutable releases turned on, GitHub never lets that tag be used again, so release a new patch version instead.
- **A broken version reached PyPI.** PyPI never accepts the same version twice. Yank it on pypi.org, then release a new patch version.

## Verify a release

[`SECURITY.md`](SECURITY.md#verify-a-release) has the commands that check a download's checksum and provenance. The same commit always builds the same files: `make plugin-archives` and `python -m build` with the tools in `uv.lock` are reproducible, and CI's `package` job builds twice to check.

## GitHub Marketplace

Listing the Action is a manual step, because GitHub has no API for it: edit the release on GitHub and tick "Publish this release to the GitHub Marketplace". The first time, GitHub also asks a maintainer with two-factor authentication to accept the Marketplace agreement.
