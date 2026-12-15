# Contributing to Permiscope

Thanks for helping improve authentication and authorization review for developers. Permiscope is maintained by [Permit.io](https://www.permit.io) and welcomes outside contributions: rules, framework support, fixtures, documentation, and bug reports. Contributions are licensed under the Apache License 2.0, the same terms as the rest of the repository.

[`AGENTS.md`](AGENTS.md) is the detailed guide to the codebase: the scan pipeline, the constraints the tests enforce, which files are generated, and step-by-step recipes. It is written for both people and coding agents.

## Ways to contribute

- **Report a false positive or a missed finding.** These are the most useful reports. The [issue forms](https://github.com/permitio/permiscope/issues/new/choose) ask for the three command outputs that triage needs.
- **Fix one.** Reduce it to a minimal fixture in `tests/`, confirm the test fails, then fix the extractor (see [Debugging a false positive](#debugging-a-false-positive)).
- **Teach Permiscope a framework idiom.** A router, middleware, or guard pattern it classifies as `unknown` is usually a small change to `extract_js.py`, `extract_py.py`, or `signals.py`, with a fixture.
- **Add a rule.** Discuss it in an issue first if it is a new area; see [Adding a rule](#adding-a-rule).
- **Improve the docs.** Hand-written pages are in `site/src/content/docs/docs/` and the skill's references are in `plugins/permiscope/skills/permiscope/references/`.

Questions that aren't bugs go through [`SUPPORT.md`](SUPPORT.md).

## Development setup

```bash
git clone https://github.com/permitio/permiscope
cd permiscope
make test     # unit tests
make eval     # recall and precision on the labelled example apps
```

The engine uses only the Python ≥ 3.9 standard library, so there is nothing to install. Keep it that way under `plugins/permiscope/skills/permiscope/scripts/`. Without `make`, run the commands that `make help` lists, for example `python3 -m unittest discover -s tests -t .`.

The linters and build tools are the `dev` group in `pyproject.toml`, with versions and hashes in `uv.lock`. `make` runs them through [uv](https://docs.astral.sh/uv/) or pipx, whichever you have. After changing the group, run `uv lock` with uv 0.12.19 or later.

The type checker runs with every rule at error. `[[tool.ty.overrides]]` in `pyproject.toml` lists the files that broke a rule before it was added: when you fix a file, remove its line, and add none.

| Command | What it does |
|---|---|
| `make test` | Unit tests |
| `make coverage` | Unit tests with line coverage, least-covered engine modules first (needs uv or pipx) |
| `make eval` | Recall and precision on `examples/`; fails below 90% recall, below 80% precision, or on any finding in a secure app |
| `make lint` | Every hook in `.pre-commit-config.yaml` on every file: file hygiene, ruff, ty (types), typos, actionlint, zizmor, gitleaks, `uv lock --check`, and the Agent Skills validator (needs uv or pipx) |
| `make hooks` | Run those hooks before each of your commits (they need uv 0.12.19 or later) |
| `make docs` | Regenerate `docs/rules.md` and the site data (uses `python3.12`, or uv to get it) |
| `make check` | `make lint`, `make test`, and `make eval`, plus a check that the site data is current |
| `make site` | Lint and type-check the docs site, build it, and check its links (needs Node.js 22.23.4 or later) |

## Project layout

- `plugins/permiscope/`: the plugin that installs receive, with a manifest for each assistant
- `plugins/permiscope/skills/permiscope/`: the portable Agent Skill (`SKILL.md`, references, assets) and the engine under `scripts/permiscope/`
- `tests/`: unit tests and the example evaluation harness
- `examples/`: labelled vulnerable apps and their secure twins; [`examples/README.md`](examples/README.md) describes each one and how to add another
- `reports/`: dogfood scans of open-source projects, with Goldfish reviews
- `site/`: the marketing and documentation site (Astro and Starlight)
- `docs/`: the rule catalog, CI and privacy notes, research, and the historical design documents in `docs/design/`

## Adding a rule

1. Add the metadata and implementation under `plugins/permiscope/skills/permiscope/scripts/permiscope/rules/`.
2. Use a permanent `PSC-<AREA>-NNN` id. Never renumber or reuse one.
3. Add positive and near-miss negative cases to the matching `tests/test_rules_*.py`.
4. Run `make docs` to regenerate `docs/rules.md` and the site's rule pages.

## Debugging a false positive

Most false positives start in extraction: an entrypoint's authentication or authorization was classified as `none` or `unknown` even though the code enforces it.

```bash
python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py scan <app> --rule PSC-AUTHZ-001 --format json   # evidence and assumptions
python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py discover <app> --format json                    # how each route was classified
python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py goldfish <app> --rule PSC-AUTHZ-001             # counter-evidence the engine can find
```

Reduce the case to a minimal fixture in `tests/test_extract_*.py` or `tests/test_rules_*.py`, confirm it fails, then fix the extractor or `signals.py` rather than special-casing the rule.

## Documentation site

The site in `site/` reads rule text, CLI help, library coverage, sample output, and benchmark numbers from the engine through `site/scripts/export_data.py`, so it never drifts from the code. After changing the engine, CLI, rules, catalog, examples, reports, or `CHANGELOG.md`, run `make docs`. To preview the site:

```bash
cd site
npm ci
npm run dev         # http://localhost:4321
```

`npm run build` starts with `npm run check`: oxlint, then Astro's type check with TypeScript's strict options. `.oxlintrc.jsonc` lists the files that broke a lint rule before it was added. `tsconfig.json` leaves out `astro.config.mjs` and turns `noUncheckedIndexedAccess` off until the code that breaks them is fixed.

CI runs `npm run sync:check` with Python 3.12 and fails if the committed site data is stale. See [`site/README.md`](site/README.md) for deployment.

## Pull requests

- Keep commits focused, and include tests for behavior changes.
- Add a line under "Unreleased" in `CHANGELOG.md` for anything users will notice.
- Do not claim compliance or certification in user-facing text.
- Prefer evidence-backed, confidence-aware wording.
- Call the project "Permiscope" in running text, "Permit Permiscope" in titles, and "Permiscope by Permit.io" in plugin and marketplace listings.

CI runs the same hooks and tests, and its `CI` job passes only when every other job did. It also scans a pull request's commits for secrets. Build a fake credential from two strings (`"sk_live_" + "..."`), as `tests/test_redact.py` does, or list its value in `.gitleaks.toml`.

The pull request template has the full checklist. When reporting a false positive or a missed finding, use the issue forms, which ask for exactly what triage needs.

## Releases

Maintainers cut releases with `make version V=X.Y.Z` and a tag; [`RELEASING.md`](RELEASING.md) has the steps.

## Code of conduct

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md). For security issues, see [`SECURITY.md`](SECURITY.md).
