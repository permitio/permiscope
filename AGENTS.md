# AGENTS.md

Guidance for AI coding agents and people working on this repository. For *using* Permiscope to review another codebase, read [`plugins/permiscope/skills/permiscope/SKILL.md`](plugins/permiscope/skills/permiscope/SKILL.md) instead.

Permiscope is a local, read-only reviewer for authentication, authorization, and AI agent and MCP access in TypeScript, JavaScript, and Python code. The repository ships three things from one source tree:

- **The engine and CLI**: `plugins/permiscope/skills/permiscope/scripts/permiscope/`, Python ≥ 3.9, standard library only.
- **The plugin**: `plugins/permiscope/`, which holds the Agent Skill (`skills/permiscope/`) and a manifest for each assistant. The marketplace files at the root (`.claude-plugin/`, `.cursor-plugin/`, `.agents/`) and `skills.sh.json` point at it, and `action.yml` and `.pre-commit-hooks.yaml` run the same engine in CI.
- **The docs site**: `site/`, built with Astro and Starlight, whose data is generated from the engine.

## Commands

```bash
make test                                   # unit tests: python3 -m unittest discover -s tests -t .
python3 -m unittest tests.test_rules_authz  # one module (also: tests.test_rules_authz.ClassName.test_name)
make coverage                               # unit tests with line coverage (needs uv or pipx)
make eval                                   # recall and precision on the labelled apps in examples/
make lint                                   # every hook in .pre-commit-config.yaml, as CI runs them (needs uv or pipx)
make docs                                   # regenerate docs/rules.md and site data (python3.12, or uv to get it)
make check                                  # lint + test + eval + site data freshness, as CI runs them
make site                                   # lint, type-check, and build the site, and check its links (needs Node.js)
```

`make help` lists every target, and each target echoes the command it runs. No install step is needed for the engine or tests. The linters and build tools are pinned in `uv.lock`, and `make` runs them through uv or pipx.

Run the CLI from a checkout:

```bash
python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py scan examples/vulnerable-express-api
python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py scan examples/vulnerable-fastapi --format agent --rule authz
python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py explain authz-1
```

## Repository map

| Path | What lives there |
|---|---|
| `plugins/permiscope/skills/permiscope/scripts/permiscope/` | The engine. `cli.py` is the entry point; `engine.py` runs the pipeline below |
| `plugins/permiscope/skills/permiscope/scripts/permiscope/rules/` | Rules by area: `authn.py`, `authz.py`, `policy.py`, `tokens.py`, `agentic.py`, `mcp.py`, `lifecycle.py`, with shared helpers in `common.py`; the registry and `ScanContext` are in `__init__.py` |
| `plugins/permiscope/skills/permiscope/scripts/permiscope/report/` | Output formats: `terminal`, `agent`, `md`, `json`, `sarif`, `html` (its CSS and JS are in `html_assets.py`) |
| `plugins/permiscope/skills/permiscope/scripts/permiscope/views.py`, `verdicts.py` | Mermaid views for `graph --view`, and the `--verdicts` file loader |
| `plugins/permiscope/skills/permiscope/scripts/permiscope/screening.py`, `probability.py`, `calibration.py` | Context signals on findings, the probability model, and its generated coefficients |
| `scripts/calibrate.py` | Refits the probability model and balanced cutoff (needs the private labelled dataset) |
| `plugins/permiscope/skills/permiscope/SKILL.md`, `references/` | The workflow an assistant follows, and the detail it loads on demand |
| `plugins/permiscope/` | Everything a plugin install or a marketplace listing receives: the skill, `plugin.json` (Agent Plugins), `.claude-plugin/`, `.cursor-plugin/`, `.codex-plugin/`, `gemini-extension.json`, a README, and copies of `LICENSE` and the icons. `tests/test_distribution.py` keeps it within the directories' file limits |
| `tests/` | `unittest` suites, one per module, plus `eval_examples.py` |
| `examples/` | Five labelled app pairs ([`examples/README.md`](examples/README.md)). `vulnerable-*/expected.json` lists every finding the engine must produce; each `secure-*` twin must produce none |
| `reports/` | Committed scans of open-source projects (the dogfood reports) |
| `docs/` | `rules.md` (generated), `ci.md`, `privacy.md`, `research.md` (verified external facts), `launch/` (the go-public checklist and the marketplace listing plan), and `design/` (historical plans) |
| `site/` | The docs site. `scripts/export_data.py` writes `src/data/*.json` and the rule and changelog pages |
| `.github/workflows/`, `.github/scripts/` | CI, the security scans, and releases. Their logic is in the scripts, which `tests/test_workflows.py` tests |

## How a scan works

`engine.scan()` runs these stages in order. Each stage reads only what the earlier stages produced, and data classes live in `model.py`.

1. `files.py`: list files and read them with size limits, skipping vendored and build directories.
2. `discover.py`: inventory languages, manifests, and auth libraries, using `catalog.py`.
3. `extract_js.py`, `extract_py.py`, `extract_agents.py`: find HTTP entrypoints, MCP servers, and agent tools, and classify each one's authentication and authorization from its handler and middleware (`signals.py`).
4. `assess.collect_signals()`: project-wide signals such as identity mechanisms, rate limiting, audit logging, and agent identity.
5. `rules.run_rules()`: every registered rule runs on a `ScanContext`. A rule that raises is recorded in `coverage.rule_errors` and does not stop the scan.
6. `screening.py`, then `probability.py`: attach context signals that argue against a finding or suggest it is deliberate, then score each finding's probability of being real. Nothing is dropped.
7. `suppress.py`: mark findings suppressed (inline comments, `.permiscope.json`) or baselined. Nothing is dropped.
8. `graph.py`, `compliance.py`, `assess.posture()`, `assess.agentic_delta()`: build the summaries the reports show.

`goldfish.py` re-examines findings afterwards to look for counter-evidence, and `diff.py` compares two scans.

## Constraints

These are enforced by tests or CI, or are product promises. Don't break them to make a change easier.

1. **Standard library only, Python 3.9 syntax.** No third-party imports anywhere under `plugins/`. CI tests 3.9 and 3.14 on Linux plus 3.14 on macOS and Windows, and ruff targets 3.9.
2. **Read-only and offline.** Never execute or import the scanned project's code, and never open network connections (`test_engine_makes_no_network_calls`). `git` is the only subprocess. Write files only for `-o`, `--briefs-dir`, and `baseline`.
3. **Redact everything printed.** Build findings with `ctx.finding(...)`, which redacts snippets, messages, and evidence. Anything else that prints source text goes through `redact.redact_line`.
4. **Rule ids are permanent.** `PSC-<AREA>-NNN` ids appear in users' suppressions and baselines. Never renumber or reuse one.
5. **No compliance claims.** Say a finding is relevant to a control or supports evidence for it, never that code is compliant or certified. `test_no_compliance_overclaim_phrases` and the site tests check this.
6. **Evidence and confidence.** Each finding says what was seen, at what confidence, and what was assumed (`assumptions`). Prefer lowering confidence to guessing.
7. **stdout for data, stderr for diagnostics.** Exit codes: `0` ok, `1` gate failed, `2` usage error, `3` internal error. Usage errors must say how to fix the problem.
8. **The agent brief has a fixed budget.** `--format agent` stays under 30,000 characters, never cuts a finding in half, and always keeps the instructions and coverage limits (`tests/test_reports.py`).
9. **Naming.** Call the project "Permiscope" in running text. Use "Permit Permiscope" in titles, page headers, and the logo, and "Permiscope by Permit.io" in plugin and marketplace listings (`tests/test_distribution.py`, `tests/test_skill.py`) until the name is final. [`assets/brand/`](assets/brand/README.md) has the logo, colours, and type.
10. **The HTML report loads nothing.** No external URLs, inline `style` or `on*` attributes, or report data inside the script: data goes in the markup, escaped with `_e`. The CSP pins the inline CSS and JS by hash, and `html.check()` must pass before the CLI writes a page (`tests/test_html.py`).

## Generated files

Don't edit these by hand. Regenerate them with `make docs` and commit the result.

| File | Generated from | Regenerate after changing |
|---|---|---|
| `docs/rules.md` | `permiscope rules --format md` | rule metadata |
| `site/src/data/*.json` | `site/scripts/export_data.py` | rules, CLI help, reporters, examples, `reports/`, catalog |
| `site/src/content/docs/docs/reference/rules/*.md` | same | rule metadata |
| `site/src/content/docs/docs/project/changelog.md` | same, from `CHANGELOG.md` | `CHANGELOG.md` |
| `site/public/samples/permiscope-report.html` | same, the HTML report of `examples/vulnerable-express-api` | reporters, rules, that example |

The site data must be generated with Python 3.12, because `cli.json` embeds argparse help and its layout changes between Python versions. CI checks the data with 3.12, and `export_data.py` warns when run with another version.

## Common tasks

### Add or change a rule

1. Add a function decorated with `@rule(RuleMeta(...))` to the matching `rules/<area>.py`, using the next free id in that area. Fill in `verify` (what a reviewer checks to confirm it) and `tests` (the negative tests that prove a fix). `tests/test_rules_framework.py` checks the metadata: ids numbered without gaps, complete sentences, standards and topics that resolve, and an `agentic_impact` on agentic and MCP rules.
2. Add a positive case and a near-miss negative case to `tests/test_rules_<area>.py`. Use `scan_files({...})` from `tests/helpers.py` and assert with `hits(result, "PSC-…")`.
3. Plant it in a `vulnerable-*` example and add the label to that app's `expected.json`; `tests/test_examples.py` fails while any rule is planted nowhere. Then run `make eval`. Recall and precision are 100% on every app today. The eval fails below 90% recall, below 80% precision, or on any finding in a secure twin, but explain any drop in the pull request.
4. Run `make docs`, then add a line to `CHANGELOG.md` under "Unreleased".

### Fix a false positive or a missed finding

```bash
python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py scan <app> --rule PSC-AUTHZ-001 --format json   # the finding, with evidence and assumptions
python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py discover <app> --format json                    # how each entrypoint was classified
python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py goldfish <app> --rule PSC-AUTHZ-001             # deterministic counter-evidence
```

Most false positives come from extraction, where an entrypoint's authentication or authorization was classified as `none` or `unknown` when it is enforced. Fix the extractor or `signals.py` rather than special-casing the rule. Reduce the case to a minimal fixture in the matching `tests/test_extract_*.py` or `tests/test_rules_*.py` first, and confirm it fails before you fix it.

When the finding is accurate but usually harmless in context (an admin-only route, a capability URL, a test double, a placeholder value), add a signal to `screening.py` instead of suppressing the finding. Screening only lowers `probability`; it never hides a finding.

### The probability model

`probability.py` scores every finding with coefficients from the generated `calibration.py`, and `reports/calibration.json` holds the aggregate fit metrics. Both are written by `scripts/calibrate.py` from a labelled dataset of judged real-world findings that stays private; the example apps join the fit automatically. Don't edit either file by hand. A new rule or screening signal gets no coefficient of its own until the model is refitted, so it falls back to its kind and confidence. `tests/test_probability.py` checks that every rule scores strictly between 0 and 1, that every fitted signal still exists in `screening.py`, and that the review-combination weights are not negative.

### Support a new framework or library

- Add the package to `LIBRARIES` in `catalog.py` so the inventory and the site's stack list include it.
- Teach `extract_js.py` or `extract_py.py` its routing and middleware patterns, with fixtures in `tests/test_extract_js.py` or `tests/test_extract_py.py`.
- Add a labelled example pair under `examples/` when the framework has distinct authorization idioms. [`examples/README.md`](examples/README.md) has the steps; a finding on the secure twin is an engine false positive to fix, not something to work around in the example.

### Change CLI flags or output

Update `cli.py`, the tests in `tests/test_cli.py` or `tests/test_reports.py`, `README.md`, and the command lists in `SKILL.md` and the site's reference pages, then run `make docs`. `tests/test_skill.py` parses every documented `permiscope …` command, so a renamed flag fails the tests until the docs match.

### Change the HTML report

Edit `report/html.py` and `report/html_assets.py`, then render an example and open it in a browser, in both themes:

```bash
python3 plugins/permiscope/skills/permiscope/scripts/permiscope.py scan examples/vulnerable-express-api --format html -o /tmp/report.html
```

Run `make docs` to refresh the sample on the site. Changing the CSS or JS changes their CSP hashes, which `render` recomputes, so never hand-edit a rendered page. If you add a new interactive control, make the page still read correctly with JavaScript off.

### Change CI, the hooks, or the release workflow

- Job names are required checks, so don't rename one. A new CI job goes into the `needs` of the `CI` job, with its own `permissions`, a `timeout-minutes`, and a versioned runner image.
- Pin every action to a commit with its release in a comment, and every hook the same way with `# frozen:`. Dependabot moves both.
- Type errors fail the `ty` hook. The `[[tool.ty.overrides]]` lists in `pyproject.toml` name the files that broke a rule before the check was added; remove a file once it passes, and add none.
- Developer tools go in `pyproject.toml`'s `dev` group and `uv.lock` (`uv lock`), never under `plugins/`.
- Logic longer than a few lines goes in `.github/scripts/`, in standard-library Python, with tests in `tests/test_workflows.py`. A check that found nothing to look at has to fail.
- Build a fake credential from two strings, or list its value in `.gitleaks.toml`; CI scans every commit of a pull request.

### Change configuration keys

Update `config.py`, the JSON Schema in `plugins/permiscope/skills/permiscope/assets/permiscope-config.schema.json` that editors use, and the site's configuration guide. Add the new key to the `VALID` and `INVALID` cases in `tests/test_config.py`, whose `Schema` test fails when the schema and the loader disagree.

### Release

Run `make version V=X.Y.Z`. `scripts/set_version.py` writes the version everywhere it is recorded, moves the documented `permitio/permiscope@v…` and pre-commit `rev:` pins, and dates the "Unreleased" section of `CHANGELOG.md`; then the target runs `make docs`. Don't bump versions by hand: `tests/test_distribution.py` fails when any recorded version or pin disagrees with `__version__`. Pushing the `vX.Y.Z` tag runs `.github/workflows/release.yml`. [`RELEASING.md`](RELEASING.md) has the full steps.

## Before you open a pull request

- `make check` passes.
- New behavior has a test, including a negative case for a new rule.
- Generated files were regenerated, not edited.
- `CHANGELOG.md` has a line under "Unreleased" for anything users will notice.
- User-facing text follows constraints 5 and 9.

`docs/design/` holds the original design and implementation plans. They are history, so check the code before relying on them.
