---
title: Contributing
description: Set up Permiscope for development, add or change rules, evaluate accuracy on the labelled fixtures, and work on this documentation site.
---

Permiscope is maintained by [Permit.io](https://www.permit.io) and welcomes contributions: new framework extractors, rules, fixtures, documentation, and bug reports. The canonical guide is [`CONTRIBUTING.md`](https://github.com/permitio/permiscope/blob/main/CONTRIBUTING.md) in the repository. [`AGENTS.md`](https://github.com/permitio/permiscope/blob/main/AGENTS.md) goes deeper into the scan pipeline, the constraints the tests enforce, and step-by-step recipes, and coding agents read it automatically.

## Set up

```bash
git clone https://github.com/permitio/permiscope
cd permiscope
make test     # python3 -m unittest discover -s tests -t .
make eval     # python3 tests/eval_examples.py
make check    # lint, tests, evaluation, and site data freshness, as CI runs them
```

The engine uses only the Python 3.9+ standard library, so the engine, the tests, and the evaluation need nothing installed, and contributions to `plugins/permiscope/skills/permiscope/scripts/` must keep it that way. The other targets need tools: `make lint` and `make check` run linters through uv or pipx, the site data check needs Python 3.12, and `make site` needs Node.js. `make help` lists every target and the command it runs.

## Repository layout

| Path | Contents |
|---|---|
| `plugins/permiscope/skills/permiscope/` | The Agent Skill: `SKILL.md`, topic references, assets, and the engine under `scripts/permiscope/` |
| `tests/` | Unit tests and the fixture evaluation harness |
| `examples/` | Five labelled vulnerable apps with `expected.json`, and their secure twins ([index](https://github.com/permitio/permiscope/blob/main/examples/README.md)) |
| `reports/` | Dogfood scan and Goldfish reports |
| `site/` | This website (Astro + Starlight) |
| `plugins/permiscope/` | The plugin that installs receive: the skill and a manifest for each assistant |
| `.claude-plugin/`, `.cursor-plugin/`, `.agents/`, `skills.sh.json` | Marketplace files that point at the plugin |
| `action.yml`, `.pre-commit-hooks.yaml` | GitHub Action and pre-commit hook |

## Add or change a rule

1. Add the metadata and implementation under `plugins/permiscope/skills/permiscope/scripts/permiscope/rules/`, with a permanent `PSC-<AREA>-NNN` id.
2. Add positive and negative cases to the matching `tests/test_rules_*.py`.
3. If the rule covers a pattern a fixture should exercise, plant it in a `vulnerable-*` example, list it in that example's `expected.json`, and make sure the secure twin stays clean.
4. Run `make docs` to regenerate the rule catalog in `docs/rules.md` and the site data (below).

Rule pages on this site are generated from the registry, so a rule's title, summary, remediation, and standards only need to be written once.

## Measure accuracy

`make eval` scans every labelled fixture. For each one it reports planted bugs found and missed, unexpected findings at medium or high confidence, recall, and precision. It fails, and so does CI, if recall drops below 90%, if precision drops below 80%, or if a secure twin produces any open finding. `tests/test_examples.py` also checks the labels themselves: every label names a real rule and points at text that exists, every open finding on a vulnerable app is a label or a listed extra, every rule is planted in some example, and every vulnerable app has a clean secure twin. The current numbers are on the [Benchmarks](/docs/project/benchmarks/) page.

## Debug a false positive

Most false positives start in extraction: a route's authentication or authorization was classified as `none` or `unknown` even though the code enforces it.

```bash
permiscope scan <app> --rule PSC-AUTHZ-001 --format json   # the finding's evidence and assumptions
permiscope discover <app> --format json                    # how each route was classified
permiscope goldfish <app> --rule PSC-AUTHZ-001             # counter-evidence the engine can find
```

Reduce the case to a minimal fixture in `tests/test_extract_*.py` or `tests/test_rules_*.py`, confirm it fails, then fix the extractor rather than special-casing the rule. If you'd rather report it than fix it, the false-positive issue form asks for the same three outputs.

## Work on the site

The site reads rule text, CLI help, library coverage, sample terminal output, and benchmark numbers from the engine through `site/scripts/export_data.py`. You never copy them by hand.

```bash
cd site
npm ci
npm run sync         # regenerate src/data/*.json, rule pages, and the changelog
npm run dev          # local preview at http://localhost:4321
npm run build        # static build into site/dist, then an internal link check
```

Run `npm run sync` (or `make docs` from the repository root) after changing the engine, CLI, rules, catalog, examples, reports, or `CHANGELOG.md`. Use Python 3.12, as CI does: the CLI reference embeds argparse help, whose layout differs between Python versions. CI runs `npm run sync:check` and fails if the committed data is stale.

Hand-written pages live in `site/src/content/docs/docs/`. Pages that say they're generated are overwritten by `npm run sync`.

## Writing guidelines

- Call the product **Permiscope** in running text. Use **Permit Permiscope** in titles, page headers, and the logo, where the maker should be visible. Plugin and marketplace listings keep **Permiscope by Permit.io** until the name is final ([`assets/brand/`](https://github.com/permitio/permiscope/tree/main/assets/brand)).
- Never claim compliance or certification. Describe evidence and what an assessor would still need.
- Prefer confidence-aware wording: a finding is a candidate until it's verified.
- Lead with vendor-neutral fixes. Mention Permit only where centralized authorization, ReBAC, or agent delegation clearly fits.
- Keep real-world dogfood results aggregate-only on the site. Findings on third-party codebases are unverified candidates, not confirmed vulnerabilities.

## Pull requests

Keep commits focused and include tests for behavior changes. Report security issues privately as described in [`SECURITY.md`](https://github.com/permitio/permiscope/blob/main/SECURITY.md), not in a public issue.
