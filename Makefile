# Shortcuts for the commands CI runs. Each target prints the command it runs, so you can copy it when make is unavailable.

PYTHON ?= python3
# The uv that uv.lock pins, whichever uv (or pipx) is installed: an older one cannot read the lockfile.
UV_PIN := $(shell sed -n 's/^  "\(uv==.*\)",$$/\1/p' pyproject.toml)
UV ?= $(shell { command -v uvx >/dev/null 2>&1 && echo "uvx --no-config --from $(UV_PIN) uv"; } || echo "pipx run $(UV_PIN)")
# The developer tools at the versions in uv.lock.
TOOLS = $(UV) run --locked
# src/data/cli.json embeds argparse help, whose layout varies by Python version; CI generates it with 3.12.
SITE_PYTHON ?= $(shell command -v python3.12 || echo "$(UV) run --no-project --python 3.12 python")
PERMISCOPE = $(PYTHON) plugins/permiscope/skills/permiscope/scripts/permiscope.py
PLUGIN_DIST ?= dist/plugin
# With the commit's time, in UTC, so that a commit always gives the same archives.
ARCHIVE = TZ=UTC git archive --mtime="$$(git log -1 --format=%cI)"

.DEFAULT_GOAL := help
.PHONY: help test coverage eval lint fix hooks docs check site site-dev version plugin-archives

help: ## List the targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  make %-16s %s\n", $$1, $$2}'

test: ## Run the unit tests
	$(PYTHON) -m unittest discover -s tests -t .

coverage: ## Run the unit tests and list the least-covered engine modules (needs uv or pipx)
	$(TOOLS) coverage run --source=plugins/permiscope/skills/permiscope/scripts/permiscope -m unittest discover -s tests -t .
	$(TOOLS) coverage report --skip-covered --sort=cover

eval: ## Measure recall and precision on the labelled apps in examples/
	$(PYTHON) tests/eval_examples.py

lint: ## Run every hook in .pre-commit-config.yaml on every file (needs uv or pipx)
	$(TOOLS) prek run --all-files

fix: ## Apply the safe lint fixes
	$(TOOLS) ruff check --fix .

hooks: ## Run the hooks before each of your commits
	$(TOOLS) prek install

docs: ## Regenerate docs/rules.md and the site data after changing rules, CLI help, reporters, examples, reports, or CHANGELOG.md
	$(PERMISCOPE) rules --format md > docs/rules.md
	cd site && $(SITE_PYTHON) scripts/export_data.py

check: lint test eval ## Run everything CI runs except the site build
	cd site && $(SITE_PYTHON) scripts/export_data.py --check

site: ## Lint, type-check, and build the site, and check its internal links (needs Node.js; site/.node-version is what CI uses)
	cd site && npm ci && npm run build

site-dev: ## Serve the site at http://localhost:4321
	cd site && npm run dev

plugin-archives: ## Package plugins/permiscope from the last commit, as Gemini CLI release assets (the .zip is also the OpenAI upload), plus the skill alone for the Claude apps
	mkdir -p $(PLUGIN_DIST)
	$(ARCHIVE) --format=tar.gz -o $(PLUGIN_DIST)/linux.permiscope.tar.gz HEAD:plugins/permiscope
	$(ARCHIVE) --format=tar.gz -o $(PLUGIN_DIST)/darwin.permiscope.tar.gz HEAD:plugins/permiscope
	$(ARCHIVE) --format=zip -o $(PLUGIN_DIST)/win32.permiscope.zip HEAD:plugins/permiscope
	$(ARCHIVE) --format=zip --prefix=permiscope/ -o $(PLUGIN_DIST)/permiscope-skill.zip HEAD:plugins/permiscope/skills/permiscope

version: ## Release prep: make version V=0.3.1 sets the version and doc pins, dates CHANGELOG.md, and runs make docs
	@test -n "$(V)" || { echo "usage: make version V=0.3.1"; exit 2; }
	$(PYTHON) scripts/set_version.py $(V)
	$(MAKE) docs
