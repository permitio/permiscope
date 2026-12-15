# Listing Permiscope in marketplaces and directories

The plan for getting Permiscope by Permit.io listed wherever developers look for coding-assistant skills, plugins, and security tools. Researched on 2026-11-18. These programs change month to month, so reread the linked page before each submission. Facts come from each program's own documentation unless marked *(secondary)* or *(unverified)*.

Nearly everything here waits on the repository being public ([`going-public.md`](going-public.md)).

## Status on 2026-12-14

The repository was recreated on 2026-12-14. On 2026-12-15 Permit decided to make it public and publish wherever possible, starting with release 0.5.0. Until Anthropic's directory accepts the plugin, the Claude apps install the skill from the release's `permiscope-skill.zip`.

- **Name clash.** An unrelated project ("Permiscope", a governance sidecar) owns `permiscope` on PyPI (since 2026-12-01) and on npm (since 2026-02-02). Our PyPI distribution is `permit-permiscope`; the command it installs is still `permiscope`. Nothing here publishes to npm: `npx skills add` installs the skill from GitHub.
- **Rechecked:** Anthropic's portal steps and private-repository rules, OpenAI's skills-only package rules, and Cursor's manual review queue still match what is written below.
- **Anthropic validator, run 2026-12-15 on `main` @ 7256ead from a personal (unverified) claude.ai org:** one blocking issue, because the directory takes scripts (`permiscope.py` and the engine) only from a **Verified organization**. Submit from a Verified Permit.io org. It also flagged as "will be refused" the engine's own detection patterns: example hosts and `${ENV}` strings in `redact.py`, `rules/authn.py`, and `rules/tokens.py`, and `rules/authz.py` read as an image. These are false positives from a scanner that contains attack patterns; appeal them with that explanation. Warnings about download-and-run text and credential names in `references/*.md` don't block a first version. The missing icon is fixed by `.claude-plugin/icon.png`.
- **The site is live** at `https://permiscope.permit.io`, so every manifest's `homepage`, the Codex `websiteURL`, and the Codex `privacyPolicyURL` point at it now.


## Summary

| Wave | When | Targets | Effort |
|---|---|---|---|
| 0. Prerequisites | Before the switch | The plugin folder and manifests (done), the listing kit, accounts | Hours |
| 1. Automatic | The day the repository is public | skills.sh, Gemini CLI gallery, PyPI, GitHub Marketplace, crawled directories | Hours |
| 2. First-party marketplaces | Week 1 | Anthropic, OpenAI, Cursor, Awesome Copilot (VS Code and Copilot), Kiro; Junie docs | One form each, then reviews of days to weeks |
| 3. Community and security catalogs | Weeks 1 to 4 | cursor.directory, claudemarketplaces.com, MCP Market, LobeHub, aitmpl, awesome-claude-code, OWASP pages, AI-security lists | One form or pull request each |
| 4. Gated lists | When stars and age allow | VoltAgent, heilcheng, travisvn, ComposioHQ, awesome-codex-plugins, analysis-tools-dev, pre-commit | One pull request each |
| Launch | The week of wave 2 | Show HN, Product Hunt | One day |

## Wave 0: prerequisites

### The plugin folder (done)

`plugins/permiscope/` is the plugin. It holds the skill (`skills/permiscope/`), a short `README.md` that says what the skill runs and that it makes no network calls, a copy of `LICENSE`, the icons, and every manifest. The marketplace files at the repository root (`.claude-plugin/`, `.cursor-plugin/`, `.agents/plugins/`) point their plugin `source` at it, and `skills.sh.json` points the skills CLI there.

Before the move, installs and directory checks saw the whole repository: 523 files, two reports over 256 KiB, and the deliberately planted credentials and vulnerabilities in `examples/`. Anthropic's directory holds a plugin with more than 512 files or a non-image file over 256 KiB for a reviewer, and blocks "real credentials in every file, documentation and examples included" ([pre-submission checklist](https://claude.com/docs/plugins/pre-submission-checklist)). The security scanners on skills.sh, cursor.directory, and aitmpl read every file too.

`test_plugin_folder_fits_directory_limits` keeps the folder within Anthropic's limits. Checked on 2026-11-18 from a local marketplace: Claude Code and Codex install the plugin folder alone (76 files, 1.4 MB), the skills CLI finds the one skill, `gemini extensions validate` and `install` accept it, and `claude plugin validate plugins/permiscope --strict` passes. Cursor's marketplace resolution follows the same `source` path, but wasn't installed *(unverified)*.

### `plugin.json` (Agent Plugins 1.0, done)

[Agent Plugins 1.0](https://agent-plugins.org/specification) is the open plugin format that GitHub published on 2026-08-06 with AWS, Anysphere, Microsoft, OpenAI, and Vercel. VS Code, Copilot CLI, and the Copilot app read it ([GitHub changelog](https://github.blog/changelog/2026-08-12-agent-plugins-1-0-in-vs-code-copilot-cli-and-the-copilot-app/)), Cursor reads it as an "Agent Plugin" ([Cursor plugins reference](https://cursor.com/docs/reference/plugins)), and Awesome Copilot and Kiro require it. Skills are discovered from `skills/` automatically, and the schema is closed, which `test_agent_plugins_manifest_uses_only_spec_fields` checks.

`plugins/permiscope/plugin.json` is the manifest, versioned by `set_version.py`. Cursor's docs don't say which manifest wins when `plugin.json` and `.cursor-plugin/plugin.json` both exist *(unverified)*; both point at the same skill.

### `gemini-extension.json` (done)

Gemini CLI loads skills from the extension's `skills/` folder ([reference](https://geminicli.com/docs/extensions/reference/)), and needs `gemini-extension.json` at the root of the repository or of a release archive ([releasing](https://geminicli.com/docs/extensions/releasing/)). The repository root isn't the plugin, so each release attaches the plugin folder as `linux.permiscope.tar.gz`, `darwin.permiscope.tar.gz`, and `win32.permiscope.zip` (`make plugin-archives`). Gemini CLI installs a release from the asset whose name starts with the user's platform; it ignores a generic asset when a release has more than one, and ours also carry the wheel and sdist.

The gallery crawls public repositories with the topic `gemini-cli-extension` daily. Its docs accept the manifest in "the release archive", but whether the crawler reads platform-named assets isn't documented *(unverified)*. Check the gallery a day after the first public release.

### Listing kit

Write the copy once and reuse it. Every field respects the [naming rules](../../AGENTS.md#constraints): "Permiscope by Permit.io" where the maker should be visible, no compliance claims, and no comparisons with other products (OpenAI's [guidelines](https://developers.openai.com/plugins/plugin-guidelines) forbid them, along with pricing language such as "free").

| Field | Text | Used by |
|---|---|---|
| Display name | Permiscope by Permit.io | All |
| Identifier | `permiscope` | All manifests |
| Subtitle, 30 characters or fewer | Review auth and agent access | OpenAI (`shortDescription`) |
| Tagline, 60 characters or fewer | Find missing access checks before AI agents call your APIs | Product Hunt, Marketplace |
| Short description | Reviews authentication, authorization, tenant isolation, and AI agent and MCP access in TypeScript, JavaScript, and Python code. Local, read-only, and cited to the line. | Directories, awesome lists (trim to their limits) |
| Long description | `longDescription` in `.codex-plugin/plugin.json`, plus one sentence that the scanner needs a local checkout and Python 3.9 or later, because the OpenAI and Anthropic directories also serve ChatGPT and claude.ai, where there is no repository to scan | OpenAI, Anthropic |
| Starter prompts | The three `defaultPrompt` entries in `.codex-plugin/plugin.json` | OpenAI, Codex |
| Category | Developer Tools; Security where offered | All |
| Icon | `plugins/permiscope/assets/permiscope-icon.svg` (square, 64 by 64 view box) and `permiscope-icon.png` (512 by 512) | All |
| Screenshots | `assets/screens/report-summary-{light,dark}.png`; Product Hunt also needs 1270 by 760 | Directories, Product Hunt |
| Privacy policy | `https://permiscope.permit.io/docs/project/privacy/` | OpenAI, Kiro, Anthropic data-handling answers |
| Support | [`SUPPORT.md`](../../SUPPORT.md) and `support@permit.io` | OpenAI, Kiro |

`homepage` in every plugin manifest and `websiteURL` in `.codex-plugin/plugin.json` point at the site.

### Accounts

| Program | Who submits | Needs |
|---|---|---|
| Anthropic directory | An Owner of Permit's claude.ai Team or Enterprise organization | A paid plan, and a GitHub account connected on claude.ai that can push to the repository |
| OpenAI directory | An owner of Permit's OpenAI Platform organization, or a member with Apps Management Write | Business verification as Permit.io, so the listing shows the company |
| Cursor Marketplace | Any Cursor account | — |
| GitHub Marketplace | An organization owner | Two-factor authentication and the Marketplace Developer Agreement |
| PyPI | A Permit maintainer | A pending trusted publisher (`RELEASING.md`) |
| Community forms and lists | A person, not an automation | Several lists reject AI-written submissions; heilcheng requires disclosing an agent |

## Wave 1: automatic, the day the repository is public

**skills.sh.** The leaderboard behind `npx skills add` lists skills automatically from anonymous install telemetry. There is no submission. The CLI sends repository identifiers only for repositories GitHub confirms are public ([telemetry](https://github.com/vercel-labs/skills/blob/main/docs/troubleshooting.md#telemetry)), so installs made while the repository is private never count. Each skill page shows security verdicts from Gen, Socket, and Snyk ([audits](https://skills.sh/audits)). After the first public installs, add the badge `[![skills.sh](https://skills.sh/b/permitio/permiscope)](https://skills.sh/permitio/permiscope)` to the README. The "Official" list is curated with no documented process; request it once there is traction.

**Gemini CLI gallery.** Add the topic `gemini-cli-extension`. The crawler picks up tagged repositories daily; see the caveat under wave 0. Users install with `gemini extensions install https://github.com/permitio/permiscope`, which downloads the release's plugin archive.

**PyPI.** `permit-permiscope` was unregistered on 2026-12-14 (`permiscope` is taken; see the status above). A pending trusted publisher doesn't reserve the name ([PyPI docs](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/)), so publish on the first release after the switch.

**GitHub Marketplace.** On the first public release, tick "Publish this release to the GitHub Marketplace", with Security as the primary category and Code quality second. The name "Permiscope by Permit.io" is free, `shield` and `purple` are valid branding, and repositories with other content and workflows are listed today ([publishing docs](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace)). Tick it again on every release.

**Crawled directories.** SkillsMP, buildwithclaude.com, and claude-plugins.dev index public GitHub repositories on their own. claude-plugins.dev's site was down on 2026-11-18. agentskill.sh also takes a [submission](https://agentskill.sh/submit) and syncs daily.

## Wave 2: first-party marketplaces, week 1

### Anthropic directory (Claude Code, claude.ai, and Cowork)

- **How:** the developer portal at claude.ai/directory/manage, then Submit new, then Plugin bundle. Enter `permitio/permiscope`, the plugin path `plugins/permiscope`, and the branch or tag to track, select Validate, fix blocking findings, check the listing details (read from `plugin.json` and the README), answer the data-handling questions, and accept the compliance acknowledgements ([submit your plugin](https://claude.com/docs/plugins/submit)). The repository can be private while you validate, and must be public before the listing goes live.
- **Don't** open a pull request to `anthropics/claude-plugins-official`. It isn't monitored, and its `marketplace.json` is being phased out for third-party plugins ([repository](https://github.com/anthropics/claude-plugins-official)).
- **Expect:** a security scan after submission and on each new version. Describe in the plugin README everything the skill runs: the bundled Python scanner, `git` to list files, and no network calls.
- **Check first:** `claude plugin validate plugins/permiscope --strict` and `claude plugin validate . --strict` (the marketplace) pass on `main`.
- **Keep:** `.claude-plugin/marketplace.json`, which still serves `/plugin marketplace add permitio/permiscope` and JetBrains Junie.

### OpenAI directory (ChatGPT and Codex)

- **How:** the plugin submission portal on the OpenAI Platform. Upload the release's `win32.permiscope.zip`, which is the plugin folder (`make plugin-archives` builds it too), as a skills-only plugin, resolve the automated findings, including skill scans, then submit for review with the policy attestations, and publish once approved ([submission](https://developers.openai.com/plugins/deploy/submission)).
- **Limits already met:** a subtitle of 30 characters or fewer, `composerIcon` and `logo`, at most three starter prompts of 128 characters each, and HTTPS listing URLs. `test_codex_listing_fits_directory_limits` keeps them met.
- **Choose in the dashboard:** the category. The manifest says "Coding" for local Codex marketplaces; the directory's list includes "Developer Tools".
- **Updates:** changes to the skill or metadata need a new ZIP and a new review.

### Cursor

- **Official marketplace:** submit the repository at [cursor.com/marketplace/publish](https://cursor.com/docs/reference/plugins). Review is manual, with no status page, and follow-up is by email. Updates don't sync from GitHub: email `marketplace-publishing@cursor.com` with the plugin name, repository, and commit to republish *(secondary: Cursor staff on the forum, 2026-09 and 2026-10)*.
- **cursor.directory:** the community marketplace, which Cursor staff recommend for most plugins because it is faster and self-managed *(secondary)*. Submit at [cursor.directory/plugins/new](https://cursor.directory/plugins/new). Every submission is read by an automated safety review, and flagged plugins stay hidden.

### GitHub Copilot: Awesome Copilot

Awesome Copilot is a default plugin marketplace in VS Code and Copilot CLI, with no setup ([plugins](https://github.com/github/awesome-copilot/blob/main/docs/README.plugins.md)).

- **How:** open the external plugin issue form. Don't edit `plugins/external.json` directly ([contributing](https://github.com/github/awesome-copilot/blob/main/CONTRIBUTING.md)). The form asks for the repository, the plugin path (`plugins/permiscope`), a release tag, the full 40-character commit SHA, the version, the license, author, homepage, and keywords.
- **Gates:** an Agent Plugins 1.0 `plugin.json` at the plugin root, which overrides legacy manifests; `vally lint`, including Agent Skills compliance; an install smoke test through Copilot CLI; and the submitted version matching the manifest. A maintainer approves.
- **Until then:** VS Code installs from source with **Chat: Install Plugin from Source** and the repository URL. Add that to the installation docs once tested.

### Kiro

Kiro's powers registry takes Agent Plugins packages from public GitHub repositories at [kiro.dev/powers/submit](https://kiro.dev/powers/submit/) and gets in touch if the power fits. It requires `$schema`, `name`, `version`, `description`, `author.name`, `keywords`, and `license` in `plugin.json`, and a README that links a privacy policy and a support contact. The README links both today.

### JetBrains Junie

Junie's built-in marketplace is curated by JetBrains, with no submission path. Junie reads `.claude-plugin/marketplace.json` from any repository ([extensions](https://junie.jetbrains.com/docs/junie-cli-extensions.html)), so users can run `/extensions`, add `permitio/permiscope` as a marketplace, and install. Test it, then add it to the installation docs.

### Others

Windsurf, OpenCode, Amp, Factory, Cline, Goose, and OpenHands read Agent Skills folders, but none had a third-party directory on 2026-11-18. They are reached through `npx skills add` and the manual install.

## Wave 3: community directories and security catalogs, weeks 1 to 4

| Where | How | Notes |
|---|---|---|
| [claudemarketplaces.com](https://claudemarketplaces.com/submit) | Free form with GitHub sign-in | Ranks skills by skills.sh installs; list both the skill and the marketplace |
| [MCP Market skills](https://mcpmarket.com/submit) | Form | Reviewed for inclusion |
| [LobeHub skills](https://lobehub.com/skills) | "Submit Skill" or `@lobehub/market-cli` | Organization repositories need push access *(secondary)* |
| [aitmpl.com](https://github.com/davila7/claude-code-templates/blob/main/CONTRIBUTING.md) | Pull request adding a `source.json` pinned to a full commit SHA | Runs `claude plugin validate`, a SkillSpector scan where high or critical blocks, and a human review for skills that run code; each release needs a pull request to bump the SHA |
| [hesreallyhim/awesome-claude-code](https://github.com/hesreallyhim/awesome-claude-code/blob/main/CONTRIBUTING.md) | Issue form only, submitted by a person | Needs 14 days since the first commit with active development, or 100 stars |
| [OWASP Source Code Analysis Tools](https://owasp.org/www-community/Source_Code_Analysis_Tools) | Pull request to `_data/tools.json` in OWASP/www-community | `type: ["SAST"]`, `license: "Open Source"`; no star threshold |
| [OWASP Free for Open Source Application Security Tools](https://owasp.org/www-community/Free_for_Open_Source_Application_Security_Tools) | Pull request to that page | Under "Security Tools Built into DevOps/CI Environments" |
| [OWASP GenAI Security Solutions Landscape](https://genai.owasp.org/solution-submission-agentic/) | The agentic solution form | Updated quarterly; map coverage to the OWASP Top 10 for Agentic Applications from the rule metadata |
| [ottosulin/awesome-ai-security](https://github.com/ottosulin/awesome-ai-security) | Pull request | Its "Agentic AI Security Skills" section lists comparable skills |
| [scadastrangelove/awesome-ai-security-tools](https://github.com/scadastrangelove/awesome-ai-security-tools/blob/main/CONTRIBUTING.md) | Pull request to `data/sections.json` | New, low-star repositories may wait in `WATCHLIST.md` |

## Wave 4: lists with star or age gates

| List | Gate |
|---|---|
| [travisvn/awesome-claude-skills](https://github.com/travisvn/awesome-claude-skills/blob/main/CONTRIBUTING.md) | 10 stars; rejects AI-assisted submissions |
| [heilcheng/awesome-agent-skills](https://github.com/heilcheng/awesome-agent-skills/blob/main/AGENTS.md) | 20 stars, and the repository created more than 14 days earlier |
| [VoltAgent/awesome-agent-skills](https://github.com/VoltAgent/awesome-agent-skills/blob/main/CONTRIBUTING.md) | "Real community usage" |
| [ComposioHQ/awesome-claude-skills](https://github.com/ComposioHQ/awesome-claude-skills/blob/master/CONTRIBUTING.md) | A real use case, tested in Claude.ai, Claude Code, and the API |
| [hashgraph-online/awesome-codex-plugins](https://github.com/hashgraph-online/awesome-codex-plugins/blob/main/CONTRIBUTING.md) | Their scanner scores 75 or more; it wants Actions pinned to commit SHAs |
| [analysis-tools-dev/static-analysis](https://github.com/analysis-tools-dev/static-analysis/blob/master/CONTRIBUTING.md) | Public for 6 months, 20 stars, more than one human contributor |
| [pre-commit hooks page](https://pre-commit.com/hooks.html) | Now a hand-picked "featured hooks" list for popular tools; the `all-repos.yaml` route was removed |
| [OpenSSF Best Practices badge](https://www.bestpractices.dev/en/criteria/0) | Self-certified; worth doing once public, as a credibility signal rather than a listing |

Publishing a fresh history (see [`going-public.md`](going-public.md#1-decisions)) restarts the age clocks above, which delays awesome-claude-code and heilcheng by about two weeks.

## Launch

- **Show HN** ([rules](https://news.ycombinator.com/showhn.html)): something people can try without signing up, posted by the people who built it, who stay to answer. Once, at the public launch.
- **Product Hunt** ([product page](https://help.producthunt.com/en/articles/17834537-4-build-your-product-page)): from a person's account, with a name of up to 40 characters, a tagline of up to 60, a description of up to 500, a logo, and at least one 1270 by 760 image. Schedule 1 to 30 days ahead.
- Never ask for upvotes on either.

## Skip

- Smithery stopped listing skills; it is an MCP directory again after 2026-10-31.
- Glama lists MCP servers only, and Permiscope isn't one.
- awesome-cursorrules and composio-community/awesome-codex-skills copy content into their repositories, and paragonie/awesome-appsec and awesome-mcp-security are stale.

## After each release

| Listing | What to do |
|---|---|
| Anthropic directory | Nothing if it tracks the `plugin` branch; each new version is scanned and may be held for review. Raise `version` every release. |
| OpenAI directory | Upload a new ZIP and submit it for review |
| Cursor Marketplace | Email `marketplace-publishing@cursor.com` with the new commit |
| Awesome Copilot | Update the pinned tag and SHA through the maintainers' process *(unverified)* |
| aitmpl | A pull request that bumps the pinned SHA |
| GitHub Marketplace | Tick "Publish to the GitHub Marketplace" on the release |
| Gemini CLI, skills.sh, PyPI, crawled directories | Automatic |

Once the first listings exist, add this table to [`RELEASING.md`](../../RELEASING.md).

## Measuring

Permiscope has no telemetry and will keep it that way, so measure from the outside: GitHub stars, clones, and referrers (Insights, Traffic); skills.sh install counts; PyPI downloads from pypistats.org; repositories that use the Action (dependency graph); and the install counts that the Anthropic, OpenAI, and Cursor dashboards show publishers, where they do.

## Repository changes

| Change | Status |
|---|---|
| Codex listing within the OpenAI limits, with `composerIcon` | Done |
| `claude plugin validate --strict` passes (`CLAUDE.md` moved to `.claude/`) | Done |
| A privacy statement that covers data, recipients, retention, and controls | Done |
| `SUPPORT.md` and a scoped `SECURITY.md` | Done |
| `plugins/permiscope/` and marketplaces that point at it | Done |
| `plugin.json` (Agent Plugins 1.0) | Done |
| `gemini-extension.json` and the release's plugin archives | Done |
| Plugin `homepage` and Codex `websiteURL` on the site | Done |
| Topics, including `agent-skills`, `claude-code-plugin`, `codex-plugin`, `cursor-plugin`, and `gemini-cli-extension` | To do again: the recreated repository has no description or topics, and its homepage still points at the Vercel preview |
| PyPI distribution renamed to `permit-permiscope` | Done |
| skills.sh badge, PyPI badge, `pipx install permit-permiscope` | To do, wave 1 |
| Installation docs for VS Code, Gemini CLI, Kiro, and Junie | To do, after testing each |
| Pin third-party Actions to commit SHAs | Optional; awesome-codex-plugins scores it |
