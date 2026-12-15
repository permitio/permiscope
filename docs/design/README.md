# Design history

These documents record how Permiscope was planned. They are kept for context and are not maintained, so they may describe names, commands, file paths, or test counts that have since changed.

| Document | What it is |
|---|---|
| [`design.md`](design.md) | The original product design, written before the project was named Permiscope |
| [`dev-plan.md`](dev-plan.md) | The implementation plan for the first version, task by task |
| [`continuation-plan.md`](continuation-plan.md) | The follow-up plan that added the compliance mappings, the Goldfish review, and the dogfood reports |
| [`policy-and-tokens-plan.md`](policy-and-tokens-plan.md) | The 0.4 plan that added the policy-quality and token-hygiene rule areas |

For how Permiscope works today, read the code and these instead:

- [`AGENTS.md`](../../AGENTS.md): the contributor guide, covering commands, architecture, and conventions
- [`docs/rules.md`](../rules.md): the rule catalog, generated from the engine
- [`docs/research.md`](../research.md): the verified external facts the rules and mappings rely on
- [`plugins/permiscope/skills/permiscope/SKILL.md`](../../plugins/permiscope/skills/permiscope/SKILL.md): the review workflow that assistants follow
