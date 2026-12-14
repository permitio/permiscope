# Permit Permiscope messaging kit

Positioning, the story, and copy to reuse on the site, in listings, launch posts, and talks. Written for the December 2026 rebrand with April Dunford's positioning canvas (*Obviously Awesome*), the StoryBrand framework, and *Made to Stick* as the method. The visual side is in [`assets/brand/`](../../assets/brand/README.md).

Rules that apply to every line here: no compliance claims ([constraint 5](../../AGENTS.md#constraints)), no invented numbers, quotes, or logos, and no comparisons with named products in marketplace listings (OpenAI's directory forbids them, along with words like "free").

## Positioning

| | |
|---|---|
| **Competitive alternatives** | General SAST scanners, which look for dangerous calls rather than missing checks. Asking a coding assistant "is my auth OK?" with no method and no citations. Manual code review and periodic penetration tests. Doing nothing until a BOLA bug ships |
| **Unique attributes** | Reconstructs how every route, server action, RPC handler, MCP tool, and agent tool authenticates and authorizes, and looks for the check that is absent. Rules written for AI agents and MCP (approval, confused deputy, model-supplied IDs, token passthrough). A zero-context Goldfish reviewer challenges each high-severity finding. Every finding cites `path:line` with evidence, confidence, and a probability. Runs inside the coding assistant as a skill, and in CI. Local, offline, no dependencies, no account |
| **Value** | Find broken access control before an attacker or an agent does. Know what changes when agents start calling your APIs. Trust the findings enough to act on them |
| **Best-fit customers** | Engineering teams shipping multi-tenant SaaS and APIs in TypeScript or Python who are adding AI agents or MCP servers; the AppSec engineer who has to review their authorization |
| **Market category** | Authorization code review: an access-control reviewer for your coding assistant and CI |
| **Relevant trends** | Agents and MCP clients now call production APIs with delegated or shared credentials. Coding assistants write more auth code faster than people review it. Broken access control stays first in the OWASP Top 10 |

**Positioning statement.** For teams shipping APIs that AI agents will call, Permit Permiscope is the open-source authorization code reviewer that finds the access checks your code is missing and cites each one to the line, so you fix real gaps before agents and attackers find them.

## The story

| Beat | Line |
|---|---|
| **Hero** | A developer or security engineer responsible for an app that people, and now agents, act in |
| **Problem (external)** | Access bugs are absences: a query without a tenant filter, an admin route that only checks login, an agent tool that trusts an ID the model chose |
| **Problem (internal)** | You can't tell whether your authorization actually holds, and scanners don't help: they look for what's there |
| **Problem (philosophical)** | Who may do what to which resource should be knowable from the code, not discovered in an incident |
| **Guide** | Permit.io, the authorization company, with empathy ("authorization is hard to see") and authority (OPAL, Permit.io, years of fine-grained access control) |
| **Plan** | 1. Install the skill in your assistant. 2. Ask it to review authentication and authorization. 3. Fix what it cites, with the negative tests it proposes |
| **Call to action** | Direct: install the skill or run `permiscope scan .`. Transitional: open the sample report |
| **Failure avoided** | A cross-tenant data leak, a refund tool an injected prompt can call, an admin route anyone can reach |
| **Success** | You know who can do what, every gap has a `path:line` and a fix, and CI keeps it that way |

## Core lines

- **Headline:** Find the permission check that isn't there.
- **One sentence:** Permiscope reviews authentication, authorization, and AI agent access in your code, cited to the line.
- **Tension line:** Scanners look for what's there. Access bugs are what's missing.
- **Agents line:** Agents call your APIs with credentials they didn't earn.
- **Trust line:** Your code stays on your machine.
- **Retired:** "Your code knows who's logged in. Does it know what they're allowed to do?" A good question, but two sentences, and the new headline says the same in seven words. Keep it for talks.

## Boilerplate

**25 words.** Permit Permiscope is an open-source skill and CLI from Permit.io that finds missing authentication and authorization checks in TypeScript, JavaScript, and Python code, cited to the line.

**50 words.** Permit Permiscope finds the permission checks your code is missing. It maps every route, server action, MCP tool, and agent tool to how it authenticates and authorizes, flags the gaps with `path:line` evidence, and has a fresh reviewer challenge each serious finding. It runs locally in Claude Code, Cursor, Codex, Gemini CLI, and CI.

**100 words.** Broken access control is first in the OWASP Top 10, and it is hard to scan for because it is an absence: a query without a tenant filter, an admin route that only checks login, an agent tool that trusts an ID the model chose. Permit Permiscope reconstructs how each entrypoint in your TypeScript, JavaScript, or Python code authenticates and authorizes, and cites every gap to the line with evidence, confidence, and a fix. Rules for AI agents and MCP servers show what changes when agents call your APIs. It is open source under Apache-2.0, runs offline, and needs no Permit.io account.

## Proof you can use

Only these, with the source next to them. Refresh them from `site/src/data/benchmarks.json` before each use.

| Claim | Source |
|---|---|
| 155 of 155 planted bugs found across 5 labelled example apps, with 0 findings on their secure twins | `make eval`, benchmarks page |
| 16 open-source codebases scanned, 1,008 entrypoints reconstructed | Benchmarks page, version 0.3.0 run |
| On 96 judged findings from 25 repositories, Goldfish reviewers marked every real one confirmed or likely, and none of 56 dismissals hid a real finding | Benchmarks page, calibration |
| 64 rules in 7 areas | `permiscope rules` |

## Launch copy

**Show HN title.** Show HN: Permiscope, an open-source reviewer for missing auth checks and agent access

**Show HN post.**
> I work at Permit.io, where we build authorization. The bugs we see most aren't exotic: an endpoint that loads an object by ID without checking who owns it, an admin route that only checks you're logged in, and lately agent tools that run a refund as soon as the model asks. Scanners miss these because nothing dangerous is there; the check is missing.
>
> Permiscope maps each route, server action, MCP tool, and agent tool to how it authenticates and authorizes, and cites every gap to the line. High-severity findings go to a fresh subagent with no shared context that tries to disprove them. It runs as a skill in Claude Code, Cursor, Codex, and Gemini CLI, or as a CLI and GitHub Action. Python standard library only, offline, Apache-2.0.
>
> The example apps in the repo have 155 planted bugs; it finds all of them and reports nothing on their secure twins. I'd love to hear where it's wrong on your code.

**LinkedIn or X.**
> Most access-control bugs aren't dangerous code. They're missing code: a query without a tenant filter, an agent tool that trusts the model's ID.
>
> We open-sourced Permit Permiscope to find them. It runs in your coding assistant, cites every gap to the line, and never sends your code anywhere. permiscope.permit.io

**Product Hunt tagline (60 characters or fewer).** Find missing access checks before AI agents call your APIs

## Objections

| They say | Answer |
|---|---|
| "We already run a SAST scanner." | Keep it. Permiscope looks for a different thing: the check that's absent, per entrypoint, with the context of who the caller is |
| "Is this a funnel into Permit.io?" | Every fix starts with one you can ship without Permit. Permit.io is mentioned only when the findings call for tenant-aware RBAC, ReBAC, or agent delegation, and as one option |
| "AI review is noisy." | The engine is deterministic and cites evidence. Each finding carries a probability, and high-severity ones are challenged by a reviewer with no shared context |
| "Does my code leave my machine?" | The scanner makes no network calls. Through a hosted assistant, what the assistant reads follows that assistant's privacy terms |
| "Does this make us compliant?" | No. Findings map to controls as evidence: relevant to a control, or supporting it. Permiscope never claims a system is compliant or certified |

## Words

Use: missing check, who can do what, cited to the line, evidence, entrypoint, agent, tool, tenant, the product's own nouns.

Avoid: seamless, robust, empower, unlock, supercharge, next-generation, best-in-class, "AI-powered" as a headline, em dashes, and any claim of compliance or certification.
