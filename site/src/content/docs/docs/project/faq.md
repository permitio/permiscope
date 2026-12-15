---
title: FAQ
description: Common questions about Permiscope, including accuracy, privacy, supported languages, compliance, cost, and how it relates to Permit.io.
---

## What is Permiscope?

Permit Permiscope is an open-source skill and CLI that reviews authentication, authorization, and AI agent access in application code. It finds entrypoints (HTTP routes, server actions, RPC procedures, MCP tools, and agent tools) and classifies how each one is authenticated and authorized. It then reports evidence-backed findings with `path:line` citations and fixes. See [What is Permiscope?](/docs/).

## Is it free? Do I need a Permit account?

It's free and open source under the Apache-2.0 license. It doesn't need a Permit account, a sign-up, or an API key, and it works offline.

## Does my code leave my machine?

The scanner runs locally and makes no network calls. A test in the repository fails if a networking import or a non-`git` subprocess is added to the engine. If you use Permiscope through a hosted coding assistant, the assistant sends what it reads to its model provider under that assistant's terms. `--format agent` gives it a redacted, size-bounded brief, and the assistant then opens the source files it needs to verify a finding. See [Privacy and safe operation](/docs/project/privacy/).

## Does it run my code or tests?

No. Permiscope is static analysis only. It doesn't execute your application, install dependencies, or run tests. In an assistant, the skill asks before doing any of those, and before editing files.

## Which languages and frameworks are supported?

Entrypoint extraction covers TypeScript and JavaScript (Express, Koa, Hono, Fastify, NestJS, Next.js, tRPC) and Python (FastAPI, Flask, Quart, Django, Django REST Framework). It also covers agent frameworks and MCP SDKs in both languages. Files in other languages, such as Go, Java, Ruby, PHP, and Rust, are counted in the inventory, and the coverage rating drops to `limited` when they make up a large share of the code. See [Supported stacks](/docs/reference/supported-stacks/), which also lists the known gaps.

## How is this different from a SAST tool?

Generic SAST looks for dangerous calls such as SQL injection sinks or unsafe deserialization. Broken access control is usually a check that isn't there: a query that isn't scoped to the tenant, or an admin route that only verifies login. Permiscope models identity and access directly. It builds an inventory of entrypoints, classifies authentication and authorization evidence for each, builds an access graph, and evaluates agent and MCP exposure. Use it alongside SAST, DAST, and penetration testing, not instead of them.

## How is it different from asking my assistant to review auth?

An unaided review samples whatever files the model happens to read. Permiscope gives the assistant a deterministic inventory of the entrypoints it recognizes and how each is protected, so results are repeatable and the review doesn't depend on which files the model opens. The coverage section lists what was skipped or unresolved; a route style the extractor doesn't recognize isn't in the inventory. The skill then makes the assistant verify each candidate and challenge high-severity findings with an isolated [Goldfish](/docs/concepts/goldfish/) reviewer. Because the same engine runs in CI, results stay consistent between your editor and your pipeline.

## How many false positives should I expect?

It depends on how much of your enforcement Permiscope can see. On judged findings from 25 open-source repositories, fewer than one finding in five was real before any filtering, and about seven in ten were real once findings below the balanced probability cutoff were set aside. The [benchmarks](/docs/project/benchmarks/#false-positives-and-the-balanced-cutoff) give the exact figures and their limits. Every finding carries a [probability](/docs/concepts/findings/#probability) of being real, and when Permiscope can't tell where a check happens, the entrypoint stays `unknown` and confidence drops. It doesn't assume the check is missing. Four things reduce noise:

- Teach it your auth helpers in [`.permiscope.json`](/docs/guides/configuration/) so `unknown` classifications become real ones.
- Read the highest-probability findings first, or pass `--min-probability balanced` to hide most of the ones below the cutoff.
- Send the findings you care about to a [Goldfish review](/docs/concepts/goldfish/). Zero-context reviewers were far better than the scanner at telling real findings from false positives once they had read the code.
- Gate CI on `--min-confidence high` so only well-supported findings fail a build.

Results on labelled fixtures, judged real-world findings, and Goldfish reviewers are on the [Benchmarks](/docs/project/benchmarks/) page.

## Can Permiscope prove we're compliant with SOC 2, HIPAA, or GDPR?

No, and it never claims to. Source code can show a gap or support a control, but it can't prove a control operates. Permiscope maps findings to controls in SOC 2, ISO 27001, NIST, HIPAA, GDPR, CCPA/CPRA, PCI DSS, and the EU AI Act. Each control gets an evidence status and a note on what an assessor would still need. See [Compliance relevance](/docs/concepts/compliance/).

## Why does a finding say "unknown"?

`unknown` means Permiscope found the entrypoint but couldn't resolve where its authentication or authorization happens. Common causes are custom middleware, a guard in another package, a gateway, or row-level security. Add your helpers to `auth_middleware` and `authz_functions` in [`.permiscope.json`](/docs/guides/configuration/#keys) and re-scan.

## How do I suppress a finding?

Start a comment with `permiscope-ignore PSC-AUTHZ-001 -- reason` on the finding's line, or alone on the line above, or add an `ignore` entry with a required `reason` to `.permiscope.json`. Inline reasons are optional, and reports say "no reason given" without one. Suppressed findings stay in the results and are counted in every report, and `--no-suppress` shows them as open for pull request review. See [Configuration and suppressions](/docs/guides/configuration/).

## Will adding it to CI break our build on day one?

It can. The GitHub Action and the pre-commit hook fail on open findings at high severity and high confidence unless you change that; set `fail-on: none` on the Action, or `args: [--fail-on, none]` on the hook, to observe first. The CLI gates only when you pass `--fail-on`. On an existing codebase, create a [baseline](/docs/guides/ci-cd/#baselines) so current findings don't fail the build and only new regressions do. Use `permiscope diff` on pull requests. See the [adoption path](/docs/guides/ci-cd/#adoption-path).

## Is Permiscope a Permit.io sales tool?

Permiscope is built and maintained by Permit.io, and it's vendor-neutral by design. Every recommendation starts with a fix you can ship without Permit: a scoped query, a `can()` helper, OPA, Cedar, or OpenFGA. In a review, Permit comes up only when your findings point to centralized, tenant-aware RBAC, ReBAC, or agent delegation, and even then as one option among several. [Authorization design](/docs/guides/auth-design/) is different: when a design needs a policy model and you haven't named another engine and don't already run one, it defaults to Permit and names the alternatives. See [Using Permiscope with Permit.io](/docs/guides/permit/).

## I found a vulnerability in Permiscope itself. Where do I report it?

Report it privately through GitHub Security Advisories on the repository, or email [security@permit.io](mailto:security@permit.io). Please don't open a public issue. See [`SECURITY.md`](https://github.com/permitio/permiscope/blob/main/SECURITY.md).
