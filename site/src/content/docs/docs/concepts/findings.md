---
title: Findings, confidence, and probability
description: How Permiscope classifies findings by kind, severity, confidence, probability, and status, how the balanced cutoff works, how posture ratings work, and how to read coverage.
---

Permiscope aims for a small number of credible, actionable findings rather than a long list. Every finding carries enough context to decide what to do next.

## Anatomy of a finding

| Field | Meaning |
|---|---|
| `rule_id` | Permanent id such as `PSC-AUTHZ-001`. See the [rule catalog](/docs/reference/rules/). |
| `title`, `message` | The rule name and a sentence describing this specific occurrence. |
| `kind` | What type of problem it is (below). |
| `severity` | `critical` › `high` › `medium` › `low` › `info`. |
| `confidence` | `high` › `medium` › `low`: how completely the call chain was resolved. |
| `probability` | The estimated chance, from 0 to 1, that the finding is real and worth a developer's attention (below). |
| `screening` | Context that argues against the finding or suggests it is deliberate, such as an admin-only route or a test double. Already counted in `probability`. |
| `location` | File, line, and a redacted snippet. |
| `entrypoint` | The route or tool the finding belongs to (`GET /invoices/:id`, `TOOL refundPayment`), when there is one. |
| `evidence` | A list of observations that produced the finding, such as "no ownership filter on `findById`". |
| `assumptions` | What the engine assumed and couldn't verify, such as "no gateway enforces this route". |
| `remediation`, `tests` | The generic fix and the regression tests that prove it. Vendor-specific options come later, if at all. |
| `agentic_impact` | Why the issue gets worse when an AI agent calls this code, when relevant. |
| `standards` | ASVS 5.0, OWASP API Top 10, CWE, OWASP Agentic and LLM Top 10, RFCs, CVEs. |
| `status` | `open`, `suppressed`, or `baseline`. |
| `fingerprint` | Stable id used by baselines and `diff`. |
| `review` | A reviewer's verdict, probability, and the combined probability, once you pass `--verdicts`. |

## Kinds

| Kind | Meaning |
|---|---|
| **vulnerability** | A concrete weakness with a plausible exploit path in source. |
| **architectural-risk** | A structural issue that tends to produce bugs at scale, such as scattered role checks. |
| **agentic-risk** | Safe for humans today, unsafe when agents amplify it: no approval, shared credentials, unbounded lists. |
| **hardening** | Defense in depth, such as cookie attributes or rate limits. |

## Confidence

Confidence reflects how much of the path from request to data Permiscope could see.

- **High:** the handler, its middleware, and the data access were resolved, and no compensating control was found.
- **Medium:** strong evidence with a named gap, for example a service call one level deeper than the extractor follows.
- **Low:** a pattern worth a look, but enforcement may live elsewhere. Type-level policy checks that might not cover the instance are reported here.

[Goldfish](/docs/concepts/goldfish/) can lower confidence on findings with counter-evidence (`scan --goldfish`). CI gates usually count only high-confidence findings.

## Probability

Confidence describes what Permiscope could see. Probability answers the question you actually have: how likely is this finding to be real? It is a logistic model over the rule, kind, confidence, how many times the rule fired in the project, project size, and the screening signals, fitted on findings from open-source repositories that were judged real, false positive, or intended, plus the planted bugs in the example apps. The [benchmarks](/docs/project/benchmarks/#false-positives-and-the-balanced-cutoff) show how it was fitted and how well it does. Two limits matter when you read a number:

- **Not every rule was judged.** The judged findings are authentication, authorization, policy, agent, MCP, and lifecycle findings, with very few of the agent and MCP kind. No token finding was judged, so the probability of a token finding rests on its kind, its confidence, and the planted bugs in the example apps.
- **It falls with project size.** The same finding scores lower in a larger repository.

- **The balanced cutoff** (`calibration.cutoff` in the JSON; the current value is on the benchmarks page) is the threshold that best balances precision and recall across real-world and example findings. Reports show which findings are above it, and `--min-probability balanced` hides open findings below it on `scan`, `report`, `diff`, and `goldfish`. It keeps critical and high vulnerabilities at high confidence that nothing specific to the finding argues against and nobody has reviewed, whatever they score. Any number works too: `--min-probability 0.5` or `50%`; a number above the cutoff applies to every finding.
- **Below the cutoff is not "false positive".** About three in ten judged real findings fall below it. Treat a low probability as "check this before acting", and read its screening signals to see why it scored low.
- **Reviews replace it.** When a [Goldfish](/docs/concepts/goldfish/) or person reviews a finding, `--verdicts` puts the reviewer's probability, recalibrated, in `review.combined`, which then drives ranking and `--min-probability`. Permiscope's own estimate has no weight in it. A verdict and a probability that contradict each other, such as `dismissed` at 0.8, are rejected.
- **Gates.** `--fail-on` counts every open finding unless you also pass `--min-probability`.

## Statuses

- **open:** counts toward posture, reports, and CI gates.
- **suppressed:** matched an inline `permiscope-ignore` comment or a config `ignore` entry. A config entry must have a reason; an inline comment may leave it out, and reports then say "no reason given". Suppressed findings stay in every report's count, and `--no-suppress` shows them as open.
- **baseline:** matched a fingerprint in a baseline file. Visible, but excluded from gates so brownfield repos can adopt Permiscope without a flag day.

See [Configuration and suppressions](/docs/guides/configuration/).

## Posture ratings

Permiscope avoids a single opaque score. Each area gets its own rating with a one-line reason:

| Rating | When |
|---|---|
| `at-risk` | At least one open critical or high finding with medium or high confidence whose [probability](#probability) is at or above the balanced cutoff. |
| `needs-attention` | Open findings that warrant review, but nothing that meets the at-risk bar. That includes critical and high findings below the cutoff, so read the reason beside the rating. |
| `no-issues-detected` | No open findings at the configured depth. This is not a certification of correctness. |
| `insufficient-evidence` | No relevant entrypoints, or more than half have `unknown` enforcement. |

Areas are `authentication`, `authorization`, `policy`, `tokens`, `agentic`, and `lifecycle`. A separate `coverage` rating is `good`, `partial`, or `limited`:

| Coverage | When |
|---|---|
| `limited` | No supported code analyzed, more files left out by configuration or size than analyzed, a web framework found but no routes extracted, more than 30% of code in unsupported languages, or more than 10% of files failing to parse. |
| `partial` | More than 20% of entrypoints have unknown authentication, route or tool registrations that were seen but couldn't be read, or a web framework without an extractor. |
| `good` | None of these. Permiscope can't count routes written in a style it doesn't recognize; see the [known gaps](/docs/reference/supported-stacks/#known-gaps). |

## Coverage and limits

Every report includes a coverage section: files seen and analyzed, entrypoints with unknown enforcement, skipped files, unsupported languages, parse errors, and suppression counts. Read it before trusting a clean result.

Known limits of static review:

- Enforcement outside the repository (API gateways, service meshes, database RLS, external policy engines) is reported as unknown or "Not verifiable from repository".
- Calls are followed one level into services. Deeper indirection lowers confidence instead of producing a guess.
- TypeScript, JavaScript, and Python are supported today. Other languages are inventoried and listed as unsupported. See [Supported stacks](/docs/reference/supported-stacks/).
- Runtime behavior, such as configuration loaded from a secret manager, needs a `needs-runtime` follow-up.
