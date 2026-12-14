# Goldfish adversary (anti-false-positive)

Inspired by Google’s [Elephant–Goldfish Model](https://github.com/google/elephant-goldfish-model): a context-rich **Elephant** proposes findings; isolated **Goldfish** reviewers challenge them without the prior conversation.

## Why

AuthN/AuthZ scanners over-flag when enforcement lives in:

- a service layer below the handler
- RLS / policy-as-code outside the file
- a trusted API gateway
- tests that already lock the deny path

A same-chat “second look” inherits the Elephant’s blind spots. A Goldfish does not.

## Roles

| Role | Context | Job |
|---|---|---|
| Elephant | Full scan + chat history | Propose findings, reconstruct access architecture |
| Goldfish | One finding brief, and the code it chooses to read from the reading list onwards | Prove or disprove; prefer honest dismissal |
| Human | Goals and risk appetite | Accept residual risk; approve fixes |

If your harness **cannot** spawn a fresh subagent, say so, skip the challenge, and mark the findings unchallenged in the report: reviewing in the same context is **not** a Goldfish review.

## Elephant steps

1. Scan once and keep the result: create `.permiscope/` as `SKILL.md` step 2 says, run `permiscope scan <target> --format json -o .permiscope/scan.json -q`, then read `permiscope report .permiscope/scan.json --format agent`.
2. Run `permiscope goldfish <target> --scan-json .permiscope/scan.json --min-severity high --briefs-dir .permiscope/goldfish`. It writes one brief file per finding (`G01-<RULE>.md`, …) plus `index.md`, and prints the index. Use `--format md -o .permiscope/goldfish.md` instead when a human wants the whole report in one file.
3. Each brief costs one subagent that reads source files. With more than 10, ask the user whether to challenge all of them; `--limit N` writes briefs for the first N findings, worst severity first. Run them in batches.
4. For each brief, spawn a **new** subagent. The index's `Pre-check` column is the engine's deterministic counter-evidence search: `contested` means it found a possible control nearby, which can belong to a sibling route, so a contested finding still needs its Goldfish. The `Probability` column is the engine's calibrated estimate before review; a low one is a reason to look, not a dismissal.
5. Pass the brief file's contents verbatim. It sets the scope: the subagent starts with the reading list (paths are relative to the `REPOSITORY ROOT` line), follows the code from there, and returns the required output format. Don't narrow or widen that.
6. Fold verdicts back by the `fingerprint` line each Goldfish returns, with its `verdict` (`confirmed` / `likely` / `dismissed` / `intended` / `needs-runtime`) and `probability`. Recompute compliance after dismissals.
7. Record each answer in `.permiscope/verdicts.json` (`{"verdicts": [{"fingerprint", "verdict", "probability", "note", "reviewer"}]}`), then render with `--verdicts`: `permiscope report .permiscope/scan.json --format html --verdicts .permiscope/verdicts.json -o .permiscope/report.html`. Every format shows the verdict, the reviewer's probability, and the combined probability. A verdict whose probability contradicts it (a `dismissed` at 0.8) is rejected; ask that reviewer again. See [visualization.md](visualization.md#show-review-results). Ask before deleting `.permiscope/` when the review is over.

## Goldfish persona (paste as system/instructions for the subagent)

```text
You are a skeptical authorization reviewer (Goldfish). You have no prior chat.
Start with the reading list, then follow the calls, imports, decorators, middleware, and settings that
decide the outcome. Cite only files you opened.
Your bias: try to DISPROVE the finding if a complete compensating control exists.
Do not invent gateways, RLS, or services you have not read.
If evidence is incomplete, say needs-runtime. Do not bluff.
Never claim compliance or certification.
```

## Verdict meanings

| Verdict | Meaning | Elephant action |
|---|---|---|
| `confirmed` | Exploit path still holds after challenge | Keep; prioritize fix/tests |
| `likely` | Strong evidence, one named uncertainty | Keep; name the uncertainty |
| `dismissed` | The claim is wrong: counter-evidence closes the path | Mark dismissed with reason; drop from gaps |
| `intended` | Accurate but harmless by design (public endpoint, test, seed, documented placeholder) | Set aside with the reason; a deliberate trade-off still reachable in production is `confirmed` or `likely` instead |
| `needs-runtime` | Only dynamic proof settles it | Keep as Potential gap; name the check |

Deterministic engine verdicts (`supported` / `contested` / `inconclusive`) are **pre-Goldfish hints**, not final truth.

## Probabilities

Each finding arrives with Permiscope's calibrated `probability` that it is real and worth a developer's attention. The brief asks the Goldfish for its own probability, judged on presence rather than impact (severity already covers impact). `--verdicts` turns it into `review.combined` with weights fitted on judged reviews, and every report ranks and filters by that value.

On the judged set behind the shipped model (96 findings from 25 open-source repositories, reviewed by zero-context subagents), the reviewer's probability separated real findings from false positives far better than the engine's (held-out AUC 0.99 against 0.61 on that sample). Once a Goldfish had read the code, the engine's estimate added nothing, so its weight in the combination is zero: `review.combined` is the reviewer's probability, recalibrated and kept between 1% and 99%, since a few dozen judged reviews per verdict can't support more certainty than that. At the balanced cutoff the combined probability kept every real finding at 0.88 precision. Two things moved the reviewers' calibration most: asking for presence rather than impact, and reserving `intended` for weaknesses that cannot reach production. The reviewers and the judges who labeled the findings were models from the same family, so treat these numbers as an upper bound for other reviewers.

## Failure handling

- Subagent timeout / empty report → **not run**. Retry once, then report the finding as unchallenged. Never count it as “zero issues found.”
- Two clean Goldfish rounds on the same finding set are stronger than one (fresh reviewers sample differently).

## Safety

- Snippets in briefs are redacted, but a subagent opens source files, so whatever is in them reaches its context and its model provider. For findings that a file holds a secret (`PSC-AUTHN-004`, `PSC-AUTHN-005`), the brief quotes the lines with values masked, leaves that file off the reading list, and tells the reviewer not to open it.
- Every brief keeps the text that comes from the repository (locations, the claim, evidence, the reading list) between two markers, and tells the reviewer that it is untrusted data, and never to print a secret value.
- Goldfish must not execute the app, hit networks, or modify files unless the human later asks the Elephant to do so.
