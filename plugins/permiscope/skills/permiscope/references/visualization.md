# Presenting results visually

Load this when the user wants to see the results rather than read them: a report to open or share, a diagram for a chat or pull request, or a panel you build yourself. Every visual comes from the same scan, so it must say no more than the scan and your verification support.

## Pick the surface

| The user wants | Give them | Command |
|---|---|---|
| A file to open, attach to a ticket, or send to someone who was not in the chat | The HTML report | `permiscope scan <target> --format html -o .permiscope/report.html` |
| A diagram inside the chat, a PR description, an issue, or docs that render Mermaid | A Mermaid view | `permiscope graph <target> --view exposure` |
| A panel inside your own tool (Cursor Canvas, a Claude artifact, a notebook) | The scan JSON, drawn by you | `permiscope scan <target> --format json -o .permiscope/scan.json` |
| Text in a terminal or CI log | The terminal report or SARIF | `permiscope scan <target>` |

When unsure, write the HTML report and paste one Mermaid view into the chat: the diagram answers the first question, and the file holds the detail.

Write output under `.permiscope/`, the working folder from `SKILL.md` step 2: the scanner skips it, so a later scan doesn't read its own report, and git ignores it.

## Which view answers which question

| Question | Mermaid view | HTML report section |
|---|---|---|
| Where are we exposed? | `--view exposure`: only entrypoints with open findings, grouped by how callers authenticate, coloured by worst severity | Summary, and the Access map sorted by findings |
| What can our agents and MCP tools do? | `--view agents`: each MCP server or toolset, its tools, the data they read or write, and the credentials they use | Agents & MCP, including the lethal-trifecta check |
| How does identity reach data? | `--view access`: identity, enforcement, entrypoints, resources, roles, headers | Access graph; select a node to see what it connects to |
| What do we fix first? | none | Summary: severity × confidence matrix and "Start here" |
| Which framework controls does this touch? | none | Compliance relevance (relevance only, never pass or fail) |
| What did the scan not see? | none | Coverage and limits |

## The HTML report

One self-contained file: no network requests, no external fonts or scripts, light and dark themes, and print-ready. The page leads with a one-line conclusion, then summary, access map, access graph, agents and MCP servers, filterable finding cards, compliance relevance, and coverage. Each finding card shows the code, evidence, assumptions, fix, tests, and fingerprint.

The CLI checks the page before writing it (balanced markup, the inline style and script pinned by a Content-Security-Policy, nothing that can load a resource, every in-page link has a target, one card per finding), writes it atomically, and prints a receipt on stderr:

```text
Wrote .permiscope/report.html (324 KB): 67 open finding(s), 39 entrypoint(s), 2 MCP server(s), 12 review verdict(s).
Checked: balanced markup, style and script pinned by a Content-Security-Policy, no external requests, in-page links resolve, one card per finding.
Open file:///…/.permiscope/report.html in a browser, or attach the file; it works offline.
```

Tell the user where the file is and what the receipt says. If the command exits `3` with "failed its delivery check", do not edit the HTML by hand; tell the user and fall back to `--format md`.

Large scans are capped: 400 finding cards by default (`--limit N` changes it), 300 rows in the access map, and 60 entrypoints in the graph. The page says when something was left out; narrow with `--min-severity high` or `--rule authz`.

### Show review results

Before verification every finding is a candidate, and the headline says so. After the Goldfish round (`references/goldfish-adversary.md`) and your own verification, write a verdicts file and render again. Rendering from the saved scan keeps fingerprints stable and avoids a second scan:

```bash
permiscope scan <target> --format json -o .permiscope/scan.json -q   # skip if the review already saved it
permiscope report .permiscope/scan.json --format html --verdicts .permiscope/verdicts.json -o .permiscope/report.html
```

```json
{
  "verdicts": [
    {"fingerprint": "3f9a1c2b7d4e5f60", "verdict": "confirmed", "probability": 0.95, "note": "No owner check before findUnique at src/routes/invoices.ts:42.", "reviewer": "goldfish"},
    {"fingerprint": "a1b2c3d4e5f60718", "verdict": "dismissed", "probability": 0.05, "note": "Gateway policy enforces tenant at infra/policy.rego:17.", "reviewer": "goldfish"},
    {"fingerprint": "0f1e2d3c4b5a6978", "verdict": "likely", "probability": 0.7, "note": "Role check exists but trusts X-Role at src/mw/role.ts:9; confirm the header is stripped upstream.", "reviewer": "elephant"},
    {"fingerprint": "9d8c7b6a5f4e3d2c", "verdict": "intended", "probability": 0.08, "note": "Public status page by design; returns no user data (src/routes/status.ts:5).", "reviewer": "goldfish"}
  ]
}
```

- `verdict` is one of `confirmed`, `likely`, `dismissed`, `intended`, `needs-runtime`. `dismissed` means the claim is wrong; `intended` means it is accurate but harmless by design.
- `probability` (optional, 0 to 1) is the reviewer's estimate that the weakness is really present. Without it, the verdict's calibrated rate stands in. It must agree with the verdict: at least 0.5 for `confirmed` and `likely`, at most 0.5 for `dismissed` and `intended`. A file that contradicts itself exits `2`.
- `note` is the reason, citing `path:line`. A dismissal should name the counter-evidence.
- `reviewer` is `goldfish`, `elephant`, or the person's name.
- The format is `assets/verdicts.schema.json`. A malformed file exits `2` with the entry and field at fault; verdicts that match no finding are reported, not fatal.
- Notes are redacted like snippets, but never paste a secret value into one.

`--verdicts` works with every format. Each finding shows its verdict, note, the reviewer's probability, and the combined probability (the reviewer's, recalibrated), which replaces Permiscope's own for ranking and for `--min-probability`. Dismissed and intended findings drop out of the headline and move to the end of the list, "Start here" puts confirmed findings first within a severity, and the summary counts how many were reviewed. Verdicts change a `--fail-on` gate only when `--min-probability` is also set. To stop CI from counting a dismissed finding, add a suppression with a reason (`references/ci-cd.md`).

### Probabilities in the report

Every card carries a probability chip, and the findings filter has a probability control: above the balanced cutoff, below it, or all. A finding below the cutoff is one to check before acting on, not a false positive. `--min-probability balanced` (or a number such as `0.5` or `50%`) drops open findings below that line from any format and adds a note saying how many were hidden. `balanced`, or any lower number, keeps critical and high vulnerabilities at high confidence that nothing argues against and nobody has reviewed.

### Link to the code

`--source-url` turns every location into a link. Pin it to a commit, not a branch, so the links still point at the reviewed lines after the code changes:

```bash
permiscope scan . --format html -o .permiscope/report.html --source-url "https://github.com/OWNER/REPO/blob/$(git rev-parse HEAD)/{path}#L{line}"
```

Paths in the report are relative to the scanned target. When you scan a subdirectory, put it in the template, for example `…/blob/<commit>/services/api/{path}#L{line}`. For GitLab use `…/-/blob/<commit>/{path}#L{line}`.

## Mermaid in chats and pull requests

```bash
permiscope graph <target> --view exposure
permiscope graph <target> --view agents
permiscope graph <target> --view access
```

Paste the output inside a fenced `mermaid` block. Labels are quoted, entity-escaped, and redacted, so routes with brackets or braces render. Each view draws at most 40 tools, entrypoints, or edges and adds a node saying how many were left out.

- `exposure` colours each entrypoint by its worst open finding and adds one node for findings not tied to an entrypoint (configuration, secrets, CI).
- `agents` draws high-impact tools without approval in red, tools that take untrusted input in amber, and tools behind approval in green. An MCP server without authentication on a network transport gets a red border.
- `access` is the full access graph; `--format json` prints its nodes and edges with provenance.

Put one sentence under the diagram saying what it leaves out, such as "Only entrypoints with open findings; 3 more not drawn".

## Building your own visual

Use `--format json` (schema: `assets/scan-result.schema.json`). The fields that matter for a picture:

| Field | Use |
|---|---|
| `findings[]` with `status` `open` | `severity`, `confidence`, `probability`, `rule_id`, `title`, `category`, `location.path`, `location.line`, `entrypoint`, `fingerprint`, and `review` once verdicts are applied |
| `calibration` | `cutoff`: the balanced probability threshold |
| `entrypoints[]` | `id`, `kind`, `authn`, `authz`, `data_ops`, `capabilities`, `approval`, `credentials`, `server` |
| `mcp_servers[]` | `name`, `transport`, `auth`, `bind_all_interfaces`, `audience_validated`, `origin_validation` |
| `graph.nodes[]`, `graph.edges[]` | `type`, `label`, `provenance` (`observed` or `inferred`) |
| `coverage` | `files_analyzed`, `files_seen`, `authn_unknown`, `authz_unknown`, `unsupported`, `parse_errors`, `routes_unread` |
| `posture[]`, `compliance[]` | area ratings; control relevance statuses |

Join findings to entrypoints by `findings[].entrypoint == entrypoints[].id`. Ids can repeat across files (two MCP servers can both serve `POST /mcp`), so break ties with `location.path == entrypoints[].file`.

Keep the page plain enough that the findings are what people notice. These patterns make a page look generated, so leave them out (the list follows [Impeccable](https://impeccable.style/)'s anti-pattern catalog):

- Gradient text, glow shadows, glass blur, radial halos, and grid-line backgrounds.
- A small uppercase label above every heading, and pill badges for version or "new".
- Rows of identical cards with an icon tile on top, and big-number tiles with a tiny label under each.
- A thick coloured stripe down one side of a card or alert.
- Purple-to-cyan palettes. Use one accent and keep red, amber, and green for severity and status.
- Emoji or check-mark glyphs standing in for icons.
- Text that misses WCAG AA contrast (4.5:1 for body text) in either theme.

## Rules for truthful visuals

1. **Conclusion first.** One sentence with the count, the worst severity, and where to start, before any chart.
2. **Draw only what the scan saw.** Never add an edge, gateway, or control you assume exists. Draw `inferred` edges differently from `observed` ones.
3. **Candidates until verified.** Say "candidate findings" until you have verdicts; show each finding's review status once you do.
4. **Unknown is not none.** Show unresolved authentication or authorization as unknown (grey), not as missing (red).
5. **Redact.** Permiscope output is already redacted; anything you add yourself is not.
6. **No compliance claims.** Use "relevant to" and "potential gap"; never present a status as passing or failing a control.
7. **Show the limits.** Put coverage next to any visual that looks clean.
8. **Pin the code.** Link to a commit, not a branch.

## Before you share

- [ ] The receipt says the page was checked, or the diagram renders.
- [ ] Verdicts are applied after the Goldfish round, and every dismissal has a reason.
- [ ] The headline matches the counts you gave in the chat.
- [ ] Coverage limits are visible.
- [ ] No secrets, and no compliance claims.
- [ ] The user knows where the file is and that it works offline.
