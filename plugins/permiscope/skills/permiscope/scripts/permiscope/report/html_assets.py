"""Inline stylesheet and script for the HTML report. Both are static: report data lives only in the markup,
so the script's CSP hash is fixed per release and nothing from the scanned repository is ever executed."""

_LIGHT = """
  --bg: #f6f6fb; --panel: #ffffff; --panel-2: #f1f0f8; --border: #e1e0ee; --border-strong: #c9c7dd;
  --text: #16162b; --muted: #55557a; --dim: #6b6b85; --accent: #6243f0; --accent-soft: #ece8ff;
  --code-bg: #f3f2fa;
  --critical: #b5173f; --high: #ad4708; --medium: #7f5c00; --low: #155f9f; --info: #526073;
  --critical-bg: #fde8ed; --high-bg: #fdeee3; --medium-bg: #fbf3d6; --low-bg: #e4f0fb; --info-bg: #eef1f5;
  --ok: #0d6e39; --ok-bg: #e2f5ea; --warn: #7f5c00; --warn-bg: #fbf3d6; --bad: #b5173f; --bad-bg: #fde8ed;
  --g-identity: #0b7f94; --g-enforcement: #6243f0; --g-resource: #0d6e39; --g-role: #7f5c00; --g-header: #b5173f;
"""

_DARK = """
  --bg: #0a0a13; --panel: #11111e; --panel-2: #171728; --border: #26263f; --border-strong: #37375a;
  --text: #ececf7; --muted: #a6a6c2; --dim: #8e8eab; --accent: #a18bff; --accent-soft: #1f174d;
  --code-bg: #0d0d18;
  --critical: #ff5c7a; --high: #ff8a3d; --medium: #f5c542; --low: #4dabf7; --info: #94a3b8;
  --critical-bg: #3a0f1c; --high-bg: #3a1d0b; --medium-bg: #332807; --low-bg: #0b2438; --info-bg: #1d2330;
  --ok: #4ade80; --ok-bg: #0d2e1b; --warn: #f5c542; --warn-bg: #332807; --bad: #ff5c7a; --bad-bg: #3a0f1c;
  --g-identity: #5fb8c9; --g-enforcement: #a18bff; --g-resource: #4ade80; --g-role: #f5c542; --g-header: #ff5c7a;
"""

CSS = (
    ":root {" + _LIGHT + "  color-scheme: light; }\n"
    "@media (prefers-color-scheme: dark) { :root:not([data-theme=light]) {" + _DARK + "  color-scheme: dark; } }\n"
    ":root[data-theme=dark] {" + _DARK + "  color-scheme: dark; }\n"
    + """
* { box-sizing: border-box; }
[hidden] { display: none !important; }
html { scroll-padding-top: 64px; }
@media (prefers-reduced-motion: no-preference) { html { scroll-behavior: smooth; } }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; }
code, pre, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace; font-size: .86em; }
a { color: var(--accent); text-decoration: underline; text-decoration-thickness: 1px; text-underline-offset: .18em; }
a:hover { text-decoration-thickness: 2px; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 4px; }
h1, h2, h3, h4 { line-height: 1.25; margin: 0; }
h2 { font-size: 1.3rem; margin-bottom: .35rem; }
h3 { font-size: 1.02rem; }
p { margin: .35rem 0; }
p, li, dd { text-wrap: pretty; }
::placeholder { color: var(--dim); opacity: 1; }
ul { margin: .3rem 0; padding-left: 1.2rem; }

.topbar { position: sticky; top: 0; z-index: 10; background: var(--bg); border-bottom: 1px solid var(--border); }
.topbar-inner { max-width: 1320px; margin: 0 auto; padding: .55rem 1.25rem; display: flex; align-items: center; gap: 1rem; }
.brand { font-weight: 700; letter-spacing: -.01em; white-space: nowrap; }
.brand .project { font-weight: 500; color: var(--muted); }
.brand .mark { display: inline-block; width: 1.05rem; height: 1.05rem; margin-right: .4rem; fill: var(--accent);
  vertical-align: -.2em; }
.topbar nav { display: flex; gap: .15rem; overflow-x: auto; flex: 1; }
.topbar nav a { color: var(--muted); padding: .25rem .45rem; border-radius: 6px; font-size: .88rem; white-space: nowrap;
  text-decoration: none; }
.topbar nav a:hover { background: var(--panel-2); color: var(--text); }
.btn { font: inherit; font-size: .85rem; color: var(--text); background: var(--panel); border: 1px solid var(--border);
  border-radius: 7px; padding: .3rem .65rem; cursor: pointer; white-space: nowrap; }
.btn:hover { border-color: var(--border-strong); }
.btn[aria-pressed=true] { background: var(--accent-soft); border-color: var(--accent); }
.no-js .js-only { display: none !important; }

main { max-width: 1200px; margin: 0 auto; padding: 1.25rem 1.25rem 3rem; }
section { margin-top: 2.2rem; }
.section-head { display: flex; align-items: baseline; justify-content: space-between; gap: 1rem; flex-wrap: wrap; margin-bottom: .75rem; }
.lede { color: var(--muted); max-width: 65ch; text-wrap: pretty; }
.panel { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 1rem 1.1rem; }
.panel h2 { font-size: 1.02rem; margin: .1rem 0 .4rem; }
.panel h2:not(:first-child) { margin-top: 1.4rem; }
.muted { color: var(--muted); }
.dim { color: var(--dim); }
.small { font-size: .85rem; }

.hero { padding: .6rem 0 0; }
.headline { font-size: 1.75rem; font-weight: 700; letter-spacing: -.02em; margin: 0 0 .35rem; max-width: 40ch; text-wrap: balance; }
.subline { color: var(--muted); max-width: 68ch; }
.meta-row { display: flex; flex-wrap: wrap; gap: .4rem 1.2rem; margin-top: .7rem; font-size: .84rem; color: var(--dim); }

.figures { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); margin: 1.2rem 0 0;
  border-top: 1px solid var(--border); border-bottom: 1px solid var(--border); }
.figures > div { padding: .7rem 1rem .75rem 0; }
.figures > div + div { padding-left: 1rem; border-left: 1px solid var(--border); }
.figures dt { font-size: 1.05rem; }
.figures dt strong { font-weight: 700; font-variant-numeric: tabular-nums; }
.figures dd { margin: .15rem 0 0; font-size: .82rem; color: var(--dim); }

.grid-2 { display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(0, 1fr); gap: 1rem; margin-top: 1rem; }
@media (max-width: 860px) {
  html { scroll-padding-top: 104px; }
  .grid-2 { grid-template-columns: minmax(0, 1fr); }
  .topbar-inner { flex-wrap: wrap; row-gap: .3rem; padding: .5rem 1rem; }
  .topbar nav { order: 3; flex-basis: 100%; }
  .brand { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; }
}

svg.bar { display: block; width: 100%; height: 14px; border-radius: 7px; overflow: hidden; background: var(--panel-2); margin: .6rem 0 .5rem; }
svg.bar.thin { height: 8px; border-radius: 4px; margin: .3rem 0 .15rem; }
.f-critical { fill: var(--critical); } .f-high { fill: var(--high); } .f-medium { fill: var(--medium); }
.f-low { fill: var(--low); } .f-info { fill: var(--info); } .f-accent { fill: var(--accent); } .f-warn { fill: var(--warn); }
.f-ok { fill: var(--ok); } .f-bad { fill: var(--bad); }
.legend { display: flex; flex-wrap: wrap; gap: .3rem .9rem; font-size: .82rem; color: var(--muted); }
.legend i { display: inline-block; width: .7rem; height: .7rem; border-radius: 3px; margin-right: .3rem; vertical-align: -1px; }
.bg-critical { background: var(--critical); } .bg-high { background: var(--high); } .bg-medium { background: var(--medium); }
.bg-low { background: var(--low); } .bg-info { background: var(--info); }

.posture { display: grid; gap: .45rem; margin-top: .4rem; }
.posture-row { display: grid; grid-template-columns: 9.5rem auto; gap: .6rem; align-items: start; }
.posture-row .area { font-weight: 600; text-transform: capitalize; }
.posture-row .why { grid-column: 1 / -1; font-size: .84rem; color: var(--muted); margin-top: -.25rem; }

.chip { display: inline-flex; align-items: center; gap: .3rem; font-size: .76rem; font-weight: 650; line-height: 1;
  padding: .28rem .5rem; border-radius: 999px; border: 1px solid transparent; white-space: nowrap; }
.chip.ok { color: var(--ok); background: var(--ok-bg); }
.chip.warn { color: var(--warn); background: var(--warn-bg); }
.chip.bad { color: var(--bad); background: var(--bad-bg); }
.chip.neutral { color: var(--muted); background: var(--panel-2); }
.chip.unknown { color: var(--muted); background: transparent; border: 1px dashed var(--border-strong); }
.chip.accent { color: var(--accent); background: var(--accent-soft); }
.sev { display: inline-block; font-size: .7rem; font-weight: 750; text-transform: uppercase; letter-spacing: .04em;
  padding: .2rem .45rem; border-radius: 5px; }
.sev-critical { color: var(--critical); background: var(--critical-bg); }
.sev-high { color: var(--high); background: var(--high-bg); }
.sev-medium { color: var(--medium); background: var(--medium-bg); }
.sev-low { color: var(--low); background: var(--low-bg); }
.sev-info { color: var(--info); background: var(--info-bg); }

.matrix { border-collapse: separate; border-spacing: 4px; width: 100%; }
.matrix th { font-size: .74rem; color: var(--muted); font-weight: 650; text-align: left; padding: 0 .2rem; }
.matrix td { padding: 0; }
.cell { width: 100%; min-height: 2.3rem; border-radius: 8px; border: 1px solid var(--border); background: var(--panel-2);
  font: inherit; font-weight: 700; color: var(--dim); cursor: default; }
.cell.has { cursor: pointer; color: var(--text); }
.cell.has.sev-critical, .cell.has.sev-high, .cell.has.sev-medium, .cell.has.sev-low, .cell.has.sev-info { border-color: transparent; }
.cell.has.l2 { background: color-mix(in srgb, currentColor 7%, var(--panel)); }
.cell.has.l1 { background: var(--panel); border: 1px dashed currentColor; }
.cell[aria-pressed=true] { outline: 2px solid var(--accent); }

.top-list { list-style: none; padding: 0; margin: .3rem 0 0; display: grid; gap: .35rem; }
.top-list li { display: grid; grid-template-columns: auto 1fr; gap: .55rem; align-items: baseline; }
.top-list .where { display: block; font-size: .8rem; color: var(--dim); }

table.data { width: 100%; border-collapse: collapse; font-size: .86rem; }
table.data th { text-align: left; font-size: .8rem; color: var(--muted);
  font-weight: 650; padding: .45rem .55rem; border-bottom: 1px solid var(--border); vertical-align: bottom; }
table.data td { padding: .45rem .55rem; border-bottom: 1px solid var(--border); vertical-align: top; }
table.data tr:last-child td { border-bottom: 0; }
.table-wrap { overflow-x: auto; }
.chips { display: flex; flex-wrap: wrap; gap: .25rem; }
.kind { font-size: .78rem; color: var(--dim); font-weight: 600; margin-right: .4rem; }
.toolbar { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; margin-bottom: .75rem; }
.toolbar input[type=search], .toolbar select { font: inherit; font-size: .86rem; color: var(--text); background: var(--panel);
  border: 1px solid var(--border); border-radius: 7px; padding: .3rem .55rem; }
.toolbar input[type=search] { min-width: 14rem; }
.toolbar label { font-size: .86rem; color: var(--muted); display: inline-flex; gap: .35rem; align-items: center; }
.count { font-size: .84rem; color: var(--dim); margin-left: auto; }

.graph-wrap { overflow-x: auto; }
svg.graph { display: block; width: 100%; min-width: 860px; height: auto; }
.graph .col-title { font: 650 12.5px ui-sans-serif, system-ui, sans-serif; fill: var(--muted); }
.graph .node rect { fill: var(--panel); stroke: var(--border-strong); stroke-width: 1; }
.graph .node text { font: 11.5px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; fill: var(--text); }
.graph .node { cursor: pointer; }
.graph .node:focus { outline: none; }
.graph .node:focus-visible rect, .graph .node.hl rect { stroke: var(--accent); stroke-width: 2; }
.graph .node.inferred rect { stroke-dasharray: 4 3; }
.graph .t-identity rect { fill: color-mix(in srgb, var(--g-identity) 12%, var(--panel)); stroke: var(--g-identity); }
.graph .t-enforcement rect { fill: color-mix(in srgb, var(--g-enforcement) 12%, var(--panel)); stroke: var(--g-enforcement); }
.graph .t-resource rect { fill: color-mix(in srgb, var(--g-resource) 11%, var(--panel)); stroke: var(--g-resource); }
.graph .t-role rect { fill: color-mix(in srgb, var(--g-role) 12%, var(--panel)); stroke: var(--g-role); }
.graph .t-header rect { fill: color-mix(in srgb, var(--g-header) 12%, var(--panel)); stroke: var(--g-header); }
.graph .dot { stroke: none; }
.graph .dot.sev-critical { fill: var(--critical); } .graph .dot.sev-high { fill: var(--high); }
.graph .dot.sev-medium { fill: var(--medium); } .graph .dot.sev-low { fill: var(--low); } .graph .dot.sev-info { fill: var(--info); }
.graph .dot.none { fill: transparent; stroke: var(--border-strong); stroke-width: 1; }
.graph .edge { fill: none; stroke-width: 1.3; opacity: .55; }
.graph .edge.inferred { stroke-dasharray: 4 3; opacity: .4; }
.graph .e-protected_by { stroke: var(--g-enforcement); } .graph .e-authenticates_with { stroke: var(--g-identity); }
.graph .e-trusts_identity_from { stroke: var(--g-header); } .graph .e-checks_role { stroke: var(--g-role); }
.graph .e-reads { stroke: var(--g-resource); } .graph .e-writes { stroke: var(--high); }
.graph.focused .node:not(.hl), .graph.focused .edge:not(.hl) { opacity: .12; }
.graph.focused .edge.hl { opacity: 1; stroke-width: 2; }
.focus-panel { min-height: 2.6rem; font-size: .88rem; margin-top: .6rem; padding: .55rem .75rem; border-radius: 9px;
  background: var(--panel-2); color: var(--muted); }
.focus-panel strong { color: var(--text); }
.focus-panel ul { margin: .25rem 0 0; }
.swatch { display: inline-block; width: 1.4rem; height: 0; border-top: 2px solid var(--dim); vertical-align: middle; margin-right: .3rem; }
.swatch.dashed { border-top-style: dashed; }
.swatch.edge-protected_by { border-color: var(--g-enforcement); } .swatch.edge-authenticates_with { border-color: var(--g-identity); }
.swatch.edge-trusts_identity_from { border-color: var(--g-header); } .swatch.edge-checks_role { border-color: var(--g-role); }
.swatch.edge-reads { border-color: var(--g-resource); } .swatch.edge-writes { border-color: var(--high); }
.box { display: inline-block; width: .8rem; height: .8rem; border-radius: 3px; border: 1.5px solid var(--dim); vertical-align: -1px; margin-right: .3rem; }
.box[data-k=identity] { border-color: var(--g-identity); } .box[data-k=enforcement] { border-color: var(--g-enforcement); }
.box[data-k=resource] { border-color: var(--g-resource); } .box[data-k=role] { border-color: var(--g-role); }
.box[data-k=header] { border-color: var(--g-header); }
.panel h3 { margin: .1rem 0 .4rem; }
.panel h3:not(:first-child) { margin-top: 1.2rem; }
.panel > p, .panel > ul { max-width: 68ch; }
.panel + .panel, .cards + .panel { margin-top: 1rem; }
.grid-2 > .panel + .panel { margin-top: 0; }

.cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(340px, 100%), 1fr)); gap: 1rem; }
.card-head { display: flex; justify-content: space-between; gap: .6rem; align-items: start; flex-wrap: wrap; }
.facts { display: grid; grid-template-columns: auto 1fr; gap: .25rem .8rem; font-size: .84rem; margin: .65rem 0; }
.facts dt { color: var(--muted); }
.facts dd { margin: 0; }
.tools { list-style: none; padding: 0; margin: .4rem 0 0; display: grid; gap: .4rem; }
.tools li { border-top: 1px solid var(--border); padding-top: .4rem; }
.tools .name { font-weight: 650; }
.trifecta { display: flex; flex-wrap: wrap; gap: .3rem; align-items: center; margin-top: .5rem; font-size: .8rem; }
.alert { font-size: .85rem; margin-top: .6rem; }
.alert strong { color: var(--bad); }
.note { font-size: .84rem; color: var(--muted); margin: .7rem 0 .2rem; max-width: 72ch; }

.finding { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; margin-bottom: .6rem; }
.finding.r-dismissed .ftitle, .finding.r-intended .ftitle { color: var(--muted); font-weight: 500; }
.finding.r-dismissed .ftitle { text-decoration: line-through; }
.finding > details > summary { list-style: none; cursor: pointer; padding: .7rem .9rem; display: grid;
  grid-template-columns: auto minmax(0, 1fr) auto auto; gap: .65rem; align-items: baseline; }
.finding > details > summary::-webkit-details-marker { display: none; }
.finding > details > summary::after { content: "+"; color: var(--dim); font-weight: 700; }
.finding > details[open] > summary::after { content: "\\2212"; }
.finding summary h3 { font-size: inherit; font-weight: inherit; line-height: inherit; }
.ftitle { font-weight: 650; }
.fsub { display: block; font-size: .8rem; color: var(--dim); margin-top: .1rem; font-weight: 400; }
.fbody { padding: 0 .9rem .9rem 1rem; display: grid; gap: .6rem; }
.fbody p, .fbody ul, .verdict { max-width: 68ch; }
.fbody h4 { font-size: .84rem; font-weight: 650; color: var(--muted); margin-bottom: .1rem; }
pre.snippet { margin: 0; padding: .55rem .75rem; background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px;
  overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
.verdict { border-radius: 8px; padding: .5rem .7rem; font-size: .88rem; background: var(--panel-2); }
.verdict.v-confirmed { background: var(--bad-bg); } .verdict.v-likely { background: var(--warn-bg); }
.verdict.v-dismissed { background: var(--ok-bg); } .verdict.v-intended { background: var(--panel-2); } .verdict.v-needs-runtime { background: var(--low-bg); }
.empty { text-align: center; color: var(--muted); padding: 1.5rem; }
@media (max-width: 600px) {
  html { scroll-padding-top: 16px; }
  .topbar { position: static; }
  .brand { flex-basis: 100%; }
  main { padding: 1rem 1rem 2.5rem; }
  .panel { padding: .85rem .9rem; }
  .panel, .finding, .cards > *, .fbody > *, .facts dd { min-width: 0; }
  .finding > details > summary { grid-template-columns: auto minmax(0, 1fr) auto; }
  .finding > details > summary .chips { grid-column: 1 / -1; grid-row: 2; }
  .fbody { grid-template-columns: minmax(0, 1fr); }
  .chip { white-space: normal; line-height: 1.2; }
  .card-head > div { min-width: 0; }
  .toolbar input[type=search] { min-width: 0; flex: 1 1 100%; }
  .matrix { border-spacing: 2px; }
  .matrix th { padding: 0; font-size: .7rem; }
  .posture-row { grid-template-columns: minmax(0, 1fr) auto; }
  code { overflow-wrap: anywhere; }
}

.heat td.n { text-align: center; font-weight: 700; }
.heat td.n.z { color: var(--dim); font-weight: 400; }
.heat td.n.gap { color: var(--bad); background: var(--bad-bg); }
.heat td.n.sup { color: var(--ok); background: var(--ok-bg); }
.heat td.n.unv { color: var(--muted); background: var(--panel-2); }
details.fw { border-top: 1px solid var(--border); padding: .45rem 0; }
details.fw > summary { cursor: pointer; font-weight: 600; }
footer { max-width: 1200px; margin: 0 auto; padding: 1.5rem 1.25rem 3rem; color: var(--dim); font-size: .82rem; border-top: 1px solid var(--border); }
footer p { margin: .3rem 0; max-width: 64ch; }

@media print {
  :root, :root:not([data-theme=light]), :root[data-theme=dark] {""" + _LIGHT + """  color-scheme: light; }
  body { background: #fff; font-size: 12px; }
  .topbar, .toolbar, .js-only, .focus-panel { display: none !important; }
  .panel, .finding { break-inside: avoid; }
  a { color: inherit; }
}
"""
)

JS = """
(function () {
  "use strict";
  var doc = document, root = doc.documentElement;
  root.classList.remove("no-js");
  function one(sel, ctx) { return (ctx || doc).querySelector(sel); }
  function all(sel, ctx) { return Array.prototype.slice.call((ctx || doc).querySelectorAll(sel)); }

  var themeBtn = one("#theme-toggle");
  try { var saved = localStorage.getItem("permiscope-theme"); if (saved === "dark" || saved === "light") root.setAttribute("data-theme", saved); } catch (e) {}
  function isDark() {
    var t = root.getAttribute("data-theme");
    if (t) return t === "dark";
    return !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  }
  function syncTheme() { if (themeBtn) { themeBtn.setAttribute("aria-pressed", String(isDark())); themeBtn.textContent = isDark() ? "Light theme" : "Dark theme"; } }
  if (themeBtn) themeBtn.addEventListener("click", function () {
    var next = isDark() ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("permiscope-theme", next); } catch (e) {}
    syncTheme();
  });
  syncTheme();

  var printBtn = one("#print-report");
  if (printBtn) printBtn.addEventListener("click", function () { window.print(); });
  window.addEventListener("beforeprint", function () {
    all("details").forEach(function (d) { d.setAttribute("data-was-open", d.open ? "1" : "0"); d.open = true; });
  });
  window.addEventListener("afterprint", function () {
    all("details[data-was-open]").forEach(function (d) { d.open = d.getAttribute("data-was-open") === "1"; d.removeAttribute("data-was-open"); });
  });

  var cards = all("[data-finding]");
  var sevButtons = all("[data-sev-toggle]");
  var cells = all("[data-cell]");
  var state = { sev: {}, conf: "", area: "", review: "", prob: "", q: "" };
  function resetSev() { sevButtons.forEach(function (b) { state.sev[b.getAttribute("data-sev-toggle")] = true; }); }
  resetSev();
  var areaSel = one("#filter-area"), reviewSel = one("#filter-review"), probSel = one("#filter-prob"), search = one("#filter-q"), countEl = one("#finding-count");
  function onlySev() {
    var on = Object.keys(state.sev).filter(function (k) { return state.sev[k]; });
    return on.length === 1 ? on[0] : "";
  }
  function apply() {
    var q = state.q.toLowerCase(), shown = 0;
    cards.forEach(function (c) {
      var ok = state.sev[c.getAttribute("data-sev")] !== false
        && (!state.conf || c.getAttribute("data-conf") === state.conf)
        && (!state.area || c.getAttribute("data-area") === state.area)
        && (!state.review || c.getAttribute("data-review") === state.review)
        && (!state.prob || c.getAttribute("data-prob") === state.prob)
        && (!q || c.textContent.toLowerCase().indexOf(q) !== -1);
      c.hidden = !ok;
      if (ok) shown++;
    });
    sevButtons.forEach(function (b) { b.setAttribute("aria-pressed", String(state.sev[b.getAttribute("data-sev-toggle")] !== false)); });
    var single = onlySev();
    cells.forEach(function (cell) {
      cell.setAttribute("aria-pressed", String(!!state.conf && state.conf === cell.getAttribute("data-conf") && single === cell.getAttribute("data-sev")));
    });
    if (countEl) countEl.textContent = shown === cards.length ? "Showing all " + cards.length : "Showing " + shown + " of " + cards.length;
    var empty = one("#finding-empty");
    if (empty) empty.hidden = shown !== 0 || cards.length === 0;
  }
  sevButtons.forEach(function (b) {
    b.addEventListener("click", function () { var k = b.getAttribute("data-sev-toggle"); state.sev[k] = !state.sev[k]; state.conf = ""; apply(); });
  });
  cells.forEach(function (cell) {
    cell.addEventListener("click", function () {
      if (cell.getAttribute("aria-pressed") === "true") { resetSev(); state.conf = ""; apply(); return; }
      Object.keys(state.sev).forEach(function (k) { state.sev[k] = k === cell.getAttribute("data-sev"); });
      state.conf = cell.getAttribute("data-conf");
      apply();
      var target = one("#findings");
      if (target) target.scrollIntoView();
    });
  });
  if (areaSel) areaSel.addEventListener("change", function () { state.area = areaSel.value; apply(); });
  if (reviewSel) reviewSel.addEventListener("change", function () { state.review = reviewSel.value; apply(); });
  if (probSel) probSel.addEventListener("change", function () { state.prob = probSel.value; apply(); });
  if (search) search.addEventListener("input", function () { state.q = search.value; apply(); });
  var clear = one("#filter-clear");
  if (clear) clear.addEventListener("click", function () {
    resetSev(); state.conf = ""; state.area = ""; state.review = ""; state.prob = ""; state.q = "";
    if (areaSel) areaSel.value = ""; if (reviewSel) reviewSel.value = ""; if (probSel) probSel.value = ""; if (search) search.value = "";
    apply();
  });
  function setOpen(open) { cards.forEach(function (c) { var d = one("details", c); if (d && !c.hidden) d.open = open; }); }
  var ex = one("#expand-all"), co = one("#collapse-all");
  if (ex) ex.addEventListener("click", function () { setOpen(true); });
  if (co) co.addEventListener("click", function () { setOpen(false); });
  function openHash() {
    var id = "";
    try { id = decodeURIComponent((location.hash || "").slice(1)); } catch (e) { return; }
    if (!id) return;
    var el = doc.getElementById(id);
    if (el && el.hasAttribute("data-finding")) {
      if (el.hidden) { one("#filter-clear") && one("#filter-clear").click(); }
      var d = one("details", el); if (d) d.open = true;
    }
  }
  window.addEventListener("hashchange", openHash);
  apply();

  var rows = all("[data-ep]"), epQ = one("#ep-q"), epOnly = one("#ep-only"), epCount = one("#ep-count");
  function applyEp() {
    var q = epQ ? epQ.value.toLowerCase() : "", only = !!(epOnly && epOnly.checked), shown = 0;
    rows.forEach(function (r) {
      var ok = !(only && r.getAttribute("data-findings") === "0") && (!q || r.textContent.toLowerCase().indexOf(q) !== -1);
      r.hidden = !ok;
      if (ok) shown++;
    });
    if (epCount) epCount.textContent = shown === rows.length ? "Showing all " + rows.length : "Showing " + shown + " of " + rows.length;
  }
  if (epQ) epQ.addEventListener("input", applyEp);
  if (epOnly) epOnly.addEventListener("change", applyEp);
  applyEp();

  var graph = one("#access-graph");
  if (graph) {
    var nodes = all(".node", graph), edges = all(".edge", graph), panel = one("#graph-focus"), current = "";
    var intro = panel ? panel.textContent : "";
    var OUT = { protected_by: "protected by", authenticates_with: "authenticates with", trusts_identity_from: "trusts identity from header",
      checks_role: "checks role", reads: "reads", writes: "writes" };
    var IN = { protected_by: "protects", authenticates_with: "verifies identity for", trusts_identity_from: "trusted as identity by",
      checks_role: "checked by", reads: "read by", writes: "written by" };
    var labels = {};
    nodes.forEach(function (n) { labels[n.getAttribute("data-node")] = n.getAttribute("data-label"); });
    function focus(id) {
      if (!id || id === current) {
        current = "";
        graph.classList.remove("focused");
        nodes.concat(edges).forEach(function (el) { el.classList.remove("hl"); });
        if (panel) panel.textContent = intro;
        return;
      }
      current = id;
      var near = {}, groups = {}, order = [];
      near[id] = true;
      edges.forEach(function (e) {
        var s = e.getAttribute("data-s"), t = e.getAttribute("data-t"), on = s === id || t === id;
        e.classList.toggle("hl", on);
        if (!on) return;
        var other = s === id ? t : s, type = e.getAttribute("data-type");
        var key = (s === id ? OUT[type] : IN[type]) || type;
        near[other] = true;
        if (!groups[key]) { groups[key] = []; order.push(key); }
        groups[key].push(labels[other] + (e.getAttribute("data-prov") === "inferred" ? " (inferred)" : ""));
      });
      nodes.forEach(function (n) { n.classList.toggle("hl", !!near[n.getAttribute("data-node")]); });
      graph.classList.add("focused");
      if (!panel) return;
      panel.textContent = "";
      var head = doc.createElement("strong");
      head.textContent = labels[id];
      panel.appendChild(head);
      if (!order.length) { panel.appendChild(doc.createTextNode(" has no drawn connections.")); return; }
      var ul = doc.createElement("ul");
      order.forEach(function (key) {
        var li = doc.createElement("li");
        li.textContent = key + ": " + groups[key].join(", ");
        ul.appendChild(li);
      });
      panel.appendChild(ul);
    }
    nodes.forEach(function (n) {
      n.addEventListener("click", function (ev) { ev.stopPropagation(); focus(n.getAttribute("data-node")); });
      n.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); focus(n.getAttribute("data-node")); }
      });
    });
    graph.addEventListener("click", function () { focus(""); });
    doc.addEventListener("keydown", function (ev) { if (ev.key === "Escape") focus(""); });
  }
  openHash();
})();
"""
