#!/usr/bin/env python3
"""Fit Permiscope's finding probabilities and the balanced cutoff from judged findings.

Inputs are judged findings from real repositories, which stay private. The script publishes only aggregate numbers.

  --dataset  JSON list of {"repo", "label" (1 real / 0 false positive or intended), "weight", "cluster", "files",
             "finding": {"rule_id", "kind", "confidence", "fingerprint", "screening": [{"key"}]}}. ``weight`` is
             how many open findings of the same repo and rule the row stands for (findings were sampled per repo
             and rule); ``files`` is how many files the scan analyzed.
  --reviews  optional JSON list of {"repo", "fingerprint", "label", "weight", "engine", "reviewer", "verdict"} from
             zero-context Goldfish reviewers, used to fit how a reviewer's verdict and probability combine with the
             engine's. ``--write`` needs it.

The model is a weighted logistic regression (L2, Newton's method) evaluated leave-one-repository-out. The example
apps join the fit as extra repositories at ``--example-weight``, judged by their ``expected.json``. The balanced
cutoff is the probability that maximizes F1 averaged over held-out real repositories and held-out example apps, so
that neither sets it alone; expected example findings should stay at or above it.

  python3 scripts/calibrate.py --dataset judged.json [--reviews reviews.json]
  python3 scripts/calibrate.py --dataset judged.json --reviews reviews.json --write
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins" / "permiscope" / "skills" / "permiscope" / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))

from permiscope import engine  # noqa: E402
from permiscope.probability import feature_vector, logit, sigmoid  # noqa: E402

CALIBRATION_PY = ROOT / "plugins" / "permiscope" / "skills" / "permiscope" / "scripts" / "permiscope" / "calibration.py"
REPORT_JSON = ROOT / "reports" / "calibration.json"
DEFAULT_VERDICTS = {"confirmed": 0.9, "likely": 0.7, "needs-runtime": 0.4, "dismissed": 0.08, "intended": 0.08}
GRID = [(lr, lo) for lr in (3.0, 10.0, 30.0) for lo in (1.0, 3.0)]

Row = Tuple[Dict[str, float], int, float]


# ---------------------------------------------------------------------------
# Weighted L2 logistic regression
# ---------------------------------------------------------------------------

def _solve(a: List[List[float]], b: List[float]) -> List[float]:
    n = len(b)
    m = [row[:] + [b[i]] for i, row in enumerate(a)]
    for col in range(n):
        piv = max(range(col, n), key=lambda r: abs(m[r][col]))
        m[col], m[piv] = m[piv], m[col]
        d = m[col][col]
        if abs(d) < 1e-12:
            continue
        for r in range(col + 1, n):
            factor = m[r][col] / d
            if factor:
                for c in range(col, n + 1):
                    m[r][c] -= factor * m[col][c]
    x = [0.0] * n
    for r in range(n - 1, -1, -1):
        d = m[r][r]
        x[r] = 0.0 if abs(d) < 1e-12 else (m[r][n] - sum(m[r][c] * x[c] for c in range(r + 1, n))) / d
    return x


def fit(rows: Sequence[Row], penalty: Callable[[str], float]) -> Dict[str, float]:
    names = sorted({k for x, _, _ in rows for k in x})
    idx = {k: i for i, k in enumerate(names)}
    lam = [penalty(k) for k in names]
    total = sum(w for _, _, w in rows) or 1.0
    scale = len(rows) / total
    beta = [0.0] * len(names)
    for _ in range(60):
        g = [lam[i] * beta[i] for i in range(len(names))]
        h = [[0.0] * len(names) for _ in names]
        for i in range(len(names)):
            h[i][i] = lam[i] + 1e-6
        for x, y, w in rows:
            items = [(idx[k], v) for k, v in x.items()]
            p = sigmoid(sum(beta[i] * v for i, v in items))
            ws = w * scale
            r, s = ws * (p - y), ws * p * (1 - p)
            for i, v in items:
                g[i] += r * v
                hi = h[i]
                for j, u in items:
                    hi[j] += s * v * u
        step = _solve(h, g)
        beta = [b - s for b, s in zip(beta, step)]
        if max(abs(s) for s in step) < 1e-7:
            break
    return {k: beta[idx[k]] for k in names}


def fit_model(rows: Sequence[Row], penalty: Callable[[str], float]) -> Dict[str, float]:
    """``fit`` with every screening signal's weight at zero or below: a signal argues against a finding, so a positive
    weight is an artifact of the sample. A signal whose weight comes out positive is dropped and the rest refitted."""
    dropped: set = set()
    while True:
        coef = fit([({k: v for k, v in x.items() if k not in dropped}, y, w) for x, y, w in rows], penalty)
        positive = [k for k, v in coef.items() if k.startswith("signal:") and v > 0]
        if not positive:
            return coef
        dropped.add(max(positive, key=lambda k: coef[k]))


def predict(x: Mapping[str, float], coef: Mapping[str, float]) -> float:
    return sigmoid(sum(coef.get(k, 0.0) * v for k, v in x.items()))


def _penalty(rule_lam: float, other_lam: float) -> Callable[[str], float]:
    return lambda k: 0.0 if k == "bias" else (rule_lam if k.startswith(("rule:", "rule-confidence:")) else other_lam)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def auc(scored: Sequence[Tuple[float, int, float]]) -> float:
    pos = [(p, w) for p, y, w in scored if y]
    neg = [(p, w) for p, y, w in scored if not y]
    num = sum(wp * wn * (1.0 if pp > pn else 0.5 if pp == pn else 0.0) for pp, wp in pos for pn, wn in neg)
    den = sum(w for _, w in pos) * sum(w for _, w in neg)
    return num / den if den else float("nan")


def brier(scored: Sequence[Tuple[float, int, float]]) -> float:
    return sum(w * (p - y) ** 2 for p, y, w in scored) / sum(w for _, _, w in scored)


def log_loss(scored: Sequence[Tuple[float, int, float]]) -> float:
    eps = 1e-6
    return -sum(w * (y * math.log(max(p, eps)) + (1 - y) * math.log(max(1 - p, eps))) for p, y, w in scored) / sum(
        w for _, _, w in scored)


def confusion(scored: Sequence[Tuple[float, int, float]], cutoff: float) -> Dict[str, float]:
    tp = sum(w for p, y, w in scored if y and p >= cutoff)
    fp = sum(w for p, y, w in scored if not y and p >= cutoff)
    fn = sum(w for p, y, w in scored if y and p < cutoff)
    tn = sum(w for p, y, w in scored if not y and p < cutoff)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    specificity = tn / (tn + fp) if tn + fp else 0.0
    return {
        "precision": precision, "recall": recall, "specificity": specificity,
        "f1": 2 * tp / (2 * tp + fp + fn) if tp else 0.0,
        "balanced_accuracy": (recall + specificity) / 2,
        "kept_share": (tp + fp) / (tp + fp + fn + tn) if tp + fp + fn + tn else 0.0,
    }


def nested_confusion(scored: Sequence["Scored"], metric: str) -> Dict[str, float]:
    """``confusion`` on real repositories, each judged at a cutoff chosen on everything but itself. Choosing one cutoff on every
    held-out prediction and reporting it on the same predictions would be optimistic."""
    hits = []
    for repo in sorted({s[4][0] for s in scored if s[3] == "real-world"}):
        others = [[s[:3] for s in scored if s[4][0] != repo and s[3] == source] for source in ("real-world", "example")]
        cutoff = best_cutoff(others, metric)
        hits += [(1.0 if p >= cutoff else 0.0, y, w) for p, y, w, _, key in scored if key[0] == repo]
    return confusion(hits, 0.5)


CUTOFF_GRID = [round(0.01 * i, 2) for i in range(1, 100)]


def best_cutoff(groups: Sequence[Sequence[Tuple[float, int, float]]], metric: str) -> float:
    """The cutoff maximizing ``metric`` averaged over ``groups`` (real-world repos and example apps count equally)."""
    groups = [g for g in groups if g]
    values = [(sum(confusion(g, t)[metric] for g in groups) / len(groups), t) for t in CUTOFF_GRID]
    top = max(v for v, _ in values)
    plateau = [t for v, t in values if v >= top - 1e-9]
    return plateau[len(plateau) // 2]


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------

def load_dataset(path: Path) -> List[dict]:
    rows = json.loads(path.read_text(encoding="utf-8"))
    for r in rows:
        r.setdefault("source", "real-world")
    return rows


def add_features(rows: Sequence[dict]) -> None:
    for r in rows:
        f = r["finding"]
        keys = [s["key"] for s in f.get("screening") or ()]
        size = (int(r.get("cluster", 1)), int(r.get("files", 0)))
        r["x_full"] = feature_vector(f["rule_id"], f["kind"], f["confidence"], keys, *size)
        r["x_prior"] = feature_vector(f["rule_id"], f["kind"], f["confidence"], (), *size)


def example_rows(weight: float) -> List[dict]:
    """Findings on the example apps, judged by each app's ``expected.json``: expected findings are real, anything else
    open is a false positive, and findings listed in ``allowed_extra`` are left out."""
    from eval_examples import match_labels  # noqa: E402

    rows: List[dict] = []
    for app in sorted(p for p in (ROOT / "examples").iterdir() if p.is_dir()):
        result = engine.scan(app)
        sizes = Counter(f.rule_id for f in result.findings)
        labels, allowed, _ = match_labels(app, result) if (app / "expected.json").exists() else ({}, set(), [])
        matched = set(labels.values())
        for i, f in enumerate(result.findings):
            if f.status != "open" or i in allowed:
                continue
            rows.append({
                "repo": f"example:{app.name}", "source": "example", "label": int(i in matched), "weight": weight,
                "cluster": sizes[f.rule_id], "files": result.coverage.files_analyzed,
                "finding": {"rule_id": f.rule_id, "kind": f.kind, "confidence": f.confidence, "category": f.category,
                            "screening": [{"key": s["key"]} for s in f.screening]},
            })
    return rows


Scored = Tuple[float, int, float, str, Tuple[str, str]]


def leave_one_repo_out(rows: Sequence[dict], key: str, rule_lam: float, other_lam: float) -> List[Scored]:
    """Held-out predictions as (probability, label, weight, source, (repo, fingerprint))."""
    out = []
    for repo in sorted({r["repo"] for r in rows}):
        train = [(r[key], r["label"], r["weight"]) for r in rows if r["repo"] != repo]
        coef = fit_model(train, _penalty(rule_lam, other_lam))
        out += [(predict(r[key], coef), r["label"], r["weight"], r["source"],
                 (r["repo"], r["finding"].get("fingerprint", ""))) for r in rows if r["repo"] == repo]
    return out


def choose_penalty(rows: Sequence[dict], key: str) -> Tuple[float, float, List[Scored]]:
    best = None
    for rule_lam, other_lam in GRID:
        scored = leave_one_repo_out(rows, key, rule_lam, other_lam)
        loss = log_loss([s[:3] for s in scored])
        if best is None or loss < best[0]:
            best = (loss, rule_lam, other_lam, scored)
    assert best is not None
    return best[1], best[2], best[3]


def _subset(scored: Sequence[Scored], source: Optional[str] = None) -> List[Tuple[float, int, float]]:
    return [(p, y, w) for p, y, w, s, _ in scored if source is None or s == source]


def examples_check(coef: Mapping[str, float], cutoff: float) -> Dict[str, object]:
    from eval_examples import match_labels  # noqa: E402

    expected_total = expected_kept = 0
    unexpected_kept = secure_kept = 0
    probabilities: List[float] = []
    for exp_path in sorted((ROOT / "examples").glob("*/expected.json")):
        app = exp_path.parent
        data = json.loads(exp_path.read_text(encoding="utf-8"))
        result = engine.scan(app)
        sizes = Counter(f.rule_id for f in result.findings)
        scores = [predict(feature_vector(f.rule_id, f.kind, f.confidence, [s["key"] for s in f.screening],
                                         sizes[f.rule_id], result.coverage.files_analyzed), coef) for f in result.findings]
        labels, allowed, _ = match_labels(app, result)
        matched = set(labels.values())
        expected_total += len(data.get("expected", []))
        for i in matched:
            probabilities.append(scores[i])
            expected_kept += scores[i] >= cutoff
        unexpected_kept += sum(1 for i, f in enumerate(result.findings)
                               if i not in matched | allowed and f.status == "open" and scores[i] >= cutoff)
    for secure in sorted((ROOT / "examples").glob("secure-*")):
        result = engine.scan(secure)
        sizes = Counter(f.rule_id for f in result.findings)
        secure_kept += sum(1 for f in result.findings if f.status == "open" and predict(
            feature_vector(f.rule_id, f.kind, f.confidence, [s["key"] for s in f.screening], sizes[f.rule_id],
                           result.coverage.files_analyzed), coef) >= cutoff)
    probabilities.sort()
    return {
        "expected_findings": expected_total,
        "recall_at_cutoff": round(expected_kept / expected_total, 3) if expected_total else None,
        "median_probability": round(probabilities[len(probabilities) // 2], 3) if probabilities else None,
        "unexpected_above_cutoff": unexpected_kept,
        "secure_twin_findings_above_cutoff": secure_kept,
    }


# ---------------------------------------------------------------------------
# Reviewer combination
# ---------------------------------------------------------------------------

def verdict_probabilities(reviews: Sequence[Mapping[str, object]]) -> Dict[str, float]:
    """Share of each verdict's findings that were real, shrunk toward a default by two pseudo-observations."""
    by_verdict = defaultdict(list)
    for r in reviews:
        by_verdict[str(r.get("verdict"))].append(int(r["label"]))  # type: ignore[call-overload]
    return {v: round((sum(by_verdict.get(v, [])) + 2 * d) / (len(by_verdict.get(v, [])) + 2), 3)
            for v, d in DEFAULT_VERDICTS.items()}


def review_features(r: Mapping[str, object], verdicts: Mapping[str, float], *, use_verdict: bool) -> Dict[str, float]:
    implied = verdicts.get(str(r.get("verdict")), 0.5)
    reviewer = r.get("reviewer")
    x = {"bias": 1.0, "engine": logit(float(r["engine"])),  # type: ignore[arg-type]
         "reviewer": logit(float(implied if reviewer is None else reviewer))}  # type: ignore[arg-type]
    if use_verdict:
        x["verdict"] = logit(implied)
    return x


def fit_review_weights(rows: Sequence[Row]) -> Dict[str, float]:
    """Fit the combination with every evidence weight at zero or above.

    The reviewed sample covers rules evenly rather than in proportion, so a free fit can give the engine a negative
    weight, which would rank a finding lower the more confident the scan was. A feature whose weight comes out
    negative is dropped and the rest refitted.
    """
    dropped: set = set()
    while True:
        c = fit([({k: v for k, v in x.items() if k not in dropped}, y, w) for x, y, w in rows],
                lambda k: 0.0 if k == "bias" else 0.1)
        negative = [k for k, v in c.items() if k != "bias" and v < 0]
        if not negative:
            return {**{k: 0.0 for k in dropped}, **c}
        dropped.add(min(negative, key=lambda k: c[k]))


def _review_oof(reviews: Sequence[dict], *, use_verdict: bool) -> List[Tuple[float, int, float]]:
    out = []
    for repo in sorted({r["repo"] for r in reviews}):
        train = [r for r in reviews if r["repo"] != repo]
        verdicts = verdict_probabilities(train)
        c = fit_review_weights([(review_features(r, verdicts, use_verdict=use_verdict), r["label"],
                                 r.get("weight", 1.0)) for r in train])
        out += [(predict(review_features(r, verdicts, use_verdict=use_verdict), c), r["label"], r.get("weight", 1.0))
                for r in reviews if r["repo"] == repo]
    return out


def fit_reviews(reviews: Sequence[dict], cutoff: float, held_out: Optional[Mapping[Tuple[str, str], float]] = None
                ) -> Tuple[Dict[str, float], Dict[str, float], Dict[str, object]]:
    """Fit how a reviewer's verdict and probability combine with the engine's probability.

    ``held_out`` replaces each reviewed finding's engine probability with the one predicted while its repository was
    left out of the engine fit, so the combination does not lean on an engine score that already saw the label. The
    verdict term is kept only if it lowers held-out log loss.
    """
    if held_out:
        reviews = [dict(r, engine=held_out.get((r["repo"], r["fingerprint"]), r["engine"])) for r in reviews]
    candidates = {flag: _review_oof(reviews, use_verdict=flag) for flag in (False, True)}
    use_verdict = log_loss(candidates[True]) < log_loss(candidates[False])
    combined_oof = candidates[use_verdict]
    verdicts = verdict_probabilities(reviews)
    coef = fit_review_weights([(review_features(r, verdicts, use_verdict=use_verdict), r["label"],
                                r.get("weight", 1.0)) for r in reviews])
    engine_only = [(float(r["engine"]), r["label"], r.get("weight", 1.0)) for r in reviews]
    reviewer_only = [(float(r["reviewer"]) if r.get("reviewer") is not None else verdicts.get(str(r["verdict"]), 0.5),
                      r["label"], r.get("weight", 1.0)) for r in reviews]
    by_verdict = defaultdict(list)
    for r in reviews:
        by_verdict[str(r.get("verdict"))].append(r["label"])
    metrics = {
        "reviewed_findings": len(reviews),
        "real_findings": sum(r["label"] for r in reviews),
        "repositories": len({r["repo"] for r in reviews}),
        "verdicts": {v: {"findings": len(ls), "real": sum(ls)} for v, ls in sorted(by_verdict.items())},
        "uses_verdict": use_verdict,
        "log_loss_combined": {"without_verdict": round(log_loss(candidates[False]), 4),
                              "with_verdict": round(log_loss(candidates[True]), 4)},
        "auc_engine": round(auc(engine_only), 3),
        "auc_reviewer": round(auc(reviewer_only), 3),
        "auc_combined": round(auc(combined_oof), 3),
        "at_cutoff_engine": {k: round(v, 3) for k, v in confusion(engine_only, cutoff).items()},
        "at_cutoff_reviewer": {k: round(v, 3) for k, v in confusion(reviewer_only, cutoff).items()},
        "at_cutoff_combined": {k: round(v, 3) for k, v in confusion(combined_oof, cutoff).items()},
        "combined_best_cutoff": best_cutoff([combined_oof], "f1"),
    }
    review = {"intercept": round(coef["bias"], 3), "engine": round(coef["engine"], 3),
              "reviewer": round(coef["reviewer"], 3), "verdict": round(coef.get("verdict", 0.0), 3)}
    return review, verdicts, metrics


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _dict_literal(d: Mapping[str, object], indent: int = 4) -> str:
    pad = " " * indent
    body = "".join(f"{pad}{json.dumps(k)}: {json.dumps(v)},\n" for k, v in d.items())
    return "{\n" + body + "}"


def write_module(full: Mapping[str, float], prior: Mapping[str, float], cutoff: float, review: Mapping[str, float],
                 verdicts: Mapping[str, float], metrics: Mapping[str, object]) -> None:
    text = (
        '"""Fitted probability coefficients. Generated by ``scripts/calibrate.py``; do not edit by hand."""\n\n'
        f"FITTED = {json.dumps(str(dt.date.today()))}\n"
        f"CUTOFF = {cutoff}\n"
        f"FULL = {_dict_literal(_rounded(full))}\n"
        f"PRIOR = {_dict_literal(_rounded(prior))}\n"
        f"REVIEW = {_dict_literal(review)}\n"
        f"VERDICT_PROBABILITY = {_dict_literal(verdicts)}\n"
        f"METRICS = {_dict_literal(metrics)}\n"
    )
    CALIBRATION_PY.write_text(text, encoding="utf-8")


def _rounded(coef: Mapping[str, float]) -> Dict[str, float]:
    return {k: round(v, 3) for k, v in sorted(coef.items(), key=lambda kv: (kv[0] != "bias", kv[0])) if abs(v) >= 5e-4 or k == "bias"}


def _opt_round(value: float, ndigits: int = 3) -> Optional[float]:
    return None if math.isnan(value) else round(value, ndigits)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", type=Path, required=True)
    ap.add_argument("--reviews", type=Path)
    ap.add_argument("--example-weight", type=float, default=0.25,
                    help="weight of each example-app finding relative to one real-world finding (0 leaves them out)")
    ap.add_argument("--write", action="store_true", help="write calibration.py and reports/calibration.json")
    args = ap.parse_args(argv)
    if args.write and not args.reviews:
        ap.error("--write needs --reviews: without it the fitted reviewer weights would be replaced by defaults")

    real = load_dataset(args.dataset)
    examples_judged = example_rows(args.example_weight) if args.example_weight > 0 else []
    rows = real + examples_judged
    add_features(rows)
    repos = sorted({r["repo"] for r in real})
    rl_full, ol_full, scored_full = choose_penalty(rows, "x_full")
    rl_prior, ol_prior = rl_full, ol_full
    scored_prior = leave_one_repo_out(rows, "x_prior", rl_prior, ol_prior)
    oof_real, oof_examples = _subset(scored_full, "real-world"), _subset(scored_full, "example")
    cutoff = best_cutoff([oof_real, oof_examples], "f1")
    balanced = best_cutoff([oof_real, oof_examples], "balanced_accuracy")
    curve = [{"cutoff": t, "real_world": {k: round(v, 3) for k, v in confusion(oof_real, t).items() if k in ("precision", "recall", "f1")},
              "examples": {k: round(v, 3) for k, v in confusion(oof_examples, t).items() if k in ("precision", "recall", "f1")}
              if oof_examples else None} for t in CUTOFF_GRID[4::5]]
    unweighted = [(p, y, 1.0) for p, y, _ in oof_real]
    full = fit_model([(r["x_full"], r["label"], r["weight"]) for r in rows], _penalty(rl_full, ol_full))
    prior = fit([(r["x_prior"], r["label"], r["weight"]) for r in rows], _penalty(rl_prior, ol_prior))
    base_rate = sum(r["weight"] for r in real if r["label"]) / sum(r["weight"] for r in real)
    examples = examples_check(full, cutoff)

    review, verdicts, review_metrics = dict(REVIEW_DEFAULT), dict(DEFAULT_VERDICTS), {}
    if args.reviews:
        held_out = {key: p for p, _, _, _, key in scored_full}
        review, verdicts, review_metrics = fit_reviews(json.loads(args.reviews.read_text(encoding="utf-8")), cutoff,
                                                       held_out)

    at = confusion(oof_real, cutoff)
    nested = nested_confusion(scored_full, "f1")
    by_category = defaultdict(lambda: [0.0, 0.0])
    for r in real:
        cat = r["finding"].get("category") or "unknown"
        by_category[cat][0] += r["weight"]
        by_category[cat][1] += r["weight"] * r["label"]
    oof_real_prior = _subset(scored_prior, "real-world")
    report = {
        "fitted": str(dt.date.today()),
        "judged_findings": len(real),
        "repositories": len(repos),
        "real_findings": sum(r["label"] for r in real),
        "population_findings": round(sum(r["weight"] for r in real)),
        "population_base_rate": round(base_rate, 3),
        "example_findings": len(examples_judged),
        "example_weight": args.example_weight,
        "model": {"penalty_rule": rl_full, "penalty_other": ol_full, "features": len(full)},
        "held_out": {
            "auc_prior": round(auc(oof_real_prior), 3),
            "auc_with_screening": round(auc(oof_real), 3),
            "brier_prior": round(brier(oof_real_prior), 4),
            "brier_with_screening": round(brier(oof_real), 4),
            "log_loss_prior": round(log_loss(oof_real_prior), 4),
            "log_loss_with_screening": round(log_loss(oof_real), 4),
            "auc_examples": _opt_round(auc(oof_examples), 3) if oof_examples else None,
        },
        "cutoff": cutoff,
        # Chosen and measured on the same held-out predictions, so optimistic; `at_cutoff_nested` is not.
        "at_cutoff": {k: round(v, 3) for k, v in at.items()},
        "at_cutoff_nested": {k: round(v, 3) for k, v in nested.items()},
        "at_cutoff_unweighted": {k: round(v, 3) for k, v in confusion(unweighted, cutoff).items()},
        "at_cutoff_examples_held_out": {k: round(v, 3) for k, v in confusion(oof_examples, cutoff).items()}
        if oof_examples else None,
        "balanced_accuracy_cutoff": balanced,
        "at_balanced_accuracy_cutoff": {k: round(v, 3) for k, v in confusion(oof_real, balanced).items()},
        "curve": curve,
        "by_category": {c: {"findings": round(n), "precision": round(t / n, 3) if n else None}
                        for c, (n, t) in sorted(by_category.items())},
        "examples": examples,
        "reviews": review_metrics,
    }
    metrics = {
        "judged_findings": report["judged_findings"], "repositories": report["repositories"],
        "population_base_rate": report["population_base_rate"],
        "auc": report["held_out"]["auc_with_screening"],
        "precision_at_cutoff": report["at_cutoff_nested"]["precision"],
        "recall_at_cutoff": report["at_cutoff_nested"]["recall"],
        "f1_at_cutoff": report["at_cutoff_nested"]["f1"], "example_recall_at_cutoff": examples["recall_at_cutoff"],
    }
    print(json.dumps(report, indent=2, allow_nan=False))
    if args.write:
        write_module(full, prior, cutoff, review, verdicts, metrics)
        REPORT_JSON.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        print(f"wrote {CALIBRATION_PY.relative_to(ROOT)} and {REPORT_JSON.relative_to(ROOT)}", file=sys.stderr)
    return 0


REVIEW_DEFAULT = {"intercept": 0.0, "engine": 0.5, "reviewer": 0.5, "verdict": 0.0}

if __name__ == "__main__":
    raise SystemExit(main())
