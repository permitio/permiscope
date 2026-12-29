"""Calibrated probability that a finding is real and worth a developer's time.

A logistic model over the rule, its kind and confidence, the screening signals (``screening.py``), and how many times
the same rule fired in the project. ``scripts/calibrate.py`` fits the coefficients on judged findings from real
repositories and the example apps and writes them to ``calibration.py``.

``CUTOFF`` is the balanced cutoff: the probability that maximizes F1 (equal weight on precision and recall),
averaged over held-out real repositories and held-out example apps so that neither quiet production code nor
deliberately vulnerable code sets it alone.

Two limits of the fit matter when reading a probability. ``scale`` lowers every finding by the size of the
repository, so a large repository's findings sit lower than a small one's. And a Goldfish or human review replaces
the estimate: with the current fit the engine's weight in ``combine`` is zero.
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Dict, Iterable, Mapping, Optional, Sequence

from . import calibration
from .model import Finding

CUTOFF: float = calibration.CUTOFF
# Probability a reviewer verdict implies when the reviewer gave no number.
VERDICT_PROBABILITY: Mapping[str, float] = calibration.VERDICT_PROBABILITY
# A few dozen judged reviews per verdict cannot support odds beyond 1 in 100 either way.
REVIEW_BOUNDS = (0.01, 0.99)
_EPS = 1e-4


def features(f: Finding, cluster: int, *, with_signals: bool = True, files: int = 0) -> Dict[str, float]:
    """Model inputs. ``cluster`` is how many findings of the same rule the scan produced, this one included, and
    ``files`` how many files the scan analyzed."""
    keys = [s["key"] for s in f.screening or ()] if with_signals else []
    return feature_vector(f.rule_id, f.kind, f.confidence, keys, cluster, files)


def feature_vector(rule_id: str, kind: str, confidence: str, signal_keys: Iterable[str], cluster: int,
                   files: int = 0) -> Dict[str, float]:
    x = {
        "bias": 1.0,
        f"rule:{rule_id}": 1.0,
        f"kind:{kind}": 1.0,
        f"confidence:{confidence}": 1.0,
        f"rule-confidence:{rule_id}:{confidence}": 1.0,
        "cluster": math.log1p(max(0, cluster - 1)),
        "scale": math.log10(1 + max(0, files)),
    }
    for key in signal_keys:
        x[f"signal:{key}"] = 1.0
    return x


def score(x: Mapping[str, float], coef: Mapping[str, float]) -> float:
    """Screening only ever argues against a finding, so a signal that was fitted with a positive weight counts as zero."""
    return sigmoid(sum((min(0.0, coef.get(k, 0.0)) if k.startswith("signal:") else coef.get(k, 0.0)) * v
                       for k, v in x.items()))


def cluster_sizes(findings: Iterable[Finding]) -> Counter:
    return Counter(f.rule_id for f in findings)


def annotate(findings: Sequence[Finding], *, files: int = 0) -> None:
    """Set ``probability`` on every finding (and ``review.combined`` where a review is attached)."""
    sizes = cluster_sizes(findings)
    for f in findings:
        f.probability = estimate(f, sizes[f.rule_id], files=files)
        if f.review:
            f.review["combined"] = combine(f.probability, f.review.get("probability"), f.review.get("verdict"))


def estimate(f: Finding, cluster: int, signals: Optional[Sequence[Mapping[str, str]]] = None, *,
             files: int = 0) -> float:
    """The engine probability for ``f``, optionally with a different set of screening signals."""
    x = features(f, cluster, with_signals=signals is None, files=files)
    for s in signals or ():
        x[f"signal:{s['key']}"] = 1.0
    return round(score(x, calibration.FULL), 3)


def prior(f: Finding, cluster: int, *, files: int = 0) -> float:
    """The probability from the rule, kind, confidence, and project size alone, before any screening signal."""
    return round(score(features(f, cluster, with_signals=False, files=files), calibration.PRIOR), 3)


def combine(engine: Optional[float], reviewer: Optional[float], verdict: Optional[str] = None) -> float:
    """Merge the engine's probability with a reviewer's verdict and probability, weighted as fitted on judged
    findings. The fitted engine weight is zero, so the reviewer's number decides. Without one, the share of findings
    with that verdict that were real stands in."""
    implied = VERDICT_PROBABILITY.get(verdict or "", 0.5)
    if reviewer is None:
        reviewer = implied
    if engine is None:
        return _bounded(reviewer)
    c = calibration.REVIEW
    z = (c["intercept"] + c["engine"] * logit(engine) + c["reviewer"] * logit(reviewer)
         + c.get("verdict", 0.0) * logit(implied))
    return _bounded(sigmoid(z))


def _bounded(p: float) -> float:
    low, high = REVIEW_BOUNDS
    return round(min(high, max(low, p)), 3)


def model_info() -> Dict[str, object]:
    return {"cutoff": CUTOFF, "fitted": calibration.FITTED}


def effective(f: Finding) -> Optional[float]:
    """The probability to rank and filter on: the combined review score when reviewed, else the engine's."""
    if f.review and f.review.get("combined") is not None:
        return f.review["combined"]
    return f.probability


def meets(f: Finding, minimum: Optional[float]) -> bool:
    """Unscored findings (from a scan JSON written before probabilities existed) always pass, and the balanced cutoff
    never drops a finding that stands out."""
    if minimum is None or minimum <= 0:
        return True
    p = effective(f)
    return p is None or p >= minimum or (minimum <= CUTOFF and _stands_out(f))


# Screening signals about the whole project say nothing about one finding.
_PROJECT_SIGNALS = {"rls", "policy-files", "project-authz", "denial-tests", "single-user-mcp", "local-cli-app", "no-cookie-auth"}


def _stands_out(f: Finding) -> bool:
    """A high-confidence critical or high vulnerability that nothing argues against. Its probability falls with the
    size of the repository alone, so a gate on the balanced cutoff must not let it through."""
    return (f.review is None and f.kind == "vulnerability" and f.severity in ("critical", "high") and f.confidence == "high"
            and all(s["key"] in _PROJECT_SIGNALS for s in f.screening or ()))


def above_cutoff(findings: Iterable[Finding], cutoff: float = CUTOFF) -> int:
    return sum(1 for f in findings if meets(f, cutoff))


def parse_minimum(text: str) -> float:
    """``balanced`` or a number from 0 to 1 (a percentage such as ``40%`` also works)."""
    t = text.strip().lower()
    if t in ("balanced", "cutoff", "default"):
        return CUTOFF
    try:
        value = float(t[:-1]) / 100 if t.endswith("%") else float(t)
    except ValueError as exc:
        raise ValueError(f"{text!r} is not a probability; use a number from 0 to 1 or 'balanced'") from exc
    if not 0 <= value <= 1:
        raise ValueError(f"{text!r} is outside 0 to 1")
    return value


def label(p: Optional[float]) -> str:
    """Short wording for a probability, relative to the balanced cutoff."""
    if p is None:
        return "unscored"
    if p >= max(0.75, CUTOFF):
        return "likely real"
    if p >= CUTOFF:
        return "worth a look"
    return "likely noise"


def percent(p: Optional[float]) -> str:
    return "—" if p is None else f"{round(p * 100):d}%"


def sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


def logit(p: float) -> float:
    p = min(1 - _EPS, max(_EPS, p))
    return math.log(p / (1 - p))
