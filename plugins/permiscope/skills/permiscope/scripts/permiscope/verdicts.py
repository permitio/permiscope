"""Review verdicts recorded per finding (by fingerprint) after a person or a Goldfish subagent checks it.

A verdict may carry the reviewer's own probability that the finding is real, which must not contradict it.
``apply_verdicts`` attaches each verdict to its finding as ``Finding.review`` together with ``combined``, the
calibrated reading of the reviewer's probability (``probability.combine``). Reports rank and filter on ``combined``
where a review exists.

Verdicts change only how a report presents findings. Gates (``--fail-on``) still count every open finding unless
``--min-probability`` filters them first; suppress reviewed false positives in ``.permiscope.json`` to change what
CI counts on every run.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Sequence

from . import probability
from .model import VERDICTS, Finding
from .redact import redact_line

# Verdicts that take a finding off the to-do list: wrong, or right but deliberate.
SET_ASIDE = ("dismissed", "intended")
_TOP_KEYS = {"$schema", "verdicts"}
_ENTRY_KEYS = {"fingerprint", "verdict", "probability", "note", "reviewer"}
_FINGERPRINT = re.compile(r"[0-9a-f]{16}")
NOTE_CHARS = 600


class VerdictsError(ValueError):
    """An unreadable or invalid verdicts file; the CLI reports it and exits 2."""


@dataclass(frozen=True)
class Verdict:
    fingerprint: str
    verdict: str
    note: str = ""
    reviewer: str = ""
    probability: Optional[float] = None


def load_verdicts(path: Path) -> Dict[str, Verdict]:
    where = str(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise VerdictsError(f"{where}: verdicts file not found") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise VerdictsError(f"{where}: cannot read verdicts ({exc})") from exc
    except json.JSONDecodeError as exc:
        raise VerdictsError(f"{where}: invalid JSON at line {exc.lineno}: {exc.msg}") from exc
    except RecursionError as exc:
        raise VerdictsError(f"{where}: the JSON is nested too deeply for a verdicts file") from exc
    return parse_verdicts(data, where)


def parse_verdicts(data: Any, where: str = "verdicts") -> Dict[str, Verdict]:
    if not isinstance(data, dict):
        raise VerdictsError(f'{where}: top level must be an object such as {{"verdicts": [...]}}')
    unknown = sorted(set(data) - _TOP_KEYS)
    if unknown:
        raise VerdictsError(f"{where}: unknown key(s) {', '.join(unknown)}; allowed: $schema, verdicts")
    entries = data.get("verdicts")
    if not isinstance(entries, list):
        raise VerdictsError(f"{where}: 'verdicts' must be a list")
    out: Dict[str, Verdict] = {}
    for i, item in enumerate(entries):
        at = f"{where}: verdicts[{i}]"
        if not isinstance(item, dict):
            raise VerdictsError(f"{at} must be an object")
        extra = sorted(set(item) - _ENTRY_KEYS)
        if extra:
            raise VerdictsError(f"{at}: unknown key(s) {', '.join(extra)}; allowed: {', '.join(sorted(_ENTRY_KEYS))}")
        fp = item.get("fingerprint")
        if not isinstance(fp, str) or not _FINGERPRINT.fullmatch(fp):
            raise VerdictsError(f"{at}: 'fingerprint' must be the 16 hex characters a scan prints for the finding")
        verdict = item.get("verdict")
        if verdict not in VERDICTS:
            raise VerdictsError(f"{at}: 'verdict' must be one of {', '.join(VERDICTS)}")
        p = item.get("probability")
        if p is not None and (isinstance(p, bool) or not isinstance(p, (int, float)) or not 0 <= p <= 1):
            raise VerdictsError(f"{at}: 'probability' must be a number from 0 to 1")
        if p is not None and ((verdict in SET_ASIDE and p > 0.5) or (verdict in ("confirmed", "likely") and p < 0.5)):
            raise VerdictsError(f"{at}: verdict '{verdict}' contradicts probability {p}; a finding that is {verdict} "
                                f"{'cannot be more' if verdict in SET_ASIDE else 'is at least as'} likely real "
                                f"{'than' if verdict in SET_ASIDE else 'as'} not. Correct one of them")
        for key in ("note", "reviewer"):
            if key in item and not isinstance(item[key], str):
                raise VerdictsError(f"{at}: '{key}' must be a string")
        if fp in out:
            raise VerdictsError(f"{at}: fingerprint {fp} already has a verdict")
        out[fp] = Verdict(
            fingerprint=fp,
            verdict=verdict,
            note=redact_line(item.get("note", "").strip())[:NOTE_CHARS],
            reviewer=redact_line(item.get("reviewer", "").strip())[:80],
            probability=None if p is None else round(float(p), 3),
        )
    return out


def apply_verdicts(findings: Sequence[Finding], verdicts: Mapping[str, Verdict]) -> int:
    """Attach each verdict to its finding as ``review``; return how many findings got one."""
    matched = 0
    for f in findings:
        v = verdicts.get(f.fingerprint)
        if v is None:
            continue
        f.review = {
            "verdict": v.verdict,
            "probability": v.probability,
            "combined": probability.combine(f.probability, v.probability, v.verdict),
            "reviewer": v.reviewer,
            "note": v.note,
        }
        matched += 1
    return matched
