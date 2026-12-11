"""Scoring: scanner alone vs scanner + triage, on the same cases, with the Benchmark's own metrics.

Benchmark score = TPR - FPR (Youden's J): 0 is a coin flip, 1 is perfect. For triage we also report what
matters to the client running it: how many false alarms it removed, and how many real bugs it dropped.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from statistics import median

from sentinel.benchmark import Case
from sentinel.triage import Outcome


@dataclass
class Confusion:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    def add(self, real: bool, flagged: bool) -> None:
        if real and flagged:
            self.tp += 1
        elif real:
            self.fn += 1
        elif flagged:
            self.fp += 1
        else:
            self.tn += 1

    @property
    def tpr(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def fpr(self) -> float:
        return self.fp / (self.fp + self.tn) if self.fp + self.tn else 0.0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def score(self) -> float:
        return self.tpr - self.fpr

    def as_dict(self) -> dict:
        return {"tp": self.tp, "fp": self.fp, "fn": self.fn, "tn": self.tn,
                "tpr": round(self.tpr, 4), "fpr": round(self.fpr, 4),
                "precision": round(self.precision, 4), "score": round(self.score, 4)}


def dismissed(o: Outcome | None, min_confidence: float = 0.0) -> bool:
    return (o is not None and o.status == "ok" and o.verdict == "false_positive"
            and (o.confidence or 0.0) >= min_confidence)


def evaluate(cases: list[Case], alerted: set[str], outcomes: dict[str, Outcome],
             min_confidence: float = 0.0, restrict_to_triaged: bool = True) -> dict:
    """Compare scanner-only vs scanner+triage over `cases`.

    Only alerts that were actually triaged are compared, so a partial run is scored on the cases it
    covered (both columns use the same set). Untriaged alerts are listed in `coverage`.
    """
    by_case = {o.case: o for o in outcomes.values()}
    triaged = {c.name for c in cases if c.name in alerted and c.name in by_case}
    # Score every case: non-alerted cases are TN/FN for both columns; alerted ones only if triaged.
    scope = [c for c in cases
             if not restrict_to_triaged or c.name not in alerted or c.name in triaged]
    scanner, triage = Confusion(), Confusion()
    per_cat: dict[str, tuple[Confusion, Confusion]] = defaultdict(lambda: (Confusion(), Confusion()))
    dropped_real, kept_false, removed_false = [], [], []
    for c in scope:
        flagged = c.name in alerted
        kept = flagged and not dismissed(by_case.get(c.name), min_confidence)
        scanner.add(c.real, flagged)
        triage.add(c.real, kept)
        per_cat[c.category][0].add(c.real, flagged)
        per_cat[c.category][1].add(c.real, kept)
        if flagged and c.real and not kept:
            dropped_real.append(c.name)
        if flagged and not c.real:
            (kept_false if kept else removed_false).append(c.name)
    statuses: dict[str, int] = defaultdict(int)
    for name in triaged:
        statuses[by_case[name].status] += 1
    fp_before = scanner.fp
    return {
        "cases": len(scope),
        "coverage": {"alerts": sum(c.name in alerted for c in cases), "triaged": len(triaged)},
        "min_confidence": min_confidence,
        "scanner": scanner.as_dict(),
        "scanner_plus_triage": triage.as_dict(),
        "false_alarms_removed": round(len(removed_false) / fp_before, 4) if fp_before else 0.0,
        "real_bugs_dropped": len(dropped_real),
        "statuses": dict(statuses),
        "per_category": {cat: {"scanner": s.as_dict(), "triage": t.as_dict()}
                         for cat, (s, t) in sorted(per_cat.items())},
        "dropped_real": sorted(dropped_real),
        "kept_false": sorted(kept_false),
    }


def cost(outcomes: dict[str, Outcome]) -> dict:
    """Median latency, not mean: a laptop that sleeps mid-call turns one alert into hours of wall time."""
    os_ = list(outcomes.values())
    n = len(os_) or 1
    return {"alerts": len(os_),
            "mean_steps": round(sum(o.steps for o in os_) / n, 2),
            "median_seconds": round(median(o.seconds for o in os_), 2) if os_ else 0.0,
            "input_tokens": sum(o.input_tokens for o in os_),
            "output_tokens": sum(o.output_tokens for o in os_),
            "tool_errors": sum(o.tool_errors for o in os_)}
