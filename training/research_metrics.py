"""Shared denominators for the offline research report."""

import math
from collections import Counter
from statistics import median


def ratio(n: float, total: float) -> float | None:
    """Leave an unsupported rate undefined."""
    return n / total if total else None


def binary(actual: list, decisions: list, probabilities: list | None = None) -> dict:
    """Count silence as a missed opportunity on positives. None means abstention."""
    if any(type(v) not in (int, bool) or v not in (0, 1) for v in actual):
        raise ValueError("Expected binary labels")
    if any(v is not None and (type(v) not in (int, bool) or v not in (0, 1)) for v in decisions):
        raise ValueError("Expected binary decisions or abstentions")
    counts = Counter((y, bool(d)) for y, d in zip(actual, decisions, strict=True))
    tp, fp, tn, fn = (counts[k] for k in ((1, True), (0, True), (0, False), (1, False)))
    n = len(actual)
    idle = decisions.count(None)
    result = dict(n=n, tp=tp, fp=fp, tn=tn, fn=fn, precision=ratio(tp, tp+fp),
                  recall=ratio(tp, tp+fn), f1=ratio(2*tp, 2*tp+fp+fn), fpr=ratio(fp, fp+tn),
                  fnr=ratio(fn, tp+fn), abstained=idle, coverage=ratio(n-idle, n),
                  abstention_rate=ratio(idle, n))
    if probabilities is not None:
        bins = [[] for _ in range(10)]
        squared = 0.0
        for y, p in zip(actual, probabilities, strict=True):
            if type(p) not in (float, int) or not 0 <= p <= 1:
                raise ValueError("Invalid probability")
            bins[min(9, int(p*10))].append((y, p))
            squared += (y-p)**2
        calibration = [dict(bin=i, n=len(b), predicted=sum(p for _, p in b)/len(b),
                            observed=sum(y for y, _ in b)/len(b)) for i, b in enumerate(bins) if b]
        error = sum(b["n"]*abs(b["predicted"]-b["observed"]) for b in calibration)
        result.update(brier=ratio(squared, n), calibration=calibration, ece=ratio(error, n))
    return result


def distribution(values: list) -> dict:
    """Nearest-rank p95 with the observed sample size."""
    if any(not math.isfinite(v) or v < 0 for v in values):
        raise ValueError("Expected finite nonnegative measurements")
    return dict(n=len(values), median=median(values) if values else None,
                p95=sorted(values)[math.ceil(.95*len(values))-1] if values else None)
