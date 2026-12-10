"""Shared 0-100 severity bands for detection and risk alerts."""

import math


def severity_for(score: float) -> str:
    """Map a finite 0-100 score to one of the four project bands."""
    if type(score) not in (int, float) or not math.isfinite(score) or not 0 <= score <= 100:
        raise ValueError("Invalid severity score")
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"
