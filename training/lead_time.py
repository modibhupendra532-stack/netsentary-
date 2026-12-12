"""Training-only threshold selection and recording-level forecast warning timing."""

from statistics import median

from sklearn.metrics import f1_score, precision_score, recall_score

from netsentry.forecast import Recording


def choose_threshold(labels: list[int], probabilities: list[float],
                     recall_target: float | None = None) -> float | None:
    """Choose a probability threshold using training labels and predictions only."""
    if len(labels) != len(probabilities) or len(set(labels)) < 2:
        return None
    if recall_target is not None and not 0 <= recall_target <= 1:
        raise ValueError("recall_target must be between 0 and 1")
    candidates = sorted({0.0, 1.0, *probabilities})
    scored = []
    for threshold in candidates:
        predicted = [int(value >= threshold) for value in probabilities]
        precision = precision_score(labels, predicted, zero_division=0)
        recall = recall_score(labels, predicted, zero_division=0)
        f1 = f1_score(labels, predicted, zero_division=0)
        scored.append((threshold, precision, recall, f1))
    if recall_target is None:
        return max(scored, key=lambda row: (row[3], row[0]))[0]
    eligible = [row for row in scored if row[2] >= recall_target]
    return max(eligible, key=lambda row: (row[1], row[0]))[0] if eligible else None


def recording_lead_time_metrics(
    recordings: list[Recording],
    risk: str,
    timestamps: list[int],
    probabilities: list[float],
    rule_alerts: list[int],
    threshold: float,
) -> dict:
    """Measure first warning versus first recorded rule alert (or event-time fallback)."""
    if len(timestamps) != len(probabilities):
        raise ValueError("timestamps and probabilities must have matching lengths")
    if not 0 <= threshold <= 1:
        raise ValueError("threshold must be between 0 and 1")
    forecast_points = sorted(zip(timestamps, probabilities))
    ordered_alerts = sorted(rule_alerts)
    leads = []
    n_events = warned_early = warned_late = missed = false_warnings = 0
    negative_exposure_ms = 0

    for recording in recordings:
        if risk not in recording.times:
            continue
        points = [(at, probability) for at, probability in forecast_points
                  if recording.start <= at <= recording.end]
        warning = next((at for at, probability in points if probability >= threshold), None)
        events = recording.times[risk]
        if events:
            n_events += 1
            alert = next((at for at in ordered_alerts
                          if recording.start <= at <= recording.end), events[0])
            if warning is None:
                missed += 1
            else:
                lead_seconds = (alert - warning) / 1000
                leads.append(lead_seconds)
                if lead_seconds > 0:
                    warned_early += 1
                else:
                    warned_late += 1
        else:
            negative_exposure_ms += recording.end - recording.start
            if warning is not None:
                false_warnings += 1

    return {
        "n_events": n_events,
        "warned_early": warned_early,
        "warned_late": warned_late,
        "missed": missed,
        "median_lead_time_s": median(leads) if leads else None,
        "false_warnings_per_hour": (
            false_warnings / (negative_exposure_ms / 3_600_000)
            if negative_exposure_ms else None
        ),
    }
