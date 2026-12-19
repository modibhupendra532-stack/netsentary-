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
    horizon_ms: int = 600_000,
    cooldown_s: int = 120,
) -> dict:
    """Measure event-specific warnings; old pre-horizon alarms count as false warnings."""
    if len(timestamps) != len(probabilities):
        raise ValueError("timestamps and probabilities must have matching lengths")
    if not 0 <= threshold <= 1:
        raise ValueError("threshold must be between 0 and 1")
    if type(horizon_ms) is not int or horizon_ms <= 0:
        raise ValueError("horizon_ms must be a positive integer")
    if type(cooldown_s) is not int or cooldown_s < 0:
        raise ValueError("cooldown_s must be a non-negative integer")
    forecast_points = sorted(zip(timestamps, probabilities))
    ordered_alerts = sorted(rule_alerts)
    warning_times = []
    previously_warned = False
    previous_warning_at = None
    for at, probability in forecast_points:
        if previous_warning_at is not None and at - previous_warning_at > horizon_ms:
            previously_warned = False
        is_warning = probability >= threshold
        if is_warning and not previously_warned:
            warning_times.append(at)
        previously_warned = is_warning
        previous_warning_at = at
    warning_runs = []
    active_start = None
    last_warning_at = None
    previous_at = None
    for at, probability in forecast_points:
        if previous_at is not None and at - previous_at > horizon_ms and active_start is not None:
            warning_runs.append((active_start, last_warning_at + horizon_ms))
            active_start = None
            last_warning_at = None
        if probability >= threshold:
            if active_start is None:
                active_start = at
            last_warning_at = at
        elif active_start is not None:
            warning_runs.append((active_start, at))
            active_start = None
            last_warning_at = None
        previous_at = at
    if active_start is not None:
        warning_runs.append((active_start, last_warning_at + horizon_ms))

    warning_intervals = []
    for index, (at, probability) in enumerate(forecast_points):
        if probability < threshold:
            continue
        next_at = (forecast_points[index + 1][0]
                   if index + 1 < len(forecast_points) else at + horizon_ms)
        end = min(next_at, at + horizon_ms)
        if end > at:
            warning_intervals.append((at, end))

    early_leads = []
    continuous_leads = []
    n_events = warned_early = warned_late = missed = false_warnings = 0
    continuous_warned = continuous_missed = 0
    negative_exposure_ms = 0
    false_warning_ms = 0
    assigned_warnings = set()
    assigned_alerts = set()
    cooldown_ms = cooldown_s * 1000

    for recording in recordings:
        if risk not in recording.times:
            continue
        events = sorted(recording.times[risk])
        eligible_intervals = []
        for index, event_at in enumerate(events):
            active_run = next((start for start, end in warning_runs
                               if start < event_at <= end), None)
            if active_run is None:
                continuous_missed += 1
            else:
                continuous_warned += 1
                continuous_leads.append(
                    min(event_at - active_run, horizon_ms) / 1000
                )
            previous_event = events[index - 1] if index else None
            next_event = events[index + 1] if index + 1 < len(events) else None
            alert_lower = (recording.start if previous_event is None
                           else previous_event + cooldown_ms)
            alert_upper = next_event if next_event is not None else recording.end
            alert = next((at for at in ordered_alerts
                          if at not in assigned_alerts
                          and alert_lower <= at <= alert_upper
                          and recording.start <= at <= recording.end), event_at)
            if alert in ordered_alerts:
                assigned_alerts.add(alert)
            warning_start = max(recording.start, alert - horizon_ms)
            warning_end = min(recording.end, alert + cooldown_ms)
            eligible_intervals.append((max(recording.start, event_at - horizon_ms),
                                       min(recording.end, event_at + cooldown_ms)))
            warning = next((at for at in warning_times
                            if warning_start <= at <= warning_end
                            and at not in assigned_warnings), None)
            n_events += 1
            if warning is None:
                missed += 1
                continue
            assigned_warnings.add(warning)
            lead_seconds = (alert - warning) / 1000
            if lead_seconds > 0:
                early_leads.append(lead_seconds)
                warned_early += 1
            else:
                warned_late += 1

        merged = []
        for start, end in sorted(eligible_intervals):
            if end <= start:
                continue
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        negative_exposure_ms += recording.end - recording.start - sum(
            end - start for start, end in merged)
        exposure_intervals = []
        exposure_start = recording.start
        for start, end in merged:
            if start > exposure_start:
                exposure_intervals.append((exposure_start, start))
            exposure_start = max(exposure_start, end)
        if exposure_start < recording.end:
            exposure_intervals.append((exposure_start, recording.end))
        false_warning_ms += sum(
            max(0, min(warning_end, exposure_end) - max(warning_start, exposure_start))
            for warning_start, warning_end in warning_intervals
            for exposure_start, exposure_end in exposure_intervals
        )
        false_warnings += sum(
            recording.start <= at <= recording.end
            and at not in assigned_warnings
            and not any(start <= at <= end for start, end in eligible_intervals)
            for at in warning_times
        )

    return {
        "n_events": n_events,
        "n_early": warned_early,
        "n_late": warned_late,
        "n_missed": missed,
        "median_lead_time_early_s": median(early_leads) if early_leads else None,
        "n_continuous_warned": continuous_warned,
        "n_continuous_missed": continuous_missed,
        "median_continuous_lead_time_s": (
            median(continuous_leads) if continuous_leads else None
        ),
        "false_warnings_per_hour": (
            false_warnings / (negative_exposure_ms / 3_600_000)
            if negative_exposure_ms else None
        ),
        "false_warning_minutes_per_hour": (
            false_warning_ms / negative_exposure_ms * 60
            if negative_exposure_ms else None
        ),
    }
