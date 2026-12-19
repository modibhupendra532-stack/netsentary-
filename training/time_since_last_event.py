"""Causal periodicity baseline based on time since the previous annotated event."""

from bisect import bisect_left


def elapsed_since_last_event(timestamps: list[int],
                             event_times: list[int]) -> list[int | None]:
    """Return each timestamp's age from the latest event strictly before it."""
    ordered_events = sorted(event_times)
    elapsed = []
    for timestamp in timestamps:
        index = bisect_left(ordered_events, timestamp) - 1
        elapsed.append(timestamp - ordered_events[index] if index >= 0 else None)
    return elapsed


def fit_age_interval(elapsed: list[int | None],
                     labels: list[int]) -> tuple[int, int] | None:
    """Choose the inclusive elapsed-time interval with maximum training F1."""
    if len(elapsed) != len(labels):
        raise ValueError("elapsed times and labels must have matching lengths")
    if any(label not in (0, 1) for label in labels):
        raise ValueError("labels must contain only 0 or 1")
    grouped: dict[int, list[int]] = {}
    for age, label in zip(elapsed, labels):
        if age is not None:
            counts = grouped.setdefault(age, [0, 0])
            counts[0 if label else 1] += 1
    ages = sorted(grouped)
    if not ages:
        return None

    total_positive = sum(labels)
    best_f1 = 0.0
    best_interval = None
    best_width = None
    for low_index, low in enumerate(ages):
        interval_positive = 0
        interval_negative = 0
        for high in ages[low_index:]:
            positives, negatives = grouped[high]
            interval_positive += positives
            interval_negative += negatives
            denominator = interval_positive + interval_negative + total_positive
            score = 2 * interval_positive / denominator if denominator else 0.0
            width = high - low
            if (score > best_f1
                    or (score == best_f1 and score > 0
                        and (best_width is None or width < best_width))):
                best_f1 = score
                best_interval = (low, high)
                best_width = width
    return best_interval


def interval_predictions(elapsed: list[int | None],
                         interval: tuple[int, int] | None) -> list[int]:
    """Predict positive only when a known event age falls in the fitted interval."""
    if interval is None:
        return [0] * len(elapsed)
    low, high = interval
    if low < 0 or high < low:
        raise ValueError("age interval must be non-negative and ordered")
    return [int(age is not None and low <= age <= high) for age in elapsed]


def fit_age_threshold(elapsed: list[int | None], labels: list[int]) -> int | None:
    """Choose the elapsed-time lower bound maximizing F1 on training labels."""
    if len(elapsed) != len(labels):
        raise ValueError("elapsed times and labels must have matching lengths")
    if any(label not in (0, 1) for label in labels):
        raise ValueError("labels must contain only 0 or 1")
    thresholds = sorted({age for age in elapsed if age is not None})
    if not thresholds:
        return None

    positive_count = sum(labels)
    best_threshold = thresholds[0]
    best_f1 = -1.0
    for threshold in thresholds:
        true_positives = sum(
            label == 1 and age is not None and age >= threshold
            for age, label in zip(elapsed, labels)
        )
        predicted_positives = sum(age is not None and age >= threshold for age in elapsed)
        denominator = predicted_positives + positive_count
        score = 2 * true_positives / denominator if denominator else 0.0
        if score > best_f1 or (score == best_f1 and threshold < best_threshold):
            best_f1 = score
            best_threshold = threshold
    return best_threshold


def elapsed_at_least_predictions(elapsed: list[int | None],
                                 threshold: int | None) -> list[int]:
    """Predict positive when known elapsed time reaches the fitted lower bound."""
    if threshold is not None and threshold < 0:
        raise ValueError("age threshold must be non-negative")
    return [int(age is not None and threshold is not None and age >= threshold)
            for age in elapsed]
