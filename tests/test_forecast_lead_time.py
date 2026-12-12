"""Synthetic, fixed-time checks for lead-time thresholds and metrics."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry.forecast import Recording
from training.lead_time import choose_threshold, recording_lead_time_metrics


def test_training_threshold_is_selected_from_training_predictions_only():
    assert choose_threshold([0, 1, 0, 1], [.1, .8, .2, .9]) == .8
    assert choose_threshold([0, 1, 0, 1], [.1, .8, .2, .9],
                            recall_target=1.0) == .8


def test_lead_time_reports_early_late_and_missed_recordings():
    recordings = [
        Recording("host", 0, 10_000, {"port_scan": (8_000,)}),
        Recording("host", 20_000, 30_000, {"port_scan": (25_000,)}),
        Recording("host", 40_000, 50_000, {"port_scan": (48_000,)}),
    ]
    timestamps = [2_000, 4_000, 6_000, 22_000, 26_000, 28_000, 42_000, 46_000]
    probabilities = [.1, .8, .9, .1, .9, .8, .2, .3]

    metrics = recording_lead_time_metrics(
        recordings, "port_scan", timestamps, probabilities,
        [8_000, 25_000], threshold=.8,
    )

    assert metrics["n_events"] == 3
    assert metrics["warned_early"] == 1
    assert metrics["warned_late"] == 1
    assert metrics["missed"] == 1
    assert metrics["median_lead_time_s"] == 1.5
