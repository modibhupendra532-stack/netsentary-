"""Synthetic, fixed-time checks for lead-time thresholds and metrics."""

import sys
from pathlib import Path

import pytest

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
        [8_000, 25_000], threshold=.8, horizon_ms=6_000,
    )

    assert metrics["n_events"] == 3
    assert metrics["n_early"] == 1
    assert metrics["n_late"] == 1
    assert metrics["n_missed"] == 1
    assert metrics["median_lead_time_early_s"] == 4


def test_warning_older_than_horizon_is_false_not_early_lead():
    recording = Recording("host", 0, 10_000, {"port_scan": (8_000,)})

    metrics = recording_lead_time_metrics(
        [recording], "port_scan", [3_000], [.9], [8_000],
        threshold=.8, horizon_ms=2_000, cooldown_s=1,
    )

    assert metrics["n_events"] == 1
    assert metrics["n_early"] == 0
    assert metrics["n_late"] == 0
    assert metrics["n_missed"] == 1
    assert metrics["median_lead_time_early_s"] is None
    assert metrics["false_warnings_per_hour"] == 3600 / 7


def test_two_events_in_one_recording_get_independent_lead_times():
    recording = Recording("host", 0, 12_000, {"port_scan": (4_000, 9_000)})

    metrics = recording_lead_time_metrics(
        [recording], "port_scan", [2_500, 7_500], [.9, .9],
        [3_500, 8_500], threshold=.8, horizon_ms=2_000, cooldown_s=1,
    )

    assert metrics["n_events"] == 2
    assert metrics["n_early"] == 2
    assert metrics["n_late"] == 0
    assert metrics["n_missed"] == 0
    assert metrics["median_lead_time_early_s"] == 1


def test_warning_within_cooldown_after_alert_is_late():
    recording = Recording("host", 0, 15_000, {"port_scan": (8_000,)})

    metrics = recording_lead_time_metrics(
        [recording], "port_scan", [9_000], [.9], [8_000],
        threshold=.8, horizon_ms=2_000, cooldown_s=2,
    )

    assert metrics["n_late"] == 1
    assert metrics["n_missed"] == 0
    assert metrics["median_lead_time_early_s"] is None


def test_warning_after_cooldown_is_false_not_late():
    recording = Recording("host", 0, 15_000, {"port_scan": (8_000,)})

    metrics = recording_lead_time_metrics(
        [recording], "port_scan", [11_000], [.9], [8_000],
        threshold=.8, horizon_ms=2_000, cooldown_s=2,
    )

    assert metrics["n_late"] == 0
    assert metrics["n_missed"] == 1
    assert metrics["false_warnings_per_hour"] == 3600 / 11


def test_no_warning_is_missed():
    recording = Recording("host", 0, 15_000, {"port_scan": (8_000,)})

    metrics = recording_lead_time_metrics(
        [recording], "port_scan", [7_000], [.1], [8_000],
        threshold=.8, horizon_ms=2_000, cooldown_s=2,
    )

    assert metrics["n_early"] == 0
    assert metrics["n_late"] == 0
    assert metrics["n_missed"] == 1
    assert metrics["false_warnings_per_hour"] == 0


def test_continuous_warning_run_can_warn_multiple_events():
    recording = Recording("host", 0, 20_000, {"port_scan": (6_000, 9_000, 12_000)})

    metrics = recording_lead_time_metrics(
        [recording], "port_scan", [1_000, 3_000, 5_000, 7_000, 9_000, 11_000, 13_000],
        [.9] * 7, [], threshold=.8, horizon_ms=10_000, cooldown_s=0,
    )

    assert metrics["n_early"] == 1
    assert metrics["n_missed"] == 2
    assert metrics["n_continuous_warned"] == 3
    assert metrics["n_continuous_missed"] == 0
    assert metrics["median_continuous_lead_time_s"] == 8


def test_warning_run_ending_before_event_is_missed_and_false_minutes_are_reported():
    recording = Recording("host", 0, 3_600_000, {"port_scan": (100_000,)})

    metrics = recording_lead_time_metrics(
        [recording], "port_scan", [10_000, 20_000], [.9, .1], [],
        threshold=.8, horizon_ms=5_000, cooldown_s=0,
    )

    assert metrics["n_continuous_warned"] == 0
    assert metrics["n_continuous_missed"] == 1
    assert metrics["false_warning_minutes_per_hour"] == pytest.approx(
        5_000 / 60_000 / (3_595_000 / 3_600_000)
    )


def test_continuous_lead_time_is_bounded_by_horizon():
    recording = Recording("host", 0, 20_000, {"port_scan": (9_000,)})

    metrics = recording_lead_time_metrics(
        [recording], "port_scan", [1_000, 3_000, 5_000, 7_000], [.9] * 4, [],
        threshold=.8, horizon_ms=2_000, cooldown_s=0,
    )

    assert metrics["n_continuous_warned"] == 1
    assert metrics["median_continuous_lead_time_s"] == 2
