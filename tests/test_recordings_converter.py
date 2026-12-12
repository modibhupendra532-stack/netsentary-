"""Converter tests use explicitly invented Attack Generator fixture values."""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from training.make_recordings import (RecordingConversionError,
                                      convert_recordings)


FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "attack_generator"


def test_converter_applies_clock_offset_defaults_mapping_and_outcome_filter(tmp_path, capsys):
    scenario_map = tmp_path / "scenario-map.json"
    scenario_map.write_text(json.dumps({"invented-scenario": "lateral_movement"}),
                            encoding="utf-8")
    output = tmp_path / "recordings.json"

    recordings = convert_recordings(
        FIXTURE_ROOT / "metadata", FIXTURE_ROOT / "ground_truth", "lab-host",
        clock_offset_s=3600, default_duration_s=300, out=output,
        scenario_map_path=scenario_map,
    )

    assert len(recordings) == 2
    expected_event = int(datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc).timestamp() * 1000)
    first = recordings[0]
    assert first["end_ms"] == expected_event - 3_600_000
    assert first["start_ms"] == first["end_ms"] - 600_000
    assert first["events"] == [{"at_ms": expected_event - 3_600_000, "risk": "port_scan"}]
    assert first["observed_risks"] == ["port_scan"]
    custom = recordings[1]
    assert custom["end_ms"] < first["start_ms"] or custom["start_ms"] > first["end_ms"]
    assert custom["start_ms"] == custom["end_ms"] - 300_000
    assert custom["events"][0]["risk"] == "lateral_movement"
    assert "missing metadata field 'duration_s'" in capsys.readouterr().err
    assert json.loads(output.read_text(encoding="utf-8"))["recordings"] == recordings


def test_converter_rejects_overlapping_intervals(tmp_path):
    scenario_map = tmp_path / "scenario-map.json"
    scenario_map.write_text(json.dumps({"invented-scenario": "lateral_movement"}),
                            encoding="utf-8")

    with pytest.raises(RecordingConversionError, match="intervals overlap"):
        convert_recordings(
            FIXTURE_ROOT / "metadata", FIXTURE_ROOT / "ground_truth", "lab-host",
            default_duration_s=20_000, scenario_map_path=scenario_map,
        )


def test_converter_accepts_configurable_nested_field_names(tmp_path):
    metadata = tmp_path / "metadata"
    ground_truth = tmp_path / "ground-truth"
    metadata.mkdir()
    ground_truth.mkdir()
    (metadata / "invented-custom-fields.json").write_text(json.dumps({
        "timing": {"began": "2026-03-04T05:06:07Z"},
        "length_seconds": 120,
    }), encoding="utf-8")
    (ground_truth / "invented-custom-fields.json").write_text(json.dumps({
        "attack_type": "port-scan",
        "result": "success",
    }), encoding="utf-8")

    recordings = convert_recordings(
        metadata, ground_truth, "lab-host",
        time_field="timing.began",
        duration_field="length_seconds",
        scenario_field="attack_type",
        outcome_field="result",
    )

    assert len(recordings) == 1
    assert recordings[0]["end_ms"] > recordings[0]["start_ms"]
    assert recordings[0]["observed_risks"] == ["port_scan"]


def test_verified_none_scenario_supplies_only_explicit_negative_coverage(tmp_path):
    metadata = tmp_path / "metadata"
    ground_truth = tmp_path / "ground-truth"
    metadata.mkdir()
    ground_truth.mkdir()
    (metadata / "invented-clean-run.json").write_text(json.dumps({
        "created_at": "2026-02-01T00:00:00Z",
        "duration_s": 900,
    }), encoding="utf-8")
    (ground_truth / "invented-clean-run.json").write_text(json.dumps({
        "scenario": "dns-check",
        "outcome": "success",
    }), encoding="utf-8")

    recordings = convert_recordings(metadata, ground_truth, "lab-host")

    assert recordings[0]["observed_risks"] == sorted({
        "port_scan", "c2_beaconing", "dns_tunneling", "data_exfiltration",
        "lateral_movement", "credential_stuffing", "privilege_escalation",
    })
    assert recordings[0]["events"] == []
