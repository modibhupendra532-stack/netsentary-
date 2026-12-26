"""Cross-check the offline auditor against literal source lines and persisted replays."""

import csv
import json
from collections import Counter
from pathlib import Path

import pytest

from netsentry import tuning
from netsentry.database import connect
from scripts import eval_rules_on_cicids as replay
from scripts import validate_cicids as audit


def _write(path: Path, rows: list) -> None:
    with path.open("w", newline="", encoding="utf8") as stream:
        csv.writer(stream).writerows(rows)


@pytest.fixture
def export(tmp_path):
    """Three one-line sessions including noon, afternoon and a scientific-notation length."""
    rows = [audit.COLUMNS]
    for i, (name, stamp, epoch, label, group) in enumerate(zip(
            audit.FILES, ("4/7/2017 3:11", "7/7/2017 12:59", "7/7/2017 1:05"),
            (1499181060000, 1499432340000, 1499432700000),
            ("SSH-Patator", "BENIGN", "PortScan"), ("brute_force", "benign", "port_scan"))):
        src, dst = "192.0.2.1", audit.HOST
        if i == 1:
            src, dst = dst, src
        endpoints = [src, 42000, dst, 22 + i, 6]
        _write(tmp_path / name, [audit.RAW, [*endpoints, stamp, 2500, 2, 1, 100, "1.2E+02",
                                               0, 1, 0, 1, label]])
        rows.append([epoch, *endpoints, "outbound" if i == 1 else "inbound", 3, 220, 0, 2500,
                     label, group, name, 2, 0])
    path = tmp_path / "normalized.csv"
    _write(path, rows)
    return path


def run(export: Path, mode: str) -> int:
    return replay.main(["--input", str(export), "--flag-mode", mode,
                        "--work-db", str(export.parent / f"{mode}.db"), "--report-dir", str(export.parent)])


def test_full_audit_and_rejections(export):
    base = export.parent
    args = ["--input", str(export), "--source-dir", str(base), "--run-dir", str(base)]
    for mode in ("strict", "inferred"):
        assert run(export, mode) == 0
    assert audit.main(args) == 0
    report = json.loads((base / "validation.json").read_text())
    assert report["buckets"] == 3
    assert report["source_rows"]["reverse_bytes"] == 360
    assert report["outside_schedule"] == {"SSH-Patator": 1, "PortScan": 1}
    assert report["strict"]["network"]["syn_buckets"] == 0
    assert report["inferred"]["network"]["syn_buckets"] == 3
    assert audit.main(args) == 1
    ref = audit.Audit()
    ref.read(export, base)
    with pytest.raises(audit.AuditError, match="mismatched"):
        ref.verify_db(base / "inferred.db", "strict")
    csv_path = base / "report_strict.csv"
    csv_path.write_text("old smoke test")
    with pytest.raises(audit.AuditError, match="fingerprint"):
        audit.verify_report(csv_path, ref, report["strict"])
    with connect(base / "strict.db") as db:
        db.execute("UPDATE network_events SET byte_count=byte_count+1")
    with pytest.raises(audit.AuditError, match="counts or flags"):
        ref.verify_db(base / "strict.db", "strict")


@pytest.mark.parametrize("index,value", [(0, "0"), (6, "outbound"), (7, "4"), (12, "benign")])
def test_misaligned_normalization_is_rejected(export, index, value):
    with export.open() as f:
        rows = list(csv.reader(f))
    rows[1][index] = value
    _write(export, rows)
    with pytest.raises(audit.AuditError, match="Normalization mismatch"):
        audit.Audit().read(export, export.parent)


def test_duplicate_source_and_invalid_counter(export):
    with export.open() as f:
        rows = list(csv.reader(f))
    _write(export, rows + [rows[1]])
    with pytest.raises(audit.AuditError, match="Duplicate"):
        audit.Audit().read(export, export.parent)
    for value in ("nan", "5e-1", "inf"):
        with pytest.raises(audit.AuditError):
            audit.count(value)


def test_interrupted_detector_is_not_a_zero_alert_result(export, monkeypatch):
    def interrupted(*args, **kwargs):
        raise RuntimeError("simulated interruption")

    previous = tuning.current.copy()
    monkeypatch.setattr(replay, "run_detection", interrupted)
    assert run(export, "strict") == 1
    assert tuning.current == previous
    with connect(export.parent / "strict.db", read_only=True) as db:
        assert tuple(db.execute("SELECT stage,active_alerts FROM eval_run").fetchone()) == ("detection", None)
    ref = audit.Audit()
    ref.read(export, export.parent)
    with pytest.raises(audit.AuditError, match="Incomplete"):
        ref.verify_db(export.parent / "strict.db", "strict")
    assert not (export.parent / "report_strict.csv").exists()


def test_guard_denominator_and_unknown_time():
    labels = Counter([(5, "benign"), (6, "port_scan"), (6, "benign"), (11, "port_scan"),
                      (17, "port_scan"), (30, "benign")])
    score = audit.score(labels, {"port_scan": [5, 11, 17, 30, 51]})
    assert (score["benign_minutes"], score["guarded_benign_minutes"]) == (2, 1)
    row = score["detectors"]["port_scan"]
    assert row["bursts"] == [[6, 11, -1], [17, 17, 0]]
    assert row["outside_guard"] == 2 and row["observed_false_alarms"] == 1
    assert row["unobserved_minutes_alerts"] == 1 and row["observed_false_alarms_per_hour"] == 60
