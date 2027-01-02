"""Recorder tests use only temporary SQLite files and artificial run times."""

import csv
import json
import sqlite3

import pytest

from scripts import validate_detectors as validation

BASE = "2026-01-01T"
T = validation.stamp(BASE + "00:00:00Z")
DEV = dict(scenario="port-scan", start=BASE+"00:01:00Z", end=BASE+"00:02:00Z",
           expected="port_scan", set="development")
HELD = dict(scenario="brute-force", start=BASE+"01:00:00Z", end=BASE+"01:01:00Z",
            expected="brute_force", set="heldout")


def fixture(path, events):
    """Only the public alerts interface should be necessary."""
    db = sqlite3.connect(path)
    try:
        db.execute("CREATE TABLE alerts(id INTEGER PRIMARY KEY,created_at_ms,evidence_json,title)")
        for delta, detector, state in events:
            head = dict(source="netsentry.detect.v1", state=state, detector=detector,
                        window_end_ms=T, private="hidden-value")
            if detector == "forecast":
                head["source"] = "netsentry.risk.v1"
            db.execute("INSERT INTO alerts VALUES(NULL,?,?,?)",
                       (T+delta, json.dumps([head, {"source":"netsentry.risk.v1"}]), "private-title"))
        db.commit()
    finally:
        db.close()


@pytest.mark.parametrize("fmt", ["json", "csv"])
def test_disjoint_reports_and_notification_timing(tmp_path, fmt, monkeypatch, capsys):
    path = tmp_path / "monitor.db"
    labels = tmp_path / f"private-labels.{fmt}"
    folder = tmp_path / "reports"
    second = dict(DEV, start=BASE+"00:03:00Z", end=BASE+"00:04:00Z")
    items = [HELD, second, DEV]
    if fmt == "json":
        labels.write_text(json.dumps(items))
    else:
        with labels.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=DEV)
            writer.writeheader()
            writer.writerows(items)
    fixture(path, [(0, "slow_scan", "active"), (60000, "udp_scan", "active"),
                   (60001, "port_scan", "withdrawn"), (60002, "forecast", "active"),
                   (61321, "port_scan", "active"), (62000, "port_scan", "active"),
                   (120000, "slow_scan", "active"), (180200, "slow_scan", "active"),
                   (3599999, "udp_scan", "active"), (3600000, "brute_force", "active"),
                   (3660000, "port_scan", "active")])
    before = path.read_bytes()
    read = validation.notifications

    def check(db, start, end):
        assert db.execute("PRAGMA query_only").fetchone()[0] == 1
        with pytest.raises(sqlite3.OperationalError):
            db.execute("DELETE FROM alerts")
        return read(db, start, end)

    monkeypatch.setattr(validation, "notifications", check)
    args = ["--runs", str(labels), "--db", str(path), "--out", str(folder),
            "--development", BASE+"00:00:00Z", BASE+"01:00:00Z",
            "--heldout", BASE+"01:00:00Z", BASE+"01:01:00Z"]
    assert validation.main(args) == 0
    assert path.read_bytes() == before
    assert {p.name for p in folder.iterdir()} == {f"{s}.{ext}" for s in validation.SETS for ext in ("csv","md")}
    with (folder/"development.csv").open() as f:
        a, b, quiet = csv.DictReader(f)
    assert (a["Run"], a["Result"], a["First alert (s)"], a["First expected (s)"]) == (
        "D001", "detected", "0.000", "1.321")
    assert a["Categories (counts)"] == "port_scan (2), udp_scan (1)" and a["Other alerts"] == "1"
    assert b["Result"] == "missed" and b["First alert (s)"] == "0.200" and b["First expected (s)"] == "N/A"
    assert quiet["Seconds"] == "3480.000" and quiet["Total alerts"] == "3"
    assert float(quiet["Quiet FA/h"]) == pytest.approx(3*3600/3480)
    with (folder/"heldout.csv").open() as f:
        c, rest = csv.DictReader(f)
    assert c["Expected fired"] == "yes" and c["Run"] == "H001" and c["Total alerts"] == "1"
    assert rest["Total alerts"] == "0" and rest["Quiet FA/h"] == "N/A"
    assert "heldout" not in (folder/"development.md").read_text(encoding="utf-8")
    assert "development" not in (folder/"heldout.md").read_text(encoding="utf-8")
    public = capsys.readouterr().out + "".join(p.read_text(encoding="utf-8") for p in folder.iterdir())
    assert all(word not in public for word in ("hidden-value", "private", BASE, str(T)))
    assert validation.main(args) == 1


def test_development_only_and_empty_alerts(tmp_path):
    labels = tmp_path / "runs.json"
    labels.write_text(json.dumps([DEV, HELD]))
    path = tmp_path / "fixture.db"
    out = tmp_path / "reports"
    args = ["--db", str(path), "--runs", str(labels), "--out", str(out),
            "--development", BASE+"05:30:00+05:30", BASE+"05:33:00+05:30"]
    assert validation.main(args) == 1 and not path.exists()
    fixture(path, [])
    assert validation.main(args) == 0
    assert not (out/"heldout.csv").exists()
    with (out/"development.csv").open() as f:
        run, gap = csv.DictReader(f)
    assert run["Result"] == "missed" and run["First alert (s)"] == "N/A"
    assert gap["Seconds"] == "120.000" and gap["Quiet FA/h"] == "0.000000"


@pytest.mark.parametrize("bad", [
    [dict(DEV, start=BASE+"00:01:00")], [dict(DEV, end=DEV["start"])],
    [dict(DEV, start=BASE+"00:00:00.0001Z")], [DEV, dict(DEV, set="heldout")],
    [dict(DEV, set="invalid")], [dict(DEV, expected="private")], [dict(DEV, scenario="private")],
    [dict(DEV, name="private")], [], [None],
])
def test_invalid_runs_rejected(tmp_path, bad):
    path = tmp_path / "runs.json"
    path.write_text(json.dumps(bad))
    with pytest.raises(ValueError):
        validation.runs(path)


def test_no_cross_split_partial_or_unknown_evidence(tmp_path, capsys):
    path, labels, out = tmp_path/"fixture.db", tmp_path/"runs.json", tmp_path/"out"
    labels.write_text(json.dumps([DEV, HELD]))
    fixture(path, [(60001, "private", "active")])
    args = ["--db", str(path), "--runs", str(labels), "--out", str(out)]
    assert validation.main(args + ["--development", BASE+"00:00:00Z", BASE+"00:03:00Z"]) == 1
    assert "private" not in capsys.readouterr().err
    assert validation.main(args + ["--heldout", BASE+"00:00:00Z", BASE+"01:10:00Z"]) == 1
    assert validation.main(args + ["--heldout", BASE+"01:00:01Z", BASE+"01:10:00Z"]) == 1
    assert validation.main(args + ["--development", BASE+"00:00:00Z", BASE+"00:50:00Z",
                                   "--heldout", BASE+"00:40:00Z", BASE+"01:10:00Z"]) == 1
    assert not out.exists()
