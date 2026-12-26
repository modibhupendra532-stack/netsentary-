"""Statistical detection, chronological calibration, privacy and cost checks."""

import json
from dataclasses import replace
from time import perf_counter

import pytest
import yaml

from netsentry import datasets, learning, memory, statistical as stats
from netsentry.database import connect
from netsentry.dataset_sources import Batch, Sample as DatasetSample
from netsentry.settings import DEFAULT_CONFIG, load_settings
from scripts import statistical as cli

M, D = learning.MINUTE, memory.DAY
T = 1800000000000
KEY = ("upload",)


def point(i, value=100, trusted=True, session=1):
    return stats.Sample(T+i*M, session, (value,), trusted, trusted)


def observe(points, **options):
    return [row["upload"] for _, row in stats.replay(points, KEY, **options)]


def test_causal_bounds_confidence_and_single_spike():
    """No current-minute leakage, no division by zero or lingering spike alarms."""
    points = [point(i) for i in range(120)] + [point(1440, 9000)] + [point(1441+i) for i in range(10)]
    rows = observe(points)
    assert rows[29]["change"] == "insufficient_history"
    assert rows[30]["reference"] == 30 and rows[30]["expected"] == 100
    spike = rows[120]
    assert spike["reference"] == 120 and spike["change"] == "sudden_up"
    assert spike["confidence"] == "moderate" and spike["upper"] < 230
    assert all(r["change"] == "stable" for r in rows[121:])
    assert rows[121]["upper"] > spike["upper"]
    clean = observe(points[:120] + [point(1440, 100, False)])
    assert clean[-1]["upper"] == spike["upper"]
    assert observe([point(i, 0) for i in range(31)])[-1]["z"] == 0


@pytest.mark.parametrize("step, direction", [(4, "up"), (-3, "down")])
def test_ramp_and_two_sided_accumulation(step, direction):
    """Subthreshold changes should accumulate before crossing a spike threshold."""
    points = [point(i) for i in range(40)] + [point(40+i, 100+step*(i+1), False) for i in range(12)]
    row = observe(points)[-1]
    assert row["window"] == 10 and row["slope"] == step
    assert row["change"] == "gradual_"+direction and abs(row["z"]) < 4
    assert row["cusum_"+direction] >= 5 and row["ewma"]*step > 0
    assert row["reference"] == 40 and row["confidence"] == "low"


@pytest.mark.parametrize("gap, session", [(1, 1), (0, 2)])
def test_missing_minutes_and_sessions_break_runs(gap, session):
    base = [point(i) for i in range(30)] + [point(i, 150, False) for i in range(30, 33)]
    final = observe(base + [point(33+gap, 150, False, session)])[-1]
    assert final["change"] == "stable" and final["window"] == 1 and final["slope"] is None
    assert observe(base + [point(33, 150, False)])[-1]["change"] == "gradual_up"


def test_seasonal_fallback_and_high_evidence():
    """Only the same calendar hour on at least two days qualifies."""
    hour = T // learning.HOUR * learning.HOUR
    points = [stats.Sample(hour+d*D+m*M, 1, (100 if m < 60 else 5000,), True, True)
              for d in range(2) for m in range(120)]
    rows = observe(points + [stats.Sample(hour+2*D, 2, (10000,), False, False)])
    assert not rows[120]["seasonal"]
    assert rows[-1]["seasonal"] and rows[-1]["expected"] == 100
    assert rows[-1]["reference"] == 120 and rows[-1]["confidence"] == "high"


def test_calibration_validation_only_and_holdout_failure():
    """Changing the holdout cannot change the chosen threshold or validation counts."""
    points = [point(i) for i in range(200)]
    assert stats.calibrate(points[:149], KEY)["status"] == "insufficient_review"
    # Reviewed normal flagged minutes count in evaluation, never in training.
    for i in (0, 120, 130):
        points[i] = replace(point(i, 250), trusted=False)
    result = stats.calibrate(points, KEY)
    assert result["train_trusted"] == 119 and result["factor"] == 1.25
    assert result["validation_flagged"][1.0] == 2 and result["test_flagged"] == 0
    changed = stats.calibrate(points[:160]+[point(i, 6000) for i in range(160, 200)], KEY)
    assert changed["factor"] == result["factor"] and changed["test_flagged"] == 40
    assert not changed["test_target_met"]
    assert stats.calibrate([point(i, 10 if i < 120 else 5000) for i in range(200)], KEY)["status"] == "target_unmet"


@pytest.mark.parametrize("points", [[point(1), point(1)], [point(4), point(3)], [point(0, -1)],
                                    [point(0), point(43201)], [replace(point(0), normal=False)]])
def test_reject_invalid_series(points):
    with pytest.raises(ValueError):
        observe(points)


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    """Create a separate real learning database and direct CLI and dashboard reads to it."""
    settings = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8-sig"))
    settings["database"]["path"] = str(tmp_path/"primary.db")
    config = tmp_path/"settings.yaml"
    config.write_text(yaml.safe_dump(settings), encoding="utf-8")
    monkeypatch.setenv("NETSENTRY_CONFIG", str(config))
    path = learning.location(load_settings())
    assert stats.report(path)["status"] == "waiting"
    learning.initialize(path)
    assert stats.report(path)["status"] == "waiting"
    memory.initialize(path)
    with connect(path) as db:
        learning.begin(db, T, "wifi", 100, 10, "settings")
        for i in range(36):
            at = T+i*M
            db.execute("""INSERT INTO learning_minutes(minute,session,observed_ms,analyzed,packets,
                review,suspect,issue) VALUES(?,1,60000,1,10,?,?,?)""",
                (at, {0:"exclude", 1:"pending", 35:"pending"}.get(i, "normal"), int(i == 2),
                 "capture_loss" if i == 3 else None))
            db.execute("INSERT INTO memory_minutes VALUES(?,?)", (at, "missing_raw" if i == 4 else "ok"))
            for kind, name in zip(stats.SCOPES, ("all", "example.exe", "alias1")):
                db.execute("INSERT INTO memory_activity VALUES(?,?,?,1,10,?,0,0)",
                           (at, kind, name, 100 if 5 <= i < 35 else 10000))
        db.execute("INSERT INTO memory_activity VALUES(?,'process','alias2',1,1,1,0,0)", (at,))
    return path


def test_quality_lifetime_and_revocation(ledger):
    for scope in stats.SCOPES:
        report = stats.report(ledger, scope)
        row = report["metrics"]["upload"]
        assert row["reference"] == 30 and row["change"] == "sudden_up"
        assert len(report["signals"]) == 1 and report["signals"][0]["minute_ms"] == T+35*M
    other = stats.report(ledger, "process", "alias2")
    assert other["metrics"]["upload"]["reference"] == 0
    assert stats.report(ledger, "process", "absent")["status"] == "unattributed"
    assert stats.calibration_report(ledger)["normal_minutes"] == 31
    learning.review(ledger, T+6*M, T+7*M, "pending")
    assert stats.report(ledger)["metrics"]["upload"]["reference"] == 29
    learning.review(ledger, T+35*M, T+36*M, "exclude")
    assert stats.report(ledger)["status"] == "incomplete"
    with pytest.raises(ValueError):
        stats.report(ledger, "destination")


def test_scan_includes_exited_processes_and_quality(ledger, capsys):
    """Scope-wide review includes short-lived identities and reports partial coverage."""
    with connect(ledger) as db:
        db.execute("DELETE FROM memory_activity WHERE kind='process' AND subject='alias2'")
        db.execute("INSERT INTO memory_activity VALUES(?,'process','exited',1,1,1,0,0)", (T+32*M,))
    assert cli.main(["scan"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "partial" and report["covered_minutes"] == 33
    assert report["observed"] == {"process":2, "application":1, "network":1}
    assert report["ready"]["process"] == 1
    assert {r["scope"] for r in report["signals"]} == set(stats.SCOPES)


def test_cli_benchmark_and_integrity(ledger, capsys):
    assert cli.main(["status", "--scope", "application"]) == 0
    assert json.loads(capsys.readouterr().out)["subject"] == "example.exe"
    assert cli.main(["calibrate"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "insufficient_review"
    registry = datasets.location(load_settings())
    rows = [DatasetSample(T+d*D+i*M, d, 10, 20, 100,
                          dict(benign=int(i != 0), port_scan=int(i == 0), brute_force=0, bot_activity=0))
            for d in range(3) for i in range(60)]
    version = datasets.register(registry, "cic", Batch("cicids2017", "a"*64, rows))["version"]
    assert cli.main(["benchmark", version]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["benign_only"]["normal_minutes"] == 177 and result["benign_only"]["test_flagged"] == 0
    assert result["mixed_test"]["benign"] == 59 and result["mixed_test"]["attack_label"] == 1
    with connect(registry) as db:
        db.execute("UPDATE dataset_samples SET bytes=123")
    assert cli.main(["benchmark", version]) == 1


def test_dashboard_observed_and_pending(ledger):
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_string("from netsentry import dashboard as d\nd.statistical_view(d.load_settings())",
                              default_timeout=25).run()
    assert not app.exception and len(app.dataframe) == 3
    app.selectbox[0].select("process").run()
    app.selectbox[2].select("alias2").run()
    assert not app.exception and app.info and len(app.dataframe) == 2


def test_month_replay_cost():
    """A full retained history across five metrics must fit within one minute of monitoring."""
    begin = perf_counter()
    series = (stats.Sample(T+i*M, 1, (1, 10, i%1000, 20, 3), True, True) for i in range(43200))
    assert sum(1 for _ in stats.replay(series)) == 43200
    assert perf_counter()-begin < 60
