"""Exercise interruption alerts against the real passive control tables."""

import json
from pathlib import Path
from types import SimpleNamespace
import sys

import pytest

import run_netsentry
from netsentry import endpoint, learning, monitoring_status as status
from netsentry.database import connect
from netsentry.health import health_report, write_heartbeat
from netsentry.settings import load_settings
from tests.test_api import dashboard_config, path

NOW = 2_000 * learning.MINUTE


@pytest.fixture
def workers(dashboard_config, monkeypatch):
    """Start a ledger with a valid sample and no native workers."""
    cfg = load_settings()
    ledger = learning.location(cfg)
    learning.initialize(ledger)
    endpoint.initialize(endpoint.location(cfg))
    with connect(ledger) as db:
        session = learning.begin(db, NOW-61_000, "wifi", 1, 2., "test")
        learning.record(db, session, NOW-60_000, 10_000, None)
        learning.record(db, session, NOW, 60_000, None)
        db.execute("UPDATE learning_minutes SET analyzed=1")
        write_heartbeat(db, "capture:wifi", ts=NOW)
    with connect(endpoint.location(cfg)) as db:
        db.execute("UPDATE endpoint_control SET last_ms=?,wanted=1,status='running'", (NOW,))
    monkeypatch.setattr(status.shutil, "disk_usage", lambda _: SimpleNamespace(free=cfg.learning.reserve_mb*status.MIB))
    return cfg


def test_interruption_history_pause_and_late_samples(workers):
    ledger = learning.location(workers)
    result = status.report(workers, now_ms=NOW, history=True)
    assert result["alerts"] == []
    assert result["learning"]["observed_ms"] == 60_000
    assert result["learning"]["complete_minutes"] == 1
    assert result["learning"]["gaps"][0]["reason"] == "recovering"
    assert "gaps" not in status.report(workers, now_ms=NOW)["learning"]
    assert status.report(workers, now_ms=NOW+15_000)["learning"]["status"] == "ok"
    assert status.report(workers, now_ms=NOW+15_001)["learning"]["status"] == "capture_unavailable"
    overdue = status.report(workers, now_ms=NOW+60_001)
    assert overdue["endpoint"]["status"] == overdue["learning"]["status"] == "stale"
    assert len(overdue["alerts"]) == 2
    with connect(ledger) as db:
        learning.begin(db, NOW+120_000, "wifi", 2, 3., "test")
        db.execute("UPDATE learning_state SET reason='ok'")
    recovered = status.report(workers, now_ms=NOW+120_000, history=True)["learning"]
    assert recovered["status"] == "capture_unavailable"
    assert recovered["gaps"][0]["seconds"] == 120 and recovered["gaps"][0]["reason"] == "restart"
    assert recovered["observed_ms"] == 60_000
    with connect(ledger) as db:
        db.execute("UPDATE learning_state SET wanted=0")
    with connect(endpoint.location(workers)) as db:
        db.execute("UPDATE endpoint_control SET wanted=0,status='stopped'")
    paused = status.report(workers, now_ms=NOW+250_000)
    assert paused["learning"]["status"] == "paused" and not paused["alerts"]


def test_live_owners_do_not_mask_stale_capture_or_stale_workers(workers, monkeypatch):
    """A stale owner is distinct from both a healthy worker and a dead one."""
    from netsentry import supervisor
    monkeypatch.setattr(supervisor, "alive", lambda *args: True)
    monkeypatch.setattr(learning, "now_ms", lambda: NOW+15_001)
    assert supervisor.worker(workers,"learning") == "capture_unavailable"
    with connect(learning.location(workers)) as db:
        write_heartbeat(db,"capture:wifi",ts=NOW+15_001)
    assert supervisor.worker(workers,"learning") == "running"
    with connect(learning.location(workers)) as db:
        db.execute("UPDATE learning_state SET reason='restart'")
    assert supervisor.worker(workers,"learning") == "unavailable"
    monkeypatch.setattr(learning, "now_ms", lambda: NOW+60_001)
    for component in ("learning","endpoint"):
        assert supervisor.worker(workers,component) == "stale"
        with monkeypatch.context() as context:
            context.setattr(supervisor,"alive",lambda *args: False)
            assert supervisor.worker(workers,component) == "restart"


def test_reserve_clock_and_missing_control(workers, monkeypatch):
    monkeypatch.setattr(status.shutil, "disk_usage", lambda _: SimpleNamespace(free=0))
    result = status.report(workers, now_ms=NOW-1)
    assert result["endpoint"]["status"] == result["learning"]["status"] == "clock_error"
    assert result["free_bytes"] == 0 and len(result["alerts"]) == 3
    assert health_report(learning.location(workers), now_ms=NOW-1)[0].status == "STALE"
    with connect(endpoint.location(workers)) as db:
        db.execute("DELETE FROM endpoint_control")
    with connect(learning.location(workers)) as db:
        db.execute("UPDATE learning_state SET wanted=0,reason='disk_reserve'")
    def fail(_: Path):
        raise OSError("unavailable")
    monkeypatch.setattr(status.shutil, "disk_usage", fail)
    result = status.report(workers, now_ms=NOW)
    assert result["free_bytes"] is None and len(result["alerts"]) == 3
    assert result["endpoint"]["status"] == "unavailable"
    assert result["learning"]["status"] == "disk_reserve"


def test_health_cli_no_implicit_schema_creation(workers, monkeypatch, capsys):
    primary = workers.database.path
    with connect(primary) as db:
        db.execute("DROP TABLE component_heartbeat")
        before = db.execute("PRAGMA schema_version").fetchone()[0]
    monkeypatch.setattr(sys, "argv", ["run_netsentry.py","--health"])
    monkeypatch.setattr(learning, "now_ms", lambda: NOW)
    assert run_netsentry.main() == 0
    output = capsys.readouterr().out
    monitoring = json.loads(output.split("Monitoring | ")[1].splitlines()[0])
    assert monitoring["learning"]["complete_minutes"] == 1
    assert "No component heartbeats" in output
    with connect(primary, read_only=True) as db:
        assert db.execute("PRAGMA schema_version").fetchone()[0] == before


def test_dashboard_warns_across_sources_and_shows_history(workers, monkeypatch):
    from streamlit.testing.v1 import AppTest
    monkeypatch.setattr(learning,"now_ms",lambda: NOW+70_000)
    for view in ("overview", "health"):
        app = AppTest.from_string("from netsentry import dashboard as d\n"
                                  f"d.{view}(d.load_settings())", default_timeout=30).run()
        assert not app.exception and not app.error
        assert any("Learning monitoring" in w.value for w in app.warning)
        assert any("Endpoint monitoring" in w.value for w in app.warning)
        if view == "health":
            assert app.dataframe[0].value["Reason"].tolist() == ["recovering"]
