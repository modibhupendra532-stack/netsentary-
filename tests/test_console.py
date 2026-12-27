"""Part 20 integration tests on real temporary databases without native actions."""

import json

import pytest
from streamlit.testing.v1 import AppTest

from netsentry import access, capture, console, dashboard, learning
from netsentry.database import connect
from netsentry.health import write_heartbeat
from netsentry.settings import load_settings
from tests.test_api import add_event, dashboard_config, path

M = learning.MINUTE
T = M * 200


def test_filters_and_history_stay_scoped(dashboard_config):
    with connect(dashboard_config) as db:
        add_event(db, "old", T-60*M)
        add_event(db, "second", T-5000, 3)
        add_event(db, "other", T-2000, 9)
        add_event(db, "now", T, 4)
        db.execute("UPDATE network_events SET interface='lan' WHERE id=3")
    assert console.adapters(dashboard_config) == ["lan", "wifi"]
    assert console.traffic(dashboard_config, "wifi", T+500) == dict(last=T, packets=3, active=2)
    rows = console.flows(dashboard_config, "wifi", term="SECOND", port=443, direction="outbound")
    assert [r["id"] for r in rows] == [2]
    assert not {"dns_query", "http_path", "tls_sni", "username"}.intersection(rows[0])
    assert not console.flows(dashboard_config, "wifi", event_id=3)
    assert not console.flows(dashboard_config, term="' OR 1=1 --")
    assert not console.flows(dashboard_config, port=123)
    assert not console.flows(dashboard_config, since=T+1)
    assert [r["packets"] for r in console.history(dashboard_config, "wifi", "1 hour")] == [3,4]
    assert console.history(dashboard_config, "lan", "1 hour")[0]["sent"] == 900
    assert not console.history(dashboard_config, "absent", "24 hours")


def test_legacy_archive_no_schema_mutation(dashboard_config):
    with connect(dashboard_config) as db:
        add_event(db, "archive", T)
        db.execute("DROP TABLE component_heartbeat")
        db.execute("ALTER TABLE network_events DROP COLUMN reply_count")
        db.execute("ALTER TABLE correlated_events DROP COLUMN identity_confidence")
        db.execute("ALTER TABLE correlated_events DROP COLUMN match_reason")
        schema = db.execute("PRAGMA schema_version").fetchone()[0]
    assert console.components(dashboard_config, T) == []
    row, = console.flows(dashboard_config)
    assert row["match_reason"] == "legacy" and row["reply_count"] is None
    with connect(dashboard_config, read_only=True) as db:
        assert db.execute("PRAGMA schema_version").fetchone()[0] == schema


def test_counters_clock_and_stale_status(dashboard_config):
    stats = capture.CaptureStats(queue_drops=2, queue_waits=3)
    inbox = capture._Inbox(8, set(), stats)
    capture._report(dashboard_config, "wifi", stats, "ok", inbox)
    row, = console.components(dashboard_config, learning.now_ms())
    assert row["queue_capacity"] == 8 and row["queue_depth"] == 0
    assert row["queue_drops"] == 2 and row["queue_waits"] == 3
    assert row["driver_drops"] is None and row["status"] == "OK"
    with connect(dashboard_config) as db:
        write_heartbeat(db, "capture:wifi", ts=T, detail="bad")
        write_heartbeat(db, "collector", ts=T+5*M, detail=json.dumps({"queue_drops":-1}))
    stale, future = console.components(dashboard_config, T+3*M)
    assert stale["status"] == "STALE" and stale["queue_depth"] is None
    assert future["status"] == "CLOCK" and future["queue_drops"] is None


def test_feedback_is_explicit_versioned_and_separate(dashboard_config):
    record = dict(id=10, hits=1, app="private-name")
    assert console.feedback(dashboard_config, record) is None
    with pytest.raises(ValueError):
        console.feedback(dashboard_config, record, "arbitrary text")
    assert not list(dashboard_config.parent.glob("*.reviews.db"))
    console.feedback(dashboard_config, record, "False positive")
    assert console.feedback(dashboard_config, record)["verdict"] == "False positive"
    assert console.feedback(dashboard_config, dict(record, hits=2)) is None
    console.feedback(dashboard_config, record, "Unsure")
    assert console.feedback(dashboard_config, record)["verdict"] == "Unsure"
    journal, = dashboard_config.parent.glob("*.reviews.db")
    assert b"private-name" not in journal.read_bytes()
    with connect(dashboard_config, read_only=True) as db:
        assert not console.has_table(db, "reviews")


def test_risk_history_uses_only_available_evidence():
    first = dict(id=1, stage="access", source="rule", weight=20, kind="port_scan", at_ms=T)
    later = dict(id=2, stage="collection", source="endpoint", weight=65, kind="sensitive_write",
                 at_ms=T+M, prior_id=1, relation="account")
    weights = load_settings().risk.weights
    points = console.risk_history([first,later], weights)
    assert points[:1] == console.risk_history([first], weights)
    assert points[1]["score"] > points[0]["score"]
    assert len(console.risk_history([dict(first, id=i, at_ms=T+i) for i in range(150)], weights)) == 120


def test_live_learning_source_and_adapter_selection(dashboard_config):
    ledger = learning.location(load_settings())
    learning.initialize(ledger)
    with connect(ledger) as db:
        now = learning.now_ms()
        write_heartbeat(db, "capture:wifi", ts=now)
        add_event(db, "a", now-1000)
        add_event(db, "b", now)
        db.execute("UPDATE network_events SET interface='lan' WHERE id=2")
    app = AppTest.from_file(str(dashboard.__file__), default_timeout=25).run()
    app.text_input[0].input(access.issue(dashboard_config,"viewer"))
    app.button[0].click().run()
    assert not app.exception and not app.error
    assert app.selectbox[0].value == "Learning"
    app.selectbox[1].set_value("wifi").run()
    assert not app.exception and not app.error
    assert app.dataframe[0].value["ID"].tolist() == [1]
    app.selectbox[0].set_value("Primary").run()
    assert not app.exception and not app.error and not app.dataframe


def test_learning_review_does_not_change_labels(dashboard_config):
    ledger = learning.location(load_settings())
    learning.initialize(ledger)
    with connect(ledger) as db:
        write_heartbeat(db, "capture:wifi")
        db.execute("""INSERT INTO learning_alerts(variant,detector,scope,start_ms,last_ms,confidence,basis)
            VALUES('current','port_scan','test',1,2,'low','repeated')""")
    app = AppTest.from_string("from netsentry import dashboard as d\ns=d.load_settings()\n"
                              "d.scope(s,'alerts',filter_adapter=False)\nd.alerts(s)", default_timeout=25).run()
    app.session_state["ns_grant"] = access.authenticate(dashboard_config, access.issue(dashboard_config,"operator"))
    app.run()
    assert not app.exception and app.button[0].disabled
    app.selectbox[-1].set_value("False positive").run()
    app.button[0].click().run()
    assert not app.exception and "False positive" in app.success[0].value
    with connect(ledger) as db:
        assert not db.execute("SELECT 1 FROM learning_reviews").fetchone()
        db.execute("UPDATE learning_alerts SET hits=hits+1")
    app.run()
    assert not app.success and app.button[0].disabled


@pytest.mark.parametrize("view", ["history","health","events"])
def test_console_pages(dashboard_config, view):
    with connect(dashboard_config) as db:
        add_event(db, "host", T)
    app = AppTest.from_string(f"from netsentry import dashboard as d\nd.{view}(d.load_settings())",
                              default_timeout=25).run()
    assert not app.exception and not app.error and app.dataframe
    if view == "events":
        app.number_input[0].set_value(8080).run()
        assert not app.exception and not app.dataframe
    else:
        assert app.get("download_button")
