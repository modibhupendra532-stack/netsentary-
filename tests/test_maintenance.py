"""Retention tests for telemetry, dependent records and prevention audit chains."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry.correlate import correlate_events
from netsentry.database import connect, initialize_database
from netsentry.features import build_feature_vectors
from netsentry.maintenance import purge_expired
from netsentry.storage import Observation, store_observations


DAY_MS = 24 * 60 * 60 * 1000


def test_retention_prunes_expired_graph_and_preserves_recent_action_chain(tmp_path):
    path = tmp_path / "retention.db"
    initialize_database(path)
    now_ms = 1_800_000_000_000
    old_ms = now_ms - 100 * DAY_MS
    recent_ms = now_ms - DAY_MS
    with connect(path) as db:
        store_observations(db, "host", "if0", [
            Observation(old_ms, "10.0.0.2", 2000, "8.8.8.8", 443, "TCP", 100, "outbound", 2),
            Observation(recent_ms, "10.0.0.2", 2001, "8.8.8.8", 443, "TCP", 200, "outbound", 2),
        ])
        db.execute("INSERT INTO process_events(host_id,observed_at_ms) VALUES('host',?)", (old_ms,))
        db.execute("INSERT INTO process_events(host_id,observed_at_ms) VALUES('host',?)", (recent_ms,))
        db.execute("""INSERT INTO host_network_counters
                      (host_id,observed_at_ms,bytes_sent,bytes_recv,packets_sent,packets_recv)
                      VALUES('host',?,10,10,1,1)""", (old_ms,))
        db.execute("""INSERT INTO host_network_counters
                      (host_id,observed_at_ms,bytes_sent,bytes_recv,packets_sent,packets_recv)
                      VALUES('host',?,20,20,2,2)""", (recent_ms,))
    correlate_events(path, 5)
    build_feature_vectors(path)

    with connect(path) as db:
        vectors = db.execute("""
            SELECT f.id,n.last_seen_ms FROM feature_vectors f
            JOIN correlated_events c ON c.id=f.correlated_event_id
            JOIN network_events n ON n.id=c.network_event_id ORDER BY n.last_seen_ms
        """).fetchall()
        old_vector_id = vectors[0]["id"]
        old_stamp = vectors[0]["last_seen_ms"]
        recent_vector_id = vectors[1]["id"]
        recent_stamp = vectors[1]["last_seen_ms"]
        old_forecast_id = db.execute("""
            INSERT INTO forecasts(feature_vector_id,issued_at_ms,kind,horizon_seconds,
                                  class_name,probability,status,model_version)
            VALUES(?,?,'next_event',NULL,'normal',0.5,'ok','test')
        """, (old_vector_id, old_stamp)).lastrowid
        old_alert_id = db.execute("""
            INSERT INTO alerts(feature_vector_id,primary_forecast_id,created_at_ms,severity,
                               risk_score,title,explanation,evidence_json)
            VALUES(?,?,?,'medium',50,'old alert','test','[]')
        """, (old_vector_id, old_forecast_id, old_stamp)).lastrowid
        db.execute("INSERT INTO session_events VALUES ('test','192.0.2.1',?,'port_scan',50,?)",
                   (old_stamp, old_alert_id))
        db.execute("""INSERT INTO forecasts_v2(alert_id,session_key,issued_at_ms,status,
                      next_steps_json,confidence,model_version)
                      VALUES (?,'test',?,'not_trained','[]',0,'test')""",
                   (old_alert_id, old_stamp))
        db.executemany("INSERT INTO host_baseline VALUES ('host',?,1,64,1,1)",
                       [(old_stamp,), (now_ms - 90 * DAY_MS - 1,), (recent_stamp,)])
        root_action_id = db.execute("""
            INSERT INTO actions(alert_id,recorded_at_ms,action_type,target,status,actor)
            VALUES(?,?,'block','8.8.8.8','applied','test')
        """, (old_alert_id, old_stamp)).lastrowid
        child_action_id = db.execute("""
            INSERT INTO actions(alert_id,previous_action_id,recorded_at_ms,action_type,
                                target,status,actor)
            VALUES(?,?,?,'rollback','8.8.8.8','reverted','test')
        """, (old_alert_id, root_action_id, recent_stamp)).lastrowid
        recent_forecast_id = db.execute("""
            INSERT INTO forecasts(feature_vector_id,issued_at_ms,kind,horizon_seconds,
                                  class_name,probability,status,model_version)
            VALUES(?,?,'next_event',NULL,'normal',0.5,'ok','test')
        """, (recent_vector_id, recent_stamp)).lastrowid
        db.execute("""
            INSERT INTO alerts(feature_vector_id,primary_forecast_id,created_at_ms,severity,
                               risk_score,title,explanation,evidence_json)
            VALUES(?,?,?,'low',10,'recent alert','test','[]')
        """, (recent_vector_id, recent_forecast_id, recent_stamp))

    protected = purge_expired(path, now_ms=now_ms)
    assert protected["session_events"] == protected["forecasts_v2"] == 0
    assert protected["host_baseline"] == 1
    assert protected["network_events"] == 0
    assert protected["process_events"] == 1
    assert protected["host_network_counters"] == 1
    with connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM actions WHERE id IN (?,?)",
                          (root_action_id, child_action_id)).fetchone()[0] == 2
        db.execute("UPDATE actions SET recorded_at_ms=? WHERE id=?", (old_stamp, child_action_id))

    removed = purge_expired(path, now_ms=now_ms)
    assert removed["actions"] == 2
    assert removed["session_events"] == removed["forecasts_v2"] == 1
    assert removed["alerts"] == 1
    assert removed["forecasts"] == 1
    assert removed["feature_vectors"] == 1
    assert removed["correlated_events"] == 1
    assert removed["network_events"] == 1
    assert removed["process_events"] == 0
    assert removed["host_network_counters"] == 0
    assert not any(purge_expired(path, now_ms=now_ms).values())

    with connect(path) as db:
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        assert db.execute("SELECT COUNT(*) FROM host_baseline").fetchone()[0] == 2
        assert db.execute("SELECT COUNT(*) FROM network_events").fetchone()[0] == 1
        assert db.execute("SELECT packet_count FROM traffic_totals WHERE direction='outbound'").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM process_events").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM host_network_counters").fetchone()[0] == 1


def test_retention_keeps_record_at_exact_90_day_boundary(tmp_path):
    path = tmp_path / "retention-boundary.db"
    initialize_database(path)
    now_ms = 1_800_000_000_000
    boundary_ms = now_ms - 90 * DAY_MS
    with connect(path) as db:
        store_observations(db, "host", "if0", [
            Observation(boundary_ms, "10.0.0.2", 2000, "8.8.8.8", 443, "TCP", 100, "outbound", 2),
        ])

    assert not any(purge_expired(path, now_ms=now_ms).values())
    with connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM network_events").fetchone()[0] == 1
