"""Offline regression checks for rule evidence, scope and reply handling."""

import hashlib
import json
from pathlib import Path

import pytest

from netsentry.database import connect, initialize_database
from netsentry.detect import run_detection, run_live_detection
from tests.test_detect import add, populate


@pytest.fixture
def path(tmp_path: Path) -> Path:
    database = tmp_path / "rules.db"
    initialize_database(database)
    return database


def findings(path: Path) -> list:
    with connect(path) as db:
        return [json.loads(r[0]) for r in db.execute("""SELECT evidence_json FROM alerts
            WHERE json_extract(evidence_json,'$[0].state')='active' ORDER BY id""")]


def test_four_legacy_wifi_reply_patterns_and_unrelated_slow_scan(path):
    """Recreate the four 30-port HTTPS reply patterns recorded in the December review."""
    with connect(path) as db:
        for peer in range(4):
            for i in range(30):
                stamp = 1000000 + 30000 * i
                local, remote = "192.0.2.1", f"198.51.100.{peer + 1}"
                add(db, stamp, src=local, dst=remote, sport=50000+i, port=443, flags=2)
                add(db, stamp+10, src=remote, dst=local, sport=443, port=50000+i, flags=18,
                    direction="inbound")
    assert run_live_detection(path, 0) == 0
    assert run_detection(path, anomaly=False).active == 0
    with connect(path) as db:
        for i in range(30):
            add(db, 3000000 + i*180000, src="198.51.100.1", dst="192.0.2.1", sport=443,
                port=51000+i, flags=2, direction="inbound")
    assert run_live_detection(path, 3000000 + 29*180000) == 1
    head = findings(path)[0][0]
    assert head["detector"] == "slow_scan" and head["supporting_flow_count"] == 30
    assert len(head["supporting_flow_ids"]) == 16


def test_slow_scan_isolates_host_interface_and_ignores_missing_flags(path):
    with connect(path) as db:
        for i in range(48):
            add(db, 1000000+i*120000, host="a" if i < 36 else "b", flags=2, port=4000+i)
        db.execute("UPDATE network_events SET interface='other' WHERE id BETWEEN 20 AND 36")
        for i in range(32):
            add(db, 9000000+i*120000, host="a", flags=None, port=5000+i)
    assert run_detection(path, anomaly=False).active == 0


@pytest.mark.parametrize("counts", [(12,12,12), (10,10,11), (10,10,9), (30,)])
def test_repeated_syn_evidence_without_lowering_breadth_threshold(path, counts):
    with connect(path) as db:
        for port, count in enumerate(counts):
            for i in range(count):
                add(db, 1000000 + port*10000 + i*50, direction="inbound", port=51000+port,
                    sport=40000+port*100+i, flags=2, packets=1, size=74)
    expected = int(len(counts) >= 3 and min(counts) >= 10)
    assert run_live_detection(path, 0) == expected
    assert run_detection(path, anomaly=False).active == expected
    if expected:
        head, *metrics = findings(path)[0]
        assert head["detector"] == "port_scan" and head["rule_confidence"] == "moderate"
        assert metrics[0]["value"] == sum(counts)


def test_udp_same_millisecond_and_unknown_source(path):
    with connect(path) as db:
        for i in range(20):
            add(db, 1000000+i, sport=53, port=42000+i, proto="UDP", direction="inbound", size=70, packets=1)
        db.execute("UPDATE network_events SET reply_count=packet_count")
        for i in range(20):
            add(db, 1100000+i, sport=None, port=42500+i, proto="UDP", direction="inbound", size=70, packets=1)
    assert run_detection(path, anomaly=False).active == 0


def test_login_exchange_proxy_requires_measured_duration_and_volume(path):
    with connect(path) as db:
        for i in range(20):
            add(db, 1000000+i, sport=40000+i, port=22, direction="inbound", flags=16, packets=5)
    assert run_detection(path, anomaly=False).active == 0
    with connect(path) as db:
        db.execute("UPDATE network_events SET first_seen_ms=first_seen_ms-2000")
    assert run_detection(path, anomaly=False).active == 1
    head, *metrics = findings(path)[0]
    assert head["rule_confidence"] == "low" and "authentication" in head["review"]
    assert {m["metric"]:m["value"] for m in metrics}["short_exchanges_without_syn"] == 20


def test_login_cooldown_separates_services_and_escalates_once(path):
    with connect(path) as db:
        for port in (22, 3389):
            for i in range(20):
                add(db, 1000000+i, direction="inbound", sport=41000+i, port=port, flags=2)
    assert run_live_detection(path, 0) == 2
    assert run_live_detection(path, 0) == 0
    assert {row[3]["value"] for row in findings(path)} == {22, 3389}
    for head, main, *_ in findings(path):
        assert head["latest_window_ms"] > head["window_end_ms"] and main["value"] == 20
    with connect(path) as db:
        for i in range(15):
            add(db, 1300000+i, direction="inbound", sport=43000+i, port=22, flags=2)
    assert run_live_detection(path, 1300000) == 1
    assert run_detection(path, anomaly=False).active == 3


def test_health_requests_remain_reviewable_at_low_confidence(path):
    with connect(path) as db:
        populate(db, "c2_beaconing")
        db.execute("UPDATE network_events SET http_method='GET',http_path='/readyz'")
    assert run_detection(path, anomaly=False).active == 1
    head = findings(path)[0][0]
    assert head["rule_confidence"] == "low" and "health" in head["review"]


def test_ordinary_queries_and_invalid_optional_measurements(path):
    with connect(path) as db:
        names = {hashlib.sha256(str(i).encode()).hexdigest()[:32]+".fixture.test":1 for i in range(16)}
        add(db, 1000000, port=53, proto="UDP", names={**names,"www.fixture.test":300},
            dns={"query_count":316})
        add(db, 2000000, port=53, proto="UDP", names=names, dns={"query_count":"missing"})
        add(db, 3000000, size=20000000, baseline={"samples":"unknown","mean":0,"std":0})
        db.execute("""UPDATE feature_vectors SET features_json=json_set(features_json,
            '$.process','unavailable')""")
    assert run_detection(path, anomaly=False).active == 0


def test_upload_volume_never_combines_unrelated_owners(path):
    with connect(path) as db:
        for index in range(2):
            add(db, 1000000+index, sport=41000+index, size=5000000, owner=(42,200+index),
                baseline={"samples":20,"mean":50000,"std":5000})
    assert run_detection(path, anomaly=False).active == 0


def test_internal_admin_reply_cannot_change_process_owner(path):
    with connect(path) as db:
        populate(db, "lateral_movement")
        db.execute("""UPDATE feature_vectors SET features_json=json_set(features_json,
                    '$.process.pid',40,'$.process.start_ms',999) WHERE id%2=0""")
    assert run_detection(path, anomaly=False).active == 0
