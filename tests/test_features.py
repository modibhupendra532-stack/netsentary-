"""Feature windows, real capture metadata decoding and point-in-time replay checks."""

import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry.capture import _observation
from netsentry.correlate import correlate_events
from netsentry.database import connect, initialize_database
from netsentry.features import FeatureError, build_feature_vectors
from netsentry.forecast import (HORIZON_MS, POLICIES, Anchor, ForecastError, Prediction, Recording,
                                classify, load_recordings, rank_primary, run_forecasting)
from netsentry.storage import Observation, ProcessEvent, store_host_events, store_observations
from scapy.all import DNS, DNSQR, IP, TCP, UDP


@pytest.fixture
def path(tmp_path):
    p = tmp_path / "features.db"
    initialize_database(p)
    return p


def packet(ts, port=80, *, size=100, flags=0, direction="outbound"):
    return Observation(ts, "10.1.0.2", 4200, "10.1.0.1", port, "TCP", size, direction, flags)


def vectors(path, host="a"):
    with connect(path) as db:
        rows = db.execute("""
            SELECT f.id,f.features_json FROM feature_vectors f
            JOIN correlated_events c ON c.id=f.correlated_event_id
            JOIN network_events n ON n.id=c.network_event_id WHERE n.host_id=?
            ORDER BY f.window_end_ms,n.id
        """, (host,))
        return [(r[0], json.loads(r[1], parse_constant=reject_nonfinite)) for r in rows]


def reject_nonfinite(value):
    raise AssertionError(f"non-finite JSON value: {value}")


@pytest.mark.parametrize("transport", ["UDP", "TCP"])
def test_dns_wire_counts_names_and_message_sizes(path, transport):
    src, dst = "10.1.0.2", "10.1.0.1"
    layer = UDP if transport == "UDP" else TCP
    def decode(msg, response, ts):
        a,b = (dst,src) if response else (src,dst)
        sport,dport = (53,54000) if response else (54000,53)
        frame = IP(bytes(IP(src=a,dst=b)/layer(sport=sport,dport=dport)/msg))
        frame.time = ts
        return _observation(frame, {src})
    q1=DNS(qd=[DNSQR(qname="A.TEST."),DNSQR(qname="long.test.")])
    q2=DNS(qd=DNSQR(qname="a.test."))
    reply=DNS(qr=1,qd=DNSQR(qname="long.test."))
    with connect(path) as db:
        store_observations(db,"a","if0",[decode(q1,False,65),decode(q2,False,66),decode(reply,True,67)])
    correlate_events(path,5)
    build_feature_vectors(path)
    v=vectors(path)[-1][1]
    assert v["network"]["dns_query_count"]==2
    assert v["dns"]["unique_domain_count"]==2
    assert v["dns"]["mean_query_length_chars"]==pytest.approx((6+9+6)/3)
    assert v["dns"]["queries_per_second"]==pytest.approx(2/60)
    assert v["dns"]["response_count"]==1
    assert v["dns"]["mean_response_bytes"]==len(bytes(reply))
    assert v["network"]["outbound_inbound_ratio"]==2
    assert v["sequence"]["event_types"]==["dns_query","dns_response"]


def test_repeated_syn_and_window_boundaries(path):
    with connect(path) as db:
        store_observations(db,"a","if0",[packet(10_000,flags=2),packet(10_001,flags=18),
                           packet(10_002,flags=16),packet(20_001,81),packet(20_002,82)])
    correlate_events(path,5)
    build_feature_vectors(path,window_seconds=10)
    first,second,last=[v for _,v in vectors(path)]
    assert first["network"]["syn_count"]==2
    assert first["network"]["outbound_inbound_ratio"] is None
    assert second["network"]["packet_count"]==4
    assert last["network"]["packet_count"]==2
    assert last["network"]["byte_count"]==200
    assert last["network"]["unique_port_count"]==2
    assert last["network"]["unique_destination_count"]==1
    assert last["network"]["interval_ms"]=={"count":1,"min":1,"max":1,"mean":1,"std":0}


def test_incremental_window_matches_reference_for_random_sliding_flows():
    import random
    from collections import deque

    from netsentry import features

    rng = random.Random(1907)
    window = features._FeatureWindow()
    reference = deque()
    history = features._BaselineWindow(20)
    baseline_reference = deque(maxlen=20)
    stamp = 1_000_000
    for index in range(3_000):
        stamp += rng.randint(0, 100)
        flow = features._Flow(
            cid=index, ts=stamp, dst=rng.choice(("10.0.0.1", "10.0.0.2", "8.8.8.8")),
            port=rng.choice((None, 53, 80, 443, 8080)), direction=rng.choice((None, "outbound", "inbound")),
            packets=rng.randint(1, 4), size=rng.randint(40, 1_500),
            syn=rng.choice((None, 0, 1, 2)), queries=rng.choice((None, 0, 1, 2)),
            replies=rng.choice((None, 0, 1)), reply_bytes=rng.choice((None, 0, 60, 120)),
            names=rng.choice((None, {}, {"a.test": 1}, {"long.example.test": 2})), kind="tcp_inbound",
        )
        start = stamp - 10_000
        while reference and reference[0].ts <= start:
            reference.popleft()
        window.expire(start)
        reference.append(flow)
        window.append(flow)
        assert features._network_dns(window, 10) == features._network_dns_reference(tuple(reference), 10)

        current = {
            "integer": rng.randint(0, 10_000),
            "floating": rng.choice((None, rng.random() * 1_000, rng.randint(0, 1_000))),
            "missing": rng.choice((None, None, rng.randint(0, 50))),
        }
        history.append(current)
        baseline_reference.append(current)
        assert features._baselines(current, history) == features._baselines_reference(
            current, baseline_reference)


def test_baseline_sequence_late_inputs_and_host_isolation(path):
    with connect(path) as db:
        store_observations(db,"a","if0",[packet(100_000+n*1000,100+n,size=n+1) for n in reversed(range(12))])
        store_observations(db,"b","if0",[packet(110_000,1000,size=999)])
    correlate_events(path,5)
    stats=build_feature_vectors(path,baseline_windows=2)
    a=vectors(path)
    assert stats.inserted==13
    assert a[0][1]["baseline"]["packet_count"]["samples"]==0
    assert a[2][1]["baseline"]["packet_count"]=={"samples":2,"mean":1.5,"std":0.5,"deviation":1.5}
    seq=a[-1][1]["sequence"]
    assert len(seq["event_ids"])==10 and seq["time_gaps_ms"]==[1000]*9
    assert seq["cumulative_packets"]==list(range(1,11))
    assert seq["cumulative_bytes"][-1]==sum(range(3,13))
    b=vectors(path,"b")[0][1]
    assert len(b["sequence"]["event_ids"])==1 and b["network"]["byte_count"]==999
    with connect(path) as db:
        store_observations(db,"a","if0",[packet(100_500,987,size=4)])
    correlate_events(path,5)
    stats=build_feature_vectors(path,baseline_windows=2)
    new=vectors(path)
    assert stats.inserted==1 and stats.updated>0 and new[0]==a[0]
    assert {key for key,_ in a}.issubset({key for key,_ in new})
    assert new[2][1]["network"]["byte_count"]==7
    replay=build_feature_vectors(path,baseline_windows=2)
    assert (replay.inserted,replay.updated,replay.unchanged)==(0,0,14)


def test_incremental_baseline_keeps_complete_warmup_windows(path: Path) -> None:
    """Earlier flows outside the last minute still contribute to the preceding baselines."""
    with connect(path) as db:
        store_observations(db, "a", "if0", [
            packet(100_000 + index * 12_000, 100 + index, size=120 + index)
            for index in range(37)
        ])
    correlate_events(path, 5)
    build_feature_vectors(path)
    before = vectors(path)
    stats = build_feature_vectors(path, since_ms=100_000 + 36 * 12_000 - 1_000)
    assert stats.unchanged == 1 and stats.updated == 0
    assert vectors(path) == before


def test_live_baseline_matches_batch_for_sparse_history(path):
    with connect(path) as db:
        store_observations(db, "a", "if0", [
            packet(100_000 + index * 700_000, 100 + index, size=100 + index)
            for index in range(22)
        ])
    correlate_events(path, 5)
    build_feature_vectors(path, baseline_windows=20)
    before = vectors(path)
    last_stamp = 100_000 + 21 * 700_000

    stats = build_feature_vectors(path, baseline_windows=20, since_ms=last_stamp)
    after = vectors(path)

    assert stats.unchanged == 1
    assert after[-1] == before[-1]
    assert after[-1][1]["baseline"]["packet_count"]["samples"] == 20


def test_running_integer_moments_match_reference_exactly() -> None:
    """Keep integer JSON types and exact rounding for sparse, dense and near-constant series."""
    from random import Random
    from statistics import mean, pstdev
    from netsentry.features import _integer_moments

    random = Random(1901)
    for count in (1, 2, 3, 20, 257, 5000):
        for offset in (0, 2**48, 2**60):
            values = [offset + random.randrange(500) for _ in range(count)]
            result = _integer_moments(count, sum(values), sum(v * v for v in values))
            assert result == (mean(values), pstdev(values))
            assert type(result[0]) is type(mean(values))


def test_feature_publication_is_atomic_when_writer_commits(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The expensive feature pass leaves the writer free and rejects a changed snapshot."""
    from netsentry import features

    with connect(path) as db:
        store_observations(db, "a", "if0", [packet(100_000 + i, 1000 + i) for i in range(140)])
    correlate_events(path, 5)
    original = features._stage
    batches = []

    def concurrent_write(db, pending, stats):
        batches.append(len(pending))
        original(db, pending, stats)
        if len(batches) == 1:
            with connect(path) as writer:
                writer.execute("PRAGMA busy_timeout=0")
                store_observations(writer, "a", "if0", [packet(100_900, 1000)])

    monkeypatch.setattr(features, "_stage", concurrent_write)
    with pytest.raises(FeatureError, match="Telemetry changed"):
        build_feature_vectors(path)
    assert batches == [128, 12]
    assert not vectors(path)
    correlate_events(path, 5)
    assert build_feature_vectors(path).inserted == 140
    assert build_feature_vectors(path).unchanged == 140


def test_live_replay_reports_corrupt_saved_baseline(path):
    with connect(path) as db:
        store_observations(db, "a", "if0", [packet(1_000), packet(2_000)])
    correlate_events(path, 5)
    build_feature_vectors(path)
    with connect(path) as db:
        db.execute("UPDATE feature_vectors SET features_json='{}'")
        store_observations(db, "a", "if0", [packet(100_000)])
    correlate_events(path, 5)

    with pytest.raises(FeatureError):
        build_feature_vectors(path, since_ms=100_000)


def test_process_evidence_uses_only_past_samples(path):
    ts=100_000
    birth=10_000
    parent=ProcessEvent(ts-100,4,500,process_name="parent")
    proc=ProcessEvent(ts-100,42,birth,4,"child","/bin/child",None,12.5,2048)
    sock=ProcessEvent(ts-101,42,birth,protocol="TCP",local_ip="10.1.0.2",local_port=4200,
                      remote_ip="10.1.0.1",remote_port=80,socket_status="ESTABLISHED")
    with connect(path) as db:
        store_observations(db,"a","if0",[packet(ts)])
        store_host_events(db,"a",[parent,proc,sock,sock,sock._replace(local_port=4300),
                                  proc._replace(observed_at_ms=ts+1,cpu_percent=99.0)])
    correlate_events(path,5)
    build_feature_vectors(path)
    p=vectors(path)[0][1]["process"]
    assert (p["pid"],p["name"],p["executable_path"],p["parent_name"])==(42,"child","/bin/child","parent")
    assert (p["cpu_percent"],p["rss_bytes"],p["socket_count"])==(12.5,2048,2)
    with connect(path) as db:
        db.execute("UPDATE process_events SET cpu_percent=? WHERE cpu_percent=12.5",(float("inf"),))
    build_feature_vectors(path)
    assert vectors(path)[0][1]["process"]["cpu_percent"] is None
    with connect(path) as db:
        db.execute("UPDATE process_events SET observed_at_ms=? WHERE protocol IS NOT NULL",(ts+1,))
    correlate_events(path,5)
    build_feature_vectors(path)
    assert all(v is None for v in vectors(path)[0][1]["process"].values())


def test_legacy_missing_data_and_stale_anchor(path):
    with connect(path) as db:
        store_observations(db,"a","if0",[packet(70_000,53,flags=2),packet(70_001,53,flags=2)])
        db.execute("""UPDATE network_events SET syn_count=NULL,dns_query_count=NULL,
                   dns_response_count=NULL,dns_response_bytes=NULL""")
    correlate_events(path,5)
    build_feature_vectors(path)
    previous=vectors(path)
    v=previous[0][1]
    assert v["network"]["packet_count"]==2 and v["network"]["syn_count"] is None
    assert v["dns"]["query_count"] is None and v["dns"]["unique_domain_count"] is None
    assert v["dns"]["mean_response_bytes"] is None
    with connect(path) as db:
        store_observations(db,"a","if0",[packet(70_002,53,flags=2)])
    with pytest.raises(FeatureError):
        build_feature_vectors(path)
    assert vectors(path)==previous
    correlate_events(path,5)
    build_feature_vectors(path)
    assert vectors(path)[0][1]["network"]["syn_count"] is None


@pytest.mark.parametrize("kwargs",[{"window_seconds":0},{"baseline_windows":-1},{"correlation_seconds":0}])
def test_invalid_window(path,kwargs):
    with pytest.raises(ValueError):
        build_feature_vectors(path,**kwargs)


@pytest.mark.parametrize(("risk", "gate", "required"), [
    ("port_scan", .60, 2), ("c2_beaconing", .70, 3), ("dns_tunneling", .70, 3),
    ("data_exfiltration", .75, 3), ("lateral_movement", .70, 3),
    ("credential_stuffing", .70, 3), ("privilege_escalation", .75, 3),
])
def test_forecast_thresholds_and_distinct_evidence(risk, gate, required):
    signals = [f"observed_{i}" for i in range(required)]
    assert classify(risk, gate, signals)[0] == "active"
    assert classify(risk, gate + .02, signals[:-1] + signals[:1])[0] == "watchlist"
    assert classify(risk, gate - .00001, signals)[0] == "below-threshold"
    assert classify(risk, .22, signals[:1])[0] == "below-threshold"


def test_forecast_primary_uses_score_and_only_active_risks():
    def candidate(risk, chance, count, asset):
        signals = [str(i) for i in range(count)]
        status, score = classify(risk, chance, signals, asset)
        return Prediction("horizon_risk", risk, chance, status, {"priority_score": score})
    c2 = candidate("c2_beaconing", .86, 4, 40)
    exfil = candidate("data_exfiltration", .78, 4, 90)
    watch = candidate("privilege_escalation", .99, 1, 95)
    low = candidate("lateral_movement", .22, 4, 95)
    assert c2.details["priority_score"] == pytest.approx(76.5)
    rank_primary([c2, exfil, watch, low])
    assert [p.details["is_primary"] for p in (c2, exfil, watch, low)] == [False, True, False, False]
    c2 = candidate("c2_beaconing", .99, 5, 95)
    rank_primary([exfil, c2, watch])
    assert c2.details["is_primary"] and not exfil.details["is_primary"]
    rank_primary([watch, low])
    assert not any(p.details["is_primary"] for p in (watch, low))


def test_forecast_reuses_fitted_model_for_unchanged_training(monkeypatch):
    from sklearn.ensemble import RandomForestClassifier
    from netsentry import forecast

    examples = [
        (Anchor(index, index, 0, 0, "test", {"value": float(index % 4)}), index % 2)
        for index in range(20)
    ]
    anchor = Anchor(21, 21, 0, 0, "test", {"value": 2.0})
    calls = 0
    original_fit = RandomForestClassifier.fit

    def counted_fit(model, *args, **kwargs):
        nonlocal calls
        calls += 1
        return original_fit(model, *args, **kwargs)

    forecast._FIT_CACHE.clear()
    monkeypatch.setattr(RandomForestClassifier, "fit", counted_fit)
    first = forecast._distribution(examples, anchor)
    second = forecast._distribution(examples, anchor)

    assert calls == 1
    assert second == first


def test_persisted_forecast_model_reloads_without_retraining(path, tmp_path, monkeypatch):
    from sklearn.ensemble import RandomForestClassifier

    with connect(path) as db:
        store_observations(db, "a", "if0", [
            replace(packet(100_000 + index * 20_000, port=1000 + index % 20, flags=2),
                    http_method="GET" if index % 2 else None)
            for index in range(95)
        ])
    correlate_events(path, 5)
    build_feature_vectors(path)
    original_fit = RandomForestClassifier.fit
    calls = 0

    def counted_fit(model, *args, **kwargs):
        nonlocal calls
        calls += 1
        return original_fit(model, *args, **kwargs)

    monkeypatch.setattr(RandomForestClassifier, "fit", counted_fit)
    model_dir = tmp_path / "models"
    first = run_forecasting(path, sequence_length=16, model_dir=model_dir)
    second = run_forecasting(path, sequence_length=16, model_dir=model_dir)

    assert first.inserted >= 1
    assert calls == 1
    assert second.unchanged >= 1


@pytest.mark.parametrize("trigger", ["labels", "expired", "corrupt", "version"])
def test_persisted_forecast_model_retrains_for_invalidations(path, tmp_path, monkeypatch, trigger):
    from netsentry.forecast import _model_paths
    from sklearn.ensemble import RandomForestClassifier

    with connect(path) as db:
        store_observations(db, "a", "if0", [
            replace(packet(100_000 + index * 20_000, port=1000 + index % 20, flags=2),
                    http_method="GET" if index % 2 else None)
            for index in range(95)
        ])
    correlate_events(path, 5)
    build_feature_vectors(path)
    model_dir = tmp_path / "models"
    first_fit = RandomForestClassifier.fit
    calls = 0

    def counted_fit(model, *args, **kwargs):
        nonlocal calls
        calls += 1
        return first_fit(model, *args, **kwargs)

    monkeypatch.setattr(RandomForestClassifier, "fit", counted_fit)
    labels = tmp_path / "labels.json"
    if trigger == "labels":
        labels.write_text(json.dumps({"recordings": []}), encoding="utf-8")
    first = run_forecasting(path, sequence_length=16, model_dir=model_dir,
                            labels=labels if trigger == "labels" else None)
    assert calls == 1
    # The same directory also contains metadata for unfitted risk models.
    # Directory enumeration order cannot identify the model that was fitted.
    fitted, metadata = _model_paths(model_dir, "next_event", "a")
    assert fitted.is_file() and metadata.is_file()
    data = json.loads(metadata.read_text(encoding="utf-8"))
    assert not data.get("untrainable")

    if trigger == "labels":
        labels.write_text(json.dumps({"recordings": [{
            "host_id": "a", "start_ms": 0, "end_ms": 200_000,
            "observed_risks": ["port_scan"], "events": [],
        }]}), encoding="utf-8")
    elif trigger == "expired":
        data["trained_at"] = 0
        metadata.write_text(json.dumps(data), encoding="utf-8")
    elif trigger == "corrupt":
        fitted.write_bytes(b"not-a-joblib-model")
    else:
        data["sklearn_version"] = "0.0-invalid"
        metadata.write_text(json.dumps(data), encoding="utf-8")

    second = run_forecasting(path, sequence_length=16, model_dir=model_dir,
                             retrain_minutes=1 if trigger == "expired" else 60,
                             labels=labels if trigger == "labels" else None)
    assert calls == 2
    assert second.hosts == 1


def test_saved_model_host_mismatch_is_not_loaded(path, tmp_path):
    import time

    with connect(path) as db:
        store_observations(db, "a", "if0", [
            replace(packet(100_000 + index * 20_000, port=1000 + index % 20, flags=2),
                    http_method="GET" if index % 2 else None)
            for index in range(95)
        ])
    correlate_events(path, 5)
    build_feature_vectors(path)
    model_dir = tmp_path / "models"
    run_forecasting(path, sequence_length=16, live=True, model_dir=model_dir)
    tampered = []
    for metadata_path in model_dir.glob("*.json"):
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        if "host" in metadata:
            tampered.append((metadata_path, metadata["trained_at"]))
            metadata["host"] = "different-host"
            metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
    assert tampered
    time.sleep(.002)
    stats = run_forecasting(path, sequence_length=16, live=True, model_dir=model_dir)
    assert stats.hosts == 1
    for metadata_path, previous_trained_at in tampered:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        assert metadata["host"] == "a"
        assert metadata["trained_at"] > previous_trained_at


def test_live_and_batch_forecasting_persistence_predictions_match(path, tmp_path):
    with connect(path) as db:
        store_observations(db, "a", "if0", [
            replace(packet(100_000 + index * 20_000, port=1000 + index % 20, flags=2),
                    http_method="GET" if index % 2 else None)
            for index in range(95)
        ])
    correlate_events(path, 5)
    build_feature_vectors(path)
    model_dir = tmp_path / "models"
    live = run_forecasting(path, sequence_length=16, live=True, model_dir=model_dir)
    with connect(path) as db:
        live_predictions = [tuple(row) for row in db.execute(
            "SELECT kind,class_name,probability,status,horizon_seconds FROM forecasts ORDER BY kind,class_name")]
    batch = run_forecasting(path, sequence_length=16, live=False, model_dir=model_dir)
    with connect(path) as db:
        batch_predictions = [tuple(row) for row in db.execute(
            "SELECT kind,class_name,probability,status,horizon_seconds FROM forecasts ORDER BY kind,class_name")]
    assert live.hosts == batch.hosts == 1
    assert live.updated == batch.updated
    assert live_predictions == batch_predictions
    assert HORIZON_MS == 600_000


def test_live_rebuild_limits_history_to_requested_host(path: Path, tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    """Each live cold start should rebuild history for just its own host."""
    from netsentry import forecast

    with connect(path) as db:
        for host in ("a", "b"):
            store_observations(db, host, "if0", [
                packet(100_000 + index * 1_000, port=1000 + index, flags=2) for index in range(5)
            ])
    correlate_events(path, 5)
    build_feature_vectors(path)
    original = forecast._anchors
    rebuilt = []

    def observe(*args, **kwargs):
        result = original(*args, **kwargs)
        if not kwargs.get("latest_only"):
            rebuilt.append((kwargs.get("host_filter"), list(result)))
        return result

    monkeypatch.setattr(forecast, "_anchors", observe)
    stats = run_forecasting(path, sequence_length=2, live=True, model_dir=tmp_path / "models")
    assert stats.hosts == 2
    assert rebuilt == [("a", ["a"]), ("b", ["b"])]


def test_live_forecast_uses_fast_path_with_valid_models(path, tmp_path, monkeypatch):
    from netsentry import forecast

    with connect(path) as db:
        store_observations(db, "a", "if0", [
            replace(packet(100_000 + index * 20_000, port=1000 + index % 20, flags=2),
                    http_method="GET" if index % 2 else None)
            for index in range(95)
        ])
    correlate_events(path, 5)
    build_feature_vectors(path)
    model_dir = tmp_path / "models"
    run_forecasting(path, sequence_length=16, live=True, model_dir=model_dir)

    full_rebuilds = 0
    original_anchors = forecast._anchors

    def counted_anchors(*args, **kwargs):
        nonlocal full_rebuilds
        if not kwargs.get("latest_only"):
            full_rebuilds += 1
        return original_anchors(*args, **kwargs)

    def fail_predict(*args, **kwargs):
        raise AssertionError("valid-model fast path rebuilt training examples")

    monkeypatch.setattr(forecast, "_anchors", counted_anchors)
    monkeypatch.setattr(forecast, "_predict", fail_predict)
    stats = run_forecasting(path, sequence_length=16, live=True, model_dir=model_dir)

    assert full_rebuilds == 0
    assert stats.next_events >= 1
    with connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM forecasts").fetchone()[0] >= 1


def test_live_forecast_untrainable_marker_uses_fast_path(path, tmp_path, monkeypatch):
    from netsentry import forecast

    _insert_forecast_history(path)
    labels = tmp_path / "port-only.json"
    labels.write_text(json.dumps({"recordings": [
        {
            "host_id": "a",
            "start_ms": 1_000_000 + index * 2_000_000,
            "end_ms": 2_700_000 + index * 2_000_000,
            "observed_risks": ["port_scan"],
            "events": [{
                "at_ms": 1_500_000 + index * 2_000_000,
                "risk": "port_scan",
            }],
        }
        for index in range(4)
    ]}), encoding="utf-8")
    model_dir = tmp_path / "models"
    run_forecasting(path, sequence_length=2, live=True, labels=labels,
                    model_dir=model_dir)
    marker_path = model_dir / "risk_a_port_scan.json"
    marker = json.loads(marker_path.read_text(encoding="utf-8"))
    assert marker["untrainable"] is True
    assert marker["host"] == "a"

    full_rebuilds = 0
    original_anchors = forecast._anchors

    def counted_anchors(*args, **kwargs):
        nonlocal full_rebuilds
        if not kwargs.get("latest_only"):
            full_rebuilds += 1
        return original_anchors(*args, **kwargs)

    def fail_predict(*args, **kwargs):
        raise AssertionError("valid untrainable marker rebuilt training examples")

    monkeypatch.setattr(forecast, "_anchors", counted_anchors)
    monkeypatch.setattr(forecast, "_predict", fail_predict)
    stats = run_forecasting(path, sequence_length=2, live=True, labels=labels,
                            model_dir=model_dir)

    assert full_rebuilds == 0
    assert stats.hosts == 1


def test_forecast_horizon_edges_and_annotation_coverage(tmp_path):
    recording = Recording("a", 100, 1_000_100, {"port_scan": (100, 600_101), "dns_tunneling": ()})
    assert recording.target("port_scan", 100) == 0
    assert recording.target("port_scan", 101) == 1
    assert recording.target("dns_tunneling", 101) == 0
    assert recording.target("c2_beaconing", 101) is None
    assert recording.target("port_scan", 99) is None
    assert recording.target("port_scan", 400_101) is None
    labels = tmp_path / "recordings.json"
    raw = {"host_id": "a", "start_ms": 100, "end_ms": 200, "events": [], "observed_risks": ["port_scan"]}
    labels.write_text(json.dumps({"recordings": [raw, raw]}), encoding="utf-8")
    with pytest.raises(ForecastError, match="coverage"):
        load_recordings(labels)


def _insert_forecast_history(path, count=30):
    with connect(path) as db:
        store_observations(db, "a", "if0", [
            packet(1_000_000 + index * 1_000, port=1000 + index, flags=2)
            for index in range(count)
        ])
    correlate_events(path, 5)
    build_feature_vectors(path)


def _network_ids(path):
    with connect(path) as db:
        return [row[0] for row in db.execute("""
            SELECT n.id FROM correlated_events c JOIN network_events n ON n.id=c.network_event_id
            WHERE n.host_id='a' ORDER BY n.last_seen_ms,n.id
        """)]


def test_live_forecast_skips_stale_middle_and_preserves_nonlive_error(path, caplog):
    import logging

    _insert_forecast_history(path)
    ids = _network_ids(path)
    with connect(path) as db:
        db.executemany("UPDATE network_events SET last_seen_ms=last_seen_ms+1 WHERE id=?",
                       ((ids[index],) for index in (10, 11)))
        stale = db.execute("""
            SELECT f.id,f.features_json FROM feature_vectors f
            JOIN correlated_events c ON c.id=f.correlated_event_id
            WHERE c.network_event_id=? ORDER BY f.id LIMIT 1
        """, (ids[15],)).fetchone()
        data = json.loads(stale["features_json"])
        data["sequence"]["event_types"] = []
        db.execute("UPDATE feature_vectors SET features_json=? WHERE id=?",
                   (json.dumps(data), stale["id"]))

    with caplog.at_level(logging.WARNING, logger="netsentry.forecast"):
        stats = run_forecasting(path, sequence_length=2, live=True, model_dir=path.parent / "models")
    warnings = [record.getMessage() for record in caplog.records
                if "Skipped" in record.getMessage() and "stale feature vectors" in record.getMessage()]

    assert stats.hosts == 1
    assert len(warnings) == 1
    assert warnings[0] == "Skipped 3 stale feature vectors during live forecast"
    with pytest.raises(ForecastError, match="Stale feature anchor"):
        run_forecasting(path, sequence_length=2, live=False, model_dir=path.parent / "models")


@pytest.mark.parametrize("field", ["event_ids", "event_types", "sequence"])
def test_live_forecast_rejects_incomplete_sequences(path: Path, tmp_path: Path, field: str) -> None:
    """Live inference abstains on incomplete inputs while batch replay reports the error."""
    _insert_forecast_history(path, count=6)
    with connect(path) as db:
        latest = db.execute("SELECT id,features_json FROM feature_vectors ORDER BY window_end_ms DESC LIMIT 1").fetchone()
        data = json.loads(latest["features_json"])
        if field == "sequence":
            del data["sequence"]
        else:
            del data["sequence"][field]
        db.execute("UPDATE feature_vectors SET features_json=? WHERE id=?",
                   (json.dumps(data), latest["id"]))

    stats = run_forecasting(path, sequence_length=2, live=True, model_dir=tmp_path / "models")
    assert stats.hosts == 1 and stats.inserted == 0
    with pytest.raises(ForecastError, match="Missing event type" if field == "event_types" else "Stale feature anchor"):
        run_forecasting(path, sequence_length=2, model_dir=tmp_path / "models")


def test_live_training_restarts_after_stale_sequence(path: Path) -> None:
    """Only contiguous anchors after a stale row can form next-event training pairs."""
    from netsentry.forecast import _anchors

    _insert_forecast_history(path, count=8)
    with connect(path) as db:
        db.execute("UPDATE network_events SET last_seen_ms=last_seen_ms+1 WHERE id=?", (_network_ids(path)[3],))
        anchors = _anchors(db, length=2, live=True)["a"]
    assert [row.at for row in anchors] == [1_005_000, 1_006_000, 1_007_000]


def test_live_forecast_stale_latest_persists_nothing(path):
    _insert_forecast_history(path)
    latest = _network_ids(path)[-1]
    with connect(path) as db:
        db.execute("UPDATE network_events SET last_seen_ms=last_seen_ms+1 WHERE id=?", (latest,))

    stats = run_forecasting(path, sequence_length=2, live=True, model_dir=path.parent / "models")
    with connect(path) as db:
        count = db.execute("SELECT COUNT(*) FROM forecasts").fetchone()[0]

    assert stats.hosts == 1
    assert stats.inserted == 0
    assert count == 0


def test_forecast_models_persist_independent_probabilities_and_replay(path, tmp_path):
    # These observations and adjudicated outcomes are confined to the pytest database.
    def observations(start, count, spacing):
        return [replace(packet(start + i * spacing, port=1000 + i, flags=2),
            http_method="GET" if i % 2 else None) for i in range(count)]
    with connect(path) as db:
        store_observations(db, "a", "if0", observations(100_000, 95, 20_000))
        store_observations(db, "a", "if0", observations(4_100_000, 20, 100))
        store_observations(db, "b", "if0", observations(4_100_000, 3, 100))
    correlate_events(path, 5)
    build_feature_vectors(path)
    def rec(host, start, end, events):
        return dict(host_id=host, start_ms=start, end_ms=end,
                    observed_risks=list(POLICIES), events=events)
    historic = rec("a", 0, 2_000_000, [{"risk": "port_scan", "at_ms": 1_000_000},
                                       {"risk": "c2_beaconing", "at_ms": 1_260_000}])
    future = rec("a", 4_000_000, 5_000_000, [{"risk": "privilege_escalation", "at_ms": 4_500_000}])
    labels = tmp_path / "annotated.json"
    labels.write_text(json.dumps({"recordings": [future, historic]}), encoding="utf-8")
    def snapshot():
        with connect(path) as db:
            return [dict(row) for row in db.execute("SELECT * FROM forecasts ORDER BY id")]
    model_dir = tmp_path / "models"
    stats = run_forecasting(path, sequence_length=16, labels=labels, model_dir=model_dir)
    rows = snapshot()
    assert (stats.hosts, stats.next_events, stats.horizon_risks, stats.inserted) == (2, 1, 2, 3)
    assert len({r["feature_vector_id"] for r in rows}) == 1
    next_event, = [r for r in rows if r["kind"] == "next_event"]
    dist = json.loads(next_event["details_json"])["probabilities"]
    assert set(dist) == {"tcp_outbound", "http_request"}
    assert sum(dist.values()) == pytest.approx(1)
    assert next_event["probability"] == max(dist.values()) and next_event["horizon_seconds"] is None
    risks = {r["class_name"]: r for r in rows if r["kind"] == "horizon_risk"}
    assert set(risks) == {"port_scan", "c2_beaconing"}
    for risk, row in risks.items():
        details = json.loads(row["details_json"])
        assert 0 < details["positive_examples"] < details["training_examples"]
        assert row["status"] == classify(risk, row["probability"], details["signals"])[0]
        assert row["horizon_seconds"] == 600 and details["horizon_end_ms"] == row["issued_at_ms"] + 600_000
        assert details["training_cutoff_exclusive_ms"] < details["as_of_ms"]
    assert "many_destination_ports" in json.loads(risks["port_scan"]["details_json"])["signals"]
    assert run_forecasting(path, sequence_length=16, labels=labels, model_dir=model_dir).unchanged == 3
    assert snapshot() == rows
    assert run_forecasting(path, sequence_length=16, model_dir=model_dir).horizon_risks == 0
    assert snapshot() == rows
    historic["events"] = [event for event in historic["events"] if event["risk"] == "port_scan"]
    labels.write_text(json.dumps({"recordings": [historic]}), encoding="utf-8")
    assert run_forecasting(path, sequence_length=16, labels=labels, model_dir=model_dir).withdrawn == 1
    old = next(r for r in snapshot() if r["class_name"] == "c2_beaconing")
    assert old["status"] == "withdrawn" and not json.loads(old["details_json"])["is_primary"]
    # An annotation file for a different host must leave these issued risks alone.
    before = snapshot()
    labels.write_text(json.dumps({"recordings": [dict(historic, host_id="b")]}), encoding="utf-8")
    assert run_forecasting(path, sequence_length=16, labels=labels, model_dir=model_dir).withdrawn == 0
    assert snapshot() == before

    # A later packet in the same bucket revises its existing feature ID and as-of time.
    revised = 4_102_000
    with connect(path) as db:
        store_observations(db, "a", "if0", [packet(revised, port=1019, flags=2)])
    correlate_events(path, 5)
    build_feature_vectors(path)
    labels.write_text(json.dumps({"recordings": [historic]}), encoding="utf-8")
    refreshed = run_forecasting(path, sequence_length=16, labels=labels, model_dir=model_dir)
    assert refreshed.inserted == 0 and refreshed.updated == 2
    for row in snapshot():
        if row["status"] != "withdrawn":
            assert row["issued_at_ms"] == json.loads(row["details_json"])["as_of_ms"] == revised
