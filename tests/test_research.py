"""Research report regression checks with isolated registries, workers and firewall adapters."""

import json
from argparse import Namespace

import pytest

from netsentry import anomaly, dataset_sources as ds, datasets, learning, memory, prevention, tuning
from netsentry.database import connect
from netsentry.settings import load_settings
from tests.test_datasets import cic_row, csv_file, T, TUESDAY
from tests.test_prevention_review import HARD, approved, ledger
from training import research, research_bench, research_detection, research_forecast, research_host
from training.research_metrics import binary, distribution


def test_metric_support_abstention_and_calibration():
    result = binary([1, 1, 0, 0], [True, None, False, True], [1., .5, 0., .5])
    assert result["fn"] == result["fp"] == result["abstained"] == 1
    assert result["recall"] == result["fpr"] == result["fnr"] == result["f1"] == .5
    assert result["coverage"] == .75 and result["brier"] == .125 and result["ece"] == 0
    assert [b["bin"] for b in result["calibration"]] == [0, 5, 9]
    assert binary([], [], [])["brier"] is None
    assert binary([0], [None])["recall"] is None
    assert binary([0], [0])["precision"] is None
    assert distribution([])["p95"] is None
    assert distribution(list(range(1, 21)))["p95"] == 19


@pytest.mark.parametrize("args", [([0], []), ([None], [0]), ([0], [2]), ([0], [0], []),
                                  ([1], [True], [float("nan")]), ([1], [True], [1.01])])
def test_invalid_observations_fail_closed(args):
    with pytest.raises(ValueError):
        binary(*args)


def test_coverage_gaps_break_normal_horizon(tmp_path):
    path = tmp_path/"learn.db"
    learning.initialize(path)
    with connect(path) as db:
        db.executemany("""INSERT INTO learning_minutes(minute,session,review,analyzed,observed_ms,packets)
            VALUES(?,?,?,1,60000,4)""", [(T+i*60000, 1 if i < 16 else 2, "pending" if i == 11 else "normal")
                                        for i in range(26)])
        assert [r[0] for r in research_forecast.normal_rows(db)] == [T]
    assert len(research_host.reviewed_minutes([["2020-01-01T01:00+00:00", "2020-01-01T01:04+00:00"]])) == 4
    with pytest.raises(ValueError):
        research_host.reviewed_minutes([["2020-01-01", "2020-01-02"]])


def test_metadata_hook_excludes_labels_and_duplicates(tmp_path):
    seen = []
    raw = csv_file(tmp_path/"flows.csv", [cic_row(), cic_row(source_line=3),
        cic_row(source_line=4, flow_duration_us=-10, bad_duration=1)])
    ds._cic(raw, on_flow=lambda m, row: seen.append((m, row)))
    assert len(seen) == 1 and len(seen[0][1]) == 11 and "BENIGN" not in seen[0][1]


def test_firewall_timing_and_review_use_verified_transitions_only(ledger, monkeypatch):
    assert research_host.actions(ledger)["application_ms"]["median"] is None
    request = approved(ledger)
    now = prevention._now()
    times = iter(range(now, now+200))
    monkeypatch.setattr(prevention, "_now", lambda: next(times))
    monkeypatch.setattr(prevention, "enforce", lambda *a, **kw: None)
    prevention.execute(ledger, request, HARD)
    prevention.rollback(ledger, request, HARD)
    prevention.record_outcome(ledger, request, "false_block")
    audit = research_host.actions(ledger)
    assert audit["application_ms"]["median"] > 0
    assert audit["restriction_ms"]["median"] >= audit["rollback_ms"]["median"] > 0
    assert audit["false_block"]["rate"] == 1
    assert "target" not in json.dumps(audit)


def test_callback_gate_requires_all_trials(monkeypatch):
    elapsed = iter([1., 1.1])
    def trial(n, rate):
        return dict(stored_packets=n, elapsed_seconds=next(elapsed), queue_drops=0, malformed_packets=0,
                    capacity=10, peak_sampled=1, drain_seconds=0, stored_per_second=rate)
    monkeypatch.setattr(research_bench.bench_live, "benchmark_queue", trial)
    assert research_bench.queue((100,), 1, 2)["highest_passed_pps"] is None


def test_frozen_host_memory_and_evaluation_only_reviews(ledger, monkeypatch):
    cfg = load_settings()
    path = learning.location(cfg)
    learning.initialize(path)
    memory.initialize(path)
    with connect(path) as db:
        for i in range(45):
            at = T+i*60000
            db.execute("""INSERT INTO learning_minutes(minute,session,review,analyzed,observed_ms,packets)
                VALUES(?,1,?,1,60000,4)""", (at, "normal" if i < 41 else "pending"))
            db.execute("INSERT INTO memory_minutes VALUES(?,'ok')", (at,))
            db.execute("INSERT INTO memory_activity VALUES(?,'network','all',1,?,1,1,1)",
                       (at, 10000 if i == 42 else 4))
    member = anomaly._fit([(1, i+1, 1, 1, 1) for i in range(40)], [(1, 4, 1, 1, 1)]*16,
                          [(1, 4, 1, 1, 1)]*16)
    model = dict(minutes=[T+39*60000], models={"network": {"all": member}})
    monkeypatch.setattr(anomaly, "_active", lambda db: "model")
    monkeypatch.setattr(anomaly, "_load", lambda db, v: model)
    result = research_host.endpoint_models(cfg, {T+42*60000})
    assert result["minutes"] == result["memory_ready"] == 2
    assert result["memory_flags"] == 1
    assert result["scopes"]["process"]["scored"] == 0
    with pytest.raises(ValueError, match="pre-cutoff"):
        research_host.endpoint_models(cfg, {T})
    with connect(path, read_only=True) as db:
        assert db.execute("SELECT COUNT(*) FROM learning_minutes WHERE review='pending'").fetchone()[0] == 4


def test_missing_collector_and_corrupt_labels_are_not_success(monkeypatch):
    import psutil
    monkeypatch.setattr(psutil, "Process", lambda pid: (_ for _ in ()).throw(psutil.NoSuchProcess(pid)))
    assert research_host._resources(12, 1.) == {"status": "unavailable"}
    with pytest.raises(ValueError):
        research_forecast._calls([(1, T)], [(1, [0], 0)], [.5], {1: []})


def _sources(cfg, tmp_path):
    registry = datasets.location(cfg)
    labels = tmp_path/"records.json"
    groups = [T+i*100*60000 for i in range(3)]
    labels.write_text(json.dumps({"recordings": [dict(host_id="private-host", start_ms=s,
        end_ms=s+30*60000, observed_risks=["port_scan"],
        events=[dict(at_ms=s+15*60000, risk="port_scan")]) for s in groups]}))
    samples = [ds.Sample(s+i*60000, s, i+1, i+2, i+3, {"port_scan": int(4 <= i < 14)})
               for s in groups for i in range(20)]
    lab = datasets.register(registry, "lab", ds.Batch("lab", "a"*64, samples, labels_hash=ds.digest(labels)))
    rows = []
    for name, start, count in zip(ds.FILES, [TUESDAY, 1499418000000, 1499433060000], [40, 20, 5]):
        for i in range(count):
            rows.append(cic_row(ts_epoch_ms=start+60000*i, source_file=name, bytes=200+i, source_line=i+2))
    for i in range(tuning.current["port_scan"]["min_ports"]):
        rows.append(cic_row(ts_epoch_ms=start+60000, source_file=name, dst_port=9000+i,
                            label_original="PortScan", label_group="port_scan"))
    raw = csv_file(tmp_path/"cic.csv", rows)
    public = datasets.register(registry, "cic", ds.read("cicids2017", raw))
    return Namespace(reviewed_normal=[], cic=raw, recordings=labels, lab_version=lab["version"],
                     cic_version=public["version"])


def test_research_pipeline_privacy_and_bundle_integrity(ledger, monkeypatch, tmp_path):
    cfg = load_settings()
    monkeypatch.setenv("NETSENTRY_V2_MODELS_DIR", str(tmp_path/"empty"))
    learning.initialize(learning.location(cfg))
    options = _sources(cfg, tmp_path)
    queue = research_bench.queue
    monkeypatch.setattr(research_bench, "queue", lambda *args, **kwargs: queue((100,), 1, 1))
    report = research.build(options)
    assert report["fixture"]["matched"] and report["fixture"]["packets_at_match"] > 0
    assert report["detection"]["models"]["Rules only"]["tp"] == 1
    assert report["forecast"]["models"]["Confirmed"]["n"] == 20
    assert not report["forecast"]["holdout_scored"]
    assert report["endpoint"]["status"] == "no_active_model"
    assert report["performance"]["capture"] == {}
    directory = research.publish(report, tmp_path)
    assert research.main(["verify", str(directory)]) == 0
    for p in directory.iterdir():
        body = p.read_text(encoding="utf-8")
        assert all(k not in body for k in ("192.0.2.", "private-host", "<script", str(tmp_path)))
    (directory/"report.html").write_text("changed")
    assert research.main(["verify", str(directory)]) == 1
    options.recordings.write_text("{}")
    with pytest.raises(ValueError, match="annotations"):
        research_forecast.evaluate(cfg, options.lab_version, options.recordings)
    options.cic.write_bytes(options.cic.read_bytes().replace(b"200,", b"201,", 1))
    with pytest.raises(ValueError, match="differs"):
        research_detection.evaluate(cfg, options.cic_version, options.cic)
