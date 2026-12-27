"""End-to-end checks for local, sanitized dataset versions and disjoint exports."""

import csv
import json
from pathlib import Path

import pytest
import yaml

from netsentry import datasets, learning
from netsentry.database import connect, initialize_database
from netsentry.dataset_sources import COLUMNS, DAY, FILES, MINUTE, read
from netsentry.forecast import ForecastError, HORIZON_MS
from netsentry.settings import DEFAULT_CONFIG
from netsentry.storage import Observation, store_observations
from scripts.datasets import main

T = 1700000040000
TUESDAY = 1499158440000


def endpoint(path, minutes):
    """Write genuine SQLite minute buckets for an isolated test host."""
    initialize_database(path)
    with connect(path) as db:
        store_observations(db, "private-host", "wifi", [
            Observation(t+123, "192.0.2.1", 40000, "192.0.2.2", 80, "TCP", 60, "inbound", 2)
            for t in minutes])
    return path


def labels(path, starts, covered="port_scan"):
    """Annotate a ten-minute horizon with one event on the first anchor's right boundary."""
    records = [{"host_id":"private-host", "start_ms":s, "end_ms":s+HORIZON_MS+3*MINUTE,
                "observed_risks":[covered], "events":[{"at_ms":s+MINUTE+HORIZON_MS,"risk":covered}]}
               for s in starts]
    path.write_text(json.dumps({"recordings": records}), encoding="utf-8")
    return path


def cic_row(**changes):
    """Build one row in the normalized Part 6 interchange format."""
    fields = [TUESDAY, "192.0.2.1", 40000, "192.0.2.2", 80, 6, "inbound", 3, 160, 1, 1000,
              "BENIGN", "benign", next(iter(FILES)), 2, 0]
    return dict(zip(COLUMNS,fields)) | changes


def csv_file(path, rows):
    """Write an exact header, including any illicit extra test column."""
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return path


def test_cic_mapping_duplicates_and_exclusions(tmp_path):
    """Map public labels to activity and drop invalid durations without retaining identifiers."""
    raw = csv_file(tmp_path/"flows.csv", [cic_row(), cic_row(source_line=3),
        cic_row(source_line=4, flow_duration_us=-10, bad_duration=1),
        cic_row(source_line=5,src_port=40005,label_original="Bot",label_group="c2_beaconing")])
    batch = read("cicids2017", raw)
    report, data = datasets.prepare(batch)
    assert batch.counts["duplicates"] == batch.counts["bad_duration"] == 1
    assert report["quality"]["flows"] == 2
    assert report["clock"] == "dataset_clock" and not report["split_ready"]
    assert json.loads(data[0][-1]) == {"benign":0,"bot_activity":1,"brute_force":0,"port_scan":0}
    assert "192.0.2" not in json.dumps([report, data])


@pytest.mark.parametrize("changes", [
    {"password":"omitted"}, {"label_group":"port_scan"}, {"packets":""}, {"bytes":"NaN"},
    {"src_ip":"invalid"}, {"src_port":65536}, {"ts_epoch_ms":TUESDAY//1000},
    {"flow_duration_us":-1}, {"source_file":"unknown"}, {"label_original":""},
])
def test_fail_closed_csv(tmp_path, changes):
    """Block unknown fields, missing required values, unit errors and unverified classes."""
    with pytest.raises(ValueError):
        read("cicids2017", csv_file(tmp_path/"bad.csv", [cic_row(**changes)]))


def test_cic_conflict_and_overlap(tmp_path):
    """A conflicting duplicate fails. A shared completion minute cannot enter either split."""
    raw = tmp_path/"data.csv"
    with pytest.raises(ValueError, match="Conflicting"):
        read("cicids2017", csv_file(raw,[cic_row(),cic_row(label_original="PortScan",label_group="port_scan")]))
    _, am, pm = FILES
    boundary = 1499432400000
    rows = [cic_row(), cic_row(ts_epoch_ms=boundary-MINUTE, flow_duration_us=60000000,source_file=am),
            cic_row(ts_epoch_ms=boundary,source_file=pm)]
    batch = read("cicids2017",csv_file(raw,rows))
    assert batch.counts["shared_minute_flows"] == 2 and len(batch.rows) == 1


def test_lab_horizon_and_disjoint_splits(tmp_path):
    """Only covered current-host observations can be targets, including the right endpoint."""
    starts = [T+i*DAY for i in range(4)]
    path = endpoint(tmp_path/"db", [s+i*MINUTE for s in starts for i in (0,1,2,3)])
    batch = read("lab", path, labels=labels(tmp_path/"labels.json",starts))
    assert batch.counts["outside_coverage"] == 4
    assert [r.targets for r in batch.rows[:3]] == [{"port_scan":1}]*3
    report, data = datasets.prepare(batch)
    assert report["split_ready"] and not report["two_class_targets"]
    assert [report["partitions"][p]["minutes"] for p in datasets.SPLITS] == [6,3,3]
    assert len(set((r[1],r[2]) for r in data)) == 4
    assert report["horizon_ms"] == HORIZON_MS and report["task"] == "forecast"
    with pytest.raises(ForecastError):
        read("lab",path,labels=labels(tmp_path/"bad.json",starts,"invented"))
    with pytest.raises(ForecastError):
        read("lab",path,labels=labels(tmp_path/"bad.json",[T,T+MINUTE]))
    with pytest.raises(ValueError):
        read("lab",path,labels=labels(tmp_path/"empty.json",[T+8*DAY]))


def test_risk_review_excludes_holdout_and_checks_version(tmp_path):
    from netsentry.risk_review import review
    from netsentry.risk import DEFAULT_WEIGHTS
    starts = [T+i*DAY for i in range(4)]
    path = endpoint(tmp_path/"db",[s for s in starts])
    annotations = labels(tmp_path/"labels", starts)
    batch = read("lab",path,labels=annotations)
    registry = tmp_path/"registry.db"
    version = datasets.register(registry,"replay",batch)["version"]
    report = review(registry,version,path,annotations,DEFAULT_WEIGHTS)
    assert report["training"]["thresholds"][40]["fn"] == 2
    assert report["validation"]["thresholds"][40]["fn"] == 1
    annotations.write_text(annotations.read_text()+" ")
    with pytest.raises(ValueError,match="match"):
        review(registry,version,path,annotations,DEFAULT_WEIGHTS)


def test_lab_unknown_and_no_derived_negatives(tmp_path):
    """No implicit ground truth, even when a different risk has coverage."""
    db = endpoint(tmp_path/"db",[T, T+2*MINUTE, T+DAY])
    lab = labels(tmp_path/"labels",[T,T+DAY])
    doc = json.loads(lab.read_text())
    doc["recordings"][0]["events"][0]["at_ms"] = T+MINUTE
    doc["recordings"][1].update(observed_risks=["brute_force"],events=[])
    lab.write_text(json.dumps(doc))
    report, _ = datasets.prepare(read("lab", db, labels=lab))
    stats = report["quality"]["labels"]["port_scan"]
    assert (stats["positive"],stats["negative"],stats["unknown"]) == (0,2,1)
    assert not report["split_ready"]
    assert all(not r.targets for r in read("historical", db).rows)
    doc["recordings"][0]["notes"] = "ignored"
    lab.write_text(json.dumps(doc))
    with pytest.raises(ValueError, match="Unexpected"):
        read("lab",db,labels=lab)


def test_chronology_version_export_and_integrity(tmp_path):
    """Purge adjacent minutes, enforce immutable versions and verify digest before output."""
    midnight = T//DAY*DAY
    stamps = [midnight-MINUTE, midnight, midnight+10*MINUTE, midnight+DAY]
    db = endpoint(tmp_path/"input.db",stamps)
    registry = tmp_path/"registry.db"
    batch = read("historical",db)
    first = datasets.register(registry,"archive",batch)
    assert first == datasets.register(registry,"archive",batch)
    assert len(datasets.catalog(registry)) == 1
    assert first["partitions"]["purged"]["minutes"] == 1
    assert first["partitions"]["validation"]["first_ms"]-first["partitions"]["train"]["end_ms"] == HORIZON_MS
    with pytest.raises(ValueError):
        datasets.register(registry,"alias",batch)
    newer = endpoint(tmp_path/"other.db",stamps+[midnight+2*DAY])
    second = datasets.register(registry,"archive",read("historical",newer))
    assert second["version"] != first["version"]
    assert datasets.catalog(registry)[0]["overlapping_versions"] == [first["version"]]
    target = tmp_path/"features.jsonl"
    assert datasets.export(registry, first["version"], "validation", target) == 1
    row = json.loads(target.read_text())
    assert row["features"] == {"flows":1,"packets":1,"bytes":60} and row["targets"] == {}
    assert all(x not in target.read_text() for x in ("192.0.2","private-host","wifi"))
    with pytest.raises(FileExistsError):
        datasets.export(registry, first["version"], "validation", target)
    with connect(registry) as conn:
        conn.execute("UPDATE dataset_samples SET packets=2")
    with pytest.raises(ValueError,match="integrity"):
        datasets.export(registry,first["version"],"train",tmp_path/"tampered.jsonl")


def test_learning_receipt_and_revocation(tmp_path):
    """Use the actual ledger, review and export APIs without accessing live observations."""
    ledger = tmp_path/"learning.db"
    learning.initialize(ledger)
    with connect(ledger) as db:
        session = learning.begin(db,T-5000,"wifi",10,1,"settings")
        for at in range(T,T+MINUTE+1,5000):
            learning.record(db,session,at,11000,None)
        db.execute("UPDATE learning_minutes SET flows=1,packets=3,bytes=120,analyzed=1")
    with pytest.raises(ValueError):
        read("historical",ledger)
    learning.review(ledger,T,T+MINUTE,"normal")
    snapshot = learning.export(ledger)
    batch = read("learning",snapshot,ledger=ledger)
    assert batch.rows[0].targets == {"normal":1}
    registry = tmp_path/"registry.db"
    version = datasets.register(registry,"normal",batch)["version"]
    assert datasets.export(registry,version,"unsplit",tmp_path/"first.jsonl",ledger=ledger) == 1
    learning.review(ledger,T,T+MINUTE,"pending")
    with pytest.raises(ValueError):
        read("learning",snapshot,ledger=ledger)
    with pytest.raises(ValueError):
        datasets.export(registry,version,"unsplit",tmp_path/"stale.jsonl",ledger=ledger)
    snapshot.write_text("{}")
    with pytest.raises(ValueError,match="ledger"):
        read("learning",snapshot,ledger=ledger)


def test_cli_check_import_list_export(tmp_path, capsys):
    """Check read-only inspection, isolation and the full CLI lifecycle."""
    cfg = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8-sig"))
    cfg["database"]["path"] = str(tmp_path/"primary.db")
    config = tmp_path/"settings.yaml"
    config.write_text(yaml.safe_dump(cfg))
    db = endpoint(tmp_path/"input.db",[T])
    args = ["--config",str(config)]
    assert main(args+["check","historical",str(db)]) == 0
    version = json.loads(capsys.readouterr().out)["version"]
    assert not (tmp_path/"datasets").exists()
    assert main(args+["import","historical",str(db),"--name","snapshot"]) == 0
    assert json.loads(capsys.readouterr().out)["version"] == version
    assert main(args+["list"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["name"] == "snapshot"
    assert main(args+["export",version,"train",str(tmp_path/"bad.jsonl")]) == 1
    assert main(args+["export",version,"unsplit",str(tmp_path/"good.jsonl")]) == 0
    assert main(args+["check","lab",str(db)]) == 1
    assert not (tmp_path/"primary.db").exists()
