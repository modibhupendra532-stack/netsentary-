"""Offline preparation checks with disposable stores and fabricated replay fixtures."""

import csv
import json
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
from types import SimpleNamespace

import pytest

from netsentry import demo_rows as demo
from scripts import prepare_demo as cli


@pytest.fixture
def root(tmp_path, monkeypatch):
    """Keep every invocation inside the test checkout and deny socket use."""
    def forbidden(*args, **kwargs):
        pytest.fail("Offline preparation attempted network access")

    monkeypatch.setattr(cli, "ROOT", tmp_path)
    # SSL imports subclass socket.socket even during purely local sklearn imports.
    monkeypatch.setattr(socket.socket, "__init__", forbidden)
    for name in ("create_connection", "getaddrinfo", "gethostbyname"):
        monkeypatch.setattr(socket, name, forbidden)
    return tmp_path


def test_complete_cli_isolation(tmp_path):
    """Audit imports and every scenario in a fresh interpreter, including DNS and SQLite."""
    for source in ("scripts/prepare_demo.py", "src/netsentry/demo_rows.py", "src/netsentry/__init__.py"):
        dest = tmp_path / source
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(cli.ROOT / source, dest)
    live = tmp_path / "data"
    live.mkdir()
    sentinels = ("netsentry.db", "learning.db", "memory.db", "registry.db", "netsentry.db-wal")
    for name in sentinels:
        (live / name).write_bytes(b"unchanged")
    audit = """
import os, pathlib, runpy, sys
root = pathlib.Path.cwd()
def guard(event, args):
    if event.startswith(('socket.', 'sqlite3.', 'subprocess.', 'os.system', 'winreg.Set')):
        raise AssertionError(event)
    if event == 'open' and isinstance(args[0], (str, bytes)):
        path = pathlib.Path(os.fsdecode(args[0])).absolute()
        if path.is_relative_to(root / 'data'):
            raise AssertionError('Live read')
        if args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT) and not path.is_relative_to(root / '.demo'):
            raise AssertionError('Unexpected write')
sys.addaudithook(guard)
runpy.run_path('scripts/prepare_demo.py', run_name='__main__')
"""
    result = subprocess.run([sys.executable, "-I", "-B", "-c", audit], cwd=tmp_path,
                            capture_output=True, encoding="utf-8", timeout=120)
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert len(lines) == 20 and all(line.startswith("SIMULATION · Synthetic · ") for line in lines)
    assert {p.name: p.read_bytes() for p in live.iterdir()} == dict.fromkeys(sentinels, b"unchanged")
    outputs = list((tmp_path / ".demo").rglob("*.*"))
    assert len(outputs) == 600 and {p.name for p in outputs} == {"flows.csv", "truth.json"}
    spans = []
    for path in (tmp_path / ".demo").rglob("truth.json"):
        truth = json.loads(path.read_text(encoding="utf-8"))
        assert truth["seed"] in demo.SEEDS[truth["split"]]
        assert path.parent.name == f'{truth["scenario"]}-{truth["seed"]}'
        assert truth["source"] == "SIMULATION · Synthetic"
        spans.append((truth["start_ms"], truth["end_ms"]))
        with path.with_name("flows.csv").open(encoding="utf-8", newline="") as stream:
            reader = csv.reader(stream)
            assert next(reader) == ["source", *demo.Flow._fields]
            previous = truth["start_ms"]
            for label, start, end, *_ in reader:
                first, last = int(start), int(end)
                assert label == truth["source"] and previous <= last
                assert truth["start_ms"] <= first <= last < truth["end_ms"]
                assert first // demo.MINUTE == last // demo.MINUTE
                previous = last
    spans.sort()
    assert all(a[1] < b[0] for a, b in zip(spans, spans[1:]))


@pytest.mark.parametrize("scenario", demo.SCENARIOS)
@pytest.mark.parametrize("split,seed", [("train", 100), ("evaluation", 900)])
def test_scenario_truth(root, scenario, split, seed):
    """Verify the rows, clock, label intervals and held-out activity families."""
    rows, truth = demo.session(scenario, split, seed)
    assert (rows, truth) == demo.session(scenario, split, seed)
    assert rows != demo.session(scenario, split, seed + 1)[0]
    assert rows == sorted(rows, key=lambda row: row.last_seen_ms)
    start, end = truth["start_ms"], truth["end_ms"]
    for row in rows:
        assert start <= row.first_seen_ms <= row.last_seen_ms < end
        assert row.first_seen_ms // demo.MINUTE == row.last_seen_ms // demo.MINUTE
        assert row.syn_count + row.ack_count == row.packet_count > 0 and row.byte_count > 0
    expected = {"scan": {"port_scan"}, "authentication": {"brute_force"},
                "gradual_upload": {"data_exfiltration"}, "beaconing": {"c2_beaconing"},
                "multi_stage": {"port_scan", "brute_force"}}
    events = truth["events"]
    assert {e["risk"] for e in events} == expected.get(scenario, set())
    for event in events:
        assert start <= event["start_ms"] < event["end_ms"] <= end
        assert any(row.first_seen_ms == event["start_ms"] for row in rows)
        assert any(row.last_seen_ms + 1 == event["end_ms"] for row in rows)
    if scenario == "multi_stage":
        assert max(e["end_ms"] for e in events if e["risk"] == "port_scan") < min(
            e["start_ms"] for e in events if e["risk"] == "brute_force")
    if scenario == "gradual_upload":
        assert end - start == 7 * 1440 * demo.MINUTE
        volumes = [r.byte_count for r in rows if r.application == 3]
        assert len(set(volumes)) == (1 if split == "train" else 7)
    elif scenario == "scan":
        assert len(events) == 1 if split == "train" else 2 <= len(events) <= 4
    elif scenario in ("backup", "download"):
        transfers = sum(r.application == 3 for r in rows)
        assert transfers == 1 if split == "train" else 2 <= transfers <= 5
    elif scenario == "beaconing":
        times = [r.first_seen_ms for r in rows if r.application == 4]
        assert (len({b-a for a, b in zip(times, times[1:])}) == 1) == (split == "train")


def test_seed_and_path_separation(root):
    assert demo.SEEDS == {"train": range(100, 120), "evaluation": range(900, 910)}
    for split, seed in (("train", 900), ("evaluation", 100), ("other", 100), ("train", 100.0)):
        with pytest.raises(ValueError):
            cli.prepare("scan", split, seed)
    with pytest.raises(ValueError):
        cli.prepare("../data", "train", 100)
    assert cli.main(["--seed", "100"]) == 1
    assert cli.main(["--split", "train", "--seed", "900"]) == 1
    assert not (root / ".demo").exists()


def test_export_separation_and_reruns(root):
    args = ["--scenario", "scan", "--split", "train", "--seed", "100"]
    assert cli.main(args) == cli.main(args) == 0
    folder = root / ".demo/synthetic/train/scan-100"
    with (folder / "flows.csv").open(encoding="utf-8") as stream:
        rows = csv.DictReader(stream)
        assert rows.fieldnames == ["source", *demo.Flow._fields]
        assert {row["source"] for row in rows} == {"SIMULATION · Synthetic"}
    truth = folder / "truth.json"
    truth.write_text("changed", encoding="utf-8")
    assert cli.main(args) == 1 and truth.read_text() == "changed"
    assert not list(folder.parent.glob(".preparing-*"))


def test_linked_folders_and_files(root, monkeypatch):
    """Exercise the Windows reparse flag even on systems without symlink privileges."""
    folder = root / ".demo/cicids2017"
    folder.mkdir(parents=True)
    other = root / "sentinel"
    other.write_bytes(b"unchanged")
    link = folder / "flows.csv"
    original = Path.lstat
    try:
        link.hardlink_to(other)
    except PermissionError:
        # Some Windows sandboxes deny link creation. Exercise the same metadata guard.
        linked = SimpleNamespace(st_mode=other.stat().st_mode, st_nlink=2)
        monkeypatch.setattr(Path, "lstat", lambda p: linked if p == link else original(p))
    with pytest.raises(ValueError, match="Unsafe"):
        cli.validate_replay("cicids2017")
    reparse = SimpleNamespace(st_file_attributes=0x400)
    monkeypatch.setattr(Path, "lstat", lambda p: reparse if p == root / ".demo" else original(p))
    with pytest.raises(ValueError, match="Unsafe"):
        cli.prepare("browsing", "train", 100)
    assert other.read_bytes() == b"unchanged"


@pytest.mark.parametrize("source,label", [("lab", "REPLAY · Kali lab recordings"),
                                           ("cicids2017", "REPLAY · CIC-IDS2017")])
def test_staged_metadata_only(root, source, label, capsys, caplog):
    """Only fabricated, local fixture metadata enters the read-only replay checks."""
    args = ["--source", source]
    assert cli.main(args) == 1 and label in caplog.text
    assert not (root / ".demo").exists()
    folder = root / ".demo" / source
    folder.mkdir(parents=True)
    stamp = 1499158440000
    if source == "lab":
        db = sqlite3.connect(folder / "metadata.sqlite")
        try:
            db.execute("""CREATE TABLE network_events(id,host_id,first_seen_ms,last_seen_ms,
                interface,src_ip,dst_ip,src_port,dst_port,protocol,packet_count,byte_count)""")
            db.execute("INSERT INTO network_events VALUES(1,'fixture',?,?,'a','b','c',1,2,'TCP',3,200)",
                       (stamp, stamp))
            db.commit()
        finally:
            db.close()
        rec = dict(host_id="fixture", start_ms=stamp, end_ms=stamp + 15*demo.MINUTE,
                   events=[], observed_risks=["port_scan"])
        (folder / "recordings.json").write_text(json.dumps({"recordings": [rec]}), encoding="utf-8")
    else:
        from netsentry.dataset_sources import COLUMNS, FILES
        with (folder / "flows.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(COLUMNS)
            writer.writerow([stamp, "192.0.2.1", 1, "192.0.2.2", 2, 6, "inbound", 3, 200, 1,
                             500, "BENIGN", "benign", next(iter(FILES)), 2, 0])
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    assert cli.main(args) == 0
    assert capsys.readouterr().out.strip() == f"{label} · validated minutes: 1"
    assert {p.name: p.read_bytes() for p in folder.iterdir()} == before
    assert cli.main(args + ["--split", "train"]) == 1
    if source == "lab":
        (folder / "metadata.sqlite-wal").touch()
    else:
        (folder / "flows.csv").write_text("unexpected column")
    assert cli.main(args) == 1


def test_staging_projects_only_verified_non_test_rows(root, monkeypatch):
    """Fabricate a four-session snapshot with forbidden metadata and a reserved tail."""
    from netsentry import datasets, dataset_sources, demo_run
    original = root / "archive"
    original.mkdir()
    monkeypatch.setattr(cli, "LAB", original)
    copy = original / "telemetry-copy.db"
    labels = original / "recordings.json"
    records = []
    db = sqlite3.connect(copy)
    db.execute("""CREATE TABLE network_events(id INTEGER PRIMARY KEY,host_id,interface,first_seen_ms,
        last_seen_ms,src_ip,dst_ip,src_port,dst_port,protocol,direction,packet_count,byte_count,
        tcp_flags,syn_count,process_name,username,dns_query,executable_path)""")
    sensitive = ("fixture-host", "fixture-interface", "192.0.2.7", "192.0.2.9", "private-name",
                 "private-user", "private-domain", "private-path")
    for i in range(4):
        start = 1_577_836_800_000 + 60 * i * demo.MINUTE
        records.append(dict(host_id=sensitive[0], start_ms=start, end_ms=start+20*demo.MINUTE,
                            observed_risks=["port_scan"], events=[dict(at_ms=start+5, risk="port_scan")]))
        db.execute("""INSERT INTO network_events VALUES(NULL,?,?,?,?,?,?,5000,80,'TCP','inbound',
                    1,64,2,1,?,?,?,?)""", (*sensitive[:2], start, start, *sensitive[2:]))
    db.commit()
    db.close()
    labels.write_text(json.dumps({"recordings": records}))
    version = datasets.prepare(dataset_sources.read("lab", copy, labels=labels))[0]["version"]
    before = copy.read_bytes()
    real_read = dataset_sources.read

    def isolated_read(source, path, **kwargs):
        assert path != copy and kwargs["labels"] != labels
        return real_read(source, path, **kwargs)

    monkeypatch.setattr(dataset_sources, "read", isolated_read)
    with pytest.raises(ValueError, match="Unregistered"):
        cli.stage_replay("lab")
    monkeypatch.setitem(cli.VERSIONS, "lab", version)
    assert cli.stage_replay("lab") == 3
    assert copy.read_bytes() == before
    output = root / ".demo/lab"
    assert {f.name for f in output.iterdir()} == {"recordings.json", "metadata.sqlite"}
    raw = b"".join(f.read_bytes() for f in output.iterdir())
    assert not any(token.encode() in raw for token in sensitive)
    staged = list(demo_run.lab())
    assert [r.scans for r in staged] == [[e["events"][0]["at_ms"]] for e in records[:3]]
    assert len({r.rows[0].peer for r in staged}) == 1
    with pytest.raises(ValueError, match="overwrite"):
        cli.stage_replay("lab")


def test_aliases_cannot_reach_either_model():
    """Both feature arrays are invariant even to complete collapse of peer identities."""
    from dataclasses import replace
    from netsentry import demo_run as run
    used = set()
    for split, seeds in demo.SEEDS.items():
        for seed in seeds:
            record = run.synthetic("multi_stage", seed, split)
            ids = {f.peer for f in record.rows}
            assert not used.intersection(ids) and min(ids) >= 100
            used.update(ids)
            counts, vectors = run.inputs(record)
            assert all(len(row) == 5 for row in counts + vectors)
            for remap in (lambda r: r.peer + 77, lambda r: 1):
                changed = replace(record, rows=[r._replace(peer=remap(r)) for r in record.rows])
                assert (counts, vectors) == run.inputs(changed)
            assert counts[0][0] == vectors[0][0]
            assert counts[0][1] == vectors[0][1]
            assert sum(counts[0][2:4]) == vectors[0][2]
            assert all(x[3] in (0, 1, 2) and x[4] in (0, 1) for x in vectors)


def test_real_pipeline_with_sentinels_and_masked_truth(root, monkeypatch):
    from dataclasses import replace
    from netsentry import demo_run as d, integrity, explain
    live = root / "data"
    live.mkdir()
    stores = ["netsentry.db", "learning.db", "memory.db", "registry.db", "netsentry.db-wal"]
    for name in stores:
        (live / name).write_bytes(b"untouched")
    monkeypatch.setenv(d.model_registry.MODEL_DIRECTORY_ENV, str(live))
    monkeypatch.setattr(integrity, "publish", lambda *a: pytest.fail("Publication"))
    original = sqlite3.connect
    def isolated(path, *args, **kwargs):
        assert ".demo" in str(path) and "data/" not in str(path).replace("\\", "/")
        return original(path, *args, **kwargs)
    monkeypatch.setattr(sqlite3, "connect", isolated)
    rec = d.synthetic("multi_stage", 900)
    result = d.run(rec)
    assert result["events"] and any(e.get("stages", 0) > 1 for e in result["events"])
    assert all("peer" not in e for e in result["events"])
    assert result == d.run(replace(rec, positives={}, scans=[rec.minutes[0]]))
    frame = result["frames"][0]
    detail = explain.contributions(d.fit()[1], tuple(frame["counts"]))
    assert detail["baseline"] + sum(x["contribution"] for x in detail["features"]) == pytest.approx(
        frame["anomaly"], abs=1e-6)
    changed = replace(rec, rows=[r._replace(byte_count=r.byte_count+3000)
                                if r.last_seen_ms >= rec.minutes[-5] else r for r in rec.rows])
    assert result["frames"][:-5] == d.run(changed)["frames"][:-5]
    assert {f.name:f.read_bytes() for f in live.iterdir()} == dict.fromkeys(stores, b"untouched")
    assert not list((root / ".demo").rglob("*.sqlite*"))


def test_measures_respect_gaps_abstention_and_one_to_one_lead():
    from netsentry import demo_run as d
    m = demo.MINUTE
    rec = d.Recording("lab", "fixture", [], list(range(0, 13*m, m)) + [14*m],
                      {"port_scan": {6*m, 7*m}}, [6*m, 7*m])
    assert list(d.targets(rec)) == [0, m, 2*m]
    frames = [dict(t=t, call=True if not t else None, issued=not t) for t in rec.minutes]
    result = dict(label=rec.label, frames=frames, events=[dict(at=6*m,kind="port_scan")])
    report = d.measure(iter([(rec, result)]))
    assert report["port_scan"]["fn"] == 1
    assert report["forecast"]["warned"] == 1 and report["forecast"]["events"] == 2
    assert report["forecast"]["median_seconds"] == 300
    assert report["forecast"]["abstained"] == report["forecast"]["fn"] == 2
    with pytest.raises(ValueError, match="Mixed"):
        d.measure(iter([(rec, result), (d.synthetic("scan", 900), result)]))


def test_shared_forest_reproduces_research_recipe():
    """Check both the research fit and delivery policy against the original parameters."""
    from sklearn.ensemble import RandomForestClassifier
    from training import research_forecast as rf
    from netsentry import truth
    train = [(0, [i, 2*i, 100*i, 2, 0], int(i > 20)) for i in range(50)]
    x = [row[1] for row in train]
    y = [row[2] for row in train]
    previous = RandomForestClassifier(n_estimators=128, min_samples_leaf=4, random_state=42,
                                      n_jobs=1, class_weight="balanced").fit(x, y)
    votes = rf.score_forest(rf.fit_forest(train), x)
    assert votes == previous.predict_proba(x)[:, 1].tolist()
    anchors = [(0, (i+1)*demo.MINUTE) for i in range(len(x))]
    ready, active, issued = truth._persistent_votes(anchors, [p >= .75 for p in votes],
        [0]*len(x), adaptive=True, delivery_votes=3)
    assert rf.calls(anchors, x, votes) == ([a if r else None for r,a in zip(ready,active)], issued)
    assert rf._calls(anchors, train, votes, None)["warnings"] == sum(issued)


def test_event_measure_keeps_minute_score_and_uses_first_matching_alert(root):
    """Tolerated detections do not change the original minute-level false alarms."""
    from netsentry import demo_run as d
    m = demo.MINUTE
    rec = d.Recording("synthetic", "fixture", [], [0, m, 2*m, 3*m],
                      {"data_exfiltration": {0}}, None, {"data_exfiltration": [(1000, 2000)]})
    result = dict(label=rec.label, frames=[], events=[
        dict(kind="brute_force", at=1100), dict(kind="data_exfiltration", at=m+500),
        dict(kind="gradual_upload", at=m), dict(kind="gradual_upload", at=m+2000)])
    report = d.measure(iter([(rec, result)]))
    stats = report["event.data_exfiltration"]
    assert stats["detected"] == stats["events"] == 1
    assert stats["median_delay_seconds"] == 59
    assert stats["false_alerts"] == 1  # exclusive end plus one minute
    assert stats["false_per_hour"] == pytest.approx(3_600_000/(3*m-1000))
    assert report["data_exfiltration"]["fn"] == report["data_exfiltration"]["fp"] == 1
    assert report["data_exfiltration"]["false_per_hour"] == 60
    d.export_evaluation(rec.source, report)
    with (root / ".demo/synthetic/evaluation.csv").open(encoding="utf-8-sig") as stream:
        rows = list(csv.DictReader(stream))
    assert [r["level"] for r in rows] == ["minute", "event"]
    for row in rows:
        for key in row.keys() - {"source", "level", "task"}:
            assert row[key].startswith("SIMULATION · Synthetic · ")


def test_point_tolerance_exposure_gaps_and_missing_delay():
    from netsentry import demo_run as d
    m = demo.MINUTE
    rec = d.Recording("lab", "fixture", [], [0, m, 3*m], {"port_scan": {m}}, [m])
    delays, count, errors, exposure = d.event_measure(rec, "port_scan",
        [m-2001, m-2000, m+20, 2*m+500, 3*m])
    assert (delays, count, errors, exposure) == ([-2000], 1, 2, 2*m-2000)
    summary = d.measure(iter([(rec, dict(label=rec.label, frames=[], events=[]))]))
    assert summary["event.port_scan"]["median_delay_seconds"] is None
    assert "event.forecast" not in summary


def test_public_contiguous_runs_and_overlap_union():
    """One hit can cover overlapping tolerances, but background time is subtracted once."""
    from netsentry import demo_run as d
    m = demo.MINUTE
    rec = d.Recording("cicids2017", "fixture", [], [0, m, 2*m, 3*m], {"port_scan": {0,m,3*m}}, None)
    assert d.event_measure(rec, "port_scan", [500, 2*m]) == ([500], 2, 0, 0)
    report = d.measure(iter([(rec, dict(label=rec.label, frames=[], events=[]))]))
    assert report["event.port_scan"]["false_per_hour"] is None
    rec = d.Recording("synthetic", "fixture", [], [0, m, 2*m], {"port_scan": {0}}, [],
                      {"port_scan": [(100,200), (500,600)]})
    assert d.event_measure(rec, "port_scan", [900]) == ([800,400], 2, 0, 2*m-500)
