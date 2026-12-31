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
    for name in ("socket", "create_connection", "getaddrinfo", "gethostbyname"):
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
        volumes = [r.byte_count for r in rows if r.peer == 23]
        assert len(set(volumes)) == (1 if split == "train" else 7)
    elif scenario == "scan":
        assert len(events) == 1 if split == "train" else 2 <= len(events) <= 4
    elif scenario in ("backup", "download"):
        transfers = sum(r.peer == 22 for r in rows)
        assert transfers == 1 if split == "train" else 2 <= transfers <= 5
    elif scenario == "beaconing":
        times = [r.first_seen_ms for r in rows if r.peer == 24]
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
