"""Synthetic-only tests for the CIC-IDS2017 rules-evaluation pipeline."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry.database import connect, initialize_database
from scripts.eval_rules_on_cicids import (
    EvaluationError,
    NormalizedFlow,
    REPO_ROOT,
    RunStats,
    _create_evaluation_tables,
    _evaluate,
    _insert_flow,
    _load_evaluation_data,
    _tcp_flags,
    _validate_work_database,
    _write_reports,
    run_rules_pipeline,
)


@pytest.fixture
def path(tmp_path: Path) -> Path:
    database_path = tmp_path / "synthetic-eval.db"
    initialize_database(database_path)
    with connect(database_path) as db:
        _create_evaluation_tables(db)
    return database_path


def add_flow(
    db,
    timestamp_ms: int,
    *,
    src_ip: str = "198.51.100.10",
    src_port: int = 40_000,
    dst_ip: str = "192.168.10.50",
    dst_port: int = 22,
    label_group: str = "brute_force",
    syn_count: int = 1,
    ack_count: int = 0,
    protocol: str = "TCP",
    packets: int = 1,
    byte_count: int = 60,
    flag_mode: str = "strict",
) -> None:
    flow = NormalizedFlow(
        timestamp_ms=timestamp_ms,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        packets=packets,
        byte_count=byte_count,
        syn_count=syn_count,
        duration_us=0,
        label_group=label_group,
    )
    _insert_flow(db, flow, ack_count, flag_mode=flag_mode)


def detectors(path: Path) -> set[str]:
    with connect(path, read_only=True) as db:
        return {
            row[0]
            for row in db.execute(
                "SELECT DISTINCT json_extract(evidence_json, '$[0].detector') FROM alerts"
            )
        }


def test_fifteen_port_syn_burst_triggers_port_scan(path: Path) -> None:
    start = 1_500_000_000_000
    with connect(path) as db:
        for index in range(15):
            add_flow(
                db,
                start + index * 1_000,
                src_ip="198.51.100.20",
                src_port=40_000 + index,
                dst_port=1_000 + index,
                label_group="port_scan",
            )

    run_rules_pipeline(path)

    assert "port_scan" in detectors(path)
    _, _, _, alerts = _load_evaluation_data(path)
    assert alerts and all(alert["minute"] == start // 60_000 for alert in alerts)


def test_twenty_connections_to_ssh_trigger_brute_force(path: Path) -> None:
    start = 1_500_000_000_000
    with connect(path) as db:
        for index in range(20):
            add_flow(
                db,
                start + index * 1_000,
                src_ip="198.51.100.21",
                src_port=41_000 + index,
                dst_port=22,
                label_group="brute_force",
            )

    run_rules_pipeline(path)

    assert "brute_force" in detectors(path)


def test_normal_traffic_triggers_neither_rule(path: Path) -> None:
    start = 1_500_000_000_000
    with connect(path) as db:
        for index in range(10):
            add_flow(
                db,
                start + index * 1_000,
                src_ip="192.168.10.50",
                src_port=42_000 + index,
                dst_ip="203.0.113.8",
                dst_port=443,
                label_group="benign",
                syn_count=1,
                ack_count=1,
            )

    run_rules_pipeline(path)

    assert detectors(path) == set()


def test_flow_mapping_preserves_flags_counts_and_duration(path: Path) -> None:
    start = 1_500_000_000_000
    with connect(path) as db:
        _insert_flow(db, NormalizedFlow(
            timestamp_ms=start,
            src_ip="198.51.100.10",
            src_port=45_000,
            dst_ip="192.168.10.50",
            dst_port=80,
            protocol="TCP",
            packets=1,
            byte_count=60,
            syn_count=3,
            duration_us=2_500,
            label_group="port_scan",
        ), ack_count=1)
        row = db.execute("""
            SELECT first_seen_ms, last_seen_ms, tcp_flags, syn_count, direction
            FROM network_events
        """).fetchone()

    assert tuple(row) == (start, start + 2, 18, 3, "inbound")


def test_strict_mode_does_not_infer_syn_for_small_flows(path: Path) -> None:
    start = 1_500_000_000_000
    with connect(path) as db:
        for index in range(15):
            add_flow(
                db,
                start + index * 1_000,
                src_port=45_000 + index,
                dst_port=1_000 + index,
                label_group="port_scan",
                syn_count=0,
                flag_mode="strict",
            )
        flags = [row[0] for row in db.execute("SELECT tcp_flags FROM network_events")]

    assert len(flags) == 15
    assert all(value & 2 == 0 for value in flags)


def test_inferred_mode_uses_only_tcp_flow_metadata_not_labels(path: Path) -> None:
    start = 1_500_000_000_000
    with connect(path) as db:
        for index in range(15):
            add_flow(
                db,
                start + index * 1_000,
                src_port=46_000 + index,
                dst_port=2_000 + index,
                label_group="port_scan" if index % 2 == 0 else "benign",
                syn_count=0,
                flag_mode="inferred",
            )
        add_flow(
            db, start + 20_000, src_port=47_000, dst_port=3_000, syn_count=0,
            byte_count=513, label_group="port_scan", flag_mode="inferred",
        )
        add_flow(
            db, start + 21_000, src_port=47_001, dst_port=3_001, syn_count=0,
            protocol="UDP", label_group="port_scan", flag_mode="inferred",
        )
        add_flow(
            db, start + 22_000, src_port=47_002, dst_port=3_002, syn_count=0,
            ack_count=1, flag_mode="inferred",
        )
        rows = list(db.execute("SELECT dst_port, protocol, tcp_flags FROM network_events"))

    small_tcp = [row for row in rows if 2_000 <= row["dst_port"] < 2_015]
    assert len(small_tcp) == 15 and all(row["tcp_flags"] & 2 for row in small_tcp)
    assert next(row for row in rows if row["dst_port"] == 3_000)["tcp_flags"] & 2 == 0
    assert next(row for row in rows if row["dst_port"] == 3_001)["tcp_flags"] & 2 == 0
    assert next(row for row in rows if row["dst_port"] == 3_001)["protocol"] == "UDP"
    assert next(row for row in rows if row["dst_port"] == 3_002)["tcp_flags"] == 18
    assert _tcp_flags("TCP", 0, 1, 60, 0, "inferred") == 2
    assert _tcp_flags("UDP", 0, 1, 60, 0, "inferred") == 0
    assert _tcp_flags("TCP", 0, 1, 513, 0, "inferred") == 0


def test_work_database_refuses_repository_and_production_paths(tmp_path: Path) -> None:
    production = tmp_path / "configured-production.db"
    with pytest.raises(EvaluationError, match="outside the repository"):
        _validate_work_database(REPO_ROOT / "not-created.db", production)
    with pytest.raises(EvaluationError, match="configured production"):
        _validate_work_database(production, production)
    stale = tmp_path / "stale.db"
    Path(str(stale) + "-wal").touch()
    with pytest.raises(EvaluationError, match="must be new"):
        _validate_work_database(stale, production)


@pytest.mark.parametrize("mode,existing_suffix", [("strict", "md"), ("inferred", "csv")])
def test_cli_processes_metadata_once_and_protects_existing_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, existing_suffix: str,
) -> None:
    """Exercise CSV ingestion through reporting with isolated input and output files."""
    from scripts import eval_rules_on_cicids as evaluation

    source = tmp_path / "source.csv"
    source.write_text("ACK Flag Count\n1\n", encoding="utf-8")
    flows = tmp_path / "flows.csv"
    flows.write_text(
        "ts_epoch_ms,src_ip,src_port,dst_ip,dst_port,protocol,packets,bytes,syn_count,"
        "flow_duration_us,label_group,source_file,source_line,bad_duration\n"
        "1700000000000,192.168.10.50,41234,192.0.2.1,443,6,8,940,1,2000,benign,source.csv,2,0\n",
        encoding="utf-8",
    )
    original = (source.read_bytes(), flows.read_bytes())
    reports = tmp_path / "reports"
    monkeypatch.setattr(evaluation, "INPUT_CSV", flows)
    monkeypatch.setattr(evaluation, "REPORT_DIR", reports)
    db_path = tmp_path / "evaluation.db"
    assert evaluation.main(["--flag-mode", mode, "--work-db", str(db_path)]) == 0
    with connect(db_path, read_only=True) as db:
        assert db.execute("SELECT COUNT(*) FROM network_events").fetchone()[0] == 1
    assert (source.read_bytes(), flows.read_bytes()) == original

    existing = reports / f"report_{mode}.{existing_suffix}"
    expected = existing.read_bytes()
    assert expected
    other = reports / f"report_{mode}.{'csv' if existing_suffix == 'md' else 'md'}"
    other.rename(tmp_path / other.name)
    next_db = tmp_path / "next.db"
    assert evaluation.main(["--flag-mode", mode, "--work-db", str(next_db), "--max-rows", "1"]) == 1
    assert existing.read_bytes() == expected
    assert not next_db.exists() and not other.exists()


def test_burst_evaluation_uses_event_minutes_and_reports_other_detectors() -> None:
    labels = {
        "port_scan": {10, 15, 21},
        "brute_force": {30},
        "benign": {8, 40},
    }
    observed = {8, 10, 15, 21, 30, 40}
    attacks = {10, 15, 21, 30}
    alerts = [
        {"detector": "port_scan", "minute": 9},
        {"detector": "port_scan", "minute": 40},
        {"detector": "udp_scan", "minute": 15},
        {"detector": "brute_force", "minute": 30},
    ]

    bursts, summaries, benign_minutes = _evaluate(labels, observed, attacks, alerts)
    scan = next(result for result in summaries if result["detector"] == "port_scan")

    assert benign_minutes == 2
    assert scan["bursts"] == 2 and scan["detected_bursts"] == 1
    assert scan["multi_minute_bursts"] == 1
    assert scan["detection_rate_excluding_single_minute_pct"] == 100
    assert scan["total_alerts"] == 2
    assert scan["alerts_inside_attack_bursts"] == 0
    assert scan["alerts_outside_attack_bursts"] == 2
    assert scan["false_alarms"] == 1
    first_scan_burst = next(row for row in bursts if row["label_group"] == "port_scan")
    assert first_scan_burst["minutes_to_first_alert"] == -1
    assert first_scan_burst["other_detectors"] == "udp_scan"
    single_minute = next(row for row in bursts if row["label_group"] == "brute_force")
    assert single_minute["burst_type"] == "single-minute burst"


def test_mode_reports_are_separate_and_disclose_inference(path: Path, tmp_path: Path) -> None:
    labels = {"port_scan": {10}, "benign": {11}}
    bursts, summaries, benign_minutes = _evaluate(
        labels, {10, 11}, {10}, [{"detector": "port_scan", "minute": 10}]
    )
    run_stats = RunStats(2, 2, 0, 0)

    inferred, _ = _write_reports(
        tmp_path, path, run_stats, bursts, summaries, benign_minutes, labels, "inferred"
    )
    strict, _ = _write_reports(
        tmp_path, path, run_stats, bursts, summaries, benign_minutes, labels, "strict"
    )

    inferred_text = inferred.read_text(encoding="utf-8")
    strict_text = strict.read_text(encoding="utf-8")
    assert inferred.name == "report_inferred.md"
    assert strict.name == "report_strict.md"
    assert "flag mode: inferred" in inferred_text
    assert (
        "SYN was inferred from flow size because CIC-IDS2017 PortScan flows carry no SYN flags"
        in inferred_text
    )
    assert "single-minute burst" in inferred_text
    assert "flag mode: strict" in strict_text
    assert "SYN was inferred from flow size" not in strict_text
