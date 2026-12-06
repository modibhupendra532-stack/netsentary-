"""Live alerting on recent flows."""

from netsentry.database import connect, initialize_database
from netsentry.live import live_pass
from netsentry.storage import Observation, store_observations


NOW = 1_790_000_000_000


def scan(path, start, ports=20, source="10.0.0.9"):
    items = [Observation(start + i, source, 40000, "10.0.0.5", 1000 + i, "TCP", 60, "inbound", 2)
             for i in range(ports)]
    with connect(path) as db:
        store_observations(db, "host", "eth0", items)


def alerts(path):
    with connect(path) as db:
        return db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]


def test_live_pass_alerts_once(tmp_path):
    path = tmp_path / "live.db"
    initialize_database(path)
    scan(path, NOW)
    assert live_pass(path, 5, NOW - 15_000) == 1
    assert live_pass(path, 5, NOW - 15_000) == 0
    assert alerts(path) == 1


def test_live_pass_ignores_quiet_traffic_and_keeps_old_alerts(tmp_path):
    path = tmp_path / "live.db"
    initialize_database(path)
    scan(path, NOW)
    live_pass(path, 5, NOW - 15_000)
    scan(path, NOW + 3_600_000, ports=3, source="10.0.0.7")
    assert live_pass(path, 5, NOW + 3_590_000) == 0
    assert alerts(path) == 1
