"""HTTP contract tests against real, isolated NetSentry SQLite databases."""

import json
import sqlite3
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry import access, api
from netsentry.database import connect, initialize_database
from netsentry.storage import Observation, store_observations
from netsentry.tracking import ConnectionTracker

pytestmark = pytest.mark.anyio
NOW = 1_230_000


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def path():
    with TemporaryDirectory(prefix="netsentry-api-") as folder:
        database = Path(folder) / "telemetry.db"
        initialize_database(database)
        yield database


@pytest.fixture
async def client(path, monkeypatch):
    monkeypatch.setattr(api, "_now_ms", lambda: NOW)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api.create_app(path)),
                                 headers={"Authorization":"Bearer " + access.issue(path,"viewer")},
                                 base_url="http://test") as http:
        yield http


def add_event(db, host, stamp, packets=2):
    flow = db.execute("""INSERT INTO network_events(host_id,interface,first_seen_ms,last_seen_ms,
        src_ip,src_port,dst_ip,dst_port,protocol,direction,packet_count,byte_count)
        VALUES(?,'wifi',?,?,'192.0.2.1',2000,'192.0.2.2',443,'TCP','outbound',?,?)""",
        (host, stamp, stamp, packets, packets * 100)).lastrowid
    corr = db.execute("INSERT INTO correlated_events(network_event_id,observed_at_ms) VALUES(?,?)",
                      (flow, stamp)).lastrowid
    return db.execute("""INSERT INTO feature_vectors(correlated_event_id,window_start_ms,window_end_ms,
        schema_version,features_json) VALUES(?,?,?,1,'{}')""", (corr, stamp-1000, stamp)).lastrowid


def add_forecast(db, fid, stamp, kind, status, primary=False):
    horizon = kind == "horizon_risk"
    return db.execute("""INSERT INTO forecasts(feature_vector_id,issued_at_ms,kind,horizon_seconds,
        class_name,probability,status,model_version,details_json) VALUES(?,?,?,?,?,0.8,?,'v1',?)""",
        (fid, stamp, kind, 600 if horizon else None, "port_scan" if horizon else "tcp_outbound",
         status, json.dumps({"is_primary":primary}) if horizon else None)).lastrowid


async def test_empty_api_and_documented_json_schemas(client):
    for route in ("events", "connections", "alerts", "forecasts", "actions", "forecasts/horizon"):
        response = await client.get("/api/" + route)
        assert response.status_code == 200 and response.json() == []
        assert response.headers["content-type"] == "application/json"
    assert (await client.get("/api/forecasts/next-event")).json() is None
    assert (await client.get("/api/health")).json()["latest_flow_ms"] is None
    overview = (await client.get("/api/dashboard/live")).json()
    assert overview["total_packets"] == overview["action_requests"] == overview["active_forecasts"] == 0
    assert overview["latest_alert"] is None and overview["recent_events"] == []
    assert (await client.get("/api/dashboard")).json() == overview
    assert "/api/forecasts/horizon" in (await client.get("/openapi.json")).json()["paths"]


async def test_connection_history(client, path):
    tracker = ConnectionTracker()
    items = [Observation(100, "192.0.2.1", 40001, "192.0.2.2", 53, "UDP", 70, "outbound"),
             Observation(108, "192.0.2.2", 53, "192.0.2.1", 40001, "UDP", 80, "inbound")]
    replies = [tracker.observe(item) for item in items]
    with connect(path) as db:
        store_observations(db, "host", "wifi", items, replies=replies, sessions=tracker.updates())
    session, = (await client.get("/api/connections?limit=1")).json()
    assert session["initiator_basis"] == "first_seen" and session["duration_ms"] == 8
    assert session["reverse_packets"] == 1 and session["state"] == "bidirectional"
    assert "tcp_seq" not in session
    assert (await client.get("/api/events")).json()[0]["reply_count"] == 1
    assert (await client.get("/api/connections?limit=201")).status_code == 422


async def test_event_paging_process_and_dashboard_counters(client, path):
    with connect(path) as db:
        add_event(db, "a", NOW-31_000, 3)
        add_event(db, "a", NOW-1_000, 4)
        add_event(db, "b", NOW-1_000, 5)
        pid = db.execute("""INSERT INTO process_events(host_id,observed_at_ms,pid,process_name)
                            VALUES('a',?,42,'browser')""", (NOW-1000,)).lastrowid
        db.execute("UPDATE correlated_events SET process_event_id=? WHERE id=2", (pid,))
        db.execute("INSERT INTO correlated_events(network_event_id,observed_at_ms) VALUES(2,?)", (NOW-1000,))
    result = (await client.get("/api/events", params={"limit":1,"offset":1})).json()
    assert len(result) == 1 and (result[0]["id"],result[0]["pid"],result[0]["process_name"]) == (2,42,"browser")
    assert (result[0]["match_reason"], result[0]["identity_confidence"]) == ("legacy", "unknown")
    assert (await client.get("/api/events/2")).json() == result[0]
    dash = (await client.get("/api/dashboard/live")).json()
    assert (dash["total_flow_buckets"],dash["total_packets"],dash["total_bytes"]) == (3,12,1200)
    assert dash["packets_last_complete_minute"] == 3 and dash["active_flows"] == 2
    assert [event["id"] for event in dash["recent_events"]] == [3,2,1]


async def test_alert_and_action_views_expose_evidence_and_count_requests(client, path):
    with connect(path) as db:
        fid = add_event(db, "a", NOW)
        for state in ("active", "withdrawn"):
            db.execute("""INSERT INTO alerts(feature_vector_id,created_at_ms,severity,risk_score,title,explanation,evidence_json)
                VALUES(?,?,'high',75,'Rule hit','Measured evidence',?)""",
                (fid,NOW,json.dumps([{"state":state},{"metric":"peers","value":4}])))
        for parent, status in ((None,"pending"),(1,"approved")):
            db.execute("""INSERT INTO actions(alert_id,previous_action_id,recorded_at_ms,action_type,target,status,actor,details_json)
                VALUES(1,?,?,'block','test service',?,'operator',?)""",
                (parent,NOW,status,json.dumps({"reason":"Scope verified","token":"internal-test-value"})))
    alerts = (await client.get("/api/alerts")).json()
    assert [row["id"] for row in alerts] == [1]
    assert alerts[0]["evidence"][1]["value"] == 4
    assert (await client.get("/api/alerts/2")).json()["state"] == "withdrawn"
    assert len((await client.get("/api/alerts?state=all")).json()) == 2
    actions = await client.get("/api/actions?alert_id=1")
    assert [r["previous_action_id"] for r in actions.json()] == [1,None]
    assert actions.json()[0]["reason"] == "Scope verified" and "internal-test-value" not in actions.text
    dash = (await client.get("/api/dashboard")).json()
    assert dash["active_alerts"] == dash["action_requests"] == dash["alerts_by_severity"]["high"] == 1
    assert dash["latest_alert"] == alerts[0]


async def test_forecast_history_and_current_host_batches(client, path):
    with connect(path) as db:
        old = add_event(db,"a",NOW-61_000)
        current = add_event(db,"a",NOW-1000)
        expired = add_event(db,"b",NOW-600_000)
        fresh = add_event(db,"c",NOW)
        add_forecast(db,old,NOW-61_000,"horizon_risk","active",True)
        add_forecast(db,current,NOW-1000,"next_event","predicted")
        add_forecast(db,expired,NOW-600_000,"horizon_risk","active",True)
        selected = add_forecast(db,fresh,NOW,"horizon_risk","active",True)
        add_forecast(db,fresh,NOW,"horizon_risk","watchlist")
        add_forecast(db,fresh,NOW,"horizon_risk","withdrawn")
    assert len((await client.get("/api/forecasts?kind=horizon_risk")).json()) == 5
    latest = (await client.get("/api/forecasts/next-event?host_id=a")).json()
    assert latest["kind"] == "next_event" and latest["details"] is None
    live = (await client.get("/api/forecasts/horizon")).json()
    assert [row["status"] for row in live] == ["watchlist","active"]
    dash = (await client.get("/api/dashboard")).json()
    assert dash["active_forecasts"] == 1 and dash["primary_forecast"]["id"] == selected
    assert dash["primary_forecast"]["details"] == {"is_primary":True}


async def test_invalid_requests_and_missing_rows(client):
    for route in ("events?limit=201","actions?offset=-1","events/0","forecasts?kind=other","alerts?state=bad"):
        assert (await client.get("/api/" + route)).status_code == 422
    for route in ("events/1","alerts/1"):
        response = await client.get("/api/" + route)
        assert response.status_code == 404 and "detail" in response.json()
    assert (await client.post("/api/actions")).status_code == 405


async def test_missing_database_fails_without_creating_file(path, caplog):
    missing = path.parent / "private-storage-name.db"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api.create_app(missing)),base_url="http://test",
                                 headers={"Authorization":"Bearer " + access.issue(missing,"viewer")}) as http:
        for route in ("health","dashboard","events"):
            res = await http.get("/api/" + route)
            assert res.status_code == 503 and res.json() == {"detail":"Telemetry database unavailable."}
    assert not missing.exists() and "private-storage-name" not in caplog.text


async def test_invalid_stored_model_is_logged_without_telemetry(client, path, caplog):
    with connect(path) as db:
        fid = add_event(db, "a", NOW)
        db.execute("""INSERT INTO alerts(feature_vector_id,created_at_ms,severity,risk_score,title,explanation,evidence_json)
            VALUES(?,?,'high',75,'private-record','measured','{"wrong":"private-marker"}')""", (fid,NOW))
    response = await client.get("/api/alerts")
    assert response.status_code == 500 and response.json() == {"detail":"Invalid stored record."}
    assert "invalid stored record" in caplog.text and "private-marker" not in caplog.text


def test_read_only_helper_rejects_writes(path):
    with connect(path, read_only=True) as db, pytest.raises(sqlite3.OperationalError):
        db.execute("DELETE FROM network_events")


@pytest.fixture
def dashboard_config(path, monkeypatch):
    """Point the real dashboard entry point at an isolated telemetry database."""
    import yaml
    from netsentry.settings import DEFAULT_CONFIG

    config = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8-sig"))
    config["database"]["path"] = str(path)
    config_path = path.parent / "settings.yaml"
    config_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    monkeypatch.setenv("NETSENTRY_CONFIG", str(config_path))
    return path


def test_process_reports_and_tree(dashboard_config):
    """Exercise each attribution tab against persisted data through Streamlit."""
    from streamlit.testing.v1 import AppTest
    from netsentry.correlate import correlate_events
    from netsentry.storage import ProcessEvent, ProcessLifecycle, store_host_events

    with connect(dashboard_config) as db:
        add_event(db, "test", NOW)
        store_host_events(db, "test", [ProcessLifecycle(NOW, 2, 400, "created", 1, 100, "child"),
                                       ProcessLifecycle(NOW, 1, 100, "baseline", None, None, "root"),
                                       ProcessEvent(NOW, 2, 400, process_name="old"),
                                       ProcessEvent(NOW, 2, 400, process_name="child"),
                                       ProcessEvent(NOW+1, 2, 400, protocol="TCP"),
                                       ProcessEvent(NOW-1, 3, None, process_name="restricted")])
    correlate_events(dashboard_config, 5)
    app = AppTest.from_string(
        "from netsentry import dashboard\ndashboard.processes(dashboard.load_settings())",
        default_timeout=25).run()
    assert app.dataframe[0].value["Process"].tolist() == ["child", "restricted"]
    for mode in ("Attribution", "Applications", "Process traffic", "Lifecycle"):
        app.radio[0].set_value(mode).run()
        assert not app.exception and not app.error and app.dataframe
        if mode == "Attribution":
            assert app.warning and app.metric[2].value == "0.00%"
    app.selectbox[0].set_value(1).run()
    assert app.dataframe[1].value["PID"].tolist() == [2, 1]


def test_alert_investigation_shows_evidence_and_supporting_flows(dashboard_config):
    from streamlit.testing.v1 import AppTest
    from netsentry.detect import run_detection
    from tests.test_detect import populate

    with connect(dashboard_config) as db:
        populate(db, "port_scan")
    assert run_detection(dashboard_config, anomaly=False).active == 1
    app = AppTest.from_string(
        "from netsentry import dashboard\ndashboard.alerts(dashboard.load_settings())",
        default_timeout=25).run()
    assert not app.exception and not app.error
    assert any("confidence" in caption.value for caption in app.caption)
    assert len(app.dataframe[1].value) == 14
    assert "Replies" in app.dataframe[1].value.columns


def test_dataset_view(dashboard_config):
    """Check empty state and the class coverage warning against an imported snapshot."""
    from streamlit.testing.v1 import AppTest
    from netsentry import datasets
    from netsentry.dataset_sources import read
    from netsentry.settings import load_settings

    app = AppTest.from_string("from netsentry import dashboard\ndashboard.dataset_view(dashboard.load_settings())",
                              default_timeout=25).run()
    assert not app.exception and app.info
    with connect(dashboard_config) as db:
        for day in range(3):
            store_observations(db, "host", "wifi", [Observation(1700000000000 + day*86400000,
                "192.0.2.1", 3000, "192.0.2.2", 80, "TCP", 60, "inbound", 2)])
    datasets.register(datasets.location(load_settings()), "history", read("historical", dashboard_config))
    app.run()
    assert not app.exception and len(app.metric) == 3 and app.warning
    assert len(app.dataframe[0].value) == 3


def test_learning_view(dashboard_config):
    """The page should work both before and after the first learning session."""
    from streamlit.testing.v1 import AppTest
    from netsentry import learning
    from netsentry.settings import load_settings

    app = AppTest.from_string("from netsentry import dashboard\ndashboard.learning_view(dashboard.load_settings())",
                              default_timeout=25).run()
    assert not app.exception and app.info
    learning.initialize(learning.location(load_settings()))
    app.run()
    assert not app.exception and len(app.metric) == 3
    assert len(app.dataframe[0].value) == 9


def test_dashboard_home_updates_latest_ten(dashboard_config):
    """Exercise Home, its bounded table and chart across a committed database change."""
    from streamlit.testing.v1 import AppTest
    from netsentry import dashboard

    with connect(dashboard_config) as db:
        for index in range(12):
            add_event(db, str(index), NOW + index)
    app = AppTest.from_file(str(Path(dashboard.__file__)), default_timeout=25).run()
    app.text_input[0].input(access.issue(dashboard_config,"viewer"))
    app.button[0].click().run()
    assert not app.exception and not app.error
    assert app.dataframe[0].value["ID"].tolist() == list(range(12, 2, -1))
    assert len(app.get("page_link")) == 19
    assert any(page[0:2] == ("Fleet","fleet") for page in dashboard.PAGES)
    with connect(dashboard_config) as db:
        add_event(db, "new-host", NOW + 100, 50)
    app.run()
    assert not app.exception and not app.error
    assert app.dataframe[0].value["ID"].tolist() == list(range(13, 3, -1))
    # Streamlit renamed the chart protobuf while retaining the same public API.
    charts = app.get("vega_lite_chart") or app.get("arrow_vega_lite_chart")
    assert len(charts) == 1
    samples = app.session_state[f"traffic:{dashboard_config.resolve()}"]
    assert samples[-1][1][1] - samples[-2][1][1] == 50


def test_dashboard_chart_samples_window_and_counter_reset():
    """Verify chart deltas cannot cross a reset, duplicate timestamp or long gap."""
    from netsentry.dashboard import update_samples

    history = [(1000, (1, 2)), (4000, (2, 8)), (61000, (2, 9))]
    assert update_samples(history, 65000, (2, 9)) == [*history[1:], (65000, (2, 9))]
    assert update_samples(history, 61000, (2, 9)) == history
    for stamp, counts in [(61000, (3, 10)), (40000, (3, 10)), (62000, (0, 10)), (122000, (3, 10))]:
        assert update_samples(history, stamp, counts) == [(stamp, counts)]
