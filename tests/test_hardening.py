"""Transport authorization, safe configuration, model trust and local recovery tests."""

from collections import deque
from pathlib import Path
import os
from threading import Event, Thread
from time import monotonic, sleep

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from netsentry import access, api, audit_guard, dashboard, endpoint, integrity, learning
from netsentry import model_registry, recovery, supervisor
from netsentry.database import connect
from netsentry.settings import DEFAULT_CONFIG, SettingsError, load_settings
from scripts import operations
from tests.test_api import dashboard_config, path, anyio_backend


@pytest.fixture
def cfg(dashboard_config, monkeypatch):
    """Never enroll test models in the operator's live receipt database."""
    monkeypatch.setattr(integrity,"STORE",dashboard_config.parent/"control"/"test.db")
    return load_settings()


@pytest.mark.anyio
async def test_all_http_routes_expire_and_revoke(cfg, monkeypatch):
    primary = cfg.database.path
    code = access.issue(primary, "viewer", 1)
    grant = access.authenticate(primary,code)
    assert access.current(primary,grant)=="viewer"
    assert code.encode() not in access.location(primary).read_bytes()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api.create_app(primary)),
                                 base_url="http://test") as client:
        for url in ("/openapi.json","/docs","/api/health","/api/events","/api/actions","/api/dashboard"):
            assert (await client.get(url)).status_code==401
        client.headers["Authorization"]="Bearer "+code
        response = await client.get("/api/health")
        assert response.status_code==200 and response.headers["cache-control"]=="no-store"
        with monkeypatch.context() as m:
            m.setattr(access.time,"time",lambda:grant[2])
            assert (await client.get("/api/health")).status_code==401
        access.revoke(primary)
        assert (await client.get("/api/health")).status_code==401
    assert access.current(primary,grant) is None
    for role,ttl in (("admin",1),("viewer",481),("operator",0)):
        with pytest.raises(ValueError):
            access.issue(primary,role,ttl)


def test_dashboard_authentication_and_revocation(cfg):
    app = AppTest.from_file(str(Path(dashboard.__file__)), default_timeout=35).run()
    assert not app.exception and not app.metric and not app.get("page_link")
    app.text_input[0].input("invalid")
    app.button[0].click().run()
    assert app.warning and not app.metric
    app.text_input[0].input(access.issue(cfg.database.path,"operator"))
    app.button[0].click().run()
    assert not app.exception and app.metric and app.session_state["ns_grant"][1]=="operator"
    access.revoke(cfg.database.path)
    app.run()
    assert not app.metric and not app.get("page_link")


def test_private_model_receipt_blocks_replacement_before_load(cfg, monkeypatch):
    import joblib
    file = cfg.database.path.with_suffix(".joblib")
    joblib.dump(dict(invalid=True), file)
    with pytest.raises(ValueError):
        integrity.load_model(file)
    integrity.save_model({"trained":True},file)
    assert integrity.load_model(file)=={"trained":True}
    joblib.dump(dict(changed=True),file)
    file.with_suffix(".json").write_text("{}")
    monkeypatch.setattr(joblib,"load",lambda *_:pytest.fail("Unverified bytes reached deserialization"))
    with pytest.raises(ValueError):
        integrity.load_model(file)
    directory = file.parent/"sessions-test"
    version = model_registry.save_session(dict(schema="session-v1",state="evaluated",approved=["x"]),directory)
    model_registry.activate_session(version,directory)
    assert model_registry.active_session(directory)[0]==version
    (directory/"sessions"/"active").write_text("0"*64)
    with pytest.raises(model_registry.ModelRegistryError):
        model_registry.active_session(directory)


def test_reject_duplicate_keys_oversized_config_and_exposed_address(tmp_path):
    config = tmp_path/"bad.yaml"
    text = DEFAULT_CONFIG.read_text(encoding="utf-8-sig")
    for invalid in (text+"\napp: {}\n", text.replace("127.0.0.1","0.0.0.0"), " "*262145):
        config.write_text(invalid,encoding="utf8")
        with pytest.raises(SettingsError):
            load_settings(config)


def test_audit_guard_extends_but_never_signs_changed_or_removed_rows(cfg):
    dbfile = learning.location(cfg)
    learning.initialize(dbfile)
    with connect(dbfile) as db:
        db.execute("INSERT INTO learning_reviews VALUES(1,100,10,20,'exclude',1)")
    assert audit_guard.check(cfg)["status"]=="unsealed"
    assert audit_guard.check(cfg,extend=True)["checked"]==1
    with connect(dbfile) as db:
        db.execute("INSERT INTO learning_reviews VALUES(2,120,30,40,'normal',1)")
    assert audit_guard.check(cfg)["pending"]==1
    assert audit_guard.check(cfg,extend=True)["checked"]==2
    with connect(dbfile) as db:
        db.execute("UPDATE learning_reviews SET minutes=2 WHERE id=1")
    assert audit_guard.check(cfg,extend=True)["status"]=="changed"
    with connect(dbfile) as db:
        db.execute("DELETE FROM learning_reviews WHERE id=1")
    assert audit_guard.check(cfg)["changed"]==1
    assert operations.main(["checkpoint"])==2


@pytest.mark.skipif(os.name!="nt",reason="Windows user DPAPI")
def test_live_wal_protected_round_trip_and_modified_snapshot(cfg):
    primary = cfg.database.path
    with connect(primary) as db:
        db.execute("CREATE TABLE proof(id INTEGER PRIMARY KEY, value TEXT)")
        db.execute("INSERT INTO proof VALUES(1,'roundtrip')")
        db.commit()
        result = recovery.backup(cfg)
    assert result==recovery.latest(cfg)
    name = result["snapshot"]
    dest = primary.parent/"restored"
    recovery.restore(cfg,name,dest)
    with connect(dest/"primary.db",read_only=True) as db:
        assert db.execute("SELECT value FROM proof").fetchone()[0]=="roundtrip"
    for bad in (dest,primary.parent):
        with pytest.raises(ValueError):
            recovery.restore(cfg,name,bad)
    protected = recovery.root(cfg)/name/"primary.protected"
    assert b"roundtrip" not in protected.read_bytes()
    protected.write_bytes(protected.read_bytes()[:-1])
    with pytest.raises(ValueError):
        recovery.restore(cfg,name)
    with pytest.raises(ValueError):
        recovery.restore(cfg,"../bad")
    assert not (dest/"learning.db").exists()


def test_worker_recovery_respects_pause_and_bounded_backoff(cfg):
    ledger = learning.location(cfg)
    learning.initialize(ledger)
    endpoint.initialize(endpoint.location(cfg))
    assert supervisor.worker(cfg,"learning")=="paused"
    assert supervisor.worker(cfg,"endpoint")=="paused"
    from netsentry import endpoint_poll
    with connect(endpoint.location(cfg)) as db:
        db.execute("UPDATE endpoint_control SET status='interrupted',wanted=1,last_ms=1")
        db.commit()
        assert supervisor.worker(cfg,"endpoint")=="restart"
        db.execute("UPDATE endpoint_control SET wanted=0")
        db.commit()
        assert endpoint_poll._claim(db,cfg.endpoint,automatic=True) is False
        assert supervisor.worker(cfg,"endpoint")=="paused"
    with connect(ledger) as db:
        learning.begin(db,1,"wifi",1,1.0,"test")
        db.execute("UPDATE learning_sessions SET collector_pid=0")
    assert supervisor.worker(cfg,"learning")=="restart"
    starts = deque()
    assert [supervisor.reserve_start(starts,t) for t in (0,1,15,45,105,500,3601)]==[
        True,False,True,True,True,False,True]


@pytest.mark.skipif(os.name!="nt",reason="Windows user DPAPI")
def test_automatic_rotation_preserves_manual_sets(cfg):
    manual = recovery.backup(cfg)["snapshot"]
    names = [recovery.backup(cfg,scheduled=True)["snapshot"] for _ in range(4)]
    folders = {f.name for f in recovery.root(cfg).iterdir()}
    assert manual in folders and len(folders)==4 and len(set(names)&folders)==3
    assert recovery.restore(cfg,manual)["verified"]==["primary"]


def test_scheduled_backup_is_due_and_resource_limited(cfg,monkeypatch):
    stop = Event()
    calls = []
    class Backup:
        def poll(self):
            return None
        def wait(self,timeout):
            assert timeout>0
    def launch(args,config):
        calls.append(args)
        stop.set()
        return Backup()
    monkeypatch.setattr(supervisor,"_launch",launch)
    supervisor.run(cfg,DEFAULT_CONFIG,stop)
    assert calls==[["scripts/operations.py","backup","--scheduled"]]
    monkeypatch.setattr(recovery.shutil,"disk_usage",lambda _:type("Disk",(),{"free":0})())
    with pytest.raises(OSError):
        recovery.backup(cfg)


@pytest.mark.anyio
async def test_legacy_api_keeps_source_read_only(cfg):
    with connect(cfg.database.path) as db:
        db.execute("ALTER TABLE network_events DROP COLUMN reply_count")
        db.execute("ALTER TABLE correlated_events DROP COLUMN identity_confidence")
        db.execute("ALTER TABLE correlated_events DROP COLUMN match_reason")
        db.execute("DROP TABLE connection_sessions")
        before = db.execute("PRAGMA schema_version").fetchone()[0]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api.create_app(cfg.database.path)),
                                 base_url="http://test",headers={"Authorization":"Bearer "+access.issue(
                                     cfg.database.path,"viewer")}) as client:
        for route in ("health","dashboard","connections","events"):
            assert (await client.get("/api/"+route)).status_code==200
    with connect(cfg.database.path,read_only=True) as db:
        assert db.execute("PRAGMA schema_version").fetchone()[0]==before


def test_service_restarts_once_and_drains_owned_workers(cfg, monkeypatch):
    ledger = learning.location(cfg)
    learning.initialize(ledger)
    with connect(ledger) as db:
        learning.begin(db,1,"wifi",0,1.0,"test")
    monkeypatch.setattr(supervisor,"POLL",.02)
    sentinel = Event()
    class Child:
        pid = os.getpid()
        def poll(self):
            return None
        def wait(self,timeout):
            sentinel.set()
    def launch(args,config):
        from netsentry.health import write_heartbeat
        assert args==["scripts/learn.py","worker"]
        with connect(ledger) as db:
            db.execute("UPDATE learning_sessions SET collector_pid=?,birth=?",
                       (os.getpid(),supervisor.psutil.Process().create_time()))
            db.execute("UPDATE learning_state SET last_ms=?,reason='ok'", (learning.now_ms(),))
            write_heartbeat(db, "capture:wifi")
        return Child()
    monkeypatch.setattr(supervisor,"_launch",launch)
    monkeypatch.setattr(recovery,"latest",lambda c:{"created_ms":learning.now_ms()})
    control = supervisor.location(cfg)
    thread = Thread(target=supervisor.run,args=(cfg,DEFAULT_CONFIG,Event()),daemon=True)
    thread.start()
    try:
        end = monotonic()+10
        while monotonic()<end:
            if control.exists() and control.stat().st_size:
                item = supervisor.status(control)
                if item.get("detail",{}).get("learning")=="running":
                    break
            sleep(.05)
        assert supervisor.status(control)["detail"]["learning"]=="running"
        with pytest.raises(RuntimeError):
            supervisor.claim(control)
    finally:
        supervisor.stop(control)
        thread.join(5)
    assert sentinel.is_set() and not thread.is_alive()
    assert supervisor.status(control)["state"]=="stopped"
    assert supervisor.worker(cfg,"learning")=="paused"


def test_watcher_grace_expires_and_stop_wins(monkeypatch, tmp_path):
    """Wake order may delay the first supervisor heartbeat. Never override a stop."""
    polls = []
    monkeypatch.setattr(supervisor.time, "sleep", polls.append)
    for sequence in (["stale","running"], ["stale","stopped"], ["stale"]*3, ["stopped"]):
        states = iter(sequence)
        monkeypatch.setattr(supervisor, "status", lambda path: {"state": next(states)})
        polls.clear()
        assert supervisor.follow_status(tmp_path)["state"] == sequence[-1]
        assert polls == [supervisor.POLL]*(len(sequence)-1)
