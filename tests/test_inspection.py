"""Offline unit frames and isolated SQLite integration. No network or firewall writes."""

import hashlib
import json
from random import Random
from struct import pack

import httpx
import pytest
from scapy.all import Ether, IP, IPv6, IPv6ExtHdrFragment, TCP, UDP, Dot1Q
from streamlit.testing.v1 import AppTest

from netsentry import access, api, integrity, inspection_runtime as runtime, inspection_signatures as sig
from netsentry.database import connect
from netsentry.inspection import Engine
from netsentry.inspection_protocols import identify
from netsentry.inspection_ranges import Reassembly
from netsentry.settings import load_settings
from scripts import inspect_network
from tests.test_api import path, dashboard_config, anyio_backend

LOCAL = "192.0.2.1"
PEER = "192.0.2.2"
L2 = Ether(src="02:00:00:00:00:01",dst="02:00:00:00:00:02")


@pytest.fixture
def cfg(dashboard_config,monkeypatch):
    monkeypatch.setattr(integrity,"STORE",dashboard_config.parent/"isolated"/"receipts.db")
    return load_settings()


def test_reordering_wrap_duplicate_and_fin():
    r = Reassembly()
    key = (1,)
    r.segment(key, 0, 0xfffffffe, 2, 0)
    gap = r.segment(key, 1, 3, 16, 4)
    assert gap["tcp_gap"] and gap["tcp_contiguous"] == 0
    merged = r.segment(key, 2, 0xffffffff, 16, 4)
    assert not merged["tcp_gap"] and merged["tcp_contiguous"] == 8
    assert r.segment(key, 3, 0, 16, 4)["tcp_overlap"] == 4
    assert r.stats["tcp_unique_bytes"] == 8
    r.segment(key, 4, 7, 17, 0)
    assert key not in r.tcp
    assert r.segment(key, 5, 55, 16, 5)["tcp_midstream"]


def test_fragment_expiry_limits_and_ambiguity():
    r = Reassembly(2)
    assert r.fragment((1,),1,8,8,False)["fragment_pending"]
    assert r.fragment((1,),2,0,8,True)["fragment_complete"]
    r.fragment((1,),3,0,16,True)
    assert r.fragment((1,),4,8,16,True)["fragment_overlap"]
    assert not r.fragments
    assert r.fragment((1,),5,1,1,True)["fragment_invalid"]
    for i in range(3):
        r.fragment((i,),10,0,8,True)
    assert len(r.fragments)==2 and r.stats["evicted"]==1
    assert r.fragment((2,),31000,8,8,False)["fragment_pending"]
    assert r.stats["expired"]==2
    for i in range(65):
        final = r.segment((1,),32000,2*i,16,1)
    assert final["stream_limited"] and not r.tcp


def test_ipv4_ipv6_vlan_and_invalid_frames():
    engine = Engine(sig.Bundle(),{LOCAL})
    for i in (1,0):
        v4 = IP(src=PEER,dst=LOCAL,id=3,proto=17,flags=0 if i else 1,frag=i)
        engine.inspect(bytes(L2/Dot1Q(vlan=23)/v4/bytes(8)),10+i)
        v6 = IPv6(src="2001:db8::1",dst="2001:db8::2")/IPv6ExtHdrFragment(nh=17,id=2,m=1-i,offset=i)
        engine.inspect(bytes(L2/v6/bytes(8)),20+i)
    assert engine.summary()["reassembly"]["ip_completed"]==2
    assert engine.inspect(b"short", 1) == "invalid"
    frame = bytes(L2/IP(src=PEER,dst=LOCAL)/UDP()/bytes(6))
    assert engine.inspect(frame[:-2], 2) == "invalid"
    rng = Random(24)
    for i in range(500):
        engine.inspect(frame[:14]+rng.randbytes(i%100),i)
    assert engine.counts["frames"]==506


def test_http_privacy_and_outbound_preview():
    data = (b"POST /unlisted?x=marker HTTP/1.1\r\nHost: example.test\r\nCookie: marker\r\n"
            b"Content-Length: 1\r\nContent-Length: 2\r\n\r\n")
    facts = identify(data,"TCP",50111,9000)
    assert facts["protocol"]=="http" and facts["http_ambiguous_length"]
    assert "marker" not in str(facts) and "example.test" not in str(facts)
    assert identify(b"GET / HTTP/1.1\r\n","TCP",20,80)["partial"]
    assert identify(b"HTTP/1.1 204 No Content\r\n\r\n","TCP",80,12345)["http_status"]==204
    engine = Engine(sig.Bundle(),{LOCAL})
    for src,dst,decision in ((LOCAL,PEER,"would_block"),(PEER,LOCAL,"review")):
        assert engine.inspect(bytes(L2/IP(src=src,dst=dst)/TCP(flags="PA")/data),1)==decision
    exported = json.dumps(engine.summary())
    for forbidden in ("marker","example.test",LOCAL,"Cookie","unlisted",PEER):
        assert forbidden not in exported
    assert engine.hits["http-framing"]==2
    assert engine.actions["would_block"]==1


def test_dns_structural_bounds():
    query = pack("!6H",100,256,1,0,0,0)+b"\x07private\x04test\x00\x00\x01\x00\x01"
    facts = identify(query,"UDP",33440,53)
    assert facts["dns_longest"]==7 and facts["dns_labels"]==2
    assert "private" not in str(facts)
    assert identify(pack("!H",len(query))+query,"TCP",44000,53)["dns_type"]==1
    assert identify(query[:12]+b"\xc0\x0c","UDP",44000,53)["malformed"]
    assert identify(query[:-2],"UDP",44000,53)["malformed"]
    assert identify(b"","TCP",40000,443)=={"hint":"tls"}


def test_tls_hello_and_invalid_extensions():
    name = b"private.example"
    def vector(data):
        return pack("!H",len(data))+data
    extensions = (b"\0\0"+vector(vector(b"\0"+vector(name)))+
                  b"\x00\x2b"+vector(b"\x02\x03\x04")+b"\x00\x10"+vector(vector(b"\x02h2")))
    def hello(ext):
        info = b"\x03\x03"+bytes(33)+vector(b"\x13\x01")+b"\x01\x00"+vector(ext)
        body = b"\x01"+len(info).to_bytes(3,"big")+info
        return b"\x16\x03\x01"+vector(body)
    result = identify(hello(extensions),"TCP",44300,9000)
    assert result["tls_hello"] and result["tls13"] and result["tls_alpn"]
    assert result["tls_sni_length"]==len(name) and "private" not in str(result)
    assert identify(hello(extensions*2),"TCP",44000,443)["malformed"]
    assert identify(hello(extensions)[:-2],"TCP",44000,443)["partial"]


def release(version=2, **when):
    return json.dumps(dict(version=version, rules=[
        dict(id="test-rule",action="review",when=when or {"dst_port":443})])).encode()


@pytest.mark.parametrize("bad", [b'{"version":2,"version":3,"rules":[]}', b"[]", release(version=True),
    release(dst_port=True), release(unknown="secret"), release(protocol="not-supported"),
    release(tcp_gap=1), release(dst_port={"min":5,"max":1}), bytes(sig.LIMIT+1)])
def test_rules_fail_closed(bad):
    with pytest.raises(ValueError):
        sig.Bundle(bad)


def test_rule_history_and_tamper(cfg):
    primary = cfg.database.path
    src = primary.parent/"rules.json"
    raw = release(flow_packets={"min":30}, direction="outbound")
    src.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    assert inspect_network.main(["install",str(src),"--trusted-sha256","0"*64])==1
    assert sig.active(primary).version==1
    assert inspect_network.main(["install",str(src),"--trusted-sha256",digest])==0
    assert [item["active"] for item in sig.history(primary)]==[False,True]
    assert not list(sig.active(primary).match({"direction":"outbound"}))
    assert list(sig.active(primary).match({"direction":"outbound","flow_packets":30}))
    with pytest.raises(ValueError):
        sig.install(primary,src,digest)
    src.write_bytes(release(3))
    sig.install(primary,src,hashlib.sha256(src.read_bytes()).hexdigest())
    assert sig.active(primary).version==3
    with connect(sig.location(primary)) as db:
        db.execute("UPDATE releases SET body=? WHERE version=3",(raw,))
    with pytest.raises(ValueError):
        sig.active(primary)


def test_stored_flows_expose_no_identifiers(cfg):
    with connect(cfg.database.path) as db:
        db.execute("""INSERT INTO network_events(host_id,interface,first_seen_ms,last_seen_ms,src_ip,
            dst_ip,protocol,direction,packet_count,byte_count,src_port,dst_port,tls_sni)
            VALUES('private','wifi',10,11,'192.0.2.11','192.0.2.21','TCP','outbound',2,120,34560,443,'private.test')""")
    result = runtime.stored(cfg,primary=True)
    assert result["counts"]["flows"]==1 and result["protocols"]=={"tls":1}
    assert "private" not in str(result) and "192.0.2" not in str(result)
    assert inspect_network.main(["stored","--primary"])==0
    assert inspect_network.main(["stored","--minutes","0"])==1


def test_worker_ownership_stop_and_ui(cfg,monkeypatch):
    primary = cfg.database.path
    assert runtime.status(primary)["state"]=="not_started"
    owner = runtime._claim(primary)
    with pytest.raises(RuntimeError):
        runtime._claim(primary)
    engine = Engine(sig.Bundle(),{LOCAL})
    engine.inspect(bytes(L2/IP(src=LOCAL,dst=PEER)/TCP(dport=443)),10)
    body = dict(driver_drops=0,**engine.summary())
    assert runtime._publish(primary,owner,"running",body)
    assert not runtime._publish(primary,(0,0),"running",{})
    app = AppTest.from_string("from netsentry import dashboard\nfrom netsentry.settings import load_settings\n"
                              "dashboard.inspection_view(load_settings())",default_timeout=30).run()
    assert not app.exception and len(app.metric)==4
    at = runtime.status(primary)["at_ms"]
    monkeypatch.setattr(runtime.learning,"now_ms",lambda:at+31000)
    assert runtime.status(primary)["state"]=="stale"
    runtime.stop(primary)
    assert not runtime._publish(primary,owner,"running",body)
    runtime._publish(primary,owner,"stopped",body)
    assert inspect_network.main(["status"])==0


def test_benchmark_and_scope(cfg,monkeypatch):
    # On Windows a short batch can complete within a single monotonic clock tick.
    monkeypatch.setattr(runtime,"monotonic",lambda: 1.0)
    sample = runtime.benchmark(cfg.database.path,400)
    assert sample["protocols"] == {"dns":100,"http":100}
    assert sample["counts"]["frames"] == sum(sample["decisions"].values()) == 400
    assert sample["frames_per_second"] > 0
    assert sample["frames_per_second"] * sample["elapsed_seconds"] == pytest.approx(400)
    with monkeypatch.context() as clock:
        clock.setattr(runtime,"perf_counter_ns",lambda: 1)
        with pytest.raises(RuntimeError,match="timing resolution"):
            runtime.benchmark(cfg.database.path,1)
    assert runtime.platform_check()["enforcement"] is False
    assert inspect_network.main(["benchmark","--count","0"]) == 1
    with pytest.raises(SystemExit):
        inspect_network.main(["pcap"])
    with pytest.raises(ValueError,match="Active monitoring"):
        runtime.live(cfg)


@pytest.mark.parametrize("watch", [False, True])
def test_live_worker_refresh_release_and_drain(cfg,monkeypatch,watch):
    """Exercise real listener lifecycle and hot update with an isolated clock and local metadata."""
    from types import SimpleNamespace
    from netsentry import capture
    closed = []
    listener = SimpleNamespace(LL=Ether,closed=False,close=lambda:closed.append(True))
    iface = SimpleNamespace(name="test",l2listen=lambda:lambda **kw:listener)
    monkeypatch.setattr(capture,"_interface",lambda _:iface)
    monkeypatch.setattr(capture,"_local_ips",lambda _:{LOCAL})
    monkeypatch.setattr(capture,"_link_up",lambda _:True)
    monkeypatch.setattr(capture,"_npcap_buffer",lambda _:0)
    monkeypatch.setattr(capture,"_driver_drops",lambda _:0)
    versions = []
    clock = [1.0]
    def feed(listener, engine, until):
        versions.append(engine.bundle.version)
        engine.inspect(bytes(L2/IP(src=LOCAL,dst=PEER)/TCP(dport=443)),1)
        if len(versions)==1:
            source = cfg.database.path.parent/"update.json"
            raw = release()
            source.write_bytes(raw)
            sig.install(cfg.database.path,source,hashlib.sha256(raw).hexdigest())
        clock[0] += 6
    monkeypatch.setattr(runtime,"_slice",feed)
    monkeypatch.setattr(runtime,"monotonic",lambda:clock[0])
    if watch:
        transitions = iter(["running","stale","recovering","paused"])
        monkeypatch.setattr(runtime.supervisor, "status", lambda path: {
            "state": "running", "detail": {"learning": next(transitions)}})
    result = runtime.live(cfg,None if watch else 12)
    assert versions==[1,2] and result["hits"]=={"test-rule":1} and closed==[True]
    assert runtime.status(cfg.database.path)["state"]=="stopped"


@pytest.mark.anyio
async def test_protected_inspection_endpoint(cfg,anyio_backend):
    primary = cfg.database.path
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api.create_app(primary)),
                                 base_url="http://test") as client:
        assert (await client.get("/api/inspection")).status_code==401
        client.headers["Authorization"]="Bearer "+access.issue(primary,"viewer")
        resp = await client.get("/api/inspection")
        assert resp.status_code==200 and resp.headers["cache-control"]=="no-store"
        assert resp.json()=={"selected_version":1,"state":"not_started"}
