"""Offline checks for capture, privacy, flow storage and shutdown."""

import json
import sqlite3
import sys
from pathlib import Path
from threading import Barrier, Event
from types import SimpleNamespace

import pytest
from scapy.all import DNS, DNSQR, ICMP, IP, IPv6, TCP, UDP, Raw
from scapy.layers.inet6 import IPv6ExtHdrDestOpt
from scapy.packet import Packet

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry import capture
from netsentry.database import SCHEMA, connect, initialize_database
from netsentry.settings import DEFAULT_CONFIG, CaptureSettings, SettingsError, load_settings
from netsentry.storage import Observation, store_observations


def decoded(packet: Packet, seconds: int = 75) -> Packet:
    """Give the callback the same dissected headers and frame size it gets on live input."""
    frame = packet.__class__(bytes(packet))
    frame.time = seconds
    return frame


def hello(server: bytes) -> bytes:
    """Encode one unencrypted TLS ClientHello with a server-name extension."""
    def vector(value: bytes, width: int) -> bytes:
        return len(value).to_bytes(width, "big") + value

    name_list = vector(b"\x00" + vector(server, 2), 2)
    extensions = b"\x00\x00" + vector(name_list, 2)
    body = (b"\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00"
            + vector(extensions, 2))
    return b"\x16\x03\x01" + vector(b"\x01" + vector(body, 3), 2)


def test_metadata_and_privacy(tmp_path: Path) -> None:
    path = tmp_path / "db"
    initialize_database(path)
    http = (b"POST /api/v1/reset-secret?password=query-secret#fragment HTTP/1.1\r\n"
            b"Cookie: cookie-secret\r\nAuthorization: Bearer token-secret\r\n\r\nbody-secret")
    packets = [
        IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=4000, dport=80, flags="PA") / Raw(http),
        IP(src="10.0.0.2", dst="10.0.0.1") / UDP(sport=4001, dport=53) /
        DNS(qd=DNSQR(qname="EXAMPLE.test.")),
        IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=4002, dport=443) / Raw(hello(b"TLS.example")),
    ]
    inbox = capture._Inbox(3, {"10.0.0.2"}, capture.CaptureStats())
    for packet in packets:
        inbox.receive(decoded(packet))
    assert inbox.queue.qsize() == 3
    with connect(path) as db:
        store_observations(db, "vm", "eth0", [inbox.queue.get_nowait() for _ in packets])
        rows = db.execute("SELECT * FROM network_events ORDER BY src_port").fetchall()
        assert (rows[0]["http_method"], rows[0]["http_path"]) == ("POST", "/api/v1/:redacted")
        assert rows[0]["tcp_flags"] == 24
        assert rows[1]["dns_query"] == "example.test"
        assert rows[2]["tls_sni"] == "tls.example"
        assert all(r["process_id"] is None and r["direction"] == "outbound" for r in rows)
        assert "secret" not in "\n".join(db.iterdump())
    assert capture._tls_name(hello(b"tls.example")[:-1]) is None
    assert capture._http_request(b"GET http://name:password@host/ HTTP/1.1\r\n") == ("GET", None)


def test_aggregation_across_commits_and_minutes(tmp_path: Path) -> None:
    db_path = tmp_path / "db"
    initialize_database(db_path)
    a, b = "10.0.0.1", "10.0.0.2"
    packets = [
        (IP(src=a, dst=b) / TCP(sport=5123, dport=80, flags="S"), 91),
        (IP(src=a, dst=b) / TCP(sport=5123, dport=80, flags="A"), 72),
        (IP(src=b, dst=a) / TCP(sport=80, dport=5123), 75),
        (IP(src=a, dst=b) / TCP(sport=5123, dport=80), 120),
        (IP(src=a, dst=b) / ICMP(), 72),
        (IP(src=a, dst=b) / ICMP(), 73),
    ]
    with connect(db_path) as db:
        for packet, stamp in packets:
            item = capture._observation(decoded(packet, stamp), {a})
            assert item is not None
            store_observations(db, "vm", "eth0", [item])
        rows = db.execute("SELECT * FROM network_events ORDER BY id").fetchall()
    assert len(rows) == 4
    assert (rows[0]["first_seen_ms"], rows[0]["last_seen_ms"]) == (72000, 91000)
    assert rows[0]["packet_count"] == 2 and rows[0]["tcp_flags"] == 18
    assert rows[0]["byte_count"] == sum(len(bytes(p)) for p, _ in packets[:2])
    assert rows[1]["direction"] == "inbound"
    assert rows[3]["packet_count"] == 2 and rows[3]["src_port"] is None


def test_directional_totals_follow_flow_upserts_and_updates(tmp_path: Path) -> None:
    path = tmp_path / "totals.db"
    initialize_database(path)
    observations = [
        Observation(60_001 + i, "10.0.0.1", 5000, "10.0.0.2", 443, "TCP", 100, "outbound")
        for i in range(2)
    ]
    with connect(path) as db:
        store_observations(db, "vm", "eth0", observations)
        row_id = db.execute("SELECT id FROM network_events").fetchone()[0]
        totals = {row["direction"]: (row["packet_count"], row["byte_count"])
                  for row in db.execute("SELECT * FROM traffic_totals")}
        assert totals["outbound"] == (2, 200)

        db.execute("UPDATE network_events SET direction='inbound' WHERE id=?", (row_id,))
        totals = {row["direction"]: (row["packet_count"], row["byte_count"])
                  for row in db.execute("SELECT * FROM traffic_totals")}
        assert totals["outbound"] == (0, 0) and totals["inbound"] == (2, 200)

        db.execute("DELETE FROM network_events WHERE id=?", (row_id,))
        totals = {row["direction"]: (row["packet_count"], row["byte_count"])
                  for row in db.execute("SELECT * FROM traffic_totals")}
        assert totals["inbound"] == (0, 0)


def test_ipv6_and_bad_packets(caplog: pytest.LogCaptureFixture) -> None:
    inbox = capture._Inbox(1, {"::1"}, capture.CaptureStats())
    pkt = decoded(IPv6(src="::1", dst="::1") / IPv6ExtHdrDestOpt() / UDP(sport=1000, dport=2000))
    inbox.receive(pkt)
    inbox.receive(pkt)
    pkt.time = float("nan")
    inbox.receive(pkt)
    item = inbox.queue.get_nowait()
    assert (item.protocol, item.dst_port, item.direction) == ("UDP", 2000, "local")
    assert inbox.stats.queue_drops == inbox.stats.malformed_packets == 1
    assert "2000" not in caplog.text
    for capacity in (0, 5001):
        with pytest.raises(SettingsError):
            CaptureSettings(True, None, capacity, False)
    assert CaptureSettings(True, None, 5000, False).queue_capacity == 5000
    with pytest.raises(SettingsError):
        CaptureSettings(True, None, 4, True)


@pytest.mark.parametrize("packet_count", [0, 3])
def test_shutdown_drains_writer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, packet_count: int) -> None:
    path = tmp_path / "db"
    initialize_database(path)
    stop = Event()
    listener = SimpleNamespace(closed=False)
    listener.close = lambda: setattr(listener, "closed", True)
    iface = SimpleNamespace(name="vm0", ips={4: ["127.0.0.1"]}, l2listen=lambda: lambda **kw: listener)
    monkeypatch.setattr(capture, "_interface", lambda _: iface)

    def sniff_once(**kwargs) -> None:
        assert kwargs["opened_socket"] is listener and kwargs["store"] is False
        for _ in range(packet_count):
            kwargs["prn"](decoded(IP(src="127.0.0.1", dst="127.0.0.1") / ICMP()))
        stop.set()

    monkeypatch.setattr(capture, "sniff", sniff_once)
    stats = capture.run_capture(CaptureSettings(True, None, 8, False), path, stop)
    assert listener.closed and stats.stored_packets == packet_count
    with connect(path) as db:
        assert db.execute("SELECT COALESCE(SUM(packet_count), 0) FROM network_events").fetchone()[0] == packet_count


def test_interface_and_permission_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(*args, **kwargs):
        raise ValueError("private-interface")

    def denied(**kwargs):
        raise PermissionError("private-driver-text")

    monkeypatch.setattr(capture, "resolve_iface", unavailable)
    with pytest.raises(capture.CaptureError, match="interface unavailable") as err:
        capture._interface("private-interface")
    assert "private-interface" not in str(err.value)
    iface = SimpleNamespace(name="vm0", ips={}, l2listen=lambda: denied)
    monkeypatch.setattr(capture, "_interface", lambda _: iface)
    with pytest.raises(capture.CaptureError, match="permission denied") as err:
        capture.run_capture(CaptureSettings(True, None, 5, False), tmp_path / "db")
    assert "private-driver-text" not in str(err.value)


def test_phase_zero_upgrade_preserves_rows(tmp_path: Path) -> None:
    path = tmp_path / "legacy.db"
    with sqlite3.connect(path) as db:
        db.executescript(SCHEMA)
        db.execute("""INSERT INTO network_events
            (id,host_id,interface,first_seen_ms,last_seen_ms,src_ip,dst_ip,protocol,packet_count,byte_count)
            VALUES (42,'vm','eth0',1,2,'::1','::1','ICMPv6',1,48)""")
    initialize_database(path)
    initialize_database(path)
    with connect(path) as db:
        assert tuple(db.execute("SELECT id, direction, byte_count FROM network_events").fetchone()) == (42, None, 48)
        assert tuple(db.execute("SELECT direction,packet_count,byte_count FROM traffic_totals").fetchone()) == (
            "unknown", 1, 48
        )


def test_parallel_interfaces_aliases_and_duplicate_packets(tmp_path, monkeypatch):
    path = tmp_path / "multi.db"
    initialize_database(path)
    stop, barrier = Event(), Barrier(2, timeout=10)
    opened = []

    def resolve(name):
        adapter = "test-wifi" if name == "alias" else name

        def listener(**kwargs):
            assert not kwargs["promisc"]
            opened.append(adapter)
            return SimpleNamespace(name=adapter, closed=False, close=lambda: None)

        return SimpleNamespace(name=adapter, ips={4: ["192.0.2.1"]}, l2listen=lambda: listener)

    def sniff(**kwargs):
        send = kwargs["prn"]
        barrier.wait()
        send(decoded(IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=4000, dport=80)))
        barrier.wait()
        port = 1001 if kwargs["opened_socket"].name == "test-wifi" else 1002
        for _ in range(2):
            send(decoded(IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=port, dport=53)))
        barrier.wait()
        stop.set()

    monkeypatch.setattr(capture, "_interface", resolve)
    monkeypatch.setattr(capture, "sniff", sniff)
    monkeypatch.setattr(capture, "_driver_drops", lambda _: 3)
    stats = capture.run_capture(CaptureSettings(True, "test-wifi, alias,test-virtual", 12, False), path, stop)
    assert sorted(opened) == ["test-virtual", "test-wifi"]
    assert stats.driver_drops == 6 and stats.duplicates == 1
    assert stats.received_packets == 6 and stats.stored_packets == 5
    with connect(path) as db:
        assert tuple(db.execute("SELECT COUNT(*),SUM(packet_count),COUNT(DISTINCT interface) "
                                "FROM network_events").fetchone()) == (3, 5, 2)
        reports = [json.loads(row[0]) for row in db.execute(
            "SELECT detail FROM component_heartbeat WHERE component LIKE 'capture:%'")]
        assert len(reports) == 2 and sum(report["driver_drops"] for report in reports) == 6


def test_link_recovery_separates_sessions_and_refreshes_addresses(tmp_path, monkeypatch):
    path = tmp_path / "reconnect.db"
    initialize_database(path)
    stop, opened = Event(), []

    def open_listener(**kwargs):
        listener = SimpleNamespace(closed=False)
        listener.close = lambda: setattr(listener, "closed", True)
        opened.append(listener)
        return listener

    def resolve(name):
        ip = "192.0.2.2" if opened else "192.0.2.1"
        return SimpleNamespace(name="test-wired", ips={4: [ip]}, l2listen=lambda: open_listener)

    def sniff(**kwargs):
        kwargs["prn"](decoded(IP(src="192.0.2.1", dst="192.0.2.2") / TCP(flags="S"),
                              seconds=60 * len(opened)))
        if len(opened) == 1:
            raise OSError("lost link")
        stop.set()

    monkeypatch.setattr(capture, "_interface", resolve)
    monkeypatch.setattr(capture, "_RETRY_SECONDS", 0.001)
    monkeypatch.setattr(capture, "sniff", sniff)
    stats = capture.run_capture(CaptureSettings(True, "test-wired", 10, False), path, stop)
    assert stats.disconnects == stats.reconnects == 1 and stats.stored_packets == 2
    assert all(listener.closed for listener in opened)
    with connect(path) as db:
        assert [tuple(row) for row in db.execute(
            "SELECT first_direction,end_reason FROM connection_sessions ORDER BY first_seen_ms"
        )] == [("outbound", "disconnect"), ("inbound", "capture_stop")]


def test_burst_reserve_settings(tmp_path):
    """Old configs keep their explicit size. Zero turns the reserve off."""
    import yaml

    config = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8"))
    path = tmp_path / "settings.yaml"
    config["capture"].pop("burst_reserve")
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    assert load_settings(path).capture.queue_limit == config["capture"]["queue_capacity"]
    for value in (0, 500, 32768):
        config["capture"]["burst_reserve"] = value
        path.write_text(yaml.safe_dump(config), encoding="utf-8")
        assert load_settings(path).capture.queue_limit == config["capture"]["queue_capacity"] + value
    for value in (-1, True, 32769, 1.5):
        with pytest.raises(SettingsError):
            CaptureSettings(True, None, 4096, False, burst_reserve=value)


def test_stalled_writer_uses_bounded_reserve_in_capture_order(tmp_path, monkeypatch):
    """Hold the first commit while the listener fills all slots, then check drain and loss."""
    path = tmp_path / "busy.db"
    initialize_database(path)
    busy, resume, stop = Event(), Event(), Event()
    original = capture.store_observations
    batches = []

    def slow(*args, **kwargs):
        batches.append(len(args[3]))
        busy.set()
        assert resume.wait(10)
        original(*args, **kwargs)

    listener = SimpleNamespace(closed=False, close=lambda: None)
    iface = SimpleNamespace(name="test-burst", ips={4: ["192.0.2.1"]}, l2listen=lambda: lambda **kw: listener)

    def sniff(**kwargs):
        receive = kwargs["prn"]
        pkt = decoded(IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=40000, dport=123))
        try:
            receive(pkt)
            assert busy.wait(10)
            for port in range(40001, 41204):
                pkt[UDP].sport = port
                receive(pkt)
        finally:
            stop.set()
            resume.set()

    monkeypatch.setattr(capture, "_interface", lambda _: iface)
    monkeypatch.setattr(capture, "sniff", sniff)
    monkeypatch.setattr(capture, "store_observations", slow)
    stats = capture.run_capture(CaptureSettings(True, None, 200, False, burst_reserve=1000), path, stop)
    assert stats.received_packets == 1204 and stats.stored_packets == 1201 and stats.queue_drops == 3
    assert max(batches) > 256
    with connect(path) as db:
        assert [row[0] for row in db.execute("SELECT src_port FROM network_events ORDER BY id")] == list(
            range(40000, 41201))
        assert db.execute("SELECT COUNT(*) FROM connection_sessions").fetchone()[0] == 1201
        assert db.execute("SELECT SUM(packet_count) FROM traffic_totals").fetchone()[0] == 1201


@pytest.mark.parametrize("layer", [
    IP(src="192.0.2.1", dst="192.0.2.2")/TCP(sport=45222, dport=80, flags="SA", seq=123, ack=456,
                                           options=[("MSS",1460)])/Raw(b"GET /health HTTP/1.1\r\n\r\n"),
    IP(src="192.0.2.2", dst="192.0.2.1")/UDP(sport=53,dport=3000)/DNS(qd=DNSQR(qname="example.org")),
    IP(src="127.0.0.1",dst="127.0.0.1")/TCP(flags="S"),
    IPv6(src="2001:db8::1",dst="ff02::1")/UDP()/Raw(b"meta"),
    IPv6(src="2001:db8::2",dst="2001:db8::3")/TCP(flags="A")/Raw(b"data"),
])
def test_fast_learning_matches_scapy(layer):
    """Header-only decode preserves event time, direction, flags, sequence and size."""
    frame = decoded(capture.Ether(src="02:00:00:00:00:01",dst="02:00:00:00:00:02")/layer)
    local = {"192.0.2.1"}
    fast = capture._headers(frame.original,frame.time,local)
    assert fast is not None and fast == capture._observation(frame,local,network_only=True)
    assert not any((fast.http_method,fast.http_path,fast.tls_sni,fast.dns_query))


def test_driver_fallback_and_bounded_drain(monkeypatch):
    """Exercise readiness, ordinary headers, extension fallback and inactive driver."""
    ether = capture.Ether(src="02:00:00:00:00:01",dst="02:00:00:00:00:02")
    basic = bytes(ether/IP(src="192.0.2.1",dst="192.0.2.2")/TCP())
    extended = bytes(ether/IPv6(src="2001:db8::1",dst="2001:db8::2")/IPv6ExtHdrDestOpt()/UDP())
    assert capture._headers(basic[:38],75,set()) is None
    assert capture._headers(extended,75,set()) is None
    frames = iter([(capture.Ether,basic,75),(capture.Ether,extended,76),(None,None,None)])
    listener = SimpleNamespace(closed=False,pcap_fd=SimpleNamespace(remaining=False),
                               select=lambda *_: True,recv_raw=lambda: next(frames))
    assert capture._npcap_buffer(listener) == 0
    inbox = capture._Inbox(2,set(),capture.CaptureStats(),network_only=True)
    capture._drain_headers(listener,inbox,Event())
    assert inbox.stats.received_packets == 2 and inbox.stats.fast_packets == 1
    assert [inbox.queue.get_nowait().timestamp_ms for _ in range(2)] == [75000,76000]


def test_sliced_tcp_preserves_wire_and_sequence_length():
    """Truncated driver copies must preserve all metadata needed by the session tracker."""
    frame = decoded(capture.Ether(src="02:00:00:00:00:01",dst="02:00:00:00:00:02")/
                    IP(src="192.0.2.1",dst="192.0.2.2")/TCP(flags="PA")/Raw(b"x"*1460))
    raw = frame.original
    item = capture._headers(raw[:160], frame.time, set(), len(raw))
    assert item == capture._observation(frame, set(), network_only=True)
    assert item.size == 1514 and item.tcp_length == 1460
    assert capture._headers(raw[:45], frame.time, set(), len(raw)) is None
    assert capture._headers(raw[:160], frame.time, set(), len(raw)-1) is None


def test_metadata_batch_matches_serial_updates(tmp_path):
    """Many packets on the same tuple should update one flow per minute, atomically."""
    batch = [Observation(t,"192.0.2.1",1234,"192.0.2.2",443,"TCP",size,"outbound",flags)
             for t,size,flags in [(59999,80,2),(59998,120,2),(60000,120,16),(59999,130,18),(60001,100,17)]]
    expected = None
    for mode in ("serial", "batch"):
        path = tmp_path / (mode+".db")
        initialize_database(path)
        with connect(path) as db:
            replies = [False, False, True, True, True]
            if mode == "serial":
                for item, reply in zip(batch, replies):
                    store_observations(db,"host","if",[item],replies=[reply])
            else:
                store_observations(db,"host","if",batch,replies=replies)
            rows = [tuple(r) for r in db.execute("""SELECT first_seen_ms,last_seen_ms,packet_count,
                byte_count,tcp_flags,syn_count,reply_count FROM network_events ORDER BY id""")]
            assert tuple(db.execute("SELECT packet_count,byte_count FROM traffic_totals").fetchone()) == (5,550)
            if expected is None:
                expected = rows
            assert rows == expected and len(rows) == 2


def test_learning_backpressure_bounded_and_accounted(monkeypatch):
    """A brief wait recovers a slot. A completely stalled writer still reports a real drop."""
    inbox = capture._Inbox(1, set(), capture.CaptureStats(), network_only=True)
    item = Observation(0,"192.0.2.1",1,"192.0.2.2",2,"UDP",50,"inbound")
    inbox.receive(item)
    original = inbox.queue.put

    def drain_on_wait(value, block=True, timeout=None):
        if timeout is not None:
            assert 0 < timeout <= 0.01
            inbox.queue.get_nowait()
        original(value, block, timeout)

    monkeypatch.setattr(inbox.queue, "put", drain_on_wait)
    inbox.receive(item)
    assert inbox.stats.queue_waits == 1 and inbox.stats.queue_drops == 0
    monkeypatch.setattr(inbox.queue, "put", original)
    inbox.receive(item)
    assert inbox.stats.queue_waits == 2 and inbox.stats.queue_drops == 1
    assert inbox.queue.qsize() == 1
