"""Transport state, storage and packet accounting checks on isolated databases."""

import sqlite3
import sys
from dataclasses import replace
from pathlib import Path
from threading import Event

import pytest
from scapy.all import IP, IPv6, TCP, UDP, Raw
from scapy.layers.inet6 import IPv6ExtHdrDestOpt, IPv6ExtHdrFragment

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry import capture
from netsentry.database import connect, initialize_database
from netsentry.maintenance import purge_expired
from netsentry.storage import Observation, store_observations
from netsentry.tracking import ConnectionTracker


def frame(flags, seq=100, ack=0, *, reverse=False, stamp=59_990, body=b""):
    """Decode real wire headers offline with local endpoint on the initiating side."""
    src, dst = ("2001:db8::1", 41110), ("2001:db8::2", 443)
    if reverse:
        src, dst = dst, src
    packet = IPv6(src=src[0], dst=dst[0]) / IPv6ExtHdrDestOpt() / TCP(
        sport=src[1], dport=dst[1], flags=flags, seq=seq, ack=ack)
    if body:
        packet /= Raw(body)
    packet = IPv6(bytes(packet))
    packet.time = stamp / 1000
    return packet


def observed(*args, **kwargs) -> Observation:
    return capture._observation(frame(*args, **kwargs), {"2001:db8::1"})


def test_handshake_cross_minute_and_fin(tmp_path):
    path = tmp_path / "state.db"
    initialize_database(path)
    inbox = capture._Inbox(20, {"2001:db8::1"}, capture.CaptureStats())
    for packet in (
        frame("S"), frame("S"), frame("SA", 240, 101, reverse=True),
        frame("A", 101, 241, stamp=60000), frame("A", 101, 241, stamp=60001),
        frame("PA", 241, 101, reverse=True, stamp=60010, body=b"private-payload"),
        frame("PA", 241, 101, reverse=True, stamp=60011, body=b"private-payload"),
        frame("FA", 101, 256, stamp=60020), frame("FA", 256, 102, reverse=True, stamp=60040),
        frame("A", 102, 257, stamp=60050),
    ):
        inbox.receive(packet)
    done, failed = Event(), Event()
    done.set()
    capture._write_flows(inbox, path, "host", "wired", done, failed)
    assert not failed.is_set() and inbox.stats.stored_packets == 10
    with connect(path) as db:
        session, = db.execute("SELECT * FROM connection_sessions")
        assert (session["initiator_basis"], session["first_direction"]) == ("syn", "outbound")
        assert (session["forward_packets"], session["reverse_packets"]) == (6, 4)
        assert session["handshake_complete"] and session["duration_ms"] == 60
        assert session["suspected_retransmissions"] == 2
        assert (session["state"], session["end_reason"]) == ("closed", "fin")
        assert tuple(db.execute("SELECT count(*),sum(reply_count),sum(packet_count) FROM network_events"
                                ).fetchone()) == (4, 4, 10)
        dump = "\n".join(db.iterdump())
        assert "private-payload" not in dump and "tcp_seq" not in dump and "tcp_ack" not in dump
    assert purge_expired(path, now_ms=100 * 86400000)["connection_sessions"] == 1


def test_missed_handshake_wrong_ack_wrap_reset_and_tuple_reuse():
    tracker = ConnectionTracker()
    assert not tracker.observe(observed("SA", 10, 101, reverse=True))
    partial, = tracker.updates()
    assert partial.state == "partial" and partial.syn_seq is None
    tracker.observe(observed("S", 0xFFFFFFFF))
    assert partial.end_reason == "reused"
    assert not tracker.observe(observed("SA", 20, 1, reverse=True))
    assert tracker.observe(observed("SA", 20, 0, reverse=True))
    tracker.observe(observed("A", 1, 21))
    active, = tracker.active.values()
    assert not active.handshake and active.state == "syn_ack"
    tracker.observe(observed("A", 0, 21))
    assert active.handshake
    assert tracker.observe(observed("SA", 20, 0, reverse=True))
    assert active.state == "established"
    tracker.observe(observed("FA", 0, 21))
    assert active.state == "closing"
    tracker.observe(observed("R", 21, reverse=True))
    assert active.state == "reset" and active.end_reason == "rst"
    tracker.observe(observed("S", 20, reverse=True))
    new, = tracker.active.values()
    assert new is not active and new.direction == "inbound"
    tracker.expire(new.last_ms + 30000)
    assert new.end_reason == "timeout" and new.state == "syn_sent"
    assert not tracker.active


def test_reset_response_and_unrelated_packets_advancing_clock():
    tracker = ConnectionTracker()
    tracker.observe(observed("S"))
    assert tracker.observe(observed("RA", 90, 101, reverse=True))
    tracker.observe(observed("S", 105))
    tracker.observe(Observation(100000, "192.0.2.1", None, "192.0.2.2", None, "ICMP", 40, "inbound"))
    assert not tracker.active
    assert [s.end_reason for s in tracker.updates()] == ["rst", "timeout"]


def test_multicast_direction_and_scoped_addresses(monkeypatch):
    from types import SimpleNamespace
    import socket

    addr = SimpleNamespace(family=socket.AF_INET6, address="fe80::1%7")
    monkeypatch.setattr(capture.psutil, "net_if_addrs", lambda: {"scoped": [addr]})
    local = capture._local_ips(SimpleNamespace(name="scoped"))
    assert local == {"fe80::1"}
    for src, expected in (("fe80::1", "outbound"), ("fe80::2", "inbound")):
        pkt = IPv6(src=src, dst="ff02::fb") / UDP()
        assert capture._observation(IPv6(bytes(pkt)), local).direction == expected


def test_udp_expiry_late_packet_and_bounded_memory():
    tracker = ConnectionTracker(2)
    first = Observation(2000, "192.0.2.1", 5001, "192.0.2.2", 443, "UDP", 100, "outbound")
    assert not tracker.observe(first)
    assert tracker.observe(Observation(3000, first.dst_ip, 443, first.src_ip, 5001, "UDP", 50, "inbound"))
    tracker.observe(replace(first, timestamp_ms=1900))
    session, = tracker.updates()
    assert (session.first_ms, session.last_ms, session.state) == (1900, 3000, "bidirectional")
    tracker.observe(replace(first, timestamp_ms=33000))
    assert session.end_reason == "timeout"
    for port in range(6001, 6010):
        tracker.observe(replace(first, src_port=port, timestamp_ms=33000))
    assert len(tracker.active) == 2
    assert sum(s.end_reason == "evicted" for s in tracker.updates()) == 8
    tracker.finish("disconnect")
    assert [s.end_reason for s in tracker.updates()] == ["disconnect", "disconnect"]


def test_mapped_ipv6_and_noninitial_fragments():
    packet = IPv6(src="::ffff:192.0.2.1", dst="::ffff:192.0.2.2") / UDP()
    item = capture._observation(IPv6(bytes(packet)), {"192.0.2.1"})
    assert (item.src_ip, item.dst_ip, item.direction) == ("192.0.2.1", "192.0.2.2", "outbound")
    tracker = ConnectionTracker()
    for packet in (IP(src="192.0.2.1", dst="192.0.2.2", proto=6, frag=10) / Raw(b"x" * 24),
                   IPv6(src="::1", dst="::1") / IPv6ExtHdrFragment(nh=17, offset=3) / Raw(b"x" * 24)):
        item = capture._observation(type(packet)(bytes(packet)), set())
        assert item.src_port is None and not tracker.observe(item)
    assert not tracker.active


def test_locked_writer_reuses_counts_and_session_ids(tmp_path, monkeypatch):
    path = tmp_path / "retry.db"
    initialize_database(path)
    calls = []

    def busy_once(*args, **kwargs):
        calls.append(kwargs["sessions"][0].session_id)
        if len(calls) == 1:
            raise sqlite3.OperationalError("locked")
        store_observations(*args, **kwargs)

    monkeypatch.setattr(capture, "store_observations", busy_once)
    monkeypatch.setattr(capture, "sleep", lambda _: None)
    inbox = capture._Inbox(400, set(), capture.CaptureStats())
    for _ in range(300):
        inbox.receive(frame("A"))
    done, failed = Event(), Event()
    done.set()
    capture._write_flows(inbox, path, "host", "wifi", done, failed)
    assert not failed.is_set() and len(calls) == 3 and len(set(calls)) == 1
    with connect(path) as db:
        assert db.execute("SELECT forward_packets FROM connection_sessions").fetchone()[0] == 300
        assert db.execute("SELECT packet_count FROM network_events").fetchone()[0] == 300


def test_session_failure_rolls_back_flow(tmp_path):
    path = tmp_path / "atomic.db"
    initialize_database(path)
    tracker = ConnectionTracker()
    item = observed("S")
    tracker.observe(item)
    with connect(path) as db:
        db.execute("""CREATE TRIGGER abort_session BEFORE INSERT ON connection_sessions
                      BEGIN SELECT RAISE(ABORT, 'reject session'); END""")
        with pytest.raises(sqlite3.IntegrityError):
            store_observations(db, "host", "wifi", [item], sessions=tracker.updates())
        assert not db.execute("SELECT * FROM network_events").fetchall()
