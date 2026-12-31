"""Offline dashboard behaviour, tested without starting a web server."""

import csv
from io import StringIO
from pathlib import Path
import sys

import pytest
from streamlit.testing.v1 import AppTest

from netsentry import demo_run as demo, demo_view as view
from scripts import prepare_demo as prep


def test_cursor_pause_and_speed_invariance():
    for rate in view.SPEEDS:
        state = view.reset("example")
        state.update(tick=0, speed=rate)
        view.advance(state, 60/rate, 120)
        assert state["cursor"] == pytest.approx(60)
        state["tick"] = None
        view.advance(state, 100, 120)
        assert state["cursor"] == pytest.approx(60)
        state["tick"] = 100
        view.advance(state, 220, 120)
        assert state["cursor"] == 120 and state["tick"] is None


@pytest.mark.parametrize("source", demo.SOURCES)
def test_no_later_measurements_in_exports(source):
    label = demo.SOURCES[source]
    frame = dict(t=0, counts=[1,3,150,0,1], vote=.12, issued=False, call=None, anomaly=.36)
    event = dict(kind="port_scan", at=800, ready=120000, score=91, support=15)
    evidence = dict(frames=[frame, dict(frame,t=60000)], events=[event])
    assert view.visible(evidence, 0) == ([], [])
    frames, events = view.visible(evidence, 60000)
    assert len(frames) == 1 and "score" not in events[0] and "support" not in events[0]
    assert view.visible(evidence, 120000)[1] == [event]
    exported = view.export(label, frames, events)
    assert "91" not in exported
    for row in csv.DictReader(StringIO(exported)):
        assert None not in row
        for key, value in row.items():
            if value and key != "finding":
                assert value.startswith(label)
    assert all(row["value"].startswith(label) for row in demo.labelled(source, {"forecast":{"n": 5}}))


def test_dashboard_walkthrough_and_fresh_recompute(tmp_path, monkeypatch):
    """Check routing, the real recompute, a feature breakdown and a display-only rollback."""
    monkeypatch.setattr(prep, "ROOT", tmp_path)
    monkeypatch.setattr(sys, "argv", ["dashboard.py", "--demo"])
    # Fail on any import of the authenticated service or firewall adapter from the demo route.
    for module in ("netsentry.api", "netsentry.prevention"):
        monkeypatch.setitem(sys.modules, module, None)
    seen = []
    real = demo.detect.run_detection

    def observe(path, **kwargs):
        assert path.is_relative_to(tmp_path / ".demo")
        seen.append(path)
        return real(path, **kwargs)

    monkeypatch.setattr(demo.detect, "run_detection", observe)
    path = Path(view.__file__).with_name("dashboard.py")
    app = AppTest.from_file(str(path), default_timeout=180).run()

    def click(label):
        next(b for b in app.button if b.label == label).click().run()
        assert not app.exception and not app.error

    def check_status(expected):
        assert app.get("progress")[0].proto.text.endswith(f"· {expected}")

    def check_research(label):
        assert any(label in item.proto.body and "demo-label" in item.proto.body for item in app.get("html"))
        assert any(label in item.value for item in app.caption)
        text = "\n".join(item.value for item in app.markdown)
        assert "Not validated. The system abstains." in text
        assert "fitted on synthetic sessions only" in text
        assert "400/400" in text and "2/236" in text
        for source, count in zip(demo.SOURCES.values(), ("0/56", "0/21", "0/10"), strict=True):
            assert any(source in row and count in row for row in text.splitlines())
        assert "labelled scan episodes" in text
        assert "forest vote" not in text and "Confirmed" not in text
        assert not any(m.label == "Warnings issued" for m in app.metric)

    assert not app.exception and not app.error
    check_status("Ready")
    check_research("SIMULATION · Synthetic")
    next(x for x in app.selectbox if x.label == "Scenario").select("multi_stage").run()
    assert app.session_state["play"]["label"].startswith("SIMULATION · Synthetic")
    check_status("Ready")
    click("Start")
    check_status("Playing")
    app.session_state["play"]["tick"] -= 51
    click("Pause")
    check_status("Paused")
    check_research("SIMULATION · Synthetic · multi_stage")
    assert app.session_state["play"]["tick"] is None
    click("Explain score")
    assert any("Median" in m.value for m in app.markdown)
    click("SIMULATED · Approve preview")
    assert app.session_state["play"]["approved"]
    click("SIMULATED · Roll back")
    assert app.session_state["play"]["approved"] is None
    old = len(seen)
    click("Recompute")
    assert len(seen) == old + 1 and len(set(seen)) == len(seen)
    assert "Matched" in app.success[0].value
    click("Reset")
    check_status("Ready")
    assert app.session_state["play"]["cursor"] == 0 and not app.metric
    app.radio[0].set_value("Replay").run()
    check_research("REPLAY · Kali lab recordings")
    assert "REPLAY · Kali lab recordings" in app.error[0].value
    assert "timeline" not in app.session_state
    next(x for x in app.selectbox if x.label == "Source").select("cicids2017").run()
    check_research("REPLAY · CIC-IDS2017")
    assert "REPLAY · CIC-IDS2017" in app.error[0].value
    assert not app.exception
    assert not (tmp_path / "data").exists()


def test_replay_inputs_do_not_get_synthetic_provenance(tmp_path, monkeypatch):
    """Pass approved-shaped, fictional public metadata through the full offline path."""
    monkeypatch.setattr(prep, "ROOT", tmp_path)
    monkeypatch.setattr(demo.public, "MONITORED_IP", "192.0.2.2")
    folder = tmp_path / ".demo/cicids2017"
    folder.mkdir(parents=True)
    with (folder / "flows.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(demo.dataset_sources.COLUMNS)
        writer.writerow([1499158440000, "192.0.2.1", 40000, "192.0.2.3", 80, 6,
                         "inbound", 1, 60, 1, 500, "PortScan", "port_scan",
                         next(iter(demo.dataset_sources.FILES)), 100, 0])
        for i in range(20):
            writer.writerow([1499158440000+i*60000, "192.0.2.1", 40000, "192.0.2.2", 80, 6,
                             "inbound", 3, 200, 1, 500, "BENIGN", "benign",
                             next(iter(demo.dataset_sources.FILES)), i+2, 0])
    timeline = demo.playback("cicids2017", "Session 1")
    assert not next(demo.cic()).positives["port_scan"]
    assert timeline["label"].startswith("REPLAY · CIC-IDS2017")
    assert timeline == demo.playback("cicids2017", "Session 1")
    assert view.recompute("cicids2017", "Session 1", timeline, timeline["frames"][-1]["t"]+60000)[0]
    assert not list(folder.glob("*.sqlite*"))
