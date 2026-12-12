"""Analyzer mode must launch its periodic retention worker."""

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import run_netsentry


class ImmediateStopEvent:
    def __init__(self):
        self.stopped = False

    def set(self):
        self.stopped = True

    def is_set(self):
        return self.stopped

    def wait(self, _timeout=None):
        self.set()
        return True


def test_analyze_mode_starts_retention_worker(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(run_netsentry, "Event", ImmediateStopEvent)
    monkeypatch.setattr(run_netsentry, "follow_retention",
                        lambda path, stop: calls.append(("retention", path)))
    monkeypatch.setattr(run_netsentry, "follow_alerts",
                        lambda path, interval, stop: calls.append(("alerts", path, interval)))
    settings = SimpleNamespace(
        database=SimpleNamespace(path=tmp_path / "analyzer.db"),
        correlation=SimpleNamespace(window_seconds=5),
    )

    assert run_netsentry._run_analyze(settings, forecast=False, labels=None) == 0
    assert ("retention", settings.database.path) in calls
    assert ("alerts", settings.database.path, 5) in calls
