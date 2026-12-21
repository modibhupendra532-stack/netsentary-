"""Turn captured flows into alerts while collection is still running."""

import logging
from pathlib import Path
from threading import Event, Thread
from time import monotonic, time_ns

from .correlate import CorrelationError, correlate_events
from .database import set_priority
from .baseline import rebuild_host_baseline
from .detect import DetectionError, run_live_detection
from .features import FeatureError, build_feature_vectors
from .forecast import ForecastError, run_forecasting
from .health import Heartbeat
from .risk import RiskError, run_risk_scoring


LOG = logging.getLogger(__name__)
INTERVAL_SECONDS = 1
SLOW_PASS_SECONDS = 3.0
STALL_WARN_SECONDS = 1.0
OVERLAP_MS = 15_000


def live_pass(path: Path, correlation_seconds: int, since_ms: int) -> int:
    """Correlate, build features and detect for flows seen since since_ms."""
    marks = [monotonic()]
    correlate_events(path, correlation_seconds, since_ms=since_ms)
    marks.append(monotonic())
    build_feature_vectors(path, correlation_seconds=correlation_seconds, since_ms=since_ms)
    marks.append(monotonic())
    rebuild_host_baseline(path, since_ms)
    inserted = run_live_detection(path, since_ms)
    marks.append(monotonic())
    # Scores of new and escalated alerts are refreshed in the same pass, so the dashboard never shows
    # a bare detector score that a later batch run would change.
    run_risk_scoring(path)
    marks.append(monotonic())
    total = marks[-1] - marks[0]
    if total > SLOW_PASS_SECONDS:
        # A slow pass delays every alert by about its own length, so say where the time went.
        LOG.warning("Slow live pass %.1fs (correlate %.1fs, features %.1fs, detect %.1fs, risk %.1fs)", total,
                    marks[1] - marks[0], marks[2] - marks[1], marks[3] - marks[2], marks[4] - marks[3])
    return inserted


def _watch_stalls(stop: Event) -> None:
    """Report when every Python thread was starved, for example by heavy packet parsing."""
    while not stop.wait(0.2):
        late = monotonic()
        stop.wait(0.2)
        overshoot = monotonic() - late - 0.2
        if overshoot >= STALL_WARN_SECONDS:
            LOG.warning("Process stalled for %.1fs (CPU or interpreter contention)", overshoot)


def follow_forecasts(path: Path, forecasting, labels: Path | None, stop: Event) -> None:
    """Refresh forecasts and the risk scores that use them while collection runs.

    Forecasting trains on the whole history, so each run is timed. The worker then waits at least
    ten times as long as the run took, which keeps it from competing with the alert pass as data grows.
    """
    wait = forecasting.live_interval_seconds
    while not stop.wait(wait):
        started = monotonic()
        try:
            stats = run_forecasting(path, sequence_length=forecasting.sequence_length,
                                    horizon_seconds=forecasting.horizon_seconds, labels=labels,
                                    asset_sensitivity=forecasting.asset_sensitivity, live=True,
                                    model_dir=getattr(forecasting, "model_dir", None),
                                    retrain_minutes=getattr(forecasting, "retrain_minutes", None))
            run_risk_scoring(path)
            LOG.info("Live forecast: hosts=%d next_events=%d horizon_risks=%d active=%d", stats.hosts,
                     stats.next_events, stats.horizon_risks, stats.active)
        except (ForecastError, RiskError) as exc:
            LOG.warning("Live forecast will retry: %s", exc)
        except Exception:
            LOG.exception("Live forecast failed unexpectedly and will retry")
        took = monotonic() - started
        wait = max(forecasting.live_interval_seconds, 10 * took)
        if took > forecasting.live_interval_seconds:
            LOG.warning("Live forecast took %.1fs, so the next one waits %.0fs", took, wait)


def follow_alerts(path: Path, correlation_seconds: int, stop: Event) -> None:
    """Repeat live passes until stopped. A failed pass is retried over the same range."""
    set_priority(True)  # Alert work goes ahead of bulk telemetry writers.
    heartbeat = Heartbeat(path, "analyzer")
    heartbeat.start()
    try:
        Thread(target=_watch_stalls, args=(stop,), name="netsentry-watchdog", daemon=True).start()
        done_ms = time_ns() // 1_000_000
        finished = False
        while not finished:
            # One more pass runs after stop, so the last captured flows are not left out.
            finished = stop.wait(INTERVAL_SECONDS)
            started_ms, clock = time_ns() // 1_000_000, monotonic()
            try:
                inserted = live_pass(path, correlation_seconds, done_ms - OVERLAP_MS)
            except (CorrelationError, FeatureError, DetectionError, RiskError) as exc:
                LOG.warning("Live pass will retry: %s", exc)
                continue
            except Exception:
                LOG.exception("Live pass failed unexpectedly and will retry")
                continue
            done_ms = started_ms
            if inserted:
                LOG.warning("LIVE ALERT: %d new alert(s). Check the dashboard.", inserted)
            LOG.debug("Live pass took %.2fs", monotonic() - clock)
    finally:
        heartbeat.stop()
        set_priority(False)
