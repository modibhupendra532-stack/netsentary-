"""Turn captured flows into alerts while collection is still running."""

import logging
from pathlib import Path
from threading import Event
from time import monotonic, time_ns

from .correlate import CorrelationError, correlate_events
from .detect import DetectionError, run_live_detection
from .features import FeatureError, build_feature_vectors


LOG = logging.getLogger(__name__)
INTERVAL_SECONDS = 2
OVERLAP_MS = 15_000


def live_pass(path: Path, correlation_seconds: int, since_ms: int) -> int:
    """Correlate, build features and detect for flows seen since since_ms."""
    correlate_events(path, correlation_seconds, since_ms=since_ms)
    build_feature_vectors(path, correlation_seconds=correlation_seconds, since_ms=since_ms)
    return run_live_detection(path, since_ms)


def follow_alerts(path: Path, correlation_seconds: int, stop: Event) -> None:
    """Repeat live passes until stopped. A failed pass is retried over the same range."""
    done_ms = time_ns() // 1_000_000
    finished = False
    while not finished:
        # One more pass runs after stop, so the last captured flows are not left out.
        finished = stop.wait(INTERVAL_SECONDS)
        started_ms, clock = time_ns() // 1_000_000, monotonic()
        try:
            inserted = live_pass(path, correlation_seconds, done_ms - OVERLAP_MS)
        except (CorrelationError, FeatureError, DetectionError) as exc:
            LOG.warning("Live pass will retry: %s", exc)
            continue
        except Exception:
            LOG.exception("Live pass failed unexpectedly and will retry")
            continue
        done_ms = started_ms
        if inserted:
            LOG.warning("LIVE ALERT: %d new alert(s). Check the dashboard.", inserted)
        LOG.debug("Live pass took %.2fs", monotonic() - clock)
