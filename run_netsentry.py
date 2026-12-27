"""Initialize NetSentry and optionally collect network flows and host telemetry."""

import argparse
import json
import logging
import os
import time
import signal
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Event

# Direct execution from a source checkout uses the project-local src package.
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from netsentry import monitoring_status, prevention
from netsentry.correlate import CorrelationError, build_sequences, correlate_events, follow_correlations
from netsentry.database import initialize_database, storage_usage
from netsentry.detect import DetectionError, run_detection
from netsentry.features import FeatureError, build_feature_vectors
from netsentry.forecast import ForecastError, run_forecasting
from netsentry.health import health_report
from netsentry.live import follow_alerts, follow_forecasts
from netsentry.maintenance import follow_retention, purge_expired
from netsentry.risk import RiskError, run_risk_scoring
from netsentry import tuning
from netsentry.settings import CaptureSettings, HostSettings, Settings, SettingsError, load_settings


def _capture(settings: CaptureSettings, path: Path, stop: Event) -> None:
    """Run the optional Scapy collector and print its shutdown counters."""
    try:
        from netsentry.capture import CaptureError, run_capture
    except ImportError:
        raise RuntimeError("Capture unavailable. Install Scapy in this Python environment.") from None
    try:
        stats = run_capture(settings, path, stop)
    except CaptureError as exc:
        raise RuntimeError(f"Capture failed: {exc}") from None
    print(f"Capture stopped | stored_packets={stats.stored_packets} "
          f"queue_drops={stats.queue_drops} malformed_packets={stats.malformed_packets} "
          f"driver_drops={stats.driver_drops} duplicates={stats.duplicates} "
          f"disconnects={stats.disconnects} reconnects={stats.reconnects}")


def _host(settings: HostSettings, path: Path, stop: Event) -> None:
    """Run the optional psutil collector and report committed observation counts."""
    try:
        from netsentry.host import HostError, run_host
    except ImportError:
        raise RuntimeError("Host telemetry unavailable. Install psutil in this Python environment.") from None
    try:
        stats = run_host(settings, path, stop)
    except HostError as exc:
        raise RuntimeError(f"Host telemetry failed: {exc}") from None
    print(f"Host stopped | polls={stats.polls} processes={stats.processes} sockets={stats.sockets} "
          f"discovery_polls={stats.discovery_polls} lifecycle_events={stats.lifecycle_events} "
          f"network_counters={stats.counters} queue_drops={stats.queue_drops} "
          f"restricted={stats.restricted} vanished={stats.vanished} read_errors={stats.read_errors}")


def _reconcile(settings: Settings, *, features: bool = False) -> int:
    """Replay all stored inputs and report complete per-host sequence windows."""
    path, length = settings.database.path, settings.forecasting.sequence_length
    try:
        stats = correlate_events(path, settings.correlation.window_seconds)
        count = sum(1 for _ in build_sequences(path, length))
    except CorrelationError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"Correlation | matched={stats.matched} unresolved={stats.unresolved} "
          f"inserted={stats.inserted} updated={stats.updated} sequences={count} length={length}")
    rate = "n/a" if stats.match_percent is None else f"{stats.match_percent:.2f}%"
    print(f"Attribution | eligible={stats.eligible} matched_of_eligible={rate} "
          + " ".join(f"{reason}={count}" for reason, count in sorted(stats.reasons.items())))
    if features:
        try:
            vectors = build_feature_vectors(path, correlation_seconds=settings.correlation.window_seconds)
        except FeatureError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        print(f"Features | inserted={vectors.inserted} updated={vectors.updated} unchanged={vectors.unchanged}")
    return 0


def _finish(settings: Settings, *, reconcile: bool, features: bool, detect: bool,
            forecast: bool, labels: Path | None, risk: bool) -> int:
    """Run requested batch stages after capture or against saved inputs."""
    if reconcile and _reconcile(settings, features=features):
        return 1
    if detect:
        try:
            stats = run_detection(settings.database.path, rules=settings.detection.rules_enabled,
                                  anomaly=settings.detection.anomaly_model_enabled)
        except DetectionError as exc:
            print(f"Detection failed: {exc}", file=sys.stderr)
            return 1
        print(f"Detection | vectors={stats.vectors} model_scored={stats.model_scored} active={stats.active} "
              f"inserted={stats.inserted} updated={stats.updated} unchanged={stats.unchanged} withdrawn={stats.withdrawn}")
    if forecast:
        config = settings.forecasting
        try:
            stats = run_forecasting(settings.database.path, sequence_length=config.sequence_length,
                                    horizon_seconds=config.horizon_seconds, labels=labels,
                                    asset_sensitivity=config.asset_sensitivity,
                                    model_dir=config.model_dir,
                                    retrain_minutes=config.retrain_minutes)
        except ForecastError as exc:
            print(f"Forecasting failed: {exc}", file=sys.stderr)
            return 1
        print(f"Forecast | hosts={stats.hosts} next_events={stats.next_events} horizon_risks={stats.horizon_risks} "
              f"active={stats.active} inserted={stats.inserted} updated={stats.updated} "
              f"unchanged={stats.unchanged} withdrawn={stats.withdrawn}")
    if risk or detect or forecast:
        try:
            risk_stats = run_risk_scoring(settings.database.path)
        except RiskError as exc:
            print(f"Risk scoring failed: {exc}", file=sys.stderr)
            return 1
        print(f"Risk | anchors={risk_stats.anchors} inserted={risk_stats.inserted} updated={risk_stats.updated} "
              f"unchanged={risk_stats.unchanged} withdrawn={risk_stats.withdrawn}")
    return 0


def _prevention(args: argparse.Namespace, settings: Settings) -> int:
    """Run the local operator command or continuously reconcile approved requests."""
    path, policy = settings.database.path, settings.prevention
    command, request = args.prevention, args.request_id
    try:
        if command == "report":
            from netsentry.prevention_review import report
            result = report(settings)
            print(json.dumps(result,indent=2))
            return int(result["status"] != "ok")
        elif command == "emergency-stop":
            result = prevention.emergency_stop(path,policy)
            print(json.dumps(result,indent=2))
            return int(bool(result["outstanding"]) or not result["stopped"])
        elif command == "release-stop":
            prevention.release_stop(path)
            print("Stop released. No control was applied by this command.")
        elif command in ("false-block","justified"):
            prevention.record_outcome(path,request,command.replace("-","_"))
            print("Outcome recorded for request",request)
        elif command == "watch":
            while True:
                current = load_settings(args.config)
                if current.database.path != path:
                    raise prevention.PreventionError("Database path changed. Restart the prevention watcher.")
                try:
                    ids = prevention.plan(path, current.prevention)
                except prevention.PreventionError as exc:
                    logging.error("Prevention planning failed: %s", exc)
                    ids = []
                try:
                    changed = prevention.reconcile(path, current.prevention)
                    if ids or changed:
                        print(f"Prevention | decisions={ids} transitions={changed}", flush=True)
                except prevention.PreventionError as exc:
                    logging.error("Prevention reconciliation failed: %s", exc)
                time.sleep(3)
        elif command == "decide":
            print("New prevention request IDs", prevention.plan(path, policy))
        elif command == "audit":
            print(json.dumps(prevention.audit(path, request), indent=2))
        elif command in ("approve", "deny"):
            print(prevention.review(path, request, policy, approve=command == "approve"))
        elif command == "execute":
            try:
                state = prevention.execute(path, request, policy)
                print(state, flush=True)
                # Keep this single-request CLI alive to remove the policy at its deadline.
                while state == "applied":
                    root, *events = prevention.audit(path, request)
                    remaining = root["expires_at_ms"] / 1000 - time.time()
                    if remaining <= 0 or events[-1]["status"] != "applied":
                        break
                    time.sleep(min(3, remaining))
                    state = prevention.check_applied(path, request, load_settings(args.config).prevention)
            finally:
                last = prevention.audit(path, request)[-1]["status"]
                if last in ("applied", "applying", "apply_failed", "reverting", "rollback_failed"):
                    print(prevention.rollback(path, request, policy), flush=True)
        elif command == "rollback":
            print(prevention.rollback(path, request, policy))
    except KeyboardInterrupt:
        return 0
    except (prevention.PreventionError, SettingsError, sqlite3.Error, ValueError, OSError) as exc:
        print(f"Prevention failed: {exc}", file=sys.stderr)
        return 1
    return 0


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI options and reject combinations that cross process responsibilities."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="Path to a NetSentry YAML configuration")
    parser.add_argument("--capture", action="store_true", help="Start live network capture")
    parser.add_argument("--interface", action="append",
                        help="Scapy adapter name. Repeat for simultaneous capture (implies --capture)")
    parser.add_argument("--live", action="store_true", help="Raise rule alerts while capture runs (implies --capture)")
    parser.add_argument("--collect", action="store_true", help="Run network capture and host telemetry only")
    parser.add_argument("--analyze", action="store_true", help="Run live correlation, features, detection and risk only")
    parser.add_argument("--host", action="store_true", help="Start live process, socket and network I/O polling")
    parser.add_argument("--correlate", action="store_true", help="Match saved flows and build event sequences")
    parser.add_argument("--features", action="store_true", help="Reconcile and build SQLite feature vectors")
    parser.add_argument("--detect", action="store_true", help="Run detection on stored feature vectors")
    parser.add_argument("--forecast", action="store_true", help="Forecast from saved feature vectors")
    parser.add_argument("--forecast-labels", type=Path, help="Annotated recordings JSON (implies --forecast)")
    parser.add_argument("--risk", action="store_true", help="Score existing detection and forecast outputs")
    parser.add_argument("--health", action="store_true", help="Read coverage, interruptions, disk and heartbeats")
    parser.add_argument("--prevention", choices=("decide", "watch", "audit", "approve", "deny", "execute",
                        "rollback", "report", "emergency-stop", "release-stop", "false-block", "justified"))
    parser.add_argument("--request-id", type=int, help="Root prevention request ID from the audit trail")
    args = parser.parse_args(argv)
    if args.interface:
        args.interface = ",".join(args.interface)
    if args.health and any((args.capture, args.interface, args.live, args.collect, args.analyze, args.host,
                            args.correlate, args.features, args.detect, args.forecast, args.forecast_labels,
                            args.risk, args.prevention, args.request_id)):
        parser.error("--health cannot be combined with collection, analysis or prevention options")
    if args.collect and args.analyze:
        parser.error("--collect and --analyze cannot be used together")
    if args.collect and args.interface is None:
        parser.error("--collect requires --interface")
    if args.analyze and (args.interface is not None or args.capture or args.host):
        parser.error("--analyze cannot be combined with --interface, --capture or --host")
    if (args.collect or args.analyze) and args.live:
        parser.error("--live cannot be combined with --collect or --analyze")
    if args.collect and (args.correlate or args.features or args.detect or args.forecast
                         or args.forecast_labels is not None or args.risk or args.prevention):
        parser.error("--collect runs collectors only; remove analysis and prevention options")
    if args.analyze and (args.correlate or args.features or args.detect or args.risk or args.prevention):
        parser.error("--analyze runs its live analysis loops; remove batch and prevention options")
    needs_id = args.prevention in ("audit", "approve", "deny", "execute", "rollback","false-block","justified")
    if needs_id != (args.request_id is not None) or (args.request_id is not None and args.request_id <= 0):
        parser.error("Supply a positive --request-id only for per-request prevention commands")
    if args.prevention in ("emergency-stop","release-stop","report","false-block","justified") and any(
            (args.capture,args.host,args.interface,args.live,args.correlate,args.features,args.detect,
             args.forecast,args.forecast_labels,args.risk)):
        parser.error("Run safety controls and reports separately from capture and analysis")
    return args


def _run_collect(settings: Settings, interface: str) -> int:
    """Run the capture and host writers without analysis workers."""
    path = settings.database.path
    config = replace(settings.capture, interface=interface)
    sys.setswitchinterval(0.0005)
    stop = Event()
    previous_term = signal.signal(signal.SIGTERM, lambda *_: stop.set())
    previous_int = signal.signal(signal.SIGINT, lambda *_: stop.set())
    try:
        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="netsentry") as pool:
            host = pool.submit(_host, settings.host_collection, path, stop)
            host.add_done_callback(lambda _: stop.set())
            try:
                _capture(config, path, stop)
            finally:
                stop.set()
                host.result()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGINT, previous_int)
        signal.signal(signal.SIGTERM, previous_term)
    return 0


def _run_analyze(settings: Settings, *, forecast: bool, labels: Path | None) -> int:
    """Run analysis workers and restart either loop if an unexpected failure escapes."""
    path, interval = settings.database.path, settings.correlation.window_seconds
    stop = Event()
    previous_term = signal.signal(signal.SIGTERM, lambda *_: stop.set())
    previous_int = signal.signal(signal.SIGINT, lambda *_: stop.set())
    workers = {}
    try:
        with ThreadPoolExecutor(max_workers=3, thread_name_prefix="netsentry-analysis") as pool:
            workers["retention"] = pool.submit(follow_retention, path, stop)
            workers["alerts"] = pool.submit(follow_alerts, path, interval, stop)
            if forecast:
                workers["forecasts"] = pool.submit(
                    follow_forecasts, path, settings.forecasting, labels, stop)
            while not stop.wait(0.25):
                for name, worker in tuple(workers.items()):
                    if worker.done():
                        try:
                            worker.result()
                        except Exception:
                            logging.exception("Live %s loop stopped unexpectedly; restarting", name)
                        if not stop.is_set():
                            if name == "retention":
                                workers[name] = pool.submit(follow_retention, path, stop)
                            elif name == "alerts":
                                workers[name] = pool.submit(follow_alerts, path, interval, stop)
                            else:
                                workers[name] = pool.submit(
                                    follow_forecasts, path, settings.forecasting, labels, stop)
    except KeyboardInterrupt:
        stop.set()
    finally:
        stop.set()
        signal.signal(signal.SIGINT, previous_int)
        signal.signal(signal.SIGTERM, previous_term)
    return 0


def main() -> int:
    """Initialize the schema and run the collectors selected by CLI or configuration."""
    args = _parse_args()
    try:
        settings = load_settings(args.config)
        mode = ("health" if args.health else "collect" if args.collect else "analyze" if args.analyze else "live" if args.live
                else "capture" if (args.capture or args.host or args.interface is not None
                                   or settings.capture.enabled or settings.host_collection.enabled)
                else "batch")
        logging.basicConfig(level=settings.logging.level, format="%(asctime)s %(levelname)s %(message)s",
                            datefmt="%H:%M:%S")
        logging.info("Starting mode=%s pid=%d", mode, os.getpid())
        tuning.configure(settings.detection.thresholds)
        if args.prevention == "report":
            return _prevention(args,settings)
        if args.health:
            monitoring = monitoring_status.report(settings, history=True)
            print("Monitoring | " + json.dumps(monitoring))
            if not settings.database.path.is_file():
                print("Primary database unavailable.")
                return 0
            print("SQLite | " + " | ".join(f"{k}={v}" for k, v in storage_usage(settings.database.path).items()))
            reports = health_report(settings.database.path)
            if not reports:
                print("Primary | No component heartbeats recorded.")
            for item in reports:
                detail = f" | {item.detail}" if item.component.startswith("capture:") and item.detail else ""
                print(f"{item.component} | age={item.age_seconds:.1f}s | {item.status}{detail}")
            return 0
        initialize_database(settings.database.path)
        if args.prevention and not any((args.capture,args.host,args.interface,args.live,args.correlate,
                                       args.features,args.detect,args.forecast,args.forecast_labels,args.risk)):
            return _prevention(args,settings)
        removed = purge_expired(settings.database.path)
    except (SettingsError, tuning.TuningError, OSError, sqlite3.Error) as exc:
        print(f"Startup failed: {exc}", file=sys.stderr)
        return 1
    print(f"{settings.app.name} | environment={settings.app.environment}")
    print(f"SQLite schema initialized: {settings.database.path}")
    if any(removed.values()):
        print(f"90-day retention removed records: {removed}")
    if args.collect:
        return _run_collect(settings, args.interface)
    if args.analyze:
        return _run_analyze(settings, forecast=args.forecast or args.forecast_labels is not None,
                            labels=args.forecast_labels)
    capture_enabled = settings.capture.enabled or args.capture or args.live or args.interface is not None
    host_enabled = settings.host_collection.enabled or args.host
    collecting = capture_enabled or host_enabled
    # Live mode leaves the full replay to an explicit --detect, so Ctrl+C stops quickly.
    detect = args.detect or (settings.detection.enabled and not args.live)
    forecast = args.forecast or args.forecast_labels is not None or settings.forecasting.enabled
    features = args.features or ((detect or forecast) and (collecting or args.correlate))
    reconcile = args.correlate or features
    def finish() -> int:
        result = _finish(settings, reconcile=reconcile, features=features, detect=detect,
                         forecast=forecast, labels=args.forecast_labels, risk=args.risk)
        return result or (_prevention(args, settings) if args.prevention else 0)

    if not collecting:
        return finish()

    config = settings.capture if args.interface is None else replace(settings.capture, interface=args.interface)
    path = settings.database.path
    # Capture, host polling and the live pass share one interpreter. The default 5 ms hand-over made each
    # database row wait for the busy threads, so inserts that take microseconds took milliseconds.
    sys.setswitchinterval(0.0005)
    stop = Event()
    previous_term = signal.signal(signal.SIGTERM, lambda *_: stop.set())
    previous_int = signal.signal(signal.SIGINT, lambda *_: stop.set())
    try:
        with ThreadPoolExecutor(max_workers=4, thread_name_prefix="netsentry") as pool:
            workers = [pool.submit(follow_retention, path, stop)]
            if args.live and settings.detection.rules_enabled:
                workers.append(pool.submit(follow_alerts, path, settings.correlation.window_seconds, stop))
            if args.live and forecast:
                workers.append(pool.submit(follow_forecasts, path, settings.forecasting,
                                           args.forecast_labels, stop))
            if reconcile and not args.live:
                workers.append(pool.submit(follow_correlations, path, settings.correlation.window_seconds, stop))
            if host_enabled and capture_enabled:
                host = pool.submit(_host, settings.host_collection, path, stop)
                host.add_done_callback(lambda _: stop.set())
                workers.append(host)
            try:
                if capture_enabled:
                    _capture(config, path, stop)
                else:
                    _host(settings.host_collection, path, stop)
            finally:
                stop.set()
                for worker in workers:
                    worker.result()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGINT, previous_int)
        signal.signal(signal.SIGTERM, previous_term)
    return finish()


if __name__ == "__main__":
    raise SystemExit(main())
