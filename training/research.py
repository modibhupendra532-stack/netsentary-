"""Build or verify an aggregate local research report. Run from the repository root."""

import argparse
import hashlib
import json
import logging
import platform
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"src"))

from netsentry import dataset_sources, model_registry, tuning
from netsentry.settings import load_settings
from . import research_bench, research_detection, research_forecast, research_host, research_view

LOG = logging.getLogger(__name__)


def _provenance() -> dict:
    """Record evaluator, package and active threshold fingerprints without local paths."""
    import sklearn

    files = [*Path(__file__).parent.glob("*.py"), *(ROOT/"src"/"netsentry").glob("*.py"),
             ROOT/"scripts"/"bench_live.py"]
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(path.name.encode())
        digest.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return dict(code_sha256=digest.hexdigest(), python=platform.python_version(), sklearn=sklearn.__version__,
                tuning_sha256=model_registry.session_hash(tuning.current))


def build(options: argparse.Namespace) -> dict:
    """Run matched comparisons without touching deployed selections or consuming lab test rows."""
    cfg = load_settings()
    extra = research_host.reviewed_minutes(options.reviewed_normal)
    provenance = _provenance()
    LOG.info("Evaluating frozen forecast recipe on historical validation")
    forecast = research_forecast.evaluate(cfg, options.lab_version, options.recordings)
    LOG.info("Comparing public flow metadata with the registered version")
    detection = research_detection.evaluate(cfg, options.cic_version, options.cic)
    LOG.info("Reading reviewed endpoint minutes, audits and collector health")
    endpoint = research_host.endpoint_models(cfg, extra)
    audit = research_host.actions(cfg.database.path)
    active = model_registry.active_session()
    session = (dict(version=active[0], status="evaluated", evaluation=active[1]["evaluation"])
               if active else dict(status="no_active_session_model"))
    performance = research_host.performance(cfg)
    LOG.info("Timing the isolated detection fixture and bounded callback trials")
    fixture = research_bench.detection()
    queue = research_bench.queue()
    best = queue["highest_passed_pps"]
    if best:
        LOG.info("Checking the highest passing callback rate for one minute")
        queue["sustained"] = research_bench.queue((best,), seconds=60, repeats=1)
    if provenance != _provenance():
        raise ValueError("Evaluator or settings changed during the run")
    return dict(schema="netsentry-research-v1", created=datetime.now(timezone.utc).isoformat(),
                provenance=provenance, detection=detection, forecast=forecast, session=session,
                endpoint=endpoint, prevention=audit, policy=cfg.prevention.mode,
                performance=performance, fixture=fixture, queue=queue,
                limits=["CIC test minutes were inspected during development. Only present labels are measured.",
                        "Lab validation and reviewed normal minutes are replays. Independent field accuracy is unknown.",
                        "No native firewall experiment or third-party sensor comparison was run.",
                        "Synthetic timing and finite offline throughput do not measure live link capacity."])


def verify(directory: Path) -> None:
    """Check both files against their recorded digests and the deterministic renderer."""
    manifest = json.loads((directory/"manifest.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or set(manifest) != {"report.json", "report.html"}:
        raise ValueError("Invalid manifest")
    for name, digest in manifest.items():
        if dataset_sources.digest(directory/name) != digest:
            raise ValueError("Report digest mismatch")
    report = json.loads((directory/"report.json").read_text(encoding="utf-8"))
    if report["schema"] != "netsentry-research-v1" or research_view.render(report) != (
            directory/"report.html").read_text(encoding="utf-8"):
        raise ValueError("Report and rendered page disagree")


def publish(report: dict, parent: Path) -> Path:
    """Stage files in a fresh local directory. Only publish the verified bundle."""
    from tempfile import TemporaryDirectory

    name = datetime.now(timezone.utc).strftime("part22-%Y%m%dT%H%M%S%fZ")
    parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=parent) as tmp:
        stage = Path(tmp)/name
        stage.mkdir()
        payload = json.dumps(report, allow_nan=False, indent=2)
        for file, body in (("report.json", payload), ("report.html", research_view.render(report))):
            (stage/file).write_bytes(body.encode())
        manifest = {p.name: dataset_sources.digest(p) for p in stage.iterdir()}
        (stage/"manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        verify(stage)
        return stage.rename(parent/name)


def main(argv: list[str] | None = None) -> int:
    """Require explicit source files and versions. No implicit latest dataset selection."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("verify").add_argument("directory", type=Path)
    run = commands.add_parser("run")
    for key in ("lab-version", "cic-version", "recordings", "cic"):
        run.add_argument("--"+key, required=True, type=Path if key in ("recordings", "cic") else str)
    run.add_argument("--reviewed-normal", nargs=2, action="append", default=[], metavar=("START", "END"))
    options = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    try:
        if options.command == "verify":
            verify(options.directory)
            print("Report verified")
        else:
            print(publish(build(options), ROOT/"data"/"reports"))
        return 0
    except (OSError, ValueError, KeyError, RuntimeError, TypeError, sqlite3.Error) as exc:
        LOG.error("Research evaluation failed (%s) %s", type(exc).__name__, exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
