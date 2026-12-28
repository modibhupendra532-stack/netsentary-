"""Inspect passive indicators or bridge an already running pre-upgrade supervisor."""

import argparse
import json
import logging
import sqlite3
import sys
from pathlib import Path
from time import sleep

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"src"))

from netsentry import indicators, supervisor
from netsentry.database import connect
from netsentry.settings import Settings, load_settings

LOG = logging.getLogger(__name__)


def bridge(cfg: Settings) -> None:
    """Exit with the current supervisor. Updated supervisors already have their own poll."""
    path = supervisor.location(cfg)
    if not path.is_file():
        raise ValueError("Start the current-session supervisor first")
    with connect(path, read_only=True) as db:
        owner = tuple(db.execute("SELECT pid,birth FROM service").fetchone())
    while True:
        status = supervisor.status(path)
        if status["state"] != "running" or "indicators" in status["detail"]:
            return
        with connect(path, read_only=True) as db:
            if tuple(db.execute("SELECT pid,birth FROM service").fetchone()) != owner:
                return
        if not supervisor.alive(*owner):
            return
        if any(status["detail"].get(key) == "running" for key in ("learning", "endpoint")):
            try:
                indicators.collect(cfg, bridge=True)
            except (OSError, sqlite3.Error, ValueError, TypeError, KeyError) as exc:
                LOG.warning("Passive review unavailable (%s)", type(exc).__name__)
        sleep(30)


def main(argv: list[str] | None = None) -> int:
    """Write only aggregate evidence, leaving workers and training verdicts unchanged."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("once", "status", "bridge"))
    args = parser.parse_args(argv)
    try:
        cfg = load_settings()
        if args.action == "bridge":
            bridge(cfg)
            return 0
        if args.action == "once":
            indicators.collect(cfg)
        print(json.dumps(indicators.report(cfg.database.path), indent=2))
        return 0
    except (ValueError, OSError, sqlite3.Error, TypeError, KeyError) as exc:
        LOG.error("Indicator operation unavailable (%s)", type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
