"""Check, register, inspect and export NetSentry datasets on the monitored endpoint."""

import argparse
import csv
import json
import logging
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry import datasets, learning, truth
from netsentry.dataset_sources import KINDS, read
from netsentry.forecast import ForecastError
from netsentry.settings import SettingsError, load_settings

LOG = logging.getLogger("netsentry.datasets")


def main(argv: list[str] | None = None) -> int:
    """Run locally. Validation and reporting never create a registry."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    review = commands.add_parser("risk-review")
    review.add_argument("version")
    review.add_argument("database",type=Path)
    review.add_argument("labels",type=Path)
    sessions = commands.add_parser("sessions")
    sessions.add_argument("manifest",type=Path)
    sessions.add_argument("outcomes",type=Path)
    sessions.add_argument("--name",help="Register the checked sessions under this name")
    curve = commands.add_parser("curve")
    curve.add_argument("version")
    curve.add_argument("target")
    curve.add_argument("--labels",type=Path,help="Pinned historical scan annotations for warning lead time")
    audit = commands.add_parser("audit-recordings")
    audit.add_argument("version")
    audit.add_argument("labels",type=Path)
    audit.add_argument("directories",type=Path,nargs="+")
    for action in ("check", "import"):
        command = commands.add_parser(action)
        command.add_argument("source", choices=KINDS)
        command.add_argument("input", type=Path)
        command.add_argument("--labels", type=Path)
        if action == "import":
            command.add_argument("--name", required=True)
    command = commands.add_parser("export")
    command.add_argument("version")
    command.add_argument("partition", choices=(*datasets.SPLITS, "unsplit"))
    command.add_argument("output", type=Path)
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.config)
        registry = datasets.location(settings)
        ledger = learning.location(settings)
        if args.command == "list":
            result = datasets.catalog(registry)
        elif args.command == "risk-review":
            from netsentry import risk_review
            result = risk_review.review(registry,args.version,args.database,args.labels,settings.risk.weights)
        elif args.command == "sessions":
            batch = truth.read_sessions(ledger,args.manifest,args.outcomes)
            if args.name is None:
                result = datasets.prepare(batch)[0]
                if registry.is_file():
                    from netsentry.database import connect
                    with connect(registry,read_only=True) as db:
                        if not db.execute("SELECT 1 FROM dataset_versions WHERE version=?",
                                          (result["version"],)).fetchone():
                            truth.check_overlap(db,result)
            else:
                result = datasets.register(registry,args.name,batch)
        elif args.command == "curve":
            result = truth.curve(registry,args.version,args.target,ledger,labels=args.labels)
        elif args.command == "audit-recordings":
            result = truth.audit(registry,args.version,args.labels,args.directories,ledger)
        elif args.command == "export":
            count = datasets.export(registry, args.version, args.partition, args.output, ledger=ledger)
            result = {"version": args.version, "partition": args.partition, "rows": count}
        else:
            batch = read(args.source, args.input, labels=args.labels, ledger=ledger)
            result = (datasets.prepare(batch)[0] if args.command == "check"
                      else datasets.register(registry, args.name, batch))
        print(json.dumps(result, indent=2))
    except (ValueError, OSError, sqlite3.Error, csv.Error, ForecastError, SettingsError, RuntimeError) as exc:
        # Never echo a private source path or an untrusted CSV field.
        reason = str(exc) if type(exc) is ValueError and not str(exc).startswith("invalid literal") else type(exc).__name__
        LOG.error("Dataset operation failed (%s)", reason)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
