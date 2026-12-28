"""Operate the metadata inspection worker and its local signature release history."""

import argparse
import json
import logging
from pathlib import Path
import sqlite3
import sys

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"src"))

from netsentry import inspection_runtime as runtime, inspection_signatures as signatures
from netsentry.settings import load_settings

LOG = logging.getLogger(__name__)


def main(argv: list[str] | None = None) -> int:
    """Manage observation and local rule releases. No traffic generation or policy writes."""
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="operation", required=True)
    for name in ("status","watch","stop","versions","platform"):
        actions.add_parser(name)
    actions.add_parser("live").add_argument("--seconds", type=int, default=30)
    actions.add_parser("benchmark").add_argument("--count", type=int, default=100000)
    stored = actions.add_parser("stored")
    stored.add_argument("--minutes", type=int, default=60)
    stored.add_argument("--primary", action="store_true")
    update = actions.add_parser("install")
    update.add_argument("file", type=Path)
    update.add_argument("--trusted-sha256", required=True, help="Fingerprint obtained independently of the file")
    args = parser.parse_args(argv)
    try:
        cfg = load_settings()
        primary = cfg.database.path
        if args.operation == "install":
            selected = signatures.install(primary,args.file,args.trusted_sha256)
            result = dict(version=selected.version,digest=selected.digest,rules=selected.count)
        elif args.operation == "versions":
            result = signatures.history(primary)
        elif args.operation == "platform":
            result = runtime.platform_check()
        elif args.operation == "stored":
            result = runtime.stored(cfg,args.minutes,primary=args.primary)
        elif args.operation == "benchmark":
            result = runtime.benchmark(primary,args.count)
        elif args.operation in ("live","watch"):
            result = runtime.live(cfg,getattr(args,"seconds",None))
        else:
            if args.operation == "stop":
                runtime.stop(primary)
            result = runtime.status(primary)
        print(json.dumps(result,indent=2,allow_nan=False))
        return 0
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, sqlite3.Error, psutil.Error) as exc:
        LOG.error("Inspection operation failed (%s). Check worker ownership, adapter and trusted release.",
                  type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
