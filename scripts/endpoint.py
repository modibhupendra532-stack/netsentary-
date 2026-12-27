"""Read-only Windows endpoint monitoring and aggregate diagnostics."""

import argparse
import json
import logging
import os
import sqlite3
import sys
from pathlib import Path

import psutil

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))

from netsentry import endpoint, endpoint_poll
from netsentry.database import connect
from netsentry.settings import DEFAULT_CONFIG, SettingsError, load_settings
from netsentry.windows_events import Reader


def main(argv: list[str] | None = None) -> int:
    """Start or inspect the observer. No automatic elevation or machine changes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("start","worker","once","status","stop","security-check"))
    parser.add_argument("--config",type=Path)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO,format="%(asctime)s %(levelname)s %(message)s")
    try:
        if args.command=="security-check":
            result = endpoint_poll.security_check(Reader())
            print(json.dumps(result,indent=2))
            return 0 if result["security"]=="readable" else 1
        config = Path(args.config or os.environ.get("NETSENTRY_CONFIG") or DEFAULT_CONFIG).resolve()
        settings = load_settings(config)
        path = endpoint.location(settings)
        if args.command in ("start","worker","once"):
            endpoint_poll.collect(path,config,settings.endpoint,once=args.command=="once",
                                  automatic=args.command=="worker")
        elif args.command=="stop":
            if path.is_file():
                with connect(path) as db:
                    db.execute("UPDATE endpoint_control SET wanted=0,status='stopped'")
            print("Endpoint stop requested. Network learning is independent.")
            return 0
        print(json.dumps(endpoint.report(path),indent=2))
    except (sqlite3.Error,ValueError,OSError,RuntimeError,psutil.Error,SettingsError) as exc:
        logging.error("Endpoint operation failed (%s)",type(exc).__name__)
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
