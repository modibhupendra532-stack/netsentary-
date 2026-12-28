"""Manage the local, offline fleet ledger without exposing any new network services."""

import argparse
import json
import logging
from pathlib import Path
import sqlite3
import sys

import psutil

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))

from netsentry import explain, fleet, fleet_analysis, fleet_intel, fleet_portable, fleet_runtime, learning
from netsentry.settings import load_settings


def main(argv: list[str] | None = None) -> int:
    """Run one explicit administrative operation or a session-only watcher."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action",required=True)
    for action in ("watch","stop","sync","export","portable","report","explain","import","feed",
                   "suspend","resume","evaluate"):
        command = commands.add_parser(action)
        if action in ("portable","export","import","feed"):
            command.add_argument("file",type=Path)
        if action in ("sync","export","report","portable"):
            command.add_argument("--minutes",type=int,default=1 if action=="portable" else 60)
        if action in ("import","feed"):
            command.add_argument("--trusted-sha256",required=True)
        if action in ("suspend","resume"):
            command.add_argument("node")
        if action=="import":
            command.add_argument("--enroll",action="store_true")
        if action=="portable":
            command.add_argument("--interface",required=True)
        if action=="explain":
            command.add_argument("--minute",type=int)
        if action=="evaluate":
            command.add_argument("--devices",type=int,default=fleet.MAX_DEVICES)
    args = parser.parse_args(argv)
    try:
        cfg = load_settings()
        primary = cfg.database.path
        action = args.action
        if action=="sync":
            result = fleet.ingest(primary,fleet.snapshot(cfg,args.minutes),local=True)
        elif action=="export":
            result = fleet.export(cfg,args.file,args.minutes)
        elif action=="portable":
            result = fleet_portable.export(primary,args.interface,args.minutes,args.file)
        elif action=="import":
            doc = fleet_intel.checked_json(args.file,args.trusted_sha256)
            result = fleet.ingest(primary,doc,enroll=args.enroll)
        elif action=="feed":
            result = fleet_intel.install(primary,args.file,args.trusted_sha256)
        elif action=="report":
            result = fleet_analysis.report(primary,args.minutes)
        elif action=="explain":
            result = explain.network(learning.location(cfg),args.minute)
        elif action=="watch":
            result = fleet_runtime.watch(cfg)
        elif action=="stop":
            fleet_runtime.stop(primary)
            result = dict(worker="stop_requested")
        elif action=="evaluate":
            result = fleet_runtime.evaluate(cfg,args.devices)
        else:
            fleet.manage(primary,args.node,action=="resume")
            result = dict(action=action,node=args.node)
        print(json.dumps(result,indent=2,allow_nan=False))
        return 0
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, sqlite3.Error, psutil.Error) as exc:
        logging.error("Fleet %s failed (%s). Check source, time, enrollment and integrity.",
                      args.action,type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
