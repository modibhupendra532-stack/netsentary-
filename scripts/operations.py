"""Local operator commands. Web clients cannot mint or revoke access."""

import argparse
import json
import logging
import os
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry import access, audit_guard, recovery, supervisor
from netsentry.settings import DEFAULT_CONFIG, SettingsError, load_settings


def main(argv: list[str] | None = None) -> int:
    """Execute one explicitly selected local operation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    actions = parser.add_subparsers(dest="action", required=True)
    grant = actions.add_parser("issue")
    grant.add_argument("--role", choices=access.ROLES, default="viewer")
    grant.add_argument("--minutes", type=int, default=60)
    actions.add_parser("revoke")
    for name in ("supervise","stop","status","audit","checkpoint"):
        actions.add_parser(name)
    actions.add_parser("backup").add_argument("--scheduled",action="store_true")
    actions.add_parser("verify")
    restore = actions.add_parser("restore")
    restore.add_argument("snapshot")
    restore.add_argument("--into",type=Path,required=True)
    args = parser.parse_args(argv)
    try:
        cfg = load_settings(args.config)
        if args.action == "issue":
            print(access.issue(cfg.database.path, args.role, args.minutes))
        elif args.action == "revoke":
            access.revoke(cfg.database.path)
        elif args.action == "supervise":
            config = Path(args.config or os.environ.get("NETSENTRY_CONFIG") or DEFAULT_CONFIG).resolve()
            supervisor.run(cfg,config)
        elif args.action == "stop":
            supervisor.stop(supervisor.location(cfg))
        elif args.action == "status":
            print(json.dumps(dict(service=supervisor.status(supervisor.location(cfg)),
                                  backup=recovery.latest(cfg),audit=audit_guard.check(cfg))))
        elif args.action in ("audit","checkpoint"):
            result = audit_guard.check(cfg,extend=args.action=="checkpoint")
            print(json.dumps(result))
            return 0 if result["status"]=="ok" else 2
        elif args.action == "backup":
            print(json.dumps(recovery.backup(cfg,scheduled=args.scheduled)))
        elif args.action == "verify":
            snapshot = recovery.latest(cfg)
            if not snapshot:
                raise ValueError("No backup")
            print(json.dumps(recovery.restore(cfg,snapshot["snapshot"])))
        elif args.action == "restore":
            print(json.dumps(recovery.restore(cfg,args.snapshot,args.into)))
        return 0
    except (SettingsError, OSError, ValueError, sqlite3.Error, RuntimeError) as exc:
        logging.error("Operation failed (%s)", type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
