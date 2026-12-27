"""Local expiring grants for the dashboard and the read-only API."""

import hashlib
import logging
from pathlib import Path
import secrets
import sqlite3
import time

from .database import connect

LOG = logging.getLogger(__name__)
ROLES = ("viewer", "operator")
Grant = tuple[str, str, int]


def location(primary: Path) -> Path:
    """Keep credential verifiers out of telemetry, model and backup files."""
    path = primary.with_name(primary.name + ".access.db")
    if path.is_symlink():
        raise ValueError("Unsafe access store")
    return path


def issue(primary: Path, role: str, minutes: int = 60) -> str:
    """Return the random code once. Persist only a digest, scope and expiry."""
    if role not in ROLES or type(minutes) is not int or not 1 <= minutes <= 480:
        raise ValueError("Require a valid role and a lifetime of 1 to 480 minutes")
    path = location(primary)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    now = int(time.time())
    code = secrets.token_urlsafe(32)
    digest = hashlib.sha256(code.encode()).hexdigest()
    with connect(path) as db:
        db.execute("CREATE TABLE IF NOT EXISTS grants(digest TEXT PRIMARY KEY, role TEXT, expires INTEGER)")
        db.execute("DELETE FROM grants WHERE expires<=?", (now,))
        db.execute("INSERT INTO grants VALUES(?,?,?)", (digest, role, now+minutes*60))
    return code


def revoke(primary: Path) -> None:
    """Invalidate all sessions for this database."""
    path = location(primary)
    if path.is_file():
        with connect(path) as db:
            db.execute("DELETE FROM grants")


def _lookup(primary: Path, digest: str) -> Grant | None:
    """Fail closed on unknown, expired, unavailable or malformed grants."""
    try:
        path = location(primary)
        if path.is_file():
            with connect(path, read_only=True) as db:
                row = db.execute("SELECT role,expires FROM grants WHERE digest=?", (digest,)).fetchone()
            now = int(time.time())
            if row and row[0] in ROLES and type(row[1]) is int and now < row[1] <= now+480*60:
                return digest, row[0], row[1]
    except (OSError, ValueError, sqlite3.Error) as exc:
        LOG.warning("Access store unavailable (%s)", type(exc).__name__)
    return None


def authenticate(primary: Path, code: str) -> Grant | None:
    """Accept only a direct presentation of the high entropy code."""
    if not isinstance(code, str) or len(code) != 43 or not code.isascii():
        return None
    return _lookup(primary, hashlib.sha256(code.encode()).hexdigest())


def current(primary: Path, grant: Grant | None) -> str | None:
    """Recheck revocation and expiry even on fragment reruns."""
    if grant and _lookup(primary, grant[0]) == grant:
        return grant[1]
    return None
