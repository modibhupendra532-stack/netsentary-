"""Local operator receipts, separate from imported models and snapshot directories."""

import hashlib
import io
import logging
import os
from pathlib import Path
import sqlite3
import tempfile

from .database import connect

LOG = logging.getLogger(__name__)
STORE = Path(__file__).resolve().parents[2] / "data" / "control" / "receipts.db"
MAX_MODEL = 128 * 1024**2


def _id(path: Path, purpose: str) -> str:
    """Bind a receipt to one path and purpose without retaining the path."""
    if path.is_symlink() or STORE.is_symlink() or STORE.parent.is_symlink():
        raise ValueError("Linked integrity paths are not supported")
    return hashlib.sha256((purpose+"\n"+os.path.normcase(str(path.resolve()))).encode()).hexdigest()


def pin(path: Path, purpose: str, digest: str) -> None:
    """Record a digest computed by a trusted local writer."""
    key = _id(path, purpose)
    STORE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with connect(STORE) as db:
        db.execute("CREATE TABLE IF NOT EXISTS receipts(name TEXT PRIMARY KEY, digest TEXT NOT NULL)")
        db.execute("INSERT OR REPLACE INTO receipts VALUES(?,?)", (key,digest))


def expected(path: Path, purpose: str) -> str | None:
    """Read a trusted receipt without creating missing state."""
    key = _id(path, purpose)
    if not STORE.is_file():
        return None
    try:
        with connect(STORE, read_only=True) as db:
            row = db.execute("SELECT digest FROM receipts WHERE name=?", (key,)).fetchone()
            return row[0] if row else None
    except sqlite3.Error as exc:
        raise ValueError("Integrity store unavailable") from exc


def publish(path: Path, content: bytes, purpose: str) -> str:
    """Publish only the bytes produced in memory, then pin their digest."""
    _id(path,purpose)
    digest = hashlib.sha256(content).hexdigest()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
    try:
        tmp.write_bytes(content)
        os.replace(tmp,path)
        pin(path,purpose,digest)
    finally:
        tmp.unlink(missing_ok=True)
    return digest


def checked(path: Path, purpose: str, limit: int = MAX_MODEL) -> bytes:
    """Verify one bounded immutable buffer before parsing those exact bytes."""
    trusted = expected(path, purpose)
    if not trusted:
        raise ValueError("Untrusted artifact. Rebuild it locally.")
    with path.open("rb") as stream:
        data = stream.read(limit+1)
    if len(data)>limit or hashlib.sha256(data).hexdigest()!=trusted:
        LOG.error("Artifact failed integrity verification")
        raise ValueError("Changed or oversized artifact")
    return data


def save_model(model: object, path: Path) -> str:
    """Only the in-process trainer can enroll a new serialized object."""
    import joblib
    stream = io.BytesIO()
    joblib.dump(model,stream)
    if stream.tell()>MAX_MODEL:
        raise ValueError("Model exceeds the local resource limit")
    return publish(path, stream.getvalue(), "joblib")


def load_model(path: Path) -> object:
    """Never reopen a previously verified filename for deserialization."""
    import joblib
    return joblib.load(io.BytesIO(checked(path, "joblib")))
