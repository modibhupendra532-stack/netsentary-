"""Windows per-user protected snapshots and non-destructive restore checks."""

import ctypes
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import struct
from tempfile import TemporaryDirectory
import time

from . import datasets, endpoint, integrity, learning
from .database import connect
from .settings import Settings

LOG = logging.getLogger(__name__)
BLOCK = 2**20


class _Blob(ctypes.Structure):
    """Windows DATA_BLOB with a pointer-sized address."""

    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]


def protect(data: bytes, *, decrypt: bool = False) -> bytes:
    """Use current-user DPAPI with UI forbidden. Never export a key."""
    if os.name != "nt":
        raise OSError("Windows DPAPI required")
    lib = ctypes.WinDLL("crypt32", use_last_error=True)
    function = lib.CryptUnprotectData if decrypt else lib.CryptProtectData
    function.argtypes = [ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                         ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(_Blob)]
    function.restype = ctypes.c_int
    buf = ctypes.create_string_buffer(data)
    source = _Blob(len(data),ctypes.addressof(buf))
    output = _Blob()
    if not function(ctypes.byref(source),None,None,None,None,1,ctypes.byref(output)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(output.data,output.size)
    finally:
        release = ctypes.windll.kernel32.LocalFree
        release.argtypes = [ctypes.c_void_p]
        release.restype = ctypes.c_void_p
        release(output.data)


def sources(cfg: Settings) -> dict[str,Path]:
    """Fixed inventory. Exclude access grants, trust receipts and unrelated files."""
    primary = cfg.database.path
    ledger = learning.location(cfg)
    registry = datasets.location(cfg)
    return {"primary":primary, "learning":ledger, "endpoint":endpoint.location(cfg),
            "datasets":registry, "training":registry.with_name("training.db"),
            "primary_reviews":primary.with_name(primary.name+".reviews.db"),
            "learning_reviews":ledger.with_name(ledger.name+".reviews.db")}


def root(cfg: Settings) -> Path:
    """Use a fixed sibling directory, never a path from a manifest."""
    folder = cfg.database.path.parent/"recovery"
    if folder.is_symlink() or getattr(folder,"is_junction",lambda:False)():
        raise ValueError("Unsafe recovery directory")
    return folder


def _check_copy(path: Path) -> None:
    with connect(path,read_only=True) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise ValueError("Snapshot failed SQLite validation")


def _snapshot(source: Path, destination: Path, scratch: Path) -> dict:
    """Copy committed SQLite state including WAL pages without copying an open DB file."""
    deadline = time.monotonic()+300
    def progress(status: int, remaining: int, total: int) -> None:
        if time.monotonic()>deadline:
            raise TimeoutError("Online snapshot timed out")
    with connect(source,read_only=True) as live, connect(scratch) as target:
        # Pin the WAL read snapshot so frequent commits cannot restart a paged copy.
        live.execute("BEGIN")
        live.execute("SELECT count(*) FROM sqlite_master").fetchone()
        live.backup(target,pages=512,progress=progress,sleep=0.05)
        live.rollback()
        target.execute("PRAGMA journal_mode=DELETE")
    _check_copy(scratch)
    clear, sealed = hashlib.sha256(), hashlib.sha256()
    with scratch.open("rb") as inp, destination.open("xb") as out:
        while block := inp.read(BLOCK):
            clear.update(block)
            chunk = protect(block)
            frame = struct.pack("<I",len(chunk))+chunk
            out.write(frame)
            sealed.update(frame)
        out.flush()
        os.fsync(out.fileno())
    return dict(size=scratch.stat().st_size,clear=clear.hexdigest(),sealed=sealed.hexdigest())


def _restore(source: Path, destination: Path, entry: dict) -> None:
    """Validate the ciphertext before decrypting and the restored DB before release."""
    if source.is_symlink() or source.stat().st_size > 2*entry["size"]+4096:
        raise ValueError("Unexpected backup file")
    digest = hashlib.sha256()
    with source.open("rb") as inp:
        while block := inp.read(BLOCK):
            digest.update(block)
        if digest.hexdigest()!=entry["sealed"]:
            raise ValueError("Backup digest mismatch")
        inp.seek(0)
        clear = hashlib.sha256()
        with destination.open("xb") as out:
            while header := inp.read(4):
                if len(header)!=4 or not 0 < (size := struct.unpack("<I",header)[0]) <= BLOCK+4096:
                    raise ValueError("Invalid protected block")
                block = protect(inp.read(size),decrypt=True)
                if out.tell()+len(block)>entry["size"]:
                    raise ValueError("Oversized restore")
                clear.update(block)
                out.write(block)
            if out.tell()!=entry["size"] or clear.hexdigest()!=entry["clear"]:
                raise ValueError("Restored digest mismatch")
    _check_copy(destination)


def _manifest(cfg: Settings, folder: Path) -> dict:
    if folder.parent!=root(cfg) or folder.is_symlink() or getattr(folder,"is_junction",lambda:False)():
        raise ValueError("Invalid backup directory")
    data = json.loads(integrity.checked(folder/"manifest.json","snapshot",65536))
    if not data["files"] or not set(data["files"]) <= sources(cfg).keys():
        raise ValueError("Unknown backup inventory")
    return data


def restore(cfg: Settings, name: str, into: Path | None = None) -> dict:
    """Restore to a new isolated directory or run a disposable verification."""
    import re
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}",name):
        raise ValueError("Invalid snapshot name")
    folder = root(cfg)/name
    data = _manifest(cfg,folder)
    if into is not None and (into.exists() or into.is_symlink()):
        raise ValueError("Restore destination must be new")
    parent = root(cfg) if into is None else into.parent
    if shutil.disk_usage(parent).free < sum(v["size"] for v in data["files"].values())+cfg.learning.reserve_mb*BLOCK:
        raise OSError("Disk reserve required for restore")
    with TemporaryDirectory(dir=parent) as temp:
        target = Path(temp)/"verified"
        target.mkdir(mode=0o700)
        for key,entry in data["files"].items():
            _restore(folder/(key+".protected"),target/(key+".db"),entry)
        if into is not None:
            target.rename(into)
    return dict(snapshot=name, verified=list(data["files"]), created_ms=data["created_ms"])


def backup(cfg: Settings, *, scheduled: bool = False) -> dict:
    """Publish a set only after a complete disposable restore. Leave live workers running."""
    directory = root(cfg)
    inputs = {key:p for key,p in sources(cfg).items() if p.is_file()}
    if not inputs or any(p.is_symlink() for p in inputs.values()):
        raise ValueError("No safe databases for backup")
    directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    required = sum(p.stat().st_size + (Path(str(p)+"-wal").stat().st_size
                   if Path(str(p)+"-wal").is_file() else 0) for p in inputs.values())
    if shutil.disk_usage(directory).free < 3*required+cfg.learning.reserve_mb*BLOCK:
        raise OSError("Insufficient space for verified backup")
    name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-")+secrets.token_hex(4)
    final = directory/name
    with TemporaryDirectory(dir=directory) as temp:
        staging = Path(temp)/"snapshot"
        staging.mkdir(mode=0o700)
        entries = {}
        for key,path in inputs.items():
            with TemporaryDirectory(dir=temp) as plain:
                out = staging/(key+".protected")
                entries[key] = _snapshot(path,out,Path(plain)/"copy.db")
                _restore(out,Path(plain)/"test.db",entries[key])
        data = dict(created_ms=learning.now_ms(),files=entries,scheduled=scheduled)
        raw = json.dumps(data,sort_keys=True).encode()
        (staging/"manifest.json").write_bytes(raw)
        staging.rename(final)
        integrity.pin(final/"manifest.json","snapshot",hashlib.sha256(raw).hexdigest())
    if scheduled:
        _rotate(cfg)
    LOG.info("Verified %d protected databases",len(entries))
    return dict(snapshot=name,verified=list(entries),created_ms=data["created_ms"])


def _rotate(cfg: Settings) -> None:
    """Retain three automatic sets. Never remove manual, foreign or unverified files."""
    saved = []
    for folder in root(cfg).glob("????????T??????Z-????????"):
        data = _manifest(cfg,folder)
        if data.get("scheduled") is True:
            saved.append((data["created_ms"],folder,data))
    for _,folder,data in sorted(saved,reverse=True)[3:]:
        files = [folder/(k+".protected") for k in data["files"]]
        files.append(folder/"manifest.json")
        if any(f.is_symlink() or not f.is_file() for f in files) or set(files)!=set(folder.iterdir()):
            raise ValueError("Unexpected contents in scheduled set")
        for item in files:
            item.unlink()
        folder.rmdir()


def latest(cfg: Settings) -> dict | None:
    """Require a trusted manifest before using the last successful backup time."""
    candidates = sorted(root(cfg).glob("????????T??????Z-????????"))
    if not candidates:
        return None
    newest = candidates[-1]
    data = _manifest(cfg,newest)
    for key in data["files"]:
        if not (newest/(key+".protected")).is_file():
            raise ValueError("Incomplete backup set")
    return dict(snapshot=newest.name,created_ms=data["created_ms"],verified=list(data["files"]))
