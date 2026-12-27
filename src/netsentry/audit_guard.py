"""Detect modifications or omissions in previously observed local audit rows."""

import hashlib
import json
import sqlite3

from . import integrity, recovery
from .database import connect
from .settings import Settings

TABLES = {"primary":("actions","prevention_switch","prevention_reviews"),
          "learning":("learning_reviews","learning_exports","anomaly_changes"),
          "training":("model_controls","training_runs"),
          "primary_reviews":("reviews",), "learning_reviews":("reviews",)}


def check(cfg: Settings, *, extend: bool = False) -> dict:
    """Verify all prior rows before enrolling additions. Never replace changed evidence."""
    sources = recovery.sources(cfg)
    scope = integrity._id(cfg.database.path,"audit")
    rows = {}
    for label, tables in TABLES.items():
        path = sources[label]
        if not path.is_file():
            continue
        if path.is_symlink():
            raise ValueError("Unsafe audit source")
        with connect(path,read_only=True) as db:
            db.execute("BEGIN")
            names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for table in tables:
                if table not in names:
                    continue
                for row in db.execute(f"SELECT * FROM {table} ORDER BY 1"):
                    raw = json.dumps(tuple(row),ensure_ascii=True,allow_nan=False).encode()
                    rows[f"{label}/{table}/{row[0]}"] = hashlib.sha256(raw).hexdigest()
    store = integrity.STORE
    if not extend and not store.is_file():
        return dict(status="unsealed",checked=0, pending=len(rows))
    if extend:
        store.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with connect(store,read_only=not extend) as db:
        if extend:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS audit_rows(scope TEXT, item TEXT, digest TEXT,
                PRIMARY KEY(scope,item)) WITHOUT ROWID""")
        elif not db.execute("SELECT 1 FROM sqlite_master WHERE name='audit_rows'").fetchone():
            return dict(status="unsealed",checked=0,pending=len(rows))
        known = dict(db.execute("SELECT item,digest FROM audit_rows WHERE scope=?",(scope,)))
        changes = [key for key,digest in known.items() if rows.get(key)!=digest]
        if changes:
            return dict(status="changed",checked=len(known),changed=len(changes),
                        sources=sorted({key.split("/")[0] for key in changes}))
        new = rows.keys()-known.keys()
        if extend:
            db.executemany("INSERT INTO audit_rows VALUES(?,?,?)",((scope,k,rows[k]) for k in new))
    return dict(status="ok" if known or extend else "unsealed",checked=len(rows) if extend else len(known),
                pending=0 if extend else len(new))
