"""Current-session Windows observers. All inputs are local and read-only."""

import ctypes
import logging
import os
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from time import monotonic, sleep

import psutil

from . import endpoint as ep
from .database import connect, write_transaction
from .learning import now_ms
from .settings import EndpointSettings
from .windows_events import CHANNELS, Reader, error_status

LOG = logging.getLogger(__name__)


def _file(path: Path) -> tuple | None:
    """Read metadata only. No file open or directory enumeration."""
    try:
        stat = path.stat()
        return stat.st_mtime_ns, stat.st_size
    except FileNotFoundError:
        return ("absent",)
    except OSError:
        return None


def watch(settings_path: Path) -> dict:
    """Poll selected high-value metadata without enumerating registry values."""
    import winreg
    values = {"project_settings":_file(settings_path),
              "startup_folder":_file(Path(os.environ["APPDATA"])/"Microsoft/Windows/Start Menu/Programs/Startup"),
              "hosts_file":_file(Path(os.environ["SystemRoot"])/"System32/drivers/etc/hosts")}
    base = r"SOFTWARE\Microsoft\Windows\CurrentVersion"
    for label, hive, path in (
        ("user_run",winreg.HKEY_CURRENT_USER,base+r"\Run"),
        ("user_run_once",winreg.HKEY_CURRENT_USER,base+r"\RunOnce"),
        ("machine_run",winreg.HKEY_LOCAL_MACHINE,base+r"\Run"),
        ("service_keys",winreg.HKEY_LOCAL_MACHINE,r"SYSTEM\CurrentControlSet\Services")):
        try:
            with winreg.OpenKey(hive,path,0,winreg.KEY_QUERY_VALUE) as key:
                values[label] = winreg.QueryInfoKey(key)
        except FileNotFoundError:
            values[label] = ("absent",)
        except OSError:
            values[label] = None
    return values


def _desktop(pid: int) -> int | None:
    """Get a Windows desktop session number without enumerating account details."""
    result = ctypes.c_uint32()
    if ctypes.windll.kernel32.ProcessIdToSessionId(pid,ctypes.byref(result)):
        return result.value
    return None


def processes(db: sqlite3.Connection, previous: set | None, at: int) -> set:
    """Track newly observed process lifetimes. Bootstrap alone is never a launch alert."""
    salt = db.execute("SELECT salt FROM endpoint_control").fetchone()[0]
    current, events, skipped = set(), [], 0
    parents = []
    for pid in psutil.pids():
        if pid <= 4:
            continue
        try:
            proc = psutil.Process(pid)
            birth = int(proc.create_time()*1000)
            key = (pid,birth)
            current.add(key)
            if previous is None or key in previous:
                continue
            image = proc.exe()
            parent_key = None
            try:
                parent = proc.parent()
                parent_name = parent.name() if parent else ""
                if parent:
                    created = int(parent.create_time()*1000)
                    if 0 < created <= birth and parent.pid != pid:
                        parent_key = ep.tag(salt, "process", (parent.pid, created))
            except (psutil.Error,OSError):
                parent_name = ""
            sid = _desktop(pid)
            try:
                owner = proc.username()
            except (psutil.Error,OSError):
                owner = None
            if not proc.is_running():
                continue
            signal = ep.process_signal(image,parent_name)
            if parent_key:
                parents.append((ep.tag(salt, "process", key), parent_key, birth))
            events.append(dict(source="processes",record=pid,at_ms=birth,code=0,
                category="observed_process", resource=ep.resource(image),
                actor=ep.tag(salt,"process",(pid,birth)), peer=None,logon_type=None,signal=signal,
                account=ep.tag(salt,"account",owner.casefold()) if owner else None,
                session=ep.tag(salt,"desktop",sid) if sid else None))
        except (psutil.Error,OSError):
            skipped += 1
    with write_transaction(db):
        for row in events:
            ep._insert(db,row)
        db.executemany("INSERT OR IGNORE INTO endpoint_parents VALUES(?,?,?)", parents)
        db.execute("DELETE FROM endpoint_parents WHERE at_ms<?", (at-7*ep.DAY,))
        ep.health(db,"processes","partial" if skipped else "ok",at,skipped=skipped)
    return current


def security_check(reader: Reader) -> dict:
    """One-time capability check. Do not create a database or alter audit settings."""
    try:
        page = reader.page("security",0)
        return {"security":"readable","events":len(page.entries),"more":page.backlog,
                "event_ids":dict(Counter(r.code for r in page.entries))}
    except OSError as exc:
        return {"security":error_status(exc)}


def sweep(db: sqlite3.Connection, reader: Reader, config: EndpointSettings, settings_path: Path,
          previous: set | None) -> set | None:
    """Isolate channel failures and checkpoint independently without losing unread records."""
    at = now_ms()
    for source in CHANNELS:
        if source == "sysmon" and not config.sysmon:
            with write_transaction(db):
                ep.health(db,source,"disabled",at)
            continue
        cursor = db.execute("SELECT cursor FROM endpoint_health WHERE source=?",(source,)).fetchone()
        try:
            page = reader.page(source,cursor[0] if cursor else 0,lookback_hours=config.lookback_hours)
            ep.commit_page(db,source,page,at)
        except (OSError, ValueError) as exc:
            status = error_status(exc) if isinstance(exc,OSError) else "invalid_event"
            with write_transaction(db):
                ep.health(db,source,status,at)
    ep.markers(db,watch(settings_path),at)
    try:
        previous = processes(db,previous,at)
    except (OSError,psutil.Error):
        with write_transaction(db):
            ep.health(db,"processes","read_error",at)
    with write_transaction(db):
        db.execute("DELETE FROM endpoint_events WHERE at_ms<?",(at-config.retention_days*ep.DAY,))
        db.execute("UPDATE endpoint_control SET last_ms=?,status='running'",(now_ms(),))
    return previous


def _claim(db: sqlite3.Connection, config: EndpointSettings, *, automatic: bool = False) -> bool:
    """Prevent duplicate workers, including when the OS recycles a stale PID."""
    proc = psutil.Process()
    with write_transaction(db):
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT pid,birth,wanted FROM endpoint_control").fetchone()
        if automatic and not row["wanted"]:
            return False
        if row["pid"]:
            try:
                if psutil.Process(row["pid"]).create_time()==row["birth"]:
                    raise RuntimeError("Endpoint observer already running")
            except psutil.NoSuchProcess:
                pass
        db.execute("""UPDATE endpoint_control SET wanted=1,pid=?,birth=?,status='starting',
            last_ms=?,poll_seconds=?""",(proc.pid,proc.create_time(),now_ms(),config.poll_seconds))
        return True


def collect(path: Path, settings_path: Path, config: EndpointSettings, once: bool = False,
            *, automatic: bool = False) -> None:
    """Observe only the current session. No service, scheduled task or event configuration."""
    if sys.platform != "win32":
        raise RuntimeError("Endpoint observation requires Windows")
    reader = Reader()
    ep.initialize(path)
    with connect(path) as db:
        if not _claim(db,config,automatic=automatic):
            return
        previous, status = None, "interrupted"
        LOG.info("Read-only local endpoint observation started")
        try:
            while db.execute("SELECT wanted FROM endpoint_control").fetchone()[0]:
                previous = sweep(db,reader,config,settings_path,previous)
                if once:
                    break
                backlog = db.execute("SELECT 1 FROM endpoint_health WHERE status='backlog'").fetchone()
                deadline = monotonic() + (1 if backlog else config.poll_seconds)
                while monotonic()<deadline and db.execute("SELECT wanted FROM endpoint_control").fetchone()[0]:
                    sleep(min(1,max(0,deadline-monotonic())))
            status = "stopped"
        except KeyboardInterrupt:
            status = "stopped"
        finally:
            with write_transaction(db):
                db.execute("""UPDATE endpoint_control SET pid=NULL,birth=NULL,
                    wanted=CASE WHEN ? THEN wanted ELSE 0 END,status=?""",
                    (status=="interrupted" and not once,status))
            LOG.info("Endpoint observation ended (%s)",status)
