"""Allowlisted endpoint evidence, correlation and durable channel checkpoints."""

import hashlib
import ntpath
import sqlite3
from ipaddress import ip_address
from pathlib import Path

from .database import connect, write_transaction
from .learning import now_ms
from .settings import Settings
from .windows_events import CHANNELS, Entry, Page

DAY = 86400000
SCHEMA = """
CREATE TABLE IF NOT EXISTS endpoint_control(
 id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB NOT NULL, pid INTEGER, birth REAL,
 wanted INTEGER DEFAULT 0, last_ms INTEGER, status TEXT DEFAULT 'idle', poll_seconds INTEGER DEFAULT 15);
INSERT OR IGNORE INTO endpoint_control(id,salt) VALUES(1,randomblob(16));
CREATE TABLE IF NOT EXISTS endpoint_health(
 source TEXT PRIMARY KEY, status TEXT NOT NULL, at_ms INTEGER NOT NULL, cursor INTEGER DEFAULT 0,
 resets INTEGER DEFAULT 0, skipped INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS endpoint_events(
 id INTEGER PRIMARY KEY, source TEXT NOT NULL, record INTEGER NOT NULL, at_ms INTEGER NOT NULL,
 code INTEGER NOT NULL, category TEXT NOT NULL, resource TEXT, actor TEXT, session TEXT, account TEXT, peer TEXT,
 logon_type INTEGER, signal TEXT, related_id INTEGER REFERENCES endpoint_events(id) ON DELETE SET NULL,
 UNIQUE(source, record, at_ms, category));
CREATE INDEX IF NOT EXISTS ix_endpoint_time ON endpoint_events(at_ms);
CREATE INDEX IF NOT EXISTS ix_endpoint_session ON endpoint_events(session,at_ms);
CREATE INDEX IF NOT EXISTS ix_endpoint_peer ON endpoint_events(peer,at_ms);
CREATE INDEX IF NOT EXISTS ix_endpoint_parent ON endpoint_events(related_id);
CREATE TABLE IF NOT EXISTS endpoint_parents(
    actor TEXT PRIMARY KEY, parent TEXT NOT NULL, at_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS endpoint_markers(
 label TEXT PRIMARY KEY, marker TEXT NOT NULL, at_ms INTEGER NOT NULL);
"""
WATCHES = {"hosts_file","project_settings","startup_folder","user_run","user_run_once",
           "machine_run","service_keys"}
LOCATIONS = {"startup","download","temporary"}
OFFICE = {"winword.exe","excel.exe","powerpnt.exe","outlook.exe"}
SHELLS = {"powershell.exe","pwsh.exe","cmd.exe","wscript.exe","cscript.exe","mshta.exe"}


def location(settings: Settings) -> Path:
    """Separate storage. No endpoint writes to capture or training data."""
    primary = settings.database.path.resolve()
    path = primary.parent/"endpoint"/"events.db"
    if path.is_symlink() or path.resolve() == primary:
        raise ValueError("Unsafe endpoint storage")
    return path


def initialize(path: Path) -> None:
    """Reject adoption of an unrelated store."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        with connect(path,read_only=True) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='endpoint_control'").fetchone():
                raise ValueError("Not an endpoint ledger")
    with connect(path) as db, write_transaction(db):
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript("BEGIN IMMEDIATE;\n"+SCHEMA)


def tag(salt: bytes, domain: str, value: object) -> str:
    """Stable only in this local ledger. No reversible identifiers in event rows."""
    return hashlib.blake2b(f"{domain}|{value}".encode(),salt=salt,digest_size=16).hexdigest()


def number(value: object) -> int | None:
    """Accept decimal Windows integers and the hexadecimal Security log form."""
    try:
        n = value if type(value) is int else int(str(value),0)
        return n if 0 <= n < 2**64 else None
    except (ValueError,TypeError):
        return None


def resource(path: object) -> str | None:
    """Map a transient location to a coarse category, never its path or value."""
    name = ntpath.normpath(str(path)).casefold()
    if "\\start menu\\programs\\startup\\" in name:
        return "startup"
    if "\\downloads\\" in name:
        return "download"
    if "\\temp\\" in name:
        return "temporary"
    if name.endswith("\\drivers\\etc\\hosts"):
        return "hosts_file"
    if "\\currentversion\\run\\" in name+"\\" or "\\currentversion\\runonce\\" in name+"\\":
        return "logon_keys"
    if "\\system\\currentcontrolset\\services\\" in name+"\\":
        return "service_keys"
    if "\\system32\\config\\" in name:
        return "system_config"
    if any(component in name for component in ("\\documents\\","\\desktop\\")):
        return "user_files"
    return None


def process_signal(image: object, parent: object) -> str | None:
    """Indicators for human review, independent of command lines and arguments."""
    if ntpath.basename(str(parent)).casefold() in OFFICE and ntpath.basename(str(image)).casefold() in SHELLS:
        return "office_child_interpreter"
    if resource(image) in LOCATIONS:
        return "unusual_image_location"
    return None


def _normalize(source: str, event: Entry, salt: bytes) -> dict | None:
    category = CHANNELS[source][2].get(event.code)
    if not category or event.record <= 0 or event.at <= 0:
        return None
    data = event.fields
    peer = session = signal = actor = target = account = None
    logon_type = number(data.get("LogonType"))
    if logon_type not in range(1,14):
        logon_type = None
    try:
        ip = ip_address(str(data.get("IpAddress") or data.get("DestinationIp")))
        ip = getattr(ip,"ipv4_mapped",None) or ip
        if not (ip.is_unspecified or ip.is_loopback):
            peer = tag(salt,"peer",ip)
    except ValueError:
        pass
    identity = data.get("User")
    if source == "security":
        prefix = "Target" if event.code in (4624,4625,4634) else "Subject"
        username = data.get(prefix+"UserName")
        domain = data.get(prefix+"DomainName")
        if username and username != "-":
            identity = f"{domain}\\{username}" if domain and domain != "-" else username
        field = "TargetLogonId" if event.code in (4624,4634) else "SubjectLogonId"
        logon = number(data.get(field))
        if logon and logon not in (0x3e4,0x3e5,0x3e7):
            session = tag(salt,"logon",logon)
    if isinstance(identity,str) and identity.strip() not in ("","-"):
        account = tag(salt,"account",identity.casefold())
    if source == "session":
        sid = number(data.get("SessionID"))
        if sid is not None:
            session = tag(salt,"desktop",sid)
    pid = number(data.get("NewProcessId") if event.code == 4688 else data.get("ProcessId"))
    if pid:
        actor = tag(salt,"event_pid",pid)
    if category == "process_start":
        image = data.get("Image") or data.get("NewProcessName")
        target = resource(image)
        signal = process_signal(image,data.get("ParentImage") or data.get("ParentProcessName"))
    elif category == "object_access":
        target = resource(data.get("ObjectName"))
        if not target or data.get("ObjectType") not in ("File","Key"):
            return None
        mask = number(data.get("AccessMask")) or 0
        category = "resource_write" if mask & (0x2|0x4|0x10000) else "resource_access"
        signal = "sensitive_write" if category == "resource_write" else None
    elif category.startswith(("file_","registry_")):
        target = resource(data.get("TargetFilename") or data.get("TargetObject") or data.get("ObjectName"))
        if target in {"logon_keys","startup","service_keys","hosts_file","system_config"}:
            signal = "sensitive_change"
    elif event.code in (4732,4733) and data.get("TargetSid") == "S-1-5-32-544":
        target, signal = "administrators", "admin_group_change"
    elif category in ("protection_disabled","threat_detected","audit_policy"):
        signal = category
    return dict(source=source, record=event.record, at_ms=event.at, code=event.code, category=category,
                resource=target, actor=actor, session=session, account=account, peer=peer,
                logon_type=logon_type, signal=signal)


def _insert(db: sqlite3.Connection, row: dict) -> int:
    """Link only earlier observations. A signal is a review prompt, never an automatic action."""
    at, peer, session = row["at_ms"],row["peer"],row["session"]
    related = None
    if session and row["category"] not in ("logon","session_logon"):
        prior = db.execute("""SELECT id,category,account FROM endpoint_events WHERE session=?
            AND category IN ('logon','logoff','session_logon','session_logoff','session_reconnect')
            AND at_ms BETWEEN ? AND ? ORDER BY at_ms DESC,id DESC LIMIT 1""",(session,at-DAY,at)).fetchone()
        if (prior and prior["category"] not in ("logoff","session_logoff")
                and (not row.get("account") or not prior["account"] or prior["account"]==row["account"])):
            related = prior["id"]
            row["account"] = row.get("account") or prior["account"]
    if peer and row["category"] in ("failed_logon","logon"):
        failures = db.execute("""SELECT id FROM endpoint_events WHERE peer=? AND category='failed_logon'
            AND at_ms BETWEEN ? AND ? AND NOT(source=? AND record=? AND at_ms=?)
            ORDER BY at_ms DESC,id DESC LIMIT 5""",(peer,at-300000,at,row["source"],row["record"],at)).fetchall()
        if row["category"] == "failed_logon" and len(failures) == 4:
            row["signal"] = "repeated_failures"
        if row["category"] == "logon" and len(failures) >= 5:
            row["signal"] = "peer_success_after_failures"
            related = failures[0]["id"]
    return db.execute("""INSERT INTO endpoint_events(source,record,at_ms,code,category,resource,
        actor,session,account,peer,logon_type,signal,related_id)
        VALUES(:source,:record,:at_ms,:code,:category,:resource,:actor,:session,:account,:peer,:logon_type,:signal,:related)
        ON CONFLICT(source,record,at_ms,category) DO NOTHING""",
        dict(row,account=row.get("account"),related=related)).rowcount


def health(db: sqlite3.Connection, source: str, status: str, at: int, cursor: int | None = None,
           reset: bool = False, skipped: int = 0) -> None:
    """Record partial visibility without advancing failed reads."""
    db.execute("""INSERT INTO endpoint_health(source,status,at_ms,cursor,resets,skipped)
        VALUES(?,?,?,COALESCE(?,0),?,?) ON CONFLICT(source) DO UPDATE SET
        status=excluded.status, at_ms=excluded.at_ms,cursor=COALESCE(?,cursor),
        resets=resets+excluded.resets,skipped=skipped+excluded.skipped""",
        (source,status,at,cursor,int(reset),skipped,cursor))


def commit_page(db: sqlite3.Connection, source: str, page: Page, at: int) -> int:
    """The channel cursor and its filtered events advance in the same transaction."""
    accepted = skipped = 0
    with write_transaction(db):
        db.execute("BEGIN IMMEDIATE")
        salt = db.execute("SELECT salt FROM endpoint_control").fetchone()[0]
        for event in page.entries:
            row = _normalize(source,event,salt)
            if row is None:
                skipped += 1
            else:
                accepted += _insert(db,row)
        health(db,source,"backlog" if page.backlog else "ok",at,page.cursor,page.reset,skipped)
    return accepted


def markers(db: sqlite3.Connection, values: dict[str,tuple | None], at: int) -> None:
    """Compare metadata fingerprints. First sight establishes state without generating an alert."""
    salt = db.execute("SELECT salt FROM endpoint_control").fetchone()[0]
    with write_transaction(db):
        for label, value in values.items():
            if label not in WATCHES:
                raise ValueError("Invalid metadata watch")
            if value is None:
                health(db,label,"unavailable",at)
                continue
            marker = tag(salt,label,value)
            old = db.execute("SELECT marker FROM endpoint_markers WHERE label=?",(label,)).fetchone()
            if old and old[0] != marker:
                category = "file_metadata" if label in ("hosts_file","startup_folder","project_settings") else "registry_metadata"
                _insert(db,dict(source=label,record=at,at_ms=at,code=0,category=category,resource=label,
                    actor=None,session=None,peer=None,logon_type=None,signal="metadata_changed"))
            db.execute("INSERT OR REPLACE INTO endpoint_markers VALUES(?,?,?)",(label,marker,at))
            health(db,label,"ok",at)


def report(path: Path) -> dict:
    """Summaries and recent allowlisted evidence only. Never return private identities or salts."""
    if not path.is_file():
        return {"status":"not_started"}
    with connect(path,read_only=True) as db:
        db.execute("BEGIN")
        control = db.execute("SELECT status,last_ms,wanted,poll_seconds FROM endpoint_control").fetchone()
        status = control["status"]
        if control["wanted"] and now_ms()-(control["last_ms"] or 0)>max(60000,3000*control["poll_seconds"]):
            status = "stale"
        channels = [dict(r) for r in db.execute("SELECT * FROM endpoint_health ORDER BY source")]
        counts = dict(db.execute("""SELECT COUNT(*) AS events,COUNT(signal) AS signals,
            COUNT(related_id) AS linked,COUNT(*) FILTER(WHERE category='failed_logon') AS failures
            FROM endpoint_events""").fetchone())
        latest = [dict(r) for r in db.execute("""SELECT id,at_ms,source,code,category,resource,logon_type,
            substr(account,1,10) AS account_ref,
            signal,related_id FROM endpoint_events ORDER BY at_ms DESC,id DESC LIMIT 60""")]
        return dict(status=status,last_ms=control["last_ms"],health=channels,recent=latest,**counts)
