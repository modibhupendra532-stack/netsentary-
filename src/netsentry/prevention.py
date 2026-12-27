"""Decide, approve, enforce and reverse local network controls with an append-only SQLite audit."""

import json
import logging
import os
import socket
import sqlite3
import subprocess
import time
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
from typing import Iterator
from uuid import UUID, uuid4

from .database import connect, write_transaction
from .forecast import MODEL_VERSION, POLICIES, classify
from .settings import PreventionSettings
from .storage import RISK_SOURCE

LOG = logging.getLogger(__name__)
SOURCE = "netsentry.prevention.v1"
LEASE_MS = 300_000
MAX_AGE_MS = 600_000
OPERATION_STALE_MS = 30_000
PROTECTED_PORTS = frozenset((53, 67, 68, 88, 123, 389, 464, 546, 547, 636, 3268, 3269))
PROTECTED_PROCESSES = frozenset(("system", "lsass.exe", "services.exe", "svchost.exe",
                                 "wininit.exe", "csrss.exe", "msmpeng.exe", "winlogon.exe"))


class PreventionError(RuntimeError):
    """An unsafe transition, storage failure or unsuccessful native operation."""


@dataclass(frozen=True)
class Decision:
    """Policy outcome tied to a particular scored alert and observed destination."""

    action: str
    peer: str
    port: int
    protocol: str
    reason: str
    fingerprint: str
    deadline: int | None
    auto: bool = False
    local_ip: str = ""
    local_port: int = 0


_INPUT = """SELECT a.*,f.window_end_ms,n.id AS flow_id,n.host_id,n.direction,n.src_ip,n.src_port,n.dst_ip,n.dst_port,n.protocol,
    p.status AS forecast_status,p.class_name AS forecast_name,p.probability,p.issued_at_ms AS forecast_at,
    p.kind AS forecast_kind,json_type(p.details_json,'$.is_primary') AS is_primary,
    p.model_version,p.horizon_seconds,p.details_json AS forecast_details,proc.process_name,proc.pid
    FROM alerts a JOIN feature_vectors f ON f.id=a.feature_vector_id
    JOIN correlated_events c ON c.id=f.correlated_event_id JOIN network_events n ON n.id=c.network_event_id
    LEFT JOIN process_events proc ON proc.id=c.process_event_id
    LEFT JOIN forecasts p ON p.id=a.primary_forecast_id AND p.feature_vector_id=f.id
    WHERE json_extract(a.evidence_json,'$[#-1].source')=?
    AND json_extract(a.evidence_json,'$[#-1].state')='active'"""


def _operator() -> str:
    """Identify the local OS principal for a human decision."""
    if os.name == "nt":
        return os.getlogin()
    import pwd
    return pwd.getpwuid(os.getuid()).pw_name


def _now() -> int:
    return time.time_ns() // 1_000_000


def _critical(name: str | None, pid: int | None) -> bool:
    """Recognize a small conservative set of critical Windows process identities."""
    base = (name or "").replace("\\","/").rsplit("/",1)[-1].casefold()
    return pid in (0,4) or base in PROTECTED_PROCESSES


def _protected(row: sqlite3.Row, policy: PreventionSettings) -> bool:
    """Protect essential infrastructure and never interpret mapped IPv6 as a separate peer."""
    try:
        peer = ip_address(row["dst_ip"])
        local = ip_address(row["src_ip"])
    except ValueError:
        return True
    return (peer.version != local.version or peer == local or "%" in str(local)
            or getattr(peer,"ipv4_mapped",None) is not None or str(peer) in policy.protected_peers
            or row["dst_port"] in PROTECTED_PORTS or _critical(row["process_name"],row["pid"]))


def _shared_service(db: sqlite3.Connection, row: sqlite3.Row, now: int) -> bool:
    """A hard block spans local ports, including other recent users of the remote service."""
    matches = db.execute("""SELECT DISTINCT p.process_name,p.pid FROM network_events n
        JOIN correlated_events c ON c.network_event_id=n.id JOIN process_events p ON p.id=c.process_event_id
        WHERE n.host_id=? AND n.last_seen_ms BETWEEN ? AND ? AND n.direction='outbound'
        AND n.dst_ip=? AND n.dst_port=? AND n.protocol=?""",
        (row["host_id"], now-MAX_AGE_MS, now, row["dst_ip"],row["dst_port"],row["protocol"]))
    return any(_critical(name,pid) for name,pid in matches)


def _corroborates(row: sqlite3.Row, detector: str | None) -> bool:
    """Only an active, matching primary ten-minute forecast can support soft approval."""
    if not (row["forecast_kind"] == "horizon_risk" and row["forecast_status"] == "active"
            and row["is_primary"] == "true" and row["forecast_at"] == row["window_end_ms"]
            and row["model_version"] == MODEL_VERSION and row["horizon_seconds"] == 600
            and row["forecast_name"] == detector and isinstance(row["probability"],(int,float))
            and .85 <= row["probability"] <= 1):
        return False
    details = json.loads(row["forecast_details"])
    signals = details.get("signals")
    return (detector in POLICIES and details.get("as_of_ms") == row["window_end_ms"]
            and isinstance(signals,list) and all(isinstance(v,str) and v for v in signals)
            and classify(detector,row["probability"],signals)[0] == "active")


def decide(row: sqlite3.Row, policy: PreventionSettings, now: int, *,
           db: sqlite3.Connection | None = None) -> Decision:
    """Constrain enforcement to a recent, local, evidence-backed outbound service."""
    evidence = json.loads(row["evidence_json"])
    head = evidence[0]
    at = row["window_end_ms"]
    protected = _protected(row,policy) or (policy.mode=="hard" and 0<=now-at<MAX_AGE_MS
                and (db is None or _shared_service(db,row,now)))
    fingerprint = sha256(json.dumps([row["feature_vector_id"], at, row["risk_score"], row["evidence_json"],
        row["primary_forecast_id"], row["forecast_status"], row["probability"], row["is_primary"],
        row["host_id"], row["direction"], row["src_ip"], row["src_port"], row["dst_ip"], row["dst_port"], row["protocol"], policy.mode,
        policy.require_approval, sorted(policy.auto_approve_peers), sorted(policy.protected_peers),
        row["forecast_kind"],row["forecast_name"],row["forecast_at"],row["model_version"],
        row["horizon_seconds"],row["forecast_details"],protected]).encode()).hexdigest()
    action, reason = "observe", "Monitoring policy"
    peer, port, protocol, deadline, auto = "", 0, "", None, False
    local_ip, local_port = "", 0
    if policy.mode not in ("monitor-only", "soft", "hard"):
        raise PreventionError("Unknown prevention mode.")
    if policy.mode != "monitor-only":
        reason = "No attributable high-risk outbound service"
        if not 0 <= now - at < MAX_AGE_MS:
            reason = "Observation outside the response window"
        elif row["host_id"].casefold() != socket.gethostname().casefold():
            reason = "Observation belongs to another host"
        elif row["direction"] != "outbound":
            reason = "Inbound and local traffic are observation only"
        elif protected:
            reason = "Protected peer, critical service or unsafe address scope"
        elif (row["risk_score"] >= 70 and row["direction"] == "outbound" and row["protocol"] in ("TCP", "UDP")
              and head.get("source") == "netsentry.detect.v1" and head.get("state") == "active"
              and head.get("detector") in ("c2_beaconing", "data_exfiltration", "lateral_movement")
              and head.get("window_end_ms") == at and row["flow_id"] in head.get("supporting_flow_ids", [])
              and (policy.mode != "soft" or (row["src_port"] and 1 <= row["src_port"] <= 65535))
              and row["dst_port"] and 1 <= row["dst_port"] <= 65535):
            ip = ip_address(row["dst_ip"])
            if not (ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local
                    or ip.is_reserved or "%" in str(ip) or str(ip) == "255.255.255.255"):
                peer, port, protocol = str(ip), row["dst_port"], row["protocol"]
                action = "restrict_connection" if policy.mode == "soft" else "block"
                if action == "restrict_connection":
                    local_ip, local_port = str(ip_address(row["src_ip"])), row["src_port"]
                reason = f"Scored {head['detector']} on observed outbound service"
                deadline = at + MAX_AGE_MS
                auto = (action == "restrict_connection" and not policy.require_approval and peer in policy.auto_approve_peers
                        and _corroborates(row,head["detector"]))
    return Decision(action, peer, port, protocol, reason, fingerprint, deadline, auto, local_ip, local_port)


# Fixed program. All variable operands are validated data passed through the environment.
_NATIVE = r"""
$ErrorActionPreference = 'Stop'
$name = $env:NS_RULE
$addr = $env:NS_ADDRESS
$port = [uint16]$env:NS_PORT
$proto = $env:NS_PROTOCOL
$soft = $env:NS_KIND -eq 'restrict_connection'
$apply = $env:NS_OPERATION -eq 'apply'
function Owned { Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Name -eq $name }
$rule = Owned
if ($rule -and $rule.Group -ne 'NetSentry') { throw 'Ownership mismatch' }
if ($apply -and !$rule) {
    $scope = @{ RemoteAddress=$addr; RemotePort=$port; Protocol=$proto }
    if ($soft) {
        $scope.LocalAddress = $env:NS_LOCAL
        $scope.LocalPort = [uint16]$env:NS_LPORT
    }
    New-NetFirewallRule -Name $name -DisplayName $name -Group 'NetSentry' -PolicyStore PersistentStore -Enabled True -Direction Outbound -Action Block @scope | Out-Null
} elseif (!$apply -and $rule) {
    Remove-NetFirewallRule -Name $name -PolicyStore PersistentStore -Confirm:$false
}
$rule = Owned
if ([bool]$rule -ne $apply) { throw 'Unexpected local policy state' }
if ($apply) {
    $active = Get-NetFirewallRule -Name $name -PolicyStore ActiveStore
    $af = $active | Get-NetFirewallAddressFilter
    $pf = $active | Get-NetFirewallPortFilter
    if ($active.Enabled -ne 'True' -or $active.Direction -ne 'Outbound' -or $active.Action -ne 'Block' -or $active.Group -ne 'NetSentry') { throw 'Unexpected action' }
    if ([ipaddress]([string]$af.RemoteAddress) -ne [ipaddress]$addr -or [string]$pf.RemotePort -ne [string]$port -or [string]$pf.Protocol -ne $proto) { throw 'Unexpected remote scope' }
    if ($soft -and ([ipaddress]([string]$af.LocalAddress) -ne [ipaddress]$env:NS_LOCAL -or [string]$pf.LocalPort -ne $env:NS_LPORT)) { throw 'Unexpected local scope' }
} elseif (Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object Name -eq $name) {
    throw 'Rule remains active'
}
"""


def enforce(action: str, details: dict, *, remove: bool) -> None:
    """Install or remove exactly this request's native policy and verify the resulting OS state."""
    if os.name != "nt" or action not in ("block", "restrict_connection"):
        raise PreventionError("Native network enforcement requires Windows and a supported action.")
    peer = str(ip_address(details["peer"]))
    name = "NetSentry-" + UUID(details["token"]).hex
    port, protocol = details["port"], details["protocol"]
    if type(port) is not int or not 1 <= port <= 65535 or protocol not in ("TCP", "UDP"):
        raise PreventionError("Invalid network action scope.")
    env = dict(os.environ, NS_RULE=name, NS_ADDRESS=peer, NS_PORT=str(port), NS_PROTOCOL=protocol,
               NS_KIND=action, NS_OPERATION="remove" if remove else "apply")
    if action == "restrict_connection":
        local = ip_address(details["local_ip"])
        local_port = details["local_port"]
        if local.version != ip_address(peer).version or type(local_port) is not int or not 1 <= local_port <= 65535:
            raise PreventionError("Invalid local connection scope.")
        env.update(NS_LOCAL=str(local), NS_LPORT=str(local_port))
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    try:
        subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-Command", _NATIVE], env=env,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                       timeout=25, check=True, creationflags=subprocess.CREATE_NO_WINDOW)
    except (subprocess.SubprocessError, OSError) as exc:
        LOG.error("Native prevention operation failed (%s)", type(exc).__name__)
        raise PreventionError("Windows did not confirm the policy change. Check administrator rights and policy services.") from None

@contextmanager
def _transaction(path: str | Path) -> Iterator[sqlite3.Connection]:
    """Serialize state transitions across threads and CLI processes."""
    try:
        with connect(path) as db, write_transaction(db):
            db.execute("BEGIN IMMEDIATE")
            yield db
    except (sqlite3.Error, ValueError, KeyError, TypeError, OSError) as exc:
        LOG.error("Prevention transaction failed (%s)", type(exc).__name__)
        raise PreventionError("Could not read or persist prevention state.") from None


def _history(db: sqlite3.Connection, request: int) -> list[sqlite3.Row]:
    rows = db.execute("""WITH RECURSIVE chain(id) AS (
        SELECT id FROM actions WHERE id=? AND previous_action_id IS NULL AND json_extract(details_json,'$.source')=?
        UNION ALL SELECT a.id FROM actions a JOIN chain ON a.previous_action_id=chain.id)
        SELECT a.* FROM actions a JOIN chain ON a.id=chain.id ORDER BY a.id""", (request, SOURCE)).fetchall()
    if not rows:
        raise PreventionError("Unknown prevention request ID.")
    return rows


def audit(path: str | Path, request: int) -> list[dict]:
    """Return the chronological, linked audit entries for one decision."""
    with _transaction(path) as db:
        return [dict(row) for row in _history(db, request)]


_TRANSITIONS = {
    "pending": {"approved","denied","cancelled"}, "approved": {"applying","cancelled"},
    "applying": {"applied","apply_failed","reverting"}, "applied": {"reverting"},
    "apply_failed": {"reverting"}, "reverting": {"rolled_back","rollback_failed"},
    "rollback_failed": {"reverting"},
}


def _consistent(rows: list[sqlite3.Row]) -> bool:
    """Validate linkage, scope, approval order, expiry and chronological audit entries."""
    root = rows[0]
    if root["action_type"] == "observe":
        if root["status"] != "observed" or root["expires_at_ms"] is not None:
            return False
    elif (root["action_type"] not in ("block","restrict_connection") or root["status"] != "pending"
          or not root["expires_at_ms"] or not 0 < root["expires_at_ms"]-root["recorded_at_ms"] <= LEASE_MS):
        return False
    for i,row in enumerate(rows):
        details = json.loads(row["details_json"] or "null")
        if not row["actor"] or not isinstance(details,dict) or details.get("source") != SOURCE:
            return False
        if not i:
            continue
        parent = rows[i-1]
        if (row["previous_action_id"] != parent["id"]
                or row["recorded_at_ms"] < parent["recorded_at_ms"]
                or row["status"] not in _TRANSITIONS.get(parent["status"],())
                or any(row[k] != root[k] for k in ("alert_id","action_type","target","expires_at_ms"))
                or (row["status"] in ("approved","applying","applied")
                    and row["recorded_at_ms"] >= root["expires_at_ms"])
                or (row["status"] == "approved" and row["actor"] == "netsentry"
                    and root["action_type"] != "restrict_connection")):
            return False
    return True


def _stopped(db: sqlite3.Connection) -> bool:
    """The stop latch survives worker exits and is independent of YAML reloads."""
    row = db.execute("SELECT stopped FROM prevention_switch ORDER BY id DESC LIMIT 1").fetchone()
    return bool(row and row[0])


def _append(db: sqlite3.Connection, parent: sqlite3.Row, state: str, actor: str, reason: str) -> None:
    db.execute("""INSERT INTO actions(alert_id,previous_action_id,recorded_at_ms,action_type,target,status,
        actor,expires_at_ms,details_json) VALUES(?,?,?,?,?,?,?,?,?)""",
        (parent["alert_id"], parent["id"], _now(), parent["action_type"], parent["target"], state,
         actor, parent["expires_at_ms"], json.dumps({"source": SOURCE, "reason": reason})))


def _current(db: sqlite3.Connection, root: sqlite3.Row, details: dict, policy: PreventionSettings) -> bool:
    if _stopped(db):
        return False
    row = db.execute(_INPUT + " AND a.id=?", (RISK_SOURCE, root["alert_id"])).fetchone()
    newest = db.execute("""SELECT MAX(id) FROM actions WHERE alert_id=? AND previous_action_id IS NULL
        AND json_extract(details_json,'$.source')=?""", (root["alert_id"], SOURCE)).fetchone()[0]
    if row is None or newest != root["id"] or _now() >= root["expires_at_ms"]:
        return False
    d = decide(row, policy, _now(),db=db)
    chain = _history(db,root["id"])
    automatic = any(r["status"]=="approved" and r["actor"]=="netsentry" for r in chain)
    return (_consistent(chain) and (not automatic or d.auto)
            and d.fingerprint == details["fingerprint"] and d.action == root["action_type"]
            and (d.peer, d.port, d.protocol, d.local_ip, d.local_port) ==
            (details["peer"], details["port"], details["protocol"], details["local_ip"], details["local_port"]))


def plan(path: str | Path, policy: PreventionSettings) -> list[int]:
    """Audit monitor decisions and create one request per distinct risk/policy snapshot."""
    requests = []
    with _transaction(path) as db:
        if _stopped(db):
            return []
        for row in db.execute(_INPUT + " ORDER BY a.id", (RISK_SOURCE,)):
            now = _now()
            d = decide(row, policy, now,db=db)
            previous = db.execute("""SELECT id,details_json FROM actions WHERE alert_id=?
                AND previous_action_id IS NULL AND json_extract(details_json,'$.source')=? ORDER BY id DESC LIMIT 1""",
                (row["id"], SOURCE)).fetchone()
            if previous and json.loads(previous["details_json"])["fingerprint"] == d.fingerprint:
                continue
            state = "observed" if d.action == "observe" else "pending"
            target = f"{d.protocol} [{d.peer}]:{d.port}" if d.peer else f"alert/{row['id']}"
            if d.local_ip:
                target = f"{d.protocol} [{d.local_ip}]:{d.local_port} -> [{d.peer}]:{d.port}"
            details = {"source": SOURCE, "local_ip": d.local_ip, "local_port": d.local_port, "reason": d.reason, "fingerprint": d.fingerprint,
                       "peer": d.peer, "port": d.port, "protocol": d.protocol, "host": row["host_id"],
                       "severity": row["severity"], "score": row["risk_score"], "token": uuid4().hex}
            expires = min(d.deadline, now + LEASE_MS) if d.deadline is not None else None
            request = db.execute("""INSERT INTO actions(alert_id,recorded_at_ms,action_type,target,status,
                actor,expires_at_ms,details_json) VALUES(?,?,?,?,?,'netsentry',?,?)""",
                (row["id"], now, d.action, target, state, expires, json.dumps(details))).lastrowid
            requests.append(request)
            if d.auto:
                _append(db, _history(db, request)[0], "approved", "netsentry",
                        "Allowlisted low-impact peer and corroborating high-confidence forecast")
    return requests


def review(path: str | Path, request: int, policy: PreventionSettings, *, approve: bool) -> str:
    """Record a local operator's approval or denial for an open request."""
    with _transaction(path) as db:
        rows = _history(db, request)
        root, last = rows[0], rows[-1]
        state = "approved" if approve else "denied"
        if last["status"] == state:
            return state
        if last["status"] != "pending":
            raise PreventionError("Only pending requests can be reviewed.")
        reason = "Local operator decision"
        if approve and not _current(db, root, json.loads(root["details_json"]), policy):
            state, reason = "cancelled", "Evidence, policy or response window changed"
        _append(db, last, state, _operator(), reason)
        return state


def _operate(path: str | Path, request: int, policy: PreventionSettings, *, remove: bool, actor: str) -> str:
    """Commit intent and state before native I/O; never hold the database lock across PowerShell."""
    intent = "reverting" if remove else "applying"
    done = "rolled_back" if remove else "applied"
    with _transaction(path) as db:
        rows = _history(db, request)
        root, last = rows[0], rows[-1]
        details = json.loads(root["details_json"])
        if details["host"].casefold() != socket.gethostname().casefold():
            raise PreventionError("This action belongs to a different host.")
        if last["status"] == done:
            return done
        allowed = ("applied", "applying", "apply_failed", "rollback_failed", "reverting") if remove else ("approved", "applying")
        if last["status"] not in allowed:
            raise PreventionError("Action state does not permit this operation.")
        if (last["status"] in ("applying", "reverting")
                and _now() - last["recorded_at_ms"] < OPERATION_STALE_MS):
            return last["status"]
        if not remove and last["status"] == "applying":
            # A prior worker may have exited after installation. Recover by removal only.
            intent, done, remove = "reverting", "rolled_back", True
        if not remove and last["status"] == "approved" and not _current(db, root, details, policy):
            _append(db, last, "cancelled", actor, "Approval scope or expiry changed")
            return "cancelled"
        if last["status"] != intent:
            _append(db, last, intent, actor, "Remove owned network policy" if remove else "Install approved network policy")

    def record_failure(state: str) -> None:
        with _transaction(path) as db:
            rows = _history(db, request)
            if rows[-1]["status"] == intent:
                _append(db, rows[-1], state, actor, "Native policy state unconfirmed")

    if not remove:
        with _transaction(path) as db:
            rows = _history(db, request)
            root, last = rows[0], rows[-1]
            if last["status"] != intent:
                return last["status"]
            if not _current(db, root, details, policy):
                _append(db, last, "reverting", actor, "Evidence, approval window or policy changed")
                remove, intent, done = True, "reverting", "rolled_back"

    try:
        enforce(root["action_type"], details, remove=remove)
    except PreventionError:
        record_failure("rollback_failed" if remove else "apply_failed")
        LOG.error("Prevention request %d requires reconciliation", request)
        raise

    if not remove:
        with _transaction(path) as db:
            rows = _history(db, request)
            root, last = rows[0], rows[-1]
            if last["status"] != intent:
                return last["status"]
            if not _current(db, root, details, policy):
                _append(db, last, "reverting", actor, "Evidence, approval window or policy changed")
                intent, done, remove = "reverting", "rolled_back", True
            else:
                _append(db, last, done, actor, "Policy installation verified")
                return done
        try:
            enforce(root["action_type"], details, remove=True)
        except PreventionError:
            with _transaction(path) as db:
                rows = _history(db, request)
                if rows[-1]["status"] == intent:
                    _append(db, rows[-1], "rollback_failed", actor, "Native policy state unconfirmed")
            LOG.error("Prevention request %d requires reconciliation", request)
            raise

    with _transaction(path) as db:
        rows = _history(db, request)
        if rows[-1]["status"] != intent:
            return rows[-1]["status"]
        _append(db, rows[-1], done, actor, "Policy absence verified")
    return done


def execute(path: str | Path, request: int, policy: PreventionSettings) -> str:
    """Apply an approved, unexpired request to its originating host."""
    return _operate(path, request, policy, remove=False, actor="netsentry")


def check_applied(path: str | Path, request: int, policy: PreventionSettings) -> str:
    """Return the current state and revoke this single lease if its evidence or policy changed."""
    with _transaction(path) as db:
        rows = _history(db, request)
        root, last = rows[0], rows[-1]
        if last["status"] != "applied" or _current(db, root, json.loads(root["details_json"]), policy):
            return last["status"]
    return _operate(path, request, policy, remove=True, actor="netsentry")


def rollback(path: str | Path, request: int, policy: PreventionSettings) -> str:
    """Remove only the owned policy, including after a crash or a change to monitor mode."""
    return _operate(path, request, policy, remove=True, actor=_operator())


def reconcile(path: str | Path, policy: PreventionSettings) -> dict[int, str]:
    """Recover interrupted operations, revoke stale approvals and undo expired controls."""
    work = []
    changes = {}
    with _transaction(path) as db:
        # Only chain heads need attention. Root lookup follows the original audit linkage.
        roots = db.execute("""SELECT * FROM actions WHERE previous_action_id IS NULL
            AND action_type IN ('block','restrict_connection') AND json_extract(details_json,'$.source')=?""", (SOURCE,))
        for root in roots:
            details = json.loads(root["details_json"])
            if details["host"].casefold() != socket.gethostname().casefold():
                continue
            request = root["id"]
            last = _history(db, request)[-1]
            state = last["status"]
            if state in ("denied", "cancelled", "rolled_back"):
                continue
            valid = _current(db, root, details, policy)
            if state in ("approved", "pending") and not valid:
                _append(db, last, "cancelled", "netsentry", "Evidence, approval window or policy changed")
                changes[request] = "cancelled"
            elif state in ("approved", "applying", "apply_failed", "reverting", "rollback_failed", "applied"):
                remove = not valid or state in ("apply_failed", "reverting", "rollback_failed")
                if state != "applied" or remove:
                    work.append((request, remove))
    failures = []
    for request, remove in work:
        try:
            changes[request] = _operate(path, request, policy, remove=remove, actor="netsentry")
        except PreventionError:
            failures.append(request)
    if failures:
        raise PreventionError(f"Prevention operations failed for request IDs {failures}. Inspect their audit history.")
    return changes


def emergency_stop(path: str | Path, policy: PreventionSettings) -> dict:
    """Commit the stop before cleanup. Retain the latch even if native removal fails."""
    with _transaction(path) as db:
        if not _stopped(db):
            db.execute("INSERT INTO prevention_switch(recorded_at_ms,stopped,actor) VALUES(?,1,'operator')",
                       (_now(),))
    changes = reconcile(path,policy)
    with _transaction(path) as db:
        return {"stopped":_stopped(db),"transitions":changes,"outstanding":_open_requests(db)}


def _open_requests(db: sqlite3.Connection) -> list[int]:
    """Find unfinished local requests, including uncertain and in-flight native operations."""
    result = []
    for root in db.execute("""SELECT * FROM actions WHERE previous_action_id IS NULL
            AND action_type IN ('block','restrict_connection') AND json_extract(details_json,'$.source')=?""",
            (SOURCE,)):
        if json.loads(root["details_json"])["host"].casefold() == socket.gethostname().casefold():
            rows = _history(db,root["id"])
            if not _consistent(rows) or rows[-1]["status"] not in ("rolled_back","denied","cancelled"):
                result.append(root["id"])
    return result


def release_stop(path: str | Path) -> None:
    """Explicitly release a drained stop. This command never creates or executes a request."""
    with _transaction(path) as db:
        if _stopped(db):
            if _open_requests(db):
                raise PreventionError("Resolve outstanding controls or audit errors before release.")
            db.execute("INSERT INTO prevention_switch(recorded_at_ms,stopped,actor) VALUES(?,0,'operator')",
                       (_now(),))


def record_outcome(path: str | Path, request: int, outcome: str) -> None:
    """Record one explicit operator judgement of a confirmed block or restriction."""
    with _transaction(path) as db:
        rows = _history(db,request)
        if (outcome not in ("false_block","justified") or not _consistent(rows)
                or not any(row["status"]=="applied" for row in rows)):
            raise PreventionError("Only a verified application can receive a review.")
        if not db.execute("INSERT OR IGNORE INTO prevention_reviews VALUES(?,?,?)",
                          (request,_now(),outcome)).rowcount:
            raise PreventionError("An outcome is already recorded for this request.")
