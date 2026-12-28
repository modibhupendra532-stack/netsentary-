"""Read-only multi-endpoint review. All times are UTC, with no enforcement or training."""

from collections import Counter, defaultdict, deque
import json
from math import log1p
from pathlib import Path
from statistics import median

from . import fleet, fleet_intel, learning
from .database import connect

M = fleet.MINUTE
HISTORY = 30
HORIZON = 15*M


def _surge(history: deque, current: int) -> bool:
    """Require both an unusual log-volume change and at least 1 MiB above typical send volume."""
    center = median(history)
    values = [log1p(n) for n in history]
    middle = median(values)
    spread = 1.4826*median(abs(n-middle) for n in values)
    return current-center >= 1048576 and log1p(current)-middle >= 4*max(0.35,spread)


def report(primary: Path, window: int = 60) -> dict:
    """Compare enabled sources using only complete minutes and strictly prior baselines."""
    if type(window) is not int or not 1 <= window <= 180:
        raise ValueError("Select 1 to 180 minutes")
    now = learning.now_ms()
    end = now//M*M
    start = end-window*M
    feed = fleet_intel.load(primary)
    result = dict(status="not_started", worker="stopped", start_ms=start, end_ms=end,
                  intelligence=feed.status(now) if feed else "not_configured",
                  feed_version=feed.version if feed else None, nodes=[], audit=[],
                  shared_contacts=[], coordinated_uploads=[], comparable_minutes=0,
                  matched_contacts=0, analysis_limited=False)
    path = fleet.location(primary)
    if not path.is_file():
        return result
    active = {}
    contacts = {}
    groups = defaultdict(list)
    coverage = Counter()
    comparable = Counter()
    history = deque(maxlen=HISTORY)
    with connect(path,read_only=True) as db:
        db.execute("BEGIN")
        local = db.execute("SELECT node FROM fleet_identity").fetchone()[0]
        worker = db.execute("SELECT heartbeat,state FROM fleet_worker WHERE id=1").fetchone()
        if worker:
            result["worker"] = worker[1] if 0<=now-worker[0]<=120000 else "stale"
        result["audit"] = [dict(r) for r in db.execute(
            "SELECT at_ms,node,action,added FROM fleet_audit ORDER BY id DESC LIMIT 20")]
        for row in db.execute("""SELECT n.*,(SELECT max(minute) FROM fleet_minutes m
                WHERE m.node=n.node) AS latest FROM fleet_nodes n ORDER BY node"""):
            stamp = row["latest"]
            state = "suspended" if not row["enabled"] else (
                "fresh" if stamp is not None and 0 <= now-stamp-M <= 3*M else "stale")
            info = dict(node=row["node"],local=row["node"]==local,system=row["system"],
                        source=row["source"],latest_ms=stamp,state=state,minutes=0,packets=0,
                        sent=0,received=0,baseline_minutes=0,upload_surges=0,contacts=0,linked=0)
            result["nodes"].append(info)
            if row["enabled"]:
                active[row["node"]] = info
        for row in db.execute("""SELECT m.* FROM fleet_minutes m JOIN fleet_nodes n USING(node)
                WHERE n.enabled=1 AND minute>=? AND minute<? ORDER BY m.minute,m.node""",
                              (start-HORIZON,end)):
            node,t = row["node"],row["minute"]
            info = active[node]
            if t >= start:
                info["minutes"] += 1
                for field in ("packets","sent","received"):
                    info[field] += row[field]
                coverage[row["coverage"]] += 1
            for key,linked in json.loads(row["hits"]):
                if t >= start:
                    info["contacts"] += 1
                    info["linked"] += int(linked)
                    result["matched_contacts"] += 1
                if key not in contacts and len(contacts)>=10000:
                    result["analysis_limited"] = True
                    continue
                # Preserve one witness per endpoint. Require a bounded pair, never a chain.
                witnesses = contacts.setdefault(key,{})
                for other in list(witnesses):
                    if witnesses[other][0] < t-HORIZON:
                        del witnesses[other]
                witnesses[node] = (t,linked,json.loads(row["stages"]))
                if t >= start and len(witnesses)>1:
                    if len(result["shared_contacts"]) >= 100:
                        result["analysis_limited"] = True
                        continue
                    result["shared_contacts"].append(dict(reference=key[:16], minute_ms=t,
                        nodes=sorted(witnesses), linked_nodes=sorted(k for k,v in witnesses.items() if v[1]),
                        first_ms=min(v[0] for v in witnesses.values()),
                        coincident_stages=sorted({s for v in witnesses.values() for s in v[2]})))
        for node,info in active.items():
            history.clear()
            previous = None
            for t,session,sent in db.execute("""SELECT minute,session,sent FROM fleet_minutes
                     WHERE node=? AND minute>=? AND minute<? ORDER BY minute""",(node,start-HISTORY*M,end)):
                if previous != (t-M,session):
                    history.clear()
                if t>=start and len(history)==HISTORY:
                    info["baseline_minutes"] += 1
                    group = (t,info["source"])
                    comparable[group] += 1
                    if _surge(history,sent):
                        groups[group].append(node)
                        info["upload_surges"] += 1
                history.append(sent)
                previous = t,session
    result["coverage"] = dict(coverage)
    result["comparable_minutes"] = len({t for (t,_),n in comparable.items() if n>=2})
    result["coordinated_uploads"] = [dict(minute_ms=t,source=s,nodes=nodes,eligible=comparable[t,s])
                                    for (t,s),nodes in sorted(groups.items()) if len(nodes)>1]
    observed = sum(info["minutes"]>0 for info in active.values())
    result["status"] = "multi_endpoint" if observed>1 else "single_endpoint" if observed else "no_recent_data"
    return result
