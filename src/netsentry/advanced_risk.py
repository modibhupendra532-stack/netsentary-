"""Read-only, time-decayed review priorities for open incidents and local entities."""

import json
import logging
import sqlite3
from collections import defaultdict

from . import forecast_v2, learning, memory, model_registry, statistical
from .database import connect
from .settings import Settings
from .severity import severity_for

LOG = logging.getLogger(__name__)
MINUTE = learning.MINUTE
HALF_LIFE = 6 * learning.HOUR
RELIABILITY = {"rule": 1., "session": .85, "endpoint": 1., "slow": .85, "ml": .75,
               "statistical": 1.}
LINKS = {"process_lifetime": 1., "parent_child": 1., "session": 1.,
         "directed_pair": .75, "account": .6, "peer": .4}


def _forecast(raw: str, version: str) -> float:
    """Accept a qualified escalation head only. A negative forecast cannot cancel observations."""
    try:
        result = json.loads(raw)
        p, confidence = result["escalation_probability"], result["confidence"]
        if (result["status"] == "ok" and result["model_version"] == version
                and type(p) in (float, int) and .75 <= p <= 1
                and type(confidence) in (float, int) and 0 < confidence <= 1):
            return p * confidence
    except (ValueError, TypeError, KeyError):
        LOG.warning("Ignoring malformed session forecast")
    return 0.


def _score(events: list[dict], now: int, weights: dict, assets: dict, forecast: float = 0.) -> dict:
    """Pool one observation per stage/minute. Bound corroboration, history and linked stage changes."""
    shares = {k: weights.get(k, 0)/sum(weights.values()) for k in ("rule","anomaly","forecast")}
    buckets = {}
    by_id = {}
    for e in events:
        if e["at_ms"] > now:
            continue
        source = e["source"]
        channel = "anomaly" if source in ("ml","statistical") else "rule"
        if not shares[channel]:
            continue
        factor = RELIABILITY[source] * e.get("quality", 1.)
        decay = 2 ** (-(now-e["at_ms"])/HALF_LIFE)
        value = e["weight"] * factor * decay
        if value <= 0:
            continue
        key = (channel, e["at_ms"]//MINUTE, "activity" if channel == "anomaly" else e["stage"])
        if e.get("id"):
            by_id[e["id"]] = e
        if key not in buckets or buckets[key][0] < value:
            buckets[key] = (value, e, factor, decay)

    peaks, minutes, transitions = {}, {}, {}
    for (channel, minute, _), (value, e, factor, decay) in buckets.items():
        if channel not in peaks or peaks[channel]["points"] < value:
            peaks[channel] = dict(points=value, source=e["source"], kind=e["kind"],
                                  at_ms=e["at_ms"], reliability=factor, decay=round(decay, 5))
        minutes[minute] = max(minutes.get(minute, 0.), value)
        old = by_id.get(e.get("prior_id"))
        if (old and old["case_id"] == e["case_id"] and old["stage"] != e["stage"]
                and old["at_ms"] < e["at_ms"]):
            link = LINKS.get(e["relation"], 0)
            strength = min(factor, RELIABILITY[old["source"]]*old.get("quality", 1.))
            edge = (old["stage"], e["stage"])
            points = 8 * link * strength * 2 ** (-(now-old["at_ms"])/HALF_LIFE)
            transitions[edge] = max(transitions.get(edge, 0.), points)

    # Supporting evidence can raise review priority without diluting a strong observed signal.
    lead = max(peaks, key=lambda k: peaks[k]["points"], default=None)
    base = peaks[lead]["points"] if lead else 0.
    support = sum(shares[k]*r["points"] for k,r in peaks.items() if k != lead)
    prior = sorted(minutes.values(), reverse=True)[1:4]
    # Apply the asset adjustment only to its own observation. Old high-impact events fade too.
    adjusted, sensitivity = max(((value*(1+(assets.get(e["kind"],40)-40)/300),
                                  assets.get(e["kind"],40)) for value,e,_,_ in buckets.values()),
                                default=(0.,40))
    parts = dict(observed=base, support=.5*support, history=.07*sum(prior),
                 chain=min(16.,sum(transitions.values())),
                 forecast=50*shares["forecast"]*forecast if base else 0.,
                 asset=adjusted-base)
    parts = {k:round(v, 3) for k,v in parts.items()}
    score = round(min(100., sum(parts.values())), 2)
    for peak in peaks.values():
        peak["points"] = round(peak["points"], 3)
    return dict(score=score, severity=severity_for(score), components=parts, peaks=peaks,
                asset_sensitivity=sensitivity, observations=len(buckets), minutes=len(minutes),
                transitions=[" → ".join(edge) for edge in sorted(transitions)])


def _identities(db: sqlite3.Connection, salt: bytes, now: int) -> tuple[dict,dict]:
    """Bind only unambiguous app names observed for the exact PID and process birth."""
    apps = {}
    for pid, birth, name in db.execute("""SELECT DISTINCT pid,process_start_ms,process_name
        FROM process_events WHERE observed_at_ms BETWEEN ? AND ? AND process_name!=''
        AND pid>0 AND process_start_ms>0""", (now-7*memory.DAY,now)):
        key = memory._key(salt, "process", pid, birth)
        if apps.setdefault(key, name.casefold()) != name.casefold():
            apps[key] = None
    owners = dict(db.execute("SELECT process,account FROM memory_owners WHERE updated_ms<=?", (now,)))
    return apps, owners


def _forecasts(db: sqlite3.Connection, now: int, version: str) -> dict:
    """Latest issuance wins, even if the model abstained or the version changed."""
    scores = {}
    rows = db.execute("""SELECT case_id,result FROM session_forecasts f
        JOIN incident_events e ON e.id=f.event WHERE issued_ms>? AND issued_ms<=?
        AND e.at_ms<=issued_ms ORDER BY issued_ms DESC,event DESC""",(now-forecast_v2.HORIZON,now))
    for case, raw in rows:
        if case not in scores:
            scores[case] = _forecast(raw, version)
    return scores


def report(settings: Settings, case: int | None = None) -> dict:
    """Build pseudonymous risk explanations without changing alert scores, labels or actions."""
    path = learning.location(settings)
    if not path.is_file():
        return {"status":"waiting"}
    try:
        stats = statistical.scan(path)
    except (ValueError, sqlite3.Error, OSError):
        LOG.warning("Statistical evidence unavailable for risk review")
        stats = {"status":"unavailable"}
    try:
        active = model_registry.active_session()
        model = "active" if active else "not_trained"
    except (OSError, ValueError, model_registry.ModelRegistryError):
        LOG.warning("Session model unavailable for review")
        active, model = None, "invalid_model"
    now = learning.now_ms()
    groups = defaultdict(list)
    links = defaultdict(set)
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"incident_state","memory_settings","memory_owners"} <= tables:
            return {"status":"waiting"}
        state = db.execute("SELECT * FROM incident_state").fetchone()
        if not state:
            return {"status":"waiting"}
        salt = db.execute("SELECT salt FROM memory_settings").fetchone()[0]
        apps, owners = _identities(db, salt, now)
        forecasts = _forecasts(db, now, active[0]) if active and "session_forecasts" in tables else {}
        hosts = (db.execute("SELECT DISTINCT host_id FROM network_events LIMIT 2").fetchall()
                 if settings.forecasting.asset_sensitivity else [])
        assets = settings.forecasting.asset_sensitivity.get(hosts[0][0], {}) if len(hosts)==1 else {}
        for row in db.execute("""SELECT e.* FROM incident_events e JOIN incident_cases c
                ON c.id=e.case_id WHERE c.closed_ms IS NULL AND e.at_ms<=? ORDER BY e.at_ms,e.id""",(now,)):
            e = dict(row)
            if e["source"] == "endpoint" and state["endpoint_status"] != "running":
                e["quality"] = .8
            actor = e["actor"]
            account = e["account"] or owners.get(actor)
            for scope, subject in (("incident",e["case_id"]), ("process",actor),
                                   ("application",apps.get(actor)), ("user",account)):
                if subject:
                    groups[scope, subject].append(e)
            if actor:
                links[actor,e["at_ms"]//MINUTE].add(e["case_id"])

    for signal in stats.get("signals", []):
        if not signal["change"].endswith("_up") or signal["minute_ms"]+MINUTE > now:
            continue
        scope, subject = signal["scope"], signal["subject"]
        quality = {"high":1., "moderate":.75, "low":.5}[signal["confidence"]]
        e = dict(at_ms=signal["minute_ms"], source="statistical", kind=signal["metric"],
                 stage="activity", weight=35, quality=quality*(1 if stats["status"]=="ok" else .8))
        groups[scope,subject].append(e)
        if scope == "process":
            for linked in links[subject, e["at_ms"]//MINUTE]:
                groups["incident",linked].append(e)
            if owners.get(subject):
                groups["user",owners[subject]].append(e)
    rows = []
    for (scope, subject), events in groups.items():
        if case is not None and (scope,subject) != ("incident",case):
            continue
        incident = scope == "incident"
        key = subject if incident else memory._key(salt,"risk",scope,subject)[:16]
        result = _score(events, now, settings.risk.weights, assets, forecasts.get(subject,0.) if incident else 0.)
        rows.append(dict(scope=scope, subject=key, **result))
    return dict(status="stale" if now-state["end_ms"]>3*MINUTE else "ok", at_ms=now,
                through_ms=state["end_ms"], endpoint=state["endpoint_status"], model=model,
                statistics=stats["status"], weights=settings.risk.weights, half_life_ms=HALF_LIFE,
                rows=sorted(rows,key=lambda r:(-r["score"],r["scope"],r["subject"])))
