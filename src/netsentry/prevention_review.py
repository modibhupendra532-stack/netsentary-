"""Read-only response recommendations and audit measurements for local operators."""

import json
import sqlite3
from collections import Counter
from dataclasses import replace
from pathlib import Path

from . import advanced_risk, prevention
from .database import connect
from .settings import PreventionSettings, Settings


def _ratio(successes: int, total: int) -> dict:
    """Missing observations provide no estimate."""
    return dict(count=successes, total=total, rate=successes/total if total else None)


def _metrics(db: sqlite3.Connection, tables: set[str]) -> dict:
    """Count unique requests, including unresolved attempts. Exclude malformed chains from rates."""
    reviews = (dict(db.execute("SELECT request,outcome FROM prevention_reviews"))
               if "prevention_reviews" in tables else {})
    counts = Counter()
    invalid, pending = [], []
    roots = db.execute("""SELECT id FROM actions WHERE previous_action_id IS NULL
        AND json_extract(details_json,'$.source')=? ORDER BY id""",(prevention.SOURCE,))
    seen = set()
    for request, in roots:
        rows = prevention._history(db,request)
        seen.update(r["id"] for r in rows)
        states = {r["status"] for r in rows}
        if not prevention._consistent(rows) or (request in reviews and "applied" not in states):
            invalid.append(request)
            continue
        counts["valid"] += 1
        counts["observations"] += int("observed" in states)
        counts["denied"] += int("denied" in states)
        counts["cancelled"] += int("cancelled" in states)
        counts["attempted"] += int("applying" in states)
        counts["verified"] += int("applied" in states)
        counts["removals"] += int("reverting" in states)
        counts["removed"] += int("rolled_back" in states)
        counts["rollback_failures"] += sum(r["status"]=="rollback_failed" for r in rows)
        counts["reviewed"] += int(request in reviews)
        counts["false"] += int(reviews.get(request)=="false_block")
        if rows[-1]["status"] in prevention._TRANSITIONS:
            pending.append(dict(request=request, state=rows[-1]["status"], expires=rows[0]["expires_at_ms"]))
    detached = [r[0] for r in db.execute("""SELECT id FROM actions
        WHERE json_extract(details_json,'$.source')=?""",(prevention.SOURCE,)) if r[0] not in seen]
    return dict(valid=counts["valid"], observations=counts["observations"], denied=counts["denied"],
                cancelled=counts["cancelled"], inconsistent=invalid, detached=detached, outstanding=pending,
                application=_ratio(counts["verified"],counts["attempted"]),
                rollback=_ratio(counts["removed"],counts["removals"]),
                rollback_failures=counts["rollback_failures"],
                false_block=_ratio(counts["false"],counts["reviewed"]),
                unreviewed=counts["verified"]-counts["reviewed"])


def _preview(db: sqlite3.Connection, policy: PreventionSettings, now: int) -> dict:
    """Evaluate counterfactual soft eligibility with every automatic action disabled."""
    soft = replace(policy,mode="soft",require_approval=True)
    counts = Counter()
    for row in db.execute(prevention._INPUT,(prevention.RISK_SOURCE,)):
        head = json.loads(row["evidence_json"])[0]
        counts["assessments"] += 1
        if not 0 <= now-row["window_end_ms"] < prevention.MAX_AGE_MS:
            counts["outside_window"] += 1
            continue
        decision = prevention.decide(row,soft,now)
        if decision.action != "restrict_connection":
            counts["observe"] += 1
            continue
        counts["eligible"] += 1
        if prevention._corroborates(row,head.get("detector")):
            counts["forecast_supported"] += 1
    return {key:counts[key] for key in ("assessments","outside_window","observe","eligible","forecast_supported")}


def _advice(risk: dict, stopped: bool) -> list[dict]:
    """Prioritize human investigation. A case score cannot supply a missing outbound flow."""
    recommendations = []
    for row in risk.get("rows",[]):
        if row["scope"] != "incident":
            continue
        forecast = row["components"]["forecast"] > 0
        chain = row["components"]["chain"] > 0
        if stopped:
            action = "Keep controls stopped and verify cleanup"
        elif risk["status"] != "ok":
            action = "Restore telemetry before deciding"
        elif row["score"] >= 70 and chain:
            action = "Review linked stages and confirm the outbound service with the owner"
        elif row["score"] >= 70:
            action = "Verify process ownership and the recent outbound flow"
        elif row["score"] >= 40 or forecast:
            action = "Inspect the timeline and corroborate the evidence"
        else:
            action = "Continue observation"
        recommendations.append(dict(case=row["subject"],score=row["score"],severity=row["severity"],
                                    linked_stages=chain,forecast_support=forecast,recommendation=action))
    return recommendations


def report(settings: Settings) -> dict:
    """Combine primary action evidence and local incident advice without joining unrelated IDs."""
    path = Path(settings.database.path)
    if not path.is_file():
        return {"status":"waiting"}
    with connect(path,read_only=True) as db:
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "actions" not in tables:
            return {"status":"waiting"}
        stopped = "prevention_switch" in tables and prevention._stopped(db)
        audit = _metrics(db,tables)
        preview = _preview(db,settings.prevention,prevention._now())
    try:
        risk = advanced_risk.report(settings)
    except (OSError,ValueError,sqlite3.Error):
        prevention.LOG.warning("Incident prevention context unavailable")
        risk = {"status":"unavailable"}
    status = "audit_error" if audit["inconsistent"] or audit["detached"] else "ok"
    return dict(status=status,mode=settings.prevention.mode,stopped=stopped,inbound="observe",
                audit=audit,soft_preview=preview,incident_status=risk["status"],
                incident_advice=_advice(risk,stopped))
