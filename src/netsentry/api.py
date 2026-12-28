"""Read-only HTTP views of NetSentry's recorded flow, risk and prevention data."""

import json
import logging
import sqlite3
from pathlib import Path
from time import time_ns
from typing import Annotated, Literal, TypeVar

from fastapi import FastAPI, HTTPException, Path as PathParam, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, BeforeValidator, JsonValue, ValidationError

from . import access
from .database import connect
from .settings import load_settings

LOG = logging.getLogger(__name__)
Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0, le=2**63 - 1)]
RowID = Annotated[int, PathParam(ge=1, le=2**63 - 1)]
Severity = Literal["low", "medium", "high", "critical"]
Kind = Literal["next_event", "horizon_risk"]
Model = TypeVar("Model", bound=BaseModel)


class Event(BaseModel):
    """A directional flow bucket with optional correlated process identity."""

    id: int
    host_id: str
    interface: str
    first_seen_ms: int
    last_seen_ms: int
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    protocol: str
    direction: str | None
    packet_count: int
    reply_count: int | None
    byte_count: int
    tcp_flags: int | None
    dns_query: str | None
    http_method: str | None
    http_path: str | None
    tls_sni: str | None
    pid: int | None
    process_name: str | None
    process_start_ms: int | None = None
    match_reason: str = "pending"
    identity_confidence: str = "none"


class Connection(BaseModel):
    """Observed transport session. Initiator certainty is explicit for partial and UDP flows."""

    session_id: str
    host_id: str
    interface: str
    protocol: Literal["TCP", "UDP"]
    first_ip: str
    first_port: int
    peer_ip: str
    peer_port: int
    first_direction: str
    initiator_basis: Literal["syn", "first_seen", "unknown"]
    first_seen_ms: int
    last_seen_ms: int
    duration_ms: int
    forward_packets: int
    reverse_packets: int
    state: str
    handshake_complete: bool
    suspected_retransmissions: int
    end_reason: str | None


class Alert(BaseModel):
    """Stored alert severity, evidence and withdrawal state."""

    id: int
    feature_vector_id: int
    primary_forecast_id: int | None
    created_at_ms: int
    title: str
    severity: Severity
    risk_score: float
    explanation: str
    state: str
    evidence: Annotated[list[dict[str, JsonValue]], BeforeValidator(json.loads)]


class Forecast(BaseModel):
    """An issued prediction, including its original model evidence when available."""

    id: int
    host_id: str
    feature_vector_id: int
    issued_at_ms: int
    kind: Kind
    horizon_seconds: int | None
    class_name: str
    probability: float
    status: str
    model_version: str
    details: Annotated[dict[str, JsonValue], BeforeValidator(json.loads)] | None


class Action(BaseModel):
    """One linked prevention audit entry and its public decision reason."""

    id: int
    previous_action_id: int | None
    alert_id: int
    recorded_at_ms: int
    action_type: str
    target: str
    status: str
    actor: str
    expires_at_ms: int | None
    reason: str | None


class Health(BaseModel):
    """Readiness of the API's SQLite data source."""

    status: Literal["ok"]
    app_name: str
    environment: str
    latest_flow_ms: int | None


class Dashboard(BaseModel):
    """One consistent SQLite snapshot for the live overview."""

    as_of_ms: int
    prevention_mode: str
    total_flow_buckets: int
    total_packets: int
    total_bytes: int
    packets_last_complete_minute: int
    active_flows: int
    active_alerts: int
    active_forecasts: int
    alerts_by_severity: dict[Severity, int]
    action_requests: int
    recent_events: list[Event]
    latest_alert: Alert | None
    primary_forecast: Forecast | None


_EVENTS = """SELECT n.id,n.host_id,n.interface,n.first_seen_ms,n.last_seen_ms,n.src_ip,n.src_port,
    n.dst_ip,n.dst_port,n.protocol,n.direction,n.packet_count,n.reply_count,n.byte_count,n.tcp_flags,n.dns_query,
    n.http_method,n.http_path,n.tls_sni,p.pid,p.process_name,p.process_start_ms,
    COALESCE(c.match_reason,'pending') AS match_reason,COALESCE(c.identity_confidence,'none') AS identity_confidence
    FROM network_events n LEFT JOIN correlated_events c ON c.id=(
        SELECT MIN(other.id) FROM correlated_events other WHERE other.network_event_id=n.id)
    LEFT JOIN process_events p ON p.id=c.process_event_id"""
_EVENT_ORDER = " ORDER BY n.last_seen_ms DESC,n.id DESC"


def _event_view(db: sqlite3.Connection) -> str:
    """Support archived databases without silently migrating primary storage."""
    sql = _EVENTS
    if not any(r[1]=="reply_count" for r in db.execute("PRAGMA table_info(network_events)")):
        sql = sql.replace("n.reply_count", "NULL AS reply_count")
    columns = {r[1] for r in db.execute("PRAGMA table_info(correlated_events)")}
    if "match_reason" not in columns:
        sql = sql.replace("c.match_reason", "'legacy'")
    if "identity_confidence" not in columns:
        sql = sql.replace("c.identity_confidence", "'unknown'")
    return sql


_STATE = "COALESCE(json_extract(a.evidence_json,'$[0].state'),'active')"
_ALERTS = f"SELECT a.*,a.evidence_json AS evidence,{_STATE} AS state FROM alerts a"
_ALERT_ORDER = " ORDER BY a.created_at_ms DESC,a.id DESC"
_FORECASTS = """SELECT p.*,p.details_json AS details,n.host_id FROM forecasts p
    JOIN feature_vectors f ON f.id=p.feature_vector_id
    JOIN correlated_events c ON c.id=f.correlated_event_id JOIN network_events n ON n.id=c.network_event_id"""
_FORECAST_ORDER = " ORDER BY p.issued_at_ms DESC,p.id DESC"
_ACTIONS = """SELECT id,previous_action_id,alert_id,recorded_at_ms,action_type,target,status,actor,expires_at_ms,
    json_extract(details_json,'$.reason') AS reason FROM actions"""

# A newer anchor supersedes an older forecast batch for the same host, even when its risk heads abstain.
_LIVE = f"""WITH ranked AS (SELECT issued.*,
    DENSE_RANK() OVER (PARTITION BY host_id ORDER BY issued_at_ms DESC,feature_vector_id DESC) AS batch
    FROM ({_FORECASTS} WHERE p.issued_at_ms > ? AND p.issued_at_ms <= ?) issued)
    SELECT * FROM ranked WHERE batch=1 AND kind='horizon_risk' AND horizon_seconds=600 AND status!='withdrawn'"""


def _rows(db: sqlite3.Connection, model: type[Model], sql: str, params: tuple = ()) -> list[Model]:
    """Validate stored rows before returning public response fields."""
    return [model.model_validate(dict(row)) for row in db.execute(sql, params)]


def _now_ms() -> int:
    return time_ns() // 1_000_000


def dashboard_snapshot(path: Path, prevention_mode: str) -> Dashboard:
    """Read one consistent overview for HTTP and Streamlit callers."""
    now = _now_ms()
    minute = now - now % 60_000
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        totals = db.execute("""SELECT COUNT(*),COALESCE(SUM(packet_count),0),COALESCE(SUM(byte_count),0),
            COALESCE(SUM(CASE WHEN first_seen_ms>=? AND first_seen_ms<? THEN packet_count END),0)
            FROM network_events""", (minute - 60_000, minute)).fetchone()
        flows = db.execute("""SELECT COUNT(*) FROM (SELECT 1 FROM network_events
            WHERE last_seen_ms>? AND last_seen_ms<=? GROUP BY host_id,interface,direction,
            src_ip,src_port,dst_ip,dst_port,protocol)""", (now - 60_000, now)).fetchone()[0]
        severity = dict.fromkeys(("low","medium","high","critical"), 0)
        severity.update(dict(db.execute(f"SELECT severity,COUNT(*) FROM alerts a WHERE {_STATE}='active' GROUP BY severity")))
        recent = _rows(db, Event, _event_view(db) + _EVENT_ORDER + " LIMIT 10")
        latest = _rows(db, Alert, _ALERTS + f" WHERE {_STATE}='active'" + _ALERT_ORDER + " LIMIT 1")
        live_args = (now - 600_000, now)
        active = _LIVE + " AND status='active'"
        count = db.execute("SELECT COUNT(*) FROM (" + active + ")", live_args).fetchone()[0]
        primary = _rows(db, Forecast, active + " AND json_type(details,'$.is_primary')='true'"
                        + " ORDER BY issued_at_ms DESC,id DESC LIMIT 1", live_args)
        requests = db.execute("SELECT COUNT(*) FROM actions WHERE previous_action_id IS NULL").fetchone()[0]
    return Dashboard(as_of_ms=now, prevention_mode=prevention_mode, total_flow_buckets=totals[0],
                     total_packets=totals[1], total_bytes=totals[2], packets_last_complete_minute=totals[3],
                     active_flows=flows, active_alerts=sum(severity.values()), active_forecasts=count,
                     alerts_by_severity=severity, action_requests=requests, recent_events=recent,
                     latest_alert=latest[0] if latest else None, primary_forecast=primary[0] if primary else None)


def create_app(database_path: str | Path | None = None) -> FastAPI:
    """Create the API for the configured SQLite file or an explicitly supplied database."""
    settings = load_settings()
    path = Path(database_path) if database_path is not None else settings.database.path
    api = FastAPI(title=f"{settings.app.name} API")

    @api.middleware("http")
    async def authorize(request: Request, call_next):
        """Require a current local grant before routing, including schema and docs."""
        from starlette.concurrency import run_in_threadpool
        values = request.headers.getlist("authorization")
        scheme, _, code = (values[0] if len(values) == 1 else "").partition(" ")
        if scheme.lower() != "bearer" or not await run_in_threadpool(access.authenticate, path, code):
            return JSONResponse(status_code=401, content={"detail":"Authentication required"},
                                headers={"WWW-Authenticate":"Bearer","Cache-Control":"no-store"})
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    @api.exception_handler(sqlite3.Error)
    async def storage_error(request: Request, exc: sqlite3.Error) -> JSONResponse:
        """Report storage failures without exposing filenames, SQL or captured data."""
        LOG.error("API storage failure (%s)", type(exc).__name__)
        return JSONResponse(status_code=503, content={"detail": "Telemetry database unavailable."})

    @api.exception_handler(ValidationError)
    async def invalid_record(request: Request, exc: ValidationError) -> JSONResponse:
        """Keep malformed stored records out of responses and logs."""
        LOG.error("API encountered an invalid stored record")
        return JSONResponse(status_code=500, content={"detail": "Invalid stored record."})

    @api.get("/api/health")
    def health() -> Health:
        """Check required SQLite views and report the latest observed flow timestamp."""
        with connect(path, read_only=True) as db:
            # LIMIT 0 resolves the actual columns and joins even on an empty database.
            for sql in (_event_view(db), _ALERTS, _FORECASTS, _ACTIONS):
                db.execute(sql + " LIMIT 0")
            latest = db.execute("SELECT MAX(last_seen_ms) FROM network_events").fetchone()[0]
        return Health(status="ok", app_name=settings.app.name, environment=settings.app.environment, latest_flow_ms=latest)

    @api.get("/api/fleet")
    def fleet_status(minutes: Annotated[int, Query(ge=1, le=180)] = 60) -> dict:
        """Review endpoint coverage and time-bounded, cross-device evidence."""
        from . import fleet_analysis
        try:
            return fleet_analysis.report(path,minutes)
        except (ValueError, KeyError, OSError, TypeError) as exc:
            raise HTTPException(status_code=503, detail="Fleet evidence unavailable") from exc

    @api.get("/api/explanations/network")
    def network_explanation(minute: Annotated[int | None, Query(ge=0, le=2**53-1,
                                                               multiple_of=60000)] = None) -> dict:
        """Decompose one eligible network anomaly score under the current grant."""
        from dataclasses import replace
        from . import explain, learning
        cfg = replace(settings,database=replace(settings.database,path=path))
        try:
            return explain.network(learning.location(cfg),minute)
        except (ValueError, KeyError, OSError, TypeError, OverflowError) as exc:
            raise HTTPException(status_code=503, detail="Explanation unavailable") from exc

    @api.get("/api/inspection")
    def inspection_status() -> dict:
        """Get the passive inspector's aggregate counters under the standard grant."""
        from . import inspection_runtime, inspection_signatures
        try:
            bundle = inspection_signatures.active(path)
            return dict(selected_version=bundle.version, **inspection_runtime.status(path))
        except (ValueError, KeyError, OSError, TypeError) as exc:
            raise HTTPException(status_code=503, detail="Inspection evidence unavailable") from exc

    @api.get("/api/indicators")
    def review_indicators() -> dict:
        """Return local review prompts and their visibility limits under the standard grant."""
        from . import indicators
        try:
            return indicators.report(path)
        except (ValueError, KeyError, OSError, TypeError) as exc:
            raise HTTPException(status_code=503, detail="Indicator ledger unavailable") from exc

    @api.get("/api/connections")
    def connections(limit: Limit = 50, offset: Offset = 0) -> list[Connection]:
        """List observed sessions in order of most recent activity."""
        with connect(path, read_only=True) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='connection_sessions'").fetchone():
                return []
            return _rows(db, Connection, """SELECT * FROM connection_sessions
                ORDER BY last_seen_ms DESC, rowid DESC LIMIT ? OFFSET ?""", (limit, offset))

    @api.get("/api/events")
    def events(limit: Limit = 50, offset: Offset = 0) -> list[Event]:
        """List recent network flow events, newest first."""
        with connect(path, read_only=True) as db:
            return _rows(db, Event, _event_view(db) + _EVENT_ORDER + " LIMIT ? OFFSET ?", (limit, offset))

    @api.get("/api/events/{event_id}")
    def event(event_id: RowID) -> Event:
        """Get one recorded flow bucket by ID."""
        with connect(path, read_only=True) as db:
            found = _rows(db, Event, _event_view(db) + " WHERE n.id=?", (event_id,))
        if not found:
            raise HTTPException(404, "Event not found.")
        return found[0]

    @api.get("/api/alerts")
    def alerts(limit: Limit = 50, offset: Offset = 0,
               state: Literal["active", "withdrawn", "all"] = "active") -> list[Alert]:
        """List alert records, showing active alerts by default."""
        with connect(path, read_only=True) as db:
            return _rows(db, Alert, _ALERTS + f" WHERE (?='all' OR {_STATE}=?)" + _ALERT_ORDER
                         + " LIMIT ? OFFSET ?", (state, state, limit, offset))

    @api.get("/api/alerts/{alert_id}")
    def alert(alert_id: RowID) -> Alert:
        """Return severity, risk explanation and evidence for one alert."""
        with connect(path, read_only=True) as db:
            found = _rows(db, Alert, _ALERTS + " WHERE a.id=?", (alert_id,))
        if not found:
            raise HTTPException(404, "Alert not found.")
        return found[0]

    @api.get("/api/forecasts")
    def forecasts(limit: Limit = 50, offset: Offset = 0, kind: Kind | None = None) -> list[Forecast]:
        """List historical forecasts, optionally filtered by model task."""
        with connect(path, read_only=True) as db:
            return _rows(db, Forecast, _FORECASTS + " WHERE (? IS NULL OR p.kind=?)" + _FORECAST_ORDER
                         + " LIMIT ? OFFSET ?", (kind, kind, limit, offset))

    @api.get("/api/forecasts/next-event")
    def next_event(host_id: str | None = None) -> Forecast | None:
        """Return the latest recorded next-event prediction, or null before the first prediction."""
        with connect(path, read_only=True) as db:
            found = _rows(db, Forecast, _FORECASTS + " WHERE p.kind='next_event' AND (? IS NULL OR n.host_id=?)"
                          + _FORECAST_ORDER + " LIMIT 1", (host_id, host_id))
        return found[0] if found else None

    @api.get("/api/forecasts/horizon")
    def horizon(limit: Limit = 50, offset: Offset = 0) -> list[Forecast]:
        """List unexpired ten-minute forecasts from each host's latest issued batch."""
        now = _now_ms()
        with connect(path, read_only=True) as db:
            return _rows(db, Forecast, _LIVE + " ORDER BY issued_at_ms DESC,id DESC LIMIT ? OFFSET ?",
                         (now - 600_000, now, limit, offset))

    @api.get("/api/actions")
    def actions(limit: Limit = 50, offset: Offset = 0, alert_id: Annotated[int, Query(gt=0, le=2**63-1)] | None = None
                ) -> list[Action]:
        """List prevention requests and subsequent audit entries in reverse chronological order."""
        with connect(path, read_only=True) as db:
            return _rows(db, Action, _ACTIONS + " WHERE (? IS NULL OR alert_id=?)"
                         + " ORDER BY recorded_at_ms DESC,id DESC LIMIT ? OFFSET ?", (alert_id, alert_id, limit, offset))

    @api.get("/api/dashboard")
    @api.get("/api/dashboard/live")
    def dashboard() -> Dashboard:
        """Aggregate overview counters, the ten latest flows and current risk from one read transaction."""
        return dashboard_snapshot(path, settings.prevention.mode)

    return api


app = create_app()
