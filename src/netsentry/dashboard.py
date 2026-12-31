"""Streamlit console for the local NetSentry telemetry database."""

import json
import logging
from html import escape
import sqlite3
import sys
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from time import time_ns

import altair as alt
import pandas as pd
import streamlit as st
from pydantic import ValidationError
from streamlit.navigation.page import StreamlitPage

# Streamlit executes this file as a script from the source checkout.
if not __package__:
    source_root = str(Path(__file__).resolve().parents[1])
    if source_root not in sys.path:
        sys.path.insert(0, source_root)

if __name__ == "__main__" and "--demo" in sys.argv[1:]:
    # Offline launch is process-local. Never import the Live API, even on a failed load.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from netsentry.demo_view import main as demo_main

    demo_main()
    st.stop()
    raise SystemExit  # Also stay offline if launched without a Streamlit context.

from netsentry import anomaly, attribution, datasets, endpoint, forecast_v2, incidents, memory, slow, statistical
from netsentry import access, console, learning, monitoring_status, recovery, supervisor
from netsentry.database import connect, storage_usage
from netsentry.settings import Settings, SettingsError, load_settings

# The API module validates its default configuration when imported.
try:
    from netsentry import api
except SettingsError:
    api = None

LOG = logging.getLogger(__name__)
PAGE_SIZE = 50
DIRECTIONS = ("inbound", "outbound", "local", "unknown")
COLORS = ["#167b80", "#d4774e", "#6982be", "#848b8d"]
CounterSample = tuple[int, tuple[int, ...]]
STYLE = """
<style>
[data-testid="stSidebar"] {background:#132b36;color:#e6f1f2}
[data-testid="stSidebar"] a, [data-testid="stSidebar"] p,
[data-testid="stSidebar"] [data-testid="stIconMaterial"] {color:#d7e7e9}
[data-testid="stSidebar"] a:hover, [data-testid="stSidebar"] a[aria-current="page"] {
    background:#284954;border-radius:8px}
.ns-brand {font:700 1.55rem/1.4 Inter,system-ui,sans-serif;letter-spacing:-.06em;
    display:flex;align-items:center;gap:.62rem;color:#eff9f8;margin:.3rem 0 1.6rem}
.ns-brand span {background:#7cd7c7;color:#102e34;border-radius:9px;padding:.1rem .45rem;
    font:700 1rem/1.8 ui-monospace,monospace;letter-spacing:-.09em}
[data-testid="stMainBlockContainer"] {max-width:1470px;padding-top:2.7rem}
[data-testid="stMetric"] {border-top:3px solid #258c88;border-radius:8px}
[data-testid="stMetricValue"] {font-variant-numeric:tabular-nums;letter-spacing:-.045em}
h1,h2,h3 {font-family:Inter,system-ui,sans-serif;letter-spacing:-.035em}
</style>
"""


def utc(ms: int | None) -> str:
    """Format an observation in UTC at table precision."""
    if ms is None:
        return "—"
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def query(path: Path, sql: str, params: tuple = ()) -> list[dict]:
    """Read a bounded view with a fresh, read-only connection for this refresh."""
    with connect(path, read_only=True) as db:
        return [dict(row) for row in db.execute(sql, params)]


def table(rows: Sequence[dict], fields: dict[str, str], empty: str) -> None:
    """Render selected public columns with readable headings and UTC timestamps."""
    if not rows:
        st.caption(empty)
        return
    data = pd.DataFrame([{label: row[key] for key, label in fields.items()} for row in rows])
    for key, label in fields.items():
        if key.endswith("_ms"):
            data[label] = [utc(row[key]) for row in rows]
    st.dataframe(data, hide_index=True, width="stretch", row_height=32,
                 height=min(12, len(data)) * 32 + 39)


EVENT_FIELDS = {"id":"ID", "last_seen_ms":"Seen (UTC)", "direction":"Direction", "src_ip":"Source IP",
                "src_port":"Source port", "dst_ip":"Destination IP", "dst_port":"Destination port",
                "protocol":"Protocol", "interface":"Adapter", "process_name":"Process", "packet_count":"Packets",
                "match_reason":"Attribution", "identity_confidence":"Identity confidence"}


def update_samples(samples: list[CounterSample], stamp: int, counts: tuple[int, ...]) -> list[CounterSample]:
    """Retain a minute of actual counter samples and restart after a gap or reset."""
    if samples:
        previous, values = samples[-1]
        if stamp == previous and counts == values:
            return samples
        if stamp <= previous or stamp - previous > 60_000 or any(a < b for a, b in zip(counts, values)):
            samples = []
    # Keep one predecessor for the first rate interval still on the chart.
    cutoff = stamp - 60_000
    start = 0
    while start + 1 < len(samples) and samples[start + 1][0] <= cutoff:
        start += 1
    return [*samples[start:], (stamp, counts)]


@st.cache_data(ttl=60, show_spinner=False)
def adapter_names(path: Path) -> list[str]:
    """Avoid rescanning retained adapter names on every live tick."""
    return console.adapters(path)


def scope(settings: Settings, slug: str, *, filter_adapter: bool = True) -> None:
    """Pin a display source for both Home fragments without changing collection."""
    primary, ledger = settings.database.path, learning.location(settings)
    sources = {"Primary": primary}
    if ledger.is_file():
        sources["Learning"] = ledger
        if not primary.is_file() or any(r["status"] == "OK" and r["component"].startswith("capture:")
                                        for r in console.components(ledger, learning.now_ms())):
            sources = {"Learning": ledger, "Primary": primary} if primary.is_file() else {"Learning": ledger}
    left, right = st.columns(2)
    name = left.selectbox("Telemetry source", list(sources), key=f"source_{slug}")
    path = sources[name]
    adapter = None
    if filter_adapter:
        adapter = right.selectbox("Network adapter", [None, *adapter_names(path)],
                                  format_func=lambda x: x or "All adapters", key=f"adapter_{slug}_{name}")
    st.session_state["display_scope"] = (path, adapter)
    st.caption("View filters only · Collection continues on the configured adapters.")


def selected(settings: Settings) -> tuple[Path, str | None]:
    """Use primary for standalone views and restrict UI state to known database paths."""
    path, adapter = st.session_state.get("display_scope", (settings.database.path, None))
    if path not in (settings.database.path, learning.location(settings)):
        return settings.database.path, None
    return path, adapter


def traffic_chart(path: Path, adapter: str | None) -> None:
    """Use counters for all adapters and indexed minute buckets for a selected link."""
    if adapter:
        st.subheader("Adapter traffic")
        rows = console.history(path, adapter, "1 hour", end=learning.now_ms())
        st.caption("Last hour · packets by minute (UTC) · empty intervals have no recorded flows")
        if rows:
            activity_chart(rows)
        else:
            st.info("No recent traffic on this adapter.")
        return
    rows = query(path, "SELECT direction,packet_count AS packets FROM traffic_totals")
    counts = {r["direction"]: r["packets"] for r in rows}
    stamp = time_ns() // 1_000_000
    key = f"traffic:{path}"
    samples = update_samples(st.session_state.get(key, []), stamp, tuple(counts.get(d,0) for d in DIRECTIONS))
    st.session_state[key] = samples
    st.subheader("Live traffic")
    st.caption("Last 60 seconds · packets committed to SQLite per second")
    if len(samples) < 2:
        st.info("Collecting the next counter sample to measure the traffic rate.")
        return
    rates = []
    for (start, previous), (end, current) in zip(samples,samples[1:]):
        for index, direction in enumerate(DIRECTIONS):
            rates.append({"Time": datetime.fromtimestamp(end / 1000, timezone.utc), "Direction":direction.title(),
                          "Packets/s": (current[index]-previous[index])*1000/(end-start)})
    domain = [stamp - 60_000, stamp]
    chart = alt.Chart(pd.DataFrame(rates)).mark_line(point=True, strokeWidth=2).encode(
        x=alt.X("Time:T", title="Time (UTC)", scale=alt.Scale(type="utc", domain=domain),
                axis=alt.Axis(format="%H:%M:%S",tickCount=5)),
        y=alt.Y("Packets/s:Q", title="Packets/s", scale=alt.Scale(domainMin=0)),
        color=alt.Color("Direction:N", scale=alt.Scale(domain=[d.title() for d in DIRECTIONS],range=COLORS),
                        legend=alt.Legend(title=None,orient="top")),
        tooltip=[alt.Tooltip("Direction:N"), alt.Tooltip("Packets/s:Q",format=".2f")])
    st.altair_chart(chart.properties(height=170), width="stretch")


def overview(settings: Settings) -> None:
    """Keep host-wide detections separate from the selected adapter's traffic."""
    path, adapter = selected(settings)
    for message in monitoring_status.report(settings)["alerts"]:
        st.warning(f"{message}. Check System Health.")
    now = learning.now_ms()
    snapshot = console.traffic(path, adapter, now)
    links = [r for r in console.components(path, now) if r["component"].startswith("capture:")
             and (adapter is None or r["component"] == f"capture:{adapter}")]
    status = " · ".join(f"{r['component'][8:]} {r['status']}" for r in links) or "No capture heartbeat"
    st.caption(f"{status}   |   Last flow · {utc(snapshot['last'])} UTC   |   Updated · {utc(now)} UTC")
    if any(r["queue_drops"] or r["driver_drops"] for r in links):
        st.warning("Packet loss recorded. Review the counters in System Health.")
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        if path == learning.location(settings):
            count = db.execute("SELECT COUNT(*) FROM learning_alerts WHERE variant='current'").fetchone()[0]
            latest = db.execute("""SELECT detector,last_ms,confidence FROM learning_alerts
                WHERE variant='current' ORDER BY last_ms DESC,id DESC LIMIT 1""").fetchone()
            cases = db.execute("SELECT COUNT(*) FROM incident_cases WHERE closed_ms IS NULL").fetchone()[0] if (
                console.has_table(db, "incident_cases")) else None
            labels = ("Stored alerts", count, "Open incidents", cases)
            finding = f"{latest[0]} · {latest[2]} confidence · {utc(latest[1])} UTC" if latest else None
            outlook = "Open Incidents for case escalation and next-step predictions."
        else:
            count = db.execute(f"SELECT COUNT(*) FROM alerts a WHERE {api._STATE}='active'").fetchone()[0]
            alerts = api._rows(db, api.Alert, api._ALERTS + f" WHERE {api._STATE}='active'" + api._ALERT_ORDER + " LIMIT 1")
            finding = (f"{alerts[0].title} · {alerts[0].risk_score:g}/100 · {utc(alerts[0].created_at_ms)} UTC"
                       if alerts else None)
            forecasts = api._rows(db, api.Forecast, api._LIVE + " AND status='active'", (now-600_000, now))
            labels = ("Active alerts", count, "Active forecasts", len(forecasts))
            primary = max((r for r in forecasts if (r.details or {}).get("is_primary") is True),
                          key=lambda r: (r.issued_at_ms, r.id), default=None)
            outlook = f"{primary.class_name} · {primary.probability:.0%}" if primary else "No active primary forecast."
    a,b,c,d = st.columns(4)
    a.metric("Packets / min", f"{snapshot['packets']:,}", help="Last completed UTC minute", border=True)
    b.metric("Active flows", f"{snapshot['active']:,}", help="Distinct flows in the last 60 seconds", border=True)
    c.metric(labels[0], labels[1], help="All adapters", border=True)
    d.metric(labels[2], labels[3] if labels[3] is not None else "—", help="All adapters", border=True)
    left, right = st.columns([1.6,1])
    with left, st.container(border=True):
        traffic_chart(path, adapter)
    with right, st.container(border=True):
        st.subheader("Latest detection")
        st.caption("All adapters · selected database")
        st.text(finding or "No matching alerts.")
        st.divider()
        st.subheader("10-minute outlook")
        st.text(outlook)


def latest_flows(settings: Settings) -> None:
    """Read precisely the ten newest buckets on each independent table refresh."""
    st.subheader("Latest network flows")
    rows = console.flows(*selected(settings), limit=10)
    if rows:
        st.caption(f"Newest flow #{rows[0]['id']} · latest 10 · refreshes every 2 s")
    table(rows,EVENT_FIELDS,"Waiting for the first captured flow.")


def offset(key: str) -> int:
    """Return the requested page offset for a 50-row explorer."""
    page = st.number_input("Page",min_value=1,max_value=1_000_000,value=1,step=1,key=f"{key}_page")
    return (int(page)-1)*PAGE_SIZE


def events(settings: Settings) -> None:
    """Search stored flow metadata by endpoint, process, time, port and exact ID."""
    path, adapter = selected(settings)
    search_col, filter_col, page_col = st.columns([3, 2, 1])
    term = search_col.text_input("Search IP, host, process or protocol", max_chars=120).strip()
    direction = filter_col.selectbox("Direction",["All", *DIRECTIONS])
    a,b,c = st.columns(3)
    port = a.number_input("Either port · 0 for all", 0, 65535)
    event = b.number_input("Flow ID · 0 for all", 0, 2**53-1)
    windows = {"All history":0, "Last 15 minutes":15, "Last hour":60, "Last day":1440}
    window = c.selectbox("Time range", list(windows))
    with page_col:
        skip = offset(f"event_{hash((path, adapter, term, direction, port, event, window))}")
    since = learning.now_ms() - windows[window]*learning.MINUTE if windows[window] else 0
    rows = console.flows(path, adapter, term=term, direction=direction, port=port, event_id=event,
                         since=since, skip=skip)
    table(rows, EVENT_FIELDS, "No events on this page match the current filters.")
    if rows:
        with st.expander("Event details"):
            event_id = st.selectbox("Event ID",[r["id"] for r in rows])
            st.json(next(r for r in rows if r["id"]==event_id), expanded=False)


def review_finding(path: Path, record: dict) -> None:
    """Require a deliberate choice bound to the exact version of the displayed finding."""
    if access.current(load_settings().database.path, st.session_state.get("ns_grant")) != "operator":
        st.caption("An operator grant is required to save feedback.")
        return
    st.subheader("Alert feedback")
    st.caption("Local review only · No change to training labels, alert state or prevention.")
    key = console.fingerprint(record)
    verdict = st.selectbox("Review outcome", console.VERDICTS, index=None, key=f"review_{key}")
    save = st.button("Save review", disabled=verdict is None, key=f"save_{key}")
    result = console.feedback(path, record, verdict if save else None)
    if result:
        st.success(f"Reviewed · {result['verdict']} · {utc(result['reviewed_ms'])} UTC")


def learning_findings(path: Path, term: str) -> None:
    """Investigate current-rule findings separately from the comparison detector."""
    skip = offset(f"learning_alert_{hash(term)}")
    rows = query(path, """SELECT a.id,detector,start_ms,last_ms,confidence,basis,app,service,hits,f.flow
        FROM learning_alerts a LEFT JOIN learning_alert_flows f ON f.alert=a.id
        WHERE variant='current' AND (CAST(a.id AS TEXT)=? OR
        instr(lower(detector||' '||basis||' '||COALESCE(app,'')),?)>0)
        ORDER BY last_ms DESC,a.id DESC LIMIT ? OFFSET ?""", (term,term,PAGE_SIZE,skip))
    table(rows, {"id":"ID","detector":"Signal","start_ms":"First (UTC)","last_ms":"Latest (UTC)",
                 "confidence":"Confidence","basis":"Basis","app":"Application","service":"Port","hits":"Hits"},
          "No matching Learning Mode findings.")
    if rows:
        selected_id = st.selectbox("Inspect learning alert", [r["id"] for r in rows])
        record = next(r for r in rows if r["id"] == selected_id)
        linked = console.flows(path, event_id=record["flow"]) if record["flow"] else []
        table(linked, EVENT_FIELDS, "No retained flow link for this finding.")
        review_finding(path, record)


def alerts(settings: Settings) -> None:
    """Inspect active or withdrawn findings and the underlying evidence."""
    path, _ = selected(settings)
    term = st.text_input("Find an alert by ID, detection or evidence", max_chars=120).strip().lower()
    if path == learning.location(settings):
        learning_findings(path, term)
        return
    state_col, severity_col, page_col = st.columns([2, 2, 1])
    state = state_col.selectbox("State",["active","withdrawn","all"],key="alert_state")
    severity = severity_col.selectbox("Severity",["all","critical","high","medium","low"])
    with page_col:
        skip = offset(f"alert_{hash((term,state,severity))}")
    with connect(settings.database.path,read_only=True) as db:
        records = api._rows(db,api.Alert,api._ALERTS + f" WHERE (?='all' OR {api._STATE}=?)"
                            + """ AND (?='all' OR a.severity=?) AND (CAST(a.id AS TEXT)=? OR
                            instr(lower(a.title||' '||a.explanation),?)>0)""" + api._ALERT_ORDER + " LIMIT ? OFFSET ?",
                            (state,state,severity,severity,term,term,PAGE_SIZE,skip))
    table([r.model_dump() for r in records],{"id":"ID","created_at_ms":"Created (UTC)","severity":"Severity",
          "risk_score":"Risk / 100","title":"Detection","state":"State"},"No alerts match this selection.")
    if records:
        by_id = {r.id:r for r in records}
        record = by_id[st.selectbox("Inspect alert",list(by_id))]
        st.text(record.explanation)
        head = record.evidence[0] if record.evidence else {}
        if head.get("rule_confidence") in ("low", "moderate", "high"):
            st.caption(f"Rule evidence · {head['rule_confidence']} confidence · "
                       f"{head.get('supporting_flow_count', 0)} supporting flows")
            st.text(head.get("review", "Review the supporting flows."))
            if head.get("latest_window_ms"):
                st.caption(f"Latest escalation (UTC) · {utc(head['latest_window_ms'])}")
            ids = [i for i in head.get("supporting_flow_ids", []) if type(i) is int and i > 0][-16:]
            if ids:
                with st.expander("Investigate supporting flows"):
                    rows = console.flows(path, supporting=ids)
                    rows.sort(key=lambda row: (row["last_seen_ms"], row["id"]))
                    table(rows, {"id":"Flow", "last_seen_ms":"Seen (UTC)", "interface":"Adapter",
                          "direction":"Direction", "protocol":"Protocol", "src_port":"From port",
                          "dst_port":"To port", "packet_count":"Packets", "reply_count":"Replies",
                          "byte_count":"Bytes", "tcp_flags":"TCP flags", "process_name":"Process",
                          "match_reason":"Attribution"}, "Supporting flows have expired.")
                    st.caption("Compare direction and replies with the application schedule. "
                               "Check the flow IDs in Live Events before classifying the alert.")
        with st.expander("Evidence"):
            st.json(record.evidence)
        review_finding(path, record.model_dump())


def forecasts(settings: Settings) -> None:
    """Keep next-event predictions distinct from currently applicable horizon risks."""
    view = st.radio("Forecast view", ["10-minute horizon","Next event","History"], horizontal=True)
    skip = offset("forecast")
    now = time_ns()//1_000_000
    with connect(settings.database.path,read_only=True) as db:
        if view == "10-minute horizon":
            records = api._rows(db,api.Forecast,api._LIVE + " ORDER BY issued_at_ms DESC,id DESC LIMIT ? OFFSET ?",
                                (now-600_000,now,PAGE_SIZE,skip))
        else:
            where = " WHERE p.kind='next_event'" if view == "Next event" else ""
            records = api._rows(db,api.Forecast,api._FORECASTS + where + api._FORECAST_ORDER + " LIMIT ? OFFSET ?",
                                (PAGE_SIZE,skip))
    rows = [
        dict(record.model_dump(), confidence=f"{record.probability:.1%}", primary=(record.details or {}).get("is_primary"))
        for record in records
    ]
    table(rows,{"id":"ID","issued_at_ms":"Issued (UTC)","host_id":"Host","kind":"Model task","class_name":"Prediction",
                "confidence":"Probability","status":"Status","primary":"Primary"},"No forecasts for this view and page.")
    if records:
        by_id = {r.id:r for r in records}
        record = by_id[st.selectbox("Inspect forecast",list(by_id))]
        with st.expander("Model evidence"):
            if record.details:
                st.json(record.details)
            else:
                st.caption("This forecast has no stored model details.")

def processes(settings: Settings) -> None:
    """Explore recorded process identities and their sampled socket observations."""
    mode = st.radio("Process view",["Processes","Sockets","Attribution","Applications",
                                    "Process traffic","Lifecycle"],horizontal=True)
    path, _ = selected(settings)
    with connect(path, read_only=True) as db:
        if mode in ("Attribution","Applications","Process traffic","Lifecycle") and not console.has_table(
                db, "process_lifecycle"):
            st.info("This archive predates process attribution. Select a newer telemetry source.")
            return
    if mode == "Attribution":
        with connect(path, read_only=True) as db:
            report = attribution.coverage(db)
            health = attribution.sample_health(db, time_ns()//1_000_000, settings.host_collection.interval_seconds)
        status = " · ".join(f"{name} {state}" for name, state in health.items())
        if any(state != "fresh" for state in health.values()):
            st.warning(status + ". Check host collection and permissions.")
        else:
            st.caption(status)
        a,b,c = st.columns(3)
        a.metric("Eligible flows",f"{report['eligible']:,}")
        b.metric("Matched",f"{report['matched']:,}")
        c.metric("Match rate","—" if report["percent"] is None else f"{report['percent']:.2f}%")
        st.caption("Eligible flows have TCP or UDP endpoints, direction and any required IPv6 scope. "
                   "Missing samples count against coverage. Pending and legacy decisions await replay.")
        table(report["reasons"],{"reason":"Decision","confidence":"Identity confidence","flows":"Flows",
                                 "bytes":"Wire bytes"},"No flows recorded.")
        return
    search_col, page_col = st.columns([4, 1])
    term = search_col.text_input("Search host, PID or process name",key="process_search").strip().lower()
    with page_col:
        skip = offset("process_" + mode)
    if mode in ("Applications","Process traffic"):
        by_process = mode == "Process traffic"
        with connect(path, read_only=True) as db:
            rows = attribution.traffic(db, by_process=by_process, term=term, limit=PAGE_SIZE, offset=skip)
        fields = {"host_id":"Host","process_name":"Application","ownership":"Attribution"}
        if by_process:
            fields.update(pid="PID",process_start_ms="Started (UTC)")
        fields.update(upload="Upload (B)",download="Download (B)",local_bytes="Local (B)",
                      other_bytes="Unknown direction (B)",packets="Packets",flows="Flows",last_ms="Last (UTC)")
        st.caption("All recorded wire bytes, including headers and retransmissions. "
                   "Application totals combine same-name processes on each host.")
        table(rows,fields,"No matching flows.")
        return
    search = """instr(lower(host_id || ' ' || COALESCE(pid,'') || ' ' || COALESCE(process_name,'')),?)>0"""
    if mode == "Lifecycle":
        rows = query(path,"SELECT * FROM process_lifecycle WHERE " + search +
                     " ORDER BY observed_at_ms DESC,id DESC LIMIT ? OFFSET ?",(term,PAGE_SIZE,skip))
        fields = {"id":"Event","observed_at_ms":"Observed (UTC)","event_type":"Transition",
                  "host_id":"Host","pid":"PID","process_name":"Process","process_start_ms":"Started (UTC)",
                  "parent_pid":"Parent PID","parent_start_ms":"Parent started (UTC)"}
        st.caption("Termination time is the first observed absence or replacement. Baseline marks existing processes.")
        table(rows,fields,"No matching lifecycle observations.")
        if rows:
            event = st.selectbox("Trace parents from event",[r["id"] for r in rows])
            with connect(path, read_only=True) as db:
                chain = attribution.ancestry(db,event)
            table(chain,{"pid":"PID","process_name":"Child to root","process_start_ms":"Started (UTC)"},
                  "No retained ancestry.")
        return
    if mode == "Processes":
        # Scan the covering identity index, then seek one process sample per identity.
        # IS retains hosts with a restricted PID or birth time.
        sql = """WITH identities AS (
                SELECT DISTINCT host_id,pid,process_start_ms FROM process_events
            ), latest AS (
                SELECT p.* FROM identities i JOIN process_events p ON p.id=(
                    SELECT id FROM process_events WHERE host_id=i.host_id AND pid IS i.pid
                    AND process_start_ms IS i.process_start_ms AND protocol IS NULL
                    ORDER BY observed_at_ms DESC,id DESC LIMIT 1)
            ) SELECT * FROM latest WHERE """ + search
        fields = {"observed_at_ms":"Sampled (UTC)","host_id":"Host","pid":"PID","process_name":"Process",
                  "parent_pid":"Parent PID","cpu_percent":"CPU %","rss_bytes":"Memory (bytes)","executable_path":"Executable"}
    else:
        sql = "SELECT * FROM process_events WHERE protocol IS NOT NULL AND " + search
        fields = {"observed_at_ms":"Sampled (UTC)","host_id":"Host","pid":"PID","protocol":"Protocol",
                  "local_ip":"Local IP","local_port":"Local port","remote_ip":"Remote IP",
                  "remote_port":"Remote port","socket_status":"Socket state"}
    rows = query(path,sql+" ORDER BY observed_at_ms DESC,id DESC LIMIT ? OFFSET ?",(term,PAGE_SIZE,skip))
    table(rows,fields,"No matching host samples. Start host collection to record process and socket metadata.")


def flows(settings: Settings) -> None:
    """Group directional five-tuples across minute buckets for a flow-level traffic view."""
    search_col, filter_col, page_col = st.columns([3, 2, 1])
    term = search_col.text_input("Search host or endpoint IP",key="flow_search").strip().lower()
    window = filter_col.selectbox("Observation window",["All history","Last hour","Last 15 minutes"])
    with page_col:
        skip = offset("flow")
    now = time_ns()//1_000_000
    start = {"All history":0,"Last hour":now-3_600_000,"Last 15 minutes":now-900_000}[window]
    path, adapter = selected(settings)
    rows = query(path,"""SELECT host_id,interface,src_ip,src_port,dst_ip,dst_port,
        direction,protocol,COUNT(*) AS buckets,SUM(packet_count) AS packets,SUM(byte_count) AS bytes,
        MAX(last_seen_ms) AS last_ms FROM network_events WHERE last_seen_ms BETWEEN ? AND ?
        AND (? IS NULL OR interface=?) AND instr(lower(host_id || ' ' || src_ip || ' ' || dst_ip),?)>0
        GROUP BY host_id,interface,direction,src_ip,src_port,dst_ip,dst_port,protocol
        ORDER BY last_ms DESC,MAX(id) DESC LIMIT ? OFFSET ?""",(start,now,adapter,adapter,term,PAGE_SIZE,skip))
    table(rows,{"last_ms":"Last seen (UTC)","host_id":"Host","src_ip":"Source IP","src_port":"Source port",
          "dst_ip":"Destination IP","dst_port":"Destination port","protocol":"Protocol","direction":"Direction",
          "interface":"Interface","buckets":"Buckets","packets":"Packets","bytes":"Bytes"},"No matching flows.")


def actions(settings: Settings) -> None:
    """Display the prevention audit chain and operator decisions."""
    from netsentry.prevention_review import report

    review = report(settings)
    if review["status"] == "waiting":
        st.info("Waiting for the primary database.")
        return
    audit = review["audit"]
    preview = review["soft_preview"]
    st.caption(f"Mode {review['mode']} · Inbound observation only · Incident data {review['incident_status']}")
    if review["stopped"]:
        st.warning("Emergency stop active. Verify all outstanding removals before releasing.")
    if review["status"] == "audit_error":
        st.error("Audit inconsistency detected. Check the local prevention report before taking action.")
    columns = st.columns(3)
    for col,key,label in zip(columns,("application","rollback","false_block"),
                             ("Verified application","Verified removal","Reviewed false blocks")):
        metric = audit[key]
        col.metric(label,"No samples" if not metric["total"] else
                   f"{metric['rate']:.1%} ({metric['count']}/{metric['total']})")
    st.caption(f"{len(audit['outstanding'])} outstanding · {audit['unreviewed']} applied without review · "
               f"{audit['rollback_failures']} failed removal attempts")
    st.caption(f"Soft policy preview · {preview['eligible']} eligible alerts · "
               f"{preview['forecast_supported']} supported by a forecast. No changes from this view.")
    st.subheader("Prevention approval")
    pending = [r for r in audit["outstanding"] if r["state"] == "pending"]
    st.caption("Read-only queue · Review the target and expiry before using the local operator CLI.")
    if pending:
        request = st.selectbox("Pending request", [r["request"] for r in pending])
        root = query(settings.database.path, api._ACTIONS + " WHERE id=?", (request,))[0]
        table([root], {"id":"Request","alert_id":"Alert","target":"Target","action_type":"Action",
                       "expires_at_ms":"Expires (UTC)","reason":"Reason"}, "")
        if (review["status"] == "ok" and not review["stopped"] and review["mode"] in ("soft","hard")
                and (root["expires_at_ms"] or 0) > learning.now_ms()):
            st.code(f"python run_netsentry.py --prevention approve --request-id {request}")
        else:
            st.warning("Approval unavailable. Check mode, audit integrity, emergency stop and expiry.")
        st.code(f"python run_netsentry.py --prevention deny --request-id {request}")
    else:
        st.caption("No requests awaiting approval.")
    with st.expander("Incident recommendations and emergency controls"):
        st.caption("Recommendations require local review. Case IDs and action request IDs are separate.")
        for row in review["incident_advice"]:
            st.write(f"Case {row['case']} · {row['severity']} · {row['recommendation']}")
        st.code("python run_netsentry.py --prevention emergency-stop")
        st.code("python run_netsentry.py --prevention report")
    filter_col, page_col = st.columns([4, 1])
    alert_id = filter_col.number_input("Filter by alert ID",min_value=0,max_value=2**31-1,step=1,
                              help="Use 0 to show all alerts.")
    with page_col:
        skip = offset("action")
    rows = query(settings.database.path,api._ACTIONS + """ WHERE (?=0 OR alert_id=?)
        ORDER BY recorded_at_ms DESC,id DESC LIMIT ? OFFSET ?""",(alert_id,alert_id,PAGE_SIZE,skip))
    table(rows,{"id":"ID","previous_action_id":"Previous ID","alert_id":"Alert ID","recorded_at_ms":"Recorded (UTC)",
          "action_type":"Action","status":"State","target":"Target","actor":"Actor","reason":"Reason"},
          "No prevention audit entries match this view.")


def learning_view(settings: Settings) -> None:
    """Display learning time, data quality, review boundaries and the paired detector results."""
    path = learning.location(settings)
    if not path.is_file():
        st.info("No learning sessions yet. Start the passive collector on the monitored computer.")
        st.code("python scripts/learn.py start")
        return
    result = learning.report(path, settings.learning.target_days)
    elapsed = result["monitored_ms"] / learning.HOUR
    trusted = result["trusted_minutes"] / 60
    a,b,c = st.columns(3)
    a.metric("Monitored hours",f"{elapsed:.2f}")
    b.metric("Trusted hours",f"{trusted:.2f}")
    c.metric("Quarantined minutes",result["quarantined"])
    st.caption(f"Collector · {result['status']}    |    Last sample · {utc(result['last_ms'])} UTC"
               f"    |    {result['sessions']} sessions    |    {result['gaps']} gaps")
    for label, hours, goal in (("Observation", elapsed, 24), ("Baseline review", trusted, 168),
                               ("Collection target", elapsed, result["target_days"]*24)):
        st.progress(min(hours/goal, 1.0),text=f"{label} · {hours:.2f} of {goal} hours")
    st.subheader("False-alarm review")
    exposure = result["inbound_tcp_buckets"]
    st.caption("Inbound TCP flow buckets in complete minutes · " +
               " · ".join(f"{k.replace('_',' ').upper()} {v:,.0f}" for k,v in exposure.items()))
    st.caption(f"{result['reviewed_normal']} complete minutes independently reviewed as normal. "
               "Rates require a review. The comparison disables repeated scans and short exchanges. "
               "DNS content rules are unavailable in this metadata-only mode.")
    table(result["rules"],{"variant":"Rules","detector":"Detector","alerts":"Alerts",
          "false_alarms":"Reviewed false alarms","per_normal_hour":"Per normal hour"},"No rule alerts yet.")
    table(result["conditions"],{"basis":"First trigger","service":"Destination port","alerts":"Alerts",
          "reviewed_false_alarms":"Reviewed false alarms"},"No alerts started by either new condition.")
    rows = query(path,"""SELECT start_ms,detector,confidence,basis,app,service,hits FROM learning_alerts
        WHERE variant='current' ORDER BY id DESC LIMIT 30""")
    table(rows,{"start_ms":"First (UTC)","detector":"Detector","basis":"Evidence","confidence":"Confidence",
          "app":"Application","service":"Destination port","hits":"Matched anchors"},"No current alerts.")
    st.subheader("Recent collection")
    rows = query(path,"""SELECT minute AS bucket_ms, observed_ms/1000.0 AS seconds,flows,packets,bytes,
        matched,review,suspect,issue FROM learning_minutes WHERE analyzed=1 ORDER BY minute DESC LIMIT 30""")
    table(rows,{"bucket_ms":"Minute (UTC)","seconds":"Seconds","flows":"Flows","packets":"Packets",
          "bytes":"Bytes","matched":"Attributed","review":"Review","suspect":"Quarantine","issue":"Quality"},
          "Waiting for the first closed minute.")
    rows = query(path,"SELECT start_ms,end_ms,reason FROM learning_gaps ORDER BY id DESC LIMIT 20")
    table(rows,{"start_ms":"Gap began (UTC)","end_ms":"Ended (UTC)","reason":"Reason"},"No gaps recorded.")
    st.subheader("Application activity in the latest 60 finalized minutes")
    rows = query(path,"""WITH recent AS (SELECT apps FROM learning_minutes
        WHERE analyzed=1 ORDER BY minute DESC LIMIT 60)
        SELECT json_extract(j.value,'$[0]') AS app,SUM(json_extract(j.value,'$[1]')) AS flows,
            SUM(json_extract(j.value,'$[2]')) AS upload,SUM(json_extract(j.value,'$[3]')) AS download
        FROM recent,json_each(recent.apps) j GROUP BY 1 ORDER BY upload+download DESC LIMIT 25""")
    table(rows,{"app":"Application","flows":"Flows","upload":"Sent bytes","download":"Received bytes"},
          "No application activity yet.")


def inspection_view(settings: Settings) -> None:
    """Distinguish application header evidence from service-port estimates."""
    from netsentry import inspection_runtime, inspection_signatures

    st.subheader("Network inspection")
    try:
        item = inspection_runtime.status(settings.database.path)
        bundle = inspection_signatures.active(settings.database.path)
    except (ValueError, OSError, KeyError, TypeError, sqlite3.Error):
        st.warning("Inspection evidence or signature verification unavailable.")
        return
    st.caption(f"Monitor only · {item['state']} · selected release {bundle.version} · {bundle.count} signatures")
    if not item.get("report"):
        st.caption("Run python scripts/inspect_network.py watch during the current monitoring session.")
        return
    report = item["report"]
    if item["state"] != "running":
        st.warning("The inspector is inactive. These counters are historical.")
    if report["digest"] != bundle.digest:
        st.warning("Counters belong to an earlier signature release.")
    st.caption(f"Last sample · {utc(item['at_ms'])} UTC · counters since worker start or rule reload. "
               "A would-block decision is a preview. No traffic was blocked.")
    a,b,c,d = st.columns(4)
    a.metric("Inspected frames",report["counts"].get("frames",0))
    b.metric("Header matches",sum(report["protocols"].values()))
    c.metric("Would block",report["decisions"].get("would_block",0))
    d.metric("Inspector drops",report["driver_drops"] if report["driver_drops"] is not None else "Unknown")
    protocols = sorted(report["protocols"].keys() | report["hints"].keys())
    table([dict(protocol=k,confirmed=report["protocols"].get(k,0),hint=report["hints"].get(k,0))
           for k in protocols], {"protocol":"Protocol","confirmed":"Header matches","hint":"Port hints only"},
          "No protocol evidence yet.")
    with st.expander("Signature hits and stream coverage"):
        table([dict(name=k,n=v) for k,v in report["hits"].items()], {"name":"Signature","n":"Hits"},
              "No signature matches.")
        st.json({key:report[key] for key in ("metadata","counts","reassembly","decisions")})


def indicator_view(settings: Settings) -> None:
    """Show local prompts even if the Windows observer has not started."""
    from netsentry import indicator_rules, indicators

    st.subheader("Additional attack indicators")
    try:
        review = indicators.report(settings.database.path)
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
        st.warning("Indicator evidence unavailable.")
        return
    if review["status"] == "not_started":
        st.caption("Waiting for a passive review. Start the current-session supervisor or run python scripts/indicators.py once.")
        return
    if review["status"] != "current":
        st.warning("Indicator review is stale. These findings are historical.")
    source = review["coverage"]
    st.caption(f"Last review · {utc(review['last_ms'])} UTC  |  "
               f"Scored minutes · {source.get('scored_minutes', 0)} of the last 10. "
               "Review prompts never block traffic. Missing coverage can hide activity.")
    limited = [f"{k} ({v})" for k, v in {**{key: source.get(key) for key in ('host','network','route','arp')},
               **source.get("channels", {})}.items() if v != "ok"]
    if limited:
        st.warning("Limited inputs · "+", ".join(limited))
    table(review["recent"], {"at_ms":"Time (UTC)", "label":"Review", "reason":"Signal",
          "observations":"Count", "confidence":"Confidence"}, "No retained review prompts.")
    with st.expander("What the 12 checks cover"):
        table([dict(code=k,label=v) for k,v in indicator_rules.CATEGORIES.items()],
              {"code":"Category","label":"Observed pattern"}, "")


def endpoint_view(settings: Settings) -> None:
    """Display channel visibility before interpreting missing evidence."""
    result = endpoint.report(endpoint.location(settings))
    indicator_view(settings)
    inspection_view(settings)
    if result["status"] == "not_started":
        st.info("The local endpoint observer has not started.")
        st.code("python scripts/endpoint.py start")
        return
    st.caption(f"Observer · {result['status']}    |    Last poll · {utc(result['last_ms'])} UTC")
    limited = [r["source"] for r in result["health"] if r["status"] != "ok"]
    if limited:
        st.warning("Limited visibility · " + ", ".join(limited) +
                   ". Missing records cannot rule out activity.")
    a,b,c = st.columns(3)
    a.metric("Retained events",result["events"])
    b.metric("Review signals",result["signals"])
    c.metric("Linked events",result["linked"])
    st.caption(f"Recorded failed logons · {result['failures']}. Counts depend on audit coverage. "
               "Review signals never trigger a firewall action.")
    st.subheader("Recent activity")
    table(result["recent"],{"id":"ID","at_ms":"Time (UTC)","source":"Source","code":"Event",
          "category":"Activity","resource":"Resource class","account_ref":"Account alias",
          "logon_type":"Logon type","signal":"Review","related_id":"Linked ID"},"No observations yet.")
    st.subheader("Source health")
    table(result["health"],{"source":"Source","status":"Status","at_ms":"Checked (UTC)",
          "cursor":"Record cursor","resets":"Resets","skipped":"Skipped observations"},"Waiting for a poll.")


def _risk_view(settings: Settings) -> None:
    """Present decayed scores separately from recorded case severity."""
    from netsentry import advanced_risk

    review = advanced_risk.report(settings)
    if review["status"] == "waiting":
        return
    with st.expander("Current risk · review only", expanded=True):
        st.caption(f"Six-hour half-life · Statistics {review['statistics']} · Forecast {review['model']} · "
                   "Scores measure review priority. No automatic actions.")
        rows = review["rows"]
        if not rows:
            st.info("No active evidence to score.")
            return
        by_identity = {f"{r['scope'].title()} {r['subject']}":r for r in rows}
        chosen = st.selectbox("Inspect risk", list(by_identity),key="risk_identity")
        item = by_identity[chosen]
        st.metric("Current review score", f"{item['score']:g} / 100 · {item['severity'].title()}")
        st.write(" · ".join(f"{key.title()} {points:+.2f}" for key,points in item["components"].items()))
        st.caption(f"{item['minutes']} evidence minutes · Asset sensitivity {item['asset_sensitivity']}/100 · "
                   "Total capped at 100")
        for peak in item["peaks"].values():
            st.caption(f"{peak['source']} · {peak['kind']} · {utc(peak['at_ms'])} UTC · "
                       f"Reliability {peak['reliability']:.0%} · Retained {peak['decay']:.0%}")
        if item["transitions"]:
            st.write(" · ".join(item["transitions"]))


def incident_view(settings: Settings) -> None:
    """Inspect open and historical cases. Closure is an explicit local CLI operation."""
    path = learning.location(settings)
    closed = st.radio("Case list", ["Open", "Closed"], horizontal=True) == "Closed"
    result = incidents.report(path, history=closed)
    if result["status"] == "waiting":
        st.info("Waiting for the first incident correlation pass.")
        return
    st.caption(f"Through {utc(result['end_ms'])} UTC · Endpoint {result['endpoint_status']} · "
               f"Basic sessions {result['basic_status']} · Latest 100 cases")
    if time_ns()//1_000_000-result["end_ms"] > 3*learning.MINUTE:
        st.warning("Incident evidence is stale. Check Learning Mode.")
    if not closed:
        _risk_view(settings)
    rows = result["cases"]
    table(rows, {"id":"Case","first_ms":"First (UTC)","last_ms":"Latest (UTC)","stages":"Stages",
                 "severity":"Recorded severity","score":"Recorded score","confidence":"Link confidence",
                 "resolution":"Resolution"}, "No cases in this view.")
    if not rows:
        return
    selected = st.selectbox("Inspect case", [r["id"] for r in rows])
    detail = incidents.report(path, selected)
    evidence = forecast_v2.report(path,selected)
    forecast = evidence.get("forecast")
    st.caption(f"Session forecast · Model {evidence['status']} · 10-minute horizon")
    if forecast:
        state = "Expired" if evidence["expired"] else "Current"
        st.caption(f"{state} · Issued {utc(evidence['issued_ms'])} UTC · {forecast['status']}")
        if forecast["status"]=="ok":
            probability = forecast["escalation_probability"]
            shown = "Insufficient evidence" if probability is None else f"{probability:.1%}"
            st.write(f"Escalation probability {shown} · Confidence {forecast['confidence']:.1%}")
            for name,prob in forecast["next_steps"]:
                st.write(f"{name} · {prob:.1%}")
        st.caption(" · ".join(forecast["reasons"]))
    st.subheader("Observed attack chain")
    nodes = [f'<span style="border:1px solid #258c88;border-radius:8px;padding:8px 12px">'
             f'{i} · {escape(stage.replace("_", " ").title())}</span>'
             for i, stage in enumerate(detail["progression"], 1)]
    st.html('<div style="display:flex;align-items:center;flex-wrap:wrap;gap:8px">' +
            " → ".join(nodes) + "</div>")
    st.caption("Observed order only. Review the links below before inferring causality.")
    points = console.risk_history(detail["timeline"], settings.risk.weights)
    if points:
        st.subheader("Incident risk history")
        frame = pd.DataFrame(points)
        frame["UTC"] = pd.to_datetime(frame.at_ms, unit="ms", utc=True)
        chart = alt.Chart(frame).mark_line(point=True, color="#168579").encode(
            x=alt.X("UTC:T", scale=alt.Scale(type="utc"), title="Observation (UTC)"),
            y=alt.Y("score:Q", scale=alt.Scale(domain=[0,100]), title="Risk / 100"),
            tooltip=["UTC:T","score:Q"])
        st.altair_chart(chart.properties(height=165), width="stretch")
        st.caption("Reconstructed from retained case evidence at up to 120 event times using current weights. "
                   "Excludes forecasts and asset adjustments. Scores are review priorities.")
    st.subheader("Incident timeline")
    st.caption("Times and identity links are evidence for review. ATT&CK codes are possible mappings.")
    table(detail["timeline"], {"id":"Event","at_ms":"Time (UTC)","source":"Source","kind":"Signal",
          "relation":"Link","prior_id":"Prior event","actor":"Process","account":"Account",
          "peer":"Peer","technique":"ATT&CK"}, "")
    if not closed:
        st.caption("Use the local CLI to close a reviewed case as benign, resolved or inconclusive.")
        st.code(f"python scripts/learn.py close-incident --incident-id {selected} --resolution <resolution>")


def slow_view(settings: Settings) -> None:
    """Show retained observations, audit visibility and a timeline per review signal."""
    result = slow.report(learning.location(settings), endpoint.location(settings),
                         thresholds=settings.detection.thresholds)
    if result["status"] == "waiting":
        st.info("Waiting for the learning worker to summarize complete minutes.")
        return
    st.caption(f"Seven days ending {utc(result['end_ms'])} UTC · Review only. "
               "Scores prioritize investigation. They do not estimate attack probability.")
    if time_ns()//1_000_000-result["end_ms"] > 3*learning.MINUTE:
        st.warning("The latest finalized minute is stale. Check Learning Mode.")
    a,b,c = st.columns(3)
    a.metric("Network minutes covered", f"{result['covered_minutes']:,} / 10,080")
    b.metric("Security log", result["security"].replace("_", " ").title())
    c.metric("Findings", len(result["findings"]))
    if result["security"] != "ok":
        st.warning("Windows Security audit coverage is incomplete. Login and resource evidence may be missing.")
    if result["status"] == "partial":
        st.info("Unobserved time has no network evidence. Gaps are excluded.")
    rows = result["findings"]
    table([dict(r, ref=r["subject"][:12]) for r in rows],
          {"kind":"Pattern", "ref":"Local reference", "score":"Score", "first_ms":"First (UTC)",
           "last_ms":"Last (UTC)", "active_hours":"Active hours", "days":"Days"},
          "No qualifying patterns in the available observations.")
    if rows:
        index = st.selectbox("Inspect evidence", range(len(rows)),
                             format_func=lambda i: f"{i+1} · {rows[i]['kind']} · {rows[i]['subject'][:12]}")
        st.json(rows[index]["evidence"])
        table(rows[index]["timeline"], {"hour_ms":"Hour (UTC)", "observations":"Observations"}, "")


def fleet_view(settings: Settings) -> None:
    """Show observation freshness, coverage and the evidence behind shared activity."""
    from netsentry import fleet_analysis
    view = fleet_analysis.report(settings.database.path)
    st.caption(f"Last hour · Local sync {view['worker']} · Indicator feed {view['intelligence']}")
    if view["status"] == "not_started":
        st.info("Start local sync with python scripts/fleet.py watch during monitoring.")
        return
    if view["status"] != "multi_endpoint":
        st.info("Cross-device review needs observations from at least two enabled devices.")
    if view["analysis_limited"]:
        st.warning("Contact review reached its display or processing limit. Narrow the window in the CLI.")
    st.subheader("Reporting devices")
    table(view["nodes"],{"node":"Device ID","local":"Local","system":"OS","source":"Source",
          "state":"State","latest_ms":"Last minute (UTC)","minutes":"Minutes","packets":"Packets",
          "sent":"Bytes sent","received":"Bytes received","baseline_minutes":"Scored minutes",
          "upload_surges":"Upload surges","contacts":"Indicator hits","linked":"Same-flow alerts"},
          "No enrolled devices.")
    st.caption("Indicator coverage in device minutes · " +
               (" · ".join(f"{k} {v}" for k,v in view["coverage"].items()) or "No recent observations"))
    st.subheader("Shared contacts")
    st.caption("Same indicator within 15 minutes. Only same-flow alerts corroborate a contact. "
               "Stages show timing alone. All signals require review.")
    table(view["shared_contacts"],{"minute_ms":"Latest (UTC)","first_ms":"First (UTC)",
          "reference":"Indicator reference","nodes":"Devices","linked_nodes":"Same-flow alerts",
          "coincident_stages":"Stages in these minutes"},"No shared evidence in this window.")
    st.subheader("Simultaneous upload surges")
    st.caption(f"{view['comparable_minutes']} comparable minutes · Requires 30 prior consecutive "
               "minutes per device and matching source types.")
    table(view["coordinated_uploads"],{"minute_ms":"Minute (UTC)","source":"Source","nodes":"Devices",
          "eligible":"Eligible peers"},"No simultaneous surges observed.")
    with st.expander("Recent management activity"):
        table(view["audit"],{"at_ms":"Time (UTC)","action":"Action","node":"Device ID","added":"New minutes"},
              "No recent changes.")


def score_view(settings: Settings, minute: int) -> None:
    """Keep forest contributions separate from the contact override."""
    from netsentry import explain
    item = explain.network(learning.location(settings),minute)
    if item["status"] != "ok":
        st.caption("No eligible network explanation at this minute.")
        return
    st.subheader("Network score explanation")
    st.caption(f"Training median score {item['baseline']:.5f} · Forest score {item['score']:.5f} "
               f"· Threshold {item['threshold']:.5f} · Decision basis {item['basis']}")
    st.caption("Positive contributions raise the forest score. Each replacement uses its training median. "
               "Contact evidence is assessed separately.")
    table(item["features"],{"metric":"Metric","value":"Observed","reference":"Training median",
          "contribution":"Score contribution","score_without":"Score after replacement"},"")
    if item["contact_evidence"]:
        st.json(item["contact_evidence"])


def anomaly_view(settings: Settings) -> None:
    """Show isolated anomaly scores with explicit coverage and holdout support."""
    result = anomaly.report(learning.location(settings))
    state = result["status"]
    if state == "invalid_reference":
        st.warning("Model unavailable. Check saved data, review changes and history retention.")
        return
    if state == "inactive":
        st.info("No active anomaly model. Train and inspect a candidate before activating it.")
        st.code("python scripts/anomaly.py train")
        return
    if state not in ("ok", "incomplete"):
        st.info("Waiting for a new finalized minute after the model cutoff.")
        return
    st.caption(f"Model {result['version'][:12]} · {utc(result['minute'])} UTC · Review only")
    if time_ns() // 1_000_000 - result["minute"] > 3*learning.MINUTE:
        st.warning("Telemetry is stale. Check Learning Mode.")
    if result["worker_minute"] != result["minute"]:
        st.info("Showing an on-demand result while the learning worker catches up.")
    if state == "incomplete":
        st.warning("The latest minute is unavailable or excluded. No current score.")
    if result["drift"]:
        st.warning("Frequent threshold crossings. Review activity and model drift before retraining.")
    st.subheader("Current activity")
    st.caption("Compare each score to its own threshold. Contact patterns use a ratio. "
               "Volume-only changes and diagnostic scores stay out of review flags. "
               "Unknown identities have no eligible baseline.")
    def explain(row: dict) -> str:
        return " · ".join(f"{v['metric']} {v['observed']} (typical {v['typical']})" for v in row["context"])
    table([dict(row, detail=explain(row), method=row.get("basis", "unavailable")) for row in result["current"]],
          {"scope":"Scope","subject":"Identity","status":"Result","score":"Score","threshold":"Threshold",
           "method":"Method","diagnostic":"Diagnostic only","detail":"Largest deviations"}, "No current observations.")
    score_view(settings,result["minute"])
    st.subheader("Reviewed normal holdout")
    table([dict(scope=k, **v) for k,v in result["quality"].items()],
          {"scope":"Scope","identities":"Models","diagnostic":"Diagnostic only",
           "test":"Identity-minutes","test_flagged":"False flags"}, "")
    st.subheader("Recent review flags")
    st.caption(f"{result['covered']} eligible minutes in the last hour since the model cutoff. "
               "A change alone does not establish an attack.")
    table([dict(row, detail=explain(row)) for row in result["flags"][::-1]],
          {"minute_ms":"Time (UTC)","scope":"Scope","subject":"Identity","basis":"Method","score":"Score",
           "threshold":"Threshold","detail":"Context"}, "No review flags in this window.")
    if result.get("links"):
        st.subheader("Related network activity")
        st.caption("Prior and follow-up observations share a directed pair with a direct signal. "
                   "They are context for review, not additional detections.")
        table([dict(r, ref=r["pair"][:12]) for r in result["links"][::-1]],
              {"minute_ms":"Observed (UTC)", "ref":"Pair", "relation":"Relation",
               "anchor_ms":"Direct signal (UTC)"}, "")


def statistical_view(settings: Settings) -> None:
    """Present observed trends separately from deviations against trusted history."""
    path = learning.location(settings)
    scope = st.selectbox("Activity", statistical.SCOPES, format_func=str.title)
    factor = st.selectbox("Threshold multiplier for this view", statistical.FACTORS)
    result = statistical.report(path, scope, factor=factor)
    if scope != "network" and result["status"] == "ok":
        chosen = st.selectbox("Active identity", result["entities"])
        if chosen != result["subject"]:
            result = statistical.report(path, scope, chosen, factor=factor)
    if result["status"] != "ok":
        st.info({"waiting":"Waiting for finalized Learning Mode observations.",
                 "incomplete":"The latest minute is incomplete, excluded or awaiting a summary.",
                 "unattributed":"No matching identity in the latest minute."}[result["status"]])
        return
    st.caption(f"Last finalized minute · {utc(result['minute'])} UTC · Review only. "
               "Confidence describes the statistical evidence for change.")
    if time_ns() // 1_000_000 - result["minute"] > 3*learning.MINUTE:
        st.warning("Telemetry is stale. Check collector health.")
    metrics = [dict(metric=name, **row) for name, row in result["metrics"].items()]
    if metrics[0]["reference"] < statistical.MIN_HISTORY:
        st.info(f"Waiting for {statistical.MIN_HISTORY} prior trusted minutes. Trends remain descriptive.")
    st.subheader("Current activity")
    table(metrics, {"metric":"Measure", "value":"Latest", "rolling_mean":"Rolling mean",
                    "window":"Minutes", "slope":"Slope / min", "change":"Change",
                    "confidence":"Confidence"}, "")
    st.subheader("Reference and accumulated change")
    st.caption("Bounds adapt to the trusted history. Hourly references use the same UTC hour on multiple days.")
    table(metrics, {"metric":"Measure", "reference":"Trusted", "seasonal":"Hourly", "expected":"Typical",
                    "lower":"Lower", "upper":"Upper", "z":"Log z", "ewma":"EWMA",
                    "cusum_up":"CUSUM +", "cusum_down":"CUSUM −"}, "")
    st.subheader("Flagged minutes in the last hour")
    table(result["signals"][::-1], {"minute_ms":"Time (UTC)", "metric":"Measure", "change":"Change",
                                   "z":"Log z", "confidence":"Confidence"}, "No statistical flags available.")


def memory_view(settings: Settings) -> None:
    """Show observed activity separately from the earlier reviewed reference period."""
    path = learning.location(settings)
    if not path.is_file():
        st.info("Start passive learning to collect behaviour summaries.")
        return
    scope = st.selectbox("Compare activity for", memory.SCOPES, format_func=lambda s: s.replace("_"," ").title())
    item = memory.report(path, scope)
    if item["status"] == "unattributed":
        st.info("No identity for this scope in the latest complete minute.")
        return
    if item["status"] != "ok":
        st.info("Waiting for the collector to summarize a complete minute.")
        return
    if scope != "network":
        if item["new_entities"]:
            with st.expander("Active identities absent from prior trusted minutes"):
                st.text("\n".join(item["new_entities"]))
        chosen = st.selectbox("Active identities by traffic volume (up to 100)", item["entities"])
        if chosen != item["subject"]:
            item = memory.report(path, scope, chosen)
    st.caption(f"Latest healthy minute · {utc(item['minute'])} UTC. Windows include unreviewed observations. "
               "Comparisons use only earlier trusted minutes.")
    a,b,c = st.columns(3)
    a.metric("Reference minutes", item["reference_minutes"])
    b.metric("Reference days", item["reference_days"])
    c.metric("History coverage", f"{item['coverage_score']:.1%}")
    if item["missing_minutes"]:
        st.warning(f"{item['missing_minutes']} historical minutes lack matching raw data and were excluded.")
    if item["familiarity"] == "new":
        st.info("First appearance in the available trusted history. Review the context.")
    elif item["reference_minutes"] < memory.MIN_HISTORY:
        st.info("Insufficient history for a volume comparison. At least 30 trusted active minutes are required.")
    if item["elevated"]:
        st.warning("Above this identity's usual activity · " + ", ".join(item["elevated"]))
    fields = {"minutes":"Minutes","flows":"Flows","packets":"Packets","upload":"Sent bytes",
              "download":"Received bytes","connections":"Session starts","connections_per_minute":"Starts/min"}
    table([dict(window=k,**v) for k,v in item["windows"].items()],
          {"window":"Window",**fields,"trusted_minutes":"Trusted"}, "No activity.")
    if item["reference_minutes"]:
        table([dict(metric=k, current=item["windows"]["1m"][k], average=v)
               for k,v in item["baseline"].items()],
              {"metric":"Measure","current":"Current minute","average":"Trusted mean per active minute"}, "")
        st.subheader("Change in trusted activity")
        drift = item["drift"]
        if drift["ready"]:
            table(drift["changes"],{"metric":"Measure","prior":"Earlier mean","recent":"Last 24h mean"},
                  "No large shift between the two periods.")
        else:
            st.caption("Drift needs 30 trusted active minutes in each period.")
        with st.expander("Trusted activity by hour and weekday (UTC)"):
            table(item["hours"], {"hour":"Hour",**fields}, "")
            table(item["weekdays"], {"weekday":"Day (Monday = 0)",**fields}, "")


def training_view(settings: Settings) -> None:
    """Open the operator training center from a checkout or container."""
    project = str(Path(__file__).resolve().parents[2])
    if project not in sys.path:
        sys.path.insert(0,project)
    from training import center_view
    center_view.render(settings)


def dataset_view(settings: Settings) -> None:
    """Show source, quality and split eligibility without reading input files."""
    versions = datasets.catalog(datasets.location(settings))
    if not versions:
        st.info("No datasets registered. Validate a source with the local dataset command.")
        st.code("python scripts/datasets.py --help")
        return
    selection = {f"{v['name']} · {v['version'][:12]}": v for v in versions}
    chosen = st.selectbox("Dataset version", list(selection))
    item = selection[chosen]
    q = item["quality"]
    st.caption(f"{item['source']} · {item['task']} · {item['clock']} · Registered {utc(item['registered_ms'])} UTC")
    a, b, c = st.columns(3)
    a.metric("Retained minutes", f"{q['minutes']:,}")
    b.metric("Source groups", item["groups"])
    c.metric("Duplicates removed", item["counts"].get("duplicates", 0))
    if item["overlapping_versions"]:
        st.warning("Another version covers some of this time range. Keep all splits on this one version.")
    if item["source"] == "sessions":
        st.caption("Session outcomes come from the independent recording files. Unknown outcomes are excluded.")
        sessions = [dict(s, start_ms=s["start"], end_ms=s["end"]) for s in item["sessions"]]
        table(sessions, {"start_ms":"Start (UTC)","end_ms":"End (UTC, exclusive)","split":"Partition",
                         "outcome":"Outcome","stages":"Distinct risks"}, "No session records.")
    if not item["split_ready"] and item["source"] == "sessions":
        st.warning("Some preassigned partitions are missing. Keep the original recording assignments.")
    elif not item["split_ready"]:
        st.warning("Insufficient independent groups or time separation. Only an unsplit export is available.")
    elif not item["two_class_targets"]:
        st.warning("No target has both positive and negative examples in every split.")
    else:
        st.caption("Targets with both classes across all splits · " + ", ".join(item["two_class_targets"]))
    rows = [dict(partition=k, **v) for k,v in item["partitions"].items()]
    table(rows, {"partition":"Partition","minutes":"Minutes","flows":"Flows","first_ms":"First",
                 "end_ms":"End (exclusive)","unlabelled":"Unlabelled"}, "No assignments.")
    labels = [dict(partition=k, risk=risk, **stats) for k,v in item["partitions"].items()
              for risk,stats in v["labels"].items()]
    table(labels, {"partition":"Partition","risk":"Target","positive":"Positive","negative":"Negative",
                   "unknown":"Unknown","minority_fraction":"Minority share"}, "No ground truth supplied.")
    with st.expander("Version, source hashes and quality report"):
        st.json(item)


def activity_chart(rows: list[dict]) -> None:
    """Plot observations without connecting gaps in capture."""
    frame = pd.DataFrame(rows)
    frame["UTC"] = pd.to_datetime(frame.bucket_ms, unit="ms", utc=True)
    chart = alt.Chart(frame).mark_bar(color="#168579").encode(
        x=alt.X("UTC:T", scale=alt.Scale(type="utc"), title="Bucket start (UTC)"),
        y=alt.Y("packets:Q", title="Packets"), tooltip=["UTC:T", "flows:Q", "packets:Q", "bytes:Q"])
    st.altair_chart(chart.properties(height=190), width="stretch")


def history(settings: Settings) -> None:
    """Show retained activity and a metadata-minimized aggregate export."""
    path, adapter = selected(settings)
    window = st.radio("Window ending at latest retained flow", console.WINDOWS.keys(), index=1, horizontal=True)
    rows = console.history(path, adapter, window)
    if not rows:
        st.info("No retained flows for this selection.")
        return
    st.caption(f"Through {utc(rows[-1]['last_ms'])} UTC · {console.WINDOWS[window][1]} min buckets · "
               "Empty intervals have no recorded flows. The last interval can be partial.")
    for col, key, title in zip(st.columns(4), ("flows","packets","sent","received"),
                               ("Flow buckets","Packets","Sent bytes","Received bytes")):
        col.metric(title, f"{sum(r[key] for r in rows):,}", border=True)
    activity_chart(rows)
    table(rows[::-1], {"bucket_ms":"Start (UTC)", "flows":"Flows", "packets":"Packets",
                       "bytes":"Wire bytes", "sent":"Sent bytes", "received":"Received bytes"}, "")
    report = dict(source="Learning" if path == learning.location(settings) else "Primary",
                  filtered=bool(adapter), window=window, bucket_minutes=console.WINDOWS[window][1], activity=rows)
    st.download_button("Download activity report", json.dumps(report, indent=2),
                       "netsentry-activity.json", "application/json", on_click="ignore")


@st.cache_data(ttl=60, show_spinner=False)
def inventory(path: Path) -> list[dict]:
    """Count retained primary records only when requested, at most once per minute."""
    sources = (
        ("Network capture","network_events","last_seen_ms"), ("Process samples","process_events","observed_at_ms"),
        ("Host counters","host_network_counters","observed_at_ms"), ("Correlation","correlated_events","observed_at_ms"),
        ("Features","feature_vectors","window_end_ms"), ("Alerts","alerts","created_at_ms"),
        ("Forecasts","forecasts","issued_at_ms"), ("Prevention audit","actions","recorded_at_ms"),
    )
    rows = []
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        for name, source, stamp in sources:
            count, last = db.execute(f"SELECT COUNT(*),MAX({stamp}) FROM {source}").fetchone()
            rows.append(dict(source=name, records=count, last_ms=last))
    return rows


def health(settings: Settings) -> None:
    """Measure heartbeat freshness, loss, process links and file growth without writing."""
    now = learning.now_ms()
    st.caption(f"Checked {utc(now)} UTC · {settings.app.environment.title()} · "
               f"Refresh every {settings.dashboard.refresh_seconds} s · Capture counters are cumulative per worker.")
    monitoring = monitoring_status.report(settings, history=True)
    for message in monitoring["alerts"]:
        st.warning(message)
    a,b,c = st.columns(3)
    for col, key in ((a,"learning"), (b,"endpoint")):
        item = monitoring[key]
        col.metric(key.title(), item["status"].replace("_", " ").title(), border=True)
        col.caption(f"Last sample · {utc(item['last_ms'])} UTC")
    free = monitoring["free_bytes"]
    c.metric("Free storage", "Unknown" if free is None else f"{free/1024**3:.2f} GiB", border=True)
    c.caption(f"Learning reserve · {settings.learning.reserve_mb:,} MiB")
    st.subheader("Protection and recovery")
    try:
        service = supervisor.status(supervisor.location(settings))
        detail = service.get("detail",{})
        st.caption(f"Supervisor · {service['state']}    |    Audit · {detail.get('audit','unchecked')}    |    "
                   f"Backup · {detail.get('backup','unknown')}")
        if service["state"] == "stale" or detail.get("audit") in ("changed","unavailable"):
            st.warning("Check supervisor health and audit history before taking action.")
        if detail.get("backup") in ("failed","unavailable","audit_hold","backoff"):
            st.warning("Automatic backup needs attention. Check storage and snapshot integrity.")
        snapshot = recovery.latest(settings)
        if snapshot:
            st.caption(f"Last verified restore · {utc(snapshot['created_ms'])} UTC · "
                       f"{len(snapshot['verified'])} local databases")
        else:
            st.caption("No verified backup available yet.")
    except (ValueError,OSError,sqlite3.Error):
        st.warning("Recovery state could not be verified. Check the local operations report.")
    activity = monitoring["learning"]
    if "gaps" in activity:
        st.subheader("Monitoring history")
        st.caption(f"24 hours through {utc(activity['end_ms'])} UTC · "
                   f"{activity['observed_ms']/learning.HOUR:.2f} hours observed · "
                   f"{activity['complete_minutes']:,} complete minutes. "
                   "The latest 20 recorded gaps below can include older sessions.")
        table(activity["gaps"], {"start_ms":"Start (UTC)", "end_ms":"End (UTC)",
              "seconds":"Seconds", "reason":"Reason"}, "No recorded gaps.")
    sizes, links, coverage = [], [], []
    for source, path in (("Learning", learning.location(settings)), ("Primary", settings.database.path),
                         ("Endpoint", endpoint.location(settings))):
        if monitoring.get(source.lower(), {}).get("status") == "unavailable":
            continue
        if not path.is_file():
            st.caption(f"{source} · database unavailable")
            continue
        usage = storage_usage(path)
        baseline, first = st.session_state.setdefault(f"size:{path}", (usage["database_bytes"], now))
        sizes.append(dict(source=source, since_ms=first, change=usage["database_bytes"]-baseline, **usage))
        if source == "Endpoint":
            continue
        workers = console.components(path, now)
        if not workers:
            st.caption(f"{source} · no heartbeat data")
        links.extend(dict(source=source, **r) for r in workers)
        recent = console.flows(path, limit=200)
        linked = sum(r["pid"] is not None for r in recent)
        coverage.append(dict(source=source, total=len(recent), linked=linked, missing=len(recent)-linked,
                             last_ms=recent[0]["last_seen_ms"] if recent else None))
    st.subheader("Collector and adapter health")
    if any(r["status"] != "OK" for r in links):
        st.warning("A heartbeat is stale, unavailable or has a clock mismatch. Check the affected component.")
    if any(r["queue_drops"] or r["driver_drops"] for r in links):
        st.warning("Packet drops recorded. Review capture quality before interpreting missing detections.")
    table(links, {"source":"Database","component":"Worker","status":"Status","at_ms":"Heartbeat (UTC)",
                  "queue_depth":"Queued","queue_capacity":"Capacity","queue_waits":"Waits",
                  "queue_drops":"Queue drops","driver_drops":"Driver drops","received_packets":"Received",
                  "stored_packets":"Stored","disconnects":"Disconnects"}, "No collector heartbeats recorded.")
    st.caption("Blank counters are unavailable. Queue length is sampled. Heartbeats expire after 120 seconds.")
    st.subheader("Process attribution")
    table(coverage, {"source":"Database","last_ms":"Latest flow (UTC)","total":"Latest buckets",
                     "linked":"Linked to PID","missing":"No PID"}, "No flow databases available.")
    st.caption("Up to 200 newest flows per source, including pending and ineligible flows. See Processes for eligibility.")
    host = (endpoint.report(endpoint.location(settings)) if monitoring["endpoint"]["status"] != "unavailable"
            else {"status":"unavailable"})
    st.caption(f"Endpoint · {host['status']} · Last sample {utc(host.get('last_ms'))} UTC")
    for row in host.get("health", []):
        if row["status"] != "ok":
            st.text(f"{row['source']} · {row['status']}")
    st.subheader("Database growth")
    table(sizes, {"source":"Database","database_bytes":"Database (B)","change":"Change (B)",
                  "since_ms":"Since (UTC)","wal_bytes":"WAL (B)","shm_bytes":"Shared (B)",
                  "reusable_bytes":"Reusable (B)"}, "No storage measurements.")
    st.caption("Main file change since the first reading in this browser session. WAL is shown separately.")
    report = dict(at_ms=now, storage=sizes, attribution=coverage, endpoint=host["status"], monitoring=monitoring,
                  workers=[dict({k:v for k,v in r.items() if k != "component"},
                                worker=r["component"].split(":")[0]) for r in links])
    st.download_button("Download health report", json.dumps(report, indent=2),
                       "netsentry-health.json", "application/json", on_click="ignore")
    if settings.database.path.is_file() and st.toggle("Primary inventory and database location"):
        st.code(str(settings.database.path), language=None)
        st.caption("Inventory cached for 60 seconds.")
        table(inventory(settings.database.path), {"source":"Source","records":"Stored records",
              "last_ms":"Latest timestamp (UTC)"}, "No sources available.")


def live(view: Callable[[Settings], None], settings: Settings, seconds: int) -> None:
    """Refresh a section on its own timer and retry reads after a recoverable failure."""
    def draw() -> None:
        try:
            if not access.current(settings.database.path, st.session_state.get("ns_grant")):
                st.rerun()
            view(settings)
        except (sqlite3.Error, ValidationError, ValueError, OSError, OverflowError) as exc:
            LOG.error("Dashboard section %s failed (%s)",view.__name__,type(exc).__name__)
            st.error("Telemetry could not be loaded. Check the configured database. Retrying on the next refresh.")
    # Give each fragment a distinct identity even when several share this wrapper.
    draw.__qualname__ = f"refresh_{view.__name__}"
    st.fragment(run_every=seconds)(draw)()


PAGES = (
    ("Home","home","space_dashboard",overview),
    ("Live Events","live-events","sensors",events),
    ("Flows","flows","swap_horiz",flows),
    ("Historical Activity","history","bar_chart",history),
    ("System Health","system-health","monitor_heart",health),
    ("Fleet","fleet","hub",fleet_view),
    ("Alerts","alerts","notifications_active",alerts),
    ("Incidents","incidents","account_tree",incident_view),
    ("Forecasts","forecasts","timeline",forecasts),
    ("Processes","processes","memory",processes),
    ("Actions","actions","history",actions),
    ("Learning","learning","school",learning_view),
    ("Endpoint","endpoint","devices",endpoint_view),
    ("Memory","memory","history",memory_view),
    ("Statistics","statistics","monitoring",statistical_view),
    ("ML Anomalies","anomalies","insights",anomaly_view),
    ("Slow Activity","slow-activity","timeline",slow_view),
    ("Datasets","datasets","dataset",dataset_view),
    ("ML Training Center","training","model_training",training_view),
)


def make_page(title: str, slug: str, icon: str, view: Callable[[Settings],None], settings: Settings) -> StreamlitPage:
    """Register a callable page so deep links and sidebar navigation share the same renderer."""
    def render() -> None:
        st.title("Live overview" if title == "Home" else title)
        if view in (overview, events, history, flows, alerts, processes):
            try:
                scope(settings, slug, filter_adapter=view not in (alerts, processes))
            except (sqlite3.Error, OSError):
                st.error("Unable to read telemetry sources. Check the local database and reload.")
                return
        if view in (actions, forecasts):
            st.caption("Primary database · Learning Mode session forecasts appear under Incidents.")
        if view is training_view:
            if access.current(settings.database.path, st.session_state.get("ns_grant")) == "operator":
                training_view(settings)
            else:
                st.info("An operator grant is required for the ML Training Center.")
            return
        seconds = settings.dashboard.refresh_seconds
        live(view, settings, max(30, seconds) if view in (
            statistical_view, anomaly_view, slow_view, incident_view, actions, history, processes,
            flows, fleet_view) else seconds)
        if title == "Home":
            live(latest_flows, settings, 2)
    return st.Page(render,title=title,icon=f":material/{icon}:",url_path=slug,default=title=="Home")


def sign_in(path: Path) -> None:
    """Consume the password widget immediately and keep only the grant reference."""
    code = st.session_state.pop("ns_code", "")
    st.session_state["ns_grant"] = access.authenticate(path, code)


def sign_out() -> None:
    """Clear this browser session, including traffic and investigation state."""
    st.session_state.clear()


def main() -> None:
    """Launch the dashboard against the selected NetSentry configuration."""
    st.set_page_config(page_title="NetSentry",page_icon=":material/shield:",layout="wide")
    try:
        settings = load_settings()
        if api is None:
            raise SettingsError("API read views could not be initialized")
    except SettingsError as exc:
        LOG.error("Dashboard configuration failed (%s)",type(exc).__name__)
        st.error("Cannot load NetSentry settings. Check NETSENTRY_CONFIG and the YAML configuration.")
        return
    role = access.current(settings.database.path, st.session_state.get("ns_grant"))
    if not role:
        st.title("NetSentry")
        st.subheader("Sign in to the local console")
        st.caption("Generate a temporary code in PowerShell from the project folder.")
        st.code(r".\.venv\Scripts\python.exe scripts\operations.py issue --role viewer", language="powershell")
        if "ns_grant" in st.session_state:
            st.warning("Access is invalid, expired or revoked.")
        with st.form("signin", clear_on_submit=True):
            st.text_input("Access code", type="password", key="ns_code", max_chars=64)
            st.form_submit_button("Sign in", on_click=sign_in, args=(settings.database.path,))
        return
    pages = [make_page(*spec,settings) for spec in PAGES]
    current = st.navigation(pages,position="hidden")
    st.html(STYLE)
    with st.sidebar:
        st.html('<div class="ns-brand"><span>NS</span>NetSentry</div>')
        st.button(f"Sign out · {role.title()}", on_click=sign_out)
        for page in pages:
            section = {"Home":"MONITOR", "Alerts":"INVESTIGATE", "Learning":"BEHAVIOUR",
                       "Datasets":"DATA & MODELS"}.get(page.title)
            if section:
                st.caption(section)
            st.page_link(page)
        st.divider()
        st.caption(f"Prevention · {settings.prevention.mode.title()}")
    current.run()


if __name__ == "__main__":
    main()
