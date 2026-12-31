"""Run with streamlit run src/netsentry/dashboard.py --server.address 127.0.0.1 -- --demo."""

import csv
from concurrent.futures import ThreadPoolExecutor
from io import StringIO
import time

import streamlit as st

from . import demo_run as demo, explain
from .demo_rows import MINUTE, SOURCES

SPEEDS = (1, 10, 60, 5040)
STYLE = """
<style>
[data-testid="stMainBlockContainer"] {max-width:1170px;padding-top:2.5rem}
[data-testid="stMetric"] {padding:.65rem .85rem;border:1px solid #7b94a942;border-radius:12px}
[data-testid="stMetricValue"] {font-size:1.65rem;font-variant-numeric:tabular-nums}
.demo-brand {font:700 1.4rem sans-serif;letter-spacing:-.05em;margin-bottom:1.5rem}
.demo-brand b {color:#057568;background:#bcf5e8;padding:.35rem .5rem;border-radius:.5rem}
.demo-label {display:inline-block;font:700 .8rem sans-serif;color:#07524d;background:#c6f4e7;
             padding:.44rem .8rem;border-radius:20px}
</style>
"""


def reset(label: str) -> dict:
    """All simulated approvals and explanations are scoped to this selection."""
    return dict(label=label, cursor=0., tick=None, speed=60, approved=None, show=False)


def advance(state: dict, now: float, duration: int) -> None:
    """Advance by elapsed monotonic time, even across slow Streamlit updates."""
    if state["tick"] is not None:
        elapsed = max(0, now - state["tick"])
        state["cursor"] = min(duration, state["cursor"] + elapsed * state["speed"])
        state["tick"] = None if state["cursor"] >= duration else now


def visible(timeline: dict, limit: int) -> tuple[list, list]:
    """Never return a later score or supporting measurement to the presentation layer."""
    frames = [f for f in timeline["frames"] if f["t"] + MINUTE <= limit]
    events = [e if e["ready"] <= limit else dict(at=e["at"], kind=e["kind"])
              for e in timeline["events"] if e["at"] < limit]
    return frames, events


def export(label: str, frames: list, events: list) -> str:
    """Only export visible decisions. Every numeric cell retains its source independently."""
    stream = StringIO()
    writer = csv.writer(stream)
    writer.writerow(["source", "minute_ms", "flows", "packets", "upload", "download", "openings",
                     "scan_vote", "confirmed", "issued", "anomaly", "finding", "risk"])
    def tagged(value):
        return f"{label} · {value if value is not None else 'N/A'}"
    for f in frames:
        writer.writerow([label, *map(tagged, [f["t"], *f["counts"], f["vote"], f["call"],
                                             f["issued"], f["anomaly"]]), "", ""])
    for e in events:
        writer.writerow([label, tagged(demo.bucket(e["at"])), *([""]*9), e["kind"], tagged(e.get("score"))])
    return stream.getvalue()


def recompute(source: str, name: str, cached: dict, limit: int) -> tuple[bool, int, int]:
    """Run a fresh bounded prefix with prior context and compare only completed decisions."""
    rec = demo.recording(source, name)
    # Keep a full short scenario, or a short prefix of a long recording.
    minutes = [t for t in rec.minutes if t + MINUTE <= limit][:120 if len(rec.rows) < 5000 else 10]
    if not minutes:
        raise ValueError("No completed minutes")
    end = minutes[-1] + MINUTE
    rows = [r for r in rec.rows if r.last_seen_ms < end]
    fresh = demo.run(demo.Recording(source, name, rows, minutes, {}, None))
    # The temporary prefix ends early. Compare scores only for closed update windows.
    original = visible(cached, end)
    fresh_events = fresh["events"]
    if len(minutes) != len(rec.minutes):
        fresh_events = [e if e["at"] + demo.detect._rule_cooldown_ms(e["kind"]) <= end
                        else dict(at=e["at"], kind=e["kind"]) for e in fresh_events]
    return (fresh["frames"], fresh_events) == original, len(rows), len(minutes)


def _plot(frames: list) -> None:
    """Compact, local chart of observed upload with no hidden export controls."""
    step = max(1, (len(frames)+159)//160)
    samples = [sum(f["counts"][2] for f in frames[i:i+step]) for i in range(0, len(frames), step)]
    maximum = max(samples)
    bars = "".join(f'<rect x="{i*5}" y="{90-h}" width="4" height="{h}" rx="1"/>'
                   for i, value in enumerate(samples) if (h := round(90*value/max(1,maximum))) > 0)
    st.caption(f"Upload · {step} observed min/bar · peak {maximum/1048576:,.2f} MiB")
    st.html(f'<svg viewBox="0 0 {max(50,len(samples))*5} 92" width="100%" height="96" '
            f'preserveAspectRatio="none" fill="#15978b" role="img" aria-label="Upload by interval">{bars}</svg>')


def _detail(state: dict, frames: list, events: list, start: int) -> None:
    left, right = st.columns(2, gap="large")
    with left:
        st.subheader("Network anomaly")
        frame = next((f for f in reversed(frames) if f["flagged"]), frames[-1])
        st.write(f"Minute {(frame['t']-start)//MINUTE+1} · {frame['anomaly']:.3f} · "
                 + ("Flagged" if frame["flagged"] else "Within threshold"))
        if st.button("Explain score" if not state["show"] else "Close explanation"):
            state["show"] = not state["show"]
        if state["show"]:
            with st.spinner("Loading the frozen synthetic reference…"):
                member = st.session_state.warm.result()[1]
            detail = explain.contributions(member, tuple(frame["counts"]))
            st.caption(f"Isolation Forest · baseline {detail['baseline']:.3f} · threshold {detail['threshold']:.3f}")
            st.markdown("|Feature|Observed|Median|Effect|\n|---|---:|---:|---:|\n" + "\n".join(
                f"|{r['metric']}|{r['value']:,}|{r['reference']}|{r['contribution']:+.4f}|"
                for r in detail["features"]))
    with right:
        st.subheader("SIMULATED prevention")
        st.caption("Display only. No system or firewall changes.")
        if state["approved"] is not None:
            st.info("SIMULATED · Block preview active · " + state["approved"])
            if st.button("SIMULATED · Roll back"):
                state["approved"] = None
                st.rerun()
        elif events:
            e = events[-1]
            title = f"{e['kind'].replace('_',' ').title()} · minute {(e['at']-start)//MINUTE+1}"
            st.write(title)
            if "score" in e:
                unit = "flows" if e["kind"] in demo.detect.POLICIES else "active hours"
                st.caption(f"Evidence · {e['support']} {unit} · risk {e['score']:g}/100")
                if st.button("SIMULATED · Approve preview"):
                    state["approved"] = title
                    st.rerun()
            else:
                st.caption("Evidence is still accumulating.")
        else:
            st.caption("Waiting for a finding to review.")


def _panel(source: str, name: str, timeline: dict) -> None:
    state = st.session_state.play
    start = timeline["frames"][0]["t"]
    duration = (timeline["frames"][-1]["t"] + MINUTE - start)//1000
    running = state["tick"] is not None
    advance(state, time.monotonic(), duration)
    if running and state["tick"] is None:
        st.rerun()
    controls = st.columns([1, 1, 1, 1, 1.4])
    if controls[0].button("Start", type="primary", disabled=running or state["cursor"] >= duration,
                          width="stretch"):
        state["tick"] = time.monotonic()
        st.rerun()
    if controls[1].button("Pause", disabled=not running, width="stretch"):
        state["tick"] = None
        st.rerun()
    if controls[2].button("Reset", width="stretch"):
        st.session_state.play = reset(timeline["label"])
        st.rerun()
    state["speed"] = controls[3].selectbox("Speed", SPEEDS, index=2, format_func=lambda v: f"{v}×",
                                           label_visibility="collapsed")
    limit = start + int(state["cursor"])*1000
    frames, events = visible(timeline, limit)
    if controls[4].button("Recompute", disabled=running or not frames, width="stretch",
                          help="Pause first. Re-run a short prefix, including prior context."):
        before = time.monotonic()
        with st.spinner("Recomputing from flow summaries in a fresh database…", show_time=True):
            st.session_state.warm.result()
            same, rows, n = recompute(source, name, timeline, limit)
        (st.success if same else st.warning)(
            f"{'Matched' if same else 'Different'} · {rows:,} rows processed · {n} minutes compared · "
            f"{time.monotonic()-before:.1f} s")
    st.progress(state["cursor"]/duration, text=f"{int(state['cursor'])//60:,} / {duration//60:,} min · "
                f"{len(frames):,} observed · {'Playing' if running else 'Paused'}")
    if not frames:
        st.info("Start playback to reveal completed minutes. Choose 5,040× for seven days in two minutes.")
        return
    last = frames[-1]
    ready = [e for e in events if "score" in e]
    cols = st.columns(4)
    cols[0].metric("Flows observed", f"{sum(f['counts'][0] for f in frames):,}")
    cols[1].metric("Rule findings", len(events))
    cols[2].metric("Latest final risk", f"{ready[-1]['score']:g}/100" if ready else "Pending" if events else "—")
    cols[3].metric("Warnings issued", sum(f["issued"] for f in frames))
    _plot(frames)
    st.subheader("Scan forecast · next 10 minutes")
    status = {None: "Abstained", True: "Confirmed", False: "Unconfirmed"}[last["call"]]
    if limit >= last["t"] + 2*MINUTE:
        st.write("Unavailable · missing minute in the recording")
    else:
        st.write(f"{status} · forest vote {last['vote']:.1%}")
    st.caption("Research model fitted only on synthetic sessions. Votes are uncalibrated. "
               "Alert risk is separate and finalizes after the update window closes.")
    for e in reversed(events[-4:]):
        stage = f" · {e['stages']} stages · incident score {e['incident']}" if "incident" in e else ""
        st.write(f"Minute {(e['at']-start)//MINUTE+1} · {e['kind'].replace('_',' ').title()}{stage}")
    _detail(state, frames, events, start)
    if not running:
        st.download_button("Export visible decisions", export(timeline["label"], frames, events),
                           "decisions.csv", "text/csv")


def main() -> None:
    """Offline mode requires an explicit launch and cannot switch into Live."""
    st.set_page_config(page_title="NetSentry · Offline", layout="wide")
    st.html(STYLE)
    with st.sidebar:
        st.html('<div class="demo-brand"><b>NS</b> NetSentry</div>')
        mode = st.radio("Offline mode", ["Simulation", "Replay"])
        source = "synthetic" if mode == "Simulation" else st.selectbox(
            "Source", ["lab", "cicids2017"], format_func=SOURCES.get)
        name = st.selectbox("Scenario" if mode == "Simulation" else "Recording",
                            demo.choices(source), format_func=lambda s: s.replace("_", " ").title())
        st.divider()
        st.caption("Live monitoring requires the separate authenticated dashboard.")
        st.caption("Synthetic results demonstrate the mechanism only." if source == "synthetic"
                   else "Historical replay. Missing minutes are gaps, never assumed normal.")
    label = f"{SOURCES[source]} · {name}"
    st.html(f'<div class="demo-label">{label}</div>')
    st.title(name.replace("_", " ").title())
    st.caption("Pre-computed by the real NetSentry pipeline in time order. "
               "The cursor reveals decisions. No scripted results.")
    if st.session_state.get("play", {}).get("label") != label:
        st.session_state.play = reset(label)
        st.session_state.pop("timeline", None)
    try:
        if "timeline" not in st.session_state:
            with st.spinner("Preparing local evidence…", show_time=True):
                st.session_state.timeline = demo.playback(source, name)
            if "warm" not in st.session_state:
                st.session_state.warm = ThreadPoolExecutor(max_workers=1).submit(demo.fit)
    except Exception:
        st.error(f"{label} · Unavailable. Check the staged metadata or choose another source.")
        return

    @st.fragment(run_every=.5 if st.session_state.play["tick"] is not None else None)
    def show():
        try:
            _panel(source, name, st.session_state.timeline)
        except Exception:
            st.session_state.play["tick"] = None
            st.error(f"{label} · Calculation unavailable. Playback paused.")
    show()
