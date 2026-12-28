"""Render a standalone, printable report with accessible inline charts and exact counts."""

from html import escape

STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f3f5f7;color:#142c3b;font:15px/1.55 system-ui,sans-serif}
main{max-width:1080px;margin:auto;padding:4vw 3vw}header{background:#123245;color:white;padding:32px;border-radius:18px}
h1{font-size:clamp(30px,5vw,50px);line-height:1.1;letter-spacing:-.04em;margin:12px 0 20px}
h2{font-size:24px;letter-spacing:-.03em;margin:0 0 10px}h3{font-size:17px;margin:24px 0 8px}
small{letter-spacing:.13em;font-weight:700;color:#75e0c2}p{margin:10px 0}
section{background:white;padding:26px;margin-top:16px;border:1px solid #dce5eb;border-radius:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:12px;margin:18px 0}
.stat{padding:16px;background:#edf6f4;border-radius:10px;color:#255353}.stat b{display:block;font-size:27px}
.scroll{overflow:auto}table{width:100%;border-collapse:collapse;font-size:14px;font-variant-numeric:tabular-nums}
td,th{padding:10px;text-align:right;border-bottom:1px solid #e1e9ed;white-space:nowrap}
td:first-child,th:first-child{text-align:left;font-weight:600}th{color:#445c6b;background:#f4f7f9}
.track{display:inline-block;background:#e5eaed;width:84px;border-radius:4px;margin-right:8px;overflow:hidden}
i{height:9px;display:block;background:#007b6a}.warm{background:#c05c32}footer{overflow-wrap:anywhere;padding:20px;color:#486073}
@media(max-width:600px){header,section{padding:16px}.grid{grid-template-columns:1fr 1fr}.stat{padding:10px}}
@media print{section,tr,.grid{break-inside:avoid}main{padding:0}.track{display:none}header{color:#142c3b;background:white}
td,th{padding:5px;font-size:12px}.scroll{overflow:visible}}
"""


def fmt(x, suffix: str = "") -> str:
    """Keep unavailable measurements distinct from zero."""
    if x is None:
        return "—"
    return (f"{x:,}" if isinstance(x, int) else f"{x:,.3f}".rstrip("0").rstrip("."))+suffix


def bar(value: float | None, warm: bool = False) -> str:
    """Pair each magnitude with a numeric label."""
    if value is None:
        return "—"
    color = "warm" if warm else "cool"
    return (f'<span aria-hidden="true" class="track"><i class="{color}" '
            f'style="width:{100*value:.4f}%"></i></span>{100*value:.1f}%')


def table(headings: str, rows: list) -> str:
    """Build a horizontally scrollable table using prepared, escaped cells."""
    head = "".join(f"<th>{h}</th>" for h in headings.split("|"))
    body = "".join("<tr>"+"".join(f"<td>{c}</td>" for c in row)+"</tr>" for row in rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def models(data: dict) -> str:
    """Show support and both competing error rates together."""
    return table("Method|TP|FP|TN|FN|Precision|Recall|FPR|F1|FNR", [
        (escape(name), m["tp"], m["fp"], m["tn"], m["fn"], fmt(m["precision"]), bar(m["recall"]),
         bar(m["fpr"], True), fmt(m["f1"]), fmt(m["fnr"])) for name, m in data.items()])


def stats(*pairs) -> str:
    """Compact key measurements."""
    return '<div class="grid">'+"".join(f'<div class="stat">{k}<b>{v}</b></div>' for k, v in pairs)+"</div>"


def render(report: dict) -> str:
    """Show each evidence source, eligibility limit and denominator in its own section."""
    d, f, e = (report[k] for k in ("detection", "forecast", "endpoint"))
    t, w, raw = f["timing"], f["models"]["Confirmed"], f["models"]["Raw forest"]
    normal = f["reviewed_normal"]
    p, q, b, a = (report[k] for k in ("performance", "queue", "fixture", "prevention"))
    c, r = p["capture"], p["collector"]
    html = [f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>NetSentry | Research evaluation</title>
<style>{STYLE}</style><main><header><small>NETSENTRY &nbsp; / &nbsp; RESEARCH &nbsp; 22</small>
<h1>Detection and warning quality</h1>Historical replay · local measurements · {escape(report['created'][:19])} UTC
<p>Independent field accuracy remains unmeasured. An em dash marks unavailable evidence.</p></header>
<section><h2>01 &nbsp; Detection by minute</h2>
<p>CIC-IDS2017 · previously inspected test split. Each minute counts once, even when several flows trigger.
The rule comparison uses a subset of TCP and UDP rules. ACK and reply evidence are incomplete.</p>""",
        models(d["models"]),
        (f"<p>Directional review adds {d['review_only']['tp']} positive and {d['review_only']['fp']} benign "
         "minutes for inspection only. A stalled first contact cannot establish a scan. "
         "The reviewed examples informed this CSV-specific change.</p>" if "review_only" in d else ""),
        "<p>Minute labels · "+ " · ".join(f"{escape(k)} {v}" for k,v in d["by_label"].items())+"</p>",
        "<p>Labelled pair matches · "+" · ".join(f"{escape(k)} {v}" for k,v in d["labelled_pair_minutes"].items())+
        ". Prior links require later evidence and receive no real-time credit.</p></section>",
        f"""<section><h2>02 &nbsp; Port-scan forecast</h2>
<p>Historical validation · {w['n']} eligible anchors in {f['groups']} recording groups · {f['horizon_seconds']} s horizon.
Lab test split reserved. Warm-up silence counts toward missed positives.</p>""",
        stats(("Events warned", f"{t['warned_events']} / {t['events']}"),
              ("Median lead", fmt(t["median_lead_seconds"], " s")),
              ("False calls per hour", fmt(f["false_per_hour"])), ("Coverage", fmt(100*w["coverage"], "%"))),
        models(f["models"]),
        f"""<p>{w['abstained']} abstentions · {f['warnings']} delivered calls · {t['robust_events_120s']} events covered
across the entire ±120 s shift by a single call per event. Lead times depend on historical annotations.</p>""",
        table("Time shift|Warned|Missed|False calls|Minimum lead", [
            (f"{int(k)*60:+d} s", v["warned"], v["missed"], v["false_warnings"], fmt(v["minimum_lead_seconds"], " s"))
            for k,v in t["timing_sensitivity"].items()]),
        "<h3>Probability calibration</h3>",
        table("Score source|Brier score|Mean calibration error", [
            (escape(k),fmt(v["brier"]),fmt(v["ece"])) for k,v in f["models"].items() if "brier" in v]),
        "<p>Raw forest scores before confirmation, grouped in ten equal-width bins. Empty bins are omitted.</p>",
        table("Score bin|Minutes|Mean score|Observed frequency", [
            (f"{10*v['bin']}–{10*v['bin']+10}%",v["n"],bar(v["predicted"]),bar(v["observed"],True))
            for v in raw["calibration"]]),
        f"""<p>Reviewed normal replay · {normal['confirmed']['n']} eligible minutes · {normal['warnings']} calls.
Session model · {escape(report['session']['status'].replace('_',' '))}.</p></section>
<section><h2>03 &nbsp; Endpoint attribution</h2>"""]
    if e["status"] == "ok":
        html.extend([f"""<p>{e['minutes']} reviewed normal minutes after the model cutoff.
{e['matched_flows']:,} of {e['flows']:,} flows linked to processes. Multiple flags in a minute count once.</p>""",
            models(e["models"]), (f"<p>Frozen behavioural baseline · {e['memory_ready']} eligible minutes · "
            f"{e['memory_flags']} changes. Each row adds the named evidence to network scoring. "
            "The process row also includes application evidence.</p>" if "memory_ready" in e else ""),
            "<h3>Identity observations including diagnostics</h3>",
            table("Scope|Observed|Scored|Raw flags|Eligible minutes", [
                (escape(k),v["observed"],v["scored"],v["flags"],v["eligible_minutes"]) for k,v in e["scopes"].items()])])
    else:
        html.append("<p>No active endpoint model.</p>")
    html.append(f"""</section><section><h2>04 &nbsp; Prevention audit</h2>
<p>{escape(report['policy'])} · {escape(a['status'])}. Verified rule installation and removal measure firewall operations.
Actual interruption of malicious traffic and application recovery need separate evidence.</p>""")
    if "application" in a:
        html.extend([table("Outcome|Count|Denominator|Rate", [
            (label,a[k]["count"],a[k]["total"],bar(a[k]["rate"], k=="false_block"))
            for k,label in (("application","Verified installation"),("rollback","Verified rollback"),("false_block","Reviewed false block"))]),
            stats(*[(k,fmt(a[name]["median"], " ms")) for k,name in (("Installation","application_ms"),
                   ("Rollback","rollback_ms"),("Restricted duration","restriction_ms"))])])
    html.extend([f"""</section><section><h2>05 &nbsp; Live monitoring</h2>
<p>Learning · {escape(p['learning'])} &nbsp; Endpoint · {escape(p['endpoint'])}. Capture counters apply to the current session only.</p>""",
        stats(("Driver drops",fmt(c.get("driver_drops"))),("Queue drops",fmt(c.get("queue_drops"))),
              ("Packets received",fmt(c.get("received_packets"))),("Stored",fmt(c.get("stored_packets")))),
        f"""<p>Last 24 h · {fmt(p['complete_minutes'])} complete minutes · {fmt(p['longest_complete_run'])} minutes
in the longest continuous run. Learning database and WAL · {fmt(p['learning_bytes']/1048576)} MiB.</p>"""])
    if r["status"] == "ok":
        html.append(f"<p>Collector medians over three seconds · {fmt(r['cpu_one_core_pct']['median'])}% of one core · "
                    f"{fmt(r['rss_bytes']['median']/1048576)} MiB resident memory.</p>")
    else:
        html.append("<p>Collector process measurements unavailable.</p>")
    html.extend([table("Indexed range|Rows|Median query|P95", [
        (f"{v['minutes']} min",fmt(v["rows"]),fmt(v["query_ms"]["median"]," ms"),fmt(v["query_ms"]["p95"]," ms"))
        for v in p["range_queries"]]),
        f"""</section><section><h2>06 &nbsp; Offline pipeline</h2>
<p>Existing synthetic fixture · {b['events']} events · {fmt(b['first_match_ms'])} ms to first match on the fixture clock ·
{fmt(b['packets_at_match'])} packets including background · {fmt(b['batch_ms'])} ms wall time for the whole analysis.</p>
<p>Callback through SQLite · {q['repeats']} trials per rate · {q['seconds']} seconds per trial ·
all packets required with at most 5% extra time for each run.</p>""",
        table("Offered / s|Stored|Dropped|Median stored / s|Trial result", [
            (fmt(v["offered_pps"]),fmt(v["stored"]),v["dropped"],fmt(v["stored_pps"]["median"]),
             "Pass" if v["passed"] else "Below target") for v in q["trials"]]),
        ])
    if q.get("sustained"):
        trial = q["sustained"]["trials"][0]
        verdict = "Pass" if trial["passed"] else "Below target"
        html.append(f"<p>Extended trial · {q['sustained']['seconds']} s at {trial['offered_pps']:,} packets/s · "
                    f"{trial['stored']:,} stored · {trial['dropped']:,} drops · {verdict}</p>")
    html.append("</section><footer><b>Evidence limits</b><ul>"+"".join(f"<li>{escape(v)}</li>" for v in report["limits"])+
        "</ul>Evaluator SHA-256 · "+escape(report["provenance"]["code_sha256"])+"</footer></main></html>")
    return "".join(html)
