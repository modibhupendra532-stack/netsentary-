"""Streamlit training center. Live model changes require the local operator console."""

import json

import streamlit as st

from netsentry.settings import Settings
from training import center


def _health(state: dict) -> None:
    active = state["anomaly"]
    forecast = state["session"]
    a,b,c = st.columns(3)
    a.metric("Isolation Forest",active["status"].replace("_"," ").title())
    b.metric("Session forecast",forecast["status"].replace("_"," ").title())
    c.metric("Drift flags",active.get("drift","—"))
    if active.get("stale"):
        st.warning("The learning worker has no recent checkpoint. Check Learning Mode.")
    if active.get("drift"):
        st.warning("Review the flagged identities under ML Anomalies before retraining.")
    if forecast["status"]=="not_trained":
        st.caption("V2 needs labelled session outcomes and independently evaluated heads.")
    if active.get("active") or forecast.get("version"):
        st.caption(f"Active versions · Isolation Forest {(active.get('active') or 'none')[:12]} · "
                   f"V2 {(forecast.get('version') or 'none')[:12]}")


def _prepare(cfg: Settings, options: list[dict]) -> None:
    """Display compatible settings before starting any development job."""
    if not options:
        st.info("Register an annotated dataset under Datasets to start a comparison.")
        return
    choices = {f"{r['name']} · {r['dataset'][:12]}":r for r in
               sorted(options,key=lambda r:(not r["ready"],r["source"]!="lab"))}
    item = choices[st.selectbox("Dataset",list(choices))]
    counts = item["counts"]
    st.caption(f"{item['task']} · {counts['train']:,} training minutes · "
               f"{counts['validation']:,} validation minutes")
    if not item["ready"]:
        st.warning(item["reason"])
        return
    if item["source"]=="sessions":
        st.info(item["reason"])
        st.code(f"python -m training.center train-session {item['dataset']} $Manifest $Outcomes")
        st.caption("Freeze a candidate before using the reserved campaigns. Evaluation binds this holdout to it.")
        st.code(f"python -m training.center evaluate-session {item['dataset']} $Manifest $Outcomes $Candidate")
        return
    st.caption("Development comparison · The reserved split stays outside fitting and scoring.")
    left,right = st.columns(2)
    target = left.selectbox("Target",item["targets"])
    model = right.selectbox("Classifier",item["models"],format_func=lambda s:s.replace("_"," ").title())
    trees = left.selectbox("Trees",[32,64,128],index=2)
    leaf = right.selectbox("Minimum samples per leaf",[2,4,8],index=1)
    if target=="port_scan" and item["source"]=="lab":
        st.caption("Ten-minute scan forecast · Adaptive vote confirmation · Reused lab data")
    elif item["source"]=="cicids2017":
        st.caption("Activity in the same minute. This target has both outcomes in both development splits.")
    if st.button("Train and validate",type="primary"):
        bar = st.progress(0,text="Starting")
        result = center.run(cfg,model,item["dataset"],target=target,trees=trees,leaf=leaf,
                            progress=lambda pct,label:bar.progress(pct,text=label))
        if result["status"]=="failed":
            st.error(result["reason"])
        else:
            st.success(f"Run {result['run']} saved under Reports. Live selection unchanged.")


def _matrix(metrics: dict, baseline: dict, name: str) -> None:
    """Labels and predictions are separate axes, including an explicit no-positive case."""
    if metrics["precision"] is None:
        st.warning("No positive predictions. Precision is undefined.")
    if metrics["f1"] <= baseline["f1"]:
        st.warning("F1 did not exceed the baseline.")
    st.caption("Confusion matrix · Rows are actual outcomes")
    st.table([{"Actual":"Positive","Predicted positive":metrics["tp"],"Predicted negative":metrics["fn"]},
              {"Actual":"Negative","Predicted positive":metrics["fp"],"Predicted negative":metrics["tn"]}])
    fields = ("precision","recall","fpr","f1","balanced_accuracy")
    st.table([{"Method":key,**{field:round(data[field],4) if data[field] is not None else None
                               for field in fields}} for key,data in (("Candidate",metrics),(name,baseline))])


def _reports(rows: list[dict]) -> None:
    if not rows:
        st.info("No training runs yet.")
        return
    options = {f"#{r['run']} · {r['model']} · {r['status']} · {r.get('version','')[:12]}":r for r in rows}
    result = options[st.selectbox("Run",list(options))]
    if result["status"]=="failed":
        st.error(result["reason"])
    if "metrics" in result:
        recipe = result["recipe"]
        st.caption(f"{recipe['target']} · {result['validation']} validation minutes · "
                   f"Raw Brier score {result['raw_brier']:.4f}")
        _matrix(result["metrics"],result["baseline"],result["baseline_name"])
        st.subheader("Same dataset and target")
        related = [r for r in rows if all(r.get("recipe",{}).get(k)==recipe[k]
                   for k in ("dataset","target","confirmation"))]
        st.dataframe([{"Run":r["run"],"Model":r["model"],"Trees":r["recipe"]["trees"],
                       "Leaf":r["recipe"]["leaf"],"F1":r["metrics"]["f1"],"Recall":r["metrics"]["recall"],
                       "False positives":r["metrics"]["fp"],"Misses":r["metrics"]["fn"]}
                      for r in related],hide_index=True)
    if result.get("evaluation"):
        key = st.selectbox("Evaluated head",list(result["evaluation"]))
        head = result["evaluation"][key]
        st.caption(f"Reserved evaluation · {head['status']}")
        if "timing" in head:
            _matrix(head,head["timing"],"Timing")
    if result.get("results"):
        st.caption("Reviewed normal examples only. Attack recall is unavailable.")
        st.table([dict(scope=k,**v) for k,v in result["results"].items()])
    st.download_button("Download JSON report",json.dumps(result,indent=2),
                       f"training-{result['run']}.json","application/json")
    with st.expander("Complete report"):
        st.json(result)


def _versions(state: dict, rows: list[dict]) -> None:
    """Keep activation operations out of the web process."""
    st.caption("Only verified local artifacts can be approved. Deployment is a separate operator step.")
    st.caption("For a new Isolation Forest, choose an explicitly approved training interval excluding evaluation-only data.")
    st.code("python -m training.center anomaly-window $StartMs $EndMs")
    versions = state["anomaly_versions"]
    if versions:
        st.subheader("Isolation Forest references")
        st.dataframe([{"Version":r["version"],"Active":r["version"]==state["anomaly"]["active"],
                       "Reviewed minutes":r.get("reviewed"),"State":r.get("status","saved")} for r in versions],
                     hide_index=True)
        valid = [r["version"] for r in versions if r.get("reviewed")]
        if valid:
            reference = st.selectbox("Repeat a reviewed reference",valid)
            st.code(f"python -m training.center anomaly {reference}")
    sessions = [dict(version=r["version"],status=r["status"],dataset=r["dataset"]) for r in rows
                if r["model"]=="session" and "version" in r]
    if sessions:
        st.subheader("Session models")
        st.dataframe(sessions,hide_index=True)
    releasable = {f"#{r['run']} · {r['model']} · {r['version'][:12]}":r for r in rows
                  if r["status"]=="candidate" or r.get("approved")}
    if releasable:
        row = releasable[st.selectbox("Review a release",list(releasable))]
        if row["version"] in (state["anomaly"].get("active"),state["session"].get("version")):
            st.info("This version is already active.")
        else:
            st.code("\n".join(f"python -m training.center {cmd} {row['model']} {row['version']}"
                              for cmd in ("approve","deploy")))
    if state["controls"]:
        st.subheader("Approval and deployment history")
        st.dataframe(state["controls"],hide_index=True)
        st.caption("To undo a deployment, choose its family in the local console.")
        for family in sorted({r["family"] for r in state["controls"] if r["operation"]!="approve"}):
            st.code(f"python -m training.center rollback {family}")


def render(cfg: Settings) -> None:
    """Training is explicit and never repeated by periodic dashboard refreshes."""
    try:
        state = center.status(cfg)
        _health(state)
        train,reports,versions = st.tabs(["New run","Reports","Model versions"])
        with train:
            _prepare(cfg,center.catalog(cfg))
        rows = center.history(cfg)
        with reports:
            _reports(rows)
        with versions:
            _versions(state,rows)
    except center.ERRORS as exc:
        center.LOG.warning("Training view unavailable (%s)",type(exc).__name__)
        st.error("Could not verify local training data or reports. Check the registry and learning database.")
