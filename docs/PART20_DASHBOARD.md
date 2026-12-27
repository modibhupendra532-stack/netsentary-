# Part 20 | Monitoring console

Run this command from the project root on the monitored computer.

```powershell
.\.venv\Scripts\python.exe -m streamlit run src\netsentry\dashboard.py --server.address 127.0.0.1
```

Open [the local dashboard](http://127.0.0.1:8501). Keep it on loopback. It displays local network and process metadata.

## Start with the source

Home, Live Events, Flows, Historical Activity, Alerts and Processes identify the database being viewed. Learning is the initial choice when a Learning Mode adapter has an OK heartbeat within 120 seconds. Primary contains the main pipeline's alerts and forecasts. Choosing a source or adapter only changes that page. An existing view stays on the selected source during live refreshes. Reload to discover newly connected adapters after the one-minute adapter cache expires.

- **Home** shows the most recent completed UTC minute and distinct directional flows in the last 60 seconds. Alert and incident counts include all adapters in that database. Stored Learning alerts include older observations. Check the latest detection timestamp. A missing heartbeat means worker status is unknown.
- **All adapters** measures changes in the database's committed directional packet counters during the current browser session. A counter reset or a gap over a minute restarts sampling. Select one adapter for the last hour by minute. Buckets use the last observation timestamp. A partial minute can still grow.
- **Historical Activity** ends at the newest stored flow on the selected adapter. Choose one hour, one day, seven days or 30 days. The chart groups stored flow buckets into aligned UTC intervals. Empty intervals can include capture gaps. The JSON download contains counts, byte totals, times, source type and whether an adapter filter was used. It omits addresses, adapter names and process details.
- **System Health** shows per-worker cumulative waits and drops. A blank counter is unavailable. Queue depth is a periodic snapshot from the updated collector and can miss short spikes. Already running collectors publish their existing counters until they restart. The PID summary covers the latest 200 retained buckets per source. Use Processes for eligible flow coverage. Database change tracks the main file from the browser session's first health reading. WAL and reusable space are separate. The optional primary inventory refreshes at most once per minute.

## Investigate a finding

1. Search **Alerts** using a detection name or alert ID. Select the same database under **Live Events** and use the exact flow ID for supporting evidence. Port matches either endpoint. Older archives may lack reply counts or identity confidence.
2. Inspect **Processes** and **Endpoint** for ownership and channel coverage. Check **Memory**, **Statistics**, **ML Anomalies** and **Slow Activity** for supporting observations.
3. Open **Incidents** for ordered stages, event relationships, escalation probabilities and possible next steps. Observed order alone cannot establish causality. The risk chart recomputes review scores using retained evidence available at each timestamp, current weights and neutral asset sensitivity. It excludes forecast contributions and samples at most 120 event timestamps. Recorded case severity remains available separately. **Forecasts** shows Primary horizon and next-event predictions.
4. For a reviewed alert choose **False positive**, **Confirmed** or **Unsure**, then select **Save review**. This appends an ID, evidence fingerprint, fixed verdict and timestamp to a separate `<database>.reviews.db` beside the selected database. New evidence requires fresh feedback. This does not mark a minute normal, retrain a model or change a policy. The [Learning review procedure](./PART7_LEARNING.md) still governs training eligibility.
5. **Actions** exposes pending target, request ID, reason and expiry. [Operator approval](./PART18_ADAPTIVE_PREVENTION.md) stays in the local CLI. The dashboard cannot approve or install firewall rules. For development comparisons and downloadable evaluation results use **Datasets** and the [ML Training Center](./PART19_TRAINING_CENTER.md).

## Verification

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_console.py tests/test_api.py tests/test_capture.py tests/test_incidents.py tests/test_prevention_review.py
```

These checks exercise Streamlit against temporary SQLite files. They include changing sources, legacy records, source-specific feedback, expired heartbeats, aggregate downloads and a pending request without native enforcement.
