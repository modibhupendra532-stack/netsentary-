# NetSentry demonstration design

## 1 of 3 · What judges will see

**Goal.** Show real monitoring first. Keep a seven-minute walkthrough available offline on one laptop without internet, admin rights or a second machine.

| Mode | Input and existing code |
| --- | --- |
| Live | Existing authenticated dashboard, collectors and storage unchanged. Offline launch bypasses Live imports, permissions and connections. |
| Replay | Separately staged, sanitized recordings. Reuse lab schema and annotation checks and the CIC flow callback in `dataset_sources`. Disable missing sources. |
| Simulation | Locally generated, labelled flow summaries through the same offline pipeline, including seven accelerated days. |

**Live proof · 1–2 minutes.** Show current laptop traffic totals and open one existing real lab scan on the authenticated dashboard. Point out its time window, distinct service count and detector evidence. Distinguish historical evidence from current traffic. Never initiate a scan. If Live or the finding is unavailable, open the recorded Kali example in Replay. If recordings are missing, start Simulation and disclose the gap.

**Offline · 5–6 minutes.** Allow two minutes for the forecast, explanation and Recompute, two for gradual upload, then one or two for approval, rollback and limitations. Both modes show “Pre-computed by the real NetSentry pipeline in time order. The cursor reveals decisions. No scripted results.” Start resumes, Pause freezes, Reset or source change rewinds and clears display state. Speeds 1×, 10×, 60× and 5,040× affect display only.

**Provenance.** Show the applicable label on every offline screen, including errors and empty states, and beside every exported number, including chart values. Use **SIMULATION · Synthetic · scenario name** only for synthetic rows, **REPLAY · Kali lab recordings** or **REPLAY · CIC-IDS2017** for real sources. Preserve the source label throughout both detail views.

**Proposed new files** including this document, with estimated lines

| File | Responsibility | Lines |
| --- | --- | ---: |
| `docs/DEMO_DESIGN.md` | Review plan | 100 |
| `scripts/prepare_demo.py` | Offline preparation and input checks | 95 |
| `src/netsentry/demo_rows.py` | Metadata and separate annotations | 145 |
| `src/netsentry/demo_run.py` | Timeline, recomputation, anomaly evidence and evaluation | 225 |
| `src/netsentry/demo_view.py` | Playback, exports, explanation and approval/rollback views | 180 |
| `tests/test_demo_run.py` | Isolation, recomputation, timing and score checks | 165 |
| `tests/test_demo_view.py` | Controls, provenance, exports and both detail views | 110 |

<div style="break-after: page"></div>

## 2 of 3 · Labelled metadata and real decisions

Use UTC minute buckets with flow start/end, artificial peer aliases, direction, protocol, service, packet and byte counts, and available flag counts. Keep scenario, split, seed, coverage and event intervals in a separate truth manifest. Labels describe intended activity independently of detector outputs. No packet objects, network calls, credentials or contents.

Use 45–90 minute sessions unless specified. Training seeds 100–119 use uniform draws over steady backgrounds. Evaluation seeds 900–909 use clustered arrivals, alternating busy and quiet periods and variable durations. Split by whole session before fitting. Vary onset and include benign lookalikes and events without precursors.

| Scenario | Training family | Unseen evaluation family |
| --- | --- | --- |
| Normal browsing | 3–12 flows/minute | Bursts of 15–40 followed by idle periods |
| Streaming | Steady 2–5 MiB/minute down | Alternating buffering and 6–15 MiB peaks |
| Large download | One 50–200 MiB transfer | 2–5 partial transfers with pauses |
| Cloud backup | Scheduled 10–30 MiB uploads | Interrupted sync with long quiet tails |
| Scan | One peak in distinct service counts | 2–4 uneven peaks amid browsing |
| Repeated authentication attempts | One cluster of short service contacts | 2–5 clusters mixed with benign retries |
| Gradual upload | Seven days, constant hourly volume | Seven days, 6–12 active hours/day, rising volume |
| Periodic beaconing | Evenly spaced small contact summaries | Drifting intervals, 10–30% missing cycles |
| Multi-stage incident | Scan then repeated service contacts | Same stages 2–12 minutes apart amid other activity |
| Return to normal | Immediate baseline for 15 minutes | Decay over 20–40 minutes with residual retries |

**Shared pipeline.** Feed completed minutes through `database`, `correlate`, `features`, `detect.run_detection` and `risk.run_risk_scoring`. Pass findings with time, peer alias and score to `incidents.ingest`. Let its rules decide escalation. Contacts cannot prove login or privilege changes. For the week, refresh `memory` and `slow` hourly in disposable demo tables. Date findings when issued.

**Forecast.** Extract the existing ten-minute scan forest fit and scoring from `training/research_forecast.py` into a pure helper there. Reuse `truth._windows` and `_persistent_votes`. Fit once on synthetic training sessions. Freeze in memory for all sources. Mask evaluation targets before inference. Show research forecasts separately from alert risk. Missing support means unavailable.

**Recompute.** Pause either offline mode. Rerun a short selected scenario from metadata, including its prior context, in a fresh demo database with frozen models. Bypass cached decisions. Show progress, elapsed time, rows processed and comparison with prepared results through the cursor. Show failures or differences openly.

**Why this detection?** Click a network anomaly to see observed counts, training medians, signed feature contributions, baseline, score and threshold from `explain.contributions`. Use the same in-memory Isolation Forest fitted by `anomaly._fit` on normal synthetic training sessions. This breakdown applies only to that anomaly score. Show unavailable for unsupported results.

**SIMULATED prevention.** Open an offline finding, review its evidence, select Approve to preview a block, then Roll back to restore the prior display. Mark the screen and actions **SIMULATED**. Keep state in the view only. Never call prevention or the firewall.

<div style="break-after: page"></div>

## 3 of 3 · Evaluation and safeguards

See [measured minute and event results and the forecast diagnosis](DEMO_FORECAST_DIAGNOSIS.md).
Each source's `evaluation.csv` now separates minute and event rows. Event matching allows
60 seconds after an interval and, for lab timestamps only, two seconds before it.
Run `python scripts/prepare_demo.py --evaluate --source SOURCE` with `synthetic`, `lab`
or `cicids2017` to refresh one local report from its prepared inputs.

**Evaluation protocol.** Fit the forecast on synthetic training sessions only. Freeze it before evaluating on real Kali recordings. Report even weak Kali results as measured, including misses and abstentions, without retuning. Keep sources, tasks and classes separate. Expand detection by supported category. A dash means unmeasured.

### SIMULATION · Synthetic unseen sessions

| Task | TP / FP / TN / FN | Precision | Recall | F1 | False alarms/h | Median lead, warned/total events |
| --- | --- | --- | --- | --- | --- | --- |
| Detection | — | — | — | — | — | N/A |
| Scan forecast | — | — | — | — | — | — |

### REPLAY · Kali lab recordings

| Task | TP / FP / TN / FN | Precision | Recall | F1 | False alarms/h | Median lead, warned/total events |
| --- | --- | --- | --- | --- | --- | --- |
| Detection | — | — | — | — | — | N/A |
| Scan forecast | — | — | — | — | — | — |

### REPLAY · CIC-IDS2017

| Task | TP / FP / TN / FN | Precision | Recall | F1 | False alarms/h | Median lead, warned/total events |
| --- | --- | --- | --- | --- | --- | --- |
| Detection | — | — | — | — | — | N/A |
| Scan forecast | — | — | — | — | — | N/A without verified starts |

**Scoring.** Count each covered category-minute once. Detection uses current labels. Forecast requires full coverage of the next 600 seconds. Join truth after inference. Use `training.research_metrics.binary`, show coverage and abstentions, and count silence on positives as misses. Divide distinct false notifications by labelled negative hours. Match warnings to onsets one-to-one, earliest eligible first. Report median seconds and warned/total events. Missing labels, onset times or denominators yield N/A for affected metrics.

Synthetic results demonstrate mechanism only. Previously examined Kali and CIC samples provide retrospective checks. Preserve the reserved lab test split. Exporter differences, scheduled lab activity and synthetic shortcuts limit generalization. No field-performance claim.

**Isolation.** Confine inputs, databases and exports to separate source and session folders under ignored `.demo/`. Reject traversal, links and Live locations. Use a separate offline process with explicit paths. Deny all access to `data/`, Live databases, Learning ledger, behavioural memory and model registry. Skip shared receipts and the evaluator that reads Live history.

**Acceptance tests.** Deny access to disposable Live stores. Trap network, model publication and firewall calls. Exercise both modes through Recompute, explanation, approval, rollback, reset and export. Verify fresh pipeline calls, score reconciliation, source labels and unchanged Live hashes and inventories including sidecars. Speed, shuffled labels and future rows must never change earlier predictions.

**Existing edits after approval only.** Limit changes to dashboard routing, the shared forecast helper and ignoring `.demo/`. No detector tuning, prevention edits, new engines or risk classes, DPI, traffic generation, packet replay, system registration or automatic updates.
