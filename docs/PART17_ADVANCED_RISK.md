# Part 17 | Advanced risk review

Open **Incidents → Open → Current risk** in Streamlit. Choose an incident, process, application, user or network entry. The selector uses ledger-local aliases for entities and the existing case number for an incident. The recorded case severity remains in the table for comparison. To inspect the same report in PowerShell, run

```powershell
$review = python scripts/learn.py risk | ConvertFrom-Json
$review.rows | Format-Table scope, subject, score, severity, minutes
python scripts/learn.py risk --incident-id 1
```

The view recomputes priorities on demand. It does not modify the collector, case history, original alert scores, ML registry, review decisions or firewall. Scores describe review priority on a 0–100 scale. They have no interpretation as attack probabilities.

## How to read a score

- The incident ledger supplies open case evidence. Closed cases leave the active view. Independent statistical observations can remain. A process requires PID plus birth time. An application requires an unambiguous observed name for that process lifetime, or its own statistical signal. A user comes from the event account or a recorded process owner. Different alias domains cannot establish the same identity by themselves.
- Reliability multiplies the original points. Rules and endpoint facts use 1.0, session and slow findings 0.85 and ML flags 0.75. Endpoint evidence gets a 0.8 multiplier when endpoint coverage is incomplete. Upward statistical changes start at 35 points with high, moderate or low confidence multipliers of 1, 0.75 or 0.5. Partial statistical coverage adds a 0.8 multiplier. Statistical evidence covers the most recent analyzed hour. Process flags join an incident only on the same lifetime and minute.
- Evidence halves every six hours. The strongest observation per minute and stage survives. Statistical and ML changes share one anomaly bucket per minute. A signal already present in several scopes does not sum across the scopes. Each scope is scored separately.
- The strongest available channel sets the base. A second channel contributes half its configured share times its strongest points. The next three strongest distinct minutes each contribute 7% of their points. Linked changes of stage count once per ordered stage pair, up to 16 points total. A process or parent link carries more weight than a peer link. No transition can cross cases.
- The asset adjustment compares each retained observation with its sensitivity-adjusted value, using the maximum adjusted value minus the original peak. The multiplier is `1 + (sensitivity - 40) / 300`. Only a single identified host can use `forecasting.asset_sensitivity`. Missing entries default to 40.
- A current V2 escalation forecast adds up to 50 times the normalized forecast weight times probability times confidence. This applies to incidents with observed evidence. Only the latest issuance within ten minutes can qualify, with the active version, status `ok` and escalation probability at least 0.75. Expired, abstained, missing and malformed forecasts contribute zero. Next-step probabilities do not stack.
- Review bands start at 40, 70 and 90. The total is capped at 100. Inspect the component breakdown, retained observation fractions and sensor status before acting. A stale view cannot establish current safety. The decay, reliability and contribution constants are provisional engineering choices.

## Historical verification

Run the following against a stable local copy and its matching registered version. Use the version from `python scripts/datasets.py list`.

```powershell
python scripts/datasets.py risk-review $Version $Snapshot $Recordings
python scripts/datasets.py curve $Version port_scan --labels $Recordings
python -m pytest -q tests/test_advanced_risk.py tests/test_incidents.py tests/test_datasets.py tests/test_truth.py
```

The first command checks **existing alert fusion weights**. It verifies registered telemetry and annotation hashes. Detector results come from the supplied snapshot. Preserve that snapshot for reproducibility. Each annotated scan has a 60-second response interval starting at the recorded time. Each other complete minute with recorded traffic and no overlap with these intervals is a scan-negative opportunity. Missing scan responses score zero. Simultaneous rule, Isolation Forest and active scan forecast evidence must share a feature anchor. Only scan rule anchors are evaluated. This limits the conclusions to scan detection. The second command evaluates **advance warnings** with different timing and labels.

| Replay group | Scan detections ≥40 | ≥70 | ≥90 | Other covered minutes ≥40 |
| --- | ---: | ---: | ---: | ---: |
| Training recordings | 14/16 | 14/16 | 0/16 | 0/120 |
| Validation recording | 5/5 | 5/5 | 0/5 | 0/84 |

A scan below 90 did not reach critical severity. The two missing responses remain in the denominator. The reserved group was excluded from scoring. The lab has incomplete traffic coverage and reused recordings.

The calibration routine checks for ten complete examples per class in each development split before considering weights in ten-point steps. It fits on training only, then checks validation squared error and requires no increase in misses or false positives at any band. This screening minimum is provisional. Candidate recommendations require review and never edit configuration. The available scan snapshot had **zero** matching anomaly and forecast components. It cannot distinguish different three-way weights. The result was `insufficient_evidence`, so the existing 40/30/30 weights remain. This review cannot validate the new incident-level coefficients or a live escalation model.

An additional read-only check replayed retained endpoint facts and upward statistics from 125 previously reviewed normal minutes. It used full source reliability, neutral asset sensitivity, no forecasts and separate scopes. Four endpoint observations in three distinct minutes reached exactly 40 at the event time. All fell below 40 by minute end under continuous decay. No reviewed observation reached 70. Near-boundary scores depend on sampling time. This retrospective check omits unavailable historical context and cannot estimate a deployment false-positive rate.

The real session registry had no qualified V2 model. Forecast contribution, abstention, model version and expiry were verified with controlled test inputs. Independent labelled incidents, simultaneous model evidence and a fresh evaluation set are still needed for empirical validation.
