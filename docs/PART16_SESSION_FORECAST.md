# Part 16 | Advanced forecasting

## Current result

The 300-second historical port-scan replay, the ten-minute dataset curve and the live ten-minute session model answer different questions. Keep their denominators separate. No session escalation model has been trained from the 26 historical port-scan runs. They have no independent escalation and non-escalation outcomes or issue-time session snapshots.

### Historical 300-second port-scan replay

A fresh run used a separate copy of the prior telemetry snapshot and its four annotated recordings. The training split had 195 positive and 569 negative windows. The later split had 106 positive and 380 negative windows across ten events. The new rule-state features include the age of the latest detector alert strictly before the prediction time, capped at five horizons, and a missing-history indicator. Their input comes from detector timestamps. The stronger elapsed-time comparator uses earlier annotated events.

| Historical measure | Counts and sequence without rule state | With rule counts and alert age |
| --- | ---: | ---: |
| F1 | 0.6254 | 0.6495 |
| Precision | 0.4654 | 0.4927 |
| Recall | 0.9528 | 0.9528 |
| Brier score | 0.1635 | 0.1590 |
| Events with an early warning at the training-selected threshold | 3 / 10 | 8 / 10 |
| Median lead among those early warnings | 230.7 s | 134.8 s |
| False warnings per hour | 7.18 | 6.70 |
| Events under a continuous warning | 7 / 10 | 6 / 10 |
| False warning minutes per hour | 28.39 | 22.52 |

The elapsed-time baseline scored 0.6322 F1. The prior rule-count variant scored 0.6149. The revised forest exceeded this timing baseline on a reused, highly scheduled lab replay. The improvement is small, precision is below 50% and continuous-warning coverage fell. Event lead time uses a 120-second cooldown and a threshold chosen on training predictions. The F1 comparison uses the classifier decision. Historical results do not demonstrate generalization or qualify any model for live activation.

Reproduce with a disposable telemetry copy, the matching annotations and a new output directory. The command creates offline evaluation models.

```powershell
python -m training.run_evaluation --db $Snapshot --labels $Recordings --out $Output --horizons 300 --with-rule-state --cooldown-s 120
```

### Historical ten-minute curve

The [false-positive review](PART15_GROUND_TRUTH.md#replay-after-the-false-positive-review) reduced false positives from 29 to 22 of 34 negative windows while finding 46 instead of 48 of 50 positive windows. The classifier was rejected. The original counts, the candidate and a burst-timing comparator remain available together in the report.

The same validation set has five distinct combinations of flow, packet and byte counts that each occur with both labels. Together they cover 45 positive and 25 negative windows. Any deterministic function of those three counts alone must make at least 25 errors here, by summing the smaller class count for each identical input. Enumerating the possible positive decisions for each group also shows that reaching at least 46 true positives requires at least 24 false positives with those inputs alone. This diagnostic uses already reviewed validation labels. The candidate uses additional prior-minute context, so that bound does not constrain it.

## Event-triggered V2

Learning Mode records one forecast opportunity for the latest newly observed event in each open case after incident correlation. It requires a recent event within three minutes. It freezes the most recent 64 observations from the preceding 30 minutes, including event gaps, span, stage transitions, stage counts and severity weights. The recorded issue time reflects when the worker actually produced the result. The input contains no packet bodies, endpoint identifiers or ground-truth annotations. The **Incidents** dashboard shows the decision, expiration, confidence, model context and up to three ranked next steps. Only the monitoring ledger supplies training snapshots. Primary analyzer sessions can also use the prediction interface.

Each independent outcome file defines a reviewed observation scope. The escalation target is a confirmed escalation strictly after the issue time and within ten minutes. Each next-step head predicts whether its risk is the first recorded future event in that interval. Ambiguous boundaries are omitted. A later event of a different type cannot be credited as the first. Keep risk coverage consistent across recordings when comparing ranks. Independent head probabilities do not sum to one.

Credential stuffing and privilege escalation stay outside the V2 training list. Packet counts cannot establish reuse of credentials or a privilege change. Existing legacy policy identifiers remain available for compatibility. The legacy brute-force evidence check requires distinct observed TCP openings to a configured login service, excludes SYN-ACKs and checks size, timing and concentration. These are connection patterns and do not prove login failure. Each supported V2 risk still needs its own labels.

### Fit, evaluate and activate

Use the [Part 15 recording format](PART15_GROUND_TRUTH.md#new-recordings) with the live observer running throughout collection. Keep the exact independent files and register a single chronological version with train, validation and reserved test campaigns. Import before raw metadata expires. Use the same local settings for registration and model operation.

```powershell
python -m training.session_forecast status
$registered = python scripts/datasets.py sessions $Manifest $Outcomes --name reviewed-sessions | ConvertFrom-Json
$fit = python -m training.session_forecast train $registered.version $Manifest $Outcomes | ConvertFrom-Json
```

Inspect supported and missing heads before consuming the reserved evaluation. Only a staged candidate has a version. The evaluation binds that holdout to the candidate in this local registry.

```powershell
$check = python -m training.session_forecast evaluate $registered.version $Manifest $Outcomes $fit.version | ConvertFrom-Json
$check.evaluation
```

Activation is a separate explicit operation. Use only a reviewed evaluation version with approved heads. Disable switches session inference off without deleting history.

```powershell
python -m training.session_forecast activate $check.version
python -m training.session_forecast disable
```

The model registry stores content-addressed JSON trees. The live reader checks artifact integrity and the active version. It never deserializes a joblib model for session decisions. Keep the local registry and its holdout receipts under owner control. The registry cannot verify external reuse of a recording.

### Provisional evaluation rules

- For each class require at least 16 training examples across two campaigns, eight calibration examples across two later campaigns, and 16 held-out examples across three reserved campaigns. Multiple alerts in one recording can be correlated. These minimums are operational screening choices.
- Compare a 64-tree forest against a forest using only gap and span. Fit sigmoid probability calibration on later validation campaigns. The test partition supplies performance estimates and the release gate. Both forests use the same prediction opportunities.
- Require a positive calibration slope, false-positive rate at most 20%, recall at least 50%, higher F1 and a lower Brier score than the timing comparator. Poorly supported or weak heads stay inactive. A test used for selection cannot provide a second independent estimate.
- The held-out report includes confidence bins, positive opportunities and conservative median lead times. Multiple warnings for a single future event count once in lead time. Events that never triggered a forecast have no opportunity in this metric. Report those limits with any score.
- Escalation probabilities between 0.25 and 0.75 are withheld. Next steps need at least 0.5. Confidence combines decision certainty with held-out balanced accuracy. It is a review heuristic. Model context names globally important inputs and observed stages. It does not establish cause.
- An unavailable or unsupported model yields no prediction. No automatic blocking, retraining or change to Windows policy is performed.

Run `python -m pytest -q tests/test_session_forecast.py tests/test_forecast_horizon_sweep.py tests/test_skeleton_batch1.py` for isolated tests of both successful and rejected candidates. Synthetic fixture scores validate the software path only. Real V2 training, independent evaluation and activation require new recorded outcomes.
