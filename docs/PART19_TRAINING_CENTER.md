# Part 19 | ML Training Center

Open **ML Training Center** in the local Streamlit dashboard. Start with **New run**, choose a dataset and target, and inspect the training and validation counts. The classifier, number of trees and minimum leaf size are selectable. **Train and validate** runs the comparison in the current dashboard session. It shows progress during feature preparation, fitting, validation and baseline scoring. Refreshing the page does not launch another job.

**Reports** shows the confusion matrix with actual outcomes in rows and predictions in columns. A model making no positive predictions has undefined precision. Check the missed positives and the baseline before interpreting the false positive count. The comparison table groups the same dataset version, target and confirmation method. Download the selected JSON report for its recipe and counts.

**Model versions** shows active selections, reviewed anomaly references, recent session artifacts and local operator decisions. Health includes anomaly checkpoint freshness, drift flags and session registry status. Reload the page to refresh these readings. Live changes require separate local commands. No dashboard button grants approval or applies firewall rules.

## Run from the project root

Use the project virtual environment. The commands below use PowerShell. Progress goes to standard error and the report goes to standard output.

```powershell
python -m training.center datasets
python -m training.center status
python -m training.center history
python -m training.center report $RunId
```

Local aggregate reports are retained in `datasets/training.db` under the configured database directory. The history view returns the latest 100 runs. Any earlier run remains available by numeric ID. A version digest binds the report to its data. Repeating the same development recipe can produce the same version with a new run number. A failed training job records a failure category and a recovery hint when the report store is available. No source paths, raw observations or individual feature vectors are copied into these reports.

### Development comparisons

```powershell
$sets = python -m training.center datasets | ConvertFrom-Json
$lab = ($sets | Where-Object { $_.source -eq 'lab' -and $_.ready } | Select-Object -First 1).dataset
python -m training.center compare $lab port_scan --model random_forest --trees 128 --leaf 4
python -m training.center compare $lab port_scan --model extra_trees --trees 128 --leaf 4
```

- The registered version is verified before fitting. A target needs both classes in each development partition. The test partition stays outside feature fitting and scoring. Model choices use single-worker forests and fixed seeds. Tree choices are 32, 64 and 128. Leaf choices are 2, 4 and 8.
- Lab scan comparisons use flow, packet and byte counts together with causal burst history. The report separates raw forest probabilities and their Brier score from the confirmed decisions. Its baseline is a forest using only burst timing. For notification lead times, use the original [annotated replay](PART15_GROUND_TRUTH.md#current-adaptive-confirmation).
- Other supported aggregate comparisons use three counts and a training-majority baseline. CICIDS targets describe activity in the current minute. Unlabelled historical records cannot supply attack outcomes.
- Development versions identify reproducible comparison reports. They are never eligible for deployment. Deployable artifacts use the existing anomaly and session registries.

### Isolation Forest

For a new baseline choose an interval authorized for training, excluding any evaluation-only period. Times must be aligned to UTC minute boundaries in epoch milliseconds. The start is inclusive and the end exclusive. Only trusted, complete reviewed minutes with valid activity summaries qualify. A window must contain 80–1440 eligible minutes and varied network activity. You can also repeat the exact reference of a previously trained model.

```powershell
python -m training.center anomaly-window $StartMs $EndMs
python -m training.center anomaly $ReferenceVersion
```

The report gives chronological training, calibration and normal holdout counts by scope. Normal activity alone cannot measure attack recall. A diagnostic network model cannot receive center approval. The registry rechecks retained metadata and reviews before activation.

### V2 session forecasts

Use a registered session dataset, its original local manifest and verified outcomes. See the [session forecasting requirements](PART16_SESSION_FORECAST.md). Keep these files under operator control.

```powershell
python -m training.center train-session $Dataset $Manifest $Outcomes
python -m training.center evaluate-session $Dataset $Manifest $Outcomes $Candidate
```

The first command reconstructs training and validation examples from issue-time snapshots and stages supported heads. Review the candidate before invoking the second command. The second command checks the frozen development hash and campaign separation, then pins the reserved evaluation to that candidate. Reusing the same reserved split to choose different candidates is blocked. The evaluated artifact gets its own version. Only independently qualified heads can receive operator approval.

### Approve, deploy or restore

Use `anomaly` or `session` as the family. Select the full version from the completed report. Check the intended family and metrics before running each command.

```powershell
python -m training.center approve $Family $Version
python -m training.center deploy $Family $Version
python -m training.center status
python -m training.center rollback $Family
```

Approval alone keeps the current selection. Deployment requires a matching center approval and a fresh evidence check. Rollback targets the preceding selection recorded by this center. If there was no active model it restores the inactive state. A mismatched external selection or invalid previous artifact blocks rollback. Avoid simultaneous changes through the legacy tools. The registry and operator log use separate stores, so inspect both after an interrupted deployment. Access to the existing local CLI, databases and registry remains a trusted operator capability.

## Local verification

The isolated full suite passed 478 tests. Two operator-deferred native Windows Firewall tests were skipped. The active anomaly model and firewall selection were unchanged.

The same registered lab development split contained 135 training minutes and 84 validation minutes. With 128 trees and a minimum leaf size of four, the scan comparison produced the following results.

| Decision | TP | FP | FN | TN | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Random Forest with confirmation | 42 | 0 | 8 | 34 | 0.913 |
| Extra Trees with confirmation | 0 | 0 | 50 | 34 | 0.000 |
| Burst timing baseline | 49 | 25 | 1 | 9 | 0.790 |

The original development recording informed the confirmation rule. A one-minute later shift of event labels reduced advance coverage from five events to three. Deployment accuracy remains unknown. On the available CICIDS split only the benign target had both outcomes in each development partition. Random Forest and Extra Trees scored 0.398 and 0.367 F1 respectively, below the majority baseline of 0.491.

Repeating the existing 118-minute anomaly reference reproduced its version without changing live selection. Its split was 70/24/24. A Streamlit run reproduced the same lab experiment version as the programmatic run. Refresh added no duplicate job. No qualified live V2 dataset was available here. Session training, evaluation, approval, activation, rollback and rejection of invalid evidence were exercised in isolated test registries.

Run `python -m pytest -q tests/test_training_center.py tests/test_session_forecast.py tests/test_anomaly.py tests/test_api.py` for focused checks.
