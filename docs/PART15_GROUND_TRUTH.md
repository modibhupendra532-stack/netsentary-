# Part 15 | Ground truth and training recordings

The local dataset CLI joins independently reviewed lab outcomes to finalized Learning Mode minutes on the monitored machine. It can also reconcile older paired logs and measure how a small forecasting baseline changes as more recordings enter training. The CLI performs no traffic generation, model activation or enforcement.

## Evidence available in this workspace

The historical audit matched 26 unique completed port-scan runs to four recordings. Ten more files repeated runs already counted. The recorded event times were consistently 2,000 ms after the independent log timestamps. No contemporaneous clock measurements or authorization manifest were present. The first two recordings lacked 44 and 30 eligible minute rows respectively. Missing rows cannot establish whether the endpoint was idle or the collector missed activity.

The registered snapshot has 309 feature minutes. Old data remain useful for regression comparisons. The same recordings were used during development. There is no fresh independent evaluation set of confirmed escalations here. The 125 owner-reviewed normal minutes across three continuous periods of 73, 47 and 5 minutes remain in their original ledger with their existing review decisions. The audit does not reassign these minutes to training.

The diagnostic random forest uses only per-minute flow, packet and byte counts. It predicts an event in the next ten minutes. These results concern **forecast windows**. The [direct detection replay](PART12_LIVE_ANOMALY.md#review-of-the-remaining-six-minutes) measures a separate task.

| Training recordings | Training rows | Validation positives found | False positives among negative windows | Balanced accuracy |
| --- | ---: | ---: | ---: | ---: |
| First | 61 | 27 / 50 | 17 / 34 | 52.0% |
| First two | 135 | 48 / 50 | 29 / 34 | 55.4% |

Both points use the same 84 validation windows. Adjacent horizons overlap, so the windows are correlated. High false positives limit the second fit. Neither fit was deployed. The curve skips the test partition and reports a single-class point when a meaningful comparison is unavailable.

### Replay after the false-positive review

The port-scan curve keeps the original three-count fit in `original`. The new candidate adds the age of a compact traffic burst in the current or immediately preceding minute and a burst indicator. The existing port-scan minimum port count and maximum packets per probe provide coarse count thresholds. Aggregate flows cannot identify distinct ports. The model uses 128 trees, minimum leaf size four and an experimental vote cutoff of 0.75. This is an uncalibrated vote. Repeated inspection of validation results informed the design and cutoff.

On the same two-recording fit, false positives dropped from 29 to 22 of 34 negatives, with 46 of 50 positives found versus 48 previously. Balanced accuracy rose from 55.4% to 63.6%. On the one-recording fit false positives increased from 17 to 22 and positives found increased from 27 to 46. The burst-age-only baseline on two recordings found 49 positives with 25 false positives. Its F1 was 0.790 versus the candidate's 0.780. This differs from the separate 300-second event-based benchmark.

The review gate rejects a candidate above 20% false positives or without a balanced-accuracy improvement over both comparisons. This provisional limit is a project decision. A passing curve would still require independent evaluation. Both fits were rejected, no live model was replaced and the held-out partition remained unscored.

## Why four public replay minutes remain context only

The separate CIC replay marked 20 of 24 attack-labelled minutes directly. Three other minutes had earlier evidence and one acquired context later. Two of 116 benign minutes raised a direct flag. Three more benign minutes were linked only. The comparison below checks how often a simple rule on the remaining flow shapes would encounter benign data.

| Coarse flow shape | Labelled minutes still missed | Benign test minutes containing a similar flow |
| --- | ---: | ---: |
| TCP to port 80, four packets, zero bytes and zero SYN count | 2 | 62 / 116 |
| UDP to port 123, two packets and 96 bytes | 1 | 99 / 116 |
| Protocol field zero, zero bytes and at least 180 packets | 1 | 6 / 116 |

The comparison uses nonnegative-duration rows from the same normalized file, grouped by completion minute in the registered split. It counts each shape at most once per benign minute across all pairs. The rows can overlap. These counts measure how often similar traffic occurs. Protocol zero alone cannot identify the activity. The public replay informed development and cannot establish independent accuracy.

## Repeat the historical audit

Run the commands in the project environment. Each historical folder must have matching `metadata` and `ground_truth` subfolders. The audit checks the pinned annotation digest and per-run identifiers, scenario, mode, completion and timing. Identical repeated runs count once. Conflicting copies stop the audit.

```powershell
$version = 'ab8706c8a46d4a4e0aaa1df2d22eea602c68e1f6ba01cbd0a16c46387572d53b'
python scripts/datasets.py audit-recordings $version C:/lab/reports/forecast-rounds4/recordings.json C:/lab/rounds C:/lab/rounds4/output
python scripts/datasets.py curve $version port_scan
```

## New recordings

Keep the local owner manifest and independent lab outcome files outside source control. Use whole UTC minutes in epoch milliseconds and a half-open recording interval. A session needs at least 12 minutes. Record the split and campaign before looking at results. Authorization and reservation are owner attestations. The importer checks their fields, linkage and consistency. It cannot establish who made the attestations.

The following illustrative manifest shows the exact field names. Replace the placeholders with local identifiers and the SHA-256 digest of the corresponding outcome file. Every session ID and campaign ID is a 32-character lowercase hexadecimal identifier. Each outcome filename is its session ID followed by `.json`.

```json
{
  "schema": 1,
  "authorized": true,
  "environment": "isolated_lab",
  "host_id": "<monitored host identifier>",
  "sessions": [{
    "id": "381993f63a4e49f8aa96d21a869f8685",
    "campaign": "d9698c5cf8634e98a1bd1865e58b6ef7",
    "split": "train",
    "reserved": false,
    "start_ms": 1800000000000,
    "end_ms": 1800001440000,
    "clock": [[1800000000000, 1800000000100], [1800001440000, 1800001440100]],
    "sha256": "<digest of the independent outcome file>"
  }]
}
```

Each clock pair is [endpoint time, lab time]. Provide measurements just before and after the interval, within five minutes of each boundary. The current tolerances allow an absolute offset of 2 seconds and a change of 500 ms. The importer carries the range of measured offsets into label decisions. It omits ambiguous targets at the forecast boundaries.

The matching outcome file describes confirmed events observed independently of NetSentry. Only explicitly covered risks receive targets. A reviewed escalation needs a specific event marked true.

```json
{
  "id": "381993f63a4e49f8aa96d21a869f8685",
  "outcome": "suspicious",
  "observed_risks": ["port_scan"],
  "events": [
    {"risk": "port_scan", "lab_ms": 1800000360100, "escalation": false}
  ]
}
```

| Outcome | Required evidence |
| --- | --- |
| `normal` | Owner-reviewed trusted minutes, explicit observed risks and no events |
| `suspicious` | Independently confirmed activity, no escalation and no conflicting normal review |
| `escalated` | At least one confirmed escalation among the ordered events |
| `unknown` | Empty risk and event lists. Excluded from training and evaluation |

Multiple distinct risks contribute to the multi-stage count. A session of 24 hours or more contributes to the long-session count. At least one usable known outcome is necessary for a dataset. Never use an incident score or the absence of an alert as an outcome.

## Validate, register and export

```powershell
python scripts/datasets.py sessions $Manifest $Outcomes
$report = python scripts/datasets.py sessions $Manifest $Outcomes --name reviewed-lab | ConvertFrom-Json
python scripts/datasets.py curve $report.version escalation
python scripts/datasets.py export $report.version train training.jsonl
```

Preview is read-only. Registration stores pseudonymous session references, review summaries, time boundaries, fingerprints, aggregate features and labels in the local dataset registry. The **Datasets** dashboard displays the assigned partitions and outcomes. Exports refuse to overwrite an existing file.

- Import while the original local flows are retained. The importer checks host and per-minute totals against raw metadata. Gaps, drops, restarts, exclusions and missing minutes invalidate the session, including its forecast horizon.
- Use chronological `train`, `validation` and `test` assignments with a ten-minute gap between partitions. The `reserved` flag must be true only for test sessions. Sessions cannot overlap. A campaign cannot cross partitions. Previously registered UTC ranges, reused campaigns and prior anomaly-model minutes can disqualify a holdout.
- Every usable feature minute predicts events strictly after its end and up to ten minutes later. The complete horizon must finish before the exclusive recording end. Only aggregate counts enter the model. Review metadata, event times and identifiers stay out of its inputs.
- Export and learning-curve operations recheck the finalized ledger and reviews. A changed recording or withdrawn review blocks use. Test data remain outside learning-curve scoring. Freeze all model choices before using a separately reserved test set.
- The program can check recorded provenance and local reuse. External use of the same data elsewhere requires independent review.

Run `python -m pytest -q tests/test_truth.py tests/test_datasets.py` for the isolated checks, including a generated 24-hour metadata fixture. A fixture verifies handling of duration and gaps. It supplies no real-world attack labels.

### Historical scan warning review

#### Two-minute timing review

The offline scan candidate now requires three consecutive positive, qualified observations before issuing a ten-minute notification. A low vote, burst, recording change or sampling gap breaks agreement. A short signal may end before delivery. The classifier and its per-minute decisions stay unchanged. The Training Center records this recipe as `adaptive-v3`. The curve keeps the two-vote comparison under `previous_policy`, immediate delivery under `immediate_policy` and fixed confirmation under `fixed_policy`.

On the reused development recording, moving annotations 120 seconds later increased event coverage from 3/5 to 5/5 with zero unmatched notifications. The same warning for each event covers every offset in the continuous range from −120 to +120 seconds. The `robust_events_120s` check requires the earliest possible event to follow the warning strictly and the latest to fall at or before expiry. Original median lead fell from 362 to 302 seconds. The shortest original lead was 254 seconds. Window recall remained 42/50 with 0/34 false positives. The separate 100 eligible reviewed-normal anchors produced no notifications.

These recordings informed the change. Timing checks keep traffic fixed and shift annotations only. No holdout was scored, no live model changed and the policy stays offline pending independent evidence.

#### Earlier two-vote delivery confirmation

The earlier policy required a second consecutive positive vote after the window first qualified. A dip, gap or new recording broke agreement. The notification covered exactly ten minutes from the new observation.

On the same development recording a one-minute later shift of all event labels now gives 5/5 events warned and zero unmatched calls, previously 3/5 with two unmatched calls. Original median lead drops from 422 to 362 seconds. All five events remain covered at the original times and one minute earlier. Two minutes later still gives only 3/5. Timing sensitivity moves annotations while holding inputs fixed. It is not a new traffic replay or an independent estimate. No warning fired on 100 eligible reviewed-normal anchors. The policy remains offline.

#### Earlier adaptive confirmation

The curve keeps the fixed five-vote result under `previous_policy` and the original guard under `initial_guard`. After five consecutive observed minutes, confirmation normally needs half a horizon of votes. Following an isolated burst it needs a quarter of a horizon. Repeated bursts within two horizons raise the requirement to three quarters. Minute boundaries round these up to five, three and eight votes respectively. A gap or new recording resets the context. Input bursts are metadata heuristics. They do not establish an attack.

The 84 development minutes guided these choices. False minutes fell from 4/34 to 0/34, hits rose from 40/50 to 42/50 and unmatched notifications fell from two to zero. The five matched lead times were 374–562 seconds, with median 422 seconds versus 103 previously. The 100 eligible reviewed normal anchors produced no warnings. This is a reused lab comparison. A sensitivity check holding predictions fixed and shifting event labels one minute later covered only three of five events (previously four). The change remains offline and has no authority to trigger prevention. No reserved partition entered the comparison.

#### Fixed confirmation comparison

The curve now reports the previous ten-minute warm-up under `previous_policy`. The current policy opens after five consecutive high votes (half the forecast horizon) and holds through one isolated low vote. A second low vote, a burst, a recording change or a gap clears confirmation. A held low vote cannot issue a notification. The ten-minute notification interval stays fixed.

The same 84 development minutes informed the policy, including checks of persistence lengths from four to six. False positives fell from 10/34 to 4/34 and recall rose from 35/50 to 40/50. Precision reached 40/44. Both versions issued seven notifications with two unmatched and all five events warned. Median lead dropped from 362 to 103 seconds. The shortest leads were about 2 and 13 seconds, so live processing delays could consume the entire warning. Keep this comparison offline. No test partition was scored.

A separate frozen-model check used the 73, 47 and 5 minute owner-reviewed normal periods. Requiring ten full future minutes within the same continuous period left 100 eligible anchors. None triggered. This short negative-only check cannot establish generalization or attack recall.

#### Previous comparison

Run `python scripts/datasets.py curve VERSION port_scan --labels recordings.json` with the original annotation file. Its hash must match the registered batch. Only validation groups contribute to event counts. The scan candidate needs ten consecutive observed minutes and three consecutive votes at or above 0.75. A recording change or gap resets its state. A notification covers the next ten minutes. Suppressed votes never extend that interval. Every validation minute still counts, including missed positives during warm-up.

On the reused lab validation recording with two training groups, false positive minutes fell from 22 to 10 of 34. Hits fell from 46 to 35 of 50. Five of the 15 missed minutes were in warm-up. Seven notifications preceded five distinct annotated events by 253–403 seconds, with two unmatched notifications. These data informed the policy. The 29.4% false positive rate still exceeds the 20% review limit. Keep the candidate offline. The replay supplies no independent accuracy estimate or V2 release evidence.
