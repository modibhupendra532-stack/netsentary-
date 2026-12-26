# Part 12 · Live anomaly detection

Learning Mode now scores finalized network, application and process activity after [behavioural memory](./PART9_MEMORY.md) refreshes. Open **ML Anomalies** to inspect scores, the biggest deviations from training medians, reviewed holdout results and recent flags. The dashboard refreshes every 30 seconds or at the configured interval if slower. It checks the latest worker minute and warns about stale telemetry. No anomaly changes a firewall rule, the rule engine, review decisions or forecast models.

## Operate a local model

From the project root with the project Python environment active, inspect the candidate and live results.

```powershell
python scripts/anomaly.py versions
python scripts/anomaly.py status
```

Use [Learning Mode](./PART7_LEARNING.md) to review genuine normal activity. Training requires at least 80 trusted minutes with matching summaries. The following commands are separate operator choices. Replace `VERSION` with the exact identifier returned by training.

```powershell
python scripts/anomaly.py train
python scripts/anomaly.py activate VERSION
python scripts/anomaly.py rollback
python scripts/anomaly.py disable
```

Training creates an inactive, content-addressed candidate. Repeating an identical fit reuses its version. Activation rechecks integrity and trust. Rollback restores the preceding selection when one exists. Disable suspends inference while leaving collection active. If the only version is the first activation, use disable. A subsequent training run can include more recently reviewed minutes, so preserve a new independent evaluation period for each run.

The learning database holds immutable candidate documents, selection history and the latest worker checkpoint. Trees are plain JSON arrays. Each candidate is checked against scikit-learn scores on calibration and test observations within 1e-9 before saving. The live reader checks the document digest, feature schema, and digest of the original reviewed observations. Revocation, expiry or changed source data invalidates a reference. A digest can detect accidental changes but does not authenticate an administrator with write access. The dashboard and CLI recompute evidence from current reviews. They do not rely on an older saved score when a reference is invalid.

## Interpretation

- The newest 1,440 trusted minutes at most are split chronologically into 60% training, 20% calibration and the remaining holdout. Minutes require complete healthy capture, matching raw summaries, positive packets, a normal review and zero suspicion. Gaps are never filled with zeros.
- Activity is attributed to the entire network, a case-folded application name or a local process lifetime alias. Each scope selects up to 16 identities by training exposure. Eligibility needs at least 32 training observations, eight distinct training vectors and 16 calibration observations. An unfamiliar identity returns `unknown`.
- Each 48-tree Isolation Forest uses log-transformed flows, packets, outbound bytes, inbound bytes and connection starts. No raw addresses, account identifiers, timestamps, process IDs or labels enter the feature vector. The threshold is the larger of 0.60 and the empirical 95th percentile of calibration scores. Higher scores are more unusual. Median comparisons are descriptive context, not causal explanations or attack probabilities.
- The diagnostic gate was added after observing high network false flags in the first holdout. An identity with fewer than 16 holdout examples or over 10% normal holdout flags stays diagnostic. Its raw crossings remain visible in scores and evaluation counts. They do not enter the review flag list. The holdout therefore informs eligibility. Use later independent observations to assess deployment.
- The last hour starts no earlier than the first minute after the frozen holdout. Complete observations with pending or normal reviews are eligible for scoring. Current unreviewed traffic never changes the fitted trees. Over 20% raw crossings in at least 20 scored observations of one identity triggers a drift warning. Escalating activity can also trigger this warning. Retraining always requires an explicit command.

## Windows verification · 26 December 2026

The owner confirmed 118 usable minutes in two intervals. Training used 70 minutes, calibration 24 and the chronological holdout 24. The later seven independently confirmed minutes stayed outside that model. The suspected upload, packet loss, partial coverage and monitor restarts contributed no training examples.

| Scope | Fitted identities | Diagnostic only | Normal holdout crossings | Later normal crossings |
| --- | ---: | ---: | ---: | ---: |
| Network | 1 | 1 | 12 / 24 | 0 / 7 |
| Application | 5 | 0 | 1 / 120 | 1 / 35 |
| Process | 7 | 1 | 5 / 168 | 2 / 49 |

Each denominator counts scored identity-minutes. An application and its process can reflect the same activity. Of the three later raw crossings, two entered the review list and occurred in the same minute. The first network model flagged quiet activity frequently. Its median training packet count was 4,190 per minute versus 328 in the holdout. This small host sample cannot establish sensitivity to attacks or reliability over a full day.

A separate offline check uses the [Part 8 registry](./PART8_DATASETS.md). It fits only a three-feature forest on CIC-IDS2017 flow, packet and byte counts. It never activates the resulting forest.

```powershell
python scripts/anomaly.py benchmark 5d8d76e81ec481c6183ec7b6ab6a8ae45672bb0afb967530e07592fa888b5b86
```

The existing chronological split provided 360 benign training and 78 benign calibration minutes. The threshold was 0.668844. Of 116 benign test minutes, zero crossed the threshold. Only 2 of 24 attack-labelled test minutes crossed it. **The public-data forest missed 22 attack-labelled minutes.** Aggregate volume by itself has limited sensitivity here. This dataset uses different flow semantics and has been used in earlier development. These results cannot measure the Windows model's live attack recall. See [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) and Iman Sharafaldin, Arash Habibi Lashkari and Ali A. Ghorbani, *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP 2018.

## Resource and regression checks

The candidate took 8.11 seconds to train in a separate Python process. Process RSS after training was 183.4 MiB. The saved JSON was 676,862 bytes. Ten reports on the active local ledger took a median of 84.9 ms with a process RSS increase of 8.58 MiB. Inference did not import scikit-learn. These are measurements on this computer and depend on the workload.

The isolated Windows regression run passed 390 tests with two opt-in administrator firewall tests skipped. Tests cover chronological separation, real scikit-learn score agreement, unrecognized processes, review revocation, model corruption, retraining, rollback, drift, Streamlit rendering, offline replay and isolation of scoring failures from capture. The real worker published updated results after memory refresh. A later monitoring interruption was recorded as a gap and excluded from learning. No login task was installed.

```powershell
python -m pytest -q tests/test_anomaly.py tests/test_api.py tests/test_learning.py
python -m pytest -q
```
