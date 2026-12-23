# NetSentry verification on 22 December 2026

The 26 labelled port scans support a preliminary evaluation on one Windows endpoint. At 300 seconds the Random Forest reproduced **F1 0.625** and **Brier score 0.1635**. A simple elapsed-time rule scored **F1 0.632** on the same test windows. The experiment does not establish a forecasting advantage over timing alone.

## Forecast results

I reran `training.run_evaluation.evaluate_horizons` on copies of `telemetry-copy.db` and `recordings.json` from `C:\lab\reports\forecast-v2`. Training used the first two sessions (8 + 8 runs). Testing used the last two (5 + 5). Every run had paired metadata and a completed port-scan record in `C:\lab\rounds`. The labels were consistently two seconds later than the metadata timestamps.

The table shows models without previous rule-alert counts. Each test window contributes one prediction. The windows overlap and come from just **10 test runs**.

| Horizon | Positive / negative test windows | Model F1 | Elapsed-time F1 | Model Brier | Training-rate Brier |
|---|---:|---:|---:|---:|---:|
| 60 s | 30 / 468 | 0.212 | 0.293 | 0.0777 | 0.0583 |
| 300 s | 106 / 380 | 0.625 | 0.632 | 0.1635 | 0.1719 |
| 600 s | 199 / 267 | 0.775 | 0.792 | 0.1756 | 0.2453 |
| 900 s | 331 / 96 | Insufficient data | — | — | — |

Lower Brier scores mean smaller probability errors. The training-rate baseline assigns each test window the positive fraction from training. The older `forecast-rounds4` report compared five F1 baselines. The later report added a sixth, `elapsed_at_least`, which predicts a positive once the time since the last event reaches a learned threshold. None of the evaluated models beat all six on F1.

At 300 seconds, precision was 0.465 and recall was 0.953. Including previous rule-alert counts gave F1 0.615 and Brier 0.1634. The rerun matched the saved counts and forecast scores for both model variants. The 900-second training set lacked negative windows.

The training gaps within sessions ranged from 728 to 749 seconds after rounding. Test gaps ranged from 701 to 1,491 seconds. That near-periodic training schedule limits what the result says about irregular attacks. The configured live horizon is 600 seconds. The offline metrics do not establish live warning lead time.

## Historical detection timing

For each label I looked for inbound TCP traffic and a stored port-scan alert on the same lab adapter and endpoint pair within 60 seconds before or after the label. All 26 windows contained inbound traffic. The match count stayed the same with 120- and 300-second tolerances. All 24 matching alert creation times agreed with the analyzer logs to within one second.

| Session | Labelled runs | Matched live alerts | Median time to alert | Range |
|---|---:|---:|---:|---:|
| 13 Dec, first | 8 | 7 | 6.417 s | 5.176–28.959 s |
| 13 Dec, second | 8 | 7 | 6.048 s | 5.279–28.909 s |
| 15 Dec, first | 5 | 5 | 28.340 s | 6.354–29.628 s |
| 15 Dec, second | 5 | 5 | 28.599 s | 6.374–29.737 s |
| **Total** | **26** | **24** | **6.695 s** | **5.176–29.737 s** |

Time to alert runs from the first matching inbound TCP flow's `first_seen_ms` to the alert's `created_at_ms`, both on Windows. It excludes dashboard refresh time. Unmatched runs have no latency value. Six of the 24 matched alerts arrived within six seconds and ten took over 20 seconds. The owner's 3–6 second observation describes only part of the sample.

The historical sources were a stable copy of `data/netsentry.db` with its write-ahead log, `analyze_rounds.log`, `analyze_rounds2.log` and `C:\lab\analyze_rounds4.log`. The database predates the current session and heartbeat tables. Timing describes those historical runs.

### Replay with the current rules

I ran `run_live_detection` offline against a fresh database with no existing alerts. It held 1,505 saved flow buckets and corresponding feature vectors from the day before the first session through the end of the fourth. The replay included the gaps between sessions.

Within the four labelled sessions, the replay produced 24 port-scan alerts. Two of those same runs also triggered `slow_scan`. The same two runs that lacked historical alerts remained unmatched. Two additional port-scan alerts fell outside labelled sessions. They have no ground truth. All 28 session forecast results were `not_trained`. Replaying completed flows cannot measure live latency or validate slow-scan accuracy.

I stopped a separate batch replay of the full 51,085-bucket history after it ran for over 15 minutes. Its result is **UNVERIFIED**. The labelled-period replay and the offline forecast evaluation both finished.

## What reached the dashboard

| Adapter in the stored database | Flow buckets | Packets | Latest flow (UTC) |
|---|---:|---:|---|
| Ethernet 2, VirtualBox host-only network | 49,337 | 64,880 | 18 Dec 10:12:47 |
| Wi-Fi | 1,748 | 24,813 | 10 Dec 14:20:29 |
| **Total** | **51,085** | **89,693** | |

Streamlit's Home counters and the dashboard snapshot agreed on 89,693 packets. The latest ten rows were all from the lab adapter. A page of older events returned rows from both adapters. No stored UTC minute contained both. The collector selects one adapter per process. A collector attached to the host-only adapter does not automatically capture Wi-Fi. Physical wired Ethernet was down during verification and remains **UNVERIFIED**.

## Passive Wi-Fi check

From 14:01:22 to 14:16:22 UTC on 22 December, I ran the existing network collector and live rule analysis against a fresh, temporary database. Streamlit displayed the Wi-Fi flows, the API returned them and the collector heartbeat was healthy. The interval included dependency downloads. I did not generate any lab traffic or run host process collection during this check.

| Measurement | Result |
|---|---:|
| Packets stored and counted by the dashboard | 197,720 |
| Flow buckets and corresponding feature vectors | 3,335 |
| Collector queue drops / malformed packets | 0 / 0 |
| `slow_scan` alerts | 4 medium |
| All other rule alerts | 0 |
| Prevention actions | 0 |

**All four alerts appear to be false positives.** They occurred 14 minutes 37 seconds into the observation. Each of four distinct peers returned traffic from TCP port 443 to 30 high-numbered local ports. For every counted port, the endpoint had an earlier outbound flow to the same peer and service with the SYN flag recorded. This pattern is consistent with replies to connections initiated by the laptop. The slow-scan query counts distinct destination ports in both directions without checking who initiated the connection.

An offline rule replay on a second copy retained all four alerts. A single observation with no independent benign labels cannot establish a false-positive rate. Check who initiated each connection before tuning the rule. Its behavior and thresholds were left unchanged.

## Where the brief and code differ

- [Detection](../src/netsentry/detect.py) already calls the 24-hour `slow_scan` rule in live and batch modes, bringing the rule count to eight. Isolation Forest runs in batch. The slow-scan thresholds are hand-set and lack labelled validation.
- [Forecasting](../src/netsentry/forecast.py) already registers `brute_force` as a trainable risk. It lacks labelled examples and supporting signals in `_evidence`, so it cannot meet the active evidence requirement. The `credential_stuffing` and `privilege_escalation` policies also lack supporting signals and detectors. The endpoint snapshot contained 528 next-event predictions and no horizon-risk rows.
- [Session tracking](../src/netsentry/session_tracker.py) and [Forecast v2](../src/netsentry/forecast_v2.py) exist. The latter returns `not_trained` or `abstain`. It produces no escalation probability or next steps. The folder named `forecast-v2` contains an offline horizon evaluation.
- [Component heartbeats](../src/netsentry/health.py), the `--health` command, an API health endpoint and a dashboard health page exist. API authentication is still absent. The [risk scorer](../src/netsentry/risk.py) normalizes the configured 40/30/30 weights over available inputs.
- The local companion project's `Scenario` enum lists `port-scan`, `c2-beacon`, `dns-tunneling`, `data-exfiltration` and `lateral-movement`. The deployed Kali VM revision remains **UNVERIFIED**. The available labels cover only port scans.

## Compatibility checks

The default interpreter and the project virtual environment both reported Python 3.15.2. CI and Docker specify Python 3.12. I used isolated copies of the source and configuration to keep tests and model writes away from the endpoint data.

- Python 3.12.16 initially stopped during test collection. Six files imported [health.py](../src/netsentry/health.py), where `sqlite3.Connection` referenced a missing import. Restoring that import let the module load.
- On Python 3.15.2 the initial suite reported 5 failed, 212 passed and 2 skipped. Four failures exposed a [database backup](../scripts/run_forecast_pipeline.py) URI bug. A literal `#` in a path could cause SQLite to open a different, empty database. The backup now uses NetSentry's read-only connection helper. A regression test exercises a path containing both `#` and `%20`.
- The remaining failure came from a test looking up a Streamlit session key with different Windows folder capitalization. The test now uses the same resolved path as the dashboard.

Final results from `python -m pytest -q` on Windows follow. All 59 Python and configuration files in each test copy matched the working tree.

| Interpreter | Final result | Duration |
|---|---|---:|
| Python 3.12.16 | 218 passed, 2 skipped | 254.24 s |
| Python 3.15.2 | 218 passed, 2 skipped | 271.14 s |

On the first full Python 3.12 run after the import fix, one multiprocessing test missed its deadline while other jobs were running. It passed in isolation and in a fresh full run with the same assertions and deadline. The reason for the intermittent failure is **UNVERIFIED**. Both suites skipped the two opt-in native Windows Firewall rollback checks.

## Remaining evidence gaps

Labelled live validation for the other seven rules, forecast lead time, packets to detection, false-block rate and native firewall rollback remain **UNVERIFIED**. The endpoint snapshot contained zero action records. Prevention remained monitor-only. No attack traffic was generated and no firewall changes were made.
