# Part 7 · Passive learning and false-alarm review

The monitored endpoint can collect ordinary usage during the current Windows session. The learning command opens one adapter and an isolated database. It never calls the prevention workflow, trains a model or installs a task or service. Traffic generators stay off the endpoint.

## Operation

Set `learning.interface` to the adapter's actual Scapy name. The default is `Wi-Fi`. Use the project virtual environment and the same configuration for every command. An optional `--config PATH` overrides YAML selection.

```powershell
python scripts/learn.py start
```

Use another terminal for controls while the foreground collector runs.

```powershell
python scripts/learn.py status
python scripts/learn.py periods
python scripts/learn.py pause
```

Wait for the collector to finish draining before running `python scripts/learn.py resume`. After a Windows restart the user must launch the command again. The optional `worker` command resumes an interrupted session only when the ledger still requests collection. It does nothing on first use or after a manual pause. The process ID and creation time guard against duplicate workers. The gap between sessions earns no credit.

The Learning page of the [dashboard](../README.md#streamlit-dashboard) shows the latest sample, accepted time, gaps, quarantine, per-application bytes, process attribution, recent evidence and detector counts. A stale heartbeat needs investigation. The default settings poll every five seconds, reserve 2,048 MiB of disk space and stop at 15 monitored days. The 15–30 day reviewed dataset goal can need more elapsed time. Check reviewed and trusted minutes separately.

## What gets counted

- The default ledger is `data/learning/learning.db`. Each session records a fingerprint of detector thresholds, learning configuration, correlation interval and schema version. Use separate database parent directories for unrelated experiments.
- A tick needs a successful socket poll and a recent healthy capture heartbeat. Long pauses, sleep, stale or disconnected capture, recovery and newly reported losses create gaps. The first samples establish health. A quiet healthy minute can count as monitored time. Counters cannot rule out unreported driver loss.
- The collector uses the existing per-minute directional flow buckets, timestamps, addresses, ports, counts, flags and transport state. Short-lived connections can go unattributed. Connected socket snapshots include PID and available process identity. Learning omits paths, accounts, DNS questions, HTTP metadata, TLS names and payloads. DNS content detection is unavailable and URL-specific exclusions cannot be evaluated.
- Closed minutes normally wait at least 20 seconds before analysis. The worker runs correlation, features and metadata rules in chronological order with a durable checkpoint. Hourly maintenance removes old learning flow records after the configured history plus one hour (25 hours by default). Unreferenced process snapshots expire after an hour. SQLite can reuse freed pages. Summaries, review history, alerts and local exports persist.
- The 24-hour observation bar counts healthy sampling time. `reviewed_24h` needs 1,440 full minutes independently judged normal. `trusted_7d` needs 10,080 complete, reviewed normal minutes with traffic and no quarantine. These are accumulated minutes. Check the gap list for continuity.

## Review before export

Use `periods` to get UTC ranges and exact epoch-millisecond boundaries. Review against independent knowledge of activity, including the time leading up to a warning. Leave unknown periods pending. Exclude lab runs, suspected compromises and ambiguous intervals. A quiet rule output alone cannot establish normality.

```powershell
python scripts/learn.py review --start-ms $start --end-ms $end --verdict normal
python scripts/learn.py export
```

Set both variables from the chosen period. Only finalized minutes wholly inside the half-open range are updated. Use `exclude` or `pending` to revise the decision. Every review is audited. A reviewed benign warning contributes to false-alarm counts while its quarantined minutes remain ineligible for export. The collector flags the anchor window and the supporting IDs retained by the detector, including hits inside cooldown. Evidence lists are bounded. Review surrounding periods for activity beyond that evidence.

Exports are versioned JSONL files beside the ledger. Each row contains UTC minute, aggregate traffic measures, attribution and application counts, schema version and session settings hash. No IP addresses or user accounts appear in the export. SHA-256 and row counts are recorded locally. Previous files do not change after a review revision or later finding. Regenerate and discard superseded snapshots before training. Keep all telemetry local.

## How to interpret the paired results

`current` uses the active thresholds. `without_additions` compares only the two affected detectors on the same anchors. The comparison drops repeated-only scan hits and requires an eligible opening with enough distinct observed openings for brute force. It applies separate per-scope cooldowns. The first trigger determines the displayed basis. This comparison isolates the two conditions, and does not reproduce every historical code change. A short exchange cannot establish authentication failure.

Total alerts include unreviewed observations. Only alerts starting in complete reviewed-normal minutes enter the false-alarm numerator. Divide by the same reviewed minutes in hours. Rates remain unavailable without reviewed exposure. Inbound service counts describe all completely monitored minutes, including unreviewed ones. Check whether the workload actually exercised the relevant services. The rules were left unchanged for this evaluation.

## Verification on 26 December 2026

Run `python -m pytest -q tests/test_learning.py tests/test_api.py::test_learning_view`. The tests write observations to temporary SQLite databases without sending packets. They check checkpoint recovery, independent cooldowns, eligibility for trust, review reversal, export content and digest, storage retention, loss accounting, dashboard rendering and duplicate handling.

| Controlled metadata case | Current alerts | Without both additions |
| --- | ---: | ---: |
| 3 ports with 10 distinct single-SYN source ports each | 1 | 0 |
| 3 ports with 9 each, or retransmissions on the same tuple | 0 | 0 |
| 15 short ACK-only sessions per service, tested separately on SMB and RDP | 1 per service | 0 |
| 14 short sessions per service | 0 | 0 |
| 12 distinct destination ports, or 15 eligible openings per service | 1 per case | 1 per case |

These controlled cases demonstrate possible false alarms. Neither the cases nor the earlier tuning replays measure deployment accuracy.

### Additional offline checks

Five CIC-IDS2017 TrafficLabelling files outside the Part 6 three-file replay were checked locally using the strict flag mapping. Original CSV rows were read with Latin-1 decoding, stripped headers and day-first timestamps, adding 12 hours for afternoon entries with clock hours 1 through 5. Rows with invalid structure or negative duration were skipped. The evaluation used the Part 6 flow insertion logic with observed SYN and ACK counts, summed forward and backward bytes and packets, and the learning analysis on isolated databases. The labels were used for interpretation only.

For the monitored dataset host `192.168.10.50`, Monday supplied 11,340 benign rows, 8,629 buckets and 474 observed start-minute bins. It included 2,132 inbound port-22 rows. Neither compared rule alerted. **Seven slow-scan alerts** occurred on this benign-labelled traffic and merit separate investigation. Thursday morning supplied 6,138 benign rows and 2,180 labelled web-attack rows. There was one data-exfiltration warning. Web brute-force labels do not validate SSH, SMB or RDP login detection.

A separate service-only check kept TCP rows destined for a `192.168.10.*` address on port 445 or 3389. Each service destination was treated as inbound, retaining endpoint pairs. This subset omits other traffic and reverse-direction context. It overlaps the host analysis and must not be added to it.

| Source | Port 445 rows | Port 3389 rows | Aggregated buckets |
| --- | ---: | ---: | ---: |
| Monday | 255 | 1 | 256 |
| Wednesday | 259 | 0 | 252 |
| Thursday morning | 130 | 1 | 129 |
| Thursday afternoon | 661 | 63 | 504 |
| Friday afternoon DDoS file | 48 | 0 | 47 |

All 1,418 selected rows carried benign labels. Neither variant alerted. Of the 1,188 buckets, 221 SMB and zero RDP buckets satisfied the short-exchange shape. The busiest endpoint pair had eight distinct qualifying source ports in 60 seconds, below the threshold of 15. This sample cannot establish the false-alarm rate during heavy reconnects or ordinary RDP use. Independent positive recordings for the two new conditions and a reviewed real endpoint run are still needed. No offline replay time was credited to the live ledger.

### Windows checks

The full isolated suite on Python 3.15.2 passed 322 tests in 158.40 seconds. Two opt-in administrator tests of live Windows firewall policies were skipped. In a separate Wi-Fi smoke test, the collector accumulated 100.14 healthy seconds, drained on pause, resumed in a second session and rejected a duplicate start. Maintenance against this disposable ledger removed expired raw rows while retaining its minute summaries and passing the foreign-key check.

The actual current-session run started with an empty learning ledger. At the 205-second healthy-time check, the adapter reported 8,350 stored packets, zero queue drops and zero driver drops. Database integrity passed with no broken foreign keys, recorded actions, stored HTTP methods or paths, TLS names, DNS queries, process paths or usernames. A short sample after 93 seconds showed 96.25 MiB of working memory and average CPU time equal to 7.82% of one logical core. This is a startup observation on one laptop. Sustained resource use remains to be measured. The Streamlit test renderer also displayed the populated live ledger without errors. No live minutes were manually labelled during verification.
