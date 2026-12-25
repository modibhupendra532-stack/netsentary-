# Part 4 detection verification

The local branch `codex/part4-detection-rules` starts at Part 3 commit `432b904`. Verification ran on the monitored Windows laptop on 25 December 2026 with Python 3.15.2. Only copies of databases, labels and evaluation data were used. All network observation was passive. No generator, firewall action or model deployment was used.

## Review an alert

1. Open **Alerts**, choose the active state and select an alert. Check its first observation, latest escalation and risk. A rule confidence grade describes evidence for a traffic pattern. It is a heuristic, separate from the model and risk score.
2. Expand **Investigate supporting flows**. The view shows up to 16 recent contributing IDs, the adapter, direction, TCP flags and reply counts. The total may exceed this sample. Check the full measurements in **Evidence**.
3. Look up the IDs in **Live Events**. Confirm who initiated the connection, whether the process and start time agree, and whether the observed application normally uses that service. A missing process match leaves ownership unresolved.
4. Follow the detector-specific review prompt. Compare with independent records such as an approved maintenance window, DNS resolver logs, authentication logs or a backup schedule. Record the alert ID, observation interval, supporting IDs, decision and independent reason in the operator's case notes. Leave unresolved cases open. This read-only workflow does not withdraw findings or create automatic allowlists.

Confidence is qualitative. For example, repeated connection attempts alone receive low confidence as login evidence. Both endpoint ownership and a consistent internal peer exchange support greater confidence in the lateral movement pattern. A health-check path lowers confidence in a periodic beacon finding without suppressing the underlying telemetry. None of these grades establishes malicious intent.

## Changes and limits

| Rule | What changed | What remains uncertain |
| --- | --- | --- |
| TCP port scan | Retained the 12-port path. A second condition requires at least three ports, each with single-SYN flows from at least ten distinct source ports. Repeated copies from one source port do not increase that count. | Short connection retries by legitimate applications can resemble these patterns. |
| Slow scan | Uses a rolling count for each host, adapter, direction and endpoint pair. Requires SYN evidence, skips identified responses and checks the reverse tuple for older SYN-ACK records. Removes fast-scan windows. | The 24-hour, 30-port and six-hour cooldown settings remain heuristic. |
| UDP scan | Requires both ports and filters inferred replies, including timestamp ties. | UDP can be observed mid-conversation. Positive real-world UDP scan recall is unverified. |
| Brute force | Separates observed openings from short inbound ACK exchanges with at least three packets and positive duration up to 30 seconds. Counts distinct source ports per login service. Preserves the 15-attempt and 8,192-byte limits. | The collector cannot establish authentication outcomes. Short exchanges without a SYN give weaker evidence. |
| C2 beaconing | Includes process start time, reply count and the number of recognized HTTP health requests. | A regular schedule can also describe an updater. Encrypted request paths are unavailable. |
| DNS tunneling | Counts distinct qualifying labels against all questions to the parent. Missing counts cannot trigger a finding. | Legitimate generated labels can still look suspicious. |
| Exfiltration | Separates observed owners and transport protocols. Only exact reverse sockets contribute response volume. Invalid baseline samples cause abstention. | Missing ownership cannot resolve transfers from different unknown processes. Routine cloud uploads require operator review. |
| Lateral movement | Requires distinct internal peers, correct ordering, reverse administrative traffic and consistent known PID/start-time identity. | A missing reply owner is weaker evidence. Authorized administration can match. |

Live cooldown matching now uses the rule's scope, including service or process when applicable. Withdrawn alerts cannot absorb new findings. Escalations keep the first alert identity and record the later evidence time. The rule score cannot fall during escalation. Session and prevention policies were left unchanged.

## Historical Windows replay

The database and available WAL were copied and hash checked. Rebuilding the original 51,085 flow anchors on the copy produced 407 process matches. For the isolated comparison, both revisions received the same rebuilt vectors, directional flows and DNS counts with empty alert tables. Process evidence was carried in the vectors. The comparison omitted raw process records.

| Measurement | Part 3 | Part 4 |
| --- | ---: | ---: |
| Labelled TCP runs with a matching alert | 24/26 | 26/26 |
| First two sessions used for investigation | 14/16 | 16/16 |
| Remaining two sessions | 10/10 | 10/10 |
| Inbound Wi-Fi slow-scan findings in stored history | 2 | 0 |
| Reconstructed four-peer Wi-Fi regression, 240 flows | 4 | 0 |
| Full historical rules-only pass | 18.404 s | 12.718 s |

Each label required the same lab adapter, inbound endpoint pair and a detector anchor within 60 seconds on either side. The two missed runs had 36 and 31 single-SYN flows respectively, distributed over only three destination ports. Each port received at least ten distinct source ports. These cases informed the added condition. **26/26 is a replay result on known data.** The other ten runs contain no independent positive test of this new condition. The entire history produced 55 port-scan alerts, including observations outside labelled windows. Those additional alerts have no independent verdict.

The four original [Wi-Fi observations](VERIFICATION_2026-12-22.md#passive-wi-fi-check) were documented separately. The regression recreated four peers, each returning HTTPS traffic to 30 ephemeral ports after matching outbound openings. The original temporary capture was unavailable. The two stored Wi-Fi alerts above were measured on actual saved records.

With the anomaly engine enabled, Part 4 processed 51,085 vectors in 34.35 seconds. Isolation Forest scored 50,944 vectors. Risk scoring updated 55 alerts. Repeating rule detection left all 55 unchanged, with no inserts, withdrawals or updates. Replaying the live rule path from one day before the first label through the end of the snapshot matched all 26 labels, and a second identical pass inserted zero alerts. SQLite quick and foreign-key checks passed. Durations describe single offline runs on a shared machine.

## Independent traffic checks

The CIC-IDS2017 comparison used the locally supplied normalized records and corresponding original ACK flag counts for the monitored endpoint. It included all UDP traffic and TCP traffic with source or destination service port 21 or 22. Measured SYN counts were used without inference. The replay contained 26,499 directional flow buckets. Labels were used for comparison, never for detector inputs.

| Observation | Part 3 | Part 4 |
| --- | ---: | ---: |
| FTP connection alerts | 13 | 13 |
| SSH connection alerts | 0 | 12 |
| Slow-scan alerts on this subset | 28 | 0 |
| UDP scan alerts | 0 | 0 |
| Rules-only pass | 49.432 s | 9.319 s |

All 25 Part 4 login-service alerts matched the corresponding FTP-Patator or SSH-Patator label by endpoint pair, service and anchor minute. All 208 retained FTP and 192 retained SSH supporting references also matched by source port and minute. Only 14 of 5,897 selected SSH-labelled CSV rows had positive SYN counts. The short-exchange condition was developed after inspecting this sample. It requires independent validation and the twelve SSH findings carried low confidence. Alert counts reflect cooldown grouping and are not per-login accuracy or recall.

The UDP subset included 10,745 benign rows and one isolated PortScan-labelled UDP row. That single row cannot validate a multi-port positive. A label-only check of the five remaining local CIC-IDS2017 CSV files found 643,890 additional UDP rows, all labelled benign. These additional rows were excluded from the detector replay.

The original Windows snapshot contained 2,903 UDP buckets. The extra five-minute passive Windows check recorded 9,275 IP packets, including 673 UDP packets, with zero queue or sampled driver drops. All 597 directional flows were replayed through both rule versions with zero findings. No host process collector ran for this short sample. It cannot establish a false-positive rate for process-dependent rules.

Real positive labels for slow scan, UDP scan, beaconing, tunneling, exfiltration and lateral movement remain **UNVERIFIED**. Regression fixtures check rule behavior, evidence and boundaries. They do not establish field accuracy. Physical Ethernet remains deferred.

## Automated verification

Run the regression checks from the project root in the project environment.

```powershell
python -m pytest -q tests/test_detection_rules.py tests/test_live.py::test_live_repeat_cache_matches_legacy_and_queries_once_per_scope tests/test_api.py::test_alert_investigation_shows_evidence_and_supporting_flows
python -m pytest -q
```

The focused run passed all 15 tests. The alert cache test checks the number of database lookups and compares the alerts and escalation logs with an uncached replay. The dashboard test opens a stored alert in Streamlit and verifies the 14 supporting flow rows and the reply-count column. The full suite ran on an isolated copy. SHA-256 checks matched 57 Python and YAML files across the two directories.

The full run returned the following result with native Windows Firewall rollback tests disabled.

```text
278 passed, 2 skipped in 178.85s (0:02:58)
```
