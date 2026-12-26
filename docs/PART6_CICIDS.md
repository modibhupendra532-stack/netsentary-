# Part 6 · CIC-IDS2017 evaluation

This is an offline evaluation of the three local TrafficLabelling exports and a single monitored dataset host, 192.168.10.50. The CIC evaluation branch at `0fd1a95` was already an ancestor of Part 5 (`facaf95`). NetSentry ran on the monitored Windows computer with Python 3.15.2 on 25 December 2026. No packet replay, firewall modification, model fitting or deployment was performed. All evaluation writes went to new databases or copies.

## Results

**Use strict mode as the baseline.** Inference recovered three labelled port-scan bursts, but more than tripled the number of slow-scan alerts in the measured benign interval. Neither mode establishes deployment accuracy. See the [machine-readable audit](./PART6_CICIDS.json) for input fingerprints, detector settings, per-burst timing and counts.

| Rules and mapping | Port-scan bursts | Brute-force bursts | Port-scan alerts | Brute-force alerts | Slow-scan alerts | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Historical strict | 0/6 | 1/3 | 0 | 13 | — | 13 |
| Historical inferred with lookup optimization | 3/6 | 2/3 | 19 | 38 | — | 57 |
| Current strict | 0/6 | 2/3 | 0 | 25 | 17 | 42 |
| Current inferred | 3/6 | 2/3 | 19 | 37 | 54 | 110 |

The two current runs each completed 190,198 correlations and feature vectors. The strict summary CSV was byte-identical before and after lookup optimization. The inferred mapping raised the number of buckets with the SYN bit from 6,151 to 177,039. Of the 190,198 buckets, 10,780 combined multiple source rows. No bucket mixed label groups.

Burst scoring groups attack-labelled start minutes up to five minutes apart. A same-detector alert from one minute before the start through one minute after the end counts once per burst. Both current modes detected the two multi-minute brute-force bursts with first-alert offsets of two and zero minutes. Both missed the isolated one-minute burst. Inferred mode detected the final three port-scan bursts at offsets of zero, five and one minute. There were no independent slow-scan burst labels.

### Independent false-alarm check

Of 872 observed minutes, 718 contained only benign labels. Removing minutes adjacent to any attack-labelled minute leaves **694 observed minutes**. The strict run produced 12 alerts during those minutes, or **1.04 per hour**. The inferred run produced 38, or **3.29 per hour**. All were slow-scan findings. No alert occurred in an unobserved minute. The original CSV convention divides by all 718 benign minutes, giving 1.00 and 3.18 per hour respectively. The independent rates apply the same exclusion to the numerator and denominator.

These are label-based estimates. The exclusion around any attack can hide detector mistakes. For example, 12 of the 37 inferred brute-force alerts occurred on the port-scan day. Of the 19 inferred port-scan alerts, 15 were outbound, while all PortScan-labelled rows were inbound. The four inbound alerts still covered the same three labelled bursts. The following query checks this distinction in either completed database.

```sql
SELECT json_extract(a.evidence_json, '$[0].detector') AS detector,
       n.direction, date(f.window_end_ms / 1000, 'unixepoch') AS dataset_day,
       COUNT(*) AS alerts, SUM(n.syn_count = 0) AS without_recorded_syn
FROM alerts a JOIN feature_vectors f ON f.id = a.feature_vector_id
JOIN correlated_events c ON c.id = f.correlated_event_id
JOIN network_events n ON n.id = c.network_event_id
WHERE json_extract(a.evidence_json, '$[0].state') = 'active'
GROUP BY 1, 2, 3;
```

## Reproduce both modes

From the repository root with the project environment active, use a fresh directory outside the checkout. Keep the original exports under `cicids2017\TrafficLabelling` next to the `analysis_out` directory. The commands preserve earlier databases and reports. A full run needs several gigabytes of working space.

```powershell
$root = 'C:\datasets'
$csv = Join-Path $root 'analysis_out\flows_normalized.csv'
$run = Join-Path $root ('eval\part6-' + [guid]::NewGuid().ToString('N'))
foreach ($mode in 'strict','inferred') {
    python scripts/eval_rules_on_cicids.py --input $csv --flag-mode $mode --work-db (Join-Path $run "$mode.db") --report-dir $run
    if ($LASTEXITCODE -ne 0) { throw "Replay failed for $mode" }
}
python scripts/validate_cicids.py --input $csv --run-dir $run
if ($LASTEXITCODE -ne 0) { throw 'Independent validation failed' }
Get-Content (Join-Path $run 'validation.json')
```

The auditor rejects truncated input, ambiguous columns, duplicate or missing physical source lines, mismatched data, incomplete runs, changed CSV fingerprints, inconsistent detector settings, stale vectors and contradictory counts. It independently reconstructs the expected buckets and label minutes, then checks the saved decisions and re-scores burst timing against both CSV reports. Only the mode-specific rule pipeline reads the NetSentry detector code. The separate scorer does not call its mapping or scoring functions.

## Source validation

The source is the [University of New Brunswick CIC-IDS2017 dataset and schedule](https://www.unb.ca/cic/datasets/ids-2017.html). The associated dataset paper is by Iman Sharafaldin, Arash Habibi Lashkari and Ali A. Ghorbani, *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP 2018.

| Original label | All source rows | Outside published minutes | Retained host rows |
| --- | ---: | ---: | ---: |
| BENIGN | 748,678 | — | 28,740 |
| FTP-Patator | 7,938 | 61 | 7,938 |
| SSH-Patator | 5,897 | 904 | 5,897 |
| PortScan | 158,930 | 8 | 158,930 |
| Bot | 1,966 | 494 | 0 |

All 923,409 normalized rows matched the original metadata by file and physical line after conversion. The audit checked endpoints, protocol, direction, time, duration and its validity marker, packet and length sums, SYN counts, original labels and groups. It read ACK, FIN and RST counts directly from the original files. Scientific notation in some length columns was parsed as integral decimal values.

The clock uses day/month/year, with hours 1–5 interpreted as afternoon and 12 as noon in these sessions. Epoch milliseconds encode this wall clock relative to a naive 1970 baseline. The CSV cannot establish an actual timezone or within-minute packet order. The comparison uses the published days and inclusive endpoint minutes. Of 174,731 attack-labelled rows, 1,467 fall outside those windows. A disagreement is a review signal. It does not prove an incorrect label. No label was changed. The dataset's NAT boundary also limits source identity.

## What conversion loses

- **Filtering.** 62 negative durations were all benign. Another 721,842 rows involved other hosts. The remaining 201,505 records became 190,198 buckets. The difference of 11,307 reflects merging rows with a shared tuple and start minute.
- **Direction.** The normalized LAN classification uses the 192.168.10.0/24 boundary. 424 rows marked internal had neither endpoint in this LAN. All were outside the monitored host. The replay uses the monitored endpoint's side of the original tuple, including 25,416 LAN-internal rows. It produced 171,581 inbound and 18,617 outbound buckets.
- **Traffic accounting.** 194,640 retained records have packets in both directions. The 965,878 packets and 78,997,255 length bytes include 492,274 reverse packets and 39,025,489 reverse bytes. Their totals are conserved, but combining the two directions prevents interpreting these values as live directional upload or download. The source has 11,979 zero-length host records and 73 host records with protocol 0.
- **Time.** End time adds the duration truncated to milliseconds to a minute-resolution start. 201,089 retained rows lose a sub-millisecond component. 935 durations reach at least one minute. The 190,198 buckets have only 13,322 distinct end times. A deterministic ID tie-break cannot establish packet chronology.
- **Flags.** Only SYN and ACK presence become bits. 2,426 retained records had a FIN or RST count. A flag count cannot establish flag order, which endpoint set the flag or whether a handshake succeeded. The inferred mode adds a SYN bit on short TCP records with at most four packets and 512 length bytes. The measured SYN count is unchanged.

| Retained TCP group | Rows | Recorded SYN | Additional inferred SYN | Recorded ACK |
| --- | ---: | ---: | ---: | ---: |
| Port scan | 158,923 | 0 | 158,659 | 61 |
| Brute force | 13,835 | 3,961 | 2,939 | 6,882 |
| Benign | 17,928 | 2,192 | 10,546 | 11,835 |

The inferred flag also changes many benign rows. It is a sensitivity experiment. Detector thresholds and source labels stay fixed between modes.

## Forecasting suitability

The two observed days do not support a chronological train/test estimate for either labelled risk on this host. All brute-force positives are on 4 July and all port-scan positives on 7 July. The Bot labels come from other endpoints. Of 872 observed minutes, 801 have ten consecutive following observed bins. This provides an upper bound on minute anchors with visible follow-up, without proving continuous capture or reliable negative labels.

These exports lack process identity, DNS names, TLS metadata and packet-level timing. They can support rule regression and feature sanity checks. Keep label fields, file IDs, session times, source identities and inference markers out of supervised inputs. Before evaluating a 600-second forecast, obtain independent positive sessions on both sides of a chronological split and keep the full prediction horizon inside each labelled recording. A random flow split would share bursts and overlapping windows across partitions.

## Investigating the zero-alert databases

The old inferred CSV report read 5,000 rows and retained just 135. Both old full inferred databases contained 190,198 flows, correlations and vectors and zero alerts. The ordered event fields and label minutes in both matched a fresh inferred import. The strict import also matched the historical strict database. This rules out a smaller input or a missing SYN conversion in those full databases.

Rule replay prepares findings in memory, then commits alerts at the end. Stopping an isolated diagnostic replay during detection reproduced the complete vectors and empty alerts. The old databases lack a durable completion marker. The exact reason those earlier processes stopped is **UNVERIFIED**. The evaluator now records ingestion, correlation, features, detection, reporting and completion. An interrupted run has no final alert count. Only a completed run whose CSV and counts agree is accepted by the new auditor.

The earlier lookup fell back to scanning history when any reverse TCP traffic shared an endpoint pair. In the inferred replay, 155,455 eligible inbound probe checks met that broad condition. Checking for a potentially relevant reverse socket reduced that number to 71. Exact overlaps still use the full timing and direction checks. The indexed and reference findings agreed on 314 sampled candidates. This comparison sampled every 500th event in replay order when the inbound TCP fast path was eligible. The long-window query now uses the existing source, target and time index for both directions.

The first two unoptimized inferred diagnostic passes were stopped after observing this cost. For the historical comparison the strict detector ran unchanged from `0fd1a95`. The inferred comparison used a disposable export of that revision with just the lookup optimization from `src/netsentry/detect.py` applied. The historical scoring thresholds were retained. Neither diagnostic modified an original database.

## Regression checks

```powershell
python -m pytest -q tests/test_cicids_validation.py tests/test_eval_rules_on_cicids.py tests/test_detect.py::test_indexed_tcp_matches_reference_with_unrelated_and_exact_reverse_traffic
python -m pytest -q
```

The focused run passed 20 tests. The full isolated suite passed 301 tests with two opt-in native Windows firewall rollback tests skipped. The six changed Python files matched the tested snapshot by SHA-256. Tests include interrupted detection, stale reports, duplicate source lines, clock conversion, missing evidence, guard intervals, reverse traffic, expiry and exact reference-rule comparisons.
