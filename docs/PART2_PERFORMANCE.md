# Part 2 performance verification

The local branch `codex/part2-performance` starts at Part 1 commit `829b476`. The measurements below were collected on 24 December 2026 on the monitored Windows endpoint. No live capture, firewall changes, external traffic or model training for deployment took place.

## Workload and isolation

The source contained 51,085 network flows, 4,069,736 process rows, 24,618 correlations, 16,665 feature vectors and 50 alerts. The original database and WAL were copied and verified by SHA-256 before the copies were opened. The two code versions used isolated directories, the same detector settings and the same initial observations. Python 3.15.2, SQLite 3.53.4 and scikit-learn 1.9.1 ran the historical measurements. Benchmarks and tests shared the laptop, so elapsed times include contention.

## Measured comparisons

### Complete paired run on 9,993 historical flows

A second historical database contained 9,993 flows and 499,666 process records. Each version started from a separate copy of the same migrated database. Both had the socket index. The timer excluded copying, migration and validation. Both versions processed all 9,993 vectors and scored 9,852 with Isolation Forest.

| Stage | Part 1 | Part 2 |
| --- | ---: | ---: |
| Correlation | 0.545 s | 0.744 s |
| Feature generation | 20.174 s | 7.985 s |
| Detection | 184.689 s | 6.987 s |
| Risk scoring | 0.030 s | 0.033 s |
| **Total** | **205.438 s** | **15.750 s** |

The four stages together were **13.04 times faster** on this workload. The gain came from feature generation and detection. Correlation and risk scoring were slightly slower in this run with matching indexes.

The SHA-256 fingerprints matched for correlations, features and scored alert contents. A two-way SQLite `EXCEPT` comparison also found zero differences in 9,993 correlations, 9,993 feature rows, nine scored alerts, three session events and three Forecast v2 outputs. The comparison omitted generated timestamps, random session identifiers and Forecast v2 surrogate IDs. It included the alert IDs, vector references, evidence, primary forecast references, explanations, scores and severities.

### Checks on the 51,085-flow snapshot

The Part 1 full detection pass was still running after 30 minutes and was stopped on its disposable copy. Its exact duration and full alert equivalence at this size remain **UNVERIFIED**. The paired detector comparison below uses a chronological prefix. The 13.04× total speedup above applies only to the complete 9,993-flow comparison.

| Check | Part 1 | Part 2 | Verification |
| --- | ---: | ---: | --- |
| First 24 eligible IPv6 flow lookups | 30.131 s | 0.0076 s | 15 matches on both sides |
| Full feature rebuild, 51,085 anchors | 137.60 s | 41.52 s | All IDs, boundaries and serialized JSON matched |
| First 1,500 chronological vectors with full event loading | 27.84 s | 10.76 s | 1,359 model evaluations, 5 active alerts and identical scored alert hashes |
| SQL slow-scan checks, first 350 eligible TCP anchors | 25.706 s | 0.030 s | Both returned zero findings. Two additional positive anchors produced identical findings. |
| 50 unchanged risk passes on 50 stored alerts | 1.059 s | 1.038 s | 2,500 unchanged decisions in each run |

The IPv6 comparison isolates the port/time index. After the original lookup measurement, the reference database received the same socket index so the old code could rebuild all features. Correlation then took 2.83 s with the old code and index. The older 553 s diagnosis used an already populated, unindexed reconciliation pass. It is unsuitable as a denominator for a direct full-stage speedup. Both implementations produced identical hashes of all 51,085 correlation rows and all 51,085 feature rows, ordered by ID.

## Historical replay

One complete run of `scripts/bench_replay.py` measured the following stages. The values exclude snapshot creation and verification.

| Stage | Wall time | Process CPU time | Outcome |
| --- | ---: | ---: | --- |
| First schema migration | 11.050 s | 10.438 s | Restored missing indexes and tables on the copy |
| Correlation | 2.315 s | 2.266 s | 407 matched and 50,678 unresolved |
| Features | 41.521 s | 39.047 s | 34,420 inserted, 4,285 updated, 12,380 unchanged |
| Rules and Isolation Forest | 40.148 s | 37.578 s | 50,944 scored, 55 active alerts |
| Risk | 0.010 s | 0.016 s | 26 updated, 29 unchanged |

The four processing stages took **83.995 seconds** and 78.91 process CPU seconds, about **608 historical flows/s**. The peak process working set measured at stage boundaries reached **368.82 MiB**. The 55 active alerts consisted of 53 port-scan and two slow-scan alerts. These are detector outputs. Accuracy needs independently labelled observations.

A fresh run after the incremental correction took 118.14 seconds while both test environments were active. Detection took 58.12 seconds. Both fresh runs produced the same three SHA-256 results. The measured processing throughput ranged from 432 to 608 flows/s. The figures describe offline replay on this computer.

| Ordered results | SHA-256 from the benchmark |
| --- | --- |
| Correlations | `b7f2bca2062e69f09d05f042438b59490f1bd467ce12b1a4c8502d27e3ffc5c0` |
| Features | `77d901dc21405914c43b2c1d894837de55ed2691f0e52413c4b692497114b0cd` |
| Scored alerts | `154d68532f7784a256d711adcea7c0d697c19cae64f7de307fa602401252af82` |

The rebuild repaired 30 stale feature anchors without deleting source data. On a second full pass, all 51,085 feature vectors and 55 alerts remained unchanged. The final 15-second incremental pass matched the full batch after a warm-up correction. Repeating the pass took 0.026 s for one anchor. Extending that interval by one hour and five hours yielded 133 and 201 unchanged vectors respectively. A denser run spanning the last 5,002 flows left every correlation and feature unchanged and passed integrity and foreign key checks.

## Database and concurrency

- The logical backup grew from 946,122,752 to 1,215,426,560 bytes during migration and backfill. This 256.83 MiB increase includes new indexes and derived data. It is a one-time observation, not a daily growth rate.
- WAL allocation before the explicit passive checkpoint was 156.82 MiB. All 32 pending frames were checkpointed with a zero busy result. Allocated WAL bytes can include reusable space. The default automatic checkpoint remained at 1,000 pages.
- A separate test held an old read snapshot across a writer commit, verified a partial passive checkpoint and confirmed completion after the reader released its snapshot. SQLite integrity and foreign key checks passed on the full working copy.
- Three other historical copies with 20,055, 20,114 and 9,993 flows each passed two consecutive migrations. The original table counts, minimum, maximum and sum of IDs matched after migration. All three passed integrity and foreign key checks.
- A simulated retention date on the 20,055-flow copy expired its first minute. Cleanup removed the 206 eligible flows and their 206 correlations and 206 feature vectors. A second pass removed zero rows. Traffic totals matched the remaining rows and SQLite reported 876,544 reusable bytes.
- Correlation reads in 128-row batches and rechecks changes before writing. Feature computation spools changed payloads to a temporary table, then publishes them atomically. When a batch snapshot changes, publication fails safely. Live processing skips growing anchors until their next pass.
- Risk scoring plans changes before obtaining the writer lock and avoids writes on unchanged passes. Tests cover concurrent commits, session and Forecast v2 retention, prevention audit chains and the 90-day boundary.
- Isolation Forest inference groups up to 64 vectors per frozen model. Pending samples, training eligibility, refits and corroboration still advance in event order. Tests compare scalar and batch decisions across refits. Slow-scan exclusions parse previously saved evidence once per pass.

## Capture queue

The callback and SQLite writer processed synthetic, header-only Scapy objects locally. Capacity was 4,096. Every accepted packet was counted in SQLite.

| Offered workload | Stored | Queue drops | Malformed | Largest sampled depth |
| --- | ---: | ---: | ---: | ---: |
| 10,000 at 1,000 packets/s | 10,000 | 0 | 0 | 31 |
| 12,000 without pacing | 5,120 | 6,880 | 0 | 4,096 |

The unpaced burst saturated the bounded queue. Neither offline check measures adapter or Npcap loss. Sustained overnight throughput and hardware packet loss remain unverified.

Reproduce the historical and queue commands in the [README](../README.md#offline-performance-checks). Keep a separate copy of the initial snapshot for repeat comparisons. The benchmark reports hashes, counts, CPU, memory, file sizes and checkpoint counters. It leaves production schema migration to standard application startup.

## Automated checks

Isolated source copies matched all 17 changed Python files at commit `9804fd2`. Both runs used `python -m pytest -q` with native Windows firewall actions disabled. The two skips are the opt-in rollback tests.

| Windows interpreter | Passed | Failed | Skipped | Duration |
| --- | ---: | ---: | ---: | ---: |
| Python 3.12.16 | 247 | 0 | 2 | 253.92 s |
| Python 3.15.2 | 247 | 0 | 2 | 208.74 s |
