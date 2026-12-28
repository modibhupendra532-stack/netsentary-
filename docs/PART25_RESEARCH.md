# Part 25 · Fleet research

This release adds a local console for reviewing network summaries from monitored endpoints. One Windows installation has run live. Other endpoints can contribute reviewed files. No device discovery, remote administration service, outbound transfer, PCAP import, payload inspection, model retraining or automatic prevention is enabled by these commands. Honeypot work is deferred.

## Local operation

Run the commands in the project environment on a monitored machine. Use the existing NetSentry settings and protect the data directory and local console with OS access controls.

```powershell
python scripts/fleet.py sync --minutes 60
python scripts/fleet.py watch
```

In a second terminal, run `python scripts/fleet.py report` or open **Fleet**. The watcher polls every 30 seconds, revisiting the last ten minutes to pick up late evidence. It follows the current local supervisor, holds a single worker lease and installs no login task. Use `python scripts/fleet.py stop` to stop only fleet sync. After downtime, use `sync --minutes 1440` to read up to one day of available finalized minutes. Report windows range from 1 to 180 minutes.

The local sidecar appends `.fleet.db` to the configured database filename. A random installation ID, platform, source type, summary minutes and the most recent 4,096 management entries are kept separately from training. The ledger prunes minutes older than 30 days on successful ingest. A device becomes stale more than three minutes after its latest observed minute ends. Replaying an old file cannot refresh this timestamp. A stale device can still have valid historical evidence inside the report window.

## Transfer and enrollment

On the source, choose a new file in a protected local directory.

```powershell
python scripts/fleet.py export data/device-summary.json --minutes 60
```

An export contains a random device ID, platform, source, UTC times, session number, packet and byte counts, flow counts, network rule stages, indicator coverage and matching fingerprints with same-flow evidence flags. It omits hostnames, local account names, addresses, packet contents, process details and literal domain values. Review includes suspicious or pending minutes. Partial, unanalyzed, excluded and loss-marked minutes are skipped at export. A later review change does not recall copies already shared. No export becomes a training label.

The operator controls file transfer separately. Confirm device identity and obtain the exact SHA-256 independently over a trusted channel for **each** file. A digest supplied solely beside the file gives no provenance. Use local paths. Protect summaries as sensitive metadata because stable identifiers, timing and indicator fingerprints can allow linkage or guessing.

On the central monitored machine, replace the arguments below with the reviewed values.

```powershell
python scripts/fleet.py import data/device-summary.json --trusted-sha256 <digest> --enroll
python scripts/fleet.py import data/next-summary.json --trusted-sha256 <next-digest>
python scripts/fleet.py suspend <device-id>
python scripts/fleet.py resume <device-id>
```

First import needs explicit enrollment. Platform and measurement type stay pinned. Never clone an installation ledger onto another device. The console reserves one of 100 slots for itself. Suspension removes a source from active comparisons and rejects imports without stopping its local collector. Overlap is idempotent. A conflict in session or immutable counts rejects the whole transaction. Later stages and verified matches can add evidence. Historical matches survive feed expiry. Files have a 2 MiB limit, strict fields, monotonic completed minutes and up to 1,440 rows.

## Counter-only platforms

```sh
python scripts/fleet.py portable data/counters.json --interface eth0 --minutes 31
```

Use the actual local interface name. The psutil adapter accepts Windows, Linux and Darwin. It waits for a UTC boundary and measures complete minutes, rejecting missing adapters, reported errors or drops, counter decreases and timing discontinuities. Only sent and received bytes and packet counts are available. Flow counts are null and stages and indicator evidence remain empty. Each invocation starts a new session. Choose one measurement type per device. Counter-only sources compare with each other. Only Windows has been exercised natively. Linux and macOS contract tests use controlled counters and platform values.

## Reviewed intelligence

If an approved feed becomes available, use `python scripts/fleet.py feed data/feed.json --trusted-sha256 <digest>` on each learning source. The input is a UTF-8 JSON object with exactly these fields.

| Field | Requirement |
| --- | --- |
| version | Positive, strictly increasing integer |
| start, end | UTC epoch milliseconds, currently active, end exclusive, maximum 90 days |
| indicators | 1 to 10,000 distinct objects with kind and value |
| kind | ip for a global unicast address or domain for an exact ASCII DNS name |
| value | Single indicator without a path, query string or wildcard |

A local integrity receipt protects the installed fingerprint set. The input file remains under operator control. Matching compares observed remote addresses and available DNS and TLS names offline. Missing, expired, out-of-window, incomplete and resource-limited coverage remain visible. A missing or altered pinned artifact prevents a new sync. A match can warrant review even if the same destination serves benign applications. The live validation used no external feed.

## Interpreting evidence

- **Shared contacts** require the same full indicator fingerprint on two or more enabled devices within 15 minutes. One device contributes one latest witness per group. The horizon can include witnesses just before the report window. The displayed reference is shortened only after matching. Only a current rule linked to that exact flow corroborates a contact. Stages elsewhere in that minute are context. A contact group can recur over time. The report flags truncation beyond 10,000 distinct keys or 100 groups.
- **Upload changes** use 30 consecutive prior minutes in the same session, separately for each endpoint. An observation must exceed the byte median by at least 1 MiB and reach four scaled median absolute deviations above the median log volume, with a 0.35 floor on spread. Two or more such observations in the same UTC minute and source class form a group. Backups and software updates can produce these patterns.
- **Network model** uses the active, integrity-checked network Isolation Forest. Run `python scripts/fleet.py explain` or add `--minute <UTC-epoch-ms>`. Across all 32 subsets of five features, omitted values use fixed training medians. Exact Shapley contributions sum with the baseline to the forest score. The replacement column changes one feature at a time. The contact override is reported separately. Feature contributions describe model behavior and cannot establish causation or attack probability.

The existing authenticated API provides read-only `GET /api/fleet?minutes=60` and `GET /api/explanations/network` with an optional aligned `minute` parameter. Management remains local through the CLI.

## Deployment evaluation

One Windows PC exported 49 complete real minutes in a one-hour window. Its live forest score rounded to 0.422375, matching the existing anomaly report. Reconstruction error was zero for that observation. The counter-only path also completed an independent full minute on Wi-Fi. The monitoring ledger retained one real identity.

Run `python scripts/fleet.py evaluate --devices 100` to repeat the capacity check. An isolated temporary SQLite ledger replicated the 49 count rows across 100 logical IDs after removing stages and hits. Serial ingestion took 2,169.24 ms for 4,900 rows with 27.88 ms per import at the 95th percentile. The report took 109.83 ms. The database occupied 774,144 bytes. Replaying an import preserved counts and device 101 was rejected. Results vary with the host and window.

This measures local storage and reporting only. It provides no estimate of attack detection accuracy, concurrent ingestion performance or physical fleet reliability. Before a wider rollout, validate a second authorized endpoint, independent clocks, actual feed provenance, native OS adapters, loss and recovery under sustained concurrent load, retention and access policies. Automated enterprise transport would also require authenticated device identity, revocation, protected delivery and central backup testing. The current design relies on local operator trust and reviewed file transfer.

Run `python -m pytest -q tests/test_fleet.py tests/test_api.py tests/test_anomaly.py` for focused verification.
