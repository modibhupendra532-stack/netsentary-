# Part 11 · Statistical detection

Open **Statistics** in the local dashboard while [Learning Mode](./PART7_LEARNING.md) is collecting data. The view refreshes every 30 seconds or at the configured dashboard interval if slower. It warns when the latest finalized minute is over three minutes old. The statistical engine reads [Part 9 summaries](./PART9_MEMORY.md) on demand. It does not start a second collector, install a service, store new identifiers, change reviews, train a model or block traffic.

## Inspect changes

Run from the repository root with the project environment active.

```powershell
python scripts/statistical.py status
python scripts/statistical.py status --scope application
python scripts/statistical.py status --scope process
python scripts/statistical.py scan
python scripts/statistical.py calibrate
```

- `status` selects the busiest identity in the latest analyzed minute. Select another active identity with `--subject` and the exact name or local alias from `entities`. The activity table uses flow buckets, packets, outbound bytes, inbound bytes and connection starts per minute. The slope is the least-squares change per minute over up to ten consecutive observations, available after three. Review flags cover the last hour.
- `scan` checks every network, application and process identity observed during that hour, including exited processes. `covered_minutes` counts usable minutes of network coverage. `observed` and `ready` count identities with observations and sufficient history respectively. Check the minute timestamp and collector health. Empty signals can mean missing coverage or inadequate history.
- A process alias belongs to one PID and creation time. Restarting an application can leave the application history available while the new process has no baseline. Activity with unknown ownership contributes only to the network total.
- `status` and `scan` accept an optional `--factor` of 1, 1.25, 1.5 or 2. The dashboard has the same selector. The default is 1. Each choice applies only to the current report.

## Evidence and gaps

Each report takes a read-only SQLite snapshot. It checks current review decisions and recomputes evidence over at most 30 days of prior data. A minute needs complete observation, finalized analysis and a matching memory summary. Missing records, excluded reviews, capture loss, inactivity of an identity and session changes break sequential evidence. Missing time is never filled with zero. A pending or suspect observation can be scored but never trains the reference. Only a prior normal review with packets and no suspicion or quality issue can contribute. Changing a review takes effect on the next read.

Each metric uses the mean and sample standard deviation of log(1 + count), with a minimum standard deviation of 0.20. The displayed typical value transforms the log mean back into the original unit. A comparison needs 30 trusted active minutes. After 30 observations in the corresponding UTC hour across at least two calendar days, that hourly reference replaces the pooled reference. A UTC hour is a coarse seasonal adjustment. It cannot represent every shift schedule or holiday.

A sudden change crosses four standard deviations times the selected factor in either direction. The displayed bounds follow this rule. A gradual change requires all of the following.

- Four or more consecutive residuals above 0.5 standard deviations in the same direction.
- A matching one-sided CUSUM reaching 5 times the factor. Each side subtracts an allowance of 0.5 per observation and stays between 0 and 20.
- An EWMA reaching 0.8 times the factor in the same direction, with weight 0.25 on the latest residual.

The sequential calculations clip inputs at ±3 and warm up for up to an extra hour before the displayed hour. Spike detection uses the full residual. The evidence tier starts low, becomes moderate at 60 reference minutes and becomes high for at least 120 minutes across two days with strength at least 1.5 times the chosen threshold. Confidence describes a statistical change. It does not establish malicious activity or estimate attack probability.

## Calibration and replay

Local `calibrate` uses at least 150 reviewed normal active minutes per identity in chronological 60/20/20 order. Use `--scope` and `--subject` together for an individual process or application. Each partition needs at least 30 usable examples. Training excludes suspect minutes. Validation and test include independently reviewed false alarms. The reference stays frozen for both, with separate sequential state. The smallest candidate factor producing at most one flagged normal minute per 60 evaluated minutes on validation proceeds to test. Each minute counts once across all metrics. Consecutive flagged minutes count separately. This is an experimental target. If no candidate qualifies, the report returns `target_unmet`. No result automatically changes the live threshold.

On the monitored computer there were zero reviewed normal minutes during verification. Local calibration correctly returned `insufficient_review`. Review genuine exposure with the [Learning Mode procedure](./PART7_LEARNING.md). Leave uncertain activity pending.

The following command reproduces the offline check when the same [Part 8 CIC-IDS2017 registry version](./PART8_DATASETS.md) is available. The registry digest is verified before use. It uses the original dataset clock and bidirectional flow, packet and byte counts. It omits purged rows and uses the original chronological partitions.

```powershell
python scripts/statistical.py benchmark 5d8d76e81ec481c6183ec7b6ab6a8ae45672bb0afb967530e07592fa888b5b86
```

With 360 benign training minutes, the four candidate multipliers flagged 6, 2, 1 and 1 of 78 benign validation minutes respectively. The benign-only procedure selected 1.5. Keeping that factor and replaying the full sequence exposes additional flags because removing attack-labelled minutes resets the sequential calculations.

| Replay | Benign minutes flagged | Attack-labelled minutes flagged | Benign target met |
| --- | ---: | ---: | --- |
| Benign-only validation | 1 / 78 | — | Yes |
| Benign-only test | 0 / 116 | — | Yes |
| Mixed validation | 6 / 78 | 54 / 162 | No |
| Mixed test | 2 / 116 | 5 / 24 | No |

**The mixed replay missed the false-alarm target.** A flag anywhere in a minute indicates an aggregate volume change. These counts do not measure attack attribution, generalization to independent environments or deployment accuracy. The mixed-sequence diagnostic was added after observing the difference. No factor was tuned on test and no public-data threshold was installed on the endpoint. A fresh reviewed Windows evaluation remains necessary.

Dataset credit goes to Iman Sharafaldin, Arash Habibi Lashkari and Ali A. Ghorbani, *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP 2018. See [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html).

## Verification

```powershell
python -m pytest -q tests/test_statistical.py tests/test_api.py
python -m pytest -q
```

The tests cover spikes, rising and falling ramps, constant data, reference changes, seasonal fallback, chronology, missing minutes, sessions, revocation, process lifetimes, exited processes, calibration failures, registry tampering, dashboard rendering and a full 43,200-minute replay. A local generated five-metric replay took 4.27 seconds. In an isolated SQLite ledger with 43,200 minutes and three identities, a single report took 1.00 seconds, a three-identity scan took 2.77 seconds and network calibration took 2.44 seconds. The final 12 observations in that ledger rose by four bytes per minute. All three identities flagged the sustained rise below the spike threshold. These timings are single-machine checks. Scan cost grows with the amount of retained activity across identities.
