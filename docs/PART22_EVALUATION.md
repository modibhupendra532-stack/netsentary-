# Part 22 | Research evaluation

Run this from the repository root with the project environment activated on the monitored Windows computer. Keep the passive workers running. The command uses the existing local registry, learning ledger and primary database. It needs the original normalized public flow CSV and the annotations associated with the registered lab dataset. It creates no network traffic or firewall rules.

## Reproduce the study

Find the registered versions in the Dataset Manager. The following example identifies the two versions used for the December replay. Adjust the two input paths to the location of the matching local files.

```powershell
python -m training.research run --lab-version ab8706c8a46d4a4e0aaa1df2d22eea602c68e1f6ba01cbd0a16c46387572d53b --cic-version 5d8d76e81ec481c6183ec7b6ab6a8ae45672bb0afb967530e07592fa888b5b86 --recordings C:/lab/reports/forecast-v2/recordings.json --cic C:/datasets/analysis_out/flows_normalized.csv
```

For the additional 19 owner-reviewed minutes from [the previous anomaly evaluation](./PART12_LIVE_ANOMALY.md), append both arguments below **only on the original monitored machine**. Supply equivalent ranges only after review on another machine. The start is inclusive and the end exclusive. A range containing an incomplete, rejected or pre-cutoff minute fails validation.

```text
--reviewed-normal 2026-12-26T17:51+05:30 2026-12-26T17:57+05:30 --reviewed-normal 2026-12-26T21:06+05:30 2026-12-26T21:19+05:30
```

These arguments affect only the endpoint comparison in this run. They never change a verdict or eligibility for future training. The separate normal forecast check uses only trusted minutes already recorded as normal in the learning ledger.

Each run prints a new directory in the ignored `data/reports` folder. Open `report.html` locally or use `report.json` for exact rates, bins, counts and provenance. Keep the two files with `manifest.json`. To recheck the latest bundle in PowerShell, run

```powershell
$bundle = Get-ChildItem -Directory data/reports/part22-* | Sort-Object Name | Select-Object -Last 1
python -m training.research verify $bundle.FullName
```

Verification compares both SHA-256 digests and regenerates the page from the JSON using the local renderer. Keep the evaluator revision with your results. The manifest detects accidental changes. It carries no independent signature. The registry adapter checks version digests and source fingerprints. Live counters, collector load and the reviewed ledger can change between runs.

## Read the comparisons

- **Detection** uses the same completed CIC-IDS2017 test minutes for every row. Scores count any flag in an attack-labelled minute. This is co-occurrence at minute resolution. The separate pair analysis requires a matching direction and peer pair. Previous development used this test data, so treat it as regression evidence. Check label support before claiming coverage for an attack family.
- **Rules only** applies TCP scan, UDP scan and service-opening rules to deduplicated flow metadata bucketed by completion minute, before cooldown. The CSV gives SYN counts and lacks full acknowledgement and reply information. A positive TCP SYN count supplies the SYN bit. This projection omits completed-connect and ACK-only evidence, internal-direction records, rolling-window boundaries and other production rules. The callback receives no labels.
- **Isolation Forest** fits benign training counts and calibrates its threshold on benign validation minutes. **Context model** adds directional gating and learned contact limits. **Hybrid** takes the union of the context and rule decisions. The history variants also count follow-up contact with an already flagged pair. Evidence from a later minute never rescues an earlier miss. This union measures the cost of escalating every signal. It does not change live fusion.
- **Forecasting** reproduces the Part 20 port-scan recipe on historical validation. Three-count and burst-age forests, a training-prevalence estimate and a silent predictor use the same anchors. The full forest uses 128 trees, leaf size 4, balanced weights, seed 42 and a 0.75 cutoff. The warning policy uses adaptive persistence and three supporting votes for delivery. Test rows are excluded from fitting and prediction. An independently qualified active session model, when present, contributes its existing registry evaluation to JSON.
- **Scoring** uses the full denominator for recall and false-positive rate. Silence during warm-up can miss a positive. Coverage counts eligible non-abstaining decisions. Brier score is the mean squared probability error. Expected calibration error weights the absolute difference between average score and event frequency by each bin's share. Confirmation produces a decision, so its row has no probability score. Missing denominators yield null.
- **Warnings** count distinct deliveries separately from positive windows. False calls per hour use eligible one-minute anchors, including warm-up. A second measure uses only negative exposure. An event gets the earliest qualifying notification within the strictly future ten-minute horizon. The robustness check requires a single notification to cover the full ±120 second annotation interval. Multiple overlapping windows from one recording are dependent.
- **Endpoint attribution** compares network flags with the addition of frozen statistical memory, application identity or both application and process identity. Only eligible models count toward minute flags. Raw crossings include diagnostic models. Identical behaviour can affect several identities. The memory experiment counts any statistical change, including decreases, and freezes learning after the training cutoff. All evaluated minutes here are normal, so attack recall cannot be determined.
- **Prevention** measures verified installations per attempted installation, verified removals per attempted removal and reviewed false blocks per reviewed application. Timing uses audited transitions for installation, final rollback attempt and total restricted duration. Inconsistent chains are excluded. Measuring interrupted attacks or restored application connectivity needs labelled outcomes and native tests.
- **Performance** uses current-session counters and the previous 24 hours of minute coverage. Estimated drop fraction divides driver plus queue drops by callback receipts plus driver drops. It excludes unobservable upstream loss. CPU is a percentage of one core and RSS is resident memory for the PID and creation time recorded by the collector. Five indexed range counts on the current learning database show read cost at different spans. They cannot predict larger database sizes or write saturation.
- **Offline trials** use the existing synthetic analysis fixture and a temporary SQLite writer. The first-match clock follows the fixture and counts all packets through that event. Wall time covers the entire correlation, feature and rule batch. The queue trials offer 1,000, 5,000 and 10,000 callbacks per second for five seconds twice each. A passing rate must persist every packet and finish each trial within 105% of the offered duration. The highest passing rate is then checked for 60 seconds. Driver capture, physical link capacity and day-long stability require separate measurements.

## Recorded replay results

The December 27 run covered 24 port-scan-labelled and 116 benign CIC test minutes. No bot or brute-force positives appeared in this split. All methods saw the same minutes.

| Method | Attack minutes flagged | Normal minutes flagged | F1 |
| --- | ---: | ---: | ---: |
| Projected rules | 1 | 6 | 0.065 |
| Isolation Forest | 2 | 0 | 0.154 |
| Context model | 20 | 2 | 0.870 |
| Context with history | 23 | 3 | 0.920 |
| Hybrid | 20 | 7 | 0.784 |
| Hybrid with history | 23 | 8 | 0.836 |

Of the 24 labelled minutes, directed-pair evidence was direct on 20 and available from an earlier anchor on three more. One required a later observation and remains a real-time miss. Including all projected rules yielded five additional benign flags at the same recall for the history variants.

Historical forecast validation contained one recording group with five annotated events. The forest alone marked 46/50 positive and 22/34 negative windows. Confirmation reduced this to 42/50 positive and 0/34 negative windows. There were four warm-up abstentions. The five issued warnings covered five events with a median lead of 302.051 seconds. All five still matched across the full ±120 second shift. This comparison reused development recordings.

The raw forest Brier score was 0.2225 and the burst-age control scored 0.2157. Lower is better. The improved F1 after confirmation does not establish better probability estimates. No call was issued in the separate 100 eligible reviewed normal windows.

The short callback trials stored all 160,000 packets. The 60-second extension stored all 600,000 at an offered rate of 10,000 per second. The synthetic analysis fixture crossed the rule threshold after 550 ms of event time at packet 14 including background. These measurements describe the offline path on one machine.

## Directional replay review

The December 28 revision preserves the original rows for comparison. Two apparent bursts were short exporter fragments accompanying a larger transfer on the same TCP tuple, and service replies to many client ports. One extra follow-up was a short service response without data. The added comparison filters probable response fragments and empty, SYN-free short fragments with a substantial same-minute transfer. A low source port alone does not establish a reply. This heuristic can discard legitimate evidence on a reused socket. It applies only to the CIC adapter because its byte fields differ from Windows wire bytes.

Directional context flagged 23/24 positive and 0/116 benign minutes. A new review prompt covers the remaining minute. It requires a previously unseen directed pair in continuous coverage, a stalled inbound connection to a system port and a short, empty exact reverse exchange in the same completed minute. A service outage can look identical. The prompt by itself also appeared in one positive and zero of 78 benign validation minutes. Validation informed calibration. Neither split establishes independent performance. The prompt never initiates an automatic action. Later pair evidence stays retrospective.

## Evidence still needed

Use a new labelled collection with disjoint campaign groups and frozen thresholds to estimate field performance. The earlier lab test split remains unscored. For independent session models follow the existing training and approval workflow. Native firewall checks, administrative log access, physical Ethernet and comparisons to external sensors remain separate from this read-only study.
