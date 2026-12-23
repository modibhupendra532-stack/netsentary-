# Forecast lab runbook

Use NetSentry only on the monitored Windows endpoint. The traffic generator is a separate project and runs only on the attacker VM. The offline pipeline consumes real run metadata and ground-truth JSON supplied by you; it never creates labels from the database.

## Start collection and analysis

From PowerShell in the repository root, activate the project environment or call its interpreter directly. Use the same `config/settings.yaml` and database path in both terminals.

**Terminal 1 — collect endpoint flows and host metadata:**

```powershell
python run_netsentry.py --collect --interface "Ethernet"
```

Replace `Ethernet` with the monitored adapter name. Keep the collector running across the lab rounds and quiet intervals. Stop it with Ctrl+C after the final round.

**Terminal 2 — run analyzer workers:**

```powershell
python run_netsentry.py --analyze --forecast
```

This runs correlation, feature, alert, forecast, and retention workers as enabled by analyzer mode. If you have an annotation file already, use `--analyze --forecast-labels C:\path\to\recordings.json` instead. Do not start the traffic generator on the monitored endpoint.

## Record Kali lab rounds

1. Synchronize both VM clocks. Record the signed offset as **Kali time minus Windows time** in seconds. A Kali clock 12 seconds ahead is `12`; a Kali clock 12 seconds behind is `-12`.
2. Save one metadata JSON and one ground-truth JSON per run, with the same run UUID as each filename stem, in separate metadata and ground-truth folders. Keep the original run UUIDs and files unchanged.
3. Record only completed, successful rounds. The converter skips outcomes other than the configured success value. Use the scenario names from your generator, or provide an explicit `--scenario-map` JSON object if they differ from the documented defaults.
4. Collect at least **2 sessions**, separated by a quiet break of at least **30 minutes**; make the break slightly longer than 30 minutes to exceed the default grouping cutoff. Aim for **8–10 runs per session**, with runs about **10–15 minutes apart** and quiet gaps between them. The default converter groups runs into one session when consecutive event timestamps are no more than `--session-gap-s 1800` seconds apart. Each recording begins `--pre-event-s 900` seconds before the first run and ends `--post-event-s 900` seconds after the last run. Keep sessions separated enough that these padded intervals are disjoint. The post-event buffer must be at least the largest evaluated horizon; the pipeline validates this. If metadata lacks `duration_s`, choose `--default-duration-s` based on the actual run duration.
5. Keep the collector and analyzer clocks/timestamps in UTC. If the generator uses Kali timestamps, pass the recorded clock offset so the converter subtracts it from Kali event time.

The converter defaults to `created_at`, `scenario`, `outcome`, and `duration_s`. If your real files use different field names, inspect them yourself and pass the exact field paths with `--time-field`, `--scenario-field`, `--outcome-field`, and `--duration-field`. Missing required fields are reported and that run is skipped; a missing duration uses the explicit `--default-duration-s` value with a warning. Unknown scenarios fail rather than being guessed. A custom scenario map overrides/adds entries to the defaults; map a benign verified `dns-check` run to `null` only if its ground truth supports negative coverage for the risks you want evaluated.

## Run the offline pipeline

Use the database path from your configuration and the folders containing your real, paired run files. The script first creates a consistent SQLite copy under the output folder; it rebuilds correlations/features and replays detection on that copy before training and evaluation. Use `--config` if your detector thresholds or correlation window differ from the project defaults. All training and evaluation use the copy and converted labels. Horizon-qualified models are written only under the output folder.

```powershell
$MetadataDir = "C:\lab\run-metadata"
$GroundTruthDir = "C:\lab\ground-truth"
$OutputDir = "C:\lab\reports\forecast-rounds"
python scripts\run_forecast_pipeline.py `
  --db data\netsentry.db `
  --metadata-dir $MetadataDir `
  --ground-truth-dir $GroundTruthDir `
  --host-id "windows-endpoint" `
  --clock-offset-s 0 `
  --default-duration-s 900 `
  --session-gap-s 1800 `
  --pre-event-s 900 `
  --post-event-s 900 `
  --horizons 60,300,600,900 `
  --cooldown-s 120 `
  --out $OutputDir
```

If a known training recall target is required, use `--recall-target 0.80` only when that target was decided before viewing test results. The default threshold is selected by training-split F1. Rule-state ablation (with and without previous-window detector-alert counts) is included in the pipeline.
Use `--one-recording-per-run` only to reproduce the legacy per-run intervals; normal evaluation groups runs into sessions. The converter CLI can also print window counts when given a telemetry copy with `--db PATH --horizons 60,300,600,900`.

For a standalone converter check before training:

```powershell
python training\make_recordings.py `
  --metadata-dir $MetadataDir `
  --ground-truth-dir $GroundTruthDir `
  --host-id "windows-endpoint" `
  --clock-offset-s 0 `
  --default-duration-s 900 `
  --out "$OutputDir\recordings.json"
```

## Read `REPORT.md`

- **Runs per scenario** counts successful and ignored unsuccessful paired runs; it does not expose database rows or packet contents.
- **Chronological train/test split** lists the number of sessions, each host's training cutoff, and first test time. At least two sessions are required; if fewer are available the report explains why evaluation and window counts could not be split.
- **Window counts by risk and horizon** lists positive, negative, and abstained train/test windows. Warnings call out fewer than 16 training positives or missing classes; abstentions mean the recording did not provide verified coverage.
- **Risks with insufficient data** names missing examples/classes or a missing compatible model. Treat these rows as unavailable results, not zero performance.
- **Evaluation tables** compare model precision, recall and F1 with and without rule state. The horizon sweep compares F1 against six baselines — always negative, training positive rate, always positive, time since last event, elapsed time above a fitted threshold, and persistence. A model must beat all six to earn the positive verdict.
- **Brier scores** compare model probabilities with always negative, training positive rate and persistence. Lower scores indicate less mean squared probability error. Review the timing baselines and schedule warnings alongside the [measured port-scan results](./VERIFICATION_2026-12-22.md).
- Lead-time fields use a threshold selected from training data only. Per-event warnings count as early only within the evaluated horizon before that event's own rule alert (or event-time fallback); older alarms count as false warnings, late warnings have zero or negative lead, and missed events have no lead time. `--cooldown-s` defaults to 120 seconds for rule-alert attribution and false-warning exposure.
- `evaluation.csv` and `evaluation.md` are also available for analysis and report excerpts. Model files and the copied DB remain inside the chosen output folder.

## Claims and limitations

Do not make accuracy or lead-time claims from synthetic tests. Real measurements apply only to the supplied lab runs, risks covered by their annotations, and the one monitored host. Small N, generator-specific traffic, clock error, capture loss, rule configuration, and the chosen recording duration can materially change the results. Forecast evidence is an experimental warning, not proof of an attack or a guarantee of prevention.
