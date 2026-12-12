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
4. Allow quiet intervals of 15–20 minutes between annotated runs. The intervals generated from `created_at` and `duration_s` must be disjoint; the converter rejects overlap. Because evaluation labels extend through the selected forecast horizon, leave enough quiet time between the end of one annotated interval and the start of the next for the longest horizon (default 900 seconds), in addition to the chosen quiet gap. If your metadata has no `duration_s`, choose `--default-duration-s` based on the actual monitored interval, not a guess.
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
  --horizons 60,300,600,900 `
  --out $OutputDir
```

If a known training recall target is required, use `--recall-target 0.80` only when that target was decided before viewing test results. The default threshold is selected by training-split F1. Rule-state ablation (with and without previous-window detector-alert counts) is included in the pipeline.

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
- **Chronological train/test split** lists each host's training cutoff and first test time. Test recordings remain later than training, with the full label horizon separated from the test split.
- **Risks with insufficient data** names missing examples/classes or a missing compatible model. Treat these rows as unavailable results, not zero performance.
- **Evaluation tables** report precision, recall, F1, always-negative, training-positive-rate, always-positive, and persistence baseline F1, with and without rule state. The verdict beats baselines only when model F1 is strictly higher than every listed baseline.
- Lead-time fields use a threshold selected from training data only. Positive median lead time means forecast warnings came before the first rule alert (or the annotated event time when no rule alert exists); late warnings are zero or negative, and missed warnings have no lead time.
- `evaluation.csv` and `evaluation.md` are also available for analysis and report excerpts. Model files and the copied DB remain inside the chosen output folder.

## Claims and limitations

Do not make accuracy or lead-time claims from synthetic tests. Real measurements apply only to the supplied lab runs, risks covered by their annotations, and the one monitored host. Small N, generator-specific traffic, clock error, capture loss, rule configuration, and the chosen recording duration can materially change the results. Forecast evidence is an experimental warning, not proof of an attack or a guarantee of prevention.
