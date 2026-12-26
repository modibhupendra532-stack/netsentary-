# Part 8 · Unified Dataset Manager

The local catalog registers one immutable version per validated source snapshot and mapping. Its default path is `data/datasets/registry.db`, separate from the live and learning databases. The dashboard's **Datasets** page reads this catalog. It does not require access to the original files. There is no upload, model fit, deployment, scheduled task or firewall operation.

## Run on the monitored endpoint

Use the project virtual environment. Supply `--config PATH` before the subcommand when using a custom YAML file. The registry and learning ledger sit in separate subdirectories alongside the configured primary database. Use the same configuration throughout.

Set the variables below to your own local inputs. A lab source needs a NetSentry telemetry database and a matching [recordings file](./FORECAST_RUNBOOK.md). For historical inspection prefer an offline snapshot. The public adapter accepts the [Part 6 normalized CSV](./PART6_CICIDS.md). The learning adapter needs an actual [Part 7 export](./PART7_LEARNING.md) with a receipt in the local ledger.

```powershell
python scripts/datasets.py check lab $Telemetry --labels $Recordings
python scripts/datasets.py import lab $Telemetry --labels $Recordings --name lab-rounds
python scripts/datasets.py import historical $Snapshot --name history-snapshot
python scripts/datasets.py import cicids2017 $NormalizedCsv --name cicids2017
python scripts/datasets.py import learning $ReviewedJsonl --name reviewed-laptop
python scripts/datasets.py list
```

Use `check` with any adapter to validate and preview without writing. Pick a short dataset name without personal information. Import both registers and stores the version in a single transaction. The same import under the same name is idempotent. A changed snapshot receives a new version. The manager rejects an alias for an existing version and keeps each name associated with one source family.

Pin all partitions to the **same full version hash**. In PowerShell this example exports the latest lab version into three new files. Existing outputs are protected against overwrite.

```powershell
$catalog = python scripts/datasets.py list | ConvertFrom-Json
$selected = $catalog | Where-Object name -eq 'lab-rounds' | Select-Object -First 1
if ($selected.split_ready) {
    foreach ($split in 'train','validation','test') {
        python scripts/datasets.py export $selected.version $split "lab-$split.jsonl"
        if ($LASTEXITCODE) { throw "Export failed for $split" }
    }
}
```

An insufficiently separated source only permits `unsplit` export. Purged rows cannot be exported. A version integrity check runs before writing. An export of reviewed learning data also checks current eligibility for each selected minute. After changing a review, set aside earlier exports and rebuild. Files already exported are outside the registry's control.

## Meaning of the rows

Use only the nested `features` object as model inputs. It contains counts of flows, packets and bytes in an observed minute. Version, time, group, task, partition, clock, horizon and targets are separate. These compact rows support offline experiments with aggregate counts. The existing forecast trainer consumes richer anchor vectors. Feeding these JSONL files into that trainer would require an explicit feature contract.

| Adapter | Group and mapping | Targets |
| --- | --- | --- |
| learning | UTC day, complete reviewed minutes with traffic and current trust | One-class normal coverage. Application names and settings are omitted from samples. |
| lab | Whole recording, sums of directional flow buckets ending in each minute | For covered risks only, an event after minute end and up to 600 seconds later is positive. The whole minute and horizon must lie in the recording. |
| historical | UTC day, same bucket counts as lab | Empty targets. Missing annotations never become benign examples. |
| cicids2017 | Original session file, bidirectional flows counted at completion | Activity observed in that minute. PortScan maps to port_scan, Patator to brute_force and Bot to bot_activity. A minute is benign only if every contributing label is benign. |

**Keep the source families separate.** Endpoint byte and flow semantics differ from CIC bidirectional records. The CIC clock has no verified UTC offset and retains its own time base. No adapter fills an unobserved minute with zeros. Even complete label coverage does not certify the health of a historical sensor.

### Validation and leakage checks

- A single-host SQLite projection reads only fields needed to validate, deduplicate and summarize flow buckets. Learning databases cannot enter the historical adapter. The lab loader validates host identity, coverage, event bounds and known risk names. Invalid or unexpected annotation fields fail the import.
- The CSV adapter expects the exact 16-field Part 6 header. Missing required values, unknown labels, invalid addresses, counts and timestamps fail closed. Explicitly flagged negative durations are counted and skipped. A repeated metadata row with a conflicting label is rejected. Identical normalized rows may represent distinct connections at the source clock's limited precision. The duplicate count describes indistinguishable rows.
- Epoch milliseconds delimit UTC minutes on endpoints. For CIC, microsecond duration is converted to elapsed milliseconds before bucketing. The shared completion minute of two files is excluded. The manager places whole groups chronologically in roughly 60/20/20 proportions, retaining at least one group per partition. It removes observations whose contributing traffic starts within the 600-second gap after the previous partition. If a split becomes empty, only the unsplit view remains.
- `split_ready` describes time separation. `two_class_targets` lists only labels having positive and negative examples in **all three** partitions. The report records counts and the smaller class's share for each observed target. An absent target is unknown. No oversampling or fitting occurs.
- SHA-256 identifies file content for CSV, reviewed JSONL and annotations. Endpoint fingerprints cover the selected deduplicated telemetry projection, excluding unrelated database pages. Version hashes cover the report, mapping version and ordered sanitized samples. They detect accidental changes and do not authenticate the producer.
- No raw addresses, accounts, executable names, packet contents, host names or input paths are copied to the catalog or sample exports. Keep the timestamps, counts, local registry and exports private. The catalog flags other versions with overlapping time ranges conservatively. Never combine their partitions. In particular the historical and lab versions verified below share a source database.

## Windows verification · 26 December 2026

The CLI read three real sources, registered them locally and exported all nine partitions. The registry passed SQLite integrity and foreign-key checks. The Streamlit test renderer opened all three versions. Each exported row was independently compared against either the original normalized CSV or a separate SQLite aggregation and the raw annotation event times.

| Source | Input | Train minutes | Validation | Test | Both classes across splits |
| --- | ---: | ---: | ---: | ---: | --- |
| CIC-IDS2017 | 923,409 rows | 487 | 240 | 140 | Benign versus any labelled activity only |
| Lab | 1,283 buckets within four recordings | 135 | 84 | 90 | Port scan |
| Historical | 51,085 buckets over eleven observed days | 277 | 197 | 300 | No labels |

The CIC file fingerprint matched Part 6. The import discarded 62 negative durations, 86 duplicates and 136 flows in a shared minute. Another 3,384 flows in ten minutes fell inside the boundary gap. The 867 retained minutes contain 919,741 flows. All 24 positive port-scan minutes fall in test. **Do not estimate a trained port-scan model's accuracy from this split.**

The lab adapter excluded 79 buckets outside complete minute and forecast coverage. Train, validation and test contained 96, 50 and 50 positive port-scan anchors. Many horizons overlap within a recording. These are correlated examples and the same sessions have been used in earlier development. They cannot establish generalization to new sessions. The historical snapshot includes those sessions.

The live laptop ledger had no independently reviewed normal minutes at verification. The learning path was exercised with a separate SQLite ledger, a real review receipt, an export and subsequent withdrawal of trust. This added no training labels or elapsed time to the live run.

During the ongoing Wi-Fi session the adapter reported 11,869 driver drops in a burst around 08:57–08:58 local time, with zero application queue drops at that check. The collector marked loss and recovery intervals. The root cause has not been established. A disposable copy containing only timing, quality and aggregate counts from 24 finalized minutes was used to test eligibility. Even when every minute in that copy was marked normal for the test, the export excluded the initial partial minute and both affected minutes. The live review history stayed empty. No test verdicts went into the working catalog.

Run `python -m pytest -q tests/test_datasets.py tests/test_api.py::test_dataset_view` for isolated regression checks. The isolated full suite passed 340 tests in 154.21 seconds with no warnings after pre-creating the temporary pytest cache directory. Two opt-in tests of administrator-level Windows firewall policies were skipped.

## Public source review

Only [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) was processed. The publisher asks researchers to cite Iman Sharafaldin, Arash Habibi Lashkari and Ali A. Ghorbani, *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*, ICISSP 2018. This evaluation used previously normalized metadata. Raw captures and redistributed datasets are excluded.

The seven candidates below were evaluated against published descriptions and usage terms. No candidate file was downloaded, converted or empirically benchmarked. They are excluded from the CLI until a release-specific schema and use terms are checked against actual files.

| Candidate and primary reference | Published terms or release check | Mapping decision |
| --- | --- | --- |
| [UNSW-NB15](https://researchdata.edu.au/the-unsw-nb15-dataset/1957529) | The Australian research catalog lists GPL 3.0 for its [DOI record](https://doi.org/10.26190/5d7ac5b1e8485). Verify the exact distribution before reuse. | Consider only time-bearing full flow records. Check byte direction and class taxonomy first. |
| [TON_IoT](https://conference.eresearch.edu.au/wp-content/uploads/2019/11/Presentation_Nour_-123-Moustafa-Nour.pdf) | The author's presentation grants academic research use and directs commercial users to ask the author. | Evaluate network tables separately. Exclude text fields, credentials and unrelated device telemetry. |
| [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html) | The publisher requires citation and a link to the [AWS registry](https://registry.opendata.aws/cse-cic-ids2018/). | Candidate for a new flow adapter after date, unit, feature and label reconciliation. |
| [CTU-13](https://www.stratosphereips.org/datasets-overview) | The lab specifies CC BY and provides attribution guidance. | Consider labelled bidirectional flow files only. Keep background unknown. Separate scenarios. |
| [CIC-DDoS2019](https://www.unb.ca/cic/datasets/ddos-2019.html) | Cite the dataset and associated paper for use or redistribution. | DDoS requires a distinct target. Do not remap it to a port scan or brute force. |
| [CERT Insider Threat](https://api.figshare.com/v2/articles/12841247) | CMU's repository metadata identifies CC BY 4.0. Check the selected release's accompanying notices. | Synthetic insider events need a separate behavioral schema. Exclude documents, email and browsing content. |
| [LANL Comprehensive Multi-Source Cyber-Security Events](https://csr.lanl.gov/data/cyber1/) | LANL publishes a rights waiver to the extent permitted by law for this specific release. | Relative time and sparse red-team ground truth need a separate clock and coverage model. Unlabelled events are unknown. |
