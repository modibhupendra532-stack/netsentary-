# Detector validation on Windows

The operator runs the existing scenarios in an authorized, isolated lab. NetSentry runs on the monitored laptop. The recorder only scores saved notifications. It never starts capture, sends traffic or runs a scenario.

## 1. Plan two independent blocks

Aim for **5 development runs and 5 later heldout runs per supported scenario** (30 + 30 if all six are available). Decide the order, expected category, quiet gaps and exclusion rules before collecting. Use a fresh monitoring database for each block. Keep heldout sealed until the development table is complete and the configuration and scoring protocol are frozen. Only development results may inform subsequent tuning. Never tune on heldout, relabel misses or pool the sets.

| Scenario | Expected | Evidence needed on the monitored endpoint |
| --- | --- | --- |
| port-scan | port_scan | TCP scan pattern. For a predeclared UDP scenario use udp_scan. |
| c2-beacon | c2_beaconing | Regular outbound connections to an external peer with ownership information |
| dns-tunneling | dns_tunneling | Observable outbound DNS query metadata |
| data-exfiltration | data_exfiltration | External outbound volume, return traffic and sufficient prior baseline samples |
| lateral-movement | lateral_movement | Confirmed outbound administrative exchanges with multiple internal peers from one application |
| brute-force | brute_force | Repeated connections to an authentication service. Login outcomes remain unknown. |

Inbound activity from a single lab peer cannot exercise every row. Check visibility and baseline availability before scheduling. Mark unsupported scenarios **untested** separately, including brute force if absent from the lab. Keep every valid attempted run in the table, even if it produces no alert.

## 2. Prepare the laptop

Run PowerShell from the project root. Keep the laptop awake and clocks synchronized. Use the normal configuration for Learning controls only. Check locally with `.\.venv\Scripts\python.exe scripts\learn.py status`. If running, use `.\.venv\Scripts\python.exe scripts\learn.py pause`, wait for draining to finish and confirm paused status and worker exit. Leave inactive Learning off. Do not import or mark lab minutes as normal. Keep all console output private.

For each block, run the following in **each** terminal. Replace `development` with `heldout` for the second block. Use the same local folder in both terminals.

```powershell
$Block = Join-Path $env:LOCALAPPDATA 'NetSentryValidation\development'
$Config = Join-Path $Block 'settings.yaml'
$env:NETSENTRY_V2_MODELS_DIR = Join-Path $Block 'models'
```

Once per block, in the regular terminal, create the fresh folder and local settings copy. If the folder exists, use a new one throughout.

```powershell
New-Item -ItemType Directory -Path $Block -ErrorAction Stop
Copy-Item -LiteralPath .\config\settings.yaml -Destination $Config
```

In that copy set only `database.path` to `monitoring.sqlite` (relative to the YAML folder). Verify monitor-only prevention and unchanged detector settings. Keep the database, labels and reports outside the repository. Do not point these commands at production or the Learning ledger.

1. **Administrator terminal** — run the collector on the lab adapter. Replace the placeholder locally.
   ```powershell
   .\.venv\Scripts\python.exe run_netsentry.py --config $Config --collect --interface "<lab adapter>"
   ```
2. **Regular terminal** — after initialization start the analyzer.
   ```powershell
   .\.venv\Scripts\python.exe run_netsentry.py --config $Config --analyze
   ```
3. Keep both running throughout. Avoid duplicate workers, batch analysis, forecasting commands and enforcement. In a third terminal with the same variables check `.\.venv\Scripts\python.exe run_netsentry.py --config $Config --health` before, during and after the block. Check fresh capture, host and analyzer heartbeats, drops and errors. Discard an interrupted or lossy block under the predeclared rule and repeat in a fresh folder. A silent alert table cannot establish coverage.

## 3. Record times and quiet observation

After warm-up, record the block start. Allow at least 15 minutes of observed quiet before and after the runs. Leave at least 5 minutes between runs and preferably 15 minutes to reduce history carryover. The default general cooldown is 5 minutes. Slow-scan state can persist across gaps. Keep ordinary background activity consistent and log every scenario. Do not include unobserved time.

Use the laptop clock for **actual** starts and ends, including the end of the final quiet period. Use UTC or explicit offsets, to seconds or milliseconds. In PowerShell use `[DateTimeOffset]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'")`. No overlapping runs or blocks. Do not extend runs to catch late alerts.

Save `runs.csv` inside the block folder, or use a UTF-8 `runs.json` array of objects with exactly the same five string fields. Example times below are illustrative. Use `heldout` in the set column for the later block. Include no identifiers or notes.

```csv
scenario,start,end,expected,set
port-scan,2027-01-01T10:15:00Z,2027-01-01T10:16:00Z,port_scan,development
```

After the final health check and block end, stop the collector with Ctrl+C and wait for its queues to drain. Allow the analyzer to finish processing, then stop it with Ctrl+C. Resume Learning only if it was running before testing, after all lab activity ends, with `.\.venv\Scripts\python.exe scripts\learn.py resume` using the original configuration. It runs in the foreground.

## 4. Score each block separately

In the regular terminal substitute the actual block boundaries. For the second command use the later block's variables and labels **after** freezing decisions.

```powershell
.\.venv\Scripts\python.exe scripts\validate_detectors.py --db "$Block\monitoring.sqlite" --runs "$Block\runs.csv" --out "$Block\reports" --development 2027-01-01T10:00:00Z 2027-01-01T10:31:00Z

.\.venv\Scripts\python.exe scripts\validate_detectors.py --db "$Block\monitoring.sqlite" --runs "$Block\runs.csv" --out "$Block\reports" --heldout 2027-01-02T10:00:00Z 2027-01-02T10:31:00Z
```

Each selection produces its own Markdown and CSV pair, named for the set. Existing files are protected. Share only these aggregate reports. D001 and H001 refer to chronological runs within their respective tables.

- Scoring uses the original creation time of active detector notifications. Start is inclusive, end exclusive, with zero tolerance. Withdrawn alerts and forecast-only records are excluded. An escalation of an existing alert creates no extra notification.
- **Detected** requires the expected category. First alert measures any category. First expected measures only the target. Both are seconds since start, or N/A. Other alerts count all wrong-category notifications, including repeats.
- **Quiet FA/h** equals alerts outside all runs in the selected block divided by quiet hours, including the leading and trailing gaps. The quiet row gives seconds, total and category counts. No quiet time yields N/A. This rate assumes uninterrupted observation and genuinely quiet gaps. Delayed notifications can inflate it. Time overlap alone cannot prove causation.
