# NetSentry

NetSentry is an endpoint and network monitoring project. Startup loads typed configuration and initializes SQLite. Live network capture and host telemetry are opt-in.

NetSentry runs only on the monitored (victim) machine. The traffic generator is a separate project deployed only on the attacker VM.

## Windows startup

Use Python 3.12 for a reproducible starting point across Windows, Ubuntu CI and Docker. The repository records the reference version in `.python-version`. In PowerShell at the project root, create a new environment once. Skip the first command if you already have a suitable environment.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe run_netsentry.py
```

With an activated environment, run `python run_netsentry.py` for startup. Use `python -m pytest -q` for the offline suite. The CI workflow runs this suite on Windows and Ubuntu with native firewall tests disabled. To check a single module, use a command such as `python -m pytest -q tests/test_live.py`. See the [Part 1 integration record](./docs/PART1_VERIFICATION.md) for the branch comparison and local verification results.

## Live capture in a VM

On the monitored endpoint, grant the account access to the capture adapter. Windows uses Npcap. With the project environment active, list adapters and start capture on the adapter carrying your test traffic.

```powershell
python -c "from scapy.all import conf; conf.ifaces.show()"
python run_netsentry.py --capture --interface "Ethernet"
```

Use the adapter's Scapy name in place of `Ethernet`. A null interface selects Scapy's default. Set `capture.enabled` to true to capture on startup. Press Ctrl+C to close the listener, commit queued observations and print the counters.

Repeat `--interface` for simultaneous capture. For example, on a monitored laptop with Wi-Fi and a virtual network adapter, run

```powershell
python run_netsentry.py --collect --interface "Wi-Fi" --interface "Ethernet 2"
python run_netsentry.py --health
```

Run the health command in a second terminal. For configured capture, `capture.interface` accepts a comma-separated string. The collector resolves aliases once, refreshes local addresses and retries disconnected links independently. Each adapter has its own bounded queue and transport state. Health rows named `capture:<adapter>` include link state, received and stored packets, ignored non-IP frames, suspected duplicates, malformed input, queue overflow, reconnects and kernel drops. A null driver drop count means unavailable.

Each SQLite row represents one direction of a five-tuple per host, interface and UTC minute. Timestamps are epoch milliseconds. Byte counts use observed on-wire lengths when available. TCP flags are combined across packets. Direction is relative to the interface IPs and can be inbound, outbound, local or unknown. Process ID stays NULL until process attribution exists.

Scapy decodes frames in memory. Only selected fields enter the queue. DNS questions and visible TLS ClientHello server names are normalized. HTTP/1 request paths keep common static route segments and redact other segments. Query strings and fragments are discarded. Encrypted or split application headers can leave fields NULL. A row keeps the last available DNS, HTTP and TLS metadata in capture order.

Each adapter uses a single ordered queue. The shipped configuration allows 4,096 regular observations plus 16,384 extra slots for bursts, up to 20,480 queued observations per adapter. Memory grows with actual use. The writer drains up to 2,048 observations per transaction when a backlog builds. If the queue fills, the collector counts each rejected observation in `queue_drops` and keeps listening.

`capture.queue_capacity` accepts 1 to 5,000 and `capture.burst_reserve` accepts 0 to 32,768. Omitting the reserve in an older configuration preserves the old limit. To enable burst handling there, add `burst_reserve: 16384` under `capture` and restart the collector. Watch `--health` for queue and driver drops independently.

Live capture also updates `connection_sessions` in the same transaction. A session spans minute boundaries. Check `initiator_basis` before treating the first endpoint as the initiator. TCP uses the opening SYN, UDP uses first-observed direction, and midstream TCP remains unknown. Duration measures first through last observed packet. The end reason distinguishes transport closure from a timeout or interrupted observation. See [Part 3 verification and limits](docs/PART3_CAPTURE.md).

Run `python -m pytest tests/test_capture.py -q` for offline checks. For a live check, ping the VM gateway during capture, then stop with Ctrl+C. The following read-only query shows recent flows.

```powershell
python -c "import sqlite3; db=sqlite3.connect('file:data/netsentry.db?mode=ro',uri=True); print(*db.execute('SELECT interface,src_ip,dst_ip,protocol,packet_count,byte_count,direction FROM network_events ORDER BY last_seen_ms DESC LIMIT 5'),sep='\n'); db.close()"
```

## Live host telemetry

With the project environment active, run:

```powershell
python -m pip install "psutil>=6.1,<8"
python run_netsentry.py --host
```

Set `host_collection.enabled` to true to enable polling on startup. The default interval is three seconds, configured by `host_collection.interval_seconds`. To collect both host and network metadata, use `--host --capture`. Ctrl+C drains the queues and prints the committed event counts.

Each cycle records process identity, executable path, RSS and CPU usage when available. The collector leaves the legacy account column empty. CPU percentage uses two samples of the same PID and start time, so a new process initially has NULL CPU. Socket observations include protocol, state and available endpoints. Restricted fields and unknown socket owners remain NULL. Host-wide network counters record cumulative bytes and packets sent and received. The queue holds up to 50,000 events and counts observations dropped on overflow.

Between regular polls, `host_collection.discovery_interval_ms` targets a 500 ms check for new processes and connected sockets. CPU and memory checks are spread across the cycle. In **Processes**, open **Lifecycle** to trace a process to its verified parents. **Applications** and **Process traffic** show directional byte totals. **Attribution** shows coverage, reasons for unresolved flows and freshness of process and socket samples. See [Part 5 verification and limitations](./docs/PART5_ATTRIBUTION.md).

## Split live collection and analysis

For large scans, run collection and analysis in separate processes so analysis does not compete with packet parsing and host sampling for the same Python GIL. Open three terminals in the project directory and use the same configuration/database path in each:

**Terminal 1 — capture and host telemetry**

```powershell
python run_netsentry.py --collect --interface "Ethernet"
```

`--collect` requires `--interface` and runs only capture and host telemetry. Ctrl+C drains both collector queues.

**Terminal 2 — live analysis**

```powershell
python run_netsentry.py --analyze
```

This runs correlation, feature generation, detection and risk scoring. Add `--forecast` to run live forecasting as well. The analyzer initializes the database and schema if needed, and can be stopped or restarted independently; it resumes using the same recent-overlap starting rule as `--live`.

**Terminal 3 — dashboard**

```powershell
python -m streamlit run src\netsentry\dashboard.py --server.address 127.0.0.1
```

Use the existing `--live` option instead when you want the compatible single-process behavior (capture, host telemetry and analysis together), such as for simpler deployments or tests. The split modes cannot be combined with `--live`; `--analyze` also cannot start capture or host sampling.

## Flow and process correlation

Run `python run_netsentry.py --correlate` to reconcile stored observations. To see matches during collection, add `--correlate` to the collector command, for example `python run_netsentry.py --capture --host --interface "Wi-Fi" --correlate`. Live correlation refreshes recent flow buckets. After Ctrl+C, a full pass includes late historical observations. Replaying preserves each flow's correlation ID and can revise its process link when new evidence arrives.

Correlation uses the host, transport protocol, local IP and port, and the peer endpoint. It uses the destination for inbound traffic and the source for outbound and local traffic. Socket observations must agree on PID and process start time. A corresponding process sample must fall inside the flow interval extended by `correlation.window_seconds` on each side. A known flow PID must agree. A wildcard binding or unconnected UDP socket requires a known flow PID. A listening TCP socket alone cannot establish ownership. Ambiguous and unsupported flows get a NULL process link.

One `correlated_events` row represents one directional flow bucket. Its timestamp is the flow's last-seen time and its optional foreign key points to a process sample. `netsentry.correlate.build_sequences(database_path, length, stride=1)` streams full event-count windows in timestamp order, within each host. Unresolved flows remain in the sequence. The CLI uses `forecasting.sequence_length` (default 20) and stride 1.

## Detection and forecasting features

Run `python run_netsentry.py --features` to reconcile saved inputs and persist feature vectors. Combined with collectors, the feature replay runs after shutdown and queue drain. Schedule this batch when collectors are idle on large databases. It uses a single SQLite transaction and preserves vector IDs on replay.

Every correlated flow anchors a vector, including warm-up. The 60-second window includes completed flow buckets with last-seen times in `(anchor - 60s, anchor]`, ordered by network event ID on ties. Packet/byte counts include whole buckets. Unique ports count destination ports. The direction ratio uses outbound and inbound packets. Intervals are gaps between bucket end times in milliseconds. Hosts have separate windows and histories.

Capture now counts SYN-bearing packets (including SYN/ACK), decoded DNS requests and complete DNS replies. It retains normalized DNS question names and their counts. DNS query frequency is requests per second over the configured feature window. Query length is the mean character count across named questions, weighted by occurrence. Response size is mean DNS message bytes, excluding transport headers. Missing historical measurements and undefined divisions use JSON null.

Process features use host observations available by the anchor time. They include the executable, parent PID and available parent name, CPU, RSS and distinct socket endpoints at the latest eligible socket poll. Each numeric baseline reports the mean, population standard deviation and raw deviation from up to 20 preceding host vectors. Sequence features contain the last ten host events (or the available prefix), their types, inter-event gaps and cumulative packet/byte counts starting at the first sequence event.

Live feature passes read the configured network window and seed baselines/sequences from saved vectors and recent flow metadata instead of replaying ten minutes on every pass. On a cold start without saved feature history, baselines warm up as vectors are produced; rules requiring a minimum baseline abstain until enough samples exist.

## Detection

Run `python run_netsentry.py --detect` on saved vectors, or add `--features` to refresh them first. During capture, detection runs after the queues drain. `detection.enabled` opts in at startup. The independent `rules_enabled` and `anomaly_model_enabled` switches select the engines.

Evidence records feature and flow IDs, measurements and thresholds. In **Alerts**, select **Inspect alert** and open **Investigate supporting flows**. Compare the adapter, time, ports, direction, packet and reply counts with the expected application activity. Use the listed IDs in Live Events to inspect process identity. The rule confidence grade describes support for a traffic pattern. It is separate from risk scoring and does not estimate the probability of an attack. See [Part 4 verification and investigation](./docs/PART4_DETECTION.md).

| Rule | Required direction | Meaning |
|---|---|---|
| `port_scan` | inbound or outbound | Short SYN flows reach 12 ports, or at least 3 ports each receive single SYNs from 10 distinct source ports. |
| `slow_scan` | inbound or outbound | One endpoint pair reaches many TCP destination ports over 24 hours with evidence of initiation. |
| `udp_scan` | inbound or outbound | Small UDP datagrams reach many ports after excluding observed responses. |
| `brute_force` | inbound or outbound | Repeated connections to one login service. Short inbound ACK exchanges can also contribute when the opening was missed. |
| `c2_beaconing` | outbound | One process opens small external connections at regular intervals. Recognized health requests lower confidence. |
| `dns_tunneling` | outbound | Distinct high-entropy labels account for a large share of questions to a parent domain. |
| `data_exfiltration` | outbound | Uploads grouped by peer, protocol and observed process exceed baseline and matched response volume. |
| `lateral_movement` | outbound or reverse-confirmed inbound | One process exchanges administrative traffic with several internal peers. Conflicting process identities invalidate a pair. |

Isolation Forest uses at least 64 prior eligible vectors per host. Training and calibration precede the scored window. A model alert needs two disjoint outlying windows with substantial increases in multiple measurements. Cold-start or incomplete vectors can remain unscored. The learned baseline can contain previously undetected abnormal activity.

Replay preserves alert IDs and groups repeat findings by scope over five minutes. Superseded detector alerts retain their evidence with a withdrawn status. To inspect active detection alerts, filter `alerts` by `json_extract(evidence_json,'$[0].source')='netsentry.detect.v1'` and `json_extract(evidence_json,'$[0].state')='active'`.

The slow-scan defaults (24-hour window, 30 distinct ports, six-hour cooldown) remain hand-set heuristics. The detector advances an ordered window per host, adapter, direction and endpoint pair. It excludes return traffic and fast-scan intervals. Live detection and replay use detector-specific scopes for cooldown. Escalation preserves the initial anchor and records the latest stronger observation in `latest_window_ms`.

## Known limitations

- NetSentry is lab-validated only; it is not a substitute for a managed security service.
- Forecasting requires labelled recordings and is experimental.
- Capture and prevention require Windows administrator context where applicable, plus Npcap for Scapy capture.
- Docker only initializes the SQLite database.
- It is designed for one monitored endpoint.
- The API and dashboard require temporary local grants. Keep both on loopback.
- Live SQLite files are plaintext. Windows recovery sets use current-user DPAPI.

## Current status and limitations

- Forecast evaluation currently covers `port_scan` only. The other forecast heads are implemented but have no labelled lab data; the `brute_force` head exists but also has no labelled data yet.
- `credential_stuffing` and `privilege_escalation` have forecast policies but no detector yet; detectors are planned.
- Prevention is outbound-only for C2, exfiltration and lateral movement, and remains monitor-only.
- Isolation Forest runs in batch mode only.

## Configuration

The default file is `config/settings.yaml`. Set the process environment variable `NETSENTRY_CONFIG` to use a different YAML file. An explicit `--config PATH` takes precedence. Relative database paths resolve from the YAML file's directory. The default database is `data/netsentry.db` under the project root. The project ignores generated database files. The Python entry point reads process environment variables directly.

## Storage

Startup creates the schema tables in one transaction. Repeated startup preserves existing rows. Each worker should open its own connection through `database.connect()`. The helper enables foreign keys, commits on success, rolls back on failure and closes the connection. SQLite serializes writes with a bounded lock wait.

At startup, and once per day during collection, retention removes telemetry and its derived records older than 90 days in small transactions. Expired prevention actions are removed from the leaves of their history chains; if a recent action still depends on an older action, its linked alert evidence is retained until the chain expires. Deleted SQLite pages are reused, but the database file is not automatically compacted.

Run `python run_netsentry.py --health` to see database, WAL, shared memory and reusable page sizes in bytes alongside component heartbeats. Retention also logs these sizes. Reusable space is already part of the database file. A WAL file can remain allocated after a successful checkpoint.

### Offline performance checks

Run these from the project root. The historical benchmark opens the input read-only and applies schema changes, replay and integrity checks to an isolated temporary backup. Allow disk space for the copy, indexes, temporary features and WAL. The live benchmark feeds header-only packets to the application queue in memory.

```powershell
python scripts\bench_replay.py --db data\netsentry.db
python scripts\bench_live.py --queue 10000 --rate 1000
python scripts\bench_live.py --queue 12000 --rate 0
python scripts\bench_live.py --queue 12000 --rate 0 --capacity 4096
```

The first command measures correlation, feature generation, the configured detectors and risk scoring. It prints aggregate statistics and SHA-256 fingerprints of the ordered results. The queue checks use the configured total capacity unless `--capacity` overrides it for a comparison. They check stored counts against sessions, bytes and directional totals. Adapter losses require separate capture measurements. See [Part 2 performance results](./docs/PART2_PERFORMANCE.md) and the [Part 3 burst verification](./docs/PART3_CAPTURE.md#burst-fix-verification).

| Table | Purpose |
|---|---|
| `network_events` | Flow metadata and observed traffic counts |
| `traffic_totals` | Trigger-maintained directional packet and byte totals for the dashboard |
| `flow_dns_domains` | Normalized DNS question names and observation counts per flow |
| `process_events` | Process samples (NULL protocol) and TCP/UDP socket observations |
| `process_lifecycle` | Observed births, baseline identities, later discoveries, inferred exits and verified parent links |
| `host_network_counters` | Per-poll host-wide network I/O counters |
| `correlated_events` | Flow owner when supported, decision reason and identity confidence |
| `feature_vectors` | Features for an observation window |
| `forecasts` | Next-event and horizon-risk outputs |
| `alerts` | Detection evidence and severity |
| `actions` | Response requests, approval decisions, execution and rollback history |
| `session_events` | Ordered source-IP stages associated with newly created live alerts |
| `forecasts_v2` | Inference-only session forecast results, including explicit abstentions |
| `host_baseline` | Rebuilt hourly flow, byte, destination-IP and destination-port aggregates |
| `component_heartbeat` | Latest health heartbeat for analyzer and collection components |

## Skeleton batch 1

The live analyzer groups newly created alerts into source-IP sessions (default idle gap: 30 minutes), stores a Forecast v2 result for each new alert, and refreshes hourly host aggregates. Forecast v2 is an inference-only stub: with no registered model it records `not_trained`; no training head is added in this batch. The registry reads versioned `.joblib` files paired with metadata JSON under `data/models_v2` by default; override the directory with `NETSENTRY_V2_MODELS_DIR`.

The slow-scan rule uses SQL over `network_events` (24-hour window, 30 distinct TCP destination ports per source/destination, six-hour cooldown). These are hand-set heuristics, not values derived from data. TCP probe flows in an active fast `port_scan` alert's evidence window do not contribute to the slow count.

Collectors and the live analyzer write heartbeats about every 30 seconds. Check each component's last heartbeat age and `OK`/`STALE` state with:

```powershell
python run_netsentry.py --health
```

Heartbeats older than 120 seconds are reported as `STALE`.

## Forecasting

Run `python run_netsentry.py --forecast` on saved feature vectors. With `--features --forecast`, NetSentry rebuilds vectors first. Each host's latest complete sequence produces up to one next-event forecast and one independent 10-minute probability per trained risk. The forecast time is the last observed event time in milliseconds UTC. Replaying archived inputs produces historical forecasts.

The multiclass random forest learns the next observed flow-event type. Each binary forest learns from complete annotated recordings of that host. Training requires at least 16 historical examples and at least two observed target values per model. Input windows use the configured sequence length (default 20). A gap over 10 minutes resets the sequence. Training outcomes must precede the inference window. Binary models use only recordings completed before that cutoff.

Use `python run_netsentry.py --forecast-labels PATH` with an existing UTF-8 JSON file. The root object contains a `recordings` array. Each recording requires `host_id`, `start_ms`, `end_ms`, `observed_risks` and `events`. Each event contains `at_ms` and `risk`. Intervals for the same host must be disjoint. List a risk under `observed_risks` only when its outcomes were monitored for the entire interval. An empty event list then represents verified negatives for those risks. A positive label means an event occurred strictly after the input and within 600 seconds, including the endpoint.

| Risk | Minimum probability | Distinct signals |
| --- | ---: | ---: |
| port_scan | 60% | 2 |
| c2_beaconing, dns_tunneling, lateral_movement, credential_stuffing, brute_force | 70% | 3 |
| data_exfiltration, privilege_escalation | 75% | 3 |

A probability below the gate yields `below-threshold`. At or above the gate, insufficient evidence yields `watchlist`, and sufficient evidence yields `active`. Only active risks compete for primary. Priority uses 50% probability, 25% base impact, 15% distinct signal strength and 10% asset sensitivity. Configure `forecasting.asset_sensitivity` by host and risk, using `"*"` for a host default. The fallback is 40/100. Current flow telemetry supplies forecast evidence for five risks. The `brute_force`, `credential_stuffing` and `privilege_escalation` forecast policies lack evidence signals for activation. The separate brute-force detection rule can still issue alerts.

Live forecasting discards stale or incomplete sequences and starts a fresh history for that host. Batch replay reports an error so the operator can rebuild features. When a saved model needs refreshing, the live worker rebuilds only that host's training history.

The SQLite `forecasts.details_json` column records the input time, training counts, thresholds, signals, score and primary selection as applicable. Replaying the same inputs preserves IDs. Supplying corrected annotations replaces the labeled results for the scored host anchor and withdraws unsupported heads. Running without annotations leaves previously issued risk forecasts available. Run `python -m pytest tests/test_features.py -k forecast -v` for isolated acceptance checks. For the offline horizon sweep, rule-state ablation, lead-time analysis, and report workflow, see the [Forecast Lab Runbook](./docs/FORECAST_RUNBOOK.md).

## Risk scoring

Run `python run_netsentry.py --risk` to score stored outputs. The CLI also scores after detection or forecasting. A feature vector is the assessment boundary. The inputs are its strongest active rule score (40%), measured Isolation Forest score (30%), and active primary 10-minute forecast probability (30%). Model values are scaled to 0–100. Missing channels are omitted and the available weights are normalized. Next-event, watchlist and below-threshold forecasts do not contribute. Severity bands start at 0 (low), 40 (medium), 70 (high) and 90 (critical).

The original detection alert IDs retain their evidence, final score, severity and explanation. A forecast-only anchor gets one alert linked to its primary forecast. Each assessment records its contributing IDs, values and effective weights in `alerts.evidence_json`. Scoring historical inputs describes risk at their observation time. Run `python -m pytest tests/test_detect.py -k risk -v` for the risk checks.

## Prevention

Open **Actions** or run `python run_netsentry.py --prevention report` for a read-only audit, policy preview and incident recommendations. Use `python run_netsentry.py --prevention emergency-stop` to latch prevention off and request cleanup of owned controls. Check for outstanding removals. See [Part 18 safety controls and verification](./docs/PART18_ADAPTIVE_PREVENTION.md) before releasing the stop or enabling enforcement.

Start the local policy worker with `python run_netsentry.py --prevention watch`. It reads committed risk assessments, reloads policy and checks leases every three seconds. Capture and scoring can run in a separate terminal. For one pass that only records decisions, use `python run_netsentry.py --prevention decide`. Its output lists the new request IDs.

| Operator task | CLI arguments after `run_netsentry.py` |
| --- | --- |
| Inspect the full chain | `--prevention audit --request-id ID` |
| Approve or deny | `--prevention approve --request-id ID` or `--prevention deny --request-id ID` |
| Execute an approved request and wait for cleanup | `--prevention execute --request-id ID` |
| Roll back immediately | `--prevention rollback --request-id ID` |

Monitor-only records observations with their actual severity. Soft mode temporarily restricts one observed connection using its protocol, local IP and port, and remote IP and port. Hard mode blocks the remote service across local source ports. Both use dedicated outbound Windows Firewall rules on the originating host. Eligible inputs are recent, high or critical detections of beaconing, exfiltration or lateral movement with an attributable outbound flow. Other assessments stay under observation.

Hard blocks always require manual approval. Soft auto-approval requires `require_approval: false`, an explicit low-impact IP in `auto_approve_peers`, and a matching active primary forecast of at least 85%. Treat write access to the SQLite database and policy configuration as local operator access. Native changes require Windows administrator privileges.

Requests expire after five minutes or ten minutes from the original observation, whichever comes first. The watcher reconciles outstanding operations and removes expired or invalidated controls. The standalone execute command also supervises its own lease. Following an abrupt termination, restart the watcher to recover any remaining controls. SQLite `actions` contains linked, append-only decisions, actors, approvals, execution outcomes and rollback results.

Run `python -m pytest tests/test_detect.py -k prevention -v` for the lifecycle tests. The two native Windows cases are opt-in. To exercise both real Firewall scopes and their removal against a documentation-only IP, set `$env:NETSENTRY_NATIVE_TEST='1'` in an administrator PowerShell and run the same test command.

## HTTP API

From the project root, initialize SQLite with `python run_netsentry.py`. Start the local API with `python -m uvicorn netsentry.api:app --app-dir src --host 127.0.0.1 --port 8000`. All routes including schema and docs require a bearer grant. See [local access and recovery](./docs/PART21_HARDENING.md) for PowerShell examples. The API uses the same YAML configuration, including the `NETSENTRY_CONFIG` override. A missing or unavailable database returns HTTP 503 after authentication.

| GET endpoint | Response |
| --- | --- |
| `/api/health` | Database readiness and latest recorded flow time |
| `/api/dashboard/live` or `/api/dashboard` | Overview metrics, ten latest flows, latest active alert and current primary forecast |
| `/api/events`, `/api/events/{event_id}` | Flow metadata and matched process identity when known |
| `/api/connections` | Recent TCP and UDP sessions, observed direction, handshake, duration, direction counts and ending |
| `/api/alerts`, `/api/alerts/{alert_id}` | Alert severity, explanation and evidence. The list accepts `state=active`, `withdrawn` or `all` |
| `/api/forecasts` | Recorded predictions, optionally filtered by `kind=next_event` or `horizon_risk` |
| `/api/forecasts/next-event`, `/api/forecasts/horizon` | Latest next-event prediction (optional `host_id`) and unexpired horizon forecasts |
| `/api/actions` | Prevention audit history, optionally filtered by `alert_id` |

List endpoints use `limit` (1–200, default 50) and `offset` (default 0). Times are Unix milliseconds. Dashboard packet rate is the total for the last **completed UTC minute**. Active flows are distinct directional connections seen during the trailing 60 seconds. Active forecasts are unexpired, active horizon risks from each host's latest forecast batch. Action requests count the roots of audit chains. Operator actions use the local prevention CLI.

## Streamlit dashboard

Generate a temporary code locally with `python scripts/operations.py issue --role viewer`. Use `--role operator` for the ML Training Center or alert feedback. Enter the code on the local sign-in screen. See the [Part 21 guide](./docs/PART21_HARDENING.md) for expiry, revocation, background operation, integrity checks and restore procedures.

Open **ML Training Center** to check dataset readiness, run bounded development comparisons, inspect confusion matrices, download reports and review model health. Use the [Part 19 operator guide](./docs/PART19_TRAINING_CENTER.md) for session evidence, independent evaluation, explicit approval, deployment and rollback.

From the project directory, start the local dashboard with the same virtual environment as the collectors.

```powershell
.\.venv\Scripts\python.exe -m streamlit run src\netsentry\dashboard.py --server.address 127.0.0.1
```

Open [NetSentry](http://127.0.0.1:8501). Home prefers Learning when it has a fresh adapter heartbeat. Select Primary for the main database. Home refreshes the ten newest flow buckets every two seconds. All adapters shows changes in committed packet totals over the last minute, starting after two samples. Selecting one adapter shows minute totals over the last hour. Filters leave capture settings unchanged.

Use **System Health** to check heartbeat freshness, queue pressure, packet loss, process attribution and storage before starting another worker. The [Part 20 console guide](./docs/PART20_DASHBOARD.md) covers investigation, local feedback, historical activity, risk reconstruction and report downloads. All displayed observation times are UTC.

### Part 21 · Monitoring interruptions

**Home** and **System Health** check the passive workers independently of the selected traffic source. The command `python run_netsentry.py --health` prints the same monitoring status, 24-hour coverage, up to 20 recent learning gaps and the configured disk reserve. It leaves the database schema unchanged. The health download includes these measurements. A successful command means the check ran. Inspect the `alerts` list and each worker's status to determine coverage.

Learning reports a stale sample after 30 seconds. A healthy sample also requires a successful adapter heartbeat from the same session within 15 seconds. Endpoint becomes stale after the greater of one minute or three polling intervals. Timestamps in the future indicate a clock error. Intentional pauses and stops are separate states. Disk space is measured on the learning volume against `learning.reserve_mb`.

Coverage uses observed milliseconds in the 24 hours ending at the last UTC minute boundary. Complete minutes require successful analysis, full observation and no quality issue. The recent gap list is independent of this window. A current interruption can appear as stale until the next session records the restart gap. The dashboard shows local warnings while open. This check installs no service or automatic login task and sends no external notifications.

### Part 22 · Research evaluation

Use the [evaluation guide](./docs/PART22_EVALUATION.md) to compare detection methods on the same minutes, check warning calibration and lead time, audit prevention outcomes and benchmark the local pipeline. The command `python -m training.research run --help` lists required source files and registered versions. Each run writes an aggregate HTML report, JSON measurements and checksums under `data/reports/`. The lab forecast test split stays reserved.

### Part 23 · Additional attack indicators

Open **Endpoint → Additional attack indicators** or run `python scripts/indicators.py status`. The current-session supervisor checks twelve metadata patterns every 30 seconds while monitoring is running. These prompts are for review only. The [indicator guide](./docs/PART23_INDICATORS.md) explains which evidence each check needs, visibility gaps and common benign explanations.

### Part 24 · Network inspection

Open **Endpoint → Network inspection** for live protocol counts, port hints, sequence coverage, inspection drops and signature previews. With passive monitoring running, `python scripts/inspect_network.py watch` attaches an independent metadata inspector for the current session. Use `python scripts/inspect_network.py stored` to analyze existing Learning records. See the [inspection guide](./docs/PART24_INSPECTION.md) for the rule format, trusted releases, verification results and privacy boundaries.

### Part 25 · Fleet research and network score explanations

Open **Fleet** to check device freshness, indicator coverage, shared contacts and simultaneous upload changes. With the local supervisor running, use `python scripts/fleet.py watch` for current-session sync. **ML Anomalies → Network score explanation** shows how each activity count changes the forest score. The [fleet guide](./docs/PART25_RESEARCH.md) covers offline enrollment, counter-only adapters, trust checks, performance measurements and the remaining field tests.

### Part 26 · Final report and viva

Read the [20-page project report](./docs/NetSentry-Report.pdf), review the [editable text and diagrams](./docs/PART26_SUBMISSION.md) or rehearse with the [Hinglish viva guide](./docs/PART26_VIVA.md). The report distinguishes development replay, owner-reviewed normal activity and isolated capacity tests. Its installation and operator guides start on page 17.

The [research manuscript draft](./docs/PART26_PAPER.md) examines the tradeoff between forecast confirmation and recall on one historical recording group.

## Passive learning on the monitored laptop

Choose a single adapter under `learning.interface` in `config/settings.yaml` (default `Wi-Fi`). With the virtual environment active, run `python scripts/learn.py start`. In a second terminal use `python scripts/learn.py status` or `python scripts/learn.py pause`. To continue after a pause or restart, run `python scripts/learn.py resume`. No login task is installed.

The Learning page reads its own database beside the configured database, under `learning/learning.db`. Only independently reviewed, complete, unflagged minutes with traffic qualify for normal training export. See [Part 7 learning and false-alarm checks](./docs/PART7_LEARNING.md) for review commands, scope and measured limitations.

## Unified Dataset Manager

From the activated environment, use `python scripts/datasets.py list` to inspect local versions. The Datasets dashboard page shows coverage, exclusions, class counts and time overlap. The [Part 8 runbook](./docs/PART8_DATASETS.md) covers source validation, registration, reviewed learning imports and isolated train, validation and test exports. The existing forecast pipeline continues to use its original feature anchors.

## Long-term behavioural memory

The passive learning collector also maintains [Part 9 behavioural memory](./docs/PART9_MEMORY.md). Open **Memory** in the dashboard or run `python scripts/learn.py memory` in the active environment. Use `--scope application`, `process`, `user`, `destination` or `app_destination` for a narrower comparison. Reference statistics use earlier trusted minutes and reflect current review decisions. Observations alone cannot label normal activity.

## Windows endpoint monitoring

Run `python scripts/endpoint.py start` from the activated environment to observe available Windows logs and selected metadata during the current login. Use `python scripts/endpoint.py status` or the **Endpoint** dashboard page to check source visibility. Run `python scripts/endpoint.py stop` to stop only this observer. Network learning runs independently. The [Part 10 runbook](./docs/PART10_ENDPOINT.md) covers permissions, manual checks, event coverage and verified limitations.

## Offline forecast evaluation

Use `python training\run_evaluation.py --db PATH --labels PATH --out FOLDER` for a chronological horizon sweep on an existing recordings JSON. Add `--with-rule-state` to include the causal rule-state ablation. To convert per-run metadata and produce a complete report from a read-only database copy, follow the [Forecast Lab Runbook](./docs/FORECAST_RUNBOOK.md) and run `python scripts\run_forecast_pipeline.py`.

See the [22 December verification](./docs/VERIFICATION_2026-12-22.md) for the measured port-scan results and the timing baseline comparison.

## Offline CIC-IDS2017 rule evaluation

`python scripts\eval_rules_on_cicids.py --help` lists the options. This Windows lab script reads `C:\datasets\analysis_out\flows_normalized.csv` and the original source CSV files referenced by those rows. Keep the original files and line numbering intact. The script evaluates rules for one monitored dataset host.

The default `--flag-mode strict` uses recorded counts. `--flag-mode inferred` also estimates missing SYN flags from flow metadata. Report these modes separately. Both are approximations. A row limit from `--max-rows` is useful only for a smoke check.

Use a new `--work-db` path outside the repository. Set `--input` to override the normalized CSV path and `--report-dir` to keep each run separate. The default work databases and reports go to `C:\datasets\eval`. The script refuses an existing database or either existing report for the selected mode. A completed run has `eval_run.stage='complete'` and a CSV fingerprint. An interrupted run can have all feature vectors and no committed alerts.

Follow [Part 6 verification](./docs/PART6_CICIDS.md) to run both modes and check the three original exports, minute buckets, labels, alerts and CSV reports independently with `scripts/validate_cicids.py`. For isolated regression tests, run `python -m pytest -q tests/test_eval_rules_on_cicids.py tests/test_cicids_validation.py`.

## Docker

Run `docker compose run --rm netsentry` to initialize the database in the named volume. The container exits after initialization.

## Manual acceptance check

Run startup twice and confirm both runs report the same database path. To inspect the default database on Windows after startup, use:

```powershell
.\.venv\Scripts\python.exe -c "import sqlite3; db = sqlite3.connect('file:data/netsentry.db?mode=ro', uri=True); print([r[0] for r in db.execute('SELECT name FROM sqlite_schema WHERE type=? ORDER BY name', ('table',))]); db.close()"
```
