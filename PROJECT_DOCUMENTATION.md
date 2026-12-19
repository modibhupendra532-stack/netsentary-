# NetSentry Project Documentation

## 1. What the project does and the problem it solves

NetSentry is a local, victim-side endpoint and network monitoring system. It captures network flow metadata, process and socket samples, correlates flows with process activity, calculates features, runs detection and forecasting models, combines evidence into a risk score, and can prepare or apply temporary Windows Firewall controls. It is intended for the monitored Windows endpoint; the accompanying traffic generator belongs on a separate attacker VM.

The project addresses the gap between packet collection and actionable, explainable endpoint security observations. It converts packets into five-tuple flow buckets, persists only selected metadata, flags patterns such as scans and beaconing, forecasts likely next events or attack risk, exposes findings through HTTP and Streamlit, and uses an append-only local policy audit for prevention. Packet payloads are not intentionally stored. The main capture implementation rejects `store_payload=True` and flow storage stores only the fields described in `src/netsentry/capture.py`, `src/netsentry/storage.py`, and `config/settings.yaml`.

This is a lab/experimental system, not a managed security service. Some native enforcement, real capture, and real Windows Firewall validation are opt-in or environment-dependent. See the limitations in `README.md`, `docs/FORECAST_RUNBOOK.md`, `src/netsentry/prevention.py`, and `src/netsentry/capture.py`.

## 2. Tech stack, structure, install, and run commands

### Tech stack

- Python 3.10+ in project instructions; CI uses Python 3.12. Docker uses Python 3.12.
- SQLite and WAL mode.
- FastAPI, Pydantic, Uvicorn, and HTTPX for the API.
- Streamlit and Altair/Pandas for the dashboard.
- Scapy for passive packet capture.
- psutil for host/process/socket/network telemetry.
- scikit-learn and joblib for Isolation Forest and random-forest models.
- PyYAML for typed configuration.
- pytest for tests.

The exact dependencies are in `requirements.txt`; the Docker image is defined in `Dockerfile` and `docker-compose.yml`.

### Important folder and file structure

- `run_netsentry.py` - main CLI entry point and process-mode orchestrator.
- `run_evaluation.py` - small offline evaluation entry point.
- `config/settings.yaml` - application, database, capture, host, correlation, detection, forecast, risk, prevention, dashboard, and logging settings.
- `src/netsentry/__init__.py` - package marker; its contents were not needed for runtime behavior and should be treated as UNVERIFIED for public exports.
- `src/netsentry/settings.py` - loads and validates typed YAML settings.
- `src/netsentry/tuning.py` - defaults and validation for detector thresholds and score scaling.
- `src/netsentry/database.py` - SQLite schema, migrations, WAL setup, connection helpers, and write locking.
- `src/netsentry/storage.py` - flow, process, counter, detection-alert persistence.
- `src/netsentry/capture.py` - Scapy capture, metadata sanitization, callback queue, and packet writer.
- `src/netsentry/host.py` - psutil process, socket, and host counter collection.
- `src/netsentry/correlate.py` - flow/process correlation and event sequence construction.
- `src/netsentry/features.py` - network, DNS, process, baseline, and sequence feature vectors.
- `src/netsentry/detect.py` - rule detectors, live detector, Isolation Forest, and alert reconciliation.
- `src/netsentry/severity.py` - 0-100-to-low/medium/high/critical mapping.
- `src/netsentry/forecast.py` - random-forest next-event and horizon-risk forecasting.
- `src/netsentry/risk.py` - combined rule/anomaly/forecast risk scoring.
- `src/netsentry/prevention.py` - monitor/soft/hard policy planning, audit, approval, execution, rollback, and Windows Firewall integration.
- `src/netsentry/live.py` - live correlation/features/detection/forecast worker loops.
- `src/netsentry/maintenance.py` - 90-day retention.
- `src/netsentry/api.py` - read-only FastAPI endpoints and dashboard snapshots.
- `src/netsentry/dashboard.py` - eight-page Streamlit dashboard.
- `training/build_dataset.py` - chronological per-risk training/test dataset construction.
- `training/evaluate_models.py` - model and baseline metrics.
- `training/train_models.py` - save horizon/risk Random Forest model pairs.
- `training/make_recordings.py` - convert external run metadata and ground truth to recordings.
- `training/lead_time.py` - lead-time and warning evaluation.
- `training/rule_state.py` - rule-state ablation and persistence features.
- `training/time_since_last_event.py` - schedule baseline.
- `training/run_evaluation.py` - explicit-horizon offline evaluation.
- `scripts/run_forecast_pipeline.py` - isolated DB-copy, conversion, correlation, feature, detection, and evaluation pipeline.
- `scripts/bench_live.py` - synthetic live-pipeline benchmark.
- `scripts/measure_live.py` - timing and process-resource measurement.
- `tests/` - pytest suite.
- `docs/FORECAST_RUNBOOK.md` - real/recorded lab workflow.
- `Dockerfile` and `docker-compose.yml` - Python container and initialization-only compose service.
- `data/`, `config/data/models/` - runtime SQLite databases and saved model artifacts.
- `README.md` - operator and command documentation.
- `AGENTS.md` - repository-specific instructions; it was read as repository guidance rather than runtime code.

### Exact installation commands

Create and activate an environment, then install dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The project README also supports using an existing environment interpreter directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

The Docker-only initialization path is:

```powershell
docker compose run --rm netsentry
```

Docker initializes the configured SQLite database and exits; it does not run live capture or an API/dashboard service.

### Exact startup and analysis commands

Initialize the schema and run startup:

```powershell
python run_netsentry.py
```

Capture on a selected adapter:

```powershell
python -m pip install "scapy>=2.6,<3"
python -c "from scapy.all import conf; conf.ifaces.show()"
python run_netsentry.py --capture --interface "Ethernet"
```

Host telemetry:

```powershell
python -m pip install "psutil>=6.1,<8"
python run_netsentry.py --host
```

Combined single-process live mode:

```powershell
python run_netsentry.py --live --capture --host --interface "Ethernet"
```

Split capture/host collection and analysis:

```powershell
# Terminal 1
python run_netsentry.py --collect --interface "Ethernet"

# Terminal 2
python run_netsentry.py --analyze
python run_netsentry.py --analyze --forecast
python run_netsentry.py --analyze --forecast-labels C:\lab\recordings.json

# Terminal 3
python -m streamlit run src\netsentry\dashboard.py --server.address 127.0.0.1
```

Batch stages:

```powershell
python run_netsentry.py --correlate
python run_netsentry.py --features
python run_netsentry.py --detect
python run_netsentry.py --forecast
python run_netsentry.py --forecast-labels C:\lab\recordings.json
python run_netsentry.py --risk
python run_netsentry.py --features --detect --forecast --risk
```

API:

```powershell
python -m uvicorn netsentry.api:app --app-dir src --host 127.0.0.1 --port 8000
```

Dashboard:

```powershell
python -m streamlit run src\netsentry\dashboard.py --server.address 127.0.0.1
```

Dashboard URL: `http://127.0.0.1:8501`.

Offline evaluation:

```powershell
python run_evaluation.py --db data\netsentry.db --labels C:\lab\recordings.json --out C:\lab\evaluation
python training\run_evaluation.py --db data\netsentry.db --labels C:\lab\recordings.json --out C:\lab\evaluation
python scripts\run_forecast_pipeline.py --db data\netsentry.db --metadata-dir C:\lab\run-metadata --ground-truth-dir C:\lab\ground-truth --host-id windows-endpoint --out C:\lab\reports\forecast-rounds
```

Tests:

```powershell
python -m pytest -q
python -m pytest tests/test_capture.py -q
```

Configuration precedence is `--config`, then `NETSENTRY_CONFIG`, then `config/settings.yaml`. Relative database paths are resolved against the YAML file's directory. The implementation is in `src/netsentry/settings.py` and `run_netsentry.py`.

## 3. One packet: capture to dashboard

The normal flow is `run_netsentry.py -> Scapy capture -> capture queue -> SQLite -> correlation -> feature vectors -> detection/forecast/risk -> alerts/forecasts -> API or dashboard`.

1. **Start the CLI.** `run_netsentry.py:main()` loads YAML through `load_settings()`, configures thresholds through `tuning.configure()`, initializes SQLite through `initialize_database()`, and purges expired records through `purge_expired()`.
2. **Choose live or batch mode.** `_parse_args()` enforces process-mode combinations. `_run_collect()` starts capture and host collection; `_run_analyze()` starts live retention/alert/forecast loops.
3. **Resolve the adapter.** `_interface()` in `src/netsentry/capture.py` uses the configured Scapy adapter name or `conf.iface`.
4. **Open the packet listener.** `run_capture()` creates an `_Inbox`, a separate SQLite writer, and a Scapy listener.
5. **Deliver one packet.** Scapy calls `_Inbox.receive(packet)`. `_observation(packet, local_ips)` identifies outer IP/IPv6 layer, source/destination, direction, transport protocol, ports, TCP flags, and on-wire length.
6. **Decode limited application metadata.** `_observation()` calls `_http_request()` for HTTP/1 request metadata, `_tls_name()` for complete cleartext ClientHello SNI, and `_hostname()` for bounded DNS names. It does not store the packet body. `_http_request()` redacts unknown route segments and removes query/fragment data.
7. **Count packet metadata.** `_observation()` sets SYN count, DNS query count, DNS response count and DNS response size. Malformed values are counted in `CaptureStats.malformed_packets`.
8. **Queue the immutable observation.** `_Inbox.receive()` calls `queue.put_nowait()`. A full queue drops the newest observation and increments `queue_drops`; the queue writer is separate.
9. **Batch writes.** `_write_flows()` batches up to 256 observations and calls `store_observations()` in `src/netsentry/storage.py`.
10. **Aggregate a flow.** `store_observations()` uses `network_events` upsert keyed by host, interface, five-tuple, protocol and UTC minute. It sums packet/byte counts and updates flags/DNS/HTTP/TLS metadata. DNS names are stored separately in `flow_dns_domains`.
11. **Maintain dashboard totals.** The insert/update/delete triggers in `initialize_database()` keep `traffic_totals` current.
12. **Correlate flow and process evidence.** Live `follow_alerts()` calls `live_pass()`, then `correlate_events()` in `src/netsentry/correlate.py` calls `match_process()`. Batch `--correlate` performs a full replay. A matching socket/process row creates `correlated_events`; insufficient or conflicting evidence leaves `process_event_id=NULL`.
13. **Build a feature vector.** `build_feature_vectors()` in `src/netsentry/features.py` anchors one vector to a completed correlated flow. `_network_dns()` aggregates a 60-second host/interface window. `_process()` adds eligible process/socket facts. `_baselines_reference()` compares up to 20 prior host metrics. `_sequence()` keeps up to ten host event types and cumulative counts. `_persist()` inserts or updates `feature_vectors`.
14. **Run live or batch rule detection.** `run_live_detection()` or `run_detection()` in `src/netsentry/detect.py` evaluates the vector history and writes evidence-backed `alerts` rows.
15. **Score the alert.** `run_risk_scoring()` in `src/netsentry/risk.py` reads active detector and active primary forecast signals, normalizes available weight channels, and updates or creates the alert.
16. **Run forecasting.** `run_forecasting()` in `src/netsentry/forecast.py` builds sequence anchors and trains/loads Random Forest models. It stores next-event and horizon-risk rows in `forecasts`; live forecasting is retriggered by `follow_forecasts()` in `src/netsentry/live.py`.
17. **Apply risk policy.** `plan()` in `src/netsentry/prevention.py` reads risk-appended alerts and can create append-only `actions` rows. `watch`, `approve`, `execute`, and `rollback` manage that chain.
18. **Serve the data.** `create_app()` in `src/netsentry/api.py` provides read-only JSON endpoints. `main()` in `src/netsentry/dashboard.py` opens the SQLite database, calls `overview()` and other page functions, and refreshes fragments.

If capture is stopped, `_capture()` prints stored packets, queue drops and malformed packet counts. Both capture and host collectors attempt to drain their queues before their workers finish.

## 4. Everything built so far

### Capture and host collection

- **Network capture:** passive Scapy capture in `src/netsentry/capture.py`. It supports TCP, UDP, ICMP, ICMPv6 and IPv4/IPv6 outer packets. It records five-tuple, on-wire length, minute aggregation, direction, TCP SYN/ACK flags, normalized DNS questions, HTTP/1 method/path, and TLS SNI when visible.
- **Privacy:** `CaptureSettings.store_payload` rejects true values. `_http_request()` removes query strings/fragments and replaces unknown route segments. `_hostname()` limits DNS names to valid ASCII labels.
- **Queue:** capture queue defaults to 4096 and settings enforce 1-5000. The newest packet is dropped on overflow.
- **Shutdown:** `_write_flows()` drains its queue and `_capture()` reports stored packets, queue drops and malformed packet counts.
- **Host telemetry:** `_Sampler.poll()` in `src/netsentry/host.py` polls psutil every 3 seconds by default. It records process PID/start/parent/name/executable/user/RSS/CPU; Internet sockets; and cumulative host packet/byte counters. CPU requires two samples of the same PID and start time.
- **Host queue:** capacity is 50,000 events in `host.py`; overflow drops newest observations and increments `HostStats.queue_drops`.

### Flow correlation

- Implemented in `src/netsentry/correlate.py`.
- Supports TCP and UDP directions `inbound`, `outbound`, and `local`.
- Uses host, protocol, local IP/port, peer IP/port, socket state, process PID/start time and ±configured window seconds.
- TCP listening, TIME_WAIT, CLOSE and related states cannot establish ownership.
- UDP peerless/wildcard sockets require independent flow PID evidence.
- Ambiguous/conflicting/unsupported owners become `NULL`.
- Replay preserves correlation row IDs and can revise process links.
- `build_sequences()` streams host-local full overlapping sequences of configured length, including unresolved flows.

### Features

- Implemented in `src/netsentry/features.py`; feature vectors use `SCHEMA_VERSION=1`.
- Trailing network window is 60 seconds.
- Network fields include packet/byte count, unique destinations/ports, SYN count, DNS queries, outbound/inbound packets and ratio, interval count/min/max/mean/population standard deviation.
- DNS fields include query count, queries/second, unique domain count, mean query length, response count/bytes and mean response bytes.
- Process fields include PID/start/name/executable/parent PID/parent name/CPU/RSS/distinct latest socket endpoints.
- Baselines use up to 20 preceding host vectors and include sample count, mean, population standard deviation and raw deviation.
- Sequence contains up to ten host events, event types, inter-event gaps and cumulative packet/byte counts.
- Missing/undefined values use JSON null. Live passes seed from saved vector history to avoid replaying the whole database.

### Detection rules

The default detector thresholds come from `src/netsentry/tuning.py` and `config/settings.yaml`. A rule score starts at `base_score` at one times the threshold and rises to `max_score` at eight times or more using log2 strength divided by 3.

| Rule | Required observations and thresholds | Scope/file |
|---|---|---|
| Port scan | TCP, inbound or outbound. At least 12 distinct ports. Strict SYN probes <=4 packets and <=512 bytes, or completed probes <=8 packets and <=4096 bytes. | `_scan()` in `src/netsentry/detect.py`; defaults in `src/netsentry/tuning.py` |
| UDP scan | UDP, inbound or outbound. At least 12 ports, each <=4 packets and <=512 bytes. | `_udp_scan()` in `src/netsentry/detect.py` |
| Brute force | TCP to configured login/service port, inbound or outbound. At least 15 unique source ports/attempts and bucket <=8192 bytes. Default ports: 21,22,23,25,110,143,445,1433,3306,3389,5432,5900,5985,5986. | `_brute()` in `src/netsentry/detect.py` |
| C2 beaconing | Outbound external TCP SYN, attributable process, at least 6 sessions. Mean interval 5-180 seconds, coefficient of variation <=0.12, each session <=2048 bytes, and unique source ports. | `_beacon()` in `src/netsentry/detect.py` |
| DNS tunneling | Outbound, at least 16 queries; qualifying first label >=24 chars and Shannon entropy >=3.2; at least 12 distinct labels and distinct/total >=0.65; groups by parent domain. | `_dns()` in `src/netsentry/detect.py` |
| Data exfiltration | Outbound external TCP/UDP, at least 12 baseline samples. Minimum 8 MiB, 4x baseline mean, mean+6x population baseline std, and outbound at least 8x inbound peer bytes. | `_exfil()` in `src/netsentry/detect.py` |
| Lateral movement | TCP administrative traffic on ports 22,135,139,445,3389,5985,5986. It requires at least four confirmed internal peers and attributable process evidence. | `_lateral()` in `src/netsentry/detect.py` |

`_rules()` also has live indexed scan acceleration for inbound traffic, but `_rules_reference()` remains the full reference implementation. Cooldown and history are 300 and 900 seconds by default.

### Isolation Forest anomaly model

Implemented in `_Forest` in `src/netsentry/detect.py`.

- Uses host-local Isolation Forest with 64 estimated trees, `max_samples=min(128, train_size)`, `contamination="auto"`, random state 19 and n_jobs 1.
- Replays at least 64 prior eligible vectors before fit.
- Calibration uses 25% of reference data, minimum 16 rows.
- Cutoff is at least 0.60 and the 95th percentile of held-out negative absolute Isolation Forest score.
- It measures packet count, byte count, unique destinations, unique ports, outbound packets and inbound packets.
- `value > max(reference_max*1.5, reference_max+axis_minimum)` is required for at least two axes.
- `model_scored` increments only when a finite model is available.
- Two disjoint outlying windows are required before an alert. The implementation does not deduplicate a second outlier occurring inside the first feature window.
- Base score is 55 and only a normal/absolute Isolation Forest score is stored as the `isolation_score`.

### Alert reconciliation

`reconcile_detection_alerts()` in `src/netsentry/storage.py` preserves IDs across replay. Repeat findings are grouped per detector and scope during a 5-minute cooldown in batch/live detection. Growing alerts retain an earlier feature anchor but increase score/evidence; withdrawn batch replay rows retain evidence and receive state `withdrawn`. Live detection inserts/escalates but does not withdraw.

### Forecasting

Implemented in `src/netsentry/forecast.py`.

- Multiclass Random Forest predicts the next flow event type. It uses sequence windows of 20 events by default and a 600-second horizon.
- Next-event examples come from adjacent feature anchors no more than 10 minutes apart and use cutoff-boundary checks.
- Binary horizon models use complete annotated recordings. Training needs at least 16 examples and at least two observed target values.
- Evidence gates in `POLICIES` are: port scan 60% and 2 distinct signal families; C2/DNS/lateral/credential 70% and 3; exfil/privilege 75% and 3.
- Status is `below-threshold`, `watchlist` or `active`. Priority is 50% probability +25% base impact +15% distinct-signal strength +10% asset sensitivity.
- Base impacts are 45 port scan, 70 C2, 70 DNS, 95 exfil, 85 lateral, 75 credential stuffing and 90 privilege escalation.
- Sensitivity defaults to 40 and can be configured per host/risk or with `*`.
- Forecast details include current anchor time, training count, signals, probability gates, priority score and primary flag.
- The multiclass and binary models use 96 trees, minimum leaf size 2, random state 42 and n_jobs 1.
- Saved models are `.joblib` pairs plus JSON metadata under `data/models` or the configured model directory.
- Retraining/reload is controlled by labels, age, sklearn version, schema/model version and SHA-256 metadata.
- A gap over 600 seconds resets the live event sequence.

### Hardcoded or absent forecasting evidence

Credential stuffing and privilege escalation exist in `POLICIES`, but `_evidence()` in `forecast.py` defines no credential or privilege signal families and the current detection module also does not produce these risks. They may receive a model result but cannot normally become `active` through the current evidence gate. This is incomplete/hardcoded by absence rather than a configured rule.

### Risk scoring

Implemented in `src/netsentry/risk.py`.

- `calculate_risk()` combines the strongest active rule score/100, Isolation Forest score/1 and active primary forecast probability/1.
- Default weights are rule 40, anomaly 30 and forecast 30.
- Missing channels are omitted and remaining configured weights are renormalized.
- Severity is low <40, medium >=40, high >=70 and critical >=90.
- Detection alerts keep original IDs/evidence and receive composite evidence; forecast-only anchors create one forecast-linked alert.
- Replay preserves IDs and withdraws forecast-only/risk evidence no longer supported.

### Prevention

Implemented in `src/netsentry/prevention.py`.

- Policy modes are `monitor-only`, `soft`, and `hard`; monitor-only is the default.
- Eligible alerts must be recent (younger than 10 minutes), high/critical, outbound TCP/UDP, with a matching supported detected detector and attributable flow.
- Supported detectors are C2 beaconing, exfiltration and lateral movement.
- Monitor-only records an `observed` action.
- Soft restricts one observed connection by protocol, local IP/port and remote IP/port.
- Hard blocks the remote service across local source ports.
- Hard mode always requires manual approval.
- Soft unattended approval requires `require_approval=false`, a peer in `auto_approve_peers`, a matching active primary forecast for the same detector, >=85% probability, and matching anchor time.
- Requests expire at the earlier of 5 minutes from decision or 10 minutes from observation.
- Native enforcement uses dedicated `NetSentry-*` Windows Firewall rules in PersistentStore/ActiveStore and verifies resulting state.
- Native changes require Windows administrator privileges and are opt-in for tests.
- `reconcile()` recovers interrupted applying/reverting operations, cancels stale/changed approvals and removes expired/invalid controls.

### Database

SQLite uses WAL and normal synchronous mode in `src/netsentry/database.py`. It provides foreign-key enforcement and bounded 10-second connections. Startup creates/migrates all tables in an immediate transaction.

| Table | Purpose |
|---|---|
| `network_events` | minute-bucket directional flow metadata and packet/byte counters |
| `traffic_totals` | trigger-maintained dashboard directional totals |
| `flow_dns_domains` | normalized DNS names and counts per flow |
| `process_events` | process samples and TCP/UDP socket observations |
| `host_network_counters` | cumulative host I/O poll values |
| `correlated_events` | one decision link per network flow |
| `feature_vectors` | versioned feature JSON |
| `forecasts` | next-event and horizon predictions; `details_json` is added through migration |
| `alerts` | detector/risk evidence, score and severity |
| `actions` | append-only prevention requests and state transitions |

Retention in `src/netsentry/maintenance.py` prunes records older than 90 days in 500-row batches. It removes expired action leaves, then alerts/forecasts/features/correlation/network/process/counter records while preserving recent action chains and linked evidence.

### HTTP API

Implemented in `src/netsentry/api.py`.

- `/api/health` validates read views and reports latest flow time.
- `/api/events` and `/api/events/{event_id}` return flow/process views.
- `/api/alerts` and `/api/alerts/{alert_id}` return severity/evidence/state.
- `/api/forecasts`, `/api/forecasts/next-event`, and `/api/forecasts/horizon` expose predictions.
- `/api/actions` exposes prevention audit entries.
- `/api/dashboard` and `/api/dashboard/live` expose one overview snapshot.
- List pagination is limit 1-200 and offset >=0.
- Missing/unavailable SQLite returns 503. Invalid stored Pydantic records return 500; missing rows return 404.
- The API is unauthenticated and read-only. It loads `settings.yaml` and can read only its configured database.

### Streamlit dashboard

Implemented in `src/netsentry/dashboard.py`, with eight pages: Home, Live Events, Alerts, Forecasts, Processes, Flows, Actions and System Health.

- Home uses `api.dashboard_snapshot()` and refreshes every 2 seconds for recent flows.
- Traffic chart derives packets/second from committed `traffic_totals` counter changes over the last minute.
- Live Events searches and pages flow rows.
- Alerts exposes active/withdrawn evidence.
- Forecasts separates next-event, horizon and history.
- Processes/Sockets and grouped flows expose recorded telemetry.
- Actions shows audit rows.
- System Health shows last timestamps and record counts, but explicitly says it does not infer collector liveness.

### Offline forecast evaluation

`training/make_recordings.py` converts UUID-named external metadata/ground truth JSON into explicit recording intervals. `scripts/run_forecast_pipeline.py` copies the SQLite DB, rebuilds correlation/features/detection, converts labels, trains/evaluates, and writes `recordings.json`, horizon models, CSV/Markdown reports and `REPORT.md`. Baselines include always-negative, training-positive-rate, always-positive, time-since-last-event and persistence. Lead-time and rule-state ablation are implemented in `training/` and covered by tests.

## 5. Test cases and real pytest result

Run result on this Windows environment:

- Command: `python -m pytest -q`
- Result: **200 passed, 2 skipped**
- Duration: **186.75 seconds**
- Exit code: **0**
- Collected node count: **202 tests**
- Skipped: the two opt-in native Windows Firewall rollback cases in `tests/test_detect.py::test_prevention_native_windows_rollback[action]` (PARAM variants for `restrict_connection` and `block`). The skip reason was "Opt-in administrator test of real Windows network policies." They require `NETSENTRY_NATIVE_TEST=1` and administrator context.

A focused native-test check reported:

```text
platform win32 -- pytest 9.2.0
2 skipped, 30 deselected
```

### Tests by file

Below are every test function collected from `tests/`. Parameterized variants are named where relevant. Pass means the variant passed in the full suite unless marked skipped.

- `tests/test_analyzer_retention.py`
  - `test_analyze_mode_starts_retention_worker` - checks `--analyze` starts the retention loop. **Passed.**
- `tests/test_api.py`
  - `test_empty_api_and_documented_json_schemas` - empty API and OpenAPI. **Passed.**
  - `test_event_paging_process_and_dashboard_counters` - event paging, process IDs and dashboard totals. **Passed.**
  - `test_alert_and_action_views_expose_evidence_and_count_requests` - alerts/actions. **Passed.**
  - `test_forecast_history_and_current_host_batches` - forecast history/current host batches. **Passed.**
  - `test_invalid_requests_and_missing_rows` - validation and 404/405. **Passed.**
  - `test_missing_database_fails_without_creating_file` - missing DB 503/privacy. **Passed.**
  - `test_invalid_stored_model_is_logged_without_telemetry` - invalid stored model 500. **Passed.**
  - `test_read_only_helper_rejects_writes` - read-only connection. **Passed.**
  - `test_dashboard_home_updates_latest_ten` - real Streamlit page and latest ten. **Passed.**
  - `test_dashboard_chart_samples_window_and_counter_reset` - chart counter handling. **Passed.**
- `tests/test_capture.py`
  - `test_metadata_and_privacy` - sanitized packet metadata/privacy. **Passed.**
  - `test_aggregation_across_commits_and_minutes` - aggregation. **Passed.**
  - `test_directional_totals_follow_flow_upserts_and_updates` - totals triggers. **Passed.**
  - `test_ipv6_and_bad_packets` - IPv6/bad packet handling. **Passed.**
  - `test_shutdown_drains_writer[0]`, `[3]` - writer drain variants. **2 passed.**
  - `test_interface_and_permission_errors` - capture errors. **Passed.**
  - `test_phase_zero_upgrade_preserves_rows` - DB upgrade. **Passed.**
- `tests/test_cli.py`
  - `test_process_mode_arguments[arguments0-live]` ... `[arguments3-analyze_forecast]` - live/collect/analyze/forecast CLI forms. **4 passed.**
  - `test_invalid_process_mode_combinations[arguments0]` ... `[arguments7]` - invalid process combinations. **8 passed.**
- `tests/test_connection.py`
  - `test_connections_use_wal_with_normal_sync`
  - `test_slow_write_lock_is_reported`
  - `test_urgent_writer_goes_before_waiting_bulk_writer`
  - `test_bulk_writer_is_not_starved_by_a_stuck_urgent_waiter`
  - `test_host_events_are_stored_in_multi_row_statements`
  - `test_host_writer_retries_a_transient_cross_process_database_lock`
  - `test_multi_row_flow_upsert_matches_one_row_at_a_time`
  **All 7 passed.**
- `tests/test_correlate.py`
  - `test_directed_matches[outbound]`, `[inbound]`, `[local]` - direction matching. **3 passed.**
  - `test_insufficient_or_mismatched_evidence[changes0]` ... `[changes15]` - mismatch variants. **16 passed.**
  - `test_udp_pid_and_peer` with 7 parameter variants - UDP peer/PID/wildcard cases. **7 passed.**
  - `test_duplicate_late_and_conflicting_owners`
  - `test_reused_pid_and_wrong_process_snapshot`
  - `test_ipv6_normalization`
  - `test_updated_flow_replayed_and_concurrent_runs`
  - `test_sliding_windows_are_ordered_and_host_local`
  - `test_live_correlation_recovers_from_busy_database`
  - `test_host_capture_and_correlation_can_write_together`
  **All remaining and parameterized cases passed.**
- `tests/test_detect.py`
  - `test_rule_evidence_and_idempotent_storage[port_scan]`, `[c2_beaconing]`, `[dns_tunneling]`, `[data_exfiltration]`, `[lateral_movement]` - evidence/idempotency. **5 passed.**
  - `test_port_scan_escalation_refreshes_risk_explanation_and_logs`
  - `test_benign_traffic_and_host_isolation`
  - `test_withdrawal_and_reactivation_preserve_audit_identity`
  - `test_actual_forest_scores_normal_holdout_and_corroborated_outliers`
  - `test_missing_measurements_and_invalid_configuration`
  - `test_bad_input_is_atomic_and_logs_are_sanitized`
  - `test_risk_severity_boundaries` with 8 values 0/39.999/40/69.999/70/89.999/90/100. **8 passed.**
  - `test_risk_weighting_and_missing_inputs`
  - `test_risk_updates_detection_in_place_and_keeps_sources_on_replay`
  - `test_risk_forecast_only_withdrawal_host_isolation_and_audit_id`
  - `test_risk_invalid_input_rolls_back_without_logging_data`
  - `test_prevention_monitor_and_unattributed_host`
  - `test_prevention_approval_execution_and_rollback[soft-restrict_connection]`, `[hard-block]` - mocked lifecycle. **2 passed.**
  - `test_prevention_native_io_does_not_hold_database_write_lock`
  - `test_prevention_denial_and_changed_risk`
  - `test_prevention_expiration_and_uncertain_native_state`
  - `test_prevention_auto_approval_only_for_scoped_soft_policy`
  - `test_prevention_native_windows_rollback[restrict_connection]`, `[block]` - real native opt-in cases. **Both skipped.**
- `tests/test_evaluation.py`
  - `test_chronological_split_accepts_disjoint_and_rejects_overlap`
  - `test_separable_evaluation_and_control`
  - `test_evaluation_insufficient_data`
  - `test_evaluation_missing_test_class_is_insufficient`
  - `test_run_evaluation_end_to_end_on_synthetic_database`
  - `test_real_pipeline_separable_and_control[False]`, `[True]`
  **All passed.**
- `tests/test_features.py`
  - `test_dns_wire_counts_names_and_message_sizes[UDP]`, `[TCP]`
  - `test_repeated_syn_and_window_boundaries`
  - `test_incremental_window_matches_reference_for_random_sliding_flows`
  - `test_baseline_sequence_late_inputs_and_host_isolation`
  - `test_live_baseline_matches_batch_for_sparse_history`
  - `test_live_replay_reports_corrupt_saved_baseline`
  - `test_process_evidence_uses_only_past_samples`
  - `test_legacy_missing_data_and_stale_anchor`
  - `test_invalid_window` with 3 variants
  - `test_forecast_thresholds_and_distinct_evidence` with 7 risk variants
  - `test_forecast_primary_uses_score_and_only_active_risks`
  - `test_forecast_reuses_fitted_model_for_unchanged_training`
  - `test_persisted_forecast_model_reloads_without_retraining`
  - `test_persisted_forecast_model_retrains_for_invalidations` with labels/expired/corrupt/version variants
  - `test_saved_model_host_mismatch_is_not_loaded`
  - `test_live_and_batch_forecasting_persistence_predictions_match`
  - `test_live_forecast_uses_fast_path_with_valid_models`
  - `test_live_forecast_untrainable_marker_uses_fast_path`
  - `test_forecast_horizon_edges_and_annotation_coverage`
  - `test_live_forecast_skips_stale_middle_and_preserves_nonlive_error`
  - `test_live_forecast_stale_latest_persists_nothing`
  - `test_forecast_models_persist_independent_probabilities_and_replay`
  **All passed.**
- `tests/test_forecast_explanations.py`
  - `test_top_three_features_order_by_importance_times_median_deviation`
  - `test_saved_explanations_do_not_change_forecast_probabilities`
  **Both passed.**
- `tests/test_forecast_horizon_sweep.py`
  - `test_recording_target_accepts_explicit_horizon`
  - `test_horizon_sweep_writes_rows_and_horizon_specific_models`
  - `test_rule_state_and_persistence_ignore_alerts_at_or_after_prediction_time`
  - `test_rule_state_option_reports_both_ablation_rows`
  - `test_training_removes_stale_horizon_models_when_data_is_insufficient`
  **All passed.**
- `tests/test_forecast_lead_time.py`
  - `test_training_threshold_is_selected_from_training_predictions_only`
  - `test_lead_time_reports_early_late_and_missed_recordings`
  - `test_warning_older_than_horizon_is_false_not_early_lead`
  - `test_two_events_in_one_recording_get_independent_lead_times`
  - `test_warning_within_cooldown_after_alert_is_late`
  - `test_warning_after_cooldown_is_false_not_late`
  - `test_no_warning_is_missed`
  **All passed.**
- `tests/test_forecast_pipeline.py`
  - `test_pipeline_copies_db_and_writes_complete_report`
  - `test_pipeline_reports_when_fewer_than_two_sessions_exist`
  - `test_pipeline_schedule_check_warns_only_for_nearly_periodic_sessions`
  **All passed.**
- `tests/test_live.py`
  - `test_live_pass_alerts_once`
  - `test_live_pass_ignores_quiet_traffic_and_keeps_old_alerts`
  - `test_live_pass_scores_risk_in_the_same_pass`
  - `test_live_pass_escalates_port_scan_explanation_and_logs_once`
  - `test_reference_and_incremental_live_outputs_are_byte_identical`
  - `test_live_repeat_cache_matches_legacy_and_queries_once_per_scope`
  - `test_collector_and_analyzer_processes_share_database_without_lock_failure`
  - `test_follow_alerts_clears_thread_priority`
  - `test_live_forecast_worker_writes_forecasts_while_writers_run`
  **All passed.**
- `tests/test_maintenance.py`
  - `test_retention_prunes_expired_graph_and_preserves_recent_action_chain`
  - `test_retention_keeps_record_at_exact_90_day_boundary`
  **Both passed.**
- `tests/test_measure_live.py`
  - `test_measure_live_writes_aggregate_metrics_from_copy`
  **Passed.**
- `tests/test_recordings_converter.py`
  - `test_converter_applies_clock_offset_defaults_mapping_and_outcome_filter`
  - `test_converter_rejects_overlapping_intervals`
  - `test_converter_accepts_configurable_nested_field_names`
  - `test_verified_none_scenario_supplies_only_explicit_negative_coverage`
  - `test_converter_groups_two_four_run_sessions_and_labels_both_classes`
  - `test_converter_starts_new_session_after_configured_gap`
  - `test_pipeline_rejects_post_event_buffer_shorter_than_largest_horizon`
  **All passed.**
- `tests/test_time_since_last_event.py`
  - `test_events_at_timestamp_are_not_used_as_previous_event`
  - `test_periodicity_baseline_matches_schedule_and_blocks_false_win`
  - `test_random_gap_schedule_periodicity_baseline_is_near_chance`
  **All passed.**
- `tests/test_tuning.py`
  - `test_shipped_config_loads_and_matches_defaults`
  - `test_invalid_risk_weights_are_rejected[weights0]` ... `[weights3]`
  - `test_invalid_thresholds_are_rejected[bad0]` ... `[bad5]`
  - `test_score_rises_with_strength_and_is_capped`
  - `test_bigger_scan_scores_higher`
  - `test_threshold_override_changes_detection`
  - `test_udp_scan_detected_and_dns_replies_ignored`
  - `test_brute_force_needs_a_login_service_and_many_attempts`
  - `test_growing_scan_raises_the_existing_alert`
  - `test_saturated_scan_still_reports_its_real_size`
  - `test_forecast_and_dashboard_settings_load`
  **All passed.**

### Parts with no direct tests or limited test coverage

- `src/netsentry/__init__.py`: package marker behavior is implicit, with no dedicated test file.
- `src/netsentry/host.py`: no dedicated `test_host.py` was found. Process/socket behavior is partially exercised by live/correlation/connection/features tests and mocked process fixtures.
- Real Scapy adapter capture: test capture logic uses synthetic packets and mocked adapters; no real external packet capture acceptance test was run.
- Real psutil system polling: no dedicated live-host test was found.
- Real Windows Firewall apply/rollback: 2 native tests exist but were skipped. Mocked native I/O and lifecycle tests passed.
- Real FastAPI server startup/network serving: API behavior uses ASGI transport only.
- Real Streamlit browser interaction: tests use `AppTest` for Home/chart; the other pages have no dedicated broad browser test.
- Real Docker build/runtime: no Docker test or container runtime test was found.
- Real external SMTP/email/SIEM/EDR integrations: none exist.
- `scripts/bench_live.py`: benchmark script has no direct test; synthetic live behavior is covered elsewhere.
- `AGENTS.md`: repository instructions, not executable behavior.
- Credential stuffing and privilege escalation: no implemented source-evidence detectors or dedicated end-to-end detection tests.
- Live retention/worker failure: partial coverage in analyzer/live tests; no extended crash-recovery soak test.
- Real production-scale throughput, packet loss, packet capture with Npcap, multi-endpoint deployment and encrypted-storage/performance testing: UNVERIFIED.

## 6. Incomplete, stubbed, hardcoded, or not connected

1. **No credential-stuffing detector evidence.** The `credential_stuffing` forecast policy exists in `src/netsentry/forecast.py`, but `_evidence()` has no authentication signal family and `src/netsentry/detect.py` has no rule for it.
2. **No privilege-escalation detector evidence.** Same status as credential stuffing.
3. **Forecasting is annotation-dependent.** Without labels, next-event can train from sequence transitions if enough examples exist, but binary horizon risks need explicit recordings. `run_forecasting()` leaves old forecast heads available if annotations are absent, as implemented in `src/netsentry/forecast.py`.
4. **Real model accuracy is UNVERIFIED.** Tests use synthetic or fixture data. No real lab report was found that demonstrates production-level accuracy.
5. **Docker is initialization-only.** `Dockerfile` starts `run_netsentry.py` normally, but `docker-compose.yml` runs it once and there is no API/dashboard/capture orchestration. The default container is also not granted capture privileges.
6. **Capture is disabled by default** in `config/settings.yaml`.
7. **Host collection is disabled by default** in `config/settings.yaml`.
8. **Detection is disabled by default** in `config/settings.yaml`.
9. **Forecasting is disabled by default** in `config/settings.yaml`.
10. **Prevention mode is monitor-only** in `config/settings.yaml`.
11. **No authentication/authorization in the API.** `src/netsentry/api.py` binds in README to localhost, but it has no API auth.
12. **SQLite storage is plaintext.** No encryption-at-rest implementation was found.
13. **One endpoint assumption.** Correlation/features/detection are host-keyed and Docker/CLI docs say this is for one monitored endpoint.
14. **Live alert module is rule-only.** `_analyze` uses `follow_alerts() -> run_live_detection()`, whose documented implementation does not run the Isolation Forest. `_Forest` runs only in batch `run_detection()`.
15. **Live forecast model state may depend on existing artifacts.** `_predict_saved()` only uses valid saved host model pairs; stale/missing models switch to full prediction/training in `src/netsentry/forecast.py`.
16. **`evaluate_models.py` has fallback/candidate behavior** for model paths and is primarily for offline lab tooling. It is not the live inference path.
17. **No attack traffic generator is in this project.** The only fixtures under `tests/fixtures/attack_generator/` and external run JSON workflow must come from a separate project.
18. **Packet payload fields are intentionally absent**, but HTTP/TLS/DNS metadata is intentionally limited and split/encrypted headers may remain null.
19. **Database file vacuum/compaction is not implemented.** Retention reuses SQLite pages but does not compact the database file.
20. **Native prevention rule names and process are hardcoded patterns.** `_NATIVE` is fixed PowerShell and validates remote/local scope; it is Windows-specific.
21. **Asset sensitivity and threshold configuration is partial.** Risk weights are configurable, but forecast policies/evidence gate values and many rule names remain code constants.
22. **Model artifacts in the workspace exist,** including host-specific JSON and joblib files in `config/data/models/` and `data/models/`; which artifacts correspond to current, complete real training is UNVERIFIED.
23. **Dashboard direct SQLite reads are not an API proxy.** It calls `api.dashboard_snapshot()` and direct SQL, as seen in `src/netsentry/dashboard.py`, so API health alone does not guarantee dashboard setup.

## 7. Known bugs and risks

- **Real capture privilege/driver risk.** Scapy/Npcap errors are translated to generic capture failures in `capture.py`; adapter disconnection is detected but adapter drop counters are not collected.
- **Packet metadata can be inaccurate.** `wirelen` falls back to `len(original)`, and DNS/TLS/HTTP parsing only handles supported layouts.
- **Flow aggregation may merge unrelated packets.** The unique key includes UTC minute and five-tuple. Multiple sessions in the same minute and same interface/host/protocol can merge in `storage.py`.
- **Process correlation is heuristic.** It requires corroboration and rejects ambiguity, but can miss ownership or briefly mismatch a flow due to polling timing.
- **SQLite lock contention is managed but not eliminated.** Capture/host/alert writers share a lock. The live pass logs slow passes and lock waits.
- **Isolation Forest cold-start can be incomplete.** It abstains until enough vectors and reference data exist. The live pipeline does not run it.
- **Detection false positives.** The README explicitly warns that backups, administration and scheduled connections can resemble patterns.
- **Forecast false positives and schedule leakage.** The offline report checks periodic schedules and baselines, but real-world attack forecasting remains experimental.
- **Labels are externally supplied and may be incorrect.** `load_recordings()` rejects malformed/overlapping intervals, but it cannot validate real ground truth.
- **No multi-host response validation.** Prevention refuses actions for hosts other than `socket.gethostname()` and correlation is host-keyed.
- **Native Windows Firewall changes are powerful.** Hard/soft policy verification exists, but misuse in monitor mode or operator policy error can affect network traffic.
- **Native crash recovery is only append-chain reconciliation.** Abrupt termination requires restarting the prevention watcher; `execute` CLI supervises only its own lease.
- **No database encryption or API authentication.** Local operator access is enough to read/write telemetry and policy.
- **Retention could preserve evidence or delete derived graph components unexpectedly.** The 90-day logic is FK-aware but is based on timestamps and links, not a full database size/compaction policy.
- **Dashboard health does not prove collection liveness.** `health()` reports latest timestamps/counts only.
- **Python 3.15 was used for the pytest run while project target/CI is Python 3.12.** The README says Python 3.10+, CI uses 3.12 and Docker uses 3.12. Compatibility outside this environment is UNVERIFIED.
- **Large output/log/data artifacts exist in `data/` and log files.** The project may retain `.db-wal`, `.db-shm`, backup databases and live logs; no repository cleanup policy was implemented beyond SQL retention.

## 8. Ordered remaining work

1. Run real capture and host collection on a Windows VM with Npcap, document adapter IDs and verify packet/drop counts.
2. Run at least two real lab sessions with complete JSON ground truth and the separate attacker VM.
3. Execute the offline pipeline and publish only measured real-lab results, without making accuracy claims from synthetic tests.
4. Add authentication or access control before exposing the API beyond loopback.
5. Add explicit credential-stuffing evidence sources and detection/risk rules, or remove it from the forecasting policy to avoid a disconnected forecast class.
6. Add explicit privilege-escalation evidence sources and detection/risk rules, or remove it from the forecasting policy.
7. Run live Isolation Forest instead of batch-only anomaly detection, or clearly separate the two modes in operator documentation.
8. Add a dedicated `test_host.py` for process/socket/counter behavior and restricted/vanished-process cases.
9. Perform native Windows Firewall tests with an administrator in an opt-in VM and verify remove/rollback behavior for soft and hard scopes.
10. Add real Streamlit browser checks for all pages and verify page refresh under collector/analyzer load.
11. Define and test encrypted-at-rest or documented external storage controls if local SQLite is not acceptable.
12. Decide whether Docker should only initialize or should support capture/API/dashboard process roles; then document and test the selected deployment.
13. Add Docker build/runtime smoke tests or CI container validation.
14. Add end-to-end multi-terminal capture/analyzer/dashboard acceptance tests where the environment permits Npcap.
15. Add multi-endpoint support only if it is a real requirement; current architecture and prevention use one hostname.
16. Add database size/compaction policy and safe vacuum behavior without interrupting WAL collectors.
17. Add durable operator alerts for failed native policy operations, stale watcher state and capture/host writer failure.
18. Add model drift, model age and real false-positive tracking to the dashboard/API.
19. Add benchmark and resource budgets for 1000-port scans and large databases.
20. Remove or label stale model/database/artifact files that do not correspond to verified current training.

## 9. Completion status and overall percentage

### Status per component

| Component | Status | Evidence and percentage |
|---|---|---|
| Configuration and CLI | Done | 95% - typed settings and process combinations implemented; real deployment only needs environment verification |
| SQLite schema/storage | Done | 95% - 10 tables, migration, triggers and WAL implemented; encryption/compaction missing |
| Packet capture | Partial | 85% - metadata capture implemented and tested with synthetic packets; real Npcap/live adapter acceptance UNVERIFIED |
| Host telemetry | Partial | 80% - psutil implementation exists; no dedicated host test and real polling UNVERIFIED |
| Flow correlation | Done | 95% - process matching, replay and sequences implemented and heavily tested |
| Features | Done | 95% - network/DNS/process/baseline/sequence features implemented and tested |
| Rule detection | Done | 95% - seven active detectors plus live/batch logic and tests |
| Isolation Forest | Partial | 85% - implemented and tested in batch; live mode is rule-only |
| Forecasting | Partial | 75% - random forest and saved artifacts exist; real accuracy and credential/privilege evidence are incomplete |
| Risk scoring | Done | 95% - combined channels/severity and replay are implemented/tested |
| Prevention policy and audit | Done | 75% - full SQLite lifecycle and mocked/native code exist; real Firewall approval/rollback still opt-in |
| HTTP API | Done | 90% - endpoints and response validation covered heavily |
| Streamlit dashboard | Partial | 85% - eight pages and Home tests; other pages lack browser-level acceptance |
| Retention | Done | 90% - 90-day graph retention and tests |
| Offline forecast lab | Partial | 85% - converter/pipeline/report/evaluation implemented and synthetic tests pass; real lab results UNVERIFIED |
| Docker deployment | Partial | 50% - initialization image exists; no live/API/dashboard/container tests |
| Test suite | Done | 90% - 200 passed, 2 opt-in skipped |

### How the overall percentage was calculated

I used 100-part broad weighting across the components above: configuration 5, SQLite 9, capture 8, host 6, correlation 8, features 8, rules 9, Isolation Forest 6, forecasting 9, risk 5, prevention 8, API 6, dashboard 5, retention 4, offline lab 7, Docker 4, tests 3. The weighted average is:

`(95*5 + 95*9 + 85*8 + 80*6 + 95*8 + 95*8 + 95*9 + 85*6 + 75*9 + 95*5 + 75*8 + 90*6 + 85*5 + 90*4 + 85*7 + 50*4 + 90*3) / 100`

This equals **85.75%**. Therefore the project is **approximately 86% complete** as a code implementation for the intended local lab pipeline. This is not a claim of deployment readiness or model accuracy. The percentage is based on source evidence, test coverage and explicit missing/UNVERIFIED items. It should be treated as a software-engineering assessment, not a security score.

## Current status and limitations

- Forecast evaluation currently covers `port_scan` only. The other forecast heads are implemented but have no labelled lab data; the `brute_force` head exists but also has no labelled data yet.
- `credential_stuffing` and `privilege_escalation` have forecast policies but no detector yet; detectors are planned.
- Prevention is outbound-only for C2, exfiltration and lateral movement, and remains monitor-only.
- Isolation Forest runs in batch mode only.
