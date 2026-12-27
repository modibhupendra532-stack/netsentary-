# Part 18 | Adaptive prevention

## Check status

Open **Actions** or run the following from the project environment on the monitored Windows endpoint.

```powershell
python run_netsentry.py --prevention report
```

This query leaves the primary database, learning ledger and Windows policy unchanged. It shows the configured mode, stop state, incomplete actions, audit errors, a soft-mode preview and advisory incident priorities. The regular policy remains `monitor-only`. Inbound and local traffic stay under observation. The dashboard has no control that approves, installs or removes a rule.

## Emergency stop and recovery

```powershell
python run_netsentry.py --prevention emergency-stop
python run_netsentry.py --prevention report
```

The first command persists a stop in the configured primary database before attempting cleanup. It cancels open requests and approvals, prevents new plans and asks for removal of owned local restrictions. Collection and monitoring continue. The state survives worker restarts in that database. A different database or an older worker cannot honor this latch. Run all prevention workers from the same updated checkout and database.

An active native call can still be in progress. An interrupted intent has a 30-second grace period. A stale installation is recovered through removal only. The worker also checks for a stop after installation and compensates by removing the rule. A failed removal leaves the stop active. Check the reported outstanding IDs, inspect their audit histories, and repeat the stop after the grace period or when local policy access is available. The watcher retries cleanup. Windows policy persists if the watcher is down and no cleanup runs.

For each unfinished request, inspect the root ID from the report. A local operator can explicitly request removal.

```powershell
python run_netsentry.py --prevention audit --request-id $RequestId
python run_netsentry.py --prevention rollback --request-id $RequestId
```

Use `python run_netsentry.py --prevention release-stop` only after reviewing cleanup. The command rejects unfinished local controls and inconsistent local control chains. Releasing the stop allows a running watcher to process eligible evidence again. It does not revive cancelled requests or itself install a rule.

## Decision boundaries

- The preview counts active risk rows and separates stale or future evidence, observation-only rows and eligible soft requests. It counts matching forecast support among eligible rows. A primary alert must carry an active supported detector, sufficient risk, the exact supporting local outbound flow, a valid scope and an observation under ten minutes old. The lease lasts up to five minutes and ends within ten minutes of the evidence.
- A hard block requires local approval and covers the remote service across source ports. A soft restriction covers a single observed connection. Automatic soft approval requires explicitly disabling manual approval for soft mode, listing the peer in `prevention.auto_approve_peers`, and a qualifying matching primary forecast. The classifier must still accept its distinct signals, model version, timestamp, ten-minute horizon and probability of at least 0.85. Changed scope, policy or forecast invalidates the earlier authorization.
- `prevention.protected_peers` is an optional list of individual IPs. Protected and auto-approved lists cannot overlap. A protected peer never qualifies. Built-in exclusions include DNS, DHCP, Kerberos, time synchronization, directory service ports and recognized critical Windows processes. Hard requests recheck other observed critical users of the same outbound service in the last ten minutes. Unknown process ownership and unobserved services limit coverage. Add known infrastructure addresses to the protected list before permitting enforcement.
- The incident policy uses current Part 17 scores, stage transitions, evidence freshness, the stop state and forecast contribution to recommend observation, investigation or owner review. Case IDs and primary alert IDs are independent. A case or forecast alone cannot authorize a control.

## Measurement and review

The report validates linked action order, timestamps, scope, lease and actor consistency. Inconsistent chains and detached audit entries are reported separately. Counts describe retained local audit history. Database and configuration writers remain trusted local operators.

| Metric | Numerator | Denominator |
| --- | --- | --- |
| Application | Requests reaching verified applied state | Requests reaching installation intent |
| Rollback | Requests reaching verified absence | Requests reaching removal intent |
| False block | Applied controls reviewed as false blocks | Applied controls with an explicit review |

Block and restriction requests are counted once each. Removal retries do not create extra requests. Failed removal attempts are reported separately. Zero denominators return `null` and display **No samples**. A verified policy entry alone cannot establish how many packets it stopped.

After an operator has reviewed an applied control, record one outcome with either `--prevention false-block --request-id $RequestId` or `--prevention justified --request-id $RequestId`. These outcomes are write-once. Observations, unverified applications and unreviewed requests cannot supply false-block labels.

## Verification record

- The isolated full run passed 470 tests, with two opt-in Windows policy tests skipped. The 17 focused prevention review tests also passed separately.
- The current endpoint ran in monitor-only mode. The read-only report found 50 historical assessments outside the response window and zero applied requests. The live-data Streamlit check displayed three unavailable rates and ten incident recommendations. No live enforcement rates are available.
- The offline suite covers approval, denial, critical destinations, shared service protection, expired leases, model changes, stop during installation, failed removal and retry, malformed audit chains and dashboards. An isolated child process also exited abruptly after the installation intent was committed. After waiting 31 seconds, reconciliation verified the removal path once and the next pass found no work. SQLite integrity and foreign-key checks passed. The native operation was substituted in these tests.
- Administrator-only Windows tests were explicitly deferred. For later manual verification from an elevated PowerShell in the project root, the existing opt-in tests create and remove temporary outbound rules for the documentation address `192.0.2.250` on TCP port 65431. They verify rule creation, scope and removal. They do not measure real attack traffic or packet delivery.

```powershell
$env:NETSENTRY_NATIVE_TEST = '1'
try {
    .\.venv\Scripts\python.exe -m pytest -q tests/test_detect.py -k prevention_native_windows_rollback
} finally {
    Remove-Item Env:NETSENTRY_NATIVE_TEST -ErrorAction SilentlyContinue
}
```
