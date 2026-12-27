# Part 21 | Local security and recovery

Run commands on the monitored Windows machine from the project root, in the project's activated virtual environment. Keep the API and Streamlit bound to 127.0.0.1. The local Windows account and its writable project files form the operator trust boundary. Anyone who can run the local grant command under this account has operator access.

## Sign in

```powershell
python scripts/operations.py issue --role viewer
python scripts/operations.py issue --role operator --minutes 30
```

Choose one command and paste its output into [the local console](http://127.0.0.1:8501). Generate codes in a private terminal. Avoid logged sessions and shared clipboard history. The default lifetime is 60 minutes and the maximum is eight hours. A random code is displayed once. The access database holds a digest, role and expiry. The dashboard rechecks grants on server reruns and timed fragments. Sign out to clear browser session state. Already displayed information and downloaded files cannot be withdrawn. Run `python scripts/operations.py revoke` to invalidate every grant for the configured database.

| Capability | Viewer | Operator |
| --- | --- | --- |
| Telemetry, history and aggregate downloads | Yes | Yes |
| Read-only HTTP API | Yes | Yes |
| ML Training Center and alert feedback | No | Yes |
| Grant issuance, policy approval, model deployment and restore | Local CLI only | Local CLI only |

The API accepts bearer headers. Keep grants out of query strings and shell arguments. With the API running, use a second PowerShell terminal.

```powershell
$code = python scripts/operations.py issue --role viewer --minutes 10
try {
    Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/health' -Headers @{Authorization="Bearer $code"}
} finally {
    Remove-Variable code
}
```

Anonymous or expired requests return 401. The API reads legacy primary storage without adding columns. Missing archived reply counts are null. Configuration rejects duplicate keys, unsafe capture limits, oversized YAML and non-loopback dashboard host settings. Keep the actual launch command loopback-only too.

## Run the passive supervisor

```powershell
.\scripts\session.ps1 -Action Start
.\scripts\session.ps1 -Action Status
python run_netsentry.py --health
.\scripts\session.ps1 -Action Stop
```

Start runs a hidden background process for the current login. Alternatively use `python scripts/operations.py supervise` in a terminal. Stop requests a graceful drain of workers launched by this process. It leaves previously running observers alone. Check status after shutdown. The supervisor checks owner PID and process creation time, respects manual pause or stop, and waits for recent samples to age out before recovering an absent worker. It never forces termination of a live but stalled process. See System Health for interruption warnings. A new installation still needs the initial Learning and Endpoint starts described in Parts 7 and 10.

The supervisor polls every ten seconds, limits retries to four starts per component per rolling hour, uses increasing delays and limits numerical library threads in children. At most 256 supervisor transitions are retained. It never starts firewall enforcement, the API, or a traffic generator.

For optional Windows startup, `-Action Preview` builds a limited current-user task definition without registration. Only `-Action Install` registers a future-login trigger, with three retries two minutes apart and single-instance execution. `-Action Remove` removes this installation's matching registration. The interactive task runs in the signed-in account. No Windows system service or elevation is required for ordinary session operation. Task Scheduler policy can restrict registration. These optional registration actions have not been applied.

## Check integrity

```powershell
python scripts/operations.py audit
python scripts/operations.py checkpoint
python scripts/operations.py status
```

The first checkpoint establishes a local baseline. Every minute the supervisor compares previously seen prevention actions, emergency controls, prevention reviews, learning decisions, anomaly changes, model decisions, training reports and feedback against separate row fingerprints. New rows are enrolled only after that comparison succeeds. A deletion or edit reports `changed` and holds scheduled backups. Preserve the source and receipts, investigate and compare with known-good evidence before recovery. A first baseline cannot establish the authenticity of pre-existing records. Changes introduced and reversed between checks may go unseen.

Keep `data/control/receipts.db` private and separate from imported model files. A trusted trainer pins the exact serialized model bytes. Unpinned legacy files require retraining from trusted inputs. The deserializer uses the same verified buffer and limits it to 128 MiB. Active session pointers require a matching local receipt and a qualified JSON artifact. The anomaly path checks a content digest and its reviewed reference. A party able to replace both receipts and files, or execute code as the operator, is outside this protection. [Scikit-learn's persistence guidance](https://scikit-learn.org/stable/model_persistence.html) explains why serialized Python models need a trusted source.

## Back up and restore

```powershell
python scripts/operations.py backup
python scripts/operations.py verify
python scripts/operations.py status
```

While supervised, a backup is due after 24 hours without a verified set. The system keeps three managed automatic sets and preserves manual sets. Disk reserve is checked before copying. A verified manifest and protected files live under `recovery` beside the primary database. Sets cover existing primary, Learning, Endpoint, dataset, training and dashboard feedback stores. Access grants, receipt stores, model files, external recordings and configuration are excluded. The local sets alone cannot recover a failed drive or a lost Windows profile.

The [SQLite online backup API](https://www.sqlite.org/backup.html) copies a fixed committed read snapshot per database. Different databases can have different snapshot times. Each file undergoes SQLite quick checks, protection with [Windows current-user DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata), a disposable restore and digest comparison. Keep the recovery folder private. Plaintext staging files exist during creation and verification. An abrupt machine shutdown may leave staging directories. Incomplete sets are never selected as verified backups.

To inspect a restore, use the original Windows account, machine and local trust receipts. Choose an absent destination with an existing parent.

```powershell
$set = (python scripts/operations.py status | ConvertFrom-Json).backup.snapshot
python scripts/operations.py restore $set --into .\data\restore-review
```

The restore command refuses existing destinations and publishes only after verification. Restored files use logical names such as `primary.db` and `learning.db`. Inspect them offline. No command swaps the live environment, starts restored workers or replays historical firewall requests.

## Encryption assessment

This deployment's SQLite build did not report a cipher provider. Live SQLite files, WALs, operational state and restored copies should be treated as plaintext. Current-user protection covers the saved recovery files. [BitLocker](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/) can protect the volume at rest. Its status could not be verified without further Windows access. Drive settings and live database format were left unchanged.
