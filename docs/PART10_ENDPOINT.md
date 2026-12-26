# Part 10 · Windows endpoint monitoring

The observer runs locally on the monitored Windows computer under the launching account. It reads available event channels and selected metadata. It writes only to its local ledger and optional process log. It never changes audit policy, permissions, registry data, services, scheduled tasks or firewall rules. It does not install Sysmon or collect packet payloads.

## Run and stop

From the project directory with the virtual environment active, choose one of the following commands. The long-running command occupies its terminal. Use another terminal for status and stop. An optional `--config PATH` selects the same settings file for each command.

```powershell
python scripts/endpoint.py start
python scripts/endpoint.py status
python scripts/endpoint.py stop
python scripts/endpoint.py once
```

The default ledger is `data/endpoint/events.db`. The observer checks PID and process creation time before taking ownership. A second observer or a concurrent `once` invocation is rejected. The first process snapshot establishes the inventory. Subsequent polls record new process lifetimes. A one-shot run can check event logs and watch markers but cannot by itself compare two in-memory process inventories.

Network learning and the endpoint observer have independent controls. No observer is registered for subsequent logins. After logoff, start a fresh observer manually if needed. The **Endpoint** dashboard shows the last poll time, source health, recent evidence and related event IDs. A stale timestamp, access error or missing provider means there is a gap in coverage.

## Optional manual Security log verification

Windows denied Security channel access in the non-administrator Windows session used for verification. The observer leaves that limitation visible and continues operating. No elevation was requested from Windows. If the computer owner chooses to verify the privileged channel later, run the following from an already authorized PowerShell session in the project root.

```powershell
.\.venv\Scripts\python.exe scripts\endpoint.py security-check
```

This command reads at most one page of selected Security events from the last 24 hours. It prints access status, event counts grouped by ID and whether more records are available. It skips the database and never requests elevation. Share only the summary if needed. A readable log with zero records can mean the selected activities were absent or the relevant auditing was disabled. A successful one-time check does not grant the running observer any new privileges.

## Collection and interpretation

| Source | Coverage | Limits |
| --- | --- | --- |
| Security | Successful and failed logons, logoff, explicit credentials events, privileged logons, privilege use, process creation, object access, registry changes, service installation, task creation, local group changes and audit policy changes | Requires channel access and applicable Windows auditing. No credential values are collected. Object access requires relevant audit coverage. |
| System | Service Control Manager events 7036, 7040 and 7045 | State or installation evidence alone does not establish malicious intent. |
| Local Session Manager | Events 21, 23, 24 and 25 | Local session activity alone does not prove a remote connection. |
| Microsoft Defender | Detection, remediation, protection disabled and configuration events | A readable channel may contain no matching activity. |
| Sysmon | Optional process, connection, driver, file, registry and configuration events | Uses only an existing operational channel and its configured event selection. |
| File metadata | Settings file, Windows hosts file and per-user startup directory | Size and modification time only. Folder markers do not cover nested contents. |
| Registry metadata | Current-user Run and RunOnce, machine Run and service root | Key timestamps and counts only. Changes within subkeys can be missed. |
| Process snapshots | PID plus start time, desktop session, account alias and launch context of newly observed processes | Short-lived processes between polls and protected processes can be missed. Skipped observations are counted. |

The native reader uses [Windows event queries](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtquery) and [named value rendering](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtcreaterendercontext). The event ID mapping follows Microsoft's documentation for [successful logon](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624), [failed logon](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625), [special privileges](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672), [resource access](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663), [registry modification](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4657), [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) and [Defender](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).

The YAML defaults poll every 15 seconds, bootstrap from 24 hours of matching logs and retain 30 days of evidence. Each channel advances a separate record cursor in the same transaction as its filtered events. Backlogged pages are followed up sooner. A cursor above the current channel tail triggers a bounded rescan. Events already aged out of Windows logs cannot be recovered. A clear followed by rapid reuse of higher record numbers may be undetectable. Failed reads preserve the last cursor.

The observer uses a local salt for pseudonymous account, session, process and peer references. The dashboard displays only a short account alias. No raw names, IPs, object paths, full messages, event XML, command lines, secrets or registry values are persisted. The local ledger still contains sensitive timing and relationship metadata and should remain private.

A desktop session ID and a Windows Security logon ID are separate namespaces. The observer links to the preceding matching session opening or reconnect within 24 hours, checks available account aliases and stops at logoff. A failed logon burst raises a review signal at five records from one known remote peer in five minutes. A subsequent successful logon from that peer in the window also warrants review. A shared peer can represent multiple users. Neither result confirms credential compromise.

Other prompts cover selected sensitive writes or metadata changes, administrative group membership changes, unexpected execution from temporary, download or startup locations, Office applications launching command interpreters and selected protection events. These are initial review heuristics. The observer performs no blocking, automated training or removal actions.

## Windows verification · 26 December 2026

The isolated full suite passed 363 tests in 196.05 seconds. Two opt-in administrator tests of Windows firewall policy changes were skipped. Ten additional native read cycles had the same Windows handle count before and after (162). A short measurement over the observer's first 155 seconds showed 29.3 MiB of resident memory and CPU time averaging 11.22% of one logical core. This includes startup and bootstrap activity on one host. Sustained use remains unmeasured.

- A disposable seven-day read found 199 service records and 39 session records. Pages limited to 13 entries reproduced the same IDs and timestamps as a single read. An idempotent resume preserved the 238 records. Thirteen session logoffs linked to preceding logons.
- A timestamp-only change to an isolated copy of the configuration produced one file metadata signal. Seven newly observed process lifetimes were associated with session records in the isolated run. The observer stopped cleanly without stopping Wi-Fi learning. A duplicate worker claim was rejected.
- The live observer used the 24-hour default. The populated dashboard rendered with 13 source health rows. Integrity, foreign keys and alias checks passed. Security was access denied, Sysmon was absent, and some processes were inaccessible. The live registry checks read metadata only. No actual registry, privilege, service or logon changes were initiated for testing.
- Offline tests exercise the restricted channels with controlled input fields, including failure bursts, successful logons, privileged events, resource and registry changes, Sysmon events and identity redaction. They cannot establish live Security or Sysmon visibility. Run `python -m pytest -q tests/test_endpoint.py` to repeat them.
