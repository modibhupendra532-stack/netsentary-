# Part 13 · Slow activity review

The Windows learning worker now retains contact summaries for seven days and evaluates extended activity when another minute is finalized. Open **Slow Activity** in the dashboard or run the commands below from the project root. The endpoint observer is a separate read-only source. No action is sent to prevention, no user is classified as malicious and no login hook is installed.

```powershell
python scripts/learn.py slow
python scripts/anomaly.py status
python scripts/endpoint.py status
```

Use `python scripts/learn.py slow --end-ms TIMESTAMP` to examine a past exclusive UTC minute boundary within retained coverage. The report includes the evaluated interval, worker checkpoint, covered minutes, Security log status, scores, evidence and per-hour timelines. The panel refreshes at most every 30 seconds. For historical queries the original model state is unknown, so current ML scores are excluded. Results use current review decisions. Retention limits can leave earlier queries only partly covered.

## What contributes to review

| Evidence | Conditions in the seven-day window |
| --- | --- |
| Slow discovery | Short opening TCP observations between a single directional pair. Count each target port once. Use the configured slow-scan distinct port minimum, at least three UTC hours and at most 60% of new targets in any one hour. |
| Slow lateral activity | Outbound openings from one attributed process lifetime to distinct internal peers on administrative services. Use the configured peer minimum and the same spread checks. |
| Gradual upload | Combine outbound bytes to one external peer across at least six hours. Limit each hour's contribution to a quarter of the configured byte minimum. Require the configured sent-to-received ratio. The activity indicates transfer volume only. |
| Recurrent external activity | At least six observed connection start minutes for a process and external peer, median interval at least 15 minutes, at least 80% of intervals within 20% of the median. Scheduled sync can produce this pattern. |
| Process trend | At least six hourly means from the same process lifetime, each with three or more observed active minutes. At least 70% of successive changes are upward. The final three-hour median must triple the initial median and reach 64 KiB sent per active minute or five starts per active minute. |
| Authentication | At least eight audited failures from one pseudonymous peer, or one account when peer data is absent. Require four observed hours spanning at least three hours. Short network exchanges cannot establish failed logins. |
| Resource access | At least six audited accesses by the same account to a coarse resource class in three hours spanning at least two hours. A class can contain multiple files. |
| Privileged resource review | Repeated writes following privilege use or an administrator group change in the same account and logon session within an hour. Require writes in at least two hours. Session boundaries clear the link. Review operational reasons before investigating an insider hypothesis. |

All four contact patterns require at least four observed minutes spanning two hours. An opening is inferred from TCP flags, not a successful login. Known replies, isolated SYN-ACK responses and unassigned processes cannot establish lateral attribution. The analysis covers internal IPv4 private ranges and IPv6 unique-local addresses. Loopback, multicast and link-local traffic are omitted. A process restart creates a new identity. A shared address may represent several machines or services.

Scores prioritize evidence for human review. A per-pattern starting score receives two points per active hour up to 18, four per additional UTC day up to 12, and a cap of 95. Process patterns can receive five points for an upward [statistical signal](./PART11_STATISTICS.md), eight for a [non-diagnostic ML flag](./PART12_LIVE_ANOMALY.md) in the same hour and process lifetime, and six for multiple process patterns. Supporting short-window signals only cover the latest available hour. Neither score nor temporal proximity proves intent.

## Coverage and privacy

The worker validates flow, packet and byte totals against finalized summaries before retaining an alias, service port or aggregate count. The new contact tables store no packet bodies, addresses, account strings or paths. Existing raw retention is unchanged. The first run can backfill up to 25 hours when matching raw metadata still exists. Later refreshes maintain a seven-day rolling history. The worker keeps a checkpoint of the last successful evaluation and the number of findings. Reports reconstruct current findings from retained evidence.

A network minute needs complete observation, successful analysis, matching memory and no excluded review or recorded capture loss. Gaps are never filled. Evidence may span interruptions. Coverage measures observed network minutes only. Security audit data has separate timestamps and independent access controls. A missing channel can leave legitimate and malicious events equally invisible. Normal reviewed samples can still be evaluated for false flags. These new findings are advisory and do not automatically change the training set.

## Verification on 26 December 2026

- The labelled offline regression replay closed 10,080 consecutive SQLite minutes. A distributed discovery pattern first reached the configured threshold on day six. A separate concentrated burst with a repeated target produced no slow discovery finding. The test used generated metadata without transmitting packets.
- Additional offline tests exercised sparse daily observations, recurring contacts, gradual uploads, process growth, lateral activity, failed logins, resource reads and writes, same-session privilege use, different-session controls, review withdrawal, loss, expiry, CLI, Streamlit and worker failure isolation.
- A historical read-only compatibility pass reconciled 51,085 flow buckets in 774 observed minutes across 11 calendar dates with no aggregate mismatches. This older database lacked reply counters. An in-memory compatibility view treated those counts as unavailable for suppression. No historical label accuracy was inferred.
- The first live background evaluation covered 195 minutes and returned no qualifying findings. This is limited exposure. Windows denied Security log access and Sysmon was unavailable. The event checks above used normalized fixtures. Actual audited login, privilege and resource coverage remains unverified. No permissions or audit policies were changed.
- After the 13-second collector reload, the ML and extended activity checkpoints advanced together through the first full minute. The SQLite quick check passed with no foreign key violations. The final isolated Windows suite passed 399 tests in 186.17 seconds. Two opt-in administrator firewall tests were skipped.

```powershell
python -m pytest -q tests/test_slow.py tests/test_anomaly.py tests/test_memory.py tests/test_learning.py
python -m pytest -q
```
