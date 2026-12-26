# Part 9 · Long-term behavioural memory

Memory runs inside the passive learning collector on the monitored endpoint. It shares the learning ledger and the existing review decisions. No additional service or login hook is needed. The comparison produces local observations for review only. It never changes a firewall rule, model or trust decision.

## Using the report

Start or resume the [learning collector](./PART7_LEARNING.md) once in the current login. Open the **Memory** dashboard page or use the project Python environment in a second terminal.

```powershell
python scripts/learn.py status
python scripts/learn.py memory
python scripts/learn.py memory --scope application
python scripts/learn.py memory --scope destination
python scripts/learn.py memory --scope user
```

Scopes are `network`, `application`, `process`, `user`, `destination` and `app_destination`. A report defaults to the busiest identity in the most recent fully observed, finalized minute. The selector and `entities` list include up to 100 active identities sorted by transferred bytes. Use `--subject` with the exact application name or local identifier for another retained subject. Inspect the anchor time before interpreting a report. The last complete minute can precede a gap or pause by hours. The collector's current status is on **Learning**.

## What is counted

| Scope | Meaning |
| --- | --- |
| Network | All observed directional flow buckets and packet counts |
| Application | Case-normalized process name across attributed lifetimes. Identical executable names can coincide. |
| Process | PID plus creation time distinguishes reused process IDs |
| User | Observed process account when the operating system confirms the process lifetime |
| Destination | Remote peer of an inbound or outbound flow |
| Application and destination | Familiarity of the specific application and peer pair |

Sent and received bytes use the local interface's perspective. Session frequency counts tracked TCP and UDP session starts in the first observed direction. These include partial connections. They cannot establish successful connections or logins. Counts are grouped once within each scope. Adding totals across scopes would double-count traffic.

For network activity the collector sums fully covered minutes. Identity-specific rates use only minutes with activity attributed to that identity. Missing owners stay unknown. The user scope cannot reconstruct accounts that were never observed. The new memory tables store the process name for application comparison and ledger-specific salted identifiers for process lifetime, account, remote address and application/peer pair. They contain no raw account names, raw peer addresses, executable paths or payloads. Identifiers are pseudonyms and the salt is local to this database. Treat the ledger as private. The underlying short-lived capture tables retain their existing network metadata policy.

## Windows, trust and drift

- Each minute is finalized after correlation and detection. The new tables reconcile per-minute counts against the learning ledger, recording missing raw history separately. The unique minute key prevents duplication on restart. Indexed summaries retain the most recent 30 days relative to the analysis cursor plus one boundary minute for the prior reference. Temporary process-to-account associations expire after 26 hours. Pruning applies only to memory tables.
- Rolling windows cover 1 minute, 10 minutes, 1 hour, 24 hours, 7 days and 30 days, including the selected anchor. Their activity counts include unreviewed or flagged observations where coverage is complete. Missing time never contributes zero-valued samples. Displayed `trusted_minutes` is a subset of each window.
- The reference excludes the current minute, pending and excluded intervals, detected suspicious activity, incomplete sampling, quality issues and empty minutes. It joins the live review state on each query. A later review withdrawal or quarantine removes that minute from subsequent comparisons. This is a present-day assessment with current reviews, not a reconstruction of historical analyst decisions.
- Hour-of-day and day-of-week totals use UTC and earlier trusted active minutes. Monday is weekday zero. The coverage score is the minimum of 1, trusted active minutes divided by 1,440 and distinct UTC days divided by 7. It describes sample support, not a calibrated attack probability.
- An unseen identity is called new only after at least 30 earlier trusted minutes with some attribution in that scope. Limited observations otherwise produce insufficient history. The comparison checks the current minute against the previous 30 days. It needs 30 trusted active minutes for that identity and flags a rise to at least three times its mean with the absolute floor below.
- Drift compares the prior 24 hours against the earlier 29 days. It needs at least 30 trusted active minutes on each side. The larger mean must be at least twice the smaller. Absolute minimum changes for both comparisons are 65,536 bytes for either transfer direction, three session starts or five directional flows per minute. These are initial engineering thresholds. Sparse coverage, software updates and shared services can produce shifts. Review the context before drawing conclusions.

## Verification

The capture change and its paired Wi-Fi test are documented in [Part 3](./PART3_CAPTURE.md#passive-capture-buffer-follow-up--26-december-2026). The memory checks use separate temporary databases. Run the focused suite with `python -m pytest -q tests/test_memory.py tests/test_learning.py tests/test_capture.py`.

An isolated copy of the actual learning ledger produced 34 summary minutes and 1,515 session starts. A second refresh added zero rows. A controlled boundary test populated 43,200 earlier minute summaries plus the anchor and an expired minute. It verified the six window sizes, 24 hourly bins, seven weekday bins and a known upward shift in upload bytes. Withdrawing the last 1,440 minutes left 41,760 trusted reference minutes and disabled drift until enough recent samples return. The controlled history did not enter the live ledger.

The live collector was manually resumed after an interruption. The restart gap was excluded from monitoring time. Only earlier independently reviewed minutes can qualify for a real reference. A successful window test does not establish a 30-day field baseline, detection accuracy or a measured false-alarm rate.

On 26 December 2026 the isolated Windows suite passed 353 tests in 218.76 seconds. Two opt-in administrator tests of real Windows firewall policies were skipped. After the first complete minute of the new login, all six scopes rendered in Streamlit's test runner. Network summaries matched the ledger for every retained minute. The SQLite quick check passed with no foreign-key violations. The process account and executable path columns remained empty. At the 35,123-packet check the resumed listener reported zero driver drops and zero queue drops. No live observations had been approved as normal.
