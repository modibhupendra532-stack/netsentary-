# Phase 1 reliability review

Branch `codex/phase1-reliability` starts at the verified Part 26 tip `d800049`. Part 26 was pushed before this work. This branch is local and unmerged.

## Diagnosis

The [seven-day evidence review](PHASE1_DIAGNOSIS.md) lists 23 OS transition intervals and the longer standby intervals. These are possible interruptions, not 23 verified monitoring failures. Power-off and logoff on 28 December line up with both the morning interruption and the last evening observation. The evening shutdown accounts for roughly the first hour of the reported absence. Several later logons make uninterrupted sleep an inadequate explanation for the rest. A current-login monitor requires a manual relaunch after sign-out or shutdown.

The 81-minute run has no known end timestamp in permitted records. Its cause, exact component stop order, short gaps within sessions and automatic restart history remain unknown. No real database or protected directory was inspected. No live monitoring was started or stopped in this phase. Current laptop monitoring status is unknown.

## Changes and their limits

- The supervisor now uses the same freshness checks as the health view when an owner is alive. A stale capture, stale endpoint or delayed learning sample loses its running status. A live owner cannot trigger a duplicate launch through a stored restart reason. The existing dead-owner retry budget and manual pause logic remain in place.
- The two secondary watchers give a stale supervisor up to two additional polls, normally 20 seconds, to publish after a scheduling delay. A stop is respected on the next check. An existing inspection listener can stay attached across temporary learning recovery. Starting a new listener still requires running learning. A stale supervisor that never returns ends the watches. The grace period only covers polling delay while the same login survives. It cannot recover the supervisor itself. If a watcher exits, start it manually after resolving the cause.
- Long sampling breaks remain excluded from credited time. A delay alone cannot distinguish sleep from a stall. No guessed sleep labels, speculative driver changes or automatic startup were added. A physical link failure can still require restarting the independent inspector. No threshold, prevention, adapter, power-plan or Windows persistence changes were made.
- The soak script uses the configured database locations, opens SQLite read-only and writes anonymous observations only under the ignored `.soak/` directory. Running the existing monitoring stack itself continues its ordinary local writes and maintenance. Use the commands below only for the operator's future run.

## Verified by tests

The final full suite on Windows with Python 3.12.14 passed **589 tests**, with **2 skipped** and **0 failures** in 253.37 seconds. Both skips were opt-in administrator tests of native Windows policy. The suite ran in a disposable source copy with isolated dependencies and fixtures. All 151 Python source and test files compared identically to the working tree. No real ledger was used. The existing project environment was left in place.

For a repeat, use an isolated checkout and Python 3.12 environment with the repository requirements, leave native policy tests disabled and run `python -m pytest -q --tb=short -ra -p no:cacheprovider`. Keep the checkout separate from a running deployment.

The two forecast failures were a **test selection bug exposed by directory order**. The four cases first passed in the default Windows ordering. Reversing the enumeration of the fixture's model metadata reproduced two failures, expiry and version. The test chose the first JSON file, which can describe a different, unfitted model. It now selects the fitted next-event model's own metadata and binary through the existing path helper and asserts the fixture is fitted. All four cases passed with the alternate ordering. No forecasting implementation or retraining criteria changed.

Tests cover stale workers with live owners, fresh recovery, a dead owner, restart throttling, manual pauses, delayed supervisor refresh, watcher exit, fleet resumption and attached inspection during recovery. Soak tests cover partial, missing, unanalysed and loss-marked minutes, counter resets, skipped observations, resource deltas, timezone conversion, growth across UTC midnight and invalid inputs.

A full run also exposed a division by zero in the in-memory inspection benchmark. On this Python 3.12 runtime the reported monotonic clock resolution was 15.625 ms. A short batch could complete within one tick. Benchmark timing now uses the high-resolution performance counter (reported resolution 100 ns), with an explicit error for nonpositive duration. A regression check freezes the coarse timer and separately tests a stopped performance counter. This change does not affect capture scheduling or detection.

A separate one-minute CLI run against an isolated empty ledger produced two timed samples, one gap minute and one minute with unknown drop counts. The ledger file digest was unchanged. This checks the sampling path only. Accelerated 24-hour and 72-hour fixtures yielded 1,441 and 4,321 sampling boundaries, one and three UTC growth intervals, and the expected resource sample counts. Those runs used simulated time and do not count as actual monitoring. All database fixtures and dependency installations were isolated from the real deployment. No live traffic generator or policy operation was used.

## Needs a real 24-hour run on the laptop

Do this after reviewing the branch. The test results do not certify uninterrupted operation, live resource use or capture loss on this computer.

### Before either run

- [ ] Plug in the laptop. Use the operator's Windows power settings to keep it awake on AC for the run. Ensure the lid will stay open and hibernation will not interrupt it. Record previous settings so they can be restored. The display may turn off. Stay signed in and avoid planned restarts during the measurement.
- [ ] Use the intended adapter. Check free storage and the configured disk reserve. Leave prevention in monitor-only mode. Use the same checkout and project environment in every terminal.
- [ ] Check System Health locally. If a previous supervisor is already running, avoid a duplicate. To pick up this branch, arrange a clean manual restart before timing begins. Keep diagnostic screens private.
- [ ] In a project-root terminal with the project environment active, start the current-login supervisor if absent.

~~~powershell
python scripts/operations.py supervise
~~~

- [ ] Allow previously requested workers to recover. If Learning is paused and you intend to resume it, run `python scripts/learn.py resume` in another terminal. For a first use, use `python scripts/learn.py start`. If the endpoint observer is stopped, use `python scripts/endpoint.py start` separately. Do not start copies of active workers.
- [ ] Once Learning is running, start each missing watcher in its own terminal. Keep the terminals open. Check that the local views receive a fresh completed minute and that inspection and fleet timestamps advance.

~~~powershell
python scripts/inspect_network.py watch
python scripts/fleet.py watch
~~~

### 24-hour checklist

- [ ] In one more terminal start the sampler. It prints the scheduled UTC boundaries and waits until the next minute. Save the two timestamps.

~~~powershell
python -B scripts/soak_report.py sample --minutes 1440
~~~

- [ ] Use ordinary workloads. Check after 15 minutes, at one hour and periodically thereafter. Note any interruptions and their times without recording identifiers. If interrupted, retain the incomplete run. Do not join separate sessions into a claimed continuous pass.
- [ ] Wait for the sampler to finish and the last minute to be analysed. Substitute the printed times including the timezone. The window includes its start and excludes its end.

~~~powershell
python -B scripts/soak_report.py report --start "<start UTC>" --end "<end UTC>"
~~~

- [ ] Expect 1,441 sample boundaries. Check the longest continuous run against 24 hours, coverage of every minute, gap count and durations, observed queue and driver drops and their unknown intervals. Review resource readings, disk headroom and file growth. A clean run requires complete evidence. Missing counters cannot substantiate a zero-drop claim.
- [ ] Confirm Learning, endpoint, supervision, inspection and fleet freshness at the end. Note early exits separately. If any check fails, keep the measurements and investigate before attempting the longer run.

### 72-hour checklist

- [ ] Repeat the preflight after a clean 24-hour run. Start a new non-overlapping window with `python -B scripts/soak_report.py sample --minutes 4320`.
- [ ] Check the same indicators at 24, 48 and 72 hours, including the effect of normal maintenance. Report the whole interval with the same command and the new timestamps.
- [ ] Expect 4,321 boundaries and a continuous 72 hours for both coverage measures. Compare daily growth and peak memory across the three days. Review gaps, counter resets and resource spikes. Restore prior power settings after testing. If logging off, remember that no monitor will restart automatically at next login.

### Reading the output

**Ledger coverage** counts only complete analysed Learning minutes with no quality issue, including minutes of ordinary silence if observed. Missing or incomplete minutes count as gaps, including range edges. Gap times have one-minute resolution. The result is a coverage measure, not an exact outage chronology.

**Core coverage** further requires healthy Learning, capture, endpoint, supervisor and disk checks at both sampled boundaries. It is unavailable without sample rows. A missing boundary breaks core continuity. A failure between two fresh samples can escape this check. Separate inspection and fleet freshness still need operator review.

**Counters** are differences of the Learning capture heartbeat totals between adjacent samples in the same session. Missing support, gaps, resets and restarts leave unknown intervals. Driver and queue counts stay separate. A query for an older period can recover ledger coverage if records still exist, but cannot recreate unsampled counters or resource usage.

**Resources** use one row per observed project process per boundary, grouped by function in the JSON summary. No operating-system identity appears in the CSV. CPU uses elapsed processor time per wall second, with 100% representing one logical core. The first reading for a new process has no CPU delta. RAM is resident bytes. Start in the project root for attribution. Inaccessible or short-lived processes can be missed.

**Growth** is the signed byte change in each primary and Learning file plus its write-ahead log between the actual interval endpoints, split at UTC midnight. Partial days are not extrapolated. Missing boundaries yield null. Checkpoints can reduce size. Use whole-minute times with an explicit offset, up to 31 days per report. Do not run overlapping samplers. Share only aggregate numbers and durations.
