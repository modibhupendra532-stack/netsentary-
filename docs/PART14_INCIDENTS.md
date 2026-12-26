# Part 14 | Incident review

Open **Incidents** in the local Streamlit dashboard. Select **Open** or **Closed**, choose a case and read its timeline in UTC. Each linked event names its earlier event and the reason for the match. The list shows the latest 100 cases per view. Older retained cases are accessible by ID. For example, replace 17 with a retained case number.

```powershell
python scripts/learn.py incidents
python scripts/learn.py incidents --history
python scripts/learn.py incidents --incident-id 17
```

After reviewing the evidence you can close a case once. Use one of `benign`, `resolved` or `inconclusive`. This example records an inconclusive review.

```powershell
python scripts/learn.py close-incident --incident-id 17 --resolution inconclusive
```

Closure keeps the timeline. Replaying a record does not reopen the case. A subsequent new event can start a new investigation. No closure labels training data or changes network policy.

## What enters the timeline

Learning Mode runs correlation after the extended review advances its finalized minute. The first pass looks back up to seven days. Later passes recheck one hour of overlap for late source records. Long gaps and older events with missing identities can leave separate cases. The worker can continue collection if an optional database is unavailable. Check the evaluation boundary and source status before interpreting an empty view.

- Current-rule alerts require a full, analyzed minute without a capture issue or exclusion. New alerts reference the exact triggering flow while it is retained. Historical alerts without that reference have no inferred process or address.
- Process alerts from the live anomaly model and direct contact signals can contribute. Pair follow-ups and retrospective context remain available in the anomaly report. They add no incident points. Aggregate network and application flags lack a specific process or directed pair and stay in the anomaly view.
- Slow findings contribute once per pattern, identity, relevant target and observation hour. Login evidence distinguishes account and remote-peer identities. A discovery pair can join a matching rule when its original direction and endpoints are available.
- Windows evidence includes observed process lifetimes, selected audit signals and resource changes. The parent alias requires an accessible parent with a compatible birth time. Processes already running at observer start and processes missed between polls may lack links. A bare audit PID cannot prove a process lifetime.
- Existing primary alert sessions are read through `session_events`. The status `legacy_schema` means this table is absent. The reader leaves the primary database unchanged. Different ledger salts keep endpoint and network peer aliases separate. A process bridge uses the PID and birth time observed on the same machine.

## Linking and review priority

Each new event chooses one strongest eligible predecessor in an open case, preferring the most recent tie. A verified parent can cross account boundaries. Otherwise conflicting known accounts prevent linking. Different known process lifetimes require a stronger bridge such as a shared session. Time alone never links two events. The bounds below apply to each edge, so a case can span multiple days.

| Evidence | Maximum separation |
| --- | --- |
| Same process lifetime or observed parent and child | 48 hours |
| Same basic alert or host session | 24 hours |
| Directed network pair | 30 minutes |
| Same account with compatible context | 30 minutes |
| Same peer with compatible context | 15 minutes |

The timeline shows observed stage changes in chronological order. A single event can open a low-confidence case. Review priority starts at the highest event weight and gains 10 for each further distinct stage, up to 30 extra points. Multiple sources across multiple stages add 5. The score stops at 100. Medium starts at 40, high at 70 and critical at 90. Repeats of the same stage alone do not raise the score.

High link confidence requires at least three stages, two sources and a process, parent or session link. Moderate requires at least two stages and either that strong link or multiple sources. These are review heuristics. Sources can reflect the same underlying activity. Neither severity nor confidence establishes an attack probability or authorizes a response.

Some signals include possible ATT&CK references for investigation, including [Network Service Discovery](https://attack.mitre.org/techniques/T1046/), [Brute Force](https://attack.mitre.org/techniques/T1110/) and [Remote Services](https://attack.mitre.org/techniques/T1021/). The references alone cannot establish intent or successful execution.

## Local storage and verification

The learning ledger keeps case data, source fingerprints, allowlisted categories, timestamps and pseudonymous links. The report shortens alias values. Parent observations expire after seven days. An idle case closes after more than 48 hours without evidence. Closed cases expire after 30 days as the finalized boundary advances. A stopped worker delays expiry.

```powershell
python -m pytest -q tests/test_incidents.py tests/test_slow.py tests/test_learning.py tests/test_endpoint.py tests/test_api.py
```

The tests use isolated metadata and SQLite databases. They exercise the real rule detector, multi-day chains, unrelated activity, conflicting users, reused identifiers, rollback, replay, source visibility, manual closure, expiry, dashboard history and worker error handling. They do not estimate accuracy on independent attacks. See [the ML replay results](PART12_LIVE_ANOMALY.md#directed-pair-review-of-the-thirteen-misses) for the separate minute-level benchmark.
