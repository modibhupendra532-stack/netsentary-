# Part 5 · Process correlation and host telemetry

Branch `codex/part5-process-correlation` starts at Part 4 commit `45c0c13`. Verification ran on the monitored Windows laptop with Python 3.15.2 on 25 December 2026. Historical tests used a disposable database copy. Live tests wrote to separate empty databases. No traffic generator, firewall action or model deployment was used.

The isolated `python -m pytest -q` run passed 292 tests. Two administrator-only Windows policy tests remained disabled. The tests cover schema upgrades, repeated reconciliation, PID reuse, failed polls, birth and exit observations, parent chains, byte accounting, retention, API responses and Streamlit views.

## Reading the results

Run `python run_netsentry.py --correlate` on the selected deployment database to initialize the new schema and reconcile historical evidence. The operation updates persisted decisions and runs the launcher's normal retention policy. For offline review, use a separate configuration pointing to a database copy. Existing decisions carry a legacy label until replay. Newly collected flows without a decision are pending.

- **Processes → Attribution** shows the eligible denominator, match count, coverage, confidence and bytes by reason. The two freshness checks use the latest actual process and socket observations on this endpoint. A source is stale after three regular poll intervals. No recent sockets may also mean the host was idle.
- **Live Events** and the event API expose the decision reason and identity confidence. The API returns the verified PID and birth time when available. An unconfirmed flow PID remains a hint. Feature extraction still uses evidence available by the flow's end time.
- **Process traffic** groups by host, PID and birth time. **Applications** groups by host and reported process name, so different executables with the same name share a total. The figures include captured headers and retransmissions. Outbound, inbound, local and unknown-direction bytes stay separate. Unassigned traffic remains visible. Each network bucket contributes once, even on databases containing duplicate historical decisions.
- **Lifecycle** identifies existing processes at startup as baseline. A verified birth after that baseline is created. A previously inaccessible older process first seen later is discovered. Termination records the first observed absence or confirmed PID replacement. It does not establish the exact exit time. An inaccessible sample, failed PID enumeration or collector shutdown alone cannot generate an exit. Select an event to follow verified parent PID and birth pairs up to 64 levels. Missing, newer or expired parents stop the chain. Retention covers 90 days. Historical process snapshots alone do not create retroactive lifecycle events.

An eligible record is a directional TCP or UDP flow bucket with valid endpoints, usable ports, known direction and any required IPv6 scope. Eligibility is independent of whether a matching socket was sampled. The rate measures coverage. Independent ground truth for ownership accuracy is unavailable.

High confidence requires matching endpoints, a consistent PID and birth, and a process snapshot in the configured window. A wildcard or peerless binding requires an independent matching flow PID and carries moderate confidence. Conflicts, PID reuse, observed exits and ambiguous bindings leave ownership unresolved. A listener alone cannot establish who received an inbound packet.

## Historical diagnosis

The original 407 matched buckets survived replay with identical process references. Of 51,085 buckets, 831 were ineligible and 50,254 eligible. Coverage was **407 / 50,254 = 0.81%**. A second pass inserted and updated zero decisions. Foreign key and integrity checks passed.

| Decision reason | Buckets |
| --- | ---: |
| No matching local socket | 40,505 |
| No same-host process sample in the time window | 7,890 |
| Binding lacked independent PID evidence | 770 |
| Multiple possible owners | 464 |
| Missing IPv6 scope | 412 |
| Exact socket and process | 407 |
| Unsupported transport | 365 |
| Listener or inactive socket only | 142 |
| Missing process snapshot for the socket owner | 76 |
| Unknown direction | 54 |

The dominant group was 46,710 inbound TCP SYN-only buckets. Of these, 38,990 had no matching socket, 7,606 had no host samples and 114 had only a listener or inactive socket. On Wi-Fi, 407 of 1,107 historical TCP buckets matched. Faster sampling cannot recover missing historical evidence.

Both traffic reports independently reconciled to 51,085 buckets, 89,693 packets and 20,200,578 bytes. The event API returned all ten observed reason classes. Streamlit returned the first 50 process rows in 3.50 seconds on this copy after the query switched to the identity index. The three new aggregate views each loaded in under 0.3 seconds in that run.

## Sampling and live checks

The original full scans took 4.94–5.51 seconds against a three-second target. A separate timing of parent lookup across 289 PIDs took 3.64 seconds. The collector now uses a single Windows parent map when supported by psutil, with per-process lookups as a fallback. It distributes CPU and memory sampling across a cycle and prioritizes new processes and owners of newly connected sockets. New observations leave the legacy username field empty.

The regular interval remains three seconds. The default discovery target is 500 ms. The final run had 11 regular and 54 discovery polls. The initial scan took 1.68 seconds. Subsequent regular scans took 0.65–0.75 seconds. These are best-effort intervals. Busy hosts and restricted process access can still cause misses. Processes and connections entirely between checks can go unseen.

| Passive Windows run | First check | Final check |
| --- | ---: | ---: |
| Received / stored packets | 882 / 880 | 857 / 855 |
| Ignored packets | 2 | 2 |
| Driver, capture queue and host queue drops | 0 | 0 |
| Eligible / all flow buckets | 90 / 95 | 102 / 105 |
| Matches using regular socket samples only | 52 | 59 |
| Matches including discovery samples | 58 | 67 |
| Test child births / exits with verified parent | 6 / 6 | 6 / 6 |

The comparison used the same flows and process evidence in each run. An in-memory copy retained only socket samples within five milliseconds after regular host counter timestamps. Each completed regular socket batch was observed zero or one millisecond after its counter. Removing the extra observations reduced matches by six and eight respectively. The two live workloads differ from the historical workload. Their rates cannot establish a general improvement in accuracy.

In the final run, 67 of 72 TCP buckets matched. All 30 eligible UDP buckets stayed unresolved. Overall coverage was **67 / 102 = 65.69%**. Two ICMPv6 buckets and one unscoped IPv6 bucket were ineligible. The six local test children in each run only slept for 1.05 seconds and exited. Both databases passed integrity and foreign key checks. The offline replay benchmark exported valid JSON and reported zero stale feature vectors.
