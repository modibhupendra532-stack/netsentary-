# Part 3 capture and connection tracking

The local branch `codex/part3-stateful-capture` starts at Part 2 commit `0df62b8`. Verification ran on the monitored Windows laptop on 25 December 2026 using Python 3.15.2. Capture was passive. All checks used isolated databases. The original database, stored models, recordings, detector thresholds and firewall settings stayed unchanged.

## How to read the data

- Each adapter keeps independent bidirectional TCP and UDP sessions across the one-minute directional flow buckets. Session updates and flow counters share a transaction. A busy SQLite retry reuses the same packet classifications. Session retention follows the existing 90-day schedule.
- `GET /api/connections` returns recent sessions. `first_ip`, `first_port` and `first_direction` describe the first observed sender. `forward_packets` and `reverse_packets` count the two directions. `GET /api/events` includes `reply_count` per directional bucket.
- A TCP opening SYN establishes the observed initiator. The tracker checks both acknowledgements and sequence numbers before marking the three-way handshake complete. A SYN-ACK can answer an observed SYN even when the last ACK is missing. A midstream conversation has unknown initiator. A FIN from one side starts closing, two FINs indicate observed closure, and RST records a reset. These observations do not guarantee application success.
- UDP uses the first observed sender as a tentative initiator. Reverse datagrams indicate bidirectional traffic. The tracker does not infer application transactions or suppress UDP detection on that basis.
- A TCP bucket consisting entirely of identified replies is excluded as an initiating attempt for fast and slow scans, brute force, beaconing and lateral movement. Reply evidence remains available to pair with requests and to measure traffic volume. Mixed and historical buckets retain the existing checks. No rule thresholds changed.
- `duration_ms` counts elapsed time from the first to the last observed packet. Observation ends on timeout, tuple reuse, eviction, disconnect or shutdown even if no termination packet arrived. An abrupt process kill can leave the last observation without an end reason. Check capture health before inferring activity.
- Each adapter holds at most 16,384 active sessions. The oldest idle tuple is evicted at capacity. Idle limits are 300 seconds for established TCP, 30 seconds for UDP, partial and closing connections, and 5 seconds for terminal TCP records to absorb trailing packets. A new opening SYN with a new sequence starts a new session.
- Repeated TCP sequence starts with matching direction, data length and SYN/FIN bits are counted as suspected retransmissions within the most recent 32 distinct segments. Pure ACKs are excluded. The estimate can miss overlapping ranges, resegmentation or delayed repeats. Sequence and ACK values stay in memory. The tracker persists no packet bodies.
- The collector opens each resolved adapter once. With multiple listeners it compares the latest 4,096 transport signatures using the exact capture timestamp, direction, endpoints, size, flags, sequence, ACK and transport checksum. Matching observations on different adapters are counted once. Same-adapter retransmissions remain visible. Time skew and header rewriting can defeat this conservative check.
- `--health` displays per-adapter snapshots refreshed about every ten seconds. During capture, queued packets can temporarily separate received and committed totals. Kernel drops come from the last available libpcap sample. Queue drops count observations rejected by the application. Traffic missed while a listener is down cannot be measured by either counter.

## Historical migration

A SHA-256 checked copy of the original database and available WAL was initialized twice. Both passes preserved 49,337 virtual-adapter flows and 1,748 Wi-Fi flows. The 89,693 packets and 20,200,578 bytes were unchanged. No historical sessions or reply labels were fabricated. SQLite quick check passed and the foreign-key check returned zero errors.

## Windows live checks

| Passive observation | First check, 35 s | Final check, 100 s |
| --- | ---: | ---: |
| Frames delivered to callback | 1,128 | 2,762 |
| Ignored non-IP frames | 4 | 8 |
| Wi-Fi IP packets saved | 1,124 | 2,734 |
| Virtual Ethernet 2 IP packets saved | 0 | 20 |
| TCP sessions | 38 | 76 |
| UDP sessions | 18 | 41 |
| Completed TCP handshakes | 8 | 28 |
| Suspected retransmissions | 14 | 38 |
| Malformed packets / queue drops | 0 / 0 | 0 / 0 |

The final run recorded 62 IPv6 sessions and 27 TCP closures with FINs from both sides. It counted 2,736 TCP/UDP packets and 18 ICMPv6 packets. Totals reconciled to 2,754 packets and 863,227 bytes across flow buckets and traffic counters. The two connected adapters each reported zero sampled kernel drops. Duplicate suppression was tested offline. No duplicate was observed during either live sample.

At 25 seconds in the final run, the test harness closed only the Wi-Fi capture socket. The collector retired the affected sessions, reopened the listener once and stored new traffic. The virtual listener remained active. No operating-system adapter was disabled. Physical Ethernet was disconnected throughout. Npcap could open that adapter and query statistics. **Live wired traffic and a physical cable reconnect remain UNVERIFIED.** To finish the hardware check, connect the wired adapter on the monitored laptop, use `--capture --interface "Ethernet"`, and check that normal wired traffic increases both the adapter's stored count and its flow totals. Check a physical reconnect during a planned interruption and verify capture resumes with fresh session IDs.

Each sample was replayed through Part 2 and Part 3 correlation, feature generation, detection and risk scoring on separate copies. Two-way SQLite comparisons showed no differing correlations or feature vectors across 110 and 256 flows respectively. Both versions returned zero alerts on both samples. These short observations cannot establish detection accuracy or a change in false-positive rate. The connection API returned 56 and 117 records respectively, and both API health checks succeeded.

## Controlled reply comparison

An offline fixture used 40 ordinary client connections to one HTTPS port. The client SYN and server SYN-ACK shared a millisecond timestamp on each connection. The final client ACK followed one millisecond later. The tracker recorded 40 handshakes and identified 40 server replies. Part 2 produced one port-scan alert on the return traffic. Part 3 produced zero on the same 80 directional flows. The regression tests also verify that mixed buckets remain eligible and genuine initiating flows still trigger the existing detectors. This is one reproducible false-positive case.

## Queue comparison

The Part 2 and Part 3 callback and SQLite writer processed the same offline UDP workload with capacity 4,096. Other tests shared the machine. The results describe these runs only.

| Workload | Part 2 stored | Part 2 drops | Part 3 stored | Part 3 drops |
| --- | ---: | ---: | ---: | ---: |
| 10,000 at 1,000 packets/s | 10,000 | 0 | 10,000 | 0 |
| 12,000 unpaced | 4,608 | 7,392 | 4,352 | 7,648 |

Every submitted observation was accounted for. Both versions saturated the bounded queue during the unpaced burst. Part 3 dropped 256 more observations on that run. Sustained high-rate capacity remains unverified.

Reproduce these measurements from each revision using the existing offline benchmark.

```powershell
python scripts/bench_live.py --queue 10000 --rate 1000
python scripts/bench_live.py --queue 12000 --rate 0
```

## Automated verification

The isolated final run used `python -m pytest -q` with the native firewall opt-in disabled. All 49 Python files under `src`, `tests` and the main CLI matched the working sources by SHA-256.

```text
261 passed, 2 skipped in 339.73s (0:05:39)
```

The two skips cover opt-in native Windows Firewall rollback. The focused capture and tracker rerun passed all 18 tests. No native firewall action was executed.
