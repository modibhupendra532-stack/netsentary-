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

## Original queue comparison before the burst fix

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

## Burst fix verification

The follow-up compared `d89b07e` with the revised writer on the same Windows laptop. The original benchmark sent no traffic over the network. It fed decoded UDP headers to the capture callback and wrote to temporary SQLite databases. Rate 0 means the producer ran without sleeps. These results measure the callback, session tracker and database writer.

The shipped per-adapter queue now has 4,096 base slots and a reserve of 16,384. Both share one FIFO so a new packet cannot overtake buffered packets. The callback still uses non-blocking admission. The writer takes batches of 256 to 2,048 depending on backlog, and writes up to 40 session snapshots per SQLite statement. Session and flow updates continue to commit together.

| Offline workload | Runs | Packets saved per run | Queue drops per run | Largest sampled backlog |
| --- | ---: | ---: | ---: | ---: |
| Original 12,000 unpaced, 4,096 slots | 5 | 4,352 | 7,648 | 4,096 |
| Revised 12,000 unpaced, 20,480 slots | 5 | 12,000 | 0 | 11,232 |
| Revised 20,000 unpaced | 3 | 20,000 | 0 | 19,232 |
| Revised 10,000 at 1,000/s | 1 | 10,000 | 0 | 41 |
| Revised 60,000 at 10,000/s | 1 | 60,000 | 0 | 2,612 |
| Revised ten bursts of 12,000, 1.2 s apart, same writer | 1 | 120,000 | 0 | 11,231 |

The extra capacity absorbed the short burst. At the old 4,096 limit, even the revised writer dropped 6,112 to 7,392 packets in three 12,000-packet runs. With both versions set to 20,480 slots, both saved every packet. Median elapsed time for three runs at that equal capacity was 1.615 s before and 1.022 s after the batching change. Other tests shared the laptop.

The ten-burst run took 11.782 s and produced 1,000 flows of exactly 120 packets each. Two concurrent offline listeners also stored 12,000 TCP and 12,000 UDP packets in a shared database with 3,000 completed TCP handshakes and 6,000 UDP sessions. No observations were dropped. Checks reconciled stored counts with session totals.

With a stopped writer, Python allocation tracing measured 1.57 MiB at 4,096 queued header-only UDP observations and 7.89 MiB at 20,480. The next observation was rejected and counted. Actual memory depends on metadata and the number of adapters. Continuous input above processing capacity can still exhaust the queue.

During a separate 30-second passive check, Wi-Fi stored 883 packets and virtual Ethernet 2 stored 8. Two non-IP frames were ignored. The 891 IP packets and 260,771 bytes matched the traffic counters. All 889 eligible transport packets matched session counts. Both listeners reported zero sampled kernel drops and zero queue drops. This normal-traffic check does not establish a maximum live network rate. Physical Ethernet testing remains deferred.

The focused suite passed 31 tests. The isolated full run of `python -m pytest -q` used matching source and configuration files. The two skips cover the same native firewall rollback checks.

```text
264 passed, 2 skipped in 164.35s (0:02:44)
```

## Passive capture buffer follow-up · 26 December 2026

[Npcap statistics](https://npcap.com/guide/wpcap/pcap_stats.html) report capture-buffer loss separately from the application queue. The original Wi-Fi learning session reported 11,869 driver drops during a burst with no queue overflow. The collector now requests a 32 MiB kernel buffer on each Windows pcap listener when opened. A zero `driver_buffer_bytes` indicates fallback to adapter defaults. This is handle-local. No operating-system or startup setting is changed.

On a single Windows Ethernet-framed pcap handle, metadata-only learning now reads ordinary IP TCP/UDP headers from Scapy's raw receive interface and sends only observations to the queue. Other link types, IP extension headers, fragments, ordinary application-aware capture and multi-adapter duplicate detection still use Scapy dissection. `fast_packets` records how many packets followed the new header path.

The original listener and a separate updated listener observed one ordinary HTTPS dependency download on Wi-Fi concurrently. The original counter rose from 11,869 to 19,318 (+7,449). The updated 65-second listener received 13,992 packets, ignored eight, stored 13,984 and reported zero driver drops, queue drops and malformed packets. SQLite totals matched stored counts. The parser, tracking and learning regression suite passed 46 tests. The test measured the combined change at the observed load. Larger or sustained bursts can still exhaust finite buffers, and earlier losses cannot be recovered. The ledger continues to exclude unreliable intervals.

After a graceful restart on the existing ledger, the updated background process observed a repeat 12.7 MB transfer at 11.1 MB/s. The downloaded file hashes matched. At the next health check the collector had stored 12,296 packets, with the requested buffer active and both loss counters at zero.

## Sustained Wi-Fi load follow-up · 26 December 2026

The earlier 32 MiB buffer alone proved insufficient. During a heavy interval the session reached 3,025,430 driver drops and 54,300 queue drops. The affected traffic was predominantly repeated inbound TCP segments on relatively few connections.

On an eligible Windows learning listener, the collector now requests up to 160 bytes of each ordinary Ethernet IP TCP/UDP frame from Npcap, reads the original wire size and derives TCP data length from the IP and TCP headers. Other protocols and IPv6 extension chains keep the normal driver copy limit. Existing Scapy exclusion filters are preserved. A zero `header_slice_bytes` indicates that the driver slicing optimization is inactive. Single-adapter learning can briefly wait for queue space (up to 10 ms per full enqueue, counted in `queue_waits`). A failed wait still counts as a drop. The queue limit stays unchanged.

The tracker classifies packets in arrival order. Within each transaction the writer combines repeated metadata updates for a directional minute bucket before SQLite upsert. This preserves the first and last timestamps, flags, SYN and reply counts, bytes and packets. Application metadata and missing TCP flags use the existing ordered path. The session and flow changes commit together.

| Check | Before | After |
| --- | ---: | ---: |
| Offline 300,000 inbound 1,514-byte TCP observations at 30,000/s across eight flows, queue drops | 123,904 | 0 |
| Same unpaced burst, queue drops with aggregation alone and with bounded waits | 186,999 | 0 |
| Concurrent Wi-Fi listeners during the same HTTPS downloads, additional driver drops | 16,756 | 0 |

The unpaced run stored all 300,000 observations in 8.59 seconds including drain. Session, flow and traffic totals reconciled. The 50-second updated listener stored 77,515 packets and 92,806,724 bytes with zero malformed packets, queue drops or driver drops. After a graceful collector reload the same two dependency downloads (67.2 MB) matched by file hash. The learning heartbeat subsequently reported 68,533 stored packets and zero losses. The ledger recorded a 9.41-second pause. The endpoint observer stayed active.

Counters belong to a collector session. The old session's cumulative driver drops reached 3,042,186 after the comparison. Earlier gaps remain excluded. The checks exercise a bounded transfer and an offline repeated-flow workload. Sustained input beyond processing capacity, many distinct new connections or a locked database can still exhaust finite buffers.
