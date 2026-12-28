# Part 24 | Independent network inspection

The approved inputs are live network metadata and stored NetSentry flow metadata. No Suricata, external rules service, PCAP reader, file scanner, application content search or TLS decryption is used. The engine runs on the monitored endpoint. It makes a decision for each inspected frame or stored flow and has no enforcement handle.

## Operation

Run commands from the project root in the project environment. Each inspector uses the adapter in `learning.interface`.

| Command | Result |
| --- | --- |
| `python scripts/inspect_network.py status` | Read the last live sample. A sample more than 30 seconds old is stale. |
| `python scripts/inspect_network.py watch` | Run while the current supervisor and Learning worker report running. |
| `python scripts/inspect_network.py live --seconds 30` | Run a separate bounded measurement, for 1 to 3,600 seconds. Stop a running inspector first. |
| `python scripts/inspect_network.py stop` | Request an inspector-only stop. The other passive workers keep running. |
| `python scripts/inspect_network.py stored --minutes 60` | Replay retained Learning flow buckets for a 1 to 1,440 minute window ending at the latest saved observation. |
| `python scripts/inspect_network.py stored --primary --minutes 60` | Run the same read-only check on the primary database. |
| `python scripts/inspect_network.py versions` | List the built-in and imported signature versions, selected release and fingerprints. |
| `python scripts/inspect_network.py platform` | Probe the Base Filtering Engine service and Windows filtering API availability. |
| `python scripts/inspect_network.py benchmark --count 200000` | Time in-memory inspection of small header fixtures, with no transmission. |

The live worker opens a non-promiscuous Ethernet listener, reuses the existing Npcap buffer helper and checks ownership using the process ID and creation time. It publishes aggregate counts approximately every five seconds to the database beside the primary database with suffix `.inspection.db`. The most recent report replaces the previous sample. The worker uses no login task. A new login or a stopped inspector requires starting it again. An interrupted listener or invalid active rule bundle can stop inspection without interrupting the original collectors.

The dashboard shows the last live counters under **Endpoint → Network inspection**. The existing authenticated `GET /api/inspection` route exposes the same live sample and the selected version. Stored analysis prints a separate result. It never changes the live counters or labels. Check the capture source, timestamps, worker status and signature version before comparing samples.

## Interpretation

- **Protocol evidence** counts recognized header structures on individual frames. These counts can include retransmissions. A frame with just a recognized port appears under hints. A header match is a heuristic. Neither count is a session or attack count.
- **HTTP** reports recognized request methods, status classes, framing ambiguity, duplicate Host fields and numeric lengths. Header values, addresses, URLs, credentials and cookies do not enter the output. The engine recognizes the HTTP/2 preface. It does not decode HTTP/2 streams.
- **DNS** checks the first question, length limits, compression references, flags and response codes. TCP DNS length prefixes are checked. Names are never returned by the inspector.
- **TLS** checks record framing, complete cleartext ClientHello fields, cipher counts, extension boundaries, ALPN presence, SNI length and offers of TLS 1.3. An offer does not establish the negotiated version. Record structure alone cannot establish a trusted peer. Additional header checks cover SSH, SMB, DHCP, NTP and selected QUIC long headers.
- **TCP** uses directional sequence ranges with wraparound, retransmission overlap, holes, midstream starts and FIN/RST cleanup. The initial sequence state can be incomplete if the listener joined an existing connection. A gap can be caused by normal reordering. A gap and a driver drop measure different things.
- **IP** checks IPv4 and IPv6 fragment offsets, final length, overlap and contiguous coverage. Ethernet supports up to two VLAN tags and IPv6 traversal is bounded. Ambiguous fragments are rejected. The two caches each hold up to 8,192 entries and 64 disjoint ranges per entry. The next lookup expires inactive TCP entries after 120 seconds and fragment sets after 30 seconds.
- **Privacy** restricts reassembly to byte positions and protocol metadata. There is no retained raw stream, reconstructed message or cross-segment application parser. An incomplete header can remain undecided. The current frame is processed transiently and discarded. The dedicated inspector persists no addresses, sequence values, names, paths, packet bodies or files.
- **Stored analysis** reads only selected columns, including lengths of previously saved names. A historical flow can cover many packets. The Learning collector normally has transport metadata only. No packet sequence, single-packet flag, ClientHello or HTTP framing evidence is inferred from a minute bucket.
- **Decision** is one of observe, review or would_block. A frame can match several rules. The outbound preview takes precedence. Inbound, local and unknown directions receive review only. This does not enqueue firewall actions, alter training labels or modify prevention settings.

## Rules and trusted updates

The seven built-in signatures cover invalid or overlapping fragments, ambiguous HTTP message lengths, duplicate Host fields, long DNS queries, unusual ClientHello cipher counts and large retransmission overlap. All are review aids. Verify the surrounding context before drawing conclusions.

Updates are complete JSON releases. A bundle replaces the entire active ruleset. Include all desired rules in the new version. The following example illustrates a rule for unusually large declared HTTP transfers.

```json
{
  "version": 2,
  "rules": [
    {
      "id": "large-declared-transfer",
      "action": "review",
      "when": {
        "protocol": "http",
        "direction": "outbound",
        "http_declared_bytes": {"min": 10485760}
      }
    }
  ]
}
```

Each rule requires an ID, an action and one to twelve predicates. An ID uses lowercase letters, digits and hyphens, starts with a letter and contains at most 48 characters. The only allowed actions are `review` and `would_block`. All conditions must match. A missing value fails the condition, including when testing a boolean for false. Numeric predicates support exact nonnegative integers or inclusive min/max bounds. See [the field allowlist](../src/netsentry/inspection_signatures.py) for all enums, booleans and numeric fields. The parser rejects arbitrary expressions, unknown keys, duplicate keys, duplicate IDs, invalid numeric types, bundles above 128 KiB and more than 256 signatures.

Obtain the release SHA-256 through an independently trusted channel. A digest computed solely from a downloaded file does not authenticate its origin. Supply the trusted lowercase hexadecimal fingerprint to the local operator command.

```powershell
python scripts/inspect_network.py install .\rules.json --trusted-sha256 $TrustedFingerprint
python scripts/inspect_network.py versions
```

The installer verifies the actual bytes before parsing and requires an increasing integer version. It stores releases in SQLite and pins the selected digest through the existing separate integrity store. A release that is staged but never pinned cannot become active. Restoring old behaviour requires a new higher version with reviewed rules. The worker checks for updates on each reporting interval. A successful switch resets engine counters and range state. Driver drops cover the lifetime of the current listener. An altered pinned release is rejected. This is local fingerprint trust and requires protecting the local installation and receipt store. There is no automatic public feed or publisher-key distribution.

## Filtering feasibility

On the monitored Windows machine the Base Filtering Engine reported running and the expected API exports were present. No policy handles were opened and no native filters or drivers were installed. For future authorized connection controls, Microsoft's [ALE layer documentation](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers) identifies outbound connect authorization for TCP connections and initial UDP exchanges. Application headers can arrive after that decision. Microsoft's [callout guidance](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/callout-driver-programming-considerations) recommends built-in filtering when sufficient. This release keeps decisions in the passive path. Neither native inline blocking nor its latency was tested.

## Verification

Run `python -m pytest -q tests/test_inspection.py` with the project environment. The tests exercise metadata privacy, first-contact and out-of-order ranges, wraparound, gaps, overlapping fragments, invalid lengths, release tampering, downgrade rejection, hot reload, ownership, dashboard rendering and authenticated access.

The December 28 Windows check processed three batches of 200,000 in-memory header fixtures. The median was about 79,000 frames per second. These repeated fixtures measure Python processing cost only. A separate live sample recorded 519 frames in approximately 31 seconds, including 225 TLS header matches, 10 DNS header matches and zero reported inspector driver drops. The primary database produced 35 DNS matches in 133 stored flows. The Learning sample had 4,005 flows with service hints only. The windows ended at different database timestamps. No field accuracy or maximum wire-rate claim follows from these measurements.
