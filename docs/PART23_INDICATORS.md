# Part 23 | Additional attack indicators

NetSentry reviews local metadata for twelve patterns. A prompt asks for investigation. It cannot establish malicious intent, authorize blocking, change a training label or prove that an attack was prevented.

## Operation

Use the existing current-login supervisor from [Part 21](./PART21_HARDENING.md). During passive monitoring it checks for new evidence every 30 seconds. No startup registration, elevated permissions or additional packet capture is needed. The following commands run from the project directory in the project environment.

```powershell
python scripts/indicators.py status
python scripts/indicators.py once
python -m pytest -q tests/test_indicators.py tests/test_contact_review.py
```

The status command is read-only. A single review reads existing collector data and native IPv4 tables, then writes local aggregate prompts. If the supervisor was already running before this upgrade, `python scripts/indicators.py bridge` keeps reviewing until the original supervisor stops, its identity changes or its status becomes stale. It also reads the two newly supported Defender event IDs without moving the existing observer's cursor. A newly launched supervisor runs the checks internally.

Use **Endpoint → Additional attack indicators** or the authenticated `GET /api/indicators` route. The report exposes at most 100 recent prompts, sample time, overall freshness and per-source coverage. The normal API grant and no-store controls apply. The status becomes stale after 90 seconds without an update. Check coverage separately, even on a current report.

## Evidence and limitations

| Category | Trigger | Interpretation |
| --- | --- | --- |
| DoS | At least 600 unacknowledged TCP SYN observations or 6,000 eligible inbound UDP datagrams from a single peer to one local service per complete minute | Retries, busy services and one-minute aggregation affect sensitivity. |
| DDoS | Same aggregate floor across at least 20 sources with no source contributing more than half | Source addresses do not establish separate attackers. Distributed pressure takes precedence. |
| ARP spoofing | The IPv4 default gateway keeps its address but its cached MAC changes on the monitored interface in one continuous session | Router failover is possible. A missing neighbour, ambiguous route or gap resets comparison. The check sends no probes. |
| DNS spoofing | A UDP client socket queries one resolver and sees both that responder and a different port-53 source in one minute, allowing the query in the preceding minute | This checks endpoint consistency. Port reuse can explain it. No DNS names, answers or transaction IDs are inspected. Encrypted DNS and spoofed same-source answers can escape this check. |
| Credential stuffing | At least ten failed network or remote-interactive logons for five account aliases from one peer within five minutes | Also compatible with spraying or broken automation. Needs Security events. No credentials are collected. |
| Privilege escalation | Security event 4732 adding a member to the built-in local Administrators group | Authorized administration can explain the change. A removal or ordinary privileged logon does not trigger it. |
| Persistence | Service installation, task creation or a watched startup folder or logon key changing | Routine software installation and updates can trigger the same prompt. |
| Ransomware | Ten creates and ten deletes in watched user locations by the same process and account aliases within one minute, or a Defender controlled-folder block | Sysmon counts events, not distinct files. No file contents or extensions are stored. Sync software and cleanup can resemble this pattern. |
| Unauthorized process | Defender attack-surface rule block, an Office child interpreter or an observed startup-folder launch | Process lineage alone cannot establish authorization. A Defender rule can cover activity beyond process creation. |
| Redirection | The active default gateway changes on the same interface or a watched hosts-file change is observed | VPN changes and legitimate edits can trigger this prompt. Route and neighbour checks cover IPv4 only. |
| Insider risk | At least 30 audited user-file access events followed by a Sysmon network connection under the same account alias within five minutes | A connection does not prove transfer. Backup software and shared accounts can cause matches. |
| Unusual encrypted communication | Small outbound TCP connections to the same public destination on port 443, 853 or 8443 in six consecutive complete minutes, with maximum aggregate size within 25% of the minimum | A port suggests a service. This does not verify encryption or inspect content. Periodic updates may match. |

The flood checks subtract recorded replies, exclude TCP buckets containing an acknowledgement and omit common response and discovery ports from the UDP count. The encrypted-service check uses SYN-bearing flows up to 4,096 wire bytes. Higher-volume activity or an already established connection can fall outside it.

## Data handling

The worker reads the last ten minutes of the current learning session. It requires complete, analyzed minutes without capture issues and verifies each minute's original flow count. Gaps reset temporal comparisons. When the input exceeds 50,000 rows it moves service pressure aggregation into SQLite and reports `flood_only`. Other network indicators are unavailable for that pass. The host window is ten minutes with a 20,000-event ceiling. Above that limit the host review reports `capacity_exceeded`. Disabled, denied or missing providers restrict coverage. The dashboard also reports these sources separately.

The companion database next to the configured primary database has the suffix `.indicators.db`. It stores source status, salted fingerprints of the latest gateway mapping, and the strongest count for each minute, category and reason. Prompt counts describe the corresponding threshold evidence. They are not unique incident totals. Old prompts expire after seven days of rolling collection. No raw addresses, process names, user names, log contents or payloads enter the indicator report. The companion ledger is independent of the automatic prevention path and the existing backup set.

## Verification scope

Automated tests use the production SQLite schema and local metadata fixtures. They cover all twelve categories, normal counterexamples, matching identities, gaps, deduplication, retention, dashboard rendering and API authentication. A 50,001-row SQLite window exercised the large-volume path and a reply-only negative control without generating network traffic.

On the monitored Windows computer the local route, neighbour, network ledger, Defender and system inputs were available. Security log access was denied and Sysmon was absent. The existing reviewed backup supplied 13 complete normal minutes with 9,864 matching flows. No network prompts appeared in those minutes. The other 131 reviewed minutes lacked retained flow evidence. The replay cannot establish field accuracy. A real service-installation prompt was observed and remains unclassified. No native firewall rules were created.
