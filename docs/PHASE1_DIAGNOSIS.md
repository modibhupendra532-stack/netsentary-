# Continuous monitoring diagnosis

**Evidence cutoff** 31 December 2026, 09:34:49 local time (UTC+05:30). The seven-day window starts on 24 December at the same time. Baseline revision `d800049`. No program change preceded this review.

## What is known

The last reported observation on 28 December at about 19:24 coincides with a power-off request at 19:24:46, a session logoff at 19:24:50 and a power transition at 19:24:51. The next boot record is at 20:24:48 and logon at 20:24:51. **The first hour matches a shutdown. The entire 62-hour absence cannot be attributed to sleep.** There were further logons and power transitions. A current-login supervisor ends with the session. Restarting the computer does not automatically start this deployment. A missed manual relaunch is a plausible explanation for the awake intervals. The actual post-login launch history is unknown.

A. The documented 10 h 19 min interruption on 28 December is consistent with a power-off at 08:43:22, logoff at 08:43:26 and boot at 18:59:50. This accounts for about 10 h 16 min. The difference of roughly three minutes could include shutdown, login and relaunch time. The Part 26 report documents recovery after restart. The first component to stop and exact restart order are unknown. There is no evidence of autonomous recovery across logoff.

B. The user-reported interval from approximately 28 December 19:24 to the cutoff is open, about 62 h 11 min. Rows marked B are **within** that interval. Do not add their durations to it. The first component to stop and any short autonomous retries are unknown. No sustained return to monitoring was reported.

**81 minutes** is a longest observed run, not a configured cutoff. The configured collection target is 15 days of accumulated observations. A session change, missing minute, quality issue or incomplete analysis can break a run. No permitted record locates that run's end. A common cause with A is **unknown**.

## Timeline of possible interruptions

All times are December 2026. Each interval starts with the first power-off request or, where absent, the logoff. It ends at the next boot event. The first row combines two requests seven seconds apart. Every listed boot has type 1. Durations describe OS boundaries, not precise capture outage lengths. For **every row**, first stopped component and automatic restart are **unknown**. A and B refer to the aggregate evidence above. In all other rows it is unknown whether collection had even started. No inferred interval counts as verified healthy time or as an additional verified outage.

| Start | Next boot | Duration | OS evidence | Monitoring link |
| --- | --- | ---: | --- | --- |
| 24 11:18:56 | 24 20:38:57 | 09:20:01 | Power-off request and power transition | Unknown |
| 24 22:09:07 | 25 12:07:19 | 13:58:12 | Power-off request and logoff | Unknown |
| 25 15:50:40 | 25 19:41:35 | 03:50:55 | Power-off request and logoff | Unknown |
| 25 22:13:32 | 26 08:17:31 | 10:03:59 | Power-off request and logoff | Unknown |
| 26 09:14:40 | 26 15:26:28 | 06:11:48 | Power-off request and logoff | Unknown |
| 26 17:57:35 | 26 21:02:54 | 03:05:19 | Power-off request and logoff | Unknown |
| 26 22:41:58 | 27 09:17:39 | 10:35:41 | Power-off request and logoff | Unknown |
| 27 10:21:42 | 27 11:40:44 | 01:19:02 | Power-off request and logoff | Unknown |
| 27 11:54:00 | 27 13:29:48 | 01:35:48 | Power-off request and logoff | Unknown |
| 27 13:31:26 | 27 14:01:17 | 00:29:51 | Power-off request and logoff | Unknown |
| 27 14:01:40 | 27 14:03:04 | 00:01:24 | Logoff and power transition | Unknown |
| 27 14:03:29 | 27 15:08:10 | 01:04:41 | Power-off request and logoff | Unknown |
| 27 15:54:20 | 27 19:43:48 | 03:49:28 | Power-off request and logoff | Unknown |
| 27 19:51:08 | 27 21:32:49 | 01:41:41 | Power-off request and logoff | Unknown |
| 27 22:41:14 | 28 07:44:17 | 09:03:03 | Power-off request and logoff | Unknown |
| 28 08:43:22 | 28 18:59:50 | 10:16:28 | Power-off request and logoff | A |
| 28 19:24:46 | 28 20:24:48 | 01:00:02 | Power-off request and logoff | B |
| 28 21:18:29 | 30 10:16:12 | 36:57:43 | Power-off request and logoff | B |
| 30 11:24:49 | 30 11:42:02 | 00:17:13 | Power-off request and logoff | B |
| 30 13:02:47 | 30 13:06:27 | 00:03:40 | Power-off request and logoff | B |
| 30 13:08:16 | 30 15:24:17 | 02:16:01 | Power-off request and logoff | B |
| 30 16:13:56 | 30 19:03:42 | 02:49:46 | Logoff and power transition | B |
| 30 19:04:24 | 31 09:16:59 | 14:12:35 | Power-off request and logoff | B |

There was also a boot on 24 December at 10:15:49 with no preceding shutdown established in the window. The opening interval is unknown. Additional standby transitions lasting over one minute occurred on 25 December 14:49:19–14:54:27 (5m08s), 20:54:27–21:04:42 (10m15s), and 30 December 11:07:43–11:11:56 (4m13s), 11:22:20–11:23:51 (1m31s), 15:40:17–16:13:30 (33m13s). Shorter transitions and repeated entries around boots do not establish missed monitoring. No unexpected-shutdown event 6008 or critical power event 41 was returned.

## Evidence limits and decision

Windows System and session event timestamps were filtered to power, boot and login transitions. The classification uses power-off requests (1074), session logoff/logon (23/21), boot (27), power (42, 107, 506, 507) and wake (1). A 107 timestamp immediately after 42 alone would give a misleading three-second interval here. No identity, machine name or event message is included.

Nine root logs predated the window. The project source, test, script and documentation directories contained no current worker logs. The prior report records A. The aggregate cutoff and longest run were supplied in the request. The protected data directory, databases, heartbeats, worker checkpoints, interruption rows and any logs there were excluded. Thus an exhaustive monitoring-gap timeline and component order cannot be reconstructed under the access boundary. There is no permitted evidence to assign these gaps to a crash, driver fault, full disk or manual monitoring stop.

The learning ledger already excludes long sampling delays and restarts. The supervisor already retries absent requested workers with backoff. It cannot relaunch itself after logoff. A live owner alone can still produce a misleading running status while capture is stale. Limit changes to truthful status, ensuring existing workers survive a temporary supervisor heartbeat delay where appropriate, and independent observation of coverage. Do not install persistence or guess a power cause from a wall-clock jump.
