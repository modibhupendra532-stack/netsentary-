# NetSentry · Endpoint attack detection and early warning

Final project report, December 2026. Implementation `a59b842`. [Print edition](NetSentry-Report.pdf) · [Hinglish viva practice](PART26_VIVA.md)

## Project proposal and abstract

Can one Windows computer use network metadata to flag suspicious contacts and warn an operator before a scan starts, while showing how much evidence supports each decision?

NetSentry records flow summaries and local socket observations. It compares current behaviour with reviewed history, links related evidence into incidents and tests whether a warning would have reached the operator in time. The operating policy during this study was monitor-only.

The research question has two different clocks. A detector may use a completed minute to describe what just happened. A forecast must stop reading evidence at its issue time. We report both tasks so that a late observation cannot improve a warning retrospectively.

### What the experiments showed

On 140 previously examined public-data minutes, directional context flagged 23 of 24 scan minutes and none of 116 benign minutes. A separate review prompt covered the remaining minute. The same development data informed those changes.

On a different lab replay, confirmation removed 22 false positive windows but also removed four true positives. All five annotated scan starts still had an earlier warning. The median lead was 302.051 seconds in a single recording group.

### Deliverables and success criteria

An operator should be able to follow a flag back to a time window, inspect missing evidence and see whether the system abstained. A reviewer should be able to reconstruct the comparisons without receiving private telemetry. Wider deployment depends on new campaigns and independent endpoints.

### Reading guide

Pages 3–4 cover the study and requirements. Pages 5–10 describe the implementation. Pages 11–16 cover data, experiments and limitations. Pages 17–20 cover installation, operation, future work and sources.

## Literature and research gap

Scarfone and Mell distinguish network, host and behavioural monitoring in NIST SP 800-94 [1]. NetSentry uses the distinction to preserve the origin of each observation. A service connection can show contact, while an authentication event can supply different evidence about the outcome.

The Canadian Institute for Cybersecurity publishes CIC-IDS2017 with labelled traffic and extracted flow features [2]. Its time-labelled data allow the same observations to reach several detectors. A flow exporter can lose details that the live collector sees, so the experiment identifies which rules it can project.

Engelen, Rimmer and Joosen found issues in flow construction and labelling in CICIDS2017 [3]. The present experiment keeps the normalized input fixed, discloses which minutes influenced development and separates contemporaneous evidence from later findings.

Lundberg and Lee describe additive feature attribution [4]. NetSentry uses one explicit training-median reference and enumerates all subsets of five counts. A change in the model score describes the model’s response under that substitution. It cannot prove why a person generated the traffic.

### Gap addressed by this project

On a single endpoint, an operator needs to know whether a flag has a plausible local owner, whether coverage was continuous and whether a warning came early enough to matter. A single benchmark score leaves those questions unanswered.

### Objectives

Compare rules with learned contact patterns on the same minutes. Measure warning cost at both window and event level. Show where extra context raises false alarms. Keep evidence and enforcement decisions separate and make the assumptions visible to the operator.

### Research hypothesis

Adding direction and recent contact history should reduce ambiguous flags. Requiring confirmation before warning should reduce false positive windows, potentially at the cost of recall. The comparisons on pages 12–15 test those tradeoffs on previously seen data.

## Software requirements specification

The monitored user runs collectors on an authorized Windows machine. An analyst reviews local evidence. An operator controls grants and model changes. The traffic generator belongs to a separate lab project and has no role on this machine.

| ID | Required behaviour | Acceptance evidence |
| --- | --- | --- |
| F1 | Store bounded network metadata. Show losses and interruptions. | Health view and capture counters, Parts 3 and 7 |
| F2 | Associate a process only when the socket and time evidence support it. | Attribution tests, Part 5 |
| F3 | Flag rule matches, compare trends and retain the evidence time. | Learning, slow activity and incident views, Parts 4 and 13–14 |
| F4 | Score future risk only with eligible history. Show missing decisions. | Model and warning tests, Parts 12, 16 and 22 |
| F5 | Keep outbound intervention subject to policy and approval. | Policy tests, Part 18. Native checks remain pending. |
| F6 | Restrict local views and record operator activity. | Access and recovery checks, Parts 20–21 |
| F7 | Merge reviewed summaries without duplicating endpoint minutes. | Fleet replay and suspension tests, Part 25 |

### Operational requirements

Require a current grant for protected views. Preserve a known gap instead of imputing idle traffic. Retain no packet bodies, cookies or credentials. A repeated import must leave totals unchanged and a conflicting import must roll back.

Deployment assumes a supported capture driver and enough free disk space. The operator should check capture coverage before interpreting a quiet period. Offline throughput is a measurement of one path, with no guaranteed wire rate.

## Implemented architecture

The original diagram described the initial collector, analyzer and dashboard. The current implementation also has an isolated learning ledger, endpoint evidence, metadata inspection and a local fleet database. Each route below follows the direction of information flow.

```mermaid
flowchart LR
    N0["Scapy capture"] -->|Flow summaries| N1["Primary SQLite"]
    N2["psutil sockets"] -->|Time and tuple match| N3["Feature vectors"]
    N4["Features and rules"] -->|Forecast and risk| N5["Policy review"]
    N6["Learning minutes"] -->|Memory and trends| N7["Incident timeline"]
    N8["Windows events"] -->|Endpoint ledger| N7["Incident timeline"]
    N9["Network metadata"] -->|Passive inspector| N10["Protocol counts"]
    N11["Completed minutes"] -->|Fleet ledger| N12["Fleet review"]
```

### How the paths meet

A primary alert links to its feature vector. Process attribution can be missing. The learning worker evaluates completed minutes independently. The incident view can add endpoint context where the required channel is available. The operator reads these views through Streamlit or the authenticated local API.

### Deployment boundary

The supervisor manages the current login. The inspector and fleet watcher follow it as separate processes. Fleet exchange uses an explicit file import. There is no remote command channel, hosted management server or honeypot in this deployment.

## Database schema

The diagram shows selected tables, using referencing table first. Each arrow follows a SQLite foreign key from the named column to the parent ID. Many child records may point to the same parent unless the child column is unique.

```mermaid
flowchart LR
    N0["correlated_events"] -->|network_event_id| N1["network_events"]
    N0["correlated_events"] -->|process_event_id| N2["process_events"]
    N3["feature_vectors"] -->|correlated_event_id| N0["correlated_events"]
    N4["forecasts"] -->|feature_vector_id| N3["feature_vectors"]
    N5["alerts"] -->|feature_vector_id| N3["feature_vectors"]
    N5["alerts"] -->|primary_forecast_id| N4["forecasts"]
    N6["actions"] -->|alert_id| N5["alerts"]
    N7["prevention_reviews"] -->|request| N6["actions"]
    N8["fleet_minutes"] -->|node| N9["fleet_nodes"]
```

### Keys and missing evidence

The process link and primary forecast are optional. The review request is also its table’s primary key. The last relationship lives in a separate fleet database and points to fleet_nodes.node. Its child key is the pair (node, minute).

### Separate local stores

The learning ledger uses UTC minute as the key for learning_minutes. It retains session and quality fields. learning_alert_flows connects an alert to its supporting network event in that ledger. Application code reads across stores. It never assumes that unrelated database IDs identify the same person or connection.

## Data flow and trust boundaries

Level 0 identifies the parties and information that cross the monitored computer’s boundary. The receiving operator controls which offline summaries enter the central ledger.

```mermaid
flowchart LR
    N0["Adapter and OS"] -->|Network metadata| N1["NetSentry"]
    N2["Authorized operator"] -->|Reviewed files| N1["NetSentry"]
    N1["NetSentry"] -->|Evidence and gaps| N3["Local analyst"]
```

### Level 1 · Internal processing

```mermaid
flowchart LR
    N0["1   Observe"] -->|Flow and socket data| N1["D1   SQLite"]
    N2["2   Correlate D1"] -->|Feature records| N3["D2   Evidence"]
    N4["3   Assess D2"] -->|Alerts and forecasts| N5["D3   Decisions"]
    N6["4   Review D3"] -->|Authorized display| N7["Local console"]
    N8["5   Validate import"] -->|Aggregate minutes| N9["D4   Fleet"]
```

### Privacy controls

The inspector reads protocol metadata. It does not decrypt TLS, scan file contents or write packet payloads. DNS names, addresses and process information can still reveal activity. Protect local databases and backups. Share only the reviewed summaries needed for the stated purpose.

An intelligence feed needs independent verification before installation. Installed indicator fingerprints are pseudonymous and can be guessed from a short list of candidates. The live run had no external feed.

### Ethical use

Monitor only authorized machines for a stated purpose. Limit access and sharing, and record uncertainty before attributing intent to a user. A false accusation can harm a legitimate user even when the monitor leaves traffic unchanged.

## UML interaction and state models

The learning sequence below shows the accepted path for a completed minute. A gap ends the scoring path for that minute. The console can still report why the observation was unavailable.

```mermaid
sequenceDiagram
    participant Collector
    participant Ledger
    participant Worker
    participant Console
    Collector->>Ledger: Persist minute and quality
    Worker->>Ledger: Read completed interval
    Ledger->>Worker: Counts and evidence
    Worker->>Ledger: Record decision
    Console->>Ledger: Read under grant
    Ledger->>Console: Return evidence
```

### State diagram · Observation quality

```mermaid
flowchart LR
    N0["Collecting"] -->|Healthy full minute| N1["Eligible for review"]
    N0["Collecting"] -->|Gap or packet loss| N2["Excluded from fit"]
    N3["Pending review"] -->|Owner confirms normal| N4["Check training gates"]
```

These states summarize operator decisions. A confirmed minute must also pass the model’s completeness, traffic and suspicion checks. An excluded interval has no automatic path back into a trusted training set.

### Use cases

A viewer can inspect incidents and coverage. An operator can review eligible models through the Training Center. An authorized local administrator can manage file imports from the command line. Reading a score never approves a firewall action.

## Detection and anomaly scoring

The collector groups traffic by flow. Correlation uses socket endpoints and observation time, keeping unknown ownership explicit. Rule detectors examine scan patterns, service openings, recurring contacts, transfer volume and lateral movement. Some patterns also occur during retries or legitimate file sharing.

### Low-rate activity

The extended review uses up to seven days of contact summaries. Slow discovery counts distinct target ports for one directional pair across at least three UTC hours. At most 60% of new targets may occur in a single hour. This spread check reduces the influence of one short burst.

Gradual upload review requires activity across at least six hours. Each hour contributes at most one quarter of the configured byte minimum. The sent-to-received ratio must also pass its gate. A scheduled backup can meet these conditions. File contents and intent remain unknown.

### Anomaly model

Isolation Forest uses the path length needed to isolate an observation in an ensemble of trees. NetSentry compares transformed activity counts against a model fitted on reviewed normal minutes. Training, threshold calibration and holdout follow chronological order with a 60/20/20 split.

Low support or frequent normal threshold crossings keep an identity diagnostic. Since the holdout contributes to this decision, deployment needs a later independent check.

### Local explanation

For each subset of five features, replace omitted features with their training medians. Average the score change for a feature over the possible orders of inclusion. The 32 subset scores yield an additive baseline and five contributions. Contact-pattern overrides appear separately.

### Two feature sets

The public replay uses flows, packets and bytes because the source exposes a limited view. The live network explanation covers flows, packets, upload, download and connections. Comparing their raw forest scores as if they came from one model would be misleading.

## Forecasting and prevention

The historical forecast asks whether a port scan starts in the next 600 seconds. It uses only information available at the decision time. Validation compares a silent predictor, training prevalence, simple counts, burst age and the full random forest.

### From a window to a warning

The replay uses 128 trees, minimum leaf size 4, balanced class weights, seed 42 and a 0.75 decision threshold. Persistence and three supporting votes govern warning delivery. A warm-up abstention can miss an event, so the scoring denominator keeps those windows.

Keep the historical port-scan experiment separate from the live session escalation task. The verified research bundle had no active session escalation model. A model trained to recognize the start of a scan cannot establish that an incident will escalate.

### Primary risk calculation

For measured sources, divide the sum of weighted normalized evidence by the sum of available weights and scale to 100. Defaults assign 40 to the rule score, 30 to anomaly evidence and 30 to forecast probability. Missing evidence contributes no weight.

| Priority | Low | Medium | High | Critical |
| --- | --- | --- | --- | --- |
| Score | Below 40 | 40 to &lt;70 | 70 to &lt;90 | 90 to 100 |

### Intervention boundary

The current policy observes traffic. Inbound and local activity stay under review. Outbound restrictions require a separate eligible decision and approval. The study recorded no native application or rollback trials. Rates for those operations remain undefined.

### Worked example

For a rule score of 80 and an anomaly score of 0.50 with no eligible forecast, weighted points total 4,700. Available weights total 70. The resulting 67.14 falls in the medium band. This example illustrates the calculation and carries no attack label.

## Datasets and evaluation design

The December 28 evaluation used Python 3.15.2 and scikit-learn 1.9.1 on Windows. The study compared three sources separately. No public flow minutes entered the owner-reviewed Windows baseline.

| Source | Unit and support | Role |
| --- | --- | --- |
| CIC-IDS2017 | 360 training and 78 calibration minutes, 140 test minutes | Compare detectors on normalized flow metadata |
| Lab recordings | 135 training windows, 84 validation windows in one group | Evaluate a 600-second forecast against five event starts |
| Windows endpoint | 26 owner-reviewed normal minutes, including 19 supplemental minutes | Measure normal flags after model freeze |
| Normal forecast check | 100 eligible windows, 8 abstentions | Check warning delivery against reviewed normal use |

### Preparation and exclusions

The public adapter buckets deduplicated flows by completion minute. It approximates SYN evidence from counts. Missing acknowledgements and incomplete reply information limit rule projection. The test split contained no bot or brute-force positives. It supports no estimate for those classes.

The historical lab comparison uses the validation group. The reserved lab test split remains unscored. Window overlap creates dependence between observations. The number of windows must never stand in for the number of independent campaigns.

### Reproduction record

The verified research bundle was generated at 02:20 UTC on 28 December 2026. Its manifest and regenerated HTML matched the saved JSON. Dataset version prefixes are 5d8d76e81ec4 for CIC and ab8706c8a46d for the lab. The full input references and command appear in the Part 22 runbook.

## Detection on public flow data

Every method saw the same 24 scan-labelled and 116 benign minutes. A true positive means a flag occurred in a labelled minute. That timing alone cannot identify the responsible connection.

| Method | TP | FP | FN | TN | F1 |
| --- | --- | --- | --- | --- | --- |
| Rules only | 1 | 6 | 23 | 110 | 0.065 |
| Isolation Forest | 2 | 0 | 22 | 116 | 0.154 |
| Context model | 20 | 2 | 4 | 114 | 0.870 |
| Context with history | 23 | 3 | 1 | 113 | 0.920 |
| Hybrid | 20 | 7 | 4 | 109 | 0.784 |
| Hybrid with history | 23 | 8 | 1 | 108 | 0.836 |
| Directional context | 23 | 0 | 1 | 116 | 0.979 |
| Including review prompts | 24 | 0 | 0 | 116 | 1.000 |

### Reading the differences

History added three positive minutes to the context model and one extra benign flag. Combining projected rules with history raised benign flags from three to eight without finding another positive minute. Directional filtering then removed apparent reply fragments in this replay.

The last row includes a review-only condition designed after inspecting the miss. A service outage could look similar. Treat that row as a regression check. It does not justify an accuracy claim or a blocking rule.

### Scoring definitions

Precision = TP / (TP + FP). Recall = TP / (TP + FN). F1 = 2TP / (2TP + FP + FN). The false positive rate uses all benign minutes as its denominator. An empty denominator leaves the corresponding rate undefined.

## How context changes the flags

Each pair shows scan minutes flagged in teal and benign minutes flagged in amber. Both bars use counts on a common scale. The populations contain 24 and 116 minutes respectively.

| Observation | Scan minutes | Benign minutes |
| --- | --- | --- |
| Rules only | 1 | 6 |
| Isolation Forest | 2 | 0 |
| Context model | 20 | 2 |
| Context with history | 23 | 3 |
| Hybrid with history | 23 | 8 |
| Directional context | 23 | 0 |

### Timing matters

Directed-pair evidence was direct in 20 positive minutes. Earlier evidence supported three follow-ups. For one additional minute only a later observation supplied the missing link. Counting that later observation at the earlier decision time would leak future information.

### Why direction matters

An exporter can split a large transfer into small fragments. Replies from a service to many client ports can also look like broad contact attempts. The revised adapter checks evidence about direction and accompanying traffic. It can still discard relevant evidence on a reused socket.

The adapter uses public flow byte fields. Applying the same filter to Windows wire-byte counters would require a fresh comparison. The graph excludes the extra review prompt.

## Forecast tradeoffs

The replay asks whether a scan starts in the next ten minutes. Of 84 decision windows, 50 precede an event and 34 do not. Each method uses the same time anchors.

| Observation | True positives | False positives |
| --- | --- | --- |
| Three counts | 48 | 29 |
| Burst age | 49 | 25 |
| Raw forest | 46 | 22 |
| Confirmed | 42 | 0 |

### Confirmation and missed windows

The raw model flagged 46 of 50 positive windows and 22 of 34 negatives. The confirmation rule retained 42 true positives and no false positives. Its recall was 84% and its F1 was 0.913. It abstained in four negative warm-up windows. Decision coverage was 80/84.

### Probability quality

The Brier score averages squared probability error against a binary outcome. Lower values indicate smaller errors. The raw forest scored 0.2225 against 0.2157 for the burst-age model. Confirmation returns a decision, so the comparison supplies no Brier score for it.

An event can have several positive windows. A missed window and a successful advance warning can therefore occur in the same episode. The next page measures lead time by event.

### What an operator gains

At a fixed review budget, fewer false windows reduce interruptions. The cost here is eight missed positive windows, versus four for the raw forest. The deployment decision needs a separate estimate of missed events per campaign.

## Warning time and normal use

Lead equals the annotated event start minus the corresponding eligible warning time. The five observations below appear in ascending order. They belong to a single historical recording group.

| Observation | Lead in seconds |
| --- | --- |
| Rank 1 | 253.933 |
| Rank 2 | 283.108 |
| Rank 3 | 302.051 |
| Rank 4 | 433.092 |
| Rank 5 | 442.378 |

Median lead was 302.051 seconds. All five events retained an earlier match across the tested shifts of up to 120 seconds in either direction. The shifts reuse the same observations. They add no independent campaigns.

### False flags on the Windows endpoint

| Variant | Flags / normal minutes | Observed fraction |
| --- | --- | --- |
| Network | 0 / 26 | 0.0% |
| With memory | 10 / 26 | 38.5% |
| With application | 5 / 26 | 19.2% |
| With process | 5 / 26 | 19.2% |

These are separate comparisons. Their flagged minutes may overlap. A memory signal can be useful for investigation while producing too much noise for intervention. The normal-only sample cannot measure recall.

A separate forecast check issued no warnings across 100 normal windows, including eight abstentions. More reviewed hours across different workloads are needed before estimating a field false-warning rate.

## Verification and limitations

The isolated Windows suite passed 580 tests in 296.29 seconds on the final rerun. Two opt-in Windows policy tests required administrator access and remained skipped. Passing tests establish the checked software behaviour. They cannot measure detection accuracy.

| Experiment | Recorded result | Boundary |
| --- | --- | --- |
| Offline callbacks | 600,000 stored, 0 dropped in 60 seconds at 10,000 offered per second | Bypasses the physical network and capture driver |
| Synthetic rule timing | Threshold at packet 14, 550 ms of event time | Separate from 1,254.56 ms of wall time for the full batch |
| Fleet ledger | 4,900 rows across 100 logical IDs in 2.17 s. Report took 109.83 ms. | Serial imports from one replicated source |
| Attribution check | Five feature contributions and the baseline reproduced a score of 0.422375. | One model observation, no attack label |

### Threats to validity

The team inspected the public test split during development. Burst timing may reflect a lab schedule. Only one Windows computer supplied native evidence. A single positive event can generate multiple correlated windows. Independent performance remains unknown.

A session interruption left roughly 10 hours and 19 minutes without learning evidence. After restart the supervisor, endpoint, inspector and fleet worker resumed. The gap excludes any claim of continuous 24-hour coverage.

Neither native firewall effectiveness nor performance relative to Suricata, Snort or Zeek was measured. The additional operating-system adapters have controlled counter tests only. No honeypot or live external indicator feed participated.

## Installation on Windows

Use an authorized monitored PC with Git, Python and a functioning Npcap installation. The repository specifies Python 3.12 as its baseline. The recorded research environment used 3.15.2. Start from the checked-out repository root. Run these commands in PowerShell.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python run_netsentry.py
```

### Check the configuration

Open config/settings.yaml. Choose the actual adapter in learning.interface. Confirm monitor-only mode, approval requirements and loopback dashboard binding. Verify the database location before running collectors. Use a clean environment for a new installation.

### First login on a new installation

Check status first. Start only missing workers. Learning and Endpoint each need a separate terminal. Run the session launcher and health command in another terminal. The session launcher applies to the current login. Leave login registration disabled unless the operator separately chooses it.

```powershell
python scripts/learn.py status
python scripts/endpoint.py status
python scripts/learn.py start
python scripts/endpoint.py start
.\scripts\session.ps1 -Action Start
python run_netsentry.py --health
```

### Local console

Start Streamlit in a separate terminal. Generate a short-lived viewer grant in a private terminal and enter it at the local sign-in screen. Keep the grant out of logs, slides and screenshots.

```powershell
python -m streamlit run src/netsentry/dashboard.py --server.address 127.0.0.1
python scripts/operations.py issue --role viewer --minutes 10
```

## Using the monitor

Open the dashboard at http://127.0.0.1:8501. Start with System Health. Check the selected adapter, time of the latest observation, disk reserve and loss counters. A quiet dashboard during stale capture has no evidentiary value.

### Investigate one alert

Open Alerts and inspect the supporting flows, direction and process match. In Incidents, compare the case timeline with the evidence available at each timestamp. Check Slow Activity for repeated behaviour and ML Anomalies for a feature-level explanation. Record a plausible benign explanation before escalating.

### Optional local views

Start each watcher in its own terminal when the supervisor and Learning Mode are running. Use the status commands if a watcher may already exist. The local API requires an access grant.

```powershell
python scripts/inspect_network.py status
python scripts/fleet.py report
python scripts/inspect_network.py watch
python scripts/fleet.py watch
python -m uvicorn netsentry.api:app --app-dir src --host 127.0.0.1 --port 8000
```

### Review and recovery

Check Fleet for source freshness and coverage. Counter-only endpoints cannot supply rule evidence. Use only independently verified files for enrollment. Review active access and backups before changing settings. The supervised backup excludes some stores and model files, so retain protected recovery material separately.

```powershell
python scripts/operations.py audit
python scripts/operations.py verify
python run_netsentry.py --prevention report
```

To end the current session, stop the fleet and inspection watchers, then use the session launcher with -Action Stop. Check independently started observers separately. Run python scripts/learn.py pause for Learning and python scripts/endpoint.py stop for the endpoint observer.

## Proposed future architecture

The present console accepts reviewed files. The following deployment design is a proposal. It would require explicit authorization, evidence of device identity and operational testing before use.

```mermaid
flowchart LR
    N0["Authorized agents"] -->|Protected delivery| N1["Receiver validation"]
    N2["Validated minutes"] -->|Per-device storage| N3["Cross-device review"]
    N4["Human analyst"] -->|Decision and expiry| N5["Audit and recovery"]
```

### Independent experiment

Freeze the feature definitions, cutoffs and confirmation policy before collecting more labels. Assign complete campaigns to disjoint groups by time and endpoint. Record all missing observations, keep labels hidden until scoring ends and preserve a separate final test set.

Measure event recall, false warnings per monitored hour and the distribution of lead times. Include benign retry storms, backups and routine file sharing. Compare external sensors on equivalent observations only after their own installation and data permissions are settled.

### Deployment gates

Verify a second authorized computer, native Linux and macOS counters, physical Ethernet under sustained load, clock drift and recovery after disconnection. Evaluate Windows administrative log visibility and rule rollback separately. Honeypot integration remains deferred.

### Conclusion

A local metadata monitor can produce traceable warnings on the available recordings. The clearest measured tradeoff was a reduction in false windows accompanied by lower window recall. The project supports operator review while independent campaigns and native policy trials remain open.

## References and evidence index

The source links below support the literature discussion. The project’s measurements come from the named local experiments.

1. [Scarfone, K. and Mell, P. (2007). Guide to Intrusion Detection and Prevention Systems. NIST SP 800-94.](https://csrc.nist.gov/pubs/sp/800/94/final)
2. [Canadian Institute for Cybersecurity, University of New Brunswick. Intrusion detection evaluation dataset, CIC-IDS2017.](https://www.unb.ca/cic/datasets/ids-2017.html)
3. [Engelen, G., Rimmer, V. and Joosen, W. (2021). Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study. IEEE SPW, pp. 7–12.](https://intrusion-detection.distrinet-research.be/WTMC2021/index.html)
4. [Lundberg, S. M. and Lee, S.-I. (2017). A Unified Approach to Interpreting Model Predictions. NeurIPS 30.](https://proceedings.neurips.cc/paper/2017/hash/8a20a8621978632d76c43dfd28b67767-Abstract.html)

### Project evidence

Implementation a59b842. See config/settings.yaml and src/netsentry/database.py, risk.py, severity.py, explain.py and fleet_analysis.py. The operating guides in docs cover capture and learning in Parts 3–13, incidents and policy in Parts 14–18 and controls in Parts 19–21.

Research replay 20261228T022010597113Z. Use docs/PART22_EVALUATION.md for dataset registration prerequisites and the exact replay commands. The bundle contains report.json, report.html and manifest.json. On the original authorized installation, verify it with the command below.

```powershell
python -m training.research verify data/reports/part22-20261228T022010597113Z
```

Parts 23–25 document the review indicators, network inspector and capacity protocol. The local Part 25 validation record supplies the model score and fleet timing. Raw ledgers, registered recordings, access material and device identifiers are excluded from this submission.
