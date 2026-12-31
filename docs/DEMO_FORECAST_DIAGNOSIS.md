# NetSentry demo forecast diagnosis and detection measurements

**Conclusion.** The main problem is weak predictive information that carries over from synthetic
training to unseen sessions. The confirmation policy then suppresses the few isolated high votes.
Zero delivered warnings is the expected result of those inputs under the existing policy. The
measurements give no evidence of a broken notification path. They do not establish that lowering
a threshold would help.

## SIMULATION · Synthetic scan forecast

The reference is the unchanged Checkpoint 2 recipe at `1c3f9fd` on Python 3.12.16. The original
model lived in memory. For this audit the same fixed-seed forest was reproduced from the 200
synthetic training sessions alone. Its votes, decisions and notifications matched all 10,722
frames in the ten saved synthetic walkthroughs. No evaluation session, real recording or reserved
partition entered fitting or calibration. No model was published. No thresholds were changed.

### Probability distribution

Each completed minute predicts a scan onset in the next 600 seconds. Only anchors with a full
future horizon are scored. Adjacent windows overlap. These are uncalibrated positive-class
forest scores on a 0–1 scale. Training scores are in-sample.

| SIMULATION · Synthetic | Windows | Minimum | Median | Maximum |
| --- | ---: | ---: | ---: | ---: |
| Training, all eligible | 211,751 | 0 | 0.00002027 | 0.998805 |
| Training, positive | 400 | 0.952185 | 0.986141 | 0.998805 |
| Training, negative | 211,351 | 0 | 0.00002027 | 0.995496 |
| Unseen, all eligible | 106,082 | 0 | 0.00002027 | 0.997783 |
| Unseen, positive | 236 | 0 | 0.00002027 | 0.787184 |
| Unseen, negative | 105,846 | 0 | 0.00002027 | 0.997783 |

The model saw 400 positives among 211,751 training windows (0.19%). All 400 training
positives cleared 0.75. Only 2 of 236 unseen positives cleared it. Of 101 unseen scores
at or above 0.75, 99 occurred on negative windows. The maximum unseen score came from
a negative example. The measured separation on the training positives did not transfer.

### Where delivery stopped

The original `demo_run.inputs` and `targets` supplied features and separate outcomes.
The audit ran `training.research_forecast.calls` on complete sessions, including their
unscored tails. It then counted the first applicable exclusion per window in the order
below. This ordering avoids double counting when the coverage check and low votes coincide.

| SIMULATION · Synthetic unseen | Windows excluded | Windows remaining |
| --- | ---: | ---: |
| All windows across 100 sessions | — | 107,082 |
| Missing future coverage for evaluation | 1,000 | 106,082 |
| Minimum positives | 0 | 106,082 |
| Abstention during history warm-up | 400 | 105,682 |
| Additional abstention rule | 0 | 105,682 |
| Forest score below 0.75 after warm-up | 105,591 | 91 |
| Burst on the voting minute | 0 | 91 |
| Insufficient consecutive qualifying votes | 91 | 0 |
| Three-vote delivery confirmation or cooldown | 0 | 0 |

- The research fit checks that both training classes exist. There is no additional
  per-window minimum-positive or probability-uncertainty gate in this route.
- Future coverage is an evaluation filter only. The final ten anchors of each session
  contributed 25 above-threshold votes and zero warnings. Coverage of past activity is
  a separate delivery requirement. Five continuous minutes are needed. The first four
  minutes of each session abstained, including 10 high votes. None of the 400 were positives.
- Looking at the threshold independently, 105,981 eligible scores fell below it,
  including 390 warm-up windows. The threshold alone rejected 234 positive windows.
  The two remaining positives failed persistence. No positive was lost to warm-up.
- In `truth._persistent_votes` a burst resets the streak. The usual requirement is five
  high, non-burst minutes. After an isolated burst the requirement is three whole minutes,
  rising to eight after repeated bursts. The longest eligible streak was three. No streak
  satisfied the requirement in force at the time. No window reached the downstream
  three-vote delivery check. This also explains why zero false warnings gives little reassurance.

### Was there anything to forecast?

| SIMULATION · Synthetic precursor definition | Events with at least one qualifying window |
| --- | ---: |
| Complete ten-minute look-ahead ending at or after the onset, with anchor strictly before onset | 56/56 |
| At least one nonempty, history-ready window before onset | 56/56 |
| Generator's optional preparatory service contacts in that horizon | 30/56 |
| Model's compact-burst flag in the preceding horizon | 19/56 |
| Compact-burst flag before the first scan of the session | 0/56 |
| Any vote at or above 0.75 in the preceding horizon | 4/56 |
| Delivered warning | 0/56 |

The 56 labels were peaks in 20 scan-bearing sessions. Of those sessions, 11 had the
optional prelude. The audit identified these contacts from synthetic metadata after
inference using the generator's same-peer opening pattern. Peer identity never enters
the model. Of the 56 onsets, 36 had an earlier scan in their horizon. Later peaks can
therefore appear to have precursors from an attack already in progress. The two high
positive windows covered four onsets because their horizons overlapped.

The forest uses only flow, packet and byte counts, burst age and a burst flag.
Training backgrounds were steady. Unseen backgrounds alternated busy and idle periods,
and 76 of 236 positive windows had no flows. A prior observation was available for every
event, but a reliable, distinct early signal was often missing. These observations support
a data and generalization diagnosis with persistence as the final gate. No alternative
model or threshold was selected from these results.

## Detection results

Minute rows retain the original category-by-minute scoring. The confusion matrix is
TP / FP / TN / FN. Precision, recall and F1 are percentages. FA/h counts notifications
per covered negative hour for that category. Blank denominators and absent timing
evidence are N/A. A forecast abstention is a miss on a positive window.

Event rows use the first same-category alert timestamp, before any later evidence
upgrade. The delay is the median signed difference in seconds from labelled start
among detected events only. One event can be detected at most once. Overlapping
event windows can contain the same alert. Extra alerts inside a matching window add
no detections for that event and count as no false alarms.

- Synthetic intervals use the generator's exact half-open bounds, including separate
  peaks. A gradual-upload finding counts under data exfiltration as in minute scoring.
- Kali annotations are point timestamps. The two-second early allowance reflects
  the offset documented in [Part 15](PART15_GROUND_TRUTH.md). The reserved fourth
  recording stays excluded. Short gaps supply no negative time.
- CIC uses each uninterrupted run of same-category positive completion minutes on the
  Part 6 monitored endpoint. A missing or negative minute breaks a run. Delays use
  the first labelled minute boundary. These are activity episodes with approximate timing.
- All sources allow 60 seconds after the labelled interval for minute aggregation.
  Only Kali permits an early alert. Event FA/h divides alerts outside the union of
  those windows by observed hours outside that union. Overlap is removed once.

### SIMULATION · Synthetic unseen sessions

**Minute level**

| Task | TP / FP / TN / FN | Precision | Recall | F1 | FA/h |
| --- | --- | ---: | ---: | ---: | ---: |
| Scan | 20 / 0 / 107026 / 36 | 100 | 35.71 | 52.63 | 0 |
| Authentication | 20 / 0 / 107018 / 44 | 100 | 31.25 | 47.62 | 0 |
| Beaconing | 13 / 0 / 106934 / 135 | 100 | 8.78 | 16.15 | 0 |
| Data exfiltration | 206 / 3 / 8882 / 97991 | 98.56 | 0.21 | 0.42 | 0.0203 |
| Scan forecast | 0 / 0 / 105846 / 236 | N/A | 0 | 0 | 0 |

**Event level**

| Detection | Detected / total | Median delay (s) | FA/h |
| --- | ---: | ---: | ---: |
| Scan | 20 / 56 | 22.419 | 0 |
| Authentication | 26 / 64 | 35.316 | 0 |
| Beaconing | 9 / 10 | 242.321 | 0 |
| Data exfiltration | 10 / 10 | 65120.192 | 0.0203 |

These numbers demonstrate the mechanism only. Twenty distinct first alerts covered
26 authentication intervals after tolerance. All ten long upload episodes eventually
had a finding, but the median wait was about 18.1 hours. The minute table counts
the whole upload interval as positive. The forecast warned on 0/56 events, with
400 abstentions and no measurable lead time.

### REPLAY · Kali lab recordings

**Minute level**

| Task | TP / FP / TN / FN | Precision | Recall | F1 | FA/h |
| --- | --- | ---: | ---: | ---: | ---: |
| Scan | 18 / 3 / 218 / 3 | 85.71 | 85.71 | 85.71 | 0.8145 |
| Scan forecast | 0 / 0 / 39 / 70 | N/A | 0 | 0 | 0 |

**Event level**

| Detection | Detected / total | Median delay (s) | FA/h |
| --- | ---: | ---: | ---: |
| Scan | 21 / 21 | 3.893 | 0 |

Three alerts fell in a different minute from their labels but within tolerance.
The forecast warned on 0/21 events, with eight abstentions and no measurable lead time.
These recordings were previously reviewed during development.

### REPLAY · CIC-IDS2017

**Minute level**

| Task | TP / FP / TN / FN | Precision | Recall | F1 | FA/h |
| --- | --- | ---: | ---: | ---: | ---: |
| Scan | 0 / 0 / 845 / 26 | N/A | 0 | 0 | 0 |
| Authentication | 13 / 0 / 744 / 114 | 100 | 10.24 | 18.57 | 0 |
| Scan forecast | 0 / 0 / 717 / 75 | N/A | 0 | 0 | 0 |

**Event level**

| Detection | Detected / total | Median delay (s) | FA/h |
| --- | ---: | ---: | ---: |
| Scan | 0 / 10 | N/A | 0 |
| Authentication | 1 / 4 | 9.778 | 0 |

This uses recorded flags only. The forecast abstained on 28 windows and issued
no warnings. Independent onset times are unavailable, so forecast event timing is
N/A. Neither replay establishes field performance.
