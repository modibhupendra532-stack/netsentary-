# The cost of confirming an endpoint scan forecast

Research manuscript draft, December 2026. This retrospective study uses one historical validation group from the NetSentry project. It has no independent field validation.

## Abstract

How much warning does an operator lose when a detector requires agreement across successive observations? We compared raw random forest decisions with a temporal confirmation policy for a ten-minute port-scan forecast. Across 84 historical validation windows, confirmation reduced false positive windows from 22 to zero and reduced recall from 92% to 84%. Five issued warnings preceded five annotated scan starts by a median of 302.051 seconds. These results support evaluating event coverage alongside window-level classification. They leave the expected false-warning rate on independent workloads unresolved.

## 1. Motivation

An endpoint monitor makes repeated predictions as evidence arrives. One upcoming incident may make several successive windows positive. A classifier that flags each of those windows can achieve high recall while offering little guidance about how often to interrupt the operator. The design question is whether withholding isolated decisions preserves enough lead time for review.

NIST distinguishes network and host evidence in its guidance on intrusion detection [1]. This experiment limits inputs to aggregate network observations, so access to a particular Windows event channel cannot explain a warning. Following the ensemble approach in [2], we compare random forests on progressively more informative observations and assess temporal confirmation as a separate decision policy.

## 2. Materials and method

The registered historical lab dataset supplied 135 training windows. The later validation group supplied 84 windows, of which 50 preceded a scan within 600 seconds and 34 did not. A chronological separation check excludes overlap between the training horizon and the first validation anchor. The evaluator checks annotation fingerprints. It does not score the reserved test recordings.

At the end of each minute the full classifier receives flow count, packet count, byte total, a coarse burst-age category and a burst indicator. The category identifies a burst in the current minute, in the immediately preceding minute, or neither. The burst predicate uses configured traffic counts. A burst alone cannot establish the presence of a scan.

The full forest uses 128 trees, minimum leaf size four, balanced class weights and seed 42. A positive raw vote requires a score of at least 0.75. The temporal policy resets state on a gap or a recording transition. It checks coverage before issuing decisions and demands more persistent support after clustered bursts. Delivery requires three supporting votes. The policy never assigns a warning to an earlier time.

The comparison uses the same anchors for all rows. A positive label during abstention counts as a miss. The four warm-up abstentions in this replay occurred on negative windows. The table counts them as negative decisions while the coverage calculation excludes them. We report the Brier score for probabilistic outputs [3]. The confirmation policy supplies a decision only.

## 3. Results

| Predictor | TP | FP | FN | TN | F1 | Brier |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| No forecast | 0 | 0 | 50 | 34 | 0.000 | 0.5952 |
| Training prevalence | 50 | 34 | 0 | 0 | 0.746 | 0.2544 |
| Three counts | 48 | 29 | 2 | 5 | 0.756 | 0.2746 |
| Burst age | 49 | 25 | 1 | 9 | 0.790 | 0.2157 |
| Raw forest | 46 | 22 | 4 | 12 | 0.780 | 0.2225 |
| Confirmed | 42 | 0 | 8 | 34 | 0.913 | N/A |

The confirmed policy produced 42 true positives and eight false negatives, covering 80 of 84 decision windows. Compared with the raw forest it removed 22 false positive windows at a cost of four additional missed windows. The count of false positive windows cannot be interpreted as a count of operator notifications.

The burst-age comparator had lower probability error than the raw forest by 0.0067 on the Brier scale. The higher F1 of the confirmed decisions therefore provides no evidence of improved probability calibration.

At event level, the policy issued five warnings. Their observed leads, in ascending order, were 253.933, 283.108, 302.051, 433.092, 442.378 seconds. Every annotated event retained a warning under the tested timing offsets up to 120 seconds in either direction. Shifting timestamps tests sensitivity to annotation time while preserving the same traffic.

A separate check of 100 eligible owner-reviewed normal windows produced no delivered warnings and eight abstentions. This short sample supplies little information about rare false warnings or application changes over longer periods.

## 4. Interpretation and validity

The policy missed eight positive windows while retaining a warning for each of five events. That combination is possible because adjacent windows overlap. It does not establish how much time confirmation costs on each event relative to a different delivery policy. Measuring that difference would require paired issue times for both policies under the same notification rules.

The validation group informed earlier development. A recurring lab schedule could create predictable burst intervals. The five events share one recording group, making an independent-window confidence interval misleading. Neither the public detection replay nor replicated endpoint counts provide additional forecast campaigns.

A prospective study should freeze the vote threshold and persistence policy before collecting new campaigns. Split by recording, day and device. Record false notifications per monitored hour, missed events, decision coverage and paired lead times. Preserve interrupted intervals and report their duration separately. Use only authorized metadata and keep source recordings under local access controls.

## 5. Conclusion

The available replay suggests that temporal confirmation can reduce unnecessary positive decisions while preserving an opportunity to review each known event. It also shows a measurable recall cost. Independent campaigns are necessary before using these results to justify intervention.

## Reproducibility and sources

The [evaluation guide](PART22_EVALUATION.md) identifies the required files and commands. The [final report](NetSentry-Report.pdf) gives the wider implementation context. The verified bundle is `20261228T022010597113Z`. The relevant implementation files are `training/research_forecast.py`, `training/research_metrics.py` and `src/netsentry/truth.py` at revision `a59b842`. Raw endpoint and lab records are excluded.

1. Scarfone, K. and Mell, P. (2007). [Guide to Intrusion Detection and Prevention Systems](https://csrc.nist.gov/pubs/sp/800/94/final). NIST SP 800-94.
2. Breiman, L. (2001). [Random Forests](https://doi.org/10.1023/A:1010933404324). Machine Learning 45, 5–32. See also the [scikit-learn classifier reference](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html).
3. Scikit-learn developers. [Brier score loss](https://scikit-learn.org/stable/modules/generated/sklearn.metrics.brier_score_loss.html).
