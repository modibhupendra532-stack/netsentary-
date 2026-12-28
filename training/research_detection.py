"""Matched-minute replay of public data, using only the metadata available at completion."""

import json
from collections import defaultdict
from pathlib import Path

from netsentry import activity, anomaly, dataset_sources, detect, tuning
from netsentry.settings import Settings

from .center import _dataset
from .contact_review import Bucket, Review
from .research_metrics import binary


class MinuteRules:
    """Project CIC SYN counts onto the subset of NetSentry rules supported by the CSV."""

    def __init__(self, minutes: set[int]) -> None:
        self.minutes = minutes
        self.groups = defaultdict(list)
        self.count = 0

    def observe(self, at: int, fields: tuple) -> None:
        """Keep only potential probe or service evidence. No label enters this path."""
        if at not in self.minutes:
            return
        ts, src, sport, dst, port, proto, direction, packets, size, syn, dur = fields
        if direction == "internal" or proto not in ("6", "17") or (proto == "6" and not int(syn)):
            return
        self.count += 1
        event = detect.Event(self.count, self.count, self.count, "offline", "csv", at,
                             int(ts)+int(dur)//1000, int(ts), src, dst, int(sport), int(port),
                             "TCP" if proto == "6" else "UDP", direction, int(packets), int(size),
                             2 if int(syn) else 0, "", None, {}, {}, {}, {})
        if proto == "17":
            self.groups[at, "udp", min(src, dst), max(src, dst)].append(event)
        else:
            if detect._ProbeWindow._tcp_strict(event):
                self.groups[at, "tcp", src, dst, direction].append(event)
            rule = tuning.current["brute_force"]
            if event.port in rule["service_ports"] and event.sport and 0 < event.size <= rule["max_attempt_bytes"]:
                self.groups[at, "service", src, dst, direction, port].append(event)

    def flags(self) -> set[int]:
        """Score completed minute buckets before notification cooldown, retaining reverse UDP context."""
        hits = set()
        for key, group in self.groups.items():
            at, kind = key[:2]
            if at in hits:
                continue
            group.sort(key=lambda e: (e.end, e.fid))
            if kind == "udp":
                # For each direction use the last eligible anchor and the same reverse-flow filter.
                reverse = {}
                last = {}
                for e in group:
                    k = (e.direction, e.src, e.dst, e.sport, e.port)
                    reverse[k] = min(e.first, reverse.get(k, e.first))
                for i, e in enumerate(group):
                    other = "outbound" if e.direction == "inbound" else "inbound"
                    earlier = reverse.get((other, e.dst, e.src, e.port, e.sport), e.first)
                    if detect._ProbeWindow._udp_candidate(e) and earlier >= e.first:
                        last[e.direction, e.src, e.dst] = i
                if any(detect._udp_scan(group[i], group[:i+1]) for i in last.values()):
                    hits.add(at)
            elif kind == "tcp":
                # Repeated-port evidence can end before an unrelated final probe.
                if detect._scan(group[-1], group):
                    hits.add(at)
                elif len({e.port for e in group}) < tuning.current["port_scan"]["min_ports"]:
                    last_single = {e.port: i for i, e in enumerate(group) if e.packets == 1}
                    if any(detect._repeated_scan(group[i], group[:i+1]) for i in last_single.values()):
                        hits.add(at)
            elif detect._brute(group[-1], group):
                hits.add(at)
        return hits


def evaluate(cfg: Settings, version: str, path: Path) -> dict:
    """Fit on benign training data. Use validation for limits and test only for scoring."""
    info, rows = _dataset(cfg, version)
    if info["source"] != "cicids2017" or not info["split_ready"]:
        raise ValueError("Expected a registered chronological CIC-IDS2017 dataset")
    test = [r for r in rows if r[2] == "test"]
    rules = MinuteRules({r[0] for r in test})
    contacts, labelled = {}, {}
    buckets = {r[0]: Bucket() for r in rows if r[2] in ("validation", "test")}

    def observe(at: int, fields: tuple) -> None:
        rules.observe(at, fields)
        if at in buckets:
            buckets[at].observe(fields)

    batch = dataset_sources._cic(path, contacts, labelled, on_flow=observe)
    if batch.fingerprint != info["source_sha256"]:
        raise ValueError("CSV differs from the registered source")
    train, calibration = ([(r[0], r[3:6]) for r in rows if r[2] == part and json.loads(r[-1])["benign"]]
                          for part in ("train", "validation"))
    forest = anomaly._fit([v for _, v in train], [v for _, v in calibration], [], width=3)
    if not forest or not test:
        raise ValueError("Insufficient replay coverage")
    patterns = {at: group.features(include_services=True) for at, group in contacts.items()}
    limits = activity.fit([patterns[t] for t, _ in train], [patterns[t] for t, _ in calibration])
    rule_hits = rules.flags()
    history = activity.PairHistory()
    predicted = defaultdict(list)
    relations = defaultdict(lambda: defaultdict(set))
    review = Review()
    extra = []
    for at, session, _, flows, packets, size, _ in test:
        values = anomaly._values((flows, packets, size), 3)
        high = max((x-c)/s for x, c, s in zip(values, forest["center"], forest["scale"])) >= 2.5
        raw = anomaly._score(forest, values) > forest["threshold"]
        direct = (high and raw) or activity.peak(limits, patterns[at])[0] > 1
        for pair, minute, anchor, relation in history.step(at, session, contacts[at], limits):
            relations[minute][relation].add(pair)
        followup = bool(relations[at]["followup"])
        adjusted, first = review.step(at, session, buckets.pop(at), limits, high and raw)
        predicted["Directional context"].append(adjusted)
        predicted["Including review prompts"].append(adjusted or first)
        extra.append(first and not adjusted)
        predicted["Rules only"].append(at in rule_hits)
        predicted["Isolation Forest"].append(raw)
        predicted["Context model"].append(direct)
        predicted["Context with history"].append(direct or followup)
        predicted["Hybrid"].append(direct or at in rule_hits)
        predicted["Hybrid with history"].append(direct or at in rule_hits or followup)
    # Match labels only after decisions. A future anchor can never rescue a missed minute.
    actual = [1-json.loads(r[-1])["benign"] for r in test]
    matched = {key: 0 for key in ("direct", "followup", "prior", "unlinked")}
    for row, attack in zip(test, actual, strict=True):
        if attack:
            at = row[0]
            key = next((k for k in ("direct", "followup", "prior")
                        if relations[at][k] & labelled[at]), "unlinked")
            matched[key] += 1
    # An additional sanity check only. Validation was already used for calibration.
    review = Review()
    prompt_check, labels = [], []
    for at, session, split, *_, encoded in rows:
        if split == "validation":
            _, first = review.step(at, session, buckets.pop(at), limits, False)
            prompt_check.append(first)
            labels.append(1-json.loads(encoded)["benign"])
    return dict(version=version, source_sha256=batch.fingerprint, split="test",
                review_only=binary(actual, extra), validation_prompts=binary(labels, prompt_check),
                training=len(train), calibration=len(calibration), threshold=forest["threshold"],
                models={k: binary(actual, v) for k, v in predicted.items()}, labelled_pair_minutes=matched,
                by_label={key: sum(json.loads(r[-1])[key] for r in test)
                          for key in sorted(json.loads(test[0][-1]))})
