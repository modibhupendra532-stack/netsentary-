"""Bounded review indicators. Inputs are metadata, outputs contain no identities."""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from ipaddress import ip_address
from statistics import median
from typing import Iterable

from .learning import MINUTE

CATEGORIES = {
    "dos": "Concentrated service flood", "ddos": "Distributed service flood",
    "arp_spoofing": "Gateway neighbour change", "dns_spoofing": "Competing DNS responders",
    "credential_stuffing": "Multi-account sign-in failures", "privilege_escalation": "Privilege change",
    "persistence": "Persistence indicator", "ransomware": "Destructive file behaviour",
    "unauthorized_process": "Process policy or lineage", "redirection": "Redirection indicator",
    "insider": "Unusual account activity", "encrypted_pattern": "Periodic secure-service traffic",
}


@dataclass(frozen=True)
class Finding:
    """A review prompt, never a blocking instruction or an attribution of intent."""

    at_ms: int
    category: str
    reason: str
    count: int
    confidence: str = "low"


def pressure(at: int, protocol: str, total: int, largest: int, peers: int) -> Finding | None:
    """Use only unacknowledged openings or unsolicited datagrams to one local service."""
    limit = 600 if protocol == "TCP" else 6000
    distributed = total >= limit and peers >= 20 and largest*2 <= total
    if distributed:
        return Finding(at, "ddos", "distributed_"+protocol.lower(), total)
    if largest >= limit:
        return Finding(at, "dos", "concentrated_"+protocol.lower(), largest)
    return None


def network(minutes: list, flows: Iterable) -> list[Finding]:
    """Replay ordered complete minutes. Gaps and new sessions reset all cross-minute evidence."""
    by_minute = defaultdict(list)
    for row in flows:
        by_minute[row["last_seen_ms"]//MINUTE*MINUTE].append(row)
    results = []
    previous = None
    periods = defaultdict(list)
    prior_queries = {}
    for minute, session in minutes:
        if previous != (minute-MINUTE, session):
            periods.clear()
            prior_queries.clear()
        previous = minute, session
        at = minute+MINUTE
        services = defaultdict(Counter)
        queries, answers = defaultdict(set), defaultdict(set)
        secure = Counter()
        for row in by_minute.pop(minute, []):
            src, dst, sport, port = (row[k] for k in ("src_ip", "dst_ip", "src_port", "dst_port"))
            protocol, direction = row["protocol"], row["direction"]
            if not sport or not port or src == dst:
                continue
            n, replies = row["packet_count"], row["reply_count"] or 0
            if direction == "inbound":
                if protocol == "TCP" and not (row["tcp_flags"] or 0) & 16:
                    openings = min(row["syn_count"] or 0, max(0, n-replies))
                    if openings:
                        services[protocol, dst, port][src] += openings
                if protocol == "UDP":
                    if sport == 53:
                        answers[dst, port].add(src)
                    if (sport not in (53, 123, 443, 5353, 5355) and port not in (5353, 5355, 1900)
                            and n > replies and not ip_address(dst).is_multicast):
                        services[protocol, dst, port][src] += n-replies
            elif direction == "outbound":
                if protocol == "UDP" and port == 53:
                    queries[src, sport].add(dst)
                if (protocol == "TCP" and port in (443, 853, 8443) and row["syn_count"]
                        and 0 < row["byte_count"] <= 4096 and ip_address(dst).is_global):
                    secure[src, dst, port] += row["byte_count"]
        for (protocol, _, _), peers in services.items():
            match = pressure(at, protocol, sum(peers.values()), max(peers.values()), len(peers))
            if match:
                results.append(match)
        for key, responders in answers.items():
            expected = queries.get(key, set()) | prior_queries.get(key, set())
            if len(expected) == 1 and expected <= responders and len(responders) > 1:
                results.append(Finding(at, "dns_spoofing", "unexpected_second_responder", len(responders)))
        prior_queries = queries
        for key in list(periods):
            if key not in secure:
                del periods[key]
        for key, size in secure.items():
            seq = periods[key]
            seq.append(size)
            del seq[:-6]
            if len(seq) == 6 and max(seq) <= 1.25*min(seq) and median(seq) <= 4096:
                results.append(Finding(at, "encrypted_pattern", "regular_small_connections", len(seq)))
    return results


def host(events: Iterable) -> list[Finding]:
    """Read chronologically ordered endpoint events and link only nonempty matching aliases."""
    result = []
    failures, files, access = (defaultdict(deque) for _ in range(3))
    identities, creates = defaultdict(Counter), Counter()
    previous = 0
    for r in events:
        at, code, kind = r["at_ms"], r["code"], r["category"]
        if at < previous:
            raise ValueError("Expected chronological endpoint events")
        previous = at
        source, signal, resource = r["source"], r["signal"], r["resource"]
        actor, account, peer = r["actor"], r["account"], r["peer"]
        if source == "security" and kind == "failed_logon" and r["logon_type"] in (3, 10) and peer and account:
            window = failures[peer]
            window.append((at, account))
            identities[peer][account] += 1
            while window[0][0] <= at-5*MINUTE:
                _, old = window.popleft()
                identities[peer][old] -= 1
                if not identities[peer][old]:
                    del identities[peer][old]
            if len(window) >= 10 and len(identities[peer]) >= 5:
                result.append(Finding(at, "credential_stuffing", "many_accounts_one_peer", len(window)))
        if source == "security" and code == 4732 and signal == "admin_group_change":
            result.append(Finding(at, "privilege_escalation", "local_admin_added", 1, "moderate"))
        if kind in ("task_created", "service_installed"):
            result.append(Finding(at, "persistence", kind, 1))
        if signal in ("sensitive_change", "sensitive_write", "metadata_changed"):
            if resource in ("startup", "logon_keys", "startup_folder", "user_run", "user_run_once", "machine_run"):
                result.append(Finding(at, "persistence", "autostart_change", 1))
            if resource == "hosts_file":
                result.append(Finding(at, "redirection", "hosts_file_change", 1))
        if source == "defender" and code == 1121:
            result.append(Finding(at, "unauthorized_process", "attack_surface_rule_block", 1, "moderate"))
        elif signal == "office_child_interpreter" or (signal == "unusual_image_location" and resource == "startup"):
            result.append(Finding(at, "unauthorized_process", "suspicious_launch", 1))
        if source == "defender" and code == 1123:
            result.append(Finding(at, "ransomware", "controlled_folder_block", 1))
        if source == "sysmon" and actor:
            key = (actor, account)
            if kind == "process_start":
                files.pop(key, None)
                creates.pop(key, None)
            if resource == "user_files" and code in (11, 23, 26):
                changes = files[key]
                changes.append((at, code))
                creates[key] += int(code == 11)
                while changes[0][0] <= at-MINUTE:
                    creates[key] -= int(changes.popleft()[1] == 11)
                writes = creates[key]
                if writes >= 10 and len(changes)-writes >= 10:
                    result.append(Finding(at, "ransomware", "create_delete_burst", len(changes), "moderate"))
        if account and source == "security" and resource == "user_files" and kind == "resource_access":
            access[account].append(at)
        if account and peer and source == "sysmon" and kind == "network_connect":
            recent = access[account]
            while recent and recent[0] <= at-5*MINUTE:
                recent.popleft()
            if len(recent) >= 30:
                result.append(Finding(at, "insider", "file_access_then_connection", len(recent)))
    return result
