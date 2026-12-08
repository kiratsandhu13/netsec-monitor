"""Time-window detection rules.

Every rule groups events by a key (usually source IP), slides a time window
over each group, and fires when the window satisfies a condition. Once a rule
fires, the burst keeps growing for as long as matching events keep arriving
within one window of each other, so a 2-hour attack yields one alert, not 500.
"""
from __future__ import annotations

import ipaddress
import math
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Callable, Hashable, Iterable, Sequence, TypeVar

from .mitre import lookup
from .models import Alert, AuthEvent, AuthOutcome, PacketEvent, Severity

E = TypeVar("E", AuthEvent, PacketEvent)

MAX_EVIDENCE = 50


@dataclass
class RuleConfig:
    # SSH
    brute_force_attempts: int = 10
    brute_force_window: timedelta = timedelta(minutes=5)
    brute_force_max_users: int = 3
    spray_distinct_users: int = 5
    spray_window: timedelta = timedelta(minutes=30)
    enum_distinct_users: int = 8
    enum_window: timedelta = timedelta(minutes=10)
    login_after_failures: int = 5
    login_lookback: timedelta = timedelta(minutes=15)
    # Network
    port_scan_ports: int = 20
    port_scan_window: timedelta = timedelta(seconds=60)
    ping_sweep_hosts: int = 10
    ping_sweep_window: timedelta = timedelta(seconds=60)
    dns_suspicious_queries: int = 5
    dns_unique_subdomains: int = 50
    dns_window: timedelta = timedelta(minutes=5)
    dns_label_len: int = 30
    dns_entropy: float = 3.5
    exfil_bytes: int = 5 * 1024 * 1024
    exfil_window: timedelta = timedelta(minutes=10)
    allowlist: set[str] = field(default_factory=set)


# --------------------------------------------------------------------------- helpers

def find_bursts(events: Sequence[E], window: timedelta,
                triggered: Callable[[Sequence[E]], bool]) -> list[list[E]]:
    """Return bursts of time-sorted events in which `triggered(window)` became true.

    A burst starts with the contents of the first window that triggers and absorbs
    each following event that arrives within `window` of the previous one.
    """
    bursts: list[list[E]] = []
    win: deque[E] = deque()
    burst: list[E] | None = None
    for ev in events:
        if burst is not None and ev.timestamp - burst[-1].timestamp > window:
            bursts.append(burst)
            burst = None
            win.clear()
        win.append(ev)
        while ev.timestamp - win[0].timestamp > window:
            win.popleft()
        if burst is not None:
            burst.append(ev)
        elif triggered(win):
            burst = list(win)
    if burst is not None:
        bursts.append(burst)
    return bursts


def group_by(events: Iterable[E], key: Callable[[E], Hashable]) -> dict[Hashable, list[E]]:
    groups: dict[Hashable, list[E]] = defaultdict(list)
    for ev in events:
        groups[key(ev)].append(ev)
    for evs in groups.values():
        evs.sort(key=lambda e: e.timestamp)
    return groups


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def is_internal(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def is_external(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def base_domain(qname: str) -> str:
    parts = qname.rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else qname


def packet_summary(p: PacketEvent) -> str:
    ts = p.timestamp.isoformat()
    if p.protocol in ("TCP", "UDP"):
        s = f"{ts} #{p.frame_no} {p.protocol} {p.src_ip}:{p.src_port} -> {p.dst_ip}:{p.dst_port} len={p.length}"
        if p.protocol == "TCP":
            s += f" flags=0x{p.tcp_flags:02x}"
        if p.dns_query:
            s += f" dns={p.dns_query}"
        return s
    if p.protocol == "ICMP":
        return f"{ts} #{p.frame_no} ICMP type={p.icmp_type} {p.src_ip} -> {p.dst_ip}"
    return f"{ts} #{p.frame_no} {p.protocol} {p.src_ip} -> {p.dst_ip} len={p.length}"


def _evidence(events: Sequence[AuthEvent | PacketEvent]) -> list[str]:
    lines = [e.raw if isinstance(e, AuthEvent) else packet_summary(e) for e in events]
    if len(lines) > MAX_EVIDENCE:
        extra = len(lines) - MAX_EVIDENCE
        lines = lines[:MAX_EVIDENCE] + [f"... {extra} more events truncated"]
    return lines


def _alert(rule_id: str, title: str, severity: Severity, events: Sequence, source_ip: str,
           target: str, description: str, details: dict | None = None) -> Alert:
    t = lookup(rule_id)
    return Alert(
        rule_id=rule_id, title=title, severity=severity,
        mitre_technique_id=t.technique_id, mitre_technique=t.name, mitre_tactic=t.tactic,
        source_ip=source_ip, target=target,
        first_seen=events[0].timestamp, last_seen=events[-1].timestamp,
        event_count=len(events), description=description,
        evidence=_evidence(events), details=details or {},
    )


def _failures(events: Iterable[AuthEvent]) -> list[AuthEvent]:
    return [e for e in events if e.outcome is not AuthOutcome.ACCEPTED]


# --------------------------------------------------------------------------- SSH rules

def detect_ssh_brute_force(events: Sequence[AuthEvent], cfg: RuleConfig) -> list[Alert]:
    """Many failed logins from one IP against a handful of accounts."""
    alerts = []
    for ip, evs in group_by(_failures(events), lambda e: e.source_ip).items():
        if ip in cfg.allowlist:
            continue

        def trig(w):
            return len(w) >= cfg.brute_force_attempts and len({e.username for e in w}) <= cfg.brute_force_max_users

        for burst in find_bursts(evs, cfg.brute_force_window, trig):
            users = Counter(e.username for e in burst)
            if len(users) > cfg.brute_force_max_users:
                continue  # burst grew into a spray; that rule covers it
            sev = Severity.CRITICAL if len(burst) >= 100 else Severity.HIGH
            top = ", ".join(u for u, _ in users.most_common(3))
            alerts.append(_alert(
                "SSH_BRUTE_FORCE", f"SSH brute force from {ip}", sev, burst, ip, top,
                f"{len(burst)} failed SSH logins from {ip} targeting {top}.",
                {"attempts_per_user": dict(users)},
            ))
    return alerts


def detect_ssh_password_spray(events: Sequence[AuthEvent], cfg: RuleConfig) -> list[Alert]:
    """One IP trying few passwords across many *existing* accounts."""
    alerts = []
    real_user_fails = [e for e in events if e.outcome is AuthOutcome.FAILED]
    for ip, evs in group_by(real_user_fails, lambda e: e.source_ip).items():
        if ip in cfg.allowlist:
            continue
        for burst in find_bursts(evs, cfg.spray_window,
                                 lambda w: len({e.username for e in w}) >= cfg.spray_distinct_users):
            users = sorted({e.username for e in burst})
            alerts.append(_alert(
                "SSH_PASSWORD_SPRAY", f"SSH password spray from {ip}", Severity.HIGH, burst, ip,
                f"{len(users)} accounts",
                f"{ip} failed logins against {len(users)} different valid accounts.",
                {"usernames": users},
            ))
    return alerts


def detect_ssh_user_enumeration(events: Sequence[AuthEvent], cfg: RuleConfig) -> list[Alert]:
    """Probing for which usernames exist."""
    alerts = []
    invalid = [e for e in events if e.outcome is AuthOutcome.INVALID_USER]
    for ip, evs in group_by(invalid, lambda e: e.source_ip).items():
        if ip in cfg.allowlist:
            continue
        for burst in find_bursts(evs, cfg.enum_window,
                                 lambda w: len({e.username for e in w}) >= cfg.enum_distinct_users):
            users = sorted({e.username for e in burst})
            alerts.append(_alert(
                "SSH_USER_ENUMERATION", f"SSH username enumeration from {ip}", Severity.MEDIUM, burst, ip,
                f"{len(users)} usernames",
                f"{ip} tried {len(users)} non-existent usernames.",
                {"usernames": users[:100]},
            ))
    return alerts


def detect_login_after_failures(events: Sequence[AuthEvent], cfg: RuleConfig) -> list[Alert]:
    """A successful login from an IP that just racked up failures: likely compromise."""
    alerts = []
    for ip, evs in group_by(events, lambda e: e.source_ip).items():
        if ip in cfg.allowlist:
            continue
        recent: deque[AuthEvent] = deque()
        for ev in evs:
            while recent and ev.timestamp - recent[0].timestamp > cfg.login_lookback:
                recent.popleft()
            if ev.outcome is AuthOutcome.ACCEPTED:
                if len(recent) >= cfg.login_after_failures:
                    chain = list(recent) + [ev]
                    alerts.append(_alert(
                        "SSH_LOGIN_AFTER_FAILURES",
                        f"Successful SSH login for '{ev.username}' after {len(recent)} failures",
                        Severity.CRITICAL, chain, ip, ev.username,
                        f"{ip} logged in as '{ev.username}' after {len(recent)} failed attempts "
                        f"within {int(cfg.login_lookback.total_seconds() // 60)} minutes. Treat the account as compromised.",
                        {"compromised_user": ev.username, "prior_failures": len(recent)},
                    ))
                recent.clear()
            else:
                recent.append(ev)
    return alerts


# --------------------------------------------------------------------------- network rules

def detect_port_scan(packets: Sequence[PacketEvent], cfg: RuleConfig) -> list[Alert]:
    """SYNs from one host to many ports on another host."""
    alerts = []
    syns = [p for p in packets if p.is_syn and p.dst_port is not None]
    for (src, dst), pkts in group_by(syns, lambda p: (p.src_ip, p.dst_ip)).items():
        if src in cfg.allowlist:
            continue
        for burst in find_bursts(pkts, cfg.port_scan_window,
                                 lambda w: len({p.dst_port for p in w}) >= cfg.port_scan_ports):
            ports = sorted({p.dst_port for p in burst})
            sev = Severity.HIGH if len(ports) >= 100 else Severity.MEDIUM
            alerts.append(_alert(
                "PORT_SCAN", f"TCP port scan {src} -> {dst}", sev, burst, src, dst,
                f"{src} sent SYNs to {len(ports)} distinct ports on {dst}.",
                {"ports_probed": len(ports), "port_sample": ports[:50]},
            ))
    return alerts


def detect_ping_sweep(packets: Sequence[PacketEvent], cfg: RuleConfig) -> list[Alert]:
    """ICMP echo requests from one host to many hosts."""
    alerts = []
    echoes = [p for p in packets if p.protocol == "ICMP" and p.icmp_type == 8]
    for src, pkts in group_by(echoes, lambda p: p.src_ip).items():
        if src in cfg.allowlist:
            continue
        for burst in find_bursts(pkts, cfg.ping_sweep_window,
                                 lambda w: len({p.dst_ip for p in w}) >= cfg.ping_sweep_hosts):
            hosts = sorted({p.dst_ip for p in burst}, key=lambda h: tuple(int(x) for x in h.split(".")))
            alerts.append(_alert(
                "PING_SWEEP", f"ICMP ping sweep from {src}", Severity.MEDIUM, burst, src,
                f"{len(hosts)} hosts",
                f"{src} pinged {len(hosts)} hosts ({hosts[0]} - {hosts[-1]}).",
                {"hosts": hosts[:256]},
            ))
    return alerts


def is_suspicious_dns(qname: str, cfg: RuleConfig) -> bool:
    labels = qname.rstrip(".").split(".")
    sub = "".join(labels[:-2])
    if not sub:
        return False
    longest = max(len(label) for label in labels[:-2])
    return len(qname) >= 100 or (longest >= cfg.dns_label_len and shannon_entropy(sub) >= cfg.dns_entropy)


def detect_dns_tunneling(packets: Sequence[PacketEvent], cfg: RuleConfig) -> list[Alert]:
    """Long, random-looking or high-volume unique subdomains under one domain."""
    alerts = []
    queries = [p for p in packets if p.dns_query]
    for (src, domain), pkts in group_by(queries, lambda p: (p.src_ip, base_domain(p.dns_query))).items():
        if src in cfg.allowlist:
            continue

        def trig(w):
            suspicious = sum(1 for p in w if is_suspicious_dns(p.dns_query, cfg))
            unique = len({p.dns_query for p in w})
            return suspicious >= cfg.dns_suspicious_queries or unique >= cfg.dns_unique_subdomains

        for burst in find_bursts(pkts, cfg.dns_window, trig):
            suspicious = [p.dns_query for p in burst if is_suspicious_dns(p.dns_query, cfg)]
            alerts.append(_alert(
                "DNS_TUNNELING", f"Possible DNS tunneling via {domain}", Severity.HIGH, burst, src, domain,
                f"{src} sent {len(burst)} queries for {domain}, {len(suspicious)} with long high-entropy labels.",
                {"suspicious_queries": len(suspicious), "unique_queries": len({p.dns_query for p in burst}),
                 "sample": suspicious[:10]},
            ))
    return alerts


def detect_data_exfiltration(packets: Sequence[PacketEvent], cfg: RuleConfig) -> list[Alert]:
    """Large volume from an internal host to a single external host."""
    alerts = []
    outbound = [p for p in packets if is_internal(p.src_ip) and is_external(p.dst_ip)]
    for (src, dst), pkts in group_by(outbound, lambda p: (p.src_ip, p.dst_ip)).items():
        if src in cfg.allowlist or dst in cfg.allowlist:
            continue
        for burst in find_bursts(pkts, cfg.exfil_window, lambda w: sum(p.length for p in w) >= cfg.exfil_bytes):
            total = sum(p.length for p in burst)
            ports = Counter(p.dst_port for p in burst if p.dst_port is not None)
            sev = Severity.CRITICAL if total >= 10 * cfg.exfil_bytes else Severity.HIGH
            alerts.append(_alert(
                "DATA_EXFILTRATION", f"Large outbound transfer {src} -> {dst}", sev, burst, src, dst,
                f"{src} sent {total / 1_048_576:.1f} MiB to external host {dst}.",
                {"bytes": total, "top_ports": dict(ports.most_common(3))},
            ))
    return alerts


SSH_RULES = [detect_ssh_brute_force, detect_ssh_password_spray, detect_ssh_user_enumeration,
             detect_login_after_failures]
NETWORK_RULES = [detect_port_scan, detect_ping_sweep, detect_dns_tunneling, detect_data_exfiltration]
