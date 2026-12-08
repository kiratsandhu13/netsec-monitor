from datetime import timedelta

from app.detection import analyze, analyze_pcap, analyze_ssh_log
from app.detection.mitre import MITRE_MAP
from app.detection.models import Severity
from app.detection.rules import (RuleConfig, base_domain, find_bursts, is_suspicious_dns,
                                 shannon_entropy)
from tests.conftest import T0, syslog_line

ATTACKER = "203.0.113.66"


def ts(sec):
    return T0 + timedelta(seconds=sec)


def fail(sec, user="root", ip=ATTACKER):
    return syslog_line(ts(sec), f"Failed password for {user} from {ip} port 5{sec % 1000:03d} ssh2")


def invalid(sec, user, ip=ATTACKER):
    return syslog_line(ts(sec), f"Invalid user {user} from {ip} port 4000")


def accept(sec, user="root", ip=ATTACKER):
    return syslog_line(ts(sec), f"Accepted password for {user} from {ip} port 6000 ssh2")


def rules_fired(result):
    return sorted(a.rule_id for a in result.alerts)


# ------------------------------------------------------------------ framework

def test_all_eight_rules_have_mitre_mapping():
    assert len(MITRE_MAP) == 8
    for t in MITRE_MAP.values():
        assert t.technique_id.startswith("T1") and t.tactic and t.url.startswith("https://attack.mitre.org/")


def test_find_bursts_merges_continuous_activity():
    class E:
        def __init__(self, s):
            self.timestamp = ts(s)

    evs = [E(s) for s in range(0, 100, 5)] + [E(s) for s in range(1000, 1030, 5)]
    bursts = find_bursts(evs, timedelta(seconds=30), lambda w: len(w) >= 3)
    assert len(bursts) == 2
    assert len(bursts[0]) == 20 and len(bursts[1]) == 6


def test_find_bursts_no_trigger():
    class E:
        def __init__(self, s):
            self.timestamp = ts(s)

    assert find_bursts([E(0), E(100), E(200)], timedelta(seconds=30), lambda w: len(w) >= 2) == []


# ------------------------------------------------------------------ SSH

def test_brute_force_detected():
    log = "\n".join(fail(i * 3) for i in range(15))
    r = analyze_ssh_log(log, year=2026)
    assert rules_fired(r) == ["SSH_BRUTE_FORCE"]
    a = r.alerts[0]
    assert a.source_ip == ATTACKER and a.event_count == 15
    assert a.mitre_technique_id == "T1110.001"
    assert a.severity is Severity.HIGH
    assert len(a.evidence) == 15


def test_brute_force_below_threshold_is_quiet():
    log = "\n".join(fail(i * 3) for i in range(9))
    assert analyze_ssh_log(log, year=2026).alerts == []


def test_brute_force_spread_out_is_quiet():
    # 15 failures but one every 2 minutes: never 10 inside a 5-minute window
    log = "\n".join(fail(i * 120) for i in range(15))
    assert analyze_ssh_log(log, year=2026).alerts == []


def test_brute_force_one_alert_per_burst_and_critical():
    log = "\n".join(fail(i) for i in range(150))
    r = analyze_ssh_log(log, year=2026)
    assert len(r.alerts) == 1
    assert r.alerts[0].severity is Severity.CRITICAL
    assert len(r.alerts[0].evidence) == 51  # 50 lines + truncation marker


def test_brute_force_two_separate_bursts():
    log = "\n".join([fail(i) for i in range(12)] + [fail(3600 + i) for i in range(12)])
    assert len(analyze_ssh_log(log, year=2026).alerts) == 2


def test_password_spray():
    users = ["alice", "bob", "carol", "dave", "erin", "frank"]
    log = "\n".join(fail(i * 60, u) for i, u in enumerate(users))
    r = analyze_ssh_log(log, year=2026)
    assert rules_fired(r) == ["SSH_PASSWORD_SPRAY"]
    assert r.alerts[0].details["usernames"] == sorted(users)
    assert r.alerts[0].mitre_technique_id == "T1110.003"


def test_user_enumeration():
    names = ["admin", "test", "oracle", "postgres", "ubuntu", "pi", "git", "ftp", "guest"]
    log = "\n".join(invalid(i * 10, n) for i, n in enumerate(names))
    r = analyze_ssh_log(log, year=2026)
    assert rules_fired(r) == ["SSH_USER_ENUMERATION"]
    assert r.alerts[0].mitre_tactic == "Discovery"


def test_login_after_failures_is_critical():
    log = "\n".join([fail(i * 5) for i in range(12)] + [accept(70)])
    r = analyze_ssh_log(log, year=2026)
    assert rules_fired(r) == ["SSH_BRUTE_FORCE", "SSH_LOGIN_AFTER_FAILURES"]
    hit = next(a for a in r.alerts if a.rule_id == "SSH_LOGIN_AFTER_FAILURES")
    assert hit.severity is Severity.CRITICAL
    assert hit.details == {"compromised_user": "root", "prior_failures": 12}
    assert hit.mitre_technique_id == "T1078"


def test_login_after_old_failures_is_quiet():
    log = "\n".join([fail(i) for i in range(6)] + [accept(3600)])
    assert "SSH_LOGIN_AFTER_FAILURES" not in rules_fired(analyze_ssh_log(log, year=2026))


def test_normal_logins_are_quiet():
    log = "\n".join([fail(0, "alice", "10.0.0.20"), accept(5, "alice", "10.0.0.20"), accept(600, "bob", "10.0.0.21")])
    assert analyze_ssh_log(log, year=2026).alerts == []


def test_allowlist_suppresses():
    log = "\n".join(fail(i) for i in range(20))
    assert analyze_ssh_log(log, RuleConfig(allowlist={ATTACKER}), year=2026).alerts == []


def test_attackers_are_tracked_separately():
    log = "\n".join([fail(i, ip="198.51.100.1") for i in range(6)] + [fail(i, ip="198.51.100.2") for i in range(6)])
    assert analyze_ssh_log(log, year=2026).alerts == []


# ------------------------------------------------------------------ network

def test_port_scan(pcap):
    for port in range(1, 101):
        pcap.tcp(ts(port * 0.1), "10.0.0.66", "10.0.0.10", 55555, port)
    r = analyze_pcap(pcap.bytes())
    assert rules_fired(r) == ["PORT_SCAN"]
    a = r.alerts[0]
    assert a.target == "10.0.0.10" and a.details["ports_probed"] == 100
    assert a.severity is Severity.HIGH and a.mitre_technique_id == "T1046"


def test_repeated_connections_to_one_port_not_a_scan(pcap):
    for i in range(200):
        pcap.tcp(ts(i * 0.1), "10.0.0.5", "10.0.0.10", 40000 + i, 443)
    assert analyze_pcap(pcap.bytes()).alerts == []


def test_ping_sweep(pcap):
    for host in range(1, 30):
        pcap.ping(ts(host * 0.5), "10.0.0.66", f"10.0.1.{host}")
    r = analyze_pcap(pcap.bytes())
    assert rules_fired(r) == ["PING_SWEEP"]
    assert r.alerts[0].details["hosts"][0] == "10.0.1.1"
    assert r.alerts[0].details["hosts"][-1] == "10.0.1.29"


def test_dns_tunneling_high_entropy(pcap):
    import base64
    import os
    for i in range(10):
        label = base64.b32encode(os.urandom(30)).decode().rstrip("=").lower()
        pcap.dns(ts(i), "10.0.0.7", f"{label}.c2.evil-example.net")
    r = analyze_pcap(pcap.bytes())
    assert rules_fired(r) == ["DNS_TUNNELING"]
    assert r.alerts[0].target == "evil-example.net"
    assert r.alerts[0].mitre_technique_id == "T1071.004"


def test_normal_dns_quiet(pcap):
    for i, name in enumerate(["www.google.com", "mail.google.com", "api.github.com", "cdn.jsdelivr.net"] * 5):
        pcap.dns(ts(i), "10.0.0.7", name)
    assert analyze_pcap(pcap.bytes()).alerts == []


def test_dns_helpers():
    assert base_domain("a.b.example.com") == "example.com"
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2
    cfg = RuleConfig()
    assert not is_suspicious_dns("www.example.com", cfg)
    assert is_suspicious_dns("mzxw6ytboi4tqnbvgy3tmnzyhezdcmrtgq2tmnzzha4dqobq.example.com", cfg)


def test_data_exfiltration(pcap):
    payload = b"x" * 1400
    for i in range(4000):  # ~5.7 MB
        pcap.tcp(ts(i * 0.05), "192.168.1.50", "185.220.101.45", 50000, 443, 0x18, payload)
    r = analyze_pcap(pcap.bytes())
    assert rules_fired(r) == ["DATA_EXFILTRATION"]
    a = r.alerts[0]
    assert a.details["bytes"] > 5 * 1024 * 1024
    assert a.details["top_ports"] == {443: 4000}


def test_internal_transfer_not_exfil(pcap):
    payload = b"x" * 1400
    for i in range(4000):
        pcap.tcp(ts(i * 0.05), "192.168.1.50", "192.168.1.60", 50000, 445, 0x18, payload)
    assert analyze_pcap(pcap.bytes()).alerts == []


def test_analyze_autodetects_type(pcap):
    assert analyze(pcap.tcp(ts(0), "10.0.0.1", "10.0.0.2", 1, 80).bytes()).source_type == "pcap"
    assert analyze(fail(0).encode(), year=2026).source_type == "ssh_log"


def test_alert_to_dict_is_json_ready():
    import json
    r = analyze_ssh_log("\n".join(fail(i) for i in range(12)), year=2026)
    d = r.alerts[0].to_dict()
    json.dumps(d)
    assert d["severity"] == "high"
