"""Entry point: turn an uploaded file into alerts."""
from __future__ import annotations

import io
from dataclasses import dataclass
from datetime import timezone
from typing import Optional

from . import pcap_parser, ssh_parser
from .models import Alert
from .rules import NETWORK_RULES, SSH_RULES, RuleConfig

PCAP_MAGICS = {b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1", b"\x0a\x0d\x0d\x0a"}


@dataclass
class AnalysisResult:
    source_type: str          # "ssh_log" or "pcap"
    events_parsed: int
    alerts: list[Alert]


def detect_type(data: bytes) -> str:
    return "pcap" if data[:4] in PCAP_MAGICS else "ssh_log"


def analyze_ssh_log(text: str, cfg: Optional[RuleConfig] = None, year: Optional[int] = None) -> AnalysisResult:
    cfg = cfg or RuleConfig()
    events = sorted(ssh_parser.parse_text(text, year, timezone.utc), key=lambda e: e.timestamp)
    alerts = [a for rule in SSH_RULES for a in rule(events, cfg)]
    return AnalysisResult("ssh_log", len(events), sorted(alerts, key=lambda a: a.first_seen))


def analyze_pcap(data: bytes, cfg: Optional[RuleConfig] = None) -> AnalysisResult:
    cfg = cfg or RuleConfig()
    packets = sorted(pcap_parser.parse_pcap(io.BytesIO(data)), key=lambda p: p.timestamp)
    alerts = [a for rule in NETWORK_RULES for a in rule(packets, cfg)]
    return AnalysisResult("pcap", len(packets), sorted(alerts, key=lambda a: a.first_seen))


def analyze(data: bytes, cfg: Optional[RuleConfig] = None, year: Optional[int] = None) -> AnalysisResult:
    if detect_type(data) == "pcap":
        return analyze_pcap(data, cfg)
    return analyze_ssh_log(data.decode("utf-8", errors="replace"), cfg, year)
