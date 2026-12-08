"""Core data types shared by the parsers, the rules and the API layer."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AuthOutcome(str, Enum):
    FAILED = "failed"            # wrong password / key for a real user
    INVALID_USER = "invalid_user"  # username does not exist
    ACCEPTED = "accepted"        # successful login


@dataclass(frozen=True)
class AuthEvent:
    """One parsed SSH authentication line."""
    timestamp: datetime
    source_ip: str
    username: str
    outcome: AuthOutcome
    method: str = "password"
    host: str = ""
    raw: str = ""
    line_no: int = 0


@dataclass(frozen=True)
class PacketEvent:
    """One parsed network packet (IPv4)."""
    timestamp: datetime
    src_ip: str
    dst_ip: str
    protocol: str                 # "TCP", "UDP", "ICMP", "OTHER"
    length: int                   # IP total length (bytes on the wire at L3)
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    tcp_flags: int = 0            # raw TCP flag bits
    icmp_type: Optional[int] = None
    dns_query: Optional[str] = None
    frame_no: int = 0

    # TCP flag helpers -------------------------------------------------------
    @property
    def is_syn(self) -> bool:
        """SYN set, ACK clear: a connection attempt."""
        return self.protocol == "TCP" and bool(self.tcp_flags & 0x02) and not self.tcp_flags & 0x10


@dataclass
class Alert:
    """A detection produced by a rule. Becomes an Incident when stored."""
    rule_id: str
    title: str
    severity: Severity
    mitre_technique_id: str
    mitre_technique: str
    mitre_tactic: str
    source_ip: str
    target: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    description: str
    evidence: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["first_seen"] = self.first_seen.isoformat()
        d["last_seen"] = self.last_seen.isoformat()
        return d
