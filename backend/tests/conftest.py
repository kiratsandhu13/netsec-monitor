import io
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.detection import pcap_writer as pw  # noqa: E402

T0 = datetime(2026, 12, 8, 10, 0, 0, tzinfo=timezone.utc)


def syslog_line(ts: datetime, msg: str, host: str = "web01", pid: int = 4242) -> str:
    return f"{ts.strftime('%b')} {ts.day:>2} {ts.strftime('%H:%M:%S')} {host} sshd[{pid}]: {msg}"


class PcapBuilder:
    """Collect frames then render a PCAP file in memory."""

    def __init__(self):
        self.frames: list[tuple[datetime, bytes]] = []

    def add(self, ts: datetime, frame: bytes) -> "PcapBuilder":
        self.frames.append((ts, frame))
        return self

    def tcp(self, ts, src, dst, sport, dport, flags=pw.SYN, payload=b""):
        return self.add(ts, pw.ethernet(pw.ipv4(src, dst, 6, pw.tcp(sport, dport, flags, payload))))

    def udp(self, ts, src, dst, sport, dport, payload=b""):
        return self.add(ts, pw.ethernet(pw.ipv4(src, dst, 17, pw.udp(sport, dport, payload))))

    def ping(self, ts, src, dst):
        return self.add(ts, pw.ethernet(pw.ipv4(src, dst, 1, pw.icmp_echo())))

    def dns(self, ts, src, qname, resolver="10.0.0.53"):
        return self.udp(ts, src, resolver, 53000, 53, pw.dns_query(qname))

    def bytes(self) -> bytes:
        buf = io.BytesIO()
        w = pw.PcapWriter(buf)
        for ts, frame in self.frames:
            w.write(ts, frame)
        return buf.getvalue()


@pytest.fixture
def t0():
    return T0


@pytest.fixture
def pcap():
    return PcapBuilder()


@pytest.fixture
def secs():
    return lambda n: T0 + timedelta(seconds=n)
