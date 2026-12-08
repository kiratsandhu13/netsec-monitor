"""A small, dependency-free PCAP parser.

Reads the classic libpcap format (not pcapng) in either byte order, with
microsecond or nanosecond timestamps, and decodes:

    link layer : Ethernet II (incl. 802.1Q VLAN tags), Linux cooked (SLL), raw IP
    network    : IPv4 (IPv6 and fragments after the first are skipped)
    transport  : TCP (ports + flags), UDP (ports), ICMP (type)
    application: DNS query name for UDP port 53

Malformed or truncated packets are skipped rather than aborting the whole file,
since real-world captures are often cut off by snaplen.
"""
from __future__ import annotations

import socket
import struct
from datetime import datetime, timezone
from typing import BinaryIO, Iterator, Optional

from .models import PacketEvent

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_QINQ = 0x88A8

_MAGIC = {
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
}


class PcapError(ValueError):
    """Raised when the file is not a readable classic PCAP."""


class PcapReader:
    def __init__(self, fh: BinaryIO):
        self._fh = fh
        header = fh.read(24)
        if len(header) < 24:
            raise PcapError("file too short for a PCAP global header")
        magic = header[:4]
        if magic == b"\x0a\x0d\x0d\x0a":
            raise PcapError("pcapng is not supported; convert with: editcap -F pcap in.pcapng out.pcap")
        if magic not in _MAGIC:
            raise PcapError(f"unknown PCAP magic number {magic.hex()}")
        self._endian, self._ts_div = _MAGIC[magic]
        _vmaj, _vmin, _tz, _sig, self.snaplen, self.linktype = struct.unpack(self._endian + "HHiIII", header[4:])
        self.linktype &= 0x0FFFFFFF  # upper bits may carry FCS info

    def records(self) -> Iterator[tuple[datetime, bytes]]:
        rec_hdr = struct.Struct(self._endian + "IIII")
        while True:
            hdr = self._fh.read(16)
            if len(hdr) < 16:
                return
            ts_sec, ts_frac, incl_len, _orig_len = rec_hdr.unpack(hdr)
            if incl_len > 262_144:
                raise PcapError(f"record length {incl_len} is implausible; file may be corrupt")
            data = self._fh.read(incl_len)
            if len(data) < incl_len:
                return  # truncated final record
            ts = datetime.fromtimestamp(ts_sec + ts_frac / self._ts_div, tz=timezone.utc)
            yield ts, data


def _ip_payload(linktype: int, frame: bytes) -> Optional[bytes]:
    """Strip the link-layer header and return the IPv4 packet, or None."""
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        offset = 12
        ethertype = struct.unpack_from("!H", frame, offset)[0]
        offset += 2
        while ethertype in (ETHERTYPE_VLAN, ETHERTYPE_QINQ):
            if len(frame) < offset + 4:
                return None
            ethertype = struct.unpack_from("!H", frame, offset + 2)[0]
            offset += 4
        return frame[offset:] if ethertype == ETHERTYPE_IPV4 else None
    if linktype == LINKTYPE_LINUX_SLL:
        if len(frame) < 16:
            return None
        return frame[16:] if struct.unpack_from("!H", frame, 14)[0] == ETHERTYPE_IPV4 else None
    if linktype in (LINKTYPE_RAW, LINKTYPE_IPV4):
        return frame if frame and frame[0] >> 4 == 4 else None
    return None


def parse_dns_qname(payload: bytes) -> Optional[str]:
    """Return the first question name from a DNS message, or None."""
    if len(payload) < 12:
        return None
    flags, qdcount = struct.unpack_from("!HH", payload, 2)
    if qdcount == 0 or flags & 0x8000:  # no question, or it's a response
        return None
    labels: list[str] = []
    pos = 12
    total = 0
    while pos < len(payload):
        length = payload[pos]
        if length == 0:
            return ".".join(labels) if labels else None
        if length & 0xC0:  # compression pointers don't appear in a query's first name
            return None
        pos += 1
        label = payload[pos:pos + length]
        if len(label) < length:
            return None
        labels.append(label.decode("ascii", errors="replace"))
        pos += length
        total += length + 1
        if total > 255:
            return None
    return None


def decode_packet(ts: datetime, linktype: int, frame: bytes, frame_no: int = 0) -> Optional[PacketEvent]:
    ip = _ip_payload(linktype, frame)
    if ip is None or len(ip) < 20:
        return None
    ver_ihl = ip[0]
    if ver_ihl >> 4 != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(ip) < ihl:
        return None
    total_len, = struct.unpack_from("!H", ip, 2)
    frag, = struct.unpack_from("!H", ip, 6)
    proto = ip[9]
    src = socket.inet_ntoa(ip[12:16])
    dst = socket.inet_ntoa(ip[16:20])
    l4 = ip[ihl:]
    base = dict(timestamp=ts, src_ip=src, dst_ip=dst, length=total_len or len(ip), frame_no=frame_no)

    if frag & 0x1FFF:  # non-first fragment: no L4 header
        return PacketEvent(protocol="OTHER", **base)

    if proto == 6 and len(l4) >= 14:
        sport, dport = struct.unpack_from("!HH", l4, 0)
        return PacketEvent(protocol="TCP", src_port=sport, dst_port=dport, tcp_flags=l4[13], **base)
    if proto == 17 and len(l4) >= 8:
        sport, dport = struct.unpack_from("!HH", l4, 0)
        qname = parse_dns_qname(l4[8:]) if dport == 53 else None
        return PacketEvent(protocol="UDP", src_port=sport, dst_port=dport, dns_query=qname, **base)
    if proto == 1 and len(l4) >= 1:
        return PacketEvent(protocol="ICMP", icmp_type=l4[0], **base)
    return PacketEvent(protocol="OTHER", **base)


def parse_pcap(fh: BinaryIO) -> Iterator[PacketEvent]:
    reader = PcapReader(fh)
    for n, (ts, frame) in enumerate(reader.records(), start=1):
        ev = decode_packet(ts, reader.linktype, frame, n)
        if ev is not None:
            yield ev


def parse_pcap_bytes(data: bytes) -> list[PacketEvent]:
    import io
    return list(parse_pcap(io.BytesIO(data)))
