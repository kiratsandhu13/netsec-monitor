"""Minimal PCAP writer used by the unit tests and the sample-data generator.

Builds Ethernet/IPv4 frames with correct IPv4 header checksums so the files
also open cleanly in Wireshark.
"""
from __future__ import annotations

import socket
import struct
from datetime import datetime
from typing import BinaryIO, Optional

SYN, ACK, RST, PSH, FIN = 0x02, 0x10, 0x04, 0x08, 0x01


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ipv4(src: str, dst: str, proto: int, payload: bytes, ttl: int = 64) -> bytes:
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack("!H", _checksum(hdr)) + hdr[12:]
    return hdr + payload


def tcp(sport: int, dport: int, flags: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 65535, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def icmp_echo(ident: int = 1, seq: int = 1) -> bytes:
    body = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + b"ping" * 8
    return body[:2] + struct.pack("!H", _checksum(body)) + body[4:]


def dns_query(qname: str, txid: int = 0x1234, qtype: int = 1) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def ethernet(ip_packet: bytes, vlan: Optional[int] = None) -> bytes:
    macs = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01"
    if vlan is not None:
        return macs + struct.pack("!HHH", 0x8100, vlan & 0x0FFF, 0x0800) + ip_packet
    return macs + struct.pack("!H", 0x0800) + ip_packet


class PcapWriter:
    def __init__(self, fh: BinaryIO, linktype: int = 1):
        self._fh = fh
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))

    def write(self, ts: datetime, frame: bytes) -> None:
        t = ts.timestamp()
        sec = int(t)
        usec = int(round((t - sec) * 1_000_000))
        self._fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        self._fh.write(frame)
