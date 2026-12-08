import io
import struct

import pytest

from app.detection import pcap_writer as pw
from app.detection.pcap_parser import PcapError, decode_packet, parse_dns_qname, parse_pcap_bytes


def test_tcp_syn_roundtrip(pcap, secs):
    pkts = parse_pcap_bytes(pcap.tcp(secs(0), "10.0.0.5", "10.0.0.9", 40000, 443).bytes())
    assert len(pkts) == 1
    p = pkts[0]
    assert (p.protocol, p.src_ip, p.dst_ip, p.src_port, p.dst_port) == ("TCP", "10.0.0.5", "10.0.0.9", 40000, 443)
    assert p.is_syn
    assert p.timestamp == secs(0)
    assert p.frame_no == 1


def test_syn_ack_is_not_syn(pcap, secs):
    p = parse_pcap_bytes(pcap.tcp(secs(0), "10.0.0.9", "10.0.0.5", 443, 40000, pw.SYN | pw.ACK).bytes())[0]
    assert not p.is_syn


def test_udp_dns_query_name(pcap, secs):
    p = parse_pcap_bytes(pcap.dns(secs(0), "10.0.0.5", "www.example.com").bytes())[0]
    assert p.protocol == "UDP" and p.dst_port == 53
    assert p.dns_query == "www.example.com"


def test_icmp_echo(pcap, secs):
    p = parse_pcap_bytes(pcap.ping(secs(0), "10.0.0.5", "10.0.0.1").bytes())[0]
    assert p.protocol == "ICMP" and p.icmp_type == 8


def test_vlan_tagged_frame(pcap, secs):
    ip = pw.ipv4("10.1.1.1", "10.1.1.2", 6, pw.tcp(1, 22, pw.SYN))
    p = parse_pcap_bytes(pcap.add(secs(0), pw.ethernet(ip, vlan=100)).bytes())[0]
    assert p.dst_port == 22


def test_big_endian_and_nanosecond_header(secs):
    frame = pw.ethernet(pw.ipv4("10.0.0.1", "10.0.0.2", 17, pw.udp(1, 2)))
    ts = secs(0).timestamp()
    buf = struct.pack(">IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
    buf += struct.pack(">IIII", int(ts), 500_000_000, len(frame), len(frame)) + frame
    p = parse_pcap_bytes(buf)[0]
    assert p.protocol == "UDP"
    assert p.timestamp.microsecond == 500_000


def test_non_ipv4_frames_skipped(pcap, secs):
    arp = b"\xff" * 6 + b"\x02" * 6 + b"\x08\x06" + b"\x00" * 28
    assert parse_pcap_bytes(pcap.add(secs(0), arp).bytes()) == []


def test_truncated_packet_does_not_crash(pcap, secs):
    data = pcap.add(secs(0), b"\x00" * 10).tcp(secs(1), "10.0.0.1", "10.0.0.2", 1, 80).bytes()
    assert len(parse_pcap_bytes(data)) == 1


def test_truncated_file_tail_is_ignored(pcap, secs):
    data = pcap.tcp(secs(0), "10.0.0.1", "10.0.0.2", 1, 80).tcp(secs(1), "10.0.0.1", "10.0.0.2", 1, 81).bytes()
    assert len(parse_pcap_bytes(data[:-5])) == 1


def test_rejects_pcapng():
    with pytest.raises(PcapError, match="pcapng"):
        parse_pcap_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 30)


def test_rejects_garbage():
    with pytest.raises(PcapError):
        parse_pcap_bytes(b"not a pcap file at all....")


def test_raw_ip_linktype(secs):
    buf = io.BytesIO()
    w = pw.PcapWriter(buf, linktype=101)
    w.write(secs(0), pw.ipv4("10.0.0.1", "8.8.8.8", 1, pw.icmp_echo()))
    assert parse_pcap_bytes(buf.getvalue())[0].protocol == "ICMP"


def test_dns_response_ignored():
    q = bytearray(pw.dns_query("example.com"))
    q[2] |= 0x80  # QR bit -> response
    assert parse_dns_qname(bytes(q)) is None


def test_ip_header_checksum_valid():
    ip = pw.ipv4("192.168.1.1", "192.168.1.2", 6, b"")
    words = struct.unpack("!10H", ip[:20])
    s = sum(words)
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    assert s == 0xFFFF


def test_decode_packet_ignores_unknown_linktype(secs):
    assert decode_packet(secs(0), 999, b"\x00" * 60) is None
