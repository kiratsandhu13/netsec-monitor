"""Generate demo data that triggers all 8 detections.

    python samples/generate_samples.py      -> samples/auth.log, samples/attack.pcap
"""
import base64
import os
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.detection import pcap_writer as pw  # noqa: E402

OUT = Path(__file__).parent
T0 = datetime(2026, 12, 8, 9, 0, 0, tzinfo=timezone.utc)
random.seed(7)


def line(t, msg, pid=None):
    pid = pid or random.randint(1000, 9999)
    return f"{t:%b} {t.day:>2} {t:%H:%M:%S} web01 sshd[{pid}]: {msg}"


def auth_log():
    out, t = [], T0
    # normal traffic
    for i in range(20):
        t += timedelta(seconds=random.randint(30, 300))
        out.append(line(t, f"Accepted publickey for deploy from 10.0.0.12 port {50000+i} ssh2: ED25519 SHA256:x"))
    # 1. brute force + 4. successful login after failures
    t = T0 + timedelta(hours=1)
    for i in range(40):
        out.append(line(t + timedelta(seconds=i * 4), f"Failed password for root from 185.220.101.45 port {40000+i} ssh2"))
    out.append(line(t + timedelta(seconds=170), "Accepted password for root from 185.220.101.45 port 40999 ssh2"))
    # 2. password spray
    t = T0 + timedelta(hours=2)
    for i, u in enumerate(["alice", "bob", "carol", "dave", "erin", "frank", "grace"]):
        out.append(line(t + timedelta(minutes=i * 2), f"Failed password for {u} from 45.95.147.12 port {33000+i} ssh2"))
    # 3. user enumeration
    t = T0 + timedelta(hours=3)
    for i, u in enumerate(["admin", "test", "oracle", "postgres", "ubuntu", "pi", "git", "ftp", "guest", "user"]):
        out.append(line(t + timedelta(seconds=i * 20), f"Invalid user {u} from 103.145.13.9 port {22000+i}"))
    out.sort(key=lambda s: datetime.strptime("2026 " + s[:15], "%Y %b %d %H:%M:%S"))
    (OUT / "auth.log").write_text("\n".join(out) + "\n")


def pcap():
    frames = []
    eth, ip = pw.ethernet, pw.ipv4
    t = T0
    for i in range(50):  # normal web traffic
        frames.append((t + timedelta(seconds=i), eth(ip("192.168.1.20", "93.184.215.14", 6, pw.tcp(50000 + i, 443, pw.SYN)))))
    t = T0 + timedelta(minutes=10)   # 5. port scan
    for p in range(1, 1025):
        frames.append((t + timedelta(milliseconds=p * 20), eth(ip("192.168.1.66", "192.168.1.10", 6, pw.tcp(61000, p, pw.SYN)))))
    t = T0 + timedelta(minutes=20)   # 6. ping sweep
    for h in range(1, 60):
        frames.append((t + timedelta(milliseconds=h * 200), eth(ip("192.168.1.66", f"192.168.1.{h}", 1, pw.icmp_echo()))))
    t = T0 + timedelta(minutes=30)   # 7. DNS tunneling
    for i in range(40):
        label = base64.b32encode(os.urandom(32)).decode().rstrip("=").lower()
        frames.append((t + timedelta(seconds=i * 2), eth(ip("192.168.1.77", "192.168.1.1", 17, pw.udp(53000, 53, pw.dns_query(f"{label}.t.exfil-c2.net"))))))
    t = T0 + timedelta(minutes=40)   # 8. exfiltration (~6 MB)
    payload = b"\x00" * 1400
    for i in range(4500):
        frames.append((t + timedelta(milliseconds=i * 50), eth(ip("192.168.1.88", "185.199.110.42", 6, pw.tcp(51515, 443, pw.PSH | pw.ACK, payload)))))
    frames.sort(key=lambda f: f[0])
    with open(OUT / "attack.pcap", "wb") as fh:
        w = pw.PcapWriter(fh)
        for ts, fr in frames:
            w.write(ts, fr)


if __name__ == "__main__":
    auth_log()
    pcap()
    print("wrote samples/auth.log and samples/attack.pcap")
