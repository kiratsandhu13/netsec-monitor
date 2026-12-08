from datetime import timezone

from app.detection.models import AuthOutcome
from app.detection.ssh_parser import parse_line, parse_text

YEAR = 2026


def test_failed_password():
    ev = parse_line("Dec  8 10:15:02 web01 sshd[1234]: Failed password for root from 203.0.113.5 port 52211 ssh2", YEAR)
    assert ev.outcome is AuthOutcome.FAILED
    assert ev.username == "root"
    assert ev.source_ip == "203.0.113.5"
    assert ev.host == "web01"
    assert ev.timestamp.year == YEAR and ev.timestamp.day == 8 and ev.timestamp.second == 2


def test_failed_password_invalid_user():
    ev = parse_line("Dec  8 10:15:02 web01 sshd[1234]: Failed password for invalid user oracle from 198.51.100.7 port 4022 ssh2", YEAR)
    assert ev.outcome is AuthOutcome.INVALID_USER
    assert ev.username == "oracle"


def test_invalid_user_line():
    ev = parse_line("Dec 18 03:00:01 web01 sshd[99]: Invalid user admin from 198.51.100.7 port 4022", YEAR)
    assert ev.outcome is AuthOutcome.INVALID_USER
    assert ev.username == "admin"


def test_accepted_publickey():
    ev = parse_line("Dec  8 10:20:00 web01 sshd[55]: Accepted publickey for deploy from 10.0.0.12 port 50000 ssh2: RSA SHA256:abc", YEAR)
    assert ev.outcome is AuthOutcome.ACCEPTED
    assert ev.method == "publickey"
    assert ev.username == "deploy"


def test_iso_timestamp_and_ipv6():
    ev = parse_line("2026-12-08T10:15:02.123456-05:00 web01 sshd[1]: Failed password for bob from 2001:db8::1 port 22 ssh2", YEAR)
    assert ev.source_ip == "2001:db8::1"
    assert ev.timestamp.utcoffset().total_seconds() == -5 * 3600


def test_sshd_session_process_name():
    # OpenSSH 9.8+ logs from sshd-session
    ev = parse_line("Dec  8 10:15:02 web01 sshd-session[77]: Failed password for root from 203.0.113.5 port 1 ssh2", YEAR)
    assert ev is not None


def test_ignores_unrelated_lines():
    assert parse_line("Dec  8 10:15:02 web01 CRON[1]: pam_unix(cron:session): session opened", YEAR) is None
    assert parse_line("Dec  8 10:15:02 web01 sshd[1]: Connection closed by 1.2.3.4 port 22", YEAR) is None
    assert parse_line("garbage", YEAR) is None


def test_invalid_user_pair_counted_once():
    text = "\n".join([
        "Dec  8 10:15:02 web01 sshd[9]: Invalid user test from 198.51.100.7 port 4022",
        "Dec  8 10:15:04 web01 sshd[9]: Failed password for invalid user test from 198.51.100.7 port 4022 ssh2",
    ])
    events = parse_text(text, YEAR)
    assert len(events) == 1


def test_default_timezone_is_utc():
    ev = parse_line("Dec  8 10:15:02 web01 sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2", YEAR)
    assert ev.timestamp.tzinfo == timezone.utc
