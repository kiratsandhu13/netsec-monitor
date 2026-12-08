import hashlib

from app.evidence import canonical_evidence, evidence_hash, sha256_bytes, sha256_stream

BASE = dict(rule_id="SSH_BRUTE_FORCE", source_ip="203.0.113.5", target="root",
            first_seen="2026-12-08T10:00:00+00:00", last_seen="2026-12-08T10:01:00+00:00",
            evidence=["line 1", "line 2"], file_sha256="ab" * 32)


def test_sha256_matches_hashlib():
    assert sha256_bytes(b"hello") == hashlib.sha256(b"hello").hexdigest()


def test_stream_equals_whole():
    assert sha256_stream([b"hel", b"lo"]) == sha256_bytes(b"hello")


def test_evidence_hash_is_deterministic():
    assert evidence_hash(**BASE) == evidence_hash(**dict(reversed(list(BASE.items()))))


def test_any_change_changes_hash():
    h = evidence_hash(**BASE)
    assert evidence_hash(**{**BASE, "evidence": ["line 1", "line 2 edited"]}) != h
    assert evidence_hash(**{**BASE, "source_ip": "203.0.113.6"}) != h
    assert evidence_hash(**{**BASE, "file_sha256": "cd" * 32}) != h


def test_canonical_form_is_compact_sorted_json():
    assert canonical_evidence(**BASE).startswith(b'{"evidence":["line 1","line 2"],"file_sha256"')
