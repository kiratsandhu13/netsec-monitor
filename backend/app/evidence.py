"""SHA-256 evidence hashing.

Two hashes protect each incident:
  * file_sha256     - hash of the raw uploaded file, stored on the Scan.
  * evidence_sha256 - hash of a canonical JSON record of the incident's evidence
                      (lines, times, IPs, rule, and the source file hash), stored on
                      the Incident.

Re-computing evidence_sha256 later and comparing it with the stored value shows
whether the evidence was altered after detection (chain of custody).
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_stream(chunks: Iterable[bytes]) -> str:
    h = hashlib.sha256()
    for chunk in chunks:
        h.update(chunk)
    return h.hexdigest()


def canonical_evidence(*, rule_id: str, source_ip: str, target: str, first_seen: str, last_seen: str,
                       evidence: list[str], file_sha256: str) -> bytes:
    record: dict[str, Any] = {
        "rule_id": rule_id,
        "source_ip": source_ip,
        "target": target,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "evidence": evidence,
        "file_sha256": file_sha256,
    }
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def evidence_hash(**kwargs) -> str:
    return sha256_bytes(canonical_evidence(**kwargs))
