"""Incident report rendering: Markdown, CSV and JSON."""
from __future__ import annotations

import csv
import io
import json
from collections import Counter
from datetime import datetime, timezone
from typing import Sequence

from .models import Incident

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
CSV_FIELDS = ["id", "severity", "status", "rule_id", "title", "mitre_technique_id", "mitre_tactic",
              "source_ip", "target", "first_seen", "last_seen", "event_count", "evidence_sha256", "file_sha256"]


def _row(i: Incident) -> dict:
    return {
        "id": i.id, "severity": i.severity, "status": i.status, "rule_id": i.rule_id, "title": i.title,
        "mitre_technique_id": i.mitre_technique_id, "mitre_tactic": i.mitre_tactic,
        "source_ip": i.source_ip, "target": i.target,
        "first_seen": i.first_seen.isoformat(), "last_seen": i.last_seen.isoformat(),
        "event_count": i.event_count, "evidence_sha256": i.evidence_sha256,
        "file_sha256": i.scan.file_sha256 if i.scan else "",
    }


def _sorted(incidents: Sequence[Incident]) -> list[Incident]:
    return sorted(incidents, key=lambda i: (SEV_ORDER.get(i.severity, 9), i.first_seen))


def to_csv(incidents: Sequence[Incident]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS)
    w.writeheader()
    for i in _sorted(incidents):
        row = _row(i)
        # Neutralise spreadsheet formula injection from attacker-controlled strings
        for k, v in row.items():
            if isinstance(v, str) and v[:1] in ("=", "+", "-", "@"):
                row[k] = "'" + v
        w.writerow(row)
    return buf.getvalue()


def to_json(incidents: Sequence[Incident]) -> str:
    out = []
    for i in _sorted(incidents):
        d = _row(i)
        d.update(description=i.description, mitre_technique=i.mitre_technique, details=i.details,
                 evidence=i.evidence, notes=i.notes)
        out.append(d)
    return json.dumps({"generated_at": datetime.now(timezone.utc).isoformat(), "incidents": out}, indent=2)


def _md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def to_markdown(incidents: Sequence[Incident]) -> str:
    incs = _sorted(incidents)
    sev = Counter(i.severity for i in incs)
    tactics = Counter(i.mitre_tactic for i in incs)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Network & Login Security Incident Report",
        "",
        f"Generated: {now}  ",
        f"Incidents: {len(incs)}",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "|---|---|",
        *[f"| {s.title()} | {sev.get(s, 0)} |" for s in ("critical", "high", "medium", "low")],
        "",
        "| MITRE ATT&CK tactic | Incidents |",
        "|---|---|",
        *[f"| {t} | {c} |" for t, c in tactics.most_common()],
        "",
        "## Incidents",
        "",
        "| # | Severity | Status | Technique | Source | Target | First seen | Events |",
        "|---|---|---|---|---|---|---|---|",
        *[f"| {i.id} | {i.severity} | {i.status} | {i.mitre_technique_id} | {i.source_ip} | "
          f"{_md_escape(i.target)} | {i.first_seen:%Y-%m-%d %H:%M:%S} | {i.event_count} |" for i in incs],
        "",
    ]
    for i in incs:
        lines += [
            f"### #{i.id} {_md_escape(i.title)}",
            "",
            f"- **Severity:** {i.severity}  ",
            f"- **Status:** {i.status}  ",
            f"- **MITRE ATT&CK:** {i.mitre_technique_id} {i.mitre_technique} ({i.mitre_tactic})  ",
            f"- **Window:** {i.first_seen.isoformat()} to {i.last_seen.isoformat()}  ",
            f"- **Source file SHA-256:** `{i.scan.file_sha256 if i.scan else ''}`  ",
            f"- **Evidence SHA-256:** `{i.evidence_sha256}`",
            "",
            i.description,
            "",
        ]
        if i.notes:
            lines += ["**Analyst notes:**", "", i.notes, ""]
        lines += ["<details><summary>Evidence (first 10 lines)</summary>", "", "```"]
        lines += [e.replace("```", "'''") for e in i.evidence[:10]]
        lines += ["```", "", "</details>", ""]
    return "\n".join(lines)
