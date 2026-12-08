from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

Status = Literal["open", "investigating", "resolved", "false_positive"]


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    filename: str
    source_type: str
    file_sha256: str
    size_bytes: int
    events_parsed: int
    alert_count: int
    uploaded_at: datetime


class IncidentSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    scan_id: int
    rule_id: str
    title: str
    severity: str
    status: str
    mitre_technique_id: str
    mitre_tactic: str
    source_ip: str
    target: str
    first_seen: datetime
    last_seen: datetime
    event_count: int


class IncidentOut(IncidentSummary):
    description: str
    mitre_technique: str
    mitre_url: str
    evidence: list[str]
    details: dict
    evidence_sha256: str
    file_sha256: str
    notes: str
    created_at: datetime
    updated_at: datetime


class IncidentUpdate(BaseModel):
    status: Optional[Status] = None
    notes: Optional[str] = Field(default=None, max_length=10_000)


class VerifyOut(BaseModel):
    incident_id: int
    stored_sha256: str
    computed_sha256: str
    intact: bool


class UploadOut(BaseModel):
    scan: ScanOut
    incidents: list[IncidentSummary]


class Stats(BaseModel):
    total: int
    open: int
    by_severity: dict[str, int]
    by_status: dict[str, int]
    by_tactic: dict[str, int]
    by_technique: list[dict]
    top_sources: list[dict]
    timeline: list[dict]
