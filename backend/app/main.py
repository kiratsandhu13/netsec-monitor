from __future__ import annotations

import os
from collections import Counter
from datetime import timezone
from typing import Literal, Optional

from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from . import reports
from .db import get_db, init_db
from .detection import analyze
from .detection.mitre import MITRE_MAP, lookup
from .detection.pcap_parser import PcapError
from .evidence import evidence_hash, sha256_bytes
from .models import Incident, Scan
from .schemas import IncidentOut, IncidentSummary, IncidentUpdate, ScanOut, Stats, UploadOut, VerifyOut

MAX_UPLOAD = int(os.getenv("MAX_UPLOAD_MB", "50")) * 1024 * 1024

app = FastAPI(title="Network & Login Security Monitor", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:5173").split(","),
    allow_methods=["*"], allow_headers=["*"],
)


@app.on_event("startup")
def _startup() -> None:
    init_db()


def iso_utc(dt) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def compute_hash(inc: Incident, file_sha: str) -> str:
    return evidence_hash(rule_id=inc.rule_id, source_ip=inc.source_ip, target=inc.target,
                         first_seen=iso_utc(inc.first_seen), last_seen=iso_utc(inc.last_seen),
                         evidence=list(inc.evidence), file_sha256=file_sha)


def incident_out(inc: Incident) -> IncidentOut:
    data = IncidentSummary.model_validate(inc).model_dump()
    return IncidentOut(**data, description=inc.description, mitre_technique=inc.mitre_technique,
                       mitre_url=lookup(inc.rule_id).url, evidence=inc.evidence, details=inc.details,
                       evidence_sha256=inc.evidence_sha256, file_sha256=inc.scan.file_sha256,
                       notes=inc.notes, created_at=inc.created_at, updated_at=inc.updated_at)


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/rules")
def rules():
    return [{"rule_id": k, "technique_id": t.technique_id, "technique": t.name, "tactic": t.tactic, "url": t.url}
            for k, t in MITRE_MAP.items()]


@app.post("/api/scans", response_model=UploadOut, status_code=201)
async def upload(file: UploadFile = File(...), year: Optional[int] = Query(None, ge=1970, le=2100),
                 db: Session = Depends(get_db)):
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, f"File larger than {MAX_UPLOAD // 1048576} MB")
    if not data:
        raise HTTPException(400, "Empty file")
    try:
        result = analyze(data, year=year)
    except PcapError as e:
        raise HTTPException(422, str(e))

    file_sha = sha256_bytes(data)
    scan = Scan(filename=(file.filename or "upload")[:255], source_type=result.source_type,
                file_sha256=file_sha, size_bytes=len(data), events_parsed=result.events_parsed,
                alert_count=len(result.alerts))
    db.add(scan)
    for a in result.alerts:
        inc = Incident(rule_id=a.rule_id, title=a.title[:255], description=a.description,
                       severity=a.severity.value, status="open", mitre_technique_id=a.mitre_technique_id,
                       mitre_technique=a.mitre_technique, mitre_tactic=a.mitre_tactic,
                       source_ip=a.source_ip, target=a.target[:255], first_seen=a.first_seen,
                       last_seen=a.last_seen, event_count=a.event_count, evidence=a.evidence,
                       details=a.details, notes="")
        inc.evidence_sha256 = compute_hash(inc, file_sha)
        scan.incidents.append(inc)
    db.commit()
    db.refresh(scan)
    return UploadOut(scan=ScanOut.model_validate(scan),
                     incidents=[IncidentSummary.model_validate(i) for i in scan.incidents])


@app.get("/api/scans", response_model=list[ScanOut])
def list_scans(db: Session = Depends(get_db)):
    return db.scalars(select(Scan).order_by(Scan.uploaded_at.desc())).all()


@app.delete("/api/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    db.delete(scan)
    db.commit()


def _filtered(db: Session, severity, status, rule_id, source_ip, q):
    stmt = select(Incident).options(selectinload(Incident.scan))
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if status:
        stmt = stmt.where(Incident.status == status)
    if rule_id:
        stmt = stmt.where(Incident.rule_id == rule_id)
    if source_ip:
        stmt = stmt.where(Incident.source_ip == source_ip)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(Incident.title.ilike(like) | Incident.target.ilike(like) | Incident.source_ip.ilike(like))
    return stmt


@app.get("/api/incidents", response_model=list[IncidentSummary])
def list_incidents(severity: Optional[str] = None, status: Optional[str] = None, rule_id: Optional[str] = None,
                   source_ip: Optional[str] = None, q: Optional[str] = None,
                   limit: int = Query(100, le=1000), offset: int = 0, db: Session = Depends(get_db)):
    stmt = _filtered(db, severity, status, rule_id, source_ip, q)
    return db.scalars(stmt.order_by(Incident.first_seen.desc()).limit(limit).offset(offset)).all()


def _get(db: Session, incident_id: int) -> Incident:
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found")
    return inc


@app.get("/api/incidents/{incident_id}", response_model=IncidentOut)
def get_incident(incident_id: int, db: Session = Depends(get_db)):
    return incident_out(_get(db, incident_id))


@app.patch("/api/incidents/{incident_id}", response_model=IncidentOut)
def update_incident(incident_id: int, body: IncidentUpdate, db: Session = Depends(get_db)):
    inc = _get(db, incident_id)
    if body.status is not None:
        inc.status = body.status
    if body.notes is not None:
        inc.notes = body.notes
    db.commit()
    db.refresh(inc)
    return incident_out(inc)


@app.get("/api/incidents/{incident_id}/verify", response_model=VerifyOut)
def verify_incident(incident_id: int, db: Session = Depends(get_db)):
    inc = _get(db, incident_id)
    computed = compute_hash(inc, inc.scan.file_sha256)
    return VerifyOut(incident_id=inc.id, stored_sha256=inc.evidence_sha256,
                     computed_sha256=computed, intact=computed == inc.evidence_sha256)


@app.get("/api/stats", response_model=Stats)
def stats(db: Session = Depends(get_db)):
    incs = db.scalars(select(Incident)).all()
    tech = Counter((i.mitre_technique_id, i.mitre_technique) for i in incs)
    days = Counter(i.first_seen.date().isoformat() for i in incs)
    return Stats(
        total=len(incs),
        open=sum(1 for i in incs if i.status in ("open", "investigating")),
        by_severity=dict(Counter(i.severity for i in incs)),
        by_status=dict(Counter(i.status for i in incs)),
        by_tactic=dict(Counter(i.mitre_tactic for i in incs)),
        by_technique=[{"id": k[0], "name": k[1], "count": v} for k, v in tech.most_common()],
        top_sources=[{"ip": ip, "count": c} for ip, c in Counter(i.source_ip for i in incs).most_common(10)],
        timeline=[{"date": d, "count": days[d]} for d in sorted(days)],
    )


@app.get("/api/reports")
def report(format: Literal["md", "csv", "json"] = "md", severity: Optional[str] = None,
           status: Optional[str] = None, db: Session = Depends(get_db)):
    incs = db.scalars(_filtered(db, severity, status, None, None, None)).all()
    render, media, ext = {
        "md": (reports.to_markdown, "text/markdown", "md"),
        "csv": (reports.to_csv, "text/csv", "csv"),
        "json": (reports.to_json, "application/json", "json"),
    }[format]
    return PlainTextResponse(render(incs), media_type=media,
                             headers={"Content-Disposition": f'attachment; filename="incident-report.{ext}"'})
