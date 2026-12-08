"""API tests. Run against SQLite so no Postgres is needed:  pytest tests/test_api.py"""
import os

import pytest

os.environ["DATABASE_URL"] = "sqlite:///./test_api.db"
fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from app.db import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from tests.test_rules import accept, fail  # noqa: E402


@pytest.fixture
def client():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    with TestClient(app) as c:
        yield c


def _upload(client):
    log = "\n".join([fail(i * 5) for i in range(12)] + [accept(70)])
    return client.post("/api/scans?year=2026", files={"file": ("auth.log", log.encode())})


def test_upload_creates_incidents(client):
    r = _upload(client)
    assert r.status_code == 201
    assert {i["rule_id"] for i in r.json()["incidents"]} == {"SSH_BRUTE_FORCE", "SSH_LOGIN_AFTER_FAILURES"}


def test_verify_and_tamper_detection(client):
    inc_id = _upload(client).json()["incidents"][0]["id"]
    assert client.get(f"/api/incidents/{inc_id}/verify").json()["intact"] is True
    from app.db import SessionLocal
    from app.models import Incident
    with SessionLocal() as db:
        inc = db.get(Incident, inc_id)
        inc.evidence = inc.evidence + ["forged line"]
        db.commit()
    assert client.get(f"/api/incidents/{inc_id}/verify").json()["intact"] is False


def test_status_update_and_reports(client):
    inc_id = _upload(client).json()["incidents"][0]["id"]
    r = client.patch(f"/api/incidents/{inc_id}", json={"status": "resolved", "notes": "blocked at firewall"})
    assert r.json()["status"] == "resolved"
    assert client.patch(f"/api/incidents/{inc_id}", json={"status": "bogus"}).status_code == 422
    assert "T1110.001" in client.get("/api/reports?format=md").text
    assert client.get("/api/reports?format=csv").text.startswith("id,severity")
    assert client.get("/api/stats").json()["total"] == 2


def test_bad_pcap_rejected(client):
    r = client.post("/api/scans", files={"file": ("x.pcap", b"\xd4\xc3\xb2\xa1" + b"\x00" * 3)})
    assert r.status_code == 422
