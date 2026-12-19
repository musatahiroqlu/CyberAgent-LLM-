"""Targeted tests for Stage 3: Passive Reconnaissance."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database.session import Base, get_db
from app.main import app
from app.services.passive_recon import (
    DNSService,
    HTTPAnalysisService,
    SubdomainDiscoveryService,
    TLSService,
)


@pytest.fixture()
def isolated_db_factory(tmp_path: Path):
    db_file = tmp_path / "passive_recon.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=engine)
    try:
        yield TestingSession
    finally:
        engine.dispose()


@pytest.fixture()
def client(isolated_db_factory):
    def override_get_db():
        db = isolated_db_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as tc:
        yield tc
    app.dependency_overrides.clear()


def test_unapproved_target_blocked(client: TestClient):
    r = client.post("/api/external-targets", json={"name": "Unapproved", "raw_input": "example.com"})
    tid = r.json()["id"]
    res = client.post(f"/api/recon/{tid}/start")
    assert res.status_code == 403


def test_passive_recon_full_flow_mocked(client: TestClient):
    r = client.post(
        "/api/external-targets",
        json={"name": "ApprovedDomain", "raw_input": "example.com", "confirm_authorization": True},
    )
    assert r.status_code == 201
    tid = r.json()["id"]

    mock_dns = {"hostname": "example.com", "status": "completed", "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": ["10 mail.example.com."], "NS": ["ns1.example.com."], "TXT": [], "CNAME": []}}
    mock_subs = [{"subdomain": "api.example.com", "source": "crt.sh", "discovered_at": "2026-12-19T00:00:00Z", "verified": False, "in_approved_scope": False}]
    mock_tls = {"available": True, "protocol_version": "TLSv1.3", "subject": "example.com", "issuer": "DigiCert", "sans": ["example.com", "www.example.com"]}
    mock_http = {
        "reachable": True,
        "url": "https://example.com/",
        "status_code": 200,
        "server": "nginx",
        "x_powered_by": None,
        "headers": {"Server": "nginx"},
        "security_headers": [{"header": "Strict-Transport-Security", "present": False, "severity": "Medium", "explanation": "Missing HSTS"}],
        "body_preview": "<html></html>",
    }

    with patch.object(DNSService, "lookup", return_value=mock_dns), \
         patch.object(SubdomainDiscoveryService, "discover", return_value=mock_subs), \
         patch.object(TLSService, "inspect", return_value=mock_tls), \
         patch.object(HTTPAnalysisService, "analyze", return_value=mock_http), \
         patch.object(HTTPAnalysisService, "fetch_public_web_info", return_value={"robots_txt": {"found": True, "status_code": 200}}):
        start = client.post(f"/api/recon/{tid}/start")
        assert start.status_code == 200
        run = start.json()
        assert run["status"] == "completed"
        assert run["dns"]["records"]["A"] == ["93.184.216.34"]
        assert run["subdomains"][0]["subdomain"] == "api.example.com"
        assert run["tls"]["protocol_version"] == "TLSv1.3"
        assert run["technologies"][0]["name"] == "nginx"
        assert run["technologies"][0]["confidence"] == "Confirmed"

        # Persistence & history
        res = client.get(f"/api/recon/{tid}/results")
        assert res.status_code == 200
        assert res.json()["has_results"] is True

        hist = client.get(f"/api/recon/{tid}/history")
        assert hist.status_code == 200
        assert len(hist.json()) == 1


def test_subdomain_deduplication():
    fake_resp = MagicMock()
    fake_resp.status_code = 200
    fake_resp.content = json.dumps([
        {"name_value": "api.example.com\nwww.example.com"},
        {"name_value": "*.example.com\napi.example.com"},
    ]).encode("utf-8")

    with patch("httpx.Client.get", return_value=fake_resp):
        subs = SubdomainDiscoveryService.discover("example.com")
        names = [s["subdomain"] for s in subs]
        assert names == ["api.example.com", "www.example.com"]
