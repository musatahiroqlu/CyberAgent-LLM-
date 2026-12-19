"""Targeted tests for Stage 4: External Security Scanning."""
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database.session import Base, get_db
from app.main import app
from app.security.external_validator import ExternalTargetValidationError
from app.tools.base import NormalizedFinding, ToolExecutionResult
from app.tools.http_inspector_tool import HttpInspectorTool
from app.tools.manager import ToolManager


@pytest.fixture()
def isolated_db_factory(tmp_path: Path):
    db_file = tmp_path / "ext_scans.db"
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


def test_profiles_and_tool_detection(client: TestClient):
    r = client.get("/api/external-scans/profiles")
    assert r.status_code == 200
    data = r.json()
    assert "safe_discovery" in data
    assert "web_baseline" in data
    assert data["comprehensive"]["requires_confirmation"] is True

    tm = ToolManager()
    detected = {t.name: t for t in tm.detect_all()}
    assert "nmap" in detected and "owasp_zap" in detected and "http_inspector" in detected


def test_unapproved_and_revoked_target_blocked(client: TestClient):
    r = client.post("/api/external-targets", json={"name": "PendingExt", "raw_input": "example.com"})
    tid = r.json()["id"]

    # Unapproved blocked
    s1 = client.post(f"/api/external-scans/{tid}/start", json={"profile": "web_baseline", "active_confirmed": False})
    assert s1.status_code == 403

    # Approve, then revoke -> blocked
    client.post(f"/api/external-targets/{tid}/authorization/confirm", json={"confirmed": True})
    client.post(f"/api/external-targets/{tid}/authorization/revoke", json={"reason": "Revoked"})
    s2 = client.post(f"/api/external-scans/{tid}/start", json={"profile": "web_baseline", "active_confirmed": False})
    assert s2.status_code == 403


def test_comprehensive_requires_confirmation_and_dns_rebinding_blocked(client: TestClient):
    r = client.post(
        "/api/external-targets",
        json={"name": "CompExt", "raw_input": "example.com", "confirm_authorization": True},
    )
    tid = r.json()["id"]

    # Comprehensive without active_confirmed=True rejected
    s1 = client.post(f"/api/external-scans/{tid}/start", json={"profile": "comprehensive", "active_confirmed": False})
    assert s1.status_code == 403

    # DNS rebinding blocked
    with patch("app.services.external_scanner.resolve_and_validate_dns", side_effect=ExternalTargetValidationError("Prohibited IP 127.0.0.1")):
        s2 = client.post(f"/api/external-scans/{tid}/start", json={"profile": "web_baseline", "active_confirmed": False})
        assert s2.status_code == 403


def test_web_baseline_execution_and_finding_persistence(client: TestClient, isolated_db_factory):
    r = client.post(
        "/api/external-targets",
        json={"name": "WebExt", "raw_input": "https://example.com/", "confirm_authorization": True},
    )
    tid = r.json()["id"]

    fake_res = ToolExecutionResult(
        tool_name="http_inspector",
        success=True,
        command_summary="http_inspector GET https://example.com/",
        findings=[
            NormalizedFinding(
                title="Missing Content-Security-Policy",
                severity="Medium",
                confidence="High",
                detection_tool="http_inspector",
                rule_id="http.missing-header.content-security-policy",
                affected_location="https://example.com/",
                evidence="Header absent",
                cwe_id="CWE-693",
            )
        ],
    )

    with patch("app.services.external_scanner.SessionLocal", isolated_db_factory), \
         patch("app.services.external_scanner.resolve_and_validate_dns", return_value=["93.184.216.34"]), \
         patch.object(HttpInspectorTool, "run", return_value=fake_res):
        start = client.post(f"/api/external-scans/{tid}/start", json={"profile": "web_baseline", "active_confirmed": False})
        assert start.status_code == 201
        scan_id = start.json()["id"]

        import time
        run = {}
        for _ in range(20):
            run = client.get(f"/api/external-scans/run/{scan_id}").json()
            if run["status"] not in ("pending", "running"):
                break
            time.sleep(0.25)
        assert run["findings_count"] == 1
        assert run["findings"][0]["title"] == "Missing Content-Security-Policy"
