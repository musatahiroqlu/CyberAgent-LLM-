"""Automated backend test suite for CyberAgent."""
from __future__ import annotations

import json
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

from app.agent.finding_analyzer import VulnerabilityPrioritizer
from app.agent.ollama_client import OllamaClient, OllamaError
from app.agent.remediation_engine import RemediationEngine
from app.core.config import settings
from app.database.session import Base, get_db
from app.main import app
from app.models.entities import Finding, Project, RemediationProposal, Scan
from app.reports.generator import build_report_payload, render_html, render_markdown
from app.security.policy import SecurityPolicyError, SecurityPolicyManager
from app.security.redactor import REDACTED, redact_secret_value, redact_text
from app.tools.base import NormalizedFinding
from app.tools.dependency_analyzer_tool import DependencyAnalyzerTool
from app.tools.manager import ToolManager


@pytest.fixture()
def temp_db(tmp_path: Path):
    db_file = tmp_path / "test.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=engine)
    db = TestingSession()
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


@pytest.fixture()
def api_client(temp_db):
    def override_get_db():
        try:
            yield temp_db
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


# --- Security Policy & Path Traversal Tests ---

def test_target_validation_allows_localhost():
    policy = SecurityPolicyManager(allow_external_targets=False)
    assert policy.validate_target_url("http://localhost:3000") == "http://localhost:3000"
    assert policy.validate_target_url("http://127.0.0.1:8000/api") == "http://127.0.0.1:8000/api"
    assert policy.validate_target_host("localhost") == "localhost"
    assert policy.validate_target_host("127.0.0.1") == "127.0.0.1"


def test_target_validation_blocks_external_by_default():
    policy = SecurityPolicyManager(allow_external_targets=False)
    with pytest.raises(SecurityPolicyError):
        policy.validate_target_url("https://example.com")
    with pytest.raises(SecurityPolicyError):
        policy.validate_target_host("8.8.8.8")
    with pytest.raises(SecurityPolicyError):
        policy.validate_target_url("ftp://localhost:21")


def test_workspace_restriction_and_path_traversal(tmp_path: Path):
    ws = tmp_path / "workspace"
    proj = ws / "projects" / "demo"
    proj.mkdir(parents=True)
    target = proj / "app.py"
    target.write_text("print('ok')", encoding="utf-8")

    policy = SecurityPolicyManager(workspace_root=ws)
    assert policy.validate_workspace_path(proj, must_exist=True) == proj.resolve()
    assert policy.validate_file_in_base(proj, "app.py") == target.resolve()

    with pytest.raises(SecurityPolicyError):
        policy.validate_file_in_base(proj, "../../etc/passwd")
    with pytest.raises(SecurityPolicyError):
        policy.validate_workspace_path(tmp_path / "outside")
    with pytest.raises(SecurityPolicyError):
        policy.validate_workspace_path(ws / "projects" / "demo" / ".ssh" / "id_rsa")


def test_safe_arg_and_approval_enforcement():
    policy = SecurityPolicyManager()
    assert policy.validate_safe_arg("127.0.0.1") == "127.0.0.1"
    with pytest.raises(SecurityPolicyError):
        policy.validate_safe_arg("127.0.0.1; rm -rf /")
    with pytest.raises(SecurityPolicyError):
        policy.enforce_approval(False, "active scan")
    policy.enforce_approval(True, "active scan")


# --- Secret Redaction ---

def test_secret_redaction_masks_sensitive_tokens():
    sample = "api_key = 'sk-1234567890abcdefghijklmnop' and password=supersecretvalue"
    cleaned = redact_text(sample)
    assert "sk-1234567890abcdefghijklmnop" not in cleaned
    assert "supersecretvalue" not in cleaned
    assert REDACTED in cleaned
    assert redact_secret_value("my-secret-value") == REDACTED


# --- Normalization, Fingerprinting & Prioritization ---

def test_finding_fingerprint_deduplication():
    f1 = NormalizedFinding(
        title="SQL Injection",
        severity="High",
        detection_tool="semgrep",
        rule_id="sql-rule",
        affected_location="app/db.py",
        line_number=42,
    )
    f2 = NormalizedFinding(
        title="SQL Injection",
        severity="High",
        detection_tool="semgrep",
        rule_id="sql-rule",
        affected_location="app\\db.py",
        line_number=42,
    )
    assert f1.compute_fingerprint() == f2.compute_fingerprint()


def test_priority_score_calculation():
    high_score = VulnerabilityPrioritizer.compute_priority_score(
        severity="Critical", confidence="High", cvss_score=9.8, cwe_id="CWE-89"
    )
    low_score = VulnerabilityPrioritizer.compute_priority_score(
        severity="Low", confidence="Low"
    )
    assert high_score > low_score
    assert 0 <= high_score <= 100


# --- Tool Manager & Dependency Analyzer ---

def test_tool_manager_detects_builtins():
    tm = ToolManager()
    infos = {t.name: t for t in tm.detect_all()}
    assert infos["http_inspector"].installed is True
    assert infos["dependency_analyzer"].installed is True
    assert "semgrep" in infos and "trivy" in infos and "gitleaks" in infos


def test_dependency_analyzer_flags_outdated_and_unpinned(tmp_path: Path):
    proj_dir = settings.projects_dir / "_pytest_dep_sample"
    proj_dir.mkdir(parents=True, exist_ok=True)
    req = proj_dir / "requirements.txt"
    req.write_text("flask==2.0.1\nrequests\n", encoding="utf-8")
    try:
        tool = DependencyAnalyzerTool()
        result = tool.run(target=str(proj_dir))
        assert result.success is True
        titles = [f.title for f in result.findings]
        assert any("flask" in t.lower() for t in titles)
        assert any("unpinned" in t.lower() and "requests" in t.lower() for t in titles)
    finally:
        req.unlink(missing_ok=True)
        try:
            proj_dir.rmdir()
        except OSError:
            pass


# --- Remediation Backup, Approval & Rollback ---

def test_remediation_approval_backup_and_rollback(temp_db):
    proj_dir = settings.projects_dir / "_pytest_rem_sample"
    proj_dir.mkdir(parents=True, exist_ok=True)
    vuln_file = proj_dir / "vuln.py"
    original = "def run(x):\n    return eval(x)\n"
    fixed = "import ast\n\ndef run(x):\n    return ast.literal_eval(x)\n"
    vuln_file.write_text(original, encoding="utf-8")

    try:
        p = Project(name="RemTest", source_path=str(proj_dir))
        temp_db.add(p)
        temp_db.commit()
        s = Scan(project_id=p.id, target_display=str(proj_dir), status="completed")
        temp_db.add(s)
        temp_db.commit()
        f = Finding(
            project_id=p.id,
            scan_id=s.id,
            fingerprint="abc123",
            title="Unsafe eval",
            severity="High",
            detection_tool="semgrep",
            affected_location="vuln.py",
            line_number=2,
        )
        temp_db.add(f)
        temp_db.commit()
        prop = RemediationProposal(
            finding_id=f.id,
            file_path=str(vuln_file),
            original_code=original,
            proposed_code=fixed,
            unified_diff="diff",
            explanation="Replace eval with ast.literal_eval",
            status="proposed",
        )
        temp_db.add(prop)
        temp_db.commit()

        engine = RemediationEngine()
        # Reject does not alter disk
        engine.decide_and_apply(temp_db, prop, approved=False, reason="test reject")
        assert vuln_file.read_text(encoding="utf-8") == original
        assert prop.status == "rejected"

        # Approve creates backup and modifies file
        prop.status = "proposed"
        temp_db.commit()
        engine.decide_and_apply(temp_db, prop, approved=True)
        assert prop.status == "applied"
        assert prop.backup_path and Path(prop.backup_path).is_file()
        assert vuln_file.read_text(encoding="utf-8") == fixed

        # Rollback restores original file
        engine.rollback(temp_db, prop)
        assert prop.status == "rolled_back"
        assert vuln_file.read_text(encoding="utf-8") == original
    finally:
        vuln_file.unlink(missing_ok=True)
        try:
            proj_dir.rmdir()
        except OSError:
            pass


# --- Reports ---

def test_report_generation_html_json_md(temp_db):
    p = Project(name="ReportTest", description="Unit test project")
    temp_db.add(p)
    temp_db.commit()
    s = Scan(
        project_id=p.id,
        target_display="http://localhost:3000",
        scan_categories_json=json.dumps(["web"]),
        selected_tools_json=json.dumps(["http_inspector"]),
        status="completed",
        findings_count=1,
    )
    temp_db.add(s)
    temp_db.commit()
    f = Finding(
        project_id=p.id,
        scan_id=s.id,
        fingerprint="fp1",
        title="Missing CSP Header",
        severity="Medium",
        detection_tool="http_inspector",
        affected_location="http://localhost:3000",
        evidence="Header absent",
    )
    temp_db.add(f)
    temp_db.commit()

    payload = build_report_payload(temp_db, s.id)
    assert payload["statistics"]["total_findings"] == 1
    assert payload["statistics"]["severity_counts"]["Medium"] == 1
    assert "Missing CSP Header" in render_markdown(payload)
    assert "Missing CSP Header" in render_html(payload)


# --- Ollama Client Error & JSON Handling ---

def test_ollama_extracts_fenced_json():
    raw = 'Here is the analysis:\n```json\n{"ok": true, "score": 3}\n```'
    parsed = OllamaClient._extract_json_block(raw)
    assert parsed == {"ok": True, "score": 3}


def test_ollama_unreachable_reports_error():
    client = OllamaClient(base_url="http://127.0.0.1:59999", model="nonexistent:latest", max_retries=0)
    status = client.check_status()
    assert status["connected"] is False
    assert status["model_available"] is False


# --- API Endpoint Tests ---

def test_api_health_and_dashboard(api_client):
    r = api_client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    d = api_client.get("/api/dashboard")
    assert d.status_code == 200
    data = d.json()
    assert "metrics" in data and "tools" in data and "ollama" in data
    assert data["metrics"]["total_scans"] == 0


def test_api_project_target_policy_enforced(api_client):
    r = api_client.post("/api/projects", json={"name": "PolicyLab", "description": "Testing policy"})
    assert r.status_code == 201
    pid = r.json()["id"]

    bad = api_client.post(
        f"/api/projects/{pid}/targets",
        json={"name": "External", "target_type": "web_app", "value": "https://example.com"},
    )
    assert bad.status_code == 403

    good = api_client.post(
        f"/api/projects/{pid}/targets",
        json={"name": "LocalApp", "target_type": "web_app", "value": "http://localhost:3000"},
    )
    assert good.status_code == 201
    assert good.json()["value"] == "http://localhost:3000"

    # Delete project cleanly
    del_r = api_client.delete(f"/api/projects/{pid}")
    assert del_r.status_code == 200
