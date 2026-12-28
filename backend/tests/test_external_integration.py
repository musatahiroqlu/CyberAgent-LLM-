"""External scan results wired into findings, AI triage, the analyst and reports."""
from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, text

from app.agent.finding_analyzer import FindingAnalyzer
from app.agent.ollama_client import OllamaClient
from app.database.session import SessionLocal, _add_missing_columns, engine
from app.main import app
from app.models.entities import ExternalFinding, Finding, Project, Scan
from app.tools.base import ToolExecutionResult
from app.tools.http_inspector_tool import HttpInspectorTool
from app.tools.manager import ToolManager
from app.tools.zap_tool import ZapTool
from tests.test_backend_optimization import (
    _finding,
    _installed,
    _make_external_target,
    _wait_for,
)

DNS = "app.services.external_scanner.resolve_and_validate_dns"
OFFLINE = {"connected": False, "model_available": False, "error": "offline in tests"}
ONLINE = {"connected": True, "model_available": True, "error": None}


@pytest.fixture()
def client():
    with TestClient(app) as tc:
        yield tc


def _run_scan(client: TestClient, tid: int, findings, *, model: str = "", status=OFFLINE) -> dict:
    """Run a web_baseline scan whose http_inspector returns ``findings``; ZAP is down."""
    res = ToolExecutionResult(tool_name="http_inspector", success=True, command_summary="h", findings=findings)

    def setting(db, key, default=None):
        return model if key == "ollama_default_model" else default

    with patch(DNS, return_value=["203.0.113.10"]), \
         patch.object(ToolManager, "detect", lambda self, name, refresh=False: _installed(name)), \
         patch.object(ZapTool, "daemon_available", return_value=False), \
         patch.object(HttpInspectorTool, "run", return_value=res), \
         patch("app.services.external_scanner.get_setting", setting), \
         patch.object(OllamaClient, "check_status", return_value=status), \
         patch.object(FindingAnalyzer, "analyze_finding", return_value={"analyzed_by_ai": True, "is_ai_hypothesis": True, "summary": "looks real", "false_positive_likelihood": "low"}), \
         patch.object(FindingAnalyzer, "generate_executive_summary", return_value="AI summary of the run."):
        rid = client.post(f"/api/external-scans/{tid}/start", json={"profile": "web_baseline"}).json()["id"]
        return _wait_for(lambda: (r := client.get(f"/api/external-scans/run/{rid}").json())["status"] not in ("pending", "running") and r)


# --- schema upgrade -----------------------------------------------------------

def test_missing_columns_are_added_to_existing_tables(client: TestClient):  # client: app startup creates tables
    with engine.begin() as conn:
        conn.execute(text('ALTER TABLE external_findings DROP COLUMN "priority_score"'))
        conn.execute(text('ALTER TABLE external_scan_runs DROP COLUMN "summary_text"'))
    _add_missing_columns()
    insp = inspect(engine)
    assert "priority_score" in {c["name"] for c in insp.get_columns("external_findings")}
    assert "summary_text" in {c["name"] for c in insp.get_columns("external_scan_runs")}


# --- findings list ------------------------------------------------------------

def test_external_findings_list_latest_run_with_occurrences(client: TestClient):
    tid = _make_external_target(client, "india.example.com")
    first = _run_scan(client, tid, [_finding("http_inspector", "A"), _finding("http_inspector", "B", "High")])
    second = _run_scan(client, tid, [_finding("http_inspector", "B", "High")])

    latest = client.get("/api/external-findings", params={"target_id": tid}).json()
    assert [f["title"] for f in latest] == ["B"]
    row = latest[0]
    assert row["source"] == "external" and row["scan_id"] == second["id"]
    assert row["target_name"] == "T india.example.com"
    assert row["occurrence_count"] == 2
    assert row["priority_score"] is not None and row["status"] == "open"

    one_run = client.get("/api/external-findings", params={"scan_id": first["id"]}).json()
    assert sorted(f["title"] for f in one_run) == ["A", "B"]
    everything = client.get("/api/external-findings", params={"target_id": tid, "latest_only": False}).json()
    assert len(everything) == 3
    assert client.get("/api/external-findings", params={"target_id": tid, "search": "zzz"}).json() == []


def test_triage_status_update_and_carry_over(client: TestClient):
    tid = _make_external_target(client, "juliet.example.com")
    _run_scan(client, tid, [_finding("http_inspector", "Noisy header")])
    fid = client.get("/api/external-findings", params={"target_id": tid}).json()[0]["id"]

    r = client.patch(f"/api/external-findings/{fid}", json={"status": "false_positive"})
    assert r.status_code == 200 and r.json()["status"] == "false_positive"
    assert client.patch(f"/api/external-findings/{fid}", json={"status": "bogus"}).status_code == 422

    _run_scan(client, tid, [_finding("http_inspector", "Noisy header")])
    again = client.get("/api/external-findings", params={"target_id": tid}).json()[0]
    assert again["id"] != fid and again["status"] == "false_positive"


def test_analyze_external_finding_stores_ai_result(client: TestClient):
    tid = _make_external_target(client, "kilo.example.com")
    _run_scan(client, tid, [_finding("http_inspector", "Missing HSTS")])
    fid = client.get("/api/external-findings", params={"target_id": tid}).json()[0]["id"]
    with patch.object(FindingAnalyzer, "analyze_finding", return_value={"analyzed_by_ai": True, "is_ai_hypothesis": True, "summary": "x"}) as m:
        r = client.post(f"/api/external-findings/{fid}/analyze")
    assert r.status_code == 200
    assert r.json()["ai_analysis"]["summary"] == "x" and r.json()["is_ai_hypothesis"] is True
    assert m.call_args.args[0]["detection_tool"] == "http_inspector"
    assert client.post("/api/external-findings/999999/analyze").status_code == 404


# --- AI triage during the scan --------------------------------------------------

def test_external_scan_skips_ai_triage_without_a_model(client: TestClient):
    tid = _make_external_target(client, "lima.example.com")
    run = _run_scan(client, tid, [_finding("http_inspector", "A")], model="")
    assert run["status"] == "completed"
    assert "AI triage skipped: no model selected in Settings" in run["log_output"]
    assert "AI triage skipped" in run["summary_text"]


def test_external_scan_runs_ai_triage_when_model_available(client: TestClient):
    tid = _make_external_target(client, "mike.example.com")
    run = _run_scan(client, tid, [_finding("http_inspector", "A", "High"), _finding("http_inspector", "B")], model="test-model", status=ONLINE)
    assert run["status"] == "completed"
    assert run["summary_text"] == "AI summary of the run."
    assert "AI triage finished: 2 finding(s) analysed." in run["log_output"]
    analysed = client.get("/api/external-findings", params={"scan_id": run["id"]}).json()
    assert all(f["ai_analysis"].get("summary") == "looks real" for f in analysed)


# --- analyst ------------------------------------------------------------------

def _local_finding() -> int:
    db = SessionLocal()
    try:
        p = Project(name="analyst-local", description="", source_path=None)
        db.add(p)
        db.flush()
        s = Scan(project_id=p.id, target_display="local", status="completed")
        db.add(s)
        db.flush()
        f = Finding(project_id=p.id, scan_id=s.id, fingerprint="lf", title="Local SQLi", severity="High", detection_tool="semgrep", priority_score=80)
        db.add(f)
        db.commit()
        return p.id
    finally:
        db.close()


def test_analyst_uses_external_scope(client: TestClient):
    tid = _make_external_target(client, "november.example.com")
    _run_scan(client, tid, [_finding("http_inspector", "Weak CSP")])
    project_id = _local_finding()
    with patch.object(OllamaClient, "check_status", return_value=OFFLINE):
        ext_only = client.post("/api/analyst/chat", json={"question": "what is open?", "external_target_id": tid}).json()
        local_only = client.post("/api/analyst/chat", json={"question": "what is open?", "project_id": project_id}).json()
        everything = client.post("/api/analyst/chat", json={"question": "what is open?"}).json()

    assert {f["source"] for f in ext_only["referenced_findings"]} == {"external"}
    assert [f["title"] for f in ext_only["referenced_findings"]] == ["Weak CSP"]
    assert {f["source"] for f in local_only["referenced_findings"]} == {"local"}
    assert {f["source"] for f in everything["referenced_findings"]} == {"local", "external"}


# --- reports ------------------------------------------------------------------

def test_external_report_generate_list_and_preview(client: TestClient):
    tid = _make_external_target(client, "oscar.example.com")
    run = _run_scan(client, tid, [_finding("http_inspector", "Missing CSP", "High")])

    r = client.post("/api/reports/generate", json={"external_scan_id": run["id"], "format": "markdown"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["kind"] == "external" and body["source_id"] == run["id"]
    text_body = client.get(body["download_url"]).text
    assert "External run ID:" in text_body and "Missing CSP" in text_body and "oscar.example.com" in text_body

    listed = {x["filename"]: x for x in client.get("/api/reports").json()}
    assert listed[body["filename"]]["kind"] == "external"

    preview = client.get(f"/api/reports/preview/external/{run['id']}").json()
    assert preview["kind"] == "external" and preview["statistics"]["severity_counts"]["High"] == 1

    html = client.post("/api/reports/generate", json={"external_scan_id": run["id"], "format": "html"}).json()
    assert "External run #" in client.get(html["download_url"]).text


def test_report_request_needs_exactly_one_source(client: TestClient):
    assert client.post("/api/reports/generate", json={"format": "json"}).status_code == 422
    assert client.post("/api/reports/generate", json={"format": "json", "scan_id": 1, "external_scan_id": 1}).status_code == 422
    assert client.post("/api/reports/generate", json={"format": "json", "external_scan_id": 999999}).status_code == 404
    assert client.get("/api/reports/preview/external/999999").status_code == 404


def test_external_findings_survive_target_cascade(client: TestClient):
    tid = _make_external_target(client, "papa.example.com")
    _run_scan(client, tid, [_finding("http_inspector", "A")])
    assert client.delete(f"/api/external-targets/{tid}").status_code == 200
    db = SessionLocal()
    try:
        assert db.query(ExternalFinding).filter(ExternalFinding.target_id == tid).count() == 0
    finally:
        db.close()
    assert client.get("/api/external-findings", params={"target_id": tid}).json() == []


# --- dashboard ----------------------------------------------------------------

def test_dashboard_counts_latest_external_findings(client: TestClient):
    before = client.get("/api/dashboard").json()["metrics"]
    tid = _make_external_target(client, "quebec.example.com")
    _run_scan(client, tid, [_finding("http_inspector", "Old", "Low")])
    _run_scan(client, tid, [_finding("http_inspector", "Crit", "Critical"), _finding("http_inspector", "Med")])
    fid = next(f["id"] for f in client.get("/api/external-findings", params={"target_id": tid}).json() if f["title"] == "Med")
    client.patch(f"/api/external-findings/{fid}", json={"status": "false_positive"})

    data = client.get("/api/dashboard").json()
    m = data["metrics"]
    # Only the latest run counts (2 findings, not 3); the false positive is not open.
    assert m["external_scans"] - before["external_scans"] == 2
    assert m["total_scans"] == m["local_scans"] + m["external_scans"]
    assert m["external_findings"] - before["external_findings"] == 2
    assert m["external_open_findings"] - before["external_open_findings"] == 1
    assert m["open_findings"] == m["local_open_findings"] + m["external_open_findings"]
    assert m["critical"] - before["critical"] == 1 and m["low"] == before["low"]
    dist = {d["name"]: d["value"] for d in data["severity_distribution"]}
    assert dist["Critical"] == m["critical"]
    assert any(f["title"] == "Crit" and f["source"] == "external" for f in data["latest_external_findings"])


def test_current_findings_keep_each_profiles_latest_run(client: TestClient):
    """A later port-only run must not hide the web findings of an earlier web_baseline run."""
    from app.tools.nmap_tool import NmapTool

    tid = _make_external_target(client, "romeo.example.com")
    _run_scan(client, tid, [_finding("http_inspector", "Missing CSP"), _finding("http_inspector", "Shared")])
    nmap_res = ToolExecutionResult(tool_name="nmap", success=True, command_summary="n", findings=[_finding("nmap", "Open 443", "Informational")])
    with patch(DNS, return_value=["203.0.113.10"]), \
         patch.object(ToolManager, "detect", lambda self, name, refresh=False: _installed(name)), \
         patch.object(NmapTool, "run", return_value=nmap_res), \
         patch.object(OllamaClient, "check_status", return_value=OFFLINE):
        rid = client.post(f"/api/external-scans/{tid}/start", json={"profile": "safe_discovery"}).json()["id"]
        _wait_for(lambda: client.get(f"/api/external-scans/run/{rid}").json()["status"] not in ("pending", "running"))
    titles = sorted(f["title"] for f in client.get("/api/external-findings", params={"target_id": tid}).json())
    assert titles == ["Missing CSP", "Open 443", "Shared"]

    # A newer web_baseline run replaces the older one, and a repeated finding is listed once.
    second = _run_scan(client, tid, [_finding("http_inspector", "Shared")])
    rows = client.get("/api/external-findings", params={"target_id": tid}).json()
    assert sorted(f["title"] for f in rows) == ["Open 443", "Shared"]
    assert next(f for f in rows if f["title"] == "Shared")["scan_id"] == second["id"]
