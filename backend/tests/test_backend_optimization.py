"""Tests for the backend optimization pass: test isolation, cancellation, detection cache,
policy scoping, nmap port scope, scope-safe redirects, the reworked external scanner,
startup recovery, batched persistence and the new external-scan endpoints."""
from __future__ import annotations

import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import pytest
import requests
from fastapi.testclient import TestClient

from app.core.cancellation import OperationCancelled, cancellation_scope
from app.core.config import settings
from app.database.session import SessionLocal
from app.main import app
from app.models.entities import ExternalScanRun, ExternalTarget, Finding, Project, Scan, ScanTask
from app.security.policy import SecurityPolicyError, SecurityPolicyManager
from app.services.external_scanner import port_spec_from_scope
from app.services.recovery import recover_interrupted_work
from app.tools.base import NormalizedFinding, ToolExecutionResult, ToolInfo, run_safe_subprocess
from app.tools.http_inspector_tool import HttpInspectorTool
from app.tools.manager import ToolManager, clear_detection_cache
from app.tools.nmap_tool import NmapTool
from app.tools.zap_tool import ZapTool


@pytest.fixture()
def client():
    with TestClient(app) as tc:
        yield tc


def _wait_for(predicate, timeout: float = 10.0, step: float = 0.1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(step)
    return predicate()


# --- configuration & isolation ------------------------------------------------

def test_workspace_override_moves_every_runtime_path():
    ws = settings.workspace_dir.resolve()
    real_workspace = (Path(__file__).resolve().parents[2] / "agent_workspace").resolve()
    assert ws != real_workspace, "tests must never write into the real agent_workspace"
    for p in (settings.database_path, settings.scans_dir, settings.reports_dir, settings.backups_dir, settings.logs_dir):
        assert ws in Path(p).resolve().parents


# --- cancellation -------------------------------------------------------------

def test_run_safe_subprocess_is_killed_on_stop():
    event = threading.Event()
    threading.Timer(0.5, event.set).start()
    started = time.monotonic()
    with cancellation_scope(event), pytest.raises(OperationCancelled):
        run_safe_subprocess([sys.executable, "-c", "import time; time.sleep(30)"], timeout_seconds=60)
    assert time.monotonic() - started < 5


def test_run_safe_subprocess_timeout_and_success():
    with pytest.raises(subprocess.TimeoutExpired):
        run_safe_subprocess([sys.executable, "-c", "import time; time.sleep(30)"], timeout_seconds=1)
    done = run_safe_subprocess([sys.executable, "-c", "print('hi')"], timeout_seconds=30)
    assert done.returncode == 0 and done.stdout.strip() == "hi"


# --- tool detection cache -----------------------------------------------------

def test_detection_is_cached_until_refresh():
    clear_detection_cache()
    calls = {"n": 0}
    original = HttpInspectorTool.detect

    def counting(self):
        calls["n"] += 1
        return original(self)

    with patch.object(HttpInspectorTool, "detect", counting):
        ToolManager().detect_all()
        ToolManager().detect_all()
        assert calls["n"] == 1
        ToolManager().detect_all(refresh=True)
        assert calls["n"] == 2
    clear_detection_cache()


# --- policy scoping -----------------------------------------------------------

def test_policy_allowed_hosts_is_narrow():
    policy = SecurityPolicyManager(allow_external_targets=False, allowed_hosts=["scan.example.com"])
    assert policy.validate_target_url("https://scan.example.com/login") == "https://scan.example.com/login"
    assert policy.validate_target_host("scan.example.com") == "scan.example.com"
    with pytest.raises(SecurityPolicyError):
        policy.validate_target_url("https://other.example.com/")
    with pytest.raises(SecurityPolicyError):
        policy.validate_target_host("evil.example.net")


def test_port_spec_from_scope():
    assert port_spec_from_scope({"approved_ports": []}) is None
    assert port_spec_from_scope({"approved_ports": [8443, 443, 443, 0, 70000, "80"]}) == "80,443,8443"


# --- nmap ---------------------------------------------------------------------

_NMAP_XML = """<?xml version="1.0"?><nmaprun><host><address addr="203.0.113.5"/><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
</ports></host></nmaprun>"""


def test_nmap_uses_scope_ports_and_host_timeout():
    seen = {}

    def fake_run(args, timeout_seconds=180, cwd=None):
        seen["args"] = args
        return subprocess.CompletedProcess(args, 0, _NMAP_XML, "")

    tool = NmapTool(SecurityPolicyManager(allowed_hosts=["203.0.113.5"]))
    with patch.object(NmapTool, "_exe", return_value=Path("nmap.exe")), patch("app.tools.nmap_tool.run_safe_subprocess", fake_run):
        res = tool.run(target="203.0.113.5", active_approved=True, timeout_seconds=300, ports="443,8443")
    assert res.success and len(res.findings) == 1
    args = seen["args"]
    assert args[args.index("-p") + 1] == "443,8443"
    assert "--top-ports" not in args
    assert args[args.index("--host-timeout") + 1] == "280s"


def test_nmap_rejects_bad_port_spec():
    tool = NmapTool(SecurityPolicyManager(allowed_hosts=["203.0.113.5"]))
    with patch.object(NmapTool, "_exe", return_value=Path("nmap.exe")):
        res = tool.run(target="203.0.113.5", active_approved=True, ports="443;rm -rf")
    assert not res.success and "port" in (res.error_message or "").lower()


# --- HTTP inspector redirects -------------------------------------------------

class _RedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server API
        if self.path == "/away":
            self.send_response(302)
            self.send_header("Location", "http://evil.example.net/phish")
            self.end_headers()
        elif self.path == "/hop":
            self.send_response(301)
            self.send_header("Location", "/final")
            self.end_headers()
        else:
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def log_message(self, *args):  # silence test output
        pass


@pytest.fixture()
def local_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()


def test_http_inspector_does_not_follow_redirect_out_of_scope(local_server):
    res = HttpInspectorTool(SecurityPolicyManager()).run(target=f"{local_server}/away", intensity="passive")
    assert res.success
    assert res.metadata["redirect_chain"] == [f"{local_server}/away"]
    assert "not followed" in res.log_output


def test_http_inspector_follows_in_scope_redirects(local_server):
    res = HttpInspectorTool(SecurityPolicyManager()).run(target=f"{local_server}/hop", intensity="passive")
    assert res.success
    assert res.metadata["redirect_chain"] == [f"{local_server}/hop", f"{local_server}/final"]


def test_http_inspector_flags_missing_https_redirect_for_external_http():
    resp = requests.Response()
    resp.status_code = 200
    resp._content = b"hello"
    resp.url = "http://scan.example.com/"
    tool = HttpInspectorTool(SecurityPolicyManager(allowed_hosts=["scan.example.com"]))
    with patch.object(HttpInspectorTool, "_get_within_scope", return_value=(resp, ["http://scan.example.com/"])):
        res = tool.run(target="http://scan.example.com/", intensity="passive")
    assert any(f.rule_id == "http.no-https-redirect" for f in res.findings)


# --- external scanner ---------------------------------------------------------

def _make_external_target(client: TestClient, host: str, ports=None) -> int:
    with patch("app.services.external_scanner.resolve_and_validate_dns", return_value=["203.0.113.10"]):
        r = client.post("/api/external-targets", json={"name": f"T {host}", "raw_input": host, "confirm_authorization": True})
    assert r.status_code in (200, 201), r.text
    tid = r.json()["id"]
    if ports is not None:
        scope = client.get(f"/api/external-targets/{tid}").json()["scope"]
        body = {k: scope.get(k, []) for k in ("approved_hostnames", "approved_ips", "approved_ports", "approved_paths", "excluded_hostnames", "excluded_ips", "excluded_paths")}
        body["approved_ports"] = ports
        u = client.put(f"/api/external-targets/{tid}/scope", json=body)
        assert u.status_code == 200, u.text
    return tid


def _installed(name: str) -> ToolInfo:
    return ToolInfo(name=name, display_name=name, category="x", installed=True, status="available")


def _finding(tool: str, title: str, sev: str = "Medium") -> NormalizedFinding:
    return NormalizedFinding(title=title, severity=sev, detection_tool=tool, rule_id=f"{tool}.{title}", affected_location="https://alpha.example.com/")


def test_external_scan_scopes_nmap_ports_and_skips_stopped_zap(client: TestClient):
    tid = _make_external_target(client, "alpha.example.com", ports=[443, 8443])
    captured = {}

    def nmap_run(self, **kwargs):
        captured.update(kwargs)
        return ToolExecutionResult(tool_name="nmap", success=True, command_summary="nmap", findings=[_finding("nmap", "Open 443", "Informational")])

    http_res = ToolExecutionResult(tool_name="http_inspector", success=True, command_summary="http", findings=[_finding("http_inspector", "Missing CSP")])

    with patch("app.services.external_scanner.resolve_and_validate_dns", return_value=["203.0.113.10"]), \
         patch.object(ToolManager, "detect", lambda self, name, refresh=False: _installed(name)), \
         patch.object(ZapTool, "daemon_available", return_value=False), \
         patch.object(NmapTool, "run", nmap_run), \
         patch.object(HttpInspectorTool, "run", return_value=http_res):
        start = client.post(f"/api/external-scans/{tid}/start", json={"profile": "comprehensive", "active_confirmed": True})
        assert start.status_code == 201, start.text
        rid = start.json()["id"]
        run = _wait_for(lambda: (r := client.get(f"/api/external-scans/run/{rid}").json())["status"] not in ("pending", "running") and r)

    assert run["status"] == "completed"
    assert captured["ports"] == "443,8443" and captured["target"] == "alpha.example.com"
    assert "Skipped: ZAP is installed but its daemon API is not running" in run["log_output"]
    assert run["findings_count"] == 2
    assert run["severity_counts"]["Medium"] == 1 and run["severity_counts"]["Informational"] == 1
    assert run["is_active"] is False


def test_external_scan_stop_kills_running_tool(client: TestClient):
    tid = _make_external_target(client, "bravo.example.com")

    def slow_nmap(self, **kwargs):
        try:
            run_safe_subprocess([sys.executable, "-c", "import time; time.sleep(60)"], timeout_seconds=120)
        except OperationCancelled as exc:
            return ToolExecutionResult(tool_name="nmap", success=False, command_summary="nmap", error_message=str(exc))
        return ToolExecutionResult(tool_name="nmap", success=True, command_summary="nmap")

    with patch("app.services.external_scanner.resolve_and_validate_dns", return_value=["203.0.113.10"]), \
         patch.object(ToolManager, "detect", lambda self, name, refresh=False: _installed(name)), \
         patch.object(NmapTool, "run", slow_nmap):
        rid = client.post(f"/api/external-scans/{tid}/start", json={"profile": "safe_discovery"}).json()["id"]
        _wait_for(lambda: client.get(f"/api/external-scans/run/{rid}").json()["active_tool"] == "nmap")
        assert client.get("/api/external-scans/active").json()["active_scan_id"] == rid
        stopped_at = time.monotonic()
        assert client.post(f"/api/external-scans/{rid}/stop").json()["stop_requested"] is True
        run = _wait_for(lambda: (r := client.get(f"/api/external-scans/run/{rid}").json())["status"] == "cancelled" and r)
    assert run and run["status"] == "cancelled"
    assert time.monotonic() - stopped_at < 8
    assert client.get("/api/external-scans/active").json()["active_scan_id"] is None


def test_external_scan_dns_rebinding_between_tools_fails_run(client: TestClient):
    tid = _make_external_target(client, "charlie.example.com")
    from app.security.external_validator import ExternalTargetValidationError

    answers = iter([["203.0.113.10"]])  # first (start-time) check passes, the next raises

    def resolve(host):
        try:
            return next(answers)
        except StopIteration:
            raise ExternalTargetValidationError("resolves to prohibited 10.0.0.5")

    with patch("app.services.external_scanner.resolve_and_validate_dns", resolve), \
         patch.object(ToolManager, "detect", lambda self, name, refresh=False: _installed(name)):
        rid = client.post(f"/api/external-scans/{tid}/start", json={"profile": "safe_discovery"}).json()["id"]
        run = _wait_for(lambda: (r := client.get(f"/api/external-scans/run/{rid}").json())["status"] not in ("pending", "running") and r)
    assert run["status"] == "failed"
    assert "DNS re-validation failed" in (run["error_message"] or "")


def test_external_scan_with_no_runnable_tool_explains_why(client: TestClient):
    tid = _make_external_target(client, "delta.example.com")
    missing = ToolInfo(name="nmap", display_name="nmap", category="network", installed=False, status="missing", install_method="winget install nmap")
    with patch("app.services.external_scanner.resolve_and_validate_dns", return_value=["203.0.113.10"]), \
         patch.object(ToolManager, "detect", lambda self, name, refresh=False: missing):
        rid = client.post(f"/api/external-scans/{tid}/start", json={"profile": "safe_discovery"}).json()["id"]
        run = _wait_for(lambda: (r := client.get(f"/api/external-scans/run/{rid}").json())["status"] not in ("pending", "running") and r)
    assert run["status"] == "failed"
    assert "No tool in this profile could run" in run["error_message"]
    assert "Skipped: not installed" in run["log_output"]


def test_local_source_profile_removed_from_external_scans(client: TestClient):
    profiles = client.get("/api/external-scans/profiles").json()
    assert "local_source" not in profiles
    tid = _make_external_target(client, "echo.example.com")
    with patch("app.services.external_scanner.resolve_and_validate_dns", return_value=["203.0.113.10"]):
        r = client.post(f"/api/external-scans/{tid}/start", json={"profile": "local_source"})
    assert r.status_code == 403


def test_compare_with_previous_run(client: TestClient):
    tid = _make_external_target(client, "foxtrot.example.com")
    first = ToolExecutionResult(tool_name="http_inspector", success=True, command_summary="h", findings=[_finding("http_inspector", "A"), _finding("http_inspector", "B")])
    second = ToolExecutionResult(tool_name="http_inspector", success=True, command_summary="h", findings=[_finding("http_inspector", "B"), _finding("http_inspector", "C", "High")])
    ids = []
    with patch("app.services.external_scanner.resolve_and_validate_dns", return_value=["203.0.113.10"]), \
         patch.object(ToolManager, "detect", lambda self, name, refresh=False: _installed(name)), \
         patch.object(ZapTool, "daemon_available", return_value=False):
        for res in (first, second):
            with patch.object(HttpInspectorTool, "run", return_value=res):
                rid = client.post(f"/api/external-scans/{tid}/start", json={"profile": "web_baseline"}).json()["id"]
                _wait_for(lambda: client.get(f"/api/external-scans/run/{rid}").json()["status"] not in ("pending", "running"))
                ids.append(rid)
    diff = client.get(f"/api/external-scans/run/{ids[1]}/compare-previous").json()
    assert diff["previous_scan_id"] == ids[0]
    assert (diff["new_count"], diff["resolved_count"], diff["persisting_count"]) == (1, 1, 1)
    assert diff["new_findings"][0]["title"] == "C"
    history = client.get(f"/api/external-scans/{tid}/history").json()
    assert history[0]["severity_counts"]["High"] == 1


# --- startup recovery ---------------------------------------------------------

def test_recover_interrupted_work_closes_stale_rows():
    db = SessionLocal()
    try:
        project = Project(name=f"recovery-{time.time_ns()}", description="", source_path=None, tech_stack_json="{}")
        db.add(project)
        db.commit()
        scan = Scan(project_id=project.id, target_display="127.0.0.1", status="running", current_stage="running_nmap", intensity="standard")
        db.add(scan)
        db.commit()
        task = ScanTask(scan_id=scan.id, tool_name="nmap", stage_name="nmap", status="running")
        target = ExternalTarget(name="r", original_input="golf.example.com", normalized_target=f"golf-{time.time_ns()}.example.com", target_type="domain")
        db.add_all([task, target])
        db.commit()
        ext = ExternalScanRun(target_id=target.id, profile="safe_discovery", status="running", current_stage="running_nmap")
        db.add(ext)
        db.commit()

        counts = recover_interrupted_work(db)
        db.refresh(scan), db.refresh(task), db.refresh(ext)
        assert counts["scans"] >= 1 and counts["external_scans"] >= 1
        assert scan.status == "failed" and "Interrupted" in scan.error_message
        assert task.status == "failed"
        assert ext.status == "failed" and ext.current_stage == "interrupted"
    finally:
        db.close()


# --- orchestrator persistence ---------------------------------------------------

def test_batched_persistence_dedupes_and_counts_occurrences():
    from app.agent.orchestrator import orchestrator

    db = SessionLocal()
    try:
        project = Project(name=f"persist-{time.time_ns()}", description="", source_path=None, tech_stack_json="{}")
        db.add(project)
        db.commit()
        s1 = Scan(project_id=project.id, target_display="x", status="running", current_stage="x", intensity="standard")
        s2 = Scan(project_id=project.id, target_display="x", status="running", current_stage="x", intensity="standard")
        db.add_all([s1, s2])
        db.commit()
        nf = NormalizedFinding(title="SQLi", severity="High", detection_tool="semgrep", rule_id="sqli", affected_location="app/db.py", line_number=3)
        other = NormalizedFinding(title="XSS", severity="Medium", detection_tool="semgrep", rule_id="xss", affected_location="app/v.py", line_number=9)

        created1 = orchestrator._persist_findings(db, project_id=project.id, scan_id=s1.id, findings=[nf, nf, other])
        assert len(created1) == 2
        sqli1 = next(f for f in created1 if f.title == "SQLi")
        assert sqli1.occurrence_count == 2  # duplicate inside the same scan

        created2 = orchestrator._persist_findings(db, project_id=project.id, scan_id=s2.id, findings=[nf])
        assert len(created2) == 1 and created2[0].occurrence_count == 3  # carried over from scan 1
        assert db.query(Finding).filter(Finding.project_id == project.id).count() == 3
    finally:
        db.close()


# --- API structure --------------------------------------------------------------

def test_split_routers_keep_every_api_path(client: TestClient):
    paths = {r.path for r in app.routes}
    for expected in (
        "/api/health", "/api/dashboard", "/api/projects", "/api/projects/{project_id}", "/api/scans/plan",
        "/api/scans", "/api/scans/compare", "/api/scans/{scan_id}", "/api/scans/{scan_id}/cancel", "/api/findings",
        "/api/findings/{finding_id}/verify", "/api/remediation/propose", "/api/analyst/chat", "/api/tools",
        "/api/models/selected", "/api/reports/generate", "/api/reports/download/{filename}", "/api/settings",
        "/api/audit-logs", "/api/external-scans/active", "/api/external-scans/run/{scan_id}/compare-previous",
    ):
        assert expected in paths, expected
    # /scans/compare must still win over /scans/{scan_id} after the split
    r = client.get("/api/scans/compare", params={"base_scan_id": 999001, "target_scan_id": 999002})
    assert r.status_code == 404 and "scans not found" in r.json()["detail"]
