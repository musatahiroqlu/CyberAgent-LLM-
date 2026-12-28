"""Security Report Generator producing HTML, JSON, and Markdown reports."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.entities import (
    ExternalFinding,
    ExternalScanRun,
    ExternalTarget,
    Finding,
    Project,
    Scan,
    VerificationResult,
)
from app.security.redactor import redact_text
from app.services import external_findings as ext


def build_report_payload(db: Session, scan_id: int) -> Dict[str, Any]:
    scan = db.get(Scan, scan_id)
    if not scan:
        raise ValueError(f"Scan #{scan_id} not found.")
    project = db.get(Project, scan.project_id)
    findings = (
        db.query(Finding)
        .filter(Finding.scan_id == scan_id)
        .order_by(Finding.priority_score.desc(), Finding.id.asc())
        .all()
    )

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for f in findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1

    # Compute posture score transparently from actual finding counts
    penalty = (
        severity_counts["Critical"] * 25
        + severity_counts["High"] * 15
        + severity_counts["Medium"] * 7
        + severity_counts["Low"] * 2
    )
    posture_score = max(0, 100 - min(100, penalty))

    finding_items: List[Dict[str, Any]] = []
    for f in findings:
        verifications = (
            db.query(VerificationResult)
            .filter(VerificationResult.finding_id == f.id)
            .order_by(VerificationResult.id.desc())
            .all()
        )
        finding_items.append(
            {
                "id": f.id,
                "title": redact_text(f.title),
                "severity": f.severity,
                "cvss_score": f.cvss_score,
                "confidence": f.confidence,
                "priority_score": f.priority_score,
                "cwe_id": f.cwe_id,
                "owasp_category": f.owasp_category,
                "affected_location": redact_text(f.affected_location),
                "line_number": f.line_number,
                "evidence": redact_text(f.evidence),
                "detection_tool": f.detection_tool,
                "rule_id": f.rule_id,
                "technical_explanation": redact_text(f.technical_explanation),
                "potential_impact": redact_text(f.potential_impact),
                "recommended_remediation": redact_text(f.recommended_remediation),
                "is_ai_hypothesis": f.is_ai_hypothesis,
                "status": f.status,
                "verification_status": f.verification_status,
                "verifications": [
                    {
                        "tool_name": v.tool_name,
                        "status": v.status,
                        "evidence": redact_text(v.evidence),
                        "checked_at": v.checked_at.isoformat() if v.checked_at else None,
                    }
                    for v in verifications
                ],
            }
        )

    return {
        "kind": "local",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "project": {
            "id": project.id if project else scan.project_id,
            "name": project.name if project else "Unknown",
            "description": project.description if project else "",
            "source_path": project.source_path if project else None,
        },
        "scan": {
            "id": scan.id,
            "target": scan.target_display,
            "categories": json.loads(scan.scan_categories_json or "[]"),
            "tools_used": json.loads(scan.selected_tools_json or "[]"),
            "intensity": scan.intensity,
            "status": scan.status,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "duration_seconds": scan.duration_seconds,
            "executive_summary": redact_text(scan.summary_text),
        },
        "statistics": {
            "total_findings": len(findings),
            "severity_counts": severity_counts,
            "security_posture_score": posture_score,
        },
        "findings": finding_items,
    }


def _posture(severity_counts: Dict[str, int]) -> int:
    penalty = (
        severity_counts["Critical"] * 25
        + severity_counts["High"] * 15
        + severity_counts["Medium"] * 7
        + severity_counts["Low"] * 2
    )
    return max(0, 100 - min(100, penalty))


def build_external_report_payload(db: Session, run_id: int) -> Dict[str, Any]:
    """Report payload for an external scan run, in the same shape as a local scan's."""
    run = db.get(ExternalScanRun, run_id)
    if not run:
        raise ValueError(f"External scan run #{run_id} not found.")
    target = db.get(ExternalTarget, run.target_id)
    findings = ext.order_by_priority(db.query(ExternalFinding).filter(ExternalFinding.scan_id == run_id)).all()

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for f in findings:
        if f.severity in severity_counts:
            severity_counts[f.severity] += 1

    items: List[Dict[str, Any]] = []
    for f in findings:
        ai = ext._load_json(f.ai_analysis_json)
        items.append(
            {
                "id": f.id,
                "title": redact_text(f.title),
                "severity": f.severity,
                "cvss_score": None,
                "confidence": f.confidence,
                "priority_score": f.priority_score,
                "cwe_id": f.cwe_id,
                "owasp_category": f.owasp_category,
                "affected_location": redact_text(f.affected_asset),
                "line_number": None,
                "evidence": redact_text(f.evidence),
                "detection_tool": f.source_tool,
                "rule_id": None,
                "technical_explanation": redact_text(f.description),
                "potential_impact": redact_text(str(ai.get("impact_assessment") or "")),
                "recommended_remediation": redact_text(f.recommendation),
                "is_ai_hypothesis": bool(ai.get("is_ai_hypothesis")),
                "ai_summary": redact_text(str(ai.get("summary") or "")),
                "status": f.status,
                "verification_status": "not applicable",
                "verifications": [],
            }
        )

    name = target.name if target else f"Target #{run.target_id}"
    address = target.normalized_target if target else ""
    return {
        "kind": "external",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "project": {
            "id": run.target_id,
            "name": f"{name} (external)",
            "description": target.description if target else "",
            "source_path": None,
        },
        "scan": {
            "id": run.id,
            "target": address,
            "categories": [run.profile],
            "tools_used": json.loads(run.selected_tools_json or "[]"),
            "intensity": run.profile,
            "status": run.status,
            "started_at": run.started_at.isoformat() if run.started_at else None,
            "completed_at": run.completed_at.isoformat() if run.completed_at else None,
            "duration_seconds": run.duration_seconds,
            "executive_summary": redact_text(run.summary_text or f"External scan recorded {len(findings)} finding(s)."),
        },
        "statistics": {
            "total_findings": len(findings),
            "severity_counts": severity_counts,
            "security_posture_score": _posture(severity_counts),
        },
        "findings": items,
    }


def _scan_label(payload: Dict[str, Any]) -> str:
    return "External run" if payload.get("kind") == "external" else "Scan"


def render_markdown(payload: Dict[str, Any]) -> str:
    p = payload["project"]
    s = payload["scan"]
    st = payload["statistics"]
    sc = st["severity_counts"]
    lines = [
        f"# Security Assessment Report — {p['name']}",
        "",
        f"- **Generated:** {payload['generated_at']}",
        f"- **{_scan_label(payload)} ID:** #{s['id']}",
        f"- **Target Scope:** `{s['target']}`",
        f"- **Categories:** {', '.join(s['categories']) or 'N/A'}",
        f"- **Tools Used:** {', '.join(s['tools_used']) or 'N/A'}",
        f"- **Intensity:** {s['intensity']}",
        f"- **Status:** {s['status']}",
        f"- **Duration:** {s['duration_seconds'] or 0}s",
        f"- **Security Posture Score:** {st['security_posture_score']}/100",
        "",
        "## Executive Summary",
        "",
        s["executive_summary"] or "No summary recorded.",
        "",
        "## Vulnerability Statistics",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
        f"| Critical | {sc['Critical']} |",
        f"| High | {sc['High']} |",
        f"| Medium | {sc['Medium']} |",
        f"| Low | {sc['Low']} |",
        f"| Informational | {sc['Informational']} |",
        f"| **Total** | **{st['total_findings']}** |",
        "",
        "## Detailed Findings",
        "",
    ]
    if not payload["findings"]:
        lines.append("No vulnerabilities were recorded for this scan.")
    else:
        for idx, f in enumerate(payload["findings"], start=1):
            badge = "AI Hypothesis" if f["is_ai_hypothesis"] else f"Tool: {f['detection_tool']}"
            lines.extend(
                [
                    f"### {idx}. [{f['severity']}] {f['title']}",
                    "",
                    f"- **Source:** {badge}",
                    f"- **Location:** `{f['affected_location']}`" + (f" (line {f['line_number']})" if f["line_number"] else ""),
                    f"- **Confidence:** {f['confidence']} | **Priority Score:** {f['priority_score'] if f['priority_score'] is not None else 'N/A'}",
                    f"- **CWE:** {f['cwe_id'] or 'Not reported'} | **CVSS:** {f['cvss_score'] if f['cvss_score'] is not None else 'Not reported'}",
                    f"- **OWASP:** {f['owasp_category'] or 'N/A'}",
                    f"- **Status:** {f['status']} | **Verification:** {f['verification_status']}",
                    "",
                    f"**Evidence:**\n```\n{f['evidence'] or 'No evidence snippet recorded.'}\n```",
                    "",
                    f"**Technical Explanation:** {f['technical_explanation'] or 'N/A'}",
                    "",
                    f"**Potential Impact:** {f['potential_impact'] or 'N/A'}",
                    "",
                    f"**Recommended Remediation:** {f['recommended_remediation'] or 'N/A'}",
                    "",
                ]
            )
            if f.get("ai_summary"):
                lines.extend([f"**AI triage (hypothesis):** {f['ai_summary']}", ""])
            if f["verifications"]:
                lines.append("**Verification History:**")
                for v in f["verifications"]:
                    lines.append(f"- `{v['checked_at']}` ({v['tool_name']}): **{v['status']}** — {v['evidence']}")
                lines.append("")
    return "\n".join(lines)


def render_html(payload: Dict[str, Any]) -> str:
    p = payload["project"]
    s = payload["scan"]
    st = payload["statistics"]
    sc = st["severity_counts"]
    sev_color = {
        "Critical": "#ef4444",
        "High": "#f97316",
        "Medium": "#eab308",
        "Low": "#38bdf8",
        "Informational": "#94a3b8",
    }

    findings_html = []
    for f in payload["findings"]:
        color = sev_color.get(f["severity"], "#94a3b8")
        loc = escape(f["affected_location"]) + (f":{f['line_number']}" if f["line_number"] else "")
        findings_html.append(
            f"""
            <div class="finding">
              <div class="finding-head">
                <span class="badge" style="background:{color}22;color:{color};border:1px solid {color}55">{escape(f['severity'])}</span>
                <h3>{escape(f['title'])}</h3>
                <span class="meta-pill">{escape(f['detection_tool'])}</span>
              </div>
              <div class="meta-grid">
                <div><strong>Location:</strong> <code>{loc}</code></div>
                <div><strong>CWE:</strong> {escape(str(f['cwe_id'] or 'Not reported'))}</div>
                <div><strong>CVSS:</strong> {escape(str(f['cvss_score'] if f['cvss_score'] is not None else 'Not reported'))}</div>
                <div><strong>Status:</strong> {escape(f['status'])} ({escape(f['verification_status'])})</div>
              </div>
              <p><strong>Explanation:</strong> {escape(f['technical_explanation'] or 'N/A')}</p>
              <p><strong>Impact:</strong> {escape(f['potential_impact'] or 'N/A')}</p>
              <p><strong>Remediation:</strong> {escape(f['recommended_remediation'] or 'N/A')}</p>
              {('<p><strong>AI triage (hypothesis):</strong> ' + escape(f['ai_summary']) + '</p>') if f.get('ai_summary') else ''}
              <pre>{escape(f['evidence'] or 'No evidence recorded.')}</pre>
            </div>
            """
        )

    cards = "".join(
        f'<div class="stat"><div class="stat-val" style="color:{sev_color[k]}">{sc[k]}</div><div class="stat-lbl">{k}</div></div>'
        for k in ("Critical", "High", "Medium", "Low", "Informational")
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>CyberAgent Report — {escape(p['name'])} ({_scan_label(payload)} #{s['id']})</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background:#0b1120; color:#e2e8f0; margin:0; padding:32px; line-height:1.5; }}
  .container {{ max-width: 1080px; margin: 0 auto; }}
  .header {{ background: linear-gradient(135deg, #111827, #1e1b4b); border:1px solid #334155; border-radius:12px; padding:24px; margin-bottom:24px; }}
  h1 {{ margin:0 0 8px 0; font-size:26px; color:#f8fafc; }}
  h2 {{ margin:24px 0 12px 0; font-size:18px; color:#c4b5fd; border-bottom:1px solid #1e293b; padding-bottom:6px; }}
  .stats {{ display:grid; grid-template-columns: repeat(6, 1fr); gap:12px; margin:16px 0; }}
  .stat {{ background:#0f172a; border:1px solid #1e293b; border-radius:10px; padding:14px; text-align:center; }}
  .stat-val {{ font-size:24px; font-weight:700; }}
  .stat-lbl {{ font-size:12px; color:#94a3b8; margin-top:4px; }}
  .finding {{ background:#0f172a; border:1px solid #1e293b; border-radius:10px; padding:18px; margin-bottom:14px; }}
  .finding-head {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:10px; }}
  .finding-head h3 {{ margin:0; font-size:16px; flex:1; color:#f1f5f9; }}
  .badge {{ font-size:11px; font-weight:700; padding:3px 9px; border-radius:999px; text-transform:uppercase; }}
  .meta-pill {{ font-size:11px; padding:3px 8px; border-radius:6px; background:#1e293b; color:#cbd5e1; }}
  .meta-grid {{ display:grid; grid-template-columns: repeat(2, 1fr); gap:6px 16px; font-size:13px; color:#cbd5e1; margin-bottom:10px; }}
  pre {{ background:#020617; border:1px solid #1e293b; border-radius:8px; padding:12px; overflow-x:auto; font-size:12px; color:#a5f3fc; white-space:pre-wrap; }}
  code {{ background:#1e293b; padding:2px 6px; border-radius:4px; font-size:12px; }}
  .muted {{ color:#94a3b8; font-size:13px; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>Security Assessment Report — {escape(p['name'])}</h1>
    <div class="muted">
      {_scan_label(payload)} #{s['id']} &bull; Target: <code>{escape(s['target'])}</code> &bull; Tools: {escape(', '.join(s['tools_used']) or 'N/A')} &bull; Generated: {escape(payload['generated_at'])}
    </div>
  </div>
  <div class="stats">
    <div class="stat"><div class="stat-val" style="color:#4ade80">{st['security_posture_score']}</div><div class="stat-lbl">Posture / 100</div></div>
    {cards}
  </div>
  <h2>Executive Summary</h2>
  <p>{escape(s['executive_summary'] or 'No executive summary recorded.').replace(chr(10), '<br/>')}</p>
  <h2>Detailed Findings ({st['total_findings']})</h2>
  {''.join(findings_html) if findings_html else '<p class="muted">No vulnerabilities were reported in this scan.</p>'}
</div>
</body>
</html>"""


def _write(payload: Dict[str, Any], stem: str, fmt: str) -> Path:
    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    if fmt == "json":
        path = settings.reports_dir / f"{stem}_{ts}.json"
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    elif fmt == "markdown":
        path = settings.reports_dir / f"{stem}_{ts}.md"
        path.write_text(render_markdown(payload), encoding="utf-8")
    elif fmt == "html":
        path = settings.reports_dir / f"{stem}_{ts}.html"
        path.write_text(render_html(payload), encoding="utf-8")
    else:
        raise ValueError(f"Unsupported report format: {fmt}")
    return path


def generate_report_file(db: Session, scan_id: int, fmt: str) -> Path:
    return _write(build_report_payload(db, scan_id), f"cyberagent_scan_{scan_id}", fmt)


def generate_external_report_file(db: Session, run_id: int, fmt: str) -> Path:
    return _write(build_external_report_payload(db, run_id), f"cyberagent_external_{run_id}", fmt)
