"""Local offline dependency hygiene & configuration analyzer."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional

from app.security.policy import SecurityPolicyError
from app.tools.base import BaseSecurityTool, NormalizedFinding, ToolExecutionResult, ToolInfo


# Small offline catalog of notable vulnerable legacy version patterns for local verification.
# Confirmed CVE database scanning is performed via Trivy when available.
_KNOWN_RISKY_PACKAGES: Dict[str, Dict[str, str]] = {
    "lodash": {
        "max_safe": "4.17.21",
        "severity": "High",
        "cwe": "CWE-1321",
        "note": "Older lodash versions (<4.17.21) are affected by prototype pollution issues (e.g., CVE-2021-23337).",
    },
    "express": {
        "max_safe": "4.19.2",
        "severity": "Medium",
        "cwe": "CWE-601",
        "note": "Older Express 4.x versions (<4.19.2) have open redirect / security fixes in later releases.",
    },
    "pyyaml": {
        "max_safe": "5.4",
        "severity": "Critical",
        "cwe": "CWE-502",
        "note": "PyYAML versions <5.4 expose unsafe deserialization defaults if yaml.load is misused.",
    },
    "django": {
        "max_safe": "4.2.0",
        "severity": "High",
        "cwe": "CWE-94",
        "note": "Legacy Django versions should be upgraded to a supported LTS release for security patches.",
    },
    "flask": {
        "max_safe": "2.3.2",
        "severity": "Medium",
        "cwe": "CWE-200",
        "note": "Flask versions <2.3.2 have known cookie/Vary header disclosure fixes.",
    },
    "requests": {
        "max_safe": "2.31.0",
        "severity": "Medium",
        "cwe": "CWE-200",
        "note": "Requests versions <2.31.0 may leak Proxy-Authorization headers on redirect (CVE-2023-32681).",
    },
    "jsonwebtoken": {
        "max_safe": "9.0.0",
        "severity": "High",
        "cwe": "CWE-347",
        "note": "jsonwebtoken versions <9.0.0 are affected by multiple verification vulnerabilities (e.g., CVE-2022-23529).",
    },
    "axios": {
        "max_safe": "1.6.0",
        "severity": "Medium",
        "cwe": "CWE-918",
        "note": "Axios versions <1.6.0 have known CSRF/SSRF-related fixes.",
    },
}


def _parse_version_tuple(ver: str) -> Optional[tuple[int, ...]]:
    nums = re.findall(r"\d+", ver)
    if not nums:
        return None
    return tuple(int(n) for n in nums[:3])


def _is_older(current: str, min_safe: str) -> bool:
    cur_t = _parse_version_tuple(current)
    safe_t = _parse_version_tuple(min_safe)
    if not cur_t or not safe_t:
        return False
    # Pad tuples to equal length
    length = max(len(cur_t), len(safe_t))
    cur_p = cur_t + (0,) * (length - len(cur_t))
    safe_p = safe_t + (0,) * (length - len(safe_t))
    return cur_p < safe_p


class DependencyAnalyzerTool(BaseSecurityTool):
    """Offline dependency manifest analyzer (Python requirements.txt & Node package.json)."""

    name = "dependency_analyzer"
    display_name = "Dependency & Manifest Analyzer"
    category = "dependency"
    requires_active_approval = False
    install_method = "Built-in offline manifest analyzer (pair with Trivy for full CVE DB coverage)."
    notes = "Works completely offline with zero external data exfiltration."

    def detect(self) -> ToolInfo:
        return ToolInfo(
            name=self.name,
            display_name=self.display_name,
            category=self.category,
            installed=True,
            version="1.0.0-builtin",
            executable_path="builtin://dependency-analyzer",
            status="available",
            install_method=self.install_method,
            notes=self.notes,
        )

    def run(
        self,
        *,
        target: str,
        intensity: str = "standard",
        timeout_seconds: int = 60,
        active_approved: bool = False,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> ToolExecutionResult:
        start = time.monotonic()
        logs: List[str] = []
        findings: List[NormalizedFinding] = []

        def log(msg: str) -> None:
            logs.append(msg)
            self._emit_log(log_cb, msg)

        try:
            project_dir = self.policy.validate_workspace_path(target, must_exist=True)
        except SecurityPolicyError as exc:
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"dependency_analyzer {target}",
                error_message=str(exc),
                duration_seconds=time.monotonic() - start,
            )

        if not project_dir.is_dir():
            return ToolExecutionResult(
                tool_name=self.name,
                success=False,
                command_summary=f"dependency_analyzer {project_dir}",
                error_message=f"Target is not a directory: {project_dir}",
                duration_seconds=time.monotonic() - start,
            )

        log(f"Scanning dependency manifests inside {project_dir}")

        # 1. Python requirements*.txt
        for req_file in project_dir.rglob("requirements*.txt"):
            if "node_modules" in req_file.parts or ".venv" in req_file.parts:
                continue
            rel = str(req_file.relative_to(project_dir)).replace("\\", "/")
            log(f"Checking {rel}")
            try:
                lines = req_file.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for idx, line in enumerate(lines, start=1):
                clean = line.strip()
                if not clean or clean.startswith("#") or clean.startswith("-"):
                    continue
                match = re.match(r"^([A-Za-z0-9_\-\.]+)\s*(==|>=|<=|~=|!=|>|<)?\s*([0-9][A-Za-z0-9\.\-\+]*)?", clean)
                if not match:
                    continue
                pkg, op, ver = match.group(1).lower(), match.group(2), match.group(3)
                if not op or not ver:
                    findings.append(
                        NormalizedFinding(
                            title=f"Unpinned Python Dependency: {pkg}",
                            severity="Low",
                            confidence="High",
                            detection_tool=self.name,
                            rule_id=f"dep.unpinned.python.{pkg}",
                            affected_location=rel,
                            line_number=idx,
                            evidence=clean,
                            technical_explanation=f"Package '{pkg}' is declared without a pinned version.",
                            potential_impact="Unpinned dependencies reduce reproducibility and can pull in unexpected vulnerable releases.",
                            recommended_remediation=f"Pin '{pkg}' to a vetted version (e.g., {pkg}==x.y.z) and verify with Trivy.",
                            cwe_id="CWE-1104",
                            owasp_category="A06:2021 - Vulnerable and Outdated Components",
                        )
                    )
                elif pkg in _KNOWN_RISKY_PACKAGES and _is_older(ver, _KNOWN_RISKY_PACKAGES[pkg]["max_safe"]):
                    info = _KNOWN_RISKY_PACKAGES[pkg]
                    findings.append(
                        NormalizedFinding(
                            title=f"Outdated Potentially Vulnerable Dependency: {pkg} ({ver})",
                            severity=info["severity"],
                            confidence="Medium",
                            detection_tool=self.name,
                            rule_id=f"dep.outdated.python.{pkg}",
                            affected_location=rel,
                            line_number=idx,
                            evidence=clean,
                            technical_explanation=info["note"],
                            potential_impact="Known security flaws in older versions may expose the application to attack.",
                            recommended_remediation=f"Upgrade '{pkg}' to version >= {info['max_safe']} and verify with Trivy.",
                            cwe_id=info["cwe"],
                            owasp_category="A06:2021 - Vulnerable and Outdated Components",
                        )
                    )

        # 2. Node package.json
        for pkg_file in project_dir.rglob("package.json"):
            if "node_modules" in pkg_file.parts:
                continue
            rel = str(pkg_file.relative_to(project_dir)).replace("\\", "/")
            log(f"Checking {rel}")
            try:
                data = json.loads(pkg_file.read_text(encoding="utf-8", errors="replace"))
            except (OSError, json.JSONDecodeError):
                continue
            for section in ("dependencies", "devDependencies"):
                deps = data.get(section)
                if not isinstance(deps, dict):
                    continue
                for pkg_name, ver_spec in deps.items():
                    ver_str = str(ver_spec)
                    key = pkg_name.lower()
                    if key in _KNOWN_RISKY_PACKAGES and _is_older(ver_str, _KNOWN_RISKY_PACKAGES[key]["max_safe"]):
                        info = _KNOWN_RISKY_PACKAGES[key]
                        findings.append(
                            NormalizedFinding(
                                title=f"Outdated Potentially Vulnerable npm Package: {pkg_name} ({ver_str})",
                                severity=info["severity"],
                                confidence="Medium",
                                detection_tool=self.name,
                                rule_id=f"dep.outdated.npm.{key}",
                                affected_location=rel,
                                evidence=f'"{pkg_name}": "{ver_str}" ({section})',
                                technical_explanation=info["note"],
                                potential_impact="Using outdated packages exposes the app to publicly documented vulnerabilities.",
                                recommended_remediation=f"Upgrade '{pkg_name}' to >= {info['max_safe']} and verify with Trivy.",
                                cwe_id=info["cwe"],
                                owasp_category="A06:2021 - Vulnerable and Outdated Components",
                            )
                        )

        log(f"Dependency analysis finished: {len(findings)} finding(s).")
        return ToolExecutionResult(
            tool_name=self.name,
            success=True,
            command_summary=f"dependency_analyzer {project_dir}",
            findings=findings,
            log_output="\n".join(logs),
            duration_seconds=time.monotonic() - start,
        )
