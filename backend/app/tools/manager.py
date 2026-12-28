"""Tool Manager responsible for detecting, registering, and resolving security tools."""
from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.entities import ToolInventory
from app.security.policy import SecurityPolicyManager
from app.tools.base import BaseSecurityTool, ToolInfo
from app.tools.dependency_analyzer_tool import DependencyAnalyzerTool
from app.tools.gitleaks_tool import GitleaksTool
from app.tools.http_inspector_tool import HttpInspectorTool
from app.tools.nmap_tool import NmapTool
from app.tools.semgrep_tool import SemgrepTool
from app.tools.trivy_tool import TrivyTool
from app.tools.zap_tool import ZapTool


class _DetectionCache:
    """Thread-safe TTL cache of ToolInfo results, shared by every ToolManager instance."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._infos: List[ToolInfo] = []
        self._at: float = 0.0

    def get(self, tools: Dict[str, BaseSecurityTool], *, refresh: bool) -> List[ToolInfo]:
        with self._lock:
            fresh = self._infos and (time.monotonic() - self._at) < settings.tool_detection_ttl_seconds
            if refresh or not fresh:
                self._infos = [tool.detect() for tool in tools.values()]
                self._at = time.monotonic()
            return list(self._infos)

    def clear(self) -> None:
        with self._lock:
            self._infos = []
            self._at = 0.0


_detection_cache = _DetectionCache()


def clear_detection_cache() -> None:
    _detection_cache.clear()


class ToolManager:
    """Central registry of all integrated security tool wrappers."""

    def __init__(self, policy: Optional[SecurityPolicyManager] = None) -> None:
        self.policy = policy or SecurityPolicyManager()
        self._tools: Dict[str, BaseSecurityTool] = {
            "semgrep": SemgrepTool(self.policy),
            "trivy": TrivyTool(self.policy),
            "gitleaks": GitleaksTool(self.policy),
            "nmap": NmapTool(self.policy),
            "owasp_zap": ZapTool(self.policy),
            "http_inspector": HttpInspectorTool(self.policy),
            "dependency_analyzer": DependencyAnalyzerTool(self.policy),
        }

    def list_tools(self) -> List[BaseSecurityTool]:
        return list(self._tools.values())

    def get_tool(self, name: str) -> Optional[BaseSecurityTool]:
        return self._tools.get(name)

    def detect_all(self, *, refresh: bool = False) -> List[ToolInfo]:
        """Detect every tool. Results are cached process-wide for tool_detection_ttl_seconds,
        because detection spawns version subprocesses and probes the ZAP daemon (slow)."""
        return _detection_cache.get(self._tools, refresh=refresh)

    def detect(self, name: str, *, refresh: bool = False) -> Optional[ToolInfo]:
        return next((i for i in self.detect_all(refresh=refresh) if i.name == name), None)

    def sync_inventory(self, db: Session, *, refresh: bool = False) -> List[ToolInventory]:
        """Run availability checks and persist current status into SQLite ToolInventory."""
        now = datetime.now(timezone.utc)
        rows: List[ToolInventory] = []
        for info in self.detect_all(refresh=refresh):
            row = db.query(ToolInventory).filter(ToolInventory.name == info.name).first()
            if row is None:
                row = ToolInventory(name=info.name, display_name=info.display_name, category=info.category)
                db.add(row)
            row.display_name = info.display_name
            row.category = info.category
            row.installed = info.installed
            row.version = info.version
            row.executable_path = info.executable_path
            row.status = info.status
            row.install_method = info.install_method
            row.last_checked_at = now
            row.notes = info.notes
            rows.append(row)
        db.commit()
        return rows

    def select_tools_for_categories(
        self,
        categories: List[str],
        requested_tools: Optional[List[str]] = None,
        *,
        has_source: bool = False,
        has_web_target: bool = False,
        has_host_target: bool = False,
    ) -> List[str]:
        """Map requested scan categories to concrete registered tool names."""
        if requested_tools:
            return [t for t in requested_tools if t in self._tools]

        chosen: List[str] = []
        cats = {c.lower().strip() for c in categories}
        full = "full" in cats or "full security assessment" in cats

        if full or "network" in cats or "network security assessment" in cats:
            if has_host_target or has_web_target:
                chosen.append("nmap")
        if full or "web" in cats or "web application security testing" in cats:
            if has_web_target:
                chosen.append("http_inspector")
                chosen.append("owasp_zap")
        if full or "sast" in cats or "static application security testing (sast)" in cats:
            if has_source:
                chosen.append("semgrep")
        if full or "dependency" in cats or "dependency vulnerability analysis" in cats:
            if has_source:
                chosen.append("dependency_analyzer")
                chosen.append("trivy")
        if full or "secrets" in cats or "secret detection" in cats:
            if has_source:
                chosen.append("gitleaks")
        if full or "config" in cats or "configuration security analysis" in cats:
            if has_source and "trivy" not in chosen:
                chosen.append("trivy")
            if has_web_target and "http_inspector" not in chosen:
                chosen.append("http_inspector")

        # Preserve order, deduplicate
        seen = set()
        return [t for t in chosen if not (t in seen or seen.add(t))]
