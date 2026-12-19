"""Security Planner: inspects workspace project structure and produces an assessment plan."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.security.policy import SecurityPolicyManager
from app.tools.manager import ToolManager


_EXT_LANG_MAP = {
    ".py": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript (React)",
    ".jsx": "JavaScript (React)",
    ".java": "Java",
    ".go": "Go",
    ".rb": "Ruby",
    ".php": "PHP",
    ".cs": "C#",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".json": "JSON",
    ".sql": "SQL",
    ".html": "HTML",
    ".env": "Environment Config",
}

_SKIP_DIRS = {"node_modules", ".venv", "venv", ".git", "__pycache__", "dist", "build"}


class SecurityPlanner:
    """Inspects local projects and creates a safe, tool-validated assessment plan."""

    def __init__(self, tool_manager: Optional[ToolManager] = None, policy: Optional[SecurityPolicyManager] = None) -> None:
        self.policy = policy or SecurityPolicyManager()
        self.tool_manager = tool_manager or ToolManager(self.policy)

    def inspect_project_structure(self, source_path: Optional[str]) -> Dict[str, Any]:
        """Safely inspect files and manifests inside a validated workspace project path."""
        if not source_path:
            return {"languages": [], "frameworks": [], "manifests": [], "file_count": 0}

        try:
            root = self.policy.validate_workspace_path(source_path, must_exist=True)
        except Exception:
            return {"languages": [], "frameworks": [], "manifests": [], "file_count": 0}

        if not root.is_dir():
            return {"languages": [], "frameworks": [], "manifests": [], "file_count": 0}

        lang_counts: Dict[str, int] = {}
        manifests: List[str] = []
        frameworks: set[str] = set()
        file_count = 0

        for path in root.rglob("*"):
            if any(part in _SKIP_DIRS for part in path.parts):
                continue
            if not path.is_file():
                continue
            file_count += 1
            if file_count > 5000:
                break

            rel = str(path.relative_to(root)).replace("\\", "/")
            fname = path.name.lower()

            if fname in ("requirements.txt", "pyproject.toml", "pipfile", "package.json", "package-lock.json", "dockerfile", "docker-compose.yml", "docker-compose.yaml", ".env", ".env.example"):
                manifests.append(rel)

            lang = _EXT_LANG_MAP.get(path.suffix.lower())
            if lang:
                lang_counts[lang] = lang_counts.get(lang, 0) + 1

            # Lightweight framework detection from manifests
            if fname == "package.json":
                try:
                    pkg = json.loads(path.read_text(encoding="utf-8", errors="replace"))
                    deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
                    for key, label in (("express", "Express"), ("react", "React"), ("next", "Next.js"), ("@angular/core", "Angular"), ("vite", "Vite")):
                        if key in deps:
                            frameworks.add(label)
                except Exception:
                    pass
            elif fname == "requirements.txt":
                try:
                    txt = path.read_text(encoding="utf-8", errors="replace").lower()
                    for key, label in (("fastapi", "FastAPI"), ("flask", "Flask"), ("django", "Django"), ("sqlalchemy", "SQLAlchemy")):
                        if key in txt:
                            frameworks.add(label)
                except Exception:
                    pass

        sorted_langs = sorted(lang_counts.items(), key=lambda kv: kv[1], reverse=True)
        return {
            "languages": [{"name": k, "files": v} for k, v in sorted_langs[:12]],
            "frameworks": sorted(frameworks),
            "manifests": manifests[:25],
            "file_count": file_count,
        }

    def build_plan(
        self,
        *,
        categories: List[str],
        requested_tools: List[str],
        intensity: str,
        source_path: Optional[str],
        target_type: str,
        target_value: str,
        active_scan_approved: bool,
    ) -> Dict[str, Any]:
        """Generate a deterministic, policy-checked assessment plan."""
        has_source = bool(source_path) or target_type == "source_dir"
        has_web = target_type == "web_app"
        has_host = target_type in ("local_host", "web_app")

        selected = self.tool_manager.select_tools_for_categories(
            categories,
            requested_tools=requested_tools or None,
            has_source=has_source,
            has_web_target=has_web,
            has_host_target=has_host,
        )

        # Fallback sensible defaults if user selected categories that need a builtin tool
        if not selected:
            if has_web:
                selected = ["http_inspector"]
            elif has_source:
                selected = ["dependency_analyzer"]

        detected_map = {t.name: t for t in self.tool_manager.detect_all()}
        plan_steps: List[Dict[str, Any]] = []
        skipped_reasons: List[str] = []

        for tool_name in selected:
            tool = self.tool_manager.get_tool(tool_name)
            if not tool:
                continue
            info = detected_map.get(tool_name)
            needs_approval = bool(tool.requires_active_approval and intensity != "passive")
            step_target = target_value
            if tool_name in ("semgrep", "gitleaks", "trivy", "dependency_analyzer") and source_path:
                step_target = source_path
            elif tool_name == "nmap" and target_type == "web_app":
                step_target = target_value

            available = bool(info and info.installed)
            if not available:
                skipped_reasons.append(f"{tool.display_name} is not installed.")

            plan_steps.append(
                {
                    "tool_name": tool_name,
                    "display_name": tool.display_name,
                    "category": tool.category,
                    "target": step_target,
                    "available": available,
                    "requires_active_approval": needs_approval,
                    "approved": active_scan_approved if needs_approval else True,
                    "status": "planned" if available else "unavailable",
                }
            )

        tech_stack = self.inspect_project_structure(source_path)
        return {
            "intensity": intensity,
            "categories": categories,
            "tech_stack": tech_stack,
            "steps": plan_steps,
            "notes": skipped_reasons,
            "requires_active_approval": any(s["requires_active_approval"] for s in plan_steps),
        }
