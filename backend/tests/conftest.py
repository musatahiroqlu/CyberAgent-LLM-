"""Shared pytest setup.

Runs before any test module imports the application, so the settings singleton,
the SQLite engine and every runtime directory point at a throwaway workspace
instead of the real agent_workspace/ next to the repository.
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

_TEST_ROOT = Path(tempfile.mkdtemp(prefix="cyberagent-tests-"))
os.environ["CYBERAGENT_WORKSPACE_DIR"] = str(_TEST_ROOT / "agent_workspace")
os.environ["CYBERAGENT_LOCAL_TOOLS_DIR"] = str(_TEST_ROOT / "local_tools")
os.environ["CYBERAGENT_SKIP_STARTUP_TOOL_SYNC"] = "true"
# Never read the developer's .env during tests.
os.environ.setdefault("CYBERAGENT_OLLAMA_DEFAULT_MODEL", "")


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001 - pytest hook signature
    try:
        from app.database.session import engine

        engine.dispose()
    except Exception:
        pass
    shutil.rmtree(_TEST_ROOT, ignore_errors=True)
