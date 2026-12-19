"""Targeted tests for Stage 1: Multi-LLM Manager."""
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

from app.agent.ollama_client import OllamaClient, OllamaError
from app.database.session import Base, get_db
from app.main import app


SAMPLE_TAGS = [
    {
        "name": "llama3.2:latest",
        "size_bytes": 2_147_483_648,
        "size_gb": 2.0,
        "family": "llama",
        "parameter_size": "3.2B",
        "quantization_level": "Q4_K_M",
        "modified_at": "2026-12-01T00:00:00Z",
        "resource_warning": None,
    },
    {
        "name": "qwen2.5-coder:14b",
        "size_bytes": 9_126_805_504,
        "size_gb": 8.5,
        "family": "qwen2",
        "parameter_size": "14B",
        "quantization_level": "Q4_K_M",
        "modified_at": "2026-12-02T00:00:00Z",
        "resource_warning": "Large model (8.5 GB on disk) may exceed 8 GB VRAM / 12 GB RAM.",
    },
]


@pytest.fixture()
def isolated_db_factory(tmp_path: Path):
    db_file = tmp_path / "llm_manager.db"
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


def test_model_discovery_and_status(client: TestClient):
    with patch.object(OllamaClient, "list_models", return_value=SAMPLE_TAGS):
        r = client.get("/api/models")
        assert r.status_code == 200
        models = r.json()
        assert len(models) == 2
        assert models[0]["name"] == "llama3.2:latest"
        assert models[0]["parameter_size"] == "3.2B"
        assert models[1]["resource_warning"] is not None

        st = client.get("/api/models/status")
        assert st.status_code == 200
        data = st.json()
        assert data["connected"] is True
        assert data["available_models"] == ["llama3.2:latest", "qwen2.5-coder:14b"]


def test_model_selection_persistence_and_invalid_rejection(client: TestClient):
    with patch.object(OllamaClient, "list_models", return_value=SAMPLE_TAGS):
        # Reject unknown model
        bad = client.put("/api/models/selected", json={"model": "nonexistent:latest"})
        assert bad.status_code == 400

        # Select valid model
        ok = client.put("/api/models/selected", json={"model": "llama3.2:latest"})
        assert ok.status_code == 200
        assert ok.json()["selected_model"] == "llama3.2:latest"
        assert ok.json()["model_available"] is True

        # Verify persisted across a fresh request/session
        sel = client.get("/api/models/selected")
        assert sel.status_code == 200
        assert sel.json()["selected_model"] == "llama3.2:latest"

        # Refresh with updated list where llama3.2:latest was removed (no silent fallback)
        with patch.object(OllamaClient, "list_models", return_value=[SAMPLE_TAGS[1]]):
            st = client.get("/api/models/status")
            assert st.status_code == 200
            assert st.json()["configured_model"] == "llama3.2:latest"
            assert st.json()["model_available"] is False


def test_ai_request_uses_selected_model(client: TestClient):
    with patch.object(OllamaClient, "list_models", return_value=SAMPLE_TAGS):
        client.put("/api/models/selected", json={"model": "qwen2.5-coder:14b"})

        with patch.object(OllamaClient, "generate", return_value="Mocked defensive response") as mock_gen:
            resp = client.post("/api/analyst/chat", json={"question": "Summarize current findings."})
            assert resp.status_code == 200
            body = resp.json()
            assert body["model_used"] == "qwen2.5-coder:14b"
            assert mock_gen.called


def test_ollama_unavailable_graceful_handling(client: TestClient):
    with patch.object(OllamaClient, "list_models", side_effect=OllamaError("Connection refused")):
        r = client.get("/api/models")
        assert r.status_code == 503

        st = client.get("/api/models/status")
        assert st.status_code == 200
        assert st.json()["connected"] is False
        assert st.json()["model_available"] is False
