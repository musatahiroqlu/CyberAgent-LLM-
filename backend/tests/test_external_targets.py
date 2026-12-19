"""Targeted tests for Stage 2: External Target Management."""
from __future__ import annotations

import socket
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
from app.security.external_validator import (
    ExternalTargetValidationError,
    resolve_and_validate_dns,
)


@pytest.fixture()
def isolated_db_factory(tmp_path: Path):
    db_file = tmp_path / "ext_targets.db"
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


def test_valid_registrations_and_defaults(client: TestClient):
    # 1. Domain
    r_dom = client.post("/api/external-targets", json={"name": "ExDomain", "raw_input": "Example.COM."})
    assert r_dom.status_code == 201
    d = r_dom.json()
    assert d["target_type"] == "domain"
    assert d["normalized_target"] == "example.com"
    assert d["authorization"]["authorization_status"] == "pending"
    assert d["scope"]["approved_hostnames"] == ["example.com"]

    # 2. HTTP URL
    r_http = client.post("/api/external-targets", json={"name": "ExHTTP", "raw_input": "http://example.org/app"})
    assert r_http.status_code == 201
    assert r_http.json()["target_type"] == "url"
    assert r_http.json()["scope"]["approved_paths"] == ["/app"]

    # 3. HTTPS URL
    r_https = client.post("/api/external-targets", json={"name": "ExHTTPS", "raw_input": "https://example.net/shop"})
    assert r_https.status_code == 201
    assert r_https.json()["target_type"] == "url"

    # 4. Public IPv4
    r_v4 = client.post("/api/external-targets", json={"name": "ExIPv4", "raw_input": "93.184.216.34"})
    assert r_v4.status_code == 201
    assert r_v4.json()["target_type"] == "ip"
    assert r_v4.json()["scope"]["approved_ips"] == ["93.184.216.34"]

    # 5. Public IPv6
    r_v6 = client.post("/api/external-targets", json={"name": "ExIPv6", "raw_input": "2606:2800:220:1:248:1893:25c8:1946"})
    assert r_v6.status_code == 201
    assert r_v6.json()["target_type"] == "ip"


@pytest.mark.parametrize(
    "bad_input",
    [
        "invalid_domain",
        "localhost",
        "http://",
        "ftp://example.com",
        "https://user:pass@example.com",
        "10.0.0.1",
        "192.168.1.10",
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "224.0.0.1",
        "0.0.0.0",
    ],
)
def test_invalid_and_prohibited_targets_rejected(client: TestClient, bad_input: str):
    r = client.post("/api/external-targets", json={"name": "BadTarget", "raw_input": bad_input})
    assert r.status_code == 400


def test_duplicate_target_rejected(client: TestClient):
    r1 = client.post("/api/external-targets", json={"name": "Dup1", "raw_input": "dup.example.com"})
    assert r1.status_code == 201
    r2 = client.post("/api/external-targets", json={"name": "Dup2", "raw_input": "DUP.EXAMPLE.COM"})
    assert r2.status_code == 409


def test_authorization_and_scope_exclusions(client: TestClient):
    r = client.post("/api/external-targets", json={"name": "ScopeLab", "raw_input": "scope.example.com"})
    tid = r.json()["id"]

    # Unapproved target rejected by scope validator
    chk0 = client.post(f"/api/external-targets/{tid}/scope/validate", json={"hostname": "scope.example.com"})
    assert chk0.json()["in_scope"] is False

    # Confirm authorization
    conf = client.post(
        f"/api/external-targets/{tid}/authorization/confirm",
        json={"confirmed": True, "authorization_notes": "Approved for lab"},
    )
    assert conf.status_code == 200
    assert conf.json()["authorization_status"] == "approved"

    # Update scope with wildcard + exclusion (exclusion must win)
    sc = client.put(
        f"/api/external-targets/{tid}/scope",
        json={
            "approved_hostnames": ["*.scope.example.com", "scope.example.com"],
            "approved_ips": [],
            "approved_ports": [443],
            "approved_paths": ["/api"],
            "excluded_hostnames": ["admin.scope.example.com"],
            "excluded_ips": [],
            "excluded_paths": ["/api/internal"],
        },
    )
    assert sc.status_code == 200
    assert len(sc.json()["warnings"]) == 1

    # Allowed
    ok = client.post(
        f"/api/external-targets/{tid}/scope/validate",
        json={"hostname": "app.scope.example.com", "port": 443, "path": "/api/v1"},
    )
    assert ok.json()["in_scope"] is True

    # Excluded hostname takes priority
    ex_h = client.post(
        f"/api/external-targets/{tid}/scope/validate",
        json={"hostname": "admin.scope.example.com", "port": 443, "path": "/api/v1"},
    )
    assert ex_h.json()["in_scope"] is False

    # Excluded path takes priority
    ex_p = client.post(
        f"/api/external-targets/{tid}/scope/validate",
        json={"hostname": "app.scope.example.com", "port": 443, "path": "/api/internal/secret"},
    )
    assert ex_p.json()["in_scope"] is False

    # Revoke authorization -> immediately ineligible
    rev = client.post(f"/api/external-targets/{tid}/authorization/revoke", json={"reason": "Done"})
    assert rev.status_code == 200
    assert rev.json()["authorization_status"] == "revoked"
    chk_rev = client.post(f"/api/external-targets/{tid}/scope/validate", json={"hostname": "scope.example.com"})
    assert chk_rev.json()["in_scope"] is False


def test_dns_rebinding_protection():
    fake_info = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
    with patch("socket.getaddrinfo", return_value=fake_info):
        with pytest.raises(ExternalTargetValidationError):
            resolve_and_validate_dns("rebind.example.com")
