"""Aggregates the /api REST routers.

Endpoints live in topic modules (system, projects, scans, findings, external
findings, remediation, analyst, reports). Paths and response shapes are unchanged; this module only mounts
them under the /api prefix so app.main keeps importing a single ``router``.
"""
from __future__ import annotations

from fastapi import APIRouter

from app.api import (
    analyst,
    external_findings,
    findings,
    projects,
    remediation,
    reports,
    scans,
    system,
)

router = APIRouter(prefix="/api")
for _module in (system, projects, scans, findings, external_findings, remediation, analyst, reports):
    router.include_router(_module.router)
