"""REST API endpoints for External Target Management (Stage 2)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import ExternalTarget, TargetAuthorization, TargetScope
from app.schemas.external_targets import (
    AuthorizationConfirmRequest,
    AuthorizationRevokeRequest,
    ExternalTargetCreate,
    ExternalTargetRead,
    ExternalTargetUpdate,
    ExternalTargetValidateRequest,
    ExternalTargetValidateResponse,
    ScopeAssetCheckRequest,
    TargetAuthorizationRead,
    TargetScopeRead,
    TargetScopeUpdate,
)
from app.security.external_validator import (
    AUTHORIZATION_TEXT_VERSION,
    ExternalTargetValidationError,
    detect_and_validate_target,
    is_asset_in_scope,
    validate_domain,
    validate_public_ip,
    validate_scope_config,
)
from app.services.audit import record_audit_event

router = APIRouter(prefix="/api/external-targets", tags=["external-targets"])


class _SingleValueBody(BaseModel):
    value: str


def _serialize_scope(scope: TargetScope) -> TargetScopeRead:
    raw = {
        "approved_hostnames": json.loads(scope.approved_hostnames_json or "[]"),
        "approved_ips": json.loads(scope.approved_ips_json or "[]"),
        "approved_ports": json.loads(scope.approved_ports_json or "[]"),
        "approved_paths": json.loads(scope.approved_paths_json or "[]"),
        "excluded_hostnames": json.loads(scope.excluded_hostnames_json or "[]"),
        "excluded_ips": json.loads(scope.excluded_ips_json or "[]"),
        "excluded_paths": json.loads(scope.excluded_paths_json or "[]"),
    }
    warnings = ["Wildcard hostname scope is enabled."] if any(
        h.startswith("*.") for h in raw["approved_hostnames"]
    ) else []
    return TargetScopeRead(**raw, updated_at=scope.updated_at, warnings=warnings)


def _serialize_target(t: ExternalTarget) -> ExternalTargetRead:
    auth = t.authorization
    scope = t.scope
    return ExternalTargetRead(
        id=t.id,
        name=t.name,
        original_input=t.original_input,
        normalized_target=t.normalized_target,
        target_type=t.target_type,
        description=t.description,
        status=t.status,
        created_at=t.created_at,
        updated_at=t.updated_at,
        authorization=TargetAuthorizationRead(
            authorization_status=auth.authorization_status if auth else "pending",
            confirmation_text_version=auth.confirmation_text_version if auth else AUTHORIZATION_TEXT_VERSION,
            confirmed_at=auth.confirmed_at if auth else None,
            authorization_notes=auth.authorization_notes if auth else "",
        ),
        scope=_serialize_scope(scope) if scope else TargetScopeRead(),
    )


def _get_or_404(db: Session, target_id: int) -> ExternalTarget:
    target = db.get(ExternalTarget, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="External target not found.")
    return target


def _apply_scope_dict(scope_row: TargetScope, clean_scope: Dict[str, Any]) -> None:
    scope_row.approved_hostnames_json = json.dumps(clean_scope["approved_hostnames"])
    scope_row.approved_ips_json = json.dumps(clean_scope["approved_ips"])
    scope_row.approved_ports_json = json.dumps(clean_scope["approved_ports"])
    scope_row.approved_paths_json = json.dumps(clean_scope["approved_paths"])
    scope_row.excluded_hostnames_json = json.dumps(clean_scope["excluded_hostnames"])
    scope_row.excluded_ips_json = json.dumps(clean_scope["excluded_ips"])
    scope_row.excluded_paths_json = json.dumps(clean_scope["excluded_paths"])


# --- Targets ---

@router.post("/validate", response_model=ExternalTargetValidateResponse)
def validate_target_input(payload: ExternalTargetValidateRequest) -> ExternalTargetValidateResponse:
    try:
        res = detect_and_validate_target(payload.raw_input)
        return ExternalTargetValidateResponse(
            valid=True,
            target_type=res["target_type"],
            normalized_target=res["normalized_target"],
            default_scope=res["default_scope"],
        )
    except ExternalTargetValidationError as exc:
        return ExternalTargetValidateResponse(valid=False, error=str(exc))


@router.get("", response_model=List[ExternalTargetRead])
def list_external_targets(db: Session = Depends(get_db)) -> List[ExternalTargetRead]:
    rows = db.query(ExternalTarget).order_by(ExternalTarget.created_at.desc()).all()
    return [_serialize_target(r) for r in rows]


@router.post("", response_model=ExternalTargetRead, status_code=201)
def register_external_target(payload: ExternalTargetCreate, db: Session = Depends(get_db)) -> ExternalTargetRead:
    try:
        parsed = detect_and_validate_target(payload.raw_input)
    except ExternalTargetValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    norm = parsed["normalized_target"]
    if db.query(ExternalTarget).filter(ExternalTarget.normalized_target == norm).first():
        raise HTTPException(status_code=409, detail=f"External target '{norm}' is already registered.")

    target = ExternalTarget(
        name=payload.name.strip(),
        original_input=payload.raw_input.strip(),
        normalized_target=norm,
        target_type=parsed["target_type"],
        description=payload.description.strip(),
        status="active",
    )
    db.add(target)
    db.flush()

    auth_status = "approved" if payload.confirm_authorization else "pending"
    auth = TargetAuthorization(
        target_id=target.id,
        authorization_status=auth_status,
        confirmation_text_version=AUTHORIZATION_TEXT_VERSION,
        confirmed_at=datetime.now(timezone.utc) if payload.confirm_authorization else None,
        authorization_notes=payload.authorization_notes.strip(),
    )
    db.add(auth)

    scope_row = TargetScope(target_id=target.id)
    _apply_scope_dict(scope_row, parsed["default_scope"])
    db.add(scope_row)

    db.commit()
    db.refresh(target)

    record_audit_event(
        db,
        event_type="external_target_registered",
        target=norm,
        status="success",
        details={"target_id": target.id, "type": target.target_type, "authorization_status": auth_status},
    )
    return _serialize_target(target)


@router.get("/{target_id}", response_model=ExternalTargetRead)
def get_external_target(target_id: int, db: Session = Depends(get_db)) -> ExternalTargetRead:
    return _serialize_target(_get_or_404(db, target_id))


@router.patch("/{target_id}", response_model=ExternalTargetRead)
def update_external_target(
    target_id: int, payload: ExternalTargetUpdate, db: Session = Depends(get_db)
) -> ExternalTargetRead:
    target = _get_or_404(db, target_id)
    if payload.name is not None:
        target.name = payload.name.strip()
    if payload.description is not None:
        target.description = payload.description.strip()
    if payload.status is not None:
        target.status = payload.status
    db.commit()
    db.refresh(target)
    record_audit_event(
        db,
        event_type="external_target_updated",
        target=target.normalized_target,
        status="info",
        details={"target_id": target.id},
    )
    return _serialize_target(target)


@router.delete("/{target_id}")
def delete_external_target(target_id: int, db: Session = Depends(get_db)) -> Dict[str, Any]:
    target = _get_or_404(db, target_id)
    norm = target.normalized_target
    db.delete(target)
    db.commit()
    record_audit_event(
        db,
        event_type="external_target_deleted",
        target=norm,
        status="info",
        details={"target_id": target_id},
    )
    return {"deleted": True, "id": target_id}


# --- Authorization ---

@router.get("/{target_id}/authorization", response_model=TargetAuthorizationRead)
def get_authorization(target_id: int, db: Session = Depends(get_db)) -> TargetAuthorizationRead:
    target = _get_or_404(db, target_id)
    return _serialize_target(target).authorization


@router.post("/{target_id}/authorization/confirm", response_model=TargetAuthorizationRead)
def confirm_authorization(
    target_id: int, payload: AuthorizationConfirmRequest, db: Session = Depends(get_db)
) -> TargetAuthorizationRead:
    target = _get_or_404(db, target_id)
    if not payload.confirmed:
        raise HTTPException(status_code=400, detail="Explicit authorization confirmation checkbox is required.")
    auth = target.authorization
    if not auth:
        auth = TargetAuthorization(target_id=target.id)
        db.add(auth)
    auth.authorization_status = "approved"
    auth.confirmation_text_version = AUTHORIZATION_TEXT_VERSION
    auth.confirmed_at = datetime.now(timezone.utc)
    if payload.authorization_notes:
        auth.authorization_notes = payload.authorization_notes.strip()
    db.commit()
    db.refresh(target)
    record_audit_event(
        db,
        event_type="external_target_authorized",
        target=target.normalized_target,
        status="success",
        details={"target_id": target.id},
    )
    return _serialize_target(target).authorization


@router.post("/{target_id}/authorization/revoke", response_model=TargetAuthorizationRead)
def revoke_authorization(
    target_id: int, payload: AuthorizationRevokeRequest, db: Session = Depends(get_db)
) -> TargetAuthorizationRead:
    target = _get_or_404(db, target_id)
    auth = target.authorization
    if not auth:
        auth = TargetAuthorization(target_id=target.id)
        db.add(auth)
    auth.authorization_status = "revoked"
    if payload.reason:
        auth.authorization_notes = f"Revoked: {payload.reason.strip()}"
    db.commit()
    db.refresh(target)
    record_audit_event(
        db,
        event_type="external_target_revoked",
        target=target.normalized_target,
        status="warning",
        details={"target_id": target.id, "reason": payload.reason},
    )
    return _serialize_target(target).authorization


# --- Scope ---

@router.get("/{target_id}/scope", response_model=TargetScopeRead)
def get_scope(target_id: int, db: Session = Depends(get_db)) -> TargetScopeRead:
    target = _get_or_404(db, target_id)
    return _serialize_scope(target.scope)


@router.put("/{target_id}/scope", response_model=TargetScopeRead)
def update_scope(
    target_id: int, payload: TargetScopeUpdate, db: Session = Depends(get_db)
) -> TargetScopeRead:
    target = _get_or_404(db, target_id)
    try:
        clean = validate_scope_config(payload.model_dump())
    except ExternalTargetValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    scope_row = target.scope
    if not scope_row:
        scope_row = TargetScope(target_id=target.id)
        db.add(scope_row)
    _apply_scope_dict(scope_row, clean)
    db.commit()
    db.refresh(scope_row)

    record_audit_event(
        db,
        event_type="external_scope_updated",
        target=target.normalized_target,
        status="info",
        details={"target_id": target.id, "approved_hosts": len(clean["approved_hostnames"]), "approved_ips": len(clean["approved_ips"])},
    )
    return _serialize_scope(scope_row)


@router.post("/{target_id}/scope/validate")
def validate_asset_against_scope(
    target_id: int, payload: ScopeAssetCheckRequest, db: Session = Depends(get_db)
) -> Dict[str, Any]:
    target = _get_or_404(db, target_id)
    if not target.authorization or target.authorization.authorization_status != "approved":
        return {"in_scope": False, "reason": "Target authorization is not approved."}
    scope_dict = _serialize_scope(target.scope).model_dump()
    try:
        ok, reason = is_asset_in_scope(
            hostname=payload.hostname,
            ip=payload.ip,
            port=payload.port,
            path=payload.path,
            scope=scope_dict,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"in_scope": ok, "reason": reason}


@router.post("/{target_id}/scope/hostnames", response_model=TargetScopeRead)
def add_approved_hostname(
    target_id: int, body: _SingleValueBody, db: Session = Depends(get_db)
) -> TargetScopeRead:
    target = _get_or_404(db, target_id)
    try:
        host = validate_domain(body.value, allow_wildcard=True)
    except ExternalTargetValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    current = _serialize_scope(target.scope).model_dump()
    if host not in current["approved_hostnames"]:
        current["approved_hostnames"].append(host)
    return update_scope(target_id, TargetScopeUpdate(**current), db)


@router.delete("/{target_id}/scope/hostnames/{hostname}", response_model=TargetScopeRead)
def remove_approved_hostname(
    target_id: int, hostname: str, db: Session = Depends(get_db)
) -> TargetScopeRead:
    target = _get_or_404(db, target_id)
    current = _serialize_scope(target.scope).model_dump()
    current["approved_hostnames"] = [h for h in current["approved_hostnames"] if h != hostname.lower()]
    return update_scope(target_id, TargetScopeUpdate(**current), db)


@router.post("/{target_id}/scope/ips", response_model=TargetScopeRead)
def add_approved_ip(
    target_id: int, body: _SingleValueBody, db: Session = Depends(get_db)
) -> TargetScopeRead:
    target = _get_or_404(db, target_id)
    try:
        ip_str = validate_public_ip(body.value)
    except ExternalTargetValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    current = _serialize_scope(target.scope).model_dump()
    if ip_str not in current["approved_ips"]:
        current["approved_ips"].append(ip_str)
    return update_scope(target_id, TargetScopeUpdate(**current), db)


@router.delete("/{target_id}/scope/ips/{ip}", response_model=TargetScopeRead)
def remove_approved_ip(
    target_id: int, ip: str, db: Session = Depends(get_db)
) -> TargetScopeRead:
    target = _get_or_404(db, target_id)
    current = _serialize_scope(target.scope).model_dump()
    current["approved_ips"] = [x for x in current["approved_ips"] if x != ip]
    return update_scope(target_id, TargetScopeUpdate(**current), db)
