"""Pydantic schemas for External Target Management."""
from __future__ import annotations

from datetime import datetime
from typing import List, Literal, Optional
from pydantic import BaseModel, Field


AuthorizationStatusLiteral = Literal["pending", "approved", "revoked"]


class ExternalTargetValidateRequest(BaseModel):
    raw_input: str = Field(..., min_length=1, max_length=500)


class ExternalTargetValidateResponse(BaseModel):
    valid: bool
    target_type: Optional[str] = None
    normalized_target: Optional[str] = None
    default_scope: Optional[dict] = None
    error: Optional[str] = None


class ExternalTargetCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    raw_input: str = Field(..., min_length=1, max_length=500)
    description: str = Field(default="", max_length=2000)
    confirm_authorization: bool = False
    authorization_notes: str = Field(default="", max_length=1000)


class ExternalTargetUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    description: Optional[str] = Field(default=None, max_length=2000)
    status: Optional[Literal["active", "archived"]] = None


class AuthorizationConfirmRequest(BaseModel):
    confirmed: bool
    authorization_notes: str = Field(default="", max_length=1000)


class AuthorizationRevokeRequest(BaseModel):
    reason: str = Field(default="", max_length=500)


class TargetAuthorizationRead(BaseModel):
    authorization_status: str
    confirmation_text_version: str
    confirmed_at: Optional[datetime]
    authorization_notes: str


class TargetScopeUpdate(BaseModel):
    approved_hostnames: List[str] = Field(default_factory=list)
    approved_ips: List[str] = Field(default_factory=list)
    approved_ports: List[int] = Field(default_factory=list)
    approved_paths: List[str] = Field(default_factory=list)
    excluded_hostnames: List[str] = Field(default_factory=list)
    excluded_ips: List[str] = Field(default_factory=list)
    excluded_paths: List[str] = Field(default_factory=list)


class TargetScopeRead(TargetScopeUpdate):
    updated_at: Optional[datetime] = None
    warnings: List[str] = Field(default_factory=list)


class ExternalTargetRead(BaseModel):
    id: int
    name: str
    original_input: str
    normalized_target: str
    target_type: str
    description: str
    status: str
    created_at: datetime
    updated_at: datetime
    authorization: TargetAuthorizationRead
    scope: TargetScopeRead


class ScopeAssetCheckRequest(BaseModel):
    hostname: Optional[str] = None
    ip: Optional[str] = None
    port: Optional[int] = None
    path: Optional[str] = None
