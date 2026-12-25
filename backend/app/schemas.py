
from datetime import date, datetime

from pydantic import BaseModel, EmailStr, Field


class CVEOut(BaseModel):
    cve_id: str
    published_at: datetime | None
    description: str
    cvss_v31_score: float | None
    cpe_products: list
    created_at: datetime


class CVEListResponse(BaseModel):
    items: list[CVEOut]
    total: int
    limit : int
    offset: int


class AssetOut(BaseModel):
    asset_id: str
    hostname: str
    environment: str
    criticality: str
    internet_facing: bool
    maintenance_windows: dict | list | None
    created_at: datetime

class AssetListResponse(BaseModel):
    items: list[AssetOut]
    total: int
    limit: int
    offset: int


class FindingOut(BaseModel):
    finding_id: str
    cve_id: str
    asset_id: str
    status: str
    detected_at: datetime
    sla_due_at: datetime | None

    risk_score: float | None
    priority_tier: str | None
    is_kev: bool | None
    sla_days: int | None
    calculated_at: datetime | None

    hostname: str
    criticality: str
    description: str

class FindingListResponse(BaseModel):
    items: list[FindingOut]
    total: int
    limit: int
    offset: int


class PatchPlanItemOut(BaseModel):
    finding_id: str
    planned_patch_date: date
    item_status: str

class PatchPlanOut(BaseModel):
    plan_id: str
    title: str
    status: str
    agent_run_id: str | None
    created_by_user_id: str | None
    approved_by_user_id: str | None
    scheduled_window_start: datetime | None
    scheduled_window_end: datetime | None
    created_at: datetime
    updated_at: datetime
    items: list[PatchPlanItemOut]

class PatchPlanListResponse(BaseModel):
    items: list[PatchPlanOut]
    total: int
    limit: int
    offset: int

class PatchPlanItemCreate(BaseModel):
    finding_id: str
    planned_patch_date: date

class PatchPlanCreate(BaseModel):
    title: str
    items: list[PatchPlanItemCreate]= Field(min_length=1)

class PatchPlanUpdate(BaseModel):
    title: str | None = None
    scheduled_window_start: datetime | None = None
    scheduled_window_end: datetime | None = None

class PatchPlanDecision(BaseModel):
    remarks: str | None = None


class AuditLogOut(BaseModel):
    audit_id: str
    actor_user_id: str | None
    entity_type: str
    entity_id: str
    action: str
    details: dict
    created_at: datetime

class AuditLogListResponse(BaseModel):
    items: list[AuditLogOut]
    total: int
    limit: int
    offset: int

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"

class ErrorResponse(BaseModel):
    detail: str
    request_id: str | None=None


class ValidationErrorResponse(BaseModel):
    detail: str
    errors: list[dict]
    request_id: str | None = None

class UserCreate(BaseModel):
    email: EmailStr
    password: str


class UserLogin(BaseModel):
    email: str
    password: str