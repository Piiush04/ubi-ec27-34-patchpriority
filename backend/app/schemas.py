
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

class RAGQueryRequest(BaseModel):
    question: str = Field(min_length=3, max_length=2000)
    top_k: int = Field(default=5, ge=1, le=10)

class RAGSource(BaseModel):
    citation_id: str
    source_type: str
    record_id: str
    section_ref: str
    similarity: float
    excerpt: str

class RAGQueryResponse(BaseModel):
    question: str
    answer: str
    insufficient_evidence: bool
    sources: list[RAGSource]

class PatchPlanDraftRequest(BaseModel):
    goal: str = Field(
        default = "Inspect the top open findings and patch policy SLAs, then recommend a draft patch plan",
        min_length=5,
        max_length=1000
    )
    top_n: int = Field(default=5, ge=1, le=20)
    title: str | None = Field(default=None, max_length=200)


class AgentRunOut(BaseModel):
    run_id: str
    requested_by_user_id: str | None
    status: str
    step_count: int
    tool_calls_trace: list[dict]
    final_recommendation: str | None
    started_at: datetime
    finished_at: datetime | None

class PatchPlanDraftResponse(BaseModel):
    agent_run: AgentRunOut
    patch_plan: PatchPlanOut | None=None


class QualityCheckOut(BaseModel):
    check_id: str
    run_id: str
    check_name: str
    target_table: str
    passed: bool
    failed_count: int
    details: str | None
    checked_at: datetime


class QualityCheckListResponse(BaseModel):
    latest_run_id: str | None
    passed_count: int
    failed_count: int
    all_passed: bool
    items: list[QualityCheckOut]
    total: int
    limit: int
    offset: int