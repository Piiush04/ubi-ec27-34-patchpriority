
from fastapi import APIRouter, Depends, Query

from app.database import get_db
from app.schemas import AuditLogListResponse, ErrorResponse, ValidationErrorResponse
from app.security import require_approver

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])


@router.get(
    "/",
    response_model=AuditLogListResponse,
    responses={
    401: {"model": ErrorResponse, "description": "Authentication required"},
    403: {"model": ErrorResponse, "description": "Approver access required"},
    422: {"model": ValidationErrorResponse, "description": "Query parameter validation error"},
    },
)
def get_audit_logs(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    entity_type: str | None = None,
    entity_id: str | None = None,
    action: str | None = None,
    current_user=Depends(require_approver),
    conn=Depends(get_db),
):
    conditions = []
    params = []

    if entity_type:
        conditions.append("entity_type = %s")
        params.append(entity_type.upper())

    if entity_id:
        conditions.append("entity_id = %s")
        params.append(entity_id)

    if action:
        conditions.append("action = %s")
        params.append(action.upper())

    where_clause = ""

    if conditions:
        where_clause = "WHERE " + " AND ".join(conditions)

    total = conn.execute(
        f"""
        SELECT COUNT(*) AS total
        FROM audit_log
        {where_clause}
        """,
        tuple(params),
    ).fetchone()["total"]

    rows = conn.execute(
        f"""
        SELECT
            audit_id,
            actor_user_id,
            entity_type,
            entity_id,
            action,
            details,
            created_at
        FROM audit_log
        {where_clause}
        ORDER BY created_at DESC
        LIMIT %s OFFSET %s
        """,
        tuple(params) + (limit, offset),
    ).fetchall()

    return {
        "items": rows,
        "total": total,
        "limit": limit,
        "offset": offset,
    }
