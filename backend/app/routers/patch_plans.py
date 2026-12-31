
from fastapi import APIRouter, Depends, HTTPException, Query

from app.database import get_db
from app.schemas import (
    AgentRunOut,
    ErrorResponse,
    PatchPlanCreate,
    PatchPlanDecision,
    PatchPlanDraftRequest,
    PatchPlanDraftResponse,
    PatchPlanListResponse,
    PatchPlanOut,
    PatchPlanUpdate,
)
from app.security import get_current_user, require_approver
from app.services.patch_plan_service import (
    create_patch_plan_service,
    decide_patch_plan_service,
    draft_patch_plan_with_agent_service,
    submit_patch_plan_service,
    update_patch_plan_service,
)

router = APIRouter(prefix="/patch-plans", tags=["Patch Plans"])

UNAUTHORIZED = {
    401: {
        "model": ErrorResponse,
        "description": "Missing or invalid authentication token",
    }
}

FORBIDDEN = {
    403: {
        "model": ErrorResponse,
        "description": "Insufficient permissions",
    }
}

NOT_FOUND = {
    404: {
        "model": ErrorResponse,
        "description": "Patch plan not found",
    }
}

BAD_REQUEST = {
    400: {
        "model": ErrorResponse,
        "description": "Invalid request or plan state",
    }
}

@router.get(
    "/",
    response_model=PatchPlanListResponse,
    responses={**UNAUTHORIZED},
)
def get_patch_plans(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    status: str | None = None,
    current_user=Depends(get_current_user),
    conn=Depends(get_db),
):
    conditions = []
    params=[]

    if status:
        conditions.append("status = %s")
        params.append(status.upper())

    if current_user["role"]!="approver":
        conditions.append("created_by_user_id = %s")
        params.append(current_user["user_id"])
    
    where_clause = ""

    if conditions:
        where_clause = "WHERE "+" AND ".join(conditions)

    total= conn.execute(
        f"""SELECT COUNT(*) AS total
        FROM patch_plans
        {where_clause}""",
        tuple(params)
    ).fetchone()["total"]

    
    rows = conn.execute(
        f"""
        SELECT
            p.plan_id,
            p.title,
            p.status,
            p.agent_run_id,
            p.created_by_user_id,
            p.approved_by_user_id,
            p.scheduled_window_start,
            p.scheduled_window_end,
            p.created_at,
            p.updated_at,
            COALESCE(
                (
                    SELECT jsonb_agg(
                        jsonb_build_object(
                            'finding_id', pi.finding_id,
                            'planned_patch_date', pi.planned_patch_date,
                            'item_status', pi.item_status
                        )
                        ORDER BY pi.planned_patch_date
                    )
                    FROM patch_plan_items pi
                    WHERE pi.plan_id = p.plan_id
                ),
                '[]'::jsonb
            ) AS items
        FROM patch_plans p
        {where_clause}
        ORDER BY p.created_at DESC
        LIMIT %s OFFSET %s
        """,
        tuple(params) + (limit, offset),
    ).fetchall()

    return {
        "items": rows,
        "total": total,
        "limit": limit,
        "offset": offset
    }

@router.post(
    "/",
    response_model=PatchPlanOut,
    status_code=201,
    responses={**UNAUTHORIZED},
)
def create_patch_plan(
    data: PatchPlanCreate,
    current_user=Depends(get_current_user),
    conn=Depends(get_db),
):
    plan_id = create_patch_plan_service(data, current_user, conn)

    return get_patch_plan(plan_id, current_user, conn)

@router.get(
    "/agent-runs/{run_id}",
    response_model = AgentRunOut,
    responses={**UNAUTHORIZED, **NOT_FOUND}
)
def get_agent_run(
    run_id: str,
    current_user=Depends(get_current_user),
    conn=Depends(get_db),
):
    row = conn.execute(
        """
        SELECT run_id, requested_by_user_id, status, step_count,
               tool_calls_trace, final_recommendation, started_at, finished_at
        FROM agent_runs
        WHERE run_id = %s
        """,
        (run_id,),
    ).fetchone()

    if row is None:
        raise HTTPException(status_code=404, detail="Agent run not found")

    if (
        current_user["role"] != "approver"
        and row["requested_by_user_id"] != current_user["user_id"]
    ):
        raise HTTPException(status_code=404, detail="Agent run not found")

    return row

@router.post(
    "/draft",
    response_model = PatchPlanDraftResponse,
    status_code=201,
    responses={**UNAUTHORIZED},
)

def draft_patch_plan(
    request: PatchPlanDraftRequest,
    current_user= Depends(get_current_user),
    conn=Depends(get_db),
):
    run_id, plan_id = draft_patch_plan_with_agent_service(
        goal=request.goal,
        top_n=request.top_n,
        title=request.title,
        current_user = current_user,
        conn= conn,
    )

    agent_run = get_agent_run(run_id, current_user, conn)
    patch_plan=get_patch_plan(plan_id, current_user, conn) if plan_id else None

    return {
        "agent_run": agent_run,
        "patch_plan": patch_plan
    }

@router.get(
    "/{plan_id}",
    response_model=PatchPlanOut,
    responses={**UNAUTHORIZED, **NOT_FOUND},
)
def get_patch_plan(plan_id: str,current_user=Depends(get_current_user), conn=Depends(get_db)):
    row = conn.execute(
        """
        SELECT
            p.plan_id,
            p.title,
            p.status,
            p.agent_run_id,
            p.created_by_user_id,
            p.approved_by_user_id,
            p.scheduled_window_start,
            p.scheduled_window_end,
            p.created_at,
            p.updated_at,
            COALESCE(
                (
                    SELECT jsonb_agg(
                        jsonb_build_object(
                            'finding_id', pi.finding_id,
                            'planned_patch_date', pi.planned_patch_date,
                            'item_status', pi.item_status
                        )
                        ORDER BY pi.planned_patch_date
                    )
                    FROM patch_plan_items pi
                    WHERE pi.plan_id = p.plan_id
                ),
                '[]'::jsonb
            ) AS items
        FROM patch_plans p
        WHERE p.plan_id = %s
        """,
        (plan_id,),
    ).fetchone()

    if row is None:
        raise HTTPException(
            status_code= 404,
            detail="Patch plan not found",
        )

    if (
        current_user["role"]!="approver" and
        row["created_by_user_id"]!=current_user["user_id"]
    ):
        raise HTTPException(
            status_code = 404,
            detail = "Patch plan not found",
        )

    return row


@router.put(
    "/{plan_id}",
    response_model=PatchPlanOut,
    responses={
        **UNAUTHORIZED,
        **BAD_REQUEST,
        **FORBIDDEN,
        **NOT_FOUND,
    },
)
def update_patch_plan(plan_id: str, data: PatchPlanUpdate, current_user=Depends(get_current_user), conn=Depends(get_db)):
    update_patch_plan_service(plan_id, data, current_user, conn)
    return get_patch_plan(plan_id, current_user, conn)

@router.post(
    "/{plan_id}/submit",
    response_model=PatchPlanOut,
    responses={
        **UNAUTHORIZED,
        **BAD_REQUEST,
        **FORBIDDEN,
        **NOT_FOUND,
    },
)
def submit_patch_plan(plan_id: str, current_user=Depends(get_current_user), conn=Depends(get_db)):
    submit_patch_plan_service(plan_id, current_user, conn)
    return get_patch_plan(plan_id, current_user, conn)

@router.post(
    "/{plan_id}/approve",
    response_model=PatchPlanOut,
    responses={
        **UNAUTHORIZED,
        **FORBIDDEN,
        **BAD_REQUEST,
        **NOT_FOUND,
    },
)
def approve_patch_plan(plan_id: str, data: PatchPlanDecision, current_user=Depends(require_approver), conn=Depends(get_db)):
    decide_patch_plan_service(plan_id, data, current_user, conn, approve=True)
    return get_patch_plan(plan_id, current_user, conn)

@router.post(
    "/{plan_id}/reject",
    response_model=PatchPlanOut,
    responses={
        **UNAUTHORIZED,
        **FORBIDDEN,
        **BAD_REQUEST,
        **NOT_FOUND,
    },
)
def reject_patch_plan(plan_id: str, data: PatchPlanDecision, current_user=Depends(require_approver), conn=Depends(get_db)):
    decide_patch_plan_service(plan_id, data, current_user, conn, approve=False)
    return get_patch_plan(plan_id, current_user, conn)