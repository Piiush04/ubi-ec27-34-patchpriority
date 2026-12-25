
from fastapi import APIRouter, Depends, HTTPException, Query

from app.database import get_db
from app.schemas import ErrorResponse, FindingListResponse, FindingOut

router = APIRouter(prefix="/findings", tags=["Findings"])


@router.get("/", response_model=FindingListResponse)
def get_findings(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    status: str | None = None,
    priority_tier: str | None = None,
    asset_id: str | None = None,
    cve_id: str | None = None,
    conn=Depends(get_db),
):
    conditions = []
    params = []

    if status:
        conditions.append("f.status = %s")
        params.append(status.upper())

    if priority_tier:
        conditions.append("rs.priority_tier = %s")
        params.append(priority_tier.upper())

    if asset_id:
        conditions.append("f.asset_id = %s")
        params.append(asset_id)

    if cve_id:
        conditions.append("f.cve_id = %s")
        params.append(cve_id)

    where_clause = ""

    if conditions:
        where_clause = "WHERE " + " AND ".join(conditions)

    base_query = """
        FROM findings f
        LEFT JOIN risk_scores rs ON f.finding_id = rs.finding_id
        JOIN assets a ON f.asset_id = a.asset_id
        JOIN cves c ON f.cve_id = c.cve_id
    """

    total = conn.execute(
        f"""
        SELECT COUNT(*)
        {base_query}
        {where_clause}
        """,
        tuple(params),
    ).fetchone()["count"]

    rows = conn.execute(
        f"""
        SELECT
            f.finding_id,
            f.cve_id,
            f.asset_id,
            f.status,
            f.detected_at,
            f.sla_due_at,
            rs.risk_score::float AS risk_score,
            rs.priority_tier,
            rs.is_kev,
            rs.sla_days,
            rs.calculated_at,
            a.hostname,
            a.criticality,
            c.description
        {base_query}
        {where_clause}
        ORDER BY rs.risk_score DESC NULLS LAST, f.detected_at DESC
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


@router.get(
    "/{finding_id}",
    response_model=FindingOut,
    responses={
        404: {
            "model": ErrorResponse,
            "description": "Finding not found",
        },
    },
)
def get_finding(finding_id: str, conn=Depends(get_db)):
    row = conn.execute(
        """
        SELECT
            f.finding_id,
            f.cve_id,
            f.asset_id,
            f.status,
            f.detected_at,
            f.sla_due_at,
            rs.risk_score::float AS risk_score,
            rs.priority_tier,
            rs.is_kev,
            rs.sla_days,
            rs.calculated_at,
            a.hostname,
            a.criticality,
            c.description
        FROM findings f
        LEFT JOIN risk_scores rs ON f.finding_id = rs.finding_id
        JOIN assets a ON f.asset_id = a.asset_id
        JOIN cves c ON f.cve_id = c.cve_id
        WHERE f.finding_id = %s
        """,
        (finding_id,),
    ).fetchone()

    if row is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    return row
