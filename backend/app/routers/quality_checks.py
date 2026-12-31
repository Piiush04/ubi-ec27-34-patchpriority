from fastapi import APIRouter, Depends, Query

from app.database import get_db
from app.schemas import QualityCheckListResponse

router = APIRouter(prefix="/quality-checks", tags=["Quality Checks"])


@router.get("/", response_model=QualityCheckListResponse)
def get_quality_checks(
    latest_only: bool = Query(default=True),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    conn=Depends(get_db),
):
    latest_run = conn.execute(
        """
        SELECT run_id
        FROM quality_checks
        ORDER BY checked_at DESC
        LIMIT 1
        """
    ).fetchone()

    latest_run_id = latest_run["run_id"] if latest_run else None

    if latest_only:
        if latest_run_id is None:
            return {
                "latest_run_id": None,
                "passed_count": 0,
                "failed_count": 0,
                "all_passed": True,
                "items": [],
                "total": 0,
                "limit": limit,
                "offset": offset,
            }

        rows = conn.execute(
            """
            SELECT check_id, run_id, check_name, target_table,
                   passed, failed_count, details, checked_at
            FROM quality_checks
            WHERE run_id = %s
            ORDER BY target_table, check_name
            LIMIT %s OFFSET %s
            """,
            (latest_run_id, limit, offset),
        ).fetchall()

        total = conn.execute(
            "SELECT COUNT(*) AS total FROM quality_checks WHERE run_id = %s",
            (latest_run_id,),
        ).fetchone()["total"]
    else:
        rows = conn.execute(
            """
            SELECT check_id, run_id, check_name, target_table,
                   passed, failed_count, details, checked_at
            FROM quality_checks
            ORDER BY checked_at DESC, target_table, check_name
            LIMIT %s OFFSET %s
            """,
            (limit, offset),
        ).fetchall()

        total = conn.execute(
            "SELECT COUNT(*) AS total FROM quality_checks"
        ).fetchone()["total"]

    passed_count = sum(1 for row in rows if row["passed"])
    failed_count = sum(1 for row in rows if not row["passed"])

    return {
        "latest_run_id": latest_run_id,
        "passed_count": passed_count,
        "failed_count": failed_count,
        "all_passed": failed_count == 0,
        "items": rows,
        "total": total,
        "limit": limit,
        "offset": offset,
    }
