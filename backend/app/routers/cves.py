from fastapi import APIRouter, Depends, HTTPException, Query

from app.database import get_db
from app.schemas import CVEListResponse, CVEOut, ErrorResponse

router = APIRouter(prefix="/cves", tags=["CVEs"])

@router.get("/", response_model=CVEListResponse)
def get_cves(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    search: str | None=None,
    conn=Depends(get_db),
):
    if search:
        pattern = f"%{search.strip()}%"

        total = conn.execute(
            """SELECT COUNT(*) AS total
            FROM cves
            WHERE cve_id ILIKE %s OR description ILIKE %s""",
            (pattern, pattern)
        ).fetchone()["total"]

        rows= conn.execute(
            """
            SELECT cve_id, published_at, description,
                   cvss_v31_score::float AS cvss_v31_score,
                   cpe_products, created_at
            FROM cves
            WHERE cve_id ILIKE %s OR description ILIKE %s
            ORDER BY published_at DESC NULLS LAST
            LIMIT %s OFFSET %s
            """,
            (pattern, pattern, limit, offset),
        ).fetchall()

    else:
        total = conn.execute(
            "SELECT COUNT(*) AS total FROM cves"
        ).fetchone()["total"]

        rows = conn.execute(
            """
            SELECT cve_id, published_at, description,
                   cvss_v31_score::float AS cvss_v31_score,
                   cpe_products, created_at
            FROM cves
            ORDER BY published_at DESC NULLS LAST
            LIMIT %s OFFSET %s
            """,
            (limit, offset),
        ).fetchall()

    return{
        "items": rows,
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get(
    "/{cve_id}",
    response_model=CVEOut,
    responses={
        404: {
            "model": ErrorResponse,
            "description": "CVE not found",
        },
    },
)
def get_cve(cve_id: str, conn=Depends(get_db)):
    row=conn.execute(
        """
        SELECT cve_id, published_at, description,
               cvss_v31_score::float AS cvss_v31_score,
               cpe_products, created_at
        FROM cves
        WHERE cve_id = %s
        """,
        (cve_id,),
    ).fetchone()

    if row is None:
        raise HTTPException(status_code=404, detail= "CVE not found")

    return row