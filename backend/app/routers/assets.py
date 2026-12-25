
from fastapi import APIRouter, Depends, HTTPException, Query

from app.database import get_db
from app.schemas import AssetListResponse, AssetOut, ErrorResponse

router = APIRouter(prefix="/assets", tags=["Assets"])


@router.get("/", response_model=AssetListResponse)
def get_assets(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    search: str | None = None,
    criticality: str | None = None,
    environment: str | None = None,
    internet_facing: bool | None = None,
    conn=Depends(get_db),
):
    conditions = []
    params = []

    if search:
        conditions.append("hostname ILIKE %s")
        params.append(f"%{search.strip()}%")

    if criticality:
        conditions.append("criticality = %s")
        params.append(criticality.upper())

    if environment:
        conditions.append("environment = %s")
        params.append(environment)

    if internet_facing is not None:
        conditions.append("internet_facing = %s")
        params.append(internet_facing)

    where_clause = ""

    if conditions:
        where_clause = "WHERE " + " AND ".join(conditions)

    total = conn.execute(
        f"""
        SELECT COUNT(*) AS total
        FROM assets
        {where_clause}
        """,
        tuple(params),
    ).fetchone()["total"]

    rows = conn.execute(
        f"""
        SELECT asset_id, hostname, environment, criticality,
               internet_facing, maintenance_windows, created_at
        FROM assets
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


@router.get(
    "/{asset_id}",
    response_model=AssetOut,
    responses={
        404: {
            "model": ErrorResponse,
            "description": "Asset not found",
        },
    },
)
def get_asset(asset_id: str, conn=Depends(get_db)):
    row = conn.execute(
        """
        SELECT asset_id, hostname, environment, criticality,
               internet_facing, maintenance_windows, created_at
        FROM assets
        WHERE asset_id = %s
        """,
        (asset_id,),
    ).fetchone()

    if row is None:
        raise HTTPException(status_code=404, detail="Asset not found")

    return row
