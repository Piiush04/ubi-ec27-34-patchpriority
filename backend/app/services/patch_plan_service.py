from uuid import uuid4

from fastapi import HTTPException
from psycopg.types.json import Jsonb

from app.schemas import PatchPlanCreate


def create_patch_plan_service(
    data: PatchPlanCreate,
    current_user: dict,
    conn,
):
    plan_id = str(uuid4())
    creator_id = current_user["user_id"]

    with conn.transaction():
        conn.execute(
            """
            INSERT INTO patch_plans (
                plan_id,
                title,
                created_by_user_id
            )
            VALUES (%s, %s, %s)
            """,
            (plan_id, data.title, creator_id),
        )

        with conn.cursor() as cur:
            cur.executemany(
                """
                INSERT INTO patch_plan_items (
                    plan_id,
                    finding_id,
                    planned_patch_date
                )
                VALUES (%s, %s, %s)
                """,
                [
                    (plan_id, item.finding_id, item.planned_patch_date)
                    for item in data.items
                ],
            )

    return plan_id


def update_patch_plan_service(plan_id, data, current_user, conn):
    updates = data.model_dump(exclude_unset=True)

    if not updates:
        raise HTTPException(400, "No fields provided for update")

    with conn.transaction():
        plan = conn.execute(
            """
            SELECT status, created_by_user_id,
                   scheduled_window_start, scheduled_window_end
            FROM patch_plans
            WHERE plan_id = %s
            FOR UPDATE
            """,
            (plan_id,),
        ).fetchone()

        if plan is None:
            raise HTTPException(404, "Patch plan not found")

        if plan["status"] != "DRAFT":
            raise HTTPException(400, "Only DRAFT plans can be updated")

        if plan["created_by_user_id"] != current_user["user_id"]:
            raise HTTPException(403, "You can only update your own patch plan")

        final_start = updates.get("scheduled_window_start", plan["scheduled_window_start"])
        final_end = updates.get("scheduled_window_end", plan["scheduled_window_end"])

        if final_start is not None and final_end is not None and final_start >= final_end:
            raise HTTPException(400, "Scheduled window end must be after start")

        set_clause = ", ".join(f"{field} = %s" for field in updates)

        conn.execute(
            f"""
            UPDATE patch_plans
            SET {set_clause}, updated_at = NOW()
            WHERE plan_id = %s
            """,
            tuple(list(updates.values()) + [plan_id]),
        )


def submit_patch_plan_service(plan_id, current_user, conn):
    with conn.transaction():
        plan = conn.execute(
            """
            SELECT status, created_by_user_id
            FROM patch_plans
            WHERE plan_id = %s
            FOR UPDATE
            """,
            (plan_id,),
        ).fetchone()

        if plan is None:
            raise HTTPException(404, "Patch plan not found")

        if plan["status"] != "DRAFT":
            raise HTTPException(400, "Only DRAFT plans can be submitted")

        if plan["created_by_user_id"] != current_user["user_id"]:
            raise HTTPException(403, "You can only submit your own patch plan")

        item_count = conn.execute(
            "SELECT COUNT(*) AS total FROM patch_plan_items WHERE plan_id = %s",
            (plan_id,),
        ).fetchone()["total"]

        if item_count == 0:
            raise HTTPException(400, "Cannot submit an empty patch plan")

        conn.execute(
            """
            UPDATE patch_plans
            SET status = 'PENDING_APPROVAL', updated_at = NOW()
            WHERE plan_id = %s
            """,
            (plan_id,),
        )


def decide_patch_plan_service(plan_id, decision, current_user, conn, approve=True):
    approver_id = current_user["user_id"]
    new_status = "APPROVED" if approve else "REJECTED"

    with conn.transaction():
        plan = conn.execute(
            """
            SELECT status
            FROM patch_plans
            WHERE plan_id = %s
            FOR UPDATE
            """,
            (plan_id,),
        ).fetchone()

        if plan is None:
            raise HTTPException(404, "Patch plan not found")

        if plan["status"] != "PENDING_APPROVAL":
            raise HTTPException(
                400,
                f"Only pending plans can be {'approved' if approve else 'rejected'}",
            )

        if approve:
            conn.execute(
                """
                UPDATE patch_plans
                SET status = 'APPROVED',
                    approved_by_user_id = %s,
                    updated_at = NOW()
                WHERE plan_id = %s
                """,
                (approver_id, plan_id),
            )
        else:
            conn.execute(
                """
                UPDATE patch_plans
                SET status = 'REJECTED', updated_at = NOW()
                WHERE plan_id = %s
                """,
                (plan_id,),
            )

        conn.execute(
            """
            INSERT INTO audit_log (
                audit_id, actor_user_id, entity_type,
                entity_id, action, details
            )
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                str(uuid4()),
                approver_id,
                "PATCH_PLAN",
                plan_id,
                new_status,
                Jsonb({"remarks": decision.remarks}),
            ),
        )
