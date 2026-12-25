
from datetime import date, datetime
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException

from app.schemas import (
    PatchPlanCreate,
    PatchPlanDecision,
    PatchPlanItemCreate,
    PatchPlanUpdate,
)
from app.services.patch_plan_service import (
    create_patch_plan_service,
    decide_patch_plan_service,
    submit_patch_plan_service,
    update_patch_plan_service,
)

USER = {"user_id": "user-1", "role": "user"}
APPROVER = {"user_id": "approver-1", "role": "approver"}


def make_conn():
    return MagicMock()


def test_create_patch_plan():
    conn = make_conn()

    data = PatchPlanCreate(
        title="Test Plan",
        items=[
            PatchPlanItemCreate(
                finding_id="FINDING-001",
                planned_patch_date=date(2026, 12, 30),
            )
        ],
    )

    plan_id = create_patch_plan_service(data, USER, conn)

    assert plan_id is not None
    conn.execute.assert_called_once()
    conn.cursor.return_value.__enter__.return_value.executemany.assert_called_once()


def test_update_patch_plan_success():
    conn = make_conn()
    conn.execute.return_value.fetchone.return_value = {
        "status": "DRAFT",
        "created_by_user_id": "user-1",
        "scheduled_window_start": None,
        "scheduled_window_end": None,
    }

    update_patch_plan_service(
        "plan-1", PatchPlanUpdate(title="Updated"), USER, conn
    )

    assert conn.execute.call_count == 2


def test_update_patch_plan_empty_data():
    with pytest.raises(HTTPException) as exc:
        update_patch_plan_service(
            "plan-1", PatchPlanUpdate(), USER, make_conn()
        )

    assert exc.value.status_code == 400


def test_update_patch_plan_not_found():
    conn = make_conn()
    conn.execute.return_value.fetchone.return_value = None

    with pytest.raises(HTTPException) as exc:
        update_patch_plan_service(
            "plan-1", PatchPlanUpdate(title="Updated"), USER, conn
        )

    assert exc.value.status_code == 404


def test_update_patch_plan_wrong_status():
    conn = make_conn()
    conn.execute.return_value.fetchone.return_value = {
        "status": "APPROVED",
        "created_by_user_id": "user-1",
        "scheduled_window_start": None,
        "scheduled_window_end": None,
    }

    with pytest.raises(HTTPException) as exc:
        update_patch_plan_service(
            "plan-1", PatchPlanUpdate(title="Updated"), USER, conn
        )

    assert exc.value.status_code == 400


def test_update_patch_plan_not_owner():
    conn = make_conn()
    conn.execute.return_value.fetchone.return_value = {
        "status": "DRAFT",
        "created_by_user_id": "another-user",
        "scheduled_window_start": None,
        "scheduled_window_end": None,
    }

    with pytest.raises(HTTPException) as exc:
        update_patch_plan_service(
            "plan-1", PatchPlanUpdate(title="Updated"), USER, conn
        )

    assert exc.value.status_code == 403


def test_update_patch_plan_invalid_window():
    conn = make_conn()
    start = datetime(2026, 12, 30)
    end = datetime(2026, 12, 29)

    conn.execute.return_value.fetchone.return_value = {
        "status": "DRAFT",
        "created_by_user_id": "user-1",
        "scheduled_window_start": None,
        "scheduled_window_end": None,
    }

    with pytest.raises(HTTPException) as exc:
        update_patch_plan_service(
            "plan-1",
            PatchPlanUpdate(
                scheduled_window_start=start,
                scheduled_window_end=end,
            ),
            USER,
            conn,
        )

    assert exc.value.status_code == 400


def test_submit_patch_plan_success():
    conn = make_conn()
    conn.execute.return_value.fetchone.side_effect = [
        {"status": "DRAFT", "created_by_user_id": "user-1"},
        {"total": 2},
    ]

    submit_patch_plan_service("plan-1", USER, conn)

    assert conn.execute.call_count == 3


def test_submit_patch_plan_not_found():
    conn = make_conn()
    conn.execute.return_value.fetchone.return_value = None

    with pytest.raises(HTTPException) as exc:
        submit_patch_plan_service("plan-1", USER, conn)

    assert exc.value.status_code == 404


def test_submit_patch_plan_wrong_status():
    conn = make_conn()
    conn.execute.return_value.fetchone.return_value = {
        "status": "APPROVED",
        "created_by_user_id": "user-1",
    }

    with pytest.raises(HTTPException) as exc:
        submit_patch_plan_service("plan-1", USER, conn)

    assert exc.value.status_code == 400


def test_submit_patch_plan_not_owner():
    conn = make_conn()
    conn.execute.return_value.fetchone.return_value = {
        "status": "DRAFT",
        "created_by_user_id": "another-user",
    }

    with pytest.raises(HTTPException) as exc:
        submit_patch_plan_service("plan-1", USER, conn)

    assert exc.value.status_code == 403


def test_submit_empty_patch_plan():
    conn = make_conn()
    conn.execute.return_value.fetchone.side_effect = [
        {"status": "DRAFT", "created_by_user_id": "user-1"},
        {"total": 0},
    ]

    with pytest.raises(HTTPException) as exc:
        submit_patch_plan_service("plan-1", USER, conn)

    assert exc.value.status_code == 400


def test_approve_patch_plan_success():
    conn = make_conn()
    conn.execute.return_value.fetchone.return_value = {
        "status": "PENDING_APPROVAL"
    }

    decide_patch_plan_service(
        "plan-1", PatchPlanDecision(remarks="Approved"),
        APPROVER, conn, approve=True
    )

    assert conn.execute.call_count == 3


def test_reject_patch_plan_success():
    conn = make_conn()
    conn.execute.return_value.fetchone.return_value = {
        "status": "PENDING_APPROVAL"
    }

    decide_patch_plan_service(
        "plan-1", PatchPlanDecision(remarks="Rejected"),
        APPROVER, conn, approve=False
    )

    assert conn.execute.call_count == 3


def test_decide_patch_plan_not_found():
    conn = make_conn()
    conn.execute.return_value.fetchone.return_value = None

    with pytest.raises(HTTPException) as exc:
        decide_patch_plan_service(
            "plan-1", PatchPlanDecision(), APPROVER, conn
        )

    assert exc.value.status_code == 404


def test_decide_patch_plan_wrong_status():
    conn = make_conn()
    conn.execute.return_value.fetchone.return_value = {
        "status": "DRAFT"
    }

    with pytest.raises(HTTPException) as exc:
        decide_patch_plan_service(
            "plan-1", PatchPlanDecision(), APPROVER, conn
        )

    assert exc.value.status_code == 400
