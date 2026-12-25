from datetime import UTC, date, datetime
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.routers import patch_plans as patch_plans_router
from app.security import get_current_user


@pytest.fixture
def client():
    mock_db = MagicMock()

    app.dependency_overrides[get_db] = lambda: mock_db
    app.dependency_overrides[get_current_user] = lambda: {
        "user_id": "user-123",
        "role": "user",
        "is_active": True,
    }

    test_client = TestClient(app)
    yield test_client, mock_db

    app.dependency_overrides.clear()


def sample_plan():
    now = datetime.now(UTC)

    return {
        "plan_id": "plan-123",
        "title": "Critical Vulnerability Patching",
        "status": "DRAFT",
        "agent_run_id": None,
        "created_by_user_id": "user-123",
        "approved_by_user_id": None,
        "scheduled_window_start": None,
        "scheduled_window_end": None,
        "created_at": now,
        "updated_at": now,
        "items": [
            {
                "finding_id": "finding-123",
                "planned_patch_date": date(2026, 12, 30),
                "item_status": "PENDING",
            }
        ],
    }


def set_approver():
    app.dependency_overrides[get_current_user] = lambda: {
        "user_id": "approver-123",
        "role": "approver",
        "is_active": True,
    }


def test_get_patch_plans_user_sees_own_plans(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {"total": 1}
    mock_db.execute.return_value.fetchall.return_value = [sample_plan()]

    response = test_client.get("/api/patch-plans/")

    assert response.status_code == 200
    assert response.json()["total"] == 1

    calls = mock_db.execute.call_args_list
    assert calls[0].args[1] == ("user-123",)
    assert "created_by_user_id = %s" in calls[0].args[0]


def test_get_patch_plans_approver_sees_all(client):
    test_client, mock_db = client
    set_approver()

    mock_db.execute.return_value.fetchone.return_value = {"total": 5}
    mock_db.execute.return_value.fetchall.return_value = []

    response = test_client.get("/api/patch-plans/")

    assert response.status_code == 200
    assert response.json()["total"] == 5

    calls = mock_db.execute.call_args_list
    assert calls[0].args[1] == ()


def test_get_patch_plan_success(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = sample_plan()

    response = test_client.get("/api/patch-plans/plan-123")

    assert response.status_code == 200
    assert response.json()["plan_id"] == "plan-123"
    assert len(response.json()["items"]) == 1


def test_get_patch_plan_not_found(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = None

    response = test_client.get("/api/patch-plans/unknown")

    assert response.status_code == 404


def test_get_patch_plan_other_user_not_found(client):
    test_client, mock_db = client

    plan = sample_plan()
    plan["created_by_user_id"] = "another-user"

    mock_db.execute.return_value.fetchone.return_value = plan

    response = test_client.get("/api/patch-plans/plan-123")

    assert response.status_code == 404


def test_create_patch_plan_success(client, monkeypatch):
    test_client, mock_db = client

    service_mock = MagicMock(return_value="plan-123")
    monkeypatch.setattr(
    patch_plans_router,
    "create_patch_plan_service",
    service_mock,
)

    mock_db.execute.return_value.fetchone.return_value = sample_plan()

    response = test_client.post(
        "/api/patch-plans/",
        json={
            "title": "Critical Vulnerability Patching",
            "items": [
                {
                    "finding_id": "finding-123",
                    "planned_patch_date": "2026-12-30",
                }
            ],
        },
    )

    assert response.status_code == 201
    assert response.json()["plan_id"] == "plan-123"
    service_mock.assert_called_once()


def test_submit_patch_plan_success(client, monkeypatch):
    test_client, mock_db = client

    service_mock = MagicMock()
    monkeypatch.setattr(
    patch_plans_router,
    "submit_patch_plan_service",
    service_mock,
)

    plan = sample_plan()
    plan["status"] = "PENDING_APPROVAL"
    mock_db.execute.return_value.fetchone.return_value = plan

    response = test_client.post("/api/patch-plans/plan-123/submit")

    assert response.status_code == 200
    assert response.json()["status"] == "PENDING_APPROVAL"
    service_mock.assert_called_once()


def test_approve_patch_plan_success(client, monkeypatch):
    test_client, mock_db = client
    set_approver()

    service_mock = MagicMock()
    monkeypatch.setattr(
    patch_plans_router,
    "decide_patch_plan_service",
    service_mock,
)

    plan = sample_plan()
    plan["status"] = "APPROVED"
    plan["approved_by_user_id"] = "approver-123"
    mock_db.execute.return_value.fetchone.return_value = plan

    response = test_client.post(
        "/api/patch-plans/plan-123/approve",
        json={"remarks": "Approved after review"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "APPROVED"

    assert service_mock.call_args.kwargs["approve"] is True


def test_normal_user_cannot_approve_patch_plan(client):
    test_client, mock_db = client

    response = test_client.post(
        "/api/patch-plans/plan-123/approve",
        json={"remarks": "Trying to approve"},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Approver access required"
    mock_db.execute.assert_not_called()