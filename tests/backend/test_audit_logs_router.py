from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.security import get_current_user


@pytest.fixture
def client():
    mock_db = MagicMock()

    app.dependency_overrides[get_db] = lambda: mock_db
    app.dependency_overrides[get_current_user] = lambda: {
        "user_id": "approver-123",
        "role": "approver",
        "is_active": True,
    }

    test_client = TestClient(app)
    yield test_client, mock_db

    app.dependency_overrides.clear()


def sample_audit_log():
    return {
        "audit_id": "audit-123",
        "actor_user_id": "user-123",
        "entity_type": "PATCH_PLAN",
        "entity_id": "plan-123",
        "action": "APPROVED",
        "details": {"remarks": "Approved after review"},
        "created_at": datetime.now(UTC),
    }


def test_get_audit_logs_success(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {"total": 1}
    mock_db.execute.return_value.fetchall.return_value = [
        sample_audit_log()
    ]

    response = test_client.get("/api/audit-logs/")

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert len(response.json()["items"]) == 1
    assert response.json()["items"][0]["action"] == "APPROVED"


def test_get_audit_logs_with_filters(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {"total": 1}
    mock_db.execute.return_value.fetchall.return_value = [
        sample_audit_log()
    ]

    response = test_client.get(
        "/api/audit-logs/",
        params={
            "entity_type": "patch_plan",
            "entity_id": "plan-123",
            "action": "approved",
        },
    )

    assert response.status_code == 200

    calls = mock_db.execute.call_args_list

    assert "WHERE entity_type = %s AND entity_id = %s AND action = %s" in calls[0].args[0]
    assert calls[0].args[1] == ("PATCH_PLAN", "plan-123", "APPROVED")


def test_get_audit_logs_pagination(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {"total": 100}
    mock_db.execute.return_value.fetchall.return_value = []

    response = test_client.get(
        "/api/audit-logs/",
        params={"limit": 10, "offset": 20},
    )

    assert response.status_code == 200
    assert response.json()["limit"] == 10
    assert response.json()["offset"] == 20

    calls = mock_db.execute.call_args_list
    assert calls[1].args[1] == (10, 20)


def test_get_audit_logs_invalid_limit(client):
    test_client, mock_db = client

    response = test_client.get(
        "/api/audit-logs/",
        params={"limit": 101},
    )

    assert response.status_code == 422
    mock_db.execute.assert_not_called()


def test_get_audit_logs_unauthenticated(client):
    test_client, mock_db = client

    app.dependency_overrides.pop(get_current_user)

    response = test_client.get("/api/audit-logs/")

    assert response.status_code == 401
    mock_db.execute.assert_not_called()


def test_get_audit_logs_normal_user_forbidden(client):
    test_client, mock_db = client

    app.dependency_overrides[get_current_user] = lambda: {
        "user_id": "user-123",
        "role": "user",
        "is_active": True,
    }

    response = test_client.get("/api/audit-logs/")

    assert response.status_code == 403
    assert response.json()["detail"] == "Approver access required"
    mock_db.execute.assert_not_called()