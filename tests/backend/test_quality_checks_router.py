from datetime import UTC, datetime
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app


def test_get_quality_checks_latest_run():
    mock_conn = MagicMock()
    mock_conn.execute.return_value.fetchone.side_effect = [
        {"run_id": "RUN-1"},
        {"total": 2},
    ]
    mock_conn.execute.return_value.fetchall.return_value = [
        {
            "check_id": "CHK-1",
            "run_id": "RUN-1",
            "check_name": "cvss_validity",
            "target_table": "cves",
            "passed": True,
            "failed_count": 0,
            "details": "All CVSS scores valid",
            "checked_at": datetime(2026, 12, 21, tzinfo=UTC),
        },
        {
            "check_id": "CHK-2",
            "run_id": "RUN-1",
            "check_name": "finding_references",
            "target_table": "findings",
            "passed": True,
            "failed_count": 0,
            "details": "All findings reference valid assets",
            "checked_at": datetime(2026, 12, 21, tzinfo=UTC),
        },
    ]

    app.dependency_overrides[get_db] = lambda: mock_conn
    try:
        client = TestClient(app)
        response = client.get("/api/quality-checks/?latest_only=true")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    data = response.json()
    assert data["latest_run_id"] == "RUN-1"
    assert data["passed_count"] == 2
    assert data["failed_count"] == 0
    assert data["all_passed"] is True
    assert len(data["items"]) == 2


def test_get_quality_checks_empty():
    mock_conn = MagicMock()
    mock_conn.execute.return_value.fetchone.return_value = None

    app.dependency_overrides[get_db] = lambda: mock_conn
    try:
        client = TestClient(app)
        response = client.get("/api/quality-checks/")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    data = response.json()
    assert data["latest_run_id"] is None
    assert data["items"] == []
    assert data["total"] == 0
