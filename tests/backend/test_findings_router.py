from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app


@pytest.fixture
def client():
    mock_db = MagicMock()
    app.dependency_overrides[get_db] = lambda: mock_db

    test_client = TestClient(app)
    yield test_client, mock_db

    app.dependency_overrides.clear()


def sample_finding():
    return {
        "finding_id": "finding-123",
        "cve_id": "CVE-2025-12345",
        "asset_id": "asset-123",
        "status": "OPEN",
        "detected_at": datetime.now(UTC),
        "sla_due_at": datetime.now(UTC),
        "risk_score": 95.0,
        "priority_tier": "CRITICAL",
        "is_kev": True,
        "sla_days": 3,
        "calculated_at": datetime.now(UTC),
        "hostname": "server-01",
        "criticality": "CRITICAL",
        "description": "Remote code execution vulnerability",
    }


def test_get_findings_success(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {"count": 1}
    mock_db.execute.return_value.fetchall.return_value = [
        sample_finding()
    ]

    response = test_client.get("/api/findings/")

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert len(response.json()["items"]) == 1
    assert response.json()["items"][0]["finding_id"] == "finding-123"


def test_get_findings_with_filters(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {"count": 1}
    mock_db.execute.return_value.fetchall.return_value = [
        sample_finding()
    ]

    response = test_client.get(
        "/api/findings/",
        params={
            "status": "open",
            "priority_tier": "critical",
            "asset_id": "asset-123",
            "cve_id": "CVE-2025-12345",
        },
    )

    assert response.status_code == 200

    calls = mock_db.execute.call_args_list

    assert calls[0].args[1] == (
        "OPEN",
        "CRITICAL",
        "asset-123",
        "CVE-2025-12345",
    )

    assert calls[1].args[1] == (
        "OPEN",
        "CRITICAL",
        "asset-123",
        "CVE-2025-12345",
        50,
        0,
    )


def test_get_findings_pagination(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {"count": 100}
    mock_db.execute.return_value.fetchall.return_value = []

    response = test_client.get(
        "/api/findings/",
        params={"limit": 10, "offset": 20},
    )

    assert response.status_code == 200
    assert response.json()["limit"] == 10
    assert response.json()["offset"] == 20

    calls = mock_db.execute.call_args_list
    assert calls[1].args[1] == (10, 20)


def test_get_finding_by_id(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = sample_finding()

    response = test_client.get("/api/findings/finding-123")

    assert response.status_code == 200
    assert response.json()["finding_id"] == "finding-123"
    assert response.json()["priority_tier"] == "CRITICAL"


def test_get_finding_not_found(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = None

    response = test_client.get("/api/findings/unknown-id")

    assert response.status_code == 404
    assert response.json()["detail"] == "Finding not found"