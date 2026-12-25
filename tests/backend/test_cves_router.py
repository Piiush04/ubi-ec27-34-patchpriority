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


def sample_cve():
    return {
        "cve_id": "CVE-2025-12345",
        "published_at": datetime.now(UTC),
        "description": "Remote code execution vulnerability",
        "cvss_v31_score": 9.8,
        "cpe_products": ["cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"],
        "created_at": datetime.now(UTC),
    }


def test_get_cves_success(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {"total": 1}
    mock_db.execute.return_value.fetchall.return_value = [sample_cve()]

    response = test_client.get("/api/cves/")

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert len(response.json()["items"]) == 1
    assert response.json()["items"][0]["cve_id"] == "CVE-2025-12345"


def test_get_cves_search(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {"total": 1}
    mock_db.execute.return_value.fetchall.return_value = [sample_cve()]

    response = test_client.get(
        "/api/cves/",
        params={"search": "remote code execution"},
    )

    assert response.status_code == 200

    calls = mock_db.execute.call_args_list
    assert "ILIKE" in calls[0].args[0]
    assert calls[0].args[1] == (
        "%remote code execution%",
        "%remote code execution%",
    )


def test_get_cve_by_id(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = sample_cve()

    response = test_client.get("/api/cves/CVE-2025-12345")

    assert response.status_code == 200
    assert response.json()["cve_id"] == "CVE-2025-12345"


def test_get_cve_not_found(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = None

    response = test_client.get("/api/cves/CVE-9999-99999")

    assert response.status_code == 404
    assert response.json()["detail"] == "CVE not found"