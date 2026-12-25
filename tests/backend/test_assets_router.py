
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


def test_get_assets_success(client):
    test_client, mock_db = client

    mock_db.execute.side_effect = [
        MagicMock(fetchone=lambda: {"total": 1}),
        MagicMock(fetchall=lambda: [
            {
                "asset_id": "asset-1",
                "hostname": "server-1",
                "environment": "production",
                "criticality": "CRITICAL",
                "internet_facing": True,
                "maintenance_windows": [],
                "created_at": "2026-12-25T10:00:00Z",
            }
        ]),
    ]

    response = test_client.get("/api/assets/")

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert len(response.json()["items"]) == 1
    assert response.json()["items"][0]["hostname"] == "server-1"


def test_get_assets_with_filters(client):
    test_client, mock_db = client

    mock_db.execute.side_effect = [
        MagicMock(fetchone=lambda: {"total": 1}),
        MagicMock(fetchall=list),
    ]

    response = test_client.get(
        "/api/assets/?search=server&criticality=critical"
        "&environment=production&internet_facing=false"
    )

    assert response.status_code == 200

    first_query = mock_db.execute.call_args_list[0]
    assert "hostname ILIKE %s" in first_query.args[0]
    assert "criticality = %s" in first_query.args[0]
    assert "environment = %s" in first_query.args[0]
    assert "internet_facing = %s" in first_query.args[0]

    assert first_query.args[1] == (
        "%server%",
        "CRITICAL",
        "production",
        False,
    )


def test_get_assets_pagination(client):
    test_client, mock_db = client

    mock_db.execute.side_effect = [
        MagicMock(fetchone=lambda: {"total": 100}),
        MagicMock(fetchall=list),
    ]

    response = test_client.get("/api/assets/?limit=10&offset=20")

    assert response.status_code == 200
    assert response.json()["limit"] == 10
    assert response.json()["offset"] == 20

    second_query = mock_db.execute.call_args_list[1]
    assert second_query.args[1] == (10, 20)


def test_get_assets_invalid_limit(client):
    test_client, mock_db = client

    response = test_client.get("/api/assets/?limit=0")

    assert response.status_code == 422
    mock_db.execute.assert_not_called()


def test_get_asset_success(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {
        "asset_id": "asset-1",
        "hostname": "server-1",
        "environment": "production",
        "criticality": "CRITICAL",
        "internet_facing": True,
        "maintenance_windows": [],
        "created_at": "2026-12-25T10:00:00Z",
    }

    response = test_client.get("/api/assets/asset-1")

    assert response.status_code == 200
    assert response.json()["asset_id"] == "asset-1"


def test_get_asset_not_found(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = None

    response = test_client.get("/api/assets/unknown")

    assert response.status_code == 404
    assert response.json()["detail"] == "Asset not found"
