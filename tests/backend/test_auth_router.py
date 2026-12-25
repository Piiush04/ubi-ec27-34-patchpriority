
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from psycopg.errors import UniqueViolation

from app.database import get_db
from app.main import app
from app.security import get_current_user, hash_password


@pytest.fixture
def client():
    mock_db = MagicMock()
    app.dependency_overrides[get_db] = lambda: mock_db

    test_client = TestClient(app)

    yield test_client, mock_db

    app.dependency_overrides.clear()


def test_register_user_success(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {
        "user_id": "user-123",
        "email": "test@example.com",
        "role": "user",
        "is_active": True,
    }

    response = test_client.post(
        "/api/auth/register",
        json={
            "email": "test@example.com",
            "password": "TestPassword123",
        },
    )

    assert response.status_code == 201
    assert response.json()["email"] == "test@example.com"
    assert response.json()["role"] == "user"


def test_get_me_success(client):
    test_client, _ = client

    user = {
        "user_id": "user-123",
        "email": "test@example.com",
        "role": "user",
        "is_active": True,
    }

    app.dependency_overrides[get_current_user] = lambda: user

    response = test_client.get("/api/auth/me")

    assert response.status_code == 200
    assert response.json() == user



def test_login_success(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {
        "user_id": "user-123",
        "email": "test@example.com",
        "password_hash": hash_password("TestPassword123"),
        "role": "user",
        "is_active": True,
    }

    response = test_client.post(
        "/api/auth/login",
        json={
            "email": "TEST@example.com",
            "password": "TestPassword123",
        },
    )

    assert response.status_code == 200
    assert response.json()["token_type"] == "bearer"
    assert "access_token" in response.json()


def test_login_invalid_credentials(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = None

    response = test_client.post(
        "/api/auth/login",
        json={
            "email": "test@example.com",
            "password": "WrongPassword123",
        },
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password"


def test_login_inactive_user(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {
        "user_id": "user-123",
        "email": "test@example.com",
        "password_hash": hash_password("TestPassword123"),
        "role": "user",
        "is_active": False,
    }

    response = test_client.post(
        "/api/auth/login",
        json={
            "email": "test@example.com",
            "password": "TestPassword123",
        },
    )

    assert response.status_code == 401



def test_oauth2_token_success(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {
        "user_id": "user-123",
        "email": "test@example.com",
        "password_hash": hash_password("TestPassword123"),
        "role": "user",
        "is_active": True,
    }

    response = test_client.post(
        "/api/auth/token",
        data={
            "username": "test@example.com",
            "password": "TestPassword123",
        },
    )

    assert response.status_code == 200
    assert response.json()["token_type"] == "bearer"
    assert "access_token" in response.json()


def test_oauth2_token_invalid_credentials(client):
    test_client, mock_db = client
    mock_db.execute.return_value.fetchone.return_value = None

    response = test_client.post(
        "/api/auth/token",
        data={
            "username": "test@example.com",
            "password": "WrongPassword123",
        },
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password"
    assert response.headers["www-authenticate"] == "Bearer"


def test_oauth2_token_inactive_user(client):
    test_client, mock_db = client

    mock_db.execute.return_value.fetchone.return_value = {
        "user_id": "user-123",
        "email": "test@example.com",
        "password_hash": hash_password("TestPassword123"),
        "role": "user",
        "is_active": False,
    }

    response = test_client.post(
        "/api/auth/token",
        data={
            "username": "test@example.com",
            "password": "TestPassword123",
        },
    )

    assert response.status_code == 401


def test_register_duplicate_email(client):
    test_client, mock_db = client

    mock_db.execute.side_effect = UniqueViolation(
        "Duplicate email"
    )

    response = test_client.post(
        "/api/auth/register",
        json={
            "email": "test@example.com",
            "password": "TestPassword123",
        },
    )

    assert response.status_code == 409
    assert response.json()["detail"] == "Email already registered"


def test_register_invalid_email(client):
    test_client, mock_db = client

    response = test_client.post(
        "/api/auth/register",
        json={
            "email": "invalid-email",
            "password": "TestPassword123",
        },
    )

    assert response.status_code == 422
    mock_db.execute.assert_not_called()