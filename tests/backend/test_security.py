from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import jwt
import pytest
from fastapi import HTTPException

from app.config import settings
from app.security import (
    ALGORITHM,
    create_access_token,
    decode_access_token,
    get_current_user,
    hash_password,
    require_approver,
    verify_password,
)


def test_password_hash_and_verify():
    password = "TestPassword123"

    hashed = hash_password(password)

    assert hashed != password
    assert verify_password(password, hashed) is True
    assert verify_password("WrongPassword", hashed) is False


def test_create_and_decode_access_token():
    token = create_access_token("user-123", "user")

    payload = decode_access_token(token)

    assert payload["sub"] == "user-123"
    assert payload["role"] == "user"
    assert "exp" in payload


def test_decode_invalid_token():
    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token("invalid.token.value")


def test_decode_expired_token():
    payload = {
        "sub": "user-123",
        "role": "user",
        "exp": datetime.now(UTC) - timedelta(minutes=1),
    }

    token = jwt.encode(
        payload,
        settings.jwt_secret,
        algorithm=ALGORITHM,
    )

    with pytest.raises(jwt.ExpiredSignatureError):
        decode_access_token(token)


def test_token_with_missing_user_id():
    payload = {
        "role": "user",
        "exp": datetime.now(UTC) + timedelta(minutes=5),
    }

    token = jwt.encode(
        payload,
        settings.jwt_secret,
        algorithm=ALGORITHM,
    )

    with pytest.raises(HTTPException) as exc:
        from app.security import get_current_user
        get_current_user(token=token, conn=None)

    assert exc.value.status_code == 401
    assert exc.value.detail == "Invalid token"



def test_missing_token():
    with pytest.raises(HTTPException) as exc:
        get_current_user(token=None, conn=None)

    assert exc.value.status_code == 401
    assert exc.value.headers["WWW-Authenticate"] == "Bearer"


def test_user_not_found():
    conn = MagicMock()
    conn.execute.return_value.fetchone.return_value = None

    token = create_access_token("missing-user", "user")

    with pytest.raises(HTTPException) as exc:
        get_current_user(token=token, conn=conn)

    assert exc.value.status_code == 401
    assert exc.value.detail == "User not found or inactive"


def test_inactive_user():
    conn = MagicMock()
    conn.execute.return_value.fetchone.return_value = {
        "user_id": "user-123",
        "email": "test@example.com",
        "role": "user",
        "is_active": False,
    }

    token = create_access_token("user-123", "user")

    with pytest.raises(HTTPException) as exc:
        get_current_user(token=token, conn=conn)

    assert exc.value.status_code == 401


def test_require_approver_success():
    user = {
        "user_id": "approver-123",
        "role": "approver",
    }

    result = require_approver(current_user=user)

    assert result == user


def test_require_approver_forbidden():
    user = {
        "user_id": "user-123",
        "role": "user",
    }

    with pytest.raises(HTTPException) as exc:
        require_approver(current_user=user)

    assert exc.value.status_code == 403
    assert exc.value.detail == "Approver access required"