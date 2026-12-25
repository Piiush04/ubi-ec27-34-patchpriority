from datetime import UTC, datetime, timedelta

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from jwt.exceptions import InvalidTokenError
from pwdlib import PasswordHash

from app.config import settings
from app.database import get_db

password_hash = PasswordHash.recommended()
def hash_password(password: str) -> str:
    return password_hash.hash(password)

def verify_password(password: str, hashed_password: str) -> bool:
    return password_hash.verify(password,hashed_password)

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
def create_access_token(user_id: str, role: str) -> str:
    expire = datetime.now(UTC) + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    payload = {
        "sub": user_id,
        "role": role,
        "exp": expire,
    }

    return jwt.encode(
        payload,
        settings.jwt_secret,
        algorithm=ALGORITHM,
    )

def decode_access_token(token: str) -> dict:
    return jwt.decode(
        token,
        settings.jwt_secret,
        algorithms=[ALGORITHM],
    )

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl = "/api/auth/token",
    auto_error=False
)

def get_current_user(
    token: str | None = Depends(oauth2_scheme),
    conn=Depends(get_db),
):
    if token is None:
        raise HTTPException(status_code = 401, detail="Not authenticated",
                            headers = {"WWW-Authenticate": "Bearer"},)
    

    try:
        payload = decode_access_token(token)
        user_id = payload.get("sub")

        if not user_id: 
            raise HTTPException(
                status_code=401,
                detail="Invalid token",
                headers={"WWW-Authenticate": "Bearer"},
            )

    except InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = conn.execute(
        """
        SELECT user_id, email, role, is_active
        FROM users
        WHERE user_id = %s
        """,
        (user_id,),
    ).fetchone()

    if not user or not user["is_active"]:
        raise HTTPException(
            status_code = 401,
            detail = "User not found or inactive",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return user

def require_approver(
    current_user=Depends(get_current_user),
):
    if current_user["role"] != "approver":
        raise HTTPException(
            status_code = 403,
            detail = "Approver access required"
        )

    return current_user