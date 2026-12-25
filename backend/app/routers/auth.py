from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from psycopg.errors import UniqueViolation

from app.database import get_db
from app.schemas import ErrorResponse, TokenResponse, UserCreate, UserLogin
from app.security import (
    create_access_token,
    get_current_user,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])

@router.post("/register", status_code=201)
def register_user(data: UserCreate, conn=Depends(get_db)):
    email = data.email.strip().lower()

    if not email:
        raise HTTPException(
            status_code=400,
            detail="Email cannot be empty",
        )

    try:
        row = conn.execute(
            """
            INSERT INTO users (
                user_id,
                email,
                password_hash,
                role
            )
            VALUES (%s,%s,%s,'user')
            RETURNING user_id, email, role, is_active
            """, (
                str(uuid4()),
                email,
                hash_password(data.password),
            ),
        ).fetchone()

    except UniqueViolation:
        raise HTTPException(
            status_code=409,
            detail="Email already registered",
        )

    return row

@router.post("/login", response_model=TokenResponse)
def login_user(data:UserLogin, conn=Depends(get_db)):
    email= data.email.strip().lower()

    user = conn.execute(
        """
        SELECT user_id, email, password_hash, role, is_active
        FROM users
        WHERE email = %s
        """,
        (email,),
    ).fetchone()

    if (
        not user
        or not user["is_active"]
        or not verify_password(data.password, user["password_hash"])
    ):
        raise HTTPException(
            status_code= 401,
            detail = "Invalid email or password",
        )

    token = create_access_token(
        user_id = user["user_id"],
        role = user["role"]
    )

    return {
        "access_token": token,
        "token_type": "bearer",  
    }

@router.post("/token", response_model=TokenResponse)
def login_oauth2(
    form_data: OAuth2PasswordRequestForm = Depends(),
    conn=Depends(get_db),
):
    email = form_data.username.strip().lower()

    user = conn.execute(
        """
        SELECT user_id, email, password_hash, role, is_active
        FROM users
        WHERE email = %s
        """,
        (email,),
    ).fetchone()

    if (
        not user
        or not user["is_active"]
        or not verify_password(form_data.password, user["password_hash"])
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = create_access_token(
        user_id=user["user_id"],
        role=user["role"],
    )

    return {
        "access_token": token,
        "token_type": "bearer",
    }

@router.get(
    "/me",
    responses={
        401: {
            "model": ErrorResponse,
            "description": "Unauthorized - Missing or invalid token",
        },
    },
)
def get_me(current_user=Depends(get_current_user)):
    return current_user