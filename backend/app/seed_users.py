
import os
from getpass import getpass
from uuid import uuid4

from psycopg import connect

from app.config import settings
from app.security import hash_password


def _get_password(env_name: str, prompt: str) -> str:
    value = os.getenv(env_name, "").strip()
    if value:
        return value
    return getpass(prompt).strip()


def upsert_user(conn, email: str, password: str, role: str) -> dict:
    clean_email = email.strip().lower()
    if not clean_email or not password:
        raise ValueError(f"Email and password are required for role '{role}'")

    return conn.execute(
        """
        INSERT INTO users (user_id, email, password_hash, role, is_active)
        VALUES (%s, %s, %s, %s, TRUE)
        ON CONFLICT (email) DO UPDATE SET
            password_hash = EXCLUDED.password_hash,
            role = EXCLUDED.role,
            is_active = TRUE
        RETURNING user_id, email, role, is_active
        """,
        (str(uuid4()), clean_email, hash_password(password), role),
    ).fetchone()


def main() -> None:
    user_email = os.getenv("DEMO_USER_EMAIL", "analyst@patchpriority.local")
    approver_email = os.getenv("DEMO_APPROVER_EMAIL", "approver@patchpriority.local")

    user_password = _get_password(
        "DEMO_USER_PASSWORD",
        f"Enter password for standard user ({user_email}): ",
    )
    approver_password = _get_password(
        "DEMO_APPROVER_PASSWORD",
        f"Enter password for approver ({approver_email}): ",
    )

    with connect(settings.database_url) as conn:
        user_row = upsert_user(conn, user_email, user_password, "user")
        approver_row = upsert_user(conn, approver_email, approver_password, "approver")
        conn.commit()

    print("Seeded standard user:", user_row)
    print("Seeded approver account:", approver_row)


if __name__ == "__main__":
    main()
