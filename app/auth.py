from passlib.context import CryptContext
from sqlalchemy import case, delete
from sqlalchemy.dialects.postgresql import insert as postgresql_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session
from .models import LoginAttempt, User
import hashlib
import os
import time

LOGIN_FAILURE_LIMIT = 5
LOGIN_FAILURE_WINDOW_SECONDS = 15 * 60
LOGIN_LOCKOUT_SECONDS = 15 * 60

# Argon2id zgodnie z OWASP: m=65536 (64 MiB), t=3, p=4 lub minimalne m=19456, t=2, p=1
pwd_context = CryptContext(
    schemes=["argon2"],
    deprecated="auto",
    argon2__memory_cost=65536,
    argon2__time_cost=3,
    argon2__parallelism=4,
)

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)

def get_user_by_username(db: Session, username: str):
    return db.query(User).filter(User.username == username).first()

def get_user_by_email(db: Session, email: str):
    return db.query(User).filter(User.email == email).first()

def _login_attempt_key(username: str) -> str:
    normalized_username = username.strip().casefold()
    return hashlib.sha256(normalized_username.encode("utf-8")).hexdigest()

def is_login_locked(db: Session, username: str, now: int | None = None) -> bool:
    current_time = int(time.time()) if now is None else now
    attempt = db.get(LoginAttempt, _login_attempt_key(username))
    return attempt is not None and attempt.locked_until is not None and attempt.locked_until > current_time

def record_failed_login(db: Session, username: str, now: int | None = None) -> None:
    current_time = int(time.time()) if now is None else now
    username_key = _login_attempt_key(username)
    expired_window = LoginAttempt.window_started_at <= current_time - LOGIN_FAILURE_WINDOW_SECONDS
    updated_attempts = case(
        (expired_window, 1),
        else_=LoginAttempt.failed_attempts + 1,
    )
    values = {
        "username_key": username_key,
        "failed_attempts": 1,
        "window_started_at": current_time,
        "locked_until": None,
    }
    updates = {
        "failed_attempts": updated_attempts,
        "window_started_at": case(
            (expired_window, current_time),
            else_=LoginAttempt.window_started_at,
        ),
        "locked_until": case(
            (updated_attempts >= LOGIN_FAILURE_LIMIT, current_time + LOGIN_LOCKOUT_SECONDS),
            else_=None,
        ),
    }
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        statement = postgresql_insert(LoginAttempt).values(**values)
    elif dialect == "sqlite":
        statement = sqlite_insert(LoginAttempt).values(**values)
    else:
        raise RuntimeError(f"Unsupported database dialect for login rate limiting: {dialect}")
    db.execute(statement.on_conflict_do_update(
        index_elements=[LoginAttempt.username_key],
        set_=updates,
    ))
    db.commit()

def reset_login_attempts(db: Session, username: str) -> None:
    db.execute(delete(LoginAttempt).where(
        LoginAttempt.username_key == _login_attempt_key(username)
    ))
    db.commit()

def create_user(db: Session, username: str, email: str, password: str) -> User:
    hashed = hash_password(password)
    user = User(username=username, email=email, password_hash=hashed)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user

# Prosta lista popularnych haseł (do rozszerzenia)
COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123", "password123",
    "admin", "letmein", "welcome", "monkey", "dragon", "master", "login",
    "grzyb", "grzyby", "haslo", "hasło"
}

def is_common_password(password: str) -> bool:
    return password.lower() in COMMON_PASSWORDS or len(password) < 8
