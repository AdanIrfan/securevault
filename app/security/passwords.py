"""Password hashing (Argon2id) and password-policy validation."""
import re

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import current_app, has_app_context

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "letmein", "admin", "welcome",
    "iloveyou", "monkey", "dragon", "football", "abc123", "securevault", "passw0rd",
}

MIN_LENGTH = 10
MAX_LENGTH = 128


def _hasher() -> PasswordHasher:
    """Argon2id hasher configured from app config (cheaper params in tests)."""
    cfg = current_app.config if has_app_context() else {}
    return PasswordHasher(
        time_cost=cfg.get("PASSWORD_TIME_COST", 3),
        memory_cost=cfg.get("PASSWORD_MEMORY_COST_KIB", 64 * 1024),
        parallelism=cfg.get("PASSWORD_PARALLELISM", 4),
    )  # argon2-cffi defaults to the Argon2id variant


def hash_password(password: str) -> str:
    """Return an encoded Argon2id hash (includes algorithm, params and random salt)."""
    return _hasher().hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Constant-time verification of ``password`` against ``password_hash``."""
    try:
        return _hasher().verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher().check_needs_rehash(password_hash)


# A pre-computed hash used to equalise timing when the username does not exist,
# so attackers cannot enumerate accounts by measuring response time.
_DUMMY_HASH: dict[str, str] = {}


def dummy_verify(password: str) -> None:
    key = "h"
    if key not in _DUMMY_HASH:
        _DUMMY_HASH[key] = hash_password("dummy-password-for-timing")
    verify_password(_DUMMY_HASH[key], password)


def password_problems(password: str, username: str = "") -> list[str]:
    """Return human-readable policy violations (empty list = acceptable)."""
    problems = []
    if len(password) < MIN_LENGTH:
        problems.append(f"Use at least {MIN_LENGTH} characters.")
    if len(password) > MAX_LENGTH:
        problems.append(f"Use at most {MAX_LENGTH} characters.")
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 3:
        problems.append("Mix at least three of: lowercase, uppercase, digits, symbols.")
    lowered = password.lower()
    if any(common in lowered for common in COMMON_PASSWORDS):
        problems.append("Avoid common passwords or words like 'password'.")
    if username and len(username) >= 3 and username.lower() in lowered:
        problems.append("Your password must not contain your username.")
    return problems
