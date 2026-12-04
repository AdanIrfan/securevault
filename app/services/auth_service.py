"""Registration and authentication logic."""
from dataclasses import dataclass
from datetime import timedelta

from flask import current_app
from sqlalchemy import func, or_

from ..extensions import db
from ..models.base import utcnow
from ..models.user import ROLE_USER, User
from ..security import passwords
from . import audit_service as audit


class RegistrationError(ValueError):
    pass


@dataclass
class AuthResult:
    ok: bool
    user: User | None = None
    message: str = ""
    locked: bool = False


GENERIC_FAILURE = "Invalid username or password."


def find_user(identifier: str) -> User | None:
    ident = (identifier or "").strip().lower()
    return db.session.execute(
        db.select(User).where(or_(func.lower(User.username) == ident, func.lower(User.email) == ident))
    ).scalar_one_or_none()


def register_user(username: str, email: str, password: str, full_name: str | None = None,
                  role: str = ROLE_USER) -> User:
    username = username.strip()
    email = email.strip().lower()
    if find_user(username) or find_user(email):
        # Same message for both cases to limit account enumeration.
        raise RegistrationError("That username or email is already registered.")
    problems = passwords.password_problems(password, username)
    if problems:
        raise RegistrationError(" ".join(problems))
    user = User(username=username, email=email, full_name=(full_name or "").strip() or None,
                password_hash=passwords.hash_password(password), role=role)
    db.session.add(user)
    db.session.commit()
    audit.log_event(audit.REGISTER, user=user, target_type="user", target_id=user.public_id,
                    details=f"New {role} account registered")
    return user


def record_failed_password(user: User, details: str) -> bool:
    """Count a wrong password (login or vault unlock). Returns True if the account is now locked."""
    user.failed_login_count = (user.failed_login_count or 0) + 1
    max_failed = current_app.config["MAX_FAILED_LOGINS"]
    locked_now = user.failed_login_count >= max_failed
    if locked_now:
        user.locked_until = utcnow() + timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])
        user.failed_login_count = 0
    db.session.commit()
    audit.log_event(audit.LOGIN_FAILED, status="failure", severity="warning", user=user, details=details)
    if locked_now:
        audit.log_event(audit.ACCOUNT_LOCKED, status="failure", severity="critical", user=user,
                        details=f"Locked for {current_app.config['LOCKOUT_MINUTES']} min after {max_failed} failures")
    return locked_now


def authenticate(identifier: str, password: str, ip: str | None = None) -> AuthResult:
    """Verify credentials, applying per-account lockout. Logs every outcome."""
    user = find_user(identifier)
    if user is None:
        passwords.dummy_verify(password)  # equalise timing for unknown usernames
        audit.log_event(audit.LOGIN_FAILED, status="failure", severity="warning",
                        username=(identifier or "")[:64], details="Unknown account")
        return AuthResult(False, message=GENERIC_FAILURE)

    if user.is_locked():
        audit.log_event(audit.LOGIN_BLOCKED, status="failure", severity="warning", user=user,
                        details="Login attempted while account is locked")
        minutes = max(1, int((user.locked_until - utcnow()).total_seconds() // 60) + 1)
        return AuthResult(False, user=user, locked=True,
                          message=f"Too many failed attempts. Try again in about {minutes} minute(s).")

    if not passwords.verify_password(user.password_hash, password):
        if record_failed_password(user, "Wrong password"):
            return AuthResult(False, user=user, locked=True,
                              message="Too many failed attempts. The account is temporarily locked.")
        return AuthResult(False, user=user, message=GENERIC_FAILURE)

    if not user.is_active:
        audit.log_event(audit.LOGIN_BLOCKED, status="failure", severity="warning", user=user,
                        details="Login attempted on deactivated account")
        return AuthResult(False, user=user, message="This account has been deactivated. Contact an administrator.")

    if passwords.needs_rehash(user.password_hash):
        user.password_hash = passwords.hash_password(password)
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = utcnow()
    user.last_login_ip = ip
    db.session.commit()
    return AuthResult(True, user=user)
