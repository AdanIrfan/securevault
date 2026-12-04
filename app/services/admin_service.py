"""Administrative user management. Admins manage accounts and metadata but can
never decrypt other users' files: they hold no wrapped key for them."""
from sqlalchemy import func, or_

from ..extensions import db
from ..models.file import File
from ..models.share import FileShare
from ..models.user import ROLES, User
from ..security.key_vault import vault
from ..security.validators import escape_like
from . import audit_service as audit


class AdminError(ValueError):
    pass


def list_users(q: str = "", role: str = "", status: str = ""):
    stmt = db.select(User)
    if q:
        like = f"%{escape_like(q.lower())}%"
        stmt = stmt.where(or_(func.lower(User.username).like(like, escape="\\"),
                              func.lower(User.email).like(like, escape="\\")))
    if role in ROLES:
        stmt = stmt.where(User.role == role)
    if status == "active":
        stmt = stmt.where(User.active.is_(True))
    elif status == "inactive":
        stmt = stmt.where(User.active.is_(False))
    users = db.session.execute(stmt.order_by(User.created_at.desc())).scalars().all()
    counts = dict(db.session.execute(db.select(File.owner_id, func.count(File.id)).group_by(File.owner_id)).all())
    return users, counts


def _target(user_public_id: str, admin: User) -> User:
    user = db.session.execute(db.select(User).filter_by(public_id=user_public_id)).scalar_one_or_none()
    if user is None:
        raise AdminError("User not found.")
    if user.id == admin.id:
        raise AdminError("You cannot change your own account from the admin panel.")
    return user


def set_active(user_public_id: str, admin: User, active: bool) -> User:
    user = _target(user_public_id, admin)
    user.active = active
    db.session.commit()
    if not active:
        vault.drop_user(user.public_id)  # their unlocked keys are erased from memory
    audit.log_event(audit.ADMIN_ACTION, user=admin, severity="warning", target_type="user", target_id=user.public_id,
                    details=f"{'Activated' if active else 'Deactivated'} account {user.username}")
    return user


def unlock(user_public_id: str, admin: User) -> User:
    user = _target(user_public_id, admin)
    user.locked_until = None
    user.failed_login_count = 0
    db.session.commit()
    audit.log_event(audit.ADMIN_ACTION, user=admin, target_type="user", target_id=user.public_id,
                    details=f"Cleared login lockout for {user.username}")
    return user


def set_role(user_public_id: str, admin: User, role: str) -> User:
    if role not in ROLES:
        raise AdminError("Unknown role.")
    user = _target(user_public_id, admin)
    old = user.role
    user.role = role
    db.session.commit()
    audit.log_event(audit.ADMIN_ACTION, user=admin, severity="warning", target_type="user", target_id=user.public_id,
                    details=f"Changed role of {user.username}: {old} -> {role}")
    return user


def all_files(q: str = ""):
    stmt = db.select(File)
    if q:
        stmt = stmt.join(User, File.owner_id == User.id).where(
            or_(File.original_filename.ilike(f"%{escape_like(q)}%", escape="\\"),
                User.username.ilike(f"%{escape_like(q)}%", escape="\\")))
    files = db.session.execute(stmt.order_by(File.created_at.desc())).scalars().all()
    share_counts = dict(db.session.execute(
        db.select(FileShare.file_id, func.count(FileShare.id)).where(FileShare.revoked_at.is_(None))
        .group_by(FileShare.file_id)).all())
    return files, share_counts
