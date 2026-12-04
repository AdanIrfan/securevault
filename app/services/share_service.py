"""Secure file sharing.

Sharing never copies or re-encrypts the file. The owner unwraps the file's AES
key with their private key and re-wraps it with the recipient's RSA public key
(RSA-OAEP-SHA256). The recipient can then decrypt using only their own private
key. Revocation deletes the recipient's wrapped key and closes the share.
"""
from sqlalchemy import func

from ..extensions import db
from ..models.base import utcnow
from ..models.file import FileKey
from ..models.share import PERMISSIONS, FileShare
from ..models.user import User
from ..security import crypto_rsa
from . import audit_service as audit
from .errors import AccessDenied, ShareError


def active_share(file, user) -> FileShare | None:
    return db.session.execute(
        db.select(FileShare).filter_by(file_id=file.id, recipient_id=user.id, revoked_at=None)
    ).scalar_one_or_none()


def active_shared_file_ids_subquery(user):
    return db.select(FileShare.file_id).where(FileShare.recipient_id == user.id, FileShare.revoked_at.is_(None))


def shared_with(user):
    return db.session.execute(
        db.select(FileShare).where(FileShare.recipient_id == user.id, FileShare.revoked_at.is_(None))
        .order_by(FileShare.created_at.desc())).scalars().all()


def shared_by(user):
    return db.session.execute(
        db.select(FileShare).where(FileShare.owner_id == user.id).order_by(FileShare.created_at.desc())).scalars().all()


def search_users(query: str, exclude: User, limit: int = 8) -> list[User]:
    q = (query or "").strip().lower()
    if len(q) < 2:
        return []
    # LIKE wildcards in user input are escaped; the ORM binds the value as a parameter.
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return db.session.execute(
        db.select(User).where(func.lower(User.username).like(f"{escaped}%", escape="\\"),
                              User.id != exclude.id, User.active.is_(True),
                              User.enc_public_key.is_not(None))
        .order_by(User.username).limit(limit)).scalars().all()


def share_file(access, owner: User, keys, recipient_username: str, permission: str) -> FileShare:
    if not access.is_owner:
        raise AccessDenied("only the owner can share this file")
    if permission not in PERMISSIONS:
        raise ShareError("Choose a valid permission.")
    recipient = db.session.execute(
        db.select(User).where(func.lower(User.username) == (recipient_username or "").strip().lower())
    ).scalar_one_or_none()
    if recipient is None or not recipient.is_active:
        raise ShareError("No active user with that username.")
    if recipient.id == owner.id:
        raise ShareError("You already own this file.")
    if not recipient.enc_public_key:
        raise ShareError("That user has no encryption key yet (they must sign in once).")

    file = access.file
    existing = active_share(file, recipient)
    if existing:
        if existing.permission == permission:
            raise ShareError(f"Already shared with {recipient.username} ({permission}).")
        return update_permission(existing, owner, permission)

    # Re-wrap the file key for the recipient (owner's private key -> DEK -> recipient's public key).
    from .file_service import unwrap_dek
    dek = unwrap_dek(file, owner, keys)
    wrapped = crypto_rsa.wrap_key(crypto_rsa.load_public_key(recipient.enc_public_key), dek)
    del dek
    file_key = file.keys.filter_by(user_id=recipient.id).first()
    if file_key is None:
        file_key = FileKey(file_id=file.id, user_id=recipient.id, wrapped_key=wrapped)
        db.session.add(file_key)
    file_key.wrapped_key = wrapped
    file_key.key_fingerprint = recipient.enc_key_fingerprint
    file_key.created_at = utcnow()
    share = FileShare(file_id=file.id, owner_id=owner.id, recipient_id=recipient.id, permission=permission)
    db.session.add(share)
    db.session.commit()
    audit.log_event(audit.FILE_SHARE, user=owner, target_type="file", target_id=file.public_id,
                    details=f"Shared {file.original_filename} with {recipient.username} ({permission}); "
                            f"DEK re-wrapped with RSA-OAEP for key {recipient.enc_key_fingerprint[:19]}")
    return share


def _owned_share(share_id: int, owner: User) -> FileShare:
    share = db.session.get(FileShare, share_id)
    if share is None or share.owner_id != owner.id or share.file.owner_id != owner.id:
        audit.log_event(audit.UNAUTHORIZED, status="failure", severity="critical", user=owner,
                        target_type="share", target_id=str(share_id), details="Attempt to modify a share not owned")
        raise AccessDenied("not your share")
    if not share.is_active:
        raise ShareError("This share has already been revoked.")
    return share


def get_owned_share(share_id: int, owner: User) -> FileShare:
    return _owned_share(share_id, owner)


def update_permission(share: FileShare, owner: User, permission: str) -> FileShare:
    if permission not in PERMISSIONS:
        raise ShareError("Choose a valid permission.")
    old = share.permission
    share.permission = permission
    share.updated_at = utcnow()
    db.session.commit()
    audit.log_event(audit.SHARE_UPDATE, user=owner, target_type="file", target_id=share.file.public_id,
                    details=f"{share.recipient.username}: {old} -> {permission}")
    return share


def revoke(share: FileShare, actor: User) -> None:
    """Close the share and destroy the recipient's wrapped key copy."""
    share.revoked_at = utcnow()
    share.revoked_by_id = actor.id
    file_key = share.file.keys.filter_by(user_id=share.recipient_id).first()
    if file_key:
        db.session.delete(file_key)
    db.session.commit()
    audit.log_event(audit.SHARE_REVOKE, user=actor, severity="warning", target_type="file",
                    target_id=share.file.public_id,
                    details=f"Revoked {share.recipient.username}'s access to {share.file.original_filename}; wrapped key deleted")
