"""Security audit logging with a SHA-256 hash chain.

Call ``log_event`` *after* committing the change being audited: it commits its
own entry so security events are recorded even when the action itself failed.
"""
import threading

from flask import has_request_context, request
from flask_login import current_user

from ..extensions import db
from ..models.audit import AuditLog
from ..models.base import utcnow
from ..security.hashing import sha256_hex

GENESIS_HASH = "0" * 64
_chain_lock = threading.Lock()

# Event type constants (stored in audit_logs.event_type)
LOGIN_SUCCESS = "login_success"
LOGIN_FAILED = "login_failed"
LOGIN_BLOCKED = "login_blocked"
ACCOUNT_LOCKED = "account_locked"
LOGOUT = "logout"
REGISTER = "user_registered"
VAULT_UNLOCK = "vault_unlocked"
PASSWORD_CHANGE = "password_changed"
PROFILE_UPDATE = "profile_updated"
KEYS_GENERATED = "keys_generated"
FILE_UPLOAD = "file_uploaded"
FILE_ENCRYPT = "file_encrypted"
FILE_DECRYPT = "file_decrypted"
FILE_DOWNLOAD = "file_downloaded"
FILE_PREVIEW = "file_previewed"
FILE_DELETE = "file_deleted"
UPLOAD_REJECTED = "upload_rejected"
FILE_SHARE = "file_shared"
SHARE_UPDATE = "share_updated"
SHARE_REVOKE = "access_revoked"
INTEGRITY_CHECK = "integrity_verified"
INTEGRITY_FAIL = "integrity_failed"
SIGNATURE_CREATE = "file_signed"
SIGNATURE_VERIFY = "signature_verified"
SIGNATURE_FAIL = "signature_failed"
UNAUTHORIZED = "unauthorized_access"
ADMIN_ACTION = "admin_action"
AUDIT_CHAIN_VERIFY = "audit_chain_verified"

EVENT_META = {
    # event_type: (label, bootstrap icon, tone)
    LOGIN_SUCCESS: ("Login success", "bi-box-arrow-in-right", "green"),
    LOGIN_FAILED: ("Login failed", "bi-shield-exclamation", "red"),
    LOGIN_BLOCKED: ("Login blocked", "bi-slash-circle", "red"),
    ACCOUNT_LOCKED: ("Account locked", "bi-lock-fill", "red"),
    LOGOUT: ("Logout", "bi-box-arrow-right", "blue"),
    REGISTER: ("Registration", "bi-person-plus", "cyan"),
    VAULT_UNLOCK: ("Vault unlocked", "bi-unlock", "cyan"),
    PASSWORD_CHANGE: ("Password changed", "bi-key", "amber"),
    PROFILE_UPDATE: ("Profile updated", "bi-person-gear", "blue"),
    KEYS_GENERATED: ("RSA keys generated", "bi-key-fill", "violet"),
    FILE_UPLOAD: ("File uploaded", "bi-cloud-arrow-up", "blue"),
    FILE_ENCRYPT: ("File encrypted", "bi-lock-fill", "cyan"),
    FILE_DECRYPT: ("File decrypted", "bi-unlock-fill", "cyan"),
    FILE_DOWNLOAD: ("File downloaded", "bi-cloud-arrow-down", "blue"),
    FILE_PREVIEW: ("File previewed", "bi-eye", "blue"),
    FILE_DELETE: ("File deleted", "bi-trash", "amber"),
    UPLOAD_REJECTED: ("Upload rejected", "bi-file-earmark-x", "amber"),
    FILE_SHARE: ("File shared", "bi-share", "violet"),
    SHARE_UPDATE: ("Share updated", "bi-pencil-square", "violet"),
    SHARE_REVOKE: ("Access revoked", "bi-person-x", "amber"),
    INTEGRITY_CHECK: ("Integrity verified", "bi-fingerprint", "green"),
    INTEGRITY_FAIL: ("Integrity failure", "bi-exclamation-octagon", "red"),
    SIGNATURE_CREATE: ("File signed", "bi-pen", "violet"),
    SIGNATURE_VERIFY: ("Signature valid", "bi-patch-check", "green"),
    SIGNATURE_FAIL: ("Signature invalid", "bi-patch-exclamation", "red"),
    UNAUTHORIZED: ("Unauthorized access", "bi-shield-x", "red"),
    ADMIN_ACTION: ("Admin action", "bi-person-gear", "amber"),
    AUDIT_CHAIN_VERIFY: ("Audit chain checked", "bi-link-45deg", "cyan"),
}


def event_meta(event_type: str) -> tuple[str, str, str]:
    return EVENT_META.get(event_type, (event_type.replace("_", " ").title(), "bi-dot", "blue"))


def _client_ip() -> str | None:
    if not has_request_context():
        return None
    # request.remote_addr only; X-Forwarded-For is client-controlled unless behind a trusted proxy.
    return request.remote_addr


def log_event(event_type: str, *, status: str = "success", severity: str = "info", user=None,
              username: str | None = None, target_type: str | None = None,
              target_id: str | None = None, details: str | None = None) -> AuditLog:
    if user is None and has_request_context() and current_user and current_user.is_authenticated:
        user = current_user._get_current_object() if hasattr(current_user, "_get_current_object") else current_user
    with _chain_lock:
        last = db.session.execute(
            db.select(AuditLog.entry_hash).order_by(AuditLog.id.desc()).limit(1)
        ).scalar_one_or_none()
        entry = AuditLog(
            timestamp=utcnow(),
            user_id=user.id if user is not None else None,
            username=(user.username if user is not None else username),
            event_type=event_type,
            status=status,
            severity=severity,
            ip_address=_client_ip(),
            user_agent=(request.user_agent.string[:255] if has_request_context() else None),
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            details=(details or "")[:500] or None,
            prev_hash=last or GENESIS_HASH,
        )
        entry.entry_hash = sha256_hex(entry.canonical().encode())
        db.session.add(entry)
        db.session.commit()
    return entry


def verify_chain() -> dict:
    """Recompute every entry hash and link. Returns a summary with the first broken entry."""
    prev = GENESIS_HASH
    checked = 0
    for entry in db.session.execute(db.select(AuditLog).order_by(AuditLog.id)).scalars():
        checked += 1
        if entry.prev_hash != prev:
            return {"valid": False, "checked": checked, "broken_id": entry.id, "reason": "link to previous entry broken (entry removed or reordered)"}
        if sha256_hex(entry.canonical().encode()) != entry.entry_hash:
            return {"valid": False, "checked": checked, "broken_id": entry.id, "reason": "entry contents were modified"}
        prev = entry.entry_hash
    return {"valid": True, "checked": checked, "broken_id": None, "reason": None}
