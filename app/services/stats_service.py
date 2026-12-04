"""Dashboard statistics computed from live database records (nothing hardcoded)."""
from collections import Counter
from datetime import timedelta

from sqlalchemy import func

from ..extensions import db
from ..models.audit import AuditLog
from ..models.base import utcnow
from ..models.file import File, FileKey
from ..models.share import FileShare
from ..models.signature import DigitalSignature
from ..models.user import ROLE_ADMIN, User
from . import audit_service as audit


def _count(stmt) -> int:
    return db.session.execute(stmt).scalar() or 0


def _days(n: int):
    today = utcnow().date()
    return [today - timedelta(days=i) for i in range(n - 1, -1, -1)]


def _daily_series(rows, days, groups: dict[str, set[str]]):
    """rows: iterable of (timestamp, event_type) -> {series: [count per day]}"""
    index = {d: i for i, d in enumerate(days)}
    series = {name: [0] * len(days) for name in groups}  # insertion order = colour order
    for ts, event_type in rows:
        i = index.get(ts.date())
        if i is None:
            continue
        for name, types in groups.items():
            if event_type in types:
                series[name][i] += 1
    # A list (not a dict) so JSON serialisation cannot re-sort the series and repaint them.
    return [{"name": name, "data": values} for name, values in series.items()]


def _event_rows(since, user_id=None, types=None):
    stmt = db.select(AuditLog.timestamp, AuditLog.event_type).where(AuditLog.timestamp >= since)
    if user_id is not None:
        stmt = stmt.where(AuditLog.user_id == user_id)
    if types:
        stmt = stmt.where(AuditLog.event_type.in_(types))
    return db.session.execute(stmt).all()


def _recent(limit, user_id=None, min_severity=False):
    stmt = db.select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if user_id is not None:
        stmt = stmt.where(AuditLog.user_id == user_id)
    if min_severity:
        stmt = stmt.where(AuditLog.severity.in_(("warning", "critical")))
    return db.session.execute(stmt).scalars().all()


def user_dashboard(user: User) -> dict:
    owned = db.select(func.count(File.id)).where(File.owner_id == user.id)
    days = _days(14)
    since = utcnow() - timedelta(days=14)
    groups = {
        "Uploads": {audit.FILE_UPLOAD},
        "Decryptions": {audit.FILE_DECRYPT},
        "Verifications": {audit.INTEGRITY_CHECK, audit.SIGNATURE_VERIFY},
    }
    by_type = db.session.execute(
        db.select(File.extension, func.count(File.id), func.coalesce(func.sum(File.size_bytes), 0))
        .where(File.owner_id == user.id).group_by(File.extension).order_by(func.count(File.id).desc())).all()
    return {
        "owned_files": _count(owned),
        "storage_bytes": _count(db.select(func.coalesce(func.sum(File.size_bytes), 0)).where(File.owner_id == user.id)),
        "shared_by_me": _count(db.select(func.count(FileShare.id)).where(
            FileShare.owner_id == user.id, FileShare.revoked_at.is_(None))),
        "shared_with_me": _count(db.select(func.count(FileShare.id)).where(
            FileShare.recipient_id == user.id, FileShare.revoked_at.is_(None))),
        "signed_files": _count(db.select(func.count(DigitalSignature.id)).where(DigitalSignature.signer_id == user.id)),
        "integrity_failures": _count(db.select(func.count(AuditLog.id)).where(
            AuditLog.user_id == user.id, AuditLog.event_type == audit.INTEGRITY_FAIL)),
        "failed_logins": _count(db.select(func.count(AuditLog.id)).where(
            AuditLog.user_id == user.id, AuditLog.event_type == audit.LOGIN_FAILED,
            AuditLog.timestamp >= utcnow() - timedelta(days=30))),
        "recent": _recent(8, user_id=user.id),
        "recent_files": db.session.execute(db.select(File).where(File.owner_id == user.id)
                                           .order_by(File.created_at.desc()).limit(5)).scalars().all(),
        "chart": {
            "labels": [d.strftime("%d %b") for d in days],
            "series": _daily_series(_event_rows(since, user.id, set().union(*groups.values())), days, groups),
            "types": [{"label": f".{ext}", "count": n, "bytes": int(b)} for ext, n, b in by_type],
        },
    }


def admin_dashboard() -> dict:
    now = utcnow()
    days = _days(14)
    since = now - timedelta(days=14)
    login_groups = {"Successful": {audit.LOGIN_SUCCESS},
                    "Failed": {audit.LOGIN_FAILED, audit.LOGIN_BLOCKED}}
    event_counts = Counter(dict(db.session.execute(
        db.select(AuditLog.event_type, func.count(AuditLog.id))
        .where(AuditLog.timestamp >= now - timedelta(days=30)).group_by(AuditLog.event_type)).all()))
    top_events = [{"label": audit.event_meta(t)[0], "count": n} for t, n in event_counts.most_common(8)]
    failed_users = db.session.execute(
        db.select(AuditLog.username, func.count(AuditLog.id)).where(
            AuditLog.event_type == audit.LOGIN_FAILED, AuditLog.timestamp >= now - timedelta(days=30))
        .group_by(AuditLog.username).order_by(func.count(AuditLog.id).desc()).limit(5)).all()
    count_events = lambda *types: _count(db.select(func.count(AuditLog.id)).where(AuditLog.event_type.in_(types)))  # noqa: E731
    return {
        "users": _count(db.select(func.count(User.id))),
        "active_users": _count(db.select(func.count(User.id)).where(User.active.is_(True))),
        "admins": _count(db.select(func.count(User.id)).where(User.role == ROLE_ADMIN)),
        "locked_users": _count(db.select(func.count(User.id)).where(User.locked_until > now)),
        "files": _count(db.select(func.count(File.id))),
        # A file counts as encrypted when it has ciphertext metadata and at least one wrapped key.
        "encrypted_files": _count(db.select(func.count(func.distinct(FileKey.file_id)))),
        "storage_bytes": _count(db.select(func.coalesce(func.sum(File.encrypted_size), 0))),
        "shared_files": _count(db.select(func.count(func.distinct(FileShare.file_id))).where(FileShare.revoked_at.is_(None))),
        "active_shares": _count(db.select(func.count(FileShare.id)).where(FileShare.revoked_at.is_(None))),
        "signatures": _count(db.select(func.count(DigitalSignature.id))),
        "login_success": count_events(audit.LOGIN_SUCCESS),
        "login_failed": count_events(audit.LOGIN_FAILED),
        "integrity_failures": count_events(audit.INTEGRITY_FAIL),
        "signature_failures": count_events(audit.SIGNATURE_FAIL),
        "unauthorized": count_events(audit.UNAUTHORIZED),
        "events_total": _count(db.select(func.count(AuditLog.id))),
        "recent": _recent(10),
        "alerts": _recent(6, min_severity=True),
        "failed_users": failed_users,
        "chart": {
            "labels": [d.strftime("%d %b") for d in days],
            "logins": _daily_series(_event_rows(since, types=set().union(*login_groups.values())), days, login_groups),
            "events": top_events,
        },
    }
