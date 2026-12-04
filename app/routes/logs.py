"""Security activity logs (read-only). There are deliberately no edit/delete routes."""
import csv
import io
from datetime import timedelta

from flask import Blueprint, Response, flash, render_template, request
from flask_login import current_user, login_required

from ..extensions import db
from ..models.audit import AuditLog
from ..models.base import utcnow
from ..security.decorators import admin_required
from ..security.validators import escape_like
from ..services import audit_service as audit

bp = Blueprint("logs", __name__, url_prefix="/logs")
PER_PAGE = 25
RANGES = {"24h": 1, "7d": 7, "30d": 30}


def _filtered():
    me = current_user._get_current_object()
    stmt = db.select(AuditLog)
    scope = request.args.get("scope", "all" if me.is_admin else "mine")
    if not me.is_admin or scope == "mine":
        stmt = stmt.where(AuditLog.user_id == me.id)  # regular users only ever see their own events
    event = request.args.get("event", "")
    if event in audit.EVENT_META:
        stmt = stmt.where(AuditLog.event_type == event)
    status = request.args.get("status", "")
    if status in ("success", "failure"):
        stmt = stmt.where(AuditLog.status == status)
    severity = request.args.get("severity", "")
    if severity in ("info", "warning", "critical"):
        stmt = stmt.where(AuditLog.severity == severity)
    user_q = (request.args.get("user") or "").strip()[:64]
    if user_q and me.is_admin:
        stmt = stmt.where(AuditLog.username.ilike(f"%{escape_like(user_q)}%", escape="\\"))
    rng = request.args.get("range", "")
    if rng in RANGES:
        stmt = stmt.where(AuditLog.timestamp >= utcnow() - timedelta(days=RANGES[rng]))
    filters = {"scope": scope, "event": event, "status": status, "severity": severity, "user": user_q, "range": rng}
    return stmt.order_by(AuditLog.id.desc()), filters


@bp.route("/")
@login_required
def index():
    stmt, filters = _filtered()
    page = max(1, request.args.get("page", 1, type=int))
    pagination = db.paginate(stmt, page=page, per_page=PER_PAGE, error_out=False)
    return render_template("logs/index.html", pagination=pagination, logs=pagination.items,
                           filters=filters, events=audit.EVENT_META, meta=audit.event_meta, chain=None)


@bp.route("/verify-chain", methods=["POST"])
@login_required
@admin_required
def verify_chain():
    result = audit.verify_chain()
    audit.log_event(audit.AUDIT_CHAIN_VERIFY, status="success" if result["valid"] else "failure",
                    severity="info" if result["valid"] else "critical",
                    details=(f"{result['checked']} entries verified" if result["valid"]
                             else f"Chain broken at entry #{result['broken_id']}: {result['reason']}"))
    flash(f"Audit chain intact: {result['checked']} entries verified." if result["valid"]
          else f"Audit chain BROKEN at entry #{result['broken_id']}: {result['reason']}.",
          "success" if result["valid"] else "danger")
    stmt, filters = _filtered()
    pagination = db.paginate(stmt, page=1, per_page=PER_PAGE, error_out=False)
    return render_template("logs/index.html", pagination=pagination, logs=pagination.items,
                           filters=filters, events=audit.EVENT_META, meta=audit.event_meta, chain=result)


def _csv_safe(value) -> str:
    """Neutralise spreadsheet formula injection in exported values."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@bp.route("/export.csv")
@login_required
@admin_required
def export_csv():
    stmt, _ = _filtered()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "timestamp_utc", "username", "event", "status", "severity", "ip",
                     "target_type", "target_id", "details", "prev_hash", "entry_hash"])
    for e in db.session.execute(stmt.limit(10000)).scalars():
        writer.writerow([_csv_safe(v) for v in (e.id, e.timestamp.isoformat(), e.username, e.event_type, e.status,
                         e.severity, e.ip_address, e.target_type, e.target_id, e.details, e.prev_hash, e.entry_hash)])
    audit.log_event(audit.ADMIN_ACTION, details="Exported audit log CSV")
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="securevault-audit-log.csv"'})
