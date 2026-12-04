"""Append-only, hash-chained security audit log."""
from sqlalchemy import DDL, event

from ..extensions import db
from .base import utcnow


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    username = db.Column(db.String(64), nullable=True)  # snapshot, survives user changes
    event_type = db.Column(db.String(40), nullable=False, index=True)
    status = db.Column(db.String(10), nullable=False, default="success")  # success | failure
    severity = db.Column(db.String(10), nullable=False, default="info")  # info | warning | critical
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    target_type = db.Column(db.String(20), nullable=True)
    target_id = db.Column(db.String(64), nullable=True)
    details = db.Column(db.String(500), nullable=True)
    # Tamper evidence: each entry commits to the previous entry's hash.
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False, unique=True)

    user = db.relationship("User", lazy="joined")

    def canonical(self) -> str:
        """Deterministic serialisation of the fields protected by the hash chain."""
        fields = [
            self.prev_hash, self.timestamp.isoformat(timespec="microseconds"),
            str(self.user_id or ""), self.username or "", self.event_type, self.status,
            self.severity, self.ip_address or "", self.target_type or "", self.target_id or "",
            self.details or "",
        ]
        return "\x1f".join(fields)


class AuditLogImmutableError(RuntimeError):
    pass


# --- Append-only enforcement --------------------------------------------------
# 1) ORM level: refuse to flush updates/deletes of audit rows.
@event.listens_for(AuditLog, "before_update")
def _block_update(mapper, connection, target):
    raise AuditLogImmutableError("Audit log entries are append-only.")


@event.listens_for(AuditLog, "before_delete")
def _block_delete(mapper, connection, target):
    raise AuditLogImmutableError("Audit log entries are append-only.")


# 2) Database level: SQLite triggers abort raw UPDATE/DELETE statements too.
for _name, _op in (("audit_logs_no_update", "UPDATE"), ("audit_logs_no_delete", "DELETE")):
    event.listen(
        AuditLog.__table__,
        "after_create",
        DDL(
            f"CREATE TRIGGER IF NOT EXISTS {_name} BEFORE {_op} ON audit_logs "
            f"BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;"
        ).execute_if(dialect="sqlite"),
    )
