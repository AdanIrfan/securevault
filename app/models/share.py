"""File sharing grants (with full history)."""
from ..extensions import db
from .base import utcnow

PERMISSIONS = ("view", "download")


class FileShare(db.Model):
    __tablename__ = "file_shares"
    __table_args__ = (
        # At most ONE active share per (file, recipient); revoked rows are kept as history.
        db.Index("uq_active_share", "file_id", "recipient_id", unique=True,
                 sqlite_where=db.text("revoked_at IS NULL")),
        db.CheckConstraint("permission IN ('view', 'download')", name="ck_share_permission"),
    )

    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("files.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    recipient_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    permission = db.Column(db.String(10), nullable=False, default="view")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=True)
    revoked_at = db.Column(db.DateTime, nullable=True)
    revoked_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)

    file = db.relationship("File", backref=db.backref("shares", lazy="dynamic", cascade="all, delete-orphan"))
    owner = db.relationship("User", foreign_keys=[owner_id])
    recipient = db.relationship("User", foreign_keys=[recipient_id])
    revoked_by = db.relationship("User", foreign_keys=[revoked_by_id])

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None
