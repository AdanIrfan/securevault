"""Digital signatures over files."""
from ..extensions import db
from .base import utcnow


class DigitalSignature(db.Model):
    __tablename__ = "digital_signatures"
    __table_args__ = (db.UniqueConstraint("file_id", "signer_id", name="uq_signature_file_signer"),)

    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("files.id", ondelete="CASCADE"), nullable=False, index=True)
    signer_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    algorithm = db.Column(db.String(24), nullable=False, default="RSA-PSS-SHA256")
    signature = db.Column(db.LargeBinary, nullable=False)
    signed_sha256 = db.Column(db.String(64), nullable=False)  # hash of the content that was signed
    # Snapshot of the signer's public key at signing time, so verification does not
    # silently change if the account's keys are ever replaced.
    public_key_pem = db.Column(db.Text, nullable=False)
    public_key_fingerprint = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    last_verified_at = db.Column(db.DateTime, nullable=True)
    last_verified_ok = db.Column(db.Boolean, nullable=True)

    file = db.relationship("File", backref=db.backref("signatures", lazy="dynamic", cascade="all, delete-orphan"))
    signer = db.relationship("User")
