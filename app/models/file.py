"""Encrypted files and per-user wrapped file keys."""
from ..extensions import db
from .base import new_public_id, utcnow


class File(db.Model):
    __tablename__ = "files"

    id = db.Column(db.Integer, primary_key=True)
    public_id = db.Column(db.String(32), unique=True, nullable=False, default=new_public_id, index=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)

    # Sanitised original name/extension; MIME type is derived server-side from the extension.
    original_filename = db.Column(db.String(255), nullable=False)
    extension = db.Column(db.String(10), nullable=False)
    mime_type = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(300), nullable=True)

    size_bytes = db.Column(db.Integer, nullable=False)        # plaintext size
    encrypted_size = db.Column(db.Integer, nullable=False)    # ciphertext + 16-byte GCM tag
    sha256 = db.Column(db.String(64), nullable=False)          # hash of ORIGINAL plaintext
    algorithm = db.Column(db.String(20), nullable=False, default="AES-256-GCM")
    nonce = db.Column(db.LargeBinary(12), nullable=False)      # unique per encryption
    storage_name = db.Column(db.String(64), unique=True, nullable=False)  # <uuid>.enc in STORAGE_DIR

    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    download_count = db.Column(db.Integer, nullable=False, default=0)
    last_verified_at = db.Column(db.DateTime, nullable=True)
    last_verified_ok = db.Column(db.Boolean, nullable=True)

    owner = db.relationship("User", backref=db.backref("files", lazy="dynamic"))
    keys = db.relationship("FileKey", backref="file", cascade="all, delete-orphan", lazy="dynamic")

    def aad(self) -> bytes:
        """Associated data authenticated by GCM: binds the ciphertext to this record,
        so a blob swapped in from another file fails to decrypt."""
        return f"securevault:file:v1:{self.public_id}".encode()

    def __repr__(self) -> str:
        return f"<File {self.original_filename}>"


class FileKey(db.Model):
    """A file's AES key wrapped (RSA-OAEP) for one specific user."""
    __tablename__ = "file_keys"
    __table_args__ = (db.UniqueConstraint("file_id", "user_id", name="uq_file_key_user"),)

    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("files.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    wrapped_key = db.Column(db.LargeBinary, nullable=False)
    algorithm = db.Column(db.String(24), nullable=False, default="RSA-OAEP-SHA256")
    # Fingerprint of the public key used for wrapping (traceability)
    key_fingerprint = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    user = db.relationship("User")
