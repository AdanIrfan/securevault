"""User accounts."""
from flask_login import UserMixin

from ..extensions import db, login_manager
from .base import new_public_id, utcnow

ROLE_USER = "user"
ROLE_ADMIN = "admin"
ROLES = (ROLE_USER, ROLE_ADMIN)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    public_id = db.Column(db.String(32), unique=True, nullable=False, default=new_public_id, index=True)
    username = db.Column(db.String(32), unique=True, nullable=False, index=True)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)
    full_name = db.Column(db.String(80), nullable=True)
    # Argon2id encoded hash (contains params + salt). Plaintext passwords are never stored.
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(16), nullable=False, default=ROLE_USER)
    active = db.Column(db.Boolean, nullable=False, default=True)

    # Brute-force protection
    failed_login_count = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)

    # --- RSA key material -------------------------------------------------
    # Two key pairs: one for RSA-OAEP key wrapping, one for RSA-PSS signatures
    # (key separation). Private keys are stored ONLY as AES-256-GCM sealed
    # blobs under a KEK derived from the user's password (Argon2id + key_salt).
    enc_public_key = db.Column(db.Text, nullable=True)
    enc_private_key_sealed = db.Column(db.LargeBinary, nullable=True)
    sign_public_key = db.Column(db.Text, nullable=True)
    sign_private_key_sealed = db.Column(db.LargeBinary, nullable=True)
    key_salt = db.Column(db.LargeBinary(16), nullable=True)
    kdf_params = db.Column(db.String(120), nullable=True)
    key_size = db.Column(db.Integer, nullable=True)
    enc_key_fingerprint = db.Column(db.String(64), nullable=True)
    sign_key_fingerprint = db.Column(db.String(64), nullable=True)
    keys_created_at = db.Column(db.DateTime, nullable=True)

    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    last_login_at = db.Column(db.DateTime, nullable=True)
    last_login_ip = db.Column(db.String(45), nullable=True)
    password_changed_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    # Flask-Login identifies the user by public_id, so the session never carries
    # a sequential database id.
    def get_id(self) -> str:
        return self.public_id

    @property
    def is_active(self) -> bool:  # Flask-Login hook: deactivated users cannot log in
        return bool(self.active)

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN

    def is_locked(self) -> bool:
        return bool(self.locked_until and self.locked_until > utcnow())

    @property
    def has_keys(self) -> bool:
        return bool(self.enc_private_key_sealed and self.sign_private_key_sealed)

    def key_aad(self, purpose: str) -> bytes:
        """Associated data binding a sealed private key to this user and its purpose."""
        return f"securevault:privkey:{purpose}:{self.public_id}".encode()

    def __repr__(self) -> str:
        return f"<User {self.username}>"


@login_manager.user_loader
def load_user(public_id: str):
    user = db.session.execute(db.select(User).filter_by(public_id=public_id)).scalar_one_or_none()
    # A deactivated account is logged out on its very next request.
    return user if user is not None and user.is_active else None
