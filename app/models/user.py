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

    def __repr__(self) -> str:
        return f"<User {self.username}>"


@login_manager.user_loader
def load_user(public_id: str):
    return db.session.execute(db.select(User).filter_by(public_id=public_id)).scalar_one_or_none()
