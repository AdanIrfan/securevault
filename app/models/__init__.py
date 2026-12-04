"""SQLAlchemy models. Importing this package registers every table."""
from .audit import AuditLog  # noqa: F401
from .user import ROLE_ADMIN, ROLE_USER, ROLES, User  # noqa: F401
