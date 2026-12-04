"""Application configuration.

All sensitive values come from environment variables (optionally loaded from a
local ``.env`` file). Nothing secret is hardcoded here.
"""
import os
import secrets
import warnings
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY")

    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{BASE_DIR / 'instance' / 'securevault.db'}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Encrypted blobs are stored here, never under app/static.
    STORAGE_DIR = Path(os.environ.get("STORAGE_DIR", BASE_DIR / "storage")).resolve()

    MAX_UPLOAD_MB = _int("MAX_UPLOAD_MB", 16)
    # Flask rejects bigger request bodies with 413 before our code runs.
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024 + 64 * 1024  # small allowance for form fields

    ALLOWED_EXTENSIONS = {
        "txt", "md", "csv", "json", "log",
        "pdf", "png", "jpg", "jpeg", "gif", "webp",
        "docx", "xlsx", "pptx", "odt", "zip",
    }

    # Session / cookie hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE", False)
    SESSION_COOKIE_NAME = "sv_session"
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=_int("SESSION_LIFETIME_MINUTES", 30))
    SESSION_REFRESH_EACH_REQUEST = True

    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # Login protection
    MAX_FAILED_LOGINS = _int("MAX_FAILED_LOGINS", 5)
    LOCKOUT_MINUTES = _int("LOCKOUT_MINUTES", 15)
    LOGIN_RATE_LIMIT = 10          # attempts per IP ...
    LOGIN_RATE_WINDOW_SECONDS = 300  # ... within this window

    # Cryptography parameters
    RSA_KEY_SIZE = 3072
    # Argon2id parameters used to derive the key that protects users' private keys
    KDF_TIME_COST = 3
    KDF_MEMORY_COST_KIB = 64 * 1024
    KDF_PARALLELISM = 4
    # Argon2id parameters for password hashing (login verification)
    PASSWORD_TIME_COST = 3
    PASSWORD_MEMORY_COST_KIB = 64 * 1024
    PASSWORD_PARALLELISM = 4


class DevelopmentConfig(Config):
    DEBUG = False  # keep the interactive debugger off even in development


class ProductionConfig(Config):
    SESSION_COOKIE_SECURE = True
    REMEMBER_COOKIE_SECURE = True


class TestingConfig(Config):
    TESTING = True
    SECRET_KEY = "testing-only-secret-key"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = False
    # Smaller parameters keep the test suite fast. Never use these in production.
    RSA_KEY_SIZE = 2048
    KDF_TIME_COST = 1
    KDF_MEMORY_COST_KIB = 8 * 1024
    KDF_PARALLELISM = 1
    PASSWORD_TIME_COST = 1
    PASSWORD_MEMORY_COST_KIB = 8 * 1024
    PASSWORD_PARALLELISM = 1
    LOGIN_RATE_LIMIT = 1000


CONFIGS = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}


def resolve_secret_key(config_obj) -> str:
    """Return the configured SECRET_KEY, or an ephemeral one in development."""
    key = config_obj.get("SECRET_KEY")
    if key:
        return key
    if config_obj.get("ENV_NAME") == "production":
        raise RuntimeError("SECRET_KEY must be set in production (see .env.example).")
    warnings.warn(
        "SECRET_KEY is not set; using a random ephemeral key. Sessions will not "
        "survive a restart. Set SECRET_KEY in .env.",
        RuntimeWarning,
        stacklevel=2,
    )
    return secrets.token_hex(32)
