"""Shared model helpers."""
import uuid
from datetime import datetime, timezone


def utcnow() -> datetime:
    """Naive UTC timestamp (SQLite does not store tz info)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def new_public_id() -> str:
    """Random, non-guessable identifier used in URLs instead of sequential ids."""
    return uuid.uuid4().hex
