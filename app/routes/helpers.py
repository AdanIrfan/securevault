"""Shared route helpers."""
from flask import abort, flash
from flask_login import current_user

from ..services import file_service
from ..services.errors import AccessDenied, FileNotFound


def get_access_or_abort(public_id: str, required: str = file_service.VIEW):
    """Authorize the current user for a file, translating service errors to 404/403."""
    try:
        return file_service.get_access(current_user._get_current_object(), public_id, required)
    except FileNotFound:
        abort(404)
    except AccessDenied:
        abort(403)


def flash_integrity_failure(exc) -> None:
    if exc.stage == "gcm":
        flash("Integrity check FAILED: the encrypted file was modified (AES-GCM authentication tag mismatch). "
              "Decryption was refused.", "danger")
    elif exc.stage == "sha256":
        flash("Integrity check FAILED: SHA-256 hash of the decrypted file does not match the original.", "danger")
    else:
        flash(f"Integrity check FAILED: {exc}", "danger")
